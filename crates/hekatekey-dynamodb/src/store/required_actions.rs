//! Realm and member required actions ([`hekatekey_identity::required_actions`])
//! on DynamoDB.
//!
//! Single-table layout (zero `dynamodb:Scan`):
//! - Realm overrides: `pk = ORG#{org_id}`, `sk = "REQ_ACTIONS"` (at most 8
//!   entries, optimistic-locked via `v`).
//! - Member pending actions: `pk = ORG#{org_id}`, `sk = "REQ_MEMBER#{user_id}"`
//!   (at most 8 entries, tied to the membership).
//! - Reverse pointer for explicitly demanded actions: `pk = USER#{user_id}`,
//!   `sk = "REQ_DEMAND#{org_id}"`, present only while the member has at least
//!   one action with `by_default = false`.
//! - Organization-scoped verified email: optional `verified_email` attribute on
//!   the membership item (`member_key(org_id, user_id)`), removed automatically
//!   with the membership.

use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::required_actions::{RealmAction, RequiredAction, RequiredActionStore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::org::{no_member, tie_to_member};
use super::{
    from_json, get_array, live, lost_race, member_key, now, org_is_live, org_key, org_pk, to_json,
    user_key, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::TxError;

store! {
    /// Realm and member required actions on DynamoDB.
    DynamoRequiredActionStore
}

pub(crate) fn realm_actions_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "REQ_ACTIONS")
}

pub(crate) fn member_actions_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("REQ_MEMBER#{user_id}"))
}

pub(crate) fn user_demand_key(user_id: Uuid, org_id: Uuid) -> Key {
    Key::new(user_pk(user_id), format!("REQ_DEMAND#{org_id}"))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncodedRealmAction {
    action: String,
    name: String,
    enabled: bool,
    default_action: bool,
    priority: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncodedMemberItem {
    action: String,
    by_default: bool,
    demanded_at: i64,
}

#[derive(Clone, Debug)]
struct MemberItem {
    action: RequiredAction,
    by_default: bool,
    demanded_at: i64,
}

fn parse_action(alias: &str) -> Result<RequiredAction, Error> {
    RequiredAction::parse(alias)
        .ok_or_else(|| Error::Database(format!("unknown required action {alias:?}")))
}

fn realm_actions_from(item: &Item) -> Result<Vec<RealmAction>, Error> {
    let encoded: Vec<EncodedRealmAction> = from_json(item, "actions")?;
    encoded
        .into_iter()
        .map(|entry| {
            Ok(RealmAction {
                action: parse_action(&entry.action)?,
                name: entry.name,
                enabled: entry.enabled,
                default_action: entry.default_action,
                priority: entry.priority,
            })
        })
        .collect()
}

fn encode_realm_actions(actions: &[RealmAction]) -> Result<serde_json::Value, Error> {
    let mut sorted: Vec<&RealmAction> = actions.iter().collect();
    sorted.sort_by_key(|own| own.action.alias());
    let encoded: Vec<EncodedRealmAction> = sorted
        .into_iter()
        .map(|own| EncodedRealmAction {
            action: own.action.alias().to_string(),
            name: own.name.clone(),
            enabled: own.enabled,
            default_action: own.default_action,
            priority: own.priority,
        })
        .collect();
    to_json(&encoded)
}

fn member_items_from(item: &Item) -> Result<Vec<MemberItem>, Error> {
    let encoded: Vec<EncodedMemberItem> = from_json(item, "items")?;
    encoded
        .into_iter()
        .map(|entry| {
            Ok(MemberItem {
                action: parse_action(&entry.action)?,
                by_default: entry.by_default,
                demanded_at: entry.demanded_at,
            })
        })
        .collect()
}

fn encode_member_items(items: &mut [MemberItem]) -> Result<serde_json::Value, Error> {
    items.sort_by_key(|item| item.action.alias());
    let encoded: Vec<EncodedMemberItem> = items
        .iter()
        .map(|item| EncodedMemberItem {
            action: item.action.alias().to_string(),
            by_default: item.by_default,
            demanded_at: item.demanded_at,
        })
        .collect();
    to_json(&encoded)
}

fn unique_sorted(actions: &[RequiredAction]) -> Vec<RequiredAction> {
    let mut out = actions.to_vec();
    out.sort_by_key(|action| action.alias());
    out.dedup();
    out
}

fn build_member_actions_item(
    org_id: Uuid,
    user_id: Uuid,
    items: &mut [MemberItem],
    next_rev: i64,
) -> Result<Item, Error> {
    let encoded = encode_member_items(items)?;
    Ok(Item::new(
        member_actions_key(org_id, user_id),
        "member_required_actions",
    )
    .with("v", next_rev)
    .with("org_id", org_id)
    .with("user_id", user_id)
    .with("items", &encoded))
}

fn build_user_demand_item(org_id: Uuid, user_id: Uuid) -> Item {
    Item::new(user_demand_key(user_id, org_id), "user_required_demand")
        .with("org_id", org_id)
        .with("user_id", user_id)
}

fn has_demanded_by_someone(items: &[MemberItem]) -> bool {
    items.iter().any(|item| !item.by_default)
}

/// Stage default realm required actions (when `include_defaults` is true) and
/// explicit `extra` actions for a brand-new membership inside `tx`.
///
/// When `include_defaults` is true, adds a condition check on the realm
/// required-actions item so concurrent `set_realm_actions` updates are
/// serialized; returns that action's index in `tx` so callers can retry.
pub(crate) async fn stage_new_member_actions(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    include_defaults: bool,
    extra: &[RequiredAction],
) -> Result<Option<usize>, Error> {
    let mut realm_check = None;
    let mut items = Vec::new();
    let at = now().timestamp_micros();

    if include_defaults {
        let existing = table.get(realm_actions_key(org_id)).await?;
        let condition = match &existing {
            Some(item) => Expr::at_revision(item.revision()?),
            None => Expr::absent(),
        };
        realm_check = Some(tx.check(table, realm_actions_key(org_id), condition));
        if let Some(doc) = existing {
            let defaults: Vec<RequiredAction> = realm_actions_from(&doc)?
                .into_iter()
                .filter(|own| own.enabled && own.default_action)
                .map(|own| own.action)
                .collect();
            for action in unique_sorted(&defaults) {
                items.push(MemberItem {
                    action,
                    by_default: true,
                    demanded_at: at,
                });
            }
        }
    }

    for action in unique_sorted(extra) {
        if let Some(slot) = items.iter_mut().find(|item| item.action == action) {
            slot.by_default = false;
        } else {
            items.push(MemberItem {
                action,
                by_default: false,
                demanded_at: at,
            });
        }
    }

    if !items.is_empty() {
        let needs_pointer = has_demanded_by_someone(&items);
        let item = build_member_actions_item(org_id, user_id, &mut items, 1)?;
        tx.put(table, item, None);
        if needs_pointer {
            tx.put(table, build_user_demand_item(org_id, user_id), None);
        }
    }

    Ok(realm_check)
}

/// Upsert `actions` into `org_id`'s realm required actions (used by realm
/// imports).
pub(crate) async fn write_realm_actions(
    table: &Table,
    org_id: Uuid,
    actions: &[RealmAction],
) -> Result<(), Error> {
    if actions.is_empty() {
        return Ok(());
    }
    for attempt in 0..MAX_RACES {
        let [org, existing] =
            get_array(table, [org_key(org_id), realm_actions_key(org_id)]).await?;
        if live(org)?.is_none() {
            return Err(Error::not_found("Organization", org_id.to_string()));
        }
        let (mut merged, next_rev, condition) = match existing {
            Some(item) => {
                let rev = item.revision()?;
                (realm_actions_from(&item)?, rev + 1, Expr::at_revision(rev))
            }
            None => (Vec::new(), 1, Expr::absent()),
        };
        for own in actions {
            if let Some(slot) = merged.iter_mut().find(|entry| entry.action == own.action) {
                *slot = own.clone();
            } else {
                merged.push(own.clone());
            }
        }
        let mut tx = Tx::new();
        let org_check = tx.check(table, org_key(org_id), Expr::live());
        let item = Item::new(realm_actions_key(org_id), "realm_required_actions")
            .with("v", next_rev)
            .with("org_id", org_id)
            .with("actions", &encode_realm_actions(&merged)?);
        let put = tx.put(table, item, Some(condition));
        match table.commit(tx).await {
            Ok(()) => return Ok(()),
            Err(e) if e.failed_at(org_check) => {
                return Err(Error::not_found("Organization", org_id.to_string()));
            }
            Err(e) if e.failed_at(put) => backoff(attempt).await,
            Err(e) => return Err(e.unexpected("write realm required actions")),
        }
    }
    Err(lost_race("realm required actions"))
}

#[async_trait]
impl RequiredActionStore for DynamoRequiredActionStore {
    async fn realm_actions(&self, org_id: Uuid) -> Result<Vec<RealmAction>, Error> {
        let [org, actions] =
            get_array(&self.table, [org_key(org_id), realm_actions_key(org_id)]).await?;
        if live(org)?.is_none() {
            return Ok(Vec::new());
        }
        match actions {
            Some(item) => realm_actions_from(&item),
            None => Ok(Vec::new()),
        }
    }

    async fn set_realm_actions(
        &self,
        org_id: Uuid,
        seen: &[RealmAction],
        actions: &[RealmAction],
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let [org, existing] =
                get_array(&self.table, [org_key(org_id), realm_actions_key(org_id)]).await?;
            if live(org)?.is_none() {
                return Err(Error::not_found("Organization", org_id.to_string()));
            }
            let (current, next_rev, condition) = match existing {
                Some(item) => {
                    let rev = item.revision()?;
                    (realm_actions_from(&item)?, rev + 1, Expr::at_revision(rev))
                }
                None => (Vec::new(), 1, Expr::absent()),
            };
            if current.len() != seen.len() || current.iter().any(|own| !seen.contains(own)) {
                return Ok(false);
            }
            if actions.is_empty() {
                return Ok(true);
            }
            let mut merged = current;
            for own in actions {
                if let Some(slot) = merged.iter_mut().find(|entry| entry.action == own.action) {
                    *slot = own.clone();
                } else {
                    merged.push(own.clone());
                }
            }
            let mut tx = Tx::new();
            let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
            let item = Item::new(realm_actions_key(org_id), "realm_required_actions")
                .with("v", next_rev)
                .with("org_id", org_id)
                .with("actions", &encode_realm_actions(&merged)?);
            let put = tx.put(&self.table, item, Some(condition));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(org_check) => {
                    return Err(Error::not_found("Organization", org_id.to_string()));
                }
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("set realm required actions")),
            }
        }
        Err(lost_race("realm required actions"))
    }

    async fn demanded(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<RequiredAction>>, Error> {
        if users.is_empty() || !org_is_live(&self.table, org_id).await? {
            return Ok(HashMap::new());
        }
        let mut unique_users = users.to_vec();
        unique_users.sort_unstable();
        unique_users.dedup();
        let mut keys = Vec::with_capacity(unique_users.len() * 2);
        for &user_id in &unique_users {
            keys.push(member_key(org_id, user_id));
            keys.push(member_actions_key(org_id, user_id));
        }
        let fetched = self.table.get_many(&keys).await?;
        let mut demanded = HashMap::new();
        for (i, &user_id) in unique_users.iter().enumerate() {
            let member = &fetched[i * 2];
            let actions = &fetched[i * 2 + 1];
            if member.is_none() {
                continue;
            }
            if let Some(item) = actions {
                let mut list: Vec<RequiredAction> = member_items_from(item)?
                    .into_iter()
                    .map(|entry| entry.action)
                    .collect();
                list.sort_by_key(|action| action.alias());
                if !list.is_empty() {
                    demanded.insert(user_id, list);
                }
            }
        }
        Ok(demanded)
    }

    async fn demanded_by_someone(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, RequiredAction)>, Error> {
        if self.table.get(user_key(user_id)).await?.is_none() {
            return Ok(Vec::new());
        }
        let pointers = self.table.query(&user_pk(user_id), "REQ_DEMAND#").await?;
        if pointers.is_empty() {
            return Ok(Vec::new());
        }
        let mut org_ids = Vec::with_capacity(pointers.len());
        let mut keys = Vec::with_capacity(pointers.len() * 3);
        for ptr in &pointers {
            let org_id = ptr.uuid("org_id")?;
            org_ids.push(org_id);
            keys.push(org_key(org_id));
            keys.push(member_key(org_id, user_id));
            keys.push(member_actions_key(org_id, user_id));
        }
        let fetched = self.table.get_many(&keys).await?;
        let mut out = Vec::new();
        for (i, &org_id) in org_ids.iter().enumerate() {
            let org = live(fetched[i * 3].clone())?;
            let member = &fetched[i * 3 + 1];
            let actions = &fetched[i * 3 + 2];
            if org.is_none() || member.is_none() {
                continue;
            }
            if let Some(item) = actions {
                for entry in member_items_from(item)? {
                    if !entry.by_default {
                        out.push((org_id, entry.action));
                    }
                }
            }
        }
        out.sort_by(|(a_org, a_act), (b_org, b_act)| {
            a_org
                .cmp(b_org)
                .then_with(|| a_act.alias().cmp(b_act.alias()))
        });
        Ok(out)
    }

    async fn change_demanded(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        add: &[RequiredAction],
        lift: &[RequiredAction],
    ) -> Result<Vec<RequiredAction>, Error> {
        let lift_set = unique_sorted(lift);
        let add_set = unique_sorted(add);
        for attempt in 0..MAX_RACES {
            let [org, member, existing] = get_array(
                &self.table,
                [
                    org_key(org_id),
                    member_key(org_id, user_id),
                    member_actions_key(org_id, user_id),
                ],
            )
            .await?;
            if live(org)?.is_none() || member.is_none() {
                return Err(no_member(org_id, user_id));
            }
            let (mut items, next_rev, condition) = match existing {
                Some(item) => {
                    let rev = item.revision()?;
                    (member_items_from(&item)?, rev + 1, Expr::at_revision(rev))
                }
                None => (Vec::new(), 1, Expr::absent()),
            };
            let before_len = items.len();
            if !lift_set.is_empty() {
                items.retain(|item| !lift_set.contains(&item.action));
            }
            let mut changed = items.len() != before_len;
            let at = now().timestamp_micros();
            let mut added = Vec::new();
            for &action in &add_set {
                if let Some(slot) = items.iter_mut().find(|item| item.action == action) {
                    if slot.by_default {
                        slot.by_default = false;
                        changed = true;
                    }
                } else {
                    items.push(MemberItem {
                        action,
                        by_default: false,
                        demanded_at: at,
                    });
                    added.push(action);
                    changed = true;
                }
            }
            if !changed {
                return Ok(added);
            }
            let mut tx = Tx::new();
            let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
            let member_tie = tie_to_member(&self.table, &mut tx, org_id, user_id);
            let write_idx = if items.is_empty() {
                let idx = tx.delete(
                    &self.table,
                    member_actions_key(org_id, user_id),
                    Some(condition),
                );
                tx.delete(&self.table, user_demand_key(user_id, org_id), None);
                idx
            } else {
                let needs_pointer = has_demanded_by_someone(&items);
                let item = build_member_actions_item(org_id, user_id, &mut items, next_rev)?;
                let idx = tx.put(&self.table, item, Some(condition));
                if needs_pointer {
                    tx.put(&self.table, build_user_demand_item(org_id, user_id), None);
                } else {
                    tx.delete(&self.table, user_demand_key(user_id, org_id), None);
                }
                idx
            };
            match self.table.commit(tx).await {
                Ok(()) => return Ok(added),
                Err(e) if e.failed_at(org_check) || e.failed_at(member_tie) => {
                    return Err(no_member(org_id, user_id));
                }
                Err(e) if e.failed_at(write_idx) => backoff(attempt).await,
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("change demanded required actions")),
            }
        }
        Err(lost_race("member required actions"))
    }

    async fn completed(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        action: RequiredAction,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let [org, member, existing] = get_array(
                &self.table,
                [
                    org_key(org_id),
                    member_key(org_id, user_id),
                    member_actions_key(org_id, user_id),
                ],
            )
            .await?;
            if live(org)?.is_none() || member.is_none() {
                return Ok(false);
            }
            let Some(existing) = existing else {
                return Ok(false);
            };
            let rev = existing.revision()?;
            let mut items = member_items_from(&existing)?;
            let before = items.len();
            items.retain(|item| item.action != action);
            if items.len() == before {
                return Ok(false);
            }
            let mut tx = Tx::new();
            let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
            let member_tie = tie_to_member(&self.table, &mut tx, org_id, user_id);
            let condition = Expr::at_revision(rev);
            let write_idx = if items.is_empty() {
                let idx = tx.delete(
                    &self.table,
                    member_actions_key(org_id, user_id),
                    Some(condition),
                );
                tx.delete(&self.table, user_demand_key(user_id, org_id), None);
                idx
            } else {
                let needs_pointer = has_demanded_by_someone(&items);
                let item = build_member_actions_item(org_id, user_id, &mut items, rev + 1)?;
                let idx = tx.put(&self.table, item, Some(condition));
                if needs_pointer {
                    tx.put(&self.table, build_user_demand_item(org_id, user_id), None);
                } else {
                    tx.delete(&self.table, user_demand_key(user_id, org_id), None);
                }
                idx
            };
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(org_check) || e.failed_at(member_tie) => return Ok(false),
                Err(e) if e.failed_at(write_idx) => backoff(attempt).await,
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("complete required action")),
            }
        }
        Err(lost_race("member required actions"))
    }

    async fn verified_emails(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, Error> {
        if users.is_empty() || !org_is_live(&self.table, org_id).await? {
            return Ok(HashMap::new());
        }
        let mut unique = users.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let keys: Vec<Key> = unique.iter().map(|&u| member_key(org_id, u)).collect();
        let members = self.table.get_many(&keys).await?;
        let mut verified = HashMap::new();
        for (&user_id, member) in unique.iter().zip(members) {
            let Some(member) = member else { continue };
            if let Some(address) = member.opt_str("verified_email")? {
                verified.insert(user_id, address.to_string());
            }
        }
        Ok(verified)
    }

    async fn set_verified_email(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        address: Option<&str>,
    ) -> Result<bool, Error> {
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
        let update = match address {
            Some(addr) => Expr::new("SET verified_email = :addr").value(":addr", addr),
            None => Expr::new("REMOVE verified_email"),
        };
        let member_update = tx.update(
            &self.table,
            member_key(org_id, user_id),
            update,
            Some(Expr::exists()),
        );
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(org_check) || e.failed_at(member_update) => Ok(false),
            Err(e) => Err(e.unexpected("set verified email")),
        }
    }
}
