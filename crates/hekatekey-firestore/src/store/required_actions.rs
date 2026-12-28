//! Realm and member required actions ([`hekatekey_identity::required_actions`]).
//!
//! Layout:
//! - [`REALM_REQUIRED_ACTIONS`]: one document per organization (`_id = uuid(org_id)`)
//!   containing the array of customized [`RealmAction`] entries (at most 7).
//! - [`MEMBER_REQUIRED_ACTIONS`]: one document per membership
//!   (`_id = member_id(org_id, user_id)`) containing the member's pending
//!   actions (at most 7) plus `has_demanded_by_someone: bool` for indexed
//!   lookups without partial indexes.

use std::collections::HashMap;

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use futures_util::future::{try_join, try_join_all};
use hekatekey_core::Error;
use hekatekey_identity::required_actions::{RealmAction, RequiredAction, RequiredActionStore};
use uuid::Uuid;

use super::org::{member_id, no_org};
use super::{MEMBERSHIPS, MEMBER_REQUIRED_ACTIONS, ORGANIZATIONS, REALM_REQUIRED_ACTIONS, USERS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreRequiredActionStore {
    db: Db,
}

impl FirestoreRequiredActionStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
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

fn realm_actions_from(document: &Document) -> Result<Vec<RealmAction>, Error> {
    let Some(Bson::Array(items)) = document.get("actions") else {
        return Ok(Vec::new());
    };
    items
        .iter()
        .map(|entry| {
            let doc = entry
                .as_document()
                .ok_or_else(|| Error::Database("expected document in realm actions".into()))?;
            let priority = doc
                .get_i32("priority")
                .map_err(|e| Error::Database(format!("realm action priority: {e}")))?;
            Ok(RealmAction {
                action: parse_action(&doc.text("action")?)?,
                name: doc.text("name")?,
                enabled: doc.flag("enabled")?,
                default_action: doc.flag("default_action")?,
                priority,
            })
        })
        .collect()
}

fn realm_actions_document(org_id: Uuid, actions: &[RealmAction]) -> Document {
    let mut sorted: Vec<&RealmAction> = actions.iter().collect();
    sorted.sort_by_key(|own| own.action.alias());
    let encoded: Vec<Document> = sorted
        .into_iter()
        .map(|own| {
            doc! {
                "action": own.action.alias(),
                "name": &own.name,
                "enabled": own.enabled,
                "default_action": own.default_action,
                "priority": own.priority,
            }
        })
        .collect();
    doc! {
        "_id": uuid(org_id),
        "actions": encoded,
    }
}

fn member_items_from(document: &Document) -> Result<Vec<MemberItem>, Error> {
    let Some(Bson::Array(items)) = document.get("items") else {
        return Ok(Vec::new());
    };
    items
        .iter()
        .map(|entry| {
            let doc = entry
                .as_document()
                .ok_or_else(|| Error::Database("expected document in member actions".into()))?;
            let demanded_at = doc
                .get_i64("demanded_at")
                .map_err(|e| Error::Database(format!("member action demanded_at: {e}")))?;
            Ok(MemberItem {
                action: parse_action(&doc.text("action")?)?,
                by_default: doc.flag("by_default")?,
                demanded_at,
            })
        })
        .collect()
}

fn member_items_document(org_id: Uuid, user_id: Uuid, items: &mut [MemberItem]) -> Document {
    items.sort_by_key(|item| item.action.alias());
    let has_demanded_by_someone = items.iter().any(|item| !item.by_default);
    let encoded: Vec<Document> = items
        .iter()
        .map(|item| {
            doc! {
                "action": item.action.alias(),
                "by_default": item.by_default,
                "demanded_at": item.demanded_at,
            }
        })
        .collect();
    doc! {
        "_id": member_id(org_id, user_id),
        "org_id": uuid(org_id),
        "user_id": uuid(user_id),
        "items": encoded,
        "has_demanded_by_someone": has_demanded_by_someone,
    }
}

fn unique_sorted(actions: &[RequiredAction]) -> Vec<RequiredAction> {
    let mut out = actions.to_vec();
    out.sort_by_key(|action| action.alias());
    out.dedup();
    out
}

/// Upsert `actions` into `org_id`'s realm required actions inside `tx`.
pub(crate) async fn write_realm_actions(
    tx: &mut Tx,
    org_id: Uuid,
    actions: &[RealmAction],
) -> Result<(), TxError> {
    if actions.is_empty() {
        return Ok(());
    }
    let existing = tx
        .find(REALM_REQUIRED_ACTIONS, doc! { "_id": uuid(org_id) })
        .await?;
    let mut merged = match existing {
        Some(doc) => realm_actions_from(&doc)?,
        None => Vec::new(),
    };
    for own in actions {
        if let Some(slot) = merged.iter_mut().find(|entry| entry.action == own.action) {
            *slot = own.clone();
        } else {
            merged.push(own.clone());
        }
    }
    let document = realm_actions_document(org_id, &merged);
    tx.put(REALM_REQUIRED_ACTIONS, uuid(org_id), document).await
}

/// Demand the enabled default actions of `org_id` of its new member `user_id`.
pub(crate) async fn demand_defaults(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), TxError> {
    let Some(realm_doc) = tx
        .find(REALM_REQUIRED_ACTIONS, doc! { "_id": uuid(org_id) })
        .await?
    else {
        return Ok(());
    };
    let defaults: Vec<RequiredAction> = realm_actions_from(&realm_doc)?
        .into_iter()
        .filter(|own| own.enabled && own.default_action)
        .map(|own| own.action)
        .collect();
    if defaults.is_empty() {
        return Ok(());
    }
    let id = member_id(org_id, user_id);
    let existing = tx
        .find(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
        .await?;
    let mut items = match existing {
        Some(doc) => member_items_from(&doc)?,
        None => Vec::new(),
    };
    let at = micros(now());
    let mut changed = false;
    for action in unique_sorted(&defaults) {
        if !items.iter().any(|item| item.action == action) {
            items.push(MemberItem {
                action,
                by_default: true,
                demanded_at: at,
            });
            changed = true;
        }
    }
    if changed {
        let document = member_items_document(org_id, user_id, &mut items);
        tx.put(MEMBER_REQUIRED_ACTIONS, &id, document).await?;
    }
    Ok(())
}

/// Demand `actions` of a member inside `tx`; returns those that were not
/// demanded before.
pub(crate) async fn demand(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    actions: &[RequiredAction],
) -> Result<Vec<RequiredAction>, TxError> {
    let wanted = unique_sorted(actions);
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let id = member_id(org_id, user_id);
    let existing = tx
        .find(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
        .await?;
    let mut items = match existing {
        Some(doc) => member_items_from(&doc)?,
        None => Vec::new(),
    };
    let at = micros(now());
    let mut added = Vec::new();
    let mut changed = false;
    for action in wanted {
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
    if changed {
        let document = member_items_document(org_id, user_id, &mut items);
        tx.put(MEMBER_REQUIRED_ACTIONS, &id, document).await?;
    }
    Ok(added)
}

#[async_trait]
impl RequiredActionStore for FirestoreRequiredActionStore {
    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn realm_actions(&self, org_id: Uuid) -> Result<Vec<RealmAction>, Error> {
        let (org, actions) = try_join(
            self.db
                .authorizing_read::<Document>(ORGANIZATIONS, uuid(org_id)),
            self.db
                .authorizing_read::<Document>(REALM_REQUIRED_ACTIONS, uuid(org_id)),
        )
        .await?;
        if org.is_none() {
            return Ok(Vec::new());
        }
        match actions {
            Some(doc) => realm_actions_from(&doc),
            None => Ok(Vec::new()),
        }
    }

    #[tracing::instrument(skip(self, seen, actions), fields(%org_id))]
    async fn set_realm_actions(
        &self,
        org_id: Uuid,
        seen: &[RealmAction],
        actions: &[RealmAction],
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_org(org_id).into());
            }
            let existing = tx
                .find(REALM_REQUIRED_ACTIONS, doc! { "_id": uuid(org_id) })
                .await?;
            let current = match existing {
                Some(doc) => realm_actions_from(&doc)?,
                None => Vec::new(),
            };
            if current.len() != seen.len() || current.iter().any(|own| !seen.contains(own)) {
                return Ok(false);
            }
            write_realm_actions(tx, org_id, actions).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, users), fields(%org_id, count = users.len()))]
    async fn demanded(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<RequiredAction>>, Error> {
        if users.is_empty() {
            return Ok(HashMap::new());
        }
        if self
            .db
            .authorizing_read::<Document>(ORGANIZATIONS, uuid(org_id))
            .await?
            .is_none()
        {
            return Ok(HashMap::new());
        }
        let mut unique_users = users.to_vec();
        unique_users.sort_unstable();
        unique_users.dedup();
        let mut demanded = HashMap::new();
        for chunk in unique_users.chunks(30) {
            let reads = chunk.iter().map(|&user_id| {
                let db = self.db.clone();
                let id = member_id(org_id, user_id);
                async move {
                    let (member, actions) = try_join(
                        db.authorizing_read::<Document>(MEMBERSHIPS, id.as_str()),
                        db.authorizing_read::<Document>(MEMBER_REQUIRED_ACTIONS, id.as_str()),
                    )
                    .await?;
                    Ok::<_, Error>((user_id, member.is_some(), actions))
                }
            });
            for (user_id, is_member, actions) in try_join_all(reads).await? {
                if !is_member {
                    continue;
                }
                if let Some(doc) = actions {
                    let mut list: Vec<RequiredAction> = member_items_from(&doc)?
                        .into_iter()
                        .map(|item| item.action)
                        .collect();
                    list.sort_by_key(|action| action.alias());
                    if !list.is_empty() {
                        demanded.insert(user_id, list);
                    }
                }
            }
        }
        Ok(demanded)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn demanded_by_someone(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, RequiredAction)>, Error> {
        if self
            .db
            .authorizing_read::<Document>(USERS, uuid(user_id))
            .await?
            .is_none()
        {
            return Ok(Vec::new());
        }
        let candidates = self
            .db
            .list(
                MEMBER_REQUIRED_ACTIONS,
                doc! {
                    "user_id": uuid(user_id),
                    "has_demanded_by_someone": true,
                },
            )
            .await?;
        let mut out = Vec::new();
        for candidate in candidates {
            let org_id = candidate.uuid("org_id")?;
            let id = member_id(org_id, user_id);
            let (org, member, latest) = futures_util::future::try_join3(
                self.db
                    .authorizing_read::<Document>(ORGANIZATIONS, uuid(org_id)),
                self.db
                    .authorizing_read::<Document>(MEMBERSHIPS, id.as_str()),
                self.db
                    .authorizing_read::<Document>(MEMBER_REQUIRED_ACTIONS, id.as_str()),
            )
            .await?;
            if org.is_none() || member.is_none() {
                continue;
            }
            if let Some(doc) = latest {
                for item in member_items_from(&doc)? {
                    if !item.by_default {
                        out.push((org_id, item.action));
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

    #[tracing::instrument(skip(self, add, lift), fields(%org_id, %user_id))]
    async fn change_demanded(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        add: &[RequiredAction],
        lift: &[RequiredAction],
    ) -> Result<Vec<RequiredAction>, Error> {
        let lift_set = unique_sorted(lift);
        let add_set = unique_sorted(add);
        transaction!(&self.db, |tx| {
            let id = member_id(org_id, user_id);
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
                || !tx.touch(MEMBERSHIPS, id.as_str()).await?
            {
                return Err(Error::not_found("Membership", format!("{org_id}/{user_id}")).into());
            }
            let existing = tx
                .find(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
                .await?;
            let mut items = match existing {
                Some(doc) => member_items_from(&doc)?,
                None => Vec::new(),
            };
            let before_len = items.len();
            if !lift_set.is_empty() {
                items.retain(|item| !lift_set.contains(&item.action));
            }
            let mut changed = items.len() != before_len;
            let at = micros(now());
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
            if changed {
                if items.is_empty() {
                    tx.delete(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
                        .await?;
                } else {
                    let document = member_items_document(org_id, user_id, &mut items);
                    tx.put(MEMBER_REQUIRED_ACTIONS, &id, document).await?;
                }
            }
            Ok(added)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn completed(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        action: RequiredAction,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let id = member_id(org_id, user_id);
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || !tx.touch(MEMBERSHIPS, id.as_str()).await?
            {
                return Ok(false);
            }
            let Some(existing) = tx
                .find(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
                .await?
            else {
                return Ok(false);
            };
            let mut items = member_items_from(&existing)?;
            let before = items.len();
            items.retain(|item| item.action != action);
            if items.len() == before {
                return Ok(false);
            }
            if items.is_empty() {
                tx.delete(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
                    .await?;
            } else {
                let document = member_items_document(org_id, user_id, &mut items);
                tx.put(MEMBER_REQUIRED_ACTIONS, &id, document).await?;
            }
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, users), fields(%org_id, count = users.len()))]
    async fn verified_emails(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, Error> {
        let mut unique = users.to_vec();
        unique.sort_unstable();
        unique.dedup();
        let mut verified = HashMap::new();
        for chunk in unique.chunks(30) {
            let reads = chunk.iter().map(|&user_id| {
                let id = member_id(org_id, user_id);
                async move {
                    let member = self
                        .db
                        .authorizing_read::<Document>(MEMBERSHIPS, id.as_str());
                    Ok::<_, Error>((user_id, member.await?))
                }
            });
            for (user_id, member) in try_join_all(reads).await? {
                let Some(member) = member else { continue };
                if let Some(address) = member.opt_text("verified_email")? {
                    verified.insert(user_id, address);
                }
            }
        }
        Ok(verified)
    }

    #[tracing::instrument(skip(self, address), fields(%org_id, %user_id))]
    async fn set_verified_email(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        address: Option<&str>,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let written = doc! { "$set": { "verified_email": address } };
            tx.update(MEMBERSHIPS, member_id(org_id, user_id), written)
                .await
        })
    }
}
