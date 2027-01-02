//! LDAP directories, their mappers, the members imported from them, and the
//! leases of the instances that synchronize them
//! ([`hekatekey_identity::ldap::store::DirectoryStore`]) on DynamoDB.
//!
//! Single-table layout (zero `dynamodb:Scan`):
//! - Components (providers and mappers): `pk = ORG#{org_id}`,
//!   `sk = "DIR_COMP#{hashed(component_id)}"`.
//! - Global directory pointer (providers only, for `directories()`):
//!   `pk = "DIRECTORIES"`, `sk = "{org_id}#{hashed(component_id)}"`.
//! - Sync state and leases (1:1 with `STORAGE_PROVIDER`):
//!   `pk = ORG#{org_id}`, `sk = "DIR_SYNC#{hashed(component_id)}"`.
//! - Member links (org-scoped): `pk = ORG#{org_id}`,
//!   `sk = "DIR_LINK#{hashed(component_id)}#{user_id}"`.
//! - Account-to-directory reverse pointer (enforces at most one directory link
//!   per account globally): `pk = USER#{user_id}`, `sk = "DIR_ACCOUNT"`.
//! - Uniqueness sentinel per directory entry:
//!   `Unique { kind: "DIR_ENTRY", value: &[&org_str, component_id, external_id] }`
//!   with owner `user_id.to_string()`.
//! - Mapper-created groups: `pk = ORG#{org_id}`,
//!   `sk = "DIR_GROUP#{hashed(mapper_id)}#{group_id}"`.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use hekatekey_core::Error;
use hekatekey_identity::group::Group;
use hekatekey_identity::ldap::component::{Component, STORAGE_PROVIDER};
use hekatekey_identity::ldap::import::PlannedDirectory;
use hekatekey_identity::ldap::store::{
    DirectoryStore, ImportError, Link, Seen, StoredComponent, SyncKind, SyncOutcome, SyncState,
    Work,
};
use hekatekey_identity::org_store::check_email;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::UserWrite;
use uuid::Uuid;

use super::group::group_key;
use super::org::{create_member_with_suspension, create_user, email_sentinel, normalized};
use super::owners;
use super::required_actions;
use super::scim::{doc_email_lower, scim_user_key, scim_username_sentinel};
use super::session::next_event;
use super::signing_key::{sealed_from, with_sealed};
use super::{
    from_json, get_array, live, lost_race, member_key, now, org_is_live, org_key, org_pk,
    query_org, to_json, user_key, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;
use crate::TxError;

store! {
    /// LDAP directories, their mappers, linked members, and sync leases.
    DynamoDirectoryStore
}

const DIRECTORIES_PK: &str = "DIRECTORIES";

pub(crate) fn component_hash(component_id: &str) -> String {
    hashed(&[component_id])
}

pub(crate) fn component_key_by_hash(org_id: Uuid, comp_hash: &str) -> Key {
    Key::new(org_pk(org_id), format!("DIR_COMP#{comp_hash}"))
}

pub(crate) fn component_key(org_id: Uuid, component_id: &str) -> Key {
    component_key_by_hash(org_id, &component_hash(component_id))
}

pub(crate) fn directory_pointer_key(org_id: Uuid, comp_hash: &str) -> Key {
    Key::new(DIRECTORIES_PK, format!("{org_id}#{comp_hash}"))
}

pub(crate) fn sync_key_by_hash(org_id: Uuid, comp_hash: &str) -> Key {
    Key::new(org_pk(org_id), format!("DIR_SYNC#{comp_hash}"))
}

pub(crate) fn dir_link_key_by_hash(org_id: Uuid, comp_hash: &str, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("DIR_LINK#{comp_hash}#{user_id}"))
}

pub(crate) fn dir_account_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "DIR_ACCOUNT")
}

pub(crate) fn dir_group_key(org_id: Uuid, mapper_id: &str, group_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("DIR_GROUP#{}#{group_id}", component_hash(mapper_id)),
    )
}

pub(crate) fn dir_entry_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "DIR_ENTRY",
        value: parts,
    }
}

fn stored_time(at: DateTime<Utc>) -> DateTime<Utc> {
    at.trunc_subsecs(6)
}

fn lease_attrs(work: Work) -> (&'static str, &'static str) {
    match work {
        Work::Check => ("check_holder", "check_until"),
        Work::Read => ("read_holder", "read_until"),
    }
}

fn component_item(
    org_id: Uuid,
    stored: &StoredComponent,
    created_at: DateTime<Utc>,
) -> Result<Item, Error> {
    let c = &stored.component;
    let comp_hash = component_hash(&c.id);
    let mut item = Item::new(component_key_by_hash(org_id, &comp_hash), "dir_component")
        .with("org_id", org_id)
        .with("component_id", c.id.as_str())
        .with("comp_hash", comp_hash.as_str())
        .with("name", c.name.as_str())
        .with("provider_id", c.provider_id.as_str())
        .with("provider_type", c.provider_type.as_str())
        .with_opt("parent_id", c.parent_id.as_deref())
        .with_opt("sub_type", c.sub_type.as_deref())
        .with("config", &to_json(&c.config)?)
        .with("revision", stored.revision)
        .with("created_at", created_at);
    if let Some(secret) = &stored.secret {
        item = with_sealed(item, secret);
    }
    Ok(item)
}

fn component_from(item: &Item) -> Result<StoredComponent, Error> {
    let secret = if item.opt_str("sealed_kek_id")?.is_some() {
        Some(sealed_from(item)?)
    } else {
        None
    };
    let config = from_json(item, "config")?;
    Ok(StoredComponent {
        component: Component {
            id: item.str("component_id")?.to_string(),
            name: item.str("name")?.to_string(),
            provider_id: item.str("provider_id")?.to_string(),
            provider_type: item.str("provider_type")?.to_string(),
            parent_id: item.opt_str("parent_id")?.map(str::to_string),
            sub_type: item.opt_str("sub_type")?.map(str::to_string),
            config,
        },
        secret,
        revision: item.uuid("revision")?,
    })
}

fn sync_initial_item(org_id: Uuid, component_id: &str, comp_hash: &str) -> Item {
    Item::new(sync_key_by_hash(org_id, comp_hash), "dir_sync")
        .with("org_id", org_id)
        .with("component_id", component_id)
        .with("created_at", now())
}

fn directory_pointer_item(org_id: Uuid, component_id: &str, comp_hash: &str) -> Item {
    Item::new(
        directory_pointer_key(org_id, comp_hash),
        "directory_pointer",
    )
    .with("org_id", org_id)
    .with("component_id", component_id)
    .with("comp_hash", comp_hash)
}

fn link_item(link: &Link) -> Result<Item, Error> {
    let comp_hash = component_hash(&link.component_id);
    Ok(Item::new(
        dir_link_key_by_hash(link.org_id, &comp_hash, link.user_id),
        "dir_link",
    )
    .with("org_id", link.org_id)
    .with("component_id", link.component_id.as_str())
    .with("comp_hash", comp_hash.as_str())
    .with("external_id", link.external_id.as_str())
    .with("user_id", link.user_id)
    .with("dn", link.dn.as_str())
    .with("suspended", link.suspended)
    .with("suspended_here", false)
    .with("sign_out_due", link.sign_out_due)
    .with_opt("gone_since", link.gone_since.map(stored_time))
    .with("groups", &to_json(&link.groups)?)
    .with("roles", &to_json(&link.roles)?)
    .with("checked_at", stored_time(link.checked_at))
    .with("refreshed_at", stored_time(link.refreshed_at)))
}

fn dir_account_item(link: &Link) -> Item {
    let comp_hash = component_hash(&link.component_id);
    Item::new(dir_account_key(link.user_id), "dir_account")
        .with("org_id", link.org_id)
        .with("component_id", link.component_id.as_str())
        .with("comp_hash", comp_hash.as_str())
        .with("external_id", link.external_id.as_str())
        .with("user_id", link.user_id)
}

fn link_from(item: &Item) -> Result<Link, Error> {
    let groups: Vec<Uuid> = from_json(item, "groups")?;
    let roles: Vec<Uuid> = from_json(item, "roles")?;
    Ok(Link {
        org_id: item.uuid("org_id")?,
        component_id: item.str("component_id")?.to_string(),
        external_id: item.str("external_id")?.to_string(),
        user_id: item.uuid("user_id")?,
        dn: item.str("dn")?.to_string(),
        suspended: item.flag("suspended")?,
        gone_since: item.opt_time("gone_since")?,
        groups,
        roles,
        checked_at: item.time("checked_at")?,
        refreshed_at: item.time("refreshed_at")?,
        sign_out_due: item.flag("sign_out_due")?,
    })
}

fn group_from(item: &Item) -> Result<Group, Error> {
    Ok(Group {
        group_id: item.uuid("group_id")?,
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        parent_group_id: item.opt_uuid("parent_group_id")?,
        created_at: item.time("created_at")?,
    })
}

/// Keep only components whose parent chain reaches a root component (no
/// dangling or cyclic references).
fn retain_connected(components: Vec<StoredComponent>) -> Vec<StoredComponent> {
    let by_id: HashMap<&str, Option<&str>> = components
        .iter()
        .map(|s| (s.component.id.as_str(), s.component.parent_id.as_deref()))
        .collect();
    let mut connected_ids = HashSet::new();
    for s in &components {
        let mut seen = HashSet::new();
        let mut cur = s.component.id.as_str();
        let mut ok = false;
        while seen.insert(cur) {
            match by_id.get(cur) {
                Some(Some(parent)) => cur = parent,
                Some(None) => {
                    ok = true;
                    break;
                }
                None => break,
            }
        }
        if ok {
            connected_ids.insert(s.component.id.clone());
        }
    }
    components
        .into_iter()
        .filter(|s| connected_ids.contains(&s.component.id))
        .collect()
}

/// Verify `component_id` and every ancestor along its `parent_id` chain exist
/// in `org_id`.
async fn component_chain_live(
    table: &Table,
    org_id: Uuid,
    component_id: &str,
) -> Result<bool, Error> {
    let mut seen = HashSet::new();
    let mut current = component_id.to_string();
    loop {
        if !seen.insert(current.clone()) {
            return Ok(false);
        }
        let Some(item) = table.get(component_key(org_id, &current)).await? else {
            return Ok(false);
        };
        match item.opt_str("parent_id")? {
            Some(parent) => current = parent.to_string(),
            None => return Ok(true),
        }
    }
}

/// Returns the `DIR_LINK` key for `(org_id, user_id)` if the member is linked
/// to a directory in `org_id`, so administrative suspension can update
/// `suspended_here` atomically alongside the membership.
pub(crate) async fn member_dir_link_key(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Key>, Error> {
    let Some(account) = table.get(dir_account_key(user_id)).await? else {
        return Ok(None);
    };
    if account.uuid("org_id")? != org_id {
        return Ok(None);
    }
    let comp_hash = account.str("comp_hash")?;
    Ok(Some(dir_link_key_by_hash(org_id, comp_hash, user_id)))
}

/// Returns keys (and optional conditions) to delete atomically when a member is
/// removed from `org_id`.
pub(crate) async fn tied_to_member_dir_link(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<(Key, Option<Expr>)>, Error> {
    let Some(account) = table.get(dir_account_key(user_id)).await? else {
        return Ok(Vec::new());
    };
    if account.uuid("org_id")? != org_id {
        return Ok(Vec::new());
    }
    let comp_hash = account.str("comp_hash")?;
    let component_id = account.str("component_id")?;
    let external_id = account.str("external_id")?;
    let org_str = org_id.to_string();
    let owner = user_id.to_string();
    let entry_key = dir_entry_sentinel(&[&org_str, component_id, external_id]).key();
    let entry_cond = Expr::new("attribute_not_exists(pk) OR #owner = :dir_owner")
        .name("#owner", "owner")
        .value(":dir_owner", owner);
    let account_cond =
        Expr::new("attribute_not_exists(pk) OR (org_id = :acct_org AND comp_hash = :acct_comp)")
            .value(":acct_org", org_id)
            .value(":acct_comp", comp_hash);
    Ok(vec![
        (dir_link_key_by_hash(org_id, comp_hash, user_id), None),
        (dir_account_key(user_id), Some(account_cond)),
        (entry_key, Some(entry_cond)),
    ])
}

/// Import a planned directory and its mappers into `org_id` (used by realm
/// imports). Returns `false` if the root component already exists.
pub(crate) async fn import_directory(
    table: &Table,
    org_id: Uuid,
    directory: &PlannedDirectory,
) -> Result<bool, Error> {
    if table
        .get(component_key(org_id, &directory.component.id))
        .await?
        .is_some()
    {
        return Ok(false);
    }
    let components: Vec<StoredComponent> = std::iter::once(&directory.component)
        .chain(&directory.mappers)
        .map(|component| StoredComponent {
            component: component.clone(),
            secret: None,
            revision: Uuid::new_v4(),
        })
        .collect();
    let store = DynamoDirectoryStore::new(table.clone());
    if !store.create_components(org_id, &components).await? {
        return Err(Error::Database(format!(
            "a component with the id {} exists",
            directory.component.id
        )));
    }
    Ok(true)
}

/// Delete directory user links for `(org_id, comp_hash)` in bounded,
/// idempotent transactions, returning how many links were removed.
///
/// Re-queries remaining links after every batch or condition retry so
/// concurrent unlinks/removals or resumed retries never leave orphans or
/// fail on already-deleted entries.
async fn unlink_component_links(
    table: &Table,
    org_id: Uuid,
    comp_hash: &str,
) -> Result<u64, Error> {
    let prefix = format!("DIR_LINK#{comp_hash}#");
    let org_str = org_id.to_string();
    let mut removed = 0_u64;
    // Each link deletes up to 3 items (dir_link, dir_account, dir_entry sentinel).
    let per_tx = (MAX_ACTIONS / 3).max(1);
    let mut races = 0_u32;

    loop {
        let items = table.query(&org_pk(org_id), &prefix).await?;
        if items.is_empty() {
            return Ok(removed);
        }
        let chunk = &items[..items.len().min(per_tx)];
        let mut tx = Tx::new();
        let mut present = 0_u64;
        for item in chunk {
            let user_id = item.uuid("user_id")?;
            let component_id = item.str("component_id")?;
            let external_id = item.str("external_id")?;
            let owner = user_id.to_string();
            let key = item.key()?;
            tx.delete(table, key, None);
            let account_cond = Expr::new(
                "attribute_not_exists(pk) OR (org_id = :acct_org AND comp_hash = :acct_comp)",
            )
            .value(":acct_org", org_id)
            .value(":acct_comp", comp_hash);
            tx.delete(table, dir_account_key(user_id), Some(account_cond));
            let entry_key = dir_entry_sentinel(&[&org_str, component_id, external_id]).key();
            let entry_cond = Expr::new("attribute_not_exists(pk) OR #owner = :owner")
                .name("#owner", "owner")
                .value(":owner", owner);
            tx.delete(table, entry_key, Some(entry_cond));
            present += 1;
        }
        match table.commit(tx).await {
            Ok(()) => {
                removed += present;
                races = 0;
            }
            Err(TxError::Condition(_)) => {
                races += 1;
                if races >= MAX_RACES {
                    return Err(lost_race("unlink directory members"));
                }
                backoff(races).await;
            }
            Err(e) => return Err(e.unexpected("unlink directory members")),
        }
    }
}

#[async_trait]
impl DirectoryStore for DynamoDirectoryStore {
    async fn components(&self, org_id: Uuid) -> Result<Vec<StoredComponent>, Error> {
        let items = query_org(&self.table, org_id, "DIR_COMP#").await?;
        let parsed: Vec<StoredComponent> =
            items.iter().map(component_from).collect::<Result<_, _>>()?;
        let mut connected = retain_connected(parsed);
        connected.sort_by(|a, b| {
            a.component
                .name
                .cmp(&b.component.name)
                .then_with(|| a.component.id.cmp(&b.component.id))
        });
        Ok(connected)
    }

    async fn create_components(
        &self,
        org_id: Uuid,
        components: &[StoredComponent],
    ) -> Result<bool, Error> {
        if components.is_empty() {
            return org_is_live(&self.table, org_id).await;
        }
        let existing_items = query_org(&self.table, org_id, "DIR_COMP#").await?;
        if !org_is_live(&self.table, org_id).await? {
            return Ok(false);
        }
        let existing_parsed: Vec<StoredComponent> = existing_items
            .iter()
            .map(component_from)
            .collect::<Result<_, _>>()?;
        let existing_connected: HashMap<String, Option<String>> = retain_connected(existing_parsed)
            .into_iter()
            .map(|s| (s.component.id, s.component.parent_id))
            .collect();

        // Check duplicate IDs inside the batch or colliding with existing IDs.
        let mut batch_parents: HashMap<&str, Option<&str>> = HashMap::new();
        for s in components {
            if existing_connected.contains_key(&s.component.id)
                || batch_parents
                    .insert(s.component.id.as_str(), s.component.parent_id.as_deref())
                    .is_some()
            {
                return Ok(false);
            }
        }

        // Validate every parent chain resolves to a live root (in existing or
        // batch) with no cycles, and collect existing parents to check in tx.
        let mut existing_parents_to_check = HashSet::new();
        for s in components {
            let mut seen = HashSet::new();
            let mut cur = s.component.id.as_str();
            let mut ok = false;
            while seen.insert(cur) {
                if let Some(parent) = batch_parents.get(cur) {
                    match parent {
                        Some(p) => cur = p,
                        None => {
                            ok = true;
                            break;
                        }
                    }
                } else if let Some(parent) = existing_connected.get(cur) {
                    existing_parents_to_check.insert(cur.to_string());
                    match parent {
                        Some(p) => cur = p.as_str(),
                        None => {
                            ok = true;
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            if !ok {
                return Ok(false);
            }
        }

        let needed_actions = 1
            + existing_parents_to_check.len()
            + components
                .iter()
                .map(|s| {
                    if s.component.provider_type == STORAGE_PROVIDER {
                        3
                    } else {
                        1
                    }
                })
                .sum::<usize>();
        if needed_actions > MAX_ACTIONS {
            return Err(Error::bad_request(
                "too many directory components to create in one transaction",
            ));
        }

        let created_at = now();
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        for parent_id in &existing_parents_to_check {
            tx.check(
                &self.table,
                component_key(org_id, parent_id),
                Expr::exists(),
            );
        }
        for s in components {
            let item = component_item(org_id, s, created_at)?;
            tx.put(&self.table, item, Some(Expr::absent()));
            if s.component.provider_type == STORAGE_PROVIDER {
                let comp_hash = component_hash(&s.component.id);
                tx.put(
                    &self.table,
                    sync_initial_item(org_id, &s.component.id, &comp_hash),
                    Some(Expr::absent()),
                );
                tx.put(
                    &self.table,
                    directory_pointer_item(org_id, &s.component.id, &comp_hash),
                    None,
                );
            }
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("create directory components")),
        }
    }

    async fn update_components(
        &self,
        org_id: Uuid,
        changes: &[(Uuid, StoredComponent)],
    ) -> Result<bool, Error> {
        if changes.is_empty() {
            return org_is_live(&self.table, org_id).await;
        }
        if changes.len() + 1 > MAX_ACTIONS {
            return Err(Error::bad_request(
                "too many directory components to update in one transaction",
            ));
        }
        if !org_is_live(&self.table, org_id).await? {
            return Ok(false);
        }
        let existing_items = query_org(&self.table, org_id, "DIR_COMP#").await?;
        let mut existing_by_id: HashMap<String, Item> = HashMap::new();
        let mut parsed = Vec::with_capacity(existing_items.len());
        for item in existing_items {
            let comp = component_from(&item)?;
            existing_by_id.insert(comp.component.id.clone(), item);
            parsed.push(comp);
        }
        let connected_ids: HashSet<String> = retain_connected(parsed)
            .into_iter()
            .map(|s| s.component.id)
            .collect();

        let mut seen_ids = HashSet::new();
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        for (expected_rev, stored) in changes {
            let id = &stored.component.id;
            if !seen_ids.insert(id.as_str()) || !connected_ids.contains(id) {
                return Ok(false);
            }
            let Some(existing_item) = existing_by_id.get(id) else {
                return Ok(false);
            };
            if existing_item.uuid("revision")? != *expected_rev {
                return Ok(false);
            }
            // Preserve id, provider_id, provider_type, parent_id, created_at.
            let mut preserved = stored.clone();
            preserved.component.provider_id = existing_item.str("provider_id")?.to_string();
            preserved.component.provider_type = existing_item.str("provider_type")?.to_string();
            preserved.component.parent_id = existing_item.opt_str("parent_id")?.map(str::to_string);
            let created_at = existing_item.time("created_at")?;
            let item = component_item(org_id, &preserved, created_at)?;
            let cond = Expr::new("revision = :expected").value(":expected", *expected_rev);
            tx.put(&self.table, item, Some(cond));
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("update directory components")),
        }
    }

    async fn delete_component(&self, org_id: Uuid, component_id: &str) -> Result<bool, Error> {
        if !org_is_live(&self.table, org_id).await? {
            return Ok(false);
        }
        let existing_items = query_org(&self.table, org_id, "DIR_COMP#").await?;
        let parsed: Vec<StoredComponent> = existing_items
            .iter()
            .map(component_from)
            .collect::<Result<_, _>>()?;
        let connected = retain_connected(parsed);
        if !connected.iter().any(|s| s.component.id == component_id) {
            return Ok(false);
        }

        // Order `component_id` and its descendants bottom-up (deepest children
        // first, target root last). Deleting dependents before the root keeps
        // the root discoverable across transient mid-delete failures so a
        // retry cleanly finishes removing every link, sentinel, group marker,
        // and descendant component.
        let mut by_id: HashMap<&str, &StoredComponent> = HashMap::new();
        let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
        for s in &connected {
            by_id.insert(s.component.id.as_str(), s);
            if let Some(parent) = s.component.parent_id.as_deref() {
                children
                    .entry(parent)
                    .or_default()
                    .push(s.component.id.as_str());
            }
        }
        let mut bfs: Vec<&str> = vec![component_id];
        let mut cursor = 0;
        while cursor < bfs.len() {
            let cur = bfs[cursor];
            cursor += 1;
            if let Some(kids) = children.get(cur) {
                for &kid in kids {
                    if !bfs.contains(&kid) {
                        bfs.push(kid);
                    }
                }
            }
        }
        let bottom_up: Vec<StoredComponent> = bfs
            .into_iter()
            .rev()
            .filter_map(|id| by_id.get(id).copied().cloned())
            .collect();

        let removed_ids: HashSet<String> =
            bottom_up.iter().map(|s| s.component.id.clone()).collect();
        let remaining_live_comp_hashes: HashSet<String> = connected
            .iter()
            .filter(|s| !removed_ids.contains(&s.component.id))
            .map(|s| component_hash(&s.component.id))
            .collect();

        // 1. Clean up every descendant component bottom-up, enforcing the
        //    leaf-before-node invariant at every level: finish removing all
        //    child links, group markers, sync state, and global pointers
        //    before deleting that descendant's `DIR_COMP` record.
        for s in bottom_up.iter().filter(|s| s.component.id != component_id) {
            let comp_hash = component_hash(&s.component.id);
            unlink_component_links(&self.table, org_id, &comp_hash).await?;
            let mut child_keys = Vec::new();
            for marker in self
                .table
                .query(&org_pk(org_id), &format!("DIR_GROUP#{comp_hash}#"))
                .await?
            {
                child_keys.push(marker.key()?);
            }
            if s.component.provider_type == STORAGE_PROVIDER {
                child_keys.push(sync_key_by_hash(org_id, &comp_hash));
                child_keys.push(directory_pointer_key(org_id, &comp_hash));
            }
            self.table.delete_many(&child_keys).await?;
            self.table
                .delete_many(&[component_key_by_hash(org_id, &comp_hash)])
                .await?;
        }

        // 2. Clean up the target root's own links and sweep any `DIR_GROUP#`
        //    markers belonging to the removed subtree or to already-missing
        //    descendant components (single-partition Query, zero Scan).
        let root_hash = component_hash(component_id);
        unlink_component_links(&self.table, org_id, &root_hash).await?;
        let mut group_markers_to_delete = Vec::new();
        for marker in self.table.query(&org_pk(org_id), "DIR_GROUP#").await? {
            let key = marker.key()?;
            let marker_comp_hash = key.sk.split('#').nth(1).unwrap_or_default();
            if !remaining_live_comp_hashes.contains(marker_comp_hash) {
                group_markers_to_delete.push(key);
            }
        }
        self.table.delete_many(&group_markers_to_delete).await?;

        // 3. Finally delete the target root component atomically (conditioned
        //    on `Expr::exists()` so a concurrent deletion returns `false`).
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
        let root_del = tx.delete(
            &self.table,
            component_key_by_hash(org_id, &root_hash),
            Some(Expr::exists()),
        );
        tx.delete(&self.table, sync_key_by_hash(org_id, &root_hash), None);
        tx.delete(&self.table, directory_pointer_key(org_id, &root_hash), None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(org_check) || e.failed_at(root_del) => Ok(false),
            Err(e) => Err(e.unexpected("delete directory component")),
        }
    }

    async fn import_user(&self, link: &Link, user: &UserWrite) -> Result<Uuid, ImportError> {
        if user.role == Some(Role::SuperAdmin) {
            return Err(ImportError::Storage(Error::bad_request(
                "SuperAdmin cannot be persisted as an organization member",
            )));
        }
        let requested_email =
            check_email(user.account_email.address()).map_err(ImportError::Storage)?;
        let org_id = link.org_id;
        let org_str = org_id.to_string();
        let user_id = link.user_id;
        let owner = user_id.to_string();
        let doc_json = to_json(&user.document).map_err(ImportError::Storage)?;
        let doc_email = doc_email_lower(&user.document);
        let role = user.role.unwrap_or(Role::Member);
        let comp_hash = component_hash(&link.component_id);

        let mut drop_email = false;
        for attempt in 0..MAX_RACES {
            if !org_is_live(&self.table, org_id)
                .await
                .map_err(ImportError::Storage)?
            {
                return Err(ImportError::Storage(Error::not_found(
                    "Organization",
                    org_str,
                )));
            }
            if !component_chain_live(&self.table, org_id, &link.component_id)
                .await
                .map_err(ImportError::Storage)?
            {
                return Err(ImportError::Storage(Error::not_found(
                    "Component",
                    &link.component_id,
                )));
            }
            if self
                .table
                .get(dir_account_key(user_id))
                .await
                .map_err(ImportError::Storage)?
                .is_some()
                || dir_entry_sentinel(&[&org_str, &link.component_id, &link.external_id])
                    .owner(&self.table)
                    .await
                    .map_err(ImportError::Storage)?
                    .is_some()
            {
                return Err(ImportError::AlreadyLinked);
            }
            let uname_email_norm = normalized(&user.user_name_key);
            if scim_username_sentinel(&[&org_str, &user.user_name_key])
                .owner(&self.table)
                .await
                .map_err(ImportError::Storage)?
                .is_some()
                || email_sentinel(&[&uname_email_norm])
                    .owner(&self.table)
                    .await
                    .map_err(ImportError::Storage)?
                    .is_some()
            {
                return Err(ImportError::NameTaken);
            }

            // Keep account email only if neither an existing account nor another
            // member's userName in this organization already uses it.
            let mut account_email = if drop_email { None } else { requested_email };
            if let Some(addr) = account_email {
                let norm = normalized(addr);
                let email_used = email_sentinel(&[&norm])
                    .owner(&self.table)
                    .await
                    .map_err(ImportError::Storage)?
                    .is_some();
                let name_used = match user_name_key(addr) {
                    Some(k) if k != user.user_name_key => scim_username_sentinel(&[&org_str, &k])
                        .owner(&self.table)
                        .await
                        .map_err(ImportError::Storage)?
                        .is_some(),
                    _ => false,
                };
                if email_used || name_used {
                    account_email = None;
                }
            }

            let ts = now();
            let mut tx = Tx::new();
            let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
            let comp_check = tx.check(
                &self.table,
                component_key_by_hash(org_id, &comp_hash),
                Expr::exists(),
            );
            let new_user = create_user(
                &self.table,
                &mut tx,
                user_id,
                account_email,
                user.account_display_name.as_deref(),
                false,
            )
            .await
            .map_err(ImportError::Storage)?;
            if let Some(hash) = &user.password_hash {
                tx.put(
                    &self.table,
                    super::credential::credential_item(user_id, hash, None),
                    None,
                );
            }
            let entry_claim =
                dir_entry_sentinel(&[&org_str, &link.component_id, &link.external_id]).claim(
                    &self.table,
                    &mut tx,
                    &owner,
                );
            let account_put = tx.put(&self.table, dir_account_item(link), Some(Expr::absent()));
            let link_put = tx.put(
                &self.table,
                link_item(link).map_err(ImportError::Storage)?,
                Some(Expr::absent()),
            );
            let uname_claim = scim_username_sentinel(&[&org_str, &user.user_name_key]).claim(
                &self.table,
                &mut tx,
                &owner,
            );
            let uname_email_guard =
                if account_email.map(normalized).as_deref() != Some(uname_email_norm.as_str()) {
                    Some(tx.check(
                        &self.table,
                        email_sentinel(&[&uname_email_norm]).key(),
                        Expr::absent(),
                    ))
                } else {
                    None
                };
            let email_uname_guard = account_email.and_then(|addr| {
                user_name_key(addr)
                    .filter(|k| k != &user.user_name_key)
                    .map(|k| {
                        tx.check(
                            &self.table,
                            scim_username_sentinel(&[&org_str, &k]).key(),
                            Expr::absent(),
                        )
                    })
            });
            let initial_suspended = (user.active == Some(false) || link.suspended).then_some(ts);
            create_member_with_suspension(
                &self.table,
                &mut tx,
                org_id,
                user_id,
                role,
                MemberStatus::Active,
                initial_suspended,
            )
            .map_err(ImportError::Storage)?;
            let mut scim = Item::new(scim_user_key(org_id, user_id), "scim_user")
                .with("org_id", org_id)
                .with("user_id", user_id)
                .with("user_name", user.user_name.as_str())
                .with("user_name_key", user.user_name_key.as_str())
                .with("document", &doc_json)
                .with_opt("doc_email_lower", doc_email.as_deref())
                .with("owns_account", true)
                .with("scim_rev", 1_i64)
                .with("created_at", ts)
                .with("updated_at", ts);
            if user.active == Some(false) {
                scim = scim.with("deactivated", true);
            }
            tx.put(&self.table, scim, Some(Expr::absent()));
            let realm_check = required_actions::stage_new_member_actions(
                &self.table,
                &mut tx,
                org_id,
                user_id,
                true,
                &user.required_actions,
            )
            .await
            .map_err(ImportError::Storage)?;

            match self.table.commit(tx).await {
                Ok(()) => return Ok(user_id),
                Err(e)
                    if e.failed_at(entry_claim)
                        || e.failed_at(account_put)
                        || e.failed_at(link_put) =>
                {
                    return Err(ImportError::AlreadyLinked);
                }
                Err(e)
                    if e.failed_at(uname_claim)
                        || uname_email_guard.is_some_and(|idx| e.failed_at(idx)) =>
                {
                    return Err(ImportError::NameTaken);
                }
                Err(e)
                    if (new_user.email_taken(&e)
                        || email_uname_guard.is_some_and(|idx| e.failed_at(idx)))
                        && account_email.is_some() =>
                {
                    drop_email = true;
                    backoff(attempt).await;
                }
                Err(e) if realm_check.is_some_and(|idx| e.failed_at(idx)) => {
                    backoff(attempt).await;
                }
                Err(e) if e.failed_at(org_check) => {
                    return Err(ImportError::Storage(Error::not_found(
                        "Organization",
                        org_str,
                    )));
                }
                Err(e) if e.failed_at(comp_check) => {
                    return Err(ImportError::Storage(Error::not_found(
                        "Component",
                        &link.component_id,
                    )));
                }
                Err(e) => {
                    return Err(ImportError::Storage(e.unexpected("import directory user")));
                }
            }
        }
        Err(ImportError::Storage(lost_race("import directory user")))
    }

    async fn link_of(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<Link>, Error> {
        let Some(account) = self.table.get(dir_account_key(user_id)).await? else {
            return Ok(None);
        };
        if account.uuid("org_id")? != org_id {
            return Ok(None);
        }
        let comp_hash = account.str("comp_hash")?;
        let component_id = account.str("component_id")?;
        let [org, member, comp, link_item] = get_array(
            &self.table,
            [
                org_key(org_id),
                member_key(org_id, user_id),
                component_key_by_hash(org_id, comp_hash),
                dir_link_key_by_hash(org_id, comp_hash, user_id),
            ],
        )
        .await?;
        let (Some(_), Some(_), Some(_), Some(link_item)) = (live(org)?, member, comp, link_item)
        else {
            return Ok(None);
        };
        if !component_chain_live(&self.table, org_id, component_id).await? {
            return Ok(None);
        }
        Ok(Some(link_from(&link_item)?))
    }

    async fn organization_of(&self, user_id: Uuid) -> Result<Option<Uuid>, Error> {
        let Some(account) = self.table.get(dir_account_key(user_id)).await? else {
            return Ok(None);
        };
        let org_id = account.uuid("org_id")?;
        let comp_hash = account.str("comp_hash")?;
        let component_id = account.str("component_id")?;
        let [org, member, link_item] = get_array(
            &self.table,
            [
                org_key(org_id),
                member_key(org_id, user_id),
                dir_link_key_by_hash(org_id, comp_hash, user_id),
            ],
        )
        .await?;
        if live(org)?.is_none() || member.is_none() || link_item.is_none() {
            return Ok(None);
        }
        if !component_chain_live(&self.table, org_id, component_id).await? {
            return Ok(None);
        }
        Ok(Some(org_id))
    }

    async fn links(
        &self,
        org_id: Uuid,
        component_id: &str,
        external_ids: &[String],
    ) -> Result<Vec<Link>, Error> {
        if external_ids.is_empty()
            || !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, component_id).await?
        {
            return Ok(Vec::new());
        }
        let org_str = org_id.to_string();
        let comp_hash = component_hash(component_id);
        let sentinel_keys: Vec<Key> = external_ids
            .iter()
            .map(|ext| dir_entry_sentinel(&[&org_str, component_id, ext]).key())
            .collect();
        let sentinels = self.table.get_many(&sentinel_keys).await?;
        let mut user_ids = Vec::new();
        for item in sentinels.into_iter().flatten() {
            if let Ok(uid) = Uuid::parse_str(item.str("owner")?) {
                user_ids.push(uid);
            }
        }
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut keys = Vec::with_capacity(user_ids.len() * 2);
        for &uid in &user_ids {
            keys.push(member_key(org_id, uid));
            keys.push(dir_link_key_by_hash(org_id, &comp_hash, uid));
        }
        let fetched = self.table.get_many(&keys).await?;
        let mut out = Vec::new();
        for i in 0..user_ids.len() {
            if fetched[i * 2].is_some() {
                if let Some(link_item) = &fetched[i * 2 + 1] {
                    out.push(link_from(link_item)?);
                }
            }
        }
        Ok(out)
    }

    async fn unseen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        before: DateTime<Utc>,
        after: Option<&Link>,
        limit: u32,
    ) -> Result<Vec<Link>, Error> {
        if limit == 0
            || !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, component_id).await?
        {
            return Ok(Vec::new());
        }
        let before = stored_time(before);
        let comp_hash = component_hash(component_id);
        let items = self
            .table
            .query(&org_pk(org_id), &format!("DIR_LINK#{comp_hash}#"))
            .await?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let member_keys: Vec<Key> = items
            .iter()
            .map(|i| Ok(member_key(org_id, i.uuid("user_id")?)))
            .collect::<Result<_, Error>>()?;
        let members = self.table.get_many(&member_keys).await?;

        let time_of = |link: &Link| match seen {
            Seen::Checked => stored_time(link.checked_at),
            Seen::Refreshed => stored_time(link.refreshed_at),
        };
        let cursor = after.map(|a| (time_of(a), a.external_id.as_str()));

        let mut candidates = Vec::new();
        for (item, member) in items.iter().zip(members) {
            if member.is_none() {
                continue;
            }
            let link = link_from(item)?;
            let ts = time_of(&link);
            if ts >= before {
                continue;
            }
            if let Some((after_ts, after_ext)) = cursor {
                if (ts, link.external_id.as_str()) <= (after_ts, after_ext) {
                    continue;
                }
            }
            candidates.push(link);
        }
        candidates.sort_by(|a, b| {
            time_of(a)
                .cmp(&time_of(b))
                .then_with(|| a.external_id.cmp(&b.external_id))
        });
        candidates.truncate(limit as usize);
        Ok(candidates)
    }

    async fn count_links(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        if !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, component_id).await?
        {
            return Ok(0);
        }
        let comp_hash = component_hash(component_id);
        let items = self
            .table
            .query(&org_pk(org_id), &format!("DIR_LINK#{comp_hash}#"))
            .await?;
        Ok(items.len() as u64)
    }

    async fn count_gone(
        &self,
        org_id: Uuid,
        component_id: &str,
        since: DateTime<Utc>,
    ) -> Result<u64, Error> {
        if !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, component_id).await?
        {
            return Ok(0);
        }
        let since = stored_time(since);
        let comp_hash = component_hash(component_id);
        let items = self
            .table
            .query(&org_pk(org_id), &format!("DIR_LINK#{comp_hash}#"))
            .await?;
        let mut count = 0_u64;
        for item in items {
            if item.opt_time("gone_since")?.is_some_and(|at| at >= since) {
                count += 1;
            }
        }
        Ok(count)
    }

    async fn update_link(&self, link: &Link) -> Result<Option<Link>, Error> {
        let org_str = link.org_id.to_string();
        let comp_hash = component_hash(&link.component_id);
        for attempt in 0..MAX_RACES {
            if !org_is_live(&self.table, link.org_id).await?
                || !component_chain_live(&self.table, link.org_id, &link.component_id).await?
            {
                return Ok(None);
            }
            let Some(owner) =
                dir_entry_sentinel(&[&org_str, &link.component_id, &link.external_id])
                    .owner(&self.table)
                    .await?
            else {
                return Ok(None);
            };
            let Ok(user_id) = Uuid::parse_str(&owner) else {
                return Ok(None);
            };
            let link_k = dir_link_key_by_hash(link.org_id, &comp_hash, user_id);
            let [user, member, existing] = get_array(
                &self.table,
                [
                    user_key(user_id),
                    member_key(link.org_id, user_id),
                    link_k.clone(),
                ],
            )
            .await?;
            let (Some(_), Some(_), Some(existing)) = (user, member, existing) else {
                return Ok(None);
            };
            let rev = existing.revision()?;
            let checked = existing
                .time("checked_at")?
                .max(stored_time(link.checked_at));
            let refreshed = existing
                .time("refreshed_at")?
                .max(stored_time(link.refreshed_at));
            let update = Expr::new(
                "SET dn = :dn, #groups = :groups, #roles = :roles, \
                 checked_at = :checked, refreshed_at = :refreshed, v = v + :one",
            )
            .name("#groups", "groups")
            .name("#roles", "roles")
            .value(":dn", link.dn.as_str())
            .value(":groups", &to_json(&link.groups)?)
            .value(":roles", &to_json(&link.roles)?)
            .value(":checked", checked)
            .value(":refreshed", refreshed)
            .value(":one", 1_i64);

            let mut tx = Tx::new();
            let org_check = tx.check(&self.table, org_key(link.org_id), Expr::live());
            let comp_check = tx.check(
                &self.table,
                component_key_by_hash(link.org_id, &comp_hash),
                Expr::exists(),
            );
            let member_check = tx.check(
                &self.table,
                member_key(link.org_id, user_id),
                Expr::exists(),
            );
            let upd = tx.update(&self.table, link_k, update, Some(Expr::at_revision(rev)));
            match self.table.commit(tx).await {
                Ok(()) => {
                    let mut updated = link_from(&existing)?;
                    updated.dn = link.dn.clone();
                    updated.groups = link.groups.clone();
                    updated.roles = link.roles.clone();
                    updated.checked_at = checked;
                    updated.refreshed_at = refreshed;
                    return Ok(Some(updated));
                }
                Err(e)
                    if e.failed_at(org_check)
                        || e.failed_at(comp_check)
                        || e.failed_at(member_check) =>
                {
                    return Ok(None);
                }
                Err(e) if e.failed_at(upd) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update directory link")),
            }
        }
        Err(lost_race("directory link"))
    }

    async fn mark_seen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        external_ids: &[String],
        at: DateTime<Utc>,
    ) -> Result<(), Error> {
        if external_ids.is_empty()
            || !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, component_id).await?
        {
            return Ok(());
        }
        let at = stored_time(at);
        let attr = match seen {
            Seen::Checked => "checked_at",
            Seen::Refreshed => "refreshed_at",
        };
        let org_str = org_id.to_string();
        let comp_hash = component_hash(component_id);
        let sentinel_keys: Vec<Key> = external_ids
            .iter()
            .map(|ext| dir_entry_sentinel(&[&org_str, component_id, ext]).key())
            .collect();
        let sentinels = self.table.get_many(&sentinel_keys).await?;
        for item in sentinels.into_iter().flatten() {
            let Ok(user_id) = Uuid::parse_str(item.str("owner")?) else {
                continue;
            };
            let key = dir_link_key_by_hash(org_id, &comp_hash, user_id);
            let update = Expr::new(format!("SET {attr} = :at, v = v + :one"))
                .value(":at", at)
                .value(":one", 1_i64);
            let cond = Expr::new(format!("attribute_exists(pk) AND {attr} < :at")).value(":at", at);
            // Ignore condition failure (absent or already >= at).
            self.table.update(key, update, Some(cond)).await?;
        }
        Ok(())
    }

    async fn suspend_linked(
        &self,
        link: &Link,
        gone: bool,
        read_at: DateTime<Utc>,
    ) -> Result<Option<bool>, Error> {
        let read_at = stored_time(read_at);
        let comp_hash = component_hash(&link.component_id);
        let link_k = dir_link_key_by_hash(link.org_id, &comp_hash, link.user_id);

        for attempt in 0..MAX_RACES {
            if !org_is_live(&self.table, link.org_id).await?
                || !component_chain_live(&self.table, link.org_id, &link.component_id).await?
            {
                return Ok(None);
            }
            let [member, existing] = get_array(
                &self.table,
                [member_key(link.org_id, link.user_id), link_k.clone()],
            )
            .await?;
            let (Some(member), Some(existing)) = (member, existing) else {
                return Ok(None);
            };
            let known = link_from(&existing)?;
            if known.component_id != link.component_id || known.checked_at > read_at {
                return Ok(None);
            }
            let prev_here = existing.flag("suspended_here").unwrap_or(false);
            let standing = member.opt_time("suspended_at")?.is_none();

            let mut tx = Tx::new();
            tx.check(&self.table, org_key(link.org_id), Expr::live());
            tx.check(
                &self.table,
                component_key_by_hash(link.org_id, &comp_hash),
                Expr::exists(),
            );
            if standing {
                let change = match owners::check_change(
                    &self.table,
                    &mut tx,
                    (link.org_id, link.user_id),
                    None,
                    |current| {
                        Some(MemberStanding {
                            suspended: true,
                            ..current
                        })
                    },
                )
                .await
                {
                    Ok(change) => change,
                    Err(e) if e.status_code() == 400 => {
                        tracing::warn!(
                            org_id = %link.org_id,
                            user_id = %link.user_id,
                            "directory sync did not suspend the organization's last active owner"
                        );
                        return Ok(None);
                    }
                    Err(e) if e.is_not_found() => return Ok(None),
                    Err(e) => return Err(e),
                };
                let (at, _) = next_event(Some(&change.member))?;
                let mem_upd = Expr::new(
                    "SET suspended_at = if_not_exists(suspended_at, :now), sign_ins_since = :now",
                )
                .value(":now", at);
                tx.update(
                    &self.table,
                    member_key(link.org_id, link.user_id),
                    mem_upd,
                    Some(change.unchanged),
                );
            } else {
                tx.check(
                    &self.table,
                    member_key(link.org_id, link.user_id),
                    owners::unchanged(&member)?,
                );
            }

            let new_here = prev_here || (!standing && !known.suspended);
            let new_gone = if gone {
                Some(known.gone_since.unwrap_or_else(now))
            } else {
                None
            };
            let new_sign_out = known.sign_out_due || standing;
            let link_upd = match new_gone {
                Some(gone_at) => Expr::new(
                    "SET suspended = :t, suspended_here = :here, gone_since = :gone, \
                     sign_out_due = :so, checked_at = :checked, v = v + :one",
                )
                .value(":gone", stored_time(gone_at)),
                None => Expr::new(
                    "SET suspended = :t, suspended_here = :here, \
                     sign_out_due = :so, checked_at = :checked, v = v + :one \
                     REMOVE gone_since",
                ),
            }
            .value(":t", true)
            .value(":here", new_here)
            .value(":so", new_sign_out)
            .value(":checked", read_at)
            .value(":one", 1_i64);

            tx.update(
                &self.table,
                link_k.clone(),
                link_upd,
                Some(Expr::at_revision(existing.revision()?)),
            );

            match self.table.commit(tx).await {
                Ok(()) => return Ok(Some(standing)),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("suspend directory member")),
            }
        }
        Err(lost_race("directory suspension"))
    }

    async fn signed_out(&self, link: &Link) -> Result<(), Error> {
        let comp_hash = component_hash(&link.component_id);
        let key = dir_link_key_by_hash(link.org_id, &comp_hash, link.user_id);
        let update = Expr::new("SET sign_out_due = :f, v = v + :one")
            .value(":f", false)
            .value(":one", 1_i64);
        let cond = Expr::new("attribute_exists(pk) AND sign_out_due = :t").value(":t", true);
        self.table.update(key, update, Some(cond)).await?;
        Ok(())
    }

    async fn restore_linked(&self, link: &Link, read_at: DateTime<Utc>) -> Result<bool, Error> {
        let read_at = stored_time(read_at);
        let comp_hash = component_hash(&link.component_id);
        let link_k = dir_link_key_by_hash(link.org_id, &comp_hash, link.user_id);

        for attempt in 0..MAX_RACES {
            if !org_is_live(&self.table, link.org_id).await?
                || !component_chain_live(&self.table, link.org_id, &link.component_id).await?
            {
                return Ok(false);
            }
            let [member, existing] = get_array(
                &self.table,
                [member_key(link.org_id, link.user_id), link_k.clone()],
            )
            .await?;
            let (Some(member), Some(existing)) = (member, existing) else {
                return Ok(false);
            };
            let known = link_from(&existing)?;
            if known.component_id != link.component_id
                || known.checked_at > read_at
                || !known.suspended
            {
                return Ok(false);
            }
            let kept = existing.flag("suspended_here").unwrap_or(false);
            let standing = member.opt_time("suspended_at")?.is_none();
            let restored = !standing && !kept;

            let mut tx = Tx::new();
            tx.check(&self.table, org_key(link.org_id), Expr::live());
            tx.check(
                &self.table,
                component_key_by_hash(link.org_id, &comp_hash),
                Expr::exists(),
            );
            let link_upd = Expr::new(
                "SET suspended = :f, sign_out_due = :f, checked_at = :checked, v = v + :one \
                 REMOVE gone_since",
            )
            .value(":f", false)
            .value(":checked", read_at)
            .value(":one", 1_i64);
            tx.update(
                &self.table,
                link_k.clone(),
                link_upd,
                Some(Expr::at_revision(existing.revision()?)),
            );
            if restored {
                tx.update(
                    &self.table,
                    member_key(link.org_id, link.user_id),
                    Expr::new("REMOVE suspended_at"),
                    Some(owners::unchanged(&member)?),
                );
            } else {
                tx.check(
                    &self.table,
                    member_key(link.org_id, link.user_id),
                    owners::unchanged(&member)?,
                );
            }

            match self.table.commit(tx).await {
                Ok(()) => return Ok(restored),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("restore directory member")),
            }
        }
        Err(lost_race("directory restore"))
    }

    async fn group_under(
        &self,
        org_id: Uuid,
        mapper_id: &str,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<(Group, bool), Error> {
        for attempt in 0..MAX_RACES {
            let Some(org) = live(self.table.get(org_key(org_id)).await?)? else {
                return Err(Error::not_found("Organization", org_id.to_string()));
            };
            if !component_chain_live(&self.table, org_id, mapper_id).await? {
                return Err(Error::not_found("Component", mapper_id));
            }
            let items = query_org(&self.table, org_id, "GROUP#").await?;
            let mut live_groups = Vec::new();
            for item in items {
                if let Some(item) = live(Some(item))? {
                    live_groups.push(group_from(&item)?);
                }
            }
            let mut matching: Vec<Group> = live_groups
                .iter()
                .filter(|g| g.name == name && g.parent_group_id == parent)
                .cloned()
                .collect();
            if !matching.is_empty() {
                matching.sort_by_key(|g| (g.created_at, g.group_id));
                return Ok((matching.remove(0), false));
            }
            if let Some(parent_id) = parent {
                if !live_groups.iter().any(|g| g.group_id == parent_id) {
                    return Err(Error::not_found("Group", parent_id.to_string()));
                }
            }

            let group_id = Uuid::now_v7();
            let created_at = now();
            let group = Group {
                group_id,
                org_id,
                name: name.to_string(),
                parent_group_id: parent,
                created_at,
            };
            let mut tx = Tx::new();
            // Serialize concurrent `group_under` calls in the same organization
            // via `dir_group_rev` on the organization item.
            let org_cond = match org.opt_int("dir_group_rev")? {
                Some(rev) => Expr::live()
                    .and("dir_group_rev = :dir_group_rev")
                    .value(":dir_group_rev", rev),
                None => Expr::live().and("attribute_not_exists(dir_group_rev)"),
            };
            tx.update(
                &self.table,
                org_key(org_id),
                Expr::new("ADD dir_group_rev :one").value(":one", 1_i64),
                Some(org_cond),
            );
            tx.check(
                &self.table,
                component_key(org_id, mapper_id),
                Expr::exists(),
            );
            let group_item = Item::new(group_key(org_id, group_id), "group")
                .with("org_id", org_id)
                .with("group_id", group_id)
                .with("name", name)
                .with_opt("parent_group_id", parent)
                .with("created_at", created_at);
            tx.put(&self.table, group_item, Some(Expr::absent()));
            let marker = Item::new(dir_group_key(org_id, mapper_id, group_id), "dir_group")
                .with("org_id", org_id)
                .with("mapper_id", mapper_id)
                .with("group_id", group_id);
            tx.put(&self.table, marker, Some(Expr::absent()));
            let parent_idx = parent.map(|parent_id| {
                tx.update(
                    &self.table,
                    group_key(org_id, parent_id),
                    Expr::new("SET v = v + :one").value(":one", 1_i64),
                    Some(Expr::live()),
                )
            });

            match self.table.commit(tx).await {
                Ok(()) => return Ok((group, true)),
                Err(e) if parent_idx.is_some_and(|idx| e.failed_at(idx)) => {
                    return Err(Error::not_found(
                        "Group",
                        parent.expect("parent set").to_string(),
                    ));
                }
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("create directory mapper group")),
            }
        }
        Err(lost_race("directory group"))
    }

    async fn groups_created(&self, org_id: Uuid, mapper_id: &str) -> Result<Vec<Uuid>, Error> {
        if !org_is_live(&self.table, org_id).await?
            || !component_chain_live(&self.table, org_id, mapper_id).await?
        {
            return Ok(Vec::new());
        }
        let prefix = format!("DIR_GROUP#{}#", component_hash(mapper_id));
        let markers = query_org(&self.table, org_id, &prefix).await?;
        if markers.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<Key> = markers
            .iter()
            .map(|m| Ok(group_key(org_id, m.uuid("group_id")?)))
            .collect::<Result<_, Error>>()?;
        let fetched = self.table.get_many(&keys).await?;
        let mut live_ids = Vec::new();
        for item in fetched {
            if let Some(item) = live(item)? {
                live_ids.push(item.uuid("group_id")?);
            }
        }
        live_ids.sort_unstable();
        Ok(live_ids)
    }

    async fn unlink_all(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        if !org_is_live(&self.table, org_id).await? {
            return Ok(0);
        }
        unlink_component_links(&self.table, org_id, &component_hash(component_id)).await
    }

    async fn directories(&self) -> Result<Vec<(Uuid, StoredComponent)>, Error> {
        let pointers = self.table.query(DIRECTORIES_PK, "").await?;
        if pointers.is_empty() {
            return Ok(Vec::new());
        }
        let mut pairs = Vec::with_capacity(pointers.len());
        let mut keys = Vec::with_capacity(pointers.len() * 2);
        for ptr in &pointers {
            let org_id = ptr.uuid("org_id")?;
            let comp_hash = ptr.str("comp_hash")?.to_string();
            keys.push(org_key(org_id));
            keys.push(component_key_by_hash(org_id, &comp_hash));
            pairs.push(org_id);
        }
        let fetched = self.table.get_many(&keys).await?;
        let mut out = Vec::new();
        for (i, org_id) in pairs.into_iter().enumerate() {
            let Some(org) = live(fetched[i * 2].clone())? else {
                continue;
            };
            if org.opt_time("suspended_at")?.is_some() {
                continue;
            }
            if let Some(comp_item) = &fetched[i * 2 + 1] {
                out.push((org_id, component_from(comp_item)?));
            }
        }
        out.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.component.id.cmp(&b.1.component.id))
        });
        Ok(out)
    }

    async fn sync_state(
        &self,
        org_id: Uuid,
        component_id: &str,
    ) -> Result<Option<SyncState>, Error> {
        let comp_hash = component_hash(component_id);
        let [org, comp, sync] = get_array(
            &self.table,
            [
                org_key(org_id),
                component_key_by_hash(org_id, &comp_hash),
                sync_key_by_hash(org_id, &comp_hash),
            ],
        )
        .await?;
        let (Some(_), Some(_), Some(doc)) = (live(org)?, comp, sync) else {
            return Ok(None);
        };
        let held = doc
            .opt_int("held_removals")?
            .and_then(|v| u32::try_from(v).ok());
        Ok(Some(SyncState {
            now: now(),
            created_at: doc.time("created_at")?,
            full: doc.opt_time("full_at")?,
            changed: doc.opt_time("changed_at")?,
            refresh: doc.opt_time("refresh_at")?,
            check: doc.opt_time("check_at")?,
            full_failed: doc.opt_time("full_failed_at")?,
            changed_failed: doc.opt_time("changed_failed_at")?,
            refresh_failed: doc.opt_time("refresh_failed_at")?,
            check_failed: doc.opt_time("check_failed_at")?,
            held,
            confirmed_at: doc.opt_time("confirmed_at")?,
        }))
    }

    async fn claim_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let comp_hash = component_hash(component_id);
        let sk = sync_key_by_hash(org_id, &comp_hash);
        let (holder_attr, until_attr) = lease_attrs(work);

        for attempt in 0..MAX_RACES {
            let [org, comp, doc] = get_array(
                &self.table,
                [
                    org_key(org_id),
                    component_key_by_hash(org_id, &comp_hash),
                    sk.clone(),
                ],
            )
            .await?;
            let (Some(_), Some(_), Some(doc)) = (live(org)?, comp, doc) else {
                return Ok(false);
            };
            let current = now();
            if let Some(until) = doc.opt_time(until_attr)? {
                if until > current {
                    return Ok(false);
                }
            }
            let next_until = stored_time(current + lease);
            let update = Expr::new(format!(
                "SET {holder_attr} = :holder, {until_attr} = :until, v = v + :one"
            ))
            .value(":holder", holder)
            .value(":until", next_until)
            .value(":one", 1_i64);

            let mut tx = Tx::new();
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.check(
                &self.table,
                component_key_by_hash(org_id, &comp_hash),
                Expr::exists(),
            );
            let upd = tx.update(
                &self.table,
                sk.clone(),
                update,
                Some(Expr::at_revision(doc.revision()?)),
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(upd) => backoff(attempt).await,
                Err(TxError::Condition(_)) => return Ok(false),
                Err(e) => return Err(e.unexpected("claim directory sync")),
            }
        }
        Err(lost_race("directory sync claim"))
    }

    async fn renew_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let comp_hash = component_hash(component_id);
        let sk = sync_key_by_hash(org_id, &comp_hash);
        let (holder_attr, until_attr) = lease_attrs(work);

        for attempt in 0..MAX_RACES {
            let [org, comp, doc] = get_array(
                &self.table,
                [
                    org_key(org_id),
                    component_key_by_hash(org_id, &comp_hash),
                    sk.clone(),
                ],
            )
            .await?;
            let (Some(_), Some(_), Some(doc)) = (live(org)?, comp, doc) else {
                return Ok(false);
            };
            let current = now();
            let held_by = doc.opt_uuid(holder_attr)?;
            let until = doc.opt_time(until_attr)?;
            if held_by != Some(holder) || until.is_none_or(|u| u <= current) {
                return Ok(false);
            }
            let next_until = stored_time(current + lease);
            let update = Expr::new(format!("SET {until_attr} = :until, v = v + :one"))
                .value(":until", next_until)
                .value(":one", 1_i64);

            let mut tx = Tx::new();
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.check(
                &self.table,
                component_key_by_hash(org_id, &comp_hash),
                Expr::exists(),
            );
            let upd = tx.update(
                &self.table,
                sk.clone(),
                update,
                Some(Expr::at_revision(doc.revision()?)),
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(upd) => backoff(attempt).await,
                Err(TxError::Condition(_)) => return Ok(false),
                Err(e) => return Err(e.unexpected("renew directory sync")),
            }
        }
        Err(lost_race("directory sync renew"))
    }

    async fn release_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        outcome: SyncOutcome,
    ) -> Result<(), Error> {
        let comp_hash = component_hash(component_id);
        let sk = sync_key_by_hash(org_id, &comp_hash);
        let (holder_attr, until_attr) = lease_attrs(work);

        for attempt in 0..MAX_RACES {
            let [org, comp, doc] = get_array(
                &self.table,
                [
                    org_key(org_id),
                    component_key_by_hash(org_id, &comp_hash),
                    sk.clone(),
                ],
            )
            .await?;
            let (Some(_), Some(_), Some(doc)) = (live(org)?, comp, doc) else {
                return Ok(());
            };
            if doc.opt_uuid(holder_attr)? != Some(holder) {
                return Ok(());
            }

            let mut set_parts = vec!["v = v + :one".to_string()];
            let mut remove_parts = vec![holder_attr.to_string(), until_attr.to_string()];
            let mut expr = Expr::new("").value(":one", 1_i64);

            match outcome {
                SyncOutcome::Nothing => {}
                SyncOutcome::Done {
                    kind,
                    started,
                    confirmed,
                } => {
                    let (at_attr, failed_attr) = match kind {
                        SyncKind::Full => ("full_at", "full_failed_at"),
                        SyncKind::Changed => ("changed_at", "changed_failed_at"),
                        SyncKind::Refresh => ("refresh_at", "refresh_failed_at"),
                        SyncKind::Check => ("check_at", "check_failed_at"),
                    };
                    set_parts.push(format!("{at_attr} = :started"));
                    expr = expr.value(":started", stored_time(started));
                    remove_parts.push(failed_attr.to_string());
                    if kind == SyncKind::Check {
                        remove_parts.push("held_removals".to_string());
                        if confirmed {
                            set_parts.push("confirmed_at = :confirmed_at".to_string());
                            expr = expr.value(":confirmed_at", now());
                        }
                    }
                }
                SyncOutcome::Failed { kind, held } => {
                    let failed_attr = match kind {
                        SyncKind::Full => "full_failed_at",
                        SyncKind::Changed => "changed_failed_at",
                        SyncKind::Refresh => "refresh_failed_at",
                        SyncKind::Check => "check_failed_at",
                    };
                    set_parts.push(format!("{failed_attr} = :failed_at"));
                    expr = expr.value(":failed_at", now());
                    if kind == SyncKind::Check {
                        match held {
                            Some(count) => {
                                set_parts.push("held_removals = :held".to_string());
                                expr = expr.value(":held", i64::from(count));
                            }
                            None => remove_parts.push("held_removals".to_string()),
                        }
                    }
                }
            }

            let text = format!(
                "SET {} REMOVE {}",
                set_parts.join(", "),
                remove_parts.join(", ")
            );
            expr.text = text;

            let mut tx = Tx::new();
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.check(
                &self.table,
                component_key_by_hash(org_id, &comp_hash),
                Expr::exists(),
            );
            let upd = tx.update(
                &self.table,
                sk.clone(),
                expr,
                Some(Expr::at_revision(doc.revision()?)),
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(upd) => backoff(attempt).await,
                Err(TxError::Condition(_)) => return Ok(()),
                Err(e) => return Err(e.unexpected("release directory sync")),
            }
        }
        Err(lost_race("directory sync release"))
    }
}
