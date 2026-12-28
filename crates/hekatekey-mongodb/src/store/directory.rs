//! LDAP directories, their mappers, the members imported from them, and the
//! leases of the instances that synchronize them
//! ([`hekatekey_identity::ldap::store::DirectoryStore`]).
//!
//! Layout:
//! - [`DIRECTORY_COMPONENTS`]: `_id = "{org_id}:{hashed(component_id)}"`.
//! - [`DIRECTORY_SYNC`]: `_id = "{org_id}:{hashed(component_id)}"` (1:1 with each
//!   `STORAGE_PROVIDER` component).
//! - [`DIRECTORY_USERS`]: `_id = uuid(user_id)` (enforcing one directory link
//!   per account globally), with [`Unique`] kind `"directory_entry"` enforcing
//!   uniqueness of `(org_id, component_id, external_id)`.
//! - [`DIRECTORY_GROUPS`]: `_id = uuid(group_id)` (1:1 with `groups`).

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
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
use mongodb::bson::{doc, Bson, Document};
use uuid::Uuid;

use super::org::{
    authorization_changed, email_value, lock_login, member_id, normalized, user_name_value,
};
use super::owners;
use super::required_actions;
use super::scim::doc_email_lower;
use super::signing_key::{sealed_document, sealed_from};
use super::{
    of_one_moment, DIRECTORY_COMPONENTS, DIRECTORY_GROUPS, DIRECTORY_SYNC, DIRECTORY_USERS, GROUPS,
    MEMBERSHIPS, ORGANIZATIONS, SCIM_USERS, SESSION_ACTIVITY, USERS,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{backoff, Attempts, Tx, TxError};
use crate::unique::{hashed, Unique};
use crate::value::{as_uuid, json, now, stored, uuid, uuids, Fields};
use crate::work::{Job, Pending};

/// Batch size for unlinking directory users inside one transaction (at most
/// 2 writes per user: delete `DIRECTORY_USERS` + release `UNIQUE`, plus
/// `work.require` / `authorization_changed`, staying well below Firestore
/// Enterprise's 500-write transaction limit and `$in <= 30` filter limit).
const UNLINK_BATCH: i64 = 25;

/// Maximum `$in` array size for Firestore Enterprise compatibility.
const IN_BATCH: usize = 30;

/// Maximum components created in a single transaction (each provider writes
/// `DIRECTORY_COMPONENTS` + `DIRECTORY_SYNC`, plus `authorization_changed`,
/// staying below Firestore Enterprise's 500-write transaction limit).
const MAX_CREATE_COMPONENTS: usize = 240;

/// Maximum components updated in a single transaction (1 write each plus
/// `authorization_changed`, staying below Firestore Enterprise's 500-write limit).
const MAX_UPDATE_COMPONENTS: usize = 490;

#[derive(Clone, Debug)]
pub struct MongoDirectoryStore {
    db: Db,
}

impl MongoDirectoryStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn component_key(org_id: Uuid, component_id: &str) -> String {
    format!("{org_id}:{}", hashed(&[component_id]))
}

fn directory_entry_value<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "directory_entry",
        value: parts,
    }
}

fn seen_field(seen: Seen) -> &'static str {
    match seen {
        Seen::Checked => "checked_at",
        Seen::Refreshed => "refreshed_at",
    }
}

fn lease_fields(work: Work) -> (&'static str, &'static str) {
    match work {
        Work::Check => ("check_holder", "check_until"),
        Work::Read => ("read_holder", "read_until"),
    }
}

fn component_document(org_id: Uuid, stored: &StoredComponent) -> Result<Document, Error> {
    let component = &stored.component;
    let secret = stored
        .secret
        .as_ref()
        .map(sealed_document)
        .map(Bson::Document)
        .unwrap_or(Bson::Null);
    Ok(doc! {
        "_id": component_key(org_id, &component.id),
        "org_id": uuid(org_id),
        "component_id": &component.id,
        "parent_id": &component.parent_id,
        "name": &component.name,
        "provider_id": &component.provider_id,
        "provider_type": &component.provider_type,
        "sub_type": &component.sub_type,
        "config": json(&component.config)?,
        "secret": secret,
        "revision": uuid(stored.revision),
        "created_at": micros(now()),
    })
}

fn component_from(document: &Document) -> Result<StoredComponent, Error> {
    let secret = match document.get("secret") {
        Some(Bson::Document(sealed)) => Some(sealed_from(sealed)?),
        Some(Bson::Null) | None => None,
        Some(_) => {
            return Err(Error::Database(
                "unexpected secret field on component".into(),
            ))
        }
    };
    let config = document.opt_json("config")?.unwrap_or_default();
    Ok(StoredComponent {
        component: Component {
            id: document.text("component_id")?,
            name: document.text("name")?,
            provider_id: document.text("provider_id")?,
            provider_type: document.text("provider_type")?,
            parent_id: document.opt_text("parent_id")?,
            sub_type: document.opt_text("sub_type")?,
            config,
        },
        secret,
        revision: document.uuid("revision")?,
    })
}

fn sync_initial_document(org_id: Uuid, component_id: &str) -> Document {
    doc! {
        "_id": component_key(org_id, component_id),
        "org_id": uuid(org_id),
        "component_id": component_id,
        "created_at": micros(now()),
        "full_at": Bson::Null,
        "full_failed_at": Bson::Null,
        "changed_at": Bson::Null,
        "changed_failed_at": Bson::Null,
        "refresh_at": Bson::Null,
        "refresh_failed_at": Bson::Null,
        "check_at": Bson::Null,
        "check_failed_at": Bson::Null,
        "held_removals": Bson::Null,
        "confirmed_at": Bson::Null,
        "check_holder": Bson::Null,
        "check_until": Bson::Null,
        "read_holder": Bson::Null,
        "read_until": Bson::Null,
    }
}

fn uuid_list(document: &Document, field: &str) -> Result<Vec<Uuid>, Error> {
    document
        .opt(field, |value| {
            value
                .as_array()?
                .iter()
                .map(as_uuid)
                .collect::<Option<Vec<_>>>()
        })?
        .ok_or_else(|| Error::Database(format!("missing uuid array {field}")))
}

fn link_document(link: &Link) -> Document {
    doc! {
        "_id": uuid(link.user_id),
        "org_id": uuid(link.org_id),
        "component_id": &link.component_id,
        "external_id": &link.external_id,
        "user_id": uuid(link.user_id),
        "dn": &link.dn,
        "suspended": link.suspended,
        "suspended_here": false,
        "sign_out_due": link.sign_out_due,
        "gone_since": link.gone_since.map(micros),
        "groups": uuids(link.groups.iter().copied()),
        "roles": uuids(link.roles.iter().copied()),
        "checked_at": micros(stored(link.checked_at)),
        "refreshed_at": micros(stored(link.refreshed_at)),
    }
}

fn link_from(document: &Document) -> Result<Link, Error> {
    Ok(Link {
        org_id: document.uuid("org_id")?,
        component_id: document.text("component_id")?,
        external_id: document.text("external_id")?,
        user_id: document.uuid("user_id")?,
        dn: document.text("dn")?,
        suspended: document.flag("suspended")?,
        gone_since: document.opt_at("gone_since")?,
        groups: uuid_list(document, "groups")?,
        roles: uuid_list(document, "roles")?,
        checked_at: document.at("checked_at")?,
        refreshed_at: document.at("refreshed_at")?,
        sign_out_due: document.flag("sign_out_due")?,
    })
}

fn group_from(document: &Document) -> Result<Group, Error> {
    Ok(Group {
        group_id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        name: document.text("name")?,
        parent_group_id: document.opt_uuid("parent_group_id")?,
        created_at: document.at("created_at")?,
    })
}

/// Verify inside `tx` that `component_id` and every ancestor along its
/// `parent_id` chain exist in [`DIRECTORY_COMPONENTS`] for `org_id` and have no
/// pending [`Job::DirectoryComponent`] deletion job.
async fn component_chain_live_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    component_id: &str,
) -> Result<bool, TxError> {
    let mut seen = HashSet::new();
    let mut current = component_id.to_string();
    loop {
        if !seen.insert(current.clone()) {
            return Ok(false);
        }
        if Job::DirectoryComponent(org_id, current.clone())
            .is_pending(tx)
            .await?
        {
            return Ok(false);
        }
        let key = component_key(org_id, &current);
        let Some(doc) = tx.find(DIRECTORY_COMPONENTS, doc! { "_id": &key }).await? else {
            return Ok(false);
        };
        match doc.opt_text("parent_id")? {
            Some(parent) => current = parent,
            None => return Ok(true),
        }
    }
}

/// Insert `stored` into [`DIRECTORY_COMPONENTS`]. Returns `false` if the id is
/// already taken, has a pending deletion job, or its ancestor chain does not
/// exist live in `org_id`.
async fn insert_component_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    stored: &StoredComponent,
) -> Result<bool, TxError> {
    if Job::DirectoryComponent(org_id, stored.component.id.clone())
        .is_pending(tx)
        .await?
    {
        return Ok(false);
    }
    let key = component_key(org_id, &stored.component.id);
    if tx
        .find(DIRECTORY_COMPONENTS, doc! { "_id": &key })
        .await?
        .is_some()
    {
        return Ok(false);
    }
    if let Some(parent_id) = &stored.component.parent_id {
        if !component_chain_live_in_tx(tx, org_id, parent_id).await? {
            return Ok(false);
        }
    }
    let document = component_document(org_id, stored)?;
    tx.insert_missing(DIRECTORY_COMPONENTS, document).await?;
    if stored.component.provider_type == STORAGE_PROVIDER {
        tx.insert_missing(
            DIRECTORY_SYNC,
            sync_initial_document(org_id, &stored.component.id),
        )
        .await?;
    }
    Ok(true)
}

/// Create an imported directory and its mappers inside `tx`. Returns `false`
/// without writing when the directory component already exists in `org_id`.
pub(super) async fn import_directory_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    directory: &PlannedDirectory,
) -> Result<bool, TxError> {
    let root_key = component_key(org_id, &directory.component.id);
    if tx
        .find(DIRECTORY_COMPONENTS, doc! { "_id": &root_key })
        .await?
        .is_some()
    {
        return Ok(false);
    }
    for component in std::iter::once(&directory.component).chain(&directory.mappers) {
        let stored = StoredComponent {
            component: component.clone(),
            secret: None,
            revision: Uuid::new_v4(),
        };
        if !insert_component_in_tx(tx, org_id, &stored).await? {
            return Err(Error::Database(format!(
                "a component with the id {} exists",
                component.id
            ))
            .into());
        }
    }
    Ok(true)
}

/// Insert a directory user link inside `tx` if neither `user_id` nor
/// `(org_id, component_id, external_id)` is already linked.
pub(super) async fn insert_link_in_tx(tx: &mut Tx, link: &Link) -> Result<bool, TxError> {
    if tx
        .find(DIRECTORY_USERS, doc! { "_id": uuid(link.user_id) })
        .await?
        .is_some()
    {
        return Ok(false);
    }
    let org_str = link.org_id.to_string();
    let owner = link.user_id.to_string();
    if !directory_entry_value(&[&org_str, &link.component_id, &link.external_id])
        .try_claim(tx, &owner)
        .await?
    {
        return Ok(false);
    }
    tx.insert_missing(DIRECTORY_USERS, link_document(link))
        .await?;
    Ok(true)
}

/// Record whether an administrator suspended or unsuspended a directory member.
pub(crate) async fn suspended_here(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    suspended: bool,
) -> Result<(), TxError> {
    let Some(doc) = tx
        .find(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
        .await?
    else {
        return Ok(());
    };
    if doc.uuid("org_id")? != org_id {
        return Ok(());
    }
    tx.update(
        DIRECTORY_USERS,
        uuid(user_id),
        doc! { "$set": { "suspended_here": suspended } },
    )
    .await?;
    Ok(())
}

/// Delete a single member's directory link (if present) and release its unique
/// entry claim inside `tx`.
pub(crate) async fn delete_member_link(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), TxError> {
    let Some(doc) = tx
        .find(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
        .await?
    else {
        return Ok(());
    };
    if doc.uuid("org_id")? != org_id {
        return Ok(());
    }
    let org_str = org_id.to_string();
    let component_id = doc.text("component_id")?;
    let external_id = doc.text("external_id")?;
    directory_entry_value(&[&org_str, &component_id, &external_id])
        .release(tx, &user_id.to_string())
        .await?;
    tx.delete(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
        .await?;
    Ok(())
}

/// Delete directory user links matching `filter` in bounded batches, reading
/// each batch inside the transaction so concurrent deletions can never cause a
/// premature exit. Releases each link's `UNIQUE` claim and optionally requires
/// `work` or advances `authz_rev` on `authz_org`.
async fn unlink_matching_in_batches(
    db: &Db,
    filter: &Document,
    work: Option<&Pending>,
    authz_org: Option<Uuid>,
) -> Result<u64, Error> {
    let mut total = 0_u64;
    loop {
        let removed: Option<u64> = transaction!(db, |tx| {
            if let Some(work) = work {
                work.require(tx).await?;
            }
            let batch = tx
                .list_limited(DIRECTORY_USERS, filter.clone(), UNLINK_BATCH)
                .await?;
            if batch.is_empty() {
                return Ok(None);
            }
            if let Some(org_id) = authz_org {
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
            let mut removed = 0_u64;
            for doc in &batch {
                let user_id = doc.uuid("user_id")?;
                let org_str = doc.uuid("org_id")?.to_string();
                let component_id = doc.text("component_id")?;
                let external_id = doc.text("external_id")?;
                directory_entry_value(&[&org_str, &component_id, &external_id])
                    .release(tx, &user_id.to_string())
                    .await?;
                tx.delete(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
                    .await?;
                removed += 1;
            }
            Ok(Some(removed))
        })?;
        match removed {
            Some(n) => total += n,
            None => return Ok(total),
        }
    }
}

/// Delete direct child mappers (atomically leaving a durable child
/// [`Job::DirectoryComponent`] for each), then delete linked directory users
/// and mapper-created group markers belonging to `root_component_id`, for `work`.
pub(crate) async fn delete_component_data(
    db: &Db,
    org_id: Uuid,
    root_component_id: &str,
    work: &Pending,
) -> Result<(), Error> {
    // Delete direct child components in bounded transactions (<= 30 children,
    // <= 91 writes per transaction), leaving a durable Job::DirectoryComponent
    // for each child inside the same transaction so crashes or second passes
    // never orphan grandchildren, groups, links, or unique claims.
    loop {
        let child_jobs: Vec<Pending> = transaction!(db, |tx| {
            work.require(tx).await?;
            let children = tx
                .list_limited(
                    DIRECTORY_COMPONENTS,
                    doc! { "org_id": uuid(org_id), "parent_id": root_component_id },
                    IN_BATCH as i64,
                )
                .await?;
            if children.is_empty() {
                return Ok(Vec::new());
            }
            let child_ids: Vec<String> = children
                .iter()
                .map(|doc| doc.text("component_id"))
                .collect::<Result<_, _>>()?;
            let keys: Vec<String> = child_ids
                .iter()
                .map(|cid| component_key(org_id, cid))
                .collect();
            tx.delete(DIRECTORY_COMPONENTS, doc! { "_id": { "$in": &keys } })
                .await?;
            tx.delete(DIRECTORY_SYNC, doc! { "_id": { "$in": &keys } })
                .await?;
            let mut jobs = Vec::with_capacity(child_ids.len());
            for cid in child_ids {
                jobs.push(
                    Job::DirectoryComponent(org_id, cid)
                        .leave_or_replace(tx)
                        .await?,
                );
            }
            Ok(jobs)
        })?;
        if child_jobs.is_empty() {
            break;
        }
        for job in child_jobs {
            // Boxed: this function is itself called from `Pending::run`.
            Box::pin(job.start(db)).await;
        }
    }

    let filter = doc! { "org_id": uuid(org_id), "component_id": root_component_id };
    unlink_matching_in_batches(db, &filter, Some(work), None).await?;
    work.delete_all(db, DIRECTORY_GROUPS, &filter).await?;
    Ok(())
}

/// Delete all directory data belonging to a deleted organization, for `work`.
pub(crate) async fn delete_org_directories(
    db: &Db,
    org_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    let of_org = doc! { "org_id": uuid(org_id) };
    unlink_matching_in_batches(db, &of_org, Some(work), None).await?;
    for collection in [DIRECTORY_GROUPS, DIRECTORY_SYNC, DIRECTORY_COMPONENTS] {
        work.delete_all(db, collection, &of_org).await?;
    }
    Ok(())
}

/// Delete a deleted account's directory link (if any), for `work`.
pub(crate) async fn delete_account_directory_link(
    db: &Db,
    user_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    unlink_matching_in_batches(db, &doc! { "_id": uuid(user_id) }, Some(work), None).await?;
    Ok(())
}

/// Verify that `doc` in `DIRECTORY_USERS` still belongs to a live organization,
/// account, membership, and live directory component chain via linearizable reads.
async fn verify_live_link(db: &Db, doc: Document) -> Result<Option<Document>, Error> {
    let org_id = doc.uuid("org_id")?;
    let user_id = doc.uuid("user_id")?;
    let component_id = doc.text("component_id")?;
    let mem_id = member_id(org_id, user_id);
    let comp_id = component_key(org_id, &component_id);
    let id_only = || doc! { "_id": 1 };
    let (org, user, member, component) = tokio::try_join!(
        db.authorizing_read_projected(ORGANIZATIONS, uuid(org_id), id_only()),
        db.authorizing_read_projected(USERS, uuid(user_id), id_only()),
        db.authorizing_read_projected(MEMBERSHIPS, mem_id.as_str(), id_only()),
        db.authorizing_read_projected(
            DIRECTORY_COMPONENTS,
            comp_id.as_str(),
            doc! { "_id": 1, "parent_id": 1 },
        ),
    )?;
    if org.is_none() || user.is_none() || member.is_none() {
        return Ok(None);
    }
    let mut seen = HashSet::new();
    seen.insert(component_id);
    let mut parent = match component {
        Some(c) => c.opt_text("parent_id")?,
        None => return Ok(None),
    };
    while let Some(pid) = parent {
        if !seen.insert(pid.clone()) {
            return Ok(None);
        }
        let pkey = component_key(org_id, &pid);
        let Some(pdoc) = db
            .authorizing_read_projected(
                DIRECTORY_COMPONENTS,
                pkey.as_str(),
                doc! { "_id": 1, "parent_id": 1 },
            )
            .await?
        else {
            return Ok(None);
        };
        parent = pdoc.opt_text("parent_id")?;
    }
    Ok(Some(doc))
}

/// Filter `candidates` inside `tx` to those whose `USERS` and `MEMBERSHIPS`
/// documents still exist (using `$in` batches <= 30).
async fn filter_live_links_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    candidates: Vec<Document>,
) -> Result<Vec<Link>, TxError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::with_capacity(candidates.len());
    for doc in &candidates {
        parsed.push(link_from(doc)?);
    }
    let mut live_users: HashSet<Uuid> = HashSet::new();
    let mut live_members: HashSet<String> = HashSet::new();
    for chunk in parsed.chunks(IN_BATCH) {
        let user_ids: Vec<Bson> = chunk.iter().map(|l| uuid(l.user_id)).collect();
        let mem_ids: Vec<String> = chunk.iter().map(|l| member_id(org_id, l.user_id)).collect();
        for u in tx.list(USERS, doc! { "_id": { "$in": user_ids } }).await? {
            live_users.insert(u.uuid("_id")?);
        }
        for m in tx
            .list(MEMBERSHIPS, doc! { "_id": { "$in": mem_ids } })
            .await?
        {
            live_members.insert(m.text("_id")?);
        }
    }
    Ok(parsed
        .into_iter()
        .filter(|l| {
            live_users.contains(&l.user_id) && live_members.contains(&member_id(org_id, l.user_id))
        })
        .collect())
}

/// Lock a member and their directory link inside `tx`, advancing `authz_rev` and
/// confirming parent liveness (`ORGANIZATIONS`, `USERS`, `MEMBERSHIPS`,
/// `DIRECTORY_COMPONENTS` ancestor chain). Returns `None` if any is gone or if
/// the link was checked more recently than `read_at`. Callers abort the
/// transaction on `None` or no-op so `authz_rev` is never bumped unnecessarily.
async fn load_link_for_status(
    tx: &mut Tx,
    link: &Link,
    read_at: DateTime<Utc>,
) -> Result<Option<(bool, Link, bool)>, TxError> {
    match authorization_changed(tx, link.org_id).await {
        Ok(()) => {}
        Err(TxError::Answer(e)) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e),
    }
    if tx
        .find(USERS, doc! { "_id": uuid(link.user_id) })
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let id = member_id(link.org_id, link.user_id);
    let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
        return Ok(None);
    };
    let Some(known_doc) = tx
        .find(DIRECTORY_USERS, doc! { "_id": uuid(link.user_id) })
        .await?
    else {
        return Ok(None);
    };
    if known_doc.uuid("org_id")? != link.org_id {
        return Ok(None);
    }
    let known = link_from(&known_doc)?;
    if !component_chain_live_in_tx(tx, link.org_id, &known.component_id).await? {
        return Ok(None);
    }
    if known.checked_at > stored(read_at) {
        return Ok(None);
    }
    let standing = member.opt_at("suspended_at")?.is_none();
    let suspended_here = known_doc.flag("suspended_here")?;
    Ok(Some((standing, known, suspended_here)))
}

async fn update_membership_suspension(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    suspended: bool,
) -> Result<(), TxError> {
    let id = member_id(org_id, user_id);
    let update = if suspended {
        let member = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?;
        let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
        let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
        let since_before = member
            .as_ref()
            .map(|d| d.opt_at("sign_ins_since"))
            .transpose()?
            .flatten()
            .max(
                activity
                    .as_ref()
                    .map(|d| d.opt_at("sign_ins_since"))
                    .transpose()?
                    .flatten(),
            )
            .max(
                org.as_ref()
                    .map(|d| d.opt_at("sign_ins_since"))
                    .transpose()?
                    .flatten(),
            );
        let at = first_after(now(), since_before);
        doc! {
            "$set": {
                "suspended_at": micros(at),
                "sign_ins_since": micros(at),
            },
            "$inc": { "rev": 1_i64 },
        }
    } else {
        doc! {
            "$set": { "suspended_at": Bson::Null },
            "$inc": { "rev": 1_i64 },
        }
    };
    tx.update(MEMBERSHIPS, &id, update).await?;
    Ok(())
}

/// Remove any components whose parent chain is no longer present in `items`
/// (hiding mappers whose root directory was just deleted before `Job` finishes).
fn retain_connected_components(mut items: Vec<StoredComponent>) -> Vec<StoredComponent> {
    loop {
        let live: HashSet<String> = items.iter().map(|c| c.component.id.clone()).collect();
        let before = items.len();
        items.retain(|c| {
            c.component
                .parent_id
                .as_ref()
                .is_none_or(|p| live.contains(p))
        });
        if items.len() == before {
            return items;
        }
    }
}

#[async_trait]
impl DirectoryStore for MongoDirectoryStore {
    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn components(&self, org_id: Uuid) -> Result<Vec<StoredComponent>, Error> {
        let docs = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(DIRECTORY_COMPONENTS, doc! { "org_id": uuid(org_id) })
                .await
        })?;
        let Some(docs) = docs else {
            return Ok(Vec::new());
        };
        let parsed: Vec<StoredComponent> =
            docs.iter().map(component_from).collect::<Result<_, _>>()?;
        let mut connected = retain_connected_components(parsed);
        connected.sort_by(|a, b| {
            a.component
                .name
                .cmp(&b.component.name)
                .then_with(|| a.component.id.cmp(&b.component.id))
        });
        Ok(connected)
    }

    #[tracing::instrument(skip(self, components), fields(%org_id, count = components.len()))]
    async fn create_components(
        &self,
        org_id: Uuid,
        components: &[StoredComponent],
    ) -> Result<bool, Error> {
        if components.len() > MAX_CREATE_COMPONENTS {
            return Err(Error::bad_request(format!(
                "at most {MAX_CREATE_COMPONENTS} directory components may be created at once"
            )));
        }
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<(), ()>, TxError> = async {
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                for stored in components {
                    if !insert_component_in_tx(tx, org_id, stored).await? {
                        return Ok(Err(()));
                    }
                }
                Ok(Ok(()))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.is_ok());
            }
        }
    }

    #[tracing::instrument(skip(self, changes), fields(%org_id, count = changes.len()))]
    async fn update_components(
        &self,
        org_id: Uuid,
        changes: &[(Uuid, StoredComponent)],
    ) -> Result<bool, Error> {
        if changes.len() > MAX_UPDATE_COMPONENTS {
            return Err(Error::bad_request(format!(
                "at most {MAX_UPDATE_COMPONENTS} directory components may be updated at once"
            )));
        }
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<(), ()>, TxError> = async {
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                for (expected, stored) in changes {
                    if !component_chain_live_in_tx(tx, org_id, &stored.component.id).await? {
                        return Ok(Err(()));
                    }
                    let key = component_key(org_id, &stored.component.id);
                    let Some(existing) =
                        tx.find(DIRECTORY_COMPONENTS, doc! { "_id": &key }).await?
                    else {
                        return Ok(Err(()));
                    };
                    if existing.uuid("revision")? != *expected {
                        return Ok(Err(()));
                    }
                    let secret = stored
                        .secret
                        .as_ref()
                        .map(sealed_document)
                        .map(Bson::Document)
                        .unwrap_or(Bson::Null);
                    tx.update(
                        DIRECTORY_COMPONENTS,
                        &key,
                        doc! {
                            "$set": {
                                "name": &stored.component.name,
                                "sub_type": &stored.component.sub_type,
                                "config": json(&stored.component.config)?,
                                "secret": secret,
                                "revision": uuid(stored.revision),
                            }
                        },
                    )
                    .await?;
                }
                Ok(Ok(()))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.is_ok());
            }
        }
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id))]
    async fn delete_component(&self, org_id: Uuid, component_id: &str) -> Result<bool, Error> {
        let mut attempts = Attempts::new(&self.db).await?;
        let work: Option<Pending> = loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<Pending, ()>, TxError> = async {
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                    return Ok(Err(()));
                }
                let key = component_key(org_id, component_id);
                tx.delete(DIRECTORY_COMPONENTS, doc! { "_id": &key })
                    .await?;
                tx.delete(DIRECTORY_SYNC, doc! { "_id": &key }).await?;
                let job = Job::DirectoryComponent(org_id, component_id.to_string())
                    .leave(tx)
                    .await?;
                Ok(Ok(job))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                break done.ok();
            }
        };

        let Some(work) = work else {
            return Ok(false);
        };
        work.start(&self.db).await;
        Ok(true)
    }

    #[tracing::instrument(skip(self, link, user), fields(org_id = %link.org_id, component_id = %link.component_id))]
    async fn import_user(&self, link: &Link, user: &UserWrite) -> Result<Uuid, ImportError> {
        if user.role == Some(Role::SuperAdmin) {
            return Err(ImportError::Storage(Error::bad_request(
                "SuperAdmin cannot be persisted as an organization member",
            )));
        }
        let requested_email =
            check_email(user.account_email.address()).map_err(ImportError::Storage)?;
        let at = now();
        let document_json = json(&user.document).map_err(ImportError::Storage)?;
        let doc_email = doc_email_lower(&user.document);
        let external_ids_json =
            json(&HashMap::<String, String>::new()).map_err(ImportError::Storage)?;

        enum ImportAbort {
            Error(ImportError),
            RetryEmail,
        }

        // Order login locks deterministically to avoid cross-org lock inversions.
        let mut login_locks: Vec<String> = vec![user.user_name_key.clone()];
        if let Some(addr) = requested_email {
            let norm = normalized(addr);
            if norm != normalized(&user.user_name_key) {
                login_locks.push(addr.to_string());
            }
        }
        login_locks.sort_by_key(|v| normalized(v));

        let mut retry_count = 0_u32;
        loop {
            let mut attempts = Attempts::new(&self.db)
                .await
                .map_err(ImportError::Storage)?;
            let outcome = loop {
                let tx: &mut Tx = attempts.begin().await.map_err(ImportError::Storage)?;
                let org_id = link.org_id;
                let org_str = org_id.to_string();
                let user_id = link.user_id;
                let owner = user_id.to_string();

                let result: Result<Result<Uuid, ImportAbort>, TxError> = async {
                    authorization_changed(tx, org_id).await?;
                    for name in &login_locks {
                        lock_login(tx, name).await?;
                    }
                    if !component_chain_live_in_tx(tx, org_id, &link.component_id).await? {
                        return Err(Error::not_found("Component", &link.component_id).into());
                    }
                    if tx
                        .find(DIRECTORY_USERS, doc! { "_id": uuid(user_id) })
                        .await?
                        .is_some()
                        || directory_entry_value(&[&org_str, &link.component_id, &link.external_id])
                            .owner_in(tx)
                            .await?
                            .is_some()
                    {
                        return Ok(Err(ImportAbort::Error(ImportError::AlreadyLinked)));
                    }
                    if user_name_value(&[&org_str, &user.user_name_key])
                        .owner_in(tx)
                        .await?
                        .is_some()
                        || email_value(&[&normalized(&user.user_name_key)])
                            .owner_in(tx)
                            .await?
                            .is_some()
                    {
                        return Ok(Err(ImportAbort::Error(ImportError::NameTaken)));
                    }
                    if Job::Account(user_id).is_pending(tx).await? {
                        return Err(Error::Database("the account id is taken".into()).into());
                    }

                    // Keep account email only if neither an existing account nor a
                    // member userName in this organization already uses it.
                    let mut account_email = requested_email;
                    if let Some(addr) = account_email {
                        let norm = normalized(addr);
                        let email_used = email_value(&[&norm]).owner_in(tx).await?.is_some();
                        let name_used = match user_name_key(addr) {
                            Some(key) => {
                                user_name_value(&[&org_str, &key])
                                    .owner_in(tx)
                                    .await?
                                    .is_some()
                                    && key != user.user_name_key
                            }
                            None => false,
                        };
                        if email_used || name_used {
                            account_email = None;
                        }
                    }
                    if let Some(addr) = account_email {
                        let norm = normalized(addr);
                        if !email_value(&[&norm]).try_claim(tx, &owner).await? {
                            return Ok(Err(ImportAbort::RetryEmail));
                        }
                    }
                    if !user_name_value(&[&org_str, &user.user_name_key])
                        .try_claim(tx, &owner)
                        .await?
                    {
                        return Ok(Err(ImportAbort::Error(ImportError::NameTaken)));
                    }
                    if !directory_entry_value(&[&org_str, &link.component_id, &link.external_id])
                        .try_claim(tx, &owner)
                        .await?
                    {
                        return Ok(Err(ImportAbort::Error(ImportError::AlreadyLinked)));
                    }

                    let user_doc = doc! {
                        "_id": uuid(user_id),
                        "email": account_email,
                        "email_verified": false,
                        "display_name": user.account_display_name.as_deref(),
                        "created_at": micros(at),
                    };
                    tx.insert_new(USERS, user_doc, || {
                        Error::Database("the user id is taken".into())
                    })
                    .await?;

                    let role = user.role.unwrap_or(Role::Member);
                    let suspended_at = (user.active == Some(false)).then_some(micros(at));
                    let id = member_id(org_id, user_id);
                    let member_doc = doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(user_id),
                        "role": role.as_str(),
                        "status": MemberStatus::Active.as_str(),
                        "instance_id": uuid(Uuid::new_v4()),
                        "invited_at": micros(at),
                        "joined_at": micros(at),
                        "suspended_at": suspended_at,
                    };
                    tx.insert_missing(MEMBERSHIPS, member_doc).await?;
                    required_actions::demand_defaults(tx, org_id, user_id).await?;
                    if !user.required_actions.is_empty() {
                        required_actions::demand(tx, org_id, user_id, &user.required_actions)
                            .await?;
                    }

                    let scim_doc = doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(user_id),
                        "user_name": &user.user_name,
                        "user_name_key": &user.user_name_key,
                        "document": &document_json,
                        "doc_email_lower": doc_email.as_deref(),
                        "owns_account": true,
                        "revision": 1_i64,
                        "created_at": micros(at),
                        "updated_at": micros(at),
                        "external_ids": &external_ids_json,
                    };
                    tx.insert_missing(SCIM_USERS, scim_doc).await?;
                    tx.insert_missing(DIRECTORY_USERS, link_document(link))
                        .await?;
                    Ok(Ok(user_id))
                }
                .await;

                if let Some(value) = attempts
                    .end_with(result)
                    .await
                    .map_err(ImportError::Storage)?
                {
                    break value;
                }
            };
            match outcome {
                Ok(uid) => return Ok(uid),
                Err(ImportAbort::Error(err)) => return Err(err),
                Err(ImportAbort::RetryEmail) if retry_count < 8 => {
                    retry_count += 1;
                    backoff(retry_count).await;
                }
                Err(ImportAbort::RetryEmail) => {
                    return Err(ImportError::Storage(Error::Database(
                        "email claim conflicted repeatedly during directory import".into(),
                    )));
                }
            }
        }
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn link_of(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<Link>, Error> {
        let Some(found) = self
            .db
            .authorizing_read::<Document>(DIRECTORY_USERS, uuid(user_id))
            .await?
        else {
            return Ok(None);
        };
        if found.uuid("org_id")? != org_id {
            return Ok(None);
        }
        let Some(found) = verify_live_link(&self.db, found).await? else {
            return Ok(None);
        };
        Ok(Some(link_from(&found)?))
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn organization_of(&self, user_id: Uuid) -> Result<Option<Uuid>, Error> {
        let Some(found) = self
            .db
            .authorizing_read::<Document>(DIRECTORY_USERS, uuid(user_id))
            .await?
        else {
            return Ok(None);
        };
        let Some(found) = verify_live_link(&self.db, found).await? else {
            return Ok(None);
        };
        Ok(Some(found.uuid("org_id")?))
    }

    #[tracing::instrument(skip(self, external_ids), fields(%org_id, %component_id, count = external_ids.len()))]
    async fn links(
        &self,
        org_id: Uuid,
        component_id: &str,
        external_ids: &[String],
    ) -> Result<Vec<Link>, Error> {
        if external_ids.is_empty() {
            return Ok(Vec::new());
        }
        let found = of_one_moment!(&self.db, org_id, |tx| {
            if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                return Ok(Vec::new());
            }
            let mut candidates = Vec::new();
            for batch in external_ids.chunks(IN_BATCH) {
                let docs = tx
                    .list(
                        DIRECTORY_USERS,
                        doc! {
                            "org_id": uuid(org_id),
                            "component_id": component_id,
                            "external_id": { "$in": batch },
                        },
                    )
                    .await?;
                candidates.extend(docs);
            }
            filter_live_links_in_tx(tx, org_id, candidates).await
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self, after), fields(%org_id, %component_id, ?seen, limit))]
    async fn unseen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        before: DateTime<Utc>,
        after: Option<&Link>,
        limit: u32,
    ) -> Result<Vec<Link>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let field = seen_field(seen);
        let before_us = micros(stored(before));
        let initial_cursor = after.map(|a| {
            let at = match seen {
                Seen::Checked => a.checked_at,
                Seen::Refreshed => a.refreshed_at,
            };
            (micros(stored(at)), a.external_id.clone())
        });
        let found = of_one_moment!(&self.db, org_id, |tx| {
            if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                return Ok(Vec::new());
            }
            let mut results: Vec<Link> = Vec::new();
            let mut cursor = initial_cursor.clone();

            while results.len() < limit as usize {
                let remaining = (limit as usize - results.len()) as i64;
                let mut raw = Vec::new();
                if let Some((after_us, ref after_ext)) = cursor {
                    if after_us >= before_us {
                        break;
                    }
                    let same_ts = tx
                        .list_sorted_limited(
                            DIRECTORY_USERS,
                            doc! {
                                "org_id": uuid(org_id),
                                "component_id": component_id,
                                field: after_us,
                                "external_id": { "$gt": after_ext },
                            },
                            doc! { "external_id": 1 },
                            remaining,
                        )
                        .await?;
                    raw.extend(same_ts);
                    let still = remaining - raw.len() as i64;
                    if still > 0 {
                        let later = tx
                            .list_sorted_limited(
                                DIRECTORY_USERS,
                                doc! {
                                    "org_id": uuid(org_id),
                                    "component_id": component_id,
                                    field: { "$gt": after_us, "$lt": before_us },
                                },
                                doc! { field: 1, "external_id": 1 },
                                still,
                            )
                            .await?;
                        raw.extend(later);
                    }
                } else {
                    raw = tx
                        .list_sorted_limited(
                            DIRECTORY_USERS,
                            doc! {
                                "org_id": uuid(org_id),
                                "component_id": component_id,
                                field: { "$lt": before_us },
                            },
                            doc! { field: 1, "external_id": 1 },
                            remaining,
                        )
                        .await?;
                }
                if raw.is_empty() {
                    break;
                }
                let fetched = raw.len();
                let last_doc = raw.last().expect("raw is non-empty");
                let last_at = last_doc.at(field)?;
                let last_ext = last_doc.text("external_id")?;
                cursor = Some((micros(last_at), last_ext));

                let live = filter_live_links_in_tx(tx, org_id, raw).await?;
                results.extend(live);
                if (fetched as i64) < remaining {
                    break;
                }
            }
            Ok(results)
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id))]
    async fn count_links(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        let counted = of_one_moment!(&self.db, org_id, |tx| {
            if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                return Ok(0);
            }
            tx.count(
                DIRECTORY_USERS,
                doc! {
                    "org_id": uuid(org_id),
                    "component_id": component_id,
                },
            )
            .await
        })?;
        Ok(counted.unwrap_or(0))
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id))]
    async fn count_gone(
        &self,
        org_id: Uuid,
        component_id: &str,
        since: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let since_us = micros(stored(since));
        let counted = of_one_moment!(&self.db, org_id, |tx| {
            if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                return Ok(0);
            }
            tx.count(
                DIRECTORY_USERS,
                doc! {
                    "org_id": uuid(org_id),
                    "component_id": component_id,
                    "gone_since": { "$gte": since_us },
                },
            )
            .await
        })?;
        Ok(counted.unwrap_or(0))
    }

    #[tracing::instrument(skip(self, link), fields(org_id = %link.org_id, component_id = %link.component_id))]
    async fn update_link(&self, link: &Link) -> Result<Option<Link>, Error> {
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<Link, ()>, TxError> = async {
                match authorization_changed(tx, link.org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                if !component_chain_live_in_tx(tx, link.org_id, &link.component_id).await? {
                    return Ok(Err(()));
                }
                let Some(existing) = tx
                    .find(
                        DIRECTORY_USERS,
                        doc! {
                            "org_id": uuid(link.org_id),
                            "component_id": &link.component_id,
                            "external_id": &link.external_id,
                        },
                    )
                    .await?
                else {
                    return Ok(Err(()));
                };
                let user_id = existing.uuid("_id")?;
                let mem_id = member_id(link.org_id, user_id);
                if tx
                    .find(USERS, doc! { "_id": uuid(user_id) })
                    .await?
                    .is_none()
                    || tx
                        .find(MEMBERSHIPS, doc! { "_id": &mem_id })
                        .await?
                        .is_none()
                {
                    return Ok(Err(()));
                }
                let checked = existing.at("checked_at")?.max(stored(link.checked_at));
                let refreshed = existing.at("refreshed_at")?.max(stored(link.refreshed_at));
                tx.update(
                    DIRECTORY_USERS,
                    uuid(user_id),
                    doc! {
                        "$set": {
                            "dn": &link.dn,
                            "groups": uuids(link.groups.iter().copied()),
                            "roles": uuids(link.roles.iter().copied()),
                            "checked_at": micros(checked),
                            "refreshed_at": micros(refreshed),
                        }
                    },
                )
                .await?;
                let mut updated = link_from(&existing)?;
                updated.dn = link.dn.clone();
                updated.groups = link.groups.clone();
                updated.roles = link.roles.clone();
                updated.checked_at = checked;
                updated.refreshed_at = refreshed;
                Ok(Ok(updated))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.ok());
            }
        }
    }

    #[tracing::instrument(skip(self, external_ids), fields(%org_id, %component_id, ?seen, count = external_ids.len()))]
    async fn mark_seen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        external_ids: &[String],
        at: DateTime<Utc>,
    ) -> Result<(), Error> {
        if external_ids.is_empty() {
            return Ok(());
        }
        let field = seen_field(seen);
        let at_us = micros(stored(at));
        for batch in external_ids.chunks(IN_BATCH) {
            let mut attempts = Attempts::new(&self.db).await?;
            let alive = loop {
                let tx: &mut Tx = attempts.begin().await?;
                let outcome: Result<Result<(), bool>, TxError> = async {
                    match authorization_changed(tx, org_id).await {
                        Ok(()) => {}
                        Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(false)),
                        Err(e) => return Err(e),
                    }
                    if !component_chain_live_in_tx(tx, org_id, component_id).await? {
                        return Ok(Err(false));
                    }
                    let matched = tx
                        .update_all(
                            DIRECTORY_USERS,
                            doc! {
                                "org_id": uuid(org_id),
                                "component_id": component_id,
                                "external_id": { "$in": batch },
                            },
                            doc! { "$max": { field: at_us } },
                        )
                        .await?;
                    if matched == 0 {
                        // Nothing matched; abort so authz_rev is not bumped unnecessarily.
                        return Ok(Err(true));
                    }
                    Ok(Ok(()))
                }
                .await;
                if let Some(done) = attempts.end_with(outcome).await? {
                    break match done {
                        Ok(()) => true,
                        Err(still_alive) => still_alive,
                    };
                }
            };
            if !alive {
                return Ok(());
            }
        }
        Ok(())
    }

    #[tracing::instrument(skip(self, link), fields(org_id = %link.org_id, user_id = %link.user_id, gone))]
    async fn suspend_linked(
        &self,
        link: &Link,
        gone: bool,
        read_at: DateTime<Utc>,
    ) -> Result<Option<bool>, Error> {
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<bool, ()>, TxError> = async {
                let Some((standing, known, prev_here)) =
                    load_link_for_status(tx, link, read_at).await?
                else {
                    return Ok(Err(()));
                };
                if standing {
                    match owners::check_change(tx, link.org_id, link.user_id, |current| {
                        Some(MemberStanding {
                            suspended: true,
                            ..current
                        })
                    })
                    .await
                    {
                        Ok(()) => {}
                        Err(TxError::Answer(e)) if e.status_code() == 400 => {
                            tracing::warn!(
                                org_id = %link.org_id,
                                user_id = %link.user_id,
                                "directory sync did not suspend the organization's last active owner"
                            );
                            return Ok(Err(()));
                        }
                        Err(e) => return Err(e),
                    }
                }
                let new_here = prev_here || (!standing && !known.suspended);
                let new_gone = if gone {
                    Some(known.gone_since.unwrap_or_else(now))
                } else {
                    None
                };
                let new_sign_out = known.sign_out_due || standing;
                tx.update(
                    DIRECTORY_USERS,
                    uuid(link.user_id),
                    doc! {
                        "$set": {
                            "suspended": true,
                            "suspended_here": new_here,
                            "gone_since": new_gone.map(micros),
                            "sign_out_due": new_sign_out,
                            "checked_at": micros(stored(read_at)),
                        }
                    },
                )
                .await?;
                if standing {
                    update_membership_suspension(tx, link.org_id, link.user_id, true).await?;
                }
                Ok(Ok(standing))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.ok());
            }
        }
    }

    #[tracing::instrument(skip(self, link), fields(org_id = %link.org_id, user_id = %link.user_id))]
    async fn signed_out(&self, link: &Link) -> Result<(), Error> {
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<(), ()>, TxError> = async {
                match authorization_changed(tx, link.org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                let Some(doc) = tx
                    .find(
                        DIRECTORY_USERS,
                        doc! { "_id": uuid(link.user_id), "org_id": uuid(link.org_id) },
                    )
                    .await?
                else {
                    return Ok(Err(()));
                };
                if !doc.flag("sign_out_due")? {
                    return Ok(Err(()));
                }
                let component_id = doc.text("component_id")?;
                if !component_chain_live_in_tx(tx, link.org_id, &component_id).await? {
                    return Ok(Err(()));
                }
                tx.update(
                    DIRECTORY_USERS,
                    uuid(link.user_id),
                    doc! { "$set": { "sign_out_due": false } },
                )
                .await?;
                Ok(Ok(()))
            }
            .await;
            if attempts.end_with(outcome).await?.is_some() {
                return Ok(());
            }
        }
    }

    #[tracing::instrument(skip(self, link), fields(org_id = %link.org_id, user_id = %link.user_id))]
    async fn restore_linked(&self, link: &Link, read_at: DateTime<Utc>) -> Result<bool, Error> {
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<bool, ()>, TxError> = async {
                let Some((standing, known, kept)) = load_link_for_status(tx, link, read_at).await?
                else {
                    return Ok(Err(()));
                };
                if !known.suspended {
                    return Ok(Err(()));
                }
                tx.update(
                    DIRECTORY_USERS,
                    uuid(link.user_id),
                    doc! {
                        "$set": {
                            "suspended": false,
                            "gone_since": Bson::Null,
                            "sign_out_due": false,
                            "checked_at": micros(stored(read_at)),
                        }
                    },
                )
                .await?;
                let restored = !standing && !kept;
                if restored {
                    update_membership_suspension(tx, link.org_id, link.user_id, false).await?;
                }
                Ok(Ok(restored))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.unwrap_or(false));
            }
        }
    }

    #[tracing::instrument(skip(self, name), fields(%org_id, %mapper_id, ?parent))]
    async fn group_under(
        &self,
        org_id: Uuid,
        mapper_id: &str,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<(Group, bool), Error> {
        let new_group_id = Uuid::now_v7();
        transaction!(&self.db, |tx| {
            // Serializes concurrent callers for the same organization.
            authorization_changed(tx, org_id).await?;
            if !component_chain_live_in_tx(tx, org_id, mapper_id).await? {
                return Err(Error::not_found("Component", mapper_id).into());
            }
            let existing = tx
                .list(
                    GROUPS,
                    doc! {
                        "org_id": uuid(org_id),
                        "name": name,
                        "parent_group_id": parent.map(uuid),
                    },
                )
                .await?;
            if !existing.is_empty() {
                let mut groups: Vec<Group> =
                    existing.iter().map(group_from).collect::<Result<_, _>>()?;
                groups.sort_by_key(|g| (g.created_at, g.group_id));
                return Ok((groups.remove(0), false));
            }
            if let Some(parent_id) = parent {
                if tx
                    .find(
                        GROUPS,
                        doc! { "_id": uuid(parent_id), "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_none()
                {
                    return Err(Error::not_found("Group", parent_id.to_string()).into());
                }
            }
            let created_at = now();
            let group = Group {
                group_id: new_group_id,
                org_id,
                name: name.to_string(),
                parent_group_id: parent,
                created_at,
            };
            tx.insert_missing(
                GROUPS,
                doc! {
                    "_id": uuid(new_group_id),
                    "org_id": uuid(org_id),
                    "name": name,
                    "parent_group_id": parent.map(uuid),
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(created_at),
                },
            )
            .await?;
            tx.insert_missing(
                DIRECTORY_GROUPS,
                doc! {
                    "_id": uuid(new_group_id),
                    "org_id": uuid(org_id),
                    "component_id": mapper_id,
                    "group_id": uuid(new_group_id),
                },
            )
            .await?;
            Ok((group, true))
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %mapper_id))]
    async fn groups_created(&self, org_id: Uuid, mapper_id: &str) -> Result<Vec<Uuid>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            if !component_chain_live_in_tx(tx, org_id, mapper_id).await? {
                return Ok(Vec::new());
            }
            let docs = tx
                .list(
                    DIRECTORY_GROUPS,
                    doc! {
                        "org_id": uuid(org_id),
                        "component_id": mapper_id,
                    },
                )
                .await?;
            let ids: Vec<Uuid> = docs
                .iter()
                .map(|d| d.uuid("group_id"))
                .collect::<Result<_, _>>()?;
            let mut live_ids = Vec::with_capacity(ids.len());
            for chunk in ids.chunks(IN_BATCH) {
                let batch = uuids(chunk.iter().copied());
                let groups = tx
                    .list(
                        GROUPS,
                        doc! { "_id": { "$in": batch }, "org_id": uuid(org_id) },
                    )
                    .await?;
                for g in groups {
                    live_ids.push(g.uuid("_id")?);
                }
            }
            live_ids.sort_unstable();
            Ok(live_ids)
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id))]
    async fn unlink_all(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error> {
        unlink_matching_in_batches(
            &self.db,
            &doc! { "org_id": uuid(org_id), "component_id": component_id },
            None,
            Some(org_id),
        )
        .await
    }

    #[tracing::instrument(skip(self))]
    async fn directories(&self) -> Result<Vec<(Uuid, StoredComponent)>, Error> {
        let docs: Vec<Document> = self
            .db
            .collection::<Document>(DIRECTORY_COMPONENTS)
            .find(doc! { "provider_type": STORAGE_PROVIDER })
            .sort(doc! { "org_id": 1, "component_id": 1 })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut live_orgs: HashMap<Uuid, bool> = HashMap::new();
        let mut out = Vec::with_capacity(docs.len());
        for doc in &docs {
            let org_id = doc.uuid("org_id")?;
            let active = if let Some(&cached) = live_orgs.get(&org_id) {
                cached
            } else {
                let org = self
                    .db
                    .authorizing_read::<Document>(ORGANIZATIONS, uuid(org_id))
                    .await?;
                let ok = match org {
                    Some(org) => org.opt_at("suspended_at")?.is_none(),
                    None => false,
                };
                live_orgs.insert(org_id, ok);
                ok
            };
            if active {
                out.push((org_id, component_from(doc)?));
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id))]
    async fn sync_state(
        &self,
        org_id: Uuid,
        component_id: &str,
    ) -> Result<Option<SyncState>, Error> {
        let key = component_key(org_id, component_id);
        let id_only = || doc! { "_id": 1 };
        let (doc, org, comp) = tokio::try_join!(
            self.db
                .authorizing_read::<Document>(DIRECTORY_SYNC, key.as_str()),
            self.db
                .authorizing_read_projected(ORGANIZATIONS, uuid(org_id), id_only()),
            self.db
                .authorizing_read_projected(DIRECTORY_COMPONENTS, key.as_str(), id_only()),
        )?;
        let (Some(doc), Some(_), Some(_)) = (doc, org, comp) else {
            return Ok(None);
        };
        let held = doc
            .opt("held_removals", |v| {
                v.as_i64().or_else(|| v.as_i32().map(i64::from))
            })?
            .and_then(|v| u32::try_from(v).ok());
        Ok(Some(SyncState {
            now: now(),
            created_at: doc.at("created_at")?,
            full: doc.opt_at("full_at")?,
            changed: doc.opt_at("changed_at")?,
            refresh: doc.opt_at("refresh_at")?,
            check: doc.opt_at("check_at")?,
            full_failed: doc.opt_at("full_failed_at")?,
            changed_failed: doc.opt_at("changed_failed_at")?,
            refresh_failed: doc.opt_at("refresh_failed_at")?,
            check_failed: doc.opt_at("check_failed_at")?,
            held,
            confirmed_at: doc.opt_at("confirmed_at")?,
        }))
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id, ?work, %holder))]
    async fn claim_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let key = component_key(org_id, component_id);
        let (holder_field, until_field) = lease_fields(work);
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || !component_chain_live_in_tx(tx, org_id, component_id).await?
            {
                return Ok(false);
            }
            let Some(doc) = tx.find(DIRECTORY_SYNC, doc! { "_id": &key }).await? else {
                return Ok(false);
            };
            let current = now();
            if let Some(until) = doc.opt_at(until_field)? {
                if until > current {
                    return Ok(false);
                }
            }
            let next_until = stored(current + lease);
            tx.update(
                DIRECTORY_SYNC,
                &key,
                doc! {
                    "$set": {
                        holder_field: uuid(holder),
                        until_field: micros(next_until),
                    }
                },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id, ?work, %holder))]
    async fn renew_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error> {
        let key = component_key(org_id, component_id);
        let (holder_field, until_field) = lease_fields(work);
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || !component_chain_live_in_tx(tx, org_id, component_id).await?
            {
                return Ok(false);
            }
            let Some(doc) = tx.find(DIRECTORY_SYNC, doc! { "_id": &key }).await? else {
                return Ok(false);
            };
            let current = now();
            let held_by = doc.opt_uuid(holder_field)?;
            let until = doc.opt_at(until_field)?;
            if held_by != Some(holder) || until.is_none_or(|u| u <= current) {
                return Ok(false);
            }
            let next_until = stored(current + lease);
            tx.update(
                DIRECTORY_SYNC,
                &key,
                doc! { "$set": { until_field: micros(next_until) } },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %component_id, ?work, %holder, ?outcome))]
    async fn release_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        outcome: SyncOutcome,
    ) -> Result<(), Error> {
        let key = component_key(org_id, component_id);
        let (holder_field, until_field) = lease_fields(work);
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || !component_chain_live_in_tx(tx, org_id, component_id).await?
            {
                return Ok(());
            }
            let Some(doc) = tx.find(DIRECTORY_SYNC, doc! { "_id": &key }).await? else {
                return Ok(());
            };
            if doc.opt_uuid(holder_field)? != Some(holder) {
                return Ok(());
            }
            let mut set = doc! {
                holder_field: Bson::Null,
                until_field: Bson::Null,
            };
            let (kind, started) = match outcome {
                SyncOutcome::Nothing => (None, None),
                SyncOutcome::Done { kind, started, .. } => (Some(kind), Some(started)),
                SyncOutcome::Failed { kind, .. } => (Some(kind), None),
            };
            if let Some(kind) = kind {
                let (at_field, failed_field) = match kind {
                    SyncKind::Full => ("full_at", "full_failed_at"),
                    SyncKind::Changed => ("changed_at", "changed_failed_at"),
                    SyncKind::Refresh => ("refresh_at", "refresh_failed_at"),
                    SyncKind::Check => ("check_at", "check_failed_at"),
                };
                if let Some(started) = started {
                    set.insert(at_field, micros(stored(started)));
                    set.insert(failed_field, Bson::Null);
                } else {
                    set.insert(failed_field, micros(now()));
                }
                if kind == SyncKind::Check {
                    match outcome {
                        SyncOutcome::Failed { held, .. } => {
                            set.insert(
                                "held_removals",
                                held.map(|h| Bson::Int64(i64::from(h)))
                                    .unwrap_or(Bson::Null),
                            );
                        }
                        SyncOutcome::Done { confirmed, .. } => {
                            set.insert("held_removals", Bson::Null);
                            if confirmed {
                                set.insert("confirmed_at", micros(now()));
                            }
                        }
                        SyncOutcome::Nothing => {}
                    }
                }
            }
            tx.update(DIRECTORY_SYNC, &key, doc! { "$set": set })
                .await?;
            Ok(())
        })
    }
}
