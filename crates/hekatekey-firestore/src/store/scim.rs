//! SCIM provisioning storage: the organization's view of its members (User
//! resources) and groups (Group resources), and SCIM bearer tokens.
//!
//! Layout (see `docs/firestore-design.md`):
//! - `scim_users`: `_id = "{org_id}:{user_id}"`, embeds `external_ids` (as a
//!   JSON object keyed by provisioning domain so dots in domain names are
//!   safe) and stores `doc_email_lower` for rank-2 sign-in lookup.
//! - Group SCIM metadata (`scim_revision`, `scim_updated_at`, `external_ids`)
//!   is embedded directly on `groups`.
//! - `scim_tokens`: `_id = token_hash`, indexed by `(org_id, token_id)` and
//!   `(token_id)`.
//! - Member user names are reserved in `unique` (`kind: "user_name"`,
//!   value `[org_id, user_name_key]`, owner `user_id`), and every write that
//!   claims a user name or email locks `login:<hash>` so names and emails
//!   never race across organizations.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::Duration;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::admin::{acts_on, first_after};
use hekatekey_identity::org_store::check_email;
use hekatekey_identity::role::{normalize_role, MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{
    AccountEmail, CreatedUser, DeletedUser, GroupMember, GroupWrite, ProvisionedUser,
    ScimGroupRecord, ScimStore, ScimStoreError, ScimTokenStore, ScimUserRecord, UserUpdate,
    UserWrite, PASSWORD_NOT_PROVISIONED,
};
use hekatekey_identity::scim::token::{NewScimToken, ScimToken};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::credential::{create_password, replace_password};
use super::org::{
    authorization_changed, email_value, find_user_by_email, lock_login, member_id, membership_from,
    no_org, normalized, user_name_value,
};
use super::password_reset::end_links_to_other_addresses;
use super::required_actions;
use super::{
    in_live_org, of_one_moment, BROKER_LINKS, FEDERATED_IDENTITIES, GROUPS, GROUP_MEMBERS,
    KEYCLOAK_ROLE_MAPPINGS, MEMBERSHIPS, MEMBER_REQUIRED_ACTIONS, ORGANIZATIONS, PLATFORM_ADMINS,
    SAML_LINKS, SCIM_TOKENS, SCIM_USERS, SESSION_ACTIVITY, USERS, USER_ATTRIBUTES, USER_NOT_BEFORE,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{backoff, Attempts, Tx, TxError};
use crate::value::{json, now, stored, uuid, uuids, Fields};
use crate::work::{Job, Pending};

/// Run a transaction whose domain error is [`ScimStoreError`]. Returning
/// `Ok(Err(e))` aborts the transaction cleanly without retrying.
macro_rules! scim_transaction {
    ($db:expr, |$tx:ident| $body:block) => {
        async {
            let mut attempts = Attempts::new($db).await.map_err(ScimStoreError::Storage)?;
            loop {
                let $tx: &mut Tx = attempts.begin().await.map_err(ScimStoreError::Storage)?;
                let outcome: Result<Result<_, ScimStoreError>, TxError> = async { $body }.await;
                if let Some(value) = attempts
                    .end_with(outcome)
                    .await
                    .map_err(ScimStoreError::Storage)?
                {
                    break value;
                }
            }
        }
        .await
    };
}

#[derive(Clone, Debug)]
pub struct FirestoreScimStore {
    db: Db,
}

impl FirestoreScimStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

pub(crate) fn doc_email_lower(document: &Map<String, Value>) -> Option<String> {
    document
        .get("emails")?
        .as_array()?
        .first()?
        .get("value")?
        .as_str()
        .map(normalized)
}

fn read_external_ids(document: &Document) -> Result<BTreeMap<String, String>, Error> {
    Ok(document.opt_json("external_ids")?.unwrap_or_default())
}

fn set_external_id(
    mut map: BTreeMap<String, String>,
    domain: &str,
    external_id: Option<&str>,
) -> BTreeMap<String, String> {
    match external_id {
        Some(value) => {
            map.insert(domain.to_string(), value.to_string());
        }
        None => {
            map.remove(domain);
        }
    }
    map
}

fn dedup(members: &[Uuid]) -> Vec<Uuid> {
    let mut out = Vec::with_capacity(members.len());
    for member in members {
        if !out.contains(member) {
            out.push(*member);
        }
    }
    out
}

/// Owner protection, checked against the role the membership has now.
fn guard_owner(current: Option<Role>, write: &UserWrite) -> Result<(), ScimStoreError> {
    let is_owner = current == Some(Role::Owner);
    match write.role {
        Some(Role::Owner) if !is_owner => {
            return Err(ScimStoreError::Forbidden(
                "SCIM cannot grant the owner role".into(),
            ));
        }
        Some(Role::SuperAdmin) => {
            return Err(ScimStoreError::InvalidValue(
                "not an organization role".into(),
            ));
        }
        Some(role) if is_owner && role != Role::Owner => {
            return Err(ScimStoreError::OwnerProtected);
        }
        _ => {}
    }
    if is_owner && write.active == Some(false) {
        return Err(ScimStoreError::OwnerProtected);
    }
    Ok(())
}

/// Protect an owner's login name and SCIM `emails` against callers without
/// authority over owners.
fn guard_owner_identity(
    role: Role,
    name_key: Option<&str>,
    existing_doc: Option<&Map<String, Value>>,
    account_email: Option<&str>,
    write: &UserWrite,
) -> Result<(), ScimStoreError> {
    if role != Role::Owner || acts_on(write.acting_as, role) {
        return Ok(());
    }
    if name_key != Some(write.user_name_key.as_str()) {
        return Err(ScimStoreError::OwnerProtected);
    }
    let emails_changed = match existing_doc {
        Some(doc) => doc.get("emails") != write.document.get("emails"),
        None => {
            let next_emails: Option<Vec<String>> = match write.document.get("emails") {
                None => Some(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|e| {
                        e.get("value")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                    })
                    .collect(),
                Some(_) => None,
            };
            let expected: Vec<String> = account_email
                .map(|s| vec![s.trim().to_ascii_lowercase()])
                .unwrap_or_default();
            next_emails.as_deref() != Some(expected.as_slice())
        }
    };
    if emails_changed {
        return Err(ScimStoreError::OwnerProtected);
    }
    Ok(())
}

/// Whether `key` is the user name of another member of `org_id`, or the
/// normalized email of any other account of the deployment.
async fn name_or_email_taken(
    tx: &mut Tx,
    org_id: Uuid,
    key: &str,
    except: Option<Uuid>,
) -> Result<bool, TxError> {
    let org = org_id.to_string();
    let except = except.map(|id| id.to_string());
    if user_name_value(&[&org, key])
        .owner_in(tx)
        .await?
        .is_some_and(|owner| except.as_deref() != Some(owner.as_str()))
    {
        return Ok(true);
    }
    if email_value(&[key])
        .owner_in(tx)
        .await?
        .is_some_and(|owner| except.as_deref() != Some(owner.as_str()))
    {
        return Ok(true);
    }
    Ok(false)
}

/// Whether `email` collides with another member's user name or another
/// account's email.
async fn email_taken(
    tx: &mut Tx,
    org_id: Uuid,
    email: Option<&str>,
    account: Option<Uuid>,
) -> Result<bool, TxError> {
    let Some(key) = email.and_then(user_name_key) else {
        return Ok(false);
    };
    name_or_email_taken(tx, org_id, &key, account).await
}

/// Whether the account belongs to another live organization or is a platform
/// administrator.
async fn relied_on_elsewhere(tx: &mut Tx, org_id: Uuid, user_id: Uuid) -> Result<bool, TxError> {
    let other_memberships = tx
        .list(
            MEMBERSHIPS,
            doc! { "user_id": uuid(user_id), "org_id": { "$ne": uuid(org_id) } },
        )
        .await?;
    if !other_memberships.is_empty() {
        let org_ids: Result<Vec<_>, _> = other_memberships
            .iter()
            .map(|member| member.uuid("org_id"))
            .collect();
        let live_orgs = tx.list_by_id(ORGANIZATIONS, &org_ids?).await?;
        if !live_orgs.is_empty() {
            return Ok(true);
        }
    }
    Ok(tx
        .find(PLATFORM_ADMINS, doc! { "_id": uuid(user_id) })
        .await?
        .is_some())
}

async fn apply_membership_changes(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    member_doc: &Document,
    current: Role,
    write: &UserWrite,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<Result<UserUpdate, ScimStoreError>, TxError> {
    let mut outcome = UserUpdate::default();
    let mut changes = Document::new();
    if let Some(role) = write.role.filter(|role| *role != current) {
        changes.insert("role", role.as_str());
        outcome.role_changed = true;
    }
    let id = member_id(org_id, user_id);
    let currently_suspended = member_doc.opt_at("suspended_at")?.is_some();
    match write.active {
        Some(false) if !currently_suspended => {
            changes.insert("suspended_at", micros(at));
            let org_since = tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .map(|d| d.opt_at("sign_ins_since"))
                .transpose()?
                .flatten();
            let activity_since = tx
                .find(SESSION_ACTIVITY, doc! { "_id": &id })
                .await?
                .map(|d| d.opt_at("sign_ins_since"))
                .transpose()?
                .flatten();
            let since = first_after(
                at,
                member_doc
                    .opt_at("sign_ins_since")?
                    .max(activity_since)
                    .max(org_since),
            );
            changes.insert("sign_ins_since", micros(since));
            outcome.deactivated = true;
        }
        Some(true) if currently_suspended => {
            if current == Role::Owner && !acts_on(write.acting_as, current) {
                return Ok(Err(ScimStoreError::OwnerProtected));
            }
            changes.insert("suspended_at", Bson::Null);
            outcome.reactivated = true;
        }
        _ => {}
    }
    if changes.is_empty() {
        tx.touch(MEMBERSHIPS, id).await?;
    } else {
        let update = doc! { "$set": changes, "$inc": { "rev": 1_i64 } };
        tx.update(MEMBERSHIPS, id, update).await?;
    }
    if outcome.deactivated || outcome.reactivated {
        super::directory::suspended_here(tx, org_id, user_id, outcome.deactivated).await?;
    }
    Ok(Ok(outcome))
}

async fn group_name_taken(
    tx: &mut Tx,
    org_id: Uuid,
    name: &str,
    except: Option<Uuid>,
) -> Result<bool, TxError> {
    let wanted = name.to_lowercase();
    let groups = tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?;
    for group in &groups {
        let id = group.uuid("_id")?;
        if except == Some(id) {
            continue;
        }
        if group.text("name")?.to_lowercase() == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn check_members(
    tx: &mut Tx,
    org_id: Uuid,
    members: &[Uuid],
) -> Result<Result<(), ScimStoreError>, TxError> {
    if members.is_empty() {
        return Ok(Ok(()));
    }
    let mut present = HashSet::with_capacity(members.len());
    let mut live_ids = HashSet::with_capacity(members.len());
    for chunk in members.chunks(IN_CHUNK) {
        let member_ids: Vec<String> = chunk.iter().map(|uid| member_id(org_id, *uid)).collect();
        let found = tx
            .list(MEMBERSHIPS, doc! { "_id": { "$in": member_ids } })
            .await?;
        for member in &found {
            present.insert(member.uuid("user_id")?);
        }
        let live_users = tx
            .list(
                USERS,
                doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
            )
            .await?;
        for user in &live_users {
            live_ids.insert(user.uuid("_id")?);
        }
    }
    if let Some(missing) = members
        .iter()
        .find(|id| !present.contains(id) || !live_ids.contains(id))
    {
        return Ok(Err(ScimStoreError::InvalidValue(format!(
            "member {missing} is not a User of this organization"
        ))));
    }
    Ok(Ok(()))
}

/// Firestore-Enterprise-safe `$in` batch size (<= 30).
const IN_CHUNK: usize = 30;

async fn check_group_member_authority(
    tx: &mut Tx,
    org_id: Uuid,
    changed: &[Uuid],
    acting_as: Role,
) -> Result<Result<(), ScimStoreError>, TxError> {
    if changed.is_empty() || acts_on(acting_as, Role::Owner) {
        return Ok(Ok(()));
    }
    for chunk in changed.chunks(IN_CHUNK) {
        let member_ids: Vec<String> = chunk.iter().map(|uid| member_id(org_id, *uid)).collect();
        let found = tx
            .list(MEMBERSHIPS, doc! { "_id": { "$in": member_ids } })
            .await?;
        for member in &found {
            let membership = membership_from(member)?;
            if !acts_on(acting_as, membership.role) {
                return Ok(Err(ScimStoreError::OwnerProtected));
            }
        }
    }
    Ok(Ok(()))
}

fn user_record_from(
    member_doc: &Document,
    user_doc: &Document,
    scim_doc: Option<&Document>,
    domain: &str,
    groups: Vec<(Uuid, String)>,
) -> Result<ScimUserRecord, Error> {
    let membership = membership_from(member_doc)?;
    let (provisioned, external_id, revision) = match scim_doc {
        Some(scim) => {
            let document: Map<String, Value> = scim.json("document")?;
            let provisioned = ProvisionedUser {
                user_name: scim.text("user_name")?,
                document,
                owns_account: scim.flag("owns_account")?,
                created_at: scim.at("created_at")?,
                updated_at: scim.at("updated_at")?,
            };
            let external_id = read_external_ids(scim)?.remove(domain);
            let revision = scim.int("revision")?;
            (Some(provisioned), external_id, revision)
        }
        None => (None, None, 0),
    };
    Ok(ScimUserRecord {
        user_id: membership.user_id,
        email: user_doc.opt_text("email")?,
        display_name: user_doc.opt_text("display_name")?,
        role: membership.role,
        status: membership.status,
        suspended_at: member_doc.opt_at("suspended_at")?,
        disabled_at: user_doc.opt_at("disabled_at")?,
        member_since: membership.invited_at,
        joined_at: membership.joined_at,
        provisioned,
        external_id,
        groups,
        revision,
    })
}

fn group_record_from(
    group_doc: &Document,
    domain: &str,
    members: Vec<GroupMember>,
) -> Result<ScimGroupRecord, Error> {
    let created_at = group_doc.at("created_at")?;
    let updated_at = group_doc.opt_at("scim_updated_at")?.unwrap_or(created_at);
    let external_id = read_external_ids(group_doc)?.remove(domain);
    let revision = group_doc.opt("scim_revision", Bson::as_i64)?.unwrap_or(0);
    Ok(ScimGroupRecord {
        group_id: group_doc.uuid("_id")?,
        name: group_doc.text("name")?,
        parent_group_id: group_doc.opt_uuid("parent_group_id")?,
        created_at,
        updated_at,
        external_id,
        members,
        revision,
    })
}

fn token_from(document: &Document) -> Result<ScimToken, Error> {
    Ok(ScimToken {
        token_id: document.uuid("token_id")?,
        org_id: document.uuid("org_id")?,
        name: document.text("name")?,
        provisioning_domain: document.text("provisioning_domain")?,
        read_only: document.flag("read_only")?,
        created_by: document.opt_uuid("created_by")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        last_used_at: document.opt_at("last_used_at")?,
        revoked_at: document.opt_at("revoked_at")?,
    })
}

/// Delete a SCIM user document and release its `user_name` claim inside `tx`.
pub(super) async fn delete_scim_user(tx: &mut Tx, scim: &Document) -> Result<(), TxError> {
    let org_id = scim.uuid("org_id")?;
    let user_id = scim.uuid("user_id")?;
    let key = scim.text("user_name_key")?;
    let org = org_id.to_string();
    user_name_value(&[&org, &key])
        .release(tx, &user_id.to_string())
        .await?;
    tx.delete(SCIM_USERS, doc! { "_id": member_id(org_id, user_id) })
        .await?;
    Ok(())
}

/// Delete the SCIM user documents of a deleted organization, releasing their
/// `unique` user names, for the job `work`.
pub(crate) async fn delete_org_scim(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    delete_scim_where(db, doc! { "org_id": uuid(org_id) }, work).await
}

/// Delete the SCIM user documents of a deleted account, releasing their
/// `unique` user names, for the job `work`.
pub(crate) async fn delete_account_scim(
    db: &Db,
    user_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    delete_scim_where(db, doc! { "user_id": uuid(user_id) }, work).await
}

async fn delete_scim_where(db: &Db, filter: Document, work: &Pending) -> Result<(), Error> {
    const BATCH: i64 = 50;
    loop {
        let found: Vec<Document> = db
            .collection::<Document>(SCIM_USERS)
            .find(filter.clone())
            .limit(BATCH)
            .projection(doc! { "_id": 1 })
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if found.is_empty() {
            return Ok(());
        }
        transaction!(db, |tx| {
            work.require(tx).await?;
            for item in &found {
                let target = doc! {
                    "$and": [filter.clone(), doc! { "_id": item.get("_id") }]
                };
                if let Some(scim) = tx.find(SCIM_USERS, target).await? {
                    delete_scim_user(tx, &scim).await?;
                }
            }
            Ok(())
        })?;
    }
}

impl FirestoreScimStore {
    async fn users(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Option<Uuid>,
    ) -> Result<Vec<ScimUserRecord>, Error> {
        let snapshot = of_one_moment!(&self.db, org_id, |tx| {
            let memberships = match user_id {
                Some(uid) => tx
                    .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, uid) })
                    .await?
                    .into_iter()
                    .collect(),
                None => {
                    tx.list(MEMBERSHIPS, doc! { "org_id": uuid(org_id) })
                        .await?
                }
            };
            if memberships.is_empty() {
                return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()));
            }
            let user_ids: Vec<Uuid> = memberships
                .iter()
                .map(|member| member.uuid("user_id"))
                .collect::<Result<_, _>>()?;
            let users = tx.list_by_id(USERS, &user_ids).await?;
            let scim_users = match user_id {
                Some(uid) => tx
                    .find(SCIM_USERS, doc! { "_id": member_id(org_id, uid) })
                    .await?
                    .into_iter()
                    .collect(),
                None => tx.list(SCIM_USERS, doc! { "org_id": uuid(org_id) }).await?,
            };
            let group_members = match user_id {
                Some(uid) => {
                    tx.list(
                        GROUP_MEMBERS,
                        doc! { "org_id": uuid(org_id), "user_id": uuid(uid) },
                    )
                    .await?
                }
                None => {
                    tx.list(GROUP_MEMBERS, doc! { "org_id": uuid(org_id) })
                        .await?
                }
            };
            let groups = if group_members.is_empty() {
                Vec::new()
            } else if user_id.is_some() {
                let group_ids: Vec<Uuid> = group_members
                    .iter()
                    .map(|gm| gm.uuid("group_id"))
                    .collect::<Result<_, _>>()?;
                let mut groups = Vec::with_capacity(group_ids.len());
                for chunk in group_ids.chunks(IN_CHUNK) {
                    let these = doc! {
                        "_id": { "$in": uuids(chunk.iter().copied()) },
                        "org_id": uuid(org_id),
                    };
                    groups.extend(tx.list(GROUPS, these).await?);
                }
                groups
            } else {
                tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?
            };
            Ok((memberships, users, scim_users, group_members, groups))
        })?;
        let Some((memberships, users, scim_users, group_members, groups)) = snapshot else {
            return Ok(Vec::new());
        };

        let users_by_id: HashMap<Uuid, &Document> = users
            .iter()
            .map(|user| Ok((user.uuid("_id")?, user)))
            .collect::<Result<_, Error>>()?;
        let scim_by_user: HashMap<Uuid, &Document> = scim_users
            .iter()
            .map(|scim| Ok((scim.uuid("user_id")?, scim)))
            .collect::<Result<_, Error>>()?;
        let group_names: HashMap<Uuid, String> = groups
            .iter()
            .map(|group| Ok((group.uuid("_id")?, group.text("name")?)))
            .collect::<Result<_, Error>>()?;

        let mut groups_by_user: HashMap<Uuid, Vec<(Uuid, String)>> = HashMap::new();
        for gm in &group_members {
            let gid = gm.uuid("group_id")?;
            if let Some(name) = group_names.get(&gid) {
                groups_by_user
                    .entry(gm.uuid("user_id")?)
                    .or_default()
                    .push((gid, name.clone()));
            }
        }
        for list in groups_by_user.values_mut() {
            list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        }

        let mut records = Vec::with_capacity(memberships.len());
        for member in &memberships {
            let uid = member.uuid("user_id")?;
            let Some(user) = users_by_id.get(&uid) else {
                continue;
            };
            let scim = scim_by_user.get(&uid).copied();
            let user_groups = groups_by_user.remove(&uid).unwrap_or_default();
            records.push(user_record_from(member, user, scim, domain, user_groups)?);
        }
        records.sort_by_key(|record| (record.member_since, record.user_id));
        Ok(records)
    }

    async fn groups(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Option<Uuid>,
    ) -> Result<Vec<ScimGroupRecord>, Error> {
        let snapshot = of_one_moment!(&self.db, org_id, |tx| {
            let groups = match group_id {
                Some(gid) => tx
                    .find(GROUPS, doc! { "_id": uuid(gid), "org_id": uuid(org_id) })
                    .await?
                    .into_iter()
                    .collect(),
                None => tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?,
            };
            if groups.is_empty() {
                return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()));
            }
            let group_members = match group_id {
                Some(gid) => {
                    tx.list(
                        GROUP_MEMBERS,
                        doc! { "group_id": uuid(gid), "org_id": uuid(org_id) },
                    )
                    .await?
                }
                None => {
                    tx.list(GROUP_MEMBERS, doc! { "org_id": uuid(org_id) })
                        .await?
                }
            };
            if group_members.is_empty() {
                return Ok((groups, Vec::new(), Vec::new(), Vec::new(), Vec::new()));
            }
            let unique_ids: Vec<Uuid> = {
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for gm in &group_members {
                    let uid = gm.uuid("user_id")?;
                    if seen.insert(uid) {
                        out.push(uid);
                    }
                }
                out
            };
            let mut memberships = Vec::new();
            let mut users = Vec::new();
            let mut scim_users = Vec::new();
            for chunk in unique_ids.chunks(IN_CHUNK) {
                let member_ids: Vec<String> =
                    chunk.iter().map(|uid| member_id(org_id, *uid)).collect();
                memberships.extend(
                    tx.list(MEMBERSHIPS, doc! { "_id": { "$in": member_ids.clone() } })
                        .await?,
                );
                users.extend(
                    tx.list(
                        USERS,
                        doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
                    )
                    .await?,
                );
                scim_users.extend(
                    tx.list(SCIM_USERS, doc! { "_id": { "$in": member_ids } })
                        .await?,
                );
            }
            Ok((groups, group_members, memberships, users, scim_users))
        })?;
        let Some((groups, group_members, memberships, users, scim_users)) = snapshot else {
            return Ok(Vec::new());
        };

        let member_set: HashSet<Uuid> = memberships
            .iter()
            .map(|member| member.uuid("user_id"))
            .collect::<Result<_, Error>>()?;
        let email_by_user: HashMap<Uuid, Option<String>> = users
            .iter()
            .map(|user| Ok((user.uuid("_id")?, user.opt_text("email")?)))
            .collect::<Result<_, Error>>()?;
        let scim_name_by_user: HashMap<Uuid, String> = scim_users
            .iter()
            .map(|scim| Ok((scim.uuid("user_id")?, scim.text("user_name")?)))
            .collect::<Result<_, Error>>()?;

        let mut members_by_group: HashMap<
            Uuid,
            Vec<(chrono::DateTime<chrono::Utc>, Uuid, String)>,
        > = HashMap::new();
        for gm in &group_members {
            let uid = gm.uuid("user_id")?;
            if !member_set.contains(&uid) {
                continue;
            }
            let Some(account_email) = email_by_user.get(&uid) else {
                continue;
            };
            let display = scim_name_by_user
                .get(&uid)
                .cloned()
                .or_else(|| account_email.clone())
                .unwrap_or_else(|| uid.to_string());
            members_by_group
                .entry(gm.uuid("group_id")?)
                .or_default()
                .push((gm.at("added_at")?, uid, display));
        }

        let mut records = Vec::with_capacity(groups.len());
        for group in &groups {
            let gid = group.uuid("_id")?;
            let mut members = members_by_group.remove(&gid).unwrap_or_default();
            members.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let members = members
                .into_iter()
                .map(|(_, user_id, display)| GroupMember { user_id, display })
                .collect();
            records.push(group_record_from(group, domain, members)?);
        }
        records.sort_by_key(|record| (record.created_at, record.group_id));
        Ok(records)
    }
}

#[async_trait]
impl ScimStore for FirestoreScimStore {
    #[tracing::instrument(skip(self, domain), fields(%org_id))]
    async fn list_users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error> {
        self.users(org_id, domain, None).await
    }

    #[tracing::instrument(skip(self, domain), fields(%org_id, %user_id))]
    async fn get_user(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Uuid,
    ) -> Result<Option<ScimUserRecord>, Error> {
        Ok(self.users(org_id, domain, Some(user_id)).await?.pop())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn user_name(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<String>, Error> {
        let id = member_id(org_id, user_id);
        let (org, member, scim): (Option<Document>, Option<Document>, Option<Document>) = tokio::try_join!(
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
            self.db.authorizing_read(MEMBERSHIPS, id.clone()),
            self.db.authorizing_read(SCIM_USERS, id),
        )?;
        match (org, member, scim) {
            (Some(_), Some(_), Some(scim)) => Ok(Some(scim.text("user_name")?)),
            _ => Ok(None),
        }
    }

    #[tracing::instrument(skip(self, key), fields(%org_id, by_email))]
    async fn member_named(
        &self,
        org_id: Uuid,
        key: &str,
        by_email: bool,
    ) -> Result<Option<Uuid>, Error> {
        // Rank 0: account email, when `by_email` or the member has no SCIM user name.
        if let Some(user) = find_user_by_email(&self.db, key).await? {
            let uid = user.uuid("_id")?;
            let id = member_id(org_id, uid);
            let (org, member, scim): (Option<Document>, Option<Document>, Option<Document>) = tokio::try_join!(
                self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
                self.db.authorizing_read(MEMBERSHIPS, id.clone()),
                async {
                    if by_email {
                        Ok(None)
                    } else {
                        self.db.authorizing_read(SCIM_USERS, id).await
                    }
                },
            )?;
            if org.is_some() && member.is_some() && (by_email || scim.is_none()) {
                return Ok(Some(uid));
            }
        }

        // Rank 1: explicit SCIM user name in this organization.
        let org_str = org_id.to_string();
        if let Some(owner) = user_name_value(&[&org_str, key]).owner(&self.db).await? {
            if let Ok(uid) = Uuid::parse_str(&owner) {
                let id = member_id(org_id, uid);
                let (org, user, member, scim): (
                    Option<Document>,
                    Option<Document>,
                    Option<Document>,
                    Option<Document>,
                ) = tokio::try_join!(
                    self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
                    self.db.authorizing_read(USERS, uuid(uid)),
                    self.db.authorizing_read(MEMBERSHIPS, id.clone()),
                    self.db.authorizing_read(SCIM_USERS, id),
                )?;
                if let (Some(_), Some(_), Some(_), Some(scim)) = (org, user, member, scim) {
                    if scim.uuid("org_id")? == org_id
                        && scim.uuid("user_id")? == uid
                        && scim.text("user_name_key")? == key
                    {
                        return Ok(Some(uid));
                    }
                }
            }
        }

        // Rank 2: when `by_email`, the unique unsuspended member without an
        // account email whose SCIM document's first email matches `key`.
        if !by_email {
            return Ok(None);
        }
        let candidates = self
            .db
            .list(
                SCIM_USERS,
                doc! { "org_id": uuid(org_id), "doc_email_lower": key },
            )
            .await?;
        let mut matched: Option<Uuid> = None;
        for candidate in &candidates {
            let uid = candidate.uuid("user_id")?;
            let id = member_id(org_id, uid);
            let (org, user, member, scim): (
                Option<Document>,
                Option<Document>,
                Option<Document>,
                Option<Document>,
            ) = tokio::try_join!(
                self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
                self.db.authorizing_read(USERS, uuid(uid)),
                self.db.authorizing_read(MEMBERSHIPS, id.clone()),
                self.db.authorizing_read(SCIM_USERS, id),
            )?;
            let (Some(_), Some(user), Some(member), Some(scim)) = (org, user, member, scim) else {
                continue;
            };
            if scim.uuid("org_id")? != org_id
                || scim.uuid("user_id")? != uid
                || scim.opt_text("doc_email_lower")?.as_deref() != Some(key)
            {
                continue;
            }
            if user.opt_text("email")?.is_some() || member.opt_at("suspended_at")?.is_some() {
                continue;
            }
            if matched.is_some() {
                return Ok(None);
            }
            matched = Some(uid);
        }
        Ok(matched)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn may_set_password(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        let id = member_id(org_id, user_id);
        let mut left = 5_u32;
        loop {
            let snapshot = transaction!(&self.db, |tx| {
                let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                    return Ok(None);
                };
                let rev = user.opt("rev", Bson::as_i64)?.unwrap_or(0);
                let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
                let member = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?;
                let scim = tx.find(SCIM_USERS, doc! { "_id": &id }).await?;
                let owns = match (org, member, scim) {
                    (Some(_), Some(_), Some(scim)) => scim.flag("owns_account")?,
                    _ => false,
                };
                let allowed = owns && !relied_on_elsewhere(tx, org_id, user_id).await?;
                Ok(Some((rev, allowed)))
            })?;
            // Confirm linearizably that the account did not gain another
            // membership (check_join touches USERS.rev), was not removed from
            // this organization, deleted or promoted to platform admin, and
            // that the organization is still live.
            let (user_after, org_after, member_after, admin_after): (
                Option<Document>,
                Option<Document>,
                Option<Document>,
                Option<Document>,
            ) = tokio::try_join!(
                self.db.authorizing_read(USERS, uuid(user_id)),
                self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
                self.db.authorizing_read(MEMBERSHIPS, id.as_str()),
                self.db.authorizing_read(PLATFORM_ADMINS, uuid(user_id)),
            )?;
            match (snapshot, user_after) {
                (None, None) => return Ok(false),
                (Some((rev_before, allowed)), Some(user))
                    if user.opt("rev", Bson::as_i64)?.unwrap_or(0) == rev_before =>
                {
                    return Ok(allowed
                        && org_after.is_some()
                        && member_after.is_some()
                        && admin_after.is_none());
                }
                _ => {
                    left -= 1;
                    if left == 0 {
                        return Err(Error::Database(
                            "the account changed at every attempt to check password ownership"
                                .into(),
                        ));
                    }
                    backoff(5 - left).await;
                }
            }
        }
    }

    #[tracing::instrument(skip(self, write), fields(%org_id))]
    async fn create_user(
        &self,
        org_id: Uuid,
        write: &UserWrite,
    ) -> Result<CreatedUser, ScimStoreError> {
        let email = check_email(write.account_email.address()).map_err(ScimStoreError::Storage)?;
        let new_user_id = Uuid::now_v7();
        let at = now();
        let document_json = json(&write.document).map_err(ScimStoreError::Storage)?;
        let doc_email = doc_email_lower(&write.document);
        let external_ids_json = json(&set_external_id(
            BTreeMap::new(),
            &write.domain,
            write.external_id.as_deref(),
        ))
        .map_err(ScimStoreError::Storage)?;

        scim_transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            lock_login(tx, &write.user_name_key).await?;
            if let Some(email) = email {
                lock_login(tx, email).await?;
            }

            let account = match email {
                Some(email) => {
                    let norm = normalized(email);
                    match email_value(&[&norm]).owner_in(tx).await? {
                        Some(owner) => {
                            let uid = Uuid::parse_str(&owner).map_err(|_| {
                                Error::Database("the owner of a unique email is invalid".into())
                            })?;
                            if !tx.touch(USERS, uuid(uid)).await? {
                                return Err(TxError::Raced);
                            }
                            Some(uid)
                        }
                        None => None,
                    }
                }
                None => None,
            };

            if account.is_some() && !write.allow_existing_account {
                return Ok(Err(ScimStoreError::Conflict(
                    "an account with this email already exists".into(),
                )));
            }
            if name_or_email_taken(tx, org_id, &write.user_name_key, account).await? {
                return Ok(Err(ScimStoreError::Uniqueness(
                    "userName is already in use in this organization".into(),
                )));
            }
            if email_taken(tx, org_id, email, account).await? {
                return Ok(Err(ScimStoreError::Uniqueness(
                    "the email is already in use".into(),
                )));
            }

            let org_str = org_id.to_string();
            let created = match account {
                Some(user_id) => {
                    let id = member_id(org_id, user_id);
                    let member_doc = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?;
                    let scim_doc = tx.find(SCIM_USERS, doc! { "_id": &id }).await?;
                    match (member_doc, scim_doc) {
                        (Some(_), Some(_)) => {
                            return Ok(Err(ScimStoreError::Uniqueness(
                                "a User with this email already exists in this organization".into(),
                            )));
                        }
                        (Some(member_doc), None) => {
                            if write.password_hash.is_some() {
                                return Ok(Err(ScimStoreError::Mutability(
                                    "an account with this email already exists and is not managed \
                                     by this organization: its password cannot be set through SCIM"
                                        .into(),
                                )));
                            }
                            let role = normalize_role(&member_doc.text("role")?);
                            if let Err(err) = guard_owner(Some(role), write) {
                                return Ok(Err(err));
                            }
                            let current_name_key = email.and_then(user_name_key);
                            if let Err(err) = guard_owner_identity(
                                role,
                                current_name_key.as_deref(),
                                None,
                                email,
                                write,
                            ) {
                                return Ok(Err(err));
                            }
                            if let Err(err) = apply_membership_changes(
                                tx,
                                org_id,
                                user_id,
                                &member_doc,
                                role,
                                write,
                                at,
                            )
                            .await?
                            {
                                return Ok(Err(err));
                            }
                            if !user_name_value(&[&org_str, &write.user_name_key])
                                .try_claim(tx, &user_id.to_string())
                                .await?
                            {
                                return Ok(Err(ScimStoreError::Uniqueness(
                                    "userName is already in use".into(),
                                )));
                            }
                            let scim = doc! {
                                "_id": &id,
                                "org_id": uuid(org_id),
                                "user_id": uuid(user_id),
                                "user_name": &write.user_name,
                                "user_name_key": &write.user_name_key,
                                "document": &document_json,
                                "doc_email_lower": doc_email.as_deref(),
                                "owns_account": false,
                                "revision": 1_i64,
                                "created_at": micros(at),
                                "updated_at": micros(at),
                                "external_ids": &external_ids_json,
                            };
                            tx.insert_missing(SCIM_USERS, scim).await?;
                            CreatedUser {
                                user_id,
                                account_created: false,
                            }
                        }
                        (None, _) => {
                            return Ok(Err(ScimStoreError::Conflict(
                                "an account with this email already exists outside this \
                                 organization: the user must accept an invitation before SCIM \
                                 provisioning can link it"
                                    .into(),
                            )));
                        }
                    }
                }
                None => {
                    if let Err(err) = guard_owner(None, write) {
                        return Ok(Err(err));
                    }
                    if Job::Account(new_user_id).is_pending(tx).await? {
                        return Err(Error::Database("the account id is taken".into()).into());
                    }
                    let owner = new_user_id.to_string();
                    if let Some(email) = email {
                        let norm = normalized(email);
                        if !email_value(&[&norm]).try_claim(tx, &owner).await? {
                            return Ok(Err(ScimStoreError::Uniqueness(
                                "an account with this email already exists".into(),
                            )));
                        }
                    }
                    let user_doc = doc! {
                        "_id": uuid(new_user_id),
                        "email": email,
                        "email_verified": false,
                        "display_name": write.account_display_name.as_deref(),
                        "created_at": micros(at),
                    };
                    tx.insert_missing(USERS, user_doc).await?;
                    if let Some(hash) = &write.password_hash {
                        create_password(tx, new_user_id, hash).await?;
                    }
                    let role = write.role.unwrap_or(Role::Member);
                    let suspended_at = (write.active == Some(false)).then_some(micros(at));
                    let id = member_id(org_id, new_user_id);
                    let member_doc = doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(new_user_id),
                        "role": role.as_str(),
                        "status": MemberStatus::Active.as_str(),
                        "instance_id": uuid(Uuid::new_v4()),
                        "invited_at": micros(at),
                        "joined_at": micros(at),
                        "suspended_at": suspended_at,
                    };
                    tx.insert_missing(MEMBERSHIPS, member_doc).await?;
                    required_actions::demand_defaults(tx, org_id, new_user_id).await?;
                    if !user_name_value(&[&org_str, &write.user_name_key])
                        .try_claim(tx, &owner)
                        .await?
                    {
                        return Ok(Err(ScimStoreError::Uniqueness(
                            "userName is already in use".into(),
                        )));
                    }
                    let scim = doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(new_user_id),
                        "user_name": &write.user_name,
                        "user_name_key": &write.user_name_key,
                        "document": &document_json,
                        "doc_email_lower": doc_email.as_deref(),
                        "owns_account": true,
                        "revision": 1_i64,
                        "created_at": micros(at),
                        "updated_at": micros(at),
                        "external_ids": &external_ids_json,
                    };
                    tx.insert_missing(SCIM_USERS, scim).await?;
                    CreatedUser {
                        user_id: new_user_id,
                        account_created: true,
                    }
                }
            };
            if !write.required_actions.is_empty() {
                required_actions::demand(tx, org_id, created.user_id, &write.required_actions)
                    .await?;
            }
            Ok(Ok(created))
        })
    }

    #[tracing::instrument(skip(self, write), fields(%org_id, %user_id, expected_revision))]
    async fn update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Result<UserUpdate, ScimStoreError> {
        let new_email =
            check_email(write.account_email.address()).map_err(ScimStoreError::Storage)?;
        let at = now();
        let document_json = json(&write.document).map_err(ScimStoreError::Storage)?;
        let doc_email = doc_email_lower(&write.document);

        scim_transaction!(&self.db, |tx| {
            match authorization_changed(tx, org_id).await {
                Ok(()) => {}
                Err(TxError::Answer(e)) if e.is_not_found() => {
                    return Ok(Err(ScimStoreError::NotFound));
                }
                Err(e) => return Err(e),
            }
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Ok(Err(ScimStoreError::NotFound));
            }
            let Some(user_doc) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                return Ok(Err(ScimStoreError::NotFound));
            };
            let id = member_id(org_id, user_id);
            let Some(member_doc) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
                return Ok(Err(ScimStoreError::NotFound));
            };
            let role = normalize_role(&member_doc.text("role")?);
            let scim_doc = tx.find(SCIM_USERS, doc! { "_id": &id }).await?;
            let current_email = user_doc.opt_text("email")?;

            let (revision, owns_account, current_name_key, existing_doc) = match &scim_doc {
                Some(scim) => (
                    scim.int("revision")?,
                    scim.flag("owns_account")?,
                    Some(scim.text("user_name_key")?),
                    Some(scim.json::<Map<String, Value>>("document")?),
                ),
                None => (
                    0,
                    false,
                    current_email.as_deref().and_then(user_name_key),
                    None,
                ),
            };
            if revision != expected_revision {
                return Ok(Err(ScimStoreError::RevisionMismatch));
            }
            if let Err(err) = guard_owner(Some(role), write) {
                return Ok(Err(err));
            }
            if let Err(err) = guard_owner_identity(
                role,
                current_name_key.as_deref(),
                existing_doc.as_ref(),
                current_email.as_deref(),
                write,
            ) {
                return Ok(Err(err));
            }
            let exclusive = owns_account
                && write.acting_as.can_manage()
                && acts_on(write.acting_as, role)
                && !relied_on_elsewhere(tx, org_id, user_id).await?;
            let changes_email = write.account_email != AccountEmail::Keep
                && new_email.map(normalized) != current_email.as_deref().map(normalized);
            if changes_email
                && !exclusive
                && matches!(write.account_email, AccountEmail::Require(_))
            {
                return Ok(Err(ScimStoreError::Mutability(
                    "the account's email can only be changed where the account was created and \
                     while it belongs to no other organization"
                        .into(),
                )));
            }
            let name_changed = current_name_key.as_deref() != Some(write.user_name_key.as_str());
            let claim_needed = scim_doc.is_none() || name_changed;
            if claim_needed {
                lock_login(tx, &write.user_name_key).await?;
            }
            // Only a value that changes is checked: a member whose name
            // collided before it was forbidden can still be edited.
            if name_changed
                && name_or_email_taken(tx, org_id, &write.user_name_key, Some(user_id)).await?
            {
                return Ok(Err(ScimStoreError::Uniqueness(
                    "userName is already in use in this organization".into(),
                )));
            }
            if write.password_hash.is_some() && !exclusive {
                return Ok(Err(ScimStoreError::Mutability(
                    PASSWORD_NOT_PROVISIONED.into(),
                )));
            }

            let org_str = org_id.to_string();
            let owner = user_id.to_string();
            match &scim_doc {
                Some(scim) => {
                    if name_changed {
                        let old_key = scim.text("user_name_key")?;
                        user_name_value(&[&org_str, &old_key])
                            .release(tx, &owner)
                            .await?;
                        if !user_name_value(&[&org_str, &write.user_name_key])
                            .try_claim(tx, &owner)
                            .await?
                        {
                            return Ok(Err(ScimStoreError::Uniqueness(
                                "userName is already in use".into(),
                            )));
                        }
                    }
                    let external_ids = set_external_id(
                        read_external_ids(scim)?,
                        &write.domain,
                        write.external_id.as_deref(),
                    );
                    let update = doc! {
                        "$set": {
                            "user_name": &write.user_name,
                            "user_name_key": &write.user_name_key,
                            "document": &document_json,
                            "doc_email_lower": doc_email.as_deref(),
                            "updated_at": micros(at),
                            "revision": revision + 1,
                            "external_ids": json(&external_ids)?,
                        }
                    };
                    tx.update(SCIM_USERS, &id, update).await?;
                }
                None => {
                    if !user_name_value(&[&org_str, &write.user_name_key])
                        .try_claim(tx, &owner)
                        .await?
                    {
                        return Ok(Err(ScimStoreError::Uniqueness(
                            "userName is already in use".into(),
                        )));
                    }
                    let external_ids = set_external_id(
                        BTreeMap::new(),
                        &write.domain,
                        write.external_id.as_deref(),
                    );
                    let scim = doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(user_id),
                        "user_name": &write.user_name,
                        "user_name_key": &write.user_name_key,
                        "document": &document_json,
                        "doc_email_lower": doc_email.as_deref(),
                        "owns_account": false,
                        "revision": 1_i64,
                        "created_at": micros(at),
                        "updated_at": micros(at),
                        "external_ids": json(&external_ids)?,
                    };
                    tx.insert_missing(SCIM_USERS, scim).await?;
                }
            }

            let mut outcome =
                match apply_membership_changes(tx, org_id, user_id, &member_doc, role, write, at)
                    .await?
                {
                    Ok(outcome) => outcome,
                    Err(err) => return Ok(Err(err)),
                };
            if let Some(hash) = &write.password_hash {
                replace_password(tx, user_id, hash, write.keep_passwords, None).await?;
                outcome.password_changed = true;
            }
            if changes_email && exclusive {
                if let Some(new_email) = new_email {
                    lock_login(tx, new_email).await?;
                }
                if email_taken(tx, org_id, new_email, Some(user_id)).await? {
                    return Ok(Err(ScimStoreError::Uniqueness(
                        "the email is already in use".into(),
                    )));
                }
                if let Some(old) = current_email.as_deref().map(normalized) {
                    email_value(&[&old]).release(tx, &owner).await?;
                }
                if let Some(new_email) = new_email {
                    let norm = normalized(new_email);
                    if !email_value(&[&norm]).try_claim(tx, &owner).await? {
                        return Ok(Err(ScimStoreError::Uniqueness(
                            "an account with this email already exists".into(),
                        )));
                    }
                }
                let email_update = doc! {
                    "$set": {
                        "email": new_email,
                        "email_verified": false,
                        "updated_at": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                };
                tx.update(USERS, uuid(user_id), email_update).await?;
            }
            if exclusive
                && user_doc.opt_text("display_name")?.as_deref()
                    != write.account_display_name.as_deref()
            {
                let name_update = doc! {
                    "$set": {
                        "display_name": write.account_display_name.as_deref(),
                        "updated_at": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                };
                tx.update(USERS, uuid(user_id), name_update).await?;
            }
            let stated = write
                .document
                .get("emails")
                .and_then(|emails| emails[0]["value"].as_str());
            end_links_to_other_addresses(tx, user_id, stated).await?;
            Ok(Ok(outcome))
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn delete_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<DeletedUser, ScimStoreError> {
        let (deleted, account_job) = scim_transaction!(&self.db, |tx| {
            match authorization_changed(tx, org_id).await {
                Ok(()) => {}
                Err(TxError::Answer(e)) if e.is_not_found() => {
                    return Ok(Err(ScimStoreError::NotFound));
                }
                Err(e) => return Err(e),
            }
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Ok(Err(ScimStoreError::NotFound));
            }
            let id = member_id(org_id, user_id);
            let Some(member_doc) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
                return Ok(Err(ScimStoreError::NotFound));
            };
            if normalize_role(&member_doc.text("role")?) == Role::Owner {
                return Ok(Err(ScimStoreError::OwnerProtected));
            }
            let scim_doc = tx.find(SCIM_USERS, doc! { "_id": &id }).await?;
            let owns_account = match &scim_doc {
                Some(scim) => scim.flag("owns_account")?,
                None => false,
            };
            let of_member = doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) };
            super::session::end_former_member_sign_ins(tx, org_id, user_id).await?;
            tx.delete(MEMBERSHIPS, of_member.clone()).await?;
            tx.delete(GROUP_MEMBERS, of_member.clone()).await?;
            tx.delete(
                KEYCLOAK_ROLE_MAPPINGS,
                doc! {
                    "org_id": uuid(org_id),
                    "holder_kind": "user",
                    "holder_id": uuid(user_id),
                },
            )
            .await?;
            if let Some(scim) = &scim_doc {
                delete_scim_user(tx, scim).await?;
            }
            tx.delete(USER_ATTRIBUTES, doc! { "_id": &id }).await?;
            tx.delete(USER_NOT_BEFORE, doc! { "_id": &id }).await?;
            tx.delete(MEMBER_REQUIRED_ACTIONS, doc! { "_id": &id })
                .await?;
            super::directory::delete_member_link(tx, org_id, user_id).await?;
            for collection in [FEDERATED_IDENTITIES, BROKER_LINKS, SAML_LINKS] {
                tx.delete(collection, of_member.clone()).await?;
            }

            let account_deleted = owns_account && !relied_on_elsewhere(tx, org_id, user_id).await?;
            let account_job = if account_deleted {
                if let Some(user_doc) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? {
                    if let Some(email) = user_doc.opt_text("email")? {
                        let norm = normalized(&email);
                        email_value(&[&norm])
                            .release(tx, &user_id.to_string())
                            .await?;
                    }
                    if let Some(phone) = user_doc.opt_text("verified_phone_number")? {
                        super::oidc::verified_phone_value(&[&phone])
                            .release(tx, &user_id.to_string())
                            .await?;
                    }
                    tx.delete(USERS, doc! { "_id": uuid(user_id) }).await?;
                    Some(Job::Account(user_id).leave(tx).await?)
                } else {
                    None
                }
            } else {
                None
            };
            Ok(Ok((DeletedUser { account_deleted }, account_job)))
        })?;
        if let Some(job) = account_job {
            job.start(&self.db).await;
        }
        Ok(deleted)
    }

    #[tracing::instrument(skip(self, domain), fields(%org_id))]
    async fn list_groups(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimGroupRecord>, Error> {
        self.groups(org_id, domain, None).await
    }

    #[tracing::instrument(skip(self, domain), fields(%org_id, %group_id))]
    async fn get_group(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupRecord>, Error> {
        Ok(self.groups(org_id, domain, Some(group_id)).await?.pop())
    }

    #[tracing::instrument(skip(self, write), fields(%org_id))]
    async fn create_group(&self, org_id: Uuid, write: &GroupWrite) -> Result<Uuid, ScimStoreError> {
        let members = dedup(&write.members);
        let group_id = Uuid::now_v7();
        let at = now();
        let external_ids_json = json(&set_external_id(
            BTreeMap::new(),
            &write.domain,
            write.external_id.as_deref(),
        ))
        .map_err(ScimStoreError::Storage)?;

        scim_transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            if group_name_taken(tx, org_id, &write.display_name, None).await? {
                return Ok(Err(ScimStoreError::Uniqueness(
                    "a Group with this displayName already exists".into(),
                )));
            }
            if let Err(err) = check_members(tx, org_id, &members).await? {
                return Ok(Err(err));
            }
            if let Err(err) =
                check_group_member_authority(tx, org_id, &members, write.acting_as).await?
            {
                return Ok(Err(err));
            }
            let group_doc = doc! {
                "_id": uuid(group_id),
                "org_id": uuid(org_id),
                "name": &write.display_name,
                "parent_group_id": Bson::Null,
                "instance_id": uuid(Uuid::new_v4()),
                "created_at": micros(at),
                "scim_updated_at": micros(at),
                "scim_revision": 1_i64,
                "external_ids": &external_ids_json,
            };
            tx.insert_missing(GROUPS, group_doc).await?;
            for &uid in &members {
                let gm = doc! {
                    "_id": format!("{group_id}:{uid}"),
                    "org_id": uuid(org_id),
                    "group_id": uuid(group_id),
                    "user_id": uuid(uid),
                    "added_at": micros(at),
                };
                tx.insert_missing(GROUP_MEMBERS, gm).await?;
            }
            Ok(Ok(group_id))
        })
    }

    #[tracing::instrument(skip(self, write), fields(%org_id, %group_id, expected_revision))]
    async fn update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
    ) -> Result<(), ScimStoreError> {
        let members = dedup(&write.members);
        let at = now();

        scim_transaction!(&self.db, |tx| {
            match authorization_changed(tx, org_id).await {
                Ok(()) => {}
                Err(TxError::Answer(e)) if e.is_not_found() => {
                    return Ok(Err(ScimStoreError::NotFound));
                }
                Err(e) => return Err(e),
            }
            let Some(group_doc) = tx
                .find(
                    GROUPS,
                    doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(Err(ScimStoreError::NotFound));
            };
            let revision = group_doc.opt("scim_revision", Bson::as_i64)?.unwrap_or(0);
            if revision != expected_revision {
                return Ok(Err(ScimStoreError::RevisionMismatch));
            }
            if group_name_taken(tx, org_id, &write.display_name, Some(group_id)).await? {
                return Ok(Err(ScimStoreError::Uniqueness(
                    "a Group with this displayName already exists".into(),
                )));
            }
            if let Err(err) = check_members(tx, org_id, &members).await? {
                return Ok(Err(err));
            }

            let existing = tx
                .list(
                    GROUP_MEMBERS,
                    doc! { "org_id": uuid(org_id), "group_id": uuid(group_id) },
                )
                .await?;
            let present: HashSet<Uuid> = existing
                .iter()
                .map(|gm| gm.uuid("user_id"))
                .collect::<Result<_, _>>()?;
            let desired: HashSet<Uuid> = members.iter().copied().collect();
            let changed: Vec<Uuid> = present.symmetric_difference(&desired).copied().collect();
            if let Err(err) =
                check_group_member_authority(tx, org_id, &changed, write.acting_as).await?
            {
                return Ok(Err(err));
            }

            let external_ids = set_external_id(
                read_external_ids(&group_doc)?,
                &write.domain,
                write.external_id.as_deref(),
            );
            let update = doc! {
                "$set": {
                    "name": &write.display_name,
                    "scim_updated_at": micros(at),
                    "scim_revision": revision + 1,
                    "external_ids": json(&external_ids)?,
                }
            };
            tx.update(GROUPS, uuid(group_id), update).await?;

            let to_remove: Vec<String> = present
                .difference(&desired)
                .map(|uid| format!("{group_id}:{uid}"))
                .collect();
            for chunk in to_remove.chunks(IN_CHUNK) {
                tx.delete(GROUP_MEMBERS, doc! { "_id": { "$in": chunk } })
                    .await?;
            }
            for &uid in &members {
                if !present.contains(&uid) {
                    let gm = doc! {
                        "_id": format!("{group_id}:{uid}"),
                        "org_id": uuid(org_id),
                        "group_id": uuid(group_id),
                        "user_id": uuid(uid),
                        "added_at": micros(at),
                    };
                    tx.insert_missing(GROUP_MEMBERS, gm).await?;
                }
            }
            Ok(Ok(()))
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn delete_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        acting_as: Role,
    ) -> Result<(), ScimStoreError> {
        let work = scim_transaction!(&self.db, |tx| {
            match authorization_changed(tx, org_id).await {
                Ok(()) => {}
                Err(TxError::Answer(e)) if e.is_not_found() => {
                    return Ok(Err(ScimStoreError::NotFound));
                }
                Err(e) => return Err(e),
            }
            if tx
                .find(
                    GROUPS,
                    doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_none()
            {
                return Ok(Err(ScimStoreError::NotFound));
            }
            if tx
                .find(
                    GROUPS,
                    doc! { "org_id": uuid(org_id), "parent_group_id": uuid(group_id) },
                )
                .await?
                .is_some()
            {
                return Ok(Err(ScimStoreError::Conflict(
                    "this group has sub-groups (managed outside SCIM); remove them first".into(),
                )));
            }
            if !acts_on(acting_as, Role::Owner) {
                let existing = tx
                    .list(
                        GROUP_MEMBERS,
                        doc! { "org_id": uuid(org_id), "group_id": uuid(group_id) },
                    )
                    .await?;
                let existing_ids: Vec<Uuid> = existing
                    .iter()
                    .map(|gm| gm.uuid("user_id"))
                    .collect::<Result<_, _>>()?;
                if let Err(err) =
                    check_group_member_authority(tx, org_id, &existing_ids, acting_as).await?
                {
                    return Ok(Err(err));
                }
            }
            tx.delete(
                GROUPS,
                doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
            )
            .await?;
            Ok(Ok(Job::Groups(vec![group_id]).leave(tx).await?))
        })?;
        work.start(&self.db).await;
        Ok(())
    }
}

#[async_trait]
impl ScimTokenStore for FirestoreScimStore {
    #[tracing::instrument(skip(self, new), fields(org_id = %new.org_id))]
    async fn create_token(&self, new: &NewScimToken) -> Result<ScimToken, Error> {
        let token = ScimToken {
            token_id: Uuid::now_v7(),
            org_id: new.org_id,
            name: new.name.clone(),
            provisioning_domain: new.provisioning_domain.clone(),
            read_only: new.read_only,
            created_by: new.created_by,
            created_at: now(),
            expires_at: stored(new.expires_at),
            last_used_at: None,
            revoked_at: None,
        };
        let document = doc! {
            "_id": &new.token_hash,
            "token_id": uuid(token.token_id),
            "org_id": uuid(token.org_id),
            "name": &token.name,
            "provisioning_domain": &token.provisioning_domain,
            "read_only": token.read_only,
            "created_by": token.created_by.map(uuid),
            "created_at": micros(token.created_at),
            "expires_at": micros(token.expires_at),
            "last_used_at": Bson::Null,
            "revoked_at": Bson::Null,
        };
        transaction!(&self.db, |tx| {
            // Conflicts with deletion of the organization.
            if !tx.touch(ORGANIZATIONS, uuid(new.org_id)).await? {
                return Err(no_org(new.org_id).into());
            }
            let taken = || Error::Database("the SCIM token hash is taken".into());
            tx.insert_new(SCIM_TOKENS, document.clone(), taken).await
        })?;
        Ok(token)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_tokens(&self, org_id: Uuid) -> Result<Vec<ScimToken>, Error> {
        let org: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        if org.is_none() {
            return Ok(Vec::new());
        }
        // Fail-closed inclusion projection: never transmit `_id` (`token_hash`).
        let projection = doc! {
            "_id": 0,
            "token_id": 1,
            "org_id": 1,
            "name": 1,
            "provisioning_domain": 1,
            "read_only": 1,
            "created_by": 1,
            "created_at": 1,
            "expires_at": 1,
            "last_used_at": 1,
            "revoked_at": 1,
        };
        let found: Vec<Document> = self
            .db
            .collection::<Document>(SCIM_TOKENS)
            .find(doc! { "org_id": uuid(org_id) })
            .projection(projection)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let mut tokens: Vec<ScimToken> = found.iter().map(token_from).collect::<Result<_, _>>()?;
        tokens.sort_by_key(|token| (Reverse(token.created_at), Reverse(token.token_id)));
        Ok(tokens)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %token_id))]
    async fn revoke_token(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let filter = doc! {
            "org_id": uuid(org_id),
            "token_id": uuid(token_id),
            "revoked_at": Bson::Null,
        };
        let update = doc! { "$set": { "revoked_at": micros(now()) } };
        let result = self
            .db
            .collection::<Document>(SCIM_TOKENS)
            .update_one(filter, update)
            .await
            .map_err(db_error)?;
        Ok(result.matched_count > 0)
    }

    #[tracing::instrument(skip(self, token_hash))]
    async fn find_token(&self, token_hash: &str) -> Result<Option<ScimToken>, Error> {
        let found = self.db.authorizing_read(SCIM_TOKENS, token_hash).await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(token_from).transpose()
    }

    #[tracing::instrument(skip(self), fields(%token_id))]
    async fn touch_token(&self, token_id: Uuid) -> Result<(), Error> {
        let at = now();
        let cutoff = micros(at - Duration::minutes(5));
        let filter = doc! {
            "token_id": uuid(token_id),
            "$or": [
                { "last_used_at": Bson::Null },
                { "last_used_at": { "$lt": cutoff } },
            ],
        };
        let update = doc! { "$set": { "last_used_at": micros(at) } };
        self.db
            .collection::<Document>(SCIM_TOKENS)
            .update_one(filter, update)
            .await
            .map_err(db_error)?;
        Ok(())
    }
}
