//! SCIM users, groups and tokens. The model is in `hekatekey-identity`'s
//! `scim::store`.
//!
//! What an identity provider stored about a member is `SCIMUSER#<user>`, with
//! the `externalId` of every provisioning domain in it, and leaves with the
//! membership. What it stored about a group is on the group itself.
//!
//! Every write reads the organization's `SCIMLOCK`, then whatever its rules
//! need, and commits on condition that the lock is still at that revision,
//! moving it. So SCIM writes to one organization happen one after another,
//! and what was read is still true. What changes outside SCIM has conditions
//! of its own. Whichever of these conditions fails, the write starts again:
//! the next read tells which rule, if any, is broken now.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::{fold, user_name_key};
use hekatekey_identity::scim::store::{
    CreatedUser, DeletedUser, GroupHint, GroupMember, GroupWrite, ProvisionedUser, ScimGroupRecord,
    ScimStore, ScimStoreError, ScimTokenStore, ScimUserRecord, UserHint, UserUpdate, UserWrite,
};
use hekatekey_identity::scim::token::{NewScimToken, ScimToken};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::platform_key;
use super::credential::{credential_item, credential_key};
use super::group::{
    self, group_from, group_key, group_member_key, group_member_prefix, groups_of, members_rev,
    plan_members, same_members, user_group_key, Staged,
};
use super::org::{
    change_email, create_member, create_user, delete_member, email_forms_key, membership_from,
    normalized, release_email, touch_user, update_profile, user_by_email, user_from,
};
use super::{
    activity_key, change_once, get_array, in_live_org, live, lost_race, member_key, now, org_key,
    org_pk, query_org, user_key, user_pk, MAX_RACES,
};
use crate::item::{Item, REVISION, TYPE};
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::work::{self, Job};
use crate::TxError;

store! {
    /// SCIM provisioning.
    DynamoScimStore
}

/// The most a user's attributes may take: an item has at most 400 KB.
const MAX_DOCUMENT: usize = 350 * 1024;

/// How many of a removed member's groups fit in the transaction that removes
/// them. They are left right after the rest.
const GROUPS_AT_ONCE: usize = 35;

const OWNER_PROTECTED: &str =
    "owners cannot be demoted, deactivated or removed through SCIM; transfer ownership first";

const USER_NAME_TAKEN: &str = "userName is already in use in this organization";
const EMAIL_TAKEN: &str = "an account with this email already exists";

fn lock_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "SCIMLOCK")
}
pub(crate) fn user_record_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SCIMUSER#{user_id}"))
}
/// Who has a `userName`, by its comparison key.
fn name_sentinel(org_id: Uuid, name_key: &str) -> Key {
    let name = hashed(&[name_key]);
    Key::new(org_pk(org_id), format!("SCIMNAME#{name}"))
}

type Written<T> = Result<T, ScimStoreError>;

fn invalid(message: impl Into<String>) -> ScimStoreError {
    ScimStoreError::InvalidValue(message.into())
}
fn taken(message: &str) -> ScimStoreError {
    ScimStoreError::Uniqueness(message.into())
}

/// Whether the transaction committed; `false` when a condition failed.
fn committed(outcome: Result<(), TxError>) -> Result<bool, Error> {
    match outcome {
        Ok(()) => Ok(true),
        Err(TxError::Condition(_)) => Ok(false),
        Err(TxError::Failed(e)) => Err(e),
    }
}

/// Delete a member's SCIM record, if it is still `record`. For whatever
/// removes a membership.
pub(crate) fn delete_record(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    record: Option<&Item>,
) -> Result<(), Error> {
    let key = user_record_key(org_id, user_id);
    match record {
        Some(record) => {
            let unchanged = Expr::at_revision(record.revision()?);
            tx.delete(table, key, Some(unchanged));
            let name = name_sentinel(org_id, record.str("user_name_key")?);
            tx.delete(table, name, None);
        }
        None => {
            tx.check(table, key, Expr::absent());
        }
    }
    Ok(())
}

/// The `externalId` of each provisioning domain.
fn external_ids(item: &Item) -> Result<Map<String, Value>, Error> {
    Ok(match item.opt_json("external_ids")? {
        Some(Value::Object(ids)) => ids,
        _ => Map::new(),
    })
}
fn external_id(item: &Item, domain: &str) -> Result<Option<String>, Error> {
    let ids = external_ids(item)?;
    Ok(ids.get(domain).and_then(Value::as_str).map(str::to_string))
}
/// Those of `item`, with `domain`'s replaced.
fn with_external_id(
    item: Option<&Item>,
    domain: &str,
    external_id: Option<&str>,
) -> Result<Value, Error> {
    let mut ids = item.map(external_ids).transpose()?.unwrap_or_default();
    match external_id {
        Some(id) => ids.insert(domain.to_string(), id.into()),
        None => ids.remove(domain),
    };
    Ok(Value::Object(ids))
}

fn user_record(
    member: &Item,
    user: &Item,
    record: Option<&Item>,
    domain: &str,
) -> Result<ScimUserRecord, Error> {
    let membership = membership_from(member)?;
    let user_disabled = user.opt_time("disabled_at")?;
    let user = user_from(user)?;
    let provisioned = match record {
        Some(record) => Some(ProvisionedUser {
            user_name: record.str("user_name")?.to_string(),
            document: match record.json("document")? {
                Value::Object(document) => document,
                _ => Map::new(),
            },
            owns_account: record.flag("owns_account")?,
            created_at: record.time("created_at")?,
            updated_at: record.time("updated_at")?,
        }),
        None => None,
    };
    let (external_id, revision) = match record {
        Some(record) => (external_id(record, domain)?, record.revision()?),
        None => (None, 0),
    };
    Ok(ScimUserRecord {
        user_id: membership.user_id,
        email: user.email,
        display_name: user.display_name,
        role: membership.role,
        status: membership.status,
        suspended_at: member.opt_time("suspended_at")?,
        disabled_at: user_disabled,
        member_since: membership.invited_at,
        joined_at: membership.joined_at,
        provisioned,
        external_id,
        groups: Vec::new(),
        revision,
    })
}

fn group_record(item: &Item, domain: &str) -> Result<ScimGroupRecord, Error> {
    let group = group_from(item)?;
    Ok(ScimGroupRecord {
        group_id: group.group_id,
        name: group.name,
        parent_group_id: group.parent_group_id,
        created_at: group.created_at,
        updated_at: item
            .opt_time("scim_updated_at")?
            .unwrap_or(group.created_at),
        external_id: external_id(item, domain)?,
        members: Vec::new(),
        revision: item.opt_int("scim_revision")?.unwrap_or(0),
    })
}

/// Items by the user they are about.
fn by_user(items: Vec<Item>) -> Result<HashMap<Uuid, Item>, Error> {
    items
        .into_iter()
        .map(|item| Ok((item.uuid("user_id")?, item)))
        .collect()
}

/// Owner protection, checked against the role the membership has now.
fn guard_owner(current: Option<Role>, write: &UserWrite) -> Written<()> {
    let is_owner = current == Some(Role::Owner);
    match write.role {
        Some(Role::Owner) if !is_owner => {
            return Err(ScimStoreError::Forbidden(
                "SCIM cannot grant the owner role".into(),
            ))
        }
        Some(Role::SuperAdmin) => return Err(invalid("not an organization role")),
        Some(role) if is_owner && role != Role::Owner => {
            return Err(ScimStoreError::Forbidden(OWNER_PROTECTED.into()))
        }
        _ => {}
    }
    if is_owner && write.active == Some(false) {
        return Err(ScimStoreError::Forbidden(OWNER_PROTECTED.into()));
    }
    Ok(())
}

/// Apply `write.role` and `write.active` to `member`, as it was read.
fn change_member(
    table: &Table,
    tx: &mut Tx,
    member: &Item,
    write: &UserWrite,
) -> Result<UserUpdate, Error> {
    let current = membership_from(member)?.role;
    let suspended = member.opt_time("suspended_at")?.is_some();
    let role = write.role.filter(|role| *role != current);
    let outcome = UserUpdate {
        deactivated: write.active == Some(false) && !suspended,
        reactivated: write.active == Some(true) && suspended,
        password_changed: false,
        role_changed: role.is_some(),
    };
    // Owner protection was decided on the role, the outcome on both.
    let unchanged = Expr::new(if suspended {
        "member_role = :was AND attribute_exists(suspended_at)"
    } else {
        "member_role = :was AND attribute_not_exists(suspended_at)"
    })
    .value(":was", member.str("member_role")?);
    let mut set = Vec::new();
    if role.is_some() {
        set.push("member_role = :role");
    }
    if outcome.deactivated {
        set.push("suspended_at = :now");
    }
    let mut text = String::new();
    if !set.is_empty() {
        text = format!("SET {} ", set.join(", "));
    }
    if outcome.reactivated {
        text += "REMOVE suspended_at";
    }
    if text.is_empty() {
        tx.check(table, member.key()?, unchanged);
        return Ok(outcome);
    }
    let mut update = Expr::new(text);
    if let Some(role) = role {
        update = update.value(":role", role.as_str());
    }
    if outcome.deactivated {
        update = update.value(":now", now());
    }
    tx.update(table, member.key()?, update, Some(unchanged));
    Ok(outcome)
}

impl DynamoScimStore {
    /// Start a write: no other SCIM write to the organization commits between
    /// this and the commit of the returned transaction.
    async fn begin(&self, org_id: Uuid) -> Result<Tx, Error> {
        let lock = self.table.get(lock_key(org_id)).await?;
        let revision = lock.as_ref().map(Item::revision).transpose()?;
        let next = revision.unwrap_or(0) + 1;
        let moved = Expr::new(format!("SET {TYPE} = :lock, {REVISION} = :next"))
            .value(":lock", "scim_lock")
            .value(":next", next);
        let unchanged = match revision {
            Some(revision) => Expr::at_revision(revision),
            None => Expr::absent(),
        };
        let mut tx = Tx::new();
        tx.update(&self.table, lock_key(org_id), moved, Some(unchanged));
        tx.check(&self.table, org_key(org_id), Expr::live());
        Ok(tx)
    }

    /// Whether `key` is the `userName` of someone other than `except`: of a
    /// provisioned member, or as the account email of one who is not.
    async fn user_name_taken(
        &self,
        org_id: Uuid,
        key: &str,
        except: Option<Uuid>,
    ) -> Result<bool, Error> {
        let (named, account) = tokio::try_join!(
            self.table.get(name_sentinel(org_id, key)),
            user_by_email(&self.table, key)
        )?;
        if let Some(named) = named {
            if Some(named.uuid("user_id")?) != except {
                return Ok(true);
            }
        }
        let Some(account) = account else {
            return Ok(false);
        };
        let user_id = account.uuid("user_id")?;
        if Some(user_id) == except || normalized(account.str("email")?) != key {
            return Ok(false);
        }
        let keys = [
            member_key(org_id, user_id),
            user_record_key(org_id, user_id),
        ];
        let [member, record] = get_array(&self.table, keys).await?;
        Ok(member.is_some() && record.is_none())
    }

    /// Whether the account belongs to any organization besides `org_id`.
    /// Read the account first and make the write conditional on its revision:
    /// joining an organization moves it.
    async fn member_elsewhere(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        let mut others = Vec::new();
        for pointer in self.table.query(&user_pk(user_id), "ORG#").await? {
            let other = pointer.uuid("org_id")?;
            if other != org_id {
                others.push(org_key(other));
            }
        }
        for org in self.table.get_many(&others).await? {
            if live(org)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Write a member's SCIM record, now `current`, and its name.
    fn put_record(
        &self,
        tx: &mut Tx,
        org_id: Uuid,
        user_id: Uuid,
        current: Option<&Item>,
        write: &UserWrite,
        owns_account: bool,
    ) -> Written<()> {
        let document = Value::Object(write.document.clone());
        if document.to_string().len() > MAX_DOCUMENT {
            return Err(invalid(
                "the attributes of this User are too large to store (at most 350 KB)",
            ));
        }
        let at = now();
        let (revision, created_at, unchanged) = match current {
            Some(item) => {
                let revision = item.revision()?;
                let unchanged = Expr::at_revision(revision);
                (revision + 1, item.time("created_at")?, unchanged)
            }
            None => (1, at, Expr::absent()),
        };
        let external = with_external_id(current, &write.domain, write.external_id.as_deref())?;
        let record = Item::new(user_record_key(org_id, user_id), "scim_user")
            .with(REVISION, revision)
            .with("user_id", user_id)
            .with("user_name", write.user_name.as_str())
            .with("user_name_key", write.user_name_key.as_str())
            .with("document", &document)
            .with("owns_account", owns_account)
            .with("external_ids", &external)
            .with("created_at", created_at)
            .with("updated_at", at);
        tx.put(&self.table, record, Some(unchanged));
        let old = current.map(|item| item.str("user_name_key")).transpose()?;
        if old != Some(write.user_name_key.as_str()) {
            if let Some(old) = old {
                tx.delete(&self.table, name_sentinel(org_id, old), None);
            }
            let name = Item::new(
                name_sentinel(org_id, &write.user_name_key),
                "scim_user_name",
            )
            .with("user_id", user_id);
            tx.put(&self.table, name, Some(Expr::absent()));
        }
        Ok(())
    }

    async fn try_create_user(
        &self,
        org_id: Uuid,
        write: &UserWrite,
    ) -> Written<Option<CreatedUser>> {
        let email = write.account_email.as_deref().ok_or_else(|| {
            invalid("a new User needs an email address: give emails, or an email-shaped userName")
        })?;
        let table = &self.table;
        let mut tx = self.begin(org_id).await?;
        let account = user_by_email(table, email).await?;
        let account = account.map(|user| user.uuid("user_id")).transpose()?;
        if self
            .user_name_taken(org_id, &write.user_name_key, account)
            .await?
        {
            return Err(taken(USER_NAME_TAKEN));
        }
        let role = write.role.unwrap_or(Role::Member);
        let suspended_at = (write.active == Some(false)).then(now);
        let active = MemberStatus::Active;
        let created = match account {
            Some(user_id) => {
                if write.password_hash.is_some() {
                    return Err(ScimStoreError::Mutability(
                        "an account with this email already exists and is not managed by this \
                         organization: its password cannot be set through SCIM"
                            .into(),
                    ));
                }
                let keys = [
                    member_key(org_id, user_id),
                    user_record_key(org_id, user_id),
                ];
                let [member, record] = get_array(table, keys).await?;
                match (&member, record) {
                    (Some(_), Some(_)) => {
                        return Err(taken(
                            "a User with this email already exists in this organization",
                        ))
                    }
                    (Some(member), None) => {
                        guard_owner(Some(membership_from(member)?.role), write)?;
                        change_member(table, &mut tx, member, write)?;
                    }
                    (None, _) => {
                        guard_owner(None, write)?;
                        create_member(table, &mut tx, org_id, user_id, role, active, suspended_at)?;
                        touch_user(table, &mut tx, user_id);
                    }
                }
                self.put_record(&mut tx, org_id, user_id, None, write, false)?;
                CreatedUser {
                    user_id,
                    account_created: false,
                }
            }
            None => {
                guard_owner(None, write)?;
                let user_id = Uuid::now_v7();
                let name = write.account_display_name.as_deref();
                create_user(table, &mut tx, user_id, email, name).await?;
                if let Some(hash) = &write.password_hash {
                    tx.put(table, credential_item(user_id, hash), None);
                }
                create_member(table, &mut tx, org_id, user_id, role, active, suspended_at)?;
                self.put_record(&mut tx, org_id, user_id, None, write, true)?;
                CreatedUser {
                    user_id,
                    account_created: true,
                }
            }
        };
        Ok(self.finish(org_id, tx).await?.then_some(created))
    }

    /// Commit; `false` to start again. An error when the organization is
    /// gone, which starting again would not change.
    async fn finish(&self, org_id: Uuid, tx: Tx) -> Result<bool, Error> {
        if committed(self.table.commit(tx).await)? {
            return Ok(true);
        }
        if live(self.table.get(org_key(org_id)).await?)?.is_none() {
            return Err(Error::Database(
                "the organization does not exist".to_string(),
            ));
        }
        Ok(false)
    }

    async fn try_update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Written<Option<UserUpdate>> {
        let table = &self.table;
        let mut tx = self.begin(org_id).await?;
        let keys = [
            member_key(org_id, user_id),
            user_key(user_id),
            org_key(org_id),
            user_record_key(org_id, user_id),
        ];
        let [member, user, org, record] = get_array(table, keys).await?;
        let (Some(member), Some(user), Some(_)) = (member, user, live(org)?) else {
            return Err(ScimStoreError::NotFound);
        };
        let revision = record.as_ref().map_or(Ok(0), Item::revision)?;
        if revision != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        guard_owner(Some(membership_from(&member)?.role), write)?;
        if self
            .user_name_taken(org_id, &write.user_name_key, Some(user_id))
            .await?
        {
            return Err(taken(USER_NAME_TAKEN));
        }
        let owns_account = match &record {
            Some(record) => record.flag("owns_account")?,
            None => false,
        };
        let exclusive = owns_account && !self.member_elsewhere(org_id, user_id).await?;
        if write.password_hash.is_some() && !exclusive {
            return Err(ScimStoreError::Mutability(
                "the password can only be set for an account this organization provisioned and \
                 that belongs to no other organization"
                    .into(),
            ));
        }
        self.put_record(
            &mut tx,
            org_id,
            user_id,
            record.as_ref(),
            write,
            owns_account,
        )?;
        let mut outcome = change_member(table, &mut tx, &member, write)?;
        if let Some(hash) = &write.password_hash {
            tx.put(table, credential_item(user_id, hash), None);
            outcome.password_changed = true;
        }
        if exclusive {
            let old = user.str("email")?;
            let email = write.account_email.as_deref().unwrap_or(old);
            if normalized(email) != normalized(old) && user_by_email(table, email).await?.is_some()
            {
                return Err(taken(EMAIL_TAKEN));
            }
            let name = write.account_display_name.as_deref();
            update_profile(table, &mut tx, user_id, user.revision()?, email, name);
            change_email(table, &mut tx, user_id, old, email);
        }
        Ok(committed(table.commit(tx).await)?.then_some(outcome))
    }

    async fn try_delete_user(&self, org_id: Uuid, user_id: Uuid) -> Written<Option<DeletedUser>> {
        let table = &self.table;
        let mut tx = self.begin(org_id).await?;
        let keys = [
            member_key(org_id, user_id),
            user_key(user_id),
            org_key(org_id),
            user_record_key(org_id, user_id),
        ];
        let [member, user, org, record] = get_array(table, keys).await?;
        let (Some(member), Some(user), Some(_)) = (member, user, live(org)?) else {
            return Err(ScimStoreError::NotFound);
        };
        if membership_from(&member)?.role == Role::Owner {
            return Err(ScimStoreError::Forbidden(OWNER_PROTECTED.into()));
        }
        let owns_account = match &record {
            Some(record) => record.flag("owns_account")?,
            None => false,
        };
        let account_deleted = owns_account && !self.member_elsewhere(org_id, user_id).await?;
        // Not made an owner meanwhile.
        let same_role = Expr::new("member_role = :was").value(":was", member.str("member_role")?);
        delete_member(table, &mut tx, org_id, user_id, same_role);
        delete_record(table, &mut tx, org_id, user_id, record.as_ref())?;
        let groups = groups_of(table, org_id, user_id).await?;
        for group in groups.iter().take(GROUPS_AT_ONCE) {
            let (id, rev) = (group.uuid("group_id")?, members_rev(group)?);
            tx.delete(table, group_member_key(org_id, id, rev, user_id), None);
            tx.delete(table, user_group_key(org_id, user_id, id), None);
        }
        let work = if account_deleted {
            // The account, and what must not outlive it for a moment. The
            // rest is found from the user's items.
            let unchanged = Expr::at_revision(user.revision()?);
            tx.delete(table, user_key(user_id), Some(unchanged));
            release_email(table, &mut tx, user_id, user.str("email")?);
            tx.delete(table, credential_key(user_id), None);
            tx.delete(table, platform_key(user_id), None);
            tx.delete(table, activity_key(org_id, user_id), None);
            Some(work::enqueue(table, &mut tx, Job::DeleteUser(user_id)))
        } else if groups.len() > GROUPS_AT_ONCE {
            let job = Job::LeaveGroups(org_id, user_id, now());
            Some(work::enqueue(table, &mut tx, job))
        } else {
            None
        };
        if !committed(table.commit(tx).await)? {
            return Ok(None);
        }
        if let Some(work) = work {
            work::finish_now(table, &work).await;
        }
        Ok(Some(DeletedUser { account_deleted }))
    }

    /// `members`, each once; an error when one is not a member of the
    /// organization.
    async fn checked_members(&self, org_id: Uuid, members: &[Uuid]) -> Written<Vec<Uuid>> {
        let mut seen = HashSet::new();
        let members: Vec<Uuid> = members
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .collect();
        let keys: Vec<Key> = members.iter().map(|id| member_key(org_id, *id)).collect();
        let found = self.table.get_many(&keys).await?;
        if let Some((missing, _)) = members.iter().zip(&found).find(|(_, m)| m.is_none()) {
            return Err(invalid(format!(
                "member {missing} is not a User of this organization"
            )));
        }
        Ok(members)
    }

    /// An error when another group has this name.
    async fn free_group_name(&self, org_id: Uuid, name: &str, except: Option<Uuid>) -> Written<()> {
        let wanted = name.to_lowercase();
        for item in query_org(&self.table, org_id, "GROUP#").await? {
            let Some(group) = live(Some(item))? else {
                continue;
            };
            let other = Some(group.uuid("group_id")?) != except;
            if other && group.str("name")?.to_lowercase() == wanted {
                return Err(taken("a Group with this displayName already exists"));
            }
        }
        Ok(())
    }

    async fn try_create_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        write: &GroupWrite,
        staged: &mut Option<Staged>,
    ) -> Written<Option<()>> {
        let table = &self.table;
        let mut tx = self.begin(org_id).await?;
        self.free_group_name(org_id, &write.display_name, None)
            .await?;
        let members = self.checked_members(org_id, &write.members).await?;
        let ids = (org_id, group_id);
        let (rev, _) = plan_members(table, &mut tx, ids, None, &members, 1, staged).await?;
        let external = with_external_id(None, &write.domain, write.external_id.as_deref())?;
        let group = group::new_group(org_id, group_id, &write.display_name, None, &rev);
        let at = group.time("created_at")?;
        let group = group
            .with("scim_revision", 1)
            .with("scim_updated_at", at)
            .with("external_ids", &external);
        tx.put(table, group, Some(Expr::absent()));
        Ok(self.finish(org_id, tx).await?.then_some(()))
    }

    async fn try_update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
        staged: &mut Option<Staged>,
    ) -> Written<Option<()>> {
        let table = &self.table;
        let mut tx = self.begin(org_id).await?;
        let keys = [group_key(org_id, group_id), org_key(org_id)];
        let [group, org] = get_array(table, keys).await?;
        let (Some(group), Some(_)) = (live(group)?, live(org)?) else {
            return Err(ScimStoreError::NotFound);
        };
        let revision = group.opt_int("scim_revision")?.unwrap_or(0);
        if revision != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        self.free_group_name(org_id, &write.display_name, Some(group_id))
            .await?;
        let members = self.checked_members(org_id, &write.members).await?;
        let rev = members_rev(&group)?;
        let ids = (org_id, group_id);
        let (new_rev, replaced) =
            plan_members(table, &mut tx, ids, Some(rev), &members, 1, staged).await?;
        let external = with_external_id(Some(&group), &write.domain, write.external_id.as_deref())?;
        let update = Expr::new(
            "SET #name = :name, members_rev = :new_rev, scim_revision = :scim_revision, \
             scim_updated_at = :now, external_ids = :external",
        )
        .name("#name", "name")
        .value(":name", write.display_name.as_str())
        .value(":new_rev", new_rev.as_str())
        .value(":scim_revision", revision + 1)
        .value(":now", now())
        .value(":external", &external);
        tx.update(table, group.key()?, update, Some(same_members(rev)));
        if !committed(table.commit(tx).await)? {
            return Ok(None);
        }
        if let Some(work) = replaced {
            work::finish_now(table, &work).await;
        }
        Ok(Some(()))
    }

    async fn try_delete_group(&self, org_id: Uuid, group_id: Uuid) -> Written<Option<()>> {
        let mut tx = self.begin(org_id).await?;
        let mut found = None;
        let mut has_children = false;
        for item in query_org(&self.table, org_id, "GROUP#").await? {
            let Some(item) = live(Some(item))? else {
                continue;
            };
            has_children |= item.opt_uuid("parent_group_id")? == Some(group_id);
            if item.uuid("group_id")? == group_id {
                found = Some(item);
            }
        }
        let group = found.ok_or(ScimStoreError::NotFound)?;
        if has_children {
            return Err(ScimStoreError::Conflict(
                "this group has sub-groups (managed outside SCIM); remove them first".into(),
            ));
        }
        // Creating a sub-group moves the revision.
        let revision = group.revision()?;
        let work = group::delete(&self.table, &mut tx, org_id, group_id, revision);
        if !committed(self.table.commit(tx).await)? {
            return Ok(None);
        }
        work::finish_now(&self.table, &work).await;
        Ok(Some(()))
    }
}

/// Try `$attempt` until it answers something other than `None`: another write
/// came first.
macro_rules! retry {
    ($what:literal, $attempt:expr) => {{
        let mut races = 0;
        loop {
            match $attempt.await {
                Ok(Some(done)) => break Ok(done),
                Ok(None) if races < MAX_RACES => backoff(races).await,
                Ok(None) => break Err(lost_race($what).into()),
                Err(e) => break Err(e),
            }
            races += 1;
        }
    }};
}

impl DynamoScimStore {
    /// Every member that still has an account, and the SCIM records.
    async fn users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error> {
        let table = &self.table;
        let (members, records, (names, group_members)) = tokio::try_join!(
            query_org(table, org_id, "MEMBER#"),
            query_org(table, org_id, "SCIMUSER#"),
            self.groups_and_members(org_id, "GROUP#", "GM#"),
        )?;
        let records = by_user(records)?;
        let mut of_user: HashMap<Uuid, Vec<(Uuid, String)>> = HashMap::new();
        for item in &group_members {
            if let Some((group_id, group)) = current_group(item, &names)? {
                let name = group.str("name")?.to_string();
                of_user
                    .entry(item.uuid("user_id")?)
                    .or_default()
                    .push((group_id, name));
            }
        }
        let keys = members
            .iter()
            .map(|m| Ok(user_key(m.uuid("user_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let accounts = table.get_many(&keys).await?;
        let mut users = Vec::with_capacity(members.len());
        for (member, account) in members.iter().zip(&accounts) {
            let Some(account) = account else { continue };
            let user_id = member.uuid("user_id")?;
            let mut user = user_record(member, account, records.get(&user_id), domain)?;
            user.groups = of_user.remove(&user_id).unwrap_or_default();
            sort_groups(&mut user.groups);
            users.push(user);
        }
        users.sort_by_key(|u| (u.member_since, u.user_id));
        Ok(users)
    }

    /// The members of groups, by group, oldest first: those that are still
    /// members of the organization.
    async fn members_of(
        &self,
        org_id: Uuid,
        items: Vec<Item>,
        groups: &HashMap<Uuid, Item>,
    ) -> Result<HashMap<Uuid, Vec<GroupMember>>, Error> {
        let mut entries = Vec::with_capacity(items.len());
        for item in &items {
            if let Some((group_id, _)) = current_group(item, groups)? {
                entries.push((item.time("added_at")?, item.uuid("user_id")?, group_id));
            }
        }
        entries.sort();
        let ids: HashSet<Uuid> = entries.iter().map(|(_, id, _)| *id).collect();
        let ids: Vec<Uuid> = ids.into_iter().collect();
        let keys = |key: fn(Uuid, Uuid) -> Key| -> Vec<Key> {
            ids.iter().map(|id| key(org_id, *id)).collect()
        };
        let (member_keys, record_keys) = (keys(member_key), keys(user_record_key));
        let user_keys: Vec<Key> = ids.iter().map(|id| user_key(*id)).collect();
        let (members, records, users) = tokio::try_join!(
            self.table.get_many(&member_keys),
            self.table.get_many(&record_keys),
            self.table.get_many(&user_keys),
        )?;
        let mut display = HashMap::new();
        for (((id, member), record), user) in ids.iter().zip(members).zip(records).zip(users) {
            let (Some(_), Some(user)) = (member, user) else {
                continue;
            };
            let name = match &record {
                Some(record) => record.str("user_name")?,
                None => user.str("email")?,
            };
            display.insert(*id, name.to_string());
        }
        let mut of_group: HashMap<Uuid, Vec<GroupMember>> = HashMap::new();
        for (_, user_id, group_id) in entries {
            if let Some(display) = display.get(&user_id) {
                of_group.entry(group_id).or_default().push(GroupMember {
                    user_id,
                    display: display.clone(),
                });
            }
        }
        Ok(of_group)
    }

    /// The groups under a prefix, by id, and the member items under another.
    /// They are read one after the other: if a member list was replaced in
    /// between, read again.
    async fn groups_and_members(
        &self,
        org_id: Uuid,
        group_prefix: &str,
        member_prefix: &str,
    ) -> Result<(HashMap<Uuid, Item>, Vec<Item>), Error> {
        let mut before = live_groups(query_org(&self.table, org_id, group_prefix).await?)?;
        for attempt in 0..MAX_RACES {
            let items = query_org(&self.table, org_id, member_prefix).await?;
            let after = live_groups(query_org(&self.table, org_id, group_prefix).await?)?;
            let mut replaced = false;
            for (id, group) in &after {
                replaced |= match before.get(id) {
                    Some(old) => members_rev(old)? != members_rev(group)?,
                    // Created meanwhile: its members may be missing.
                    None => true,
                };
            }
            if !replaced {
                return Ok((after, items));
            }
            before = after;
            backoff(attempt).await;
        }
        Err(lost_race("groups"))
    }

    async fn group_records(
        &self,
        org_id: Uuid,
        domain: &str,
        only: Option<Uuid>,
    ) -> Result<Vec<ScimGroupRecord>, Error> {
        let (group_prefix, member_prefix) = match only {
            Some(id) => (format!("GROUP#{id}"), group_member_prefix(id)),
            None => ("GROUP#".to_string(), "GM#".to_string()),
        };
        let (found, items) = self
            .groups_and_members(org_id, &group_prefix, &member_prefix)
            .await?;
        let mut members = self.members_of(org_id, items, &found).await?;
        let mut groups = Vec::with_capacity(found.len());
        for (id, group) in &found {
            let mut group = group_record(group, domain)?;
            group.members = members.remove(id).unwrap_or_default();
            groups.push(group);
        }
        groups.sort_by_key(|g| (g.created_at, g.group_id));
        Ok(groups)
    }
}

fn live_groups(items: Vec<Item>) -> Result<HashMap<Uuid, Item>, Error> {
    let mut groups = HashMap::new();
    for item in items {
        if let Some(group) = live(Some(item))? {
            groups.insert(group.uuid("group_id")?, group);
        }
    }
    Ok(groups)
}

/// The group a member item counts for: the one it names, if that still has
/// the item's revision of the member list.
fn current_group<'a>(
    member: &Item,
    groups: &'a HashMap<Uuid, Item>,
) -> Result<Option<(Uuid, &'a Item)>, Error> {
    let group_id = member.uuid("group_id")?;
    let Some(group) = groups.get(&group_id) else {
        return Ok(None);
    };
    let current = member.str("members_rev")? == members_rev(group)?;
    Ok(current.then_some((group_id, group)))
}

fn sort_groups(groups: &mut [(Uuid, String)]) {
    groups.sort_by(|a, b| (&a.1, a.0).cmp(&(&b.1, b.0)));
}

#[async_trait]
impl ScimStore for DynamoScimStore {
    async fn list_users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error> {
        self.users(org_id, domain).await
    }

    async fn find_users(
        &self,
        org_id: Uuid,
        domain: &str,
        hint: &UserHint,
    ) -> Result<Vec<ScimUserRecord>, Error> {
        let table = &self.table;
        let ids: HashSet<Uuid> = match hint {
            UserHint::Id(id) => HashSet::from([*id]),
            UserHint::UserName(name) => {
                let Some(key) = user_name_key(name) else {
                    return self.users(org_id, domain).await;
                };
                // Someone provisioned with this name, or a member who is not,
                // and goes by their email.
                let email = fold(name, false);
                let (named, account, other_forms) = tokio::try_join!(
                    table.get(name_sentinel(org_id, &key)),
                    user_by_email(table, &email),
                    table.get(email_forms_key())
                )?;
                if other_forms.is_some() {
                    return self.users(org_id, domain).await;
                }
                let found = [named, account].into_iter().flatten();
                found
                    .map(|item| item.uuid("user_id"))
                    .collect::<Result<_, _>>()?
            }
        };
        let mut users = Vec::new();
        for id in ids {
            users.extend(self.get_user(org_id, domain, id).await?);
        }
        users.sort_by_key(|u| (u.member_since, u.user_id));
        Ok(users)
    }

    async fn get_user(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Uuid,
    ) -> Result<Option<ScimUserRecord>, Error> {
        let keys = [
            member_key(org_id, user_id),
            user_key(user_id),
            org_key(org_id),
            user_record_key(org_id, user_id),
        ];
        let [member, user, org, record] = get_array(&self.table, keys).await?;
        let (Some(member), Some(user), Some(_)) = (member, user, live(org)?) else {
            return Ok(None);
        };
        let mut found = user_record(&member, &user, record.as_ref(), domain)?;
        for group in groups_of(&self.table, org_id, user_id).await? {
            let name = group.str("name")?.to_string();
            found.groups.push((group.uuid("group_id")?, name));
        }
        sort_groups(&mut found.groups);
        Ok(Some(found))
    }

    async fn create_user(&self, org_id: Uuid, write: &UserWrite) -> Written<CreatedUser> {
        retry!("SCIM users", self.try_create_user(org_id, write))
    }

    async fn update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Written<UserUpdate> {
        retry!(
            "SCIM users",
            self.try_update_user(org_id, user_id, expected_revision, write)
        )
    }

    async fn delete_user(&self, org_id: Uuid, user_id: Uuid) -> Written<DeletedUser> {
        retry!("SCIM users", self.try_delete_user(org_id, user_id))
    }

    async fn list_groups(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimGroupRecord>, Error> {
        self.group_records(org_id, domain, None).await
    }

    async fn find_groups(
        &self,
        org_id: Uuid,
        domain: &str,
        hint: &GroupHint,
    ) -> Result<Vec<ScimGroupRecord>, Error> {
        let ids = match hint {
            GroupHint::Id(id) => vec![*id],
            GroupHint::DisplayName(name) => {
                let wanted = fold(name, false);
                let mut ids = Vec::new();
                for group in query_org(&self.table, org_id, "GROUP#").await? {
                    if fold(group.str("name")?, false) == wanted {
                        ids.push(group.uuid("group_id")?);
                    }
                }
                ids
            }
        };
        let mut groups = Vec::new();
        for id in ids {
            groups.extend(self.get_group(org_id, domain, id).await?);
        }
        groups.sort_by_key(|g| (g.created_at, g.group_id));
        Ok(groups)
    }

    async fn get_group(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupRecord>, Error> {
        let mut found = self.group_records(org_id, domain, Some(group_id)).await?;
        Ok(found.pop())
    }

    async fn create_group(&self, org_id: Uuid, write: &GroupWrite) -> Written<Uuid> {
        let group_id = Uuid::now_v7();
        let mut staged = None;
        let created = retry!(
            "SCIM groups",
            self.try_create_group(org_id, group_id, write, &mut staged)
        );
        if created.is_err() {
            group::abandon(&self.table, staged).await;
        }
        created.map(|()| group_id)
    }

    async fn update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
    ) -> Written<()> {
        let mut staged = None;
        let updated = retry!(
            "SCIM groups",
            self.try_update_group(org_id, group_id, expected_revision, write, &mut staged)
        );
        if updated.is_err() {
            group::abandon(&self.table, staged).await;
        }
        updated
    }

    async fn delete_group(&self, org_id: Uuid, group_id: Uuid) -> Written<()> {
        retry!("SCIM groups", self.try_delete_group(org_id, group_id))
    }
}

/// Take a user out of the groups of an organization they were added to until
/// `before`. The transaction that removed the membership did the first ones.
pub(crate) async fn leave_groups(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
    before: DateTime<Utc>,
) -> Result<(), Error> {
    for attempt in 0..MAX_RACES {
        let mut raced = false;
        for group in groups_of(table, org_id, user_id).await? {
            let (id, rev) = (group.uuid("group_id")?, members_rev(&group)?);
            let mut tx = Tx::new();
            let group = tx.check(table, group.key()?, same_members(rev));
            let old = Expr::new("added_at <= :before").value(":before", before);
            let key = group_member_key(org_id, id, rev, user_id);
            tx.delete(table, key, Some(old));
            tx.delete(table, user_group_key(org_id, user_id, id), None);
            match table.commit(tx).await {
                Ok(()) => {}
                Err(e) if e.failed_at(group) => raced = true,
                // Added again since, or left already.
                Err(TxError::Condition(_)) => {}
                Err(TxError::Failed(e)) => return Err(e),
            }
        }
        if !raced {
            return Ok(());
        }
        backoff(attempt).await;
    }
    Err(lost_race("groups"))
}

// ── tokens ───────────────────────────────────────────────────────────────

/// Not in the organization's partition: a use is recorded by id alone.
fn token_key(token_id: Uuid) -> Key {
    Key::meta(format!("SCIMTOKEN#{token_id}"))
}
fn token_hash_key(token_hash: &str) -> Key {
    Key::meta(format!("SCIMTOKENHASH#{token_hash}"))
}

/// The keys a token has outside its organization's partition, from its
/// pointer there.
pub(crate) fn token_keys(pointer: &Item) -> Result<[Key; 2], Error> {
    Ok([
        token_key(pointer.uuid("token_id")?),
        token_hash_key(pointer.str("token_hash")?),
    ])
}

fn token_from(item: &Item) -> Result<ScimToken, Error> {
    Ok(ScimToken {
        token_id: item.uuid("token_id")?,
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        provisioning_domain: item.str("provisioning_domain")?.to_string(),
        read_only: item.flag("read_only")?,
        created_by: item.opt_uuid("created_by")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        last_used_at: item.opt_time("last_used_at")?,
        revoked_at: item.opt_time("revoked_at")?,
    })
}

#[async_trait]
impl ScimTokenStore for DynamoScimStore {
    async fn create_token(&self, new: &NewScimToken) -> Result<ScimToken, Error> {
        let token_id = Uuid::now_v7();
        let item = Item::new(token_key(token_id), "scim_token")
            .with("token_id", token_id)
            .with("org_id", new.org_id)
            .with("name", new.name.as_str())
            .with("provisioning_domain", new.provisioning_domain.as_str())
            .with("read_only", new.read_only)
            .with_opt("created_by", new.created_by)
            .with("created_at", now())
            .with("expires_at", new.expires_at);
        let token = token_from(&item)?;
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(new.org_id), Expr::live());
        tx.put(&self.table, item, Some(Expr::absent()));
        for key in [
            token_hash_key(&new.token_hash),
            Key::new(org_pk(new.org_id), format!("SCIMTOKEN#{token_id}")),
        ] {
            let pointer = Item::new(key, "scim_token_pointer")
                .with("token_id", token_id)
                .with("token_hash", new.token_hash.as_str());
            tx.put(&self.table, pointer, Some(Expr::absent()));
        }
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist, or the token is taken"))?;
        Ok(token)
    }

    async fn list_tokens(&self, org_id: Uuid) -> Result<Vec<ScimToken>, Error> {
        let pointers = query_org(&self.table, org_id, "SCIMTOKEN#").await?;
        let keys = pointers
            .iter()
            .map(|p| Ok(token_key(p.uuid("token_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut tokens = items
            .iter()
            .flatten()
            .map(token_from)
            .collect::<Result<Vec<_>, _>>()?;
        tokens.sort_by_key(|t| std::cmp::Reverse((t.created_at, t.token_id)));
        Ok(tokens)
    }

    async fn revoke_token(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let revoked = Expr::new("SET revoked_at = :now").value(":now", now());
        let usable =
            Expr::new("org_id = :org AND attribute_not_exists(revoked_at)").value(":org", org_id);
        change_once(&self.table, token_key(token_id), revoked, usable).await
    }

    async fn find_token(&self, token_hash: &str) -> Result<Option<ScimToken>, Error> {
        let Some(pointer) = self.table.get(token_hash_key(token_hash)).await? else {
            return Ok(None);
        };
        let token = self.table.get(token_key(pointer.uuid("token_id")?)).await?;
        let token = in_live_org(&self.table, token).await?;
        token.as_ref().map(token_from).transpose()
    }

    async fn touch_token(&self, token_id: Uuid) -> Result<(), Error> {
        let at = now();
        let used = Expr::new("SET last_used_at = :now").value(":now", at);
        let stale = Expr::new(
            "attribute_exists(pk) AND \
             (attribute_not_exists(last_used_at) OR last_used_at < :stale)",
        )
        .value(":stale", at - Duration::minutes(5));
        self.table
            .update(token_key(token_id), used, Some(stale))
            .await?;
        Ok(())
    }
}
