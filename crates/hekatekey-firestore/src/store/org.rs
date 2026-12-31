//! Organizations, accounts and memberships.
//!
//! Every write to a membership, a group or a member of a group goes through
//! [`authorization_changed`]. It writes to the organization, so these writes
//! happen one after the other, and none can add something to an organization
//! that is being deleted.

use std::collections::HashMap;

use crate::collection::ReturnDocument;
use async_trait::async_trait;
use bson::{doc, Document};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::org_store::{
    check_email, one_organization_only, validate_timezone, Membership, Organization,
    OrganizationStore, User,
};
use hekatekey_identity::role::{normalize_role, MemberStatus, Role};
use hekatekey_identity::rules::{validate_transfer_ownership, MemberStanding};
use hekatekey_identity::scim::precis::user_name_key;
use uuid::Uuid;

use super::oidc::org_slug_value;
use super::scim::delete_scim_user;
use super::{
    directory, of_one_moment, owners, password_reset, required_actions, session, BROKER_LINKS,
    CREDENTIALS, FEDERATED_IDENTITIES, GROUP_MEMBERS, KEYCLOAK_ROLE_MAPPINGS, MEMBERSHIPS,
    MEMBER_REQUIRED_ACTIONS, MFA, ORGANIZATIONS, PLATFORM_ADMINS, SAML_LINKS, SCIM_USERS, USERS,
    USER_ATTRIBUTES, USER_NOT_BEFORE,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::{hashed, Unique, UNIQUE};
use crate::value::{now, uuid, uuids, Fields, IN};
use crate::work::{Job, Pending};

#[derive(Clone, Debug)]
pub struct FirestoreOrganizationStore {
    db: Db,
}

fn organization_from(document: &Document) -> Result<Organization, Error> {
    Ok(Organization {
        org_id: document.uuid("_id")?,
        name: document.text("name")?,
        timezone: document.text("timezone")?,
        created_at: document.at("created_at")?,
    })
}

pub(super) fn user_from(document: &Document) -> Result<User, Error> {
    Ok(User {
        user_id: document.uuid("_id")?,
        email: document.opt_text("email")?,
        display_name: document.opt_text("display_name")?,
        created_at: document.at("created_at")?,
    })
}

pub(super) fn membership_from(document: &Document) -> Result<Membership, Error> {
    let status = match document.text("status")?.as_str() {
        "pending" => MemberStatus::Pending,
        "active" => MemberStatus::Active,
        other => {
            return Err(Error::Internal(format!(
                "membership: unrecognized status {other:?}"
            )))
        }
    };
    Ok(Membership {
        org_id: document.uuid("org_id")?,
        user_id: document.uuid("user_id")?,
        role: normalize_role(&document.text("role")?),
        status,
        invited_at: document.at("invited_at")?,
        joined_at: document.opt_at("joined_at")?,
    })
}

pub(super) fn member_id(org_id: Uuid, user_id: Uuid) -> String {
    format!("{org_id}:{user_id}")
}

pub(crate) fn no_org(org_id: Uuid) -> Error {
    Error::not_found("Organization", org_id.to_string())
}

pub(crate) fn no_user(user_id: Uuid) -> Error {
    Error::not_found("User", user_id.to_string())
}

pub(super) fn no_member(org_id: Uuid, user_id: Uuid) -> Error {
    Error::not_found("Membership", format!("{org_id}/{user_id}"))
}

/// End the sign-ins in progress of the account, part of a transaction that
/// takes away what they proved: they count from later. The time never moves
/// back, whatever this server's clock says. Returns whether the account exists.
pub(crate) async fn end_sign_ins(tx: &mut Tx, user_id: Uuid) -> Result<bool, TxError> {
    let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
        return Ok(false);
    };
    let at = first_after(now(), user.opt_at("sign_ins_since")?);
    let ended = doc! { "$set": { "sign_ins_since": micros(at) }, "$inc": { "rev": 1_i64 } };
    tx.update(USERS, uuid(user_id), ended).await
}

/// How emails are compared.
pub(crate) fn normalized(email: &str) -> String {
    email.to_lowercase()
}

pub(super) fn email_value<'a>(normalized: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "email",
        value: normalized,
    }
}

/// The account document with `email`, read with Firestore's strong consistency.
pub(super) async fn find_user_by_email(db: &Db, email: &str) -> Result<Option<Document>, Error> {
    let wanted = normalized(email);
    let value = [wanted.as_str()];
    email_value(&value)
        .find(db, USERS, |user| {
            Ok(user.opt_text("email")?.as_deref().map(normalized).as_ref() == Some(&wanted))
        })
        .await
}

/// The name of a member in an organization, by its [`user_name_key`].
pub(super) fn user_name_value<'a>(org_and_key: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "user_name",
        value: org_and_key,
    }
}

/// Conflict with every transaction that takes the same string, as an email or
/// as a user name, in any organization: one may not be the other's.
pub(super) async fn lock_login(tx: &mut Tx, login: &str) -> Result<(), TxError> {
    match user_name_key(login) {
        Some(key) => tx.lock(&format!("login:{}", hashed(&[&key]))).await,
        // It cannot be a user name.
        None => Ok(()),
    }
}

/// Mark that who may do what in the organization changes, and conflict with
/// every other such change. Fails when there is no such organization.
pub(crate) async fn authorization_changed(tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
    let changed = doc! { "$set": { "authz_rev": uuid(Uuid::new_v4()) } };
    if tx.update(ORGANIZATIONS, uuid(org_id), changed).await? {
        Ok(())
    } else {
        Err(no_org(org_id).into())
    }
}

pub(crate) async fn create_org(
    tx: &mut Tx,
    org_id: Uuid,
    name: &str,
) -> Result<Organization, TxError> {
    let taken = || Error::Database("the organization id is taken".into());
    if Job::Organization(org_id).is_pending(tx).await? {
        return Err(taken().into());
    }
    let organization = Organization {
        org_id,
        name: name.to_string(),
        timezone: "UTC".to_string(),
        created_at: now(),
    };
    let document = doc! {
        "_id": uuid(org_id),
        "name": name,
        "timezone": &organization.timezone,
        "created_at": micros(organization.created_at),
        "authz_rev": uuid(Uuid::new_v4()),
    };
    tx.insert_new(ORGANIZATIONS, document, taken).await?;
    Ok(organization)
}

/// Create the account, or replace its email and name. The answer is `taken`
/// when the email is that of another account.
pub(crate) async fn put_user(
    tx: &mut Tx,
    user_id: Uuid,
    email: Option<&str>,
    display_name: Option<&str>,
    taken: fn() -> Error,
) -> Result<User, TxError> {
    let id = uuid(user_id);
    let mut user = User {
        user_id,
        email: email.map(str::to_string),
        display_name: display_name.map(str::to_string),
        created_at: now(),
    };
    let new = email.map(normalized);
    let found = tx.find(USERS, doc! { "_id": &id }).await?;
    let old = match &found {
        Some(found) => found.opt_text("email")?.as_deref().map(normalized),
        None => None,
    };
    if found.is_none() {
        if Job::Account(user_id).is_pending(tx).await? {
            return Err(Error::Database("the account id is taken".into()).into());
        }
        // Before its email: two requests that create it conflict here, and
        // not over the email, which would not be another account's.
        let document = doc! {
            "_id": &id,
            "email": email,
            "email_verified": false,
            "display_name": display_name,
            "created_at": micros(user.created_at),
        };
        tx.insert_missing(USERS, document).await?;
    }
    if new != old {
        password_reset::end_newest(tx, user_id).await?;
        let owner = user_id.to_string();
        if let Some(old) = &old {
            email_value(&[old]).release(tx, &owner).await?;
        }
        if let (Some(new), Some(email)) = (&new, email) {
            lock_login(tx, email).await?;
            if found.is_some() {
                if let Some(key) = user_name_key(email) {
                    let memberships = tx.list(MEMBERSHIPS, doc! { "user_id": &id }).await?;
                    let mut by_unique_id = HashMap::with_capacity(memberships.len());
                    let mut unique_ids = Vec::with_capacity(memberships.len());
                    for membership in memberships {
                        let org_id = membership.uuid("org_id")?;
                        let org = org_id.to_string();
                        let unique_id = user_name_value(&[&org, &key]).id();
                        if by_unique_id.insert(unique_id.clone(), org_id).is_none() {
                            unique_ids.push(unique_id);
                        }
                    }
                    for batch in unique_ids.chunks(30) {
                        let held_docs = tx.list(UNIQUE, doc! { "_id": { "$in": batch } }).await?;
                        for held in held_docs {
                            if held.text("owner")? != owner {
                                let unique_id = held.text("_id")?;
                                if let Some(&org_id) = by_unique_id.get(unique_id.as_str()) {
                                    if tx
                                        .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                                        .await?
                                        .is_some()
                                    {
                                        return Err(Error::bad_request(
                                            "another member of this organization has this account's email as user name",
                                        )
                                        .into());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            email_value(&[new]).claim(tx, &owner, taken).await?;
        }
    }
    let Some(found) = found else { return Ok(user) };
    user.created_at = found.at("created_at")?;
    if email.is_none() {
        let of_user = doc! { "user_id": &id };
        if tx.count(MEMBERSHIPS, of_user).await? > 1 {
            return Err(one_organization_only().into());
        }
    }
    let same_email = found.opt_text("email")?.as_deref() == email;
    let changed = doc! {
        "$set": {
            "email": email,
            "email_verified": same_email && found.flag("email_verified")?,
            "display_name": display_name,
        },
        "$inc": { "rev": 1_i64 },
    };
    tx.update(USERS, id, changed).await?;
    Ok(user)
}

/// Require that the account may join `org_id`: without an email it is its
/// first organization, and with one no member there goes by it.
async fn check_join(tx: &mut Tx, org_id: Uuid, user_id: Uuid) -> Result<(), TxError> {
    // Conflicts with a change of the email and with the deletion.
    if !tx.touch(USERS, uuid(user_id)).await? {
        return Err(no_user(user_id).into());
    }
    let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    let user = user.ok_or_else(|| no_user(user_id))?;
    let Some(email) = user.opt_text("email")? else {
        let elsewhere = doc! {
            "user_id": uuid(user_id),
            "org_id": { "$ne": uuid(org_id) },
        };
        if tx.count(MEMBERSHIPS, elsewhere).await? > 0 {
            return Err(one_organization_only().into());
        }
        return Ok(());
    };
    if let Some(key) = user_name_key(&email) {
        lock_login(tx, &email).await?;
        let org = org_id.to_string();
        let owner = user_name_value(&[&org, &key]).owner_in(tx).await?;
        if owner.is_some_and(|owner| owner != user_id.to_string()) {
            return Err(Error::bad_request(
                "another member of this organization has this account's email as user name",
            )
            .into());
        }
    }
    Ok(())
}

pub(crate) async fn create_member(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
    status: MemberStatus,
) -> Result<Membership, TxError> {
    if role == Role::SuperAdmin {
        return Err(
            Error::bad_request("SuperAdmin cannot be persisted as an organization member").into(),
        );
    }
    authorization_changed(tx, org_id).await?;
    check_join(tx, org_id, user_id).await?;
    let at = now();
    let membership = Membership {
        org_id,
        user_id,
        role,
        status,
        invited_at: at,
        joined_at: (status == MemberStatus::Active).then_some(at),
    };
    let document = doc! {
        "_id": member_id(org_id, user_id),
        "org_id": uuid(org_id),
        "user_id": uuid(user_id),
        "role": role.as_str(),
        "status": status.as_str(),
        "instance_id": uuid(Uuid::new_v4()),
        "invited_at": micros(at),
        "joined_at": membership.joined_at.map(micros),
    };
    let already = || Error::Database("the account is a member already".into());
    tx.insert_new(MEMBERSHIPS, document, already).await?;
    required_actions::demand_defaults(tx, org_id, user_id).await?;
    Ok(membership)
}

async fn write_role(tx: &mut Tx, org_id: Uuid, user_id: Uuid, role: Role) -> Result<(), TxError> {
    let changed = doc! { "$set": { "role": role.as_str() }, "$inc": { "rev": 1_i64 } };
    let id = member_id(org_id, user_id);
    tx.update(MEMBERSHIPS, id, changed).await.map(|_| ())
}

pub(crate) async fn is_member(tx: &mut Tx, org_id: Uuid, user_id: Uuid) -> Result<bool, TxError> {
    let id = member_id(org_id, user_id);
    Ok(tx.find(MEMBERSHIPS, doc! { "_id": id }).await?.is_some())
}

/// End a membership, and the account with it when nobody could sign in to it
/// any more: it has no email and no other organization. The caller has called
/// [`authorization_changed`], unless the organization is already deleted.
async fn end_membership(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<Pending>, TxError> {
    session::end_former_member_sign_ins(tx, org_id, user_id).await?;
    let of_member = doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) };
    if tx.delete(MEMBERSHIPS, of_member.clone()).await? == 0 {
        return Err(no_member(org_id, user_id).into());
    }
    // Group memberships, Keycloak user role mappings, and SCIM member data follow the membership.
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
    let own = doc! { "_id": member_id(org_id, user_id) };
    if let Some(scim) = tx.find(SCIM_USERS, own.clone()).await? {
        let org = org_id.to_string();
        let key = scim.text("user_name_key")?;
        user_name_value(&[&org, &key])
            .release(tx, &user_id.to_string())
            .await?;
        tx.delete(SCIM_USERS, own.clone()).await?;
    }
    tx.delete(USER_ATTRIBUTES, own.clone()).await?;
    tx.delete(USER_NOT_BEFORE, own.clone()).await?;
    tx.delete(MEMBER_REQUIRED_ACTIONS, own).await?;
    directory::delete_member_link(tx, org_id, user_id).await?;
    for collection in [FEDERATED_IDENTITIES, BROKER_LINKS, SAML_LINKS] {
        tx.delete(collection, of_member.clone()).await?;
    }
    let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    let Some(user) = user else { return Ok(None) };
    let elsewhere = doc! { "user_id": uuid(user_id) };
    if user.opt_text("email")?.is_some() || tx.count(MEMBERSHIPS, elsewhere).await? > 0 {
        return Ok(None);
    }
    // Release any verified phone sentinel owned by this email-less account in
    // the same transaction before deleting the user document.
    if let Some(phone) = user.opt_text("verified_phone_number")? {
        super::oidc::verified_phone_value(&[&phone])
            .release(tx, &user_id.to_string())
            .await?;
    }
    // Conflicts with joining another organization, which writes to it.
    tx.delete(USERS, doc! { "_id": uuid(user_id) }).await?;
    Ok(Some(Job::Account(user_id).leave(tx).await?))
}

/// Delete what is left of the memberships of a deleted organization, for the
/// job `work`.
pub(crate) async fn delete_memberships(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    const BATCH: i64 = 500;
    // Bounded to stay well below Firestore's 500-write transaction
    // limit: each member does at most 5 writes (touch user, delete membership,
    // release verified phone sentinel, delete email-less user, leave account
    // job), plus 1 for `work.require`.
    const CHUNK: usize = 10;
    let memberships = db.collection::<Document>(MEMBERSHIPS);
    loop {
        let found: Vec<Document> = memberships
            .find(doc! { "org_id": uuid(org_id) })
            .limit(BATCH)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if found.is_empty() {
            return Ok(());
        }
        let members = found
            .iter()
            .map(|member| member.uuid("user_id"))
            .collect::<Result<Vec<_>, _>>()?;
        for chunk in members.chunks(CHUNK) {
            let mut accounts = Vec::new();
            transaction!(db, |tx| {
                work.require(tx).await?;
                accounts.clear();
                let mut reachable = Vec::new();
                for &user_id in chunk {
                    // Touching `USERS` serializes with `put_user` clearing the
                    // email concurrently and with joining another organization,
                    // preventing an email-less orphan account.
                    let user_live = tx.touch(USERS, uuid(user_id)).await?;
                    let user = if user_live {
                        tx.find(USERS, doc! { "_id": uuid(user_id) }).await?
                    } else {
                        None
                    };
                    let no_email = user
                        .as_ref()
                        .map(|u| u.opt_text("email").map(|e| e.is_none()))
                        .transpose()?
                        .unwrap_or(false);
                    if no_email {
                        // Child collections for this deleted organization are
                        // cleaned in paginated batches by `Job::Organization`.
                        let deleted = tx
                            .delete(MEMBERSHIPS, doc! { "_id": member_id(org_id, user_id) })
                            .await?;
                        if deleted > 0
                            && tx
                                .count(MEMBERSHIPS, doc! { "user_id": uuid(user_id) })
                                .await?
                                == 0
                        {
                            if let Some(phone) = user
                                .as_ref()
                                .map(|u| u.opt_text("verified_phone_number"))
                                .transpose()?
                                .flatten()
                            {
                                super::oidc::verified_phone_value(&[&phone])
                                    .release(tx, &user_id.to_string())
                                    .await?;
                            }
                            tx.delete(USERS, doc! { "_id": uuid(user_id) }).await?;
                            accounts.push(Job::Account(user_id).leave(tx).await?);
                        }
                    } else {
                        reachable.push(member_id(org_id, user_id));
                    }
                }
                if !reachable.is_empty() {
                    tx.delete(MEMBERSHIPS, doc! { "_id": { "$in": reachable } })
                        .await?;
                }
                Ok(())
            })?;
            for account in accounts {
                // Boxed: this function is itself part of a job.
                Box::pin(account.start(db)).await;
            }
        }
    }
}

/// Delete the members that an unfinished import gave the organization it was
/// writing, which there never was, for the job `work`. The accounts it created
/// go too, unless they are relied on elsewhere by now, with everything of them
/// that names no organization: their ids are free right after, for the import
/// to be run again.
pub(crate) async fn delete_imported_members(
    db: &Db,
    org_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    const MEMBERS: i64 = 25;
    loop {
        let users = db.collection::<Document>(SCIM_USERS);
        let found = users.find(doc! { "org_id": uuid(org_id) }).limit(MEMBERS);
        let found: Vec<Document> = found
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
            for user in &found {
                let own = doc! { "_id": user.get("_id") };
                if let Some(user) = tx.find(SCIM_USERS, own).await? {
                    delete_imported_member(tx, org_id, &user).await?;
                }
            }
            Ok(())
        })?;
    }
}

async fn delete_imported_member(tx: &mut Tx, org_id: Uuid, user: &Document) -> Result<(), TxError> {
    let user_id = user.uuid("user_id")?;
    delete_scim_user(tx, user).await?;
    let member = doc! { "_id": member_id(org_id, user_id) };
    tx.delete(MEMBERSHIPS, member).await?;
    // Conflicts with joining another organization.
    if !user.flag("owns_account")? || !tx.touch(USERS, uuid(user_id)).await? {
        return Ok(());
    }
    let own = doc! { "_id": uuid(user_id) };
    let elsewhere = doc! { "user_id": uuid(user_id) };
    if tx.count(MEMBERSHIPS, elsewhere).await? > 0
        || tx.find(PLATFORM_ADMINS, own.clone()).await?.is_some()
    {
        return Ok(());
    }
    let account = tx.find(USERS, own.clone()).await?;
    let owner = user_id.to_string();
    if let Some(account) = account {
        if let Some(email) = account.opt_text("email")? {
            let email = normalized(&email);
            email_value(&[&email]).release(tx, &owner).await?;
        }
        if let Some(phone) = account.opt_text("verified_phone_number")? {
            super::oidc::verified_phone_value(&[&phone])
                .release(tx, &owner)
                .await?;
        }
    }
    for collection in [CREDENTIALS, MFA, USERS] {
        tx.delete(collection, own.clone()).await?;
    }
    Ok(())
}

/// Give up the `slug` that an unfinished import took, for the job `work`.
pub(crate) async fn release_slug(
    db: &Db,
    org_id: Uuid,
    slug: &str,
    work: &Pending,
) -> Result<(), Error> {
    transaction!(db, |tx| {
        work.require(tx).await?;
        let owner = org_id.to_string();
        let slug = [slug];
        let slug = org_slug_value(&slug);
        if slug.owner_in(tx).await?.as_deref() == Some(owner.as_str()) {
            slug.release(tx, &owner).await?;
        }
        Ok(())
    })
}

impl FirestoreOrganizationStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn set(&self, org_id: Uuid, fields: Document) -> Result<Organization, Error> {
        let updated = self
            .db
            .collection::<Document>(ORGANIZATIONS)
            .find_one_and_update(doc! { "_id": uuid(org_id) }, doc! { "$set": fields })
            .return_document(ReturnDocument::After)
            .await
            .map_err(db_error)?;
        organization_from(&updated.ok_or_else(|| no_org(org_id))?)
    }

    async fn change_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        change: impl Fn(&mut Membership) + Send + Sync,
    ) -> Result<Membership, Error> {
        transaction!(&self.db, |tx| {
            let id = member_id(org_id, user_id);
            let found = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?;
            let mut member = membership_from(&found.ok_or_else(|| no_member(org_id, user_id))?)?;
            change(&mut member);
            let next = |now| {
                Some(MemberStanding {
                    role: member.role,
                    status: member.status,
                    ..now
                })
            };
            authorization_changed(tx, org_id).await?;
            owners::check_change(tx, org_id, user_id, next).await?;
            let changed = doc! {
                "$set": {
                    "role": member.role.as_str(),
                    "status": member.status.as_str(),
                    "joined_at": member.joined_at.map(micros),
                },
                "$inc": { "rev": 1_i64 },
            };
            tx.update(MEMBERSHIPS, id, changed).await?;
            Ok(member)
        })
    }
}

#[async_trait]
impl OrganizationStore for FirestoreOrganizationStore {
    #[tracing::instrument(skip(self))]
    async fn create_organization(&self, name: &str) -> Result<Organization, Error> {
        self.create_organization_with_id(Uuid::now_v7(), name).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn create_organization_with_id(
        &self,
        org_id: Uuid,
        name: &str,
    ) -> Result<Organization, Error> {
        transaction!(&self.db, |tx| { create_org(tx, org_id, name).await })
    }

    #[tracing::instrument(skip(self, name), fields(%org_id))]
    async fn rename_organization(&self, org_id: Uuid, name: &str) -> Result<Organization, Error> {
        self.set(org_id, doc! { "name": name }).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn get_organization(&self, org_id: Uuid) -> Result<Organization, Error> {
        let found: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        organization_from(&found.ok_or_else(|| no_org(org_id))?)
    }

    #[tracing::instrument(skip(self, timezone), fields(%org_id))]
    async fn update_organization_timezone(
        &self,
        org_id: Uuid,
        timezone: &str,
    ) -> Result<Organization, Error> {
        validate_timezone(timezone)?;
        self.set(org_id, doc! { "timezone": timezone }).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn delete_organization(&self, org_id: Uuid) -> Result<(), Error> {
        let work = transaction!(&self.db, |tx| {
            let Some(org) = tx
                .find_and_delete(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
            else {
                return Err(no_org(org_id).into());
            };
            if let Some(slug) = org.opt_text("slug")? {
                let key = slug.to_lowercase();
                org_slug_value(&[&key])
                    .release(tx, &org_id.to_string())
                    .await?;
            }
            Job::Organization(org_id).leave(tx).await
        })?;
        work.start(&self.db).await;
        Ok(())
    }

    #[tracing::instrument(skip(self, email, display_name), fields(%user_id))]
    async fn upsert_user(
        &self,
        user_id: Uuid,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<User, Error> {
        let email = check_email(email)?;
        let taken = || Error::Database("the email belongs to another account".into());
        transaction!(&self.db, |tx| {
            put_user(tx, user_id, email, display_name, taken).await
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn get_user(&self, user_id: Uuid) -> Result<User, Error> {
        let found: Option<Document> = self.db.authorizing_read(USERS, uuid(user_id)).await?;
        user_from(&found.ok_or_else(|| no_user(user_id))?)
    }

    #[tracing::instrument(skip(self, email))]
    async fn get_user_by_email(&self, email: &str) -> Result<User, Error> {
        let found = find_user_by_email(&self.db, email).await?;
        user_from(&found.ok_or_else(|| Error::not_found("User", email.to_string()))?)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, role = role.as_str(), status = status.as_str()))]
    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: Role,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        transaction!(&self.db, |tx| {
            create_member(tx, org_id, user_id, role, status).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn remove_member(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        let account = transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            owners::check_change(tx, org_id, user_id, |_| None).await?;
            end_membership(tx, org_id, user_id).await
        })?;
        if let Some(account) = account {
            account.start(&self.db).await;
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, new_role = new_role.as_str()))]
    async fn change_member_role(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new_role: Role,
    ) -> Result<Membership, Error> {
        if new_role == Role::SuperAdmin {
            return Err(Error::bad_request(
                "SuperAdmin cannot be persisted as an organization member",
            ));
        }
        self.change_member(org_id, user_id, |member| member.role = new_role)
            .await
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, status = status.as_str()))]
    async fn set_member_status(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        let at = now();
        self.change_member(org_id, user_id, |member| {
            member.status = status;
            // Only the first time: leaving and returning is not joining again.
            if status == MemberStatus::Active {
                member.joined_at.get_or_insert(at);
            }
        })
        .await
    }

    #[tracing::instrument(skip(self), fields(%org_id, %from, %to))]
    async fn transfer_ownership(&self, org_id: Uuid, from: Uuid, to: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            let owner = owners::standing(tx, org_id, from).await?;
            let heir = owners::standing(tx, org_id, to).await?;
            validate_transfer_ownership((from, owner.role), (to, heir)).map_err(Error::from)?;
            // The new owner first: the rule then counts them.
            write_role(tx, org_id, to, Role::Owner).await?;
            let next = |now| {
                Some(MemberStanding {
                    role: Role::Admin,
                    ..now
                })
            };
            owners::check_change(tx, org_id, from, next).await?;
            write_role(tx, org_id, from, Role::Admin).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn get_membership(&self, org_id: Uuid, user_id: Uuid) -> Result<Membership, Error> {
        // Memberships go after their organization, so both have to be there.
        let (member, org): (Option<Document>, Option<Document>) = tokio::try_join!(
            self.db
                .authorizing_read(MEMBERSHIPS, member_id(org_id, user_id)),
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
        )?;
        match (member, org) {
            (Some(member), Some(_)) => membership_from(&member),
            _ => Err(no_member(org_id, user_id)),
        }
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_members(&self, org_id: Uuid) -> Result<Vec<Membership>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(MEMBERSHIPS, doc! { "org_id": uuid(org_id) }).await
        })?;
        let found = found.unwrap_or_default();
        let members: Result<Vec<_>, _> = found.iter().map(membership_from).collect();
        let mut members = members?;
        members.sort_by_key(|member| (member.invited_at, member.user_id));
        Ok(members)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_organizations_for_user(&self, user_id: Uuid) -> Result<Vec<Organization>, Error> {
        let of_user = doc! { "user_id": uuid(user_id) };
        let memberships = self.db.list(MEMBERSHIPS, of_user).await?;
        let ids: Result<Vec<_>, _> = memberships.iter().map(|m| m.uuid("org_id")).collect();
        let mut found = Vec::with_capacity(memberships.len());
        for ids in ids?.chunks(IN) {
            let theirs = doc! { "_id": { "$in": uuids(ids.iter().copied()) } };
            found.extend(self.db.list(ORGANIZATIONS, theirs).await?);
        }
        let organizations: Result<Vec<_>, _> = found.iter().map(organization_from).collect();
        let mut organizations = organizations?;
        organizations.sort_by_key(|org| (org.created_at, org.org_id));
        Ok(organizations)
    }
}
