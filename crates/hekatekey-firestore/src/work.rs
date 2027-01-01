//! Deleting what belongs to something deleted.
//!
//! The transaction that deletes a parent leaves a [`Job`]. Its children are
//! deleted right after, and once more [`SECOND_PASS`] later, for those a
//! concurrent request was still creating. The job goes with the second pass,
//! which also does all of the work when the first one was interrupted. Until
//! then the id of the parent cannot be used again.

use bson::{doc, Bson, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::storage::SettingsScope;
use uuid::Uuid;

use crate::db::{db_error, micros, Db};
use crate::store::{
    authorization_services, broker, directory, keycloak, oauth_client, org,
    refresh::{self, FamilyRevokeScope},
    saml, scim,
    session::{self, RevokeScope},
    settings, ssf, webauthn, AGENTS, AUTHORIZATION_CODES, AUTHZ_POLICIES, AUTHZ_RESOURCES,
    AUTHZ_SCOPES, AUTHZ_SERVERS, BACKCHANNEL_LOGOUTS, BACKCHANNEL_REQUESTS, BROKER_LINKS,
    BROKER_STATES, CLIENTS, CLIENT_SCOPE_LINKS, CONSENTS, CREDENTIALS, DEVICE_AUTHORIZATIONS,
    DIRECTORY_GROUPS, FEDERATED_IDENTITIES, GROUPS, GROUP_MEMBERS, INITIAL_ACCESS_TOKENS,
    INVITATIONS, KEYCLOAK_ROLE_COMPOSITES, KEYCLOAK_ROLE_MAPPINGS, LOCKOUTS, LOGOUT_PARTICIPANTS,
    MEMBERSHIPS, MEMBER_REQUIRED_ACTIONS, MFA, MFA_CHALLENGES, PASSWORD_RESETS, PLATFORM_ADMINS,
    PROTOCOL_MAPPERS, REALM_DEFAULT_SCOPES, REALM_REQUIRED_ACTIONS, REALM_SETTINGS,
    REFRESH_FAMILIES, REFRESH_TOKENS, RESOURCES, REVOKED_ACCESS_TOKENS, SAML_LINKS,
    SAML_REALM_KEYS, SCIM_TOKENS, SCOPE_MAPPINGS, SERVICE_ACCOUNT_GROUPS, SESSIONS,
    SESSION_ACTIVITY, SSF_DELIVERIES, SSF_STREAM_SUBJECTS, SSF_STREAM_SUBJECT_KEYS, TOKEN_LINEAGE,
    UI_ASSETS, UI_CUSTOMIZATIONS, UI_VERSIONS, USER_ATTRIBUTES, USER_NOT_BEFORE,
    WEBAUTHN_CHALLENGES,
};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::hashed;
use crate::value::{as_uuid, now, uuid, uuids, Fields};

pub(crate) const WORK: &str = "work";

/// Longer than any transaction can last.
const SECOND_PASS: Duration = Duration::minutes(10);

/// How many documents are deleted at once (kept <= 30 to stay within
/// Firestore's `$in` filter limit and 500-write transaction cap).
const BATCH: i64 = 30;

/// How many jobs are read at once. Only a read: none of the limits above.
const JOBS: i64 = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Organization(Uuid),
    /// What an import of several transactions has written of a new
    /// organization, before there is one, and the slug it took for it.
    Import(Uuid, String),
    Account(Uuid),
    /// A group and all below it, the group first.
    Groups(Vec<Uuid>),
    /// The links to accounts of a former epoch of an identity provider.
    Links(Uuid),
    /// The tokens kept on links, of a former epoch.
    Tokens(Uuid),
    /// Sessions revoked by advancing a revocation epoch.
    RevokeSessions(RevokeScope),
    /// Refresh families revoked by advancing a revocation epoch.
    RevokeFamilies(FamilyRevokeScope),
    /// SAML logout participants of a deleted Service Provider.
    SamlParticipants(Uuid, Uuid),
    /// Child mappers, links, and group markers of a deleted directory component.
    DirectoryComponent(Uuid, String),
    /// Scopes, resources, and policies of a disabled or deleted authorization server instance.
    AuthzServer(String, Uuid),
    /// Subjects, subject keys, and deliveries of a deleted SSF stream.
    SsfStream(String),
}

impl Job {
    fn kind(&self) -> &'static str {
        match self {
            Job::Organization(_) => "organization",
            Job::Import(_, _) => "import",
            Job::Account(_) => "account",
            Job::Groups(_) => "groups",
            Job::Links(_) => "links",
            Job::Tokens(_) => "tokens",
            Job::RevokeSessions(RevokeScope::User(_)) => "revoke_sessions_user",
            Job::RevokeSessions(RevokeScope::Org(_)) => "revoke_sessions_org",
            Job::RevokeSessions(RevokeScope::Member(_, _)) => "revoke_sessions_member",
            Job::RevokeFamilies(FamilyRevokeScope::Session(_)) => "revoke_families_session",
            Job::RevokeFamilies(FamilyRevokeScope::OfflineSession(_)) => {
                "revoke_offline_families_session"
            }
            Job::RevokeFamilies(FamilyRevokeScope::Client(_)) => "revoke_families_client",
            Job::RevokeFamilies(FamilyRevokeScope::User(_)) => "revoke_families_user",
            Job::RevokeFamilies(FamilyRevokeScope::Org(_)) => "revoke_families_org",
            Job::RevokeFamilies(FamilyRevokeScope::OrgMember(_, _)) => "revoke_families_member",
            Job::SamlParticipants(_, _) => "saml_participants",
            Job::DirectoryComponent(_, _) => "directory_component",
            Job::AuthzServer(_, _) => "authz_server",
            Job::SsfStream(_) => "ssf_stream",
        }
    }

    fn ids(&self) -> Vec<Uuid> {
        match self {
            Job::Organization(id)
            | Job::Import(id, _)
            | Job::Account(id)
            | Job::Links(id)
            | Job::Tokens(id)
            | Job::DirectoryComponent(id, _)
            | Job::AuthzServer(_, id)
            | Job::RevokeSessions(RevokeScope::User(id) | RevokeScope::Org(id))
            | Job::RevokeFamilies(
                FamilyRevokeScope::Session(id)
                | FamilyRevokeScope::OfflineSession(id)
                | FamilyRevokeScope::User(id)
                | FamilyRevokeScope::Org(id),
            ) => vec![*id],
            Job::RevokeSessions(RevokeScope::Member(org_id, user_id))
            | Job::RevokeFamilies(FamilyRevokeScope::OrgMember(org_id, user_id))
            | Job::SamlParticipants(org_id, user_id) => {
                vec![*org_id, *user_id]
            }
            Job::RevokeFamilies(FamilyRevokeScope::Client(_)) | Job::SsfStream(_) => Vec::new(),
            Job::Groups(ids) => ids.clone(),
        }
    }

    /// Optional string identifier carried alongside [`Self::ids`] in the
    /// persisted `"client_id"` field (holds a client id for
    /// `RevokeFamilies(Client)`, a directory component id for
    /// `DirectoryComponent` and a slug for `Import`).
    fn client_id(&self) -> Option<&str> {
        match self {
            Job::RevokeFamilies(FamilyRevokeScope::Client(client_id)) => Some(client_id.as_str()),
            Job::DirectoryComponent(_, component_id) => Some(component_id.as_str()),
            Job::AuthzServer(client_id, _) => Some(client_id.as_str()),
            Job::Import(_, slug) => Some(slug.as_str()),
            Job::SsfStream(stream_id) => Some(stream_id.as_str()),
            _ => None,
        }
    }

    fn id(&self) -> String {
        match self {
            Job::RevokeSessions(RevokeScope::Member(org_id, user_id))
            | Job::RevokeFamilies(FamilyRevokeScope::OrgMember(org_id, user_id))
            | Job::SamlParticipants(org_id, user_id) => {
                format!("{}:{org_id}:{user_id}", self.kind())
            }
            Job::RevokeFamilies(FamilyRevokeScope::Client(client_id))
            | Job::SsfStream(client_id) => {
                format!("{}:{}", self.kind(), hashed(&[client_id]))
            }
            Job::DirectoryComponent(org_id, component_id) => {
                format!("{}:{org_id}:{}", self.kind(), hashed(&[component_id]))
            }
            Job::AuthzServer(client_id, instance_id) => {
                format!("{}:{}:{instance_id}", self.kind(), hashed(&[client_id]))
            }
            _ => {
                let ids = self.ids();
                let first = ids.first().copied().unwrap_or_default();
                format!("{}:{first}", self.kind())
            }
        }
    }

    fn from(document: &Document) -> Result<Self, Error> {
        let ids = document
            .opt("ids", |ids| {
                ids.as_array()?
                    .iter()
                    .map(as_uuid)
                    .collect::<Option<Vec<_>>>()
            })?
            .unwrap_or_default();
        match (document.text("kind")?.as_str(), ids.as_slice()) {
            ("organization", [id]) => Ok(Job::Organization(*id)),
            ("import", [id]) => Ok(Job::Import(*id, document.text("client_id")?)),
            ("account", [id]) => Ok(Job::Account(*id)),
            ("groups", [_, ..]) => Ok(Job::Groups(ids)),
            ("links", [epoch]) => Ok(Job::Links(*epoch)),
            ("tokens", [epoch]) => Ok(Job::Tokens(*epoch)),
            ("revoke_sessions_user", [id]) => Ok(Job::RevokeSessions(RevokeScope::User(*id))),
            ("revoke_sessions_org", [id]) => Ok(Job::RevokeSessions(RevokeScope::Org(*id))),
            ("revoke_sessions_member", [org, user]) => {
                Ok(Job::RevokeSessions(RevokeScope::Member(*org, *user)))
            }
            ("revoke_families_session", [id]) => {
                Ok(Job::RevokeFamilies(FamilyRevokeScope::Session(*id)))
            }
            ("revoke_offline_families_session", [id]) => {
                Ok(Job::RevokeFamilies(FamilyRevokeScope::OfflineSession(*id)))
            }
            ("revoke_families_client", _) => Ok(Job::RevokeFamilies(FamilyRevokeScope::Client(
                document.text("client_id")?,
            ))),
            ("revoke_families_user", [id]) => Ok(Job::RevokeFamilies(FamilyRevokeScope::User(*id))),
            ("revoke_families_org", [id]) => Ok(Job::RevokeFamilies(FamilyRevokeScope::Org(*id))),
            ("revoke_families_member", [org, user]) => Ok(Job::RevokeFamilies(
                FamilyRevokeScope::OrgMember(*org, *user),
            )),
            ("saml_participants", [org, sp]) => Ok(Job::SamlParticipants(*org, *sp)),
            ("directory_component", [org]) => {
                Ok(Job::DirectoryComponent(*org, document.text("client_id")?))
            }
            ("authz_server", [instance_id]) => {
                Ok(Job::AuthzServer(document.text("client_id")?, *instance_id))
            }
            ("ssf_stream", _) => Ok(Job::SsfStream(document.text("client_id")?)),
            (kind, _) => Err(Error::Database(format!("unknown work {kind:?}"))),
        }
    }

    /// Leave the job, in the transaction that deletes the parent.
    pub async fn leave(self, tx: &mut Tx) -> Result<Pending, TxError> {
        let nonce = Uuid::new_v4();
        let document = doc! {
            "_id": self.id(),
            "nonce": uuid(nonce),
            "kind": self.kind(),
            "ids": uuids(self.ids()),
            "client_id": self.client_id(),
            "due": micros(now() + SECOND_PASS),
        };
        tx.insert_missing(WORK, document).await?;
        Ok(Pending { job: self, nonce })
    }

    /// Leave or refresh an idempotent sweep job (such as stamping sessions
    /// revoked by epoch).
    pub async fn leave_or_replace(self, tx: &mut Tx) -> Result<Pending, TxError> {
        let nonce = Uuid::new_v4();
        let id = self.id();
        let document = doc! {
            "_id": &id,
            "nonce": uuid(nonce),
            "kind": self.kind(),
            "ids": uuids(self.ids()),
            "client_id": self.client_id(),
            "due": micros(now() + SECOND_PASS),
        };
        tx.put(WORK, &id, document).await?;
        Ok(Pending { job: self, nonce })
    }

    /// Whether the same parent was deleted a short time ago.
    pub async fn is_pending(&self, tx: &mut Tx) -> Result<bool, TxError> {
        let pending = tx.find(WORK, doc! { "_id": self.id() }).await?;
        Ok(pending.is_some())
    }
}

/// A job as its document has it. Every write of a job is a transaction that
/// first calls [`Self::require`]. The id of the parent is free only when the
/// document is gone, so a job that is late, or run twice, deletes nothing of
/// a new parent with the same id.
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    job: Job,
    nonce: Uuid,
}

impl Pending {
    fn from(document: &Document) -> Result<Self, Error> {
        Ok(Self {
            job: Job::from(document)?,
            nonce: document.uuid("nonce")?,
        })
    }

    fn filter(&self) -> Document {
        doc! { "_id": self.job.id(), "nonce": uuid(self.nonce) }
    }

    /// Conflict with the end of this job. Not found when it has ended.
    pub async fn require(&self, tx: &mut Tx) -> Result<(), TxError> {
        if tx.find(WORK, self.filter()).await?.is_some() && tx.touch(WORK, self.job.id()).await? {
            Ok(())
        } else {
            Err(Error::not_found("Work", self.job.id()).into())
        }
    }

    /// Put this job off inside `tx`, which writes what the job would delete,
    /// unless it has ended or a pass has begun. Of `tx` and the end of a pass
    /// that saw nothing to delete, only one takes effect.
    pub async fn put_off(&self, tx: &mut Tx) -> Result<bool, TxError> {
        match tx.find(WORK, self.filter()).await? {
            Some(document) if document.get("rev").is_none() => {}
            _ => return Ok(false),
        }
        let due = doc! { "$set": { "due": micros(now() + SECOND_PASS) } };
        tx.update(WORK, self.job.id(), due).await
    }

    /// Cancel this job inside `tx` if and only if it is still present with the
    /// same nonce and no cleanup pass has started touching it yet (`rev` unset).
    pub async fn cancel_if_untouched(&self, tx: &mut Tx) -> Result<bool, TxError> {
        let Some(doc) = tx.find(WORK, self.filter()).await? else {
            return Ok(false);
        };
        if doc.get("rev").is_some() {
            return Ok(false);
        }
        tx.delete(WORK, self.filter()).await?;
        Ok(true)
    }

    /// The first pass. What it does not finish is left for the second one: the
    /// parent is gone, so its children no longer count.
    pub async fn start(&self, db: &Db) {
        if let Err(error) = self.first_pass(db).await {
            tracing::warn!(%error, job = self.job.id(), "a deletion will be finished later");
        }
    }

    async fn first_pass(&self, db: &Db) -> Result<(), Error> {
        self.run(db).await?;
        // Nobody else knew of this organization, and the import itself writes
        // nothing once a pass has begun. The next one may have the same id.
        if matches!(self.job, Job::Import(_, _)) {
            let jobs = db.collection::<Document>(WORK);
            jobs.delete_one(self.filter()).await.map_err(db_error)?;
        }
        Ok(())
    }

    async fn run(&self, db: &Db) -> Result<(), Error> {
        match &self.job {
            Job::Organization(org_id) => self.delete_organization(db, *org_id).await?,
            Job::Import(org_id, slug) => {
                org::delete_imported_members(db, *org_id, self).await?;
                self.delete_organization(db, *org_id).await?;
                crate::unique::sweep_import_orphans(db, *org_id, self).await?;
                // Last: until then another import finds it taken.
                org::release_slug(db, *org_id, slug, self).await?;
            }
            Job::Account(user_id) => {
                webauthn::delete_passkeys(db, *user_id, self).await?;
                scim::delete_account_scim(db, *user_id, self).await?;
                directory::delete_account_directory_link(db, *user_id, self).await?;
                let of_user = doc! { "user_id": uuid(*user_id) };
                for collection in [
                    MEMBERSHIPS,
                    GROUP_MEMBERS,
                    LOCKOUTS,
                    PASSWORD_RESETS,
                    MFA_CHALLENGES,
                    WEBAUTHN_CHALLENGES,
                    AUTHORIZATION_CODES,
                    CONSENTS,
                    USER_ATTRIBUTES,
                    USER_NOT_BEFORE,
                    BROKER_LINKS,
                    SAML_LINKS,
                    FEDERATED_IDENTITIES,
                    BACKCHANNEL_REQUESTS,
                    SESSIONS,
                    SESSION_ACTIVITY,
                    REFRESH_FAMILIES,
                    REFRESH_TOKENS,
                    MEMBER_REQUIRED_ACTIONS,
                ] {
                    self.delete_all(db, collection, &of_user).await?;
                }
                // Deleting an account must still leave its OIDC and SAML logout
                // participants to be delivered as ended rather than deleting them.
                loop {
                    let pending = ids(
                        db,
                        LOGOUT_PARTICIPANTS,
                        doc! { "user_id": uuid(*user_id), "ended": false },
                    )
                    .await?;
                    if pending.is_empty() {
                        break;
                    }
                    transaction!(db, |tx| {
                        self.require(tx).await?;
                        tx.update_all(
                            LOGOUT_PARTICIPANTS,
                            doc! {
                                "_id": { "$in": pending.clone() },
                                "ended": false,
                            },
                            doc! { "$set": { "ended": true } },
                        )
                        .await
                    })?;
                }
                let own = doc! { "_id": uuid(*user_id) };
                for collection in [CREDENTIALS, MFA, PLATFORM_ADMINS] {
                    self.delete_all(db, collection, &own).await?;
                }
                let sent = doc! { "invited_by": uuid(*user_id) };
                self.delete_all(db, INVITATIONS, &sent).await?;
                let sponsored = doc! { "sponsor_user_id": uuid(*user_id) };
                self.delete_all(db, AGENTS, &sponsored).await?;
                let mapped = doc! { "holder_id": uuid(*user_id), "holder_kind": "user" };
                self.delete_all(db, KEYCLOAK_ROLE_MAPPINGS, &mapped).await?;
            }
            Job::Groups(groups) => {
                for groups in groups.chunks(BATCH as usize) {
                    let group_ids = uuids(groups.iter().copied());
                    let of_groups = doc! { "group_id": { "$in": group_ids.clone() } };
                    self.delete_all(db, GROUP_MEMBERS, &of_groups).await?;
                    self.delete_all(db, SERVICE_ACCOUNT_GROUPS, &of_groups)
                        .await?;
                    self.delete_all(
                        db,
                        DIRECTORY_GROUPS,
                        &doc! { "_id": { "$in": group_ids.clone() } },
                    )
                    .await?;
                    let role_holders = doc! {
                        "holder_id": { "$in": group_ids },
                        "holder_kind": "group",
                    };
                    self.delete_all(db, KEYCLOAK_ROLE_MAPPINGS, &role_holders)
                        .await?;
                }
            }
            Job::Links(epoch) => {
                let of_epoch = doc! { "epoch": uuid(*epoch) };
                for collection in [BROKER_LINKS, SAML_LINKS] {
                    self.delete_all(db, collection, &of_epoch).await?;
                }
            }
            Job::Tokens(epoch) => loop {
                let kept = doc! { "token.epoch": uuid(*epoch) };
                let links = ids(db, BROKER_LINKS, kept.clone()).await?;
                if links.is_empty() {
                    break;
                }
                transaction!(db, |tx| {
                    self.require(tx).await?;
                    let mut kept = kept.clone();
                    kept.insert("_id", doc! { "$in": links.clone() });
                    let gone = doc! { "$set": { "token": null } };
                    tx.update_all(BROKER_LINKS, kept, gone).await
                })?;
            },
            Job::RevokeSessions(scope) => {
                session::stamp_revoked(db, *scope).await?;
            }
            Job::RevokeFamilies(scope) => {
                refresh::stamp_revoked_families(db, scope).await?;
            }
            Job::SamlParticipants(org_id, sp_id) => {
                let of_sp = doc! {
                    "org_id": uuid(*org_id),
                    "sp_id": uuid(*sp_id),
                    "protocol": "saml",
                };
                self.delete_all(db, LOGOUT_PARTICIPANTS, &of_sp).await?;
            }
            Job::DirectoryComponent(org_id, component_id) => {
                directory::delete_component_data(db, *org_id, component_id, self).await?;
            }
            Job::AuthzServer(client_id, instance_id) => {
                authorization_services::delete_server_data(db, client_id, *instance_id, self)
                    .await?;
            }
            Job::SsfStream(stream_id) => {
                let of_stream = doc! { "stream_id": stream_id.as_str() };
                self.delete_all(db, SSF_STREAM_SUBJECT_KEYS, &of_stream)
                    .await?;
                self.delete_all(db, SSF_STREAM_SUBJECTS, &of_stream).await?;
                self.delete_all(db, SSF_DELIVERIES, &of_stream).await?;
            }
        }
        Ok(())
    }

    /// What an organization has.
    async fn delete_organization(&self, db: &Db, org_id: Uuid) -> Result<(), Error> {
        let of_org = doc! { "org_id": uuid(org_id) };
        org::delete_memberships(db, org_id, self).await?;
        keycloak::delete_org_keycloak(db, org_id, self).await?;
        scim::delete_org_scim(db, org_id, self).await?;
        oauth_client::delete_clients(db, org_id, self).await?;
        settings::delete_settings(db, org_id, self).await?;
        ssf::delete_org_ssf(db, org_id, self).await?;
        directory::delete_org_directories(db, org_id, self).await?;
        saml::delete_saml(db, org_id, self).await?;
        broker::delete_providers(db, org_id, self).await?;
        let own = doc! { "_id": uuid(org_id) };
        for collection in [SAML_REALM_KEYS, REALM_SETTINGS, REALM_REQUIRED_ACTIONS] {
            self.delete_all(db, collection, &own).await?;
        }
        let pages = doc! { "scope": SettingsScope::Organization(org_id).id() };
        for collection in [UI_ASSETS, UI_VERSIONS, UI_CUSTOMIZATIONS] {
            self.delete_all(db, collection, &pages).await?;
        }
        for collection in [
            GROUP_MEMBERS,
            GROUPS,
            LOCKOUTS,
            INVITATIONS,
            MFA_CHALLENGES,
            WEBAUTHN_CHALLENGES,
            CLIENTS,
            AGENTS,
            INITIAL_ACCESS_TOKENS,
            AUTHORIZATION_CODES,
            CONSENTS,
            RESOURCES,
            USER_ATTRIBUTES,
            USER_NOT_BEFORE,
            BROKER_STATES,
            BROKER_LINKS,
            SAML_LINKS,
            FEDERATED_IDENTITIES,
            SCIM_TOKENS,
            DEVICE_AUTHORIZATIONS,
            BACKCHANNEL_REQUESTS,
            SESSIONS,
            SESSION_ACTIVITY,
            REALM_DEFAULT_SCOPES,
            CLIENT_SCOPE_LINKS,
            PROTOCOL_MAPPERS,
            SCOPE_MAPPINGS,
            KEYCLOAK_ROLE_COMPOSITES,
            KEYCLOAK_ROLE_MAPPINGS,
            SERVICE_ACCOUNT_GROUPS,
            REFRESH_FAMILIES,
            REFRESH_TOKENS,
            REVOKED_ACCESS_TOKENS,
            TOKEN_LINEAGE,
            LOGOUT_PARTICIPANTS,
            BACKCHANNEL_LOGOUTS,
            MEMBER_REQUIRED_ACTIONS,
            AUTHZ_SERVERS,
            AUTHZ_SCOPES,
            AUTHZ_RESOURCES,
            AUTHZ_POLICIES,
        ] {
            self.delete_all(db, collection, &of_org).await?;
        }
        Ok(())
    }

    pub(crate) async fn delete_all(
        &self,
        db: &Db,
        collection: &str,
        filter: &Document,
    ) -> Result<(), Error> {
        loop {
            let ids = ids(db, collection, filter.clone()).await?;
            if ids.is_empty() {
                return Ok(());
            }
            transaction!(db, |tx| {
                self.require(tx).await?;
                let target = doc! {
                    "$and": [filter.clone(), doc! { "_id": { "$in": ids.clone() } }]
                };
                tx.delete(collection, target).await
            })?;
        }
    }
}

/// Run the second pass of every job that is due at `now`. Safe to run from
/// several instances at once. Returns how many it finished. A job that fails
/// does not keep the others from running, now or later: it goes to the back of
/// the line. The last failure is the answer.
pub async fn finish_due(db: &Db, now: DateTime<Utc>) -> Result<u64, Error> {
    let due: Vec<Document> = db
        .collection::<Document>(WORK)
        .find(doc! { "due": { "$lte": micros(now) } })
        .sort(doc! { "due": 1 })
        .limit(JOBS)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    let (mut finished, mut failure) = (0, None);
    for document in &due {
        match finish(db, document).await {
            Ok(deleted) => finished += deleted,
            // Another instance finished it.
            Err(e) if e.is_not_found() => {}
            Err(error) => {
                tracing::warn!(%error, "a deletion could not be finished");
                failure = Some(error);
                if let Err(error) = postpone(db, document, now + SECOND_PASS).await {
                    tracing::warn!(%error, "a deletion could not be postponed");
                }
            }
        }
    }
    failure.map_or(Ok(finished), Err)
}

/// Try the job again at `due`, unless it is no longer the one that was read.
async fn postpone(db: &Db, document: &Document, due: DateTime<Utc>) -> Result<(), Error> {
    let read = doc! { "_id": document.get("_id"), "due": document.get("due") };
    db.collection::<Document>(WORK)
        .update_one(read, doc! { "$set": { "due": micros(due) } })
        .await
        .map_err(db_error)?;
    Ok(())
}

async fn finish(db: &Db, document: &Document) -> Result<u64, Error> {
    let pending = Pending::from(document)?;
    pending.run(db).await?;
    // Not when it was put off meanwhile: there is more to delete.
    let mut read = pending.filter();
    read.insert("due", document.get("due"));
    let deleted = db
        .collection::<Document>(WORK)
        .delete_one(read)
        .await
        .map_err(db_error)?;
    Ok(deleted.deleted_count)
}

async fn ids(db: &Db, collection: &str, filter: Document) -> Result<Vec<Bson>, Error> {
    let found: Vec<Document> = db
        .collection::<Document>(collection)
        .find(filter)
        .projection(doc! { "_id": 1 })
        .limit(BATCH)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    Ok(found
        .into_iter()
        .filter_map(|mut document| document.remove("_id"))
        .collect())
}
