//! The storage traits of `hekatekey-identity`.

mod admin;
mod agent;
pub(crate) mod audit;
mod authorization;
pub(crate) mod authorization_services;
pub(crate) mod broker;
mod client;
mod credential;
pub(crate) mod directory;
mod federated;
mod grant;
mod group;
mod install;
mod invitation;
pub(crate) mod keycloak;
mod keycloak_import;
mod keycloak_sessions;
mod keycloak_tokens;
mod lockout;
mod logout;
pub(crate) mod mfa;
mod mfa_challenge;
pub(crate) mod oauth_client;
pub(crate) mod oidc;
pub(crate) mod org;
mod owners;
mod par;
mod password_reset;
mod provision;
mod rate_limit;
pub(crate) mod refresh;
mod registration;
mod replay;
pub(crate) mod required_actions;
pub(crate) mod saml;
mod saml_key;
pub(crate) mod scim;
pub(crate) mod session;
pub(crate) mod settings;
pub(crate) mod signing_key;
pub(crate) mod ssf;
mod token_binding;
mod ui;
pub(crate) mod webauthn;

use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::future::try_join;
use hekatekey_core::Error;
use uuid::Uuid;

use crate::db::{db_error, Db};
use crate::tx::{Tx, TxError};
use crate::value::{date, uuid, Fields};

pub use admin::FirestoreAdminStore;
pub use agent::FirestoreAgentStore;
pub use audit::FirestoreAuditStore;
pub use authorization::FirestoreAuthorizationStore;
pub use authorization_services::FirestoreAuthorizationServicesStore;
pub use broker::{
    FirestoreBrokerIdentityStore, FirestoreBrokerStateStore, FirestoreBrokerTokenStore,
    FirestoreIdentityProviderStore,
};
pub use client::FirestoreClientStore;
pub use credential::FirestoreCredentialStore;
pub use directory::FirestoreDirectoryStore;
pub use federated::FirestoreFederatedIdentityStore;
pub use grant::{FirestoreBackchannelStore, FirestoreDeviceAuthorizationStore};
pub use group::FirestoreGroupStore;
pub use install::{FirestoreInstaller, FirestoreSealStore};
pub use invitation::FirestoreInvitationStore;
pub use keycloak::FirestoreKeycloakStore;
pub use keycloak_import::FirestoreKeycloakImporter;
pub use lockout::FirestoreLockoutStore;
pub use logout::FirestoreLogoutStore;
pub use mfa::FirestoreMfaStore;
pub use mfa_challenge::FirestoreMfaChallengeStore;
pub use oauth_client::FirestoreOAuthClientStore;
pub use oidc::FirestoreOidcStore;
pub use org::FirestoreOrganizationStore;
pub use par::FirestorePushedRequestStore;
pub use password_reset::FirestorePasswordResetStore;
pub use provision::FirestoreProvisioner;
pub use rate_limit::FirestoreRateLimitStore;
pub use refresh::FirestoreRefreshTokenStore;
pub use registration::FirestoreInitialAccessTokenStore;
pub use replay::{FirestoreJwtReplayStore, FirestoreSubjectSaltStore};
pub use required_actions::FirestoreRequiredActionStore;
pub use saml::FirestoreSamlStore;
pub use scim::FirestoreScimStore;
pub use session::FirestoreSessionStore;
pub use settings::FirestoreSettingsStore;
pub use signing_key::FirestoreSigningKeyStore;
pub use ssf::{FirestoreSecurityEventSink, FirestoreSsfStore};
pub use token_binding::FirestoreTokenBindingStore;
pub use ui::FirestoreUiStore;
pub use webauthn::FirestoreWebAuthnStore;

/// Read what decides who may do what in an organization, with a block like that
/// of [`transaction!`](crate::transaction). All of it is from one moment, and
/// nothing of it had changed when the call began: every change writes
/// `authz_rev` ([`org::authorization_changed`]), which is read again after,
/// with Firestore's strong consistency. `None` when there is no such organization.
macro_rules! of_one_moment {
    ($db:expr, $org_id:expr, |$tx:ident| $body:block) => {
        async {
            let mut left = 5_u32;
            loop {
                let (before, value) = $crate::transaction!($db, |$tx| {
                    let before = $crate::store::revision_in($tx, $org_id).await?;
                    let value: ::std::result::Result<_, $crate::TxError> = async { $body }.await;
                    Ok((before, value?))
                })?;
                if $crate::store::revision($db, $org_id).await? == before {
                    break ::std::result::Result::<_, ::hekatekey_core::Error>::Ok(
                        before.map(|_| value),
                    );
                }
                left -= 1;
                if left == 0 {
                    break Err(::hekatekey_core::Error::Database(
                        "the organization changed at every attempt to read it".into(),
                    ));
                }
                $crate::tx::backoff(5 - left).await;
            }
        }
        .await
    };
}

fn authz_rev(org: Option<Document>) -> Result<Option<Uuid>, Error> {
    org.map(|org| org.uuid("authz_rev")).transpose()
}

pub(crate) async fn revision_in(tx: &mut Tx, org_id: Uuid) -> Result<Option<Uuid>, TxError> {
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    Ok(authz_rev(org)?)
}

pub(crate) async fn revision(db: &Db, org_id: Uuid) -> Result<Option<Uuid>, Error> {
    authz_rev(db.authorizing_read(ORGANIZATIONS, uuid(org_id)).await?)
}

pub(crate) use of_one_moment;

pub(crate) const ORGANIZATIONS: &str = "organizations";
pub(crate) const USERS: &str = "users";
pub(crate) const MEMBERSHIPS: &str = "memberships";
pub(crate) const GROUPS: &str = "groups";
pub(crate) const GROUP_MEMBERS: &str = "group_members";
pub(crate) const LOCKOUTS: &str = "login_lockouts";
pub(crate) const RATE_LIMITS: &str = "rate_limits";
pub(crate) const AUDIT_EVENTS: &str = "audit_events";
pub(crate) const CREDENTIALS: &str = "credentials";
pub(crate) const INVITATIONS: &str = "invitations";
pub(crate) const MFA: &str = "mfa";
pub(crate) const MFA_CHALLENGES: &str = "mfa_challenges";
pub(crate) const PASSWORD_RESETS: &str = "password_resets";
pub(crate) const CLIENTS: &str = "clients";
pub(crate) const OAUTH_CLIENTS: &str = "oauth_clients";
pub(crate) const OAUTH_CLIENT_SECRETS: &str = "oauth_client_secrets";
pub(crate) const AGENTS: &str = "agents";
pub(crate) const INITIAL_ACCESS_TOKENS: &str = "initial_access_tokens";
pub(crate) const SIGNING_KEYS: &str = "signing_keys";
pub(crate) const SIGNING_KEY_SECRETS: &str = "signing_key_secrets";
pub(crate) const AUTHORIZATION_CODES: &str = "authorization_codes";
pub(crate) const CONSENTS: &str = "consents";
pub(crate) const RESOURCES: &str = "resources";
pub(crate) const PUSHED_REQUESTS: &str = "pushed_requests";
pub(crate) const DEVICE_AUTHORIZATIONS: &str = "device_authorizations";
pub(crate) const BACKCHANNEL_REQUESTS: &str = "backchannel_requests";
pub(crate) const SETTINGS: &str = "settings";
pub(crate) const SEAL: &str = "seal";
pub(crate) const INSTALLATION: &str = "installation";
pub(crate) const PLATFORM_ADMINS: &str = "platform_admins";
pub(crate) const OAUTH_CLIENT_POLICIES: &str = "oauth_client_policies";
pub(crate) const UI_ASSETS: &str = "ui_assets";
pub(crate) const UI_CUSTOMIZATIONS: &str = "ui_customizations";
pub(crate) const UI_VERSIONS: &str = "ui_versions";
pub(crate) const SAML_IDENTITY_PROVIDERS: &str = "saml_identity_providers";
pub(crate) const SAML_SERVICE_PROVIDERS: &str = "saml_service_providers";
pub(crate) const SAML_REQUESTS: &str = "saml_requests";
pub(crate) const SAML_ASSERTIONS: &str = "saml_assertions";
pub(crate) const SAML_SIGNING_KEYS: &str = "saml_signing_keys";
pub(crate) const SAML_REALM_KEYS: &str = "saml_realm_keys";
pub(crate) const USER_ATTRIBUTES: &str = "user_attributes";
pub(crate) const USER_NOT_BEFORE: &str = "user_not_before";
pub(crate) const IDENTITY_PROVIDERS: &str = "identity_providers";
pub(crate) const BROKER_STATES: &str = "broker_auth_states";
pub(crate) const BROKER_LINKS: &str = "broker_federated_identities";
pub(crate) const SAML_LINKS: &str = "saml_federated_identities";
pub(crate) const FEDERATED_IDENTITIES: &str = "federated_identities";
pub(crate) const WEBAUTHN_CREDENTIALS: &str = "webauthn_credentials";
pub(crate) const WEBAUTHN_CHALLENGES: &str = "webauthn_challenges";
pub(crate) const JWT_REPLAY: &str = "jwt_replay";
pub(crate) const DEPLOYMENT: &str = "deployment";
pub(crate) const EPHEMERAL: &str = "ephemeral";
pub(crate) const SESSIONS: &str = "sessions";
pub(crate) const SCIM_USERS: &str = "scim_users";
pub(crate) const SCIM_TOKENS: &str = "scim_tokens";
pub(crate) const REALM_SETTINGS: &str = "realm_settings";
pub(crate) const CLIENT_SCOPES: &str = "client_scopes";
pub(crate) const REALM_DEFAULT_SCOPES: &str = "realm_default_scopes";
pub(crate) const CLIENT_SCOPE_LINKS: &str = "client_scope_links";
pub(crate) const PROTOCOL_MAPPERS: &str = "protocol_mappers";
pub(crate) const SCOPE_MAPPINGS: &str = "scope_mappings";
pub(crate) const KEYCLOAK_ROLES: &str = "keycloak_roles";
pub(crate) const KEYCLOAK_ROLE_COMPOSITES: &str = "keycloak_role_composites";
pub(crate) const KEYCLOAK_ROLE_MAPPINGS: &str = "keycloak_role_mappings";
pub(crate) const SERVICE_ACCOUNTS: &str = "service_accounts";
pub(crate) const SERVICE_ACCOUNT_GROUPS: &str = "service_account_groups";
pub(crate) const SESSION_ACTIVITY: &str = "session_activity";
pub(crate) const REFRESH_FAMILIES: &str = "refresh_families";
pub(crate) const REFRESH_TOKENS: &str = "refresh_tokens";
pub(crate) const CLIENT_FAMILY_EPOCHS: &str = "client_family_epochs";
pub(crate) const REVOKED_ACCESS_TOKENS: &str = "revoked_access_tokens";
pub(crate) const TOKEN_LINEAGE: &str = "token_lineage";
pub(crate) const LOGOUT_PARTICIPANTS: &str = "logout_participants";
pub(crate) const BACKCHANNEL_LOGOUTS: &str = "backchannel_logouts";
pub(crate) const SECURITY_EVENTS: &str = "security_events";
pub(crate) const SSF_STREAMS: &str = "ssf_streams";
pub(crate) const SSF_STREAM_SUBJECTS: &str = "ssf_stream_subjects";
pub(crate) const SSF_STREAM_SUBJECT_KEYS: &str = "ssf_stream_subject_keys";
pub(crate) const SSF_DELIVERIES: &str = "ssf_deliveries";
pub(crate) const SSF_SIGNING_KEYS: &str = "ssf_signing_keys";
pub(crate) const REALM_REQUIRED_ACTIONS: &str = "realm_required_actions";
pub(crate) const MEMBER_REQUIRED_ACTIONS: &str = "member_required_actions";
pub(crate) const DIRECTORY_COMPONENTS: &str = "directory_components";
pub(crate) const DIRECTORY_SYNC: &str = "directory_sync";
pub(crate) const DIRECTORY_USERS: &str = "directory_users";
pub(crate) const DIRECTORY_GROUPS: &str = "directory_groups";
pub(crate) const AUTHZ_SERVERS: &str = "authz_servers";
pub(crate) const AUTHZ_SCOPES: &str = "authz_scopes";
pub(crate) const AUTHZ_RESOURCES: &str = "authz_resources";
pub(crate) const AUTHZ_POLICIES: &str = "authz_policies";

/// How long a code or a request is kept after it expired: one presented late is
/// then still answered as expired, denied or used, and not as unknown.
pub(crate) const KEPT: Duration = Duration::days(1);

/// Delete what is only [`KEPT`] and expired before `before`.
pub(crate) async fn purge(db: &Db, collection: &str, before: DateTime<Utc>) -> Result<u64, Error> {
    let expired = doc! { "ttl": { "$lt": date(before + KEPT) } };
    let documents = db.collection::<Document>(collection);
    let deleted = documents.delete_many(expired).await.map_err(db_error)?;
    Ok(deleted.deleted_count)
}

/// What was read, if its organization is still there: it goes after it.
pub(crate) async fn in_live_org(
    db: &Db,
    found: Option<Document>,
) -> Result<Option<Document>, Error> {
    let Some(found) = found else { return Ok(None) };
    let org = uuid(found.uuid("org_id")?);
    let org: Option<Document> = db.authorizing_read(ORGANIZATIONS, org).await?;
    Ok(org.map(|_| found))
}

/// Fails when there is no such organization. It may be deleted at the same
/// moment: what the transaction adds to it goes with the second pass.
pub(crate) async fn require_org(tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
    match tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? {
        Some(_) => Ok(()),
        None => Err(org::no_org(org_id).into()),
    }
}

/// Fails when there is no such organization or account, as [`require_org`].
pub(crate) async fn require_account(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), TxError> {
    require_org(tx, org_id).await?;
    match tx.find(USERS, doc! { "_id": uuid(user_id) }).await? {
        Some(_) => Ok(()),
        None => Err(org::no_user(user_id).into()),
    }
}

/// What was read, if the organization and the account it names, when it names
/// them, are still there: it goes after them.
pub(crate) async fn live(db: &Db, found: Option<Document>) -> Result<Option<Document>, Error> {
    let Some(found) = found else { return Ok(None) };
    let is_there = |collection, id: Option<Uuid>| async move {
        let Some(id) = id else { return Ok(true) };
        let parent: Option<Document> = db.authorizing_read(collection, uuid(id)).await?;
        Ok::<_, Error>(parent.is_some())
    };
    let (org, user) = try_join(
        is_there(ORGANIZATIONS, found.opt_uuid("org_id")?),
        is_there(USERS, found.opt_uuid("user_id")?),
    )
    .await?;
    Ok((org && user).then_some(found))
}

/// The document `id`, if it is [`live`].
pub(crate) async fn read_live(
    db: &Db,
    collection: &str,
    id: &str,
) -> Result<Option<Document>, Error> {
    live(db, db.authorizing_read(collection, id).await?).await
}

/// Whether the organization and account named by `document`, when it names
/// them, are still there in `tx`.
pub(crate) async fn is_live_in(tx: &mut Tx, document: &Document) -> Result<bool, TxError> {
    for (parents, parent) in [(ORGANIZATIONS, "org_id"), (USERS, "user_id")] {
        if let Some(id) = document.opt_uuid(parent)? {
            if tx.find(parents, doc! { "_id": uuid(id) }).await?.is_none() {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// As [`read_live`], in a transaction. It allows something only if the
/// transaction also writes: the write is atomic with this read.
pub(crate) async fn find_live(
    tx: &mut Tx,
    collection: &str,
    id: &str,
) -> Result<Option<Document>, TxError> {
    let Some(found) = tx.find(collection, doc! { "_id": id }).await? else {
        return Ok(None);
    };
    Ok(is_live_in(tx, &found).await?.then_some(found))
}
