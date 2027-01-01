//! Storage ports: the traits a backend implements besides the `*Store`
//! traits defined next to their domain types, and the plain records they
//! exchange.
//!
//! Every trait is object-safe and has no default methods, so a backend that
//! misses one does not compile. Where a method documents a write as atomic,
//! that is part of its contract, not a property of one database.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde_json::Value;
use uuid::Uuid;

use crate::admin::{AccessState, SessionAdminStore, UserAdminStore};
use crate::agent::AgentStore;
use crate::audit::AuditStore;
use crate::audit::NewAuditEvent;
use crate::authorization::{AuthorizationCodeStore, ConsentStore, ResourceStore};
use crate::authorization_services::AuthorizationServicesStore;
use crate::backchannel::BackchannelStore;
use crate::broker::{
    BrokerStateStore, BrokerTokenStore, FederatedIdentityStore as BrokerFederatedIdentityStore,
    IdentityProviderStore,
};
use crate::client::ClientStore;
use crate::credential::CredentialStore;
use crate::device::DeviceAuthorizationStore;
use crate::group::GroupStore;
use crate::install::Installer;
use crate::invitation::Invitation;
use crate::invitation::InvitationStore;
use crate::keycloak_import::KeycloakImporter;
use crate::keycloak_storage::KeycloakStore;
use crate::ldap::store::DirectoryStore;
use crate::lockout::LockoutStore;
use crate::mfa::MfaStore;
use crate::mfa_challenge::MfaChallengeStore;
use crate::oauth_client::{OAuthClient, OAuthClientStore};
use crate::oidc::UserProfile;
use crate::org_store::OrganizationStore;
use crate::org_store::{Membership, Organization, User};
use crate::par::PushedRequestStore;
use crate::password_reset::PasswordResetStore;
use crate::rate_limit::RateLimitStore;
use crate::refresh::{
    AccessTokenDenylist, FamilyRevocationReason, FamilyStatus, RefreshExchange, RefreshRule,
    RefreshTokenRecord, RefreshTokenStore,
};
use crate::required_actions::RequiredActionStore;
use crate::saml::store::SamlStorage;
use crate::scim::store::{ScimStore, ScimTokenStore};
use crate::seal::SealedRootKey;
use crate::security_event::SecurityEventSink;
use crate::session::SessionStore;
use crate::signing_key::SigningKeyStore;
use crate::ssf::store::SsfStore;
use crate::webauthn::WebAuthnStore;

/// How a session was authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionAuthentication {
    pub auth_time: DateTime<Utc>,
    /// RFC 8176 values; empty for a session from before they were recorded.
    pub amr: Vec<String>,
}

/// The provider's policy for one client (see
/// `hekatekey_server::oauth::resources::ClientPolicy`). Defaults for a client
/// without a stored policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredClientPolicy {
    pub first_party: bool,
    pub require_pkce: bool,
    pub all_organizations: bool,
    pub headless_login_uri: Option<String>,
    pub headless_origins: Vec<String>,
    /// The FAPI 2.0 profile the client is held to (`fapi2-security`,
    /// `fapi2-message-signing`); `None` follows its organization.
    pub fapi_profile: Option<String>,
    /// Origins allowed to call the client-facing endpoints from a browser
    /// (CORS), besides its redirect URIs' origins.
    pub web_origins: Vec<String>,
    /// The client's own token and session lifetimes.
    pub lifetimes: crate::session_lifetimes::ClientLifetimes,
}

impl Default for StoredClientPolicy {
    fn default() -> Self {
        StoredClientPolicy {
            first_party: false,
            require_pkce: true,
            all_organizations: false,
            headless_login_uri: None,
            headless_origins: Vec::new(),
            fapi_profile: None,
            web_origins: Vec::new(),
            lifetimes: Default::default(),
        }
    }
}

/// One stored interaction.
#[derive(Clone, Debug)]
pub struct InteractionRow {
    pub interaction_id: Uuid,
    pub client_id: String,
    pub state: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// An RP's grant in a session that has ended and was not handled yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndedGrant {
    pub session_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    /// The Keycloak realm the client signed in under, `None` for a sign-in
    /// under the deployment's own issuer.
    pub realm: Option<String>,
}

/// A back-channel logout request to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackchannelLogout {
    pub logout_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub session_id: Uuid,
    /// The Keycloak realm whose issuer and client ids the Logout Token
    /// carries (see [`EndedGrant::realm`]).
    pub realm: Option<String>,
    pub uri: String,
    pub attempts: i32,
    pub status: String,
    pub last_error: Option<String>,
}

/// A stored end-session request.
#[derive(Clone, Debug)]
pub struct LogoutRequestRow {
    pub request_id: Uuid,
    pub browser_hash: Option<String>,
    pub state: Value,
    pub expires_at: DateTime<Utc>,
}

/// An uploaded asset's metadata (without its bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiAsset {
    pub asset_id: Uuid,
    pub scope: String,
    pub kind: String,
    pub content_type: String,
    pub sha256: String,
    pub size: i64,
    pub created_at: DateTime<Utc>,
}

/// One stored version of a stylesheet or template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiVersion {
    pub version: i32,
    pub source: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
}

/// What an API key's client is configured with beyond its scopes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientTokenSettings {
    /// RFC 9449 §5.2: refuse token requests without a DPoP proof.
    pub dpop_bound_access_tokens: bool,
    /// The protected resource this client is (its identifier), if it is
    /// one: introspection reports tokens issued for that resource active to
    /// this client only.
    pub resource_uri: Option<String>,
}

/// Which row a document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingsScope {
    /// The deployment-wide settings.
    Global,
    /// Overrides for one organization.
    Organization(Uuid),
}

impl SettingsScope {
    /// The row id: `global` or `org:<uuid>`.
    pub fn id(&self) -> String {
        match self {
            SettingsScope::Global => "global".to_string(),
            SettingsScope::Organization(org_id) => format!("org:{org_id}"),
        }
    }

    /// The organization, unless global.
    pub fn org_id(&self) -> Option<Uuid> {
        match self {
            SettingsScope::Global => None,
            SettingsScope::Organization(org_id) => Some(*org_id),
        }
    }
}

/// One stored document.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsRow {
    pub scope: SettingsScope,
    pub document: serde_json::Value,
    /// Starts at 1, incremented by every write.
    pub version: i64,
    pub updated_at: DateTime<Utc>,
    /// The operator who last wrote it (`None` for `hekatekey init`).
    pub updated_by: Option<Uuid>,
}

/// An initial access token as listed (never the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialAccessToken {
    pub token_id: Uuid,
    pub org_id: Uuid,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<i32>,
    pub uses: i32,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// The profile and already-hashed password of an account being created.
pub struct NewAccount<'a> {
    pub email: &'a str,
    pub display_name: Option<&'a str>,
    /// Output of `hekatekey_identity::credential::hash_password` — never a
    /// plaintext password.
    pub password_hash: &'a str,
}

/// What [`RefreshTokenStorage::inspect_bound`] reads: the token, its
/// family's status, and the family's sender-constraint bindings.
#[derive(Debug, Clone)]
pub struct InspectedRefreshToken {
    pub status: FamilyStatus,
    pub token: RefreshTokenRecord,
    /// The DPoP key thumbprint the family is bound to (RFC 9449 §5).
    pub dpop_jkt: Option<String>,
    /// The TLS client certificate thumbprint (`x5t#S256`) the family is
    /// bound to (RFC 8705 §4).
    pub tls_x5t_s256: Option<String>,
}

/// The OpenID Provider's own records: how a session was authenticated, users'
/// standard-claims profiles, organization slugs, client policies and the
/// hosted pages' interactions.
#[async_trait]
pub trait OidcStore: Send + Sync {
    /// Record how `session_id` was authenticated.
    async fn set_session_authentication(
        &self,
        session_id: Uuid,
        auth_time: DateTime<Utc>,
        amr: &[String],
    ) -> Result<(), Error>;

    /// How `session_id` was authenticated (`auth_time` falls back to the
    /// session's creation).
    async fn session_authentication(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionAuthentication>, Error>;

    /// `user_id`'s standard claims (`None`: no such user).
    async fn user_profile(&self, user_id: Uuid) -> Result<Option<UserProfile>, Error>;

    /// Replace `user_id`'s profile claims (and `name` → display name). The
    /// email address and its verification are not changed here.
    async fn set_user_profile(&self, user_id: Uuid, profile: &UserProfile) -> Result<(), Error>;

    /// Mark `user_id`'s email address verified (or not).
    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), Error>;

    /// Mark `user_id`'s email address verified if it is still `address`,
    /// whatever the case. Whether it was.
    async fn verify_email(&self, user_id: Uuid, address: &str) -> Result<bool, Error>;

    /// Look up the single user whose profile holds this verified E.164 phone
    /// number (`phone_number == phone_number && phone_number_verified == true`).
    async fn user_by_verified_phone(&self, phone_number: &str) -> Result<Option<Uuid>, Error>;

    /// The organization whose slug is `slug`, whatever the case, and its
    /// slug as it was written.
    async fn organization_by_slug(&self, slug: &str) -> Result<Option<(Uuid, String)>, Error>;

    /// Set (or clear) `org_id`'s slug. A slug taken by another organization
    /// is a validation error.
    async fn set_organization_slug(&self, org_id: Uuid, slug: Option<&str>) -> Result<(), Error>;

    /// `org_id`'s slug, if it has one.
    async fn organization_slug(&self, org_id: Uuid) -> Result<Option<String>, Error>;

    /// `client_id`'s policy (the defaults when none is stored).
    async fn client_policy(&self, client_id: &str) -> Result<StoredClientPolicy, Error>;

    /// Replace `client_id`'s policy.
    async fn set_client_policy(
        &self,
        client_id: &str,
        policy: &StoredClientPolicy,
        updated_by: Option<Uuid>,
    ) -> Result<(), Error>;

    /// Whether `origin` (`scheme://host[:port]`) is that of some stored
    /// client's redirect URI or listed in some client policy's web
    /// origins: whether a CORS preflight from it is worth approving.
    async fn origin_is_registered(&self, origin: &str) -> Result<bool, Error>;

    /// Forget `client_id`'s policy (when the client is deleted).
    async fn delete_client_policy(&self, client_id: &str) -> Result<(), Error>;

    async fn create_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: &str,
        client_id: &str,
        state: &serde_json::Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error>;

    /// The open (unexpired, uncompleted) interaction `interaction_id`
    /// started by the browser whose binding hashes to `browser_hash`.
    /// `browser_hash` `None` skips the binding check — only for the
    /// headless API, whose callers authenticate the interaction otherwise
    /// (see the server's headless module).
    async fn open_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<InteractionRow>, Error>;

    /// Replace an open interaction's state. `false` when it is no longer
    /// open.
    async fn update_interaction(
        &self,
        interaction_id: Uuid,
        state: &serde_json::Value,
    ) -> Result<bool, Error>;

    /// Complete an interaction, atomically: `true` for the one caller that
    /// completes it, `false` for every other (a double submit).
    async fn complete_interaction(
        &self,
        interaction_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Delete interactions that expired before `before`.
    async fn purge_interactions(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// OpenID Connect logout: which clients a session signed in to, the
/// back-channel outbox and pending logout confirmations.
#[async_trait]
pub trait LogoutStore: Send + Sync {
    /// Record that `client_id` got a grant in `session_id` (idempotent),
    /// under Keycloak realm `realm` if any (the latest sign-in's).
    async fn record_session_client(
        &self,
        session_id: Uuid,
        client_id: &str,
        user_id: Uuid,
        org_id: Uuid,
        realm: Option<&str>,
    ) -> Result<(), Error>;

    /// The clients that got a grant in `session_id`, oldest first.
    async fn clients_of_session(&self, session_id: Uuid) -> Result<Vec<String>, Error>;

    /// Up to `limit` grants whose session was revoked (or deleted) and that
    /// were not handled yet.
    async fn ended_grants(&self, limit: u32) -> Result<Vec<EndedGrant>, Error>;

    /// Mark `grant` handled and, when `backchannel_uri` is given, queue its
    /// back-channel logout — atomically. `false` when another worker
    /// handled it first (nothing is queued then).
    async fn end_grant(
        &self,
        grant: &EndedGrant,
        backchannel_uri: Option<&str>,
    ) -> Result<bool, Error>;

    /// Revoke the offline (`offline_access`) refresh-token families issued
    /// from `session_id` — the ones that outlive their session unless the
    /// logout policy says otherwise. Returns how many.
    async fn revoke_offline_families(&self, session_id: Uuid) -> Result<u64, Error>;

    /// Lease up to `limit` due pending requests for `lease`.
    ///
    /// Due-ness and the lease are decided by the database clock, the one
    /// that stamps `next_attempt_at` when a request is queued (its
    /// default) and when a retry is scheduled (`backchannel_failed`):
    /// comparing against the caller's clock instead left a request just
    /// queued (or made due) undelivered whenever that clock lagged the
    /// database's, even by a millisecond, and leases of instances with
    /// different clocks disagreed.
    async fn claim_backchannel(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<BackchannelLogout>, Error>;

    /// The RP accepted the logout.
    async fn backchannel_delivered(&self, logout_id: Uuid) -> Result<(), Error>;

    /// An attempt failed: retry after `retry_in` (on the database clock,
    /// see `claim_backchannel`), or give up (`None`).
    async fn backchannel_failed(
        &self,
        logout_id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error>;

    /// Every back-channel logout queued for `session_id` (diagnostics and
    /// tests).
    async fn backchannel_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<BackchannelLogout>, Error>;

    /// Housekeeping: drop finished deliveries and handled grants finished
    /// before `before`, grants of sessions that simply expired before
    /// `before`, and expired end-session requests.
    async fn prune(&self, before: DateTime<Utc>) -> Result<u64, Error>;

    /// Store a request; `browser_hash` `None` until a browser picks it up.
    async fn create_request(
        &self,
        request_id: Uuid,
        browser_hash: Option<&str>,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error>;

    /// An open (not completed, not expired) request.
    async fn open_request(
        &self,
        request_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<LogoutRequestRow>, Error>;

    /// Bind an unbound request to a browser and replace its state. `false`
    /// when it was already bound (or is gone).
    async fn bind_request(
        &self,
        request_id: Uuid,
        browser_hash: &str,
        state: &Value,
    ) -> Result<bool, Error>;

    /// Complete a request, once: `false` when it was already completed.
    async fn complete_request(&self, request_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error>;
}

/// Hosted-UI customization: assets, stylesheets and templates per scope
/// (`global` or `org:<uuid>`), with at most one active version each.
#[async_trait]
pub trait UiStore: Send + Sync {
    async fn create_asset(
        &self,
        scope: &str,
        kind: &str,
        content_type: &str,
        sha256: &str,
        bytes: &[u8],
        created_by: Option<Uuid>,
    ) -> Result<UiAsset, Error>;

    /// An asset and its bytes.
    async fn asset(&self, asset_id: Uuid) -> Result<Option<(UiAsset, Vec<u8>)>, Error>;

    async fn list_assets(&self, scope: &str) -> Result<Vec<UiAsset>, Error>;

    async fn delete_asset(&self, scope: &str, asset_id: Uuid) -> Result<(), Error>;

    /// Store `css` as the next version for `scope` and make it active.
    async fn put_stylesheet(
        &self,
        scope: &str,
        css: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error>;

    /// The active stylesheet of `scope`.
    async fn active_stylesheet(&self, scope: &str) -> Result<Option<UiVersion>, Error>;

    /// Every stylesheet of `scope`, newest first.
    async fn stylesheet_versions(&self, scope: &str) -> Result<Vec<UiVersion>, Error>;

    /// Make `version` the active stylesheet again (`None`: deactivate all,
    /// back to no custom CSS). The version's text is returned for the
    /// caller to re-validate BEFORE calling this.
    async fn activate_stylesheet(&self, scope: &str, version: Option<i32>) -> Result<(), Error>;

    async fn put_template(
        &self,
        scope: &str,
        page: &str,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error>;

    /// Every active template override of `scope`: `(page, version, source)`.
    async fn active_templates(&self, scope: &str) -> Result<Vec<(String, i32, String)>, Error>;

    /// Every template of `page` in `scope`, newest first.
    async fn template_versions(&self, scope: &str, page: &str) -> Result<Vec<UiVersion>, Error>;

    async fn activate_template(
        &self,
        scope: &str,
        page: &str,
        version: Option<i32>,
    ) -> Result<(), Error>;

    /// A fingerprint of every active customization of `scope` (stylesheet
    /// and template versions), for caches to notice a change.
    async fn customization_fingerprint(&self, scope: &str) -> Result<String, Error>;
}

/// Sender-constrained tokens and token exchange: seen `jti`s, per-client token
/// settings, family bindings and token lineage.
#[async_trait]
pub trait TokenBindingStore: Send + Sync {
    /// Remember `key` until `expires_at`. `true` when it was not already
    /// remembered (or its earlier row had expired); `false` for a replay.
    async fn insert_seen(&self, key: &str, expires_at: DateTime<Utc>) -> Result<bool, Error>;

    /// Drop seen keys and lineage rows past their expiry. Returns how many.
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error>;

    /// The token settings of client `client_id` (of whatever organization:
    /// call only after the client authenticated). `None` when unknown.
    async fn client_token_settings(
        &self,
        client_id: Uuid,
    ) -> Result<Option<ClientTokenSettings>, Error>;

    /// Set the token settings of client `client_id` of `org_id`. 404 when
    /// the organization has no such client.
    async fn set_client_token_settings(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        settings: &ClientTokenSettings,
    ) -> Result<(), Error>;

    /// The DPoP key thumbprint family `family_id` is bound to, if any.
    async fn family_jkt(&self, family_id: Uuid) -> Result<Option<String>, Error>;

    /// Bind an unbound family to `jkt`. Returns the thumbprint the family
    /// is bound to afterwards: `jkt`, or the one another request bound it
    /// to first — a binding is never replaced.
    async fn bind_family(&self, family_id: Uuid, jkt: &str) -> Result<Option<String>, Error>;

    /// The certificate thumbprint (`x5t#S256`) family `family_id` is bound
    /// to, if any (RFC 8705 §4).
    async fn family_x5t(&self, family_id: Uuid) -> Result<Option<String>, Error>;

    /// Bind an unbound family to the certificate with thumbprint `x5t`.
    /// Returns the thumbprint the family is bound to afterwards — a
    /// binding is never replaced.
    async fn bind_family_certificate(
        &self,
        family_id: Uuid,
        x5t: &str,
    ) -> Result<Option<String>, Error>;

    /// Record that token `jti` was exchanged from access token `parent_jti`
    /// (or from a refresh token: `None`) at the root of refresh family
    /// `family_id`.
    async fn record_lineage(
        &self,
        jti: Uuid,
        org_id: Uuid,
        parent_jti: Option<Uuid>,
        family_id: Option<Uuid>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error>;

    /// Deny every token exchanged, directly or through others, from access
    /// token `jti`, until each one's own `exp`. Returns how many were newly
    /// denied.
    async fn revoke_descendants(&self, jti: Uuid) -> Result<u64, Error>;
}

/// Settings documents. Untyped here: the server validates before writing.
///
/// One field is the store's to look at: no two organizations have the same
/// `customDomain`, compared by [`host_name`](crate::custom_domain::host_name).
/// The transaction that writes the second one fails with
/// [`taken`](crate::custom_domain::taken) and changes nothing, however many
/// write at once.
#[async_trait]
pub trait SettingsStore: Send + Sync {
    /// The document for `scope`, if one was ever written.
    async fn get(&self, scope: SettingsScope) -> Result<Option<SettingsRow>, Error>;

    /// Every document: the global one (if any) and every organization's.
    async fn list(&self) -> Result<Vec<SettingsRow>, Error>;

    /// Write `document` for `scope`, creating the row or replacing it and
    /// bumping its version. An organization that does not exist is a
    /// [`Error::NotFound`].
    async fn put(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        updated_by: Option<Uuid>,
    ) -> Result<SettingsRow, Error>;

    /// [`Self::put`], only while the document is still at `version` (`None`:
    /// while there is none). `None`: it is not, and nothing was written.
    async fn replace(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        version: Option<i64>,
        updated_by: Option<Uuid>,
    ) -> Result<Option<SettingsRow>, Error>;

    /// Remove an organization's overrides (it then follows the global
    /// settings). `false` when there were none. The global row cannot be
    /// deleted.
    async fn delete_organization(&self, org_id: Uuid) -> Result<bool, Error>;
}

/// The one stored sealed root key.
#[async_trait]
pub trait SealStore: Send + Sync {
    /// The sealed root key, or `None` before initialization.
    async fn get(&self) -> Result<Option<SealedRootKey>, Error>;
}

/// The writes of an account's lifecycle that must be all-or-nothing.
#[async_trait]
pub trait Provisioner: Send + Sync {
    /// Whether any account exists (what first-account-only sign-up asks).
    async fn any_account_exists(&self) -> Result<bool, Error>;

    /// Create a user with a password, a new organization named
    /// `organization_name`, and the user as its active owner. With
    /// `organization_id`, the organization takes that id. Fails with a 400-shaped error
    /// when the email is already registered.
    async fn create_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(User, Organization, Membership), Error>;

    /// As [`Self::create_account_with_organization`], for the deployment's
    /// first account: `None`, with nothing written, when there is one
    /// already. Of several at once, one is the first.
    async fn create_first_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
    ) -> Result<Option<(User, Organization, Membership)>, Error>;

    /// Redeem `invitation` for someone with no account yet: create the user
    /// (with the invitation's email) and password, join the organization
    /// with the invited role, and mark the invitation accepted. Fails, and
    /// writes nothing, when the invitation is no longer pending or the
    /// email is already registered.
    async fn create_account_from_invitation(
        &self,
        account: NewAccount<'_>,
        invitation: &Invitation,
    ) -> Result<(User, Membership), Error>;

    /// Redeem `invitation` for an existing user: join the organization with
    /// the invited role and mark the invitation accepted. Fails, and writes
    /// nothing, when the invitation is no longer pending or the user already
    /// belongs to the organization.
    async fn join_organization_from_invitation(
        &self,
        user_id: Uuid,
        invitation: &Invitation,
    ) -> Result<Membership, Error>;
}

/// RFC 7591 §3 initial access tokens, by SHA-256.
#[async_trait]
pub trait InitialAccessTokenStore: Send + Sync {
    async fn create(
        &self,
        org_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        max_uses: Option<i32>,
        created_by: Option<Uuid>,
    ) -> Result<InitialAccessToken, Error>;

    /// Count one use of the token with `token_hash` and return its
    /// organization — `None` when it is unknown, expired, revoked or used
    /// up. Atomic: two concurrent uses of a single-use token cannot both
    /// succeed.
    async fn consume(&self, token_hash: &str) -> Result<Option<Uuid>, Error>;

    async fn list(&self, org_id: Uuid) -> Result<Vec<InitialAccessToken>, Error>;

    /// Revoke one of `org_id`'s tokens; `false` when there is no such
    /// token in that organization.
    async fn revoke(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error>;
}

/// Namespace of access-token `jti`s issued while the client asked for a
/// lightweight access token. The `jti` itself stays a UUID.
pub const LIGHTWEIGHT_ACCESS: &str = "lightweight-access";

/// `jti`s already accepted, per namespace.
#[async_trait]
pub trait JwtReplayStore: Send + Sync {
    /// Record `jti` in `namespace` until `expires_at`. `true` when this is
    /// its first use, `false` for a replay. A row whose `expires_at` has
    /// passed does not count (it is replaced).
    async fn record(
        &self,
        namespace: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Whether `jti` is recorded in `namespace` and has not expired.
    /// A row `record` would still treat as a replay.
    async fn contains(&self, namespace: &str, jti: &str) -> Result<bool, Error>;

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error>;
}

/// Accounts linked to a trusted issuer's subject, per organization.
#[async_trait]
pub trait FederatedIdentityStore: Send + Sync {
    async fn find(&self, org_id: Uuid, issuer: &str, subject: &str) -> Result<Option<Uuid>, Error>;

    /// Link, or return the user an earlier (concurrent) link chose.
    async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error>;

    /// The active member of `org_id` with `email` (case-insensitive), if
    /// any.
    async fn member_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<Uuid>, Error>;
}

/// The deployment's pairwise subject salt.
#[async_trait]
pub trait SubjectSaltStore: Send + Sync {
    /// The salt, creating it from `fresh` the first time.
    async fn get_or_create(&self, fresh: &[u8]) -> Result<Vec<u8>, Error>;
}

/// [`OAuthClientStore`] and the combined read the token endpoint makes.
#[async_trait]
pub trait OAuthClientStorage: OAuthClientStore + Send + Sync {
    /// `get` and `secret_hash` in
    /// one statement — what authenticating a client by its secret reads.
    async fn get_with_secret_hash(
        &self,
        client_id: &str,
    ) -> Result<Option<(OAuthClient, Option<String>)>, Error>;
}

/// [`RefreshTokenStore`] and what the token endpoint needs beyond it: sender
/// bindings read with the token, and rotation recorded in the audit trail in
/// the same atomic write.
#[async_trait]
pub trait RefreshTokenStorage: RefreshTokenStore + AccessTokenDenylist + Send + Sync {
    /// Revoke every live refresh family issued to OAuth client
    /// `client_id` (when the client is deleted: RFC 7592 §2.3 — its grants
    /// end with it). Their access tokens stop being accepted by the issuer
    /// at once. Returns how many families were revoked.
    async fn revoke_families_for_client(&self, client_id: &str) -> Result<u64, Error>;

    /// Revoke every live refresh family of `user_id`, in every organization,
    /// offline ones included, but not those of `except_session` (the one a
    /// user changing their password stays in). For when what the user granted
    /// may have been granted by somebody else: a new password, a disabled
    /// account.
    async fn revoke_families_for_user(
        &self,
        user_id: Uuid,
        except_session: Option<Uuid>,
    ) -> Result<(), Error>;

    /// Revoke every live refresh family in organization `org_id`, or only
    /// those of `user_id` there, offline ones included, whatever session
    /// they came from. The user's families in other organizations stay. For
    /// when an administrator signs a member, or everyone, out of the
    /// organization: ending one session leaves offline access
    /// (`revoke_families_for_session`), this does not.
    async fn revoke_families_in_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
        reason: FamilyRevocationReason,
    ) -> Result<(), Error>;

    /// The organization a client (service account) belongs to, or `None`
    /// if no client has this id. What an OAuth token endpoint needs before
    /// it can call the org-scoped
    /// `verify_client_secret`:
    /// an OAuth request names only `client_id`. The answer is not a secret
    /// (an org id is not a credential) and a caller must still verify the
    /// secret — with the same Argon2 cost on a miss — before trusting it.
    async fn client_org(&self, client_id: Uuid) -> Result<Option<Uuid>, Error>;

    /// `inspect`, with the family's DPoP and
    /// certificate bindings: one statement.
    async fn inspect_bound(&self, token_hash: &str)
        -> Result<Option<InspectedRefreshToken>, Error>;

    /// `exchange`, recording `audit` in the same
    /// transaction when the token rotates: the rotation and its audit
    /// event commit together, with one WAL flush. Nothing is recorded
    /// when the exchange is refused.
    async fn exchange_recording(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error>;

    /// `renew`, recording `audit` with it as
    /// `exchange_recording` does.
    async fn renew_recording(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error>;
}

/// [`MfaChallengeStore`] and its housekeeping.
#[async_trait]
pub trait MfaChallengeStorage: MfaChallengeStore + Send + Sync {
    /// Delete challenges that expired before `before` — housekeeping; an
    /// expired row is already unusable (see
    /// [`find_open_challenge`](MfaChallengeStore::find_open_challenge)).
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// User and session administration, and a member's standing in one read.
#[async_trait]
pub trait AdminStorage: UserAdminStore + SessionAdminStore + Send + Sync {
    /// `user_id`'s membership of `org_id`, if any, with the blocks
    /// `access_state` reads: one round trip, every lookup
    /// by primary key.
    async fn member_standing(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<(Option<Membership>, AccessState), Error>;
}

/// Codes, consent and resource servers: one store implements the three.
pub trait AuthorizationStorage: AuthorizationCodeStore + ConsentStore + ResourceStore {}

impl<T: AuthorizationCodeStore + ConsentStore + ResourceStore> AuthorizationStorage for T {}

/// SCIM resources and the tokens that reach them.
pub trait ScimStorage: ScimStore + ScimTokenStore {}

impl<T: ScimStore + ScimTokenStore> ScimStorage for T {}

/// Connection-pool utilization snapshot reported by pooled storage backends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub active: u32,
    pub idle: u32,
}

/// Backend health probe and optional connection-pool diagnostics.
#[async_trait]
pub trait StorageDiagnostics: Send + Sync {
    async fn ping(&self) -> Result<(), Error>;
    fn pool_stats(&self) -> Option<PoolStats> {
        None
    }
}

/// Summary of one expired-row garbage-collection pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub total_deleted: u64,
}

/// Unified background TTL / garbage-collection port for expired ephemeral records.
#[async_trait]
pub trait StoragePruner: Send + Sync {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error>;
}

/// Default no-op [`StoragePruner`] for backends with native TTL (e.g. DynamoDB).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPruner;

#[async_trait]
impl StoragePruner for NoopPruner {
    async fn prune_expired(&self, _now: DateTime<Utc>) -> Result<PruneReport, Error> {
        Ok(PruneReport::default())
    }
}

/// One backend: every store a server needs. Each backend crate builds its
/// own (`hekatekey_postgres::storage`). Cheap to clone.
#[derive(Clone)]
pub struct Storage {
    /// Organizations, users and memberships.
    pub orgs: Arc<dyn OrganizationStore>,
    /// Sessions.
    pub sessions: Arc<dyn SessionStore>,
    /// Password hashes.
    pub credentials: Arc<dyn CredentialStore>,
    /// API keys (service accounts).
    pub clients: Arc<dyn ClientStore>,
    /// Invitations.
    pub invitations: Arc<dyn InvitationStore>,
    /// All-or-nothing account creation.
    pub provisioner: Arc<dyn Provisioner>,
    /// Password reset tokens.
    pub password_resets: Arc<dyn PasswordResetStore>,
    /// Agents.
    pub agents: Arc<dyn AgentStore>,
    /// Groups.
    pub groups: Arc<dyn GroupStore>,
    /// User and session administration.
    pub admin: Arc<dyn AdminStorage>,
    /// Account lockout.
    pub lockouts: Arc<dyn LockoutStore>,
    /// Rate-limit counters.
    pub rate_limits: Arc<dyn RateLimitStore>,
    /// The audit trail.
    pub audit: Arc<dyn AuditStore>,
    /// Second factors.
    pub mfa: Arc<dyn MfaStore>,
    /// Sign-ins waiting for a second factor.
    pub mfa_challenges: Arc<dyn MfaChallengeStorage>,
    /// WebAuthn / Passkeys credentials and single-use ceremony challenges.
    pub webauthn: Arc<dyn WebAuthnStore>,
    /// Token signing keys.
    pub signing_keys: Arc<dyn SigningKeyStore>,
    /// Refresh families and the access-token denylist.
    pub refresh_tokens: Arc<dyn RefreshTokenStorage>,
    /// Sender constraints, replay and token lineage.
    pub token_bindings: Arc<dyn TokenBindingStore>,
    /// Codes, consent and resource servers.
    pub authorization: Arc<dyn AuthorizationStorage>,
    /// Profiles, slugs, client policies, interactions.
    pub oidc: Arc<dyn OidcStore>,
    /// Pushed authorization requests (RFC 9126).
    pub pushed_requests: Arc<dyn PushedRequestStore>,
    /// Device authorizations (RFC 8628).
    pub device: Arc<dyn DeviceAuthorizationStore>,
    /// Backchannel authentication requests (CIBA).
    pub backchannel: Arc<dyn BackchannelStore>,
    /// Hosted-UI customization.
    pub ui: Arc<dyn UiStore>,
    /// OAuth clients.
    pub oauth_clients: Arc<dyn OAuthClientStorage>,
    /// Initial access tokens (RFC 7591).
    pub initial_access_tokens: Arc<dyn InitialAccessTokenStore>,
    /// `jti`s of client assertions already accepted.
    pub jwt_replay: Arc<dyn JwtReplayStore>,
    /// Accounts linked to a trusted issuer of JWT authorization grants.
    pub federated_identities: Arc<dyn FederatedIdentityStore>,
    /// Upstream OIDC identity providers configured per organization.
    pub identity_providers: Arc<dyn IdentityProviderStore>,
    /// Single-use upstream broker authorization states (PKCE + state + nonce).
    pub broker_states: Arc<dyn BrokerStateStore>,
    /// Accounts linked to upstream brokered identity providers.
    pub broker_identities: Arc<dyn BrokerFederatedIdentityStore>,
    /// The tokens those providers issued, for the providers that keep them.
    pub broker_tokens: Arc<dyn BrokerTokenStore>,
    /// The same for SAML identity providers.
    pub saml_identities: Arc<dyn BrokerFederatedIdentityStore>,
    /// The pairwise subject salt.
    pub subject_salt: Arc<dyn SubjectSaltStore>,
    /// SCIM resources and tokens.
    pub scim: Arc<dyn ScimStorage>,
    /// Shared Signals streams and their delivery queue.
    pub ssf: Arc<dyn SsfStore>,
    /// The security event outbox.
    pub security_events: Arc<dyn SecurityEventSink>,
    /// OpenID Connect logout.
    pub logout: Arc<dyn LogoutStore>,
    /// Settings documents.
    pub settings: Arc<dyn SettingsStore>,
    /// The sealed root key.
    pub seal: Arc<dyn SealStore>,
    /// SAML 2.0 Service Provider & Identity Provider stores.
    pub saml: Arc<dyn SamlStorage>,
    /// The Keycloak-compatible surface; its routes exist only when it does.
    pub keycloak: Option<Arc<dyn KeycloakStore>>,
    /// Keycloak's Authorization Services; without it no client can turn
    /// them on.
    pub authorization_services: Option<Arc<dyn AuthorizationServicesStore>>,
    /// Writes an imported Keycloak realm; `None` where that is unsupported.
    pub keycloak_importer: Option<Arc<dyn KeycloakImporter>>,
    /// Schema and first-time initialization.
    pub installer: Arc<dyn Installer>,
    /// LDAP directories and the members imported from them; `None` for a
    /// backend whose organizations cannot have one.
    pub directories: Option<Arc<dyn DirectoryStore>>,
    /// Keycloak's required actions; `None` for a backend that cannot demand
    /// any.
    pub required_actions: Option<Arc<dyn RequiredActionStore>>,
    /// Backend health probe and optional connection-pool diagnostics.
    pub diagnostics: Arc<dyn StorageDiagnostics>,
    /// Unified background TTL / expired-row pruner.
    pub pruner: Arc<dyn StoragePruner>,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Storage").finish_non_exhaustive()
    }
}
