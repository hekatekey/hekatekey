//! Postgres storage for Hekatekey: the reference implementation of every
//! storage trait `hekatekey-identity` defines, plus the tables only the
//! server needs (settings, the sealed root key, the installation marker).
//!
//! - Organizations, users, memberships: [`store::PgOrganizationStore`],
//!   [`permission::PgPermissionCatalog`], [`group_store::PgGroupStore`].
//! - Authentication: [`credential_store::PgCredentialStore`],
//!   [`session_store::PgSessionStore`], [`client_store::PgClientStore`],
//!   [`mfa_store::PgMfaStore`], [`invitation_store::PgInvitationStore`],
//!   [`password_reset_store::PgPasswordResetStore`], and
//!   [`provision::PgProvisioner`] for the multi-row writes that must be
//!   atomic (sign-up, accepting an invitation).
//! - Tokens: [`signing_key_store::PgSigningKeyStore`],
//!   [`refresh_token_store::PgRefreshTokenStore`].
//! - OAuth / OpenID Connect clients: [`oauth_client_store`] (clients,
//!   their secrets and registration access tokens, initial access tokens,
//!   the JWT replay cache, federated identities, the pairwise salt).
//! - Login hardening: [`lockout_store::PgLockoutStore`],
//!   [`rate_limit_store::PgRateLimitStore`],
//!   [`mfa_challenge_store::PgMfaChallengeStore`],
//!   [`audit_store::PgAuditStore`].
//! - Administration: [`admin_store::PgAdminStore`].
//! - OAuth 2.0 / OpenID Connect: [`oauth_client_store::PgOAuthClientStore`]
//!   (registered clients), [`authorization_store::PgAuthorizationStore`]
//!   (codes, consent, resources), [`oidc_store::PgOidcStore`] (session
//!   authentication, profiles, slugs, interactions) and
//!   [`ui_store::PgUiStore`] (hosted-UI assets, stylesheets, templates).
//! - SCIM provisioning: [`scim_store::PgScimStore`] (an organization's
//!   provisioned Users and Groups, and SCIM tokens).
//! - LDAP directories: [`directory_store::PgDirectoryStore`].
//! - Required actions: [`required_action_store::PgRequiredActionStore`].
//! - Shared Signals: [`ssf_store::PgSecurityEventSink`] (the security
//!   event outbox) and [`ssf_store::PgSsfStore`] (streams, subjects, the
//!   delivery queue, SET signing keys).
//! - Deployment: [`settings_store::PgSettingsStore`] (settings documents),
//!   [`seal_store::PgSealStore`] (the wrapped root key) and
//!   [`install`] (the one-time initialization `hekatekey init` runs).
//!
//! Every store is a plain struct over a [`PgPool`]; construct only the ones
//! you need. [`schema::migrate`] is idempotent and serialized by an
//! advisory lock, so every process may run it at start. Every method maps
//! onto a single native-Postgres round trip where it can (`INSERT ... ON
//! CONFLICT` upserts, `RETURNING` instead of a read-back).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod admin_store;
pub mod agent_store;
pub mod audit_store;
mod authorization_services_import;
pub mod authorization_services_store;
pub mod authorization_store;
pub mod broker_store;
pub mod client_store;
pub mod credential_store;
pub mod directory_store;
pub mod grant_store;
pub mod group_store;
pub mod install;
pub mod invitation_store;
pub mod keycloak_admin_store;
mod keycloak_default_role_store;
pub mod keycloak_import;
mod keycloak_mapper_store;
mod keycloak_port;
mod keycloak_scope_mapping_store;
pub mod keycloak_service_account_store;
mod keycloak_session_store;
pub mod keycloak_store;
pub mod lockout_store;
pub mod logout_store;
pub(crate) mod member_names;
mod memberships;
pub mod mfa_challenge_store;
pub mod mfa_store;
pub mod oauth_client_store;
pub mod oidc_store;
mod owners;
pub mod par_store;
pub mod password_reset_store;
pub mod permission;
mod ports;
pub mod provision;
pub mod prune;
pub mod rate_limit_store;
pub mod refresh_token_store;
pub mod required_action_store;
pub mod saml_store;
pub mod schema;
pub mod schema_delegation;
pub mod schema_fapi;
pub mod scim_store;
pub mod seal_store;
pub mod session_store;
pub mod settings_store;
pub mod signing_key_store;
pub mod ssf_store;
pub mod store;
pub mod token_binding_store;
pub mod ui_store;
pub mod webauthn_store;

pub use admin_store::PgAdminStore;
pub use agent_store::PgAgentStore;
pub use audit_store::PgAuditStore;
pub use authorization_services_store::PgAuthorizationServicesStore;
pub use authorization_store::PgAuthorizationStore;
pub use broker_store::{
    PgBrokerFederatedIdentityStore, PgBrokerStateStore, PgBrokerTokenStore, PgIdentityProviderStore,
};
pub use client_store::PgClientStore;
pub use credential_store::PgCredentialStore;
pub use directory_store::PgDirectoryStore;
pub use grant_store::{PgBackchannelStore, PgDeviceAuthorizationStore};
pub use group_store::PgGroupStore;
pub use invitation_store::PgInvitationStore;
pub use keycloak_port::PgKeycloakStore;
pub use lockout_store::PgLockoutStore;
pub use logout_store::{BackchannelLogout, EndedGrant, LogoutRequestRow, PgLogoutStore};
pub use mfa_challenge_store::PgMfaChallengeStore;
pub use mfa_store::PgMfaStore;
pub use oauth_client_store::{
    InitialAccessToken, PgFederatedIdentityStore, PgInitialAccessTokenStore, PgJwtReplayStore,
    PgOAuthClientStore, PgSubjectSaltStore,
};
pub use oidc_store::{InteractionRow, PgOidcStore, SessionAuthentication, StoredClientPolicy};
pub use par_store::PgPushedRequestStore;
pub use password_reset_store::PgPasswordResetStore;
pub use permission::PgPermissionCatalog;
pub use ports::{storage, PgDiagnostics};
pub use provision::{NewAccount, PgProvisioner};
pub use prune::PgPruner;
pub use rate_limit_store::PgRateLimitStore;
pub use refresh_token_store::{InspectedRefreshToken, PgRefreshTokenStore};
pub use required_action_store::PgRequiredActionStore;
pub use saml_store::PgSamlStore;
pub use scim_store::PgScimStore;
pub use seal_store::PgSealStore;
pub use session_store::PgSessionStore;
pub use settings_store::{PgSettingsStore, SettingsRow, SettingsScope};
pub use signing_key_store::PgSigningKeyStore;
pub use ssf_store::{PgSecurityEventSink, PgSsfStore};
pub use store::PgOrganizationStore;
pub use token_binding_store::{ClientTokenSettings, PgTokenBindingStore};
pub use ui_store::{PgUiStore, UiAsset, UiVersion};
pub use webauthn_store::PgWebAuthnStore;

pub use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
pub use sqlx::PgPool;

/// Connect to Postgres and run [`schema::migrate`].
pub async fn connect_and_migrate(database_url: &str) -> Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(database_url)
        .await?;
    schema::migrate(&pool).await?;
    Ok(pool)
}

/// Same as [`connect_and_migrate`], with caller-supplied
/// [`sqlx::postgres::PgConnectOptions`] instead of a URL string — the knob
/// a host (or a test harness building an isolated scratch database) needs
/// when constructing the connection target programmatically.
pub async fn connect_and_migrate_with_options(
    pool_options: PgPoolOptions,
    connect_options: sqlx::postgres::PgConnectOptions,
) -> Result<PgPool, sqlx::Error> {
    let pool = pool_options.connect_with(connect_options).await?;
    schema::migrate(&pool).await?;
    Ok(pool)
}
