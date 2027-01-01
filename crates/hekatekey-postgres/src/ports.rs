//! The `hekatekey_identity::storage` traits over the stores of this crate.
//!
//! Each method names the inherent method by its type. Inherent methods stay
//! public, so callers that use a store directly need no trait in scope.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::AccessState;
use hekatekey_identity::audit::NewAuditEvent;
use hekatekey_identity::install::{InitOutcome, Installation, Installer};
use hekatekey_identity::invitation::Invitation;
use hekatekey_identity::keycloak_import::{ImportPlan, ImportRun, ImportSummary, KeycloakImporter};
use hekatekey_identity::oauth_client::{OAuthClient, RegistrationPolicy};
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::org_store::{Membership, Organization, User};
use hekatekey_identity::refresh::{FamilyRevocationReason, RefreshExchange, RefreshRule};
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_identity::storage::*;
use serde_json::Value;
use uuid::Uuid;

use crate::*;

/// Every store of this crate over one pool.
pub fn storage(pool: PgPool) -> Storage {
    Storage {
        orgs: Arc::new(PgOrganizationStore::new(pool.clone())),
        sessions: Arc::new(PgSessionStore::new(pool.clone())),
        credentials: Arc::new(PgCredentialStore::new(pool.clone())),
        clients: Arc::new(PgClientStore::new(pool.clone())),
        invitations: Arc::new(PgInvitationStore::new(pool.clone())),
        provisioner: Arc::new(PgProvisioner::new(pool.clone())),
        password_resets: Arc::new(PgPasswordResetStore::new(pool.clone())),
        agents: Arc::new(PgAgentStore::new(pool.clone())),
        groups: Arc::new(PgGroupStore::new(pool.clone())),
        admin: Arc::new(PgAdminStore::new(pool.clone())),
        lockouts: Arc::new(PgLockoutStore::new(pool.clone())),
        rate_limits: Arc::new(PgRateLimitStore::new(pool.clone())),
        audit: Arc::new(PgAuditStore::new(pool.clone())),
        mfa: Arc::new(PgMfaStore::new(pool.clone())),
        mfa_challenges: Arc::new(PgMfaChallengeStore::new(pool.clone())),
        webauthn: Arc::new(PgWebAuthnStore::new(pool.clone())),
        signing_keys: Arc::new(PgSigningKeyStore::new(pool.clone())),
        refresh_tokens: Arc::new(PgRefreshTokenStore::new(pool.clone())),
        token_bindings: Arc::new(PgTokenBindingStore::new(pool.clone())),
        authorization: Arc::new(PgAuthorizationStore::new(pool.clone())),
        oidc: Arc::new(PgOidcStore::new(pool.clone())),
        pushed_requests: Arc::new(PgPushedRequestStore::new(pool.clone())),
        device: Arc::new(PgDeviceAuthorizationStore::new(pool.clone())),
        backchannel: Arc::new(PgBackchannelStore::new(pool.clone())),
        ui: Arc::new(PgUiStore::new(pool.clone())),
        oauth_clients: Arc::new(PgOAuthClientStore::new(pool.clone())),
        initial_access_tokens: Arc::new(PgInitialAccessTokenStore::new(pool.clone())),
        jwt_replay: Arc::new(PgJwtReplayStore::new(pool.clone())),
        federated_identities: Arc::new(PgFederatedIdentityStore::new(pool.clone())),
        identity_providers: Arc::new(PgIdentityProviderStore::new(pool.clone())),
        broker_states: Arc::new(PgBrokerStateStore::new(pool.clone())),
        broker_identities: Arc::new(PgBrokerFederatedIdentityStore::new(pool.clone())),
        broker_tokens: Arc::new(PgBrokerTokenStore::new(pool.clone())),
        saml_identities: Arc::new(PgBrokerFederatedIdentityStore::saml(pool.clone())),
        subject_salt: Arc::new(PgSubjectSaltStore::new(pool.clone())),
        scim: Arc::new(PgScimStore::new(pool.clone())),
        ssf: Arc::new(PgSsfStore::new(pool.clone())),
        security_events: Arc::new(PgSecurityEventSink::new(pool.clone())),
        logout: Arc::new(PgLogoutStore::new(pool.clone())),
        settings: Arc::new(PgSettingsStore::new(pool.clone())),
        seal: Arc::new(PgSealStore::new(pool.clone())),
        saml: Arc::new(PgSamlStore::new(pool.clone())),
        keycloak: Some(Arc::new(PgKeycloakStore::new(pool.clone()))),
        authorization_services: Some(Arc::new(PgAuthorizationServicesStore::new(pool.clone()))),
        keycloak_importer: Some(Arc::new(PgKeycloakImporter::new(pool.clone()))),
        installer: Arc::new(PgInstaller::new(pool.clone())),
        directories: Some(Arc::new(PgDirectoryStore::new(pool.clone()))),
        required_actions: Some(Arc::new(PgRequiredActionStore::new(pool.clone()))),
        diagnostics: Arc::new(PgDiagnostics::new(pool.clone())),
        pruner: Arc::new(PgPruner::new(pool)),
    }
}

/// Migrations and first-time initialization ([`crate::install`]).
#[derive(Clone, Debug)]
pub struct PgInstaller {
    pool: PgPool,
}

impl PgInstaller {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl Installer for PgInstaller {
    async fn migrate(&self) -> Result<(), Error> {
        schema::migrate(&self.pool)
            .await
            .map_err(|e| Error::Database(e.to_string()))
    }

    async fn is_initialized(&self) -> Result<bool, Error> {
        install::is_initialized(&self.pool).await
    }

    async fn initialize(&self, install: Installation<'_>) -> Result<InitOutcome, Error> {
        install::initialize(&self.pool, install).await
    }
}

/// Imports Keycloak realms ([`crate::keycloak_import`]).
#[derive(Clone, Debug)]
pub struct PgKeycloakImporter {
    pool: PgPool,
}

impl PgKeycloakImporter {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl KeycloakImporter for PgKeycloakImporter {
    async fn import(
        &self,
        plan: &ImportPlan,
        policy: &RegistrationPolicy,
        run: &ImportRun,
    ) -> Result<ImportSummary, Error> {
        keycloak_import::import(&self.pool, plan, policy, run).await
    }
}

/// PostgreSQL health probe and connection-pool diagnostics.
#[derive(Clone, Debug)]
pub struct PgDiagnostics {
    pool: PgPool,
}

impl PgDiagnostics {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl StorageDiagnostics for PgDiagnostics {
    async fn ping(&self) -> Result<(), Error> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| Error::Database(e.to_string()))
    }

    fn pool_stats(&self) -> Option<PoolStats> {
        let total = self.pool.size();
        let idle = u32::try_from(self.pool.num_idle()).unwrap_or(u32::MAX);
        let active = total.saturating_sub(idle);
        Some(PoolStats { active, idle })
    }
}

#[async_trait]
impl OidcStore for PgOidcStore {
    async fn set_session_authentication(
        &self,
        session_id: Uuid,
        auth_time: DateTime<Utc>,
        amr: &[String],
    ) -> Result<(), Error> {
        PgOidcStore::set_session_authentication(self, session_id, auth_time, amr).await
    }

    async fn session_authentication(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionAuthentication>, Error> {
        PgOidcStore::session_authentication(self, session_id).await
    }

    async fn user_profile(&self, user_id: Uuid) -> Result<Option<UserProfile>, Error> {
        PgOidcStore::user_profile(self, user_id).await
    }

    async fn set_user_profile(&self, user_id: Uuid, profile: &UserProfile) -> Result<(), Error> {
        PgOidcStore::set_user_profile(self, user_id, profile).await
    }

    async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), Error> {
        PgOidcStore::set_email_verified(self, user_id, verified).await
    }

    async fn verify_email(&self, user_id: Uuid, address: &str) -> Result<bool, Error> {
        PgOidcStore::verify_email(self, user_id, address).await
    }

    async fn user_by_verified_phone(&self, phone_number: &str) -> Result<Option<Uuid>, Error> {
        PgOidcStore::user_by_verified_phone(self, phone_number).await
    }

    async fn organization_by_slug(&self, slug: &str) -> Result<Option<(Uuid, String)>, Error> {
        PgOidcStore::organization_by_slug(self, slug).await
    }

    async fn set_organization_slug(&self, org_id: Uuid, slug: Option<&str>) -> Result<(), Error> {
        PgOidcStore::set_organization_slug(self, org_id, slug).await
    }

    async fn organization_slug(&self, org_id: Uuid) -> Result<Option<String>, Error> {
        PgOidcStore::organization_slug(self, org_id).await
    }

    async fn client_policy(&self, client_id: &str) -> Result<StoredClientPolicy, Error> {
        PgOidcStore::client_policy(self, client_id).await
    }

    async fn set_client_policy(
        &self,
        client_id: &str,
        policy: &StoredClientPolicy,
        updated_by: Option<Uuid>,
    ) -> Result<(), Error> {
        PgOidcStore::set_client_policy(self, client_id, policy, updated_by).await
    }

    async fn origin_is_registered(&self, origin: &str) -> Result<bool, Error> {
        PgOidcStore::origin_is_registered(self, origin).await
    }

    async fn delete_client_policy(&self, client_id: &str) -> Result<(), Error> {
        PgOidcStore::delete_client_policy(self, client_id).await
    }

    async fn create_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: &str,
        client_id: &str,
        state: &serde_json::Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        PgOidcStore::create_interaction(
            self,
            interaction_id,
            browser_hash,
            client_id,
            state,
            expires_at,
        )
        .await
    }

    async fn open_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<InteractionRow>, Error> {
        PgOidcStore::open_interaction(self, interaction_id, browser_hash, now).await
    }

    async fn update_interaction(
        &self,
        interaction_id: Uuid,
        state: &serde_json::Value,
    ) -> Result<bool, Error> {
        PgOidcStore::update_interaction(self, interaction_id, state).await
    }

    async fn complete_interaction(
        &self,
        interaction_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        PgOidcStore::complete_interaction(self, interaction_id, now).await
    }

    async fn purge_interactions(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        PgOidcStore::purge_interactions(self, before).await
    }
}

#[async_trait]
impl LogoutStore for PgLogoutStore {
    async fn record_session_client(
        &self,
        session_id: Uuid,
        client_id: &str,
        user_id: Uuid,
        org_id: Uuid,
        realm: Option<&str>,
    ) -> Result<(), Error> {
        PgLogoutStore::record_session_client(self, session_id, client_id, user_id, org_id, realm)
            .await
    }

    async fn clients_of_session(&self, session_id: Uuid) -> Result<Vec<String>, Error> {
        PgLogoutStore::clients_of_session(self, session_id).await
    }

    async fn ended_grants(&self, limit: u32) -> Result<Vec<EndedGrant>, Error> {
        PgLogoutStore::ended_grants(self, limit).await
    }

    async fn end_grant(
        &self,
        grant: &EndedGrant,
        backchannel_uri: Option<&str>,
    ) -> Result<bool, Error> {
        PgLogoutStore::end_grant(self, grant, backchannel_uri).await
    }

    async fn revoke_offline_families(&self, session_id: Uuid) -> Result<u64, Error> {
        PgLogoutStore::revoke_offline_families(self, session_id).await
    }

    async fn claim_backchannel(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        PgLogoutStore::claim_backchannel(self, limit, lease).await
    }

    async fn backchannel_delivered(&self, logout_id: Uuid) -> Result<(), Error> {
        PgLogoutStore::backchannel_delivered(self, logout_id).await
    }

    async fn backchannel_failed(
        &self,
        logout_id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        PgLogoutStore::backchannel_failed(self, logout_id, retry_in, reason).await
    }

    async fn backchannel_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        PgLogoutStore::backchannel_for_session(self, session_id).await
    }

    async fn prune(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        PgLogoutStore::prune(self, before).await
    }

    async fn create_request(
        &self,
        request_id: Uuid,
        browser_hash: Option<&str>,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        PgLogoutStore::create_request(self, request_id, browser_hash, state, expires_at).await
    }

    async fn open_request(
        &self,
        request_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<LogoutRequestRow>, Error> {
        PgLogoutStore::open_request(self, request_id, now).await
    }

    async fn bind_request(
        &self,
        request_id: Uuid,
        browser_hash: &str,
        state: &Value,
    ) -> Result<bool, Error> {
        PgLogoutStore::bind_request(self, request_id, browser_hash, state).await
    }

    async fn complete_request(&self, request_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error> {
        PgLogoutStore::complete_request(self, request_id, now).await
    }
}

#[async_trait]
impl UiStore for PgUiStore {
    async fn create_asset(
        &self,
        scope: &str,
        kind: &str,
        content_type: &str,
        sha256: &str,
        bytes: &[u8],
        created_by: Option<Uuid>,
    ) -> Result<UiAsset, Error> {
        PgUiStore::create_asset(self, scope, kind, content_type, sha256, bytes, created_by).await
    }

    async fn asset(&self, asset_id: Uuid) -> Result<Option<(UiAsset, Vec<u8>)>, Error> {
        PgUiStore::asset(self, asset_id).await
    }

    async fn list_assets(&self, scope: &str) -> Result<Vec<UiAsset>, Error> {
        PgUiStore::list_assets(self, scope).await
    }

    async fn delete_asset(&self, scope: &str, asset_id: Uuid) -> Result<(), Error> {
        PgUiStore::delete_asset(self, scope, asset_id).await
    }

    async fn put_stylesheet(
        &self,
        scope: &str,
        css: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        PgUiStore::put_stylesheet(self, scope, css, created_by).await
    }

    async fn active_stylesheet(&self, scope: &str) -> Result<Option<UiVersion>, Error> {
        PgUiStore::active_stylesheet(self, scope).await
    }

    async fn stylesheet_versions(&self, scope: &str) -> Result<Vec<UiVersion>, Error> {
        PgUiStore::stylesheet_versions(self, scope).await
    }

    async fn activate_stylesheet(&self, scope: &str, version: Option<i32>) -> Result<(), Error> {
        PgUiStore::activate_stylesheet(self, scope, version).await
    }

    async fn put_template(
        &self,
        scope: &str,
        page: &str,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        PgUiStore::put_template(self, scope, page, source, created_by).await
    }

    async fn active_templates(&self, scope: &str) -> Result<Vec<(String, i32, String)>, Error> {
        PgUiStore::active_templates(self, scope).await
    }

    async fn template_versions(&self, scope: &str, page: &str) -> Result<Vec<UiVersion>, Error> {
        PgUiStore::template_versions(self, scope, page).await
    }

    async fn activate_template(
        &self,
        scope: &str,
        page: &str,
        version: Option<i32>,
    ) -> Result<(), Error> {
        PgUiStore::activate_template(self, scope, page, version).await
    }

    async fn customization_fingerprint(&self, scope: &str) -> Result<String, Error> {
        PgUiStore::customization_fingerprint(self, scope).await
    }
}

#[async_trait]
impl TokenBindingStore for PgTokenBindingStore {
    async fn insert_seen(&self, key: &str, expires_at: DateTime<Utc>) -> Result<bool, Error> {
        PgTokenBindingStore::insert_seen(self, key, expires_at).await
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        PgTokenBindingStore::purge_expired(self, now).await
    }

    async fn client_token_settings(
        &self,
        client_id: Uuid,
    ) -> Result<Option<ClientTokenSettings>, Error> {
        PgTokenBindingStore::client_token_settings(self, client_id).await
    }

    async fn set_client_token_settings(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        settings: &ClientTokenSettings,
    ) -> Result<(), Error> {
        PgTokenBindingStore::set_client_token_settings(self, org_id, client_id, settings).await
    }

    async fn family_jkt(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        PgTokenBindingStore::family_jkt(self, family_id).await
    }

    async fn bind_family(&self, family_id: Uuid, jkt: &str) -> Result<Option<String>, Error> {
        PgTokenBindingStore::bind_family(self, family_id, jkt).await
    }

    async fn family_x5t(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        PgTokenBindingStore::family_x5t(self, family_id).await
    }

    async fn bind_family_certificate(
        &self,
        family_id: Uuid,
        x5t: &str,
    ) -> Result<Option<String>, Error> {
        PgTokenBindingStore::bind_family_certificate(self, family_id, x5t).await
    }

    async fn record_lineage(
        &self,
        jti: Uuid,
        org_id: Uuid,
        parent_jti: Option<Uuid>,
        family_id: Option<Uuid>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        PgTokenBindingStore::record_lineage(self, jti, org_id, parent_jti, family_id, expires_at)
            .await
    }

    async fn revoke_descendants(&self, jti: Uuid) -> Result<u64, Error> {
        PgTokenBindingStore::revoke_descendants(self, jti).await
    }
}

#[async_trait]
impl SettingsStore for PgSettingsStore {
    async fn get(&self, scope: SettingsScope) -> Result<Option<SettingsRow>, Error> {
        PgSettingsStore::get(self, scope).await
    }

    async fn list(&self) -> Result<Vec<SettingsRow>, Error> {
        PgSettingsStore::list(self).await
    }

    async fn put(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        updated_by: Option<Uuid>,
    ) -> Result<SettingsRow, Error> {
        PgSettingsStore::put(self, scope, document, updated_by).await
    }

    async fn replace(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        version: Option<i64>,
        updated_by: Option<Uuid>,
    ) -> Result<Option<SettingsRow>, Error> {
        PgSettingsStore::replace(self, scope, document, version, updated_by).await
    }

    async fn delete_organization(&self, org_id: Uuid) -> Result<bool, Error> {
        PgSettingsStore::delete_organization(self, org_id).await
    }
}

#[async_trait]
impl SealStore for PgSealStore {
    async fn get(&self) -> Result<Option<SealedRootKey>, Error> {
        PgSealStore::get(self).await
    }
}

#[async_trait]
impl Provisioner for PgProvisioner {
    async fn any_account_exists(&self) -> Result<bool, Error> {
        PgProvisioner::any_account_exists(self).await
    }

    async fn create_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(User, Organization, Membership), Error> {
        PgProvisioner::create_account_with_organization(
            self,
            account,
            organization_name,
            organization_id,
        )
        .await
    }

    async fn create_first_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
    ) -> Result<Option<(User, Organization, Membership)>, Error> {
        PgProvisioner::create_first_account_with_organization(self, account, organization_name)
            .await
    }

    async fn create_account_from_invitation(
        &self,
        account: NewAccount<'_>,
        invitation: &Invitation,
    ) -> Result<(User, Membership), Error> {
        PgProvisioner::create_account_from_invitation(self, account, invitation).await
    }

    async fn join_organization_from_invitation(
        &self,
        user_id: Uuid,
        invitation: &Invitation,
    ) -> Result<Membership, Error> {
        PgProvisioner::join_organization_from_invitation(self, user_id, invitation).await
    }
}

#[async_trait]
impl InitialAccessTokenStore for PgInitialAccessTokenStore {
    async fn create(
        &self,
        org_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        max_uses: Option<i32>,
        created_by: Option<Uuid>,
    ) -> Result<InitialAccessToken, Error> {
        PgInitialAccessTokenStore::create(
            self, org_id, token_hash, expires_at, max_uses, created_by,
        )
        .await
    }

    async fn consume(&self, token_hash: &str) -> Result<Option<Uuid>, Error> {
        PgInitialAccessTokenStore::consume(self, token_hash).await
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<InitialAccessToken>, Error> {
        PgInitialAccessTokenStore::list(self, org_id).await
    }

    async fn revoke(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        PgInitialAccessTokenStore::revoke(self, org_id, token_id).await
    }
}

#[async_trait]
impl JwtReplayStore for PgJwtReplayStore {
    async fn record(
        &self,
        namespace: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        PgJwtReplayStore::record(self, namespace, jti, expires_at).await
    }

    async fn contains(&self, namespace: &str, jti: &str) -> Result<bool, Error> {
        PgJwtReplayStore::contains(self, namespace, jti).await
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        PgJwtReplayStore::purge_expired(self, now).await
    }
}

#[async_trait]
impl FederatedIdentityStore for PgFederatedIdentityStore {
    async fn find(&self, org_id: Uuid, issuer: &str, subject: &str) -> Result<Option<Uuid>, Error> {
        PgFederatedIdentityStore::find(self, org_id, issuer, subject).await
    }

    async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error> {
        PgFederatedIdentityStore::link(self, org_id, issuer, subject, user_id).await
    }

    async fn member_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<Uuid>, Error> {
        PgFederatedIdentityStore::member_by_email(self, org_id, email).await
    }
}

#[async_trait]
impl SubjectSaltStore for PgSubjectSaltStore {
    async fn get_or_create(&self, fresh: &[u8]) -> Result<Vec<u8>, Error> {
        PgSubjectSaltStore::get_or_create(self, fresh).await
    }
}

#[async_trait]
impl OAuthClientStorage for PgOAuthClientStore {
    async fn get_with_secret_hash(
        &self,
        client_id: &str,
    ) -> Result<Option<(OAuthClient, Option<String>)>, Error> {
        PgOAuthClientStore::get_with_secret_hash(self, client_id).await
    }
}

#[async_trait]
impl RefreshTokenStorage for PgRefreshTokenStore {
    async fn revoke_families_for_client(&self, client_id: &str) -> Result<u64, Error> {
        PgRefreshTokenStore::revoke_families_for_client(self, client_id).await
    }

    async fn revoke_families_for_user(
        &self,
        user_id: Uuid,
        except_session: Option<Uuid>,
    ) -> Result<(), Error> {
        PgRefreshTokenStore::revoke_families_for_user(self, user_id, except_session).await
    }

    async fn revoke_families_in_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
        reason: FamilyRevocationReason,
    ) -> Result<(), Error> {
        PgRefreshTokenStore::revoke_families_in_org(self, org_id, user_id, reason).await
    }

    async fn client_org(&self, client_id: Uuid) -> Result<Option<Uuid>, Error> {
        PgRefreshTokenStore::client_org(self, client_id).await
    }

    async fn inspect_bound(
        &self,
        token_hash: &str,
    ) -> Result<Option<InspectedRefreshToken>, Error> {
        PgRefreshTokenStore::inspect_bound(self, token_hash).await
    }

    async fn exchange_recording(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        PgRefreshTokenStore::exchange_recording(self, presented_hash, next_hash, rule, audit).await
    }

    async fn renew_recording(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        PgRefreshTokenStore::renew_recording(self, presented_hash, rule, audit).await
    }
}

#[async_trait]
impl MfaChallengeStorage for PgMfaChallengeStore {
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        PgMfaChallengeStore::purge_expired(self, before).await
    }
}

#[async_trait]
impl AdminStorage for PgAdminStore {
    async fn member_standing(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<(Option<Membership>, AccessState), Error> {
        PgAdminStore::member_standing(self, org_id, user_id).await
    }
}
