//! Assemble every DynamoDB store into a [`Storage`] backed by one [`Table`].

use std::sync::Arc;

use hekatekey_identity::storage::Storage;

use crate::store::*;
use crate::table::Table;

/// Assemble a complete [`Storage`] bundle backed by the DynamoDB `table`.
pub fn storage(table: Table) -> Storage {
    Storage {
        orgs: Arc::new(DynamoOrganizationStore::new(table.clone())),
        sessions: Arc::new(DynamoSessionStore::new(table.clone())),
        credentials: Arc::new(DynamoCredentialStore::new(table.clone())),
        clients: Arc::new(DynamoClientStore::new(table.clone())),
        invitations: Arc::new(DynamoInvitationStore::new(table.clone())),
        provisioner: Arc::new(DynamoProvisioner::new(table.clone())),
        password_resets: Arc::new(DynamoPasswordResetStore::new(table.clone())),
        agents: Arc::new(DynamoAgentStore::new(table.clone())),
        groups: Arc::new(DynamoGroupStore::new(table.clone())),
        admin: Arc::new(DynamoAdminStore::new(table.clone())),
        lockouts: Arc::new(DynamoLockoutStore::new(table.clone())),
        rate_limits: Arc::new(DynamoRateLimitStore::new(table.clone())),
        audit: Arc::new(DynamoAuditStore::new(table.clone())),
        mfa: Arc::new(DynamoMfaStore::new(table.clone())),
        mfa_challenges: Arc::new(DynamoMfaChallengeStore::new(table.clone())),
        webauthn: Arc::new(DynamoWebAuthnStore::new(table.clone())),
        signing_keys: Arc::new(DynamoSigningKeyStore::new(table.clone())),
        refresh_tokens: Arc::new(DynamoRefreshTokenStore::new(table.clone())),
        token_bindings: Arc::new(DynamoTokenBindingStore::new(table.clone())),
        authorization: Arc::new(DynamoAuthorizationStore::new(table.clone())),
        oidc: Arc::new(DynamoOidcStore::new(table.clone())),
        pushed_requests: Arc::new(DynamoPushedRequestStore::new(table.clone())),
        device: Arc::new(DynamoDeviceAuthorizationStore::new(table.clone())),
        backchannel: Arc::new(DynamoBackchannelStore::new(table.clone())),
        ui: Arc::new(DynamoUiStore::new(table.clone())),
        oauth_clients: Arc::new(DynamoOAuthClientStore::new(table.clone())),
        initial_access_tokens: Arc::new(DynamoInitialAccessTokenStore::new(table.clone())),
        jwt_replay: Arc::new(DynamoJwtReplayStore::new(table.clone())),
        federated_identities: Arc::new(DynamoFederatedIdentityStore::new(table.clone())),
        identity_providers: Arc::new(DynamoIdentityProviderStore::new(table.clone())),
        broker_states: Arc::new(DynamoBrokerStateStore::new(table.clone())),
        broker_identities: Arc::new(DynamoBrokerIdentityStore::oidc(table.clone())),
        broker_tokens: Arc::new(DynamoBrokerTokenStore::new(table.clone())),
        saml_identities: Arc::new(DynamoBrokerIdentityStore::saml(table.clone())),
        subject_salt: Arc::new(DynamoSubjectSaltStore::new(table.clone())),
        scim: Arc::new(DynamoScimStore::new(table.clone())),
        ssf: Arc::new(DynamoSsfStore::new(table.clone())),
        security_events: Arc::new(DynamoSecurityEventSink::new(table.clone())),
        logout: Arc::new(DynamoLogoutStore::new(table.clone())),
        settings: Arc::new(DynamoSettingsStore::new(table.clone())),
        seal: Arc::new(DynamoSealStore::new(table.clone())),
        saml: Arc::new(DynamoSamlStore::new(table.clone())),
        keycloak: Some(Arc::new(DynamoKeycloakStore::new(table.clone()))),
        authorization_services: Some(Arc::new(DynamoAuthorizationServicesStore::new(
            table.clone(),
        ))),
        keycloak_importer: Some(Arc::new(DynamoKeycloakImporter::new(table.clone()))),
        installer: Arc::new(DynamoInstaller::new(table.clone())),
        directories: Some(Arc::new(DynamoDirectoryStore::new(table.clone()))),
        required_actions: Some(Arc::new(DynamoRequiredActionStore::new(table.clone()))),
        diagnostics: Arc::new(DynamoDiagnostics::new(table)),
        pruner: Arc::new(DynamoPruner::new()),
    }
}
