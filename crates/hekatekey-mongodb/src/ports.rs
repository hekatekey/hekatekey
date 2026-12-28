//! Wiring every MongoDB/Firestore store into [`Storage`], plus backend
//! diagnostics and background pruning.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{PruneReport, Storage, StorageDiagnostics, StoragePruner};
use mongodb::bson::doc;

use crate::db::{db_error, Db};
use crate::lease::Lease;
use crate::store::*;
use crate::work;

const PRUNE_LEASE: &str = "prune";
const PRUNE_LEASE_DURATION: Duration = Duration::from_secs(300);

/// MongoDB/Firestore health probe (`{ ping: 1 }`).
#[derive(Clone, Debug)]
pub struct MongoDiagnostics {
    db: Db,
}

impl MongoDiagnostics {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl StorageDiagnostics for MongoDiagnostics {
    async fn ping(&self) -> Result<(), Error> {
        self.db
            .database()
            .run_command(doc! { "ping": 1 })
            .await
            .map(|_| ())
            .map_err(db_error)
    }
}

/// Background pruner for MongoDB/Firestore.
///
/// Ephemeral collections reclaim expired documents through native TTL indexes
/// (`expireAfterSeconds: 0` on `ttl`). This pruner finishes due deferred
/// deletion and epoch-revocation jobs in [`work`], coordinated by a lease so
/// active-active replicas do not duplicate work.
#[derive(Clone, Debug)]
pub struct MongoPruner {
    db: Db,
}

impl MongoPruner {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl StoragePruner for MongoPruner {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error> {
        let Some(lease) = Lease::acquire(&self.db, PRUNE_LEASE, PRUNE_LEASE_DURATION, now).await?
        else {
            return Ok(PruneReport::default());
        };
        let result = work::finish_due(&self.db, now).await;
        if let Err(err) = lease.release().await {
            tracing::warn!(error = %err, "releasing MongoDB prune lease failed");
        }
        let total_deleted = result?;
        Ok(PruneReport { total_deleted })
    }
}

/// Assemble every MongoDB/Firestore store into a [`Storage`] backed by `db`.
pub fn storage(db: Db) -> Storage {
    Storage {
        orgs: Arc::new(MongoOrganizationStore::new(db.clone())),
        sessions: Arc::new(MongoSessionStore::new(db.clone())),
        credentials: Arc::new(MongoCredentialStore::new(db.clone())),
        clients: Arc::new(MongoClientStore::new(db.clone())),
        invitations: Arc::new(MongoInvitationStore::new(db.clone())),
        provisioner: Arc::new(MongoProvisioner::new(db.clone())),
        password_resets: Arc::new(MongoPasswordResetStore::new(db.clone())),
        agents: Arc::new(MongoAgentStore::new(db.clone())),
        groups: Arc::new(MongoGroupStore::new(db.clone())),
        admin: Arc::new(MongoAdminStore::new(db.clone())),
        lockouts: Arc::new(MongoLockoutStore::new(db.clone())),
        rate_limits: Arc::new(MongoRateLimitStore::new(db.clone())),
        audit: Arc::new(MongoAuditStore::new(db.clone())),
        mfa: Arc::new(MongoMfaStore::new(db.clone())),
        mfa_challenges: Arc::new(MongoMfaChallengeStore::new(db.clone())),
        webauthn: Arc::new(MongoWebAuthnStore::new(db.clone())),
        signing_keys: Arc::new(MongoSigningKeyStore::new(db.clone())),
        refresh_tokens: Arc::new(MongoRefreshTokenStore::new(db.clone())),
        token_bindings: Arc::new(MongoTokenBindingStore::new(db.clone())),
        authorization: Arc::new(MongoAuthorizationStore::new(db.clone())),
        oidc: Arc::new(MongoOidcStore::new(db.clone())),
        pushed_requests: Arc::new(MongoPushedRequestStore::new(db.clone())),
        device: Arc::new(MongoDeviceAuthorizationStore::new(db.clone())),
        backchannel: Arc::new(MongoBackchannelStore::new(db.clone())),
        ui: Arc::new(MongoUiStore::new(db.clone())),
        oauth_clients: Arc::new(MongoOAuthClientStore::new(db.clone())),
        initial_access_tokens: Arc::new(MongoInitialAccessTokenStore::new(db.clone())),
        jwt_replay: Arc::new(MongoJwtReplayStore::new(db.clone())),
        federated_identities: Arc::new(MongoFederatedIdentityStore::new(db.clone())),
        identity_providers: Arc::new(MongoIdentityProviderStore::new(db.clone())),
        broker_states: Arc::new(MongoBrokerStateStore::new(db.clone())),
        broker_identities: Arc::new(MongoBrokerIdentityStore::new(db.clone())),
        broker_tokens: Arc::new(MongoBrokerTokenStore::new(db.clone())),
        saml_identities: Arc::new(MongoBrokerIdentityStore::saml(db.clone())),
        subject_salt: Arc::new(MongoSubjectSaltStore::new(db.clone())),
        scim: Arc::new(MongoScimStore::new(db.clone())),
        ssf: Arc::new(MongoSsfStore::new(db.clone())),
        security_events: Arc::new(MongoSecurityEventSink::new(db.clone())),
        logout: Arc::new(MongoLogoutStore::new(db.clone())),
        settings: Arc::new(MongoSettingsStore::new(db.clone())),
        seal: Arc::new(MongoSealStore::new(db.clone())),
        saml: Arc::new(MongoSamlStore::new(db.clone())),
        keycloak: Some(Arc::new(MongoKeycloakStore::new(db.clone()))),
        authorization_services: Some(Arc::new(MongoAuthorizationServicesStore::new(db.clone()))),
        keycloak_importer: Some(Arc::new(MongoKeycloakImporter::new(db.clone()))),
        installer: Arc::new(MongoInstaller::new(db.clone())),
        directories: Some(Arc::new(MongoDirectoryStore::new(db.clone()))),
        required_actions: Some(Arc::new(MongoRequiredActionStore::new(db.clone()))),
        diagnostics: Arc::new(MongoDiagnostics::new(db.clone())),
        pruner: Arc::new(MongoPruner::new(db)),
    }
}
