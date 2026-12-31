use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bson::doc;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{PruneReport, Storage, StorageDiagnostics, StoragePruner};

use crate::db::{db_error, micros, Db};
use crate::lease::Lease;
use crate::store::*;
use crate::{schema, work};

const PRUNE_LEASE: &str = "prune";
const PRUNE_LEASE_DURATION: Duration = Duration::from_secs(300);

#[derive(Clone, Debug)]
pub struct FirestoreDiagnostics {
    db: Db,
}

impl FirestoreDiagnostics {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl StorageDiagnostics for FirestoreDiagnostics {
    async fn ping(&self) -> Result<(), Error> {
        self.db
            .database()
            .run_command(doc! { "ping": 1_i32 })
            .await
            .map(|_| ())
            .map_err(db_error)
    }
}

#[derive(Clone, Debug)]
pub struct FirestorePruner {
    db: Db,
}

impl FirestorePruner {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl StoragePruner for FirestorePruner {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error> {
        let Some(lease) = Lease::acquire(&self.db, PRUNE_LEASE, PRUNE_LEASE_DURATION, now).await?
        else {
            return Ok(PruneReport::default());
        };
        let result = prune(&self.db, now).await;
        if let Err(error) = lease.release().await {
            tracing::warn!(%error, "releasing the Firestore prune lease failed");
        }
        let total_deleted = result?;
        Ok(PruneReport { total_deleted })
    }
}

async fn prune(db: &Db, now: DateTime<Utc>) -> Result<u64, Error> {
    let mut total_deleted = work::finish_due(db, now).await?;
    let expired = doc! {
        "$or": [
            { "ttl": { "$lt": crate::value::date(now) } },
            { "expires_at": { "$lt": micros(now) } },
        ]
    };
    for collection in schema::all_collections() {
        let deleted = db
            .collection::<bson::Document>(collection)
            .delete_many(expired.clone())
            .await
            .map_err(db_error)?;
        total_deleted += deleted.deleted_count;
    }
    Ok(total_deleted)
}

pub fn storage(db: Db) -> Storage {
    Storage {
        orgs: Arc::new(FirestoreOrganizationStore::new(db.clone())),
        sessions: Arc::new(FirestoreSessionStore::new(db.clone())),
        credentials: Arc::new(FirestoreCredentialStore::new(db.clone())),
        clients: Arc::new(FirestoreClientStore::new(db.clone())),
        invitations: Arc::new(FirestoreInvitationStore::new(db.clone())),
        provisioner: Arc::new(FirestoreProvisioner::new(db.clone())),
        password_resets: Arc::new(FirestorePasswordResetStore::new(db.clone())),
        agents: Arc::new(FirestoreAgentStore::new(db.clone())),
        groups: Arc::new(FirestoreGroupStore::new(db.clone())),
        admin: Arc::new(FirestoreAdminStore::new(db.clone())),
        lockouts: Arc::new(FirestoreLockoutStore::new(db.clone())),
        rate_limits: Arc::new(FirestoreRateLimitStore::new(db.clone())),
        audit: Arc::new(FirestoreAuditStore::new(db.clone())),
        mfa: Arc::new(FirestoreMfaStore::new(db.clone())),
        mfa_challenges: Arc::new(FirestoreMfaChallengeStore::new(db.clone())),
        webauthn: Arc::new(FirestoreWebAuthnStore::new(db.clone())),
        signing_keys: Arc::new(FirestoreSigningKeyStore::new(db.clone())),
        refresh_tokens: Arc::new(FirestoreRefreshTokenStore::new(db.clone())),
        token_bindings: Arc::new(FirestoreTokenBindingStore::new(db.clone())),
        authorization: Arc::new(FirestoreAuthorizationStore::new(db.clone())),
        oidc: Arc::new(FirestoreOidcStore::new(db.clone())),
        pushed_requests: Arc::new(FirestorePushedRequestStore::new(db.clone())),
        device: Arc::new(FirestoreDeviceAuthorizationStore::new(db.clone())),
        backchannel: Arc::new(FirestoreBackchannelStore::new(db.clone())),
        ui: Arc::new(FirestoreUiStore::new(db.clone())),
        oauth_clients: Arc::new(FirestoreOAuthClientStore::new(db.clone())),
        initial_access_tokens: Arc::new(FirestoreInitialAccessTokenStore::new(db.clone())),
        jwt_replay: Arc::new(FirestoreJwtReplayStore::new(db.clone())),
        federated_identities: Arc::new(FirestoreFederatedIdentityStore::new(db.clone())),
        identity_providers: Arc::new(FirestoreIdentityProviderStore::new(db.clone())),
        broker_states: Arc::new(FirestoreBrokerStateStore::new(db.clone())),
        broker_identities: Arc::new(FirestoreBrokerIdentityStore::new(db.clone())),
        broker_tokens: Arc::new(FirestoreBrokerTokenStore::new(db.clone())),
        saml_identities: Arc::new(FirestoreBrokerIdentityStore::saml(db.clone())),
        subject_salt: Arc::new(FirestoreSubjectSaltStore::new(db.clone())),
        scim: Arc::new(FirestoreScimStore::new(db.clone())),
        ssf: Arc::new(FirestoreSsfStore::new(db.clone())),
        security_events: Arc::new(FirestoreSecurityEventSink::new(db.clone())),
        logout: Arc::new(FirestoreLogoutStore::new(db.clone())),
        settings: Arc::new(FirestoreSettingsStore::new(db.clone())),
        seal: Arc::new(FirestoreSealStore::new(db.clone())),
        saml: Arc::new(FirestoreSamlStore::new(db.clone())),
        keycloak: Some(Arc::new(FirestoreKeycloakStore::new(db.clone()))),
        authorization_services: Some(Arc::new(FirestoreAuthorizationServicesStore::new(
            db.clone(),
        ))),
        keycloak_importer: Some(Arc::new(FirestoreKeycloakImporter::new(db.clone()))),
        installer: Arc::new(FirestoreInstaller::new(db.clone())),
        directories: Some(Arc::new(FirestoreDirectoryStore::new(db.clone()))),
        required_actions: Some(Arc::new(FirestoreRequiredActionStore::new(db.clone()))),
        diagnostics: Arc::new(FirestoreDiagnostics::new(db.clone())),
        pruner: Arc::new(FirestorePruner::new(db)),
    }
}
