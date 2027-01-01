//! The storage contract, on Firestore.

use std::sync::Arc;

use crate::support::{migrated, TestDb};
use chrono::{DateTime, Utc};
use hekatekey_firestore::bson::{doc, Document};
use hekatekey_firestore::store::*;
use hekatekey_identity::mfa::MfaStore;
use hekatekey_storage_contract::administration;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::broker::BrokerStores;
use hekatekey_storage_contract::configuration::ConfigurationStores;
use hekatekey_storage_contract::installation::{InstallationStores, OperatorStores};
use hekatekey_storage_contract::keycloak_sessions::KeycloakSessionStores;
use hekatekey_storage_contract::logout::LogoutStores;
use hekatekey_storage_contract::pages::PagesStores;
use hekatekey_storage_contract::passkeys::PasskeyStores;
use hekatekey_storage_contract::saml::{SamlSessionStores, SamlStores};
use hekatekey_storage_contract::webauthn::WebAuthnStores;
use hekatekey_storage_contract::{
    DirectoryStores, ImportStores, MemberNameStores, RequiredActionStores, Stores,
};
use uuid::Uuid;

struct Guard(TestDb);

impl Guard {
    async fn cleanup(self) {
        self.0.drop().await;
    }
}

async fn open() -> Option<(Stores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let mfa = Arc::new(FirestoreMfaStore::new(db()));
    mfa.install_seed_key(&[7; 32]);
    let stores = Stores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        sessions: Arc::new(FirestoreSessionStore::new(db())),
        groups: Arc::new(FirestoreGroupStore::new(db())),
        admin: Arc::new(FirestoreAdminStore::new(db())),
        lockouts: Arc::new(FirestoreLockoutStore::new(db())),
        rate_limits: Arc::new(FirestoreRateLimitStore::new(db())),
        audit: Arc::new(FirestoreAuditStore::new(db())),
        credentials: Arc::new(FirestoreCredentialStore::new(db())),
        invitations: Arc::new(FirestoreInvitationStore::new(db())),
        password_resets: Arc::new(FirestorePasswordResetStore::new(db())),
        provisioner: Arc::new(FirestoreProvisioner::new(db())),
        mfa,
        mfa_challenges: Arc::new(FirestoreMfaChallengeStore::new(db())),
        clients: Arc::new(FirestoreClientStore::new(db())),
        oauth_clients: Arc::new(FirestoreOAuthClientStore::new(db())),
        agents: Arc::new(FirestoreAgentStore::new(db())),
        initial_access_tokens: Arc::new(FirestoreInitialAccessTokenStore::new(db())),
        signing_keys: Arc::new(FirestoreSigningKeyStore::new(db())),
        refresh_tokens: Arc::new(FirestoreRefreshTokenStore::new(db())),
        token_bindings: Arc::new(FirestoreTokenBindingStore::new(db())),
        authorization: Arc::new(FirestoreAuthorizationStore::new(db())),
        pushed_requests: Arc::new(FirestorePushedRequestStore::new(db())),
        device: Arc::new(FirestoreDeviceAuthorizationStore::new(db())),
        backchannel: Arc::new(FirestoreBackchannelStore::new(db())),
        jwt_replay: Arc::new(FirestoreJwtReplayStore::new(db())),
        federated_identities: Arc::new(FirestoreFederatedIdentityStore::new(db())),
        subject_salt: Arc::new(FirestoreSubjectSaltStore::new(db())),
        keycloak: Some(Arc::new(FirestoreKeycloakStore::new(db()))),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::identity_contract!(open);

async fn open_configuration() -> Option<(ConfigurationStores, Guard)> {
    let test = migrated().await?;
    let stores = ConfigurationStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(test.db.clone())),
        oidc: Arc::new(FirestoreOidcStore::new(test.db.clone())),
        settings: Arc::new(FirestoreSettingsStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::configuration_contract!(open_configuration);

#[tokio::test]
async fn passwords_are_in_order_whatever_the_clock_says() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let ahead = async |user: Uuid, at: DateTime<Utc>| {
        for (name, time) in [("users", "sign_ins_since"), ("credentials", "set_at")] {
            let documents = guard.0.db.collection::<Document>(name);
            let set = doc! { "$set": { time: at.timestamp_micros() } };
            let id = doc! { "_id": hekatekey_firestore::bson::Uuid::from_bytes(*user.as_bytes()) };
            let set = documents.update_one(id, set).await.unwrap();
            assert_eq!(set.matched_count, 1, "{name}");
        }
    };
    administration::passwords_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

#[tokio::test]
async fn events_are_in_order_whatever_the_clock_says() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let ahead = async |user: Uuid, org: Uuid, at: DateTime<Utc>| {
        let micros = at.timestamp_micros();
        let set = doc! { "$set": { "sign_ins_since": micros } };
        let user_id = hekatekey_firestore::bson::Uuid::from_bytes(*user.as_bytes());
        let org_id = hekatekey_firestore::bson::Uuid::from_bytes(*org.as_bytes());
        let member_id = format!("{org}:{user}");
        for (collection, filter) in [
            ("users", doc! { "_id": user_id }),
            ("organizations", doc! { "_id": org_id }),
            ("memberships", doc! { "_id": &member_id }),
            ("session_activity", doc! { "_id": &member_id }),
        ] {
            let docs = guard.0.db.collection::<Document>(collection);
            docs.update_one(filter, set.clone()).await.unwrap();
        }
    };
    administration::events_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

async fn open_operator() -> Option<(OperatorStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = OperatorStores {
        installer: Arc::new(FirestoreInstaller::new(db())),
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        admin: Arc::new(FirestoreAdminStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_passkeys() -> Option<(PasskeyStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = PasskeyStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        sessions: Arc::new(FirestoreSessionStore::new(db())),
        admin: Arc::new(FirestoreAdminStore::new(db())),
        passkeys: Arc::new(FirestoreWebAuthnStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_installation() -> Option<(InstallationStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = InstallationStores {
        installer: Arc::new(FirestoreInstaller::new(db())),
        seal: Arc::new(FirestoreSealStore::new(db())),
        settings: Arc::new(FirestoreSettingsStore::new(db())),
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        credentials: Arc::new(FirestoreCredentialStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_pages() -> Option<(PagesStores, Guard)> {
    let test = migrated().await?;
    let ui = Arc::new(FirestoreUiStore::new(test.db.clone()));
    Some((PagesStores { ui }, Guard(test)))
}

async fn open_broker() -> Option<(BrokerStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = BrokerStores {
        providers: Arc::new(FirestoreIdentityProviderStore::new(db())),
        links: Arc::new(FirestoreBrokerIdentityStore::new(db())),
        tokens: Arc::new(FirestoreBrokerTokenStore::new(db())),
        stores,
    };
    Some((stores, guard))
}

async fn open_saml() -> Option<(SamlStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = SamlStores {
        saml: Arc::new(FirestoreSamlStore::new(db())),
        identity_providers: Arc::new(FirestoreIdentityProviderStore::new(db())),
        links: Arc::new(FirestoreBrokerIdentityStore::saml(db())),
        stores,
    };
    Some((stores, guard))
}

hekatekey_storage_contract::saml_contract!(open_saml);
hekatekey_storage_contract::saml_keycloak_contract!(open_saml);
hekatekey_storage_contract::keycloak_contract!(open);

async fn open_logout() -> Option<(LogoutStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = LogoutStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        sessions: Arc::new(FirestoreSessionStore::new(db())),
        refresh_tokens: Arc::new(FirestoreRefreshTokenStore::new(db())),
        logout: Arc::new(FirestoreLogoutStore::new(db())),
    };
    Some((stores, Guard(test)))
}

async fn open_saml_sessions() -> Option<(SamlSessionStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = || guard.0.db.clone();
    let stores = SamlSessionStores {
        saml: Arc::new(FirestoreSamlStore::new(db())),
        stores,
    };
    Some((stores, guard))
}

async fn open_keycloak_sessions() -> Option<(KeycloakSessionStores, Guard)> {
    let (logout, guard) = open_logout().await?;
    let db = || guard.0.db.clone();
    let stores = KeycloakSessionStores {
        logout,
        keycloak: Arc::new(FirestoreKeycloakStore::new(db())),
        saml: Arc::new(FirestoreSamlStore::new(db())),
        scim: Arc::new(FirestoreScimStore::new(db())),
        oidc: Arc::new(FirestoreOidcStore::new(db())),
    };
    Some((stores, guard))
}

hekatekey_storage_contract::logout_contract!(open_logout);
hekatekey_storage_contract::keycloak_session_contract!(open_keycloak_sessions);
hekatekey_storage_contract::saml_session_contract!(open_saml_sessions);
async fn open_webauthn() -> Option<(WebAuthnStores, Guard)> {
    let test = migrated().await?;
    let stores = WebAuthnStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(test.db.clone())),
        webauthn: Arc::new(FirestoreWebAuthnStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::webauthn_contract!(open_webauthn);
hekatekey_storage_contract::passkey_contract!(open_passkeys);

async fn open_member_names() -> Option<(MemberNameStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = MemberNameStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        scim: Arc::new(FirestoreScimStore::new(db())),
        credentials: Arc::new(FirestoreCredentialStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::member_name_contract!(open_member_names);

async fn open_required_actions() -> Option<(RequiredActionStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = RequiredActionStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        provisioner: Arc::new(FirestoreProvisioner::new(db())),
        scim: Arc::new(FirestoreScimStore::new(db())),
        oidc: Arc::new(FirestoreOidcStore::new(db())),
        required_actions: Arc::new(FirestoreRequiredActionStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::required_action_contract!(open_required_actions);

async fn open_keycloak_import() -> Option<(ImportStores, Guard)> {
    let test = migrated().await?;
    let stores = ImportStores {
        importer: Arc::new(FirestoreKeycloakImporter::new(test.db.clone())),
        keycloak: Arc::new(FirestoreKeycloakStore::new(test.db.clone())),
        mfa: Arc::new(FirestoreMfaStore::new(test.db.clone())),
        webauthn: Arc::new(FirestoreWebAuthnStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::keycloak_import_contract!(open_keycloak_import);

async fn open_directories() -> Option<(DirectoryStores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let stores = DirectoryStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(db())),
        groups: Arc::new(FirestoreGroupStore::new(db())),
        admin: Arc::new(FirestoreAdminStore::new(db())),
        scim: Arc::new(FirestoreScimStore::new(db())),
        directories: Arc::new(FirestoreDirectoryStore::new(db())),
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::directory_contract!(open_directories);

async fn open_authorization_services() -> Option<(AuthorizationServicesStores, Guard)> {
    let (stores, guard) = open().await?;
    let db = guard.0.db.clone();
    let stores = AuthorizationServicesStores {
        stores,
        authorization_services: Arc::new(FirestoreAuthorizationServicesStore::new(db)),
    };
    Some((stores, guard))
}

hekatekey_storage_contract::authorization_services_contract!(open_authorization_services);
hekatekey_storage_contract::broker_contract!(open_broker);
hekatekey_storage_contract::installation_contract!(open_installation);
hekatekey_storage_contract::operator_contract!(open_operator);
hekatekey_storage_contract::pages_contract!(open_pages);

async fn open_ssf() -> Option<(hekatekey_storage_contract::SsfStores, Guard)> {
    let test = migrated().await?;
    let stores = hekatekey_storage_contract::SsfStores {
        orgs: Arc::new(FirestoreOrganizationStore::new(test.db.clone())),
        ssf: Arc::new(FirestoreSsfStore::new(test.db.clone())),
    };
    Some((stores, Guard(test)))
}
hekatekey_storage_contract::ssf_stream_contract!(open_ssf);
