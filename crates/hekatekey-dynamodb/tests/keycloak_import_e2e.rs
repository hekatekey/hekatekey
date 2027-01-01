//! The second factors of an imported realm's users, on DynamoDB. See
//! `table_e2e.rs` for how to run it.

mod support;

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoKeycloakImporter, DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOidcStore,
    DynamoWebAuthnStore,
};
use hekatekey_identity::client::hash_client_secret;
use hekatekey_identity::keycloak_import::{
    plan_import, ImportOptions, ImportRun, IssuedSecret, RealmExport, TotpSeeds,
};
use hekatekey_identity::oauth_client::{OAuthClientStore, RegistrationPolicy};
use hekatekey_identity::storage::OidcStore;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_storage_contract::{contract_tests, ImportStores};
use serde_json::json;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(ImportStores, Guard)> {
    let table = support::test_table().await?;
    let stores = ImportStores {
        importer: Arc::new(DynamoKeycloakImporter::new(table.clone())),
        keycloak: Arc::new(DynamoKeycloakStore::new(table.clone())),
        mfa: support::stores(&table).mfa,
        webauthn: Arc::new(DynamoWebAuthnStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

#[tokio::test]
async fn a_sealed_server_imports_nothing_of_a_realm_with_second_factors() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let otp = json!({
        "type": "otp", "secretData": json!({ "value": "a secret of twenty b" }).to_string(),
        "credentialData": json!({ "subType": "totp" }).to_string(),
    });
    let user = json!({ "username": "ada", "enabled": true, "credentials": [otp] });
    let realm = json!({ "realm": "sealed", "enabled": true, "users": [user] });
    let realm: RealmExport = serde_json::from_value(realm).unwrap();
    let plan = plan_import(&realm, &ImportOptions::default(), &mut || "s".to_string());
    assert!(!plan.is_blocked());
    let without_key = TotpSeeds::Sealed(Arc::new(TotpSeedKeeper::default()));
    let (policy, run) = (RegistrationPolicy::default(), ImportRun::new(without_key));
    assert!(stores.importer.import(&plan, &policy, &run).await.is_err());
    let oidc = DynamoOidcStore::new(guard.0.clone());
    let left = oidc.organization_by_slug("sealed").await.unwrap();
    assert!(left.is_none());
    guard.cleanup().await;
}

#[tokio::test]
async fn disabled_imported_client_persists_disabled_with_alias_and_extras() {
    let Some((stores, guard)) = open().await else {
        return;
    };
    let realm = json!({
        "realm": "client-states",
        "enabled": true,
        "clients": [
            {
                "clientId": "disabled-worker",
                "enabled": false,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
                "secret": "disabled-secret-value-123456",
            },
            {
                "clientId": "active-worker",
                "enabled": true,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://app.example.test/cb"],
                "webOrigins": ["https://app.example.test", "https://extra.example.test"],
                "secret": "active-secret-value-123456",
            }
        ]
    });
    let realm: RealmExport = serde_json::from_value(realm).unwrap();
    let mut plan = plan_import(&realm, &ImportOptions::default(), &mut || {
        "generated-secret".to_string()
    });
    assert!(!plan.is_blocked());

    // Simulate `POST /admin/realms` pre-issuing the secret for `active-worker`
    // while leaving `disabled-worker` with a plaintext secret (CLI import path).
    let active = plan
        .clients
        .iter_mut()
        .find(|c| c.keycloak_client_id == "active-worker")
        .unwrap();
    let issued_hash = hash_client_secret("active-secret-value-123456").unwrap();
    active.secret = None;
    active.issued = Some(IssuedSecret {
        hash: issued_hash.clone(),
        sealed: None,
        expires_at: None,
    });

    let policy = RegistrationPolicy::default();
    let run = ImportRun::new(TotpSeeds::Sealed(Arc::new(TotpSeedKeeper::default())));
    let summary = stores.importer.import(&plan, &policy, &run).await.unwrap();
    assert!(!summary.refused, "{:?}", summary.findings);
    assert_eq!(summary.clients_created, 2);

    let oauth = DynamoOAuthClientStore::new(guard.0.clone());
    let kc = DynamoKeycloakStore::new(guard.0.clone());

    let disabled_id = kc
        .hekatekey_client_id(summary.org_id, "disabled-worker")
        .await
        .unwrap()
        .expect("disabled-worker alias must be mapped");
    let disabled = oauth
        .get(&disabled_id)
        .await
        .unwrap()
        .expect("disabled-worker must exist");
    assert!(
        !disabled.enabled,
        "imported client with enabled=false must remain disabled"
    );
    assert!(disabled.has_secret);

    let active_id = kc
        .hekatekey_client_id(summary.org_id, "active-worker")
        .await
        .unwrap()
        .expect("active-worker alias must be mapped");
    let active = oauth
        .get(&active_id)
        .await
        .unwrap()
        .expect("active-worker must exist");
    assert!(active.enabled);
    assert!(active.has_secret);
    assert_eq!(
        oauth.secret_hash(&active_id).await.unwrap().as_deref(),
        Some(issued_hash.as_str())
    );
    let extras = kc
        .client_extras(&active_id)
        .await
        .unwrap()
        .expect("extras must be persisted on DynamoDB import");
    assert_eq!(
        extras["webOrigins"],
        json!(["https://app.example.test", "https://extra.example.test"])
    );

    guard.cleanup().await;
}

contract_tests! { open;
    keycloak_import::second_factors_come_with_their_user,
}
