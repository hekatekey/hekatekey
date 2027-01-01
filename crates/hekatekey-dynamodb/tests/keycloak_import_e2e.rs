//! The second factors of an imported realm's users, on DynamoDB. See
//! `table_e2e.rs` for how to run it.

mod support;

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoKeycloakImporter, DynamoKeycloakStore, DynamoOidcStore, DynamoWebAuthnStore,
};
use hekatekey_identity::keycloak_import::{
    plan_import, ImportOptions, ImportRun, RealmExport, TotpSeeds,
};
use hekatekey_identity::oauth_client::RegistrationPolicy;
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

contract_tests! { open;
    keycloak_import::second_factors_come_with_their_user,
}
