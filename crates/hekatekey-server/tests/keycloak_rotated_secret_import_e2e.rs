//! A realm file's `client.secret.rotated` authenticates after import, the
//! same way an Admin update does, while the current secret is still valid.
//! The creation time is set and the expiration is still in the future.
//! The `client-secret/rotated` routes stay out.
//!
//! The import goes through `plan_import` and the storage importer, the same
//! path as `hekatekey import-keycloak`. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, ImportSummary, TotpSeeds,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::{database, spawn_with, App, Stored, TestDb};
use serde_json::{json, Value};

const CLIENT_ID: &str = "svc-rotated";
const CURRENT: &str = "current-secret-0123456789abcdef0123456789abcdef";
const ROTATED: &str = "rotated-secret-0123456789abcdef0123456789abcdef";

// req: keycloak-rotated-secret-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_rotated_secret_authenticates() {
    let Some(realm) = realm("kc_rotated_secret_import").await else {
        return;
    };
    let summary = import(&realm, rotated_times(json!(ROTATED))).await;
    assert!(summary.clients_created >= 1, "the client was not imported");

    let current = token(&realm.app, CURRENT).await;
    assert_eq!(current.0, 200, "the imported current secret: {}", current.1);
    let rotated = token(&realm.app, ROTATED).await;
    assert_eq!(
        rotated.0, 200,
        "the imported rotated secret authenticates: {}",
        rotated.1
    );

    realm.db.cleanup().await;
}

// req: keycloak-rotated-secret-import
#[tokio::test(flavor = "multi_thread")]
async fn a_masked_reimport_keeps_the_rotated_secret() {
    let Some(realm) = realm("kc_rotated_secret_import_mask").await else {
        return;
    };
    import(&realm, rotated_times(json!(ROTATED))).await;
    let first = token(&realm.app, ROTATED).await;
    assert_eq!(first.0, 200, "the first import authenticates: {}", first.1);

    // The mask omits the times. The stored hash and those times stay.
    import(&realm, json!({ "client.secret.rotated": "**********" })).await;
    let kept = token(&realm.app, ROTATED).await;
    assert_eq!(
        kept.0, 200,
        "a masked re-import keeps the rotated secret: {}",
        kept.1
    );
    let current = token(&realm.app, CURRENT).await;
    assert_eq!(current.0, 200, "the current secret stays: {}", current.1);

    realm.db.cleanup().await;
}

// req: keycloak-rotated-secret-import
#[tokio::test(flavor = "multi_thread")]
async fn an_omitted_rotated_secret_is_cleared() {
    let Some(realm) = realm("kc_rotated_secret_import_clear").await else {
        return;
    };
    import(&realm, rotated_times(json!(ROTATED))).await;
    let first = token(&realm.app, ROTATED).await;
    assert_eq!(first.0, 200, "the first import authenticates: {}", first.1);

    import(&realm, json!({})).await;
    let cleared = token(&realm.app, ROTATED).await;
    assert_eq!(
        cleared.0, 401,
        "an omitted rotated secret stops authenticating: {}",
        cleared.1
    );
    assert_eq!(cleared.1, "invalid_client");
    let current = token(&realm.app, CURRENT).await;
    assert_eq!(current.0, 200, "the current secret stays: {}", current.1);

    realm.db.cleanup().await;
}

struct Realm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn realm(label: &str) -> Option<Realm> {
    let Some(db) = database(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let root = RootKey::generate();
    let kek = Arc::new(root.key_encryption_key());
    let app = spawn_with(&db, json!({}), None, Some(root)).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = send(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(slug.status, 200, "slug");
    Some(Realm { db, app, kek })
}

fn rotated_times(secret: Value) -> Value {
    json!({
        "client.secret.rotated": secret,
        "client.secret.rotated.creation.time": "1",
        "client.secret.rotated.expiration.time": "2000000000",
    })
}

async fn import(realm: &Realm, attributes: Value) -> ImportSummary {
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": CLIENT_ID,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": CURRENT,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": false,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": true,
            "redirectUris": ["https://app.example.test/callback"],
            "attributes": attributes,
        }],
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        plan.clients
            .iter()
            .any(|client| client.keycloak_client_id == CLIENT_ID),
        "the realm file keeps the client"
    );
    let snapshot = SettingsCache::with_storage(&realm.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun {
        kek: Some(Arc::clone(&realm.kek)),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let importer = realm
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    let summary = importer.import(&plan, &policy, &run).await.expect("import");
    assert!(
        summary.clients_created + summary.clients_updated >= 1,
        "the client was not imported"
    );
    summary
}

async fn token(app: &App, secret: &str) -> (u16, String) {
    let response = send(
        reqwest::Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", CLIENT_ID),
                ("client_secret", secret),
            ]),
    )
    .await;
    let error = response.body["error"]
        .as_str()
        .unwrap_or("no error")
        .to_string();
    (response.status, error)
}
