//! A realm-file client with `clientAuthenticatorType: client-secret-jwt` is
//! imported and then authenticates with an HMAC client assertion.
//! The import goes through `plan_import` and the storage importer, the same
//! path as `hekatekey import-keycloak`, on whichever database
//! `HEKATEKEY_TEST_DATABASE_URL` names. Skipped when that variable is unset.

use std::sync::Arc;

use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::{database, spawn_with, Stored};
use serde_json::json;
use uuid::Uuid;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CLIENT_ID: &str = "svc-hmac";
const SECRET: &str = "imported-jwt-secret-0123456789abcdef0123456789abcdef";

fn signed_assertion(client_id: &str, aud: &str) -> String {
    let key = JwsSigningKey::hmac(JwsAlgorithm::Hs256, SECRET.as_bytes());
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "iat": now,
        "exp": now + 60,
        "jti": Uuid::new_v4().to_string(),
    });
    key.sign(&json!({}), &claims).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_imported_client_secret_jwt_client_authenticates() {
    let Some(db) = database("kc_client_secret_jwt").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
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

    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": CLIENT_ID,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": SECRET,
            "clientAuthenticatorType": "client-secret-jwt",
            "standardFlowEnabled": false,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": true,
            "redirectUris": ["https://app.example.test/callback"],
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
        "the realm file keeps the client-secret-jwt client"
    );

    let snapshot = SettingsCache::with_storage(&db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun {
        kek: Some(kek),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let importer = db.storage().keycloak_importer.clone().expect("importer");
    let summary = importer.import(&plan, &policy, &run).await.expect("import");
    let notes: Vec<String> = summary
        .findings
        .iter()
        .filter(|finding| finding.subject.contains(CLIENT_ID))
        .map(|finding| format!("{:?} {}", finding.severity, finding.message))
        .collect();
    assert!(
        summary.clients_created >= 1,
        "client-secret-jwt was not imported: {notes:?}"
    );

    let assertion = signed_assertion(CLIENT_ID, &app.url("/realms/acme"));
    let token = send(
        reqwest::Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.as_str()),
            ]),
    )
    .await;
    assert_eq!(
        token.status,
        200,
        "imported client-secret-jwt authentication: {}",
        token.body["error"].as_str().unwrap_or("no error")
    );
    assert!(token.body["access_token"].is_string());
    db.cleanup().await;
}
