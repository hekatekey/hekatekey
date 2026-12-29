//! A realm-file client with `jwt.credential.kid` keeps that kid on the
//! imported `private_key_jwt` key.
//!
//! Keycloak 26.8.4 `ClientPublicKeyLoader.getSignatureValidationKey`
//! (`ClientPublicKeyLoader.java:127`) uses the attribute when it is set.
//! The import goes through `plan_import` and the storage importer, the same
//! path as `hekatekey import-keycloak`. This client has no
//! `client_credentials` grant, so a successful authentication is
//! `unauthorized_client` and a failed one is `invalid_client`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::saml::{build_self_signed_cert, jwk_from_certificate_pem};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::{Jwk, SigningAlgorithm};
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::{database, spawn_with, Stored as _};
use serde_json::{json, Value};
use uuid::Uuid;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CLIENT_ID: &str = "svc-jwt";
const KID: &str = "imported-1";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn public_key_pem(pkcs8: &[u8]) -> String {
    let certificate =
        build_self_signed_cert(pkcs8, SigningAlgorithm::Rs256, CLIENT_ID, Utc::now(), KID).unwrap();
    let value = jwk_from_certificate_pem(&certificate).unwrap();
    let jwk = Jwk {
        kty: "RSA".into(),
        n: value["n"].as_str().map(str::to_string),
        e: value["e"].as_str().map(str::to_string),
        alg: "RS256".into(),
        use_: "sig".into(),
        ..Jwk::default()
    };
    let der = jwk.spki_der().expect("rsa public key");
    let body = STANDARD.encode(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----");
    pem
}

fn signed_assertion(key: &JwsSigningKey, aud: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": CLIENT_ID,
        "sub": CLIENT_ID,
        "aud": aud,
        "iat": now,
        "exp": now + 30,
        "jti": Uuid::new_v4().to_string(),
    });
    key.sign(&json!({ "kid": KID }), &claims).unwrap()
}

// req: keycloak-jwt-credential-kid-import
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_kid_authenticates_private_key_jwt() {
    let Some(db) = database("kc_jwt_credential_kid_import").await else {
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
    assert_eq!(slug.status, 200, "{}", error_of(&slug.body));

    let pkcs8 = test_rsa_pkcs8();
    let public_key = public_key_pem(&pkcs8);
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": CLIENT_ID,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "clientAuthenticatorType": "client-jwt",
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "redirectUris": ["https://app.example.test/callback"],
            "attributes": {
                "jwt.credential.public.key": public_key,
                "jwt.credential.kid": KID,
            },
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
        "the realm file keeps the private_key_jwt client"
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
    assert!(
        summary.clients_created >= 1,
        "the private_key_jwt client was not imported"
    );

    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &pkcs8).unwrap();
    let assertion = signed_assertion(&key, &app.url("/realms/acme"));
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
    assert_eq!(token.status, 400, "{}", error_of(&token.body));
    assert_eq!(
        error_of(&token.body),
        "unauthorized_client",
        "the imported kid authenticates the client"
    );
    db.cleanup().await;
}
