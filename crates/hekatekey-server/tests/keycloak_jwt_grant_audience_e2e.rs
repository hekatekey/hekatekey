//! A realm file stores `oauth2.jwt.authorization.grant.audience` and the
//! jwt-bearer grant uses it as the assertion audience list.
//! Keycloak `getJWTAuthorizationGrantAudience` reads a JSON list of
//! `{key, value}` pairs (`MapperTypeSerializer`). The key is the identity
//! provider alias. This server has the assertion issuer, so the key is
//! compared to `iss`. A matching list replaces the organization issuer and
//! the token endpoint. More than one `aud` is refused. Bad JSON and an
//! empty value refuse the grant. An absent attribute, or a map without
//! this issuer, still accepts the organization issuer. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::realm::REDIRECT;
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{database, spawn_with, App, Stored, TestDb};
use serde_json::{json, Map, Value};
use uuid::Uuid;

const CLIENT: &str = "jwt-aud-file";
const SECRET: &str = "jwt-aud-secret-0123456789abcdef0123456789";
const ISSUER: &str = "https://idp.example";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ALLOWED: &str = "allowed-aud";
const ALLOWED_TWO: &str = "allowed-aud2";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn file_realm(key: &JwsSigningKey) -> Option<FileRealm> {
    let Some(db) = database("kc_imp_aud").await else {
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
    hekatekey_postgres::PgSettingsStore::new(db.pool())
        .put(
            hekatekey_postgres::SettingsScope::Organization(owner.org.parse().unwrap()),
            &json!({
                "jwtBearerIssuers": [{
                    "issuer": ISSUER,
                    "jwks": { "keys": [key.public_jwk("idp").unwrap()] }
                }]
            }),
            None,
        )
        .await
        .expect("trusted issuer");
    app.state.reload_settings().await.expect("reload settings");
    Some(FileRealm { db, app, kek })
}

fn realm_issuer(realm: &FileRealm) -> String {
    format!("{}/realms/acme", realm.app.base.trim_end_matches('/'))
}

/// Realm-file import. Re-import replaces the client metadata.
async fn import_client(realm: &FileRealm, audience: Option<&str>) {
    let mut attributes = Map::new();
    attributes.insert(
        "oauth2.jwt.authorization.grant.enabled".to_string(),
        json!("true"),
    );
    if let Some(audience) = audience {
        attributes.insert(
            "oauth2.jwt.authorization.grant.audience".to_string(),
            json!(audience),
        );
    }
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": CLIENT,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": SECRET,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "consentRequired": false,
            "frontchannelLogout": false,
            "redirectUris": [REDIRECT],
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
            .any(|client| client.keycloak_client_id == CLIENT),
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
}

async fn exchange(realm: &FileRealm, key: &JwsSigningKey, aud: &Value) -> Resp {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": ISSUER,
        "sub": "owner-aud",
        "aud": aud,
        "iat": now,
        "exp": now + 120,
        "jti": Uuid::new_v4().to_string(),
        "email": "owner@example.com",
        "email_verified": true
    });
    let assertion = key.sign(&json!({ "kid": "idp" }), &claims).unwrap();
    send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(CLIENT, Some(SECRET))
            .form(&[("grant_type", GRANT), ("assertion", assertion.as_str())]),
    )
    .await
}

fn refused(response: &Resp, label: &str, description: &str) {
    assert_eq!(
        response.status, 400,
        "realm file {label} refuses the audience: {}",
        response.body["error"]
    );
    assert_eq!(response.body["error"], "invalid_grant");
    assert_eq!(response.body["error_description"], description);
}

fn issued(response: &Resp, label: &str) {
    assert_eq!(
        response.status, 200,
        "realm file {label} accepts the audience: {}",
        response.body["error"]
    );
    assert!(
        response.body["access_token"].is_string(),
        "an access token is issued"
    );
}

fn listed() -> String {
    format!(
        "[{{\"key\":\"{ISSUER}\",\"value\":\"{ALLOWED}\"}},{{\"key\":\"{ISSUER}\",\"value\":\"{ALLOWED_TWO}\"}}]"
    )
}

// req: oidc-jwt-grant-audience
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_audience_list_replaces_the_issuer_audience() {
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let Some(realm) = file_realm(&key).await else {
        return;
    };
    let issuer = Value::String(realm_issuer(&realm));

    import_client(&realm, Some(&listed())).await;
    refused(
        &exchange(&realm, &key, &issuer).await,
        "the realm issuer",
        "Invalid token audience",
    );
    issued(
        &exchange(&realm, &key, &json!(ALLOWED)).await,
        "the first allowed audience",
    );
    issued(
        &exchange(&realm, &key, &json!(ALLOWED_TWO)).await,
        "the second allowed audience",
    );
    refused(
        &exchange(&realm, &key, &json!("other-aud")).await,
        "another audience",
        "Invalid token audience",
    );
    refused(
        &exchange(&realm, &key, &json!([ALLOWED, "other-aud"])).await,
        "two audiences",
        "Multiple audiences not allowed",
    );

    import_client(&realm, Some("not-json")).await;
    refused(
        &exchange(&realm, &key, &issuer).await,
        "bad json",
        "Could not deserialize json: not-json",
    );

    import_client(&realm, Some("")).await;
    refused(
        &exchange(&realm, &key, &issuer).await,
        "an empty value",
        "Could not deserialize json: ",
    );

    import_client(
        &realm,
        Some("[{\"key\":\"other-alias\",\"value\":\"allowed-aud\"}]"),
    )
    .await;
    issued(
        &exchange(&realm, &key, &issuer).await,
        "a map that does not name the issuer",
    );

    import_client(&realm, None).await;
    issued(
        &exchange(&realm, &key, &issuer).await,
        "an absent attribute",
    );

    realm.db.cleanup().await;
}
