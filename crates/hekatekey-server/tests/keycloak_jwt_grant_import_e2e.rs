//! A realm file registers `oauth2.jwt.authorization.grant.enabled` with
//! Keycloak `Boolean.parseBoolean`
//! (`OIDCAdvancedConfigWrapper.getJWTAuthorizationGrantEnabled`): only the
//! word true, in any letter case. `attribute` does not trim, so a padded
//! word stays off. `yes` stays off. The organization's trusted issuer still
//! accepts the assertion. `.idp` and `.audience` stay unused. Skipped
//! without `HEKATEKEY_TEST_DATABASE_URL`.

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

const CLIENT: &str = "jwt-file";
const SECRET: &str = "jwt-secret-0123456789abcdef0123456789abcd";
const ISSUER: &str = "https://idp.example";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn file_realm(label: &str, key: &JwsSigningKey) -> Option<FileRealm> {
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

/// Realm-file import. Re-import replaces the client metadata.
async fn import_client(realm: &FileRealm, attributes: Map<String, Value>) {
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

fn word(value: &str) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert(
        "oauth2.jwt.authorization.grant.enabled".to_string(),
        json!(value),
    );
    attributes
}

async fn exchange(realm: &FileRealm, key: &JwsSigningKey) -> Resp {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": ISSUER,
        "sub": "owner-idp",
        "aud": format!("{}/realms/acme", realm.app.base.trim_end_matches('/')),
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

fn issued(response: &Resp, label: &str) {
    assert_eq!(
        response.status, 200,
        "realm file {label} registers the jwt-bearer grant: {}",
        response.body["error"]
    );
    assert!(
        response.body["access_token"].is_string(),
        "an access token is issued"
    );
    assert!(
        response.body.get("refresh_token").is_none(),
        "the jwt-bearer grant issues no refresh token"
    );
}

// req: oidc-jwt-grant-import
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_true_registers_the_jwt_bearer_grant() {
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let Some(realm) = file_realm("kc_imp_jwt", &key).await else {
        return;
    };

    import_client(&realm, word("TRUE")).await;
    issued(&exchange(&realm, &key).await, "TRUE");

    import_client(&realm, word("true")).await;
    issued(&exchange(&realm, &key).await, "true");

    for (label, value) in [("yes", "yes"), ("padded", " true "), ("false", "FALSE")] {
        import_client(&realm, word(value)).await;
        let refused = exchange(&realm, &key).await;
        assert_eq!(
            refused.status, 400,
            "realm file {label} ({value:?}) registers the jwt-bearer grant: {}",
            refused.body["error"]
        );
        assert_eq!(refused.body["error"], "unauthorized_client");
    }

    import_client(&realm, Map::new()).await;
    let absent = exchange(&realm, &key).await;
    assert_eq!(
        absent.status, 400,
        "an absent jwt-bearer grant stays off: {}",
        absent.body["error"]
    );
    assert_eq!(absent.body["error"], "unauthorized_client");

    realm.db.cleanup().await;
}
