//! A realm file stores `oauth2.jwt.authorization.grant.idp` and the
//! jwt-bearer grant compares it to the assertion `iss`.
//! Keycloak `getJWTAuthorizationGrantAllowedIdentityProviders` splits on
//! `##` (`Constants.CFG_DELIMITER_PATTERN`, whitespace only around the
//! delimiter). An empty value refuses every issuer. A list that does not
//! contain the assertion issuer is `invalid_grant`. `attribute` does not
//! trim, so a padded issuer stays off. An absent attribute still allows
//! the organization's issuer: there is no realm identity provider to
//! refuse. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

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

const CLIENT: &str = "jwt-idp-file";
const SECRET: &str = "jwt-idp-secret-0123456789abcdef0123456789";
const ISSUER: &str = "https://idp.example";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn file_realm(key: &JwsSigningKey) -> Option<FileRealm> {
    let Some(db) = database("kc_imp_idp").await else {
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
async fn import_client(realm: &FileRealm, idp: Option<&str>) {
    let mut attributes = Map::new();
    attributes.insert(
        "oauth2.jwt.authorization.grant.enabled".to_string(),
        json!("true"),
    );
    if let Some(idp) = idp {
        attributes.insert("oauth2.jwt.authorization.grant.idp".to_string(), json!(idp));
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

fn refused(response: &Resp, label: &str) {
    assert_eq!(
        response.status, 400,
        "realm file {label} refuses the issuer: {}",
        response.body["error"]
    );
    assert_eq!(response.body["error"], "invalid_grant");
}

fn issued(response: &Resp, label: &str) {
    assert_eq!(
        response.status, 200,
        "realm file {label} accepts the issuer: {}",
        response.body["error"]
    );
    assert!(
        response.body["access_token"].is_string(),
        "an access token is issued"
    );
}

// req: oidc-jwt-grant-idp
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_idp_list_limits_the_assertion_issuer() {
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let Some(realm) = file_realm(&key).await else {
        return;
    };

    import_client(&realm, Some("other-idp")).await;
    refused(&exchange(&realm, &key).await, "other-idp");

    import_client(&realm, Some("")).await;
    refused(&exchange(&realm, &key).await, "empty");

    import_client(&realm, Some(ISSUER)).await;
    issued(&exchange(&realm, &key).await, "the issuer");

    import_client(&realm, Some(&format!("other ## {ISSUER}"))).await;
    issued(&exchange(&realm, &key).await, "the issuer after ##");

    import_client(&realm, Some(&format!(" {ISSUER}"))).await;
    refused(&exchange(&realm, &key).await, "a padded issuer");

    import_client(&realm, None).await;
    issued(&exchange(&realm, &key).await, "an absent list");

    realm.db.cleanup().await;
}
