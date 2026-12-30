//! A realm file registers `standard.token.exchange.enabled` with Keycloak
//! `Boolean.parseBoolean`
//! (`OIDCAdvancedConfigWrapper.isStandardTokenExchangeEnabled`): only the
//! word true, in any letter case. `attribute` does not trim, so a padded
//! word stays off. `yes` stays off. The holder then exchanges its own
//! access token. A client listed only in `aud` is not granted the
//! exchange. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::{signup, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::REDIRECT;
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{database, spawn_with, App, Stored, TestDb};
use serde_json::{json, Map, Value};

const CLIENT: &str = "exchange-file";
const SECRET: &str = "exchange-secret-0123456789abcdef0123456789";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

async fn file_realm(label: &str) -> Option<FileRealm> {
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
    attributes.insert("standard.token.exchange.enabled".to_string(), json!(value));
    attributes
}

async fn sign_in(realm: &FileRealm) -> String {
    let browser = Browser::new(&realm.app);
    let request = Authorize::new(CLIENT, REDIRECT).set("scope", "openid");
    let url = request
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let landing = if let Landing::Page(page) = landing {
        assert_eq!(page.has("input[name=password]"), true, "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(CLIENT, Some(SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier.as_str()),
            ]),
    )
    .await;
    assert_eq!(
        tokens.status, 200,
        "sign-in token: {}",
        tokens.body["error"]
    );
    tokens.body["access_token"]
        .as_str()
        .expect("access token")
        .to_string()
}

async fn exchange(realm: &FileRealm, access_token: &str) -> Resp {
    send(
        reqwest::Client::new()
            .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(CLIENT, Some(SECRET))
            .form(&[
                ("grant_type", EXCHANGE),
                ("subject_token", access_token),
                ("subject_token_type", ACCESS),
                ("requested_token_type", ACCESS),
            ]),
    )
    .await
}

fn issued(response: &Resp, label: &str) {
    assert_eq!(
        response.status, 200,
        "realm file {label} registers token exchange: {}",
        response.body["error"]
    );
    assert!(
        response.body["access_token"].as_str().is_some(),
        "an access token is issued"
    );
}

// req: oidc-token-exchange-import
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_true_registers_token_exchange() {
    let Some(realm) = file_realm("kc_imp_xchg").await else {
        return;
    };

    import_client(&realm, word("TRUE")).await;
    let access = sign_in(&realm).await;
    issued(&exchange(&realm, &access).await, "TRUE");

    import_client(&realm, word("true")).await;
    issued(&exchange(&realm, &access).await, "true");

    for (label, value) in [("yes", "yes"), ("padded", " true "), ("false", "FALSE")] {
        import_client(&realm, word(value)).await;
        let refused = exchange(&realm, &access).await;
        assert_eq!(
            refused.status, 400,
            "realm file {label} ({value:?}) registers token exchange: {}",
            refused.body["error"]
        );
        assert_eq!(refused.body["error"], "unauthorized_client");
    }

    import_client(&realm, Map::new()).await;
    let absent = exchange(&realm, &access).await;
    assert_eq!(
        absent.status, 400,
        "an absent token-exchange grant stays off: {}",
        absent.body["error"]
    );
    assert_eq!(absent.body["error"], "unauthorized_client");

    realm.db.cleanup().await;
}
