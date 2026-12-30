//! A realm file registers `oidc.ciba.grant.enabled` with Keycloak
//! `CibaConfig.isOIDCCIBAGrantEnabled`, which is `Boolean.parseBoolean`:
//! only the word true, in any letter case. `attribute` does not trim, so a
//! padded word stays off. `yes` stays off. CIBA is on for the deployment,
//! so the refusal is the client's grant. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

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

const CLIENT: &str = "ciba-file";
const SECRET: &str = "ciba-secret-0123456789abcdef0123456789abcd";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
    token: String,
}

async fn file_realm(label: &str) -> Option<FileRealm> {
    let Some(db) = database(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let root = RootKey::generate();
    let kek = Arc::new(root.key_encryption_key());
    let app = spawn_with(
        &db,
        json!({ "ciba": { "enabled": true } }),
        None,
        Some(root),
    )
    .await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = send(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(slug.status, 200, "slug");
    let token = send(owner.api.post(app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "session token: {}", token.text);
    Some(FileRealm {
        db,
        app,
        kek,
        token: token.body["access_token"]
            .as_str()
            .expect("access token")
            .to_string(),
    })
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
    attributes.insert("oidc.ciba.grant.enabled".to_string(), json!(value));
    attributes
}

async fn bc_authorize(realm: &FileRealm) -> Resp {
    send(
        reqwest::Client::new()
            .post(
                realm
                    .app
                    .url("/realms/acme/protocol/openid-connect/ext/ciba/auth"),
            )
            .basic_auth(CLIENT, Some(SECRET))
            .form(&[("scope", "openid"), ("login_hint", "owner@example.com")]),
    )
    .await
}

// req: oidc-ciba-grant-import
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_true_registers_the_ciba_grant() {
    let Some(realm) = file_realm("kc_imp_ciba").await else {
        return;
    };

    import_client(&realm, word("TRUE")).await;
    let started = bc_authorize(&realm).await;
    assert_eq!(
        started.status, 200,
        "realm file TRUE registers the CIBA grant: {}",
        started.body["error"]
    );
    assert!(
        started.body["auth_req_id"].as_str().is_some(),
        "the authentication request is issued"
    );

    import_client(&realm, word("true")).await;
    let lower = bc_authorize(&realm).await;
    assert_eq!(
        lower.status, 200,
        "realm file true registers the CIBA grant: {}",
        lower.body["error"]
    );
    assert!(lower.body["auth_req_id"].as_str().is_some());

    for (label, value) in [("yes", "yes"), ("padded", " true "), ("false", "FALSE")] {
        import_client(&realm, word(value)).await;
        let refused = bc_authorize(&realm).await;
        assert_eq!(
            refused.status, 400,
            "realm file {label} ({value:?}) registers the CIBA grant: {}",
            refused.body["error"]
        );
        assert_eq!(refused.body["error"], "unauthorized_client");
    }

    import_client(&realm, Map::new()).await;
    let absent = bc_authorize(&realm).await;
    assert_eq!(
        absent.status, 400,
        "an absent CIBA grant stays off: {}",
        absent.body["error"]
    );
    assert_eq!(absent.body["error"], "unauthorized_client");

    realm.db.cleanup().await;
}

/// A realm file stores `" true "` and leaves the grant off. A later Admin
/// update that does not mention the attribute must not trim that stored
/// word into `true` and register the grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_admin_update_keeps_a_padded_ciba_grant_off() {
    let Some(realm) = file_realm("kc_ciba_pad").await else {
        return;
    };

    import_client(&realm, word(" true ")).await;
    let before = bc_authorize(&realm).await;
    assert_eq!(
        before.status, 400,
        "a padded word stays off before the update: {}",
        before.body["error"]
    );
    assert_eq!(before.body["error"], "unauthorized_client");

    let listed = send(
        reqwest::Client::new()
            .get(
                realm
                    .app
                    .url(&format!("/admin/realms/acme/clients?clientId={CLIENT}")),
            )
            .bearer_auth(&realm.token),
    )
    .await;
    assert_eq!(
        listed.status, 200,
        "list the imported client: {}",
        listed.text
    );
    let id = listed.body[0]["id"]
        .as_str()
        .expect("the imported client has an id");
    let renamed = send(
        reqwest::Client::new()
            .put(realm.app.url(&format!("/admin/realms/acme/clients/{id}")))
            .bearer_auth(&realm.token)
            .json(&json!({ "name": "Renamed" })),
    )
    .await;
    assert_eq!(renamed.status, 204, "rename: {}", renamed.text);

    let after = bc_authorize(&realm).await;
    assert_eq!(
        after.status, 400,
        "a name-only update keeps the padded CIBA grant off: {}",
        after.body["error"]
    );
    assert_eq!(after.body["error"], "unauthorized_client");

    realm.db.cleanup().await;
}
