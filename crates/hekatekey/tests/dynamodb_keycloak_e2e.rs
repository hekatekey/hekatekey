//! End-to-end HTTP tests for Keycloak realm import (`enabled: false` clients)
//! and concurrent built-in client seeding directly over DynamoDB storage.
//!
//! Runs when `HEKATEKEY_TEST_DYNAMODB_ENDPOINT` is set (e.g. DynamoDB Local);
//! skipped cleanly otherwise.

use std::collections::BTreeSet;
use std::time::Duration;

use hekatekey_dynamodb::connect;
use hekatekey_dynamodb::schema::TableOptions;
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_server::testing::{merged_settings, serve};
use hekatekey_server::HekatekeyState;
use serde_json::{json, Value};

const LOCAL: TableOptions = TableOptions {
    deletion_protection: false,
    point_in_time_recovery: false,
};

async fn open_dynamo_app() -> Option<(
    hekatekey_dynamodb::Table,
    hekatekey_server::testing::App,
    String,
)> {
    let endpoint = std::env::var("HEKATEKEY_TEST_DYNAMODB_ENDPOINT").ok()?;
    let table_name = format!("hekatekey_e2e_{}", uuid::Uuid::new_v4().simple());
    let url = format!("dynamodb://{}/{table_name}", endpoint.trim_end_matches('/'));
    let table = connect::open(&url).await.expect("open DynamoDB table");
    connect::ensure_table(&table, LOCAL)
        .await
        .expect("create DynamoDB table");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());

    let storage = hekatekey_dynamodb::storage(table.clone());
    let settings = merged_settings(&base, &json!({ "signup": "first-account-only" }));
    storage
        .settings
        .put(SettingsScope::Global, &settings, None)
        .await
        .expect("seed global settings");
    let state = HekatekeyState::with_storage(storage).with_settings_refresh(Duration::ZERO);
    state.install_root_key(&RootKey::generate());
    let app = serve(state, listener, base);

    // Bootstrap the first account, grant platform operator role, and mint a token.
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let signup = client
        .post(format!("{}/auth/signup", app.base))
        .json(&json!({
            "email": "operator@example.test",
            "password": "correct horse battery staple",
            "organizationName": "Platform",
        }))
        .send()
        .await
        .unwrap();
    let signup_status = signup.status();
    let signup_body: Value = signup.json().await.unwrap();
    assert_eq!(signup_status, 201, "{signup_body}");
    let user_id = uuid::Uuid::parse_str(signup_body["user"]["userId"].as_str().unwrap()).unwrap();
    app.state
        .storage()
        .admin
        .grant_platform_admin(user_id)
        .await
        .expect("grant platform admin");

    let token_resp = client
        .post(format!("{}/auth/token", app.base))
        .send()
        .await
        .unwrap();
    assert_eq!(token_resp.status(), 200);
    let token_body: Value = token_resp.json().await.unwrap();
    let bearer = token_body["access_token"].as_str().unwrap().to_string();

    Some((table, app, bearer))
}

async fn drop_table(table: hekatekey_dynamodb::Table) {
    let _ = table
        .client()
        .delete_table()
        .table_name(table.name())
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dynamodb_imported_disabled_client_stays_disabled_and_cannot_authenticate() {
    let Some((table, app, bearer)) = open_dynamo_app().await else {
        return;
    };

    let http = reqwest::Client::new();
    let created = http
        .post(format!("{}/admin/realms", app.base))
        .bearer_auth(&bearer)
        .json(&json!({
            "realm": "dynamo-import",
            "enabled": true,
            "clients": [
                {
                    "clientId": "disabled-svc",
                    "enabled": false,
                    "publicClient": false,
                    "serviceAccountsEnabled": true,
                    "standardFlowEnabled": false,
                    "secret": "disabled-client-secret-123456",
                },
                {
                    "clientId": "active-svc",
                    "enabled": true,
                    "publicClient": false,
                    "serviceAccountsEnabled": true,
                    "standardFlowEnabled": false,
                    "secret": "active-client-secret-123456",
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    let status = created.status();
    let text = created.text().await.unwrap();
    assert_eq!(status, 201, "POST /admin/realms failed: {text}");

    // Verify GET /clients reports `disabled-svc` as disabled and `active-svc` as enabled.
    let list = http
        .get(format!("{}/admin/realms/dynamo-import/clients", app.base))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let clients: Value = list.json().await.unwrap();
    let arr = clients.as_array().unwrap();
    let disabled = arr
        .iter()
        .find(|c| c["clientId"] == "disabled-svc")
        .expect("disabled-svc listed");
    assert_eq!(
        disabled["enabled"],
        json!(false),
        "disabled-svc must be persisted as enabled=false: {disabled}"
    );
    let active = arr
        .iter()
        .find(|c| c["clientId"] == "active-svc")
        .expect("active-svc listed");
    assert_eq!(active["enabled"], json!(true));

    // A disabled imported client must NOT be able to authenticate at the token endpoint.
    let denied = http
        .post(format!(
            "{}/realms/dynamo-import/protocol/openid-connect/token",
            app.base
        ))
        .basic_auth("disabled-svc", Some("disabled-client-secret-123456"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        denied.status(),
        401,
        "disabled imported client must be refused at /token: {}",
        denied.text().await.unwrap()
    );

    // The enabled imported client must authenticate cleanly.
    let allowed = http
        .post(format!(
            "{}/realms/dynamo-import/protocol/openid-connect/token",
            app.base
        ))
        .basic_auth("active-svc", Some("active-client-secret-123456"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    let ok_status = allowed.status();
    let ok_body: Value = allowed.json().await.unwrap();
    assert_eq!(ok_status, 200, "active imported client failed: {ok_body}");
    assert!(ok_body["access_token"].as_str().is_some());

    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dynamodb_concurrent_get_clients_seeds_broker_without_500() {
    let Some((table, app, bearer)) = open_dynamo_app().await else {
        return;
    };

    let http = reqwest::Client::new();
    let created = http
        .post(format!("{}/admin/realms", app.base))
        .bearer_auth(&bearer)
        .json(&json!({ "realm": "dynamo-race", "enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());

    let url = format!("{}/admin/realms/dynamo-race/clients", app.base);
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let client = http.clone();
        let target = url.clone();
        let token = bearer.clone();
        tasks.push(tokio::spawn(async move {
            let resp = client
                .get(&target)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap();
            (status, body)
        }));
    }

    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(
            status, 200,
            "concurrent DynamoDB GET /clients failed: {body}"
        );
        let ids: BTreeSet<String> = body
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["clientId"].as_str().map(str::to_string))
            .collect();
        assert!(ids.contains("realm-management"), "{ids:?}");
        assert!(ids.contains("broker"), "{ids:?}");
    }

    drop_table(table).await;
}
