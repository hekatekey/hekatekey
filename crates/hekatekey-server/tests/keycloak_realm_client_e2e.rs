//! `realm_client` is computed when a client is read and is not stored.
//! `realm-management` and `broker` read `"true"`. Every other client reads
//! `"false"`, including after a write that sends `"true"`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use serde_json::{json, Value};

const CLIENTS: &str = "/admin/realms/acme/clients";

struct Realm {
    app: App,
    db: TestDb,
    token: String,
}

impl Realm {
    async fn new(label: &str) -> Option<Self> {
        let Some((pool, db)) = isolated_pool(label).await else {
            eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
            return None;
        };
        let app = spawn(&pool, json!({})).await;
        let owner = signup(&app, "owner@example.com", "Acme").await;
        let slug = send(
            owner
                .api
                .put(app.url("/organizations/current/slug"))
                .json(&json!({ "slug": "acme" })),
        )
        .await;
        assert_eq!(slug.status, 200, "{}", slug.text);
        let token = send(owner.api.post(app.url("/auth/token"))).await;
        Some(Realm {
            token: token.body["access_token"].as_str().unwrap().to_string(),
            app,
            db,
        })
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> Resp {
        send(
            reqwest::Client::new()
                .request(method.parse().unwrap(), self.app.url(path))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    async fn client(&self, body: Value) -> String {
        let created = self.call("POST", CLIENTS, body).await;
        assert_eq!(created.status, 201, "{}", created.text);
        let location = created.header("location").unwrap();
        format!("{CLIENTS}/{}", location.rsplit('/').next().unwrap())
    }

    async fn get(&self, path: &str) -> Value {
        let found = self.call("GET", path, json!({})).await;
        assert_eq!(found.status, 200, "{}", found.text);
        found.body
    }

    async fn put(&self, path: &str, body: Value) {
        let updated = self.call("PUT", path, body).await;
        assert_eq!(updated.status, 204, "{}", updated.text);
    }
}

fn realm_client(listed: &Value) -> &Value {
    &listed[0]["attributes"]["realm_client"]
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_client_is_computed_on_read_and_not_stored() {
    let Some(realm) = Realm::new("kc_realm_cl").await else {
        return;
    };

    let management = realm
        .get(&format!("{CLIENTS}?clientId=realm-management"))
        .await;
    assert_eq!(management.as_array().map(Vec::len), Some(1));
    assert_eq!(management[0]["clientId"], "realm-management");
    assert_eq!(realm_client(&management), "true");

    let broker = realm.get(&format!("{CLIENTS}?clientId=broker")).await;
    assert_eq!(broker.as_array().map(Vec::len), Some(1));
    assert_eq!(broker[0]["clientId"], "broker");
    assert_eq!(realm_client(&broker), "true");

    let path = realm
        .client(json!({
            "clientId": "web",
            "publicClient": true,
            "redirectUris": ["https://app.example.test/cb"]
        }))
        .await;
    let shown = realm.get(&path).await;
    assert_eq!(shown["clientId"], "web");
    assert_eq!(shown["attributes"]["realm_client"], "false");

    realm
        .put(
            &path,
            json!({ "attributes": { "realm_client": "true", "acme.note": "kept" } }),
        )
        .await;
    let again = realm.get(&path).await;
    assert_eq!(again["attributes"]["realm_client"], "false");
    assert_eq!(again["attributes"]["acme.note"], "kept");

    realm.db.cleanup().await;
}
