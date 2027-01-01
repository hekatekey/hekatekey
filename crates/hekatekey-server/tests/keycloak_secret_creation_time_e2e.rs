//! `client.secret.creation.time` is unix seconds when this server generates
//! the secret. A create that omits `secret` stamps it. `POST .../client-secret`
//! moves it. An update that does not regenerate leaves it. A secret the
//! admin supplies does not invent a time.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::time::{SystemTime, UNIX_EPOCH};

use hekatekey_server::testing::oidc::signup;
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use serde_json::{json, Value};

const CLIENTS: &str = "/admin/realms/acme/clients";
const REDIRECT: &str = "https://app.example.test/cb";
const CREATED: &str = "client.secret.creation.time";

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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// The attribute Keycloak stores from `generateSecret`: a string of unix
/// seconds, within a few seconds of this call.
fn creation_seconds(body: &Value, start: u64, end: u64) -> u64 {
    let raw = &body["attributes"][CREATED];
    assert!(raw.is_string(), "left {raw} right a unix-seconds string");
    let seconds: u64 = raw
        .as_str()
        .unwrap()
        .parse()
        .unwrap_or_else(|_| panic!("not unix seconds: {raw}"));
    assert!(
        (start.saturating_sub(5)..=end.saturating_add(5)).contains(&seconds),
        "left {seconds} right {start}..={end}"
    );
    seconds
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_creation_time_is_set_when_this_server_generates_the_secret() {
    let Some(realm) = Realm::new("kc_sec_ctime").await else {
        return;
    };

    let start = unix_now();
    let path = realm
        .client(json!({
            "clientId": "web",
            "redirectUris": [REDIRECT]
        }))
        .await;
    let shown = realm.get(&path).await;
    let end = unix_now();
    let first = creation_seconds(&shown, start, end);
    let secret = realm.get(&format!("{path}/client-secret")).await;
    let first_secret = secret["value"].as_str().unwrap().to_string();

    let regenerated = realm
        .call("POST", &format!("{path}/client-secret"), json!({}))
        .await;
    assert_eq!(regenerated.status, 200, "{}", regenerated.text);
    let next_secret = regenerated.body["value"].as_str().unwrap();
    assert_ne!(next_secret, first_secret);

    let after = realm.get(&path).await;
    let second = creation_seconds(&after, first, unix_now());
    assert!(second >= first);

    realm
        .put(&path, json!({ "attributes": { "acme.note": "kept" } }))
        .await;
    let kept = realm.get(&path).await;
    assert_eq!(kept["attributes"][CREATED], after["attributes"][CREATED]);
    assert_eq!(kept["attributes"]["acme.note"], "kept");

    let supplied_secret = format!("{}-{}", "acme-supplied-secret", "1111222233334444");
    let supplied = realm
        .client(json!({
            "clientId": "given",
            "redirectUris": [REDIRECT],
            "secret": supplied_secret
        }))
        .await;
    let given = realm.get(&supplied).await;
    assert!(given["attributes"][CREATED].is_null());

    // generateSecret writes the time, then the representation's attributes
    // overwrite it. A time the admin sent stays.
    let pinned = realm
        .client(json!({
            "clientId": "pinned",
            "redirectUris": [REDIRECT],
            "attributes": { CREATED: "1" }
        }))
        .await;
    assert_eq!(realm.get(&pinned).await["attributes"][CREATED], "1");

    let public = realm
        .client(json!({
            "clientId": "spa",
            "publicClient": true,
            "redirectUris": [REDIRECT]
        }))
        .await;
    assert!(realm.get(&public).await["attributes"][CREATED].is_null());
    realm
        .put(&public, json!({ "attributes": { CREATED: "1" } }))
        .await;
    assert_eq!(realm.get(&public).await["attributes"][CREATED], "1");
    let mint = unix_now();
    realm.put(&public, json!({ "publicClient": false })).await;
    let confidential = realm.get(&public).await;
    assert_eq!(confidential["publicClient"], false);
    creation_seconds(&confidential, mint, unix_now());

    realm.db.cleanup().await;
}
