//! Account API `GET /applications` (`AccountRestService.java:571`).
//! A client on the signed-in user's session is listed with `inUse` true
//! even when no consent was stored, and the consent object is absent.
//! Clients that are only `alwaysDisplayInConsole`, and offline sessions,
//! stay out of this list.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::world;
use serde_json::Value;

// req: keycloak-account-applications
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_lists_a_client_still_in_use() {
    let Some(world) = world("kc_acct_app").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid profile email").await;
    let access = tokens["access_token"].as_str().unwrap();

    let (status, cache, body) = account_get(&world, "/applications", access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(cache.as_deref(), Some("no-cache"));
    assert_eq!(body.as_array().map(Vec::len), Some(1), "{body}");
    assert_eq!(body[0]["clientId"], "web");
    assert_eq!(body[0]["inUse"], true);
    assert!(body[0].get("consent").is_none(), "{body}");

    world.done().await;
}

async fn account_get(
    world: &hekatekey_server::testing::realm::World,
    path: &str,
    token: &str,
) -> (u16, Option<String>, Value) {
    let response = reqwest::Client::new()
        .get(world.app.url(&format!("/realms/acme/account{path}")))
        .bearer_auth(token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.json().await.unwrap_or(Value::Null);
    (status, cache, body)
}
