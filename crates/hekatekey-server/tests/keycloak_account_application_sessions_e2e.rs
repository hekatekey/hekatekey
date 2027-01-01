//! Account API `DELETE /applications/{clientId}/sessions`
//! (`AccountRestService.java:408`).
//! An unknown client answers 204 and leaves the session. The client of the
//! signed-in session answers 204 and that session's token stops working.
//! Consent routes and offline sessions stay out of this test.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::world;
use serde_json::Value;

// req: keycloak-account-application-sessions
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_ends_the_sessions_of_one_application() {
    let Some(world) = world("kc_acct_asess").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid profile email").await;
    let access = tokens["access_token"].as_str().unwrap();

    let (status, _, sessions) = account_get(&world, "/sessions", access).await;
    assert_eq!(status, 200, "{sessions}");
    assert!(!sessions.as_array().unwrap().is_empty(), "{sessions}");

    let (status, cache) =
        account_delete(&world, "/applications/no-such-client/sessions", access).await;
    assert_eq!(status, 204, "an unknown client is 204");
    assert_eq!(cache.as_deref(), Some("no-cache"));

    let (status, _, sessions) = account_get(&world, "/sessions", access).await;
    assert_eq!(status, 200, "{sessions}");
    assert!(!sessions.as_array().unwrap().is_empty(), "{sessions}");

    let (status, cache) = account_delete(&world, "/applications/web/sessions", access).await;
    assert_eq!(status, 204);
    assert_eq!(cache.as_deref(), Some("no-cache"));

    let (status, _, body) = account_get(&world, "/", access).await;
    assert_eq!(status, 401, "{body}");

    world.done().await;
}

async fn account_get(
    world: &hekatekey_server::testing::realm::World,
    path: &str,
    token: &str,
) -> (u16, Option<String>, Value) {
    let response = account_send(world, reqwest::Method::GET, path, token).await;
    let status = response.status().as_u16();
    let cache = cache_control(&response);
    let body = response.json().await.unwrap_or(Value::Null);
    (status, cache, body)
}

async fn account_delete(
    world: &hekatekey_server::testing::realm::World,
    path: &str,
    token: &str,
) -> (u16, Option<String>) {
    let response = account_send(world, reqwest::Method::DELETE, path, token).await;
    let status = response.status().as_u16();
    let cache = cache_control(&response);
    (status, cache)
}

async fn account_send(
    world: &hekatekey_server::testing::realm::World,
    method: reqwest::Method,
    path: &str,
    token: &str,
) -> reqwest::Response {
    reqwest::Client::new()
        .request(
            method,
            world.app.url(&format!("/realms/acme/account{path}")),
        )
        .bearer_auth(token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
}

fn cache_control(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}
