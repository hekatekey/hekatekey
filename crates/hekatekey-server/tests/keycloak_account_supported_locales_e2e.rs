//! Account API `GET /supportedLocales` (`AccountRestService.java:236`).
//! The list is the realm's stored `supportedLocales`, including while
//! internationalization is off and including a tag the pages are not written
//! in. `GET /groups` and `GET /organizations` stay absent.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::world;
use serde_json::{json, Value};

// req: keycloak-account-supported-locales
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_lists_the_realms_supported_locales() {
    let Some(world) = world("kc_acct_loc").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    world
        .set(json!({
            "internationalizationEnabled": false,
            "supportedLocales": ["pt-BR", "en", "de"]
        }))
        .await;

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid profile email").await;
    let access = tokens["access_token"].as_str().unwrap();

    let (status, body) = account_get(&world, "/supportedLocales", access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!(["pt-BR", "en", "de"]),
        "the stored list, while internationalization is off, including de"
    );

    let (status, body) = account_get(&world, "/v1alpha1/supportedLocales", access).await;
    assert_eq!((status, body), (200, json!(["pt-BR", "en", "de"])));

    let (groups, _) = account_get(&world, "/groups", access).await;
    let (organizations, _) = account_get(&world, "/organizations", access).await;
    assert_eq!((groups, organizations), (404, 404));

    // The same list, once internationalization is on.
    world
        .set(json!({ "internationalizationEnabled": true }))
        .await;
    let (status, body) = account_get(&world, "/supportedLocales", access).await;
    assert_eq!((status, body), (200, json!(["pt-BR", "en", "de"])));

    world.done().await;
}

async fn account_get(
    world: &hekatekey_server::testing::realm::World,
    path: &str,
    token: &str,
) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(world.app.url(&format!("/realms/acme/account{path}")))
        .bearer_auth(token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}
