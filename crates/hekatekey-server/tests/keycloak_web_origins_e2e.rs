//! Keycloak adds a redirect URI's origin to `allowed-origins` and to CORS
//! only when `webOrigins` contains `+`. An explicit origin alone does not.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

const OTHER: &str = "https://other.example.test";
const REDIRECT_ORIGIN: &str = "https://app.example.test";
const UNRELATED: &str = "https://evil.example.test";

// req: oidc-web-origins-plus
#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_web_origin_does_not_add_the_redirect_origin() {
    let Some(world) = world("kc_web_origins").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);

    let set = world.set_client(json!({ "webOrigins": [OTHER] })).await;
    assert_eq!(set.status, 204, "set webOrigins: {}", set.text);

    let tokens = sign_in(&world, &browser).await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(
        claims["allowed-origins"],
        json!([OTHER]),
        "without +, the redirect origin stays out of allowed-origins"
    );

    let (status, allowed) = cors(&world, OTHER).await;
    assert_ne!(status, 401, "CORS is skipped on 401");
    assert_eq!(allowed.as_deref(), Some(OTHER));
    let (status, redirect_cors) = cors(&world, REDIRECT_ORIGIN).await;
    assert_ne!(status, 401, "CORS is skipped on 401");
    assert_eq!(
        redirect_cors, None,
        "without +, the redirect origin is not a CORS origin"
    );
    assert_eq!(iframe(&world, OTHER).await, 204);
    assert_eq!(iframe(&world, REDIRECT_ORIGIN).await, 403);
    let own = server_origin(&world);
    assert_eq!(iframe(&world, &own).await, 204);

    let plus = world.set_client(json!({ "webOrigins": ["+"] })).await;
    assert_eq!(plus.status, 204, "set +: {}", plus.text);
    let shown = world
        .admin(
            Method::GET,
            &format!("/clients/{}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert_eq!(shown.body["webOrigins"], json!(["+"]));

    let tokens = sign_in(&world, &browser).await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["allowed-origins"], json!([REDIRECT_ORIGIN]));

    let (status, allowed) = cors(&world, REDIRECT_ORIGIN).await;
    assert_ne!(status, 401, "CORS is skipped on 401");
    assert_eq!(allowed.as_deref(), Some(REDIRECT_ORIGIN));
    let (_, unrelated) = cors(&world, UNRELATED).await;
    assert_eq!(unrelated, None);
    assert_eq!(iframe(&world, REDIRECT_ORIGIN).await, 204);
    assert_eq!(iframe(&world, UNRELATED).await, 403);

    world.done().await;
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = if let Landing::Page(page) = landing {
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status {}", tokens.text);
    tokens.body
}

fn server_origin(world: &World) -> String {
    world.app.base.trim_end_matches('/').to_string()
}

async fn iframe(world: &World, origin: &str) -> u16 {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", "web")
        .append_pair("origin", origin)
        .finish();
    let url = format!(
        "{}?{query}",
        world
            .app
            .url("/realms/acme/protocol/openid-connect/login-status-iframe.html/init")
    );
    reqwest::Client::new()
        .get(url)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn cors(world: &World, origin: &str) -> (u16, Option<String>) {
    let response = reqwest::Client::new()
        .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth("web", Some("web-secret"))
        .header("origin", origin)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", "not-a-code"),
            ("redirect_uri", REDIRECT),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let allowed = response
        .headers()
        .get("access-control-allow-origin")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    (status, allowed)
}
