//! `use.refresh.tokens` follows Keycloak `Boolean.parseBoolean`.
//! Absent, or `true` in any letter case, returns a refresh token.
//! Any other value omits it. A refresh token issued before that still
//! refreshes once, and that response has no new refresh token.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::Resp;
use serde_json::{json, Value};

const USE_REFRESH_TOKENS: &str = "use.refresh.tokens";

// req: oidc-use-refresh-tokens
#[tokio::test(flavor = "multi_thread")]
async fn use_refresh_tokens_follows_boolean_parse() {
    let Some(world) = world("kc_use_refresh_tokens").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);

    let first = sign_in(&world, &browser).await;
    assert!(present(&first, "access_token"), "access token is a string");
    assert!(present(&first, "id_token"), "id token is a string");
    assert!(
        present(&first, "refresh_token"),
        "a client without the attribute returns a refresh token"
    );
    let held = text(&first, "refresh_token");

    let off = set_flag(&world, "FALSE").await;
    assert_eq!(off.status, 204, "set FALSE: {}", off.status);
    assert_eq!(
        off.header("hekatekey-without-effect"),
        None,
        "FALSE still has an effect"
    );

    let omitted = sign_in(&world, &browser).await;
    assert!(
        present(&omitted, "access_token"),
        "FALSE still returns an access token"
    );
    assert!(
        present(&omitted, "id_token"),
        "FALSE still returns an id token"
    );
    assert!(
        !present(&omitted, "refresh_token"),
        "FALSE omits the refresh token"
    );

    let refreshed = refresh(&world, &held).await;
    assert_eq!(refreshed.status, 200, "refresh status {}", refreshed.status);
    assert!(
        present(&refreshed.body, "access_token"),
        "a refresh still returns an access token"
    );
    assert!(
        !present(&refreshed.body, "refresh_token"),
        "that refresh omits the next refresh token"
    );

    let on = set_flag(&world, "True").await;
    assert_eq!(on.status, 204, "set True: {}", on.status);
    let restored = sign_in(&world, &browser).await;
    assert!(
        present(&restored, "refresh_token"),
        "True restores the refresh token"
    );

    let no = set_flag(&world, "no").await;
    assert_eq!(no.status, 204, "set no: {}", no.status);
    let again = sign_in(&world, &browser).await;
    assert!(
        !present(&again, "refresh_token"),
        "no omits the refresh token"
    );
    world.done().await;
}

async fn set_flag(world: &World, value: &str) -> Resp {
    world
        .set_client(json!({ "attributes": { USE_REFRESH_TOKENS: value } }))
        .await
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = if let Landing::Page(page) = landing {
        assert!(page.has("input[name=password]"), "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert!(!code.is_empty(), "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    tokens.body
}

async fn refresh(world: &World, refresh_token: &str) -> Resp {
    world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
}

fn present(body: &Value, name: &str) -> bool {
    body.get(name)
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
}

fn text(body: &Value, name: &str) -> String {
    body.get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
