//! Realm standard token exchange may ask for a refresh token when
//! `standard.token.exchange.enableRefreshRequestedTokenType` is exactly
//! `SAME_SESSION` and `use.refresh.tokens` is on. The refresh token is a
//! new online family of that same session, and a later refresh of it stays
//! inside the scopes the exchange issued. A refresh that names fewer of
//! them issues only those. Any other value stays
//! `invalid_request` and creates no session.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::Resp;
use serde_json::{json, Value};

const EXCHANGE_ENABLED: &str = "standard.token.exchange.enabled";
const REFRESH_ENABLED: &str = "standard.token.exchange.enableRefreshRequestedTokenType";
const USE_REFRESH_TOKENS: &str = "use.refresh.tokens";
const REFRESH_TYPE: &str = "urn:ietf:params:oauth:token-type:refresh_token";
const ACCESS_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

// req: oidc-exchange-refresh-same-session
#[tokio::test(flavor = "multi_thread")]
async fn same_session_exchange_issues_a_refresh_token() {
    let Some(world) = world("kc_exchange_refresh").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);

    let on = set_attributes(
        &world,
        json!({ EXCHANGE_ENABLED: "true", REFRESH_ENABLED: "SAME_SESSION" }),
    )
    .await;
    assert_eq!(on.status, 204, "set SAME_SESSION: {}", on.status);

    let signed = sign_in(&world, &browser).await;
    let access = text(&signed, "access_token");
    assert_eq!(access.is_empty(), false, "sign-in returned an access token");

    let exchanged = exchange(&world, &access).await;
    assert_eq!(
        exchanged.status, 200,
        "exchange status {}",
        exchanged.status
    );
    assert_eq!(
        exchanged
            .body
            .get("issued_token_type")
            .and_then(Value::as_str),
        Some(REFRESH_TYPE),
        "issued_token_type is the refresh type"
    );
    assert_eq!(
        present(&exchanged.body, "access_token"),
        true,
        "the exchange still returns an access token"
    );
    assert_eq!(
        present(&exchanged.body, "refresh_token"),
        true,
        "SAME_SESSION returns a refresh token"
    );
    assert_eq!(
        on.header("hekatekey-without-effect"),
        None,
        "SAME_SESSION has an effect"
    );
    let refresh = text(&exchanged.body, "refresh_token");
    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ])
        .await;
    assert_eq!(refreshed.status, 200, "refresh status {}", refreshed.status);
    assert_eq!(
        present(&refreshed.body, "access_token"),
        true,
        "that refresh returns an access token"
    );

    for (label, value) in [
        ("NO", "NO"),
        ("empty", ""),
        ("other", "true"),
        ("case", "same_session"),
    ] {
        let set = set_attributes(
            &world,
            json!({ EXCHANGE_ENABLED: "true", REFRESH_ENABLED: value }),
        )
        .await;
        assert_eq!(set.status, 204, "set {label}: {}", set.status);
        let refused = exchange(&world, &access).await;
        assert_eq!(refused.status, 400, "{label} status {}", refused.status);
        assert_eq!(refused.body["error"], "invalid_request");
    }

    let off = set_attributes(
        &world,
        json!({
            EXCHANGE_ENABLED: "true",
            REFRESH_ENABLED: "SAME_SESSION",
            USE_REFRESH_TOKENS: "false",
        }),
    )
    .await;
    assert_eq!(off.status, 204, "set refresh off: {}", off.status);
    let refused = exchange(&world, &access).await;
    assert_eq!(refused.status, 400, "refresh off status {}", refused.status);
    assert_eq!(refused.body["error"], "invalid_request");

    world.done().await;
}

// req: oidc-exchange-refresh-narrowed-scope
#[tokio::test(flavor = "multi_thread")]
async fn same_session_refresh_keeps_the_narrowed_scope() {
    let Some(world) = world("kc_exchange_refresh_narrow").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let on = set_attributes(
        &world,
        json!({ EXCHANGE_ENABLED: "true", REFRESH_ENABLED: "SAME_SESSION" }),
    )
    .await;
    assert_eq!(on.status, 204, "set SAME_SESSION: {}", on.status);

    let signed = sign_in_with(&world, &browser, "openid profile email").await;
    assert_eq!(
        has_scope(&signed, "profile"),
        true,
        "sign-in scope includes profile"
    );
    assert_eq!(
        has_scope(&signed, "email"),
        true,
        "sign-in scope includes email"
    );
    let access = text(&signed, "access_token");
    assert_eq!(access.is_empty(), false, "sign-in returned an access token");

    let exchanged = world
        .token(&[
            ("grant_type", EXCHANGE_GRANT),
            ("subject_token", access.as_str()),
            ("subject_token_type", ACCESS_TYPE),
            ("requested_token_type", REFRESH_TYPE),
            ("scope", "profile"),
        ])
        .await;
    assert_eq!(
        exchanged.status, 200,
        "exchange status {}",
        exchanged.status
    );
    assert_eq!(
        has_scope(&exchanged.body, "profile"),
        true,
        "exchange keeps profile"
    );
    assert_eq!(
        has_scope(&exchanged.body, "email"),
        false,
        "exchange drops email"
    );
    let refresh = text(&exchanged.body, "refresh_token");
    assert_eq!(
        refresh.is_empty(),
        false,
        "exchange returned a refresh token"
    );
    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ])
        .await;
    assert_eq!(refreshed.status, 200, "refresh status {}", refreshed.status);
    assert_eq!(
        has_scope(&refreshed.body, "profile"),
        true,
        "refresh keeps profile"
    );
    assert_eq!(
        has_scope(&refreshed.body, "email"),
        false,
        "refresh does not restore email"
    );
    world.done().await;
}

// req: oidc-exchange-refresh-narrowed-again
#[tokio::test(flavor = "multi_thread")]
async fn same_session_refresh_honors_a_narrower_scope() {
    let Some(world) = world("kc_exchange_refresh_again").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let on = set_attributes(
        &world,
        json!({ EXCHANGE_ENABLED: "true", REFRESH_ENABLED: "SAME_SESSION" }),
    )
    .await;
    assert_eq!(on.status, 204, "set SAME_SESSION: {}", on.status);

    let signed = sign_in_with(&world, &browser, "openid profile email").await;
    let access = text(&signed, "access_token");
    assert_eq!(access.is_empty(), false, "sign-in returned an access token");

    let exchanged = exchange(&world, &access).await;
    assert_eq!(
        exchanged.status, 200,
        "exchange status {}",
        exchanged.status
    );
    assert_eq!(
        has_scope(&exchanged.body, "profile"),
        true,
        "exchange keeps profile"
    );
    assert_eq!(
        has_scope(&exchanged.body, "email"),
        true,
        "exchange keeps email"
    );
    let refresh = text(&exchanged.body, "refresh_token");
    assert_eq!(
        refresh.is_empty(),
        false,
        "exchange returned a refresh token"
    );
    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("scope", "profile"),
        ])
        .await;
    assert_eq!(refreshed.status, 200, "refresh status {}", refreshed.status);
    assert_eq!(
        has_scope(&refreshed.body, "profile"),
        true,
        "refresh keeps profile"
    );
    assert_eq!(
        has_scope(&refreshed.body, "email"),
        false,
        "refresh drops email"
    );
    world.done().await;
}

async fn set_attributes(world: &World, attributes: Value) -> Resp {
    world.set_client(json!({ "attributes": attributes })).await
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    sign_in_with(world, browser, "openid").await
}

async fn sign_in_with(world: &World, browser: &Browser, scope: &str) -> Value {
    let (landing, request) = world.authorize(browser, scope).await;
    let landing = if let Landing::Page(page) = landing {
        assert_eq!(page.has("input[name=password]"), true, "the sign-in page");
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
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    tokens.body
}

async fn exchange(world: &World, access_token: &str) -> Resp {
    world
        .token(&[
            ("grant_type", EXCHANGE_GRANT),
            ("subject_token", access_token),
            ("subject_token_type", ACCESS_TYPE),
            ("requested_token_type", REFRESH_TYPE),
        ])
        .await
}

fn has_scope(body: &Value, name: &str) -> bool {
    text(body, "scope")
        .split_whitespace()
        .any(|scope| scope == name)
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
