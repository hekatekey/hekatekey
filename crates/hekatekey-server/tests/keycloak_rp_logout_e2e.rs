//! RP-initiated logout, as Keycloak's `LogoutEndpoint`.
//! An unverifiable hint, and a redirect with no client, answer 400 and
//! leave the browser signed in. A browser with no session ends the session
//! a valid `id_token_hint` names, then follows the post-logout redirect.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::Resp;
use hekatekey_server::testing::App;
use serde_json::Value;

// req: keycloak-rp-logout-invalid-and-hint-without-cookie
#[tokio::test(flavor = "multi_thread")]
async fn invalid_logout_is_refused_and_a_hint_ends_the_named_session() {
    let Some(world) = world("kc_rp_logout").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    assert_eq!(
        present(&tokens, "id_token"),
        true,
        "sign-in returned an id token"
    );
    assert_eq!(
        present(&tokens, "refresh_token"),
        true,
        "sign-in returned a refresh token"
    );
    let id_token = text(&tokens, "id_token");
    let refresh_token = text(&tokens, "refresh_token");

    let refused = browser
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", &tamper(&id_token)),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "bad"),
            ],
        ))
        .await;
    assert_eq!(refused.status, 400, "an unverifiable hint is refused");
    assert_eq!(
        refused.text("#error").as_deref(),
        Some("invalid_request"),
        "the refusal is invalid_request"
    );
    assert_eq!(
        refused.has("button#logout-confirm"),
        false,
        "a refused logout does not ask"
    );
    assert_eq!(
        still_signed_in(&world, &browser).await,
        true,
        "a refused logout leaves the browser signed in"
    );

    let bare = browser
        .get(&logout_url(
            &world.app,
            &[("post_logout_redirect_uri", REDIRECT), ("state", "bare")],
        ))
        .await;
    assert_eq!(bare.status, 400, "a redirect without a client is refused");
    assert_eq!(
        bare.text("#error").as_deref(),
        Some("invalid_request"),
        "a redirect without a client is invalid_request"
    );
    assert_eq!(
        still_signed_in(&world, &browser).await,
        true,
        "that refusal also leaves the browser signed in"
    );

    let stranger = Browser::new(&world.app);
    let done = stranger
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", &id_token),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "away"),
            ],
        ))
        .await;
    assert_eq!(done.status, 303, "a hint without a cookie finishes");
    let location = done.location().unwrap_or_default();
    assert_eq!(
        location.starts_with(REDIRECT),
        true,
        "the post-logout redirect is kept"
    );
    assert_eq!(
        location.contains("state=away"),
        true,
        "state is kept on the redirect"
    );
    let ended = refresh(&world, &refresh_token).await;
    assert_eq!(
        ended.status == 200,
        false,
        "the session the hint names is ended"
    );
    world.done().await;
}

fn logout_url(app: &App, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!(
        "{}/realms/acme/protocol/openid-connect/logout?{query}",
        app.base
    )
}

fn tamper(token: &str) -> String {
    let mut token = token.to_string();
    let last = token.pop().unwrap_or('a');
    token.push(if last == 'a' { 'b' } else { 'a' });
    token
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (landing, request) = world.authorize(browser, "openid").await;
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

async fn still_signed_in(world: &World, browser: &Browser) -> bool {
    let request = Authorize::new("web", REDIRECT)
        .set("prompt", "none")
        .set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    browser.open(&url).await.param("code").is_some()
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
