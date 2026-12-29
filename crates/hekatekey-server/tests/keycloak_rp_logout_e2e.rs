//! RP-initiated logout, as Keycloak's `LogoutEndpoint`.
//! An unverifiable hint, and a redirect with no client, answer 400 and
//! leave the browser signed in. On the realm logout, a browser with no
//! session ends the session a valid `id_token_hint` names. The native
//! logout leaves that session, and a `logout_hint` for someone else does too.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{
    register, signup, web_client, Authorize, Browser, Landing, PASSWORD,
};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{database, spawn, App};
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
    logout_on(app, "/realms/acme/protocol/openid-connect/logout", params)
}

fn native_logout_url(app: &App, params: &[(&str, &str)]) -> String {
    logout_on(app, "/oauth/logout", params)
}

fn logout_on(app: &App, path: &str, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!("{}{path}?{query}", app.base)
}

// req: keycloak-rp-logout-native-keeps-the-session
#[tokio::test(flavor = "multi_thread")]
async fn a_native_logout_without_a_cookie_does_not_end_the_named_session() {
    let Some(db) = database("kc_rp_logout_native").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&db, serde_json::json!({})).await;
    let user = signup(&app, "owner@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["post_logout_redirect_uris"] = serde_json::json!([REDIRECT]);
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap_or_default();
    let browser = Browser::new(&app);
    let tokens = native_sign_in(&app, &browser, &client_id, &secret).await;
    let id_token = text(&tokens, "id_token");
    let away = Browser::new(&app);
    let page = away
        .get(&native_logout_url(
            &app,
            &[
                ("id_token_hint", &id_token),
                ("client_id", &client_id),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "native"),
            ],
        ))
        .await;
    assert_eq!(page.status, 303, "native logout without a cookie redirects");
    let location = page.location().unwrap_or_default();
    assert_eq!(
        location.starts_with(REDIRECT),
        true,
        "the post-logout redirect is kept"
    );
    assert_eq!(
        location.contains("state=native"),
        true,
        "state is kept on the redirect"
    );
    assert_eq!(
        still_signed_in_native(&app, &browser, &client_id).await,
        true,
        "the native logout leaves the named session"
    );
}

// req: keycloak-rp-logout-hint-must-match
#[tokio::test(flavor = "multi_thread")]
async fn a_logout_hint_for_someone_else_does_not_end_the_named_session() {
    let Some(world) = world("kc_rp_logout_hint").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let id_token = text(&tokens, "id_token");
    let away = Browser::new(&world.app);
    let page = away
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", &id_token),
                ("logout_hint", "other@example.com"),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "other"),
            ],
        ))
        .await;
    assert_eq!(page.status, 303, "a mismatched logout hint still redirects");
    assert_eq!(
        still_signed_in(&world, &browser).await,
        true,
        "a logout hint for someone else leaves the named session"
    );
    world.done().await;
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

async fn native_sign_in(app: &App, browser: &Browser, client_id: &str, secret: &str) -> Value {
    let request = Authorize::new(client_id, REDIRECT).set("scope", "openid");
    let mut landing = browser.open(&request.url(&app.base)).await;
    if let Landing::Page(page) = &landing {
        if page.has("input[name=email]") {
            landing = browser.login(page, "owner@example.com", PASSWORD).await;
        }
    }
    if let Landing::Page(page) = &landing {
        if page.has("button#consent-approve") {
            landing = browser.approve(page).await;
        }
    }
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = send(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(client_id, Some(secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier.as_str()),
            ]),
    )
    .await;
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    tokens.body
}

async fn still_signed_in_native(app: &App, browser: &Browser, client_id: &str) -> bool {
    let request = Authorize::new(client_id, REDIRECT)
        .set("prompt", "none")
        .set("scope", "openid");
    browser
        .open(&request.url(&app.base))
        .await
        .param("code")
        .is_some()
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
