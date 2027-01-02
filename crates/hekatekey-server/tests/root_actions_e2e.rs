//! `kc_action` at the root issuer (`/oauth/authorize`, outside any realm's
//! path): an application sends its user to change the password or to add a
//! second factor, as it does under `/realms/{realm}`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::{isolated_pool, spawn, App};
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/callback";
const NEW: &str = "a brand new passphrase";

struct Client {
    id: String,
    secret: String,
}

/// Ask for `action` at the root issuer: where the browser lands, and the
/// request.
async fn ask(
    app: &App,
    browser: &Browser,
    client: &Client,
    action: &str,
    more: &[(&str, &str)],
) -> (Landing, Authorize) {
    let mut request = Authorize::new(&client.id, REDIRECT)
        .set("scope", "openid")
        .set("kc_action", action);
    for (name, value) in more {
        request = request.set(name, value);
    }
    let landing = browser.open(&request.url(&app.base)).await;
    (landing, request)
}

/// Past the consent page, if it is shown.
async fn to_client(browser: &Browser, landing: Landing) -> Landing {
    match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    }
}

fn at(page: &Page) -> Option<String> {
    page.attr("#kc-action", "data-action")
}

/// The client gets the outcome, and a code it can redeem.
async fn told(
    app: &App,
    client: &Client,
    landing: &Landing,
    request: &Authorize,
    outcome: (Option<&str>, &str),
) {
    assert_eq!(landing.param("kc_action").as_deref(), outcome.0);
    let status = landing.param("kc_action_status");
    assert_eq!(status.as_deref(), Some(outcome.1));
    let code = landing.param("code").expect("a code");
    let (status, _, tokens) = exchange(
        app,
        &client.id,
        Some(&client.secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let (_, claims) = decode_jwt(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(claims["iss"], app.base.as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_application_of_the_root_issuer_opens_the_page_of_an_action() {
    let Some((pool, _db)) = isolated_pool("root_actions").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "acme").await;
    let (id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let client = Client {
        id,
        secret: secret.unwrap(),
    };
    let user_id: uuid::Uuid = user.user_id.parse().unwrap();

    // The password, after the sign-in.
    let browser = Browser::new(&app);
    let (login, request) = ask(&app, &browser, &client, "UPDATE_PASSWORD", &[]).await;
    let page = browser.login(&login.page(), &user.email, PASSWORD).await;
    let page = page.page();
    let path = app.url("/login/action?");
    assert!(page.url.starts_with(&path), "{}", page.url);
    assert_eq!(at(&page).as_deref(), Some("UPDATE_PASSWORD"));
    let fields = [("password-new", NEW), ("password-confirm", NEW)];
    let landing = browser.submit(&page, &fields, None).await;
    let landing = to_client(&browser, landing).await;
    let done = (Some("UPDATE_PASSWORD"), "success");
    told(&app, &client, &landing, &request, done).await;

    // An authenticator: nothing is on before its first code.
    let browser = Browser::new(&app);
    let (login, request) = ask(&app, &browser, &client, "CONFIGURE_TOTP", &[]).await;
    let page = browser.login(&login.page(), &user.email, NEW).await.page();
    assert_eq!(at(&page).as_deref(), Some("CONFIGURE_TOTP"));
    let mfa = &app.state.storage().mfa;
    assert!(!mfa.is_totp_enabled(user_id).await.unwrap());
    let secret = page.text("#totp-secret").expect("a secret");
    let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();
    let landing = browser.submit(&page, &[("totp", &code)], None).await;
    let landing = to_client(&browser, landing).await;
    let done = (Some("CONFIGURE_TOTP"), "success");
    told(&app, &client, &landing, &request, done).await;
    assert!(mfa.is_totp_enabled(user_id).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_action_at_the_root_issuer_has_the_limits_of_a_realms() {
    let Some((pool, _db)) = isolated_pool("root_action_limits").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "acme").await;
    let (id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let client = Client {
        id,
        secret: secret.unwrap(),
    };
    let browser = Browser::new(&app);

    // A passkey, which the user puts off: still a code.
    let (login, request) = ask(&app, &browser, &client, "webauthn-register", &[]).await;
    let page = browser.login(&login.page(), &user.email, PASSWORD).await;
    let page = page.page();
    assert_eq!(at(&page).as_deref(), Some("webauthn-register"));
    let options = page.attr("#webauthn-options", "data-options").unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    let options = options.get("publicKey").unwrap_or(&options);
    assert!(options["challenge"].is_string(), "{options}");
    let landing = browser.submit(&page, &[], Some(("cancel-aia", "true")));
    let landing = to_client(&browser, landing.await).await;
    let put_off = (Some("webauthn-register"), "cancelled");
    told(&app, &client, &landing, &request, put_off).await;

    // One the server does not know: no page.
    let (landing, request) = ask(&app, &browser, &client, "no_such_action", &[]).await;
    let landing = to_client(&browser, landing).await;
    told(&app, &client, &landing, &request, (None, "error")).await;

    // Without a page there is no action.
    let silent = [("prompt", "none")];
    let (landing, _) = ask(&app, &browser, &client, "UPDATE_PASSWORD", &silent).await;
    assert!(matches!(landing, Landing::Client { .. }));
    assert_ne!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );

    // A sign-in of more than five minutes ago is asked for again.
    sqlx::query("UPDATE hekatekey_sessions SET auth_time = now() - interval '6 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    for action in ["UPDATE_PASSWORD", "CONFIGURE_TOTP", "webauthn-register"] {
        let (landing, _) = ask(&app, &browser, &client, action, &[]).await;
        let page = landing.page();
        assert!(page.has("input[name=password]"), "{action}: {}", page.body);
        assert_eq!(at(&page), None, "{action}");
    }

    // Nobody asked for an action: the client hears of none.
    let request = Authorize::new(&client.id, REDIRECT).set("scope", "openid");
    let landing = browser.open(&request.url(&app.base)).await;
    let landing = to_client(&browser, landing).await;
    assert!(landing.param("code").is_some());
    assert_eq!(landing.param("kc_action"), None);
    assert_eq!(landing.param("kc_action_status"), None);
}
