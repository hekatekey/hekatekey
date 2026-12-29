//! `backchannel.logout.session.required` false omits `sid` from the Logout
//! Token (`OIDCAdvancedConfigWrapper.isBackchannelLogoutSessionRequired`,
//! default true). Absent or `true` keeps `sid`. `sub` stays.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world_reaching, World, REDIRECT};
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::testing::App;

use serde_json::{json, Value};

const BACKCHANNEL_LOGOUT: &str = "http://schemas.openid.net/event/backchannel-logout";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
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

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (opened, request) = world.authorize(browser, "openid").await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    assert!(answer.body["id_token"].is_string());
    answer.body
}

async fn logout_claims(app: &App, body: &[u8]) -> Value {
    let token = form_urlencoded::parse(body)
        .find(|(name, _)| name == "logout_token")
        .map(|(_, value)| value.into_owned())
        .expect("a logout_token parameter");
    verify_with_jwks(app, &token).await
}

// req: oidc-backchannel-logout-session-required
#[tokio::test(flavor = "multi_thread")]
async fn session_required_false_omits_sid_from_the_logout_token() {
    let rp = TestHttps::start().await;
    rp.set("/logout", Route::text("", "text/plain"));
    let Some(world) = world_reaching("kc_logout_sid", json!({}), Some(&rp)).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pointed = world
        .set_client(json!({
            "attributes": { "backchannel.logout.url": rp.url("/logout") }
        }))
        .await;
    assert_eq!(pointed.status, 204, "{}", error_of(&pointed.body));

    let kept = delivered(&world, &rp).await;
    assert_eq!(kept["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert!(kept["sub"].is_string());
    assert!(
        kept["sid"].is_string(),
        "an unset session required omits sid"
    );

    let off = world
        .set_client(json!({
            "attributes": { "backchannel.logout.session.required": "false" }
        }))
        .await;
    assert_eq!(off.status, 204, "{}", error_of(&off.body));
    let warned = off.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !warned.contains("backchannel.logout.session.required"),
        "{warned}"
    );
    let omitted = delivered(&world, &rp).await;
    assert_eq!(omitted["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert!(omitted["sub"].is_string());
    assert!(
        omitted.get("sid").is_none(),
        "session required false still puts sid on the logout token"
    );

    let on = world
        .set_client(json!({
            "attributes": { "backchannel.logout.session.required": "true" }
        }))
        .await;
    assert_eq!(on.status, 204, "{}", error_of(&on.body));
    let restored = delivered(&world, &rp).await;
    assert!(restored["sub"].is_string());
    assert!(
        restored["sid"].is_string(),
        "session required true omits sid"
    );
    world.done().await;
}

async fn delivered(world: &World, rp: &TestHttps) -> Value {
    let before = rp.requests("/logout").len();
    let browser = Browser::new(&world.app);
    let tokens = sign_in(world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &world.app,
            &[("id_token_hint", id_token), ("client_id", "web")],
        ))
        .await;
    assert_eq!(page.status, 200, "the browser session ended");
    let report = world.app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1, "the logout token was delivered");
    let requests = rp.requests("/logout");
    assert_eq!(requests.len(), before + 1, "one new logout request");
    logout_claims(&world.app, &requests[before].1).await
}
