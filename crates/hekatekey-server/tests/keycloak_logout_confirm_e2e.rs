//! Per-client logout confirmation and the offline-access event on a Logout
//! Token. `logout.confirmation.enabled` true shows the signed-out page with
//! a continue link and does not redirect. `false` still redirects.
//! `backchannel.logout.revoke.offline.tokens` true adds
//! `revoke_offline_access` to the Logout Token. It does not revoke local
//! offline families. The token still carries `sid` unless
//! `backchannel.logout.session.required` is false.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser, Page, PASSWORD};
use hekatekey_server::testing::realm::{world, world_reaching, World, REDIRECT};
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

// req: keycloak-logout-confirmation-enabled
#[tokio::test(flavor = "multi_thread")]
async fn logout_confirmation_shows_a_continue_link_instead_of_redirecting() {
    let Some(world) = world("kc_logout_confirm").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let turned_on = world
        .set_client(json!({
            "attributes": { "logout.confirmation.enabled": "true" }
        }))
        .await;
    assert_eq!(turned_on.status, 204, "{}", error_of(&turned_on.body));
    let warned = turned_on
        .header("hekatekey-without-effect")
        .unwrap_or_default();

    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", id_token),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "after"),
            ],
        ))
        .await;
    assert_eq!(
        page.status, 200,
        "confirmation stays on the signed-out page"
    );
    assert!(page.location().is_none(), "confirmation does not redirect");
    assert!(page.has("#logged-out"));
    assert!(!page.has("#logout-problem"));
    let href = page
        .attr("#logout-continue", "href")
        .expect("a continue link");
    assert!(
        href.starts_with(REDIRECT),
        "the continue link keeps the post-logout uri"
    );
    assert!(
        href.contains("state=after"),
        "the continue link keeps state"
    );
    assert!(!warned.contains("logout.confirmation.enabled"), "{warned}");

    let turned_off = world
        .set_client(json!({
            "attributes": { "logout.confirmation.enabled": "false" }
        }))
        .await;
    assert_eq!(turned_off.status, 204, "{}", error_of(&turned_off.body));
    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", id_token),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", "still"),
            ],
        ))
        .await;
    assert_eq!(page.status, 303, "false still redirects");
    let location = page.location().expect("a post-logout redirect");
    assert!(
        location.starts_with(REDIRECT),
        "the redirect keeps the post-logout uri"
    );
    assert!(location.contains("state=still"), "the redirect keeps state");
    world.done().await;
}

fn iframe_srcs(page: &Page) -> Vec<String> {
    page.html()
        .select(&scraper::Selector::parse("iframe").unwrap())
        .filter_map(|frame| frame.value().attr("src").map(str::to_string))
        .collect()
}

async fn frontchannel_logout(world: &World, state: &str) -> Page {
    let browser = Browser::new(&world.app);
    let tokens = sign_in(world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    browser
        .get(&logout_url(
            &world.app,
            &[
                ("id_token_hint", id_token),
                ("client_id", "web"),
                ("post_logout_redirect_uri", REDIRECT),
                ("state", state),
            ],
        ))
        .await
}

// req: keycloak-logout-confirmation-frontchannel
#[tokio::test(flavor = "multi_thread")]
async fn confirmed_frontchannel_logout_does_not_continue_on_its_own() {
    let Some(world) = world("kc_fc_confirm").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let turned_on = world
        .set_client(json!({
            "frontchannelLogout": true,
            "attributes": {
                "frontchannel.logout.url": "https://app.example.test/fc?tenant=1",
                "logout.confirmation.enabled": "true"
            }
        }))
        .await;
    assert_eq!(turned_on.status, 204, "{}", error_of(&turned_on.body));

    let page = frontchannel_logout(&world, "stay").await;
    assert_eq!(page.status, 200, "the front-channel page stays");
    assert!(
        page.location().is_none(),
        "the front-channel page redirects"
    );
    let frames = iframe_srcs(&page);
    assert_eq!(frames.len(), 1, "the front-channel iframe is gone");
    assert!(
        frames[0].contains("tenant=1"),
        "the registered front-channel query is gone"
    );
    // In Keycloak 26.8.4, front-channel logout renders the iframe page and
    // continues automatically to `post_logout_redirect_uri` even when
    // `logout.confirmation.enabled` is true (`OIDCLoginProtocol.finishBrowserLogout`
    // checks FrontChannelLogoutHandler before LogoutUtil).
    let onward = page
        .attr("body", "data-continue")
        .expect("a front-channel logout continues automatically");
    assert!(
        onward.starts_with(REDIRECT) && onward.contains("state=stay"),
        "the automatic continue drops the post-logout uri or state"
    );
    assert!(
        page.body.contains("id=\"logout-continue\""),
        "the noscript continue fallback link is present"
    );

    let turned_off = world
        .set_client(json!({
            "attributes": { "logout.confirmation.enabled": "false" }
        }))
        .await;
    assert_eq!(turned_off.status, 204, "{}", error_of(&turned_off.body));
    let again = frontchannel_logout(&world, "go").await;
    assert_eq!(again.status, 200, "the front-channel page stays");
    assert_eq!(iframe_srcs(&again).len(), 1, "the iframe is gone");
    let onward = again
        .attr("body", "data-continue")
        .expect("without confirmation the page still continues");
    assert!(
        onward.starts_with(REDIRECT) && onward.contains("state=go"),
        "the automatic continue drops the post-logout uri or state"
    );
    world.done().await;
}

// req: keycloak-backchannel-logout-revoke-offline-tokens
#[tokio::test(flavor = "multi_thread")]
async fn revoke_offline_tokens_adds_the_logout_token_event() {
    let rp = TestHttps::start().await;
    rp.set("/logout", Route::text("", "text/plain"));
    let Some(world) = world_reaching("kc_logout_revoke", json!({}), Some(&rp)).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let updated = world
        .set_client(json!({
            "attributes": {
                "backchannel.logout.url": rp.url("/logout"),
                "backchannel.logout.revoke.offline.tokens": "true",
            }
        }))
        .await;
    assert_eq!(updated.status, 204, "{}", error_of(&updated.body));
    let warned = updated
        .header("hekatekey-without-effect")
        .unwrap_or_default();

    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let id_claims = verify_with_jwks(&world.app, id_token).await;
    let page = browser
        .get(&logout_url(
            &world.app,
            &[("id_token_hint", id_token), ("client_id", "web")],
        ))
        .await;
    assert_eq!(page.status, 200);
    assert!(page.has("#logged-out"));
    let report = world.app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1, "the logout token was delivered");
    let requests = rp.requests("/logout");
    assert_eq!(requests.len(), 1, "one logout request");
    let claims = logout_claims(&world.app, &requests[0].1).await;
    assert_eq!(claims["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert_eq!(claims["events"]["revoke_offline_access"], json!(true));
    assert_eq!(claims["sid"], id_claims["sid"]);
    assert!(
        !warned.contains("backchannel.logout.revoke.offline.tokens"),
        "{warned}"
    );

    let cleared = world
        .set_client(json!({
            "attributes": { "backchannel.logout.revoke.offline.tokens": "false" }
        }))
        .await;
    assert_eq!(cleared.status, 204, "{}", error_of(&cleared.body));
    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let id_token = tokens["id_token"].as_str().expect("an id token");
    let page = browser
        .get(&logout_url(
            &world.app,
            &[("id_token_hint", id_token), ("client_id", "web")],
        ))
        .await;
    assert_eq!(page.status, 200);
    let report = world.app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1, "the second logout token was delivered");
    let requests = rp.requests("/logout");
    assert_eq!(requests.len(), 2, "a second logout request");
    let claims = logout_claims(&world.app, &requests[1].1).await;
    assert_eq!(claims["events"][BACKCHANNEL_LOGOUT], json!({}));
    assert!(claims["events"].get("revoke_offline_access").is_none());
    assert!(claims["sid"].is_string());
    world.done().await;
}
