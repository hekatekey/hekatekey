//! A client's `rootUrl` resolves a redirect URI that starts with `/`.
//! `policyUri` and `tosUri` are the links on the consent page. An external
//! `logoUri` is stored and is not hotlinked: the page keeps the avatar.
//! `baseUrl` and `adminUrl` are stored and returned. A relative URI without
//! a safe root, a non-loopback http root, a protocol-relative URI, a script
//! logo and an unsafe root beside an absolute redirect are refused. Skipped
//! without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::{Browser, Landing, Page, PASSWORD};
use testing::realm::{world, REDIRECT};
use testing::Stored;

const ROOT: &str = "https://app.example.test";
const LOGO: &str = "https://app.example.test/logo.png";
const POLICY: &str = "https://app.example.test/privacy";
const TERMS: &str = "https://app.example.test/terms";

// req: oidc-client-root-url
#[tokio::test(flavor = "multi_thread")]
async fn a_relative_redirect_resolves_against_root_url_and_the_consent_page_shows_the_links() {
    let Some(world) = world("kc_root_url").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let set = world.set_client(client_with_root()).await;
    assert_eq!(set.status, 204, "admin update");
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "rootUrl and the page links take effect"
    );

    let got = world
        .admin(
            Method::GET,
            &format!("/clients/{}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(got.status, 200, "client read");
    assert_eq!(got.body["rootUrl"], ROOT, "rootUrl reads back");
    assert_eq!(
        got.body["baseUrl"],
        format!("{ROOT}/home"),
        "baseUrl reads back"
    );
    assert_eq!(
        got.body["adminUrl"],
        format!("{ROOT}/admin"),
        "adminUrl reads back"
    );
    assert_eq!(
        got.body["redirectUris"][0], REDIRECT,
        "the relative redirect was resolved"
    );
    assert_eq!(
        got.body["attributes"]["logoUri"], LOGO,
        "logoUri reads back"
    );
    assert_eq!(
        got.body["attributes"]["policyUri"], POLICY,
        "policyUri reads back"
    );
    assert_eq!(got.body["attributes"]["tosUri"], TERMS, "tosUri reads back");

    let id = hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "web");
    let stored = world
        .db
        .storage()
        .oauth_clients
        .get(&id)
        .await
        .expect("client store")
        .expect("the web client");
    assert_eq!(
        stored.metadata.logo_uri.as_deref(),
        Some(LOGO),
        "logo_uri is stored on the client"
    );
    assert_eq!(
        stored.metadata.policy_uri.as_deref(),
        Some(POLICY),
        "policy_uri is stored on the client"
    );
    assert_eq!(
        stored.metadata.tos_uri.as_deref(),
        Some(TERMS),
        "tos_uri is stored on the client"
    );

    let browser = Browser::new(&world.app);
    let (opened, _) = world.authorize(&browser, "openid").await;
    let page = consent_page(&browser, opened).await;
    assert!(
        page.attr("img.ws-client-logo", "src").is_none(),
        "an external logo is not hotlinked"
    );
    assert!(
        page.has("span.ws-client-avatar"),
        "the avatar stays when the logo is external"
    );
    assert_eq!(
        page.attr("a[href*='/privacy']", "href").as_deref(),
        Some(POLICY),
        "the consent page links to the policy"
    );
    assert_eq!(
        page.attr("a[href*='/terms']", "href").as_deref(),
        Some(TERMS),
        "the consent page links to the terms"
    );
    let landing = browser.approve(&page).await;
    assert!(
        landing.param("code").is_some(),
        "the resolved redirect authorized"
    );

    for (label, body) in [
        (
            "a relative redirect without rootUrl",
            json!({ "rootUrl": "", "redirectUris": ["/callback"] }),
        ),
        (
            "a non-loopback http rootUrl",
            json!({ "rootUrl": "http://evil.example", "redirectUris": ["/callback"] }),
        ),
        (
            "a protocol-relative redirect",
            json!({ "rootUrl": ROOT, "redirectUris": ["//evil.example/callback"] }),
        ),
        (
            "a script logo",
            json!({ "attributes": { "logoUri": "javascript:alert(1)" } }),
        ),
        (
            "an unsafe rootUrl beside an absolute redirect",
            json!({
                "rootUrl": "javascript:alert(1)",
                "redirectUris": ["https://app.example.test/callback"],
            }),
        ),
    ] {
        let refused = world.set_client(body).await;
        assert_eq!(refused.status, 400, "{label} was accepted");
    }

    world.done().await;
}

fn client_with_root() -> Value {
    json!({
        "rootUrl": ROOT,
        "baseUrl": format!("{ROOT}/home"),
        "adminUrl": format!("{ROOT}/admin"),
        "redirectUris": ["/callback"],
        "consentRequired": true,
        "attributes": {
            "logoUri": LOGO,
            "policyUri": POLICY,
            "tosUri": TERMS,
        }
    })
}

async fn consent_page(browser: &Browser, opened: Landing) -> Page {
    let page = match opened {
        Landing::Page(page) if page.has("input[name=email]") => browser
            .login(&page, "owner@example.com", PASSWORD)
            .await
            .page(),
        other => other.page(),
    };
    assert!(
        page.has("button#consent-approve"),
        "the consent page was not shown"
    );
    page
}
