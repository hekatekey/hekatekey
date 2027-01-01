//! Client attributes `display.on.consent.screen` and `consent.screen.text`.
//! A client is off the consent list unless the display attribute is the
//! word `true`. The line is that text, or the client name, or the client id.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::oidc::*;
use testing::realm::{world, World};
use testing::scim::Resp;

// req: oidc-client-consent
#[tokio::test(flavor = "multi_thread")]
async fn the_client_is_a_consent_line_only_when_display_is_true() {
    let Some(world) = world("kc_client_consent").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let set = world
        .set_client(json!({
            "consentRequired": true,
            "attributes": { "consent.screen.text": "Shown on the grant" }
        }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);
    let hidden = consent(&world, &browser).await;
    assert!(
        shows_line(&hidden, "See your name and basic profile"),
        "a scope still listed: {}",
        hidden.body
    );
    assert!(
        !shows_line(&hidden, "Shown on the grant"),
        "a client stays off the list until display.on.consent.screen is true: {}",
        hidden.body
    );

    let set = put(
        &world,
        json!({
            "attributes": {
                "display.on.consent.screen": "TRUE",
                "consent.screen.text": "Shown on the grant"
            }
        }),
    )
    .await;
    let shown = consent(&world, &browser).await;
    assert!(
        shows_line(&shown, "Shown on the grant"),
        "display.on.consent.screen true puts consent.screen.text on the list: {}",
        shown.body
    );
    assert!(
        shows_line(&shown, "See your name and basic profile"),
        "the scope line stays: {}",
        shown.body
    );
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "the two attributes take effect"
    );

    let _ = put(
        &world,
        json!({ "attributes": { "display.on.consent.screen": "false" } }),
    )
    .await;
    let off = consent(&world, &browser).await;
    assert!(
        !shows_line(&off, "Shown on the grant"),
        "false hides the client line: {}",
        off.body
    );

    let _ = put(
        &world,
        json!({ "attributes": { "display.on.consent.screen": "yes" } }),
    )
    .await;
    let word = consent(&world, &browser).await;
    assert!(
        !shows_line(&word, "Shown on the grant"),
        "only the word true shows the client: {}",
        word.body
    );

    let _ = put(
        &world,
        json!({
            "name": "Acme counter",
            "attributes": {
                "display.on.consent.screen": "true",
                "consent.screen.text": ""
            }
        }),
    )
    .await;
    let named = consent(&world, &browser).await;
    assert!(
        shows_line(&named, "Acme counter"),
        "a blank text falls back to the client name: {}",
        named.body
    );
    assert!(!shows_line(&named, "Shown on the grant"));

    let _ = put(&world, json!({ "name": "" })).await;
    let id = consent(&world, &browser).await;
    assert!(
        shows_line(&id, "web"),
        "a blank name falls back to the client id: {}",
        id.body
    );
    assert!(!shows_line(&id, "Acme counter"), "{}", id.body);
    world.done().await;
}

async fn put(world: &World, body: serde_json::Value) -> Resp {
    let set = world.set_client(body).await;
    assert_eq!(set.status, 204, "{}", set.text);
    set
}

async fn consent(world: &World, browser: &Browser) -> Page {
    let (opened, _) = world.authorize(browser, "openid").await;
    let page = match opened {
        Landing::Page(page) if page.has("input[name=email]") => browser
            .login(&page, "owner@example.com", PASSWORD)
            .await
            .page(),
        other => other.page(),
    };
    assert!(
        page.has("button#consent-approve"),
        "the consent page, got {}: {}",
        page.url,
        page.body
    );
    page
}

/// The consent list shows `text` as its own line. The heading uses a class,
/// so the client name there is not this line.
fn shows_line(page: &Page, text: &str) -> bool {
    page.body.contains(&format!("<span>{text}</span>"))
}
