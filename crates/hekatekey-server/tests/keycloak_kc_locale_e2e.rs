//! A link with `kc_locale` picks the page when that tag is exactly a
//! supported locale and the realm has internationalization on. It beats
//! `ui_locales`. A tag that is not that exact locale, and any `kc_locale`
//! while internationalization is off, leaves the page alone.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Authorize, Browser, Page};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use serde_json::json;

// req: oidc-kc-locale
#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_kc_locale_picks_the_page() {
    let Some(world) = world("kc_locale").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    world
        .set(json!({ "supportedLocales": ["en", "pt-BR"] }))
        .await;
    let mut browser = Browser::new(&world.app);
    browser.accept_language = Some("en".to_string());

    let login = login_page(&world, &browser, &[("kc_locale", "pt-BR")]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("pt-BR"));

    let login = login_page(
        &world,
        &browser,
        &[("ui_locales", "en"), ("kc_locale", "pt-BR")],
    )
    .await;
    assert_eq!(
        login.attr("html", "lang").as_deref(),
        Some("pt-BR"),
        "kc_locale beats ui_locales"
    );

    // The link above stored KEYCLOAK_LOCALE. These cases use a browser that
    // has not, so only the tag on this request can select the page.
    let mut browser = Browser::new(&world.app);
    browser.accept_language = Some("en".to_string());

    let login = login_page(&world, &browser, &[("kc_locale", "pt")]).await;
    assert_eq!(
        login.attr("html", "lang").as_deref(),
        Some("en"),
        "pt is not the supported tag pt-BR"
    );
    let login = login_page(&world, &browser, &[("kc_locale", "PT-BR")]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("en"));
    let login = login_page(&world, &browser, &[("kc_locale", "de")]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("en"));

    let login = login_page(&world, &browser, &[("ui_locales", "pt-BR")]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("pt-BR"));

    let logout = page(
        &browser,
        "/realms/acme/protocol/openid-connect/logout?client_id=web&kc_locale=pt-BR",
    )
    .await;
    assert_eq!(
        logout.status,
        200,
        "{}",
        &logout.body[..logout.body.len().min(400)]
    );
    assert_eq!(logout.attr("html", "lang").as_deref(), Some("pt-BR"));

    let logout = page(
        &browser,
        "/realms/acme/protocol/openid-connect/logout?client_id=web&ui_locales=en&kc_locale=pt-BR",
    )
    .await;
    assert_eq!(logout.attr("html", "lang").as_deref(), Some("pt-BR"));

    let reset = page(
        &browser,
        "/realms/acme/login/reset-password?kc_locale=pt-BR",
    )
    .await;
    assert_eq!(
        reset.status,
        200,
        "{}",
        &reset.body[..reset.body.len().min(400)]
    );
    assert_eq!(reset.attr("html", "lang").as_deref(), Some("pt-BR"));

    let reset = page(
        &browser,
        "/realms/acme/login/reset-password?lang=en&kc_locale=pt-BR",
    )
    .await;
    assert_eq!(
        reset.attr("html", "lang").as_deref(),
        Some("en"),
        "the in-page lang switch wins"
    );

    world
        .set(json!({ "internationalizationEnabled": false }))
        .await;
    let login = login_page(&world, &browser, &[("kc_locale", "pt-BR")]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("en"));
    let logout = page(
        &browser,
        "/realms/acme/protocol/openid-connect/logout?client_id=web&kc_locale=pt-BR",
    )
    .await;
    assert_eq!(logout.attr("html", "lang").as_deref(), Some("en"));
    let reset = page(
        &browser,
        "/realms/acme/login/reset-password?kc_locale=pt-BR",
    )
    .await;
    assert_eq!(reset.attr("html", "lang").as_deref(), Some("en"));

    world.done().await;
}

async fn login_page(world: &World, browser: &Browser, extra: &[(&str, &str)]) -> Page {
    let mut request = Authorize::new("web", REDIRECT).set("scope", "openid");
    for (name, value) in extra {
        request = request.add(name, value);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    browser.open(&url).await.page()
}

async fn page(browser: &Browser, path: &str) -> Page {
    browser.get(path).await
}
