//! The KEYCLOAK_LOCALE cookie and the user's `locale` attribute keep the
//! language for the next sign-in. The cookie selects login, logout and reset
//! after `ui_locales` and before `Accept-Language`, when it is exactly a
//! supported locale and internationalization is on. Choosing `kc_locale`
//! sets that cookie. Signing in copies the stored locale onto the cookie, or
//! clears the cookie when the user has none.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use hekatekey_server::testing::oidc::{Authorize, Browser, Page, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use reqwest::cookie::Jar;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-locale-cookie
#[tokio::test(flavor = "multi_thread")]
async fn the_locale_cookie_keeps_the_next_sign_in() {
    let Some(world) = world("kc_loc_ck").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    world
        .set(json!({ "supportedLocales": ["en", "pt-BR"] }))
        .await;

    let browser = browser_with(&world, Some("pt-BR"));
    let login = login_page(&world, &browser, &[]).await;
    assert_eq!(
        login.attr("html", "lang").as_deref(),
        Some("pt-BR"),
        "KEYCLOAK_LOCALE selects the next sign-in over Accept-Language"
    );

    let login = login_page(&world, &browser, &[("ui_locales", "en")]).await;
    assert_eq!(
        login.attr("html", "lang").as_deref(),
        Some("en"),
        "ui_locales beats the cookie"
    );

    let logout = browser
        .get("/realms/acme/protocol/openid-connect/logout?client_id=web")
        .await;
    assert_eq!(
        logout.status,
        200,
        "{}",
        &logout.body[..logout.body.len().min(400)]
    );
    assert_eq!(logout.attr("html", "lang").as_deref(), Some("pt-BR"));

    let reset = browser.get("/realms/acme/login/reset-password").await;
    assert_eq!(
        reset.status,
        200,
        "{}",
        &reset.body[..reset.body.len().min(400)]
    );
    assert_eq!(reset.attr("html", "lang").as_deref(), Some("pt-BR"));

    let loose = browser_with(&world, Some("pt"));
    let login = login_page(&world, &loose, &[]).await;
    assert_eq!(
        login.attr("html", "lang").as_deref(),
        Some("en"),
        "pt is not the supported tag pt-BR"
    );

    let fresh = browser_with(&world, None);
    let redirect = authorize(&world, &fresh, &[("kc_locale", "pt-BR")]).await;
    assert!(
        sets_locale(&redirect, "pt-BR"),
        "kc_locale sets KEYCLOAK_LOCALE, headers: {:?}",
        redirect.headers
    );
    let login = fresh.follow(redirect).await.page();
    assert_eq!(login.attr("html", "lang").as_deref(), Some("pt-BR"));
    let again = login_page(&world, &fresh, &[]).await;
    assert_eq!(
        again.attr("html", "lang").as_deref(),
        Some("pt-BR"),
        "the cookie set by kc_locale selects the next sign-in"
    );

    set_locale(&world, json!(["pt-BR"])).await;
    let stored = browser_with(&world, None);
    let first = login_page(&world, &stored, &[]).await;
    assert_eq!(
        first.attr("html", "lang").as_deref(),
        Some("en"),
        "the login page does not know the user yet"
    );
    sign_in(&stored, &first).await;
    let next = login_page(&world, &stored, &[("prompt", "login")]).await;
    assert_eq!(
        next.attr("html", "lang").as_deref(),
        Some("pt-BR"),
        "signing in copies the user's locale onto the cookie"
    );

    set_locale(&world, json!([])).await;
    let clearing = browser_with(&world, Some("pt-BR"));
    let page = login_page(&world, &clearing, &[]).await;
    assert_eq!(page.attr("html", "lang").as_deref(), Some("pt-BR"));
    sign_in(&clearing, &page).await;
    let cleared = login_page(&world, &clearing, &[("prompt", "login")]).await;
    assert_eq!(
        cleared.attr("html", "lang").as_deref(),
        Some("en"),
        "a user with no locale clears the cookie"
    );

    world
        .set(json!({ "internationalizationEnabled": false }))
        .await;
    let off = browser_with(&world, Some("pt-BR"));
    let login = login_page(&world, &off, &[]).await;
    assert_eq!(login.attr("html", "lang").as_deref(), Some("en"));
    let redirect = authorize(&world, &off, &[("kc_locale", "pt-BR")]).await;
    assert!(
        !sets_locale(&redirect, "pt-BR"),
        "internationalization off does not set the cookie"
    );

    world.done().await;
}

fn browser_with(world: &World, locale: Option<&str>) -> Browser {
    let jar = Arc::new(Jar::default());
    if let Some(locale) = locale {
        let url = reqwest::Url::parse(&format!(
            "{}/realms/acme/protocol/openid-connect/auth",
            world.app.base.trim_end_matches('/')
        ))
        .unwrap();
        jar.add_cookie_str(
            &format!("KEYCLOAK_LOCALE={locale}; Path=/realms/acme/"),
            &url,
        );
    }
    Browser {
        http: reqwest::Client::builder()
            .cookie_provider(jar)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        base: world.app.base.clone(),
        accept_language: Some("en".to_string()),
        alias: None,
    }
}

fn sets_locale(page: &Page, tag: &str) -> bool {
    page.headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .any(|value| {
            value
                .to_str()
                .unwrap_or_default()
                .split(';')
                .next()
                .is_some_and(|pair| pair.trim() == format!("KEYCLOAK_LOCALE={tag}"))
        })
}

async fn authorize(world: &World, browser: &Browser, extra: &[(&str, &str)]) -> Page {
    let mut request = Authorize::new("web", REDIRECT).set("scope", "openid");
    for (name, value) in extra {
        request = request.add(name, value);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    browser.get(&url).await
}

async fn login_page(world: &World, browser: &Browser, extra: &[(&str, &str)]) -> Page {
    let redirect = authorize(world, browser, extra).await;
    assert!(
        (300..400).contains(&redirect.status),
        "authorize did not redirect: {} {}",
        redirect.status,
        &redirect.body[..redirect.body.len().min(300)]
    );
    browser.follow(redirect).await.page()
}

async fn sign_in(browser: &Browser, page: &Page) {
    let landing = browser.login(page, "owner@example.com", PASSWORD).await;
    assert!(
        landing.param("code").is_some(),
        "sign-in did not finish: {}",
        landing.param("error").unwrap_or_default()
    );
}

async fn set_locale(world: &World, locale: Value) {
    let path = format!("/users/{}", world.owner.user_id);
    let put = world
        .admin(
            Method::PUT,
            &path,
            json!({ "attributes": { "locale": locale } }),
        )
        .await;
    assert_eq!(put.status, 204, "{}", put.text);
}
