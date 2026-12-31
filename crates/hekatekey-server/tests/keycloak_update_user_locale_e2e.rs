//! The language chosen on the page is stored on the user.
//! A sign-in with `kc_locale` set to a supported tag, while
//! internationalization is on, leaves that tag as the user's `locale`
//! attribute. A sign-in that does not choose a language leaves the
//! attribute as it was. A tag the realm does not support, and any
//! `kc_locale` while internationalization is off, do not change it.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};

use reqwest::Method;
use serde_json::{json, Value};

// req: keycloak-update-user-locale
#[tokio::test(flavor = "multi_thread")]
async fn chosen_page_language_is_stored_on_the_user() {
    let Some(world) = world("kc_user_locale").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    world
        .set(json!({ "supportedLocales": ["en", "pt-BR"] }))
        .await;

    sign_in(&world, None).await;
    assert!(
        locale_of(&world).await.is_null(),
        "a sign-in that does not choose a language stores none"
    );

    sign_in(&world, Some("pt-BR")).await;
    assert_eq!(
        locale_of(&world).await,
        json!(["pt-BR"]),
        "the language chosen on the page is stored on the user"
    );

    sign_in(&world, Some("de")).await;
    assert_eq!(
        locale_of(&world).await,
        json!(["pt-BR"]),
        "a tag the realm does not support is not stored"
    );
    sign_in(&world, Some("pt")).await;
    assert_eq!(
        locale_of(&world).await,
        json!(["pt-BR"]),
        "pt is not the supported tag pt-BR"
    );

    sign_in(&world, None).await;
    assert_eq!(
        locale_of(&world).await,
        json!(["pt-BR"]),
        "a later sign-in that chooses nothing leaves the stored language"
    );

    world
        .set(json!({ "internationalizationEnabled": false }))
        .await;
    sign_in(&world, Some("en")).await;
    assert_eq!(
        locale_of(&world).await,
        json!(["pt-BR"]),
        "kc_locale is ignored while internationalization is off"
    );

    world
        .set(json!({ "internationalizationEnabled": true }))
        .await;
    sign_in(&world, Some("en")).await;
    assert_eq!(locale_of(&world).await, json!(["en"]));

    sign_in(&world, Some("pt-BR")).await;
    assert_eq!(locale_of(&world).await, json!(["pt-BR"]));

    world.done().await;
}

async fn sign_in(world: &World, kc_locale: Option<&str>) {
    let browser = Browser::new(&world.app);
    let mut request = Authorize::new("web", REDIRECT);
    if let Some(tag) = kc_locale {
        request = request.add("kc_locale", tag);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let landing = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    assert!(
        landing.param("code").is_some(),
        "sign-in did not finish: {}",
        landing.param("error").unwrap_or_default()
    );
}

async fn locale_of(world: &World) -> Value {
    let path = format!("/users/{}", world.owner.user_id);
    let got = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(got.status, 200, "{}", got.text);
    got.body["attributes"]["locale"].clone()
}
