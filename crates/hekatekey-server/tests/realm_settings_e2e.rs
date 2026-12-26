//! Realm settings of the Keycloak Admin API that take effect: the session,
//! refresh token, access token and one-time code lifetimes of a realm and of
//! a client, remember-me, and what is said of a field that has none.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

const WITHOUT_EFFECT: &str = "hekatekey-without-effect";

/// The seconds between now, a moment ago, and what a token response says.
fn about(value: &Value, seconds: i64) {
    let value = value.as_i64().unwrap();
    assert!((seconds - 60..=seconds).contains(&value), "{value}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realms_lifetimes_are_its_sessions_and_tokens() {
    let Some(world) = world("rs_lifetimes").await else {
        return;
    };
    let lifetimes = json!({
        "accessTokenLifespan": 120, "accessCodeLifespan": 45, "accessCodeLifespanLogin": 900,
        "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 5400,
        "ssoSessionIdleTimeoutRememberMe": 0, "ssoSessionMaxLifespanRememberMe": 0,
        "clientSessionIdleTimeout": 0, "clientSessionMaxLifespan": 0,
        "offlineSessionIdleTimeout": 7200, "offlineSessionMaxLifespanEnabled": false,
        "offlineSessionMaxLifespan": 5184000, "clientOfflineSessionIdleTimeout": 3600,
        "clientOfflineSessionMaxLifespan": 0, "oauth2DeviceCodeLifespan": 300,
        "oauth2DevicePollingInterval": 7, "actionTokenGeneratedByAdminLifespan": 43200,
        "actionTokenGeneratedByUserLifespan": 300
    });
    assert_eq!(
        world.set(lifetimes.clone()).await.header(WITHOUT_EFFECT),
        None
    );
    let realm = world.realm().await;
    for (field, value) in lifetimes.as_object().unwrap() {
        assert_eq!(&realm[field], value, "{field}");
    }
    // Written back whole, nothing changes.
    world.set(realm.clone()).await;
    assert_eq!(world.realm().await, realm);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    assert_eq!(tokens["expires_in"], 120);
    about(&tokens["refresh_expires_in"], 1800);
    let limits = "SELECT extract(epoch FROM expires_at - created_at)::bigint \
                  FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1";
    assert_eq!(world.number(limits).await, 5400);
    let code = "SELECT extract(epoch FROM expires_at - created_at)::bigint \
                FROM hekatekey_authorization_codes";
    assert!((44..=45).contains(&world.number(code).await));

    // Offline access has its own.
    let offline = world.authorize(&browser, "openid offline_access").await;
    let offline = world.redeem(&offline.0, &offline.1).await;
    about(&offline["refresh_expires_in"], 3600);

    // Used before its limit, a session starts over; the refresh token too.
    world
        .sql(
            "UPDATE hekatekey_sessions SET last_seen_at = now() - interval '20 minutes', \
              idle_expires_at = now() + interval '10 minutes' WHERE created_at = \
              (SELECT max(created_at) FROM hekatekey_sessions)",
        )
        .await;
    let (reused, _) = world.authorize(&browser, "openid").await;
    assert!(reused.param("code").is_some());
    let idle = "SELECT extract(epoch FROM idle_expires_at - now())::bigint \
                FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1";
    assert!(world.number(idle).await > 1700);
    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);

    // Past it, the browser signs in again and the refresh token is dead.
    // Offline access is not.
    world
        .sql(
            "UPDATE hekatekey_sessions SET idle_expires_at = now() - interval '1 second' WHERE \
              created_at = (SELECT max(created_at) FROM hekatekey_sessions)",
        )
        .await;
    let (login, _) = world.authorize(&browser, "openid").await;
    assert!(login.page().has("input[name=password]"));
    let dead = world.refresh(&refreshed.body).await;
    assert_eq!(
        (dead.status, &dead.body["error"]),
        (400, &json!("invalid_grant"))
    );
    let alive = world.refresh(&offline).await;
    assert_eq!(alive.status, 200, "{}", alive.text);

    for refused in [
        json!({ "ssoSessionMaxLifespan": 0 }),
        json!({ "clientSessionIdleTimeout": -1 }),
        json!({ "accessCodeLifespan": 5 }),
        json!({ "accessTokenLifespan": 100000 }),
    ] {
        let answer = world.admin(Method::PUT, "", refused.clone()).await;
        assert_eq!(answer.status, 400, "{refused}");
        let field = refused.as_object().unwrap().keys().next().unwrap();
        assert!(answer.text.contains(field.as_str()), "{}", answer.text);
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_has_lifetimes_of_its_own() {
    let Some(world) = world("rs_client_lifetimes").await else {
        return;
    };
    let attributes = json!({
        "access.token.lifespan": "90", "client.session.idle.timeout": "600",
        "client.session.max.lifespan": "1200", "client.offline.session.idle.timeout": "700",
        "client.offline.session.max.lifespan": "1300"
    });
    let set = world.set_client(json!({ "attributes": attributes })).await;
    assert_eq!(set.status, 204, "{}", set.text);
    let path = format!("/clients/{}", world.client);
    let shown = world.admin(Method::GET, &path, Value::Null).await.body;
    for (name, value) in attributes.as_object().unwrap() {
        assert_eq!(&shown["attributes"][name], value, "{name}");
    }
    assert_eq!(shown["attributes"]["acme.owner"], "ops");

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    assert_eq!(tokens["expires_in"], 90);
    about(&tokens["refresh_expires_in"], 600);
    let refreshed = world.refresh(&tokens).await.body;
    assert_eq!(refreshed["expires_in"], 90);
    about(&refreshed["refresh_expires_in"], 600);
    let (landing, request) = world.authorize(&browser, "openid offline_access").await;
    let offline = world.redeem(&landing, &request).await;
    about(&offline["refresh_expires_in"], 700);
    let families = "SELECT count(*) FROM hekatekey_refresh_families \
                    WHERE absolute_expires_at <= created_at + interval '1300 seconds'";
    assert_eq!(world.number(families).await, 2);

    // Removed with an empty value; beyond the deployment's, refused.
    let set = world
        .set_client(json!({ "attributes": { "access.token.lifespan": "" } }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);
    let tokens = world.refresh(&refreshed).await.body;
    assert_eq!(tokens["expires_in"], 600);
    for wrong in ["601", "-1", "soon"] {
        let attributes = json!({ "access.token.lifespan": wrong });
        let refused = world.set_client(json!({ "attributes": attributes })).await;
        assert_eq!(refused.status, 400, "{wrong}: {}", refused.text);
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn remember_me_is_offered_and_kept_by_the_browser() {
    let Some(world) = world("rs_remember_me").await else {
        return;
    };
    let cookie = |page: &Page| {
        page.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|cookie| cookie.to_str().ok())
            .find(|cookie| cookie.starts_with("hekatekey_session="))
            .map(str::to_string)
            .expect("a session cookie")
    };
    // The answer to the sign-in form, which carries the cookie.
    let post = |browser: Browser, login: Page, remember: bool| async move {
        let mut fields = vec![
            ("email".to_string(), "owner@example.com".to_string()),
            ("password".to_string(), PASSWORD.to_string()),
        ];
        for name in ["interaction", "csrf"] {
            let value = login.attr(&format!("input[name={name}]"), "value").unwrap();
            fields.push((name.to_string(), value));
        }
        if remember {
            fields.push(("rememberMe".to_string(), "on".to_string()));
        }
        let action = login.attr("form", "action").unwrap();
        browser.post_form(&action, &fields).await
    };
    let open = |browser: Browser| {
        let world = &world;
        async move {
            let login = world.authorize(&browser, "openid").await.0.page();
            (browser, login)
        }
    };

    // Not a choice of the realm: not asked, and kept as long as the session.
    let (browser, login) = open(Browser::new(&world.app)).await;
    assert!(!login.has("#remember-me"));
    let kept = cookie(&post(browser, login, false).await);
    assert!(kept.contains("Max-Age=604800"), "{kept}");

    world
        .set(json!({ "rememberMe": true, "ssoSessionMaxLifespan": 3600,
                     "ssoSessionMaxLifespanRememberMe": 86400 }))
        .await;
    let (browser, login) = open(Browser::new(&world.app)).await;
    assert_eq!(
        login.attr("#remember-me", "name").as_deref(),
        Some("rememberMe")
    );
    let closes = cookie(&post(browser, login, false).await);
    assert!(!closes.contains("Max-Age"), "{closes}");
    let (browser, login) = open(Browser::new(&world.app)).await;
    let kept = cookie(&post(browser, login, true).await);
    assert!(kept.contains("Max-Age=86400"), "{kept}");
    let remembered = "SELECT count(*) FROM hekatekey_sessions WHERE remember_me \
                      AND expires_at > now() + interval '23 hours'";
    assert_eq!(world.number(remembered).await, 1);

    // Switched off: not asked, and one that asks anyway is not remembered.
    world.set(json!({ "rememberMe": false })).await;
    let (browser, login) = open(Browser::new(&world.app)).await;
    assert!(!login.has("#remember-me"));
    let closes = cookie(&post(browser, login, true).await);
    assert!(!closes.contains("Max-Age"), "{closes}");
    assert_eq!(world.number(remembered).await, 1);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_field_without_effect_is_reported_and_an_unknown_one_refused() {
    let Some(world) = world("rs_without_effect").await else {
        return;
    };
    let set = world
        .set(json!({
            "loginTheme": "acme", "verifyEmail": true, "editUsernameAllowed": false,
            "attributes": { "frontendUrl": "https://id.acme.test", "team": "identity" }
        }))
        .await;
    let expected = Some("verifyEmail, loginTheme, attributes.frontendUrl");
    assert_eq!(set.header(WITHOUT_EFFECT).as_deref(), expected);
    let shown = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(shown.header(WITHOUT_EFFECT).as_deref(), expected);
    assert_eq!(shown.body["attributes"]["team"], "identity");
    for wrong in [
        json!({ "ssoSessionIdle": 60 }),
        json!({ "privateKey": "MII" }),
    ] {
        let refused = world.admin(Method::PUT, "", wrong.clone()).await;
        assert_eq!(refused.status, 400, "{wrong}: {}", refused.text);
    }

    let set = world
        .set_client(json!({ "attributes": { "login_theme": "acme", "team": "web" } }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);
    assert_eq!(
        set.header(WITHOUT_EFFECT).as_deref(),
        Some("attributes.login_theme")
    );
    let refused = world.set_client(json!({ "publicclient": true })).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    world.done().await;
}
