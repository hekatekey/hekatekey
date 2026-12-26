//! Realm settings of the Keycloak Admin API that take effect: the session,
//! refresh token, access token and one-time code lifetimes of a realm and of
//! a client, remember-me, and what is said of a field that has none.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::{isolated_pool, oidc::*, spawn, App, TestDb};
use reqwest::Method;
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/callback";
const WITHOUT_EFFECT: &str = "hekatekey-without-effect";

/// The realm `acme`: its owner, who also operates the platform, and a
/// confidential client without a consent page.
struct World {
    app: App,
    pool: sqlx::PgPool,
    db: TestDb,
    owner: User,
    /// The client's representation id.
    client: String,
}

async fn world(label: &str) -> Option<World> {
    world_with(label, json!({})).await
}

async fn world_with(label: &str, settings: Value) -> Option<World> {
    let Some((pool, db)) = isolated_pool(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let app = spawn(&pool, settings).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = owner
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }));
    assert_eq!(send(slug).await.status, 200);
    make_operator(&app, &owner).await;
    let mut world = World {
        app,
        pool,
        db,
        owner,
        client: String::new(),
    };
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "web", "secret": "web-secret", "redirectUris": [REDIRECT],
                "attributes": { "acme.owner": "ops" }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(created.header(WITHOUT_EFFECT), None);
    let location = created.header("location").unwrap();
    world.client = location.rsplit('/').next().unwrap().to_string();
    Some(world)
}

impl World {
    async fn admin(&self, method: Method, path: &str, body: Value) -> Resp {
        let token = send(self.owner.api.post(self.app.url("/auth/token"))).await;
        let api = bearer(token.body["access_token"].as_str().unwrap());
        let url = self.app.url(&format!("/admin/realms/acme{path}"));
        send(api.request(method, url).json(&body)).await
    }

    async fn realm(&self) -> Value {
        self.admin(Method::GET, "", Value::Null).await.body
    }

    async fn set(&self, settings: Value) -> Resp {
        let done = self.admin(Method::PUT, "", settings).await;
        assert_eq!(done.status, 204, "{}", done.text);
        done
    }

    async fn set_client(&self, body: Value) -> Resp {
        let path = format!("/clients/{}", self.client);
        self.admin(Method::PUT, &path, body).await
    }

    async fn authorize(&self, browser: &Browser, scope: &str) -> (Landing, Authorize) {
        let request = Authorize::new("web", REDIRECT).set("scope", scope);
        let url = request
            .url(&self.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        (browser.open(&url).await, request)
    }

    async fn token(&self, form: &[(&str, &str)]) -> Resp {
        let url = self.app.url("/realms/acme/protocol/openid-connect/token");
        let request = reqwest::Client::new()
            .post(url)
            .basic_auth("web", Some("web-secret"));
        send(request.form(form)).await
    }

    async fn redeem(&self, landing: &Landing, request: &Authorize) -> Value {
        let code = landing.param("code").expect("a code");
        let tokens = self
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ])
            .await;
        assert_eq!(tokens.status, 200, "{}", tokens.text);
        tokens.body
    }

    /// Sign in with `browser`; the token response.
    async fn sign_in(&self, browser: &Browser, scope: &str) -> Value {
        let (login, request) = self.authorize(browser, scope).await;
        let landing = browser
            .login(&login.page(), "owner@example.com", PASSWORD)
            .await;
        self.redeem(&landing, &request).await
    }

    async fn refresh(&self, tokens: &Value) -> Resp {
        let token = tokens["refresh_token"].as_str().unwrap();
        self.token(&[("grant_type", "refresh_token"), ("refresh_token", token)])
            .await
    }

    /// Run `sql` on the realm's sessions.
    async fn sql(&self, sql: &str) {
        sqlx::query(sql).execute(&self.pool).await.unwrap();
    }

    async fn number(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    async fn done(self) {
        self.pool.close().await;
        self.db.cleanup().await;
    }
}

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
        json!({ "ssoSessionMaxLifespan": 1_000_000_000 }),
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
    for wrong in ["601", "-2", "soon"] {
        let attributes = json!({ "access.token.lifespan": wrong });
        let refused = world.set_client(json!({ "attributes": attributes })).await;
        assert_eq!(refused.status, 400, "{wrong}: {}", refused.text);
    }

    // -1 is "as long as the session", here as long as the deployment's; for
    // a session it is none of its own.
    let attributes = json!({
        "access.token.lifespan": "-1", "client.session.idle.timeout": "-1",
        "client.session.max.lifespan": "-1"
    });
    let set = world.set_client(json!({ "attributes": attributes })).await;
    assert_eq!(set.status, 204, "{}", set.text);
    let shown = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(shown["attributes"]["access.token.lifespan"], "-1");
    assert_eq!(
        shown["attributes"]["client.session.max.lifespan"],
        Value::Null
    );
    world.set(json!({ "accessTokenLifespan": 60 })).await;
    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    assert_eq!(tokens["expires_in"], 600);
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

const LIMIT: &str = "SELECT extract(epoch FROM expires_at - now())::bigint \
                     FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1";

#[tokio::test(flavor = "multi_thread")]
async fn a_client_is_held_to_its_realm_when_its_lifetimes_change() {
    let Some(world) = world("rs_client_limits").await else {
        return;
    };
    world
        .set(json!({ "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 5400 }))
        .await;
    let attribute = |name: &str, value: &str| json!({ "attributes": { name: value } });
    for (name, value, said) in [
        (
            "client.session.idle.timeout",
            "1801",
            "Client session idle timeout cannot exceed realm SSO session idle timeout.",
        ),
        (
            "client.session.max.lifespan",
            "5401",
            "Client session max lifespan cannot exceed realm SSO session max lifespan.",
        ),
    ] {
        let refused = world.set_client(attribute(name, value)).await;
        assert_eq!(refused.status, 400, "{name}");
        assert!(refused.text.contains(said), "{}", refused.text);
    }
    // Up to a remembered session's, where people are remembered.
    world
        .set(json!({ "rememberMe": true, "ssoSessionIdleTimeoutRememberMe": 7200 }))
        .await;
    let idle = |value| attribute("client.session.idle.timeout", value);
    assert_eq!(world.set_client(idle("7200")).await.status, 204);
    let refused = world.set_client(idle("7201")).await;
    assert!(
        refused.text.contains("and RememberMe idle timeout."),
        "{}",
        refused.text
    );

    // One the deployment no longer reaches is shown as it is in force, and
    // does not stop another change; nor does a realm that became shorter.
    world
        .sql(
            "UPDATE hekatekey_oauth_client_policies \
             SET lifetimes = lifetimes || '{\"accessTokenSeconds\": 3600}'",
        )
        .await;
    world.set(json!({ "rememberMe": false })).await;
    let named = world.set_client(json!({ "name": "The web" })).await;
    assert_eq!(named.status, 204, "{}", named.text);
    let path = format!("/clients/{}", world.client);
    let mut shown = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(shown["attributes"]["access.token.lifespan"], "600");
    shown["name"] = json!("Written back");
    let written = world.set_client(shown).await;
    assert_eq!(written.status, 204, "{}", written.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_realm_changes_is_compared_with_what_is_stored() {
    let Some(world) = world("rs_stored").await else {
        return;
    };
    world.set(json!({ "ssoSessionMaxLifespan": 5400 })).await;
    // As another instance would, unseen by this one.
    world
        .sql(
            "UPDATE hekatekey_settings SET version = version + 1, \
             document = jsonb_set(document, '{sessions,maxSeconds}', '1000') \
             WHERE org_id IS NOT NULL",
        )
        .await;
    world.set(json!({ "ssoSessionMaxLifespan": 5400 })).await;
    assert_eq!(world.realm().await["ssoSessionMaxLifespan"], 5400);
    let stored = "SELECT (document #>> '{sessions,maxSeconds}')::bigint \
                  FROM hekatekey_settings WHERE org_id IS NOT NULL";
    assert_eq!(world.number(stored).await, 5400);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shorter_limit_ends_what_is_already_running() {
    let Some(world) = world("rs_shortened").await else {
        return;
    };
    world
        .set(
            json!({ "ssoSessionIdleTimeout": 36000, "ssoSessionMaxLifespan": 36000,
                     "offlineSessionIdleTimeout": 36000 }),
        )
        .await;
    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let (landing, request) = world.authorize(&browser, "openid offline_access").await;
    let offline = world.redeem(&landing, &request).await;
    // Everything above happened two hours ago; the owner's own session, which
    // the test administers with, did not.
    world
        .sql(
            "UPDATE hekatekey_sessions SET created_at = created_at - interval '2 hours', \
             auth_time = auth_time - interval '2 hours', \
             last_seen_at = last_seen_at - interval '2 hours' \
             WHERE created_at = (SELECT max(created_at) FROM hekatekey_sessions)",
        )
        .await;
    world
        .sql(
            "UPDATE hekatekey_refresh_tokens SET created_at = created_at - interval '2 hours', \
             renewed_at = renewed_at - interval '2 hours'",
        )
        .await;
    let userinfo = |tokens: &Value| {
        let api = bearer(tokens["access_token"].as_str().unwrap());
        let url = "/realms/acme/protocol/openid-connect/userinfo";
        let request = api.get(world.app.url(url));
        async move { send(request).await.status }
    };
    let sessions = || async {
        let path = format!("/users/{}/sessions", world.owner.user_id);
        let shown = world.admin(Method::GET, &path, Value::Null).await.body;
        shown.as_array().unwrap().len()
    };
    let before = sessions().await;
    assert_eq!(userinfo(&tokens).await, 200);

    world.set(json!({ "ssoSessionIdleTimeout": 3600 })).await;
    assert_eq!(sessions().await, before - 1);
    assert_eq!(userinfo(&tokens).await, 401);
    assert_eq!(world.refresh(&tokens).await.status, 400);
    let (login, _) = world.authorize(&browser, "openid").await;
    assert!(login.page().has("input[name=password]"));

    // Used in time, but started too long ago.
    world.set(json!({ "ssoSessionIdleTimeout": 36000 })).await;
    assert_eq!(sessions().await, before);
    world.set(json!({ "ssoSessionMaxLifespan": 7000 })).await;
    assert_eq!(sessions().await, before - 1);
    assert_eq!(world.refresh(&tokens).await.status, 400);

    // Offline access has its own limits.
    let offline = world.refresh(&offline).await;
    assert_eq!(offline.status, 200, "{}", offline.text);
    world
        .sql("UPDATE hekatekey_refresh_tokens SET created_at = created_at - interval '2 hours'")
        .await;
    world
        .set(json!({ "offlineSessionIdleTimeout": 3600 }))
        .await;
    assert_eq!(world.refresh(&offline.body).await.status, 400);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_access_token_ends_with_its_session() {
    let Some(world) = world("rs_capped").await else {
        return;
    };
    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    assert_eq!(tokens["expires_in"], 600);
    world
        .sql(
            "UPDATE hekatekey_sessions SET expires_at = now() + interval '300 seconds' \
             WHERE created_at = (SELECT max(created_at) FROM hekatekey_sessions)",
        )
        .await;
    let (landing, request) = world.authorize(&browser, "openid").await;
    let again = world.redeem(&landing, &request).await;
    let refreshed = world.refresh(&tokens).await.body;
    for tokens in [&again, &refreshed] {
        for lifetime in ["expires_in", "refresh_expires_in"] {
            let seconds = tokens[lifetime].as_i64().unwrap();
            assert!((1..=300).contains(&seconds), "{lifetime}: {seconds}");
        }
    }
    world.done().await;
}

/// Sign in with the box to be remembered checked; the tokens.
async fn remembered(world: &World, browser: &Browser) -> Value {
    let (login, request) = world.authorize(browser, "openid").await;
    let fields = [
        ("email", "owner@example.com"),
        ("password", PASSWORD),
        ("rememberMe", "on"),
    ];
    let landing = browser.submit(&login.page(), &fields, None).await;
    world.redeem(&landing, &request).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remembered_session_has_limits_of_its_own() {
    let Some(world) = world("rs_remembered").await else {
        return;
    };
    world
        .set(json!({ "rememberMe": true, "ssoSessionIdleTimeout": 600,
                     "ssoSessionMaxLifespan": 3600, "ssoSessionIdleTimeoutRememberMe": 700_000,
                     "ssoSessionMaxLifespanRememberMe": 8_000_000 }))
        .await;
    let browser = Browser::new(&world.app);
    let tokens = remembered(&world, &browser).await;
    let idle = "SELECT extract(epoch FROM idle_expires_at - now())::bigint \
                FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1";
    assert!(world.number(idle).await > 699_000);
    assert!(world.number(LIMIT).await > 7_999_000);
    // Its refresh tokens last with it.
    about(&tokens["refresh_expires_in"], 700_000);
    let family = "SELECT extract(epoch FROM absolute_expires_at - now())::bigint \
                  FROM hekatekey_refresh_families ORDER BY created_at DESC LIMIT 1";
    assert!(world.number(family).await > 7_999_000);
    // Unused for longer than another session may be.
    world
        .sql("UPDATE hekatekey_sessions SET last_seen_at = last_seen_at - interval '1 day' WHERE remember_me")
        .await;
    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);

    // Ended when the realm stops remembering.
    world.set(json!({ "rememberMe": false })).await;
    assert_eq!(world.refresh(&refreshed.body).await.status, 400);
    let (login, _) = world.authorize(&browser, "openid").await;
    assert!(login.page().has("input[name=password]"));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_enters_another_realm_with_the_age_of_its_sign_in() {
    let Some(world) = world("rs_other_realm").await else {
        return;
    };
    let app = &world.app;
    world
        .set(json!({ "rememberMe": true, "ssoSessionMaxLifespan": 360_000 }))
        .await;
    // A second realm of the same person, with a client.
    let api = &world.owner.api;
    let created = send(
        api.post(app.url("/organizations"))
            .json(&json!({ "name": "Beta" })),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let beta = created.body["organization"]["organizationId"].clone();
    let slug = api.put(app.url("/organizations/current/slug"));
    let slug = send(slug.json(&json!({ "slug": "beta" }))).await;
    assert_eq!(slug.status, 200, "{}", slug.text);
    let token = send(api.post(app.url("/auth/token"))).await;
    let admin = bearer(token.body["access_token"].as_str().unwrap());
    let realm = app.url("/admin/realms/beta");
    let set = |settings: Value| send(admin.put(&realm).json(&settings));
    let settings = json!({ "rememberMe": true, "ssoSessionMaxLifespan": 7200,
                           "ssoSessionMaxLifespanRememberMe": 72000 });
    assert_eq!(set(settings).await.status, 204);
    let client = json!({ "clientId": "beta-web", "publicClient": true,
                         "redirectUris": [REDIRECT] });
    let created = send(admin.post(format!("{realm}/clients")).json(&client)).await;
    assert_eq!(created.status, 201, "{}", created.text);

    let enter = |browser: Browser, prompt: &'static str| {
        let request = Authorize::new("beta-web", REDIRECT).set("prompt", prompt);
        let request = if prompt.is_empty() {
            request.remove("prompt")
        } else {
            request
        };
        let url = request
            .url(&app.url("/realms/beta"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        async move { (browser.open(&url).await, browser) }
    };
    let pool = &world.pool;
    let age = |hours: i64| {
        let sql = format!(
            "UPDATE hekatekey_sessions SET auth_time = now() - interval '{hours} hours' \
             WHERE created_at = (SELECT max(created_at) FROM hekatekey_sessions)"
        );
        async move { sqlx::query(&sql).execute(pool).await.unwrap() }
    };

    // Recent enough: a session for the rest of the time.
    let browser = Browser::new(app);
    world.sign_in(&browser, "openid").await;
    age(1).await;
    let (landing, _) = enter(browser, "none").await;
    assert!(landing.param("code").is_some());
    let rest = world.number(LIMIT).await;
    assert!((3000..=3600).contains(&rest), "{rest}");

    // Too long ago for this realm, though not for the other.
    let browser = Browser::new(app);
    world.sign_in(&browser, "openid").await;
    age(3).await;
    let (landing, browser) = enter(browser, "none").await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));
    let (login, browser) = enter(browser, "").await;
    let landing = browser
        .login(&login.page(), "owner@example.com", PASSWORD)
        .await;
    assert!(landing.param("code").is_some());
    assert!(world.number(LIMIT).await > 7000);

    // A remembered session stays one, with this realm's limits.
    let browser = Browser::new(app);
    remembered(&world, &browser).await;
    age(3).await;
    let (landing, _) = enter(browser, "none").await;
    assert!(landing.param("code").is_some());
    let kept = "SELECT count(*) FROM hekatekey_sessions s JOIN hekatekey_organizations o \
                USING (org_id) WHERE o.name = 'Beta' AND s.remember_me";
    assert_eq!(world.number(kept).await, 1);
    let rest = world.number(LIMIT).await;
    assert!((60_000..=61_200).contains(&rest), "{rest}");

    // The API's switch follows the same rule.
    let acme = json!({ "organizationId": world.owner.org });
    let switch = |to: Value| send(api.post(app.url("/auth/switch-organization")).json(&to));
    let switched = switch(acme.clone()).await;
    assert_eq!(switched.status, 200, "{}", switched.text);
    age(3).await;
    let refused = switch(json!({ "organizationId": beta })).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    age(1).await;
    let switched = switch(json!({ "organizationId": beta })).await;
    assert_eq!(switched.status, 200, "{}", switched.text);
    let rest = world.number(LIMIT).await;
    assert!((3000..=3600).contains(&rest), "{rest}");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_follows_its_realm() {
    let Some(world) = world("rs_device").await else {
        return;
    };
    world
        .set(
            json!({ "oauth2DeviceCodeLifespan": 300, "oauth2DevicePollingInterval": 7,
                     "accessCodeLifespanLogin": 120, "rememberMe": true,
                     "ssoSessionMaxLifespanRememberMe": 8_000_000 }),
        )
        .await;
    let grant = json!({ "oauth2.device.authorization.grant.enabled": "true" });
    let set = world.set_client(json!({ "attributes": grant })).await;
    assert_eq!(set.status, 204, "{}", set.text);
    let path = "/realms/acme/protocol/openid-connect/auth/device";
    let start = reqwest::Client::new()
        .post(world.app.url(path))
        .basic_auth("web", Some("web-secret"))
        .form(&[("scope", "openid")]);
    let started = send(start).await;
    assert_eq!(started.status, 200, "{}", started.text);
    assert_eq!(started.body["interval"], 7);
    about(&started.body["expires_in"], 300);

    let browser = Browser::new(&world.app);
    let page = started.body["verification_uri_complete"].as_str().unwrap();
    let page = browser.open(page).await.page();
    let code = started.body["user_code"].as_str().unwrap();
    let login = browser.submit(&page, &[("user_code", code)], None).await;
    let allowed = "SELECT extract(epoch FROM expires_at - created_at)::bigint \
                   FROM hekatekey_interactions ORDER BY created_at DESC LIMIT 1";
    let seconds = world.number(allowed).await;
    assert!((60..=120).contains(&seconds), "{seconds}");
    let fields = [
        ("email", "owner@example.com"),
        ("password", PASSWORD),
        ("rememberMe", "on"),
    ];
    let consent = browser.submit(&login.page(), &fields, None).await.page();
    browser.approve(&consent).await;
    // The session signed in with, and the device's.
    let remembered = "SELECT count(*) FROM hekatekey_sessions WHERE remember_me";
    assert_eq!(world.number(remembered).await, 2);
    let tokens = world
        .token(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", started.body["device_code"].as_str().unwrap()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_and_a_link_last_as_the_realm_says() {
    let Some(world) =
        world_with("rs_links", json!({ "publicUrl": "http://id.example.test" })).await
    else {
        return;
    };
    world
        .set(
            json!({ "accessCodeLifespanLogin": 120, "actionTokenGeneratedByUserLifespan": 3000,
                     "actionTokenGeneratedByAdminLifespan": 40_000 }),
        )
        .await;
    world.authorize(&Browser::new(&world.app), "openid").await;
    let allowed = "SELECT extract(epoch FROM expires_at - created_at)::bigint \
                   FROM hekatekey_interactions ORDER BY created_at DESC LIMIT 1";
    let seconds = world.number(allowed).await;
    assert!((60..=120).contains(&seconds), "{seconds}");

    let link = "SELECT COALESCE(max(extract(epoch FROM expires_at - created_at)), 0)::bigint \
                FROM hekatekey_password_resets";
    let sent = |most: i64| {
        let world = &world;
        async move {
            // A link the user asks for is sent in the background.
            let mut seconds = 0;
            for _ in 0..200 {
                seconds = world.number(link).await;
                if seconds > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert!((most - 60..=most).contains(&seconds), "{most}: {seconds}");
            world.sql("DELETE FROM hekatekey_password_resets").await;
        }
    };
    let forgot = |body: Value| {
        let request = reqwest::Client::new().post(world.app.url("/auth/password/forgot"));
        send(request.json(&body))
    };
    let email = "owner@example.com";
    let named = json!({ "email": email, "organizationId": world.owner.org });
    assert_eq!(forgot(named).await.status, 202);
    sent(3000).await;

    let path = format!("/users/{}/execute-actions-email", world.owner.user_id);
    for (query, most) in [("", 40_000), ("?lifespan=200", 200)] {
        let path = format!("{path}{query}");
        let done = world
            .admin(Method::PUT, &path, json!(["UPDATE_PASSWORD"]))
            .await;
        assert_eq!(done.status, 204, "{}", done.text);
        sent(most).await;
    }

    // Without an organization, the shortest of the account's.
    assert_eq!(forgot(json!({ "email": email })).await.status, 202);
    sent(3000).await;
    let created = send(
        world
            .owner
            .api
            .post(world.app.url("/organizations"))
            .json(&json!({ "name": "Beta" })),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let settings = format!(
        "/admin/organizations/{}/settings",
        created.body["organization"]["organizationId"]
            .as_str()
            .unwrap()
    );
    let set = world.owner.api.put(world.app.url(&settings));
    let set = send(set.json(&json!({ "userLinkTtlSeconds": 900 }))).await;
    assert_eq!(set.status, 200, "{}", set.text);
    assert_eq!(forgot(json!({ "email": email })).await.status, 202);
    sent(900).await;
    world.done().await;
}
