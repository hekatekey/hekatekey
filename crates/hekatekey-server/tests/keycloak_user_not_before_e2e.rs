//! A user's `notBefore` refuses tokens issued earlier, in whole seconds.
//! An import that names the field stores it, including a past clock.
//! Logging the user out sets it to the current second and ends the session.
//! The same second is still accepted. The token response reports the later
//! of the realm's clock, the client's and the user's.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::Utc;
use hekatekey_server::testing::oidc::{Authorize, Browser, Landing};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const PASSWORD: &str = "a long enough password";
/// A clock in 2033. Signing in still issues a token; using it does not.
const FUTURE: i64 = 2_000_000_000;

// req: oidc-user-not-before
#[tokio::test(flavor = "multi_thread")]
async fn a_users_not_before_refuses_tokens_issued_earlier() {
    let Some(world) = world("kc_user_not_before").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let imported = world
        .admin(
            Method::POST,
            "/partialImport",
            json!({
                "ifResourceExists": "SKIP",
                "users": [
                    {
                        "username": "future",
                        "email": "future@example.test",
                        "enabled": true,
                        "notBefore": FUTURE,
                        "credentials": [{ "type": "password", "value": PASSWORD }]
                    },
                    {
                        "username": "past",
                        "email": "past@example.test",
                        "enabled": true,
                        "notBefore": 1,
                        "credentials": [{ "type": "password", "value": PASSWORD }]
                    }
                ]
            }),
        )
        .await;
    assert_eq!(imported.status, 200, "{}", imported.text);

    let future = user_named(&world, "future").await;
    assert_eq!(
        future["notBefore"].as_i64(),
        Some(FUTURE),
        "an imported notBefore is returned"
    );
    let issued = sign_in(&world, "future@example.test").await;
    assert_eq!(
        number(&issued.body, "not-before-policy"),
        FUTURE,
        "not-before-policy is the user's clock"
    );
    let info = userinfo(&world, &issued.access).await;
    assert_eq!(
        info.status, 401,
        "userinfo of a token issued before the user's notBefore"
    );
    assert_eq!(info.body["error"], "invalid_token");
    let intro = introspect(&world, &issued.access).await;
    assert_eq!(intro.status, 200, "introspection status");
    assert_eq!(
        intro.body["active"],
        json!(false),
        "introspection of a token issued before the user's notBefore"
    );
    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", issued.refresh.as_str()),
        ])
        .await;
    assert_eq!(
        refreshed.status, 400,
        "refresh of a token issued before the user's notBefore"
    );
    assert_eq!(refreshed.body["error"], "invalid_grant");

    let past = user_named(&world, "past").await;
    assert_eq!(
        past["notBefore"].as_i64(),
        Some(1),
        "a past notBefore is returned"
    );
    let earlier = sign_in(&world, "past@example.test").await;
    assert_eq!(
        number(&earlier.body, "not-before-policy"),
        1,
        "not-before-policy is the past clock"
    );
    let accepted = userinfo(&world, &earlier.access).await;
    assert_eq!(accepted.status, 200, "a token issued after notBefore");

    let owner = sign_in(&world, "owner@example.com").await;
    assert_eq!(
        number(&owner.body, "not-before-policy"),
        0,
        "a user with no clock adds nothing"
    );
    let owner_info = userinfo(&world, &owner.access).await;
    assert_eq!(owner_info.status, 200, "the owner has no user clock");

    let now = Utc::now().timestamp();
    let id = past["id"].as_str().unwrap();
    let logged_out = world
        .admin(Method::POST, &format!("/users/{id}/logout"), json!({}))
        .await;
    assert_eq!(logged_out.status, 204, "logging the user out");
    let after = user_named(&world, "past").await;
    let clock = after["notBefore"].as_i64().unwrap();
    assert!(
        clock >= now && clock <= Utc::now().timestamp(),
        "logout sets notBefore to the current second, got {clock} from {now}"
    );
    let again = sign_in(&world, "past@example.test").await;
    assert_eq!(
        number(&again.body, "not-before-policy"),
        clock,
        "not-before-policy follows the logout clock"
    );
    let same_second = userinfo(&world, &again.access).await;
    assert_eq!(
        same_second.status, 200,
        "a token from the same second is accepted"
    );

    world.done().await;
}

struct Issued {
    access: String,
    refresh: String,
    body: Value,
}

async fn user_named(world: &World, username: &str) -> Value {
    let listed = world.admin(Method::GET, "/users", Value::Null).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == username)
        .unwrap_or_else(|| panic!("no {username}"))
        .clone()
}

async fn sign_in(world: &World, email: &str) -> Issued {
    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT).set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let landing = if let Landing::Page(page) = landing {
        assert!(page.has("input[name=password]"), "the sign-in page");
        let password = if email == "owner@example.com" {
            hekatekey_server::testing::oidc::PASSWORD
        } else {
            PASSWORD
        };
        browser.login(&page, email, password).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert!(
        !code.is_empty(),
        "authorization returned a code for {email}"
    );
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(
        tokens.status, 200,
        "token status for {email}: {}",
        tokens.text
    );
    let string = |name: &str| {
        tokens
            .body
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    Issued {
        access: string("access_token"),
        refresh: string("refresh_token"),
        body: tokens.body,
    }
}

fn number(body: &Value, name: &str) -> i64 {
    body.get(name)
        .and_then(Value::as_i64)
        .unwrap_or_else(|| panic!("{name} is not a number"))
}

async fn userinfo(world: &World, token: &str) -> Resp {
    send(
        bearer(token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await
}

async fn introspect(world: &World, token: &str) -> Resp {
    send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/token/introspect"),
            )
            .basic_auth("web", Some("web-secret"))
            .form(&[("token", token)]),
    )
    .await
}
