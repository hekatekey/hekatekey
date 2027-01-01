//! A client's `notBefore` refuses tokens issued earlier, in whole seconds.
//! The same second is still accepted. The token response reports the later
//! of the realm's clock and the client's. An update that omits the field
//! keeps it. `0` clears it, and the token is accepted again.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::time::Duration;

use chrono::Utc;
use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-client-not-before
#[tokio::test(flavor = "multi_thread")]
async fn a_clients_not_before_refuses_tokens_issued_earlier() {
    let Some(world) = world("kc_client_not_before").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let issued = sign_in(&world, &Browser::new(&world.app)).await;
    let iat = number(&payload(&issued.access), "iat");
    let not_before = iat + 1;

    let set = world.set_client(json!({ "notBefore": not_before })).await;
    assert_eq!(set.status, 204, "storing the client's notBefore");

    let info = userinfo(&world, &issued.access).await;
    assert_eq!(
        info.status, 401,
        "userinfo of a token issued before the client's notBefore"
    );
    assert_eq!(info.body["error"], "invalid_token");

    let intro = introspect(&world, &issued.access).await;
    assert_eq!(intro.status, 200, "introspection status");
    assert_eq!(
        intro.body["active"],
        json!(false),
        "introspection of a token issued before the client's notBefore"
    );

    let refreshed = world
        .token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", issued.refresh.as_str()),
        ])
        .await;
    assert_eq!(
        refreshed.status, 400,
        "refresh of a token issued before the client's notBefore"
    );
    assert_eq!(refreshed.body["error"], "invalid_grant");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while Utc::now().timestamp() < not_before {
        assert!(
            std::time::Instant::now() < deadline,
            "the clock did not reach the client's notBefore"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let later = sign_in(&world, &Browser::new(&world.app)).await;
    assert_eq!(
        number(&later.body, "not-before-policy"),
        not_before,
        "not-before-policy is the client's clock"
    );
    let again = userinfo(&world, &later.access).await;
    assert_eq!(again.status, 200, "a token issued at or after notBefore");

    let kept = world.set_client(json!({ "description": "kept" })).await;
    assert_eq!(kept.status, 204, "an update that omits notBefore");
    let shown = client(&world).await;
    assert_eq!(
        shown.body["notBefore"].as_i64(),
        Some(not_before),
        "omitting notBefore keeps it"
    );
    assert_eq!(shown.body["description"], "kept");
    let header = shown.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !header.split(',').any(|field| field.trim() == "notBefore"),
        "notBefore is in force"
    );

    let cleared = world.set_client(json!({ "notBefore": 0 })).await;
    assert_eq!(cleared.status, 204, "clearing notBefore");
    assert_eq!(
        client(&world).await.body["notBefore"].as_i64(),
        Some(0),
        "0 clears notBefore"
    );
    let restored = userinfo(&world, &issued.access).await;
    assert_eq!(
        restored.status, 200,
        "0 means no client clock, so the earlier token is accepted"
    );

    let bad = world.set_client(json!({ "notBefore": -1 })).await;
    assert_eq!(bad.status, 400, "notBefore out of range");
    assert_eq!(
        bad.body["error"],
        "notBefore: seconds since the epoch, or 0 for no limit"
    );

    world.done().await;
}

struct Issued {
    access: String,
    refresh: String,
    body: Value,
}

async fn sign_in(world: &World, browser: &Browser) -> Issued {
    let request = Authorize::new("web", REDIRECT).set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let landing = if let Landing::Page(page) = landing {
        assert!(page.has("input[name=password]"), "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert!(!code.is_empty(), "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status");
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

fn payload(token: &str) -> Value {
    if token.split('.').count() < 2 {
        return Value::Null;
    }
    decode_jwt(token).1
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

async fn client(world: &World) -> Resp {
    let path = format!("/clients/{}", world.client);
    world.admin(Method::GET, &path, Value::Null).await
}
