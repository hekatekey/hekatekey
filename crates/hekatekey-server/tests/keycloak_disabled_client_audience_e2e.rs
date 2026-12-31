//! `oidc-audience-mapper` adds `included.client.audience` only while that
//! client exists and is enabled. A custom audience does not need a client.
//! Turning the client back on puts it in `aud` again.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-disabled-client-audience
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_client_is_left_out_of_the_audience() {
    let Some(world) = world("kc_disabled_audience").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "api",
                "secret": "api-secret",
                "redirectUris": ["https://api.example.test/callback"]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the audience client");
    let api = created
        .header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(!api.is_empty(), "the audience client has an id");

    let client_audience = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            mapper(
                "api",
                json!({
                    "included.client.audience": "api",
                    "access.token.claim": "true"
                }),
            ),
        )
        .await;
    assert_eq!(
        client_audience.status, 201,
        "mapper for the client audience"
    );
    let custom = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            mapper(
                "billing",
                json!({
                    "included.custom.audience": "https://billing.example.test",
                    "access.token.claim": "true"
                }),
            ),
        )
        .await;
    assert_eq!(custom.status, 201, "mapper for the custom audience");

    let enabled = audiences(&access_token(&world).await);
    assert!(
        has(&enabled, "api"),
        "an enabled client is an audience: {enabled:?}"
    );
    assert!(
        has(&enabled, "https://billing.example.test"),
        "a custom audience is added: {enabled:?}"
    );

    let off = world
        .admin(
            Method::PUT,
            &format!("/clients/{api}"),
            json!({ "enabled": false }),
        )
        .await;
    assert_eq!(off.status, 204, "disabling the audience client");

    let disabled = audiences(&access_token(&world).await);
    assert!(
        !has(&disabled, "api"),
        "a disabled client is not an audience: {disabled:?}"
    );
    assert!(
        has(&disabled, "https://billing.example.test"),
        "a custom audience stays: {disabled:?}"
    );

    let on = world
        .admin(
            Method::PUT,
            &format!("/clients/{api}"),
            json!({ "enabled": true }),
        )
        .await;
    assert_eq!(on.status, 204, "enabling the audience client again");
    let again = audiences(&access_token(&world).await);
    assert!(
        has(&again, "api"),
        "an enabled client is an audience again: {again:?}"
    );

    world.done().await;
}

fn mapper(name: &str, config: Value) -> Value {
    json!({
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": config
    })
}

fn has(audiences: &[String], name: &str) -> bool {
    audiences.iter().any(|one| one == name)
}

fn audiences(token: &str) -> Vec<String> {
    let claims = decode_jwt(token).1;
    match &claims["aud"] {
        Value::String(one) => vec![one.clone()],
        Value::Array(many) => many
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

async fn access_token(world: &World) -> String {
    let browser = Browser::new(&world.app);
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
    tokens.body["access_token"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}
