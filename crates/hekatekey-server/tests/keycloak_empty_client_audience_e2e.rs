//! Keycloak `AudienceProtocolMapper.setClaim` treats a present
//! `included.client.audience`, including an empty string, as the client id.
//! A missing client adds nothing and does not fall back to
//! `included.custom.audience`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-empty-client-audience
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_client_audience_does_not_use_the_custom_one() {
    let Some(world) = world("kc_empty_aud").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "empty-client",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": "",
                    "included.custom.audience": "https://custom.example.test",
                    "access.token.claim": "true"
                }
            }),
        )
        .await;
    assert_eq!(
        created.status, 201,
        "creating the audience mapper: {}",
        created.text
    );
    let id = created
        .header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(!id.is_empty(), "the mapper has an id");

    let stored = world
        .admin(
            Method::GET,
            &format!("/clients/{}/protocol-mappers/models/{id}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(stored.status, 200, "reading the mapper: {}", stored.text);
    assert_eq!(
        stored.body["config"]["included.client.audience"],
        json!(""),
        "the empty client audience stays stored: {}",
        stored.text
    );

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
    assert_eq!(tokens.status, 200, "token status: {}", tokens.text);
    let access = tokens.body["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let audiences = match &claims["aud"] {
        Value::String(one) => vec![one.clone()],
        Value::Array(many) => many
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    assert!(
        !audiences
            .iter()
            .any(|one| one == "https://custom.example.test"),
        "an empty client audience does not fall back to the custom one: {audiences:?}"
    );

    world.done().await;
}
