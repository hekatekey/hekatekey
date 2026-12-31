//! Keycloak `Long.valueOf` and `Integer.valueOf` do not trim. A user
//! attribute whose long or int value has a leading or trailing space is
//! stored and left off the access token.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-padded-number
#[tokio::test(flavor = "multi_thread")]
async fn a_padded_number_is_left_off_the_token() {
    let Some(world) = world("kc_padded_num").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for (name, attribute, json_type) in [
        ("count", "count", "int"),
        ("level", "level", "int"),
        ("badge", "badge", "long"),
    ] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usermodel-attribute-mapper",
                    "config": {
                        "user.attribute": attribute,
                        "claim.name": name,
                        "jsonType.label": json_type,
                        "access.token.claim": "true"
                    }
                }),
            )
            .await;
        assert_eq!(
            created.status, 201,
            "creating the {name} mapper: {}",
            created.text
        );
    }

    let listed = world.admin(Method::GET, "/users", Value::Null).await;
    assert_eq!(listed.status, 200, "listing users: {}", listed.text);
    let owner = listed
        .body
        .as_array()
        .and_then(|users| {
            users
                .iter()
                .find(|user| user["email"] == "owner@example.com")
        })
        .expect("the owner is a realm user");
    let id = owner["id"].as_str().unwrap_or_default();
    assert!(!id.is_empty(), "the owner has an id");

    let updated = world
        .admin(
            Method::PUT,
            &format!("/users/{id}"),
            json!({
                "attributes": {
                    "count": ["8"],
                    "level": [" 7"],
                    "badge": ["9 "]
                }
            }),
        )
        .await;
    assert_eq!(updated.status, 204, "storing attributes: {}", updated.text);

    let stored = world
        .admin(Method::GET, &format!("/users/{id}"), Value::Null)
        .await;
    assert_eq!(stored.status, 200, "reading the user: {}", stored.text);
    assert_eq!(
        stored.body["attributes"]["level"],
        json!([" 7"]),
        "the leading space stays stored: {}",
        stored.text
    );
    assert_eq!(
        stored.body["attributes"]["badge"],
        json!(["9 "]),
        "the trailing space stays stored: {}",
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
    assert_eq!(
        claims["count"],
        json!(8),
        "an unpadded int is the number: {}",
        tokens.text
    );
    assert!(
        claims.get("level").is_none(),
        "a leading space is not an int: {}",
        claims["level"]
    );
    assert!(
        claims.get("badge").is_none(),
        "a trailing space is not a long: {}",
        claims["badge"]
    );

    world.done().await;
}
