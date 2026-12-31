//! Keycloak `isMultivalued` is `"true".equals`. `TRUE` is a single value:
//! only the first user attribute is written. A case-insensitive switch
//! would put both values in a JSON array.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-multivalued-case
#[tokio::test(flavor = "multi_thread")]
async fn a_multivalued_word_other_than_true_is_a_single_value() {
    let Some(world) = world("kc_mv_case").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "rank",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-attribute-mapper",
                "config": {
                    "user.attribute": "rank",
                    "claim.name": "rank",
                    "jsonType.label": "int",
                    "multivalued": "TRUE",
                    "access.token.claim": "true"
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the mapper: {}", created.text);

    let listed = world
        .admin(
            Method::GET,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(listed.status, 200, "listing mappers: {}", listed.text);
    let stored_flag = listed
        .body
        .as_array()
        .and_then(|mappers| mappers.iter().find(|mapper| mapper["name"] == "rank"))
        .map(|mapper| mapper["config"]["multivalued"].clone())
        .unwrap_or(Value::Null);
    assert_eq!(
        stored_flag,
        json!("TRUE"),
        "the stored switch keeps its letters: {stored_flag}"
    );

    let users = world.admin(Method::GET, "/users", Value::Null).await;
    assert_eq!(users.status, 200, "listing users: {}", users.text);
    let owner = users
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
            json!({ "attributes": { "rank": ["8", "9"] } }),
        )
        .await;
    assert_eq!(updated.status, 204, "storing attributes: {}", updated.text);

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
        claims["rank"],
        json!(8),
        "TRUE is not multivalued, so only the first attribute is the claim: {}",
        claims["rank"]
    );

    world.done().await;
}
