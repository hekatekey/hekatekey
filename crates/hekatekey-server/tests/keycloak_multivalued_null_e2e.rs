//! Keycloak `mapAttributeValue` keeps a long or int that does not convert
//! as JSON null inside a multivalued claim. A single-valued claim still
//! omits that value.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-multivalued-null
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_multivalued_number_stays_in_the_list_as_null() {
    let Some(world) = world("kc_mv_null").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for (name, attribute) in [("scores", "scores"), ("gaps", "gaps")] {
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
                        "jsonType.label": "int",
                        "multivalued": "true",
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
                    "scores": ["8", " 7"],
                    "gaps": [" 7"]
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
        stored.body["attributes"]["scores"],
        json!(["8", " 7"]),
        "the leading space stays stored: {}",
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
        claims["scores"],
        json!([8, null]),
        "a value that is not an int stays in the list as null: {}",
        claims["scores"]
    );
    assert_eq!(
        claims["gaps"],
        json!([null]),
        "a multivalued claim of only a bad int is a list of null: {}",
        claims["gaps"]
    );

    world.done().await;
}
