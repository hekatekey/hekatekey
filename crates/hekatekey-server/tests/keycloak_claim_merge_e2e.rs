//! Keycloak `JsonUtils.mapClaim` promotes a value that is not a collection
//! when a later multivalued write arrives. A hardcoded string written first
//! stays in the set when a user-attribute mapper then writes a list to the
//! same claim. Replacing the string with that list is the gap.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-claim-merge
#[tokio::test(flavor = "multi_thread")]
async fn a_later_multivalued_list_keeps_the_earlier_string() {
    let Some(world) = world("kc_claim_merge").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for (name, mapper, config) in [
        (
            "a-desk",
            "oidc-hardcoded-claim-mapper",
            json!({
                "claim.name": "desk",
                "claim.value": "yes",
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true"
            }),
        ),
        (
            "b-desk",
            "oidc-usermodel-attribute-mapper",
            json!({
                "user.attribute": "desk",
                "claim.name": "desk",
                "jsonType.label": "String",
                "multivalued": "true",
                "access.token.claim": "true"
            }),
        ),
    ] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": mapper,
                    "config": config
                }),
            )
            .await;
        assert_eq!(created.status, 201, "creating {name}: {}", created.text);
    }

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
            json!({ "attributes": { "desk": ["lane"] } }),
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
    let mut desk: Vec<String> = claims["desk"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    desk.sort();
    assert_eq!(
        desk,
        vec!["lane".to_string(), "yes".to_string()],
        "a later list keeps the string already stored: {}",
        claims["desk"]
    );

    world.done().await;
}
