//! Keycloak's claims-parameter mappers (`OIDCAdvancedRequestParamsTest`
//! `processClaimsRequestParamSupported`, `ClaimsParameterTokenMapper`,
//! `ClaimsParameterWithValueIdTokenMapper`).
//!
//! A standard claim from the `claims` parameter is issued only when
//! `oidc-claims-param-token-mapper` runs and `essential` is boolean true.
//! `oidc-claims-param-value-idtoken-mapper` copies an essential string
//! `value` onto the ID token. The `access_token` member adds nothing.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

const ASKED: &str = r#"{
  "id_token": {
    "email": {"essential": true},
    "preferred_username": {"essential": true},
    "family_name": {"essential": false},
    "given_name": {"wesentlich": true},
    "name": {"essential": true},
    "openbanking_intent_id": {"essential": true, "value": "urn:intent:1"},
    "test_claim": {"essential": true}
  },
  "userinfo": {
    "preferred_username": {"essential": false},
    "family_name": {"essential": true},
    "given_name": {"essential": true}
  },
  "access_token": {
    "name": {"essential": true},
    "family_name": {"essential": true},
    "given_name": {"essential": true},
    "preferred_username": {"essential": true}
  }
}"#;

const ACCESS_ONLY: &str = r#"{
  "id_token": {"test_claim": {"essential": true}},
  "access_token": {
    "email": {"essential": true},
    "preferred_username": {"essential": true},
    "family_name": {"essential": true},
    "given_name": {"essential": true},
    "name": {"essential": true}
  }
}"#;

// req: keycloak-claims-param
#[tokio::test(flavor = "multi_thread")]
async fn essential_claims_follow_the_claims_parameter_mappers() {
    let Some(world) = world("kc_claims_param").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let named = world
        .admin(
            Method::PUT,
            &format!("/users/{}", world.owner.user_id),
            json!({ "firstName": "Ada", "lastName": "Lovelace" }),
        )
        .await;
    assert_eq!(named.status, 204, "{}", named.text);

    drop_default_scope(&world, "profile").await;
    add_mapper(
        &world,
        json!({
            "name": "claims parameter",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-claims-param-token-mapper",
            "config": { "id.token.claim": "true" }
        }),
    )
    .await;
    add_mapper(
        &world,
        json!({
            "name": "intent",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-claims-param-value-idtoken-mapper",
            "config": {
                "claim.name": "openbanking_intent_id",
                "id.token.claim": "true"
            }
        }),
    )
    .await;

    let issued = sign_in(&world, ASKED).await;
    let id_token = decode_jwt(issued["id_token"].as_str().unwrap()).1;
    let access = decode_jwt(issued["access_token"].as_str().unwrap()).1;
    let info = userinfo(&world, issued["access_token"].as_str().unwrap()).await;

    assert!(
        info.get("preferred_username").is_none(),
        "userinfo kept preferred_username when essential was false: {info}"
    );
    assert!(
        id_token.get("family_name").is_none(),
        "the ID token kept family_name when essential was false: {id_token}"
    );
    assert!(
        id_token.get("given_name").is_none(),
        "the ID token kept given_name without a boolean essential: {id_token}"
    );
    assert_eq!(id_token["name"], "Ada Lovelace", "{id_token}");
    assert!(id_token["preferred_username"].is_string(), "{id_token}");
    assert_eq!(id_token["email"], "owner@example.com", "{id_token}");
    assert_eq!(
        id_token["openbanking_intent_id"], "urn:intent:1",
        "{id_token}"
    );
    assert!(id_token.get("test_claim").is_none(), "{id_token}");

    assert_eq!(info["family_name"], "Lovelace", "{info}");
    assert_eq!(info["given_name"], "Ada", "{info}");
    assert!(info.get("name").is_none(), "{info}");
    assert_eq!(info["email"], "owner@example.com", "{info}");
    assert!(info.get("openbanking_intent_id").is_none(), "{info}");

    for claim in ["family_name", "given_name", "name", "openbanking_intent_id"] {
        assert!(access.get(claim).is_none(), "{claim} in {access}");
    }

    let issued = sign_in(&world, ACCESS_ONLY).await;
    let id_token = decode_jwt(issued["id_token"].as_str().unwrap()).1;
    let info = userinfo(&world, issued["access_token"].as_str().unwrap()).await;
    for claims in [&id_token, &info] {
        for claim in ["preferred_username", "family_name", "given_name", "name"] {
            assert!(
                claims.get(claim).is_none(),
                "{claim} came from the access_token member: {claims}"
            );
        }
        assert_eq!(claims["email"], "owner@example.com", "{claims}");
        assert!(claims.get("test_claim").is_none(), "{claims}");
    }

    world.done().await;
}

async fn drop_default_scope(world: &World, name: &str) {
    let scopes = world
        .admin(Method::GET, "/client-scopes", Value::Null)
        .await;
    assert_eq!(scopes.status, 200, "{}", scopes.text);
    let id = scopes
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["name"] == name)
        .unwrap_or_else(|| panic!("no client scope {name}: {}", scopes.body))["id"]
        .as_str()
        .unwrap();
    let gone = world
        .admin(
            Method::DELETE,
            &format!("/clients/{}/default-client-scopes/{id}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(gone.status, 204, "{}", gone.text);
}

async fn add_mapper(world: &World, body: Value) {
    let made = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            body,
        )
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
}

async fn sign_in(world: &World, claims: &str) -> Value {
    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("claims", claims);
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await;
    let landing = browser
        .login(&login.page(), "owner@example.com", PASSWORD)
        .await;
    world.redeem(&landing, &request).await
}

async fn userinfo(world: &World, access_token: &str) -> Value {
    let info = send(
        bearer(access_token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await;
    assert_eq!(info.status, 200, "{}", info.text);
    info.body
}
