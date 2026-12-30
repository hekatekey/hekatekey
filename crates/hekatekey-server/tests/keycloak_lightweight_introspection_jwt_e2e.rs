//! With `client.introspection.response.allow.jwt.claim.enabled` exactly
//! `true` and `Accept` exactly `application/jwt`, an ordinary access token's
//! introspection `jwt` is the presented token. A lightweight access token's
//! `jwt` is signed again and carries the introspection claims that token
//! left out (`lightweight.claim` off, `introspection.token.claim` on).
//! `sub`, `exp` and `jti` stay. The response stays `application/json`.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, verify_with_jwks, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::App;
use reqwest::Method;
use serde_json::{json, Value};

const USE_LIGHTWEIGHT: &str = "client.use.lightweight.access.token.enabled";
const JWT_CLAIM: &str = "client.introspection.response.allow.jwt.claim.enabled";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn dept() -> Value {
    json!({
        "name": "dept",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {
            "claim.name": "dept",
            "claim.value": "ops",
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "userinfo.token.claim": "false",
            "introspection.token.claim": "true",
            "lightweight.claim": "false"
        }
    })
}

fn attributes(lightweight: Option<&str>) -> Value {
    let mut attributes = serde_json::Map::new();
    attributes.insert(JWT_CLAIM.to_string(), json!("true"));
    if let Some(lightweight) = lightweight {
        attributes.insert(USE_LIGHTWEIGHT.to_string(), json!(lightweight));
    }
    json!({ "attributes": attributes })
}

async fn add_dept(world: &World) {
    let made = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            dept(),
        )
        .await;
    assert_eq!(made.status, 201, "mapper status {}", made.status);
}

async fn sign_in(world: &World, browser: &Browser) -> String {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = if let Landing::Page(page) = landing {
        assert_eq!(page.has("input[name=password]"), true, "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    tokens.body["access_token"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

async fn introspect(app: &App, token: &str, accept: &str) -> (u16, String, String) {
    let response = reqwest::Client::new()
        .post(format!(
            "{}/realms/acme/protocol/openid-connect/token/introspect",
            app.base
        ))
        .basic_auth("web", Some("web-secret"))
        .header(reqwest::header::ACCEPT, accept)
        .form(&[("token", token)])
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = response.text().await.unwrap();
    (status, content_type, raw)
}

fn json_of(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

fn has_dept(token: &str) -> bool {
    decode_jwt(token).1.get("dept").is_some()
}

// req: keycloak-lightweight-introspection-jwt
#[tokio::test(flavor = "multi_thread")]
async fn lightweight_introspection_jwt_carries_the_omitted_claim() {
    let Some(world) = world("kc_lw_intro_jwt").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    add_dept(&world).await;
    let turned_on = world.set_client(attributes(None)).await;
    assert_eq!(turned_on.status, 204, "{}", error_of(&turned_on.body));

    let browser = Browser::new(&world.app);
    let regular = sign_in(&world, &browser).await;
    assert_eq!(has_dept(&regular), true, "dept is on a normal access token");
    let (status, content_type, raw) = introspect(&world.app, &regular, "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert!(
        content_type.starts_with("application/json"),
        "the response stays JSON: {content_type}"
    );
    assert_eq!(body["active"], true);
    assert_eq!(body.get("dept").and_then(Value::as_str), Some("ops"));
    let jwt = body["jwt"].as_str().expect("jwt on an active access token");
    assert_eq!(
        jwt, regular,
        "an ordinary access token's jwt is the presented token"
    );

    let enabled = world.set_client(attributes(Some("True"))).await;
    assert_eq!(enabled.status, 204, "{}", error_of(&enabled.body));
    let light = sign_in(&world, &browser).await;
    assert_eq!(
        has_dept(&light),
        false,
        "the lightweight access token drops dept"
    );
    let (status, content_type, raw) = introspect(&world.app, &light, "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert!(
        content_type.starts_with("application/json"),
        "the response stays JSON: {content_type}"
    );
    assert_eq!(body["active"], true);
    assert_eq!(
        body.get("dept").and_then(Value::as_str),
        Some("ops"),
        "the JSON body keeps dept"
    );
    let jwt = body["jwt"]
        .as_str()
        .expect("jwt on a lightweight access token");
    let jwt_claims = verify_with_jwks(&world.app, jwt).await;
    let access_claims = verify_with_jwks(&world.app, &light).await;
    assert_eq!(
        jwt_claims["dept"],
        json!("ops"),
        "the signed jwt carries the claim the lightweight access token left out"
    );
    assert_eq!(jwt_claims["sub"], access_claims["sub"]);
    assert_eq!(jwt_claims["exp"], access_claims["exp"]);
    assert_eq!(jwt_claims["jti"], access_claims["jti"]);
    assert_ne!(
        jwt, light,
        "a lightweight jwt is signed again, not the presented token"
    );
    world.done().await;
}
