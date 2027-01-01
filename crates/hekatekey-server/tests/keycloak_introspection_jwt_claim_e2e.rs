//! `client.introspection.response.allow.jwt.claim.enabled`. When it is
//! exactly `true` and `Accept` is exactly `application/jwt`, introspection
//! of an active access token stays `application/json` and adds `jwt`: the
//! access token the caller already presented. Any other value, any other
//! Accept, a refresh token and an inactive token omit `jwt`. RFC 9701
//! (`Accept: application/token-introspection+jwt`) is unchanged.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::App;

use serde_json::{json, Value};

const ATTRIBUTE: &str = "client.introspection.response.allow.jwt.claim.enabled";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (opened, request) = world.authorize(browser, "openid").await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    assert!(answer.body["access_token"].is_string());
    assert!(answer.body["id_token"].is_string());
    answer.body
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

fn set_attribute(value: &str) -> Value {
    json!({ "attributes": { ATTRIBUTE: value } })
}

// req: keycloak-introspection-jwt-claim
#[tokio::test(flavor = "multi_thread")]
async fn introspection_adds_the_presented_access_token_as_jwt() {
    let Some(world) = world("kc_introspect_jwt_claim").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let turned_on = world.set_client(set_attribute("true")).await;
    assert_eq!(turned_on.status, 204, "{}", error_of(&turned_on.body));

    let browser = Browser::new(&world.app);
    let tokens = sign_in(&world, &browser).await;
    let access = tokens["access_token"].as_str().unwrap();
    let (status, content_type, raw) = introspect(&world.app, access, "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert!(
        content_type.starts_with("application/json"),
        "the response stays JSON: {content_type}"
    );
    assert_eq!(body["active"], true);
    assert!(
        body["jwt"].as_str().is_some_and(|jwt| !jwt.is_empty()),
        "Accept application/jwt on an active access token includes jwt"
    );
    let jwt_claims = verify_with_jwks(&world.app, body["jwt"].as_str().unwrap()).await;
    let access_claims = verify_with_jwks(&world.app, access).await;
    assert_eq!(jwt_claims["sub"], access_claims["sub"]);
    assert_eq!(jwt_claims["exp"], access_claims["exp"]);
    assert_eq!(jwt_claims["jti"], access_claims["jti"]);

    let (status, content_type, raw) = introspect(&world.app, access, "application/json").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert!(content_type.starts_with("application/json"));
    assert_eq!(body["active"], true);
    assert!(
        body.get("jwt").is_none(),
        "Accept application/json omits jwt"
    );

    let (status, content_type, raw) =
        introspect(&world.app, access, "application/token-introspection+jwt").await;
    assert_eq!(status, 200);
    assert!(
        content_type.starts_with("application/token-introspection+jwt"),
        "RFC 9701 stays a signed introspection JWT: {content_type}"
    );
    let signed = verify_with_jwks(&world.app, &raw).await;
    assert_eq!(signed["token_introspection"]["active"], true);
    assert!(signed["token_introspection"].get("jwt").is_none());

    let (status, _, raw) = introspect(&world.app, "not-a-token", "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert_eq!(body["active"], false);
    assert!(body.get("jwt").is_none(), "an inactive token has no jwt");

    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    let (status, content_type, raw) = introspect(&world.app, refresh, "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert!(content_type.starts_with("application/json"));
    assert_eq!(body["active"], true);
    assert!(
        body.get("jwt").is_none(),
        "a refresh token has no jwt claim"
    );

    let updated = world.set_client(set_attribute("TRUE")).await;
    assert_eq!(updated.status, 204, "{}", error_of(&updated.body));
    let (status, _, raw) = introspect(&world.app, access, "application/jwt").await;
    let body = json_of(&raw);
    assert_eq!(status, 200, "{}", error_of(&body));
    assert_eq!(body["active"], true);
    assert!(
        body["jwt"].is_string(),
        "\"TRUE\" matches Boolean.parseBoolean and includes jwt"
    );

    for value in ["yes", "false", ""] {
        let updated = world.set_client(set_attribute(value)).await;
        assert_eq!(updated.status, 204, "{}", error_of(&updated.body));
        let (status, _, raw) = introspect(&world.app, access, "application/jwt").await;
        let body = json_of(&raw);
        assert_eq!(status, 200, "{}", error_of(&body));
        assert_eq!(body["active"], true);
        assert!(
            body.get("jwt").is_none(),
            "{value:?} is not true, so jwt is omitted"
        );
    }

    let warned = turned_on
        .header("hekatekey-without-effect")
        .unwrap_or_default();
    assert!(
        !warned
            .split(',')
            .any(|item| item.trim() == format!("attributes.{ATTRIBUTE}")),
        "the jwt claim attribute is applied: {warned}"
    );
    world.done().await;
}
