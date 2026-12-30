//! A resource-server client introspects an access token only when its client
//! id is in `aud` (`AccessTokenIntrospectionProvider.verifyAudience`).
//! `allow.token.introspection.without.audience.check` stays refused: turning
//! it on does not let that client through. The client the token was issued
//! to may still introspect it.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::{world, World};
use reqwest::Method;
use serde_json::{json, Value};

const SKIP: &str = "allow.token.introspection.without.audience.check";

fn audiences(token: &str) -> Vec<String> {
    match &decode_jwt(token).1["aud"] {
        Value::String(one) => vec![one.clone()],
        Value::Array(many) => many
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn has(audiences: &[String], name: &str) -> bool {
    audiences.iter().any(|one| one == name)
}

async fn introspect(world: &World, client: (&str, &str), token: &str) -> Value {
    let response = reqwest::Client::new()
        .post(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/token/introspect"),
        )
        .basic_auth(client.0, Some(client.1))
        .form(&[("token", token)])
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    assert_eq!(status, 200, "introspection status: {body}");
    body
}

// req: keycloak-introspect-audience
#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_outside_the_audience_cannot_introspect() {
    let Some(world) = world("kc_introspect_audience").await else {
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
    assert_eq!(
        created.status, 201,
        "creating the resource server: {}",
        created.text
    );
    let api = created
        .header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(!api.is_empty(), "the resource server has an id");

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().expect("an access token");
    let named = audiences(access);
    assert!(
        !has(&named, "api"),
        "this token does not name the resource server: {named:?}"
    );

    let denied = introspect(&world, ("api", "api-secret"), access).await;
    assert_eq!(
        denied["active"], false,
        "a client that is not in aud cannot introspect: {denied}"
    );

    let skipped = world
        .admin(
            Method::PUT,
            &format!("/clients/{api}"),
            json!({ "attributes": { SKIP: "true" } }),
        )
        .await;
    assert_eq!(
        skipped.status, 204,
        "storing the skip attribute: {}",
        skipped.text
    );
    let still = introspect(&world, ("api", "api-secret"), access).await;
    assert_eq!(
        still["active"], false,
        "the skip attribute stays refused: {still}"
    );

    let own = introspect(&world, ("web", "web-secret"), access).await;
    assert_eq!(
        own["active"], true,
        "the client the token was issued to may still introspect it: {own}"
    );

    let mapped = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "api",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.client.audience": "api",
                    "access.token.claim": "true"
                }
            }),
        )
        .await;
    assert_eq!(
        mapped.status, 201,
        "adding the audience mapper: {}",
        mapped.text
    );
    let again = world.sign_in(&Browser::new(&world.app), "openid").await;
    let named_access = again["access_token"].as_str().expect("an access token");
    let named_now = audiences(named_access);
    assert!(
        has(&named_now, "api"),
        "the mapper puts the resource server in aud: {named_now:?}"
    );
    let allowed = introspect(&world, ("api", "api-secret"), named_access).await;
    assert_eq!(
        allowed["active"], true,
        "a client named in aud can introspect: {allowed}"
    );

    world.done().await;
}
