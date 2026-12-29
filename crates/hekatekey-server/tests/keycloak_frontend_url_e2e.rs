//! Realm attribute `frontendUrl` is the issuer base. An https URL, or http
//! on a loopback host, with a host and no userinfo, query, or fragment,
//! replaces the deployment issuer. Discovery `issuer` and the access-token
//! `iss` are `{frontendUrl}/realms/{realm}`, and `token_endpoint` is under
//! that base. A path prefix stays. Blank keeps the deployment issuer.
//! `javascript:`, public http, userinfo, a query, and a fragment are refused
//! on the realm update, and the URL already stored stays.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::decode_jwt;
use testing::realm::{world, World};
use testing::scim::send;

const CUSTOM: &str = "https://login.example.test";
const PREFIXED: &str = "https://login.example.test/auth";
const LOOPBACK: &str = "http://127.0.0.1:9";

// req: keycloak-frontend-url
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_frontend_url_is_the_issuer() {
    let Some(world) = world("kc_frontend_url").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    enable_service_account(&world).await;
    let deployment = issuer_of(&discovery(&world).await);

    let set = world
        .set(json!({ "attributes": { "frontendUrl": CUSTOM } }))
        .await;
    let custom = format!("{CUSTOM}/realms/acme");
    assert_same_issuer(&world, &custom).await;
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "a frontend URL takes effect"
    );

    let _ = world
        .set(json!({ "attributes": { "frontendUrl": PREFIXED } }))
        .await;
    let prefixed = format!("{PREFIXED}/realms/acme");
    assert_same_issuer(&world, &prefixed).await;

    let _ = world
        .set(json!({ "attributes": { "frontendUrl": "  " } }))
        .await;
    assert_same_issuer(&world, &deployment).await;

    let _ = world
        .set(json!({ "attributes": { "frontendUrl": LOOPBACK } }))
        .await;
    let loopback = format!("{LOOPBACK}/realms/acme");
    assert_same_issuer(&world, &loopback).await;
    world.done().await;
}

// req: keycloak-frontend-url
#[tokio::test(flavor = "multi_thread")]
async fn an_unsafe_frontend_url_is_refused() {
    let Some(world) = world("kc_frontend_url_refused").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    enable_service_account(&world).await;
    let _ = world
        .set(json!({ "attributes": { "frontendUrl": CUSTOM } }))
        .await;
    let kept = format!("{CUSTOM}/realms/acme");

    for raw in [
        "javascript:alert(1)",
        "http://login.example.test",
        "https://user:pass@login.example.test",
        "https://login.example.test#fragment",
        "https://login.example.test?from=realm",
    ] {
        let refused = world
            .admin(
                Method::PUT,
                "",
                json!({ "attributes": { "frontendUrl": raw } }),
            )
            .await;
        assert_eq!(refused.status, 400, "refused frontendUrl");
        let error = refused.body["error"].as_str().unwrap_or("");
        assert!(
            error.contains("frontendUrl"),
            "the error names the attribute"
        );
    }

    assert_same_issuer(&world, &kept).await;
    world.done().await;
}

async fn enable_service_account(world: &World) {
    let enabled = world
        .set_client(json!({ "serviceAccountsEnabled": true }))
        .await;
    assert_eq!(enabled.status, 204, "service account");
}

async fn discovery(world: &World) -> Value {
    let url = world
        .app
        .url("/realms/acme/.well-known/openid-configuration");
    let response = send(reqwest::Client::new().get(url)).await;
    assert_eq!(response.status, 200, "discovery");
    response.body
}

fn issuer_of(document: &Value) -> String {
    document["issuer"].as_str().expect("issuer").to_string()
}

async fn assert_same_issuer(world: &World, issuer: &str) {
    let document = discovery(world).await;
    assert_eq!(issuer_of(&document), issuer, "discovery issuer");
    assert_eq!(
        document["token_endpoint"],
        format!("{issuer}/protocol/openid-connect/token"),
        "discovery token endpoint"
    );
    let tokens = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(tokens.status, 200, "client credentials");
    let access = tokens.body["access_token"].as_str().expect("access token");
    assert_eq!(decode_jwt(access).1["iss"], issuer, "access token iss");
}
