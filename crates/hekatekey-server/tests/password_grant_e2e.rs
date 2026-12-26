//! Keycloak's direct access grants (`grant_type=password`) for a realm's
//! clients, over HTTP.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use chrono::{Duration, Utc};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const EMAIL: &str = "owner@example.com";

async fn grant(world: &World, name: &str, password: &str, more: &[(&str, &str)]) -> Resp {
    let mut form = vec![
        ("grant_type", "password"),
        ("username", name),
        ("password", password),
    ];
    form.extend_from_slice(more);
    world.token(&form).await
}

fn refused(answer: &Resp, status: u16, error: &str, description: &str) {
    assert_eq!(answer.status, status, "{}", answer.text);
    assert_eq!(answer.body["error"], error, "{}", answer.text);
    assert_eq!(answer.body["error_description"], description);
}

async fn enable(world: &World, on: bool) {
    let set = world.set_client(json!({ "directAccessGrantsEnabled": on }));
    let set = set.await;
    assert_eq!(set.status, 204, "{}", set.text);
    let path = format!("/clients/{}", world.client);
    let shown = world.admin(Method::GET, &path, Value::Null).await.body;
    assert_eq!(shown["directAccessGrantsEnabled"], on);
    assert_eq!(shown["standardFlowEnabled"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_exchanges_a_name_and_password_once_enabled() {
    let Some(world) = world("pg_tokens").await else {
        return;
    };
    let not_allowed = "Client not allowed for direct access grants";
    let off = grant(&world, EMAIL, PASSWORD, &[]).await;
    refused(&off, 400, "unauthorized_client", not_allowed);
    enable(&world, true).await;

    let plain = grant(&world, EMAIL, PASSWORD, &[]).await;
    assert_eq!(plain.status, 200, "{}", plain.text);
    assert!(plain.body.get("id_token").is_none());
    let named = json!({ "username": "olga", "email": EMAIL });
    let path = format!("/users/{}", world.owner.user_id);
    assert_eq!(world.admin(Method::PUT, &path, named).await.status, 204);
    let tokens = grant(&world, "OLGA", PASSWORD, &[("scope", "openid profile")]).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let (_, id) = decode_jwt(tokens.body["id_token"].as_str().unwrap());
    assert_eq!(id["preferred_username"], "olga");
    assert_eq!(id["aud"], "web");
    assert_eq!(id["amr"], json!(["pwd"]));
    let refreshed = world.refresh(&tokens.body).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);

    // Offline access keeps no session behind it.
    let sessions = "SELECT count(*) FROM hekatekey_sessions WHERE revoked_at IS NULL";
    let before = world.number(sessions).await;
    let offline = grant(
        &world,
        EMAIL,
        PASSWORD,
        &[("scope", "openid offline_access")],
    );
    let offline = offline.await;
    assert_eq!(offline.status, 200, "{}", offline.text);
    assert_eq!(world.number(sessions).await, before);
    assert_eq!(world.refresh(&offline.body).await.status, 200);

    // Said in the realm's discovery document, and only there.
    let url = "/.well-known/openid-configuration";
    let app = &world.app;
    let supported = |path: String| async move {
        let answer = send(reqwest::Client::new().get(app.url(&path))).await;
        let grants = answer.body["grant_types_supported"].as_array().cloned();
        grants.unwrap().contains(&json!("password"))
    };
    assert!(supported(format!("/realms/acme{url}")).await);
    assert!(!supported(url.to_string()).await);
    let elsewhere = reqwest::Client::new()
        .post(world.app.url("/oauth/token"))
        .basic_auth(&world.client, Some("web-secret"))
        .form(&[
            ("grant_type", "password"),
            ("username", EMAIL),
            ("password", PASSWORD),
        ]);
    let elsewhere = send(elsewhere).await;
    assert_eq!(
        elsewhere.body["error"], "unsupported_grant_type",
        "{}",
        elsewhere.text
    );

    // A client does not give itself the grant.
    let mut metadata = web_client(REDIRECT);
    metadata["grant_types"] = json!(["authorization_code", "password"]);
    let registration = send(
        world
            .owner
            .api
            .post(world.app.url(&format!(
                "/admin/organizations/{}/initial-access-tokens",
                world.owner.org
            )))
            .json(&json!({})),
    )
    .await;
    let token = registration.body["token"]
        .as_str()
        .unwrap_or_else(|| panic!("{}", registration.text));
    let registered = reqwest::Client::new()
        .post(world.app.url("/oauth/register"))
        .bearer_auth(token)
        .json(&metadata);
    let registered = send(registered).await;
    assert_eq!(
        registered.body["error"], "invalid_client_metadata",
        "{}",
        registered.text
    );

    enable(&world, false).await;
    let off = grant(&world, EMAIL, PASSWORD, &[]).await;
    refused(&off, 400, "unauthorized_client", not_allowed);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_wrong_is_answered_as_keycloak_does() {
    let Some(world) = world("pg_refusals").await else {
        return;
    };
    enable(&world, true).await;
    let wrong = "Invalid user credentials";
    for (name, password) in [(EMAIL, "not it"), ("nobody@example.com", PASSWORD)] {
        let answer = grant(&world, name, password, &[]).await;
        refused(&answer, 400, "invalid_grant", wrong);
    }
    let nameless = world.token(&[("grant_type", "password"), ("password", PASSWORD)]);
    refused(
        &nameless.await,
        401,
        "invalid_request",
        "Missing parameter: username",
    );
    let empty = world.token(&[("grant_type", "password"), ("username", EMAIL)]);
    refused(&empty.await, 400, "invalid_grant", wrong);

    // The client first: a wrong secret, a public client, a client whose
    // users are asked.
    let form = [
        ("grant_type", "password"),
        ("username", EMAIL),
        ("password", PASSWORD),
    ];
    let impostor = world.token_as(Some(("web", "guess")), &form).await;
    assert_eq!(impostor.status, 401, "{}", impostor.text);
    let public = json!({
        "clientId": "cli", "publicClient": true, "standardFlowEnabled": false,
        "directAccessGrantsEnabled": true
    });
    let created = world.admin(Method::POST, "/clients", public).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let mut named = form.to_vec();
    named.push(("client_id", "cli"));
    let tokens = world.token_as(None, &named).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let asks = json!({ "consentRequired": true });
    assert_eq!(world.set_client(asks).await.status, 204);
    refused(
        &grant(&world, EMAIL, PASSWORD, &[]).await,
        400,
        "invalid_client",
        "Client requires user consent",
    );
    let asks = json!({ "consentRequired": false });
    assert_eq!(world.set_client(asks).await.status, 204);

    // An expired password is replaced in the browser.
    world
        .set(json!({ "passwordPolicy": "forceExpiredPasswordChange(30)" }))
        .await;
    world
        .sql("UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days'")
        .await;
    refused(
        &grant(&world, EMAIL, PASSWORD, &[]).await,
        400,
        "invalid_grant",
        "Account is not fully set up",
    );
    world.set(json!({ "passwordPolicy": "" })).await;

    // Disabled in the realm is no longer of the realm; disabled everywhere
    // is said once the password is right.
    let ann = json!({
        "username": "ann", "email": "ann@example.com", "enabled": true,
        "credentials": [{ "type": "password", "value": PASSWORD }]
    });
    let created = world.admin(Method::POST, "/users", ann).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let location = created.header("location").unwrap();
    let id = location.rsplit('/').next().unwrap();
    assert_eq!(grant(&world, "ann", PASSWORD, &[]).await.status, 200);
    let operator = &world.owner.api;
    let everywhere = |action: &str| {
        let url = world.app.url(&format!("/admin/users/{id}/{action}"));
        send(operator.post(url))
    };
    assert!(everywhere("disable").await.status < 300);
    let answer = grant(&world, "ann", PASSWORD, &[]).await;
    refused(&answer, 400, "invalid_grant", "Account disabled");
    let answer = grant(&world, "ann", "not it", &[]).await;
    refused(&answer, 400, "invalid_grant", wrong);
    assert!(everywhere("enable").await.status < 300);
    let path = format!("/users/{id}");
    let off = world.admin(Method::PUT, &path, json!({ "enabled": false }));
    assert_eq!(off.await.status, 204);
    let answer = grant(&world, "ann", PASSWORD, &[]).await;
    refused(&answer, 400, "invalid_grant", wrong);

    // The sign-in page's lockout.
    world
        .set(json!({
            "bruteForceProtected": true, "failureFactor": 2, "waitIncrementSeconds": 600,
            "quickLoginCheckMilliSeconds": 0
        }))
        .await;
    for _ in 0..2 {
        grant(&world, EMAIL, "not it", &[]).await;
    }
    refused(
        &grant(&world, EMAIL, PASSWORD, &[]).await,
        400,
        "invalid_grant",
        wrong,
    );
    let login = world
        .owner
        .api
        .post(world.app.url("/auth/login"))
        .json(&json!({ "email": EMAIL, "password": PASSWORD }));
    assert_ne!(send(login).await.status, 200);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_is_asked_for() {
    let Some(world) = world("pg_second_factor").await else {
        return;
    };
    enable(&world, true).await;
    let owner = &world.owner.api;
    let enrolled = owner
        .post(world.app.url("/auth/mfa/enroll"))
        .json(&json!({ "password": PASSWORD }));
    let secret = send(enrolled).await.body["secret"].clone();
    let secret = secret.as_str().unwrap();
    let code = generate_current_totp_code(secret, Utc::now()).unwrap();
    let confirmed = owner
        .post(world.app.url("/auth/mfa/confirm"))
        .json(&json!({ "code": code }));
    assert_eq!(send(confirmed).await.status, 200);

    let wrong = "Invalid user credentials";
    let missing = grant(&world, EMAIL, PASSWORD, &[]).await;
    refused(&missing, 400, "invalid_grant", wrong);
    let guess = grant(&world, EMAIL, PASSWORD, &[("otp", "000000")]).await;
    refused(&guess, 400, "invalid_grant", wrong);
    let status = format!(
        "/attack-detection/brute-force/users/{}",
        world.owner.user_id
    );
    let status = world.admin(Method::GET, &status, Value::Null).await;
    assert_eq!(status.body["numFailures"], 1, "{}", status.text);

    // The one of the enrolment is spent; the next is accepted already.
    let next = generate_current_totp_code(secret, Utc::now() + Duration::seconds(30)).unwrap();
    let scope = ("scope", "openid");
    let tokens = grant(&world, EMAIL, PASSWORD, &[("totp", &next), scope]).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let (_, id) = decode_jwt(tokens.body["id_token"].as_str().unwrap());
    assert_eq!(id["amr"], json!(["pwd", "otp", "mfa"]));
    let again = grant(&world, EMAIL, PASSWORD, &[("totp", &next)]).await;
    refused(&again, 400, "invalid_grant", wrong);
    world.done().await;
}
