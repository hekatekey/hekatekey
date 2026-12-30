//! `GET /admin/realms/{realm}/credential-registrators` lists the provider id
//! of each enabled required action that registers a credential.
//!
//! Keycloak walks the realm's required actions in priority order, then by
//! name, and keeps a provider only when it is enabled and implements
//! `CredentialRegistrator`. On this server those are Configure OTP and
//! WebAuthn Register. Update Password, the profile, email verification,
//! terms and delete account stay out even when they are enabled. A disabled
//! registrator is left out. The same priority is broken by the display name.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::realm::world;

const PATH: &str = "/credential-registrators";

// req: keycloak-credential-registrators
#[tokio::test(flavor = "multi_thread")]
async fn enabled_credential_registrators_are_listed() {
    let Some(world) = world("kc_credential_registrators").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // A new realm enables both registrators. Update Password is also enabled
    // and is not one of them, so the list is these two, OTP first (priority 54,
    // then WebAuthn at 80).
    assert_eq!(
        listed(&world).await,
        vec![
            "CONFIGURE_TOTP".to_string(),
            "webauthn-register".to_string()
        ]
    );

    set_enabled(&world, "CONFIGURE_TOTP", false).await;
    assert_eq!(listed(&world).await, vec!["webauthn-register".to_string()]);

    set_enabled(&world, "webauthn-register", false).await;
    assert_eq!(listed(&world).await, Vec::<String>::new());

    // Terms do not register a credential, even after they are turned on.
    set_enabled(&world, "TERMS_AND_CONDITIONS", true).await;
    assert_eq!(listed(&world).await, Vec::<String>::new());
    let password = read(&world, "UPDATE_PASSWORD").await;
    assert_eq!(password["enabled"], true);

    set_enabled(&world, "CONFIGURE_TOTP", true).await;
    assert_eq!(listed(&world).await, vec!["CONFIGURE_TOTP".to_string()]);

    // A lower priority comes first. The same priority follows the name.
    set_enabled(&world, "webauthn-register", true).await;
    set_fields(
        &world,
        "webauthn-register",
        json!({ "priority": 10, "name": "Webauthn Register" }),
    )
    .await;
    assert_eq!(
        listed(&world).await,
        vec![
            "webauthn-register".to_string(),
            "CONFIGURE_TOTP".to_string()
        ]
    );
    set_fields(
        &world,
        "webauthn-register",
        json!({ "priority": 54, "name": "Aaa" }),
    )
    .await;
    assert_eq!(
        listed(&world).await,
        vec![
            "webauthn-register".to_string(),
            "CONFIGURE_TOTP".to_string()
        ]
    );
    set_fields(&world, "webauthn-register", json!({ "name": "Zzz" })).await;
    assert_eq!(
        listed(&world).await,
        vec![
            "CONFIGURE_TOTP".to_string(),
            "webauthn-register".to_string()
        ]
    );

    world.done().await;
}

async fn listed(world: &testing::realm::World) -> Vec<String> {
    let response = world.admin(Method::GET, PATH, Value::Null).await;
    assert_eq!(response.status, 200, "{}", response.text);
    response
        .body
        .as_array()
        .unwrap_or_else(|| panic!("not a list: {}", response.text))
        .iter()
        .map(|id| id.as_str().unwrap().to_string())
        .collect()
}

async fn read(world: &testing::realm::World, alias: &str) -> Value {
    let path = format!("/authentication/required-actions/{alias}");
    let response = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(response.status, 200, "{}", response.text);
    response.body
}

async fn set_enabled(world: &testing::realm::World, alias: &str, enabled: bool) {
    let mut body = read(world, alias).await;
    body["enabled"] = json!(enabled);
    write(world, alias, body).await;
}

async fn set_fields(world: &testing::realm::World, alias: &str, patch: Value) {
    let mut body = read(world, alias).await;
    let fields = patch.as_object().unwrap();
    for (name, value) in fields {
        body[name] = value.clone();
    }
    write(world, alias, body).await;
}

async fn write(world: &testing::realm::World, alias: &str, body: Value) {
    let path = format!("/authentication/required-actions/{alias}");
    let response = world.admin(Method::PUT, &path, body).await;
    assert_eq!(response.status, 204, "{}", response.text);
}
