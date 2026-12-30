//! A realm file stores `default.reference.value` and `default.reference.maxAge`
//! on an authenticator execution. A password sign-in then issues that
//! reference as `amr` while it is still inside the max age. `-1` is already
//! past, so the claim is an empty list. An import with flows and no reference
//! leaves the token's `pwd`. An otp-only reference does not describe a
//! password sign-in, so that claim is empty too.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::{decode_jwt, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::Stored;
use reqwest::Method;
use serde_json::{json, Value};

const PASSWORD_FORM: &str = "auth-username-password-form";
const OTP_FORM: &str = "auth-otp-form";

// req: oidc-amr-reference
#[tokio::test(flavor = "multi_thread")]
async fn a_password_reference_replaces_amr() {
    let Some(world) = world("kc_amr_ref").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    add_amr(&world).await;

    let plain = issued(&world, &browser).await;
    assert_eq!(plain.0, json!(["pwd"]), "no reference keeps pwd");
    assert_eq!(
        plain.1,
        json!(["pwd"]),
        "no reference keeps pwd on the id token"
    );

    import(&world, PASSWORD_FORM, "password", "120").await;
    let named = issued(&world, &browser).await;
    assert_eq!(
        named.0,
        json!(["password"]),
        "the access token carries the password reference"
    );
    assert_eq!(
        named.1,
        json!(["password"]),
        "the id token carries the password reference"
    );

    import(&world, PASSWORD_FORM, "password", "-1").await;
    let expired = issued(&world, &browser).await;
    assert_eq!(expired.0, json!([]), "a past max age issues an empty amr");
    assert_eq!(
        expired.1,
        json!([]),
        "a past max age issues an empty id amr"
    );

    import(&world, OTP_FORM, "totp", "120").await;
    let other = issued(&world, &browser).await;
    assert_eq!(
        other.0,
        json!([]),
        "a password sign-in does not take the otp reference"
    );

    import_without_reference(&world).await;
    let cleared = issued(&world, &browser).await;
    assert_eq!(
        cleared.0,
        json!(["pwd"]),
        "clearing the reference restores pwd"
    );

    world.done().await;
}

async fn add_amr(world: &World) {
    let path = format!("/clients/{}/protocol-mappers/models", world.client);
    let body = json!({
        "name": "amr",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-amr-mapper",
        "config": {
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "false"
        }
    });
    let made = world.admin(Method::POST, &path, body).await;
    assert_eq!(made.status, 201, "amr mapper create: {}", made.text);
}

async fn import(world: &World, authenticator: &str, reference: &str, max_age: &str) {
    let (flow, alias) = if authenticator == OTP_FORM {
        ("Browser - Conditional 2FA", "otp-amr")
    } else {
        ("forms", "password-amr")
    };
    let export = json!({
        "realm": "acme",
        "authenticationFlows": [{
            "alias": flow,
            "builtIn": true,
            "topLevel": false,
            "providerId": "basic-flow",
            "authenticationExecutions": [{
                "authenticator": authenticator,
                "authenticatorConfig": alias,
                "authenticatorFlow": false,
                "priority": 10,
                "requirement": "REQUIRED",
                "userSetupAllowed": false
            }]
        }],
        "authenticatorConfig": [{
            "alias": alias,
            "config": {
                "default.reference.value": reference,
                "default.reference.maxAge": max_age
            }
        }]
    });
    write_import(world, export).await;
}

async fn import_without_reference(world: &World) {
    let export = json!({
        "realm": "acme",
        "authenticationFlows": [{
            "alias": "forms",
            "builtIn": true,
            "topLevel": false,
            "providerId": "basic-flow",
            "authenticationExecutions": [{
                "authenticator": PASSWORD_FORM,
                "authenticatorFlow": false,
                "priority": 10,
                "requirement": "REQUIRED",
                "userSetupAllowed": false
            }]
        }],
        "authenticatorConfig": []
    });
    write_import(world, export).await;
}

async fn write_import(world: &World, export: Value) {
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        !plan.is_blocked(),
        "the realm file is not blocked: {:?}",
        plan.findings
    );
    let snapshot = SettingsCache::with_storage(&world.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    let importer = world
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    importer.import(&plan, &policy, &run).await.expect("import");
    world
        .app
        .state
        .reload_settings()
        .await
        .expect("reload settings");
}

/// Access-token `amr`, then ID-token `amr`. A cookie from an earlier
/// sign-in comes back as a redirect, which is still that password session.
async fn issued(world: &World, browser: &Browser) -> (Value, Value) {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = if let Landing::Page(page) = landing {
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let tokens = world.redeem(&landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap_or("");
    let id = tokens["id_token"].as_str().unwrap_or("");
    (claim(access), claim(id))
}

fn claim(token: &str) -> Value {
    decode_jwt(token)
        .1
        .get("amr")
        .cloned()
        .unwrap_or(Value::Null)
}
