//! A password form and an OTP form complete at different moments. Each AMR
//! reference ages from its own completion. A short max age on the password
//! form drops that reference after the wait, while the OTP reference, completed
//! just now, stays on the access token and the ID token.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::{decode_jwt, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::Stored;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-amr-reference-clock
#[tokio::test(flavor = "multi_thread")]
async fn a_password_reference_ages_from_its_own_completion() {
    let Some(world) = world("kc_amr_clk").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    add_amr(&world).await;
    let secret = enroll_totp(&world).await;
    import_both(&world).await;

    let browser = Browser::new(&world.app);
    let (landing, request) = world.authorize(&browser, "openid").await;
    let mfa = browser
        .login(&landing.page(), "owner@example.com", PASSWORD)
        .await
        .page();
    assert!(
        mfa.url.contains("/login/mfa"),
        "the second step is the OTP form: {}",
        mfa.url
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let code = generate_current_totp_code(&secret, Utc::now() + ChronoDuration::seconds(30))
        .expect("a later totp code");
    let done = browser.submit(&mfa, &[("code", &code)], None).await;
    let tokens = world.redeem(&done, &request).await;
    let access = claim(tokens["access_token"].as_str().unwrap_or(""));
    let id = claim(tokens["id_token"].as_str().unwrap_or(""));
    assert_eq!(
        access,
        json!(["totp"]),
        "the password reference aged out during the wait"
    );
    assert_eq!(
        id,
        json!(["totp"]),
        "the id token drops the same aged password reference"
    );

    world.done().await;
}

async fn enroll_totp(world: &World) -> String {
    let enrolled = world
        .owner
        .api
        .post(world.app.url("/auth/mfa/enroll"))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .expect("enroll");
    assert_eq!(enrolled.status().as_u16(), 200);
    let enrollment: Value = enrolled.json().await.expect("enrollment");
    let secret = enrollment["secret"].as_str().expect("secret").to_string();
    let code = generate_current_totp_code(&secret, Utc::now()).expect("enrollment code");
    let confirmed = world
        .owner
        .api
        .post(world.app.url("/auth/mfa/confirm"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .expect("confirm");
    assert_eq!(confirmed.status().as_u16(), 200, "confirm totp");
    secret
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

async fn import_both(world: &World) {
    let export = json!({
        "realm": "acme",
        "authenticationFlows": [
            {
                "alias": "forms",
                "builtIn": true,
                "topLevel": false,
                "providerId": "basic-flow",
                "authenticationExecutions": [{
                    "authenticator": "auth-username-password-form",
                    "authenticatorConfig": "password-amr",
                    "authenticatorFlow": false,
                    "priority": 10,
                    "requirement": "REQUIRED",
                    "userSetupAllowed": false
                }]
            },
            {
                "alias": "Browser - Conditional 2FA",
                "builtIn": true,
                "topLevel": false,
                "providerId": "basic-flow",
                "authenticationExecutions": [{
                    "authenticator": "auth-otp-form",
                    "authenticatorConfig": "otp-amr",
                    "authenticatorFlow": false,
                    "priority": 10,
                    "requirement": "REQUIRED",
                    "userSetupAllowed": false
                }]
            }
        ],
        "authenticatorConfig": [
            {
                "alias": "password-amr",
                "config": {
                    "default.reference.value": "password",
                    "default.reference.maxAge": "1"
                }
            },
            {
                "alias": "otp-amr",
                "config": {
                    "default.reference.value": "totp",
                    "default.reference.maxAge": "3600"
                }
            }
        ]
    });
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

fn claim(token: &str) -> Value {
    decode_jwt(token)
        .1
        .get("amr")
        .cloned()
        .unwrap_or(Value::Null)
}
