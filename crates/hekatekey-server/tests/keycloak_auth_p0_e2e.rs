//! Keycloak P0 self-registration, mandatory MFA, UPDATE_EMAIL and
//! authentication-flow administration over real HTTP.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, CosePublicKey, FLAG_ATTESTED_CREDENTIAL_DATA,
    FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::oidc::{signup, Authorize, Browser};
use hekatekey_server::testing::realm::{world, world_mailing, REDIRECT};
use hekatekey_server::testing::Stored as _;
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn registration_request(world: &hekatekey_server::testing::realm::World) -> String {
    Authorize::new("web", REDIRECT)
        .url(&world.app.url("/realms/acme"))
        .replace(
            "/oauth/authorize?",
            "/protocol/openid-connect/registrations?",
        )
}

#[tokio::test(flavor = "multi_thread")]
async fn self_registration_honors_realm_policy_csrf_and_email_as_username() {
    let Some(world) = world("kc_p0_registration").await else {
        return;
    };
    let browser = Browser::new(&world.app);
    let url = registration_request(&world);

    let refused = browser.open(&url).await.page();
    assert!(refused.has("#error"), "{}", refused.body);

    let set = world
        .set(json!({
            "registrationAllowed": true,
            "registrationEmailAsUsername": true,
            "passwordPolicy": "length(16)"
        }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);
    let page = browser.open(&url).await.page();
    assert!(page.has("#register-submit"), "{}", page.body);
    assert!(!page.has("input[name=username]"), "email is the username");
    assert!(page.attr("input[name=csrf]", "value").is_some());

    let action = page.attr("form", "action").unwrap();
    let bad_csrf = browser
        .post_form(
            &action,
            &[
                (
                    "interaction".into(),
                    page.attr("input[name=interaction]", "value").unwrap(),
                ),
                ("csrf".into(), "wrong".into()),
                ("email".into(), "ada@example.com".into()),
                ("password".into(), "correct horse battery staple".into()),
                (
                    "password-confirm".into(),
                    "correct horse battery staple".into(),
                ),
            ],
        )
        .await;
    assert_eq!(bad_csrf.status, 400);

    signup(&world.app, "outsider@example.com", "Globex").await;
    let foreign = browser
        .submit(
            &page,
            &[
                ("email", "outsider@example.com"),
                ("password", "attacker-password-123"),
                ("password-confirm", "attacker-password-123"),
            ],
            None,
        )
        .await;
    assert!(
        foreign.param("code").is_none(),
        "no session for an existing account"
    );
    let foreign = foreign.page();
    assert!(foreign.has("#register-error"), "{}", foreign.body);

    let landing = browser
        .submit(
            &page,
            &[
                ("email", "ada@example.com"),
                ("firstName", "Ada"),
                ("lastName", "Lovelace"),
                ("password", "correct horse battery staple"),
                ("password-confirm", "correct horse battery staple"),
            ],
            None,
        )
        .await;
    assert!(
        landing.param("code").is_some(),
        "registration did not finish"
    );

    let users = world.admin(Method::GET, "/users", Value::Null).await;
    assert_eq!(users.status, 200, "{}", users.text);
    let ada = users
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["email"] == "ada@example.com")
        .expect("the registered user");
    assert_eq!(ada["username"], "ada@example.com");
    assert_eq!(ada["requiredActions"], json!([]));
    assert!(!users
        .body
        .as_array()
        .unwrap()
        .iter()
        .any(|user| user["email"] == "outsider@example.com"));

    let second = Browser::new(&world.app);
    let page = second.open(&url).await.page();
    let duplicate = second
        .submit(
            &page,
            &[
                ("email", "ada@example.com"),
                ("password", "correct horse battery staple"),
                ("password-confirm", "correct horse battery staple"),
            ],
            None,
        )
        .await
        .page();
    assert!(duplicate.has("#register-error"), "{}", duplicate.body);
    assert!(
        !duplicate.body.contains("already"),
        "no account enumeration"
    );

    let page = second.open(&url).await.page();
    let weak = second
        .submit(
            &page,
            &[
                ("email", "bob@example.com"),
                ("password", "short"),
                ("password-confirm", "short"),
            ],
            None,
        )
        .await
        .page();
    assert!(weak.has("#register-error"), "{}", weak.body);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_with_verify_email_stops_before_the_authorization_code() {
    let mailer = CapturingMailer::new();
    let Some(world) =
        world_mailing("kc_p0_registration_verify", json!({}), Some(mailer.clone())).await
    else {
        return;
    };
    world
        .set(json!({ "registrationAllowed": true, "verifyEmail": true }))
        .await;
    let browser = Browser::new(&world.app);
    let page = browser.open(&registration_request(&world)).await.page();
    let landing = browser
        .submit(
            &page,
            &[
                ("username", "ada"),
                ("email", "ada@example.com"),
                ("password", "correct horse battery staple"),
                ("password-confirm", "correct horse battery staple"),
            ],
            None,
        )
        .await;
    let page = landing.page();
    assert!(
        page.has("#kc-action[data-action=VERIFY_EMAIL]"),
        "{}",
        page.body
    );
    assert!(mailer
        .sent
        .lock()
        .unwrap()
        .iter()
        .any(|message| message.to == "ada@example.com"));
    world.done().await;
}

async fn user(world: &hekatekey_server::testing::realm::World, username: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": format!("{username}@example.com"),
                "enabled": true,
                "emailVerified": true,
                "credentials": [{"type": "password", "value": "correct horse battery staple"}],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn browser_executions(world: &hekatekey_server::testing::realm::World) -> Value {
    let response = world
        .admin(
            Method::GET,
            "/authentication/flows/browser/executions",
            Value::Null,
        )
        .await;
    assert_eq!(response.status, 200, "{}", response.text);
    response.body
}

async fn require_mfa(world: &hekatekey_server::testing::realm::World, requirement: &str) {
    let executions = browser_executions(world).await;
    let mut execution = executions
        .as_array()
        .unwrap()
        .iter()
        .find(|execution| execution["providerId"] == "auth-otp-form")
        .unwrap()
        .clone();
    execution["requirement"] = json!(requirement);
    let response = world
        .admin(
            Method::PUT,
            "/authentication/flows/browser/executions",
            execution,
        )
        .await;
    assert_eq!(response.status, 204, "{}", response.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn authentication_flow_admin_crud_and_execution_requirements_work() {
    let Some(world) = world("kc_p0_flows").await else {
        return;
    };
    let list = world
        .admin(Method::GET, "/authentication/flows", Value::Null)
        .await;
    assert_eq!(list.status, 200, "{}", list.text);
    for alias in [
        "browser",
        "registration",
        "direct grant",
        "reset credentials",
        "clients",
    ] {
        assert!(list
            .body
            .as_array()
            .unwrap()
            .iter()
            .any(|flow| flow["alias"] == alias));
    }
    let realm = world.realm().await;
    assert_eq!(
        realm["authenticationFlows"].as_array().map_or(0, Vec::len),
        0
    );

    let created = world
        .admin(
            Method::POST,
            "/authentication/flows",
            json!({"alias": "custom-browser", "description": "Custom sign-in"}),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let path = format!("/authentication/flows/{id}");
    let read = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(read.status, 200, "{}", read.text);
    assert_eq!(read.body["builtIn"], false);
    let updated = world
        .admin(
            Method::PUT,
            &path,
            json!({"alias": "custom-browser", "description": "Updated"}),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    assert_eq!(
        world.admin(Method::GET, &path, Value::Null).await.body["description"],
        "Updated"
    );
    assert_eq!(
        world.admin(Method::DELETE, &path, Value::Null).await.status,
        204
    );
    assert_eq!(
        world.admin(Method::GET, &path, Value::Null).await.status,
        404
    );
    let invalid_flow = world
        .admin(
            Method::POST,
            "/authentication/flows",
            json!({
                "alias": "invalid-flow",
                "authenticationExecutions": [{
                    "providerId": "auth-otp-form",
                    "requirement": "INVALID",
                }],
            }),
        )
        .await;
    assert_eq!(invalid_flow.status, 400, "{}", invalid_flow.text);

    let executions = browser_executions(&world).await;
    let otp_id = executions
        .as_array()
        .unwrap()
        .iter()
        .find(|execution| execution["providerId"] == "auth-otp-form")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let by_id = world
        .admin(
            Method::PUT,
            "/authentication/flows/browser/executions",
            json!({ "id": otp_id, "requirement": "DISABLED" }),
        )
        .await;
    assert_eq!(by_id.status, 204, "{}", by_id.text);
    let updated_execs = browser_executions(&world).await;
    assert!(updated_execs
        .as_array()
        .unwrap()
        .iter()
        .any(|execution| execution["id"] == otp_id && execution["requirement"] == "DISABLED"));

    require_mfa(&world, "REQUIRED").await;
    let document = world
        .db
        .storage()
        .keycloak
        .as_ref()
        .unwrap()
        .realm_document(world.owner.org.parse().unwrap())
        .await
        .unwrap();
    let flows = document["authenticationFlows"].as_array().unwrap();
    let browser = flows
        .iter()
        .find(|flow| flow["alias"] == "browser")
        .unwrap();
    assert!(browser["authenticationExecutions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|execution| {
            execution["providerId"] == "auth-otp-form" && execution["requirement"] == "REQUIRED"
        }));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mandatory_browser_mfa_forces_totp_enrollment_and_then_a_second_factor() {
    let Some(world) = world("kc_p0_mandatory_totp").await else {
        return;
    };
    user(&world, "ada").await;
    require_mfa(&world, "REQUIRED").await;
    let browser = Browser::new(&world.app);
    let (login, request) = world.authorize(&browser, "openid").await;
    let action = browser
        .login(
            &login.page(),
            "ada@example.com",
            "correct horse battery staple",
        )
        .await
        .page();
    assert!(
        action.has("#kc-action[data-action=CONFIGURE_TOTP]"),
        "{}",
        action.body
    );
    assert!(action.location().is_none() || !action.url.starts_with(REDIRECT));
    let secret = action.text("#totp-secret").unwrap();
    let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();
    let landing = browser.submit(&action, &[("totp", &code)], None).await;
    assert!(landing.param("code").is_some(), "enrollment did not finish");
    let tokens = world.redeem(&landing, &request).await;
    assert!(tokens["access_token"].is_string());

    let again = Browser::new(&world.app);
    let (login, request) = world.authorize(&again, "openid").await;
    let mfa = again
        .login(
            &login.page(),
            "ada@example.com",
            "correct horse battery staple",
        )
        .await
        .page();
    assert!(mfa.has("input[name=code]"), "{}", mfa.body);
    let next_step = chrono::Utc::now() + chrono::Duration::seconds(30);
    let code = generate_current_totp_code(secret.trim(), next_step).unwrap();
    let landing = again.submit(&mfa, &[("code", &code)], None).await;
    assert!(
        landing.param("code").is_some(),
        "second factor did not finish"
    );
    world.redeem(&landing, &request).await;
    world.done().await;
}

struct VirtualPasskey {
    credential_id: Vec<u8>,
    key: EcdsaKeyPair,
}

impl VirtualPasskey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref()).unwrap();
        let mut credential_id = vec![0; 32];
        OsRng.fill_bytes(&mut credential_id);
        Self { credential_id, key }
    }

    fn registration(&self, rp_id: &str, origin: &str, challenge: &str) -> (String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.create", "challenge": challenge, "origin": origin,
        }))
        .unwrap();
        let public = self.key.public_key().as_ref();
        let cose = encode_cose_public_key(&CosePublicKey::Es256 {
            x: public[1..33].try_into().unwrap(),
            y: public[33..65].try_into().unwrap(),
        });
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(
            FLAG_USER_PRESENT
                | FLAG_USER_VERIFIED
                | FLAG_BACKUP_ELIGIBLE
                | FLAG_BACKUP_STATE
                | FLAG_ATTESTED_CREDENTIAL_DATA,
        );
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0x22; 16]);
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose);
        let attestation = cbor::encode(&cbor::CborValue::Map(vec![
            (
                cbor::CborValue::Text("fmt".into()),
                cbor::CborValue::Text("none".into()),
            ),
            (
                cbor::CborValue::Text("attStmt".into()),
                cbor::CborValue::Map(vec![]),
            ),
            (
                cbor::CborValue::Text("authData".into()),
                cbor::CborValue::Bytes(auth_data),
            ),
        ]));
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(client_data),
            URL_SAFE_NO_PAD.encode(attestation),
        )
    }

    fn assertion(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
    ) -> (String, String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": challenge, "origin": origin,
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(client_data),
            URL_SAFE_NO_PAD.encode(auth_data),
            URL_SAFE_NO_PAD.encode(signature.as_ref()),
        )
    }
}

fn options(page: &hekatekey_server::testing::oidc::Page) -> (String, Value) {
    let options = page.attr("#webauthn-options", "data-options").unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .or(options["challenge"].as_str())
        .unwrap()
        .to_string();
    (challenge, options)
}

#[tokio::test(flavor = "multi_thread")]
async fn webauthn_works_as_the_browser_second_factor() {
    let Some(world) = world("kc_p0_webauthn_mfa").await else {
        return;
    };
    user(&world, "ada").await;
    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "webauthn-register");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let action = browser
        .login(&login, "ada@example.com", "correct horse battery staple")
        .await
        .page();
    assert!(
        action.has("#kc-action[data-action=webauthn-register]"),
        "{}",
        action.body
    );
    let (challenge, _) = options(&action);
    let passkey = VirtualPasskey::new();
    let rp_id = url::Url::parse(&world.app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (id, client_data, attestation) = passkey.registration(&rp_id, &world.app.base, &challenge);
    let landing = browser
        .submit(
            &action,
            &[
                ("credential-id", &id),
                ("client-data-json", &client_data),
                ("attestation-object", &attestation),
                ("label", "Security key"),
            ],
            None,
        )
        .await;
    assert!(
        landing.param("code").is_some(),
        "WebAuthn registration failed"
    );

    require_mfa(&world, "REQUIRED").await;
    let again = Browser::new(&world.app);
    let (login, request) = world.authorize(&again, "openid").await;
    let mfa = again
        .login(
            &login.page(),
            "ada@example.com",
            "correct horse battery staple",
        )
        .await
        .page();
    assert!(mfa.has("#mfa-webauthn-submit"), "{}", mfa.body);
    let bad = again
        .submit(
            &mfa,
            &[
                ("method", "webauthn"),
                ("credential-id", "not-a-registered-credential"),
                ("client-data-json", "invalid"),
                ("authenticator-data", "invalid"),
                ("signature", "invalid"),
            ],
            None,
        )
        .await
        .page();
    assert!(bad.has("#mfa-webauthn-submit"), "{}", bad.body);
    let (challenge, _) = options(&bad);
    let (id, client_data, authenticator_data, signature) =
        passkey.assertion(&rp_id, &world.app.base, &challenge, 1);
    let landing = again
        .submit(
            &bad,
            &[
                ("method", "webauthn"),
                ("credential-id", &id),
                ("client-data-json", &client_data),
                ("authenticator-data", &authenticator_data),
                ("signature", &signature),
            ],
            None,
        )
        .await;
    assert!(
        landing.param("code").is_some(),
        "WebAuthn second factor failed"
    );
    world.redeem(&landing, &request).await;
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn update_email_requires_single_use_confirmation_and_rejects_replay() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("kc_p0_update_email", json!({}), Some(mailer.clone())).await
    else {
        return;
    };
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "ada", "email": "ada@example.com", "enabled": true,
                "emailVerified": true, "requiredActions": ["UPDATE_EMAIL"],
                "credentials": [{"type": "password", "value": "correct horse battery staple"}],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let browser = Browser::new(&world.app);
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "UPDATE_EMAIL");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let action = browser
        .login(&login, "ada@example.com", "correct horse battery staple")
        .await
        .page();
    assert!(
        action.has("#kc-action[data-action=UPDATE_EMAIL]"),
        "{}",
        action.body
    );
    let next = browser
        .submit(&action, &[("email", "new@example.com")], None)
        .await;
    assert!(next.param("code").is_none(), "no code before confirmation");
    let link = {
        let sent = mailer.sent.lock().unwrap();
        let message = sent
            .iter()
            .find(|message| message.to == "new@example.com")
            .unwrap();
        message
            .text_body
            .split_whitespace()
            .find(|word| word.contains("/login/update-email?token="))
            .unwrap()
            .to_string()
    };
    let confirmation = browser.open(&link).await.page();
    assert!(
        confirmation.has("#update-email-confirmation"),
        "{}",
        confirmation.body
    );
    let before_post = world
        .admin(Method::GET, &format!("/users/{id}"), Value::Null)
        .await;
    assert_eq!(before_post.body["email"], "ada@example.com");
    let confirmed = browser.submit(&confirmation, &[], None).await.page();
    assert!(
        confirmed.has("#result[data-outcome=approved]"),
        "{}",
        confirmed.body
    );
    let replay = browser.submit(&confirmation, &[], None).await.page();
    assert!(replay.has("#error"), "{}", replay.body);

    let read = world
        .admin(Method::GET, &format!("/users/{id}"), Value::Null)
        .await;
    assert_eq!(read.status, 200, "{}", read.text);
    assert_eq!(read.body["email"], "new@example.com");
    assert_eq!(read.body["emailVerified"], true);
    assert_eq!(read.body["requiredActions"], json!([]));
    assert_eq!(read.body["username"], "ada");

    let again = Browser::new(&world.app);
    let (login, request) = world.authorize(&again, "openid").await;
    let landing = again
        .login(
            &login.page(),
            "new@example.com",
            "correct horse battery staple",
        )
        .await;
    assert!(landing.param("code").is_some(), "new email did not sign in");
    world.redeem(&landing, &request).await;
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_link_switches_between_login_and_registration_without_a_loop() {
    let Some(world) = world("kc_p0_registration_link").await else {
        return;
    };
    world.set(json!({ "registrationAllowed": true })).await;
    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let login = login.page();
    let link = login.attr("#register-link", "href").unwrap();
    let registration = browser.open(&link).await.page();
    assert!(
        registration.has("#register-submit"),
        "{}",
        registration.body
    );
    let back = registration.attr("#register-sign-in", "href").unwrap();
    let login = browser.open(&back).await.page();
    assert!(login.has("#login-submit"), "{}", login.body);
    world.done().await;
}
