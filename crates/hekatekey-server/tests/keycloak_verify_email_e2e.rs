//! Realm `verifyEmail` enforcement over HTTP: when enabled on a realm,
//! sign-in is held until an account's unverified email is verified, across
//! the hosted authorization flow, `/auth/login`, direct password grant,
//! and realm import (`POST /admin/realms`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world_mailing, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

const BOB: &str = "bob@example.com";
const WITHOUT_EFFECT: &str = "hekatekey-without-effect";

async fn create_user(world: &World, body: Value) -> String {
    let created = world.admin(Method::POST, "/users", body).await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

/// The owner proved their own address: the realm asks it of them as well, and
/// gives them no token until then.
async fn owner_proved(world: &World) {
    let oidc = world.app.state.storage().oidc.clone();
    let owner = world.owner.user_id.parse().unwrap();
    assert!(oidc.verify_email(owner, "owner@example.com").await.unwrap());
}

fn verification_code(mailer: &CapturingMailer) -> String {
    let sent = mailer.sent.lock().unwrap();
    let message = sent
        .iter()
        .rfind(|m| m.text_body.contains("code"))
        .expect("verification email sent");
    let is_code =
        |word: &&str| word.len() == 8 && *word == word.to_uppercase() && !word.contains(':');
    message
        .text_body
        .split_whitespace()
        .find(is_code)
        .unwrap_or_else(|| panic!("no verification code in {}", message.text_body))
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn verify_email_holds_sign_in_until_verified_and_works_on_realm_import() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing("kc_verify_email", json!({}), Some(mailer.clone())).await
    else {
        return;
    };
    owner_proved(&world).await;

    // Enable direct access grants on `web` so we can verify password grant refusal too.
    let updated = world
        .set_client(json!({ "directAccessGrantsEnabled": true }))
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    // Default is false; turning it on takes effect with no Without-Effect header.
    assert_eq!(world.realm().await["verifyEmail"], json!(false));
    let set = world.set(json!({ "verifyEmail": true })).await;
    assert_eq!(set.header(WITHOUT_EFFECT), None);
    let shown = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert_eq!(shown.body["verifyEmail"], json!(true));
    assert_eq!(shown.header(WITHOUT_EFFECT), None);

    // Create an unverified user (with NO explicit per-user requiredActions).
    let bob_id = create_user(
        &world,
        json!({
            "username": BOB,
            "email": BOB,
            "emailVerified": false,
            "firstName": "Bob",
            "lastName": "Smith",
            "credentials": [{ "type": "password", "value": PASSWORD }]
        }),
    )
    .await;

    // 1. Direct `/auth/login` is refused while email is unverified.
    let direct_login = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/login"))
            .json(&json!({ "email": BOB, "password": PASSWORD })),
    )
    .await;
    assert_eq!(direct_login.status, 403, "{}", direct_login.text);
    assert!(
        direct_login.text.contains("VERIFY_EMAIL"),
        "{}",
        direct_login.text
    );

    // 2. Direct password grant is refused with `Account is not fully set up`.
    let password_grant = send(
        reqwest::Client::new()
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("web", Some("web-secret"))
            .form(&[
                ("grant_type", "password"),
                ("username", BOB),
                ("password", PASSWORD),
                ("scope", "openid"),
            ]),
    )
    .await;
    assert_eq!(password_grant.status, 400, "{}", password_grant.text);
    assert_eq!(password_grant.body["error"], "invalid_grant");
    assert_eq!(
        password_grant.body["error_description"],
        "Account is not fully set up"
    );

    // 3. Hosted browser sign-in holds on VERIFY_EMAIL and completes once verified.
    let browser = Browser::new(&world.app);
    let (login, _request) = world.authorize(&browser, "openid email").await;
    let action_page = browser.login(&login.page(), BOB, PASSWORD).await.page();
    assert_eq!(
        action_page.attr("#kc-action", "data-action").as_deref(),
        Some("VERIFY_EMAIL")
    );
    assert_eq!(action_page.text("#email-address").as_deref(), Some(BOB));
    let code = verification_code(&mailer);
    let landing = browser.submit(&action_page, &[("code", &code)], None).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    let bob = world
        .admin(Method::GET, &format!("/users/{bob_id}"), Value::Null)
        .await
        .body;
    assert_eq!(bob["emailVerified"], json!(true));
    assert_eq!(
        world
            .number(
                "SELECT count(*) FROM hekatekey_audit_events \
                 WHERE event_type = 'required_action_completed'"
            )
            .await,
        1
    );

    // 4. Subsequent sign-in goes straight through without prompting VERIFY_EMAIL again.
    let again = Browser::new(&world.app);
    let (login, _) = world.authorize(&again, "openid email").await;
    let landing = again.login(&login.page(), BOB, PASSWORD).await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    // 5. A user without an email is not blocked by verifyEmail.
    create_user(
        &world,
        json!({
            "username": "noemail",
            "firstName": "No",
            "lastName": "Mail",
            "credentials": [{ "type": "password", "value": PASSWORD }]
        }),
    )
    .await;
    let no_mail_browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&no_mail_browser, "openid").await;
    let landing = no_mail_browser
        .login(&login.page(), "noemail", PASSWORD)
        .await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    // 6. Disabling verifyEmail stops holding unverified users at sign-in.
    create_user(
        &world,
        json!({
            "username": "carol@example.com",
            "email": "carol@example.com",
            "emailVerified": false,
            "firstName": "Carol",
            "lastName": "Jones",
            "credentials": [{ "type": "password", "value": PASSWORD }]
        }),
    )
    .await;
    world.set(json!({ "verifyEmail": false })).await;
    assert_eq!(world.realm().await["verifyEmail"], json!(false));
    let carol_browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&carol_browser, "openid").await;
    let landing = carol_browser
        .login(&login.page(), "carol@example.com", PASSWORD)
        .await;
    assert!(landing.param("code").is_some(), "{landing:?}");

    // 7. Full realm import (`POST /admin/realms`) accepts `verifyEmail: true` and enforces it.
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let imported = send(api.post(world.app.url("/admin/realms")).json(&json!({
        "realm": "strict-realm",
        "enabled": true,
        "verifyEmail": true,
        "clients": [{
            "clientId": "portal",
            "secret": "portal-secret",
            "redirectUris": [REDIRECT],
            "standardFlowEnabled": true
        }],
        "users": [{
            "username": "dave@example.com",
            "email": "dave@example.com",
            "emailVerified": false,
            "enabled": true,
            "credentials": [{ "type": "password", "value": PASSWORD }]
        }]
    })))
    .await;
    assert_eq!(imported.status, 201, "{}", imported.text);
    let fetched = send(api.get(world.app.url("/admin/realms/strict-realm"))).await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(fetched.body["verifyEmail"], json!(true));
    assert_eq!(fetched.header(WITHOUT_EFFECT), None);

    let dave_browser = Browser::new(&world.app);
    let request = Authorize::new("portal", REDIRECT).set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/strict-realm"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = dave_browser.open(&url).await.page();
    let action_page = dave_browser
        .login(&login, "dave@example.com", PASSWORD)
        .await
        .page();
    assert_eq!(
        action_page.attr("#kc-action", "data-action").as_deref(),
        Some("VERIFY_EMAIL")
    );

    world.done().await;
}
