//! End-to-end proof of self-service password reset over HTTP:
//! `POST /auth/password/forgot` and `POST /auth/password/reset` — no account
//! enumeration, the per-account request cap, single use, supersession, the
//! password policy, sessions revoked on reset — plus the invitation email.
//!
//! A real server on a real port with a mailer that captures what would be
//! sent. Each test gets its own scratch database; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use hekatekey_server::testing;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use reqwest::header::{HeaderMap, HeaderValue, ORIGIN, SET_COOKIE};
use serde_json::{json, Value};
use testing::{database, Stored as _, TestDb};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a brand new passphrase";
const PUBLIC_URL: &str = "https://app.example.test";

// ── harness ──────────────────────────────────────────────────────────────

/// Records every message instead of sending it.
#[derive(Default)]
struct CapturingMailer {
    sent: Mutex<Vec<EmailMessage>>,
}

#[async_trait]
impl Mailer for CapturingMailer {
    async fn send(&self, message: &EmailMessage) -> Result<(), Error> {
        self.sent.lock().unwrap().push(message.clone());
        Ok(())
    }
}

impl CapturingMailer {
    fn to(&self, email: &str) -> Vec<EmailMessage> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message.to == email)
            .cloned()
            .collect()
    }

    /// Waits (sends happen on a detached task) until `email` has received
    /// `count` messages, and returns them.
    async fn wait_for(&self, email: &str, count: usize) -> Vec<EmailMessage> {
        for _ in 0..100 {
            let messages = self.to(email);
            if messages.len() >= count {
                return messages;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "expected {count} email(s) to {email}, got {}",
            self.to(email).len()
        );
    }
}

/// Long enough for a detached send that was going to happen to have
/// happened, when asserting that one did not.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

struct App {
    base: String,
    mailer: Arc<CapturingMailer>,
}

impl App {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

async fn spawn(db: &TestDb, public_url: Option<&str>) -> App {
    let mailer = Arc::new(CapturingMailer::default());
    let settings = match public_url {
        Some(url) => json!({ "publicUrl": url }),
        None => json!({}),
    };
    let app = testing::spawn_with_mailer(db, settings, mailer.clone()).await;
    App {
        base: app.base,
        mailer,
    }
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("cookie client")
}

async fn call(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
    let response = request.send().await.expect("request sent");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("response body");
    (
        status,
        headers,
        serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

async fn signup(app: &App, email: &str) -> reqwest::Client {
    let client = browser();
    let (status, _, body) = call(
        client
            .post(app.url("/auth/signup"))
            .json(&json!({ "email": email, "password": PASSWORD, "organizationName": "Acme" })),
    )
    .await;
    assert_eq!(status, 201, "signup {email}: {body}");
    client
}

async fn login_status(app: &App, email: &str, password: &str) -> u16 {
    call(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": password })),
    )
    .await
    .0
}

async fn forgot(app: &App, email: &str) -> (u16, Value) {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/auth/password/forgot"))
            .json(&json!({ "email": email })),
    )
    .await;
    (status, body)
}

async fn reset(app: &App, token: &str, new_password: &str) -> (u16, HeaderMap, Value) {
    call(
        reqwest::Client::new()
            .post(app.url("/auth/password/reset"))
            .json(&json!({ "token": token, "newPassword": new_password })),
    )
    .await
}

/// The token in a reset email's link (`.../reset-password#token=<token>`).
fn token_from(message: &EmailMessage) -> String {
    let start = message
        .text_body
        .find("#token=")
        .expect("reset link in the email")
        + "#token=".len();
    message.text_body[start..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect()
}

// ── tests ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn forgot_answers_the_same_whether_or_not_the_account_exists() {
    let Some(db) = database("enumeration").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    signup(&app, "ada@example.com").await;

    let (known_status, known_body) = forgot(&app, "Ada@Example.com").await;
    let (unknown_status, unknown_body) = forgot(&app, "nobody@example.com").await;
    assert_eq!(known_status, 202);
    assert_eq!(unknown_status, 202);
    assert_eq!(known_body, unknown_body, "identical bodies");

    let sent = app.mailer.wait_for("ada@example.com", 1).await;
    assert_eq!(sent[0].subject, "Reset your password");
    assert!(sent[0]
        .text_body
        .contains(&format!("{PUBLIC_URL}/reset-password#token=")));
    assert_eq!(token_from(&sent[0]).len(), 64);
    settle().await;
    assert!(app.mailer.to("nobody@example.com").is_empty());

    // Malformed input is a plain 400 (it says nothing about any account).
    assert_eq!(forgot(&app, "not-an-email").await.0, 400);

    db.cleanup().await;
}

#[tokio::test]
async fn a_reset_changes_the_password_signs_out_everywhere_and_works_once() {
    let Some(db) = database("flow").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    let signed_in = signup(&app, "ada@example.com").await;
    assert_eq!(
        call(signed_in.get(app.url("/auth/me"))).await.0,
        200,
        "signed in before the reset"
    );

    assert_eq!(forgot(&app, "ada@example.com").await.0, 202);
    let token = token_from(&app.mailer.wait_for("ada@example.com", 1).await[0]);

    let (status, headers, body) = reset(&app, &token, NEW_PASSWORD).await;
    assert_eq!(status, 204, "{body}");
    assert!(headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|cookie| cookie.to_str().unwrap().contains("Max-Age=0")));

    // Every session of the user was revoked.
    assert_eq!(call(signed_in.get(app.url("/auth/me"))).await.0, 401);
    assert_eq!(login_status(&app, "ada@example.com", PASSWORD).await, 401);
    assert_eq!(
        login_status(&app, "ada@example.com", NEW_PASSWORD).await,
        200
    );

    // Single use.
    let (status, _, body) = reset(&app, &token, "yet another passphrase").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        login_status(&app, "ada@example.com", NEW_PASSWORD).await,
        200
    );

    // Both steps are in the audit log, of the account and no organization.
    for (kind, metadata) in [
        (AuditEventType::PasswordResetRequested, json!({})),
        (
            AuditEventType::PasswordChanged,
            json!({ "method": "reset_link", "signedOutElsewhere": 1 }),
        ),
    ] {
        let events = db.audited(Some(kind)).await;
        assert_eq!(events.len(), 1, "{kind:?}: {events:?}");
        assert_eq!(events[0].org_id, None);
        assert!(events[0].target_user_id.is_some());
        assert_eq!(events[0].metadata, metadata);
    }

    db.cleanup().await;
}

#[tokio::test]
async fn a_newer_request_invalidates_the_older_link() {
    let Some(db) = database("supersede").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    signup(&app, "ada@example.com").await;

    forgot(&app, "ada@example.com").await;
    let first = token_from(&app.mailer.wait_for("ada@example.com", 1).await[0]);
    forgot(&app, "ada@example.com").await;
    let second = token_from(&app.mailer.wait_for("ada@example.com", 2).await[1]);
    assert_ne!(first, second);

    assert_eq!(reset(&app, &first, NEW_PASSWORD).await.0, 400);
    assert_eq!(reset(&app, &second, NEW_PASSWORD).await.0, 204);

    db.cleanup().await;
}

#[tokio::test]
async fn requests_past_the_cap_still_answer_202_but_send_nothing() {
    let Some(db) = database("cap").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    signup(&app, "ada@example.com").await;

    for i in 0..3 {
        assert_eq!(forgot(&app, "ada@example.com").await.0, 202);
        // One at a time, so every request is counted before the next.
        app.mailer.wait_for("ada@example.com", i + 1).await;
    }
    for _ in 0..3 {
        assert_eq!(forgot(&app, "ada@example.com").await.0, 202);
    }
    settle().await;
    assert_eq!(app.mailer.to("ada@example.com").len(), 3);

    db.cleanup().await;
}

#[tokio::test]
async fn invalid_tokens_and_weak_passwords_are_refused_without_spending_the_link() {
    let Some(db) = database("invalid").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    signup(&app, "ada@example.com").await;
    forgot(&app, "ada@example.com").await;
    let token = token_from(&app.mailer.wait_for("ada@example.com", 1).await[0]);

    // Unknown, malformed and empty tokens all get the same answer.
    let unknown = reset(&app, &"0".repeat(64), NEW_PASSWORD).await;
    let malformed = reset(&app, "not-a-token", NEW_PASSWORD).await;
    assert_eq!(unknown.0, 400);
    assert_eq!(malformed.0, 400);
    assert_eq!(unknown.2, malformed.2);
    assert_eq!(reset(&app, "", NEW_PASSWORD).await.0, 400);

    // The password policy sign-up uses applies; the link is not spent.
    assert_eq!(reset(&app, &token, "short").await.0, 400);
    assert_eq!(reset(&app, &token, NEW_PASSWORD).await.0, 204);

    db.cleanup().await;
}

#[tokio::test]
async fn cross_site_requests_are_refused() {
    let Some(db) = database("cross_site").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    let hostile = || {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .unwrap()
    };
    let (status, _, _) = call(
        hostile()
            .post(app.url("/auth/password/forgot"))
            .json(&json!({ "email": "ada@example.com" })),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _, _) = call(
        hostile()
            .post(app.url("/auth/password/reset"))
            .json(&json!({ "token": "0".repeat(64), "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 403);

    db.cleanup().await;
}

#[tokio::test]
async fn without_a_public_url_no_link_is_sent_but_the_answer_is_the_same() {
    let Some(db) = database("no_url").await else {
        return;
    };
    let app = spawn(&db, None).await;
    let inviter = signup(&app, "ada@example.com").await;
    assert_eq!(forgot(&app, "ada@example.com").await.0, 202);

    // Invitations keep working exactly as before: the token is in the
    // response, and no email is sent.
    let (status, _, body) = call(
        inviter
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "bob@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert!(body["token"].as_str().is_some());

    settle().await;
    assert!(app.mailer.sent.lock().unwrap().is_empty());

    db.cleanup().await;
}

#[tokio::test]
async fn an_invitation_is_emailed_when_a_public_url_is_set() {
    let Some(db) = database("invite_mail").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    let inviter = signup(&app, "ada@example.com").await;
    let (status, _, body) = call(
        inviter
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "bob@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let token = body["token"].as_str().expect("token").to_string();

    let sent = app.mailer.wait_for("bob@example.com", 1).await;
    assert!(sent[0].subject.contains("Acme"));
    assert!(sent[0]
        .text_body
        .contains(&format!("{PUBLIC_URL}/invite/{token}")));

    db.cleanup().await;
}

/// An account with no first-party password (as a host provisioning users
/// from an external identity provider would create) never gets a link: a
/// reset must not add a password login to it.
#[tokio::test]
async fn accounts_without_a_password_are_never_sent_a_link() {
    let Some(db) = database("no_password").await else {
        return;
    };
    db.storage()
        .orgs
        .upsert_user(Uuid::now_v7(), Some("sso@example.com"), None)
        .await
        .expect("seed a password-less user");
    let app = spawn(&db, Some(PUBLIC_URL)).await;

    assert_eq!(forgot(&app, "sso@example.com").await.0, 202);
    settle().await;
    assert!(app.mailer.to("sso@example.com").is_empty());

    db.cleanup().await;
}

/// With the organization, a member's user name asks for the same link: it
/// goes to the account's own email, and nothing is sent without one.
#[tokio::test]
async fn a_user_name_asks_for_the_link_where_the_organization_is_known() {
    let Some(db) = database("by_name").await else {
        return;
    };
    let app = spawn(&db, Some(PUBLIC_URL)).await;
    let owner = signup(&app, "owner@example.com").await;
    let (_, _, me) = call(owner.get(app.url("/auth/me"))).await;
    let org = &me["organization"]["organizationId"];
    let minted = owner
        .post(app.url(&format!(
            "/admin/organizations/{}/scim-tokens",
            org.as_str().unwrap()
        )))
        .json(&json!({ "name": "idp" }));
    let (_, _, minted) = call(minted).await;
    for user in [
        json!({ "userName": "ada", "emails": [{ "value": "ada@example.com" }] }),
        json!({ "userName": "bob" }),
    ] {
        let mut user = user;
        user["schemas"] = json!(["urn:ietf:params:scim:schemas:core:2.0:User"]);
        user["password"] = json!(PASSWORD);
        let created = reqwest::Client::new()
            .post(app.url(&format!("/scim/v2/{}/Users", org.as_str().unwrap())))
            .bearer_auth(minted["token"].as_str().unwrap())
            .json(&user);
        let (status, _, body) = call(created).await;
        assert_eq!(status, 201, "{body}");
    }
    let ask = |body: serde_json::Value| {
        call(
            reqwest::Client::new()
                .post(app.url("/auth/password/forgot"))
                .json(&body),
        )
    };
    let (status, _, known) = ask(json!({ "email": "ADA", "organizationId": org })).await;
    assert_eq!(status, 202, "{known}");
    for name in ["bob", "nobody", "nobody@example.com"] {
        let (status, _, body) = ask(json!({ "email": name, "organizationId": org })).await;
        assert_eq!((status, &body), (202, &known), "{name}");
    }
    let elsewhere = json!({ "email": "ada", "organizationId": Uuid::now_v7() });
    assert_eq!(ask(elsewhere).await.2, known);
    // Without the organization a name is no email, and blank is no name.
    assert_eq!(ask(json!({ "email": "ada" })).await.0, 400);
    let blank = json!({ "email": " ", "organizationId": org });
    assert_eq!(ask(blank).await.0, 400);

    let sent = app.mailer.wait_for("ada@example.com", 1).await;
    let token = token_from(&sent[0]);
    assert_eq!(reset(&app, &token, NEW_PASSWORD).await.0, 204);
    settle().await;
    assert_eq!(app.mailer.sent.lock().unwrap().len(), 1, "only ada's link");
    assert_eq!(
        login_status(&app, "ada@example.com", NEW_PASSWORD).await,
        200
    );
    db.cleanup().await;
}

// ── hosted pages at /login/reset-password ────────────────────────────────

use hekatekey_server::testing::grants::CapturingMailer as RealmMailer;
use hekatekey_server::testing::oidc::{Browser, Page};
use hekatekey_server::testing::realm::{world_mailing, World};

async fn realm_user(world: &World, username: &str, email: &str) {
    let created = world
        .admin(
            reqwest::Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "emailVerified": true,
                "enabled": true,
                "requiredActions": [],
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
}

fn page_input(page: &Page, name: &str) -> String {
    page.attr(&format!(r#"input[name="{name}"]"#), "value")
        .unwrap_or_else(|| panic!("input {name} missing on {}", page.body))
}

async fn wait_for_hosted_mail(mailer: &RealmMailer, to: &str) -> EmailMessage {
    for _ in 0..100 {
        let found = mailer
            .sent
            .lock()
            .unwrap()
            .iter()
            .rfind(|m| m.to == to)
            .cloned();
        if let Some(message) = found {
            return message;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no email to {to}");
}

fn link_in(message: &EmailMessage) -> String {
    message
        .text_body
        .lines()
        .map(str::trim)
        .find(|line| line.contains("/login/reset-password?"))
        .unwrap_or_else(|| panic!("no hosted reset link in {}", message.text_body))
        .to_string()
}

fn token_in(link: &str) -> String {
    link.rsplit("token=")
        .next()
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string()
}

async fn api_login_status(app_base: &str, email: &str, password: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{app_base}/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_pages_reset_a_password_once_from_an_interaction_or_a_link() {
    let mailer = RealmMailer::new();
    let Some(world) = world_mailing("hosted_reset", json!({}), Some(mailer.clone())).await else {
        return;
    };
    realm_user(&world, "ada", "ada@example.com").await;

    let browser = Browser::new(&world.app);
    let (landing, _) = world.authorize(&browser, "openid").await;
    let login = landing.page();
    assert!(login.has("#forgot-password"), "{}", login.body);
    let forgot_href = login.attr("#forgot-password", "href").unwrap();

    let asked = browser.get(&forgot_href).await;
    assert_eq!(asked.status, 200, "{}", asked.body);
    assert!(asked.has("#reset-submit"), "{}", asked.body);
    let interaction = page_input(&asked, "interaction");
    assert_eq!(interaction, page_input(&login, "interaction"));

    let sent = browser
        .post_form(
            "/login/reset-password",
            &[
                ("interaction".to_string(), interaction.clone()),
                ("csrf".to_string(), page_input(&asked, "csrf")),
                ("name".to_string(), "ada".to_string()),
            ],
        )
        .await;
    assert_eq!(sent.status, 303, "{}", sent.body);
    let back = browser.get(&sent.location().unwrap()).await;
    assert!(
        back.text("#login-error")
            .is_some_and(|t| t.contains("message")),
        "{}",
        back.body
    );

    let message = wait_for_hosted_mail(&mailer, "ada@example.com").await;
    let link = link_in(&message);
    assert_eq!(token_in(&link).len(), 64, "{link}");

    // Opening the link on another device and in this browser spends nothing.
    let other_device = reqwest::Client::new();
    let opened = other_device.get(&link).send().await.unwrap();
    assert_eq!(opened.status(), 200);
    let opened_text = opened.text().await.unwrap();
    assert!(opened_text.contains(r#"name="password""#), "{opened_text}");

    let page = browser.get(&link).await;
    assert_eq!(page.status, 200);
    assert!(page.has("input[name=password]"), "{}", page.body);

    // Redeem it on the device without the sign-in: a result page answers.
    let done = other_device
        .post(format!("{}/login/reset-password", world.app.base))
        .form(&[
            ("token", token_in(&link).as_str()),
            ("password", NEW_PASSWORD),
            ("password_confirm", NEW_PASSWORD),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), 200);
    let done_text = done.text().await.unwrap();
    assert!(
        done_text.contains("Your password was changed"),
        "{done_text}"
    );

    assert_eq!(
        api_login_status(&world.app.base, "ada@example.com", NEW_PASSWORD).await,
        200
    );
    assert_ne!(
        api_login_status(&world.app.base, "ada@example.com", PASSWORD).await,
        200
    );

    let again = browser
        .post_form(
            "/login/reset-password",
            &[
                ("interaction".to_string(), interaction),
                ("csrf".to_string(), page_input(&page, "csrf")),
                ("token".to_string(), token_in(&link)),
                ("password".to_string(), "another new passphrase".to_string()),
            ],
        )
        .await;
    assert!(again.body.contains("id=\"reset-error\""), "{}", again.body);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_password_allowed_governs_the_login_link_pages_and_requests() {
    let mailer = RealmMailer::new();
    let Some(world) = world_mailing("reset_allowed_off", json!({}), Some(mailer.clone())).await
    else {
        return;
    };
    realm_user(&world, "ada", "ada@example.com").await;
    assert_eq!(world.realm().await["resetPasswordAllowed"], json!(true));

    world.set(json!({ "resetPasswordAllowed": false })).await;
    assert_eq!(world.realm().await["resetPasswordAllowed"], json!(false));

    let browser = Browser::new(&world.app);
    let (landing, _) = world.authorize(&browser, "openid").await;
    let login = landing.page();
    assert!(!login.has("#forgot-password"), "{}", login.body);

    let interaction = page_input(&login, "interaction");
    let ask_url = format!("/login/reset-password?interaction={interaction}");
    let asked = browser.get(&ask_url).await;
    assert!(asked.has("#reset-not-allowed"), "{}", asked.body);
    assert!(!asked.has("#reset-submit"));

    let sent = browser
        .post_form(
            &ask_url,
            &[
                ("interaction".to_string(), interaction),
                ("csrf".to_string(), page_input(&login, "csrf")),
                ("name".to_string(), "ada".to_string()),
            ],
        )
        .await;
    assert_eq!(sent.status, 200, "{}", sent.body);
    assert!(sent.has("#reset-not-allowed"), "{}", sent.body);

    let status = reqwest::Client::new()
        .post(world.app.url("/auth/password/forgot"))
        .json(&json!({ "email": "ada@example.com" }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(status, 202);
    settle().await;
    assert!(mailer.sent.lock().unwrap().is_empty());

    world.set(json!({ "resetPasswordAllowed": true })).await;
    let (landing, _) = world.authorize(&browser, "openid").await;
    assert!(landing.page().has("#forgot-password"));
    world.done().await;
}
