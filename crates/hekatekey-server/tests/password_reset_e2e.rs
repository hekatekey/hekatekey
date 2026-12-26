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
use hekatekey_identity::audit::{AuditEventType, AuditQuery, AuditStore};
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use reqwest::header::{HeaderMap, HeaderValue, ORIGIN, SET_COOKIE};
use serde_json::{json, Value};
use testing::isolated_pool;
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

async fn spawn(pool: &sqlx::PgPool, public_url: Option<&str>) -> App {
    let mailer = Arc::new(CapturingMailer::default());
    let settings = match public_url {
        Some(url) => json!({ "publicUrl": url }),
        None => json!({}),
    };
    let app = testing::spawn_with_mailer(pool, settings, mailer.clone()).await;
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
    let Some((pool, db)) = isolated_pool("enumeration").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("flow").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
        let query = AuditQuery {
            event_type: Some(kind),
            ..Default::default()
        };
        let audit = hekatekey_postgres::PgAuditStore::new(pool.clone());
        let events = audit.list(&query).await.unwrap().events;
        assert_eq!(events.len(), 1, "{kind:?}: {events:?}");
        assert_eq!(events[0].org_id, None);
        assert!(events[0].target_user_id.is_some());
        assert_eq!(events[0].metadata, metadata);
    }

    db.cleanup().await;
}

#[tokio::test]
async fn a_newer_request_invalidates_the_older_link() {
    let Some((pool, db)) = isolated_pool("supersede").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("cap").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("invalid").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("cross_site").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("no_url").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, None).await;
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
    let Some((pool, db)) = isolated_pool("invite_mail").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
    let Some((pool, db)) = isolated_pool("no_password").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    use hekatekey_identity::org_store::OrganizationStore;
    hekatekey_postgres::PgOrganizationStore::new(pool.clone())
        .upsert_user(Uuid::now_v7(), Some("sso@example.com"), None)
        .await
        .expect("seed a password-less user");
    let app = spawn(&pool, Some(PUBLIC_URL)).await;

    assert_eq!(forgot(&app, "sso@example.com").await.0, 202);
    settle().await;
    assert!(app.mailer.to("sso@example.com").is_empty());

    db.cleanup().await;
}

/// With the organization, a member's user name asks for the same link: it
/// goes to the account's own email, and nothing is sent without one.
#[tokio::test]
async fn a_user_name_asks_for_the_link_where_the_organization_is_known() {
    let Some((pool, db)) = isolated_pool("by_name").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, Some(PUBLIC_URL)).await;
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
