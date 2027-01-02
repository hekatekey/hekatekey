//! End-to-end proof of the sign-in hardening: MFA enrollment and the
//! two-step sign-in, the account lockout (including through the second
//! factor), the per-address rate limit and its fail-closed behaviour, and
//! the organization audit log.
//!
//! Same shape as `auth_e2e.rs`: a real server on a real port, served with
//! connect info like `hekatekey serve` does, a scratch database per test; skipped
//! when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use hekatekey_identity::audit::AuditEventType;
use testing::{database, spawn, App, Failing, Stored as _, TestDb};

use chrono::{Duration, Utc};
use hekatekey_identity::mfa::generate_current_totp_code;
use reqwest::header::{HeaderMap, SET_COOKIE};
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";

// ── harness ──────────────────────────────────────────────────────────────

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("cookie client")
}

async fn call(request: reqwest::RequestBuilder) -> (u16, Value) {
    let (status, _, body) = call_with_headers(request).await;
    (status, body)
}

async fn call_with_headers(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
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

fn sets_session(headers: &HeaderMap) -> bool {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|cookie| {
            cookie.starts_with("hekatekey_session=") && !cookie.starts_with("hekatekey_session=;")
        })
}

async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let (status, me) =
        call(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(status, 201, "signup {email}: {me}");
    (client, me)
}

/// Turns MFA on for the signed-in `client`; returns the secret and the
/// backup codes.
async fn enable_mfa(app: &App, client: &reqwest::Client) -> (String, Vec<String>) {
    let (status, enrollment) = call(
        client
            .post(app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "enroll: {enrollment}");
    let secret = enrollment["secret"].as_str().expect("secret").to_string();
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    let (status, confirmed) = call(
        client
            .post(app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": code })),
    )
    .await;
    assert_eq!(status, 200, "confirm: {confirmed}");
    let codes = confirmed["backupCodes"]
        .as_array()
        .expect("backup codes")
        .iter()
        .map(|code| code.as_str().unwrap().to_string())
        .collect();
    (secret, codes)
}

/// A TOTP code for the NEXT time step: still inside the accepted skew, and
/// never the step an earlier code in the same test already used.
fn next_step_code(secret: &str, steps_ahead: i64) -> String {
    generate_current_totp_code(secret, Utc::now() + Duration::seconds(30 * steps_ahead)).unwrap()
}

async fn audit_types(db: &TestDb) -> Vec<String> {
    let events = db.audited(None).await;
    let types = events.iter().map(|event| event.event_type.as_str());
    types.map(str::to_string).collect()
}

// ── MFA ──────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_accepted_by_password_asks_for_the_second_factor() {
    let Some(db) = database("mfa_invitation").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, ada_me) = signup(&app, "ada@example.com", "Ada").await;
    let (secret, _) = enable_mfa(&app, &ada).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let invite = async || {
        let (status, created) = call(
            owner
                .post(app.url("/organizations/current/invitations"))
                .json(&json!({ "email": "ada@example.com", "role": "member" })),
        )
        .await;
        assert_eq!(status, 201, "{created}");
        app.url(&format!(
            "/invitations/{}/accept",
            created["token"].as_str().unwrap()
        ))
    };
    let accept = invite().await;
    let password = json!({ "password": PASSWORD });

    // A disabled account does not join.
    let ada_id = ada_me["user"]["userId"].as_str().unwrap().parse().unwrap();
    let admin = db.storage().admin;
    admin.set_user_disabled(ada_id, true).await.unwrap();
    let (status, body) = call(browser().post(&accept).json(&password)).await;
    assert_eq!(status, 403, "{body}");
    admin.set_user_disabled(ada_id, false).await.unwrap();

    let device = browser();
    let (status, headers, challenge) =
        call_with_headers(device.post(&accept).json(&password)).await;
    assert_eq!(status, 202, "{challenge}");
    assert_eq!(challenge["mfaRequired"], true);
    assert!(!sets_session(&headers));
    assert_eq!(call(device.get(app.url("/auth/me"))).await.0, 401);

    let (status, me) = call(device.post(app.url("/auth/mfa/verify")).json(&json!({
        "challengeToken": challenge["challengeToken"], "code": next_step_code(&secret, 1)
    })))
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["organization"]["name"], "Acme");

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mfa_enrollment_two_step_sign_in_backup_codes_and_disabling() {
    let Some(db) = database("mfa").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, _) = signup(&app, "ada@example.com", "Ada").await;

    let (status, body) = call(ada.get(app.url("/auth/mfa"))).await;
    assert_eq!(status, 200);
    assert_eq!(body, json!({ "enabled": false, "backupCodesRemaining": 0 }));

    // Enrolling needs the password.
    let (status, body) = call(
        ada.post(app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": "wrong password" })),
    )
    .await;
    assert_eq!(status, 401, "{body}");

    // The otpauth URL names the account by email under the issuer.
    let (status, enrollment) = call(
        ada.post(app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200);
    let url = enrollment["otpauthUrl"].as_str().unwrap();
    assert!(
        url.starts_with("otpauth://totp/Hekatekey:ada%40example.com?"),
        "{url}"
    );
    // Not on until confirmed.
    let (_, body) = call(ada.get(app.url("/auth/mfa"))).await;
    assert_eq!(body["enabled"], false);

    let (secret, backup_codes) = enable_mfa(&app, &ada).await;
    assert_eq!(backup_codes.len(), 12);
    let (_, body) = call(ada.get(app.url("/auth/mfa"))).await;
    assert_eq!(body, json!({ "enabled": true, "backupCodesRemaining": 12 }));

    // Enrolling again over an active setup is refused.
    let (status, _) = call(
        ada.post(app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 400);

    // Password sign-in now yields a challenge, not a session.
    let device = browser();
    let (status, headers, challenge) = call_with_headers(
        device
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 202, "{challenge}");
    assert_eq!(challenge["mfaRequired"], true);
    assert!(
        !sets_session(&headers),
        "no session before the second factor"
    );
    let token = challenge["challengeToken"].as_str().unwrap().to_string();
    let (status, _) = call(device.get(app.url("/auth/me"))).await;
    assert_eq!(status, 401);

    // A wrong code does not sign in.
    let (status, body) = call(
        device
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": "000000" })),
    )
    .await;
    assert_eq!(status, 401, "{body}");

    // The right one does.
    let code = next_step_code(&secret, 1);
    let (status, headers, me) = call_with_headers(
        device
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": code })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    assert!(sets_session(&headers));
    assert_eq!(me["user"]["email"], "ada@example.com");
    let (status, _) = call(device.get(app.url("/auth/me"))).await;
    assert_eq!(status, 200);

    // The challenge is single use.
    let (status, _) = call(
        browser()
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": next_step_code(&secret, 0) })),
    )
    .await;
    assert_eq!(status, 401, "a used challenge never signs in again");

    // A TOTP code is accepted once per time step: the same code on a new
    // challenge is a replay.
    let second = browser();
    let (_, challenge) = call(
        second
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    let token = challenge["challengeToken"].as_str().unwrap().to_string();
    let (status, _) = call(
        second
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": code })),
    )
    .await;
    assert_eq!(status, 401, "replayed TOTP code");
    // A backup code works, once, typed in lowercase.
    let (status, me) = call(
        second
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": backup_codes[0].to_lowercase() })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    let (_, body) = call(ada.get(app.url("/auth/mfa"))).await;
    assert_eq!(body["backupCodesRemaining"], 11);

    // Regenerating needs a second factor (password alone is refused), and replaces the whole set.
    let (status, _) = call(ada.post(app.url("/auth/mfa/backup-codes")).json(&json!({}))).await;
    assert_eq!(status, 400);
    let (status, _) = call(
        ada.post(app.url("/auth/mfa/backup-codes"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(
        status, 400,
        "password alone must not regenerate backup codes"
    );
    let (status, fresh) = call(
        ada.post(app.url("/auth/mfa/backup-codes"))
            .json(&json!({ "code": backup_codes[2] })),
    )
    .await;
    assert_eq!(status, 200, "{fresh}");
    assert_eq!(fresh["backupCodes"].as_array().unwrap().len(), 12);
    let third = browser();
    let (_, challenge) = call(
        third
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    let (status, _) =
        call(third.post(app.url("/auth/mfa/verify")).json(
            &json!({ "challengeToken": challenge["challengeToken"], "code": backup_codes[1] }),
        ))
        .await;
    assert_eq!(status, 401, "an old backup code no longer works");

    // Disabling needs a password or a code; a wrong code is refused.
    let (status, _) = call(
        ada.post(app.url("/auth/mfa/disable"))
            .json(&json!({ "code": "123456" })),
    )
    .await;
    assert_eq!(status, 401);
    // A code of an older time step than one already accepted is refused
    // (RFC 6238 §5.2): the step-+1 code signed in above.
    let (status, _) = call(
        ada.post(app.url("/auth/mfa/disable"))
            .json(&json!({ "code": next_step_code(&secret, -1) })),
    )
    .await;
    assert_eq!(status, 401, "a code older than the last accepted one");
    let (status, _) = call(
        ada.post(app.url("/auth/mfa/disable"))
            .json(&json!({ "code": fresh["backupCodes"][0] })),
    )
    .await;
    assert_eq!(status, 204);
    let (_, body) = call(ada.get(app.url("/auth/mfa"))).await;
    assert_eq!(body, json!({ "enabled": false, "backupCodesRemaining": 0 }));
    // And password sign-in is one step again.
    let (status, _) = call(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200);

    let types = audit_types(&db).await;
    for expected in [
        "mfa_enrolled",
        "mfa_challenge_issued",
        "mfa_failed",
        "mfa_verified",
        "backup_codes_regenerated",
        "mfa_disabled",
        "login_succeeded",
    ] {
        assert!(
            types.iter().any(|t| t == expected),
            "{expected} in {types:?}"
        );
    }
    // No secret, code or token ever reaches the audit log.
    let events = db.audited(None).await;
    let dump: String = events.iter().map(|e| e.metadata.to_string()).collect();
    assert!(!dump.contains(&secret));
    assert!(!dump.contains(&backup_codes[0]));
    assert!(!dump.contains(&token));

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_second_factors_burn_the_challenge_and_lock_the_account() {
    let Some(db) = database("mfa_lock").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, _) = signup(&app, "ada@example.com", "Ada").await;
    let (secret, _) = enable_mfa(&app, &ada).await;

    let device = browser();
    let (status, challenge) = call(
        device
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 202);
    let token = challenge["challengeToken"].as_str().unwrap().to_string();
    for attempt in 1..=5 {
        let (status, body) = call(
            device
                .post(app.url("/auth/mfa/verify"))
                .json(&json!({ "challengeToken": token, "code": "000000" })),
        )
        .await;
        assert_eq!(status, 401, "attempt {attempt}: {body}");
    }
    // The challenge is burned: the right code no longer helps.
    let (status, _) = call(
        device
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": next_step_code(&secret, 1) })),
    )
    .await;
    assert_eq!(status, 401);
    // And the account is locked: the right password answers like a wrong one.
    let (status, body) = call(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "wrong email or password");
    assert!(audit_types(&db).await.iter().any(|t| t == "locked_out"));

    db.cleanup().await;
}

// ── rate limit ───────────────────────────────────────────────────────────

fn behind_proxy(max_requests: u32) -> Value {
    json!({
        "rateLimit": { "maxRequests": max_requests, "windowSeconds": 3600 },
        // The test client connects from loopback: that is "our proxy".
        "trustedProxies": ["127.0.0.0/8", "::1"]
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_in_is_rate_limited_per_address_from_the_trusted_end_of_the_header() {
    let Some(db) = database("rate").await else {
        return;
    };
    let app = spawn(&db, behind_proxy(3)).await;
    let anon = reqwest::Client::new();
    let attempt = |forwarded: &'static str| {
        anon.post(app.url("/auth/login"))
            .header("x-forwarded-for", forwarded)
            .json(&json!({ "email": "nobody@example.com", "password": PASSWORD }))
    };

    for n in 1..=3 {
        let (status, body) = call(attempt("198.51.100.1, 203.0.113.7")).await;
        assert_eq!(status, 401, "request {n}: {body}");
    }
    let (status, headers, body) = call_with_headers(attempt("198.51.100.1, 203.0.113.7")).await;
    assert_eq!(status, 429, "{body}");
    let retry_after: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=3600).contains(&retry_after));
    assert_eq!(headers["x-ratelimit-limit"], "3");
    assert_eq!(headers["x-ratelimit-remaining"], "0");
    assert!(headers.contains_key("x-ratelimit-reset"));

    // Rotating the client-chosen left end changes nothing.
    let (status, _) = call(attempt("192.0.2.99, 203.0.113.7")).await;
    assert_eq!(status, 429, "the spoofable entry must not key the limit");
    // Another real address has its own allowance.
    let (status, _) = call(attempt("198.51.100.1, 203.0.113.8")).await;
    assert_eq!(status, 401);

    // One audit row for the refusals, not one per refused request.
    let limited = audit_types(&db)
        .await
        .into_iter()
        .filter(|t| t == "rate_limited")
        .count();
    assert_eq!(limited, 1);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_trusted_proxies_a_forged_forwarded_header_buys_nothing() {
    let Some(db) = database("rate_direct").await else {
        return;
    };
    let app = spawn(
        &db,
        json!({ "rateLimit": { "maxRequests": 2, "windowSeconds": 3600 } }),
    )
    .await;
    let anon = reqwest::Client::new();
    let mut statuses = Vec::new();
    for forged in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
        let (status, _) = call(
            anon.post(app.url("/auth/login"))
                .header("x-forwarded-for", forged)
                .json(&json!({ "email": "nobody@example.com", "password": PASSWORD })),
        )
        .await;
        statuses.push(status);
    }
    assert_eq!(
        statuses,
        [401, 401, 429],
        "every request counted as the peer"
    );
    let limited = db.audited(Some(AuditEventType::RateLimited)).await;
    assert_eq!(limited.len(), 1);
    assert_eq!(
        limited[0].ip.as_deref(),
        Some("127.0.0.1"),
        "the audit trail records the peer, not the forgery"
    );

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rate_limit_fails_closed_when_its_store_is_unavailable() {
    let Some(db) = database("rate_down").await else {
        return;
    };
    let mut storage = db.storage();
    let (rate_limits, fails) = Failing::new(storage.rate_limits, "hit");
    storage.rate_limits = rate_limits;
    let app = spawn(&storage, json!({})).await;
    signup(&app, "ada@example.com", "Ada").await;

    // Break the limiter's storage.
    fails.set(true);

    // Even the right password does not get through an unavailable limiter.
    let (status, headers, body) = call_with_headers(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(headers.contains_key("retry-after"));
    assert!(!sets_session(&headers));

    db.cleanup().await;
}

// ── audit log ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn owners_and_admins_read_their_own_organizations_audit_log_only() {
    let Some(db) = database("audit").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, ada_me) = signup(&app, "ada@example.com", "Ada").await;
    let (bob, _) = signup(&app, "bob@example.com", "Bob").await;
    let ada_id = ada_me["user"]["userId"].as_str().unwrap().to_string();

    // Some activity in Ada's organization.
    let (status, _) = call(
        ada.post(app.url("/auth/password"))
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": "a brand new password" })),
    )
    .await;
    assert_eq!(status, 204);
    let other = browser();
    let (status, _) = call(
        other
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": "a brand new password" })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = call(other.post(app.url("/auth/logout"))).await;
    assert_eq!(status, 204);
    // A failed sign-in for an unknown email belongs to no organization.
    call(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "nobody@example.com", "password": PASSWORD })),
    )
    .await;

    let (status, page) = call(ada.get(app.url("/organizations/current/audit-events"))).await;
    assert_eq!(status, 200, "{page}");
    let events = page["events"].as_array().unwrap();
    let types: Vec<&str> = events
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "logout",
            "login_succeeded",
            "password_changed",
            "organization_created"
        ],
        "newest first, only this organization's"
    );
    let login = &events[1];
    assert_eq!(login["actorUserId"], ada_id.as_str());
    assert_eq!(
        login["ip"], "127.0.0.1",
        "the peer address, from connect info"
    );
    assert_eq!(login["metadata"]["method"], "password");

    // Filters and pagination.
    let (_, filtered) =
        call(ada.get(app.url("/organizations/current/audit-events?eventType=logout"))).await;
    assert_eq!(filtered["events"].as_array().unwrap().len(), 1);
    let (status, _) =
        call(ada.get(app.url("/organizations/current/audit-events?eventType=nope"))).await;
    assert_eq!(status, 400);
    let (_, first) = call(ada.get(app.url("/organizations/current/audit-events?limit=2"))).await;
    assert_eq!(first["events"].as_array().unwrap().len(), 2);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a next page")
        .to_string();
    let (_, second) = call(ada.get(app.url(&format!(
        "/organizations/current/audit-events?limit=2&cursor={cursor}"
    ))))
    .await;
    assert_eq!(second["events"].as_array().unwrap().len(), 2);
    assert!(second["nextCursor"].is_null());

    // Bob sees his organization's events, none of Ada's.
    let (_, bobs) = call(bob.get(app.url("/organizations/current/audit-events"))).await;
    assert!(bobs["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["actorUserId"] != ada_id.as_str() && e["targetUserId"] != ada_id.as_str()));

    // A plain member may not read it.
    let (status, invitation) = call(
        ada.post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "carol@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201);
    let carol = browser();
    let (status, _) = call(
        carol
            .post(app.url(&format!(
                "/invitations/{}/accept",
                invitation["token"].as_str().unwrap()
            )))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = call(carol.get(app.url("/organizations/current/audit-events"))).await;
    assert_eq!(status, 403);

    // The unknown-email failure is on record, with no organization.
    let failed = db.audited(Some(AuditEventType::LoginFailed)).await;
    assert_eq!(failed.iter().filter(|e| e.org_id.is_none()).count(), 1);

    db.cleanup().await;
}

// ── where a sign-in counts ───────────────────────────────────────────────

fn id_of(me: &Value, what: &str) -> uuid::Uuid {
    let found = match what {
        "user" => &me["user"]["userId"],
        _ => &me["organization"]["organizationId"],
    };
    found.as_str().expect(what).parse().expect("an id")
}

/// An organization's identity provider vouches for its members there, not
/// for how their accounts sign in everywhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_federated_session_changes_neither_the_second_factor_nor_the_password() {
    let Some(db) = database("mfa_federated").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, me) = signup(&app, "ada@example.com", "Acme").await;
    let (_, backup_codes) = enable_mfa(&app, &ada).await;
    let (user, org) = (id_of(&me, "user"), id_of(&me, "organization"));
    let storage = db.storage();
    let sessions = storage.admin.list_active_sessions_for_org(org, Some(user));
    let session = sessions.await.unwrap()[0].session_id;
    let vouched = async |amr: &[&str]| {
        let amr: Vec<String> = amr.iter().map(|method| method.to_string()).collect();
        let set = storage
            .oidc
            .set_session_authentication(session, Utc::now(), &amr);
        set.await.unwrap();
    };
    let password = json!({ "password": PASSWORD });
    let change = json!({ "currentPassword": PASSWORD, "newPassword": "another battery staple" });
    let attempts = [
        ("/auth/mfa/enroll", &password),
        ("/auth/mfa/confirm", &json!({ "code": "123456" })),
        ("/auth/mfa/backup-codes", &password),
        ("/auth/mfa/disable", &password),
        ("/auth/password", &change),
    ];
    // Nor does a directory the account does not come from.
    for amr in [&["fed"][..], &["pwd", "fed"]] {
        vouched(amr).await;
        for (path, body) in &attempts {
            let (status, answer) = call(ada.post(app.url(path)).json(body)).await;
            assert_eq!(status, 403, "{amr:?} {path}: {answer}");
        }
    }
    assert!(storage.mfa.is_totp_enabled(user).await.unwrap());

    vouched(&["pwd", "otp"]).await;
    let (status, _) = call(ada.post(app.url("/auth/mfa/disable")).json(&password)).await;
    assert_eq!(status, 400, "password alone must not disable active MFA");
    let (status, answer) = call(
        ada.post(app.url("/auth/mfa/disable"))
            .json(&json!({ "code": backup_codes[0] })),
    )
    .await;
    assert_eq!(status, 204, "{answer}");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_account_does_not_move_to_another_organization() {
    let Some(db) = database("lock_switch").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, me) = signup(&app, "ada@example.com", "Acme").await;
    let (_, other) = signup(&app, "owner@example.com", "Other").await;
    let (user, target) = (id_of(&me, "user"), id_of(&other, "organization"));
    use hekatekey_identity::role::{MemberStatus, Role};
    let storage = db.storage();
    let joined = storage
        .orgs
        .add_member(target, user, Role::Member, MemberStatus::Active);
    joined.await.unwrap();

    let wrong = json!({ "email": "ada@example.com", "password": "not her password" });
    for _ in 0..12 {
        call(browser().post(app.url("/auth/login")).json(&wrong)).await;
    }
    let right = json!({ "email": "ada@example.com", "password": PASSWORD });
    let (status, _) = call(browser().post(app.url("/auth/login")).json(&right)).await;
    assert_ne!(status, 200, "the account is locked");

    let switch = || {
        ada.post(app.url("/auth/switch-organization"))
            .json(&json!({ "organizationId": target }))
    };
    let (status, headers, answer) = call_with_headers(switch()).await;
    assert_eq!(status, 429, "{answer}");
    assert!(!sets_session(&headers));
    let new = ada
        .post(app.url("/organizations"))
        .json(&json!({ "name": "New" }));
    let (status, headers, answer) = call_with_headers(new).await;
    assert_eq!(status, 429, "{answer}");
    assert!(!sets_session(&headers));

    use hekatekey_identity::lockout::{Cleared, LockoutKey};
    let ended = storage
        .lockouts
        .clear(LockoutKey::deployment(user), Cleared::Everything);
    ended.await.unwrap();
    let (status, answer) = call(switch()).await;
    assert_eq!(status, 200, "{answer}");
    db.cleanup().await;
}

/// Who joins an organization is held to the locks that count there: one from
/// before they left it, not one of where they come from.
#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_is_held_to_the_locks_of_its_organization() {
    use hekatekey_identity::lockout::{Cleared, FailedFactor, LockoutKey, LockoutPolicy};
    let Some(db) = database("lock_invitation").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, me) = signup(&app, "ada@example.com", "Acme").await;
    let (owner, other) = signup(&app, "owner@example.com", "Other").await;
    let (user, home) = (id_of(&me, "user"), id_of(&me, "organization"));
    let target = id_of(&other, "organization");
    let storage = db.storage();
    let operator = id_of(&other, "user");
    let granted = storage.admin.grant_platform_admin(operator);
    granted.await.unwrap();
    for org in [home, target] {
        let url = app.url(&format!("/admin/organizations/{org}/settings"));
        let own = json!({ "bruteForce": { "failureFactor": 5 } });
        let (status, answer) = call(owner.put(url).json(&own)).await;
        assert_eq!(status, 200, "{answer}");
    }
    let policy = LockoutPolicy::default();
    let lock = async |org| {
        for _ in 0..50 {
            let failed = storage.lockouts.record_failed_attempt(
                LockoutKey::organization(user, org),
                &policy,
                FailedFactor::Password,
                Utc::now(),
            );
            failed.await.unwrap();
        }
    };
    let invite = json!({ "email": "ada@example.com", "role": "member" });
    let invited = owner
        .post(app.url("/organizations/current/invitations"))
        .json(&invite);
    let (status, created) = call(invited).await;
    assert_eq!(status, 201, "{created}");
    let token = created["token"].as_str().unwrap();
    let accept = app.url(&format!("/invitations/{token}/accept"));

    lock(home).await;
    lock(target).await;
    let (status, answer) = call(ada.post(&accept).json(&json!({}))).await;
    assert_eq!(status, 429, "{answer}");
    let there = LockoutKey::organization(user, target);
    let ended = storage
        .lockouts
        .clear(LockoutKey::organization(user, home), Cleared::Everything);
    ended.await.unwrap();
    let password = json!({ "password": PASSWORD });
    let (status, answer) = call(browser().post(&accept).json(&password)).await;
    assert_eq!(status, 401, "{answer}");
    let kept = storage.lockouts.get_lockout_state(there).await.unwrap();
    assert!(kept.locked_until.is_some());

    lock(home).await;
    let ended = storage.lockouts.clear(there, Cleared::Everything);
    ended.await.unwrap();
    let (status, answer) = call(ada.post(&accept).json(&json!({}))).await;
    assert!((200..300).contains(&status), "{status} {answer}");
    db.cleanup().await;
}

/// Checking an API key is slow on purpose, and anyone may send one to any
/// route.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_api_keys_are_limited_per_address_and_known_ones_go_on() {
    let Some(db) = database("api_key_flood").await else {
        return;
    };
    let mut settings = behind_proxy(1000);
    settings["oauthRateLimit"] = json!({ "maxRequests": 3, "windowSeconds": 3600 });
    let app = spawn(&db, settings).await;
    let (ada, _) = signup(&app, "ada@example.com", "Acme").await;
    let created = ada
        .post(app.url("/organizations/current/api-keys"))
        .json(&json!({ "name": "ci", "scopes": [] }));
    let (status, created) = call(created).await;
    assert_eq!(status, 201, "{created}");
    let key = created["key"].as_str().unwrap();
    let (id, secret) = key.rsplit_once('_').unwrap();
    let anyone = reqwest::Client::new();
    let ask = |key: String, from: &'static str| {
        call(
            anyone
                .get(app.url("/auth/options"))
                .bearer_auth(key)
                .header("x-forwarded-for", from),
        )
    };
    // The first check of a good key counts, the ones after it do not.
    for _ in 0..6 {
        let (status, answer) = ask(key.to_string(), "203.0.113.7").await;
        assert_eq!(status, 200, "{answer}");
    }
    let wrong = format!("{id}_{}", secret.chars().rev().collect::<String>());
    for expected in [401, 401, 429, 429] {
        let (status, answer) = ask(wrong.clone(), "203.0.113.7").await;
        assert_eq!(status, expected, "{answer}");
    }
    let over = anyone
        .get(app.url("/auth/options"))
        .bearer_auth(&wrong)
        .header("x-forwarded-for", "203.0.113.7");
    let (status, headers, _) = call_with_headers(over).await;
    assert!(status == 429 && headers.contains_key("retry-after"));
    // Wrong ones neither stop the good one nor another address.
    assert_eq!(ask(key.to_string(), "203.0.113.7").await.0, 200);
    assert_eq!(ask(wrong, "203.0.113.8").await.0, 401);
    db.cleanup().await;
}

/// Whoever holds a session does not guess the first code of an authenticator
/// its owner is setting up: the tries are the account's.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_code_is_not_guessed_without_limit() {
    let Some(db) = database("mfa_confirm_tries").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (ada, me) = signup(&app, "ada@example.com", "Ada").await;
    let enroll = async || {
        let enroll = ada.post(app.url("/auth/mfa/enroll"));
        let (status, body) = call(enroll.json(&json!({ "password": PASSWORD }))).await;
        assert_eq!(status, 200, "{body}");
        body["secret"].as_str().unwrap().to_string()
    };
    let confirm = async |code: &str| {
        let confirm = ada.post(app.url("/auth/mfa/confirm"));
        call(confirm.json(&json!({ "code": code }))).await
    };
    let user = me["user"]["userId"].as_str().unwrap().parse().unwrap();
    let storage = db.storage();

    // The sign-in ended since: the session goes on, without this power.
    let secret = enroll().await;
    storage.sessions.end_sign_ins(user, None).await.unwrap();
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    let (status, body) = confirm(&code).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "sign_in_again", "{body}");
    assert!(!storage.mfa.is_totp_enabled(user).await.unwrap());

    let (ada, _) = {
        let again = browser();
        let login = again.post(app.url("/auth/login"));
        let body = json!({ "email": "ada@example.com", "password": PASSWORD });
        (again.clone(), call(login.json(&body)).await)
    };
    let enroll = ada.post(app.url("/auth/mfa/enroll"));
    let (_, body) = call(enroll.json(&json!({ "password": PASSWORD }))).await;
    let secret = body["secret"].as_str().unwrap().to_string();
    let confirm = async |code: &str| {
        let confirm = ada.post(app.url("/auth/mfa/confirm"));
        call(confirm.json(&json!({ "code": code }))).await
    };
    let far = generate_current_totp_code(&secret, Utc::now() + Duration::hours(1)).unwrap();
    let mut wrong = 0;
    while confirm(&far).await.0 == 400 {
        wrong += 1;
        assert!(wrong <= 10, "more tries than an account has");
    }
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    let (status, body) = confirm(&code).await;
    assert_eq!(status, 429, "{body}");
    assert!(body.get("backupCodes").is_none(), "{body}");
    assert!(!storage.mfa.is_totp_enabled(user).await.unwrap());

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn managing_the_second_factor_is_rate_limited_per_address() {
    let Some(db) = database("mfa_manage_limit").await else {
        return;
    };
    let app = spawn(&db, behind_proxy(3)).await;
    let (ada, _) = signup(&app, "ada@example.com", "Ada").await;
    for (path, address) in [
        ("enroll", "203.0.113.7"),
        ("disable", "203.0.113.8"),
        ("backup-codes", "203.0.113.9"),
    ] {
        let mut statuses = Vec::new();
        for _ in 0..4 {
            let asked = ada.post(app.url(&format!("/auth/mfa/{path}")));
            let asked = asked.header("x-forwarded-for", address);
            // Nothing that is checked: only the limit can refuse the fourth.
            let asked = asked.json(&json!({ "password": "" }));
            statuses.push(call(asked).await.0);
        }
        assert!(!statuses[..3].contains(&429), "{path}: {statuses:?}");
        assert_eq!(statuses[3], 429, "{path}");
    }
    db.cleanup().await;
}
