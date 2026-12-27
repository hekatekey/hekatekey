//! End-to-end proof of who can call Hekatekey, and for which organization:
//! accounts, sessions, organizations, members, invitations, API keys,
//! role-mapped scopes, cross-organization isolation, the cross-site write
//! check and the sign-up policies.
//!
//! A real server on a real port, hit with `reqwest` — a client with a
//! cookie store stands in for a browser, a client with a default
//! `Authorization` header for an integration. The harness (see
//! `hekatekey_server::testing`) also mounts `/whoami` and `/reports`, routes an
//! application would own, to show what each caller may do. Each test gets
//! its own scratch database; skipped when `HEKATEKEY_TEST_DATABASE_URL` is
//! not set.

use hekatekey_identity::rules::OrgRuleViolation;
use hekatekey_server::testing;

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, COOKIE, ORIGIN, SET_COOKIE};
use serde_json::{json, Value};
use testing::{isolated_pool, spawn, App};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

/// A client that keeps cookies, like a browser.
fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("cookie client")
}

/// A client that sends `key` as a bearer token on every request and keeps
/// no cookies.
fn with_api_key(key: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {key}")).expect("header value"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("api key client")
}

/// A client that sends exactly this session cookie and keeps no others.
fn with_cookie(session: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_str(&format!("hekatekey_session={session}")).expect("header value"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("cookie header client")
}

/// Sends `request` and returns its status and JSON body (`Null` when the
/// body is empty or not JSON).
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

/// The session token a response's `Set-Cookie` establishes, if any.
fn session_from(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookie| cookie.strip_prefix("hekatekey_session="))
        .map(|rest| rest.split(';').next().unwrap_or("").to_string())
        .filter(|value| !value.is_empty())
}

/// Signs up `email` with a new organization named `organization`. Returns
/// the signed-in client, the `/auth/me`-shaped response and the session token.
async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value, String) {
    let client = browser();
    let (status, headers, me) =
        call_with_headers(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(status, 201, "signup {email}: {me}");
    let session = session_from(&headers).expect("signup sets the session cookie");
    (client, me, session)
}

/// Invites `email` with `role` into the inviter's current organization;
/// returns `(token, invitation_id)`.
async fn invite(app: &App, inviter: &reqwest::Client, email: &str, role: &str) -> (String, String) {
    let (status, body) = call(
        inviter
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": email, "role": role })),
    )
    .await;
    assert_eq!(status, 201, "invite {email} as {role}: {body}");
    (
        body["token"].as_str().expect("token").to_string(),
        body["invitation"]["invitationId"]
            .as_str()
            .expect("invitationId")
            .to_string(),
    )
}

/// Accepts `token` as someone with no account yet; returns their signed-in
/// client and `/auth/me`.
async fn accept_as_new_account(app: &App, token: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let (status, me) = call(
        client
            .post(app.url(&format!("/invitations/{token}/accept")))
            .json(&json!({ "password": PASSWORD, "displayName": "Invitee" })),
    )
    .await;
    assert_eq!(status, 200, "accept invitation as a new account: {me}");
    (client, me)
}

/// Seeds an account and its organization straight through the identity
/// crate — for deployments where sign-up is closed.
async fn seed_account(pool: &sqlx::PgPool, email: &str, organization: &str) -> Uuid {
    let hash = hekatekey_identity::credential::hash_password(PASSWORD).expect("hash");
    let (_, org, _) = hekatekey_postgres::PgProvisioner::new(pool.clone())
        .create_account_with_organization(
            hekatekey_postgres::NewAccount {
                email,
                display_name: None,
                password_hash: &hash,
            },
            organization,
            None,
        )
        .await
        .expect("seed account");
    org.org_id
}

async fn login(app: &App, email: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let (status, me) = call(
        client
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "login {email}: {me}");
    (client, me)
}

/// Writes a report through the application route that needs
/// `reports:write`; returns the status.
async fn write_report(app: &App, client: &reqwest::Client) -> u16 {
    call(client.post(app.url("/reports"))).await.0
}

fn org_id(me: &Value) -> String {
    me["organization"]["organizationId"]
        .as_str()
        .expect("organization id")
        .to_string()
}

// ── accounts and sessions ────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn signup_login_logout_and_me() {
    let Some((pool, test_db)) = isolated_pool("session").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let anon = reqwest::Client::new();

    let (status, options) = call(anon.get(app.url("/auth/options"))).await;
    assert_eq!((status, options["signupOpen"].clone()), (200, json!(true)));

    let client = browser();
    let (status, headers, me) =
        call_with_headers(client.post(app.url("/auth/signup")).json(&json!({
            "email": "  Ada@Example.com ",
            "password": PASSWORD,
            "displayName": "Ada",
            "organizationName": " Analytical Engines ",
        })))
        .await;
    assert_eq!(status, 201, "{me}");
    let cookie = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|cookie| cookie.starts_with("hekatekey_session="))
        .expect("session cookie")
        .to_string();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(!cookie.contains("Secure"), "{cookie}");
    let session = session_from(&headers).unwrap();
    assert_eq!(me["user"]["email"], "ada@example.com");
    assert_eq!(me["user"]["displayName"], "Ada");
    assert_eq!(me["organization"]["name"], "Analytical Engines");
    assert_eq!(me["organization"]["role"], "owner");
    assert_eq!(me["organizations"].as_array().unwrap().len(), 1);
    let organization = org_id(&me);

    let (status, current) = call(client.get(app.url("/auth/me"))).await;
    assert_eq!(status, 200);
    assert_eq!(org_id(&current), organization);

    // Invalid sign-ups.
    for (body, why) in [
        (
            json!({ "email": "ADA@example.com", "password": PASSWORD, "organizationName": "x" }),
            "an email already registered, in another case",
        ),
        (
            json!({ "email": "bob@example.com", "password": "short", "organizationName": "x" }),
            "a short password",
        ),
        (
            json!({ "email": "bob", "password": PASSWORD, "organizationName": "x" }),
            "an invalid email",
        ),
        (
            json!({ "email": "bob@example.com", "password": PASSWORD, "organizationName": "  " }),
            "a blank organization name",
        ),
    ] {
        let (status, body) = call(anon.post(app.url("/auth/signup")).json(&body)).await;
        assert_eq!(status, 400, "{why}: {body}");
    }

    // Logging out revokes the session server-side, not just the cookie.
    let (status, headers, _) = call_with_headers(client.post(app.url("/auth/logout"))).await;
    assert_eq!(status, 204);
    assert!(headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|value| value.to_str().unwrap().contains("Max-Age=0")));
    assert_eq!(call(client.get(app.url("/auth/me"))).await.0, 401);
    let replay = with_cookie(&session);
    assert_eq!(call(replay.get(app.url("/auth/me"))).await.0, 401);
    assert_eq!(call(replay.get(app.url("/whoami"))).await.0, 401);
    assert_eq!(
        call(with_cookie("not-a-uuid").get(app.url("/whoami")))
            .await
            .0,
        401
    );
    assert_eq!(
        call(with_cookie(&Uuid::new_v4().to_string()).get(app.url("/whoami")))
            .await
            .0,
        401
    );

    // Logging back in, email in any case, lands in the same organization.
    let (status, me) = call(
        client
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ADA@EXAMPLE.COM", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(org_id(&me), organization);
    assert_eq!(call(client.get(app.url("/auth/me"))).await.0, 200);
    let (status, whoami) = call(client.get(app.url("/whoami"))).await;
    assert_eq!(status, 200);
    assert_eq!(whoami["kind"], "user");
    assert_eq!(whoami["orgId"], organization.as_str());
    assert_eq!(whoami["role"], "owner");

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn protected_routes_answer_401_without_a_caller() {
    let Some((pool, test_db)) = isolated_pool("anon").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let anon = reqwest::Client::new();
    let missing = Uuid::new_v4();

    for path in [
        "/whoami".to_string(),
        "/reports".to_string(),
        "/auth/me".to_string(),
        "/auth/sessions".to_string(),
        "/auth/mfa".to_string(),
        "/admin/settings".to_string(),
        format!("/admin/organizations/{missing}/users"),
        format!("/admin/organizations/{missing}/settings"),
        "/admin/seal".to_string(),
        "/organizations/current/members".to_string(),
        "/organizations/current/invitations".to_string(),
        "/organizations/current/api-keys".to_string(),
    ] {
        let (status, body) = call(anon.get(app.url(&path))).await;
        assert_eq!(status, 401, "GET {path}: {body}");
        assert_eq!(body["error"], "authentication required", "GET {path}");
    }
    for (path, body) in [
        ("/reports", json!({})),
        ("/admin/unseal", json!({ "passphrase": "anything at all" })),
        ("/organizations", json!({ "name": "x" })),
        (
            "/auth/switch-organization",
            json!({ "organizationId": missing }),
        ),
        (
            "/auth/password",
            json!({ "currentPassword": PASSWORD, "newPassword": "another password" }),
        ),
    ] {
        let (status, response) = call(anon.post(app.url(path)).json(&body)).await;
        assert_eq!(status, 401, "POST {path}: {response}");
    }

    // A bearer token that is not a valid API key is refused outright.
    for token in [
        "wsk_garbage".to_string(),
        format!(
            "wsk_{}_{}_deadbeef",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ),
        "some-other-token".to_string(),
    ] {
        let (status, _) = call(with_api_key(&token).get(app.url("/whoami"))).await;
        assert_eq!(status, 401, "bearer {token}");
    }

    // What stays public.
    assert_eq!(call(anon.get(app.url("/auth/options"))).await.0, 200);
    assert_eq!(
        call(anon.get(app.url("/.well-known/oauth-authorization-server")))
            .await
            .0,
        200
    );
    assert_eq!(
        call(anon.get(app.url("/.well-known/jwks.json"))).await.0,
        200
    );
    assert_eq!(call(anon.get(app.url("/openapi.json"))).await.0, 200);
    assert_eq!(
        call(anon.get(app.url(&format!("/invitations/{missing}"))))
            .await
            .0,
        404
    );

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passwords_are_401_and_repeated_failures_lock_the_account_silently() {
    let Some((pool, test_db)) = isolated_pool("throttle").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    signup(&app, "ada@example.com", "Ada").await;
    signup(&app, "bob@example.com", "Bob").await;
    let anon = reqwest::Client::new();

    let (status, unknown) = call(
        anon.post(app.url("/auth/login"))
            .json(&json!({ "email": "nobody@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 401, "unknown email: {unknown}");
    assert_eq!(unknown["error"], "wrong email or password");

    // Five failures lock the account (the default policy).
    for attempt in 1..=5 {
        let (status, body) = call(
            anon.post(app.url("/auth/login"))
                .json(&json!({ "email": "ada@example.com", "password": "wrong password" })),
        )
        .await;
        assert_eq!(status, 401, "attempt {attempt}: {body}");
        assert_eq!(body, unknown);
    }
    // Locked: even the right password is refused, and the refusal is
    // byte-for-byte the unknown-email one, so the lock reveals nothing
    // about whether the account exists.
    for password in ["wrong password", PASSWORD] {
        let (status, body) = call(
            anon.post(app.url("/auth/login"))
                .json(&json!({ "email": " ADA@example.com", "password": password })),
        )
        .await;
        assert_eq!(status, 401, "locked, whatever the password: {body}");
        assert_eq!(body, unknown);
    }
    // Another account is unaffected.
    login(&app, "bob@example.com").await;

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_password_checks_the_current_one_and_ends_other_sessions() {
    let Some((pool, test_db)) = isolated_pool("password").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let password_url = app.url("/auth/password");
    const NEW_PASSWORD: &str = "a brand new passphrase";
    let (ada, _, ada_session) = signup(&app, "ada@example.com", "Ada").await;
    // A second session of the same user, opened before the change.
    let (elsewhere, _) = login(&app, "ada@example.com").await;

    // Not signed in.
    let anon = reqwest::Client::new();
    let (status, body) = call(
        anon.post(&password_url)
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "authentication required");

    // An API key is not a user.
    let (_, created) = call(
        ada.post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "k" })),
    )
    .await;
    let key = with_api_key(created["key"].as_str().unwrap());
    let (status, body) = call(
        key.post(&password_url)
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        body["error"],
        "this operation requires a signed-in user, not an API key"
    );

    // Cross-site, with the session cookie.
    let (status, body) = call(
        ada.post(&password_url)
            .header(ORIGIN, "https://evil.example")
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "cross-site request refused");

    // Wrong current password.
    let (status, body) = call(
        ada.post(&password_url)
            .json(&json!({ "currentPassword": "not the password", "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, json!({ "error": "wrong current password" }));

    // A weak new password, and one equal to the current password.
    for (new_password, why) in [("short", "too short"), (PASSWORD, "same as the current")] {
        let (status, body) = call(
            ada.post(&password_url)
                .json(&json!({ "currentPassword": PASSWORD, "newPassword": new_password })),
        )
        .await;
        assert_eq!(status, 400, "{why}: {body}");
    }

    // None of the refused attempts changed anything.
    assert_eq!(call(elsewhere.get(app.url("/auth/me"))).await.0, 200);
    login(&app, "ada@example.com").await;

    let (status, body) = call(
        ada.post(&password_url)
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 204, "{body}");

    // The old password no longer signs in; the new one does.
    let (status, body) = call(
        anon.post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    let (status, body) = call(
        browser()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // The other session opened before the change is over; the one that made
    // the change keeps working.
    assert_eq!(call(elsewhere.get(app.url("/auth/me"))).await.0, 401);
    assert_eq!(call(elsewhere.get(app.url("/whoami"))).await.0, 401);
    assert_eq!(call(ada.get(app.url("/auth/me"))).await.0, 200);
    assert_eq!(
        call(with_cookie(&ada_session).get(app.url("/whoami")))
            .await
            .0,
        200
    );
    assert_eq!(write_report(&app, &ada).await, 201);

    // Wrong current passwords count toward the account lockout.
    let (bob, _, _) = signup(&app, "bob@example.com", "Bob").await;
    for attempt in 1..=5 {
        let (status, body) = call(
            bob.post(&password_url)
                .json(&json!({ "currentPassword": "wrong password", "newPassword": NEW_PASSWORD })),
        )
        .await;
        assert_eq!(status, 401, "attempt {attempt}: {body}");
    }
    let (status, body) = call(
        bob.post(&password_url)
            .json(&json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD })),
    )
    .await;
    assert_eq!(
        status, 429,
        "throttled, even with the right password: {body}"
    );
    let (status, body) = call(
        anon.post(app.url("/auth/login"))
            .json(&json!({ "email": "bob@example.com", "password": PASSWORD })),
    )
    .await;
    // Sign-in shares the lockout, and says so only as a wrong password.
    assert_eq!(status, 401, "sign-in shares the lockout: {body}");
    assert_eq!(body["error"], "wrong email or password");

    test_db.cleanup().await;
}

// ── organizations ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn organizations_can_be_created_switched_and_renamed() {
    let Some((pool, test_db)) = isolated_pool("orgs").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (ada, me, first_session) = signup(&app, "ada@example.com", "First").await;
    let first = org_id(&me);

    let (status, headers, me) = call_with_headers(
        ada.post(app.url("/organizations"))
            .json(&json!({ "name": "Second" })),
    )
    .await;
    assert_eq!(status, 201, "{me}");
    let second = org_id(&me);
    assert_ne!(first, second);
    assert_eq!(me["organization"]["name"], "Second");
    assert_eq!(me["organization"]["role"], "owner");
    assert_eq!(me["organizations"].as_array().unwrap().len(), 2);
    // Creating an organization starts a new session and ends the old one.
    let second_session = session_from(&headers).expect("new session");
    assert_ne!(second_session, first_session);
    assert_eq!(
        call(with_cookie(&first_session).get(app.url("/auth/me")))
            .await
            .0,
        401
    );
    assert_eq!(
        call(
            ada.post(app.url("/organizations"))
                .json(&json!({ "name": " " }))
        )
        .await
        .0,
        400
    );

    let (status, me) = call(
        ada.post(app.url("/auth/switch-organization"))
            .json(&json!({ "organizationId": first })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(org_id(&me), first);
    assert_eq!(
        org_id(&call(ada.get(app.url("/auth/me"))).await.1),
        first,
        "the cookie now carries the switched-to session"
    );
    assert_eq!(
        call(
            ada.post(app.url("/auth/switch-organization"))
                .json(&json!({ "organizationId": Uuid::new_v4() }))
        )
        .await
        .0,
        403
    );

    let (status, me) = call(
        ada.patch(app.url("/organizations/current"))
            .json(&json!({ "name": "Renamed", "timezone": "America/Sao_Paulo" })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["organization"]["name"], "Renamed");
    assert_eq!(me["organization"]["timezone"], "America/Sao_Paulo");
    assert_eq!(
        call(
            ada.patch(app.url("/organizations/current"))
                .json(&json!({ "timezone": "Mars/Olympus_Mons" }))
        )
        .await
        .0,
        400
    );

    // Signing in straight into a chosen organization.
    let fresh = browser();
    let (status, me) = call(fresh.post(app.url("/auth/login")).json(&json!({
        "email": "ada@example.com", "password": PASSWORD, "organizationId": second
    })))
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(org_id(&me), second);

    // Somebody else cannot switch into Ada's organization.
    let (bob, _, _) = signup(&app, "bob@example.com", "Bob").await;
    assert_eq!(
        call(
            bob.post(app.url("/auth/switch-organization"))
                .json(&json!({ "organizationId": first }))
        )
        .await
        .0,
        403
    );

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn members_roles_removal_leave_and_transfer_respect_the_last_owner() {
    let Some((pool, test_db)) = isolated_pool("members").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, owner_me, _) = signup(&app, "owner@example.com", "Acme").await;
    let owner_id = owner_me["user"]["userId"].as_str().unwrap().to_string();
    let (token, _) = invite(&app, &owner, "admin@example.com", "admin").await;
    let (admin, admin_me) = accept_as_new_account(&app, &token).await;
    let admin_id = admin_me["user"]["userId"].as_str().unwrap().to_string();
    assert_eq!(admin_me["organization"]["role"], "admin");
    let (token, _) = invite(&app, &owner, "member@example.com", "member").await;
    let (member, member_me) = accept_as_new_account(&app, &token).await;
    let member_id = member_me["user"]["userId"].as_str().unwrap().to_string();

    let members_url = app.url("/organizations/current/members");
    let member_url = |id: &str| app.url(&format!("/organizations/current/members/{id}"));
    let (status, members) = call(member.get(&members_url)).await;
    assert_eq!(status, 200, "every member can read the member list");
    let roles: Vec<(String, String)> = members
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["email"].as_str().unwrap().to_string(),
                m["role"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        roles,
        vec![
            ("owner@example.com".into(), "owner".into()),
            ("admin@example.com".into(), "admin".into()),
            ("member@example.com".into(), "member".into()),
        ]
    );

    // The last owner can neither leave, be demoted, nor remove themselves.
    assert_eq!(
        call(owner.post(app.url("/organizations/current/leave")))
            .await
            .0,
        400
    );
    assert_eq!(
        call(
            owner
                .patch(member_url(&owner_id))
                .json(&json!({ "role": "admin" }))
        )
        .await
        .0,
        400
    );
    assert_eq!(call(owner.delete(member_url(&owner_id))).await.0, 400);

    // Admins cannot touch owners or grant ownership; members manage nothing.
    for (request, why) in [
        (
            admin
                .patch(member_url(&owner_id))
                .json(&json!({ "role": "member" })),
            "admin demoting the owner",
        ),
        (
            admin.delete(member_url(&owner_id)),
            "admin removing the owner",
        ),
        (
            admin
                .patch(member_url(&member_id))
                .json(&json!({ "role": "owner" })),
            "admin granting ownership",
        ),
        (
            member
                .patch(member_url(&admin_id))
                .json(&json!({ "role": "viewer" })),
            "member changing a role",
        ),
        (
            member.delete(member_url(&admin_id)),
            "member removing someone",
        ),
        (
            admin
                .post(app.url("/organizations/current/transfer-ownership"))
                .json(&json!({ "userId": member_id })),
            "admin transferring ownership",
        ),
        (
            admin
                .post(app.url("/organizations/current/transfer-ownership"))
                .json(&json!({ "userId": admin_id })),
            "admin transferring ownership to themselves",
        ),
    ] {
        let (status, body) = call(request).await;
        assert_eq!(status, 403, "{why}: {body}");
    }
    assert_eq!(
        call(
            owner
                .patch(member_url(&member_id))
                .json(&json!({ "role": "boss" }))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            owner
                .patch(member_url(&Uuid::new_v4().to_string()))
                .json(&json!({ "role": "viewer" }))
        )
        .await
        .0,
        404
    );

    // An admin demotes the member to viewer: it takes effect on the very
    // next request of the member's existing session.
    assert_eq!(write_report(&app, &member).await, 201);
    assert_eq!(
        call(
            admin
                .patch(member_url(&member_id))
                .json(&json!({ "role": "viewer" }))
        )
        .await
        .0,
        204
    );
    assert_eq!(write_report(&app, &member).await, 403);
    let (_, whoami) = call(member.get(app.url("/whoami"))).await;
    assert_eq!(whoami["role"], "viewer");
    assert_eq!(whoami["scopes"], json!(["reports:read"]));

    // Ownership transfer: the owner becomes an admin.
    assert_eq!(
        call(
            owner
                .post(app.url("/organizations/current/transfer-ownership"))
                .json(&json!({ "userId": owner_id }))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            owner
                .post(app.url("/organizations/current/transfer-ownership"))
                .json(&json!({ "userId": admin_id }))
        )
        .await
        .0,
        204
    );
    let (_, me) = call(owner.get(app.url("/auth/me"))).await;
    assert_eq!(me["organization"]["role"], "admin");
    let (_, me) = call(admin.get(app.url("/auth/me"))).await;
    assert_eq!(me["organization"]["role"], "owner");
    assert_eq!(
        call(
            owner
                .patch(member_url(&admin_id))
                .json(&json!({ "role": "member" }))
        )
        .await
        .0,
        403,
        "the former owner, now an admin, cannot demote the new owner"
    );

    // Removing a member ends their access at once.
    assert_eq!(call(admin.delete(member_url(&member_id))).await.0, 204);
    assert_eq!(call(member.get(app.url("/whoami"))).await.0, 401);
    assert_eq!(call(member.get(app.url("/auth/me"))).await.0, 401);

    // The former owner can leave now; with no other organization that
    // signs them out.
    let (status, headers, _) =
        call_with_headers(owner.post(app.url("/organizations/current/leave"))).await;
    assert_eq!(status, 204);
    assert!(headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|value| value.to_str().unwrap().contains("Max-Age=0")));
    assert_eq!(call(owner.get(app.url("/auth/me"))).await.0, 401);
    // And the new, now only, owner cannot.
    assert_eq!(
        call(admin.post(app.url("/organizations/current/leave")))
            .await
            .0,
        400
    );
    let (_, members) = call(admin.get(&members_url)).await;
    assert_eq!(members.as_array().unwrap().len(), 1);

    test_db.cleanup().await;
}

/// Of two owners who leave at once, or remove each other, one stays.
#[tokio::test(flavor = "multi_thread")]
async fn two_owners_going_at_once_leave_one() {
    let Some((pool, test_db)) = isolated_pool("owners").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let cannot_leave = OrgRuleViolation::LastActiveOwnerCannotLeave.to_string();
    for round in 0..4 {
        let (one, _, _) = signup(&app, &format!("one{round}@example.com"), "Acme").await;
        let (token, _) = invite(&app, &one, &format!("two{round}@example.com"), "admin").await;
        let (two, me) = accept_as_new_account(&app, &token).await;
        let id = me["user"]["userId"].as_str().unwrap();
        let url = app.url(&format!("/organizations/current/members/{id}"));
        let promoted = call(one.patch(url).json(&json!({ "role": "owner" }))).await;
        assert_eq!(promoted.0, 204, "{}", promoted.1);

        let leave = |who: &reqwest::Client| call(who.post(app.url("/organizations/current/leave")));
        let answers = tokio::join!(leave(&one), leave(&two));
        let (stayed, refused) = match (answers.0, answers.1) {
            ((204, _), (400, body)) => (two, body),
            ((400, body), (204, _)) => (one, body),
            other => panic!("round {round}: {other:?}"),
        };
        assert_eq!(refused["error"], cannot_leave);
        let (_, me) = call(stayed.get(app.url("/auth/me"))).await;
        assert_eq!(me["organization"]["role"], "owner");
    }
    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitations_are_accepted_by_new_and_existing_accounts_once_and_can_be_revoked() {
    let Some((pool, test_db)) = isolated_pool("invites").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let anon = reqwest::Client::new();
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let invitations_url = app.url("/organizations/current/invitations");
    let accept_url = |token: &str| app.url(&format!("/invitations/{token}/accept"));
    let preview_url = |token: &str| app.url(&format!("/invitations/{token}"));

    for (body, why) in [
        (
            json!({ "email": "new@example.com", "role": "owner" }),
            "owner role",
        ),
        (
            json!({ "email": "new@example.com", "role": "boss" }),
            "unknown role",
        ),
        (json!({ "email": "nope", "role": "member" }), "bad email"),
        (
            json!({ "email": "owner@example.com", "role": "member" }),
            "already a member",
        ),
    ] {
        let (status, response) = call(owner.post(&invitations_url).json(&body)).await;
        assert_eq!(status, 400, "{why}: {response}");
    }

    // ── a new account ──
    let (status, created) = call(
        owner
            .post(&invitations_url)
            .json(&json!({ "email": " New@Example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["invitation"]["email"], "new@example.com");
    assert_eq!(created["invitation"]["state"], "pending");
    let token = created["token"].as_str().unwrap().to_string();
    let invitation_id = created["invitation"]["invitationId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(token.len(), 64);
    let (_, open) = call(owner.get(&invitations_url)).await;
    assert!(open.to_string().contains(&invitation_id));

    let (status, preview) = call(anon.get(preview_url(&token))).await;
    assert_eq!(status, 200);
    assert_eq!(preview["organizationName"], "Acme");
    assert_eq!(preview["email"], "new@example.com");
    assert_eq!(preview["role"], "member");
    assert_eq!(preview["state"], "pending");
    assert_eq!(preview["accountExists"], false);

    assert_eq!(
        call(anon.post(accept_url(&token)).json(&json!({}))).await.0,
        400,
        "a new account needs a password"
    );
    assert_eq!(
        call(
            anon.post(accept_url(&token))
                .json(&json!({ "password": "short" }))
        )
        .await
        .0,
        400
    );
    let (newcomer, me) = accept_as_new_account(&app, &token).await;
    assert_eq!(me["user"]["email"], "new@example.com");
    assert_eq!(me["organization"]["name"], "Acme");
    assert_eq!(me["organization"]["role"], "member");
    assert_eq!(call(newcomer.get(app.url("/whoami"))).await.0, 200);

    // Single use.
    assert_eq!(
        call(
            anon.post(accept_url(&token))
                .json(&json!({ "password": PASSWORD }))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(anon.get(preview_url(&token))).await.1["state"],
        "accepted"
    );
    let (_, open) = call(owner.get(&invitations_url)).await;
    assert!(!open.to_string().contains(&invitation_id));

    // ── an existing account, not signed in ──
    let (eve, eve_me, _) = signup(&app, "eve@example.com", "Eve Org").await;
    let eve_org = org_id(&eve_me);
    let (token, _) = invite(&app, &owner, "eve@example.com", "viewer").await;
    assert_eq!(
        call(anon.get(preview_url(&token))).await.1["accountExists"],
        true
    );
    assert_eq!(
        call(anon.post(accept_url(&token)).json(&json!({}))).await.0,
        400
    );
    assert_eq!(
        call(
            anon.post(accept_url(&token))
                .json(&json!({ "password": "not eve's password" }))
        )
        .await
        .0,
        401
    );
    let eve_elsewhere = browser();
    let (status, me) = call(
        eve_elsewhere
            .post(accept_url(&token))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["organization"]["name"], "Acme");
    assert_eq!(me["organization"]["role"], "viewer");
    assert_eq!(me["organizations"].as_array().unwrap().len(), 2);
    // Leaving continues in the account's other organization.
    let (status, me) = call(eve_elsewhere.post(app.url("/organizations/current/leave"))).await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(org_id(&me), eve_org);

    // ── an existing account, signed in ──
    let (token, _) = invite(&app, &owner, "eve@example.com", "admin").await;
    // They left Acme since this sign-in, which opens no way back into it. The
    // invitation waits for a new one.
    let (status, ended) = call(eve.post(accept_url(&token))).await;
    assert_eq!(status, 403, "{ended}");
    assert_eq!(ended["code"], "sign_in_again");
    let still = call(anon.get(preview_url(&token))).await.1;
    assert_eq!(still["state"], "pending");
    let again = json!({
        "email": "eve@example.com", "password": PASSWORD, "organizationId": eve_org,
    });
    let (status, me) = call(eve.post(app.url("/auth/login")).json(&again)).await;
    assert_eq!(status, 200, "{me}");
    let (status, me) = call(eve.post(accept_url(&token))).await;
    assert_eq!(status, 200, "accept with no body while signed in: {me}");
    assert_eq!(me["organization"]["name"], "Acme");
    assert_eq!(me["organization"]["role"], "admin");

    // Signed in as somebody other than the invitee.
    let (token, zed_invitation) = invite(&app, &owner, "zed@example.com", "member").await;
    assert_eq!(
        call(eve.post(accept_url(&token)).json(&json!({}))).await.0,
        403
    );

    // Another organization cannot revoke it; its own can, once.
    let (bob, _, _) = signup(&app, "bob@example.com", "Bob Org").await;
    let revoke_url = app.url(&format!(
        "/organizations/current/invitations/{zed_invitation}"
    ));
    assert_eq!(call(bob.delete(&revoke_url)).await.0, 404);
    assert_eq!(
        call(anon.get(preview_url(&token))).await.1["state"],
        "pending"
    );
    assert_eq!(call(owner.delete(&revoke_url)).await.0, 204);
    assert_eq!(
        call(anon.get(preview_url(&token))).await.1["state"],
        "revoked"
    );
    assert_eq!(
        call(
            anon.post(accept_url(&token))
                .json(&json!({ "password": PASSWORD }))
        )
        .await
        .0,
        400
    );
    assert_eq!(call(owner.delete(&revoke_url)).await.0, 404);

    let unknown = "0".repeat(64);
    assert_eq!(call(anon.get(preview_url(&unknown))).await.0, 404);
    assert_eq!(
        call(
            anon.post(accept_url(&unknown))
                .json(&json!({ "password": PASSWORD }))
        )
        .await
        .0,
        404
    );

    // Whoever invites has the token too: accepting verified no address.
    let verified: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hekatekey_users WHERE email_verified")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verified, 0);

    test_db.cleanup().await;
}

// ── roles and scopes ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_members_scopes_come_from_the_role_scopes_setting() {
    let Some((pool, test_db)) = isolated_pool("viewer").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let (token, _) = invite(&app, &owner, "viewer@example.com", "viewer").await;
    let (viewer, me) = accept_as_new_account(&app, &token).await;
    assert_eq!(me["organization"]["role"], "viewer");

    // The application routes enforce the scopes Hekatekey resolved: the
    // default test settings let a viewer read and nobody else.
    let (status, whoami) = call(viewer.get(app.url("/whoami"))).await;
    assert_eq!(status, 200);
    assert_eq!(whoami["role"], "viewer");
    assert_eq!(whoami["scopes"], json!(["reports:read"]));
    assert_eq!(call(viewer.get(app.url("/reports"))).await.0, 200);
    let (status, body) = call(viewer.post(app.url("/reports"))).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        body["error"],
        "this credential lacks the `reports:write` scope"
    );
    assert_eq!(write_report(&app, &owner).await, 201);
    let (_, whoami) = call(owner.get(app.url("/whoami"))).await;
    assert_eq!(whoami["scopes"], json!(["reports:read", "reports:write"]));

    // Hekatekey's own management routes follow the role, not the scopes.
    assert_eq!(
        call(viewer.get(app.url("/organizations/current/members")))
            .await
            .0,
        200
    );
    for request in [
        viewer
            .patch(app.url("/organizations/current"))
            .json(&json!({ "name": "Mine" })),
        viewer
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "x@example.com", "role": "viewer" })),
        viewer.get(app.url("/organizations/current/invitations")),
        viewer.get(app.url("/organizations/current/api-keys")),
        viewer
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "k" })),
    ] {
        let (status, body) = call(request).await;
        assert_eq!(status, 403, "{body}");
    }

    // Changing the mapping changes what every member holds, on their next
    // request, without signing anyone out.
    testing::store_settings(
        &pool,
        &json!({
            "issuer": app.base,
            "scopeCatalog": ["reports:read", "reports:write"],
            "roleScopes": { "viewer": ["reports:read", "reports:write"] }
        }),
    )
    .await;
    app.state.reload_settings().await.unwrap();
    assert_eq!(write_report(&app, &viewer).await, 201);
    let (_, whoami) = call(owner.get(app.url("/whoami"))).await;
    assert_eq!(whoami["scopes"], json!([]), "owner is no longer mapped");

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn api_keys_authenticate_as_the_organization_until_revoked() {
    let Some((pool, test_db)) = isolated_pool("apikeys").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, me, _) = signup(&app, "owner@example.com", "Acme").await;
    let organization = org_id(&me);
    let keys_url = app.url("/organizations/current/api-keys");

    let (token, _) = invite(&app, &owner, "member@example.com", "member").await;
    let (member, _) = accept_as_new_account(&app, &token).await;
    assert_eq!(
        call(member.post(&keys_url).json(&json!({ "name": "mine" })))
            .await
            .0,
        403
    );
    assert_eq!(
        call(owner.post(&keys_url).json(&json!({ "name": "  " })))
            .await
            .0,
        400
    );

    let (status, created) = call(
        owner
            .post(&keys_url)
            .json(&json!({ "name": "ci", "scopes": ["reports:read"] })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let key = created["key"].as_str().unwrap().to_string();
    let key_id = created["apiKey"]["keyId"].as_str().unwrap().to_string();
    assert!(key.starts_with("wsk_"), "{key}");
    assert!(created["apiKey"]["revokedAt"].is_null());
    assert_eq!(created["apiKey"]["scopes"], json!(["reports:read"]));

    let integration = with_api_key(&key);
    let (status, whoami) = call(integration.get(app.url("/whoami"))).await;
    assert_eq!(status, 200);
    assert_eq!(whoami["kind"], "apiKey");
    assert_eq!(whoami["orgId"], organization.as_str());
    assert_eq!(whoami["clientId"], key_id.as_str());
    assert_eq!(call(integration.get(app.url("/reports"))).await.0, 200);
    assert_eq!(
        write_report(&app, &integration).await,
        403,
        "a key holds what it was minted with, nothing more"
    );

    // A key is not a user: account and organization management refuse it.
    for request in [
        integration.get(app.url("/auth/me")),
        integration.get(&keys_url),
        integration
            .post(&keys_url)
            .json(&json!({ "name": "child" })),
        integration
            .post(app.url("/organizations"))
            .json(&json!({ "name": "Shadow" })),
        integration.get(app.url("/organizations/current/members")),
    ] {
        let (status, body) = call(request).await;
        assert_eq!(status, 403, "{body}");
    }

    let mut tampered = key.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    assert_eq!(
        call(with_api_key(&tampered).get(app.url("/whoami")))
            .await
            .0,
        401
    );

    let (_, keys) = call(owner.get(&keys_url)).await;
    assert!(keys.to_string().contains(&key_id));
    assert!(
        !keys.to_string().contains(&key),
        "the key itself is shown once"
    );

    // Another organization's admin cannot revoke it.
    let (bob, _, _) = signup(&app, "bob@example.com", "Bob Org").await;
    let revoke_url = app.url(&format!("/organizations/current/api-keys/{key_id}"));
    assert_eq!(call(bob.delete(&revoke_url)).await.0, 404);
    assert_eq!(call(integration.get(app.url("/whoami"))).await.0, 200);

    assert_eq!(call(owner.delete(&revoke_url)).await.0, 204);
    assert_eq!(call(integration.get(app.url("/whoami"))).await.0, 401);
    let (_, keys) = call(owner.get(&keys_url)).await;
    let revoked = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["keyId"] == key_id.as_str())
        .unwrap();
    assert!(!revoked["revokedAt"].is_null());

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn api_key_scopes_must_be_registered_in_the_catalog() {
    let Some((pool, test_db)) = isolated_pool("scopecatalog").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let keys_url = app.url("/organizations/current/api-keys");

    for (scopes, why) in [
        (json!(["reports:delete"]), "not registered"),
        (
            json!(["reports:read", "admin"]),
            "one of them not registered",
        ),
        (json!(["Reports:Read"]), "malformed"),
        (json!(["has space"]), "malformed"),
    ] {
        let (status, body) = call(
            owner
                .post(&keys_url)
                .json(&json!({ "name": "k", "scopes": scopes })),
        )
        .await;
        assert_eq!(status, 400, "{why}: {body}");
    }

    // No scopes asked for: a key that only identifies its organization.
    let (status, created) = call(owner.post(&keys_url).json(&json!({ "name": "bare" }))).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["apiKey"]["scopes"], json!([]));
    let bare = with_api_key(created["key"].as_str().unwrap());
    assert_eq!(call(bare.get(app.url("/whoami"))).await.0, 200);
    assert_eq!(call(bare.get(app.url("/reports"))).await.0, 403);

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_default_empty_catalog_no_key_can_carry_a_scope() {
    let Some((pool, test_db)) = isolated_pool("emptycatalog").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "scopeCatalog": [], "roleScopes": {} })).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let (status, body) = call(
        owner
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "k", "scopes": ["read"] })),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("not registered"),
        "{body}"
    );
    let (_, whoami) = call(owner.get(app.url("/whoami"))).await;
    assert_eq!(whoami["scopes"], json!([]));

    test_db.cleanup().await;
}

// ── isolation ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn one_organizations_data_is_invisible_to_another() {
    let Some((pool, test_db)) = isolated_pool("isolation").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;

    // ── organization A: members, an invitation, an API key ──
    let (alice, me, _) = signup(&app, "alice@example.com", "A").await;
    let org_a = org_id(&me);
    let (invite_token, invitation_id) = invite(&app, &alice, "carol@example.com", "member").await;
    let (_, created) = call(
        alice
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "alice-ci" })),
    )
    .await;
    let alice_key_id = created["apiKey"]["keyId"].as_str().unwrap().to_string();
    let alice_id = me["user"]["userId"].as_str().unwrap().to_string();

    // ── organization B: a different user, a session and an API key ──
    let (bob, _, _) = signup(&app, "bob@example.com", "B").await;
    let (_, created) = call(
        bob.post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "bob-ci" })),
    )
    .await;
    let bob_key = with_api_key(created["key"].as_str().unwrap());

    // Listings show only B's own.
    for path in [
        "/organizations/current/members",
        "/organizations/current/invitations",
        "/organizations/current/api-keys",
    ] {
        let (status, listing) = call(bob.get(app.url(path))).await;
        assert_eq!(status, 200, "GET {path}");
        let text = listing.to_string();
        for secret in [
            alice_id.as_str(),
            invitation_id.as_str(),
            alice_key_id.as_str(),
            "alice@example.com",
            "carol@example.com",
        ] {
            assert!(!text.contains(secret), "GET {path} leaks {secret}: {text}");
        }
    }
    // Acting on A's things by id looks exactly like acting on nothing.
    for (method, path) in [
        (
            "DELETE",
            format!("/organizations/current/api-keys/{alice_key_id}"),
        ),
        (
            "DELETE",
            format!("/organizations/current/invitations/{invitation_id}"),
        ),
        (
            "DELETE",
            format!("/organizations/current/members/{alice_id}"),
        ),
        ("GET", format!("/admin/organizations/{org_a}/users")),
        ("GET", format!("/admin/organizations/{org_a}/sessions")),
    ] {
        let url = app.url(&path);
        let request = match method {
            "GET" => bob.get(url),
            _ => bob.delete(url),
        };
        let (status, response) = call(request).await;
        assert_eq!(
            status, 404,
            "{method} {path} must be 404 (not 403, which would confirm it exists): {response}"
        );
    }
    // Switching into A is refused.
    assert_eq!(
        call(
            bob.post(app.url("/auth/switch-organization"))
                .json(&json!({ "organizationId": org_a }))
        )
        .await
        .0,
        403
    );
    // B's key speaks for B, whatever it asks.
    let (_, whoami) = call(bob_key.get(app.url("/whoami"))).await;
    assert_ne!(whoami["orgId"], org_a.as_str());

    // ── the same user in a second organization sees none of the first ──
    let (status, me) = call(
        alice
            .post(app.url("/organizations"))
            .json(&json!({ "name": "A2" })),
    )
    .await;
    assert_eq!(status, 201);
    assert_ne!(org_id(&me), org_a);
    let (_, invitations) = call(alice.get(app.url("/organizations/current/invitations"))).await;
    assert!(!invitations.to_string().contains(&invitation_id));

    // ── and A is untouched ──
    let (status, preview) =
        call(reqwest::Client::new().get(app.url(&format!("/invitations/{invite_token}")))).await;
    assert_eq!(status, 200);
    assert_eq!(preview["state"], "pending");

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cross_site_writes_with_the_session_cookie_are_refused() {
    let Some((pool, test_db)) = isolated_pool("csrf").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (ada, _, _) = signup(&app, "ada@example.com", "Ada").await;
    let evil = "https://evil.example";

    let (status, body) = call(ada.post(app.url("/reports")).header(ORIGIN, evil)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "cross-site request refused");
    assert_eq!(
        call(
            ada.post(app.url("/organizations/current/api-keys"))
                .header("sec-fetch-site", "cross-site")
                .json(&json!({ "name": "stolen" }))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(ada.post(app.url("/auth/logout")).header(ORIGIN, evil))
            .await
            .0,
        403
    );
    assert_eq!(
        call(ada.get(app.url("/auth/me"))).await.0,
        200,
        "the refused logout did not end the session"
    );
    let (_, keys) = call(ada.get(app.url("/organizations/current/api-keys"))).await;
    assert!(keys.as_array().unwrap().is_empty());

    // Reads are fine from anywhere (the response is not readable cross-site
    // without CORS anyway), and a same-origin write goes through.
    assert_eq!(
        call(ada.get(app.url("/reports")).header(ORIGIN, evil))
            .await
            .0,
        200
    );
    assert_eq!(
        call(
            ada.post(app.url("/reports"))
                .header(ORIGIN, app.base.as_str())
                .header("sec-fetch-site", "same-origin")
        )
        .await
        .0,
        201
    );

    // Signing up or in cross-site is refused too (login CSRF).
    let anon = reqwest::Client::new();
    assert_eq!(
        call(
            anon.post(app.url("/auth/login"))
                .header(ORIGIN, evil)
                .json(&json!({ "email": "ada@example.com", "password": PASSWORD }))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(anon.post(app.url("/auth/signup")).header(ORIGIN, evil).json(
            &json!({ "email": "eve@example.com", "password": PASSWORD, "organizationName": "E" })
        ))
        .await
        .0,
        403
    );

    // A bearer API key is never sent implicitly, so it skips the check.
    let (_, created) = call(
        ada.post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "k", "scopes": ["reports:write"] })),
    )
    .await;
    let key = with_api_key(created["key"].as_str().unwrap());
    assert_eq!(
        call(key.post(app.url("/reports")).header(ORIGIN, evil))
            .await
            .0,
        201
    );

    test_db.cleanup().await;
}

// ── deployment settings ──────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn invite_only_closes_signup_but_invitations_still_create_accounts() {
    let Some((pool, test_db)) = isolated_pool("inviteonly").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "signup": "invite-only" })).await;
    let anon = reqwest::Client::new();
    assert_eq!(
        call(anon.get(app.url("/auth/options"))).await.1["signupOpen"],
        false
    );
    let (status, body) = call(anon.post(app.url("/auth/signup")).json(
        &json!({ "email": "first@example.com", "password": PASSWORD, "organizationName": "F" }),
    ))
    .await;
    assert_eq!(status, 403, "even the very first account: {body}");

    seed_account(&pool, "root@example.com", "Seeded").await;
    let (root, _) = login(&app, "root@example.com").await;
    let (token, _) = invite(&app, &root, "new@example.com", "member").await;
    let (_, me) = accept_as_new_account(&app, &token).await;
    assert_eq!(me["organization"]["name"], "Seeded");

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn first_account_only_allows_exactly_one_signup() {
    let Some((pool, test_db)) = isolated_pool("firstonly").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "signup": "first-account-only" })).await;
    let anon = reqwest::Client::new();
    assert_eq!(
        call(anon.get(app.url("/auth/options"))).await.1["signupOpen"],
        true
    );
    let (first, _, _) = signup(&app, "first@example.com", "First").await;
    assert_eq!(
        call(anon.get(app.url("/auth/options"))).await.1["signupOpen"],
        false
    );
    let (status, _) = call(anon.post(app.url("/auth/signup")).json(
        &json!({ "email": "second@example.com", "password": PASSWORD, "organizationName": "S" }),
    ))
    .await;
    assert_eq!(status, 403);
    let (token, _) = invite(&app, &first, "second@example.com", "admin").await;
    let (_, me) = accept_as_new_account(&app, &token).await;
    assert_eq!(me["organization"]["name"], "First");

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_account_is_one_even_of_several_at_once() {
    let Some((pool, test_db)) = isolated_pool("firstofmany").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "signup": "first-account-only" })).await;
    let mut signups = tokio::task::JoinSet::new();
    for n in 0..4 {
        let request = reqwest::Client::new()
            .post(app.url("/auth/signup"))
            .json(&json!({
                "email": format!("first-{n}@example.com"),
                "password": PASSWORD,
                "organizationName": format!("Org {n}"),
            }));
        signups.spawn(async move { request.send().await.unwrap().status().as_u16() });
    }
    let mut statuses = signups.join_all().await;
    statuses.sort();
    assert_eq!(statuses, [201, 403, 403, 403]);
    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_lifetime_follows_the_organization_override() {
    let Some((pool, test_db)) = isolated_pool("sessionttl").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(
        &pool,
        json!({ "sessionTtlHours": 48, "secureCookies": true }),
    )
    .await;
    let client = reqwest::Client::new();
    let (status, headers, me) = call_with_headers(client.post(app.url("/auth/signup")).json(
        &json!({ "email": "ada@example.com", "password": PASSWORD, "organizationName": "Ada" }),
    ))
    .await;
    assert_eq!(status, 201);
    let cookie = |headers: &HeaderMap| {
        headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|cookie| cookie.starts_with("hekatekey_session="))
            .unwrap()
            .to_string()
    };
    let global = cookie(&headers);
    assert!(global.contains("Max-Age=172800"), "{global}");
    assert!(global.contains("Secure"), "{global}");

    hekatekey_postgres::PgSettingsStore::new(pool.clone())
        .put(
            hekatekey_postgres::SettingsScope::Organization(org_id(&me).parse().unwrap()),
            &json!({ "sessions": { "maxSeconds": 3600 } }),
            None,
        )
        .await
        .unwrap();
    app.state.reload_settings().await.unwrap();
    let (status, headers, _) = call_with_headers(
        client
            .post(app.url("/auth/login"))
            .json(&json!({ "email": "ada@example.com", "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200);
    let overridden = cookie(&headers);
    assert!(overridden.contains("Max-Age=3600"), "{overridden}");

    test_db.cleanup().await;
}
