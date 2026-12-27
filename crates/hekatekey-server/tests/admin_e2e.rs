//! End-to-end proof of session and user administration over HTTP: your own
//! sessions, an organization's members and sessions (owners/admins, never
//! across organizations), and platform-operator account disable and
//! organization suspension — including that each block really stops the
//! blocked session, login or API key.
//!
//! Same harness as `auth_e2e.rs`: a real server on a real port and a
//! scratch database per test; skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use testing::{isolated_pool, spawn, App};

use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::role::Role;
use hekatekey_identity::session::SessionToken;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, COOKIE, SET_COOKIE};
use serde_json::{json, Value};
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

fn org_id(me: &Value) -> String {
    me["organization"]["organizationId"]
        .as_str()
        .expect("organization id")
        .to_string()
}

fn user_id(me: &Value) -> String {
    me["user"]["userId"].as_str().expect("user id").to_string()
}

/// Signs `email` in and returns the client plus the raw session id.
async fn login_with_session(app: &App, email: &str) -> (reqwest::Client, String) {
    let (status, headers, me) = call_with_headers(
        reqwest::Client::new()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "login {email}: {me}");
    let session = session_from(&headers).expect("login sets the session cookie");
    (with_cookie(&session), session)
}

async fn status_of(request: reqwest::RequestBuilder) -> u16 {
    call(request).await.0
}

async fn login_status(app: &App, email: &str) -> (u16, Value) {
    call(
        reqwest::Client::new()
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": PASSWORD })),
    )
    .await
}

/// An organization with an owner, an admin and a member, each signed in.
struct Org {
    id: String,
    owner: reqwest::Client,
    owner_id: String,
    admin: reqwest::Client,
    admin_id: String,
    member: reqwest::Client,
    member_id: String,
}

async fn seeded_org(app: &App, slug: &str) -> Org {
    let (owner, me, _) = signup(app, &format!("owner@{slug}.test"), slug).await;
    let (token, _) = invite(app, &owner, &format!("admin@{slug}.test"), "admin").await;
    let (admin, admin_me) = accept_as_new_account(app, &token).await;
    let (token, _) = invite(app, &owner, &format!("member@{slug}.test"), "member").await;
    let (member, member_me) = accept_as_new_account(app, &token).await;
    Org {
        id: org_id(&me),
        owner,
        owner_id: user_id(&me),
        admin,
        admin_id: user_id(&admin_me),
        member,
        member_id: user_id(&member_me),
    }
}

// ── your own sessions ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_user_lists_and_ends_their_own_sessions_without_ever_seeing_a_token() {
    let Some((pool, test_db)) = isolated_pool("own_sessions").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (_, _, first) = signup(&app, "ada@example.com", "Engines").await;
    let a = with_cookie(&first);
    let (b, second) = login_with_session(&app, "ada@example.com").await;
    let (c, third) = login_with_session(&app, "ada@example.com").await;

    let (status, list) = call(a.get(app.url("/auth/sessions"))).await;
    assert_eq!(status, 200, "{list}");
    let list = list.as_array().expect("array").clone();
    assert_eq!(list.len(), 3);
    let text = serde_json::to_string(&list).unwrap();
    let id_of = |token: &str| SessionToken::parse(token).unwrap().session_id();
    for token in [&first, &second, &third] {
        assert!(
            !text.contains(token.as_str()) && !text.contains(&id_of(token).to_string()),
            "a listing leaked a session token or id"
        );
    }
    let current: Vec<&Value> = list
        .iter()
        .filter(|s| s["current"] == json!(true))
        .collect();
    assert_eq!(current.len(), 1);
    let ref_of = |seen_from: &Vec<Value>, current: bool| -> Vec<String> {
        seen_from
            .iter()
            .filter(|s| s["current"] == json!(current))
            .map(|s| s["sessionRef"].as_str().unwrap().to_string())
            .collect()
    };
    let a_ref = ref_of(&list, true)[0].clone();

    // The raw session id is not a ref.
    assert_eq!(
        status_of(a.delete(app.url(&format!("/auth/sessions/{}", id_of(&second))))).await,
        404
    );

    // End B from A.
    let (_, from_b) = call(b.get(app.url("/auth/sessions"))).await;
    let b_ref = ref_of(from_b.as_array().unwrap(), true)[0].clone();
    assert_eq!(
        status_of(a.delete(app.url(&format!("/auth/sessions/{b_ref}")))).await,
        204
    );
    assert_eq!(status_of(b.get(app.url("/auth/me"))).await, 401);
    assert_eq!(status_of(c.get(app.url("/auth/me"))).await, 200);

    // Everyone else but A.
    let (status, body) = call(a.post(app.url("/auth/sessions/revoke-others"))).await;
    assert_eq!((status, body["revoked"].clone()), (200, json!(1)));
    assert_eq!(status_of(c.get(app.url("/auth/me"))).await, 401);
    assert_eq!(status_of(a.get(app.url("/auth/me"))).await, 200);

    // Someone else's ref is not found.
    let (_, _, other) = signup(&app, "bob@example.com", "Bobs").await;
    let (_, bob_list) = call(with_cookie(&other).get(app.url("/auth/sessions"))).await;
    let bob_ref = ref_of(bob_list.as_array().unwrap(), true)[0].clone();
    assert_eq!(
        status_of(a.delete(app.url(&format!("/auth/sessions/{bob_ref}")))).await,
        404
    );
    assert_eq!(
        status_of(with_cookie(&other).get(app.url("/auth/me"))).await,
        200
    );

    // Ending the current session signs out and clears the cookie.
    let (status, headers, _) =
        call_with_headers(a.delete(app.url(&format!("/auth/sessions/{a_ref}")))).await;
    assert_eq!(status, 204);
    assert!(headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap().contains("Max-Age=0")));
    assert_eq!(status_of(a.get(app.url("/auth/me"))).await, 401);

    test_db.cleanup().await;
}

// ── an organization's members and sessions ───────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn owners_and_admins_administer_members_within_their_organization_only() {
    let Some((pool, test_db)) = isolated_pool("org_admin").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let x = seeded_org(&app, "xcorp").await;
    let y = seeded_org(&app, "ycorp").await;
    let users = |org: &str| app.url(&format!("/admin/organizations/{org}/users"));
    let member_action = |org: &str, user: &str, action: &str| {
        app.url(&format!("/admin/organizations/{org}/users/{user}/{action}"))
    };

    // The directory: managers only, with admin state.
    let (status, page) = call(x.admin.get(users(&x.id))).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["total"], json!(3));
    let first = &page["members"][0];
    assert_eq!(first["userId"], json!(x.owner_id));
    assert_eq!(first["mfaEnabled"], json!(false));
    assert!(first["lastSignInAt"].is_string());
    assert!(first["suspendedAt"].is_null() && first["disabledAt"].is_null());
    let (_, found) = call(x.admin.get(users(&x.id)).query(&[("search", "MEMBER@")])).await;
    assert_eq!(found["total"], json!(1));
    assert_eq!(status_of(x.member.get(users(&x.id))).await, 403);

    // Never across organizations: an outsider gets a 404, for reads and
    // writes alike, and nothing changes.
    assert_eq!(status_of(y.owner.get(users(&x.id))).await, 404);
    assert_eq!(
        status_of(y.owner.post(member_action(&x.id, &x.member_id, "suspend"))).await,
        404
    );
    assert_eq!(
        status_of(
            y.owner
                .get(app.url(&format!("/admin/organizations/{}/sessions", x.id)))
        )
        .await,
        404
    );
    assert_eq!(status_of(x.member.get(app.url("/auth/me"))).await, 200);
    // Nor can X's owner reach Y's member through X's organization.
    assert_eq!(
        status_of(x.owner.post(member_action(&x.id, &y.member_id, "suspend"))).await,
        404
    );

    // An admin never acts on an owner; nobody acts on themselves here.
    assert_eq!(
        status_of(x.admin.post(member_action(&x.id, &x.owner_id, "suspend"))).await,
        403
    );
    assert_eq!(
        status_of(x.admin.post(member_action(&x.id, &x.owner_id, "sign-out"))).await,
        403
    );
    assert_eq!(
        status_of(x.admin.delete(users(&x.id) + "/" + &x.owner_id)).await,
        403
    );
    assert_eq!(
        status_of(x.owner.post(member_action(&x.id, &x.owner_id, "suspend"))).await,
        403
    );

    // Suspension: sessions end, login no longer lands in the organization,
    // other organizations are unaffected.
    let (status, body) = call(x.admin.post(member_action(&x.id, &x.member_id, "suspend"))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["revoked"], json!(1));
    assert_eq!(status_of(x.member.get(app.url("/auth/me"))).await, 401);
    let (status, _) = login_status(&app, "member@xcorp.test").await;
    assert_eq!(status, 403, "the member's only organization is blocked");
    let (_, page) = call(x.owner.get(users(&x.id)).query(&[("suspended", "true")])).await;
    assert_eq!(page["total"], json!(1));
    assert_eq!(status_of(y.member.get(app.url("/auth/me"))).await, 200);

    assert_eq!(
        status_of(
            x.admin
                .post(member_action(&x.id, &x.member_id, "reactivate"))
        )
        .await,
        204
    );
    let (member, _) = login_with_session(&app, "member@xcorp.test").await;
    assert_eq!(status_of(member.get(app.url("/auth/me"))).await, 200);

    // Sessions: list (filtered), revoke by ref, owner's sessions protected
    // from an admin.
    let sessions = app.url(&format!("/admin/organizations/{}/sessions", x.id));
    let (status, list) = call(
        x.admin
            .get(&sessions)
            .query(&[("userId", x.owner_id.as_str())]),
    )
    .await;
    assert_eq!(status, 200, "{list}");
    let owner_ref = list[0]["sessionRef"].as_str().unwrap().to_string();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(
        status_of(x.admin.delete(format!("{sessions}/{owner_ref}"))).await,
        403
    );
    let (_, list) = call(
        x.owner
            .get(&sessions)
            .query(&[("userId", x.member_id.as_str())]),
    )
    .await;
    let member_ref = list[0]["sessionRef"].as_str().unwrap().to_string();
    assert_eq!(
        status_of(y.owner.delete(format!("{sessions}/{member_ref}"))).await,
        404
    );
    assert_eq!(
        status_of(x.owner.delete(format!("{sessions}/{member_ref}"))).await,
        204
    );
    assert_eq!(status_of(member.get(app.url("/auth/me"))).await, 401);

    // Force sign-out.
    let (member, _) = login_with_session(&app, "member@xcorp.test").await;
    let (status, body) = call(x.owner.post(member_action(&x.id, &x.member_id, "sign-out"))).await;
    assert_eq!((status, body["revoked"].clone()), (200, json!(1)));
    assert_eq!(status_of(member.get(app.url("/auth/me"))).await, 401);

    // Removal ends the admin's sessions and membership.
    assert_eq!(
        status_of(x.owner.delete(users(&x.id) + "/" + &x.admin_id)).await,
        204
    );
    assert_eq!(status_of(x.admin.get(app.url("/auth/me"))).await, 401);
    let (_, page) = call(x.owner.get(users(&x.id))).await;
    assert_eq!(page["total"], json!(2));

    test_db.cleanup().await;
}

// ── platform operators ───────────────────────────────────────────────────

/// An identity provider's word is not enough to act on an owner.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_acts_on_another_owner_only_when_signed_in_directly() {
    let Some((pool, db)) = isolated_pool("federated_owner").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let x = seeded_org(&app, "x").await;
    let storage = app.state.storage();
    let (org, other) = (x.id.parse().unwrap(), x.admin_id.parse().unwrap());
    let promoted = storage.orgs.change_member_role(org, other, Role::Owner);
    promoted.await.unwrap();
    let (owner, cookie) = login_with_session(&app, "owner@x.test").await;
    let session = SessionToken::parse(&cookie).unwrap().session_id();
    let vouched = ["fed".to_string()];
    let vouched = storage
        .oidc
        .set_session_authentication(session, chrono::Utc::now(), &vouched);
    vouched.await.unwrap();

    let sessions = app.url(&format!("/admin/organizations/{}/sessions", x.id));
    let owners = x.owner.get(&sessions).query(&[("userId", &x.admin_id)]);
    let (status, list) = call(owners).await;
    assert_eq!(status, 200, "{list}");
    let owners = format!("{sessions}/{}", list[0]["sessionRef"].as_str().unwrap());
    let member = |id: &str, action: &str| {
        app.url(&format!("/admin/organizations/{}/users/{id}{action}", x.id))
    };
    for request in [
        owner.post(member(&x.admin_id, "/suspend")),
        owner.post(member(&x.admin_id, "/reactivate")),
        owner.post(member(&x.admin_id, "/sign-out")),
        owner.delete(member(&x.admin_id, "")),
        owner.delete(&owners),
    ] {
        let (status, body) = call(request).await;
        assert_eq!(status, 403, "{body}");
    }
    assert_eq!(status_of(x.admin.get(app.url("/auth/me"))).await, 200);
    let member_below = owner.post(member(&x.member_id, "/sign-out"));
    assert_eq!(status_of(member_below).await, 200);

    assert_eq!(status_of(x.owner.delete(&owners)).await, 204);
    db.cleanup().await;
}

/// While the member of a session cannot be read, nobody ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_ends_only_when_its_members_role_is_known() {
    let Some((pool, db)) = isolated_pool("session_role").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let x = seeded_org(&app, "x").await;
    let sessions = app.url(&format!("/admin/organizations/{}/sessions", x.id));
    let owners = x.admin.get(&sessions).query(&[("userId", &x.owner_id)]);
    let (status, list) = call(owners).await;
    assert_eq!(status, 200, "{list}");
    let owners = format!("{sessions}/{}", list[0]["sessionRef"].as_str().unwrap());
    let rename = async |from: &str, to: &str| {
        let sql = format!("ALTER TABLE hekatekey_scim_users RENAME COLUMN {from} TO {to}");
        sqlx::query(&sql).execute(&pool).await.unwrap();
    };

    rename("user_name", "unreadable").await;
    assert_eq!(status_of(x.admin.delete(&owners)).await, 500);
    rename("unreadable", "user_name").await;
    assert_eq!(status_of(x.owner.get(app.url("/auth/me"))).await, 200);

    assert_eq!(status_of(x.admin.delete(&owners)).await, 403);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_operators_disable_accounts_and_suspend_organizations() {
    let Some((pool, test_db)) = isolated_pool("operators").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let x = seeded_org(&app, "xcorp").await;
    let (ops, ops_me, _) = signup(&app, "ops@platform.test", "Platform").await;
    let ops_id = user_id(&ops_me);
    let (status, key) = call(
        x.owner
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "ci" })),
    )
    .await;
    assert_eq!(status, 201, "{key}");
    let integration = with_api_key(key["key"].as_str().unwrap());
    assert_eq!(status_of(integration.get(app.url("/whoami"))).await, 200);

    // Not an operator yet: nothing here is reachable, not even X's directory.
    let disable = |user: &str| app.url(&format!("/admin/users/{user}/disable"));
    assert_eq!(status_of(ops.post(disable(&x.member_id))).await, 403);
    assert_eq!(status_of(x.owner.post(disable(&x.member_id))).await, 403);
    assert_eq!(
        status_of(ops.get(app.url(&format!("/admin/organizations/{}/users", x.id)))).await,
        404
    );

    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(Uuid::parse_str(&ops_id).unwrap())
        .await
        .expect("grant operator");

    // An operator reads and acts in any organization...
    let (status, page) =
        call(ops.get(app.url(&format!("/admin/organizations/{}/users", x.id)))).await;
    assert_eq!((status, page["total"].clone()), (200, json!(3)));
    // ...but still never leaves it without a usable owner.
    let (status, body) = call(ops.post(app.url(&format!(
        "/admin/organizations/{}/users/{}/suspend",
        x.id, x.owner_id
    ))))
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        status_of(ops.post(disable(&ops_id))).await,
        403,
        "not yourself"
    );

    // Disable: every session ends and login is refused.
    let (status, body) = call(ops.post(disable(&x.member_id))).await;
    assert_eq!((status, body["revoked"].clone()), (200, json!(1)));
    assert_eq!(status_of(x.member.get(app.url("/auth/me"))).await, 401);
    let (status, body) = login_status(&app, "member@xcorp.test").await;
    assert_eq!(status, 403, "{body}");
    assert!(body.to_string().contains("disabled"));
    assert_eq!(
        status_of(ops.post(app.url(&format!("/admin/users/{}/enable", x.member_id)))).await,
        204
    );
    assert_eq!(login_status(&app, "member@xcorp.test").await.0, 200);
    assert_eq!(
        status_of(ops.post(disable(&Uuid::now_v7().to_string()))).await,
        404
    );

    // Organization suspension: members, sessions and API keys all stop.
    let (status, body) =
        call(ops.post(app.url(&format!("/admin/organizations/{}/suspend", x.id)))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(x.owner.get(app.url("/auth/me"))).await, 401);
    assert_eq!(status_of(x.admin.get(app.url("/whoami"))).await, 401);
    assert_eq!(status_of(integration.get(app.url("/whoami"))).await, 403);
    assert_eq!(login_status(&app, "owner@xcorp.test").await.0, 403);
    // The operator's own organization is untouched.
    assert_eq!(status_of(ops.get(app.url("/auth/me"))).await, 200);
    // Only an operator can lift it.
    assert_eq!(
        status_of(ops.post(app.url(&format!("/admin/organizations/{}/reactivate", x.id)))).await,
        204
    );
    assert_eq!(status_of(integration.get(app.url("/whoami"))).await, 200);
    let (owner, _) = login_with_session(&app, "owner@xcorp.test").await;
    assert_eq!(status_of(owner.get(app.url("/auth/me"))).await, 200);
    assert_eq!(
        status_of(owner.post(app.url(&format!("/admin/organizations/{}/suspend", x.id)))).await,
        403
    );

    test_db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_platform_operators_read_and_change_settings_and_writes_are_validated() {
    let Some((pool, test_db)) = isolated_pool("settings").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, owner_me, _) = signup(&app, "owner@acme.test", "Acme").await;
    let acme = org_id(&owner_me);
    let (ops, ops_me, _) = signup(&app, "ops@platform.test", "Platform").await;
    let settings_url = app.url("/admin/settings");
    let org_settings_url = app.url(&format!("/admin/organizations/{acme}/settings"));

    // An organization owner is not an operator.
    for request in [
        owner.get(&settings_url),
        owner.put(&settings_url).json(&json!({})),
        owner.get(&org_settings_url),
        owner.put(&org_settings_url).json(&json!({})),
        owner.get(app.url("/admin/seal")),
        owner
            .post(app.url("/admin/unseal"))
            .json(&json!({ "passphrase": "a long enough passphrase" })),
    ] {
        let (status, body) = call(request).await;
        assert_eq!(status, 403, "{body}");
    }

    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(Uuid::parse_str(&user_id(&ops_me)).unwrap())
        .await
        .expect("grant operator");

    // Reading fills in every default.
    let (status, current) = call(ops.get(&settings_url)).await;
    assert_eq!(status, 200, "{current}");
    assert_eq!(current["settings"]["sessionTtlHours"], 168);
    assert_eq!(current["settings"]["lockout"]["maxFailures"], 5);
    assert_eq!(current["settings"]["signup"], "open");
    let version = current["version"].as_i64().unwrap();

    // Every problem is reported, and nothing is stored.
    let (status, body) = call(ops.put(&settings_url).json(&json!({
        "signup": "sometimes",
        "sessionTtlHours": 0,
        "trustedProxies": ["10.0.0.0/33"],
        "roleScopes": { "viewer": ["not-registered"] }
    })))
    .await;
    assert_eq!(status, 400, "{body}");
    let message = body["error"].as_str().unwrap();
    for field in [
        "signup",
        "sessionTtlHours",
        "trustedProxies[0]",
        "roleScopes.viewer",
    ] {
        assert!(message.contains(field), "{field} missing from: {message}");
    }
    assert_eq!(
        call(ops.put(&settings_url).json(&json!({ "sesionTtlHours": 1 })))
            .await
            .0,
        400,
        "an unknown (misspelt) field is refused, not ignored"
    );
    assert_eq!(call(ops.get(&settings_url)).await.1["version"], version);

    // A valid write takes effect at once.
    let (status, saved) = call(ops.put(&settings_url).json(&json!({
        "issuer": app.base,
        "signup": "invite-only",
        "scopeCatalog": ["reports:read"],
        "roleScopes": { "owner": ["reports:read"] }
    })))
    .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["version"], version + 1);
    assert_eq!(saved["settings"]["signup"], "invite-only");
    assert_eq!(saved["updatedBy"], user_id(&ops_me).as_str());
    let (_, options) = call(reqwest::Client::new().get(app.url("/auth/options"))).await;
    assert_eq!(options["signupOpen"], false);
    let (_, whoami) = call(owner.get(app.url("/whoami"))).await;
    assert_eq!(whoami["scopes"], json!(["reports:read"]));

    // Organization overrides.
    let (status, empty) = call(ops.get(&org_settings_url)).await;
    assert_eq!((status, empty["version"].clone()), (200, json!(0)));
    assert_eq!(
        call(
            ops.put(&org_settings_url)
                .json(&json!({ "sessions": { "maxSeconds": 0 } }))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            ops.put(&org_settings_url)
                .json(&json!({ "signup": "open" }))
        )
        .await
        .0,
        400,
        "only per-organization settings may be overridden"
    );
    let (status, saved) = call(
        ops.put(&org_settings_url)
            .json(&json!({ "sessions": { "maxSeconds": 7200 } })),
    )
    .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["overrides"]["sessions"]["maxSeconds"], 7200);
    let missing = app.url(&format!("/admin/organizations/{}/settings", Uuid::now_v7()));
    assert_eq!(call(ops.get(&missing)).await.0, 404);
    assert_eq!(
        call(
            ops.put(&missing)
                .json(&json!({ "sessions": { "maxSeconds": 7200 } }))
        )
        .await
        .0,
        404
    );
    assert_eq!(call(ops.delete(&org_settings_url)).await.0, 204);
    assert_eq!(call(ops.get(&org_settings_url)).await.1["version"], 0);

    // The seal status is visible to the operator.
    let (status, seal) = call(ops.get(app.url("/admin/seal"))).await;
    assert_eq!(status, 200);
    assert_eq!(seal["sealed"], false);

    test_db.cleanup().await;
}
