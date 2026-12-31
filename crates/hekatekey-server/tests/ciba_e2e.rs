//! Client-Initiated Backchannel Authentication (CIBA Core 1.0) end to end:
//! the backchannel authentication endpoint, the approval page (scripted
//! browser) and the inbox API, the token endpoint in poll mode, ping and
//! push callbacks to a local HTTPS client, signed authentication requests,
//! and agents asking their sponsor for approval.

use hekatekey_server::testing;

use std::sync::Arc;

use hekatekey_server::oauth::ciba::SafeNotificationSender;
use serde_json::{json, Value};
use testing::grants::{
    payment, post_form, settings, spawn_custom, CapturingMailer, CIBA_GRANT, PAYMENT,
};
use testing::oauth::{
    add_member, call, create_agent, create_api_key, now, secret_of, token_request, user_id,
    DpopKey, JWT_BEARER, REFRESH_TOKEN_TYPE, TOKEN_EXCHANGE,
};
use testing::oidc::{
    decode_jwt, make_operator, register, set_organization, signup, Browser, User, PASSWORD,
};
use testing::scim::provision;
use testing::tls::{Route, TestHttps};
use testing::{isolated_pool, App};
use uuid::Uuid;

struct World {
    app: App,
    mailer: Arc<CapturingMailer>,
    user: User,
    pool: sqlx::PgPool,
    db: testing::TestDb,
}

async fn world(label: &str, patch: Value, receiver: Option<&TestHttps>) -> Option<World> {
    let (pool, db) = isolated_pool(label).await?;
    let mailer = CapturingMailer::new();
    let mut settings = settings(true);
    for (k, v) in patch.as_object().unwrap() {
        settings[k] = v.clone();
    }
    let outbound = receiver.map(TestHttps::outbound);
    let app = spawn_custom(
        &pool,
        settings,
        mailer.clone(),
        move |state| match outbound {
            Some(outbound) => state.with_outbound(outbound),
            None => state,
        },
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    Some(World {
        app,
        mailer,
        user,
        pool,
        db,
    })
}

/// A confidential CIBA client (`client_secret_basic`).
async fn ciba_client(world: &World, mode: &str, extra: Value) -> (String, String) {
    let mut metadata = json!({
        "client_name": "Checkout Terminal",
        "client_uri": "https://pos.example.test",
        "grant_types": [CIBA_GRANT],
        "response_types": [],
        "backchannel_token_delivery_mode": mode,
        "scope": "openid profile reports:read",
    });
    for (k, v) in extra.as_object().unwrap() {
        metadata[k] = v.clone();
    }
    let (id, secret) = register(&world.app, &world.user, metadata).await;
    (id, secret.unwrap())
}

async fn bc_authorize(
    world: &World,
    client: &(String, String),
    form: &[(&str, &str)],
) -> (u16, Value) {
    let (status, _, body) = post_form(
        &world.app,
        "/oauth/bc-authorize",
        form,
        Some((&client.0, &client.1)),
    )
    .await;
    (status, body)
}

async fn poll(world: &World, client: &(String, String), auth_req_id: &str) -> (u16, Value) {
    let (status, _, body) = post_form(
        &world.app,
        "/oauth/token",
        &[("grant_type", CIBA_GRANT), ("auth_req_id", auth_req_id)],
        Some((&client.0, &client.1)),
    )
    .await;
    (status, body)
}

/// Decide the pending request `approval_id` from the user's inbox.
async fn inbox_decide(world: &World, approval_id: &str, decision: &str) -> (u16, Value) {
    let (status, _, body) = call(
        world
            .user
            .api
            .post(world.app.url(&format!("/auth/approvals/{approval_id}")))
            .json(&json!({ "decision": decision })),
    )
    .await;
    (status, body)
}

async fn pending(world: &World) -> Vec<Value> {
    let (status, _, body) = call(world.user.api.get(world.app.url("/auth/approvals"))).await;
    assert_eq!(status, 200, "{body}");
    body.as_array().unwrap().clone()
}

// req: oidc-ciba-10.1-b, oidc-ciba-7.1-a, oidc-ciba-7.2-a, oidc-ciba-7.3-a, oidc-ciba-7.3-d, oidc-ciba-7.3-e, oidc-ciba-8-a, oidc-ciba-10-a, oidc-ciba-10.1-a, oidc-ciba-10.1-e, oidc-ciba-10.1.1-a, oidc-ciba-10.1.1-b, oidc-ciba-11-a, oidc-ciba-7.1-f, oidc-ciba-11-c
#[tokio::test]
async fn poll_mode_the_user_approves_on_the_page_and_the_client_polls() {
    let Some(world) = world("ciba_poll", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let (status, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid profile"),
            ("login_hint", "ada@example.com"),
            ("binding_message", "W4SC-7"),
            ("acr_values", "urn:hekatekey:acr:1fa"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap().to_string();
    assert_eq!(started["expires_in"], 300);
    assert_eq!(started["interval"], 5);

    let (status, body) = poll(&world, &client, &auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    let (_, body) = poll(&world, &client, &auth_req_id).await;
    assert_eq!(body["error"], "slow_down");

    // The user gets an email with the approval page; it needs a sign-in.
    let link = world.mailer.approve_link("ada@example.com").await;
    let browser = Browser::new(&world.app);
    let login = browser.open(&link).await.page();
    assert!(login.has("input[name=email]"), "{}", login.url);
    assert_eq!(
        login.attr("input[name=email]", "value").as_deref(),
        Some("ada@example.com"),
        "the requested account is suggested"
    );
    let approval = browser
        .login(&login, "ada@example.com", PASSWORD)
        .await
        .page();
    assert!(
        approval.has("button#approve") && approval.has("button#deny"),
        "{}",
        approval.body
    );
    assert_eq!(
        approval.text(".ws-client-name").as_deref(),
        Some("Checkout Terminal")
    );
    assert!(approval.body.contains("pos.example.test"));
    assert_eq!(approval.text("#binding-message").as_deref(), Some("W4SC-7"));
    // The form alone decides nothing: another browser, not signed in, is
    // sent to sign in.
    let stranger = Browser::new(&world.app);
    let elsewhere = stranger
        .submit(&approval, &[], Some(("decision", "approve")))
        .await
        .page();
    assert!(elsewhere.has("input[name=email]"), "{}", elsewhere.url);
    let (_, still) = poll(&world, &client, &auth_req_id).await;
    assert_ne!(still["access_token"].as_str().map(|_| ()), Some(()));
    let done = browser
        .submit(&approval, &[], Some(("decision", "approve")))
        .await
        .page();
    assert_eq!(
        done.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );
    // Decided: the page says so, and cannot decide again.
    let again = browser.open(&link).await.page();
    assert_eq!(
        again.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );

    let (status, tokens) = poll(&world, &client, &auth_req_id).await;
    assert_eq!(status, 200, "{tokens}");
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["sub"], world.user.user_id);
    assert_eq!(id["aud"], client.0);
    assert_eq!(id["acr"], "urn:hekatekey:acr:1fa");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["sub"], world.user.user_id);
    assert_eq!(access["client_id"], client.0);
    let (status, again) = poll(&world, &client, &auth_req_id).await;
    assert_eq!(
        (status, again["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    // The token endpoint authenticates the client.
    let (status, _, body) = post_form(
        &world.app,
        "/oauth/token",
        &[
            ("grant_type", CIBA_GRANT),
            ("auth_req_id", &auth_req_id),
            ("client_id", &client.0),
        ],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    world.db.cleanup().await;
}

#[tokio::test]
async fn an_approval_follows_its_organization_and_the_session_it_is_given_in() {
    let Some(world) = world("ciba_settings", json!({}), None).await else {
        return;
    };
    make_operator(&world.app, &world.user).await;
    let sessions = json!({ "rememberMe": true, "maxSeconds": 3600, "rememberMeMaxSeconds": 86400 });
    let settings = json!({ "interactionTtlSeconds": 120, "sessions": sessions });
    set_organization(&world.app, &world.user, settings).await;
    let client = ciba_client(&world, "poll", json!({})).await;
    let form = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &form).await;
    assert_eq!(status, 200, "{started}");

    let link = world.mailer.approve_link("ada@example.com").await;
    let browser = Browser::new(&world.app);
    let login = browser.open(&link).await.page();
    let number = |sql: &'static str| {
        let pool = world.pool.clone();
        async move {
            let number: i64 = sqlx::query_scalar(sql).fetch_one(&pool).await.unwrap();
            number
        }
    };
    let allowed = number(
        "SELECT round(extract(epoch FROM expires_at - created_at))::bigint \
         FROM hekatekey_interactions",
    )
    .await;
    assert!((60..=120).contains(&allowed), "{allowed}");

    let fields = [
        ("email", "ada@example.com"),
        ("password", PASSWORD),
        ("rememberMe", "on"),
    ];
    let approval = browser.submit(&login, &fields, None).await.page();
    let done = browser
        .submit(&approval, &[], Some(("decision", "approve")))
        .await
        .page();
    let outcome = done.attr("#result", "data-outcome");
    assert_eq!(outcome.as_deref(), Some("approved"));
    // The one signed in with, and the one behind the tokens.
    let remembered = "SELECT count(*) FROM hekatekey_sessions WHERE remember_me \
                      AND expires_at > now() + interval '20 hours'";
    assert_eq!(number(remembered).await, 2);
    world.db.cleanup().await;
}

/// A session of another organization approves nothing here while the account
/// is locked.
#[tokio::test]
async fn a_locked_account_approves_nothing_from_another_organization() {
    use hekatekey_identity::lockout::{Cleared, FailedFactor, LockoutKey, LockoutPolicy};
    let Some(world) = world("ciba_locked", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let form = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &form).await;
    assert_eq!(status, 200, "{started}");
    let new = world.user.api.post(world.app.url("/organizations"));
    let (status, _, moved) = call(new.json(&json!({ "name": "Beta" }))).await;
    assert_eq!(status, 201, "{moved}");
    let user: Uuid = moved["user"]["userId"].as_str().unwrap().parse().unwrap();

    let lockouts = world.app.state.storage().lockouts.clone();
    let key = LockoutKey::deployment(user);
    for _ in 0..50 {
        let policy = LockoutPolicy::default();
        let now = chrono::Utc::now();
        let failed = lockouts.record_failed_attempt(key, &policy, FailedFactor::Password, now);
        failed.await.unwrap();
    }
    let asked = pending(&world).await;
    let approval = asked[0]["id"].as_str().unwrap();
    assert_eq!(asked[0]["stepUpRequired"], true, "{asked:?}");
    let (status, answer) = inbox_decide(&world, approval, "approve").await;
    assert_eq!(status, 403, "{answer}");

    lockouts.clear(key, Cleared::Everything).await.unwrap();
    let (status, answer) = inbox_decide(&world, approval, "approve").await;
    assert_eq!(status, 200, "{answer}");
    world.db.cleanup().await;
}

/// A session that proves no more goes on, but approves nothing: its user signs
/// in again.
#[tokio::test]
async fn a_session_that_proves_no_more_signs_in_again_to_approve() {
    let Some(world) = world("ciba_again", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let form = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &form).await;
    assert_eq!(status, 200, "{started}");
    let link = world.mailer.approve_link("ada@example.com").await;
    let browser = Browser::new(&world.app);
    let login = browser.open(&link).await.page();
    let email = "ada@example.com";
    let mut approval = browser.login(&login, email, PASSWORD).await.page();
    assert!(approval.has("button#approve"), "{}", approval.body);

    let approve = Some(("decision", "approve"));
    for asked in [true, false] {
        let sessions = &world.app.state.storage().sessions;
        let user = world.user.user_id.parse().unwrap();
        sessions.end_sign_ins(user, None).await.unwrap();
        let login = if asked {
            browser.submit(&approval, &[], approve).await.page()
        } else {
            browser.open(&link).await.page()
        };
        assert!(login.has("input[name=password]"), "{}", login.body);
        approval = browser.login(&login, email, PASSWORD).await.page();
        assert!(approval.has("button#approve"), "{}", approval.body);
    }
    // The inbox says so too, before and when it is decided there.
    let listed = pending(&world).await;
    assert_eq!(listed[0]["stepUpRequired"], true, "{listed:?}");
    let id = listed[0]["id"].as_str().unwrap();
    let (status, body) = inbox_decide(&world, id, "approve").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["code"], "sign_in_again");

    let done = browser.submit(&approval, &[], approve).await.page();
    let outcome = done.attr("#result", "data-outcome");
    assert_eq!(outcome.as_deref(), Some("approved"));
    world.db.cleanup().await;
}

/// A password changed on the way to the approval ends every other sign-in, and
/// this one goes to its end without another.
#[tokio::test]
async fn a_password_changed_on_the_way_to_an_approval_asks_for_no_other_sign_in() {
    let Some(world) = world("ciba_expired", json!({}), None).await else {
        return;
    };
    make_operator(&world.app, &world.user).await;
    let client = ciba_client(&world, "poll", json!({})).await;
    let policy = json!({ "passwordPolicy": "forceExpiredPasswordChange(30)" });
    set_organization(&world.app, &world.user, policy).await;
    let old = "UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days'";
    let form = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let mut password = PASSWORD;
    let mut last = None;
    for (new, decision, outcome) in [
        ("copper lantern quiet harbor", "deny", "denied"),
        ("silver lantern quiet harbor", "approve", "approved"),
    ] {
        sqlx::query(old).execute(&world.pool).await.unwrap();
        let (status, started) = bc_authorize(&world, &client, &form).await;
        assert_eq!(status, 200, "{started}");
        let id: uuid::Uuid = sqlx::query_scalar(
            "SELECT approval_id FROM hekatekey_backchannel_requests \
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&world.pool)
        .await
        .unwrap();
        let browser = Browser::new(&world.app);
        let link = format!("{}/approve/{id}", world.app.base);
        let login = browser.open(&link).await.page();
        let page = browser.login(&login, "ada@example.com", password).await;
        let page = page.page();
        assert!(page.has("#password-expired"), "{}", page.body);
        let fields = [("password-new", new), ("password-confirm", new)];
        let approval = browser.submit(&page, &fields, None).await.page();
        assert!(approval.has("button#approve"), "{}", approval.body);
        // Only for the browser it happened in, and for this approval.
        let elsewhere = Browser::new(&world.app).open(&approval.url).await.page();
        assert!(elsewhere.has("input[name=password]"), "{}", elsewhere.body);
        if let Some(sign_in) = last.replace(approval.url.clone()) {
            let query = sign_in.split_once('?').expect("its sign-in").1;
            let reused = browser.open(&format!("{link}?{query}")).await.page();
            assert!(reused.has("input[name=password]"), "{}", reused.body);
        }
        let decided = browser.submit(&approval, &[], Some(("decision", decision)));
        let decided = decided.await.page().attr("#result", "data-outcome");
        assert_eq!(decided.as_deref(), Some(outcome));
        password = new;
    }
    world.db.cleanup().await;
}

// req: oidc-ciba-7.1-c, oidc-ciba-7.1-g, oidc-ciba-7.2-c, oidc-ciba-7.2-d, oidc-ciba-7.2-e, oidc-ciba-7.2-f, oidc-ciba-7.2-g, oidc-ciba-13-a, oidc-ciba-13-b, oidc-ciba-7.1-h, oidc-ciba-4-f
#[tokio::test]
async fn requests_are_validated_and_errors_are_json() {
    let Some(world) = world("ciba_errors", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let other_org = signup(&world.app, "bob@example.com", "Other").await;
    type Case<'a> = (Vec<(&'a str, &'a str)>, u16, &'a str);
    let cases: Vec<Case> = vec![
        (
            vec![("scope", "profile"), ("login_hint", "ada@example.com")],
            400,
            "invalid_scope",
        ),
        (vec![("scope", "openid")], 400, "invalid_request"),
        (
            vec![
                ("scope", "openid"),
                ("login_hint", "ada@example.com"),
                ("id_token_hint", "x.y.z"),
            ],
            400,
            "invalid_request",
        ),
        (
            vec![("scope", "openid"), ("login_hint", "nobody@example.com")],
            400,
            "unknown_user_id",
        ),
        (
            vec![("scope", "openid"), ("login_hint", "bob@example.com")],
            400,
            "unknown_user_id",
        ),
        (
            vec![("scope", "openid"), ("login_hint_token", "opaque")],
            400,
            "unknown_user_id",
        ),
        (
            vec![
                ("scope", "openid"),
                ("login_hint", "ada@example.com"),
                ("binding_message", "line\nbreak"),
            ],
            400,
            "invalid_binding_message",
        ),
        (
            vec![
                ("scope", "openid"),
                ("login_hint", "ada@example.com"),
                ("requested_expiry", "soon"),
            ],
            400,
            "invalid_request",
        ),
        (
            vec![
                ("scope", "openid"),
                ("login_hint", "ada@example.com"),
                ("scope", "openid"),
            ],
            400,
            "invalid_request",
        ),
    ];
    for (form, status, error) in cases {
        let (got, body) = bc_authorize(&world, &client, &form).await;
        assert_eq!(
            (got, body["error"].as_str()),
            (status, Some(error)),
            "{form:?}: {body}"
        );
        assert!(body["error_description"]
            .as_str()
            .unwrap()
            .chars()
            .all(|c| matches!(c as u32, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E)));
    }
    let _ = other_org;
    // Unknown parameters are ignored; requested_expiry as a string.
    let (status, body) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("requested_expiry", "120"),
            ("frobnicate", "1"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["expires_in"], 120);
    // Keycloak refuses a present user_code. This server does not check it.
    let (status, body) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("user_code", "1234"),
        ],
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "User code not supported");
    // A wrong secret: 401 invalid_client; client_secret_post works as at
    // the token endpoint.
    let (status, _, body) = post_form(
        &world.app,
        "/oauth/bc-authorize",
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
        Some((&client.0, "wrong")),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    let (post_client, post_secret) = ciba_client(
        &world,
        "poll",
        json!({"token_endpoint_auth_method": "client_secret_post"}),
    )
    .await;
    let (status, _, body) = post_form(
        &world.app,
        "/oauth/bc-authorize",
        &[
            ("scope", "openid"),
            ("login_hint", &world.user.user_id),
            ("client_id", &post_client),
            ("client_secret", &post_secret),
        ],
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // A client not registered for CIBA.
    let (plain, plain_secret) = register(
        &world.app,
        &world.user,
        json!({"client_name": "Web", "redirect_uris": ["https://web.example.test/cb"]}),
    )
    .await;
    let (status, body) = bc_authorize(
        &world,
        &(plain, plain_secret.unwrap()),
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unauthorized_client"))
    );
    world.db.cleanup().await;
}

// req: oidc-ciba-11-b, oidc-ciba-10.1-f, oidc-ciba-14-b
#[tokio::test]
async fn declined_expired_and_foreign_requests() {
    let Some(world) = world("ciba_decline", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let other = ciba_client(&world, "poll", json!({})).await;
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
    )
    .await;
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    // Another client's auth_req_id is not its own, and does not touch the
    // owner's polling rhythm.
    let (status, body) = poll(&world, &other, auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    let (_, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(body["error"], "authorization_pending");

    // Declined from the inbox.
    let listed = pending(&world).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["clientName"], "Checkout Terminal");
    let approval_id = listed[0]["id"].as_str().unwrap();
    let (status, decided) = inbox_decide(&world, approval_id, "deny").await;
    assert_eq!((status, decided["status"].as_str()), (200, Some("denied")));
    let (status, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("access_denied"))
    );
    let (_, decided) = inbox_decide(&world, approval_id, "approve").await;
    assert_eq!(decided["status"], "closed");

    // Expired.
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
    )
    .await;
    sqlx::query("UPDATE hekatekey_backchannel_requests SET expires_at = now() - interval '1 second' WHERE status = 'pending'")
        .execute(&world.pool)
        .await
        .unwrap();
    let (status, body) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("expired_token"))
    );
    assert!(pending(&world).await.is_empty());

    // An id_token_hint this server issued to the client names the user.
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
    )
    .await;
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "approve").await;
    let (_, tokens) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    let id_token = tokens["id_token"].as_str().unwrap();
    let (status, body) = bc_authorize(
        &world,
        &client,
        &[("scope", "openid"), ("id_token_hint", id_token)],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // ...but not one issued to another client.
    let (status, body) = bc_authorize(
        &world,
        &other,
        &[("scope", "openid"), ("id_token_hint", id_token)],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    world.db.cleanup().await;
}

#[tokio::test]
async fn an_id_token_hint_names_the_user_of_a_pairwise_client() {
    let Some(world) = world("ciba_pairwise", json!({}), None).await else {
        return;
    };
    let pairwise =
        json!({ "subject_type": "pairwise", "redirect_uris": ["https://pos.example.test/cb"] });
    let client = ciba_client(&world, "poll", pairwise).await;
    let by_name = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &by_name).await;
    assert_eq!(status, 200, "{started}");
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "approve").await;
    let (_, tokens) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    let id_token = tokens["id_token"].as_str().unwrap();

    let by_token = [("scope", "openid"), ("id_token_hint", id_token)];
    let (status, started) = bc_authorize(&world, &client, &by_token).await;
    assert_eq!(status, 200, "{started}");
    let asked = pending(&world).await;
    assert_eq!(asked.len(), 1, "the same user is asked");
    world.db.cleanup().await;
}

// req: oidc-ciba-7.1-d, oidc-ciba-9-b, oidc-ciba-10.2-a, oidc-ciba-10.2-b, oidc-ciba-10.2-c, oidc-ciba-10.1-d
#[tokio::test]
async fn ping_mode_the_client_is_told_to_poll() {
    let receiver = TestHttps::start().await;
    let Some(world) = world("ciba_ping", json!({}), Some(&receiver)).await else {
        return;
    };
    receiver.set("/cb", Route::text("", "text/plain").status(204));
    let client = ciba_client(
        &world,
        "ping",
        json!({"backchannel_client_notification_endpoint": receiver.url("/cb")}),
    )
    .await;
    let (status, body) = bc_authorize(
        &world,
        &client,
        &[("scope", "openid"), ("login_hint", "ada@example.com")],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "the token is required"
    );
    let (status, body) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", &"x".repeat(1025)),
        ],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "too long"
    );
    let (status, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", "ping-token-8f2c"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(started["interval"], 5);
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let (_, decided) = inbox_decide(&world, &approval_id, "approve").await;
    assert_eq!(decided["status"], "approved");
    let mut received = Vec::new();
    for _ in 0..100 {
        received = receiver.requests("/cb");
        if !received.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (head, body) = received.first().expect("a ping");
    assert!(head.starts_with("POST /cb "));
    assert!(head
        .to_ascii_lowercase()
        .contains("authorization: bearer ping-token-8f2c"));
    assert!(head
        .to_ascii_lowercase()
        .contains("content-type: application/json"));
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body, json!({ "auth_req_id": auth_req_id }));
    // Then it polls like a poll client.
    let (status, tokens) = poll(&world, &client, auth_req_id).await;
    assert_eq!(status, 200, "{tokens}");

    // A declined request is pinged too; a redirect from the endpoint is
    // not followed.
    receiver.set(
        "/cb",
        Route::text("", "text/plain")
            .status(302)
            .with_header("location", "/elsewhere"),
    );
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", "ping-token-2"),
        ],
    )
    .await;
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "deny").await;
    for _ in 0..100 {
        if receiver.requests("/cb").len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(receiver.requests("/cb").len(), 2);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(receiver.hits("/elsewhere"), 0);
    let (_, body) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    assert_eq!(body["error"], "access_denied");
    world.db.cleanup().await;
}

// req: oidc-ciba-10.3.1-a, oidc-ciba-10.3.1-b, oidc-ciba-10.3.1-c, oidc-ciba-10.3.1-d, oidc-ciba-10.3.1-e, oidc-ciba-11-d, oidc-ciba-12-a, oidc-ciba-12-b
#[tokio::test]
async fn push_mode_the_tokens_or_the_error_are_posted_to_the_client() {
    let receiver = TestHttps::start().await;
    let Some(world) = world("ciba_push", json!({}), Some(&receiver)).await else {
        return;
    };
    receiver.set("/push", Route::text("{}", "application/json"));
    let client = ciba_client(
        &world,
        "push",
        json!({
            "grant_types": [CIBA_GRANT, "refresh_token"],
            "backchannel_client_notification_endpoint": receiver.url("/push"),
        }),
    )
    .await;
    let (status, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", "push-token"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{started}");
    assert!(
        started.get("interval").is_none(),
        "push clients do not poll"
    );
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    // A push client does not use the token endpoint.
    let (status, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unauthorized_client"))
    );
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "approve").await;
    let mut received = Vec::new();
    for _ in 0..100 {
        received = receiver.requests("/push");
        if !received.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (head, body) = received.first().expect("a push");
    assert!(head
        .to_ascii_lowercase()
        .contains("authorization: bearer push-token"));
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["auth_req_id"], auth_req_id);
    assert!(body["access_token"].is_string());
    let refresh = body["refresh_token"].as_str().expect("a refresh token");
    let (_, id) = decode_jwt(body["id_token"].as_str().unwrap());
    assert!(id["at_hash"].is_string());
    assert_eq!(id["urn:openid:params:jwt:claim:auth_req_id"], auth_req_id);
    assert_eq!(
        id["urn:openid:params:jwt:claim:rt_hash"],
        hekatekey_identity::oidc::half_hash(
            hekatekey_identity::signing_key::SigningAlgorithm::MlDsa65,
            refresh
        )
    );

    // Declined: the error is pushed.
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", "push-token-2"),
        ],
    )
    .await;
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "deny").await;
    for _ in 0..100 {
        if receiver.requests("/push").len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (_, body) = receiver.requests("/push")[1].clone();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "access_denied");
    assert_eq!(body["auth_req_id"], started["auth_req_id"]);
    assert!(body["error_description"]
        .as_str()
        .unwrap()
        .chars()
        .all(|c| matches!(c as u32, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E)));
    world.db.cleanup().await;
}

// req: oidc-ciba-7.1-b, oidc-ciba-7.1.1-a, oidc-ciba-7.1.1-b, oidc-ciba-7.1.1-c, oidc-ciba-7.1.1-d, oidc-ciba-7.1.1-e, oidc-ciba-7.1.1-f, oidc-ciba-7.2-b
#[tokio::test]
async fn signed_authentication_requests() {
    let Some(world) = world("ciba_signed", json!({}), None).await else {
        return;
    };
    let key = DpopKey::generate();
    let (client_id, _) = register(
        &world.app,
        &world.user,
        json!({
            "client_name": "Bank",
            "grant_types": [CIBA_GRANT],
            "response_types": [],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": key.jwks(),
            "backchannel_token_delivery_mode": "poll",
            "backchannel_authentication_request_signing_alg": "ES256",
            "scope": "openid",
        }),
    )
    .await;
    let issuer = world.app.base.clone();
    let bc = format!("{issuer}/oauth/bc-authorize");
    let send = |request: Option<String>, extra: Vec<(&'static str, String)>| {
        // A client assertion whose audience is the backchannel endpoint.
        let assertion = key.assertion(&client_id, &bc);
        let mut form: Vec<(String, String)> = vec![
            ("client_assertion_type".into(), JWT_BEARER.into()),
            ("client_assertion".into(), assertion),
        ];
        if let Some(request) = request {
            form.push(("request".into(), request));
        }
        for (k, v) in extra {
            form.push((k.into(), v));
        }
        let url = world.app.url("/oauth/bc-authorize");
        async move { call(reqwest::Client::new().post(url).form(&form)).await }
    };
    let claims = |mut extra: Value| {
        let mut base = json!({
            "iss": client_id, "aud": issuer, "iat": now(), "nbf": now(), "exp": now() + 300,
            "jti": Uuid::new_v4().to_string(),
            "scope": "openid", "login_hint": "ada@example.com",
            "binding_message": "SIGNED-1", "requested_expiry": 200,
        });
        for (k, v) in extra.as_object_mut().unwrap() {
            base[k.clone()] = v.take();
        }
        base
    };
    let sign = |claims: &Value| key.sign(&json!({"alg": "ES256", "typ": "JWT"}), claims);

    // A plain request is refused: this client signs its requests.
    let (status, _, body) = send(
        None,
        vec![
            ("scope", "openid".into()),
            ("login_hint", "ada@example.com".into()),
        ],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    // A good one (requested_expiry as a JSON number).
    let good = claims(json!({}));
    let (status, _, body) = send(Some(sign(&good)), vec![]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["expires_in"], 200);
    assert_eq!(pending(&world).await[0]["bindingMessage"], "SIGNED-1");
    // The same jti again.
    let (status, _, _) = send(Some(sign(&good)), vec![]).await;
    assert_eq!(status, 400);
    // Wrong audience, wrong issuer, missing times or jti.
    for bad in [
        claims(json!({"aud": "https://elsewhere.example"})),
        claims(json!({"iss": "wsc_someone_else"})),
        claims(json!({"nbf": null})),
        claims(json!({"iat": null})),
        claims(json!({"jti": null})),
        claims(json!({"exp": now() - 60})),
        claims(json!({"nbf": now() - 70 * 60})),
        claims(json!({"nbf": i64::MIN})),
        claims(json!({"exp": now() + 70 * 60})),
        claims(json!({"nbf": now() + 10 * 60})),
    ] {
        let mut bad = bad;
        bad.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        let (status, _, body) = send(Some(sign(&bad)), vec![]).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_request")),
            "{bad}"
        );
    }
    // An HMAC-signed request object is never accepted.
    let hmac = hekatekey_identity::jose::JwsSigningKey::hmac(
        hekatekey_identity::jose::JwsAlgorithm::Hs256,
        b"0123456789abcdef0123456789abcdef",
    )
    .sign(&json!({"alg": "HS256"}), &claims(json!({})))
    .unwrap();
    let (status, _, _) = send(Some(hmac), vec![]).await;
    assert_eq!(status, 400);
    // Authentication parameters outside the object.
    let (status, _, body) = send(
        Some(sign(&claims(json!({})))),
        vec![("binding_message", "OUTSIDE".into())],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    // A request signed by another key.
    let other = DpopKey::generate();
    let forged = other.sign(&json!({"alg": "ES256"}), &claims(json!({})));
    let (status, _, _) = send(Some(forged), vec![]).await;
    assert_eq!(status, 400);
    world.db.cleanup().await;
}

// req: oidc-ciba-4-a, oidc-ciba-4-b, oidc-ciba-4-c, oidc-ciba-4-d, oidc-ciba-4-e
#[tokio::test]
async fn discovery_advertises_ciba_only_when_enabled() {
    let Some(world) = world("ciba_discovery", json!({}), None).await else {
        return;
    };
    let (_, _, metadata) =
        call(reqwest::Client::new().get(world.app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(
        metadata["backchannel_authentication_endpoint"],
        format!("{}/oauth/bc-authorize", world.app.base)
    );
    assert_eq!(
        metadata["backchannel_token_delivery_modes_supported"],
        json!(["poll", "ping", "push"])
    );
    let algs = metadata["backchannel_authentication_request_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert!(algs.contains(&json!("ES256")) && algs.contains(&json!("PS256")));
    assert!(!algs.iter().any(|a| a.as_str().unwrap().starts_with("HS")));
    assert_eq!(metadata["backchannel_user_code_parameter_supported"], false);
    assert!(metadata["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(CIBA_GRANT)));
    // Off by default.
    let off = testing::spawn(&world.pool, json!({})).await;
    let (_, _, metadata) =
        call(reqwest::Client::new().get(off.url("/.well-known/openid-configuration"))).await;
    assert!(metadata
        .get("backchannel_authentication_endpoint")
        .is_none());
    assert!(!metadata["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(CIBA_GRANT)));
    let (status, _, _) = post_form(&off, "/oauth/bc-authorize", &[("scope", "openid")], None).await;
    assert_eq!(status, 404);
    world.db.cleanup().await;
}

/// An agent asks its sponsor to approve a payment; the token it gets is
/// DPoP-bound, delegated (`act`) and carries only that payment.
// req: oidc-ciba-8-a
#[tokio::test]
async fn an_agent_asks_its_sponsor_to_approve_a_payment() {
    let Some(world) = world("ciba_agent", json!({}), None).await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(
        &world.app,
        &world.user.api,
        &key,
        json!({"name": "Payments bot"}),
    )
    .await;
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let agent_id = agent["agentId"].as_str().unwrap().to_string();
    let issuer = world.app.base.clone();
    let details = json!([payment("500.00")]);
    let request = |login_hint: &str, scope: &str| {
        let form = vec![
            ("client_assertion_type".to_string(), JWT_BEARER.to_string()),
            (
                "client_assertion".to_string(),
                key.assertion(&agent_client, &issuer),
            ),
            ("scope".to_string(), scope.to_string()),
            ("login_hint".to_string(), login_hint.to_string()),
            ("binding_message".to_string(), "PAY-500".to_string()),
            ("authorization_details".to_string(), details.to_string()),
        ];
        let url = world.app.url("/oauth/bc-authorize");
        async move { call(reqwest::Client::new().post(url).form(&form)).await }
    };
    // Beyond the agent's ceiling.
    let (status, _, body) = request("ada@example.com", "openid reports:write").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    let (status, _, started) = request("ada@example.com", "openid reports:read").await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap().to_string();

    // The inbox shows who asks and what, readably.
    let listed = pending(&world).await;
    assert_eq!(listed[0]["agentName"], "Payments bot");
    assert_eq!(
        listed[0]["described"][0]["title"],
        "Pay BRL 500.00 to Supplier Y"
    );
    // The approval page, signed in with the browser.
    let link = world.mailer.approve_link("ada@example.com").await;
    let browser = Browser::new(&world.app);
    let login = browser.open(&link).await.page();
    let approval = browser
        .login(&login, "ada@example.com", PASSWORD)
        .await
        .page();
    assert_eq!(
        approval.text("#approve-agent strong").as_deref(),
        Some("Payments bot")
    );
    assert_eq!(
        approval.text(".ws-detail-title").as_deref(),
        Some("Pay BRL 500.00 to Supplier Y")
    );
    browser
        .submit(&approval, &[], Some(("decision", "approve")))
        .await
        .page();

    let poll = |proof: Option<String>| {
        let form = vec![
            ("grant_type".to_string(), CIBA_GRANT.to_string()),
            ("auth_req_id".to_string(), auth_req_id.clone()),
            ("client_assertion_type".to_string(), JWT_BEARER.to_string()),
            (
                "client_assertion".to_string(),
                key.assertion(&agent_client, &issuer),
            ),
        ];
        let mut request = reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .form(&form);
        if let Some(proof) = proof {
            request = request.header("DPoP", proof);
        }
        async move { call(request).await }
    };
    // Agents' tokens are DPoP-bound.
    let (status, _, body) = poll(None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let (status, _, tokens) = poll(Some(key.proof(
        "POST",
        &format!("{issuer}/oauth/token"),
        None,
        None,
    )))
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    assert!(tokens.get("refresh_token").is_none());
    assert_eq!(tokens["authorization_details"], details);
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["sub"], world.user.user_id);
    assert_eq!(access["act"]["sub"], agent_id);
    assert_eq!(access["agent_id"], agent_id);
    assert_eq!(access["cnf"]["jkt"], key.thumbprint());
    assert_eq!(access["authorization_details"][0]["type"], PAYMENT);
    assert_eq!(access["scope"], "openid reports:read");

    // An agent that may act for its sponsor only cannot ask someone else.
    let (_, invited) =
        testing::oauth::add_member(&world.app, &world.user.api, "carol@example.com", "member")
            .await;
    let _ = invited;
    let (status, _, body) = request("carol@example.com", "openid").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (403, Some("access_denied"))
    );
    // And the delegated token cannot approve anything in the inbox.
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(world.app.url("/auth/approvals"))
            .header(
                "Authorization",
                format!("DPoP {}", tokens["access_token"].as_str().unwrap()),
            )
            .header(
                "DPoP",
                key.proof(
                    "GET",
                    &format!("{issuer}/auth/approvals"),
                    tokens["access_token"].as_str(),
                    None,
                ),
            ),
    )
    .await;
    assert_eq!(status, 403);
    world.db.cleanup().await;
}

// req: oidc-ciba-9-a
#[tokio::test]
async fn the_sender_only_calls_https_public_endpoints() {
    use hekatekey_server::oauth::ciba::{ClientNotificationSender, NotificationSendError};
    let sender = SafeNotificationSender::new(Arc::default());
    let timeout = std::time::Duration::from_secs(2);
    for endpoint in [
        "http://client.example.com/cb",
        "https://127.0.0.1/cb",
        "https://169.254.169.254/latest",
        "https://[::1]/cb",
        "not a url",
    ] {
        assert!(
            matches!(
                sender.send(endpoint, "t", &json!({}), timeout).await,
                Err(NotificationSendError::Permanent(_))
            ),
            "{endpoint}"
        );
    }
}

/// Records every security event.
#[derive(Default)]
struct Events(std::sync::Mutex<Vec<hekatekey_identity::security_event::SecurityEvent>>);

#[async_trait::async_trait]
impl hekatekey_identity::security_event::SecurityEventSink for Events {
    async fn emit(
        &self,
        event: hekatekey_identity::security_event::SecurityEvent,
    ) -> Result<(), hekatekey_core::Error> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

#[tokio::test]
async fn an_approval_is_audited_and_its_session_announced() {
    let Some((pool, db)) = isolated_pool("ciba_audit").await else {
        return;
    };
    let events = Arc::new(Events::default());
    let sink = events.clone();
    let app = spawn_custom(
        &pool,
        settings(true),
        CapturingMailer::new(),
        move |state| state.with_event_sink(sink),
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let world = World {
        app,
        mailer: CapturingMailer::new(),
        user,
        pool,
        db,
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let details = json!([payment("75.00")]).to_string();
    let (status, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("authorization_details", &details),
        ],
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let before = events.0.lock().unwrap().len();
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    inbox_decide(&world, &approval_id, "approve").await;
    let established: Vec<_> = events.0.lock().unwrap()[before..]
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                hekatekey_identity::security_event::SecurityEventKind::SessionEstablished { .. }
            )
        })
        .cloned()
        .collect();
    assert_eq!(established.len(), 1, "the grant's session is announced");
    let (_, _, audit) = call(
        world
            .user
            .api
            .get(world.app.url("/organizations/current/audit-events")),
    )
    .await;
    let types: Vec<&str> = audit["events"]
        .as_array()
        .or(audit.as_array())
        .unwrap()
        .iter()
        .filter_map(|e| e["eventType"].as_str())
        .collect();
    assert!(types.contains(&"authorization_requested"), "{types:?}");
    assert!(types.contains(&"authorization_granted"), "{types:?}");
    let (status, tokens) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["authorization_details"][0]["type"], PAYMENT);
    world.db.cleanup().await;
}

#[tokio::test]
async fn a_second_factor_is_required_when_acr_values_ask_for_it() {
    let Some(world) = world("ciba_stepup", json!({}), None).await else {
        return;
    };
    // Ada turns on TOTP.
    let (_, _, enrollment) = call(
        world
            .user
            .api
            .post(world.app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    let secret = enrollment["secret"].as_str().unwrap().to_string();
    let code =
        hekatekey_identity::mfa::generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    let (status, _, _) = call(
        world
            .user
            .api
            .post(world.app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": code })),
    )
    .await;
    assert_eq!(status, 200);
    let client = ciba_client(&world, "poll", json!({})).await;
    let (_, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("acr_values", "urn:hekatekey:acr:2fa"),
        ],
    )
    .await;
    // The password-only session of the signup cannot approve it.
    let listed = pending(&world).await;
    assert_eq!(listed[0]["stepUpRequired"], true);
    let approval_id = listed[0]["id"].as_str().unwrap().to_string();
    let (status, body) = inbox_decide(&world, &approval_id, "approve").await;
    assert_eq!(status, 403, "{body}");
    // The page asks for the password and the second factor first.
    let browser = Browser::new(&world.app);
    let login = browser
        .open(&format!("{}/approve/{approval_id}", world.app.base))
        .await
        .page();
    let mfa = browser
        .login(&login, "ada@example.com", PASSWORD)
        .await
        .page();
    assert!(mfa.has("input[name=code]"), "{}", mfa.url);
    let next = hekatekey_identity::mfa::generate_current_totp_code(
        &secret,
        chrono::Utc::now() + chrono::Duration::seconds(30),
    )
    .unwrap();
    let approval = browser.submit(&mfa, &[("code", &next)], None).await.page();
    assert!(approval.has("button#approve"), "{}", approval.body);
    browser
        .submit(&approval, &[], Some(("decision", "approve")))
        .await
        .page();
    let (status, tokens) = poll(&world, &client, started["auth_req_id"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{tokens}");
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["acr"], "urn:hekatekey:acr:2fa");
    world.db.cleanup().await;
}

#[tokio::test]
async fn an_agent_limited_to_resources_names_one() {
    let Some(world) = world(
        "ciba_agent_resources",
        json!({"tokens": {"resources": ["https://payments.acme.test"]}}),
        None,
    )
    .await
    else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(
        &world.app,
        &world.user.api,
        &key,
        json!({"resources": ["https://payments.acme.test"]}),
    )
    .await;
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let ask = |resource: Option<&str>| {
        let mut form = vec![
            ("client_assertion_type".to_string(), JWT_BEARER.to_string()),
            (
                "client_assertion".to_string(),
                key.assertion(&agent_client, &world.app.base),
            ),
            ("scope".to_string(), "openid".to_string()),
            ("login_hint".to_string(), "ada@example.com".to_string()),
        ];
        if let Some(resource) = resource {
            form.push(("resource".to_string(), resource.to_string()));
        }
        let url = world.app.url("/oauth/bc-authorize");
        async move { call(reqwest::Client::new().post(url).form(&form)).await }
    };
    let (status, _, body) = ask(None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    let (status, _, body) = ask(Some("https://elsewhere.acme.test")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    let (status, _, body) = ask(Some("https://payments.acme.test")).await;
    assert_eq!(status, 200, "{body}");
    world.db.cleanup().await;
}

/// A private notification endpoint is rejected at registration time unless its
/// host is explicitly allowed by the operator, and once allowed (with its CA
/// trusted) notifications are delivered while cloud metadata IPs stay blocked.
#[tokio::test]
async fn private_notification_endpoints_need_the_operator() {
    let receiver = TestHttps::start().await;
    receiver.set("/cb", Route::text("", "text/plain").status(204));
    for allowed in [false, true] {
        let (label, reaching) = if allowed {
            ("ciba_private_ok", Some(&receiver))
        } else {
            ("ciba_private_no", None)
        };
        let Some(world) = world(label, json!({}), reaching).await else {
            return;
        };
        if !allowed {
            let (status, _, body) = call(
                world
                    .user
                    .api
                    .post(
                        world
                            .app
                            .url(&format!("/admin/organizations/{}/clients", world.user.org)),
                    )
                    .json(&json!({
                        "client_name": "Checkout Terminal",
                        "client_uri": "https://pos.example.test",
                        "grant_types": [CIBA_GRANT],
                        "response_types": [],
                        "backchannel_token_delivery_mode": "ping",
                        "scope": "openid profile reports:read",
                        "backchannel_client_notification_endpoint": receiver.url("/cb"),
                    })),
            )
            .await;
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["error"], "invalid_client_metadata", "{body}");
            assert!(receiver.requests("/cb").is_empty());
            world.db.cleanup().await;
            continue;
        }
        let client = ciba_client(
            &world,
            "ping",
            json!({"backchannel_client_notification_endpoint": receiver.url("/cb")}),
        )
        .await;
        let before = receiver.requests("/cb").len();
        let (status, _) = bc_authorize(
            &world,
            &client,
            &[
                ("scope", "openid"),
                ("login_hint", "ada@example.com"),
                ("client_notification_token", "tok"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
        inbox_decide(&world, &approval_id, "approve").await;
        for _ in 0..40 {
            if receiver.requests("/cb").len() > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            receiver.requests("/cb").len() > before,
            "allowed private notification endpoint must receive callback"
        );
        // Cloud metadata endpoints stay blocked even when `localhost` is allowed.
        let (status, _, body) = call(
            world
                .user
                .api
                .post(world.app.url(&format!(
                    "/admin/organizations/{}/clients",
                    world.user.org
                )))
                .json(&json!({
                    "client_name": "Metadata Terminal",
                    "client_uri": "https://pos.example.test",
                    "grant_types": [CIBA_GRANT],
                    "response_types": [],
                    "backchannel_token_delivery_mode": "ping",
                    "scope": "openid",
                    "backchannel_client_notification_endpoint": "https://169.254.169.254/latest/meta-data/",
                })),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "invalid_client_metadata", "{body}");
        world.db.cleanup().await;
    }
}

/// Under a FAPI 2.0 profile, CIBA is FAPI-CIBA: poll and ping only (push
/// tokens could not be sender-constrained), signed authentication requests
/// with PS256, ES256 or EdDSA, `private_key_jwt` with the issuer as the
/// assertion's only audience, and tokens bound to a DPoP key.
// req: fapi2-sp-5.3.2.1-d, fapi2-sp-5.3.2.1-f, fapi2-sp-5.4.1-b
#[tokio::test]
async fn under_fapi_ciba_is_poll_or_ping_signed_and_sender_constrained() {
    let Some(world) = world(
        "ciba_fapi",
        json!({ "fapiProfile": "fapi2-security" }),
        None,
    )
    .await
    else {
        return;
    };
    let key = DpopKey::generate();
    let metadata = |mode: &str, extra: Value| {
        let mut metadata = json!({
            "client_name": "Bank",
            "grant_types": [CIBA_GRANT],
            "response_types": [],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": key.jwks(),
            "backchannel_token_delivery_mode": mode,
            "scope": "openid",
        });
        if mode != "poll" {
            metadata["backchannel_client_notification_endpoint"] =
                json!("https://bank.example.test/cb");
        }
        for (k, v) in extra.as_object().unwrap() {
            metadata[k] = v.clone();
        }
        metadata
    };
    // Registration refuses push and a non-FAPI request signing algorithm.
    for refused in [
        metadata("push", json!({})),
        metadata(
            "poll",
            json!({ "backchannel_authentication_request_signing_alg": "RS256" }),
        ),
    ] {
        let (status, _, body) = call(
            world
                .user
                .api
                .post(
                    world
                        .app
                        .url(&format!("/admin/organizations/{}/clients", world.user.org)),
                )
                .json(&refused),
        )
        .await;
        assert_eq!(status, 400, "{refused} {body}");
    }
    let (client_id, _) = register(&world.app, &world.user, metadata("poll", json!({}))).await;

    // Discovery advertises what a FAPI client may use.
    let (_, _, discovery) =
        call(reqwest::Client::new().get(world.app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(
        discovery["backchannel_token_delivery_modes_supported"],
        json!(["poll", "ping"])
    );
    let algs = discovery["backchannel_authentication_request_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert!(algs.contains(&json!("ES256")) && algs.contains(&json!("PS256")));
    assert!(!algs.contains(&json!("RS256")), "{algs:?}");

    let issuer = world.app.base.clone();
    let assertion = |aud: &str| key.assertion(&client_id, aud);
    let send = |form: Vec<(String, String)>| {
        let url = world.app.url("/oauth/bc-authorize");
        async move { call(reqwest::Client::new().post(url).form(&form)).await }
    };
    let authenticated = |aud: &str, rest: &[(&str, String)]| {
        let mut form: Vec<(String, String)> = vec![
            ("client_assertion_type".into(), JWT_BEARER.into()),
            ("client_assertion".into(), assertion(aud)),
        ];
        form.extend(rest.iter().map(|(k, v)| (k.to_string(), v.clone())));
        form
    };
    let signed = || {
        key.sign(
            &json!({"alg": "ES256", "typ": "JWT"}),
            &json!({
                "iss": client_id, "aud": issuer, "iat": now(), "nbf": now(),
                "exp": now() + 300, "jti": Uuid::new_v4().to_string(),
                "scope": "openid", "login_hint": "ada@example.com",
            }),
        )
    };
    // An unsigned request is refused, though the client registered no
    // request signing algorithm.
    let (status, _, body) = send(authenticated(
        &issuer,
        &[
            ("scope", "openid".into()),
            ("login_hint", "ada@example.com".into()),
        ],
    ))
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    // A client assertion for the backchannel endpoint: only the issuer is
    // a FAPI audience.
    let bc = format!("{issuer}/oauth/bc-authorize");
    let (status, _, body) = send(authenticated(&bc, &[("request", signed())])).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "{body}"
    );
    let (status, _, started) = send(authenticated(&issuer, &[("request", signed())])).await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap().to_string();
    let approval = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let (status, body) = inbox_decide(&world, &approval, "approve").await;
    assert_eq!(status, 200, "{body}");

    let token_url = world.app.url("/oauth/token");
    let token_form = authenticated(
        &issuer,
        &[
            ("grant_type", CIBA_GRANT.to_string()),
            ("auth_req_id", auth_req_id.clone()),
        ],
    );
    // Neither DPoP nor mutual TLS: refused.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(token_url.clone())
            .form(&token_form),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    let token_form = authenticated(
        &issuer,
        &[
            ("grant_type", CIBA_GRANT.to_string()),
            ("auth_req_id", auth_req_id.clone()),
        ],
    );
    let (status, _, tokens) = call(
        reqwest::Client::new()
            .post(token_url.clone())
            .header("DPoP", key.proof("POST", &token_url, None, None))
            .form(&token_form),
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["cnf"]["jkt"], key.thumbprint());
    let (header, _) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert!(
        header["alg"] == "PS256" || header["alg"] == "ES256",
        "{header}"
    );
    world.db.cleanup().await;
}

// req: oidc-ciba-10.3.1-a
#[tokio::test]
async fn push_mode_retries_transient_failures_without_consuming_the_grant() {
    let receiver = TestHttps::start().await;
    let Some(world) = world("ciba_push_retry", json!({}), Some(&receiver)).await else {
        return;
    };
    receiver.set(
        "/push",
        Route::text("unavailable", "text/plain").status(503),
    );
    let client = ciba_client(
        &world,
        "push",
        json!({
            "grant_types": [CIBA_GRANT, "refresh_token"],
            "backchannel_client_notification_endpoint": receiver.url("/push"),
        }),
    )
    .await;
    let (status, started) = bc_authorize(
        &world,
        &client,
        &[
            ("scope", "openid"),
            ("login_hint", "ada@example.com"),
            ("client_notification_token", "push-retry-token"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    let approval_id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let approval_uuid: Uuid = approval_id.parse().unwrap();

    // Approve while the client's callback endpoint returns 503.
    let (status, decided) = inbox_decide(&world, &approval_id, "approve").await;
    assert_eq!(
        (status, decided["status"].as_str()),
        (200, Some("approved"))
    );

    // Wait for the immediate attempt to hit the receiver and record its retry.
    for _ in 0..100 {
        let (_, _, attempts): (String, Option<String>, i32) = sqlx::query_as(
            "SELECT status, delivery_status, delivery_attempts \
             FROM hekatekey_backchannel_requests WHERE approval_id = $1",
        )
        .bind(approval_uuid)
        .fetch_one(&world.pool)
        .await
        .unwrap();
        if attempts >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(receiver.requests("/push").len(), 1);
    let (grant_status, delivery_status, attempts): (String, Option<String>, i32) = sqlx::query_as(
        "SELECT status, delivery_status, delivery_attempts \
         FROM hekatekey_backchannel_requests WHERE approval_id = $1",
    )
    .bind(approval_uuid)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(
        grant_status, "approved",
        "failed push must not consume grant"
    );
    assert_eq!(delivery_status.as_deref(), Some("pending"));
    assert_eq!(attempts, 1);

    // Recover the client endpoint and make the retry immediately due.
    receiver.set("/push", Route::text("{}", "application/json"));
    sqlx::query(
        "UPDATE hekatekey_backchannel_requests \
         SET delivery_next_attempt_at = now() - interval '1 second' \
         WHERE approval_id = $1",
    )
    .bind(approval_uuid)
    .execute(&world.pool)
    .await
    .unwrap();

    let report = world
        .app
        .state
        .run_ciba_worker_once()
        .await
        .expect("worker retry pass");
    assert_eq!(report.delivered, 1);
    assert_eq!(report.retried, 0);
    assert_eq!(report.failed, 0);

    let requests = receiver.requests("/push");
    assert_eq!(requests.len(), 2);
    let (_, second_body) = &requests[1];
    let body: Value = serde_json::from_slice(second_body).unwrap();
    assert_eq!(body["auth_req_id"], auth_req_id);
    assert!(body["access_token"].is_string());
    assert!(body["id_token"].is_string());
    assert!(body["refresh_token"].is_string());

    let (grant_status, delivery_status): (String, Option<String>) = sqlx::query_as(
        "SELECT status, delivery_status \
         FROM hekatekey_backchannel_requests WHERE approval_id = $1",
    )
    .bind(approval_uuid)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(grant_status, "consumed");
    assert_eq!(delivery_status.as_deref(), Some("delivered"));

    // Subsequent worker passes are idempotent and never redeliver.
    let again = world
        .app
        .state
        .run_ciba_worker_once()
        .await
        .expect("idempotent pass");
    assert_eq!(again.delivered, 0);
    assert_eq!(receiver.requests("/push").len(), 2);

    world.db.cleanup().await;
}

/// A member without an email is named by user name, finds the request in the
/// inbox or at its link, and is sent no email.
#[tokio::test]
async fn a_member_without_an_email_is_asked_by_user_name() {
    let Some(world) = world("ciba_user_name", json!({}), None).await else {
        return;
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let bob = provision(&world.app, &world.user, "bob", None).await;
    let hint = |name: &'static str| [("scope", "openid"), ("login_hint", name)];
    let (status, started) = bc_authorize(&world, &client, &hint("BOB")).await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap().to_string();

    // The email of someone else, asked after, is the only one sent.
    let (status, _) = bc_authorize(&world, &client, &hint("ada@example.com")).await;
    assert_eq!(status, 200);
    world.mailer.approve_link("ada@example.com").await;
    let sent = world.mailer.sent.lock().unwrap().len();
    assert_eq!(sent, 1);

    let approval: String = sqlx::query_scalar(
        "SELECT approval_id::text FROM hekatekey_backchannel_requests WHERE user_id::text = $1",
    )
    .bind(&bob)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    let browser = Browser::new(&world.app);
    let page = browser
        .open(&world.app.url(&format!("/approve/{approval}")))
        .await
        .page();
    assert_eq!(
        page.attr("input[name=email]", "value").as_deref(),
        Some("bob"),
        "the requested account is suggested"
    );
    let page = browser.login(&page, "bob", PASSWORD).await.page();
    assert!(page.has("button#approve"), "{}", page.body);
    browser
        .submit(&page, &[], Some(("decision", "approve")))
        .await
        .page();
    let (status, tokens) = poll(&world, &client, &auth_req_id).await;
    assert_eq!(status, 200, "{tokens}");
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["sub"], bob.as_str());
    world.db.cleanup().await;
}

#[tokio::test]
async fn nobody_approves_before_doing_what_the_organization_demands() {
    let Some(world) = world("ciba_required_action", json!({}), None).await else {
        return;
    };
    let demand = || {
        sqlx::query(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             SELECT org_id, user_id, 'UPDATE_PROFILE' FROM hekatekey_memberships",
        )
        .execute(&world.pool)
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let ask = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &ask).await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    demand().await.unwrap();

    // The inbox of a session from before.
    let requests = pending(&world).await;
    let approval = requests[0]["id"].as_str().unwrap();
    let (status, refused) = inbox_decide(&world, approval, "approve").await;
    assert!(status >= 400, "{status} {refused}");

    // The page: the action first.
    let link = world.mailer.approve_link("ada@example.com").await;
    let browser = Browser::new(&world.app);
    let login = browser.open(&link).await.page();
    let page = browser.login(&login, "ada@example.com", PASSWORD).await;
    let page = page.page();
    assert!(page.has("#kc-action"), "{}", page.body);
    let profile = [
        ("email", "ada@example.com"),
        ("firstName", "Ada"),
        ("lastName", "Lovelace"),
    ];
    let approval = browser.submit(&page, &profile, None).await.page();
    assert!(approval.has("button#approve"), "{}", approval.body);
    // Demanded again before they decide.
    demand().await.unwrap();
    let approve = Some(("decision", "approve"));
    let again = browser.submit(&approval, &[], approve).await.page();
    assert!(!again.has("#result"), "{}", again.body);
    let (_, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(body["error"], "authorization_pending");

    // And after it, before the client asks for the tokens.
    let lift = "DELETE FROM hekatekey_member_required_actions";
    sqlx::query(lift).execute(&world.pool).await.unwrap();
    let requests = pending(&world).await;
    let approval = requests[0]["id"].as_str().unwrap();
    let (status, approved) = inbox_decide(&world, approval, "approve").await;
    assert_eq!(status, 200, "{approved}");
    demand().await.unwrap();
    let (_, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(body["error"], "invalid_grant", "{body}");
    world.db.cleanup().await;
}

#[tokio::test]
async fn nobody_approves_with_an_expired_password() {
    let Some(world) = world("ciba_expired_password", json!({}), None).await else {
        return;
    };
    hekatekey_server::testing::oidc::make_operator(&world.app, &world.user).await;
    let settings = format!("/admin/organizations/{}/settings", world.user.org);
    let policy = json!({ "passwordPolicy": "forceExpiredPasswordChange(30)" });
    let set = world.user.api.put(world.app.url(&settings)).json(&policy);
    assert_eq!(set.send().await.unwrap().status().as_u16(), 200);
    let set_days_ago = async |days: u8| {
        let aged =
            format!("UPDATE hekatekey_credentials SET updated_at = now() - interval '{days} days'");
        sqlx::query(&aged).execute(&world.pool).await.unwrap();
    };
    let client = ciba_client(&world, "poll", json!({})).await;
    let ask = [("scope", "openid"), ("login_hint", "ada@example.com")];
    let (status, started) = bc_authorize(&world, &client, &ask).await;
    assert_eq!(status, 200, "{started}");
    let auth_req_id = started["auth_req_id"].as_str().unwrap();
    let requests = pending(&world).await;
    let approval = requests[0]["id"].as_str().unwrap();
    set_days_ago(31).await;
    let (status, refused) = inbox_decide(&world, approval, "approve").await;
    assert!(status >= 400, "{status} {refused}");
    // Approved in time, and expired before the client asks for the tokens.
    set_days_ago(29).await;
    let (status, approved) = inbox_decide(&world, approval, "approve").await;
    assert_eq!(status, 200, "{approved}");
    set_days_ago(31).await;
    let (_, body) = poll(&world, &client, auth_req_id).await;
    assert_eq!(body["error"], "invalid_grant", "{body}");
    world.db.cleanup().await;
}

/// A push the client did not take is prepared again: what the organization
/// demanded meanwhile counts.
#[tokio::test]
async fn nothing_is_pushed_once_the_organization_demands_an_action() {
    let receiver = TestHttps::start().await;
    let Some(world) = world("ciba_push_action", json!({}), Some(&receiver)).await else {
        return;
    };
    let failing = Route::text("unavailable", "text/plain").status(503);
    receiver.set("/push", failing);
    let endpoint = json!({
        "backchannel_client_notification_endpoint": receiver.url("/push"),
    });
    let client = ciba_client(&world, "push", endpoint).await;
    let ask = [
        ("scope", "openid"),
        ("login_hint", "ada@example.com"),
        ("client_notification_token", "push-token"),
    ];
    let (status, started) = bc_authorize(&world, &client, &ask).await;
    assert_eq!(status, 200, "{started}");
    let approval = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let (status, approved) = inbox_decide(&world, &approval, "approve").await;
    assert_eq!(status, 200, "{approved}");
    let attempts = "SELECT max(delivery_attempts) FROM hekatekey_backchannel_requests";
    for _ in 0..200 {
        let tried: Option<i32> = sqlx::query_scalar(attempts)
            .fetch_one(&world.pool)
            .await
            .unwrap();
        if tried >= Some(1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for change in [
        "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
         SELECT org_id, user_id, 'UPDATE_PROFILE' FROM hekatekey_memberships",
        "UPDATE hekatekey_backchannel_requests \
         SET delivery_next_attempt_at = now() - interval '1 second'",
    ] {
        sqlx::query(change).execute(&world.pool).await.unwrap();
    }
    receiver.set("/push", Route::text("{}", "application/json"));
    let report = world.app.state.run_ciba_worker_once().await.unwrap();
    assert_eq!(report.delivered, 1);
    let (_, body) = receiver.requests("/push").pop().unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "transaction_failed", "{body}");
    assert!(body["access_token"].is_null());
    world.db.cleanup().await;
}

#[tokio::test]
async fn an_approvals_api_scopes_are_those_the_users_role_holds() {
    let patch = json!({ "roleScopes": { "owner": ["reports:read"] } });
    let Some(world) = world("ciba_role_scopes", patch, None).await else {
        return;
    };
    let extra = json!({ "scope": "openid reports:read reports:write" });
    let client = ciba_client(&world, "poll", extra).await;
    let ask = [
        ("scope", "openid reports:read reports:write"),
        ("login_hint", "ada@example.com"),
    ];
    let (status, started) = bc_authorize(&world, &client, &ask).await;
    assert_eq!(status, 200, "{started}");
    let asked = pending(&world).await.remove(0);
    assert_eq!(asked["scopes"], json!(["openid", "reports:read"]));
    inbox_decide(&world, asked["id"].as_str().unwrap(), "approve").await;
    // What was approved, less what the role lost since.
    sqlx::query("UPDATE hekatekey_memberships SET role = 'viewer'")
        .execute(&world.pool)
        .await
        .unwrap();
    let id = started["auth_req_id"].as_str().unwrap();
    let (status, tokens) = poll(&world, &client, id).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["scope"], "openid");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["scope"], "openid");
    world.db.cleanup().await;
}

#[tokio::test]
async fn an_approval_is_for_the_scopes_the_users_role_holds_when_deciding() {
    let Some(world) = world("ciba_role_change", json!({}), None).await else {
        return;
    };
    let scope = "openid reports:read reports:write";
    let extra = json!({ "scope": scope, "grant_types": [CIBA_GRANT, "refresh_token"] });
    let client = ciba_client(&world, "poll", extra).await;
    let set_role = async |role: &str| {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1")
            .bind(role)
            .execute(&world.pool)
            .await
            .unwrap();
    };
    let ask = [("scope", scope), ("login_hint", "ada@example.com")];
    for channel in ["inbox", "page"] {
        set_role("owner").await;
        let (status, started) = bc_authorize(&world, &client, &ask).await;
        assert_eq!(status, 200, "{started}");
        let all = json!(["openid", "reports:read", "reports:write"]);
        assert_eq!(pending(&world).await[0]["scopes"], all);
        // Listed, shown and approved: what the role still holds.
        set_role("viewer").await;
        let asked = pending(&world).await.remove(0);
        assert_eq!(asked["scopes"], json!(["openid", "reports:read"]));
        let id = asked["id"].as_str().unwrap();
        if channel == "inbox" {
            inbox_decide(&world, id, "approve").await;
        } else {
            let browser = Browser::new(&world.app);
            let page = browser
                .open(&world.app.url(&format!("/approve/{id}")))
                .await;
            let page = browser
                .login(&page.page(), "ada@example.com", PASSWORD)
                .await
                .page();
            assert!(page.body.contains("reports:read"), "{}", page.body);
            assert!(!page.body.contains("reports:write"), "{}", page.body);
            browser
                .submit(&page, &[], Some(("decision", "approve")))
                .await
                .page();
        }
        let audited: String = sqlx::query_scalar(
            "SELECT metadata->>'scope' FROM hekatekey_audit_events \
             WHERE event_type = 'authorization_granted' ORDER BY recorded_at DESC, event_id DESC LIMIT 1",
        )
        .fetch_one(&world.pool)
        .await
        .unwrap();
        assert_eq!(audited, "openid reports:read", "{channel}");
        // The grant is what was approved, whatever the role becomes.
        set_role("owner").await;
        let id = started["auth_req_id"].as_str().unwrap();
        let (status, tokens) = poll(&world, &client, id).await;
        assert_eq!(status, 200, "{tokens}");
        assert_eq!(tokens["scope"], "openid reports:read", "{channel}");
        let token = tokens["refresh_token"].as_str().unwrap();
        let form = [("grant_type", "refresh_token"), ("refresh_token", token)];
        let basic = Some((client.0.as_str(), client.1.as_str()));
        let (status, _, next) = post_form(&world.app, "/oauth/token", &form, basic).await;
        assert_eq!(status, 200, "{next}");
        assert_eq!(next["scope"], "openid reports:read", "{channel}");
    }
    world.db.cleanup().await;
}

/// The scopes shown, approved and issued are within what the agent may hold
/// then: here, what the role of the member who sponsors it holds.
#[tokio::test]
async fn an_agents_approved_scopes_are_those_it_holds_when_issued() {
    let exchange = json!({ "acceptRefreshTokens": true, "allowImpersonation": true });
    let patch = json!({ "tokenExchange": exchange });
    let Some(world) = world("ciba_agent_role", patch, None).await else {
        return;
    };
    let (api, issuer) = (&world.user.api, &world.app.base);
    let (_, carol) = add_member(&world.app, api, "carol@example.com", "member").await;
    let sponsor = user_id(&carol);
    let key = DpopKey::generate();
    let agent = json!({ "scopes": ["reports:read", "reports:write"], "mayActFor": "members",
                        "sponsorUserId": sponsor });
    let agent = create_agent(&world.app, api, &key, agent).await;
    let client = agent["clientId"].as_str().unwrap();
    // A client that may refresh is given a refresh token; an agent is not
    // one that refreshes.
    sqlx::query(
        "UPDATE hekatekey_oauth_clients SET metadata = jsonb_set(metadata, '{grant_types}', \
         metadata->'grant_types' || '[\"refresh_token\"]') WHERE client_id = $1",
    )
    .bind(client)
    .execute(&world.pool)
    .await
    .unwrap();
    let (key_id, full) =
        create_api_key(&world.app, api, json!(["reports:read", "reports:write"])).await;
    let secret = secret_of(&full);
    let post = async |path: &str, form: &[(&str, &str)]| {
        let assertion = key.assertion(client, issuer);
        let mut all = vec![
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", assertion.as_str()),
        ];
        all.extend_from_slice(form);
        let request = reqwest::Client::new().post(world.app.url(path)).form(&all);
        let proof = key.proof("POST", &format!("{issuer}{path}"), None, None);
        let (status, _, body) = call(request.header("DPoP", proof)).await;
        (status, body)
    };
    let set_role = async |role: &str| {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id::text = $2")
            .bind(role)
            .bind(&sponsor)
            .execute(&world.pool)
            .await
            .unwrap();
    };
    let (read, all) = ("openid reports:read", "openid reports:read reports:write");
    // What the role changes before.
    for before in ["deciding", "issuing", "refreshing"] {
        set_role("member").await;
        let ask = [("scope", all), ("login_hint", "ada@example.com")];
        let (status, started) = post("/oauth/bc-authorize", &ask).await;
        assert_eq!(status, 200, "{started}");
        if before == "deciding" {
            set_role("viewer").await;
        }
        let asked = pending(&world).await.remove(0);
        let shown = if before == "deciding" { read } else { all };
        assert_eq!(asked["scopes"], json!(shown.split(' ').collect::<Vec<_>>()));
        inbox_decide(&world, asked["id"].as_str().unwrap(), "approve").await;
        if before == "issuing" {
            set_role("viewer").await;
        }
        let id = started["auth_req_id"].as_str().unwrap();
        let form = [("grant_type", CIBA_GRANT), ("auth_req_id", id)];
        let (status, tokens) = post("/oauth/token", &form).await;
        assert_eq!(status, 200, "{before}: {tokens}");
        let issued = if before == "refreshing" { all } else { read };
        assert_eq!(tokens["scope"], issued, "{before}");
        set_role("viewer").await;
        let refresh = tokens["refresh_token"].as_str().unwrap();
        let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
        let (status, body) = post("/oauth/token", &form).await;
        assert_eq!(
            (status, &body["error"]),
            (400, &json!("unauthorized_client"))
        );
        let (_, answer) = post("/oauth/introspect", &[("token", refresh)]).await;
        assert_eq!(answer["scope"], read, "{before}: {answer}");
        let form = [
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", refresh),
            ("subject_token_type", REFRESH_TOKEN_TYPE),
        ];
        let basic = Some((key_id.as_str(), secret.as_str()));
        let proof = key.proof("POST", &format!("{issuer}/oauth/token"), None, None);
        let (status, _, body) = token_request(&world.app, &form, basic, Some(proof)).await;
        assert_eq!(
            (status, &body["scope"]),
            (200, &json!("reports:read")),
            "{body}"
        );
    }
    // Nor is it asked for what the agent may not hold.
    let ask = [("scope", all), ("login_hint", "ada@example.com")];
    let (status, body) = post("/oauth/bc-authorize", &ask).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_scope")));
    world.db.cleanup().await;
}

/// The page is approved for what it shows: when an approval would be for
/// other scopes by then, it is shown again.
#[tokio::test]
async fn an_approval_page_is_approved_for_the_scopes_it_shows() {
    let Some(world) = world("ciba_shown", json!({}), None).await else {
        return;
    };
    let scope = "openid reports:read reports:write";
    let client = ciba_client(&world, "poll", json!({ "scope": scope })).await;
    let set_role = async |role: &str| {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1")
            .bind(role)
            .execute(&world.pool)
            .await
            .unwrap();
    };
    let ask = [("scope", scope), ("login_hint", "ada@example.com")];
    let browser = Browser::new(&world.app);
    let open = async |id: &str| {
        let url = world.app.url(&format!("/approve/{id}"));
        let page = browser.open(&url).await.page();
        match page.has("button#approve") {
            true => page,
            false => browser
                .login(&page, "ada@example.com", PASSWORD)
                .await
                .page(),
        }
    };
    let result = |page: &testing::oidc::Page| page.attr("#result", "data-outcome");
    set_role("viewer").await;
    let (_, started) = bc_authorize(&world, &client, &ask).await;
    let id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let page = open(&id).await;
    assert!(!page.body.contains("reports:write"), "{}", page.body);
    // The user was asked for what the role held then, which is all it is for.
    set_role("owner").await;
    let done = browser
        .submit(&page, &[], Some(("decision", "approve")))
        .await;
    assert_eq!(result(&done.page()).as_deref(), Some("approved"));
    let first = started["auth_req_id"].as_str().unwrap();
    assert_eq!(
        poll(&world, &client, first).await.1["scope"],
        "openid reports:read"
    );

    // Asked for as an owner; shown to a viewer, decided as an owner again.
    let (_, started) = bc_authorize(&world, &client, &ask).await;
    let id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    set_role("viewer").await;
    let page = open(&id).await;
    assert!(!page.body.contains("reports:write"), "{}", page.body);
    set_role("owner").await;
    let approve = Some(("decision", "approve"));
    let again = browser.submit(&page, &[], approve).await.page();
    assert!(again.has("button#approve"), "{}", again.body);
    assert!(again.body.contains("reports:write"), "{}", again.body);
    let request = started["auth_req_id"].as_str().unwrap();
    let (_, waiting) = poll(&world, &client, request).await;
    assert_eq!(waiting["error"], "authorization_pending");
    let done = browser.submit(&again, &[], approve).await.page();
    assert_eq!(result(&done).as_deref(), Some("approved"));
    assert_eq!(poll(&world, &client, request).await.1["scope"], scope);

    // Declining asks for nothing, whatever was shown.
    let _ = bc_authorize(&world, &client, &ask).await;
    let id = pending(&world).await[0]["id"].as_str().unwrap().to_string();
    let page = open(&id).await;
    set_role("viewer").await;
    let done = browser.submit(&page, &[], Some(("decision", "deny"))).await;
    assert_eq!(result(&done.page()).as_deref(), Some("denied"));
    world.db.cleanup().await;
}
