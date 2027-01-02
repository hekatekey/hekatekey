//! End-to-end tests for the hosted Keycloak-compatible Account Console Web UI
//! (`/realms/{realm}/account`: Personal info, Signing in, Device activity,
//! Linked accounts, content negotiation, CSRF, referrer validation, and IDOR
//! protection).

use hekatekey_identity::admin::session_ref;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionToken};
use hekatekey_server::testing::oidc::{Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

async fn create_member(
    world: &World,
    username: &str,
    email: &str,
    first: &str,
    last: &str,
    with_password: bool,
) -> String {
    let mut body = json!({
        "username": username,
        "email": email,
        "firstName": first,
        "lastName": last,
        "enabled": true,
        "emailVerified": true,
    });
    if with_password {
        body["credentials"] = json!([{ "type": "password", "value": PASSWORD }]);
    }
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

async fn sign_in_realm_browser(world: &World, browser: &Browser, email: &str, password: &str) {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = browser.login(&landing.page(), email, password).await;
    assert!(
        landing.param("code").is_some(),
        "realm OIDC sign-in failed for {email}"
    );
    world.redeem(&landing, &request).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_content_negotiation_login_redirect_csp_and_referrer_validation() {
    let Some(world) = world("kc_p0_account_console_base").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true).await;

    // 1. JSON content negotiation still hits the Account REST API (401 without Bearer).
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let json_anon = http
        .get(world.app.url("/realms/acme/account/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(json_anon.status(), 401);

    // 2. content.json returns the Account Console navigation manifest.
    let manifest: Value = http
        .get(world.app.url("/realms/acme/account/content.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = manifest
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "personal-info",
            "signing-in",
            "device-activity",
            "linked-accounts"
        ]
    );

    // 3. Unauthenticated HTML request redirects to /realms/acme/account/login.
    let unauth = http
        .get(world.app.url("/realms/acme/account/personal-info"))
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 303);
    let loc = unauth.headers()["location"].to_str().unwrap();
    assert!(
        loc.starts_with("/realms/acme/account/login?return_to="),
        "{loc}"
    );

    // 4. Open redirect attempt on return_to is neutralized to /realms/acme/account.
    let browser = Browser::new(&world.app);
    let login_page = browser
        .get("/realms/acme/account/login?return_to=https://evil.example/phish")
        .await;
    assert_eq!(login_page.status, 200);
    assert_eq!(
        login_page.attr("input[name=return_to]", "value").as_deref(),
        Some("/realms/acme/account"),
        "untrusted return_to must be discarded"
    );

    // Direct Account Console login establishes a realm session and redirects into the console.
    let csrf = login_page.attr("input[name=csrf]", "value").unwrap();
    let posted = browser
        .post_form(
            "/realms/acme/account/login",
            &[
                ("csrf".into(), csrf),
                ("return_to".into(), "/realms/acme/account/signing-in".into()),
                ("email".into(), "ada@example.com".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(posted.status, 303, "{}", posted.body);
    assert_eq!(
        posted.headers["location"].to_str().unwrap(),
        "/realms/acme/account/signing-in"
    );
    let console = browser.follow(posted).await.page();
    assert!(console.has("#account-signing-in"), "{}", console.body);

    // Strict CSP & security headers on Account Console HTML pages.
    let csp = console.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("script-src 'none'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(console.headers["x-content-type-options"], "nosniff");
    assert_eq!(console.headers["cache-control"], "no-store");

    // 5. Referrer validation: registered client redirect URI renders link; evil URI is dropped.
    let valid_ref = browser
        .get(&format!(
            "/realms/acme/account?referrer=web&referrer_uri={}",
            form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>()
        ))
        .await;
    assert_eq!(valid_ref.status, 200);
    assert_eq!(
        valid_ref.attr("#account-referrer-link", "href").as_deref(),
        Some(REDIRECT)
    );

    let evil_ref = browser
        .get("/realms/acme/account?referrer=web&referrer_uri=https%3A%2F%2Fevil.example%2Fcb")
        .await;
    assert_eq!(evil_ref.status, 200);
    assert!(
        !evil_ref.has("#account-referrer-link"),
        "unregistered referrer_uri must never be rendered"
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_personal_info_csrf_and_username_policy() {
    let Some(world) = world("kc_p0_account_personal_info").await else {
        return;
    };
    let ada_id = create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true).await;
    let browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &browser, "ada@example.com", PASSWORD).await;

    let page = browser.get("/realms/acme/account/personal-info").await;
    assert_eq!(page.status, 200);
    assert!(page.has("#account-personal-info"), "{}", page.body);
    let csrf = page
        .attr("#personal-info-form input[name=csrf]", "value")
        .unwrap();

    // Bad CSRF token is rejected with 403 and leaves profile untouched.
    let bad_csrf = browser
        .post_form(
            "/realms/acme/account/personal-info",
            &[
                ("csrf".into(), "forged-token".into()),
                ("username".into(), "ada".into()),
                ("email".into(), "ada@example.com".into()),
                ("firstName".into(), "Hacked".into()),
                ("lastName".into(), "Name".into()),
            ],
        )
        .await;
    assert_eq!(bad_csrf.status, 403, "{}", bad_csrf.body);
    assert!(bad_csrf.has("#account-error"), "{}", bad_csrf.body);

    // editUsernameAllowed=false refuses changing username.
    let readonly_user = browser
        .post_form(
            "/realms/acme/account/personal-info",
            &[
                ("csrf".into(), csrf.clone()),
                ("username".into(), "countess".into()),
                ("email".into(), "ada@example.com".into()),
                ("firstName".into(), "Ada".into()),
                ("lastName".into(), "Byron".into()),
            ],
        )
        .await;
    assert_eq!(readonly_user.status, 400, "{}", readonly_user.body);
    assert!(
        readonly_user.has("#account-error"),
        "{}",
        readonly_user.body
    );

    // Valid profile update persists firstName, lastName, and email.
    let updated = browser
        .post_form(
            "/realms/acme/account/personal-info",
            &[
                ("csrf".into(), csrf),
                ("username".into(), "ada".into()),
                ("email".into(), "ada.byron@example.com".into()),
                ("firstName".into(), "Augusta".into()),
                ("lastName".into(), "King".into()),
            ],
        )
        .await;
    assert_eq!(updated.status, 200, "{}", updated.body);
    assert!(updated.has("#account-notice"), "{}", updated.body);

    let read = world
        .admin(Method::GET, &format!("/users/{ada_id}"), Value::Null)
        .await;
    assert_eq!(read.status, 200);
    assert_eq!(read.body["firstName"], "Augusta");
    assert_eq!(read.body["lastName"], "King");
    assert_eq!(read.body["email"], "ada.byron@example.com");
    assert_eq!(read.body["username"], "ada");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_signing_in_changes_password_and_guards_totp_disable() {
    let Some(world) = world("kc_p0_account_signing_in").await else {
        return;
    };
    world.set(json!({ "passwordPolicy": "length(16)" })).await;
    create_member(
        &world,
        "grace",
        "grace@example.com",
        "Grace",
        "Hopper",
        true,
    )
    .await;

    // Start two browser sessions so we verify password change revokes the other session.
    let browser = Browser::new(&world.app);
    let other_browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &browser, "grace@example.com", PASSWORD).await;
    sign_in_realm_browser(&world, &other_browser, "grace@example.com", PASSWORD).await;

    // Signed in two hours ago, this browser first.
    let signed_in_at = "SELECT min(auth_time) FROM hekatekey_sessions s \
         JOIN hekatekey_users u USING (user_id) \
         WHERE u.email = 'grace@example.com' AND s.revoked_at IS NULL";
    sqlx::query(
        "UPDATE hekatekey_sessions SET auth_time = auth_time - interval '2 hours' \
         WHERE user_id = (SELECT user_id FROM hekatekey_users WHERE email = 'grace@example.com')",
    )
    .execute(&world.db.pool())
    .await
    .unwrap();
    let then: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(signed_in_at)
        .fetch_one(&world.db.pool())
        .await
        .unwrap();

    let page = browser.get("/realms/acme/account/signing-in").await;
    assert_eq!(page.status, 200);
    assert!(page.has("#password-change-form"), "{}", page.body);
    let csrf = page
        .attr("#password-change-form input[name=csrf]", "value")
        .unwrap();

    // Wrong current password is rejected.
    let wrong_current = browser
        .post_form(
            "/realms/acme/account/signing-in/password",
            &[
                ("csrf".into(), csrf.clone()),
                ("currentPassword".into(), "wrong-current-pass".into()),
                ("newPassword".into(), "new correct horse battery".into()),
                ("confirmPassword".into(), "new correct horse battery".into()),
            ],
        )
        .await;
    assert_eq!(wrong_current.status, 400, "{}", wrong_current.body);
    assert!(
        wrong_current.has("#account-error"),
        "{}",
        wrong_current.body
    );

    // Weak password violating realm passwordPolicy (length(16)) is rejected.
    let weak = browser
        .post_form(
            "/realms/acme/account/signing-in/password",
            &[
                ("csrf".into(), csrf.clone()),
                ("currentPassword".into(), PASSWORD.into()),
                ("newPassword".into(), "short12345".into()),
                ("confirmPassword".into(), "short12345".into()),
            ],
        )
        .await;
    assert_eq!(weak.status, 400, "{}", weak.body);
    assert!(weak.has("#account-error"), "{}", weak.body);

    // Valid password update succeeds, rotates current session, and revokes other_browser.
    let new_password = "brand new horse battery staple";
    let changed = browser
        .post_form(
            "/realms/acme/account/signing-in/password",
            &[
                ("csrf".into(), csrf),
                ("currentPassword".into(), PASSWORD.into()),
                ("newPassword".into(), new_password.into()),
                ("confirmPassword".into(), new_password.into()),
            ],
        )
        .await;
    assert_eq!(changed.status, 200, "{}", changed.body);
    assert!(changed.has("#account-notice"), "{}", changed.body);

    // The password is one factor: it does not make the sign-in a new one.
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(signed_in_at)
        .fetch_one(&world.db.pool())
        .await
        .unwrap();
    assert_eq!(now, then);

    // Other browser's session was revoked (redirected to login).
    let other_check = other_browser.get("/realms/acme/account/signing-in").await;
    assert_eq!(other_check.status, 303);

    // Enroll TOTP via API, then verify Account Console requires a valid TOTP code to disable it.
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let api_login = api
        .post(world.app.url("/auth/login"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "email": "grace@example.com", "password": new_password }))
        .send()
        .await
        .unwrap();
    assert_eq!(api_login.status(), 200);
    let enrolled: Value = api
        .post(world.app.url("/auth/mfa/enroll"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "password": new_password }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enrolled["secret"].as_str().unwrap().to_string();
    let code = generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    let confirm = api
        .post(world.app.url("/auth/mfa/confirm"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm.status(), 200);

    let mfa_page = browser.get("/realms/acme/account/signing-in").await;
    assert_eq!(mfa_page.status, 200);
    assert!(mfa_page.has("#totp-disable-form"), "{}", mfa_page.body);
    let csrf2 = mfa_page
        .attr("#totp-disable-form input[name=csrf]", "value")
        .unwrap();
    let device = mfa_page
        .attr("#totp-disable-form input[name=credentialId]", "value")
        .unwrap();

    // Invalid TOTP code refuses disabling TOTP.
    let bad_totp = browser
        .post_form(
            "/realms/acme/account/signing-in/totp/disable",
            &[
                ("csrf".into(), csrf2.clone()),
                ("credentialId".into(), device.clone()),
                ("currentPassword".into(), new_password.into()),
                ("code".into(), "000000".into()),
            ],
        )
        .await;
    assert_eq!(bad_totp.status, 400, "{}", bad_totp.body);
    assert!(bad_totp.has("#account-error"), "{}", bad_totp.body);

    // Valid current password + TOTP code disables TOTP.
    let next_code =
        generate_current_totp_code(&secret, chrono::Utc::now() + chrono::Duration::seconds(30))
            .unwrap();
    let disabled = browser
        .post_form(
            "/realms/acme/account/signing-in/totp/disable",
            &[
                ("csrf".into(), csrf2),
                ("credentialId".into(), device),
                ("currentPassword".into(), new_password.into()),
                ("code".into(), next_code),
            ],
        )
        .await;
    assert_eq!(disabled.status, 200, "{}", disabled.body);
    assert!(disabled.has("#account-notice"), "{}", disabled.body);
    assert!(!disabled.has("#totp-disable-form"));

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_device_activity_revokes_own_sessions_and_blocks_cross_user_idor() {
    let Some(world) = world("kc_p0_account_device_activity").await else {
        return;
    };
    let alice_id: Uuid = create_member(&world, "alice", "alice@example.com", "Alice", "One", true)
        .await
        .parse()
        .unwrap();
    let bob_id: Uuid = create_member(&world, "bob", "bob@example.com", "Bob", "Two", true)
        .await
        .parse()
        .unwrap();

    let alice_1 = Browser::new(&world.app);
    let alice_2 = Browser::new(&world.app);
    let bob_browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &alice_1, "alice@example.com", PASSWORD).await;
    sign_in_realm_browser(&world, &alice_2, "alice@example.com", PASSWORD).await;
    sign_in_realm_browser(&world, &bob_browser, "bob@example.com", PASSWORD).await;

    let bob_sessions = world
        .db
        .storage()
        .sessions
        .list_active_sessions_for_user(bob_id)
        .await
        .unwrap();
    assert_eq!(bob_sessions.len(), 1);
    let bob_sid_ref = session_ref(bob_sessions[0].session_id).to_string();

    let alice_sessions = world
        .db
        .storage()
        .sessions
        .list_active_sessions_for_user(alice_id)
        .await
        .unwrap();
    assert_eq!(alice_sessions.len(), 2);

    let page = alice_1.get("/realms/acme/account/device-activity").await;
    assert_eq!(page.status, 200);
    assert!(page.has("#account-device-activity"), "{}", page.body);
    let csrf = page
        .attr("#sign-out-all-form input[name=csrf]", "value")
        .unwrap();

    // Cross-user IDOR: Alice attempting to revoke Bob's sessionRef MUST fail with 404.
    let idor = alice_1
        .post_form(
            "/realms/acme/account/device-activity/sign-out",
            &[
                ("csrf".into(), csrf.clone()),
                ("sessionRef".into(), bob_sid_ref),
            ],
        )
        .await;
    assert_eq!(idor.status, 404, "cross-user session revocation must fail");
    assert!(idor.has("#account-error"), "{}", idor.body);
    // Bob's session is still active!
    let bob_page = bob_browser
        .get("/realms/acme/account/device-activity")
        .await;
    assert_eq!(bob_page.status, 200);

    // Alice signs out all other sessions -> alice_2 is revoked while alice_1 stays active.
    let sign_out_others = alice_1
        .post_form(
            "/realms/acme/account/device-activity/sign-out-all",
            &[("csrf".into(), csrf)],
        )
        .await;
    assert_eq!(sign_out_others.status, 200, "{}", sign_out_others.body);
    assert!(sign_out_others.has("#account-notice"));
    assert_eq!(
        alice_2
            .get("/realms/acme/account/device-activity")
            .await
            .status,
        303
    );
    assert_eq!(
        alice_1
            .get("/realms/acme/account/device-activity")
            .await
            .status,
        200
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_linked_accounts_unlinks_and_blocks_removing_sole_method() {
    let Some(world) = world("kc_p0_account_linked").await else {
        return;
    };
    let org_id: Uuid = world.owner.org.parse().unwrap();
    let storage = world.db.storage();

    // Register an enabled OIDC IdP in the realm via the Keycloak Admin API.
    let created_idp = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "corp-idp",
                "displayName": "Corporate IdP",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "clientId": "broker-client",
                    "clientSecret": "broker-secret",
                    "issuer": "https://idp.example.test",
                    "authorizationUrl": "https://idp.example.test/auth",
                    "tokenUrl": "https://idp.example.test/token",
                    "jwksUrl": "https://idp.example.test/jwks",
                },
            }),
        )
        .await;
    assert_eq!(created_idp.status, 201, "{}", created_idp.text);

    // 1. User WITH a password + linked IdP CAN unlink the IdP.
    let ada_id: Uuid = create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true)
        .await
        .parse()
        .unwrap();
    let link_ada = world
        .admin(
            Method::POST,
            &format!("/users/{ada_id}/federated-identity/corp-idp"),
            json!({
                "identityProvider": "corp-idp",
                "userId": "ext-ada",
                "userName": "ada@corp.example",
            }),
        )
        .await;
    assert_eq!(link_ada.status, 204, "{}", link_ada.text);

    let browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &browser, "ada@example.com", PASSWORD).await;

    let linked_page = browser.get("/realms/acme/account/linked-accounts").await;
    assert_eq!(linked_page.status, 200);
    assert!(linked_page.body.contains("Corporate IdP"));
    assert!(linked_page.body.contains("ada@corp.example"));
    let csrf = linked_page
        .attr("#linked-accounts-list input[name=csrf]", "value")
        .unwrap();

    let unlinked = browser
        .post_form(
            "/realms/acme/account/linked-accounts/unlink",
            &[
                ("csrf".into(), csrf),
                ("providerAlias".into(), "corp-idp".into()),
            ],
        )
        .await;
    assert_eq!(unlinked.status, 200, "{}", unlinked.body);
    assert!(unlinked.has("#account-notice"), "{}", unlinked.body);
    assert!(
        storage
            .broker_identities
            .list_for_account(org_id, ada_id)
            .await
            .unwrap()
            .is_empty(),
        "link should be removed"
    );

    // 2. Federated-only user WITHOUT a password/passkey CANNOT unlink their sole IdP.
    let fed_id: Uuid = create_member(
        &world,
        "fedonly",
        "fedonly@example.com",
        "Fed",
        "User",
        false,
    )
    .await
    .parse()
    .unwrap();
    let link_fed = world
        .admin(
            Method::POST,
            &format!("/users/{fed_id}/federated-identity/corp-idp"),
            json!({
                "identityProvider": "corp-idp",
                "userId": "ext-fed",
                "userName": "fedonly@corp.example",
            }),
        )
        .await;
    assert_eq!(link_fed.status, 204, "{}", link_fed.text);

    // Create an active realm session for the federated-only user.
    let token = SessionToken::generate();
    let session_id = token.session_id();
    let session = storage
        .sessions
        .create_session(NewSession {
            session_id,
            user_id: fed_id,
            org_id,
            limits: SessionLimits::lasting(chrono::Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: chrono::Utc::now() + chrono::Duration::seconds(1),
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .expect("federated session created");
    let fed_http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cookie = format!("hekatekey_session={}", *token.encode());
    let _ = session.session_id;
    let fed_page_resp = fed_http
        .get(world.app.url("/realms/acme/account/linked-accounts"))
        .header("accept", "text/html")
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(fed_page_resp.status(), 200);
    let fed_html = fed_page_resp.text().await.unwrap();
    assert!(fed_html.contains("fedonly@corp.example"));
    let fed_doc = scraper::Html::parse_document(&fed_html);
    let csrf_sel = scraper::Selector::parse("#linked-accounts-list input[name=csrf]").unwrap();
    let fed_csrf = fed_doc
        .select(&csrf_sel)
        .next()
        .unwrap()
        .value()
        .attr("value")
        .unwrap()
        .to_string();

    let blocked = fed_http
        .post(world.app.url("/realms/acme/account/linked-accounts/unlink"))
        .header("sec-fetch-site", "same-origin")
        .header("cookie", &cookie)
        .form(&[("csrf", fed_csrf.as_str()), ("providerAlias", "corp-idp")])
        .send()
        .await
        .unwrap();
    assert_eq!(
        blocked.status(),
        400,
        "unlinking sole authentication method must be refused"
    );
    assert_eq!(
        storage
            .broker_identities
            .list_for_account(org_id, fed_id)
            .await
            .unwrap()
            .len(),
        1,
        "sole link must remain intact"
    );

    world.done().await;
}

async fn admin_with_token(
    world: &World,
    admin_token: &str,
    method: Method,
    path: &str,
    body: Value,
) -> (u16, String) {
    let http = reqwest::Client::new();
    let resp = http
        .request(method, world.app.url(&format!("/admin/realms/acme{path}")))
        .bearer_auth(admin_token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    (status, text)
}

async fn set_browser_execution_requirement(
    world: &World,
    admin_token: &str,
    provider_id: &str,
    requirement: &str,
) {
    let (status, text) = admin_with_token(
        world,
        admin_token,
        Method::GET,
        "/authentication/flows/browser/executions",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    let list: Value = serde_json::from_str(&text).unwrap();
    let mut execution = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == provider_id)
        .unwrap_or_else(|| panic!("missing browser execution {provider_id}"))
        .clone();
    execution["requirement"] = json!(requirement);
    let (status, text) = admin_with_token(
        world,
        admin_token,
        Method::PUT,
        "/authentication/flows/browser/executions",
        execution,
    )
    .await;
    assert_eq!(status, 204, "{text}");
}

fn has_session_cookie(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|cookie| cookie.starts_with("hekatekey_session="))
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_return_to_rejects_traversal_percent_encoding_and_query_params() {
    let Some(world) = world("kc_p0_account_return_to").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true).await;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Unauthenticated request with arbitrary query string drops the query on redirect.
    let unauth_query = http
        .get(world.app.url("/realms/acme/account/personal-info?evil=1"))
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_query.status(), 303);
    let unauth_loc = unauth_query.headers()["location"].to_str().unwrap();
    assert!(
        !unauth_loc.contains("evil=1"),
        "free-form query must not survive redirect: {unauth_loc}"
    );
    assert_eq!(
        unauth_loc,
        "/realms/acme/account/login?return_to=%2Frealms%2Facme%2Faccount"
    );

    let payloads = [
        "/realms/acme/account/../protocol/openid-connect/auth?client_id=x",
        "/realms/acme/account/%2e%2e/protocol/openid-connect/auth",
        "/realms/acme/account/personal-info?evil=1",
    ];

    for payload in payloads {
        let browser = Browser::new(&world.app);
        let encoded: String = form_urlencoded::byte_serialize(payload.as_bytes()).collect();
        let login_page = browser
            .get(&format!("/realms/acme/account/login?return_to={encoded}"))
            .await;
        assert_eq!(login_page.status, 200);
        assert_eq!(
            login_page.attr("input[name=return_to]", "value").as_deref(),
            Some("/realms/acme/account"),
            "GET login must neutralize unsafe return_to: {payload}"
        );

        let csrf = login_page.attr("input[name=csrf]", "value").unwrap();
        let posted = browser
            .post_form(
                "/realms/acme/account/login",
                &[
                    ("csrf".into(), csrf),
                    ("return_to".into(), payload.into()),
                    ("email".into(), "ada@example.com".into()),
                    ("password".into(), PASSWORD.into()),
                ],
            )
            .await;
        assert_eq!(posted.status, 303, "{}", posted.body);
        let loc = posted.headers["location"].to_str().unwrap();
        assert_eq!(
            loc, "/realms/acme/account",
            "POST login must fall back to canonical /realms/acme/account for {payload}"
        );
        assert!(!loc.contains(".."));
        assert!(!loc.contains("%2e"));
        assert!(!loc.contains('?'));
    }

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_console_login_blocks_mandatory_mfa_unverified_email_and_required_actions() {
    let Some(world) = world("kc_p0_account_login_demands").await else {
        return;
    };

    // Mint an admin token before toggling realm-wide verifyEmail / mandatory MFA.
    let token_resp: Value = world
        .owner
        .api
        .post(world.app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = token_resp["access_token"].as_str().unwrap().to_string();

    // 1. Realm verifyEmail=true with emailVerified=false blocks login without session cookie.
    let unverified = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "unverified",
                "email": "unverified@example.com",
                "firstName": "Un",
                "lastName": "Verified",
                "enabled": true,
                "emailVerified": false,
                "credentials": [{ "type": "password", "value": PASSWORD }],
            }),
        )
        .await;
    assert_eq!(unverified.status, 201, "{}", unverified.text);
    let (status, text) = admin_with_token(
        &world,
        &admin_token,
        Method::PUT,
        "",
        json!({ "verifyEmail": true }),
    )
    .await;
    assert_eq!(status, 204, "{text}");

    let browser_verify = Browser::new(&world.app);
    let page = browser_verify.get("/realms/acme/account/login").await;
    let csrf = page.attr("input[name=csrf]", "value").unwrap();
    let refused_verify = browser_verify
        .post_form(
            "/realms/acme/account/login",
            &[
                ("csrf".into(), csrf),
                ("return_to".into(), "/realms/acme/account".into()),
                ("email".into(), "unverified@example.com".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(refused_verify.status, 400, "{}", refused_verify.body);
    assert!(
        !has_session_cookie(&refused_verify.headers),
        "refused verifyEmail login must never set a session cookie"
    );
    assert_eq!(browser_verify.get("/realms/acme/account").await.status, 303);

    let (status, text) = admin_with_token(
        &world,
        &admin_token,
        Method::PUT,
        "",
        json!({ "verifyEmail": false }),
    )
    .await;
    assert_eq!(status, 204, "{text}");

    // 2. Pending required actions (UPDATE_PASSWORD and CONFIGURE_TOTP) block login
    //    AND fail closed on an existing Account Console session.
    let req_user_id = create_member(
        &world,
        "reqact",
        "reqact@example.com",
        "Req",
        "Action",
        true,
    )
    .await;

    for action in ["UPDATE_PASSWORD", "CONFIGURE_TOTP"] {
        let put = world
            .admin(
                Method::PUT,
                &format!("/users/{req_user_id}"),
                json!({
                    "username": "reqact",
                    "email": "reqact@example.com",
                    "firstName": "Req",
                    "lastName": "Action",
                    "enabled": true,
                    "emailVerified": true,
                    "requiredActions": [action],
                }),
            )
            .await;
        assert_eq!(put.status, 204, "{}", put.text);

        let browser_req = Browser::new(&world.app);
        let page = browser_req.get("/realms/acme/account/login").await;
        let csrf = page.attr("input[name=csrf]", "value").unwrap();
        let refused_req = browser_req
            .post_form(
                "/realms/acme/account/login",
                &[
                    ("csrf".into(), csrf),
                    ("return_to".into(), "/realms/acme/account".into()),
                    ("email".into(), "reqact@example.com".into()),
                    ("password".into(), PASSWORD.into()),
                ],
            )
            .await;
        assert_eq!(
            refused_req.status, 400,
            "pending {action} must block login: {}",
            refused_req.body
        );
        assert!(
            !has_session_cookie(&refused_req.headers),
            "pending {action} must never set a session cookie"
        );
        assert_eq!(browser_req.get("/realms/acme/account").await.status, 303);
    }

    // Clear required actions, sign in cleanly, then demand UPDATE_PASSWORD:
    // existing console session must fail closed (redirect to login).
    let cleared = world
        .admin(
            Method::PUT,
            &format!("/users/{req_user_id}"),
            json!({
                "username": "reqact",
                "email": "reqact@example.com",
                "firstName": "Req",
                "lastName": "Action",
                "enabled": true,
                "emailVerified": true,
                "requiredActions": [],
            }),
        )
        .await;
    assert_eq!(cleared.status, 204, "{}", cleared.text);

    let active_browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &active_browser, "reqact@example.com", PASSWORD).await;
    assert_eq!(active_browser.get("/realms/acme/account").await.status, 200);

    let demanded_later = world
        .admin(
            Method::PUT,
            &format!("/users/{req_user_id}"),
            json!({
                "username": "reqact",
                "email": "reqact@example.com",
                "firstName": "Req",
                "lastName": "Action",
                "enabled": true,
                "emailVerified": true,
                "requiredActions": ["UPDATE_PASSWORD"],
            }),
        )
        .await;
    assert_eq!(demanded_later.status, 204, "{}", demanded_later.text);
    assert_eq!(
        active_browser.get("/realms/acme/account").await.status,
        303,
        "existing console session must fail closed once required action is demanded"
    );

    // 3. Mandatory MFA (auth-otp-form or webauthn-authenticator REQUIRED) with
    //    no enrolled factor blocks both new logins and existing password-only sessions.
    create_member(&world, "nomfa", "nomfa@example.com", "No", "Mfa", true).await;
    let existing_nomfa = Browser::new(&world.app);
    sign_in_realm_browser(&world, &existing_nomfa, "nomfa@example.com", PASSWORD).await;
    assert_eq!(existing_nomfa.get("/realms/acme/account").await.status, 200);

    set_browser_execution_requirement(&world, &admin_token, "auth-otp-form", "REQUIRED").await;

    // Existing password-only session must fail closed now that MFA is mandatory.
    assert_eq!(existing_nomfa.get("/realms/acme/account").await.status, 303);

    let browser_otp = Browser::new(&world.app);
    let page = browser_otp.get("/realms/acme/account/login").await;
    let csrf = page.attr("input[name=csrf]", "value").unwrap();
    let refused = browser_otp
        .post_form(
            "/realms/acme/account/login",
            &[
                ("csrf".into(), csrf),
                ("return_to".into(), "/realms/acme/account".into()),
                ("email".into(), "nomfa@example.com".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert!(
        !has_session_cookie(&refused.headers),
        "refused mandatory-MFA login must never set a session cookie"
    );
    assert_eq!(browser_otp.get("/realms/acme/account").await.status, 303);

    // Also verify webauthn-authenticator REQUIRED blocks password-only login without a factor.
    set_browser_execution_requirement(&world, &admin_token, "auth-otp-form", "ALTERNATIVE").await;
    set_browser_execution_requirement(&world, &admin_token, "webauthn-authenticator", "REQUIRED")
        .await;

    let browser_wa = Browser::new(&world.app);
    let page = browser_wa.get("/realms/acme/account/login").await;
    let csrf = page.attr("input[name=csrf]", "value").unwrap();
    let refused_wa = browser_wa
        .post_form(
            "/realms/acme/account/login",
            &[
                ("csrf".into(), csrf),
                ("return_to".into(), "/realms/acme/account".into()),
                ("email".into(), "nomfa@example.com".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(refused_wa.status, 400, "{}", refused_wa.body);
    assert!(
        !has_session_cookie(&refused_wa.headers),
        "refused webauthn-required login must never set a session cookie"
    );
    assert_eq!(browser_wa.get("/realms/acme/account").await.status, 303);

    world.done().await;
}

/// A session alone, old or stolen, sets up no authenticator app: the sign-in
/// must be recent.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_session_enrolls_no_authenticator() {
    let Some(world) = world("kc_account_totp_recent").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true).await;
    let browser = Browser::new(&world.app);
    sign_in_realm_browser(&world, &browser, "ada@example.com", PASSWORD).await;
    let page = browser.get("/realms/acme/account/signing-in").await;
    let csrf = page
        .attr("#password-change-form input[name=csrf]", "value")
        .unwrap();
    let signed_in = async |ago: &str| {
        let aged = format!("UPDATE hekatekey_sessions SET auth_time = now() - interval '{ago}'");
        sqlx::query(&aged).execute(&world.db.pool()).await.unwrap();
    };
    let post = async |step: &str, code: &str| {
        let form = [
            ("csrf".to_string(), csrf.clone()),
            ("code".to_string(), code.to_string()),
        ];
        let path = format!("/realms/acme/account/signing-in/totp/{step}");
        browser.post_form(&path, &form).await
    };
    let enrolled = async || {
        let pending = "SELECT count(*) FROM hekatekey_mfa";
        let count: i64 = sqlx::query_scalar(pending)
            .fetch_one(&world.db.pool())
            .await
            .unwrap();
        count
    };

    signed_in("6 minutes").await;
    let refused = post("setup", "").await;
    assert_eq!(refused.status, 303, "{}", refused.body);
    assert_eq!(enrolled().await, 0);

    signed_in("1 second").await;
    let shown = post("setup", "").await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let secret = shown.text("#account-totp-secret").expect("a secret");
    let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();

    // Nor does it confirm the one a recent sign-in began.
    signed_in("21 minutes").await;
    let refused = post("confirm", &code).await;
    assert_eq!(refused.status, 303, "{}", refused.body);
    signed_in("10 minutes").await;
    let confirmed = post("confirm", &code).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    assert!(confirmed.has("#account-notice"), "{}", confirmed.body);

    world.done().await;
}

/// Nor does the API remove the only second factor of a realm that requires one.
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_that_requires_a_second_factor_keeps_the_only_one() {
    let Some(world) = world("kc_account_mfa_kept").await else {
        return;
    };
    let token = world.owner.api.post(world.app.url("/auth/token"));
    let token: Value = token.send().await.unwrap().json().await.unwrap();
    let token = token["access_token"].as_str().unwrap().to_string();
    let post = async |path: &str, body: Value| {
        let request = world.owner.api.post(world.app.url(path)).json(&body);
        let answer = request.send().await.unwrap();
        let status = answer.status().as_u16();
        (status, answer.json::<Value>().await.unwrap_or_default())
    };
    let (_, enrolled) = post("/auth/mfa/enroll", json!({ "password": PASSWORD })).await;
    let secret = enrolled["secret"].as_str().unwrap();
    let code = generate_current_totp_code(secret, chrono::Utc::now()).unwrap();
    let (status, confirmed) = post("/auth/mfa/confirm", json!({ "code": code })).await;
    assert_eq!(status, 200, "{confirmed}");
    let codes = &confirmed["backupCodes"];

    set_browser_execution_requirement(&world, &token, "auth-otp-form", "REQUIRED").await;
    let (status, refused) = post("/auth/mfa/disable", json!({ "code": codes[0] })).await;
    assert_eq!(status, 400, "{refused}");
    let status = world.owner.api.get(world.app.url("/auth/mfa"));
    let status: Value = status.send().await.unwrap().json().await.unwrap();
    // Nor was the code used.
    assert_eq!(
        status,
        json!({ "enabled": true, "backupCodesRemaining": 12 })
    );

    set_browser_execution_requirement(&world, &token, "auth-otp-form", "ALTERNATIVE").await;
    let (status, _) = post("/auth/mfa/disable", json!({ "code": codes[0] })).await;
    assert_eq!(status, 204);
    world.done().await;
}

/// The second step of the console's own sign-in is audited, and ends the count
/// of wrong codes, as everywhere else.
#[tokio::test(flavor = "multi_thread")]
async fn the_consoles_second_step_is_audited_and_ends_the_count_of_wrong_codes() {
    let Some(world) = world("kc_account_second_step").await else {
        return;
    };
    let ada = create_member(&world, "ada", "ada@example.com", "Ada", "Lovelace", true).await;
    let ada: Uuid = ada.parse().unwrap();
    let org: Uuid = world.owner.org.parse().unwrap();
    let mfa = world.app.state.storage().mfa.clone();
    let enrolled = mfa.enroll_totp(org, ada, Default::default()).await.unwrap();
    let now = chrono::Utc::now();
    let code = generate_current_totp_code(&enrolled.secret_base32, now).unwrap();
    mfa.confirm_totp_enrollment(ada, &code, "").await.unwrap();

    let login = "/realms/acme/account/login";
    let browser = Browser::new(&world.app);
    let page = browser.get(login).await;
    let csrf = page.attr("input[name=csrf]", "value").unwrap();
    let typed = [
        ("csrf".into(), csrf.clone()),
        ("email".into(), "ada@example.com".into()),
        ("password".into(), PASSWORD.into()),
    ];
    let waiting = browser.post_form(login, &typed).await;
    let challenge = waiting
        .attr("input[name=mfa_challenge]", "value")
        .expect(&waiting.body);
    let second = async |code: &str| {
        let typed = [
            ("csrf".into(), csrf.clone()),
            ("mfa_challenge".into(), challenge.clone()),
            ("code".into(), code.to_string()),
        ];
        browser.post_form(login, &typed).await.status
    };
    let failures = async || -> i64 {
        sqlx::query_scalar(
            "SELECT COALESCE(sum(second_factor_failures), 0)::bigint FROM hekatekey_login_lockouts \
             WHERE user_id = $1",
        )
        .bind(ada)
        .fetch_one(&world.db.pool())
        .await
        .unwrap()
    };
    let audited = async |kind: &str| -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_audit_events \
             WHERE event_type = $1 AND $2 IN (actor_user_id, target_user_id)",
        )
        .bind(kind)
        .bind(ada)
        .fetch_one(&world.db.pool())
        .await
        .unwrap()
    };
    assert_eq!(second("000000").await, 400);
    assert!(failures().await > 0);
    assert_eq!(audited("mfa_failed").await, 1);

    let next = now + chrono::Duration::seconds(30);
    let next = generate_current_totp_code(&enrolled.secret_base32, next).unwrap();
    assert_eq!(second(&next).await, 303);
    assert_eq!(failures().await, 0);
    assert_eq!(audited("mfa_verified").await, 1);
    assert_eq!(audited("login_succeeded").await, 1);
    world.done().await;
}
