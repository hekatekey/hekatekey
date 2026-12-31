//! Keycloak's Account REST API (`/realms/{realm}/account`,
//! `AccountRestService.java`) and application-initiated actions
//! (`kc_action`, `Constants.java:119`) over real HTTP, as Keycloak answers
//! them. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_identity::broker::ProviderVersion;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App, Stored as _};
use uuid::Uuid;

const REDIRECT: &str = "https://app.example.test/callback";

/// `aud` is absent, one string, or an array.
fn audience_names(aud: &Value) -> Vec<&str> {
    match aud {
        Value::Null => Vec::new(),
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        other => panic!("aud: {other}"),
    }
}

async fn realm(app: &App, email: &str, realm: &str) -> (User, String, String) {
    let user = signup(app, email, realm).await;
    let response = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": realm }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (user, client_id, secret.unwrap())
}

fn base(app: &App, realm: &str) -> String {
    app.url(&format!("/realms/{realm}"))
}

/// Start a realm authorization with `extra` parameters and sign in: the
/// page after the login form, and the request (for its PKCE verifier).
async fn start(
    app: &App,
    browser: &Browser,
    realm: &str,
    email: &str,
    password: &str,
    client_id: &str,
    extra: &[(&str, &str)],
) -> (Landing, Authorize) {
    let mut request = Authorize::new(client_id, REDIRECT).set("scope", "openid profile email");
    for (name, value) in extra {
        request = request.set(name, value);
    }
    let url = request
        .url(&base(app, realm))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    (browser.login(&login, email, password).await, request)
}

/// Approve consent if asked, and land at the client.
async fn to_client(browser: &Browser, landing: Landing) -> Landing {
    match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    }
}

async fn token(
    app: &App,
    realm: &str,
    client: (&str, &str),
    landing: &Landing,
    request: &Authorize,
) -> Value {
    let code = landing.param("code").expect("a code");
    let response = reqwest::Client::new()
        .post(format!(
            "{}/protocol/openid-connect/token",
            base(app, realm)
        ))
        .basic_auth(client.0, Some(client.1))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    response.json().await.unwrap()
}

async fn access_token(app: &App, realm: &str, user: &User, client: (&str, &str)) -> String {
    let browser = Browser::new(app);
    let (landing, request) =
        start(app, &browser, realm, &user.email, PASSWORD, client.0, &[]).await;
    let landing = to_client(&browser, landing).await;
    let tokens = token(app, realm, client, &landing, &request).await;
    tokens["access_token"].as_str().unwrap().to_string()
}

/// A member of `owner`'s realm with [`PASSWORD`], created through the
/// Keycloak Admin API; their id.
async fn member(app: &App, owner: &User, email: &str) -> String {
    let token: Value = owner
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let response = reqwest::Client::new()
        .post(app.url("/admin/realms/acme/users"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "username": email, "email": email, "firstName": "Bob", "lastName": "Smith",
            "credentials": [{ "type": "password", "value": PASSWORD }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    let location = response.headers()["location"].to_str().unwrap().to_string();
    location.rsplit('/').next().unwrap().to_string()
}

fn account(app: &App, realm: &str, path: &str) -> String {
    format!("{}/account{path}", base(app, realm))
}

async fn get_json(url: &str, token: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(url)
        .bearer_auth(token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_email_has_to_be_verified_again() {
    let Some((pool, test_db)) = isolated_pool("kc_account_email").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, ..) = realm(&app, "owner@example.com", "acme").await;
    let user = member(&app, &owner, "bob@example.com").await;
    let token: Value = owner
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let http = reqwest::Client::new();
    let url = app.url(&format!("/admin/realms/acme/users/{user}"));
    for (change, verified) in [
        (json!({ "emailVerified": true }), true),
        (json!({ "email": "bob@example.com" }), true),
        (json!({ "email": "robert@example.com" }), false),
    ] {
        let updated = http
            .put(&url)
            .bearer_auth(token["access_token"].as_str().unwrap())
            .json(&change)
            .send()
            .await
            .unwrap();
        assert_eq!(updated.status().as_u16(), 204, "{change}");
        let stored: (String, bool) =
            sqlx::query_as("SELECT email, email_verified FROM hekatekey_users WHERE user_id = $1")
                .bind(uuid::Uuid::parse_str(&user).unwrap())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored.1, verified, "{change}");
        if let Some(email) = change["email"].as_str() {
            assert_eq!(stored.0, email);
        }
    }
    test_db.cleanup().await;
}

// req: keycloak-account-api
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_reads_and_updates_the_signed_in_user() {
    let Some((pool, _db)) = isolated_pool("kc_account_api").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    make_operator(&app, &user).await;
    let token = access_token(&app, "acme", &user, (&client_id, &secret)).await;
    let http = reqwest::Client::new();

    // `AccountLoader.getAccountRestService`: a bearer token is required…
    let anonymous = http
        .get(account(&app, "acme", "/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status().as_u16(), 401);
    // …and only JSON reaches the REST service (else the account console).
    let html = http
        .get(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(html.status().as_u16(), 404);

    // `GET /account`: the UserRepresentation with the profile metadata.
    let (status, me) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["id"], user.user_id.as_str());
    assert_eq!(me["username"], "ada@example.com");
    assert_eq!(me["email"], "ada@example.com");
    assert!(me["userProfileMetadata"]["attributes"].is_array());
    let (_, bare) = get_json(
        &account(&app, "acme", "/?userProfileMetadata=false"),
        &token,
    )
    .await;
    assert!(bare.get("userProfileMetadata").is_none());

    // `POST /account`: 204, and the profile changed.
    let update = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .json(&json!({ "email": "ada@example.com", "firstName": "Ada", "lastName": "Lovelace" }))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status().as_u16(), 204);
    let (_, me) = get_json(&account(&app, "acme", ""), &token).await;
    assert_eq!(me["firstName"], "Ada");
    assert_eq!(me["lastName"], "Lovelace");
    // The mark is of the account's address, not of another one shown here.
    sqlx::query("UPDATE hekatekey_users SET email_verified = true")
        .execute(&pool)
        .await
        .unwrap();
    for (email, verified) in [
        ("ada@example.com", true),
        ("countess@example.com", false),
        ("ada@example.com", true),
    ] {
        let update = http
            .post(account(&app, "acme", "/"))
            .bearer_auth(&token)
            .json(&json!({ "email": email, "firstName": "Ada", "lastName": "Lovelace" }))
            .send()
            .await
            .unwrap();
        assert_eq!(update.status().as_u16(), 204);
        let (_, me) = get_json(&account(&app, "acme", ""), &token).await;
        assert_eq!(me["emailVerified"], verified, "{email}");
    }
    // A validation failure: 400 with Keycloak's ErrorRepresentation.
    let invalid = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .json(&json!({ "email": "not-an-email", "firstName": "Ada", "lastName": "Lovelace" }))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status().as_u16(), 400);
    let errors: Value = invalid.json().await.unwrap();
    assert_eq!(errors["field"], "email");
    assert_eq!(errors["errorMessage"], "error-invalid-email");
    assert_eq!(errors["errors"][0]["field"], "email");

    // `GET /account/credentials`: the password and OTP containers.
    let (_, credentials) = get_json(&account(&app, "acme", "/credentials"), &token).await;
    assert_eq!(credentials[0]["type"], "password");
    assert_eq!(credentials[0]["category"], "basic-authentication");
    assert_eq!(credentials[0]["updateAction"], "UPDATE_PASSWORD");
    assert_eq!(
        credentials[0]["userCredentialMetadatas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(credentials[1]["type"], "otp");
    assert_eq!(credentials[1]["createAction"], "CONFIGURE_TOTP");
    assert_eq!(credentials[1]["userCredentialMetadatas"], json!([]));

    // `GET /account/applications`: the client the user consented to.
    let (_, applications) = get_json(&account(&app, "acme", "/applications"), &token).await;
    assert_eq!(applications[0]["clientId"], client_id.as_str());
    assert!(applications[0]["consent"]["grantedScopes"]
        .as_array()
        .unwrap()
        .contains(&json!({ "name": "openid" })));

    let (status, linked) = get_json(&account(&app, "acme", "/linked-accounts"), &token).await;
    assert_eq!((status, linked), (200, json!([])));

    // `GET /account/sessions` and `/sessions/devices`, then sign one out.
    let (_, sessions) = get_json(&account(&app, "acme", "/sessions"), &token).await;
    let sessions = sessions.as_array().unwrap().clone();
    assert!(!sessions.is_empty());
    assert!(sessions.iter().any(|s| s["current"] == true));
    assert!(sessions[0]["started"].as_i64().unwrap() > 1_600_000_000);
    let (_, devices) = get_json(&account(&app, "acme", "/sessions/devices"), &token).await;
    assert!(devices[0]["sessions"].is_array());
    let other = access_token(&app, "acme", &user, (&client_id, &secret)).await;
    let (_, now) = get_json(&account(&app, "acme", "/sessions"), &token).await;
    let not_current = now
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == false)
        .expect("the second sign-in's session")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let signed_out = http
        .delete(account(&app, "acme", &format!("/sessions/{not_current}")))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(signed_out.status().as_u16(), 204);
    let (status, _) = get_json(&account(&app, "acme", "/"), &other).await;
    assert_eq!(status, 401, "the signed-out session's token stops working");
    let (status, _) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(status, 200);
}

// req: keycloak-kc-action
#[tokio::test(flavor = "multi_thread")]
async fn kc_action_runs_a_required_action_and_reports_its_status() {
    let Some((pool, _db)) = isolated_pool("kc_action").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let client = (client_id.as_str(), secret.as_str());

    // UPDATE_PASSWORD: the page after sign-in, then the redirect carries
    // `kc_action` and `kc_action_status=success` (OIDCLoginProtocol.java:277-284).
    let browser = Browser::new(&app);
    let (landing, request) = start(
        &app,
        &browser,
        "acme",
        &user.email,
        PASSWORD,
        &client_id,
        &[("kc_action", "UPDATE_PASSWORD")],
    )
    .await;
    let page = landing.page();
    assert!(
        page.url
            .starts_with(&format!("{}/login/action?", base(&app, "acme"))),
        "{}",
        page.url
    );
    assert_eq!(
        page.attr("#kc-action", "data-action").as_deref(),
        Some("UPDATE_PASSWORD")
    );
    // The two fields must match.
    let again = browser
        .submit(
            &page,
            &[
                ("password-new", "a brand new passphrase"),
                ("password-confirm", "something else"),
            ],
            None,
        )
        .await
        .page();
    assert!(again.has("#action-error"));
    let landing = browser
        .submit(
            &again,
            &[
                ("password-new", "a brand new passphrase"),
                ("password-confirm", "a brand new passphrase"),
            ],
            None,
        )
        .await;
    let landing = to_client(&browser, landing).await;
    assert_eq!(
        landing.param("kc_action").as_deref(),
        Some("UPDATE_PASSWORD")
    );
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );
    let tokens = token(&app, "acme", client, &landing, &request).await;
    assert!(tokens["access_token"].is_string());
    let audit: Value = user
        .api
        .get(app.url("/organizations/current/audit-events?eventType=password_changed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit = audit["events"].as_array().unwrap();
    assert_eq!(audit.len(), 1, "the mismatch changed nothing: {audit:?}");
    assert_eq!(audit[0]["actorUserId"], user.user_id.as_str());
    assert_eq!(audit[0]["metadata"], json!({ "method": "kc_action" }));
    // The new password signs in.
    let fresh = Browser::new(&app);
    let (landing, _) = start(
        &app,
        &fresh,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[],
    )
    .await;
    assert!(to_client(&fresh, landing).await.param("code").is_some());

    // `cancel-aia`: `cancelled`, and still a code.
    let (landing, _) = start(
        &app,
        &fresh,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "UPDATE_PROFILE"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    assert!(page.has("input[name=firstName]"));
    let landing = to_client(
        &fresh,
        fresh.submit(&page, &[], Some(("cancel-aia", "true"))).await,
    )
    .await;
    assert_eq!(
        landing.param("kc_action").as_deref(),
        Some("UPDATE_PROFILE")
    );
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("cancelled")
    );
    assert!(landing.param("code").is_some());

    // An alias the realm does not have: `error`, no page
    // (AuthenticationManager.java:1522-1528).
    let other = Browser::new(&app);
    let (landing, _) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "no_such_action")],
    )
    .await;
    let landing = to_client(&other, landing).await;
    assert_eq!(landing.param("kc_action_status").as_deref(), Some("error"));
    assert_eq!(landing.param("kc_action"), None);
    assert!(landing.param("code").is_some());

    // UPDATE_PROFILE: the names land in the account.
    let (landing, request) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "UPDATE_PROFILE"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    let landing = to_client(
        &other,
        other
            .submit(
                &page,
                &[
                    ("email", "ada@example.com"),
                    ("firstName", "Ada"),
                    ("lastName", "Byron"),
                ],
                None,
            )
            .await,
    )
    .await;
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );
    let tokens = token(&app, "acme", client, &landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap();
    let (_, me) = get_json(&account(&app, "acme", "/"), access).await;
    assert_eq!(me["lastName"], "Byron");

    // VERIFY_EMAIL on an unverified address asks for a code, and may be put
    // off.
    let (landing, _) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "VERIFY_EMAIL"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    let put_off = other.submit(&page, &[], Some(("cancel-aia", "true")));
    let landing = to_client(&other, put_off.await).await;
    assert_eq!(landing.param("kc_action").as_deref(), Some("VERIFY_EMAIL"));
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("cancelled")
    );

    // An action the realm has not enabled, as these two are not in a new
    // one: `error`, no page.
    for disabled in ["TERMS_AND_CONDITIONS", "delete_account"] {
        let asked = [("kc_action", disabled), ("prompt", "login")];
        let password = "a brand new passphrase";
        let started = start(
            &app,
            &other,
            "acme",
            &user.email,
            password,
            &client_id,
            &asked,
        );
        let landing = to_client(&other, started.await.0).await;
        assert_eq!(landing.param("kc_action_status").as_deref(), Some("error"));
        assert!(landing.param("code").is_some());
        sqlx::query(
            "INSERT INTO hekatekey_realm_required_actions \
             (org_id, action, name, enabled, default_action, priority) \
             SELECT org_id, $1, $1, true, false, 20 FROM hekatekey_organizations",
        )
        .bind(disabled)
        .execute(&pool)
        .await
        .unwrap();
    }

    // TERMS_AND_CONDITIONS: accepting records the time in the attribute…
    let (landing, request) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "TERMS_AND_CONDITIONS"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    let landing = to_client(
        &other,
        other.submit(&page, &[], Some(("accept", "on"))).await,
    )
    .await;
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );
    let tokens = token(&app, "acme", client, &landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap();
    let (_, me) = get_json(&account(&app, "acme", "/"), access).await;
    assert!(me["attributes"]["terms_and_conditions"][0]
        .as_str()
        .is_some_and(|t| t.parse::<i64>().is_ok()));
    // …declining fails the request (TermsAndConditions.processAction).
    let (landing, _) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "TERMS_AND_CONDITIONS"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    let landing = other.submit(&page, &[], Some(("cancel", "on"))).await;
    assert_eq!(landing.param("error").as_deref(), Some("access_denied"));

    // delete_account: the owner must hand over first (the page again,
    // with the error)…
    let (landing, _) = start(
        &app,
        &other,
        "acme",
        &user.email,
        "a brand new passphrase",
        &client_id,
        &[("kc_action", "delete_account"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    assert!(page.has("#delete-warning"));
    let confirm = Some(("confirm", "on"));
    let refused = other.submit(&page, &[], confirm).await.page();
    assert!(refused.has("#action-error"), "{}", refused.body);

    // …a member's account is gone, the page says so, no redirect.
    let bob = member(&app, &user, "bob@example.com").await;
    let other = Browser::new(&app);
    let (landing, request) = start(
        &app,
        &other,
        "acme",
        "bob@example.com",
        PASSWORD,
        &client_id,
        &[],
    )
    .await;
    let landing = to_client(&other, landing).await;
    let tokens = token(&app, "acme", client, &landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let (_, me) = get_json(&account(&app, "acme", "/"), &access).await;
    assert_eq!(me["id"], bob.as_str());
    let (landing, _) = start(
        &app,
        &other,
        "acme",
        "bob@example.com",
        PASSWORD,
        &client_id,
        &[("kc_action", "delete_account"), ("prompt", "login")],
    )
    .await;
    let page = landing.page();
    let done = other.submit(&page, &[], confirm).await.page();
    assert!(done.has("#account-deleted"), "{}", done.body);
    let (status, _) = get_json(&account(&app, "acme", "/"), &access).await;
    assert_eq!(status, 401, "the deleted member's tokens stop working");

    member(&app, &user, "carol@example.com").await;
    let other = Browser::new(&app);
    // CONFIGURE_TOTP: the secret on the page, the first code turns it on;
    // the credentials list then has an OTP credential.
    let (landing, request) = start(
        &app,
        &other,
        "acme",
        "carol@example.com",
        PASSWORD,
        &client_id,
        &[("kc_action", "CONFIGURE_TOTP")],
    )
    .await;
    let page = landing.page();
    assert!(page.has("#totp-secret"));
    let wrong = other
        .submit(&page, &[("totp", "000000")], None)
        .await
        .page();
    assert!(wrong.has("#action-error"));
    let secret_again = wrong.text("#totp-secret").expect("a new secret");
    let code = hekatekey_identity::mfa::generate_current_totp_code(
        secret_again.trim(),
        chrono::Utc::now(),
    )
    .unwrap();
    let landing = to_client(&other, other.submit(&wrong, &[("totp", &code)], None).await).await;
    assert_eq!(
        landing.param("kc_action_status").as_deref(),
        Some("success")
    );
    let tokens = token(&app, "acme", client, &landing, &request).await;
    let (_, credentials) = get_json(
        &account(&app, "acme", "/credentials"),
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        credentials[1]["userCredentialMetadatas"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// Whoever arrives signed in goes from the page of the action to the client:
/// a new password or factor was proved there.
// req: keycloak-kc-action
#[tokio::test(flavor = "multi_thread")]
async fn kc_action_in_a_live_session_asks_for_no_sign_in() {
    let Some((pool, db)) = isolated_pool("kc_action_live").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let client = (client_id.as_str(), secret.as_str());
    let browser = Browser::new(&app);
    let signed_in = start(
        &app,
        &browser,
        "acme",
        &user.email,
        PASSWORD,
        &client_id,
        &[],
    );
    let (landing, _) = signed_in.await;
    assert!(to_client(&browser, landing).await.param("code").is_some());
    let sessions = "SELECT session_id FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1";
    let mut live: uuid::Uuid = sqlx::query_scalar(sessions).fetch_one(&pool).await.unwrap();

    let open = async |action: &str| {
        let request = Authorize::new(&client_id, REDIRECT).set("kc_action", action);
        let url = request
            .url(&base(&app, "acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        (browser.open(&url).await.page(), request)
    };
    let new = "a brand new passphrase";
    for action in ["UPDATE_PASSWORD", "CONFIGURE_TOTP"] {
        let (mut page, request) = open(action).await;
        if action == "CONFIGURE_TOTP" {
            // The change before ended what the session proved.
            page = browser.login(&page, &user.email, new).await.page();
            live = sqlx::query_scalar(sessions).fetch_one(&pool).await.unwrap();
        }
        let shown = page.attr("#kc-action", "data-action");
        assert_eq!(shown.as_deref(), Some(action), "{}", page.body);
        // However long it takes to fill the page in.
        sqlx::query("UPDATE hekatekey_sessions SET auth_time = now() - interval '6 minutes'")
            .execute(&pool)
            .await
            .unwrap();
        let done = if action == "CONFIGURE_TOTP" {
            let secret = page.text("#totp-secret").expect("a secret");
            let code = hekatekey_identity::mfa::generate_current_totp_code(
                secret.trim(),
                chrono::Utc::now(),
            );
            let code = code.unwrap();
            browser.submit(&page, &[("totp", &code)], None).await
        } else {
            // Another page is not that one.
            let (other, _) = open(action).await;
            assert!(other.has("input[name=password]"), "{}", other.body);
            let fields = [
                ("password-new", new),
                ("password-confirm", new),
                ("logout-sessions", "on"),
            ];
            browser.submit(&page, &fields, None).await
        };
        let landing = to_client(&browser, done).await;
        let status = landing.param("kc_action_status");
        assert_eq!(status.as_deref(), Some("success"), "{action}");
        let tokens = token(&app, "acme", client, &landing, &request).await;
        assert!(tokens["access_token"].is_string(), "{action}: {tokens}");
        let now: uuid::Uuid = sqlx::query_scalar(sessions).fetch_one(&pool).await.unwrap();
        assert_eq!(now, live, "{action}: the same session goes on");
    }

    // By an identity provider's word nobody sets the account's password.
    let vouched = "UPDATE hekatekey_sessions SET amr = '{fed}', auth_time = now(), \
                   proved_at = clock_timestamp() WHERE session_id = $1";
    sqlx::query(vouched)
        .bind(live)
        .execute(&pool)
        .await
        .unwrap();
    let request = Authorize::new(&client_id, REDIRECT).set("kc_action", "UPDATE_PASSWORD");
    let url = request
        .url(&base(&app, "acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = to_client(&browser, browser.open(&url).await).await;
    assert_eq!(landing.param("kc_action_status").as_deref(), Some("error"));
    db.cleanup().await;
}

// req: keycloak-account-api
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_refuses_delegated_agent_and_non_account_tokens() {
    let Some((pool, db)) = isolated_pool("kc_account_boundaries").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let http = reqwest::Client::new();
    let realm_base = base(&app, "acme");
    let token_url = format!("{realm_base}/protocol/openid-connect/token");

    // 1. A narrow non-OIDC OAuth token (`reports:read` only, no `openid` or
    //    `profile`) does not receive the `account` audience or account roles
    //    and is refused at the Account REST API.
    let browser = Browser::new(&app);
    let narrow_req = Authorize::new(&client_id, REDIRECT).set("scope", "reports:read");
    let narrow_url = narrow_req
        .url(&realm_base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&narrow_url).await.page();
    let landing = to_client(&browser, browser.login(&login, &user.email, PASSWORD).await).await;
    let narrow_tokens = token(&app, "acme", (&client_id, &secret), &landing, &narrow_req).await;
    let narrow_at = narrow_tokens["access_token"].as_str().unwrap();
    let narrow_claims = verify_with_jwks(&app, narrow_at).await;
    assert!(
        !audience_names(&narrow_claims["aud"]).contains(&"account"),
        "{narrow_claims}"
    );
    assert!(
        narrow_claims
            .get("resource_access")
            .and_then(|r| r.get("account"))
            .is_none(),
        "{narrow_claims}"
    );
    let (status, _) = get_json(&account(&app, "acme", "/"), narrow_at).await;
    assert_eq!(status, 401);
    let update = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(narrow_at)
        .json(&json!({ "email": "ada@example.com", "firstName": "Ada", "lastName": "Lovelace" }))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status().as_u16(), 401);

    // 2. A delegated user token obtained by an AI agent via RFC 8693 token
    //    exchange carries `act`, omits `account` from `aud` and
    //    `resource_access`, and is refused by the Account REST API.
    let full_browser = Browser::new(&app);
    let full_req =
        Authorize::new(&client_id, REDIRECT).set("scope", "openid profile email reports:read");
    let full_url = full_req
        .url(&realm_base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = full_browser.open(&full_url).await.page();
    let landing = to_client(
        &full_browser,
        full_browser.login(&login, &user.email, PASSWORD).await,
    )
    .await;
    let user_tokens = token(&app, "acme", (&client_id, &secret), &landing, &full_req).await;
    let subject_token = user_tokens["access_token"].as_str().unwrap();

    let key = testing::oauth::DpopKey::generate();
    let agent = testing::oauth::create_agent(
        &app,
        &user.api,
        &key,
        json!({ "scopes": ["reports:read"], "mayActFor": "sponsor" }),
    )
    .await;
    let agent_client_id = agent["clientId"].as_str().unwrap();
    let assertion = key.assertion(agent_client_id, &realm_base);
    let exchanged = http
        .post(&token_url)
        .header("DPoP", key.proof("POST", &token_url, None, None))
        .form(&[
            ("grant_type", testing::oauth::TOKEN_EXCHANGE),
            ("subject_token", subject_token),
            ("subject_token_type", testing::oauth::ACCESS_TOKEN_TYPE),
            ("audience", realm_base.as_str()),
            ("client_assertion_type", testing::oauth::JWT_BEARER),
            ("client_assertion", assertion.as_str()),
        ])
        .send()
        .await
        .unwrap();
    let ex_status = exchanged.status().as_u16();
    let ex_body: Value = exchanged.json().await.unwrap();
    assert_eq!(ex_status, 200, "{ex_body}");
    let delegated_at = ex_body["access_token"].as_str().unwrap();
    let delegated_claims = verify_with_jwks(&app, delegated_at).await;
    assert!(delegated_claims.get("act").is_some(), "{delegated_claims}");
    assert!(
        !audience_names(&delegated_claims["aud"]).contains(&"account"),
        "{delegated_claims}"
    );
    assert!(
        delegated_claims
            .get("resource_access")
            .and_then(|r| r.get("account"))
            .is_none(),
        "{delegated_claims}"
    );

    let account_url = account(&app, "acme", "/");
    let delegated_get = http
        .get(&account_url)
        .header("accept", "application/json")
        .header("authorization", format!("DPoP {delegated_at}"))
        .header(
            "DPoP",
            key.proof("GET", &account_url, Some(delegated_at), None),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(delegated_get.status().as_u16(), 403);
    let delegated_post = http
        .post(&account_url)
        .header("authorization", format!("DPoP {delegated_at}"))
        .header(
            "DPoP",
            key.proof("POST", &account_url, Some(delegated_at), None),
        )
        .json(&json!({ "email": "ada@example.com", "firstName": "Agent", "lastName": "Bot" }))
        .send()
        .await
        .unwrap();
    assert_eq!(delegated_post.status().as_u16(), 403);

    // 3. A service-account API key is rejected with 401.
    let (_key_id, api_key) =
        testing::oauth::create_api_key(&app, &user.api, json!(["reports:read"])).await;
    let (status, _) = get_json(&account_url, &api_key).await;
    assert_eq!(status, 401);

    db.cleanup().await;
}

// req: keycloak-account-api
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_honors_custom_default_audience_and_excludes_resource_tokens() {
    let Some((pool, db)) = isolated_pool("kc_account_custom_aud").await else {
        return;
    };
    let custom_audience = "https://api.acme.test";
    let other_resource = "https://reports.acme.test";
    let app = spawn(
        &pool,
        json!({
            "tokens": {
                "audience": custom_audience,
                "resources": [other_resource]
            }
        }),
    )
    .await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let http = reqwest::Client::new();
    let account_url = account(&app, "acme", "/");

    // 1. A standard OpenID token carries the configured default audience plus
    //    `account`, and opens the Account REST API.
    let openid_at = access_token(&app, "acme", &user, (&client_id, &secret)).await;
    let openid_claims = verify_with_jwks(&app, &openid_at).await;
    let openid_aud = audience_names(&openid_claims["aud"]);
    assert!(!openid_aud.contains(&custom_audience), "{openid_claims}");
    assert!(openid_aud.contains(&"account"), "{openid_claims}");
    assert!(
        openid_claims["resource_access"]["account"]["roles"]
            .as_array()
            .is_some_and(|roles| roles.contains(&json!("manage-account"))),
        "{openid_claims}"
    );
    let (status, me) = get_json(&account_url, &openid_at).await;
    assert_eq!(status, 200, "{me}");
    assert_eq!(me["email"], "ada@example.com");

    // 2. An OpenID token requested for another resource does not receive the
    //    `account` audience or roles and is refused by the Account REST API.
    let browser = Browser::new(&app);
    let (landing, request) = start(
        &app,
        &browser,
        "acme",
        &user.email,
        PASSWORD,
        &client_id,
        &[("resource", other_resource)],
    )
    .await;
    let landing = to_client(&browser, landing).await;
    let resource_tokens = token(&app, "acme", (&client_id, &secret), &landing, &request).await;
    let resource_at = resource_tokens["access_token"].as_str().unwrap();
    let resource_claims = verify_with_jwks(&app, resource_at).await;
    let resource_aud = audience_names(&resource_claims["aud"]);
    assert!(resource_aud.contains(&other_resource), "{resource_claims}");
    assert!(!resource_aud.contains(&"account"), "{resource_claims}");
    assert!(
        resource_claims
            .get("resource_access")
            .and_then(|r| r.get("account"))
            .is_none(),
        "{resource_claims}"
    );
    let (status, _) = get_json(&account_url, resource_at).await;
    assert_eq!(status, 401);
    let update = http
        .post(&account_url)
        .bearer_auth(resource_at)
        .json(&json!({ "email": "ada@example.com", "firstName": "Ada", "lastName": "Lovelace" }))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status().as_u16(), 401);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_linked_accounts_lists_and_unlinks_with_lockout_guard() {
    let Some((pool, db)) = isolated_pool("kc_account_linked").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let org_id: Uuid = user.org.parse().unwrap();
    let user_id: Uuid = user.user_id.parse().unwrap();

    // Create enabled OIDC social, enabled SAML, and disabled OIDC providers.
    let admin_token = user
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let http = reqwest::Client::new();

    for payload in [
        json!({
            "alias": "google",
            "displayName": "Google Workspace",
            "providerId": "google",
            "enabled": true,
            "storeToken": true,
            "config": { "clientId": "g-cid", "clientSecret": "g-sec" }
        }),
        json!({
            "alias": "disabled-idp",
            "displayName": "Disabled IdP",
            "providerId": "oidc",
            "enabled": false,
            "config": {
                "clientId": "d-cid",
                "clientSecret": "d-sec",
                "authorizationUrl": "https://disabled.example.test/authorize",
                "tokenUrl": "https://disabled.example.test/token",
                "jwksUrl": "https://disabled.example.test/jwks",
                "issuer": "https://disabled.example.test"
            }
        }),
    ] {
        let created = http
            .post(app.url("/admin/realms/acme/identity-provider/instances"))
            .bearer_auth(&admin_token)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status().as_u16(), 201);
    }

    let cert = rcgen::generate_simple_self_signed(vec!["saml.example.test".into()]).unwrap();
    let cert_b64 = cert_pem_to_base64_body(&cert.cert.pem()).unwrap();
    let saml_created = http
        .post(app.url("/admin/realms/acme/identity-provider/instances"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "alias": "okta-saml",
            "displayName": "Okta SAML",
            "providerId": "saml",
            "enabled": true,
            "config": {
                "idpEntityId": "https://saml.example.test/okta",
                "singleSignOnServiceUrl": "https://saml.example.test/okta/sso",
                "signingCertificate": cert_b64
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(saml_created.status().as_u16(), 201);

    // Link Google (OIDC), disabled-idp (OIDC), and attach a sealed broker token on Google.
    let storage = db.storage();
    let google = storage
        .identity_providers
        .get_by_alias(org_id, "google")
        .await
        .unwrap()
        .unwrap();
    let google_link = storage
        .broker_identities
        .link(
            user_id,
            org_id,
            ProviderVersion {
                id: google.id,
                updated_at: google.updated_at,
            },
            "google-sub-ada",
            Some("ada@gmail.com"),
        )
        .await
        .unwrap()
        .unwrap();
    let sealed = SealedPrivateKey {
        kek_id: "test-kek".into(),
        wrapped_dek: vec![1; 32],
        dek_nonce: vec![2; 12],
        ciphertext: vec![3; 32],
        nonce: vec![4; 12],
    };
    assert!(storage
        .broker_tokens
        .put(
            ProviderVersion {
                id: google.id,
                updated_at: google.updated_at,
            },
            google_link.id,
            &sealed,
        )
        .await
        .unwrap());

    let disabled = storage
        .identity_providers
        .get_by_alias(org_id, "disabled-idp")
        .await
        .unwrap()
        .unwrap();
    storage
        .broker_identities
        .link(
            user_id,
            org_id,
            ProviderVersion {
                id: disabled.id,
                updated_at: disabled.updated_at,
            },
            "disabled-sub-ada",
            Some("ada@disabled.example"),
        )
        .await
        .unwrap()
        .unwrap();

    // Obtain a direct Account API access token for Ada.
    let token = access_token(&app, "acme", &user, (&client_id, &secret)).await;

    // 1. GET /linked-accounts without `linked` lists all enabled providers (omitting disabled-idp).
    let (status, all) = get_json(&account(&app, "acme", "/linked-accounts"), &token).await;
    assert_eq!(status, 200, "{all}");
    assert_eq!(
        all,
        json!([
            {
                "connected": true,
                "social": true,
                "providerAlias": "google",
                "providerName": "google",
                "displayName": "Google Workspace",
                "linkedUsername": "ada@gmail.com"
            },
            {
                "connected": false,
                "social": false,
                "providerAlias": "okta-saml",
                "providerName": "okta-saml",
                "displayName": "Okta SAML"
            }
        ])
    );

    // 2. Filtering by linked=true, linked=false, search, and pagination.
    let (status, only_linked) = get_json(
        &account(&app, "acme", "/linked-accounts?linked=true"),
        &token,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(only_linked.as_array().unwrap().len(), 1);
    assert_eq!(only_linked[0]["providerAlias"], "google");

    let (status, available) = get_json(
        &account(&app, "acme", "/linked-accounts?linked=false&search=*SAML*"),
        &token,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(available.as_array().unwrap().len(), 1);
    assert_eq!(available[0]["providerAlias"], "okta-saml");

    let (status, bad_query) = get_json(
        &account(&app, "acme", "/linked-accounts?linked=invalid"),
        &token,
    )
    .await;
    assert_eq!(status, 400, "{bad_query}");

    // 3. DELETE unknown or unlinked provider returns 400 with Keycloak message keys.
    let unknown = http
        .delete(account(&app, "acme", "/linked-accounts/no-such-idp"))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status().as_u16(), 400);
    assert_eq!(
        unknown.json::<Value>().await.unwrap()["error"],
        "identityProviderNotFoundMessage"
    );

    let unlinked = http
        .delete(account(&app, "acme", "/linked-accounts/okta-saml"))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(unlinked.status().as_u16(), 400);
    assert_eq!(
        unlinked.json::<Value>().await.unwrap()["error"],
        "federatedIdentityNotActiveMessage"
    );

    // 4. Remove Ada's password: only Google (enabled) and disabled-idp (disabled) remain.
    //    Unlinking Google MUST be refused so Ada cannot lock herself out.
    storage
        .credentials
        .delete_password_hash(user_id)
        .await
        .unwrap();
    let last_provider = http
        .delete(account(&app, "acme", "/linked-accounts/google"))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(last_provider.status().as_u16(), 400);
    assert_eq!(
        last_provider.json::<Value>().await.unwrap()["error"],
        "federatedIdentityRemovingLastProviderMessage"
    );

    // 5. Link okta-saml (enabled) as a second viable factor: now unlinking Google succeeds (204)
    //    and clears the stored broker token.
    let saml = storage
        .saml
        .get_provider_by_alias(org_id, "okta-saml")
        .await
        .unwrap()
        .unwrap();
    storage
        .saml_identities
        .link(
            user_id,
            org_id,
            ProviderVersion {
                id: saml.id,
                updated_at: saml.updated_at,
            },
            "saml-ada",
            Some("ada@okta.example"),
        )
        .await
        .unwrap()
        .unwrap();

    let removed = http
        .delete(account(&app, "acme", "/linked-accounts/google"))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status().as_u16(), 204);
    assert!(storage
        .broker_tokens
        .get(org_id, user_id, google.id)
        .await
        .unwrap()
        .is_none());

    // Now okta-saml is the sole enabled factor, so unlinking it is refused.
    let last_saml = http
        .delete(account(&app, "acme", "/linked-accounts/okta-saml"))
        .bearer_auth(&token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(last_saml.status().as_u16(), 400);
    assert_eq!(
        last_saml.json::<Value>().await.unwrap()["error"],
        "federatedIdentityRemovingLastProviderMessage"
    );

    db.cleanup().await;
}

// req: keycloak-account-version
#[tokio::test(flavor = "multi_thread")]
async fn the_versioned_account_path_is_v1alpha1() {
    let Some((pool, db)) = isolated_pool("kc_account_version").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    make_operator(&app, &user).await;
    let token = access_token(&app, "acme", &user, (&client_id, &secret)).await;

    // Auth runs before the version check (`AccountLoader.getAccountRestService`).
    let anonymous = reqwest::Client::new()
        .get(account(&app, "acme", "/v1alpha1"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status().as_u16(), 401);

    let (status, plain) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(status, 200, "{plain}");

    // `AccountLoader.getVersionedAccountRestService`: only v1alpha1 is the API.
    let (status, versioned) = get_json(&account(&app, "acme", "/v1alpha1"), &token).await;
    assert_eq!(status, 200, "{versioned}");
    assert_eq!(versioned["id"], plain["id"]);
    assert_eq!(versioned["username"], plain["username"]);
    assert_eq!(versioned["id"], user.user_id.as_str());

    let (_, credentials) = get_json(&account(&app, "acme", "/credentials"), &token).await;
    let (status, versioned_credentials) =
        get_json(&account(&app, "acme", "/v1alpha1/credentials"), &token).await;
    assert_eq!(status, 200, "{versioned_credentials}");
    assert_eq!(versioned_credentials, credentials);

    // Another version-shaped segment is not the API.
    let (status, unknown) = get_json(&account(&app, "acme", "/v2"), &token).await;
    assert_eq!(status, 404, "{unknown}");
    assert_eq!(unknown["error"], "API version not found");

    // A segment that is not a version stays on the unversioned router.
    let (status, wrong_case) = get_json(&account(&app, "acme", "/V1alpha1"), &token).await;
    assert_eq!(status, 404, "{wrong_case}");
    assert_eq!(wrong_case["error"], "no such account resource");

    db.cleanup().await;
}

fn username_read_only(profile: &Value) -> bool {
    profile["userProfileMetadata"]["attributes"]
        .as_array()
        .expect("profile metadata")
        .iter()
        .find(|attribute| attribute["name"] == "username")
        .expect("username attribute")["readOnly"]
        .as_bool()
        .unwrap()
}

async fn set_realm(app: &App, owner: &User, body: Value) {
    let token: Value = owner
        .api
        .post(app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let response = reqwest::Client::new()
        .put(app.url("/admin/realms/acme"))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 204, "{body}");
}

// req: keycloak-edit-username
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_renames_only_when_the_realm_allows_it() {
    let Some((pool, db)) = isolated_pool("kc_edit_username").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    make_operator(&app, &user).await;
    let token = access_token(&app, "acme", &user, (&client_id, &secret)).await;
    let http = reqwest::Client::new();

    set_realm(&app, &user, json!({ "editUsernameAllowed": true })).await;
    let (status, me) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(status, 200, "{me}");
    // `UsernameMutationValidator` / the default profile: the name is writable.
    assert!(!username_read_only(&me), "{me}");

    let renamed = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .json(&json!({
            "username": "ada-renamed",
            "email": "ada@example.com",
            "firstName": "Ada",
            "lastName": "Lovelace",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(renamed.status().as_u16(), 204);
    let (_, me) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(me["username"], "ada-renamed");
    assert_eq!(me["email"], "ada@example.com");

    set_realm(&app, &user, json!({ "editUsernameAllowed": false })).await;
    let (_, locked) = get_json(&account(&app, "acme", "/"), &token).await;
    assert!(username_read_only(&locked), "{locked}");
    let refused = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .json(&json!({
            "username": "should-not-change",
            "email": "ada@example.com",
            "firstName": "Ada",
            "lastName": "Lovelace",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    let errors: Value = refused.json().await.unwrap();
    assert_eq!(errors["errorMessage"], "error-user-attribute-read-only");
    let (_, me) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(me["username"], "ada-renamed");

    // The same name, or no name, still updates the rest of the profile.
    let kept = http
        .post(account(&app, "acme", "/"))
        .bearer_auth(&token)
        .json(&json!({
            "username": "ada-renamed",
            "email": "ada@example.com",
            "firstName": "Augusta",
            "lastName": "Lovelace",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(kept.status().as_u16(), 204);
    let (_, me) = get_json(&account(&app, "acme", "/"), &token).await;
    assert_eq!(me["firstName"], "Augusta");
    assert_eq!(me["username"], "ada-renamed");

    db.cleanup().await;
}

/// The client of the current session, as `SessionResource` lists it.
fn session_client<'a>(sessions: &'a Value, client_id: &str) -> Option<&'a Value> {
    let current = sessions
        .as_array()?
        .iter()
        .find(|session| session["current"] == true)?;
    current["clients"]
        .as_array()?
        .iter()
        .find(|client| client["clientId"] == client_id)
}

// req: keycloak-session-clients
#[tokio::test(flavor = "multi_thread")]
async fn the_account_session_lists_the_client_that_signed_in() {
    let Some((pool, db)) = isolated_pool("kc_session_clients").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    make_operator(&app, &user).await;
    let token = access_token(&app, "acme", &user, (&client_id, &secret)).await;

    let (status, sessions) = get_json(&account(&app, "acme", "/sessions"), &token).await;
    assert_eq!(status, 200, "{sessions}");
    let client = session_client(&sessions, &client_id).expect("the sign-in client");
    assert_eq!(client["clientName"], "Reports App");

    let (status, devices) = get_json(&account(&app, "acme", "/sessions/devices"), &token).await;
    assert_eq!(status, 200, "{devices}");
    let nested = devices
        .as_array()
        .unwrap()
        .iter()
        .find_map(|device| session_client(&device["sessions"], &client_id));
    let nested = nested.expect("the sign-in client on the device");
    assert_eq!(nested["clientName"], "Reports App");

    db.cleanup().await;
}
