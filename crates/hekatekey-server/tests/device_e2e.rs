//! The Device Authorization Grant (RFC 8628) end to end: the device
//! authorization endpoint, the `/device` page (driven by the scripted
//! browser), the consent page, and polling the token endpoint.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::grants::{payment, post_form, settings, DEVICE_GRANT, PAYMENT};
use testing::oauth::{call, create_api_key, introspect, secret_of, DpopKey};
use testing::oidc::{decode_jwt, register, signup, Browser, Landing, User, PASSWORD};
use testing::{isolated_pool, spawn, App};

/// A public device client (a TV app, a CLI) of `user`'s organization.
async fn device_client(app: &App, user: &User, extra: Value) -> String {
    let mut metadata = json!({
        "client_name": "Living Room TV",
        "client_uri": "https://tv.example.test",
        "token_endpoint_auth_method": "none",
        "grant_types": [DEVICE_GRANT, "refresh_token"],
        "response_types": [],
        "scope": "openid profile offline_access reports:read",
    });
    for (k, v) in extra.as_object().unwrap() {
        metadata[k] = v.clone();
    }
    register(app, user, metadata).await.0
}

async fn start(app: &App, client_id: &str, extra: &[(&str, &str)]) -> (u16, Value) {
    let mut form = vec![("client_id", client_id), ("scope", "openid profile")];
    form.extend_from_slice(extra);
    let (status, _, body) = post_form(app, "/oauth/device_authorization", &form, None).await;
    (status, body)
}

async fn poll(app: &App, client_id: &str, device_code: &str) -> (u16, Value) {
    let (status, _, body) = post_form(
        app,
        "/oauth/token",
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device_code),
            ("client_id", client_id),
        ],
        None,
    )
    .await;
    (status, body)
}

/// Enter `user_code` on `/device`, sign in, and land on the consent page.
async fn to_consent(
    app: &App,
    browser: &Browser,
    user: &User,
    user_code: &str,
) -> testing::oidc::Page {
    let page = browser.open(&format!("{}/device", app.base)).await.page();
    assert!(page.has("input[name=user_code]") && page.has("button#device-submit"));
    let login = browser
        .submit(&page, &[("user_code", user_code)], None)
        .await
        .page();
    browser.login(&login, &user.email, PASSWORD).await.page()
}

// req: rfc8628-3.1-b, rfc8628-3.2-a, rfc8628-3.2-b, rfc8628-3.2-c, rfc8628-3.2-d, rfc8628-3.2-e, rfc8628-3.2-f, rfc8628-3.2-g, rfc8628-3.3-a, rfc8628-3.3-b, rfc8628-3.3.1-a, rfc8628-3.4-a, rfc8628-3.4-b, rfc8628-3.5-a, rfc8628-3.5-b, rfc8628-5.4-a, rfc8628-5.4-b
#[tokio::test]
async fn a_device_is_approved_on_another_screen_and_polls_for_its_tokens() {
    let Some((pool, db)) = isolated_pool("device_happy").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({})).await;

    let response = reqwest::Client::new()
        .post(app.url("/oauth/device_authorization"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("scope", "openid profile offline_access"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert!(response.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    let device_code = body["device_code"].as_str().unwrap().to_string();
    let user_code = body["user_code"].as_str().unwrap().to_string();
    assert_eq!(user_code.len(), 9, "XXXX-XXXX: {user_code}");
    assert_eq!(body["verification_uri"], format!("{}/device", app.base));
    assert!(!body["verification_uri"]
        .as_str()
        .unwrap()
        .contains(&user_code));
    assert_eq!(
        body["verification_uri_complete"],
        format!("{}/device?user_code={user_code}", app.base)
    );
    assert!(body["expires_in"].as_i64().unwrap() > 500);
    assert_eq!(body["interval"], 5);

    // The user has not come yet.
    let (status, pending) = poll(&app, &client_id, &device_code).await;
    assert_eq!(
        (status, pending["error"].as_str()),
        (400, Some("authorization_pending"))
    );

    // verification_uri_complete: the code is shown for comparison, not
    // submitted by itself.
    let browser = Browser::new(&app);
    let page = browser
        .open(body["verification_uri_complete"].as_str().unwrap())
        .await
        .page();
    assert_eq!(
        page.attr("input[name=user_code]", "value").as_deref(),
        Some(user_code.as_str())
    );
    assert!(page.has("#device-warning"));
    // The browser sends the prefilled field as it is.
    let login = browser
        .submit(&page, &[("user_code", &user_code)], None)
        .await
        .page();
    assert!(
        login.has("input[name=email]"),
        "sign-in first: {}",
        login.url
    );
    assert_eq!(
        login.text(".ws-subtitle strong").as_deref(),
        Some("Living Room TV")
    );
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    // §5.4: a device is always confirmed, with the client, its domain,
    // the code and a warning.
    assert!(consent.has("button#consent-approve"), "{}", consent.body);
    assert_eq!(
        consent.text(".ws-client-name").as_deref(),
        Some("Living Room TV")
    );
    assert!(consent.body.contains("tv.example.test"));
    assert_eq!(
        consent.text("#device-code").as_deref(),
        Some(user_code.as_str())
    );
    assert!(consent.has("#device-warning"));
    let done = browser.approve(&consent).await.page();
    assert_eq!(
        done.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );

    let (status, tokens) = poll(&app, &client_id, &device_code).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens["refresh_token"].is_string(), "offline_access");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["sub"], user.user_id);
    assert_eq!(access["client_id"], client_id);
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["aud"], client_id);
    assert_eq!(id["sub"], user.user_id);
    // UserInfo answers with the caller's x-fapi-interaction-id (FAPI 1
    // §6.2.1), or one of its own.
    let userinfo = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .header(
            "x-fapi-interaction-id",
            "c770aef3-6784-41f7-8e0e-ff5f97bddb3a",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(userinfo.status().as_u16(), 200);
    assert_eq!(
        userinfo.headers()["x-fapi-interaction-id"],
        "c770aef3-6784-41f7-8e0e-ff5f97bddb3a"
    );
    let fresh = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(fresh.headers()["x-fapi-interaction-id"].len(), 36);
    // Single use.
    let (status, again) = poll(&app, &client_id, &device_code).await;
    assert_eq!(
        (status, again["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    // The device's grant is a session of its own: signing out in the
    // browser leaves it working; the refresh token rotates.
    let (status, _, refreshed) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("client_id", &client_id),
        ],
        None,
    )
    .await;
    assert_eq!(status, 200, "{refreshed}");
    db.cleanup().await;
}

// req: rfc8628-3.5-c, rfc8628-3.5-d, rfc8628-3.5-e, rfc8628-6.1-b
/// A session that proves no more goes on, but approves nothing: its user signs
/// in again, on the way in and after the question was asked.
#[tokio::test]
async fn a_session_that_proves_no_more_signs_in_again_to_approve() {
    let Some((pool, db)) = isolated_pool("device_again").await else {
        return;
    };
    let app = spawn(&pool, settings(false)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({})).await;
    let ended = async || {
        let sessions = &app.state.storage().sessions;
        let user = user.user_id.parse().unwrap();
        sessions.end_sign_ins(user, None).await.unwrap();
    };
    let browser = Browser::new(&app);
    let approved = async |consent: &testing::oidc::Page, device: &Value| {
        let done = browser.approve(consent).await.page();
        let outcome = done.attr("#result", "data-outcome");
        assert_eq!(outcome.as_deref(), Some("approved"), "{}", done.body);
        let code = device["device_code"].as_str().unwrap();
        assert_eq!(poll(&app, &client_id, code).await.0, 200);
    };
    let (_, device) = start(&app, &client_id, &[]).await;
    let code = device["user_code"].as_str().unwrap();
    approved(&to_consent(&app, &browser, &user, code).await, &device).await;

    ended().await;
    let (_, device) = start(&app, &client_id, &[]).await;
    let code = device["user_code"].as_str().unwrap();
    // `to_consent` finds the sign-in page.
    approved(&to_consent(&app, &browser, &user, code).await, &device).await;

    let (_, device) = start(&app, &client_id, &[]).await;
    let page = browser.open(&format!("{}/device", app.base)).await.page();
    let code = [("user_code", device["user_code"].as_str().unwrap())];
    let consent = browser.submit(&page, &code, None).await.page();
    ended().await;
    let login = browser.approve(&consent).await.page();
    assert!(login.has("input[name=password]"), "{}", login.body);
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    approved(&consent, &device).await;
    db.cleanup().await;
}

#[tokio::test]
async fn polling_too_fast_declining_and_expiry() {
    let Some((pool, db)) = isolated_pool("device_errors").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({})).await;

    let (_, started) = start(&app, &client_id, &[]).await;
    let device_code = started["device_code"].as_str().unwrap();
    let (_, first) = poll(&app, &client_id, device_code).await;
    assert_eq!(first["error"], "authorization_pending");
    let (status, fast) = poll(&app, &client_id, device_code).await;
    assert_eq!((status, fast["error"].as_str()), (400, Some("slow_down")));
    assert!(fast["error_description"]
        .as_str()
        .unwrap()
        .contains("10 seconds"));
    // Still too soon for the longer interval.
    let (_, faster) = poll(&app, &client_id, device_code).await;
    assert_eq!(faster["error"], "slow_down");
    assert!(faster["error_description"]
        .as_str()
        .unwrap()
        .contains("15 seconds"));

    // Typed in lower case with spaces: the same code. Declining.
    let typed = started["user_code"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .replace('-', " ");
    let browser = Browser::new(&app);
    let consent = to_consent(&app, &browser, &user, &typed).await;
    let declined = browser
        .submit(&consent, &[], Some(("decision", "deny")))
        .await
        .page();
    assert_eq!(
        declined.attr("#result", "data-outcome").as_deref(),
        Some("denied")
    );
    let (status, denied) = poll(&app, &client_id, device_code).await;
    assert_eq!(
        (status, denied["error"].as_str()),
        (400, Some("access_denied"))
    );

    // Expiry.
    let (_, other) = start(&app, &client_id, &[]).await;
    sqlx::query(
        "UPDATE hekatekey_device_authorizations SET expires_at = now() - interval '1 second' \
         WHERE user_code = $1",
    )
    .bind(other["user_code"].as_str().unwrap().replace('-', ""))
    .execute(&pool)
    .await
    .unwrap();
    let (status, expired) = poll(&app, &client_id, other["device_code"].as_str().unwrap()).await;
    assert_eq!(
        (status, expired["error"].as_str()),
        (400, Some("expired_token"))
    );
    // An expired code no longer matches on the page.
    let page = browser.open(&format!("{}/device", app.base)).await.page();
    let again = browser
        .submit(
            &page,
            &[("user_code", other["user_code"].as_str().unwrap())],
            None,
        )
        .await
        .page();
    assert_eq!(again.status, 400);
    assert!(again.has("#device-error"));
    db.cleanup().await;
}

// req: rfc8628-3.1-a, rfc8628-3.1-d, rfc8628-3.1-e, rfc8628-3.1-f, rfc8628-3.2-h, rfc8628-3.4-c, rfc8628-3.4-d
#[tokio::test]
async fn clients_authenticate_and_requests_are_well_formed() {
    let Some((pool, db)) = isolated_pool("device_clients").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let public = device_client(&app, &user, json!({})).await;
    let (confidential, secret) = register(
        &app,
        &user,
        json!({
            "client_name": "Kiosk",
            "grant_types": [DEVICE_GRANT],
            "response_types": [],
            "scope": "openid",
        }),
    )
    .await;
    let secret = secret.unwrap();

    // client_id is required without client authentication.
    let (status, _, body) = post_form(
        &app,
        "/oauth/device_authorization",
        &[("scope", "openid")],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    // A confidential client must authenticate; errors look like the token
    // endpoint's (RFC 6749 §5.2).
    let (status, headers, body) = post_form(
        &app,
        "/oauth/device_authorization",
        &[("client_id", &confidential), ("scope", "openid")],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert!(body["error_description"].is_string());
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let (status, _, started) = post_form(
        &app,
        "/oauth/device_authorization",
        // An empty parameter is omitted; an unknown one is ignored.
        &[("scope", "openid"), ("state", ""), ("frobnicate", "yes")],
        Some((&confidential, &secret)),
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let code = started["device_code"].as_str().unwrap();
    // Polling needs the same authentication...
    let (status, _, body) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", code),
            ("client_id", &confidential),
        ],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    // ...and a public client polls with client_id; another client's code
    // is not its own.
    let (status, body) = poll(&app, &public, code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    let (status, _, body) = post_form(
        &app,
        "/oauth/token",
        &[("grant_type", DEVICE_GRANT), ("device_code", code)],
        Some((&confidential, &secret)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("authorization_pending"))
    );
    let (status, _, body) = post_form(
        &app,
        "/oauth/token",
        &[("grant_type", DEVICE_GRANT)],
        Some((&confidential, &secret)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "device_code is required"
    );
    // Repeated parameters are refused.
    let (status, _, body) = post_form(
        &app,
        "/oauth/device_authorization",
        &[
            ("client_id", &public),
            ("scope", "openid"),
            ("scope", "profile"),
        ],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    // A client without the grant, and a scope it did not register.
    let (other, _) = register(
        &app,
        &user,
        json!({"client_name": "Web", "redirect_uris": ["https://app.example.test/cb"], "token_endpoint_auth_method": "none"}),
    )
    .await;
    let (status, body) = start(&app, &other, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unauthorized_client"))
    );
    let (status, _, body) = post_form(
        &app,
        "/oauth/device_authorization",
        &[("client_id", &public), ("scope", "openid reports:write")],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    db.cleanup().await;
}

// req: rfc8628-5.1-a
#[tokio::test]
async fn user_code_guessing_is_rate_limited() {
    let Some((pool, db)) = isolated_pool("device_ratelimit").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({"deviceAuthorization": {"userCodeRateLimit": {"maxRequests": 3, "windowSeconds": 300}}}),
    )
    .await;
    let browser = Browser::new(&app);
    let page = browser.open(&format!("{}/device", app.base)).await.page();
    let mut last = None;
    for guess in ["BCDF-GHJK", "BCDF-GHJL", "BCDF-GHJM", "BCDF-GHJN"] {
        last = Some(
            browser
                .submit(&page, &[("user_code", guess)], None)
                .await
                .page(),
        );
    }
    let refused = last.unwrap();
    assert_eq!(refused.status, 429);
    assert!(refused
        .text("#device-error")
        .unwrap()
        .contains("Too many attempts"));
    // A form without this browser's token is refused outright.
    let forged = Browser::new(&app);
    let landing = forged
        .follow(
            forged
                .post_form(
                    "/device",
                    &[
                        ("csrf".into(), "forged".into()),
                        ("user_code".into(), "BCDF-GHJK".into()),
                    ],
                )
                .await,
        )
        .await;
    let Landing::Page(forged) = landing else {
        panic!()
    };
    assert_eq!(forged.text("#error").as_deref(), Some("invalid_request"));
    db.cleanup().await;
}

// req: rfc8628-4-a
#[tokio::test]
async fn discovery_advertises_the_device_endpoint() {
    let Some((pool, db)) = isolated_pool("device_discovery").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (_, _, metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(
        metadata["device_authorization_endpoint"],
        format!("{}/oauth/device_authorization", app.base)
    );
    assert!(metadata["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(DEVICE_GRANT)));
    let (_, _, as_metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(
        as_metadata["device_authorization_endpoint"],
        metadata["device_authorization_endpoint"]
    );
    // Off: not advertised, not served.
    let off = spawn(&pool, json!({"deviceAuthorization": {"enabled": false}})).await;
    let (_, _, metadata) =
        call(reqwest::Client::new().get(off.url("/.well-known/openid-configuration"))).await;
    assert!(metadata.get("device_authorization_endpoint").is_none());
    let (status, _, _) = post_form(
        &off,
        "/oauth/device_authorization",
        &[("client_id", "wsc_x")],
        None,
    )
    .await;
    assert_eq!(status, 404);
    db.cleanup().await;
}

#[tokio::test]
async fn a_client_that_requires_dpop_gets_bound_device_tokens() {
    let Some((pool, db)) = isolated_pool("device_dpop").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({"dpop_bound_access_tokens": true})).await;
    let (_, started) = start(&app, &client_id, &[]).await;
    let code = started["device_code"].as_str().unwrap().to_string();
    let browser = Browser::new(&app);
    let consent = to_consent(
        &app,
        &browser,
        &user,
        started["user_code"].as_str().unwrap(),
    )
    .await;
    browser.approve(&consent).await.page();
    let (status, body) = poll(&app, &client_id, &code).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let key = DpopKey::generate();
    let (status, _, tokens) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .header(
                "DPoP",
                key.proof("POST", &format!("{}/oauth/token", app.base), None, None),
            )
            .form(&[
                ("grant_type", DEVICE_GRANT),
                ("device_code", &code),
                ("client_id", &client_id),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["cnf"]["jkt"], key.thumbprint());
    db.cleanup().await;
}

// req: rfc9396-3.1-a, rfc9396-3.1-b, rfc9396-7-a, rfc9396-9-a, rfc9396-9-b, rfc9396-9.1-a, rfc9396-9.2-a, rfc9396-9.2-b
#[tokio::test]
async fn a_device_asks_for_authorization_details_and_its_tokens_carry_them() {
    let Some((pool, db)) = isolated_pool("device_rar").await else {
        return;
    };
    let app = spawn(&pool, settings(false)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({})).await;
    let details = json!([payment("500.00")]).to_string();
    let (status, started) = start(&app, &client_id, &[("authorization_details", &details)]).await;
    assert_eq!(status, 200, "{started}");
    let browser = Browser::new(&app);
    let consent = to_consent(
        &app,
        &browser,
        &user,
        started["user_code"].as_str().unwrap(),
    )
    .await;
    // Scopes and details on one screen.
    assert!(consent.body.contains("Confirm your identity"));
    assert_eq!(
        consent.text(".ws-detail-title").as_deref(),
        Some("Pay BRL 500.00 to Supplier Y")
    );
    browser.approve(&consent).await.page();
    let (status, tokens) = poll(&app, &client_id, started["device_code"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["authorization_details"][0]["type"], PAYMENT);
    assert_eq!(
        tokens["authorization_details"][0]["instructedAmount"]["amount"],
        "500.00"
    );
    let access = tokens["access_token"].as_str().unwrap();
    let (_, claims) = decode_jwt(access);
    assert_eq!(
        claims["authorization_details"],
        tokens["authorization_details"]
    );
    let (key_id, key) = create_api_key(&app, &user.api, json!([])).await;
    let introspected = introspect(&app, &key_id, &secret_of(&key), access).await;
    assert_eq!(introspected["active"], true);
    assert_eq!(
        introspected["authorization_details"],
        claims["authorization_details"]
    );
    assert_eq!(introspected["authorization_details"][0]["type"], PAYMENT);
    // Unknown types are refused at the device endpoint too.
    let (status, body) = start(
        &app,
        &client_id,
        &[("authorization_details", r#"[{"type":"urn:unknown"}]"#)],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_authorization_details"))
    );
    db.cleanup().await;
}

#[tokio::test]
async fn a_devices_api_scopes_are_those_the_approvers_role_holds() {
    let Some((pool, db)) = isolated_pool("device_role_scopes").await else {
        return;
    };
    let patch = json!({ "roleScopes": { "owner": [], "admin": ["reports:read"] } });
    let app = spawn(&pool, patch).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user, json!({})).await;
    let form = [("scope", "openid reports:read")];
    let started = post_form(
        &app,
        "/oauth/device_authorization",
        &[("client_id", client_id.as_str()), form[0]],
        None,
    )
    .await
    .2;
    let browser = Browser::new(&app);
    let code = started["user_code"].as_str().unwrap();
    let consent = to_consent(&app, &browser, &user, code).await;
    assert!(!consent.body.contains("reports:read"), "{}", consent.body);
    browser.approve(&consent).await.page();
    let device_code = started["device_code"].as_str().unwrap();
    let (status, tokens) = poll(&app, &client_id, device_code).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["scope"], "openid");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["scope"], "openid");
    // It was never approved, so a role that holds it does not add it.
    sqlx::query("UPDATE hekatekey_memberships SET role = 'admin'")
        .execute(&pool)
        .await
        .unwrap();
    let renewed = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("client_id", &client_id),
        ],
        None,
    )
    .await
    .2;
    assert_eq!(renewed["scope"], "openid", "{renewed}");
    db.cleanup().await;
}
