//! End-to-end tests for Login UI completeness, inline SVG TOTP QR codes,
//! social provider SVG icons, localized `passwordPolicy` violation reasons,
//! and two-step identifier-first sign-in (`auth-username-form`).

use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::testing::oidc::{Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

async fn authorize_extra(
    world: &World,
    browser: &Browser,
    scope: &str,
    extra: &[(&str, &str)],
) -> (Landing, Authorize) {
    let mut request = Authorize::new("web", REDIRECT).set("scope", scope);
    for (k, v) in extra {
        request = request.set(k, v);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    (browser.open(&url).await, request)
}

async fn create_member(world: &World, username: &str, email: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "firstName": "Test",
                "lastName": "User",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD }],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn totp_qr_code_svg_renders_in_configure_totp_and_account_console() {
    let Some(world) = world("kc_p0_totp_qr_svg").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com").await;

    // 1. CONFIGURE_TOTP during authorize renders inline SVG QR + text fallback.
    let browser = Browser::new(&world.app);
    let (landing, request) = authorize_extra(
        &world,
        &browser,
        "openid",
        &[("kc_action", "CONFIGURE_TOTP")],
    )
    .await;
    let totp_page = browser
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await
        .page();
    assert!(
        totp_page.has("#kc-action[data-action=CONFIGURE_TOTP]"),
        "{}",
        totp_page.body
    );
    assert!(totp_page.has("#totp-qr svg path"), "{}", totp_page.body);
    let qr_d = totp_page
        .attr("#totp-qr svg path", "d")
        .expect("QR path d attribute");
    assert!(qr_d.starts_with('M') && qr_d.len() > 40, "{qr_d}");
    let secret = totp_page.text("#totp-secret").unwrap();
    for (shown, value) in [
        ("#totp-type", "TOTP"),
        ("#totp-algorithm", "SHA1"),
        ("#totp-digits", "6"),
        ("#totp-period", "30"),
    ] {
        assert_eq!(totp_page.text(shown).as_deref(), Some(value), "{shown}");
    }
    let otpauth = totp_page.attr("#totp-url", "href").unwrap();
    assert!(otpauth.starts_with("otpauth://totp/"), "{otpauth}");
    let csp = totp_page.headers["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'none'"), "{csp}");

    let code = generate_current_totp_code(secret.trim(), chrono::Utc::now()).unwrap();
    let done = browser.submit(&totp_page, &[("totp", &code)], None).await;
    assert!(done.param("code").is_some(), "TOTP enrollment failed");
    world.redeem(&done, &request).await;

    // 2. Account Console /signing-in renders QR SVG on setup and activates TOTP on confirm.
    create_member(&world, "grace", "grace@example.com").await;
    let acct_browser = Browser::new(&world.app);
    let (landing, request) = world.authorize(&acct_browser, "openid").await;
    let signed = acct_browser
        .login(&landing.page(), "grace@example.com", PASSWORD)
        .await;
    world.redeem(&signed, &request).await;

    let signing_in = acct_browser.get("/realms/acme/account/signing-in").await;
    assert_eq!(signing_in.status, 200);
    assert!(
        signing_in.has("#totp-setup-form"),
        "expected TOTP setup form: {}",
        signing_in.body
    );
    let csrf = signing_in
        .attr("#totp-setup-form input[name=csrf]", "value")
        .unwrap();
    let setup = acct_browser
        .post_form(
            "/realms/acme/account/signing-in/totp/setup",
            &[("csrf".into(), csrf)],
        )
        .await;
    assert_eq!(setup.status, 200, "{}", setup.body);
    assert!(setup.has("#account-totp-qr svg path"), "{}", setup.body);
    let acct_qr_d = setup.attr("#account-totp-qr svg path", "d").unwrap();
    assert!(acct_qr_d.starts_with('M') && acct_qr_d.len() > 40);
    let acct_secret = setup.text("#account-totp-secret").unwrap();
    assert!(setup
        .attr("#account-totp-url", "href")
        .unwrap()
        .starts_with("otpauth://totp/"));

    let confirm_csrf = setup
        .attr("#totp-confirm-form input[name=csrf]", "value")
        .unwrap();
    let acct_code = generate_current_totp_code(acct_secret.trim(), chrono::Utc::now()).unwrap();
    let confirmed = acct_browser
        .post_form(
            "/realms/acme/account/signing-in/totp/confirm",
            &[("csrf".into(), confirm_csrf), ("code".into(), acct_code)],
        )
        .await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    assert!(confirmed.has("#account-notice"), "{}", confirmed.body);
    assert!(confirmed.has("#totp-disable-form"), "{}", confirmed.body);

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn login_page_conditional_links_passkey_button_and_social_provider_svg_icons() {
    let Some(world) = world("kc_p0_login_ui_links_icons").await else {
        return;
    };

    // 1. Both registrationAllowed=false and resetPasswordAllowed=false hide both links.
    world
        .set(json!({
            "registrationAllowed": false,
            "resetPasswordAllowed": false,
        }))
        .await;
    let browser = Browser::new(&world.app);
    let (landing, _) = world.authorize(&browser, "openid").await;
    let page = landing.page();
    assert!(
        !page.has("#register-link"),
        "register link must be hidden when registrationAllowed=false"
    );
    assert!(
        !page.has("#forgot-password"),
        "forgot-password link must be hidden when resetPasswordAllowed=false"
    );
    assert!(
        !page.has("#login-webauthn-submit"),
        "passkey button must be hidden when passwordless is disabled"
    );

    // 2. Enable registrationAllowed, resetPasswordAllowed, and passwordless passkey.
    world
        .set(json!({
            "registrationAllowed": true,
            "resetPasswordAllowed": true,
        }))
        .await;
    let execs = world
        .admin(
            Method::GET,
            "/authentication/flows/browser/executions",
            Value::Null,
        )
        .await;
    assert_eq!(execs.status, 200, "{}", execs.text);
    let mut passkey_exec = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "webauthn-authenticator-passwordless")
        .unwrap()
        .clone();
    passkey_exec["requirement"] = json!("ALTERNATIVE");
    let updated = world
        .admin(
            Method::PUT,
            "/authentication/flows/browser/executions",
            passkey_exec,
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    // 3. Register social presets + custom OIDC IdP and verify inline SVG icons.
    for (alias, provider_id, display) in [
        ("google", "google", "Google"),
        ("github", "github", "GitHub"),
        ("govbr", "govbr", "Gov.br"),
        ("slack", "slack", "Slack"),
        ("mercadolivre", "mercadolivre", "Mercado Livre"),
        ("custom-corp", "oidc", "Corporate SSO"),
    ] {
        let mut config = json!({
            "clientId": format!("{alias}-client"),
            "clientSecret": "secret-value",
        });
        if provider_id == "oidc" {
            config["issuer"] = json!("https://corp-sso.example.test");
            config["authorizationUrl"] = json!("https://corp-sso.example.test/auth");
            config["tokenUrl"] = json!("https://corp-sso.example.test/token");
            config["jwksUrl"] = json!("https://corp-sso.example.test/jwks");
        }
        let created = world
            .admin(
                Method::POST,
                "/identity-provider/instances",
                json!({
                    "alias": alias,
                    "displayName": display,
                    "providerId": provider_id,
                    "enabled": true,
                    "config": config,
                }),
            )
            .await;
        assert_eq!(created.status, 201, "{alias}: {}", created.text);
    }

    let browser2 = Browser::new(&world.app);
    let (landing2, _) = world.authorize(&browser2, "openid").await;
    let page2 = landing2.page();
    assert!(
        page2.has("#register-link"),
        "register link must appear when registrationAllowed=true"
    );
    assert!(
        page2.has("#forgot-password"),
        "forgot-password link must appear when resetPasswordAllowed=true"
    );
    assert!(
        page2.has("#login-webauthn-submit"),
        "passkey button must appear when passwordless is enabled"
    );

    for (alias, expected_icon) in [
        ("google", "google"),
        ("github", "github"),
        ("govbr", "govbr"),
        ("slack", "slack"),
        ("mercadolivre", "mercadolivre"),
        ("custom-corp", "oidc"),
    ] {
        let selector = format!("#idp-{alias}");
        assert_eq!(
            page2.attr(&selector, "data-provider-icon").as_deref(),
            Some(expected_icon),
            "provider {alias} icon key mismatch"
        );
        assert!(
            page2.has(&format!("{selector} svg.ws-idp-icon path")),
            "provider {alias} must render an inline SVG icon"
        );
    }

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_policy_displays_specific_localized_reasons_across_forms() {
    let Some(world) = world("kc_p0_password_policy_reasons").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com").await;
    world
        .set(json!({
            "registrationAllowed": true,
            "passwordPolicy": "length(12) and upperCase(1) and digits(1) and specialChars(1) and notUsername",
        }))
        .await;

    // 1. UPDATE_PASSWORD shows specific policy violation reasons in English and pt-BR.
    let browser = Browser::new(&world.app);
    let (landing, _) = authorize_extra(
        &world,
        &browser,
        "openid",
        &[("kc_action", "UPDATE_PASSWORD")],
    )
    .await;
    let action_page = browser
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await
        .page();
    let rejected_en = browser
        .submit(
            &action_page,
            &[("password-new", "short"), ("password-confirm", "short")],
            None,
        )
        .await
        .page();
    let err_en = rejected_en.text("#action-error").unwrap();
    assert!(err_en.contains("12 characters"), "{err_en}");
    assert!(err_en.contains("uppercase"), "{err_en}");
    assert!(err_en.contains("digit"), "{err_en}");
    assert!(err_en.contains("special character"), "{err_en}");

    // Same action in pt-BR renders localized policy reasons.
    let pt_url = format!("{}&lang=pt-BR", action_page.url);
    let pt_page = browser.get(&pt_url).await;
    let rejected_pt = browser
        .submit(
            &pt_page,
            &[("password-new", "short"), ("password-confirm", "short")],
            None,
        )
        .await
        .page();
    let err_pt = rejected_pt.text("#action-error").unwrap();
    assert!(err_pt.contains("12 caracteres"), "{err_pt}");
    assert!(err_pt.contains("letra maiúscula"), "{err_pt}");
    assert!(err_pt.contains("dígito"), "{err_pt}");
    assert!(err_pt.contains("caractere especial"), "{err_pt}");

    // 2. Self-registration shows specific policy reasons without enumerating existing accounts.
    let reg_browser = Browser::new(&world.app);
    let (reg_landing, _) =
        authorize_extra(&world, &reg_browser, "openid", &[("prompt", "create")]).await;
    let reg_page = reg_landing.page();
    let reg_weak = reg_browser
        .submit(
            &reg_page,
            &[
                ("username", "newuser"),
                ("email", "newuser@example.com"),
                ("firstName", "New"),
                ("lastName", "User"),
                ("password", "weakpass"),
                ("password-confirm", "weakpass"),
            ],
            None,
        )
        .await
        .page();
    let reg_err = reg_weak.text("#register-error").unwrap();
    assert!(reg_err.contains("12 characters"), "{reg_err}");
    assert!(reg_err.contains("uppercase"), "{reg_err}");
    assert!(reg_err.contains("digit"), "{reg_err}");
    assert!(reg_err.contains("special character"), "{reg_err}");

    // 3. Account Console password change shows specific policy reasons.
    let acct_browser = Browser::new(&world.app);
    let (acct_landing, request) =
        authorize_extra(&world, &acct_browser, "openid", &[("kc_locale", "en")]).await;
    let signed = acct_browser
        .login(&acct_landing.page(), "ada@example.com", PASSWORD)
        .await;
    world.redeem(&signed, &request).await;

    let signing_in = acct_browser.get("/realms/acme/account/signing-in").await;
    let csrf = signing_in
        .attr("#password-change-form input[name=csrf]", "value")
        .unwrap();
    let acct_weak = acct_browser
        .post_form(
            "/realms/acme/account/signing-in/password",
            &[
                ("csrf".into(), csrf),
                ("currentPassword".into(), PASSWORD.into()),
                ("newPassword".into(), "weakpass".into()),
                ("confirmPassword".into(), "weakpass".into()),
            ],
        )
        .await;
    assert_eq!(acct_weak.status, 400);
    let acct_err = acct_weak.text("#account-error").unwrap();
    assert!(acct_err.contains("12 characters"), "{acct_err}");
    assert!(acct_err.contains("uppercase"), "{acct_err}");
    assert!(acct_err.contains("digit"), "{acct_err}");
    assert!(acct_err.contains("special character"), "{acct_err}");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn identifier_first_login_splits_username_and_password_with_change_user() {
    let Some(world) = world("kc_p0_identifier_first_login").await else {
        return;
    };
    create_member(&world, "ada", "ada@example.com").await;

    // Create and bind a custom browser flow with auth-username-form + auth-password-form.
    let created_flow = world
        .admin(
            Method::POST,
            "/authentication/flows",
            json!({
                "alias": "identifier-first-browser",
                "providerId": "basic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "providerId": "auth-username-form", "requirement": "REQUIRED", "priority": 10 },
                    { "providerId": "auth-password-form", "requirement": "REQUIRED", "priority": 20 },
                ],
            }),
        )
        .await;
    assert_eq!(created_flow.status, 201, "{}", created_flow.text);
    world
        .set(json!({ "browserFlow": "identifier-first-browser" }))
        .await;

    let browser = Browser::new(&world.app);
    let (landing, request) = world.authorize(&browser, "openid").await;
    let step1 = landing.page();

    // Step 1: only identifier field and Continue button — no password input yet.
    assert!(step1.has("input[name=email]"), "{}", step1.body);
    assert!(step1.has("#login-continue"), "{}", step1.body);
    assert!(!step1.has("input[name=password]"), "{}", step1.body);

    // Submit identifier -> Step 2 shows identifier banner, Change user link, and password input.
    let step2 = browser
        .submit(&step1, &[("email", "ada@example.com")], None)
        .await
        .page();
    assert!(step2.has("input[name=password]"), "{}", step2.body);
    assert!(step2.has("#login-submit"), "{}", step2.body);
    assert_eq!(
        step2.text("#login-username-display").as_deref(),
        Some("ada@example.com")
    );
    let change_user_href = step2
        .attr("#change-user", "href")
        .expect("change-user link present");

    // Clicking "Change user" returns cleanly to Step 1 (no password input).
    let back_to_step1 = browser.get(&change_user_href).await;
    assert_eq!(back_to_step1.status, 200);
    assert!(
        back_to_step1.has("#login-continue"),
        "{}",
        back_to_step1.body
    );
    assert!(
        !back_to_step1.has("input[name=password]"),
        "{}",
        back_to_step1.body
    );

    // Complete Step 1 -> Step 2 -> authorization code redemption.
    let step2_again = browser
        .submit(&back_to_step1, &[("email", "ada@example.com")], None)
        .await
        .page();
    let done = browser
        .submit(&step2_again, &[("password", PASSWORD)], None)
        .await;
    assert!(done.param("code").is_some(), "two-step login failed");
    let tokens = world.redeem(&done, &request).await;
    assert!(tokens["access_token"].is_string());

    world.done().await;
}
