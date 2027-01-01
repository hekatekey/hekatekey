//! End-to-end verification of Keycloak `passwordPolicy` message keys,
//! fail-closed hashing policy validation, `recoveryCodesWarningThreshold`,
//! and configurable `resetCredentialsFlow` (`reset-credentials-choose-user`,
//! `reset-credential-email`, `reset-password`) with strict anti-enumeration.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::time::Duration;

use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, world_mailing, World};
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};

const GOOD_PW: &str = "Saffron-Meadow-1994!";
const GOOD_PW_2: &str = "Velvet-Orchard-2026!";

async fn wait_mail_count(mailer: &CapturingMailer, to: &str, expected: usize) -> Vec<String> {
    for _ in 0..100 {
        let matched: Vec<String> = mailer
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.to == to)
            .map(|m| m.text_body.clone())
            .collect();
        if matched.len() >= expected {
            return matched;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {expected} email(s) to {to}");
}

fn extract_reset_token(body: &str) -> String {
    if let Some(idx) = body.find("token=") {
        return body[idx + "token=".len()..]
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '&' && *c != '"')
            .collect();
    }
    panic!("no reset token in email body: {body}");
}

async fn create_user_expect_ok(world: &World, name: &str, password: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": name,
                "email": format!("{name}@example.com"),
                "enabled": true,
                "credentials": [{ "type": "password", "value": password }]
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
async fn password_policy_keycloak_keys_params_and_validation_e2e() {
    let Some(world) = world("kc_pw_policy_keys").await else {
        return;
    };

    // 1. Weak or invalid hashAlgorithm / hashIterations / recoveryCodesWarningThreshold
    //    configs are refused fail-closed with 400.
    for bad in [
        "hashAlgorithm(md5)",
        "hashAlgorithm(sha1)",
        "hashAlgorithm(pbkdf2)",
        "hashAlgorithm(plaintext)",
        "hashAlgorithm(unknown)",
        "hashIterations(0)",
        "hashIterations(-10)",
        "hashIterations(notanumber)",
        "hashIterations(9999999)",
        "recoveryCodesWarningThreshold(-1)",
        "recoveryCodesWarningThreshold(101)",
    ] {
        let res = world
            .admin(Method::PUT, "", json!({ "passwordPolicy": bad }))
            .await;
        assert_eq!(res.status, 400, "expected 400 for {bad}: {}", res.text);
    }

    // 2. Safe PBKDF2 algorithm + iterations are accepted for migration
    //    compatibility and reported in `Hekatekey-Without-Effect`; native
    //    `hashAlgorithm(argon2)` and `recoveryCodesWarningThreshold(4)` are
    //    active and NOT reported as without effect.
    let compat = world
        .set(json!({
            "passwordPolicy": "length(12) and hashAlgorithm(pbkdf2-sha512) and hashIterations(210000)"
        }))
        .await;
    let inert = compat
        .header("hekatekey-without-effect")
        .unwrap_or_default();
    assert!(inert.contains("passwordPolicy.hashAlgorithm"), "{inert}");
    assert!(inert.contains("passwordPolicy.hashIterations"), "{inert}");

    let policy = "length(16) and maxLength(32) and digits(2) and lowerCase(2) \
                  and upperCase(2) and specialChars(1) and notUsername \
                  and notContainsUsername and notEmail and regexPattern(^[^~]*$) \
                  and passwordHistory(3) and hashAlgorithm(argon2) \
                  and recoveryCodesWarningThreshold(4)";
    let active = world.set(json!({ "passwordPolicy": policy })).await;
    assert_eq!(
        active.header("hekatekey-without-effect"),
        None,
        "argon2 and recoveryCodesWarningThreshold must not be reported as without effect"
    );

    // 3. Create user with a compliant password, then verify every Keycloak
    //    password policy error key, `params`, and `error_description`.
    let uid = create_user_expect_ok(&world, "alice", GOOD_PW).await;
    let reset_path = format!("/users/{uid}/reset-password");

    for (candidate, expected_key, expected_params) in [
        ("Ab12!short", "invalidPasswordMinLengthMessage", vec!["16"]),
        (
            "AAbb11!!-exceeds-thirty-two-characters-total",
            "invalidPasswordMaxLengthMessage",
            vec!["32"],
        ),
        (
            "Saffron-Meadow-OnlyOne1!",
            "invalidPasswordMinDigitsMessage",
            vec!["2"],
        ),
        (
            "SAFFRON-MEADOW-1994!a",
            "invalidPasswordMinLowerCaseMessage",
            vec!["2"],
        ),
        (
            "saffron-meadow-1994!A",
            "invalidPasswordMinUpperCaseMessage",
            vec!["2"],
        ),
        (
            "SaffronMeadow19942026",
            "invalidPasswordMinSpecialCharsMessage",
            vec!["1"],
        ),
        (
            "Saffron-ALICE-1994!",
            "invalidPasswordNotContainsUsernameMessage",
            vec![],
        ),
        (
            "Saffron-Meadow~1994!",
            "invalidPasswordRegexPatternMessage",
            vec![],
        ),
    ] {
        let res = world
            .admin(
                Method::PUT,
                &reset_path,
                json!({ "type": "password", "value": candidate }),
            )
            .await;
        assert_eq!(res.status, 400, "{candidate}: {}", res.text);
        assert_eq!(
            res.body["errorMessage"], expected_key,
            "{candidate}: {}",
            res.text
        );
        assert_eq!(res.body["error"], expected_key, "{candidate}: {}", res.text);
        assert_eq!(
            res.body["params"],
            json!(expected_params),
            "{candidate}: {}",
            res.text
        );
        assert!(
            res.body["error_description"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "{candidate}: {}",
            res.text
        );
    }

    // Rotate to a new compliant password, then verify reusing the previous
    // password is rejected with `invalidPasswordHistoryMessage` + `params: ["3"]`.
    let rotate = world
        .admin(
            Method::PUT,
            &reset_path,
            json!({ "type": "password", "value": GOOD_PW_2 }),
        )
        .await;
    assert_eq!(rotate.status, 204, "{}", rotate.text);
    let reused = world
        .admin(
            Method::PUT,
            &reset_path,
            json!({ "type": "password", "value": GOOD_PW }),
        )
        .await;
    assert_eq!(reused.status, 400, "{}", reused.text);
    assert_eq!(reused.body["errorMessage"], "invalidPasswordHistoryMessage");
    assert_eq!(reused.body["params"], json!(["3"]));

    // 4. Test `notUsername`, `notEmail`, and `passwordBlacklist` keys cleanly.
    world
        .set(json!({
            "passwordPolicy": "notUsername and notEmail and passwordBlacklist(common.txt)"
        }))
        .await;
    let long_user = create_user_expect_ok(&world, "longusername1234", GOOD_PW).await;
    let long_reset = format!("/users/{long_user}/reset-password");

    let same_user = world
        .admin(
            Method::PUT,
            &long_reset,
            json!({ "type": "password", "value": "longusername1234" }),
        )
        .await;
    assert_eq!(same_user.status, 400, "{}", same_user.text);
    assert_eq!(
        same_user.body["errorMessage"],
        "invalidPasswordNotUsernameMessage"
    );

    let same_email = world
        .admin(
            Method::PUT,
            &long_reset,
            json!({ "type": "password", "value": "longusername1234@example.com" }),
        )
        .await;
    assert_eq!(same_email.status, 400, "{}", same_email.text);
    assert_eq!(
        same_email.body["errorMessage"],
        "invalidPasswordNotEmailMessage"
    );

    let common = world
        .admin(
            Method::PUT,
            &long_reset,
            json!({ "type": "password", "value": "password123" }),
        )
        .await;
    assert_eq!(common.status, 400, "{}", common.text);
    assert_eq!(
        common.body["errorMessage"],
        "invalidPasswordBlacklistedMessage"
    );

    // 5. Native `/auth/password` returns both human-readable `error` and
    //    Keycloak's key in `code`.
    world.set(json!({ "passwordPolicy": "length(16)" })).await;
    let native = send(
        world
            .owner
            .api
            .post(world.app.url("/auth/password"))
            .json(&json!({
                "currentPassword": PASSWORD,
                "newPassword": "too-short-pw"
            })),
    )
    .await;
    assert_eq!(native.status, 400, "{}", native.text);
    assert_eq!(native.body["code"], "invalidPasswordMinLengthMessage");
    assert!(native.body["error"].as_str().unwrap().contains("16"));

    // 6. `recoveryCodesWarningThreshold` surfaces in recovery-authn-codes
    //    credential metadata.
    world
        .set(json!({ "passwordPolicy": "recoveryCodesWarningThreshold(12)" }))
        .await;
    let totp_start = send(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(totp_start.status, 200, "{}", totp_start.text);
    let secret = totp_start.body["secret"].as_str().unwrap();
    let totp_code =
        hekatekey_identity::mfa::generate_current_totp_code(secret, chrono::Utc::now()).unwrap();
    let totp_confirm = send(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": totp_code })),
    )
    .await;
    assert_eq!(totp_confirm.status, 200, "{}", totp_confirm.text);

    let creds = world
        .admin(
            Method::GET,
            &format!("/users/{}/credentials", world.owner.user_id),
            Value::Null,
        )
        .await;
    assert_eq!(creds.status, 200, "{}", creds.text);
    let recovery = creds
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "recovery-authn-codes")
        .expect("recovery-authn-codes credential present");
    let cred_data: Value = serde_json::from_str(recovery["credentialData"].as_str().unwrap())
        .expect("valid credentialData JSON");
    assert_eq!(cred_data["warningThreshold"], 12);
    assert_eq!(cred_data["lowCodesWarning"], true);

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configurable_reset_credentials_flow_and_anti_enumeration_e2e() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing(
        "kc_reset_cred_flow",
        json!({ "publicUrl": "https://app.example.test" }),
        Some(mailer.clone()),
    )
    .await
    else {
        return;
    };

    // Create a dedicated member for password reset flows so redeeming their
    // reset link revokes only their sessions, keeping the realm admin session active.
    let bob_id = create_user_expect_ok(&world, "bob", GOOD_PW).await;

    // 1. Inspect built-in `reset credentials` flow executions.
    let builtin_execs = world
        .admin(
            Method::GET,
            "/authentication/flows/reset%20credentials/executions",
            Value::Null,
        )
        .await;
    assert_eq!(builtin_execs.status, 200, "{}", builtin_execs.text);
    let providers: Vec<&str> = builtin_execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["providerId"].as_str())
        .collect();
    assert_eq!(
        providers,
        vec![
            "reset-credentials-choose-user",
            "reset-credential-email",
            "reset-password"
        ]
    );

    // 2. Copy the built-in flow to `custom-reset` and bind `resetCredentialsFlow`.
    let copy = world
        .admin(
            Method::POST,
            "/authentication/flows/reset%20credentials/copy",
            json!({ "newName": "custom-reset" }),
        )
        .await;
    assert_eq!(copy.status, 201, "{}", copy.text);

    let bind = world
        .set(json!({ "resetCredentialsFlow": "custom-reset" }))
        .await;
    let inert = bind.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !inert.contains("resetCredentialsFlow"),
        "resetCredentialsFlow is active and must not be reported without effect: {inert}"
    );
    assert_eq!(world.realm().await["resetCredentialsFlow"], "custom-reset");

    let execs = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-reset/executions",
            Value::Null,
        )
        .await;
    assert_eq!(execs.status, 200, "{}", execs.text);
    let exec_id = |provider: &str| -> String {
        execs
            .body
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["providerId"] == provider)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let choose_id = exec_id("reset-credentials-choose-user");
    let email_id = exec_id("reset-credential-email");
    let reset_pw_id = exec_id("reset-password");

    // 3. Attach an authenticator config (`linkLifespan: "180"`) to
    //    `reset-credential-email` and verify the hosted reset flow honors it.
    let cfg_res = world
        .admin(
            Method::POST,
            &format!("/authentication/executions/{email_id}/config"),
            json!({
                "alias": "short-reset-link",
                "config": { "linkLifespan": "180" }
            }),
        )
        .await;
    assert_eq!(cfg_res.status, 201, "{}", cfg_res.text);

    let browser = Browser::new(&world.app);
    let (login, _) = world.authorize(&browser, "openid").await;
    let login_page = login.page();
    assert!(
        login_page.has("#forgot-password"),
        "forgot-password link must be shown when custom resetCredentialsFlow is active"
    );
    let reset_link = login_page
        .attr("#forgot-password", "href")
        .expect("forgot-password href");
    let ask_page = browser.open(&reset_link).await.page();
    let sent_resp = browser
        .submit(&ask_page, &[("name", "bob@example.com")], None)
        .await;
    assert!(sent_resp.page().has("input[name=password]"));

    let mails = wait_mail_count(&mailer, "bob@example.com", 1).await;
    assert!(
        mails[0].contains("3 minutes") || mails[0].contains("3 "),
        "reset email should reflect configured 180s (3 min) lifespan: {}",
        mails[0]
    );
    let token_1 = extract_reset_token(&mails[0]);
    let redeemed = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/reset"))
            .json(&json!({ "token": token_1, "newPassword": GOOD_PW_2 })),
    )
    .await;
    assert_eq!(redeemed.status, 204, "{}", redeemed.text);

    // 4. Disable `reset-credential-email` -> hosted link hidden, org-scoped
    //    forgot returns 403, deployment-wide forgot preserves anti-enumeration
    //    202 with identical body and sends ZERO emails.
    let disable_email = world
        .admin(
            Method::PUT,
            "/authentication/flows/custom-reset/executions",
            json!({ "id": email_id, "requirement": "DISABLED" }),
        )
        .await;
    assert_eq!(disable_email.status, 204, "{}", disable_email.text);

    let browser2 = Browser::new(&world.app);
    let (login2, _) = world.authorize(&browser2, "openid").await;
    assert!(
        !login2.page().has("#forgot-password"),
        "disabling reset-credential-email must hide #forgot-password"
    );

    let org_forgot = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "bob@example.com",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(org_forgot.status, 403, "{}", org_forgot.text);

    let known_global = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({ "email": "bob@example.com" })),
    )
    .await;
    let unknown_global = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({ "email": "no-such-person@example.com" })),
    )
    .await;
    assert_eq!(known_global.status, 202);
    assert_eq!(unknown_global.status, 202);
    assert_eq!(
        known_global.body, unknown_global.body,
        "anti-enumeration body must stay identical when reset-credential-email is disabled"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        mailer
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.to == "bob@example.com")
            .count(),
        1,
        "no second email may be sent while reset-credential-email is DISABLED"
    );

    // 5. Re-enable `reset-credential-email`, disable `reset-credentials-choose-user`
    //    -> self-service reset remains disabled.
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/custom-reset/executions",
                json!({ "id": email_id, "requirement": "REQUIRED" }),
            )
            .await
            .status,
        204
    );
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/custom-reset/executions",
                json!({ "id": choose_id, "requirement": "DISABLED" }),
            )
            .await
            .status,
        204
    );
    let choose_off_forgot = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "bob@example.com",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(choose_off_forgot.status, 403, "{}", choose_off_forgot.text);

    // 6. Re-enable `reset-credentials-choose-user`, issue a reset link, then
    //    disable `reset-password` -> pending reset link becomes unredeemable.
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/custom-reset/executions",
                json!({ "id": choose_id, "requirement": "REQUIRED" }),
            )
            .await
            .status,
        204
    );
    let req_2 = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "bob@example.com",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(req_2.status, 202, "{}", req_2.text);
    let mails_2 = wait_mail_count(&mailer, "bob@example.com", 2).await;
    let token_2 = extract_reset_token(&mails_2[1]);

    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/custom-reset/executions",
                json!({ "id": reset_pw_id, "requirement": "DISABLED" }),
            )
            .await
            .status,
        204
    );
    let blocked_redeem = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/reset"))
            .json(&json!({ "token": token_2, "newPassword": GOOD_PW })),
    )
    .await;
    assert_eq!(
        blocked_redeem.status, 400,
        "disabling reset-password must block redemption of pending reset links: {}",
        blocked_redeem.text
    );

    // Prepending the admin prefix to a self-service token must NEVER bypass the gate.
    let forged_admin_redeem = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/reset"))
            .json(&json!({
                "token": format!("adm.{token_2}"),
                "newPassword": GOOD_PW
            })),
    )
    .await;
    assert_eq!(
        forged_admin_redeem.status, 400,
        "forged admin prefix on self-service token must be rejected: {}",
        forged_admin_redeem.text
    );

    // Admin-initiated `execute-actions-email` (`UPDATE_PASSWORD`) MUST still
    // succeed and redeem cleanly even while self-service `reset-password` is DISABLED.
    let admin_exec_actions = world
        .admin(
            Method::PUT,
            &format!("/users/{bob_id}/execute-actions-email"),
            json!(["UPDATE_PASSWORD"]),
        )
        .await;
    assert_eq!(
        admin_exec_actions.status, 204,
        "{}",
        admin_exec_actions.text
    );
    let mails_3 = wait_mail_count(&mailer, "bob@example.com", 3).await;
    let admin_token = extract_reset_token(&mails_3[2]);
    assert!(
        admin_token.starts_with("adm."),
        "admin execute-actions-email token must carry admin prefix: {admin_token}"
    );
    let admin_redeem = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/reset"))
            .json(&json!({ "token": admin_token, "newPassword": GOOD_PW })),
    )
    .await;
    assert_eq!(
        admin_redeem.status, 204,
        "admin execute-actions-email UPDATE_PASSWORD link must redeem even when self-service reset-password is DISABLED: {}",
        admin_redeem.text
    );

    // 7. Re-enable `reset-password`, then add unsupported REQUIRED authenticators
    //    (`deny-access-authenticator` and `auth-otp-form`) -> flow fails closed.
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/custom-reset/executions",
                json!({ "id": reset_pw_id, "requirement": "REQUIRED" }),
            )
            .await
            .status,
        204
    );
    for unsupported_provider in ["deny-access-authenticator", "auth-otp-form"] {
        let added = world
            .admin(
                Method::POST,
                "/authentication/flows/custom-reset/executions/execution",
                json!({ "provider": unsupported_provider }),
            )
            .await;
        assert_eq!(added.status, 201, "{unsupported_provider}: {}", added.text);
        let added_id = added
            .header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(
            world
                .admin(
                    Method::PUT,
                    "/authentication/flows/custom-reset/executions",
                    json!({ "id": added_id, "requirement": "REQUIRED" }),
                )
                .await
                .status,
            204
        );
        let blocked_org = send(
            reqwest::Client::new()
                .post(world.app.url("/auth/password/forgot"))
                .json(&json!({
                    "email": "bob@example.com",
                    "organizationId": world.owner.org
                })),
        )
        .await;
        assert_eq!(
            blocked_org.status, 403,
            "unsupported REQUIRED execution `{unsupported_provider}` must block forgot-password: {}",
            blocked_org.text
        );
        let browser_un = Browser::new(&world.app);
        let (login_un, _) = world.authorize(&browser_un, "openid").await;
        assert!(
            !login_un.page().has("#forgot-password"),
            "unsupported REQUIRED execution `{unsupported_provider}` must hide #forgot-password"
        );
        // Remove the extra execution before next check.
        assert_eq!(
            world
                .admin(
                    Method::DELETE,
                    &format!("/authentication/executions/{added_id}"),
                    Value::Null,
                )
                .await
                .status,
            204
        );
    }

    // 8. Raise `reset-password` priority above `reset-credential-email`
    //    -> misordered flow fails closed.
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/authentication/executions/{reset_pw_id}/raise-priority"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    let misordered_forgot = send(
        reqwest::Client::new()
            .post(world.app.url("/auth/password/forgot"))
            .json(&json!({
                "email": "bob@example.com",
                "organizationId": world.owner.org
            })),
    )
    .await;
    assert_eq!(
        misordered_forgot.status, 403,
        "misordered reset flow (reset-password before reset-credential-email) must fail closed"
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_persisted_password_policy_remains_enforced_after_upgrade_e2e() {
    let Some(world) = world("kc_legacy_pw_policy").await else {
        return;
    };
    let org_id = uuid::Uuid::parse_str(&world.owner.org).unwrap();
    let scope = hekatekey_identity::storage::SettingsScope::Organization(org_id);
    let current = world.db.storage().settings.get(scope).await.unwrap();
    let mut doc = current.map(|r| r.document).unwrap_or_else(|| json!({}));
    // Simulate a policy persisted on v0.8.0 that contains legacy `hashAlgorithm(pbkdf2)`
    // alongside active `length(14)` and `forceExpiredPasswordChange(1)`.
    doc["passwordPolicy"] =
        json!("length(14) and hashAlgorithm(pbkdf2) and forceExpiredPasswordChange(1)");
    world
        .db
        .storage()
        .settings
        .put(scope, &doc, None)
        .await
        .expect("persist legacy org settings");

    // Spawn a fresh server instance reading the persisted policy from storage.
    let reloaded = hekatekey_server::testing::spawn(&world.db, json!({})).await;
    let owner_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login = send(owner_api.post(reloaded.url("/auth/login")).json(&json!({
        "email": "owner@example.com",
        "password": PASSWORD,
        "organizationId": world.owner.org
    })))
    .await;
    assert_eq!(login.status, 200, "{}", login.text);

    // Short password (10 chars < length(14)) MUST be refused with invalidPasswordMinLengthMessage
    // (NOT invalidPasswordGenericMessage / unreadable).
    let short_user = send(
        owner_api
            .post(reloaded.url("/admin/realms/acme/users"))
            .json(&json!({
                "username": "legacy-short",
                "email": "legacy-short@example.com",
                "enabled": true,
                "credentials": [{ "type": "password", "value": "Short1234!" }]
            })),
    )
    .await;
    assert_eq!(short_user.status, 400, "{}", short_user.text);
    assert_eq!(
        short_user.body["errorMessage"],
        "invalidPasswordMinLengthMessage"
    );
    assert_eq!(short_user.body["params"], json!(["14"]));

    // Compliant password (14+ chars) MUST be accepted (proving policy did NOT fall back
    // to PasswordRules::unreadable()).
    let ok_user = send(
        owner_api
            .post(reloaded.url("/admin/realms/acme/users"))
            .json(&json!({
                "username": "legacy-ok",
                "email": "legacy-ok@example.com",
                "enabled": true,
                "credentials": [{ "type": "password", "value": GOOD_PW }]
            })),
    )
    .await;
    assert_eq!(ok_user.status, 201, "{}", ok_user.text);

    world.done().await;
}
