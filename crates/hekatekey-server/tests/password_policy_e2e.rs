//! End-to-end tests for NIST SP 800-63B-4 password policy and breached-password
//! rejection across sign-up and password change (with and without MFA).

use chrono::Utc;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_server::testing::{database, spawn};
use serde_json::{json, Value};

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("cookie client")
}

async fn call(req: reqwest::RequestBuilder) -> (u16, Value) {
    let resp = req.send().await.expect("send request");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("read body");
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

#[tokio::test]
async fn signup_rejects_commonly_breached_passwords_by_default() {
    let Some(db) = database("pw_breached").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let client = browser();

    for weak in ["password", "PASSWORD", "12345678", "qwerty123", "letmein1"] {
        let (status, body) = call(client.post(app.url("/auth/signup")).json(&json!({
            "email": "ada@example.com",
            "password": weak,
            "organizationName": "Acme"
        })))
        .await;
        assert_eq!(
            status, 400,
            "weak password {weak:?} should be rejected: {body}"
        );
    }

    let (status, body) = call(client.post(app.url("/auth/signup")).json(&json!({
        "email": "ada@example.com",
        "password": "correct horse battery staple",
        "organizationName": "Acme"
    })))
    .await;
    assert_eq!(status, 201, "passphrase should succeed: {body}");
    db.cleanup().await;
}

#[tokio::test]
async fn nist_standalone_15_char_policy_relaxes_to_8_chars_once_mfa_is_enabled() {
    let Some(db) = database("pw_nist15").await else {
        return;
    };
    let app = spawn(
        &db,
        json!({
            "passwordPolicy": {
                "minLength": 8,
                "minLengthWithoutMfa": 15,
                "maxLength": 128,
                "blockCommonPasswords": true,
                "hibpCheckEnabled": false
            }
        }),
    )
    .await;
    let client = browser();

    // New account has no MFA yet: 10-char password must be refused under 15-char standalone policy.
    let (status, body) = call(client.post(app.url("/auth/signup")).json(&json!({
        "email": "grace@example.com",
        "password": "saffron-92",
        "organizationName": "Navy"
    })))
    .await;
    assert_eq!(
        status, 400,
        "10-char signup without MFA should fail: {body}"
    );
    assert!(
        body["error"].as_str().unwrap_or("").contains("15"),
        "error should mention 15-char requirement: {body}"
    );

    // 15+ char passphrase succeeds.
    let initial = "cobalt-saffron-92";
    let (status, body) = call(client.post(app.url("/auth/signup")).json(&json!({
        "email": "grace@example.com",
        "password": initial,
        "organizationName": "Navy"
    })))
    .await;
    assert_eq!(status, 201, "{body}");

    // Without MFA, changing to a 10-char password is still refused.
    let (status, body) = call(client.post(app.url("/auth/password")).json(&json!({
        "currentPassword": initial,
        "newPassword": "saffron-92"
    })))
    .await;
    assert_eq!(
        status, 400,
        "10-char change without MFA should fail: {body}"
    );

    // Enroll and confirm TOTP MFA.
    let (status, enroll) = call(
        client
            .post(app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": initial })),
    )
    .await;
    assert_eq!(status, 200, "{enroll}");
    let secret = enroll["secret"].as_str().expect("totp secret");
    let code = generate_current_totp_code(secret, Utc::now()).expect("totp code");
    let (status, body) = call(
        client
            .post(app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": code })),
    )
    .await;
    assert_eq!(status, 200, "mfa confirm failed: {body}");

    // Now that MFA is enabled, a 10-char non-breached password is accepted (NIST SP 800-63B-4).
    let (status, body) = call(client.post(app.url("/auth/password")).json(&json!({
        "currentPassword": initial,
        "newPassword": "saffron-92"
    })))
    .await;
    assert_eq!(
        status, 204,
        "10-char change WITH MFA should succeed: {body}"
    );

    // Breached password is still refused even with MFA enabled.
    let (status, body) = call(client.post(app.url("/auth/password")).json(&json!({
        "currentPassword": "saffron-92",
        "newPassword": "password"
    })))
    .await;
    assert_eq!(
        status, 400,
        "breached password should still be rejected with MFA: {body}"
    );
    db.cleanup().await;
}
