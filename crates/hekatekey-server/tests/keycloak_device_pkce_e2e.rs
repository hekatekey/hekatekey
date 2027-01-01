//! PKCE on the device authorization grant. A challenge sent to the device
//! endpoint is kept, and the token endpoint checks the verifier only after
//! the user has approved. A missing or wrong verifier does not spend the
//! code. `plain` is refused. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::Value;
use testing::grants::{post_form, DEVICE_GRANT};
use testing::oidc::{pkce, register, signup, Browser, User, PASSWORD};
use testing::{database, spawn, App};

// req: oidc-device-pkce
#[tokio::test]
async fn a_device_code_keeps_its_pkce_challenge_until_the_verifier_matches() {
    let Some(db) = database("kc_device_pkce").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&db, serde_json::json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user).await;

    let (verifier, challenge) = pkce();
    let started = start(
        &app,
        &client_id,
        &[
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    assert_eq!(started.status, 200, "S256 device authorization");
    assert!(started.error.is_none(), "S256 device authorization");
    let device_code = started.device_code.expect("device code");
    let user_code = started.user_code.expect("user code");

    // The user has not approved yet: PKCE is not the answer.
    let early = poll(&app, &client_id, &device_code, Some(&verifier)).await;
    assert_eq!(early.status, 400, "a pending device stays pending");
    assert_eq!(early.error.as_deref(), Some("authorization_pending"));
    assert!(!early.has_token, "a pending device issues nothing");

    approve(&app, &user, &user_code).await;

    let missing = poll(&app, &client_id, &device_code, None).await;
    assert_eq!(
        missing.status, 400,
        "a stored challenge still needs a verifier"
    );
    assert_eq!(missing.error.as_deref(), Some("invalid_grant"));
    assert!(!missing.has_token, "a missing verifier issues nothing");

    let wrong = poll(
        &app,
        &client_id,
        &device_code,
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .await;
    assert_eq!(wrong.status, 400, "a wrong verifier is refused");
    assert_eq!(wrong.error.as_deref(), Some("invalid_grant"));
    assert!(!wrong.has_token, "a wrong verifier issues nothing");

    let matched = poll(&app, &client_id, &device_code, Some(&verifier)).await;
    assert_eq!(matched.status, 200, "the matching verifier is accepted");
    assert!(matched.has_token, "the matching verifier issues a token");

    let plain = start(
        &app,
        &client_id,
        &[
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "plain"),
        ],
    )
    .await;
    assert_eq!(plain.status, 400, "plain is refused");
    assert_eq!(plain.error.as_deref(), Some("invalid_request"));

    let short = start(
        &app,
        &client_id,
        &[
            ("code_challenge", "short"),
            ("code_challenge_method", "S256"),
        ],
    )
    .await;
    assert_eq!(short.status, 400, "a short challenge is refused");
    assert_eq!(short.error.as_deref(), Some("invalid_request"));

    let method_only = start(&app, &client_id, &[("code_challenge_method", "S256")]).await;
    assert_eq!(
        method_only.status, 400,
        "a method without a challenge is refused"
    );
    assert_eq!(method_only.error.as_deref(), Some("invalid_request"));

    let challenge_only = start(&app, &client_id, &[("code_challenge", challenge.as_str())]).await;
    assert_eq!(
        challenge_only.status, 400,
        "a challenge without a method is refused"
    );
    assert_eq!(challenge_only.error.as_deref(), Some("invalid_request"));

    // No challenge was stored, so a verifier is not a free pass, and the
    // code is still there for a poll that sends none.
    let open = start(&app, &client_id, &[]).await;
    assert_eq!(open.status, 200, "a device may omit PKCE");
    let open_device = open.device_code.expect("device code");
    let open_user = open.user_code.expect("user code");
    approve(&app, &user, &open_user).await;
    let extra = poll(&app, &client_id, &open_device, Some(&verifier)).await;
    assert_eq!(
        extra.status, 400,
        "a verifier without a challenge is refused"
    );
    assert_eq!(extra.error.as_deref(), Some("invalid_grant"));
    assert!(!extra.has_token, "an extra verifier issues nothing");
    let plain_poll = poll(&app, &client_id, &open_device, None).await;
    assert_eq!(plain_poll.status, 200, "omitted PKCE still issues");
    assert!(plain_poll.has_token, "omitted PKCE still issues a token");
    db.cleanup().await;
}

async fn device_client(app: &App, user: &User) -> String {
    register(
        app,
        user,
        serde_json::json!({
            "client_name": "Living Room TV",
            "client_uri": "https://tv.example.test",
            "token_endpoint_auth_method": "none",
            "grant_types": [DEVICE_GRANT, "refresh_token"],
            "response_types": [],
            "scope": "openid profile",
        }),
    )
    .await
    .0
}

struct Started {
    status: u16,
    error: Option<String>,
    device_code: Option<String>,
    user_code: Option<String>,
}

async fn start(app: &App, client_id: &str, extra: &[(&str, &str)]) -> Started {
    let mut form = vec![("client_id", client_id), ("scope", "openid profile")];
    form.extend_from_slice(extra);
    let (status, _, body) = post_form(app, "/oauth/device_authorization", &form, None).await;
    Started {
        status,
        error: body["error"].as_str().map(str::to_string),
        device_code: body["device_code"].as_str().map(str::to_string),
        user_code: body["user_code"].as_str().map(str::to_string),
    }
}

struct Polled {
    status: u16,
    error: Option<String>,
    has_token: bool,
}

async fn poll(app: &App, client_id: &str, device_code: &str, verifier: Option<&str>) -> Polled {
    let mut form = vec![
        ("grant_type", DEVICE_GRANT),
        ("device_code", device_code),
        ("client_id", client_id),
    ];
    if let Some(verifier) = verifier {
        form.push(("code_verifier", verifier));
    }
    let (status, _, body) = post_form(app, "/oauth/token", &form, None).await;
    Polled {
        status,
        error: body["error"].as_str().map(str::to_string),
        has_token: body.get("access_token").and_then(Value::as_str).is_some(),
    }
}

async fn approve(app: &App, user: &User, user_code: &str) {
    let browser = Browser::new(app);
    let page = browser.open(&format!("{}/device", app.base)).await.page();
    let login = browser
        .submit(&page, &[("user_code", user_code)], None)
        .await
        .page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let done = browser.approve(&consent).await.page();
    assert_eq!(
        done.attr("#result", "data-outcome").as_deref(),
        Some("approved"),
        "the user approved the device"
    );
}
