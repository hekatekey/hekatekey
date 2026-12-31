//! Outside a realm, `offline_access` is an OpenID scope. A request that does
//! not also ask for `openid` drops it, on the authorization endpoint and on
//! the device authorization endpoint. The client may still receive an online
//! refresh token when that grant is enabled. A realm keeps the scope; that
//! path is `keycloak_offline_without_openid_e2e`.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::grants::DEVICE_GRANT;
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

fn names(scope: &str) -> Vec<&str> {
    scope.split(' ').filter(|name| !name.is_empty()).collect()
}

fn scope_of(tokens: &Value) -> String {
    tokens["scope"].as_str().unwrap_or("").to_string()
}

async fn code_for(app: &App, browser: &Browser, user: &User, request: &Authorize) -> String {
    let landing = browser.open(&request.url(&app.base)).await;
    let landing = match landing {
        Landing::Page(page) if page.has("input[name=email]") => {
            browser.login(&page, &user.email, PASSWORD).await
        }
        other => other,
    };
    let landing = match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    };
    if let Some(error) = landing.param("error") {
        panic!("authorization error: {error}");
    }
    landing.param("code").expect("a code")
}

async fn device_tokens(app: &App, user: &User, client_id: &str) -> Value {
    let response = reqwest::Client::new()
        .post(app.url("/oauth/device_authorization"))
        .form(&[("client_id", client_id), ("scope", "offline_access")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200, "device authorization");
    let body: Value = response.json().await.unwrap();
    let device_code = body["device_code"].as_str().unwrap().to_string();
    let user_code = body["user_code"].as_str().unwrap().to_string();
    let browser = Browser::new(app);
    let page = browser
        .open(body["verification_uri_complete"].as_str().unwrap())
        .await
        .page();
    let login = browser
        .submit(&page, &[("user_code", &user_code)], None)
        .await
        .page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let done = browser.approve(&consent).await.page();
    assert_eq!(
        done.attr("#result", "data-outcome").as_deref(),
        Some("approved")
    );
    let response = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(&[
            ("grant_type", DEVICE_GRANT),
            ("device_code", &device_code),
            ("client_id", client_id),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let tokens: Value = response.json().await.unwrap_or(Value::Null);
    assert_eq!(status, 200, "{tokens}");
    tokens
}

// req: oidc-core-11
#[tokio::test(flavor = "multi_thread")]
async fn offline_access_without_openid_stays_off_outside_a_realm() {
    let Some((pool, db)) = isolated_pool("native_offline_no_openid").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let secret = secret.expect("a confidential client gets a secret");
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "offline_access");
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let asked = scope_of(&tokens);
    assert!(
        !names(&asked).contains(&"offline_access"),
        "outside a realm the scope is dropped when openid was not asked: {asked}"
    );
    assert!(tokens.get("id_token").is_none(), "{tokens}");
    let (_, access) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert!(
        !names(access["scope"].as_str().unwrap_or("")).contains(&"offline_access"),
        "the access token keeps the dropped scope: {access}"
    );

    let device_id = register(
        &app,
        &user,
        json!({
            "client_name": "Living Room TV",
            "client_uri": "https://tv.example.test",
            "token_endpoint_auth_method": "none",
            "grant_types": [DEVICE_GRANT, "refresh_token"],
            "response_types": [],
            "scope": "openid profile offline_access reports:read",
        }),
    )
    .await
    .0;
    let tokens = device_tokens(&app, &user, &device_id).await;
    let asked = scope_of(&tokens);
    assert!(
        !names(&asked).contains(&"offline_access"),
        "a device outside a realm drops offline_access without openid: {asked}"
    );
    db.cleanup().await;
}
