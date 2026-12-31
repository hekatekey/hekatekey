//! Keycloak keeps `offline_access` when the authorization does not ask for
//! `openid`. The access token names that scope, the refresh token is an
//! offline token (`typ` Offline), and there is no ID token. A refresh keeps
//! the offline token.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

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

fn realm_url(app: &App, realm: &str) -> String {
    app.url(&format!("/realms/{realm}"))
}

async fn post(url: &str, client: (&str, &str), form: &[(&str, &str)]) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(url)
        .basic_auth(client.0, Some(client.1))
        .form(form)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Sign in with `scope`. The token response, or the authorization error.
async fn sign_in(
    app: &App,
    realm: &str,
    user: &User,
    client_id: &str,
    secret: &str,
    scope: &str,
) -> Result<Value, String> {
    let base = realm_url(app, realm);
    let browser = Browser::new(app);
    let request = Authorize::new(client_id, REDIRECT)
        .set("scope", scope)
        .set("prompt", "consent");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    let login = match opened {
        Landing::Client { params, .. } => {
            let error = params
                .iter()
                .find(|(name, _)| name == "error")
                .map(|(_, value)| value.clone())
                .unwrap_or_else(|| "redirect".into());
            return Err(error);
        }
        Landing::Page(page) => page,
    };
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    if let Some(error) = landing.param("error") {
        return Err(error);
    }
    let code = landing.param("code").expect("a code");
    let (status, tokens) = post(
        &format!("{base}/protocol/openid-connect/token"),
        (client_id, secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    Ok(tokens)
}

fn names(scope: &str) -> Vec<&str> {
    scope.split(' ').filter(|name| !name.is_empty()).collect()
}

// req: keycloak-offline-without-openid
#[tokio::test(flavor = "multi_thread")]
async fn offline_access_without_openid_is_an_offline_token() {
    let Some((pool, _db)) = isolated_pool("kc_offline_no_openid").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let client = (client_id.as_str(), secret.as_str());

    let tokens = sign_in(&app, "acme", &user, &client_id, &secret, "offline_access")
        .await
        .expect("offline_access is a client scope without openid");
    let asked = names(tokens["scope"].as_str().unwrap_or(""));
    assert!(
        asked.contains(&"offline_access"),
        "the scope stays when openid was not asked: {}",
        tokens["scope"]
    );
    assert!(
        tokens.get("id_token").is_none(),
        "plain OAuth issues no ID token: {tokens}"
    );
    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    let wrapped = verify_with_jwks(&app, refresh).await;
    assert_eq!(wrapped["typ"], "Offline", "{wrapped}");
    let access = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    assert!(
        names(access["scope"].as_str().unwrap_or("")).contains(&"offline_access"),
        "the access token names the scope: {}",
        access["scope"]
    );

    let (status, refreshed) = post(
        &format!("{}/protocol/openid-connect/token", realm_url(&app, "acme")),
        client,
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await;
    assert_eq!(status, 200, "{refreshed}");
    assert!(refreshed.get("id_token").is_none(), "{refreshed}");
    let again = verify_with_jwks(&app, refreshed["refresh_token"].as_str().unwrap()).await;
    assert_eq!(again["typ"], "Offline", "{again}");
    let again_access = verify_with_jwks(&app, refreshed["access_token"].as_str().unwrap()).await;
    assert!(
        names(again_access["scope"].as_str().unwrap_or("")).contains(&"offline_access"),
        "a refresh keeps the scope: {}",
        again_access["scope"]
    );
}
