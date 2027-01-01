//! Keycloak's optional client scope `microprofile-jwt`. Asking for it puts
//! `upn` (the username) and `groups` (the realm roles) on the access token,
//! the ID token, UserInfo and introspection, including after a refresh.
//! A sign-in that does not ask for the scope emits neither claim.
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

/// Sign in with `scope`, or the authorization error when the scope is refused.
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

fn scope_names(claims: &Value) -> Vec<&str> {
    claims["scope"]
        .as_str()
        .unwrap_or("")
        .split(' ')
        .filter(|name| !name.is_empty())
        .collect()
}

async fn userinfo(app: &App, realm: &str, token: &str) -> Value {
    reqwest::Client::new()
        .get(format!(
            "{}/protocol/openid-connect/userinfo",
            realm_url(app, realm)
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn introspect(app: &App, realm: &str, client: (&str, &str), token: &str) -> Value {
    let (status, body) = post(
        &format!(
            "{}/protocol/openid-connect/token/introspect",
            realm_url(app, realm)
        ),
        client,
        &[("token", token)],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}

// req: keycloak-microprofile-jwt
#[tokio::test(flavor = "multi_thread")]
async fn microprofile_jwt_scope_puts_upn_and_groups_on_the_tokens() {
    let Some((pool, _db)) = isolated_pool("kc_microprofile_jwt").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let client = (client_id.as_str(), secret.as_str());

    let tokens = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid microprofile-jwt",
    )
    .await
    .expect("microprofile-jwt is an optional client scope");
    let access = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    let info = userinfo(&app, "acme", tokens["access_token"].as_str().unwrap()).await;
    let seen = introspect(
        &app,
        "acme",
        client,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    let roles = access["realm_access"]["roles"].clone();
    assert_eq!(
        roles,
        json!([
            "owner",
            "default-roles-acme",
            "offline_access",
            "uma_authorization"
        ])
    );
    assert!(
        scope_names(&access).contains(&"microprofile-jwt"),
        "the scope stays in the access token: {}",
        access["scope"]
    );
    for (what, claims) in [
        ("access", &access),
        ("id", &id),
        ("userinfo", &info),
        ("introspection", &seen),
    ] {
        assert_eq!(claims["upn"], "ada@example.com", "{what}");
        assert_eq!(claims["groups"], roles, "{what}");
    }

    let (status, refreshed) = post(
        &format!("{}/protocol/openid-connect/token", realm_url(&app, "acme")),
        client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{refreshed}");
    let again = verify_with_jwks(&app, refreshed["access_token"].as_str().unwrap()).await;
    let again_id = verify_with_jwks(&app, refreshed["id_token"].as_str().unwrap()).await;
    assert_eq!(again["upn"], "ada@example.com");
    assert_eq!(again["groups"], roles);
    assert_eq!(again_id["upn"], "ada@example.com");
    assert_eq!(again_id["groups"], roles);
    assert!(scope_names(&again).contains(&"microprofile-jwt"));

    let plain = sign_in(&app, "acme", &user, &client_id, &secret, "openid")
        .await
        .expect("openid alone is still granted");
    let without = verify_with_jwks(&app, plain["access_token"].as_str().unwrap()).await;
    let without_id = verify_with_jwks(&app, plain["id_token"].as_str().unwrap()).await;
    let without_info = userinfo(&app, "acme", plain["access_token"].as_str().unwrap()).await;
    assert!(
        !scope_names(&without).contains(&"microprofile-jwt"),
        "the scope is optional: {}",
        without["scope"]
    );
    for (what, claims) in [
        ("access", &without),
        ("id", &without_id),
        ("userinfo", &without_info),
    ] {
        assert!(claims.get("upn").is_none(), "{what}: {}", claims["upn"]);
        assert!(
            claims.get("groups").is_none(),
            "{what}: {}",
            claims["groups"]
        );
    }
}
