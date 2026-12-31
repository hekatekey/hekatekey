//! Keycloak's `organization` scope: `organization`, `organization:<alias>`
//! and `organization:*` select the realm's organization, and the built-in
//! membership mapper writes that alias. A missing alias, and a mix of the
//! three forms, is `invalid_scope`.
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

async fn organization_claim(app: &App, tokens: &Value) -> Value {
    let access = tokens["access_token"].as_str().unwrap();
    let claims = verify_with_jwks(app, access).await;
    claims["organization"].clone()
}

// req: keycloak-organization-scope
#[tokio::test(flavor = "multi_thread")]
async fn organization_scope_names_the_realm_organization() {
    let Some((pool, _db)) = isolated_pool("kc_org_scope").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;

    let tokens = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid organization:acme",
    )
    .await
    .expect("organization:acme is the realm's organization");
    let claim = organization_claim(&app, &tokens).await;
    assert_eq!(
        claim,
        json!(["acme"]),
        "the membership mapper lists the alias"
    );
    let access = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    let names = scope_names(&access);
    assert!(
        names.contains(&"organization:acme"),
        "the granted form stays in scope: {names:?}"
    );

    let all = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid organization:*",
    )
    .await
    .expect("organization:* grants every organization the user belongs to");
    assert_eq!(organization_claim(&app, &all).await, json!(["acme"]));
    let all_claims = verify_with_jwks(&app, all["access_token"].as_str().unwrap()).await;
    assert!(scope_names(&all_claims).contains(&"organization:*"));

    let any = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid organization",
    )
    .await
    .expect("organization grants the one organization");
    assert_eq!(organization_claim(&app, &any).await, json!(["acme"]));

    let missing = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid organization:other",
    )
    .await
    .expect_err("an alias that is not the realm's organization");
    assert_eq!(missing, "invalid_scope");

    let mixed = sign_in(
        &app,
        "acme",
        &user,
        &client_id,
        &secret,
        "openid organization organization:*",
    )
    .await
    .expect_err("the three forms are not mixed");
    assert_eq!(mixed, "invalid_scope");
}
