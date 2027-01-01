//! Keycloak parameterized scopes: an optional client scope with
//! `is.parameterized.scope` is granted only as `name:value`, and the value
//! stays in the access token's `scope`. A value the type rejects is
//! `invalid_scope`. `user-delegation` and `client-delegation` are refused:
//! there is no delegate permission, and granting them would be impersonation.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Authorize, Browser, Landing};
use hekatekey_server::testing::scim::{bearer, send, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};

use reqwest::Client;
use serde_json::{json, Value};

const SECRET: &str = "web-secret-0123456789abcdef0123456789abcd";
const REDIRECT: &str = "https://web.example.test/cb";
const ADA: &str = "ada@example.test";
const BOB: &str = "bob@example.test";

fn settings() -> Value {
    json!({
        "keycloakAdmin": { "passwordGrant": true },
        "scopeCatalog": ["reports:read", "reports:write"]
    })
}

struct Api<'a> {
    app: &'a App,
    http: Client,
}

impl Api<'_> {
    fn url(&self, path: &str) -> String {
        self.app.url(&format!("/admin/realms/acme{path}"))
    }

    async fn post(&self, path: &str, body: Value) -> Resp {
        send(self.http.post(self.url(path)).json(&body)).await
    }

    async fn put(&self, path: &str, body: Value) -> Resp {
        send(self.http.put(self.url(path)).json(&body)).await
    }

    async fn create(&self, path: &str, body: Value) -> String {
        let made = self.post(path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        let location = made.header("location").expect("a Location header");
        location.rsplit('/').next().unwrap().to_string()
    }
}

async fn realm(app: &App) -> Api<'_> {
    let (_, me) = hekatekey_server::testing::scim::signup(app, "ops@example.com", "Platform").await;
    app.state
        .storage()
        .admin
        .grant_platform_admin(me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let token = send(
        Client::new()
            .post(app.url("/realms/master/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "ops@example.com"),
                ("password", PASSWORD),
            ]),
    )
    .await;
    assert_eq!(token.status, 200, "{}", token.text);
    let http = bearer(token.body["access_token"].as_str().unwrap());
    let made = send(
        http.post(app.url("/admin/realms"))
            .json(&json!({ "realm": "acme" })),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);
    Api { app, http }
}

fn user(username: &str, email: &str) -> Value {
    json!({
        "username": username,
        "email": email,
        "emailVerified": true,
        "enabled": true,
        "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
    })
}

fn parameterized(name: &str, kind: &str, regexp: Option<&str>) -> Value {
    let mut attributes = json!({
        "is.parameterized.scope": "true",
        "parameterized.scope.type": kind,
        "include.in.token.scope": "true"
    });
    if let Some(regexp) = regexp {
        attributes["parameterized.scope.regexp"] = json!(regexp);
    }
    json!({ "name": name, "protocol": "openid-connect", "attributes": attributes })
}

/// Sign in as `email` with `scope`, or the authorization error.
async fn sign_in(app: &App, email: &str, scope: &str) -> Result<Value, String> {
    let request = Authorize::new("web", REDIRECT)
        .set("scope", scope)
        .set("prompt", "consent");
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(app);
    let opened = browser.open(&url).await;
    if let Some(error) = opened.param("error") {
        return Err(error);
    }
    let after_login = browser.login(&opened.page(), email, PASSWORD).await;
    let landing = finish(&browser, after_login).await?;
    let code = landing.param("code").expect("a code");
    let answer = send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("web", Some(SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    Ok(answer.body)
}

async fn finish(browser: &Browser, landing: Landing) -> Result<Landing, String> {
    if let Some(error) = landing.param("error") {
        return Err(error);
    }
    if landing.param("code").is_some() {
        return Ok(landing);
    }
    let approved = browser.approve(&landing.page()).await;
    if let Some(error) = approved.param("error") {
        return Err(error);
    }
    Ok(approved)
}

fn scope_names(claims: &Value) -> Vec<&str> {
    claims["scope"]
        .as_str()
        .unwrap_or("")
        .split(' ')
        .filter(|name| !name.is_empty())
        .collect()
}

// req: keycloak-parameterized-scope
#[tokio::test(flavor = "multi_thread")]
async fn parameterized_scope_keeps_the_value_in_the_access_token() {
    let Some((pool, db)) = isolated_pool("kc_param_scope").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings()).await;
    let api = realm(&app).await;
    api.create("/users", user("ada", ADA)).await;
    api.create("/users", user("bob", BOB)).await;

    let contract = api
        .create("/client-scopes", parameterized("contract", "integer", None))
        .await;
    api.create("/client-scopes", parameterized("flag", "boolean", None))
        .await;
    api.create("/client-scopes", parameterized("label", "string", None))
        .await;
    api.create(
        "/client-scopes",
        parameterized("ticket", "custom", Some("^[a-z]{2}-[0-9]+$")),
    )
    .await;
    api.create("/client-scopes", parameterized("people", "username", None))
        .await;

    let client = api
        .create(
            "/clients",
            json!({
                "clientId": "web",
                "secret": SECRET,
                "publicClient": false,
                "standardFlowEnabled": true,
                "redirectUris": [REDIRECT],
                "defaultClientScopes": ["profile", "email"],
                "optionalClientScopes": ["contract", "flag", "label", "ticket", "people"]
            }),
        )
        .await;

    let as_default = api
        .put(
            &format!("/clients/{client}/default-client-scopes/{contract}"),
            Value::Null,
        )
        .await;
    assert_eq!(
        as_default.status, 400,
        "a parameterized scope is not a default scope: {}",
        as_default.text
    );

    for kind in ["user-delegation", "client-delegation"] {
        let refused = api
            .post("/client-scopes", parameterized("handoff", kind, None))
            .await;
        assert_eq!(refused.status, 400, "{kind}: {}", refused.text);
    }
    let bare_pattern = api
        .post("/client-scopes", parameterized("shaped", "custom", None))
        .await;
    assert_eq!(bare_pattern.status, 400, "{}", bare_pattern.text);

    let tokens = sign_in(
        &app,
        ADA,
        "openid contract:42 contract:7 flag:TRUE label:west ticket:ab-12 people:bob",
    )
    .await
    .expect("valid parameters are granted");
    let access = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    let names = scope_names(&access);
    for granted in [
        "contract:42",
        "contract:7",
        "flag:TRUE",
        "label:west",
        "ticket:ab-12",
        "people:bob",
    ] {
        assert!(names.contains(&granted), "{granted} in {names:?}");
    }

    for refused in [
        "openid contract:nope",
        "openid flag:true flag:false",
        "openid flag:yes",
        "openid ticket:NOPE",
        "openid contract",
        "openid reports:read",
        "openid people:ada",
        "openid people:nobody",
    ] {
        let error = sign_in(&app, ADA, refused).await.expect_err(refused);
        assert_eq!(error, "invalid_scope", "{refused}");
    }

    db.cleanup().await;
}
