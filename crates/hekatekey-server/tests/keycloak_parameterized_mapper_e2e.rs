//! Keycloak parameterized-scope protocol mappers on a real token.
//!
//! `oidc-parameterized-scope-mapper` writes the parameter.
//! `oidc-parameterized-scope-audience-mapper` adds it to `aud`.
//! `oidc-parameterized-scope-client-sub-mapper` writes the service-account
//! id of the client the parameter names.
//! `oidc-parameterized-scope-user-property-mapper` copies another user's
//! property only for a username scope with
//! `parameterized.scope.allow.user.data` (Keycloak 26.8.4, GHSA-2h4r-phm3-gm5x).
//! A string scope does not, and a username scope without the attribute does
//! not: there is no FGAP `users().canView`.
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
const AUDIENCE: &str = "https://api.example.test";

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

    async fn get(&self, path: &str) -> Value {
        let answer = send(self.http.get(self.url(path))).await;
        assert_eq!(answer.status, 200, "{path}: {}", answer.text);
        answer.body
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

fn switches(access: bool, id: bool, introspection: bool) -> Value {
    json!({
        "access.token.claim": access.to_string(),
        "id.token.claim": id.to_string(),
        "userinfo.token.claim": "false",
        "introspection.token.claim": introspection.to_string()
    })
}

fn mapper(name: &str, kind: &str, mut config: Value) -> Value {
    if let Value::Object(extra) = switches(true, true, true) {
        for (key, value) in extra {
            config.as_object_mut().unwrap().entry(key).or_insert(value);
        }
    }
    json!({
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": kind,
        "config": config
    })
}

fn scope(name: &str, kind: &str, attributes: Value, mappers: Vec<Value>) -> Value {
    let mut attributes = attributes;
    attributes["is.parameterized.scope"] = json!("true");
    attributes["parameterized.scope.type"] = json!(kind);
    attributes["include.in.token.scope"] = json!("true");
    json!({
        "name": name,
        "protocol": "openid-connect",
        "attributes": attributes,
        "protocolMappers": mappers
    })
}

async fn sign_in(app: &App, email: &str, scope: &str) -> Value {
    let request = Authorize::new("web", REDIRECT)
        .set("scope", scope)
        .set("prompt", "consent");
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(app);
    let opened = browser.open(&url).await;
    assert!(opened.param("error").is_none(), "{url}");
    let after_login = browser.login(&opened.page(), email, PASSWORD).await;
    let landing = finish(&browser, after_login).await;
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
    answer.body
}

async fn finish(browser: &Browser, landing: Landing) -> Landing {
    if landing.param("code").is_some() {
        return landing;
    }
    let approved = browser.approve(&landing.page()).await;
    assert!(
        approved.param("error").is_none(),
        "{}",
        approved
            .param("error")
            .unwrap_or_else(|| "consent failed".to_string())
    );
    approved
}

fn has_audience(claims: &Value, audience: &str) -> bool {
    match &claims["aud"] {
        Value::String(one) => one == audience,
        Value::Array(many) => many.iter().any(|value| value.as_str() == Some(audience)),
        _ => false,
    }
}

async fn introspect(app: &App, token: &str) -> Value {
    let answer = send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token/introspect"))
            .basic_auth("web", Some(SECRET))
            .form(&[("token", token)]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

async fn userinfo(app: &App, token: &str) -> Value {
    let answer =
        send(bearer(token).get(app.url("/realms/acme/protocol/openid-connect/userinfo"))).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

// req: keycloak-parameterized-scope-mappers
#[tokio::test(flavor = "multi_thread")]
async fn parameterized_scope_mappers_write_the_parameter_on_the_token() {
    let Some((pool, db)) = isolated_pool("kc_param_mapper").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings()).await;
    let api = realm(&app).await;
    api.create(
        "/users",
        json!({
            "username": "ada",
            "email": ADA,
            "emailVerified": true,
            "enabled": true,
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }),
    )
    .await;
    api.create(
        "/users",
        json!({
            "username": "bob",
            "email": BOB,
            "emailVerified": true,
            "enabled": true,
            "attributes": { "department": ["press"] },
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }),
    )
    .await;

    api.create(
        "/client-scopes",
        scope(
            "label",
            "string",
            json!({}),
            vec![
                mapper(
                    "label",
                    "oidc-parameterized-scope-mapper",
                    json!({
                        "claim.name": "label",
                        "jsonType.label": "String"
                    }),
                ),
                mapper(
                    "quiet",
                    "oidc-parameterized-scope-mapper",
                    json!({
                        "claim.name": "quiet",
                        "jsonType.label": "String",
                        "id.token.claim": "false",
                        "introspection.token.claim": "false"
                    }),
                ),
                mapper(
                    "stolen",
                    "oidc-parameterized-scope-user-property-mapper",
                    json!({
                        "user.attribute": "department",
                        "claim.name": "stolen",
                        "jsonType.label": "String"
                    }),
                ),
            ],
        ),
    )
    .await;
    api.create(
        "/client-scopes",
        scope(
            "flag",
            "boolean",
            json!({}),
            vec![mapper(
                "flag",
                "oidc-parameterized-scope-mapper",
                json!({ "claim.name": "flag", "jsonType.label": "boolean" }),
            )],
        ),
    )
    .await;
    api.create(
        "/client-scopes",
        scope(
            "heard",
            "string",
            json!({ "parameterized.scope.repeatable": "false" }),
            vec![mapper(
                "heard",
                "oidc-parameterized-scope-audience-mapper",
                json!({}),
            )],
        ),
    )
    .await;
    api.create(
        "/client-scopes",
        scope(
            "actor",
            "string",
            json!({ "parameterized.scope.repeatable": "false" }),
            vec![mapper(
                "actor",
                "oidc-parameterized-scope-client-sub-mapper",
                json!({ "claim.name": "actor", "jsonType.label": "String" }),
            )],
        ),
    )
    .await;
    api.create(
        "/client-scopes",
        scope(
            "people",
            "username",
            json!({}),
            vec![mapper(
                "hidden",
                "oidc-parameterized-scope-user-property-mapper",
                json!({
                    "user.attribute": "department",
                    "claim.name": "hidden",
                    "jsonType.label": "String"
                }),
            )],
        ),
    )
    .await;
    api.create(
        "/client-scopes",
        scope(
            "opened",
            "username",
            json!({
                "parameterized.scope.allow.user.data": "true",
                "parameterized.scope.repeatable": "false"
            }),
            vec![mapper(
                "seen",
                "oidc-parameterized-scope-user-property-mapper",
                json!({
                    "user.attribute": "department",
                    "claim.name": "seen",
                    "jsonType.label": "String"
                }),
            )],
        ),
    )
    .await;

    api.create(
        "/clients",
        json!({
            "clientId": "web",
            "secret": SECRET,
            "publicClient": false,
            "standardFlowEnabled": true,
            "redirectUris": [REDIRECT],
            "defaultClientScopes": ["profile", "email"],
            "optionalClientScopes": ["label", "flag", "heard", "actor", "people", "opened"]
        }),
    )
    .await;
    let robot = api
        .create(
            "/clients",
            json!({
                "clientId": "robot",
                "secret": SECRET,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false
            }),
        )
        .await;
    let account = api
        .get(&format!("/clients/{robot}/service-account-user"))
        .await;
    let robot_user = account["id"].as_str().expect("service account id");

    let tokens = sign_in(
        &app,
        ADA,
        &format!(
            "openid label:west label:east flag:TRUE heard:{AUDIENCE} actor:robot people:bob opened:bob"
        ),
    )
    .await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let access = verify_with_jwks(&app, access_token).await;
    assert_eq!(access["label"], json!(["west", "east"]));
    assert_eq!(access["quiet"], json!(["west", "east"]));
    assert_eq!(access["flag"], json!(true));
    assert!(
        access.get("stolen").is_none(),
        "a string scope does not copy another user: {access}"
    );
    assert!(has_audience(&access, AUDIENCE), "aud: {}", access["aud"]);
    assert_eq!(access["actor"], json!(robot_user));
    assert!(
        access.get("hidden").is_none(),
        "no allow.user.data and no canView: {access}"
    );
    assert_eq!(access["seen"], json!("press"));

    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["label"], json!(["west", "east"]));
    assert!(id.get("quiet").is_none(), "id switch is off: {id}");
    assert_eq!(id["seen"], json!("press"));
    assert!(has_audience(&id, AUDIENCE), "id aud: {}", id["aud"]);

    let introspection = introspect(&app, access_token).await;
    assert_eq!(introspection["label"], json!(["west", "east"]));
    assert!(
        introspection.get("quiet").is_none(),
        "introspection switch is off: {introspection}"
    );
    assert_eq!(introspection["actor"], json!(robot_user));
    assert!(has_audience(&introspection, AUDIENCE), "introspection aud");

    let info = userinfo(&app, access_token).await;
    assert!(info.get("label").is_none(), "userinfo: {info}");
    assert!(info.get("seen").is_none(), "userinfo: {info}");
    assert!(info.get("actor").is_none(), "userinfo: {info}");

    db.cleanup().await;
}
