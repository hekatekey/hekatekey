//! Keycloak `always.display.consent` on a parameterized scope.
//!
//! A client that does not ask for consent is refused with `invalid_scope`
//! before login when it requests `name:value` of a scope that is shown on
//! the consent screen and whose attribute is the word true. `prompt=consent`
//! does not waive that. A client with `consentRequired` is asked every time,
//! and the `name:value` is not stored on the grant. `yes` is not true, a
//! scope hidden from the consent screen is not always-consent, and a scope
//! that is not parameterized ignores the attribute.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Authorize, Browser, Landing};
use hekatekey_server::testing::scim::{bearer, send, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App};

use reqwest::Client;
use serde_json::{json, Value};

const SECRET: &str = "web-secret-0123456789abcdef0123456789abcd";
const REDIRECT: &str = "https://web.example.test/cb";
const ADA: &str = "ada@example.test";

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

/// An integer parameterized scope. `display` absent means shown on consent.
fn parameterized(name: &str, always: &str, display: Option<&str>) -> Value {
    let mut attributes = json!({
        "is.parameterized.scope": "true",
        "parameterized.scope.type": "integer",
        "include.in.token.scope": "true",
        "always.display.consent": always
    });
    if let Some(display) = display {
        attributes["display.on.consent.screen"] = json!(display);
    }
    json!({ "name": name, "protocol": "openid-connect", "attributes": attributes })
}

fn auth(app: &App, client_id: &str, scope: &str, prompt: Option<&str>) -> (Authorize, String) {
    let mut request = Authorize::new(client_id, REDIRECT).set("scope", scope);
    if let Some(prompt) = prompt {
        request = request.set("prompt", prompt);
    }
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    (request, url)
}

fn where_it_landed(landing: &Landing) -> String {
    match landing {
        Landing::Client { url, params } => format!("redirect {url} {params:?}"),
        Landing::Page(page) => format!("page {} {}", page.status, page.url),
    }
}

async fn finish(browser: &Browser, landing: Landing) -> Landing {
    if landing.param("code").is_some() || landing.param("error").is_some() {
        return landing;
    }
    let approved = browser.approve(&landing.page()).await;
    approved
}

async fn exchange(app: &App, client_id: &str, request: &Authorize, code: &str) -> Value {
    let answer = send(
        Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(client_id, Some(SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

fn scope_names(claims: &Value) -> Vec<&str> {
    claims["scope"]
        .as_str()
        .unwrap_or("")
        .split(' ')
        .filter(|name| !name.is_empty())
        .collect()
}

async fn issued(app: &App, client_id: &str, scope: &str) -> Value {
    let (request, url) = auth(app, client_id, scope, None);
    let browser = Browser::new(app);
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "{client_id} {scope} was refused before login: {}",
        where_it_landed(&opened)
    );
    let after = browser.login(&opened.page(), ADA, PASSWORD).await;
    let landing = finish(&browser, after).await;
    assert!(
        landing.param("error").is_none(),
        "{client_id} {scope}: {}",
        where_it_landed(&landing)
    );
    let code = landing.param("code").unwrap_or_else(|| {
        panic!(
            "{client_id} {scope} did not return a code: {}",
            where_it_landed(&landing)
        )
    });
    let tokens = exchange(app, client_id, &request, &code).await;
    verify_with_jwks(app, tokens["access_token"].as_str().unwrap()).await
}

// req: keycloak-always-consent
#[tokio::test(flavor = "multi_thread")]
async fn always_display_consent_refuses_a_non_consent_client_and_is_asked_again() {
    let Some((pool, db)) = isolated_pool("kc_alw_consent").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings()).await;
    let api = realm(&app).await;
    api.create("/users", user("ada", ADA)).await;

    api.create("/client-scopes", parameterized("contract", "true", None))
        .await;
    api.create("/client-scopes", parameterized("shout", "TRUE", None))
        .await;
    api.create("/client-scopes", parameterized("soft", "yes", None))
        .await;
    api.create(
        "/client-scopes",
        parameterized("quiet", "true", Some("false")),
    )
    .await;
    api.create(
        "/client-scopes",
        json!({
            "name": "reports",
            "protocol": "openid-connect",
            "attributes": {
                "always.display.consent": "true",
                "include.in.token.scope": "true"
            }
        }),
    )
    .await;

    api.create(
        "/clients",
        json!({
            "clientId": "plain",
            "secret": SECRET,
            "publicClient": false,
            "standardFlowEnabled": true,
            "redirectUris": [REDIRECT],
            "consentRequired": false,
            "defaultClientScopes": ["profile", "email"],
            "optionalClientScopes": ["contract", "shout", "soft", "quiet", "reports"]
        }),
    )
    .await;
    api.create(
        "/clients",
        json!({
            "clientId": "asking",
            "secret": SECRET,
            "publicClient": false,
            "standardFlowEnabled": true,
            "redirectUris": [REDIRECT],
            "consentRequired": true,
            "defaultClientScopes": ["profile", "email"],
            "optionalClientScopes": ["contract"]
        }),
    )
    .await;

    let (_, url) = auth(&app, "plain", "openid contract:42", None);
    let opened = Browser::new(&app).open(&url).await;
    assert_eq!(
        opened.param("error").as_deref(),
        Some("invalid_scope"),
        "a client that does not ask consent is refused before login: {}",
        where_it_landed(&opened)
    );

    let (_, prompted) = auth(&app, "plain", "openid shout:1", Some("consent"));
    let prompted = Browser::new(&app).open(&prompted).await;
    assert_eq!(
        prompted.param("error").as_deref(),
        Some("invalid_scope"),
        "prompt=consent does not let a non-consent client request always consent: {}",
        where_it_landed(&prompted)
    );

    let soft_claims = issued(&app, "plain", "openid soft:9").await;
    let soft = scope_names(&soft_claims);
    assert!(
        soft.contains(&"soft:9"),
        "yes is not the word true: {soft:?}"
    );
    let quiet_claims = issued(&app, "plain", "openid quiet:3").await;
    let quiet = scope_names(&quiet_claims);
    assert!(
        quiet.contains(&"quiet:3"),
        "a scope hidden from consent is not always-consent: {quiet:?}"
    );
    let report_claims = issued(&app, "plain", "openid reports").await;
    let reports = scope_names(&report_claims);
    assert!(
        reports.contains(&"reports"),
        "a scope that is not parameterized ignores the attribute: {reports:?}"
    );

    let (request, url) = auth(&app, "asking", "openid contract:42", None);
    let browser = Browser::new(&app);
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "a consent client may ask: {}",
        where_it_landed(&opened)
    );
    let after_login = browser.login(&opened.page(), ADA, PASSWORD).await;
    assert!(
        after_login.param("code").is_none(),
        "the first login still asks: {}",
        where_it_landed(&after_login)
    );
    let consent = match &after_login {
        Landing::Page(page) => page,
        Landing::Client { url, .. } => panic!("the first login should ask, got {url}"),
    };
    assert!(
        consent.has("button#consent-approve"),
        "the first login shows consent"
    );
    let approved = browser.approve(consent).await;
    let code = approved
        .param("code")
        .unwrap_or_else(|| panic!("approving grants a code: {}", where_it_landed(&approved)));
    let tokens = exchange(&app, "asking", &request, &code).await;
    let access = verify_with_jwks(&app, tokens["access_token"].as_str().unwrap()).await;
    let names = scope_names(&access);
    assert!(
        names.contains(&"contract:42"),
        "the approved value is on the token: {names:?}"
    );

    let again = Browser::new(&app);
    let (_, again_url) = auth(&app, "asking", "openid contract:42", None);
    let opened = again.open(&again_url).await;
    let second = again.login(&opened.page(), ADA, PASSWORD).await;
    assert!(
        second.param("code").is_none(),
        "the value is not stored, so the next login asks again: {}",
        where_it_landed(&second)
    );
    let consent = match &second {
        Landing::Page(page) => page,
        Landing::Client { url, .. } => panic!("the next login should ask, got {url}"),
    };
    assert!(
        consent.has("button#consent-approve"),
        "the next login shows consent"
    );

    db.cleanup().await;
}
