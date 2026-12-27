//! Dynamic client registration over real HTTP (RFC 7591, RFC 7592,
//! OpenID Connect Dynamic Client Registration): who may register (initial
//! access tokens, open registration, disabled, rate limit), the client
//! information response, errors, software statements, sector identifiers,
//! CORS, and the client configuration endpoint (read, replace, delete).
//! Also the administrators' client API and its audit events. Skipped
//! without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::storage::SettingsScope;
use reqwest::header::{HeaderMap, ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, WWW_AUTHENTICATE};
use serde_json::{json, Value};
use testing::tls::{Route, TestHttps};
use testing::{database, spawn, spawn_with_fetcher, App, Stored as _};

const ISSUER: &str = "https://issuer.example.test";
const PASSWORD: &str = "correct horse battery staple";

async fn call(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
    let response = request.send().await.expect("request sent");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    (
        status,
        headers,
        serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap()
}

/// Signs up; returns the owner's client and organization id.
async fn owner(app: &App, email: &str) -> (reqwest::Client, String) {
    let client = browser();
    let (status, _, me) = call(
        client
            .post(app.url("/auth/signup"))
            .json(&json!({ "email": email, "password": PASSWORD, "organizationName": "Acme" })),
    )
    .await;
    assert_eq!(status, 201, "{me}");
    (
        client,
        me["organization"]["organizationId"]
            .as_str()
            .unwrap()
            .to_string(),
    )
}

async fn initial_token(app: &App, owner: &reqwest::Client, org: &str, body: Value) -> String {
    let (status, _, token) = call(
        owner
            .post(app.url(&format!("/admin/organizations/{org}/initial-access-tokens")))
            .json(&body),
    )
    .await;
    assert_eq!(status, 201, "{token}");
    token["token"].as_str().unwrap().to_string()
}

async fn register(app: &App, token: Option<&str>, body: &Value) -> (u16, HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/register"))
        .json(body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    call(request).await
}

fn web_client() -> Value {
    json!({
        "redirect_uris": ["https://app.example.com/cb"],
        "client_name": "Example App",
        "client_name#fr": "Appli exemple",
        "scope": "openid reports:read unknown:scope",
        "contacts": ["ops@example.com"],
        "x_unknown_member": {"ignored": true}
    })
}

fn issuer_patch() -> Value {
    json!({ "issuer": ISSUER })
}

// req: rfc7591-3-a, rfc7591-3-c, rfc7591-3.2.1-a, rfc7591-3.2.1-b, rfc7591-3.2.1-e, rfc7591-3.2.1-f, rfc7591-3.2.1-g, rfc7591-2-o, rfc7591-2-a, oidc-registration-3-a, oidc-registration-3-e, oidc-registration-3.2-b, oidc-registration-3.2-c, oidc-registration-3.2-d, oidc-registration-3.2-e, oidc-registration-3.2-h, oidc-registration-3.2-i, oidc-registration-3.2-j, oidc-registration-3.2-k, rfc7592-3-a, rfc7592-3-b, rfc7592-3-c, rfc7592-7-d, rfc7592-7-e, rfc7592-7-f, oidc-registration-4.1-a, oidc-registration-4.1-b, oidc-registration-4.1-c, oidc-registration-4-a
#[tokio::test(flavor = "multi_thread")]
async fn a_client_registers_with_an_initial_access_token() {
    let Some(db) = database("register").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;

    // The default policy wants an initial access token.
    let (status, headers, body) = register(&app, None, &web_client()).await;
    assert_eq!(status, 401, "{body}");
    assert!(headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .starts_with("Bearer"));

    let token = initial_token(&app, &owner, &org, json!({})).await;
    assert!(token.starts_with("wsi_"));
    let (status, headers, info) = register(&app, Some(&token), &web_client()).await;
    assert_eq!(status, 201, "{info}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let client_id = info["client_id"].as_str().unwrap();
    assert!(client_id.starts_with("wsc_"));
    assert!(info["client_id_issued_at"].as_i64().unwrap() > 0);
    assert!(info["client_secret"].as_str().unwrap().len() >= 43);
    assert_eq!(info["client_secret_expires_at"], 0);
    // Every registered value, defaults included, as top-level members.
    assert_eq!(info["redirect_uris"], json!(["https://app.example.com/cb"]));
    assert_eq!(info["client_name#fr"], "Appli exemple");
    assert_eq!(info["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(info["grant_types"], json!(["authorization_code"]));
    assert_eq!(info["response_types"], json!(["code"]));
    assert_eq!(info["application_type"], "web");
    // Hekatekey's post-quantum default (OIDC Registration §2 says RS256; a
    // client that needs it registers it).
    assert_eq!(info["id_token_signed_response_alg"], "ML-DSA-65");
    assert_eq!(
        info["scope"], "openid reports:read",
        "unknown scopes dropped"
    );
    assert!(info.get("x_unknown_member").is_none());
    // Both management values, the URI fully qualified and https.
    let rat = info["registration_access_token"].as_str().unwrap();
    assert!(rat.starts_with("wsr_"));
    assert_eq!(
        info["registration_client_uri"],
        format!("{ISSUER}/oauth/register/{client_id}")
    );
    // An unknown or used-up initial access token is an RFC 6750 error.
    let (status, headers, body) = register(&app, Some("wsi_nope"), &web_client()).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_token");
    assert!(headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .contains("error=\"invalid_token\""));
    db.cleanup().await;
}

// req: rfc7591-3.2.2-a, rfc7591-3.2.2-c, rfc7591-3.2.2-d, oidc-registration-3.3-b, oidc-registration-7-a, rfc7591-3.2.2-b, oidc-registration-3.3-a
#[tokio::test(flavor = "multi_thread")]
async fn invalid_metadata_is_refused_with_the_rfc_7591_codes_and_nothing_is_kept() {
    let Some(db) = database("register_errors").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let token = initial_token(&app, &owner, &org, json!({})).await;
    for (body, code) in [
        (
            json!({"redirect_uris": ["http://evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (json!({}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["https://a.example/cb"], "jwks": {"keys": []},
                   "jwks_uri": "https://a.example/jwks"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": "magic"}),
            "invalid_client_metadata",
        ),
        (json!(["not", "an", "object"]), "invalid_client_metadata"),
    ] {
        let (status, _, error) = register(&app, Some(&token), &body).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(error["error"], code, "{body}");
        assert!(error["error_description"].as_str().unwrap().is_ascii());
    }
    // Wrong content type.
    let (status, _, error) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/register"))
            .bearer_auth(&token)
            .body("redirect_uris=x"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "invalid_client_metadata");
    // Nothing was registered.
    let (_, _, clients) =
        call(owner.get(app.url(&format!("/admin/organizations/{org}/clients")))).await;
    assert_eq!(clients, json!([]));
    db.cleanup().await;
}

// req: rfc7591-3.2.1-c, rfc7591-3.2.1-d, oidc-registration-3.2-f, oidc-registration-3.2-g, rfc7591-5-o
#[tokio::test(flavor = "multi_thread")]
async fn every_registration_gets_its_own_id_and_secret() {
    let Some(db) = database("register_unique").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let token = initial_token(&app, &owner, &org, json!({})).await;
    let mut ids = std::collections::HashSet::new();
    let mut secrets = std::collections::HashSet::new();
    for _ in 0..3 {
        let (status, _, info) = register(&app, Some(&token), &web_client()).await;
        assert_eq!(status, 201);
        assert!(ids.insert(info["client_id"].as_str().unwrap().to_string()));
        assert!(secrets.insert(info["client_secret"].as_str().unwrap().to_string()));
    }
    db.cleanup().await;
}

// req: rfc7591-3-d, oidc-registration-3-c, rfc7591-3-e, oidc-registration-3-d
#[tokio::test(flavor = "multi_thread")]
async fn open_registration_is_a_policy_and_is_rate_limited() {
    let Some(db) = database("register_open").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    testing::store_settings(
        &db,
        &json!({
            "issuer": ISSUER,
            "scopeCatalog": ["reports:read", "reports:write"],
            "clients": { "registration": {
                "policy": "open", "openRegistrationOrganization": org,
                "rateLimit": { "maxRequests": 2, "windowSeconds": 3600 }
            }}
        }),
    )
    .await;
    app.state.reload_settings().await.unwrap();
    let (status, _, info) = register(&app, None, &web_client()).await;
    assert_eq!(status, 201, "{info}");
    let (_, _, clients) =
        call(owner.get(app.url(&format!("/admin/organizations/{org}/clients")))).await;
    assert_eq!(clients[0]["source"], "dynamic");
    let (status, _, _) = register(&app, None, &web_client()).await;
    assert_eq!(status, 201);
    let (status, headers, body) = register(&app, None, &web_client()).await;
    assert_eq!(status, 429, "{body}");
    assert!(headers.contains_key("retry-after"));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn open_registration_refuses_non_interactive_grants() {
    let Some(db) = database("register_open_grants").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    testing::store_settings(
        &db,
        &json!({
            "issuer": ISSUER,
            "scopeCatalog": ["reports:read", "reports:write"],
            "clients": { "registration": {
                "policy": "open", "openRegistrationOrganization": org,
                "rateLimit": { "maxRequests": 20, "windowSeconds": 3600 }
            }}
        }),
    )
    .await;
    app.state.reload_settings().await.unwrap();

    // Anonymous open registration cannot mint client_credentials or jwt-bearer clients.
    for (case, body) in [
        (
            "client_credentials",
            json!({
                "client_name": "Anon Machine",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            }),
        ),
        (
            "jwt-bearer",
            json!({
                "client_name": "Anon Assertion",
                "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
                "response_types": [],
                "scope": "reports:read"
            }),
        ),
    ] {
        let (status, _, err) = register(&app, None, &body).await;
        assert_eq!(status, 400, "{case}: {err}");
        assert_eq!(err["error"], "invalid_client_metadata", "{case}: {err}");
    }

    // Nor can an open-registered authorization_code client escalate via PUT.
    let (status, _, info) = register(&app, None, &web_client()).await;
    assert_eq!(status, 201, "{info}");
    let id = info["client_id"].as_str().unwrap();
    let rat = info["registration_access_token"].as_str().unwrap();
    let uri = app.url(&format!("/oauth/register/{id}"));
    let (status, _, err) = call(with_token(rat).put(&uri).json(&json!({
        "client_id": id,
        "grant_types": ["client_credentials"],
        "response_types": [],
        "scope": "reports:read"
    })))
    .await;
    assert_eq!(status, 400, "{err}");
    assert_eq!(err["error"], "invalid_client_metadata", "{err}");

    // Switching the organization off open registration does not let an
    // existing dynamic client add non-interactive grants via PUT either.
    db.storage()
        .settings
        .put(
            SettingsScope::Organization(org.parse().unwrap()),
            &json!({ "registrationPolicy": "initial-access-token" }),
            None,
        )
        .await
        .unwrap();
    app.state.reload_settings().await.unwrap();
    assert_eq!(register(&app, None, &web_client()).await.0, 401);
    for grant in [
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ] {
        let (status, _, err) = call(with_token(rat).put(&uri).json(&json!({
            "client_id": id,
            "grant_types": [grant],
            "response_types": [],
            "scope": "reports:read"
        })))
        .await;
        assert_eq!(status, 400, "{grant}: {err}");
        assert_eq!(err["error"], "invalid_client_metadata", "{grant}: {err}");
    }

    // An administrator can still grant client_credentials via the admin route.
    let (status, _, updated) = call(
        owner
            .put(app.url(&format!("/admin/organizations/{org}/clients/{id}")))
            .json(&json!({
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            })),
    )
    .await;
    assert_eq!(status, 200, "{updated}");

    // With an initial access token, client_credentials registration still works,
    // and the client can update its own metadata while keeping that grant.
    let iat = initial_token(&app, &owner, &org, json!({})).await;
    let (status, _, machine) = register(
        &app,
        Some(&iat),
        &json!({
            "client_name": "Trusted Machine",
            "grant_types": ["client_credentials"],
            "response_types": [],
            "scope": "reports:read"
        }),
    )
    .await;
    assert_eq!(status, 201, "{machine}");
    let m_id = machine["client_id"].as_str().unwrap();
    let m_secret = machine["client_secret"].as_str().unwrap();
    let m_rat = machine["registration_access_token"].as_str().unwrap();
    let (status, _, kept) = call(
        with_token(m_rat)
            .put(app.url(&format!("/oauth/register/{m_id}")))
            .json(&json!({
                "client_id": m_id,
                "client_name": "Trusted Machine v2",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            })),
    )
    .await;
    assert_eq!(status, 200, "{kept}");
    let (status, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(m_id, Some(m_secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_can_disable_registration() {
    let Some(db) = database("register_disabled").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let token = initial_token(&app, &owner, &org, json!({})).await;
    db.storage()
        .settings
        .put(
            SettingsScope::Organization(org.parse().unwrap()),
            &json!({ "registrationPolicy": "disabled" }),
            None,
        )
        .await
        .unwrap();
    app.state.reload_settings().await.unwrap();
    let (status, _, body) = register(&app, Some(&token), &web_client()).await;
    assert_eq!(status, 403, "{body}");
    db.cleanup().await;
}

// req: rfc7591-2-q, rfc7591-3.1.1-b, rfc7591-3.2.1-i, rfc7591-5-l, rfc7591-2.3-a
#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_software_statement_wins_over_the_body() {
    let Some(db) = database("register_statement").await else {
        return;
    };
    let vendor = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let app = spawn(
        &db,
        json!({ "issuer": ISSUER, "clients": { "registration": {
            "softwareStatementIssuers": [{
                "issuer": "https://vendor.example",
                "jwks": {"keys": [vendor.public_jwk("v1").unwrap()]}
            }]
        }}}),
    )
    .await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let token = initial_token(&app, &owner, &org, json!({})).await;
    let statement = vendor
        .sign(
            &json!({"kid": "v1"}),
            &json!({"iss": "https://vendor.example", "software_id": "vendor-app",
                    "client_name": "Vendor App",
                    "redirect_uris": ["https://vendor.example/cb"]}),
        )
        .unwrap();
    let mut body = web_client();
    body["software_statement"] = json!(statement);
    let (status, _, info) = register(&app, Some(&token), &body).await;
    assert_eq!(status, 201, "{info}");
    assert_eq!(info["client_name"], "Vendor App");
    assert_eq!(info["redirect_uris"], json!(["https://vendor.example/cb"]));
    assert_eq!(info["software_id"], "vendor-app");
    assert_eq!(info["software_statement"], statement.as_str());

    let stranger = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let untrusted = stranger
        .sign(&json!({}), &json!({"iss": "https://someone.example"}))
        .unwrap();
    body["software_statement"] = json!(untrusted);
    let (status, _, error) = register(&app, Some(&token), &body).await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "unapproved_software_statement");
    body["software_statement"] = json!("not.a.jwt");
    let (_, _, error) = register(&app, Some(&token), &body).await;
    assert_eq!(error["error"], "invalid_software_statement");
    db.cleanup().await;
}

// req: oidc-registration-5-b, oidc-registration-5-c, oidc-registration-5-a
#[tokio::test(flavor = "multi_thread")]
async fn a_sector_identifier_is_fetched_and_must_list_every_redirect_uri() {
    let Some(db) = database("register_sector").await else {
        return;
    };
    let web = TestHttps::start().await;
    web.set(
        "/sector.json",
        Route::json(&json!([
            "https://a.example.com/cb",
            "https://b.example.com/cb"
        ])),
    );
    let app = spawn_with_fetcher(&db, issuer_patch(), web.fetcher()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let token = initial_token(&app, &owner, &org, json!({})).await;
    let body = json!({
        "redirect_uris": ["https://a.example.com/cb", "https://b.example.com/cb"],
        "subject_type": "pairwise",
        "sector_identifier_uri": web.url("/sector.json"),
    });
    let (status, _, info) = register(&app, Some(&token), &body).await;
    assert_eq!(status, 201, "{info}");
    assert_eq!(info["subject_type"], "pairwise");
    assert_eq!(web.hits("/sector.json"), 1);
    let mut unlisted = body.clone();
    unlisted["redirect_uris"] = json!(["https://a.example.com/cb", "https://c.example.com/cb"]);
    let (status, _, error) = register(&app, Some(&token), &unlisted).await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "invalid_redirect_uri");
    let mut missing = body.clone();
    missing["sector_identifier_uri"] = json!(web.url("/nothing.json"));
    let (status, _, error) = register(&app, Some(&token), &missing).await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "invalid_client_metadata");
    db.cleanup().await;
}

// req: oidc-registration-3-b, oidc-registration-4-c
#[tokio::test(flavor = "multi_thread")]
async fn the_registration_endpoints_answer_cors() {
    let Some(db) = database("register_cors").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let preflight = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, app.url("/oauth/register"))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    assert_eq!(preflight.headers()[ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert!(preflight.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap()
        .contains("authorization"));
    let (_, headers, _) = register(&app, None, &web_client()).await;
    assert_eq!(headers[ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let preflight = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, app.url("/oauth/register/wsc_x"))
        .send()
        .await
        .unwrap();
    assert_eq!(preflight.status(), 204);
    db.cleanup().await;
}

async fn registered(app: &App) -> (Value, reqwest::Client) {
    let (owner, org) = owner(app, "ada@example.com").await;
    let token = initial_token(app, &owner, &org, json!({})).await;
    let (status, _, info) = register(app, Some(&token), &web_client()).await;
    assert_eq!(status, 201);
    (info, owner)
}

fn with_token(token: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

// req: rfc7592-2-c, rfc7592-2.1-a, rfc7592-2.1-c, rfc7592-7-a, rfc7592-5-e, oidc-registration-4-b, oidc-registration-4.2-a, oidc-registration-4.3-a, oidc-registration-4.3-b, oidc-registration-4.3-c
#[tokio::test(flavor = "multi_thread")]
async fn a_client_reads_its_registration_with_its_registration_access_token() {
    let Some(db) = database("register_read").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (info, _) = registered(&app).await;
    let uri = info["registration_client_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER, &app.base);
    let rat = info["registration_access_token"].as_str().unwrap();
    // 256 random bits.
    assert!(rat.len() >= "wsr_".len() + 43);
    let (status, headers, read) = call(with_token(rat).get(&uri)).await;
    assert_eq!(status, 200, "{read}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(read["client_id"], info["client_id"]);
    assert_eq!(
        read["client_secret"], info["client_secret"],
        "the current secret"
    );
    assert_eq!(read["registration_access_token"], rat);
    assert_eq!(read["redirect_uris"], info["redirect_uris"]);
    assert_eq!(read["token_endpoint_auth_method"], "client_secret_basic");
    // Reading changes nothing.
    let (_, _, again) = call(with_token(rat).get(&uri)).await;
    assert_eq!(again, read);
    // Without the token: an RFC 6750 challenge.
    let (status, headers, _) = call(reqwest::Client::new().get(&uri)).await;
    assert_eq!(status, 401);
    assert!(headers.contains_key(WWW_AUTHENTICATE));
    db.cleanup().await;
}

// req: rfc7592-2.1-d, rfc7592-2.1-e, rfc7592-2.1-g, rfc7592-7-g, oidc-registration-4.1-d, oidc-registration-4.4-a, oidc-registration-4.4-b, oidc-registration-4.4-c, oidc-registration-4.4-d
#[tokio::test(flavor = "multi_thread")]
async fn the_configuration_endpoint_matches_the_token_to_the_client() {
    let Some(db) = database("register_scope").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (a, owner) = registered(&app).await;
    let org_token = {
        let (_, _, me) = call(owner.get(app.url("/auth/me"))).await;
        let org = me["organization"]["organizationId"]
            .as_str()
            .unwrap()
            .to_string();
        initial_token(&app, &owner, &org, json!({})).await
    };
    let (_, _, b) = register(&app, Some(&org_token), &web_client()).await;
    let a_rat = a["registration_access_token"].as_str().unwrap();
    let b_id = b["client_id"].as_str().unwrap();
    // A's token addressing B: forbidden, not "not found".
    let (status, _, error) =
        call(with_token(a_rat).get(app.url(&format!("/oauth/register/{b_id}")))).await;
    assert_eq!(status, 403, "{error}");
    // An invalid token: 401 invalid_token, for existing and unknown clients.
    for path in [
        format!("/oauth/register/{b_id}"),
        "/oauth/register/wsc_AAAAAAAAAAAAAAAAAAAAAA".to_string(),
    ] {
        let (status, headers, error) = call(with_token("wsr_forged").get(app.url(&path))).await;
        assert_eq!(status, 401);
        assert_eq!(error["error"], "invalid_token");
        assert!(headers[WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("invalid_token"));
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_clients_registration_is_an_administrators_to_change() {
    let Some(db) = database("register_disabled").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (info, _owner) = registered(&app).await;
    let id = info["client_id"].as_str().unwrap();
    let api = with_token(info["registration_access_token"].as_str().unwrap());
    let url = app.url(&format!("/oauth/register/{id}"));
    let mut replacement = web_client();
    replacement["client_id"] = json!(id);
    let clients = db.storage().oauth_clients;
    clients.set_enabled(id, false).await.unwrap();
    for request in [
        api.get(&url),
        api.put(&url).json(&replacement),
        api.delete(&url),
    ] {
        let (status, _, error) = call(request).await;
        assert_eq!(status, 403, "{error}");
        assert_eq!(error["error"], "access_denied");
    }
    clients.set_enabled(id, true).await.unwrap();
    let (status, _, read) = call(api.get(&url)).await;
    assert_eq!(status, 200, "{read}");
    db.cleanup().await;
}

// req: rfc7592-5-a, rfc7592-2.2-a, rfc7592-2.2-b, rfc7592-2.2-c, rfc7592-2.2-e, rfc7592-2.2-f, rfc7592-2.2-g, rfc7592-2.2-h, rfc7592-2.2-i, rfc7592-2.2-j, rfc7592-2.2-k, rfc7592-2.2-l, rfc7592-2.2-m
#[tokio::test(flavor = "multi_thread")]
async fn an_update_replaces_the_registration() {
    let Some(db) = database("register_update").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (info, owner) = registered(&app).await;
    let id = info["client_id"].as_str().unwrap();
    let rat = info["registration_access_token"].as_str().unwrap();
    let secret = info["client_secret"].as_str().unwrap();
    let uri = app.url(&format!("/oauth/register/{id}"));
    let client = with_token(rat);

    // Replacement: client_name and scope omitted, so they are gone;
    // defaults come back.
    let (status, _, updated) = call(client.put(&uri).json(&json!({
        "client_id": id, "client_secret": secret,
        "redirect_uris": ["https://app.example.com/new-cb"],
        "grant_types": ["authorization_code", "refresh_token"],
    })))
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["client_id"], id);
    assert_eq!(
        updated["redirect_uris"],
        json!(["https://app.example.com/new-cb"])
    );
    assert!(updated.get("client_name").is_none());
    assert!(updated.get("client_name#fr").is_none());
    assert!(updated.get("scope").is_none());
    assert_eq!(updated["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(updated["client_secret"], secret, "the secret is unchanged");
    assert_eq!(updated["registration_access_token"], rat);

    for (body, why) in [
        (
            json!({"redirect_uris": ["https://app.example.com/cb"]}),
            "no client_id",
        ),
        (
            json!({"client_id": "wsc_other", "redirect_uris": ["https://app.example.com/cb"]}),
            "other client_id",
        ),
        (
            json!({"client_id": id, "client_secret": "chosen-by-me", "redirect_uris": ["https://app.example.com/cb"]}),
            "self-chosen secret",
        ),
        (
            json!({"client_id": id, "registration_access_token": rat, "redirect_uris": ["https://app.example.com/cb"]}),
            "server-assigned field",
        ),
        (
            json!({"client_id": id, "client_id_issued_at": 1, "redirect_uris": ["https://app.example.com/cb"]}),
            "server-assigned field",
        ),
        (
            json!({"client_id": id, "redirect_uris": ["http://evil.example/cb"]}),
            "invalid redirect",
        ),
    ] {
        let (status, _, error) = call(client.put(&uri).json(&body)).await;
        assert_eq!(status, 400, "{why}: {error}");
    }
    // Wrong token, and another client's token.
    let (status, _, _) = call(
        with_token("wsr_forged")
            .put(&uri)
            .json(&json!({"client_id": id})),
    )
    .await;
    assert_eq!(status, 401);
    let (_, _, me) = call(owner.get(app.url("/auth/me"))).await;
    let org = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let token = initial_token(&app, &owner, &org, json!({})).await;
    let (_, _, other) = register(&app, Some(&token), &web_client()).await;
    let (status, _, _) = call(
        with_token(other["registration_access_token"].as_str().unwrap())
            .put(&uri)
            .json(&json!({"client_id": id, "redirect_uris": ["https://app.example.com/cb"]})),
    )
    .await;
    assert_eq!(status, 403);
    // Switching to a public client removes the secret.
    let (status, _, public) = call(client.put(&uri).json(&json!({
        "client_id": id, "redirect_uris": ["https://app.example.com/cb"],
        "token_endpoint_auth_method": "none"
    })))
    .await;
    assert_eq!(status, 200, "{public}");
    assert!(public.get("client_secret").is_none());
    assert!(public.get("client_secret_expires_at").is_none());
    db.cleanup().await;
}

// req: rfc7592-2.1-f, rfc7592-2.3-a, rfc7592-2.3-c, rfc7592-2.3-e, rfc7592-2.3-f, rfc7592-2.3-g, rfc7592-5-f, rfc7592-5-g, rfc7592-2-b, rfc7592-2.3-b
#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_client_invalidates_everything_about_it() {
    let Some(db) = database("register_delete").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let iat = initial_token(&app, &owner, &org, json!({})).await;
    let (status, _, info) = register(
        &app,
        Some(&iat),
        &json!({
            "client_name": "Machine App",
            "grant_types": ["client_credentials"],
            "response_types": [],
            "scope": "reports:read"
        }),
    )
    .await;
    assert_eq!(status, 201, "{info}");
    let id = info["client_id"].as_str().unwrap();
    let secret = info["client_secret"].as_str().unwrap();
    let rat = info["registration_access_token"].as_str().unwrap();
    let uri = app.url(&format!("/oauth/register/{id}"));

    // Mint a client-credentials token first.
    let (status, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(id, Some(secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let access = token["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        call(with_token(&access).get(app.url("/reports"))).await.0,
        200
    );

    // Unsupported method.
    let (status, _, _) = call(with_token(rat).patch(&uri).json(&json!({}))).await;
    assert_eq!(status, 405);
    // Another client's token cannot delete it.
    let token = initial_token(&app, &owner, &org, json!({})).await;
    let (_, _, other) = register(&app, Some(&token), &web_client()).await;
    let (status, _, _) =
        call(with_token(other["registration_access_token"].as_str().unwrap()).delete(&uri)).await;
    assert_eq!(status, 403);

    let response = with_token(rat).delete(&uri).send().await.unwrap();
    assert_eq!(response.status(), 204);
    // The registration access token, the client id, its secret and its
    // tokens are all dead.
    let (status, _, error) = call(with_token(rat).get(&uri)).await;
    assert_eq!(status, 401);
    assert_eq!(error["error"], "invalid_token");
    let (status, _, _) = call(with_token(rat).delete(&uri)).await;
    assert_eq!(status, 401);
    let (status, _, error) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(id, Some(secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(error["error"], "invalid_client");
    assert_eq!(
        call(with_token(&access).get(app.url("/reports"))).await.0,
        401
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn initial_access_tokens_expire_and_can_be_single_use_or_revoked() {
    let Some(db) = database("register_iat").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let once = initial_token(&app, &owner, &org, json!({"maxUses": 1})).await;
    assert_eq!(register(&app, Some(&once), &web_client()).await.0, 201);
    assert_eq!(register(&app, Some(&once), &web_client()).await.0, 401);
    let revocable = initial_token(&app, &owner, &org, json!({"expiresInSeconds": 600})).await;
    let (_, _, list) =
        call(owner.get(app.url(&format!("/admin/organizations/{org}/initial-access-tokens"))))
            .await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert!(list[0].get("token").is_none(), "never listed");
    let id = list[0]["tokenId"].as_str().unwrap();
    let response = owner
        .delete(app.url(&format!(
            "/admin/organizations/{org}/initial-access-tokens/{id}"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert_eq!(register(&app, Some(&revocable), &web_client()).await.0, 401);
    let (status, _, _) = call(
        owner
            .post(app.url(&format!("/admin/organizations/{org}/initial-access-tokens")))
            .json(&json!({"expiresInSeconds": 5})),
    )
    .await;
    assert_eq!(status, 400);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn administrators_manage_clients_and_every_change_is_audited() {
    let Some(db) = database("clients_admin").await else {
        return;
    };
    let app = spawn(&db, issuer_patch()).await;
    let (owner, org) = owner(&app, "ada@example.com").await;
    let base = app.url(&format!("/admin/organizations/{org}/clients"));
    let (status, _, created) = call(owner.post(&base).json(&json!({
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code", "client_credentials"],
        "scope": "reports:read", "client_name": "Admin App"
    })))
    .await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["source"], "admin");
    let id = created["clientId"].as_str().unwrap();
    let secret = created["clientSecret"].as_str().unwrap().to_string();
    assert_eq!(created["metadata"]["client_name"], "Admin App");
    // Shown once.
    let (_, _, read) = call(owner.get(format!("{base}/{id}"))).await;
    assert!(read.get("clientSecret").is_none());
    assert_eq!(read["hasSecret"], true);

    // The secret works; rotation replaces it.
    let credentials = |secret: String| {
        let id = id.to_string();
        let url = app.url("/oauth/token");
        async move {
            call(
                reqwest::Client::new()
                    .post(url)
                    .basic_auth(id, Some(secret))
                    .form(&[("grant_type", "client_credentials")]),
            )
            .await
            .0
        }
    };
    assert_eq!(credentials(secret.clone()).await, 200);
    let (status, _, rotated) = call(owner.post(format!("{base}/{id}/rotate-secret"))).await;
    assert_eq!(status, 200, "{rotated}");
    let new_secret = rotated["clientSecret"].as_str().unwrap().to_string();
    assert_ne!(new_secret, secret);
    assert_eq!(credentials(secret).await, 401);
    assert_eq!(credentials(new_secret).await, 200);

    // Replace and delete.
    let (status, _, updated) = call(owner.put(format!("{base}/{id}")).json(&json!({
        "redirect_uris": ["https://app.example.com/cb2"], "client_name": "Renamed"
    })))
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["metadata"]["client_name"], "Renamed");
    let (status, _, error) = call(owner.put(format!("{base}/{id}")).json(&json!({
        "redirect_uris": ["http://evil.example/cb"]
    })))
    .await;
    assert_eq!(status, 400);
    assert_eq!(error["error"], "invalid_redirect_uri");
    assert_eq!(
        owner
            .delete(format!("{base}/{id}"))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(call(owner.get(format!("{base}/{id}"))).await.0, 404);

    let (_, _, page) = call(owner.get(app.url("/organizations/current/audit-events"))).await;
    let types: Vec<&str> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .filter(|t| t.starts_with("client_"))
        .collect();
    assert_eq!(
        types,
        [
            "client_deleted",
            "client_updated",
            "client_secret_rotated",
            "client_created"
        ]
    );

    // Someone outside the organization sees nothing; a plain member is
    // refused.
    let (outsider, _) = self::owner(&app, "eve@example.com").await;
    assert_eq!(call(outsider.get(&base)).await.0, 404);
    let (status, _, invite) = call(
        owner
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "bob@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201, "{invite}");
    let member = browser();
    let (status, _, _) = call(
        member
            .post(app.url(&format!(
                "/invitations/{}/accept",
                invite["token"].as_str().unwrap()
            )))
            .json(&json!({ "password": PASSWORD, "displayName": "Bob" })),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(call(member.get(&base)).await.0, 403);
    db.cleanup().await;
}
