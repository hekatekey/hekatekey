//! OAuth clients using the server over real HTTP: every client
//! authentication method at the token, introspection and revocation
//! endpoints (RFC 6749 §2.3, RFC 7523, OpenID Connect Core §9); the
//! metadata document; client ID metadata documents fetched from a local
//! HTTPS server; request objects (RFC 9101); the JWT-bearer grant with
//! account linking and the ID-JAG profile; pairwise subjects. Skipped
//! without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use chrono::Utc;
use hekatekey_identity::audit::{AuditEventType, AuditQuery};
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::request_object::JarError;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_server::clients::lookup_client;
use hekatekey_server::clients::request_object::verify_authorization_request;
use reqwest::header::{HeaderMap, WWW_AUTHENTICATE};
use serde_json::{json, Value};
use testing::tls::{Route, TestHttps};
use testing::{isolated_pool, spawn, spawn_with_fetcher, App};
use uuid::Uuid;

const ISSUER: &str = "https://issuer.example.test";
const TOKEN_ENDPOINT: &str = "https://issuer.example.test/oauth/token";
const PASSWORD: &str = "correct horse battery staple";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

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

fn bearer(token: &str) -> reqwest::Client {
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

struct Owner {
    client: reqwest::Client,
    org: String,
    email: String,
    user_id: String,
}

async fn owner(app: &App, email: &str) -> Owner {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let (status, _, me) = call(
        client
            .post(app.url("/auth/signup"))
            .json(&json!({ "email": email, "password": PASSWORD, "organizationName": "Acme" })),
    )
    .await;
    assert_eq!(status, 201, "{me}");
    Owner {
        client,
        org: me["organization"]["organizationId"]
            .as_str()
            .unwrap()
            .to_string(),
        email: email.to_string(),
        user_id: me["user"]["userId"].as_str().unwrap().to_string(),
    }
}

/// Creates a client through the admin API; returns (client_id, secret).
async fn create_client(app: &App, owner: &Owner, metadata: Value) -> (String, Option<String>) {
    let (status, _, created) = call(
        owner
            .client
            .post(app.url(&format!("/admin/organizations/{}/clients", owner.org)))
            .json(&metadata),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    (
        created["clientId"].as_str().unwrap().to_string(),
        created["clientSecret"].as_str().map(str::to_string),
    )
}

fn service(method: &str) -> Value {
    json!({
        "grant_types": ["client_credentials"], "response_types": [],
        "scope": "reports:read", "token_endpoint_auth_method": method
    })
}

fn assertion_claims(client_id: &str, aud: Value) -> Value {
    let now = Utc::now().timestamp();
    json!({"iss": client_id, "sub": client_id, "aud": aud, "iat": now,
           "exp": now + 60, "jti": Uuid::new_v4().to_string()})
}

async fn token_with_assertion(app: &App, assertion: &str) -> (u16, Value) {
    let (status, _, body) = call(reqwest::Client::new().post(app.url("/oauth/token")).form(&[
        ("grant_type", "client_credentials"),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion),
    ]))
    .await;
    (status, body)
}

fn issuer_patch() -> Value {
    json!({ "issuer": ISSUER })
}

// req: rfc7523-2.2-b, rfc7523-3-a, rfc7523-3.2-a, rfc7523-3.2-b, oidc-registration-2-ae, rfc8414-2-j
#[tokio::test(flavor = "multi_thread")]
async fn private_key_jwt_authenticates_with_registered_keys() {
    let Some((pool, db)) = isolated_pool("auth_pkjwt").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let rsa = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let mut metadata = service("private_key_jwt");
    let ec = JwsSigningKey::generate_ec(JwsAlgorithm::Es512).unwrap();
    metadata["jwks"] = json!({
        "keys": [rsa.public_jwk("rsa-1").unwrap(), ec.public_jwk("ec-1").unwrap()]
    });
    let (id, secret) = create_client(&app, &owner, metadata).await;
    assert!(secret.is_none(), "no secret for private_key_jwt");
    let claims = assertion_claims(&id, json!(ISSUER));
    let jwt = ec.sign(&json!({"kid": "ec-1"}), &claims).unwrap();
    let (status, body) = token_with_assertion(&app, &jwt).await;
    assert_eq!(status, 200, "{body}");

    for aud in [
        json!(TOKEN_ENDPOINT),
        json!(ISSUER),
        json!([ISSUER, "https://x"]),
    ] {
        let jwt = rsa
            .sign(
                &json!({"kid": "rsa-1"}),
                &assertion_claims(&id, aud.clone()),
            )
            .unwrap();
        let (status, body) = token_with_assertion(&app, &jwt).await;
        assert_eq!(status, 200, "{aud}: {body}");
        assert_eq!(body["scope"], "reports:read");
        // The token is honoured, with the client's registered scopes.
        let access = body["access_token"].as_str().unwrap();
        assert_eq!(call(bearer(access).get(app.url("/reports"))).await.0, 200);
        assert_eq!(call(bearer(access).post(app.url("/reports"))).await.0, 403);
    }
    // The URL of another endpoint is no audience here.
    for path in ["/oauth/par", "/oauth/bc-authorize"] {
        let aud = json!(format!("{ISSUER}{path}"));
        let claims = assertion_claims(&id, aud);
        let jwt = rsa.sign(&json!({"kid": "rsa-1"}), &claims).unwrap();
        let (status, body) = token_with_assertion(&app, &jwt).await;
        assert_eq!(status, 401, "{path}: {body}");
    }
    // Wrong audience: invalid_client, with a description.
    let jwt = rsa
        .sign(
            &json!({"kid": "rsa-1"}),
            &assertion_claims(&id, json!("https://other.example")),
        )
        .unwrap();
    let (status, body) = token_with_assertion(&app, &jwt).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_client");
    assert!(body["error_description"].as_str().unwrap().contains("aud"));
    // A key the client never registered.
    let other = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let jwt = other
        .sign(&json!({}), &assertion_claims(&id, json!(ISSUER)))
        .unwrap();
    assert_eq!(token_with_assertion(&app, &jwt).await.0, 401);
    db.cleanup().await;
}

// req: rfc7523-3-m, rfc7523-3-a
#[tokio::test(flavor = "multi_thread")]
async fn a_client_assertion_is_accepted_once() {
    let Some((pool, db)) = isolated_pool("auth_replay").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let key = JwsSigningKey::generate_ed25519().unwrap();
    let mut metadata = service("private_key_jwt");
    metadata["jwks"] = json!({"keys": [key.public_jwk("ed").unwrap()]});
    let (id, _) = create_client(&app, &owner, metadata).await;
    let jwt = key
        .sign(
            &json!({"kid": "ed"}),
            &assertion_claims(&id, json!(TOKEN_ENDPOINT)),
        )
        .unwrap();
    assert_eq!(token_with_assertion(&app, &jwt).await.0, 200);
    let (status, body) = token_with_assertion(&app, &jwt).await;
    assert_eq!(status, 401);
    assert!(body["error_description"]
        .as_str()
        .unwrap()
        .contains("already used"));
    db.cleanup().await;
}

// req: oidc-registration-2-ad
#[tokio::test(flavor = "multi_thread")]
async fn client_secret_jwt_uses_the_secret_and_the_registered_algorithm() {
    let Some((pool, db)) = isolated_pool("auth_csjwt").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let mut metadata = service("client_secret_jwt");
    metadata["token_endpoint_auth_signing_alg"] = json!("HS512");
    let (id, secret) = create_client(&app, &owner, metadata).await;
    let secret = secret.expect("a secret for client_secret_jwt");
    let hs512 = JwsSigningKey::hmac(JwsAlgorithm::Hs512, secret.as_bytes());
    let jwt = hs512
        .sign(&json!({}), &assertion_claims(&id, json!(TOKEN_ENDPOINT)))
        .unwrap();
    let (status, body) = token_with_assertion(&app, &jwt).await;
    assert_eq!(status, 200, "{body}");
    // HS256 is not the registered algorithm.
    let hs256 = JwsSigningKey::hmac(JwsAlgorithm::Hs256, secret.as_bytes());
    let jwt = hs256
        .sign(&json!({}), &assertion_claims(&id, json!(TOKEN_ENDPOINT)))
        .unwrap();
    assert_eq!(token_with_assertion(&app, &jwt).await.0, 401);
    // The wrong secret.
    let wrong = JwsSigningKey::hmac(JwsAlgorithm::Hs512, b"not the secret at all, not at all");
    let jwt = wrong
        .sign(&json!({}), &assertion_claims(&id, json!(TOKEN_ENDPOINT)))
        .unwrap();
    assert_eq!(token_with_assertion(&app, &jwt).await.0, 401);
    // The secret itself is never accepted in place of the JWT.
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&id, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 401);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_authenticate_only_by_the_registered_method() {
    let Some((pool, db)) = isolated_pool("auth_secrets").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (basic_id, basic_secret) =
        create_client(&app, &owner, service("client_secret_basic")).await;
    let basic_secret = basic_secret.unwrap();
    let (post_id, post_secret) = create_client(&app, &owner, service("client_secret_post")).await;
    let post_secret = post_secret.unwrap();
    let token = || reqwest::Client::new().post(app.url("/oauth/token"));

    assert_eq!(
        call(
            token()
                .basic_auth(&basic_id, Some(&basic_secret))
                .form(&[("grant_type", "client_credentials")])
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call(token().form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &post_id),
            ("client_secret", &post_secret)
        ]))
        .await
        .0,
        200
    );
    // Crossed methods, a wrong secret, and two methods at once.
    let (status, headers, body) = call(token().form(&[
        ("grant_type", "client_credentials"),
        ("client_id", &basic_id),
        ("client_secret", &basic_secret),
    ]))
    .await;
    assert_eq!(status, 401, "{body}");
    assert!(!headers.contains_key(WWW_AUTHENTICATE));
    let (status, headers, body) = call(
        token()
            .basic_auth(&basic_id, Some("wrong"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_client");
    assert!(headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .starts_with("Basic"));
    let (status, _, body) = call(token().basic_auth(&post_id, Some(&post_secret)).form(&[
        ("grant_type", "client_credentials"),
        ("client_secret", &post_secret),
    ]))
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request");
    // Asking for more than registered.
    let (status, _, body) = call(token().basic_auth(&basic_id, Some(&basic_secret)).form(&[
        ("grant_type", "client_credentials"),
        ("scope", "reports:write"),
    ]))
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_scope");
    // An unregistered grant.
    let (status, _, body) = call(
        token()
            .basic_auth(&basic_id, Some(&basic_secret))
            .form(&[("grant_type", "refresh_token"), ("refresh_token", "x")]),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unauthorized_client");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn oauth_clients_introspect_and_revoke_their_organizations_tokens() {
    let Some((pool, db)) = isolated_pool("auth_introspect").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (id, secret) = create_client(&app, &owner, service("client_secret_basic")).await;
    let secret = secret.unwrap();
    let (_, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&id, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    let access = token["access_token"].as_str().unwrap();
    let (status, _, info) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .basic_auth(&id, Some(&secret))
            .form(&[("token", access)]),
    )
    .await;
    assert_eq!(status, 200, "{info}");
    assert_eq!(info["active"], true);
    assert_eq!(info["client_id"], id.as_str());
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .basic_auth(&id, Some(&secret))
            .form(&[("token", access)]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(call(bearer(access).get(app.url("/reports"))).await.0, 401);
    // A public client may revoke but not introspect.
    let (public_id, _) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://app.example.com/cb"], "token_endpoint_auth_method": "none"}),
    )
    .await;
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .form(&[("token", "whatever"), ("client_id", public_id.as_str())]),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .form(&[("token", access), ("client_id", public_id.as_str())]),
    )
    .await;
    assert_eq!(status, 401);
    db.cleanup().await;
}

// req: rfc8414-2-i, rfc8414-2-k, rfc8414-2-l, rfc8414-2-m, rfc8414-2-n, rfc8414-2-o, cimd-6-a, rfc9101-4-d, rfc9101-10.5-a
#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_document_advertises_client_features() {
    let Some((pool, db)) = isolated_pool("auth_discovery").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let (status, _, doc) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(status, 200);
    assert_eq!(
        doc["registration_endpoint"],
        format!("{ISSUER}/oauth/register")
    );
    for field in [
        "token_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
    ] {
        let methods = doc[field].as_array().unwrap();
        assert!(methods.contains(&json!("private_key_jwt")), "{field}");
        assert!(methods.contains(&json!("client_secret_jwt")), "{field}");
    }
    for field in [
        "token_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
        "request_object_signing_alg_values_supported",
    ] {
        let algs = doc[field].as_array().unwrap();
        assert!(algs.contains(&json!("RS256")), "{field}");
        assert!(
            algs.contains(&json!("PS256"))
                && algs.contains(&json!("ES256"))
                && algs.contains(&json!("EdDSA"))
        );
        assert!(!algs.contains(&json!("none")), "{field}");
    }
    assert_eq!(doc["client_id_metadata_document_supported"], false);
    assert_eq!(doc["request_parameter_supported"], true);
    assert_eq!(doc["request_uri_parameter_supported"], true);
    assert_eq!(doc["require_request_uri_registration"], true);
    assert_eq!(doc["require_signed_request_object"], false);
    assert_eq!(
        doc["subject_types_supported"],
        json!(["public", "pairwise"])
    );
    assert!(doc["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!(JWT_BEARER)));
    assert_eq!(
        doc["authorization_grant_profiles_supported"],
        json!(["urn:ietf:params:oauth:grant-profile:id-jag"])
    );
    // Enabling metadata documents is advertised.
    testing::store_settings(
        &pool,
        &json!({"issuer": ISSUER, "clients": {"metadataDocuments": {"enabled": true}}}),
    )
    .await;
    app.state.reload_settings().await.unwrap();
    let (_, _, doc) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(doc["client_id_metadata_document_supported"], true);
    db.cleanup().await;
}

// ── client ID metadata documents ─────────────────────────────────────────

fn cimd_settings() -> Value {
    json!({ "issuer": ISSUER, "clients": { "metadataDocuments": { "enabled": true } } })
}

fn document(url: &str) -> Value {
    json!({ "client_id": url, "client_name": "Doc App",
            "redirect_uris": ["https://app.example.com/cb"] })
}

async fn revoke_as(app: &App, client_id: &str) -> (u16, Value) {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .form(&[("token", "anything"), ("client_id", client_id)]),
    )
    .await;
    (status, body)
}

// req: cimd-5-a, cimd-5.2-a, cimd-5.2-b, cimd-9.1-a, cimd-4-a
#[tokio::test(flavor = "multi_thread")]
async fn a_metadata_document_client_is_fetched_validated_and_cached() {
    let Some((pool, db)) = isolated_pool("cimd_fetch").await else {
        return;
    };
    let web = TestHttps::start().await;
    let url = web.url("/client.json");
    web.set(
        "/client.json",
        Route::json(&document(&url)).with_header("cache-control", "max-age=600"),
    );
    let app = spawn_with_fetcher(&pool, cimd_settings(), web.fetcher()).await;
    let (status, body) = revoke_as(&app, &url).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(revoke_as(&app, &url).await.0, 200);
    assert_eq!(web.hits("/client.json"), 1, "cached per max-age");
    let client = lookup_client(&app.state, &url, None).await.unwrap();
    assert_eq!(client.client_id, url);
    assert_eq!(client.display_name(None), "Doc App");
    assert!(client.redirect_uri_matches("https://app.example.com/cb"));

    // no-store: fetched every time.
    let other = web.url("/nostore.json");
    web.set(
        "/nostore.json",
        Route::json(&document(&other)).with_header("cache-control", "no-store"),
    );
    assert_eq!(revoke_as(&app, &other).await.0, 200);
    assert_eq!(revoke_as(&app, &other).await.0, 200);
    assert_eq!(web.hits("/nostore.json"), 2);
    db.cleanup().await;
}

/// CORS on a client endpoint uses the client the endpoint authenticated:
/// the document is fetched once per request, and a rate-limited request
/// fetches nothing and is not readable cross-origin.
#[tokio::test(flavor = "multi_thread")]
async fn cors_never_fetches_a_metadata_document_for_a_refused_request() {
    let Some((pool, db)) = isolated_pool("cimd_cors").await else {
        return;
    };
    let web = TestHttps::start().await;
    let url = web.url("/client.json");
    web.set(
        "/client.json",
        Route::json(&document(&url)).with_header("cache-control", "no-store"),
    );
    let mut settings = cimd_settings();
    settings["oauthRateLimit"] = json!({ "maxRequests": 2, "windowSeconds": 300 });
    let app = spawn_with_fetcher(&pool, settings, web.fetcher()).await;
    let revoke = || {
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .header("origin", "https://app.example.com")
            .form(&[("token", "anything"), ("client_id", url.as_str())])
    };
    for expected_hits in [1, 2] {
        let (status, headers, body) = call(revoke()).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );
        assert_eq!(
            web.hits("/client.json"),
            expected_hits,
            "one fetch per request"
        );
    }
    let (status, headers, _) = call(revoke()).await;
    assert_eq!(status, 429);
    assert!(headers.get("access-control-allow-origin").is_none());
    assert_eq!(
        web.hits("/client.json"),
        2,
        "nothing fetched for a refused request"
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_metadata_documents_sector_must_list_its_redirect_uris() {
    let Some((pool, db)) = isolated_pool("cimd_sector").await else {
        return;
    };
    let web = TestHttps::start().await;
    let app = spawn_with_fetcher(&pool, cimd_settings(), web.fetcher()).await;
    let url = web.url("/client.json");
    let mut metadata = document(&url);
    metadata["subject_type"] = json!("pairwise");
    metadata["sector_identifier_uri"] = json!(web.url("/sector.json"));
    web.set("/client.json", Route::json(&metadata));

    let (status, body) = revoke_as(&app, &url).await;
    assert_eq!(status, 401, "nothing at the sector's URI: {body}");
    web.set(
        "/sector.json",
        Route::json(&json!(["https://other.example.com/cb"])),
    );
    let (status, body) = revoke_as(&app, &url).await;
    assert_eq!(status, 401, "another client's sector: {body}");
    web.set(
        "/sector.json",
        Route::json(&json!([
            "https://other.example.com/cb",
            "https://app.example.com/cb"
        ])),
    );
    let (status, body) = revoke_as(&app, &url).await;
    assert_eq!(status, 200, "{body}");
    db.cleanup().await;
}

// req: cimd-5-b
#[tokio::test(flavor = "multi_thread")]
async fn a_cached_document_is_fetched_again_once_it_expires() {
    let Some((pool, db)) = isolated_pool("cimd_refetch").await else {
        return;
    };
    let web = TestHttps::start().await;
    let url = web.url("/client.json");
    web.set(
        "/client.json",
        Route::json(&document(&url)).with_header("cache-control", "max-age=1"),
    );
    let app = spawn_with_fetcher(
        &pool,
        json!({ "issuer": ISSUER, "clients": { "metadataDocuments": {
            "enabled": true, "cacheMinSeconds": 0, "cacheMaxSeconds": 1, "cacheDefaultSeconds": 1
        }}}),
        web.fetcher(),
    )
    .await;
    assert_eq!(revoke_as(&app, &url).await.0, 200);
    assert_eq!(revoke_as(&app, &url).await.0, 200);
    assert_eq!(web.hits("/client.json"), 1);
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    // The client changed its document meanwhile: the new one is used.
    let mut changed = document(&url);
    changed["client_name"] = json!("Renamed App");
    web.set("/client.json", Route::json(&changed));
    assert_eq!(revoke_as(&app, &url).await.0, 200);
    assert_eq!(web.hits("/client.json"), 2);
    let client = lookup_client(&app.state, &url, None).await.unwrap();
    assert_eq!(client.display_name(None), "Renamed App");
    db.cleanup().await;
}

// req: cimd-4-b, cimd-5-d, cimd-5.1-a, cimd-5.2-c, cimd-5.2-d, cimd-5-e, cimd-4-a
#[tokio::test(flavor = "multi_thread")]
async fn failed_or_invalid_documents_are_refused_and_never_cached() {
    let Some((pool, db)) = isolated_pool("cimd_errors").await else {
        return;
    };
    let web = TestHttps::start().await;
    let app = spawn_with_fetcher(&pool, cimd_settings(), web.fetcher()).await;
    let url = web.url("/later.json");
    // 404 first: refused, and not cached.
    let (status, body) = revoke_as(&app, &url).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_client");
    web.set("/later.json", Route::json(&document(&url)));
    assert_eq!(revoke_as(&app, &url).await.0, 200);

    // A document naming another client_id: refused, not cached.
    let wrong = web.url("/wrong.json");
    web.set(
        "/wrong.json",
        Route::json(&document(&web.url("/other.json"))).with_header("cache-control", "max-age=600"),
    );
    assert_eq!(revoke_as(&app, &wrong).await.0, 401);
    web.set("/wrong.json", Route::json(&document(&wrong)));
    assert_eq!(revoke_as(&app, &wrong).await.0, 200);

    // A redirect is not followed.
    let moved = web.url("/moved.json");
    web.set(
        "/moved.json",
        Route::json(&json!({}))
            .status(301)
            .with_header("location", &url),
    );
    assert_eq!(revoke_as(&app, &moved).await.0, 401);
    // Too big.
    let big = web.url("/big.json");
    let mut padded = document(&big);
    padded["client_name"] = json!("x".repeat(6000));
    web.set("/big.json", Route::json(&padded));
    assert_eq!(revoke_as(&app, &big).await.0, 401);
    // A shared-secret method.
    let secretive = web.url("/secret.json");
    let mut doc = document(&secretive);
    doc["token_endpoint_auth_method"] = json!("client_secret_basic");
    web.set("/secret.json", Route::json(&doc));
    assert_eq!(revoke_as(&app, &secretive).await.0, 401);
    db.cleanup().await;
}

// req: cimd-8.2-a, cimd-8.2-b
#[tokio::test(flavor = "multi_thread")]
async fn a_metadata_document_client_can_use_private_key_jwt_with_its_jwks_uri() {
    let Some((pool, db)) = isolated_pool("cimd_pkjwt").await else {
        return;
    };
    let web = TestHttps::start().await;
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    web.set(
        "/jwks.json",
        Route::json(&json!({"keys": [key.public_jwk("k1").unwrap()]})),
    );
    let url = web.url("/confidential.json");
    let mut doc = document(&url);
    doc["token_endpoint_auth_method"] = json!("private_key_jwt");
    doc["jwks_uri"] = json!(web.url("/jwks.json"));
    web.set("/confidential.json", Route::json(&doc));
    let app = spawn_with_fetcher(&pool, cimd_settings(), web.fetcher()).await;
    // Declared confidential: client_id alone is not enough.
    assert_eq!(revoke_as(&app, &url).await.0, 401);
    let jwt = key
        .sign(
            &json!({"kid": "k1"}),
            &assertion_claims(&url, json!(ISSUER)),
        )
        .unwrap();
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .form(&[
                ("token", "anything"),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", jwt.as_str()),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // No organization: no client credentials.
    let jwt = key
        .sign(
            &json!({"kid": "k1"}),
            &assertion_claims(&url, json!(ISSUER)),
        )
        .unwrap();
    let (status, body) = token_with_assertion(&app, &jwt).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "unauthorized_client");
    db.cleanup().await;
}

// req: cimd-8.6-a, cimd-8.6-c
#[tokio::test(flavor = "multi_thread")]
async fn metadata_documents_obey_the_domain_policy_and_never_reach_loopback_in_production() {
    let Some((pool, db)) = isolated_pool("cimd_policy").await else {
        return;
    };
    let web = TestHttps::start().await;
    let url = web.url("/client.json");
    web.set("/client.json", Route::json(&document(&url)));
    // Disabled by default.
    let app = spawn_with_fetcher(&pool, issuer_patch(), web.fetcher()).await;
    assert_eq!(revoke_as(&app, &url).await.0, 401);
    // Denied host.
    testing::store_settings(
        &pool,
        &json!({"issuer": ISSUER, "clients": {"metadataDocuments": {"enabled": true, "deniedDomains": ["localhost"]}}}),
    )
    .await;
    app.state.reload_settings().await.unwrap();
    assert_eq!(revoke_as(&app, &url).await.0, 401);
    assert_eq!(web.hits("/client.json"), 0, "never fetched");
    // The production fetcher refuses the loopback address.
    let production = spawn(&pool, cimd_settings()).await;
    assert_eq!(revoke_as(&production, &url).await.0, 401);
    assert_eq!(web.hits("/client.json"), 0);
    db.cleanup().await;
}

// ── request objects ──────────────────────────────────────────────────────

// req: rfc9101-5.2.3-a, rfc9101-7-a, rfc9101-5.2-a, rfc9101-10.2-a, rfc9101-6.2-a, rfc9101-6.2-c, rfc9101-11.2.1-a
#[tokio::test(flavor = "multi_thread")]
async fn request_objects_by_value_and_by_registered_reference() {
    let Some((pool, db)) = isolated_pool("jar").await else {
        return;
    };
    let web = TestHttps::start().await;
    let app = spawn_with_fetcher(&pool, issuer_patch(), web.fetcher()).await;
    let owner = owner(&app, "ada@example.com").await;
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Ps256, &test_rsa_pkcs8()).unwrap();
    let (id, _) = create_client(
        &app,
        &owner,
        json!({
            "redirect_uris": ["https://app.example.com/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": {"keys": [key.public_jwk("ro").unwrap()]},
            "request_object_signing_alg": "PS256",
            "request_uris": [web.url("/ro.jwt")],
        }),
    )
    .await;
    let client = lookup_client(&app.state, &id, None).await.unwrap();
    let object = |jti: &str| {
        key.sign(
            &json!({"kid": "ro", "typ": "oauth-authz-req+jwt"}),
            &json!({"iss": id, "aud": ISSUER, "client_id": id, "response_type": "code",
                    "scope": "openid", "redirect_uri": "https://app.example.com/cb",
                    "exp": Utc::now().timestamp() + 60, "jti": jti}),
        )
        .unwrap()
    };
    // By value.
    let params =
        verify_authorization_request(&app.state, &client, Some(&id), Some(&object("a")), None)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(params.get("response_type").as_deref(), Some("code"));
    // Replayed.
    let err =
        verify_authorization_request(&app.state, &client, Some(&id), Some(&object("a")), None)
            .await
            .unwrap_err();
    assert_eq!(err.code(), "invalid_request_object");
    // Excessive lifetime and jti without exp are refused.
    let too_long = key
        .sign(
            &json!({"kid": "ro", "typ": "oauth-authz-req+jwt"}),
            &json!({"iss": id, "aud": ISSUER, "client_id": id, "response_type": "code",
                    "scope": "openid", "redirect_uri": "https://app.example.com/cb",
                    "exp": Utc::now().timestamp() + 7200, "jti": "too-long"}),
        )
        .unwrap();
    let err = verify_authorization_request(&app.state, &client, Some(&id), Some(&too_long), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_request_object");
    let jti_no_exp = key
        .sign(
            &json!({"kid": "ro", "typ": "oauth-authz-req+jwt"}),
            &json!({"iss": id, "aud": ISSUER, "client_id": id, "response_type": "code",
                    "scope": "openid", "redirect_uri": "https://app.example.com/cb",
                    "jti": "no-exp"}),
        )
        .unwrap();
    let err = verify_authorization_request(&app.state, &client, Some(&id), Some(&jti_no_exp), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_request_object");
    // By reference, fetched with GET from the registered URI.
    let mut route = Route::json(&json!({}));
    route.headers = vec![(
        "content-type".into(),
        "application/oauth-authz-req+jwt".into(),
    )];
    route.body = object("b").into_bytes();
    web.set("/ro.jwt", route);
    let params = verify_authorization_request(
        &app.state,
        &client,
        Some(&id),
        None,
        Some(&web.url("/ro.jwt")),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(params.get("scope").as_deref(), Some("openid"));
    assert_eq!(web.hits("/ro.jwt"), 1);
    // An unregistered, a non-https and a failing request_uri.
    for uri in [
        web.url("/elsewhere.jwt"),
        format!("http://localhost:{}/ro.jwt", web.port),
    ] {
        let err = verify_authorization_request(&app.state, &client, Some(&id), None, Some(&uri))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_request_uri", "{uri}");
    }
    assert_eq!(web.hits("/elsewhere.jwt"), 0, "never fetched");
    web.set("/ro.jwt", Route::json(&json!({})).status(500));
    let err = verify_authorization_request(
        &app.state,
        &client,
        Some(&id),
        None,
        Some(&web.url("/ro.jwt")),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), "invalid_request_uri");
    // A plain request is still fine for this client...
    assert!(
        verify_authorization_request(&app.state, &client, Some(&id), None, None)
            .await
            .unwrap()
            .is_none()
    );
    // ...and an object for another client is not.
    let err = verify_authorization_request(
        &app.state,
        &client,
        Some("wsc_other"),
        Some(&object("c")),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, JarError::InvalidRequest(_)));
    db.cleanup().await;
}

// req: rfc9101-10.5-b, rfc9101-10.5-d
#[tokio::test(flavor = "multi_thread")]
async fn signed_request_objects_can_be_required_per_client_or_server() {
    let Some((pool, db)) = isolated_pool("jar_required").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (strict, _) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://app.example.com/cb"], "require_signed_request_object": true}),
    )
    .await;
    let (plain, _) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://app.example.com/cb"]}),
    )
    .await;
    let strict = lookup_client(&app.state, &strict, None).await.unwrap();
    let plain_client = lookup_client(&app.state, &plain, None).await.unwrap();
    assert!(
        verify_authorization_request(&app.state, &strict, Some(&strict.client_id), None, None)
            .await
            .is_err()
    );
    assert!(
        verify_authorization_request(&app.state, &plain_client, Some(&plain), None, None)
            .await
            .unwrap()
            .is_none()
    );
    testing::store_settings(
        &pool,
        &json!({"issuer": ISSUER, "clients": {"requestObjects": {"requireSigned": true}}}),
    )
    .await;
    app.state.reload_settings().await.unwrap();
    assert!(
        verify_authorization_request(&app.state, &plain_client, Some(&plain), None, None)
            .await
            .is_err()
    );
    let (_, _, doc) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(doc["require_signed_request_object"], true);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_secret_jwt_client_signs_request_objects_with_its_secret() {
    let Some((pool, db)) = isolated_pool("jar_hmac").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (id, secret) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://app.example.com/cb"],
               "token_endpoint_auth_method": "client_secret_jwt"}),
    )
    .await;
    let client = lookup_client(&app.state, &id, None).await.unwrap();
    let object = JwsSigningKey::hmac(JwsAlgorithm::Hs256, secret.unwrap().as_bytes())
        .sign(
            &json!({}),
            &json!({"client_id": id, "response_type": "code"}),
        )
        .unwrap();
    let params = verify_authorization_request(&app.state, &client, Some(&id), Some(&object), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(params.get("response_type").as_deref(), Some("code"));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_secret_signs_no_request_object() {
    let Some((pool, db)) = isolated_pool("jar_expired").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (id, secret) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://app.example.com/cb"],
               "token_endpoint_auth_method": "client_secret_jwt"}),
    )
    .await;
    let object = JwsSigningKey::hmac(JwsAlgorithm::Hs256, secret.unwrap().as_bytes())
        .sign(
            &json!({}),
            &json!({"client_id": id, "response_type": "code"}),
        )
        .unwrap();
    let mut client = lookup_client(&app.state, &id, None).await.unwrap();
    let mut verified = Vec::new();
    for lifetime in [60, -60] {
        client.secret_expires_at = Some(Utc::now() + chrono::Duration::seconds(lifetime));
        let answer =
            verify_authorization_request(&app.state, &client, Some(&id), Some(&object), None).await;
        verified.push(answer.map(|_| ()).map_err(|e| e.code().to_string()));
    }
    assert_eq!(verified, [Ok(()), Err("invalid_request_object".into())]);
    db.cleanup().await;
}

// ── the JWT-bearer grant ─────────────────────────────────────────────────

async fn trust_issuer(pool: &sqlx::PgPool, app: &App, org: &str, issuer: Value) {
    hekatekey_postgres::PgSettingsStore::new(pool.clone())
        .put(
            hekatekey_postgres::SettingsScope::Organization(org.parse().unwrap()),
            &json!({ "jwtBearerIssuers": [issuer] }),
            None,
        )
        .await
        .unwrap();
    app.state.reload_settings().await.unwrap();
}

fn grant_claims(sub: &str, email: Option<&str>) -> Value {
    let now = Utc::now().timestamp();
    let mut claims = json!({"iss": "https://idp.example", "sub": sub, "aud": ISSUER,
                            "iat": now, "exp": now + 120, "jti": Uuid::new_v4().to_string()});
    if let Some(email) = email {
        claims["email"] = json!(email);
        claims["email_verified"] = json!(true);
    }
    claims
}

async fn jwt_grant(app: &App, id: &str, secret: &str, assertion: &str) -> (u16, Value) {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(id, Some(secret))
            .form(&[("grant_type", JWT_BEARER), ("assertion", assertion)]),
    )
    .await;
    (status, body)
}

// req: rfc7523-2.1-b, rfc7523-3-a, rfc7523-3.1-a, rfc7523-3.1-b, rfc7523-3.1-c, rfc7523-2.1-a
#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_assertion_becomes_a_user_token() {
    let Some((pool, db)) = isolated_pool("jwt_bearer").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let idp = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    trust_issuer(
        &pool,
        &app,
        &owner.org,
        json!({"issuer": "https://idp.example", "jwks": {"keys": [idp.public_jwk("idp").unwrap()]}}),
    )
    .await;
    let (id, secret) = create_client(
        &app,
        &owner,
        json!({"grant_types": [JWT_BEARER], "response_types": []}),
    )
    .await;
    let secret = secret.unwrap();
    // Linked by verified email the first time...
    let assertion = idp
        .sign(
            &json!({"kid": "idp"}),
            &grant_claims("idp-user-1", Some(&owner.email)),
        )
        .unwrap();
    let (status, body) = jwt_grant(&app, &id, &secret, &assertion).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("refresh_token").is_none());
    let access = body["access_token"].as_str().unwrap();
    let (_, _, who) = call(bearer(access).get(app.url("/whoami"))).await;
    assert_eq!(who["kind"], "user");
    assert_eq!(who["userId"], owner.user_id.as_str());
    // ...by subject afterwards, with no email at all.
    let assertion = idp
        .sign(&json!({"kid": "idp"}), &grant_claims("idp-user-1", None))
        .unwrap();
    assert_eq!(jwt_grant(&app, &id, &secret, &assertion).await.0, 200);
    // Not before they did what the organization demands of them.
    let demand = |sql: &'static str| sqlx::query(sql).execute(&pool);
    demand(
        "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
         SELECT org_id, user_id, 'UPDATE_PROFILE' FROM hekatekey_memberships",
    )
    .await
    .unwrap();
    let early = idp
        .sign(&json!({"kid": "idp"}), &grant_claims("idp-user-1", None))
        .unwrap();
    let (status, body) = jwt_grant(&app, &id, &secret, &early).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error_description"], "Account is not fully set up");
    demand("DELETE FROM hekatekey_member_required_actions")
        .await
        .unwrap();
    // Replay, unknown subject, untrusted issuer, bad client credentials.
    let (status, body) = jwt_grant(&app, &id, &secret, &assertion).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
    assert!(body["error_description"].as_str().is_some());
    let unknown = idp
        .sign(
            &json!({"kid": "idp"}),
            &grant_claims("idp-user-2", Some("nobody@example.com")),
        )
        .unwrap();
    assert_eq!(
        jwt_grant(&app, &id, &secret, &unknown).await.1["error"],
        "invalid_grant"
    );
    let mut foreign = grant_claims("idp-user-1", None);
    foreign["iss"] = json!("https://evil.example");
    let foreign = idp.sign(&json!({"kid": "idp"}), &foreign).unwrap();
    assert_eq!(
        jwt_grant(&app, &id, &secret, &foreign).await.1["error"],
        "invalid_grant"
    );
    let fresh = idp
        .sign(&json!({"kid": "idp"}), &grant_claims("idp-user-1", None))
        .unwrap();
    let (status, body) = jwt_grant(&app, &id, "wrong secret", &fresh).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_client");
    let (status, body) = jwt_grant(&app, &id, &secret, &format!("{fresh} {fresh}")).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&id, Some(&secret))
            .form(&[("grant_type", JWT_BEARER)]),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_request");
    // A client not registered for the grant.
    let (other_id, other_secret) =
        create_client(&app, &owner, service("client_secret_basic")).await;
    let (status, body) = jwt_grant(&app, &other_id, &other_secret.unwrap(), &fresh).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unauthorized_client");
    db.cleanup().await;
}

/// The links of SAML providers left those of the JWT grant issuers: an issuer
/// that has a provider's name starts again, under its own rules.
#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_named_like_a_saml_provider_links_again() {
    let Some((pool, db)) = isolated_pool("jwt_same_name").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let ada = owner(&app, "ada@example.com").await;
    let bob = owner(&app, "bob@example.com").await;
    let (org, ada_id): (Uuid, Uuid) = (ada.org.parse().unwrap(), ada.user_id.parse().unwrap());
    let bob_id: Uuid = bob.user_id.parse().unwrap();
    let storage = app.state.storage();
    storage
        .orgs
        .add_member(org, bob_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let idp = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let issuer = json!({"issuer": "https://idp.example",
                        "jwks": {"keys": [idp.public_jwk("idp").unwrap()]}});
    trust_issuer(&pool, &app, &ada.org, issuer).await;
    let metadata = json!({"grant_types": [JWT_BEARER], "response_types": []});
    let (id, secret) = create_client(&app, &ada, metadata).await;
    let secret = secret.unwrap();

    // As before the migration: `user-1` is Ada's.
    sqlx::query(
        "INSERT INTO hekatekey_saml_identity_providers \
            (id, org_id, alias, display_name, entity_id, sso_url, x509_certs_pem) \
         VALUES ($1, $2, 'corp', 'Corp', 'https://idp.example', 'https://idp.example/sso', '{one}')",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();
    let links = &storage.federated_identities;
    links
        .link(org, "https://idp.example", "user-1", ada_id)
        .await
        .unwrap();
    sqlx::query(
        "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%\\_saml\\_providers'",
    )
    .execute(&pool)
    .await
    .unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();

    let present = async |email| {
        let assertion = idp
            .sign(&json!({"kid": "idp"}), &grant_claims("user-1", email))
            .unwrap();
        jwt_grant(&app, &id, &secret, &assertion).await
    };
    // The subject alone names nobody, not Ada either.
    let (status, body) = present(None).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
    // The account whose verified email it presents, now and from then on.
    for email in [Some("bob@example.com"), None] {
        let (status, body) = present(email).await;
        assert_eq!(status, 200, "{body}");
        let token = body["access_token"].as_str().unwrap();
        let (_, _, who) = call(bearer(token).get(app.url("/whoami"))).await;
        assert_eq!(who["userId"], bob.user_id.as_str());
    }
    db.cleanup().await;
}

/// An organization whose clients present its own issuer's assertions.
struct Grants<'a> {
    app: &'a App,
    idp: JwsSigningKey,
    client: (String, String),
}

impl Grants<'_> {
    async fn trusted<'a>(app: &'a App, pool: &sqlx::PgPool, owner: &Owner) -> Grants<'a> {
        let idp = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let keys = json!({"keys": [idp.public_jwk("idp").unwrap()]});
        let issuer = json!({"issuer": "https://idp.example", "jwks": keys});
        trust_issuer(pool, app, &owner.org, issuer).await;
        let metadata = json!({"grant_types": [JWT_BEARER], "response_types": [],
                              "scope": "realm-admin reports:read"});
        let (id, secret) = create_client(app, owner, metadata).await;
        Grants {
            app,
            idp,
            client: (id, secret.unwrap()),
        }
    }

    async fn present(&self, claims: &Value) -> (u16, Value) {
        let assertion = self.idp.sign(&json!({"kid": "idp"}), claims).unwrap();
        jwt_grant(self.app, &self.client.0, &self.client.1, &assertion).await
    }

    /// Why the assertion of `sub`, with this verified email, is refused.
    async fn refused(&self, sub: &str, email: Option<&str>) -> String {
        let (status, body) = self.present(&grant_claims(sub, email)).await;
        assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
        body["error_description"].as_str().unwrap().to_string()
    }
}

/// Another account's owner, now also a member of `org`.
async fn colleague(app: &App, org: &str, email: &str) -> Uuid {
    let user_id = owner(app, email).await.user_id.parse().unwrap();
    app.state
        .storage()
        .orgs
        .add_member(
            org.parse().unwrap(),
            user_id,
            Role::Admin,
            MemberStatus::Active,
        )
        .await
        .unwrap();
    user_id
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_links_only_a_member_by_a_verified_email() {
    let Some((pool, db)) = isolated_pool("jwt_linking").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let acme = owner(&app, "ada@example.com").await;
    let grants = Grants::trusted(&app, &pool, &acme).await;
    let org: Uuid = acme.org.parse().unwrap();
    let links = &app.state.storage().federated_identities;

    // An account of another organization only.
    owner(&app, "eve@example.com").await;
    let why = grants.refused("eve", Some("eve@example.com")).await;
    assert!(why.contains("no member"), "{why}");

    // An email the issuer did not verify, or does not say it did.
    let bob = colleague(&app, &acme.org, "bob@example.com").await;
    for verified in [json!(false), Value::Null] {
        let mut claims = grant_claims("bob", Some("bob@example.com"));
        claims["email_verified"] = verified;
        let (status, body) = grants.present(&claims).await;
        assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
    }

    // A platform operator, member or not.
    let ops = colleague(&app, &acme.org, "ops@example.com").await;
    let admin = &app.state.storage().admin;
    admin.grant_platform_admin(ops).await.unwrap();
    let why = grants.refused("ops", Some("ops@example.com")).await;
    assert!(why.contains("operator"), "{why}");

    for subject in ["eve", "bob", "ops"] {
        let link = links.find(org, "https://idp.example", subject).await;
        assert_eq!(link.unwrap(), None, "{subject}");
    }

    // Bob's own verified email links him.
    let claims = grant_claims("bob", Some("Bob@example.com"));
    let (status, body) = grants.present(&claims).await;
    assert_eq!(status, 200, "{body}");
    let link = links.find(org, "https://idp.example", "bob").await;
    assert_eq!(link.unwrap(), Some(bob));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assertions_scope_is_the_most_its_token_has() {
    let Some((pool, db)) = isolated_pool("jwt_scope").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let acme = owner(&app, "ada@example.com").await;
    let grants = Grants::trusted(&app, &pool, &acme).await;
    let metadata = json!({"grant_types": [JWT_BEARER], "response_types": [],
                          "scope": "reports:read reports:write"});
    let (id, secret) = create_client(&app, &acme, metadata).await;
    let secret = secret.unwrap();

    let both = "reports:read reports:write";
    for (vouched, requested, issued) in [
        (None, None, Some(both)),
        (None, Some("reports:write"), Some("reports:write")),
        (Some("reports:read"), None, Some("reports:read")),
        (
            Some("reports:read"),
            Some("reports:read"),
            Some("reports:read"),
        ),
        (Some(both), Some("reports:write"), Some("reports:write")),
        (Some("reports:read"), Some("reports:write"), None),
        (Some("reports:read"), Some(both), None),
        (Some(""), None, Some("")),
        (Some(""), Some("reports:read"), None),
    ] {
        let mut claims = grant_claims("ada", Some(&acme.email));
        if let Some(scope) = vouched {
            claims["scope"] = json!(scope);
        }
        let assertion = grants.idp.sign(&json!({"kid": "idp"}), &claims).unwrap();
        let mut form = vec![("grant_type", JWT_BEARER), ("assertion", &assertion)];
        form.extend(requested.map(|scope| ("scope", scope)));
        let request = reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&id, Some(&secret))
            .form(&form);
        let (status, _, body) = call(request).await;
        let case = format!("{vouched:?}, {requested:?}: {body}");
        match issued {
            Some(scope) => {
                assert_eq!(status, 200, "{case}");
                assert_eq!(body["scope"], scope, "{case}");
            }
            None => assert_eq!((status, &body["error"]), (400, &json!("invalid_scope"))),
        }
    }
    // At a realm's endpoint too, where the client scopes are added.
    let slug = acme.client.put(app.url("/organizations/current/slug"));
    let (status, _, body) = call(slug.json(&json!({ "slug": "acme" }))).await;
    assert_eq!(status, 200, "{body}");
    for (requested, issued) in [(None, true), (Some("reports:write"), false)] {
        let mut claims = grant_claims("ada", Some(&acme.email));
        claims["aud"] = json!(format!("{ISSUER}/realms/acme"));
        claims["scope"] = json!("reports:read");
        let assertion = grants.idp.sign(&json!({"kid": "idp"}), &claims).unwrap();
        let mut form = vec![("grant_type", JWT_BEARER), ("assertion", &assertion)];
        form.extend(requested.map(|scope| ("scope", scope)));
        let request = reqwest::Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(&id, Some(&secret))
            .form(&form);
        let (status, _, body) = call(request).await;
        if issued {
            assert_eq!(status, 200, "{body}");
            let scopes = body["scope"].as_str().unwrap().split(' ');
            let api: Vec<&str> = scopes.filter(|name| name.contains(':')).collect();
            assert_eq!(api, ["reports:read"], "{body}");
        } else {
            assert_eq!((status, &body["error"]), (400, &json!("invalid_scope")));
        }
    }
    // A `scope` that is not a string is not an absent one.
    let mut claims = grant_claims("ada", Some(&acme.email));
    claims["scope"] = json!(["reports:read"]);
    let assertion = grants.idp.sign(&json!({"kid": "idp"}), &claims).unwrap();
    let request = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .basic_auth(&id, Some(&secret))
        .form(&[("grant_type", JWT_BEARER), ("assertion", &assertion)]);
    let (status, _, body) = call(request).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_issuers_word_operates_nothing() {
    let Some((pool, db)) = isolated_pool("jwt_operator").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({
            "issuer": ISSUER,
            "scopeCatalog": ["reports:read", "reports:write", "realm-admin"],
            "roleScopes": { "admin": ["realm-admin"] }
        }),
    )
    .await;
    let acme = owner(&app, "ada@example.com").await;
    owner(&app, "eve@example.com").await;
    let grants = Grants::trusted(&app, &pool, &acme).await;
    let bob = colleague(&app, &acme.org, "bob@example.com").await;
    let mut claims = grant_claims("bob", Some("bob@example.com"));
    claims["scope"] = json!("realm-admin");
    let (status, body) = grants.present(&claims).await;
    assert_eq!(status, 200, "{body}");
    let token = bearer(body["access_token"].as_str().unwrap());
    let realms = || async {
        let (status, _, realms) = call(token.get(app.url("/admin/realms"))).await;
        assert_eq!(status, 200, "{realms}");
        realms.as_array().unwrap().len()
    };
    assert_eq!(realms().await, 1);

    // He becomes an operator: the token reaches no further, and the linked
    // subject gets no new one.
    let admin = &app.state.storage().admin;
    admin.grant_platform_admin(bob).await.unwrap();
    assert_eq!(realms().await, 1);
    let why = grants.refused("bob", None).await;
    assert!(why.contains("operator"), "{why}");
    db.cleanup().await;
}

/// The accounts that this organization's audit log says `event` happened to,
/// with the details that say why.
async fn audited(app: &App, org: &str, event: AuditEventType) -> Vec<(Option<Uuid>, Value)> {
    let query = AuditQuery {
        org_id: Some(org.parse().unwrap()),
        user_id: None,
        event_type: Some(event),
        since: None,
        until: None,
        limit: None,
        cursor: None,
    };
    let page = app.state.storage().audit.list(&query).await.unwrap();
    let events = page.events.into_iter();
    events.map(|e| (e.actor_user_id, e.metadata)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_leaves_a_trace() {
    let Some((pool, db)) = isolated_pool("jwt_audit").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let acme = owner(&app, "ada@example.com").await;
    let grants = Grants::trusted(&app, &pool, &acme).await;
    let bob = colleague(&app, &acme.org, "bob@example.com").await;
    let of_grant = json!({"issuer": "https://idp.example", "subject": "bob",
                          "clientId": grants.client.0});
    for email in [Some("bob@example.com"), None] {
        let (status, body) = grants.present(&grant_claims("bob", email)).await;
        assert_eq!(status, 200, "{body}");
    }
    let links = audited(&app, &acme.org, AuditEventType::BrokerIdentityLinked).await;
    assert_eq!(links, [(Some(bob), of_grant.clone())]);
    let mut tokens = audited(&app, &acme.org, AuditEventType::TokenIssued).await;
    tokens.retain(|(_, details)| details["grant"] == JWT_BEARER);
    assert_eq!(tokens.len(), 2);
    for (user, details) in tokens {
        assert_eq!(user, Some(bob));
        for name in ["issuer", "subject", "clientId"] {
            assert_eq!(details[name], of_grant[name], "{name}");
        }
    }

    // As Keycloak names them.
    let slug = acme.client.put(app.url("/organizations/current/slug"));
    let (status, _, body) = call(slug.json(&json!({ "slug": "acme" }))).await;
    assert_eq!(status, 200, "{body}");
    for (name, count) in [
        ("IDENTITY_PROVIDER_LINK_ACCOUNT", 1),
        ("JWT_AUTHORIZATION_GRANT", 2),
    ] {
        let events = app.url(&format!("/admin/realms/acme/events?type={name}"));
        let (status, _, events) = call(acme.client.get(events)).await;
        assert_eq!(status, 200, "{events}");
        let events = events.as_array().unwrap();
        assert_eq!(events.len(), count, "{name}");
        assert!(events.iter().all(|e| e["userId"] == json!(bob)));
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_does_not_get_a_locked_account_in() {
    let Some((pool, db)) = isolated_pool("jwt_locked").await else {
        return;
    };
    let lockout = json!({"maxFailures": 2, "lockSeconds": 3600, "windowSeconds": 3600});
    let app = spawn(&pool, json!({"issuer": ISSUER, "lockout": lockout})).await;
    let acme = owner(&app, "ada@example.com").await;
    let grants = Grants::trusted(&app, &pool, &acme).await;
    colleague(&app, &acme.org, "bob@example.com").await;
    let claims = || grant_claims("bob", Some("bob@example.com"));
    assert_eq!(grants.present(&claims()).await.0, 200);

    let wrong = json!({"email": "bob@example.com", "password": "wrong"});
    for _ in 0..2 {
        let login = reqwest::Client::new().post(app.url("/auth/login"));
        assert_eq!(call(login.json(&wrong)).await.0, 401);
    }
    let why = grants.refused("bob", None).await;
    assert!(why.contains("locked"), "{why}");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_id_jag_from_a_remote_key_set_must_name_the_presenting_client() {
    let Some((pool, db)) = isolated_pool("id_jag").await else {
        return;
    };
    let web = TestHttps::start().await;
    let idp = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    web.set(
        "/idp/jwks",
        Route::json(&json!({"keys": [idp.public_jwk("r1").unwrap()]})),
    );
    let app = spawn_with_fetcher(&pool, issuer_patch(), web.fetcher()).await;
    let owner = owner(&app, "ada@example.com").await;
    trust_issuer(
        &pool,
        &app,
        &owner.org,
        json!({"issuer": "https://idp.example", "jwksUri": web.url("/idp/jwks")}),
    )
    .await;
    let (id, secret) = create_client(
        &app,
        &owner,
        json!({"grant_types": [JWT_BEARER], "response_types": []}),
    )
    .await;
    let secret = secret.unwrap();
    let jag = |client_id: &str| {
        let mut claims = grant_claims("idp-user-1", Some(&owner.email));
        claims["client_id"] = json!(client_id);
        idp.sign(&json!({"kid": "r1", "typ": "oauth-id-jag+jwt"}), &claims)
            .unwrap()
    };
    let (status, body) = jwt_grant(&app, &id, &secret, &jag(&id)).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = jwt_grant(&app, &id, &secret, &jag("wsc_someone_else")).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_grant");
    assert_eq!(web.hits("/idp/jwks"), 1, "the key set is cached");
    db.cleanup().await;
}

// ── subjects ─────────────────────────────────────────────────────────────

// req: oidc-registration-2-q
#[tokio::test(flavor = "multi_thread")]
async fn pairwise_subjects_survive_a_restart() {
    let Some((pool, db)) = isolated_pool("subjects").await else {
        return;
    };
    let app = spawn(&pool, issuer_patch()).await;
    let owner = owner(&app, "ada@example.com").await;
    let (id, _) = create_client(
        &app,
        &owner,
        json!({"redirect_uris": ["https://rp.example.com/cb"], "subject_type": "pairwise"}),
    )
    .await;
    let client = lookup_client(&app.state, &id, None).await.unwrap();
    let user: Uuid = owner.user_id.parse().unwrap();
    let first = app
        .state
        .oauth_clients()
        .subject_resolver()
        .await
        .unwrap()
        .subject_for(&client, user);
    assert_ne!(first, owner.user_id);
    let restarted =
        hekatekey_server::HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()));
    let again = restarted
        .oauth_clients()
        .subject_resolver()
        .await
        .unwrap()
        .subject_for(&client, user);
    assert_eq!(first, again);
    db.cleanup().await;
}
