//! End-to-end PostgreSQL tests for OIDC Upstream Identity Brokering (#52).
//!
//! Spins up a real local Axum mock upstream OIDC IdP over TLS (signing real
//! ES256 ID tokens + publishing JWKS and `.well-known/openid-configuration`)
//! alongside a real HekateKey server backed by an isolated scratch PostgreSQL
//! database, testing:
//!
//! - Admin CRUD (`/organizations/current/identity-providers` & Keycloak Admin
//!   API `/admin/realms/{realm}/identity-provider/instances`)
//! - Envelope-encrypted `client_secret` at rest (never plaintext in PostgreSQL)
//! - Full login -> callback -> JIT user creation -> session cookie -> `/auth/me`
//! - Verified-email account linking vs. unverified-email link refusal
//! - `nonce` mismatch rejection, `state` mismatch rejection, replay rejection
//! - Hosted `/login` Zero-JS social login buttons & `kc_idp_hint` direct redirect
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use hekatekey_identity::authorization::s256_challenge;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::seal::RootKey;
use hekatekey_server::clients::fetch::SafeFetcher;
use hekatekey_server::testing::{merged_settings, store_settings};
use hekatekey_server::{router, HekatekeyState};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use reqwest::redirect::Policy;
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Row};
use uuid::Uuid;

// ── scratch PostgreSQL database ──────────────────────────────────────────

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts.clone().connect().await.expect("admin connect");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

// ── local Axum HTTPS mock upstream OIDC IdP ──────────────────────────────

#[derive(Clone)]
struct MockUserSpec {
    sub: String,
    email: String,
    email_verified: bool,
    name: String,
    override_nonce: Option<String>,
}

#[derive(Clone)]
struct IssuedCode {
    client_id: String,
    redirect_uri: String,
    nonce: Option<String>,
    code_challenge: Option<String>,
}

struct MockIdpInner {
    issuer: String,
    expected_secret: String,
    signing_key: JwsSigningKey,
    kid: String,
    next_user: Mutex<MockUserSpec>,
    codes: Mutex<HashMap<String, IssuedCode>>,
    last_token_form: Mutex<Option<HashMap<String, String>>>,
}

#[derive(Clone)]
struct MockUpstreamIdp {
    inner: Arc<MockIdpInner>,
    ca_der: Vec<u8>,
}

impl MockUpstreamIdp {
    async fn start(expected_secret: &str) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "mock-oidc-ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let issuer = format!("https://localhost:{port}");

        let signing_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let inner = Arc::new(MockIdpInner {
            issuer,
            expected_secret: expected_secret.to_string(),
            signing_key,
            kid: "upstream-es256-1".to_string(),
            next_user: Mutex::new(MockUserSpec {
                sub: "upstream-sub-1".to_string(),
                email: "jit.user@example.com".to_string(),
                email_verified: true,
                name: "JIT User".to_string(),
                override_nonce: None,
            }),
            codes: Mutex::new(HashMap::new()),
            last_token_form: Mutex::new(None),
        });

        let app = Router::new()
            .route("/.well-known/openid-configuration", get(mock_discovery))
            .route("/jwks", get(mock_jwks))
            .route("/authorize", get(mock_authorize))
            .route("/token", post(mock_token))
            .with_state(inner.clone());

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = TowerToHyperService::new(app);
                    let _ = ConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        MockUpstreamIdp {
            inner,
            ca_der: ca.der().to_vec(),
        }
    }

    fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    fn fetcher(&self) -> Arc<SafeFetcher> {
        Arc::new(SafeFetcher::for_tests(&self.ca_der, true))
    }

    fn set_next_user(&self, spec: MockUserSpec) {
        *self.inner.next_user.lock().unwrap() = spec;
    }

    fn last_token_form(&self) -> Option<HashMap<String, String>> {
        self.inner.last_token_form.lock().unwrap().clone()
    }

    /// Simulate the user approving at the upstream `/authorize` endpoint:
    /// validates query params and returns `(redirect_uri_with_code_and_state)`.
    fn simulate_authorize_redirect(&self, upstream_auth_url: &str) -> String {
        let parsed = url::Url::parse(upstream_auth_url).expect("valid upstream authorize URL");
        let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
        assert_eq!(
            params.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let state = params.get("state").expect("state param").clone();
        let redirect_uri = params.get("redirect_uri").expect("redirect_uri").clone();
        let code = format!("code_{}", Uuid::new_v4().simple());
        self.inner.codes.lock().unwrap().insert(
            code.clone(),
            IssuedCode {
                client_id: params.get("client_id").cloned().unwrap_or_default(),
                redirect_uri: redirect_uri.clone(),
                nonce: params.get("nonce").cloned(),
                code_challenge: params.get("code_challenge").cloned(),
            },
        );
        let mut cb = url::Url::parse(&redirect_uri).unwrap();
        cb.query_pairs_mut()
            .append_pair("code", &code)
            .append_pair("state", &state);
        cb.into()
    }
}

async fn mock_discovery(State(idp): State<Arc<MockIdpInner>>) -> Json<Value> {
    Json(json!({
        "issuer": idp.issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
    }))
}

async fn mock_jwks(State(idp): State<Arc<MockIdpInner>>) -> Json<Value> {
    let jwk = idp.signing_key.public_jwk(&idp.kid).unwrap();
    Json(json!({ "keys": [jwk] }))
}

async fn mock_authorize(
    State(idp): State<Arc<MockIdpInner>>,
    Query(params): Query<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    let code = format!("code_{}", Uuid::new_v4().simple());
    idp.codes.lock().unwrap().insert(
        code.clone(),
        IssuedCode {
            client_id: params.get("client_id").cloned().unwrap_or_default(),
            redirect_uri: params.get("redirect_uri").cloned().unwrap_or_default(),
            nonce: params.get("nonce").cloned(),
            code_challenge: params.get("code_challenge").cloned(),
        },
    );
    (StatusCode::OK, Json(json!({ "code": code })))
}

async fn mock_token(
    State(idp): State<Arc<MockIdpInner>>,
    body: String,
) -> (StatusCode, Json<Value>) {
    let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    *idp.last_token_form.lock().unwrap() = Some(form.clone());

    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        );
    }
    if form.get("client_secret").map(String::as_str) != Some(idp.expected_secret.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        );
    }
    let Some(code) = form.get("code") else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request" })),
        );
    };
    let Some(issued) = idp.codes.lock().unwrap().remove(code) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        );
    };
    if form.get("client_id").map(String::as_str) != Some(issued.client_id.as_str())
        || form.get("redirect_uri").map(String::as_str) != Some(issued.redirect_uri.as_str())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        );
    }
    // Verify PKCE S256!
    if let Some(expected_challenge) = &issued.code_challenge {
        let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
        if s256_challenge(verifier) != *expected_challenge {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant", "error_description": "pkce mismatch" })),
            );
        }
    }

    let user = idp.next_user.lock().unwrap().clone();
    let nonce = user.override_nonce.or(issued.nonce);
    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": idp.issuer,
        "sub": user.sub,
        "aud": issued.client_id,
        "exp": now + 300,
        "iat": now,
        "email": user.email,
        "email_verified": user.email_verified,
        "name": user.name,
    });
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n);
    }
    let id_token = idp
        .signing_key
        .sign(&json!({ "kid": idp.kid }), &claims)
        .unwrap();

    (
        StatusCode::OK,
        Json(json!({
            "access_token": "mock_access_token",
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": id_token,
        })),
    )
}

// ── local HekateKey server harness ───────────────────────────────────────

struct BrokerServer {
    base_url: String,
    pool: sqlx::PgPool,
    db: TestDb,
}

impl BrokerServer {
    async fn start(label: &str, upstream: &MockUpstreamIdp) -> Option<Self> {
        let (pool, db) = isolated_pool(label).await?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        store_settings(
            &pool,
            &merged_settings(
                &base_url,
                &json!({
                    "publicUrl": base_url,
                    "secureCookies": false,
                    "oauth": {
                        "allowLoopbackHttpRedirects": true
                    }
                }),
            ),
        )
        .await;

        let state = HekatekeyState::new(pool.clone()).with_fetcher(upstream.fetcher());
        state.install_root_key(&RootKey::generate());
        let app = router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        Some(BrokerServer { base_url, pool, db })
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .cookie_store(true)
            .redirect(Policy::none())
            .build()
            .unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    async fn signup_owner(
        &self,
        client: &reqwest::Client,
        email: &str,
        org_name: &str,
    ) -> (Uuid, Uuid) {
        let resp = client
            .post(self.url("/auth/signup"))
            .json(&json!({
                "email": email,
                "password": "correct horse battery staple",
                "displayName": "Org Owner",
                "organizationName": org_name,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value = resp.json().await.unwrap();
        let user_id = Uuid::parse_str(body["user"]["userId"].as_str().unwrap()).unwrap();
        let org_id =
            Uuid::parse_str(body["organization"]["organizationId"].as_str().unwrap()).unwrap();
        (user_id, org_id)
    }
}

// ── tests ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn admin_crud_and_encrypted_secret_at_rest() {
    let upstream = MockUpstreamIdp::start("super-secret-upstream-value").await;
    let Some(server) = BrokerServer::start("broker_crud", &upstream).await else {
        return;
    };
    let owner = server.client();
    let (_owner_id, org_id) = server.signup_owner(&owner, "owner@acme.test", "Acme").await;

    // Set realm slug so we can also exercise Keycloak Admin API routes.
    let slug_resp = owner
        .put(server.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug_resp.status(), StatusCode::OK);

    // Create via native API using OIDC discovery!
    let secret_plaintext = "super-secret-upstream-value";
    let create_resp = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&json!({
            "alias": "corp-oidc",
            "displayName": "Corp OIDC",
            "providerPreset": "generic_oidc",
            "issuerUrl": upstream.issuer(),
            "clientId": "hekatekey-broker-client",
            "clientSecret": secret_plaintext,
            "discover": true,
            "enabled": true,
            "jitProvisioning": true,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: Value = create_resp.json().await.unwrap();
    assert_eq!(created["alias"], "corp-oidc");
    assert_eq!(created["hasClientSecret"], true);
    assert!(
        !created.to_string().contains(secret_plaintext),
        "plaintext secret must never appear in API response"
    );
    assert_eq!(
        created["tokenEndpoint"],
        format!("{}/token", upstream.issuer())
    );
    assert_eq!(created["jwksUri"], format!("{}/jwks", upstream.issuer()));

    // Verify encrypted at rest in PostgreSQL: ciphertext exists and never contains plaintext.
    let row = sqlx::query(
        "SELECT secret_kek_id, secret_wrapped_dek, secret_dek_nonce, secret_ciphertext, secret_nonce \
         FROM hekatekey_identity_providers WHERE org_id = $1 AND alias = 'corp-oidc'",
    )
    .bind(org_id)
    .fetch_one(&server.pool)
    .await
    .unwrap();
    let kek_id: String = row.try_get("secret_kek_id").unwrap();
    let wrapped_dek: Vec<u8> = row.try_get("secret_wrapped_dek").unwrap();
    let ciphertext: Vec<u8> = row.try_get("secret_ciphertext").unwrap();
    assert!(!kek_id.is_empty());
    assert!(!wrapped_dek.is_empty());
    assert!(!ciphertext.is_empty());
    assert!(
        !ciphertext
            .windows(secret_plaintext.len())
            .any(|w| w == secret_plaintext.as_bytes()),
        "client_secret must be envelope-encrypted, not plaintext"
    );

    // List & Get via native API.
    let list: Value = owner
        .get(server.url("/organizations/current/identity-providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Update omitting clientSecret preserves existing sealed secret.
    let update_resp = owner
        .put(server.url("/organizations/current/identity-providers/corp-oidc"))
        .json(&json!({
            "displayName": "Corp SSO",
            "clientId": "hekatekey-broker-client",
            "enabled": true,
            "jitProvisioning": true,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);
    let updated: Value = update_resp.json().await.unwrap();
    assert_eq!(updated["displayName"], "Corp SSO");
    assert_eq!(updated["hasClientSecret"], true);

    // Keycloak Admin API compatibility: GET list & GET single masks secret.
    let kc_get: Value = owner
        .get(server.url("/admin/realms/acme/identity-provider/instances/corp-oidc"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(kc_get["alias"], "corp-oidc");
    assert_eq!(kc_get["config"]["clientSecret"], "**********");

    // Keycloak Admin API create + delete.
    let kc_create = owner
        .post(server.url("/admin/realms/acme/identity-provider/instances"))
        .json(&json!({
            "alias": "google-social",
            "providerId": "google",
            "enabled": true,
            "trustEmail": true,
            "config": {
                "clientId": "google-client-id",
                "clientSecret": "google-secret"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(kc_create.status(), StatusCode::CREATED);

    let kc_del = owner
        .delete(server.url("/admin/realms/acme/identity-provider/instances/google-social"))
        .send()
        .await
        .unwrap();
    assert_eq!(kc_del.status(), StatusCode::NO_CONTENT);

    // Native delete.
    let del_resp = owner
        .delete(server.url("/organizations/current/identity-providers/corp-oidc"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let missing = owner
        .get(server.url("/organizations/current/identity-providers/corp-oidc"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    server.db.cleanup().await;
}

#[tokio::test]
async fn full_login_callback_jit_provisioning_nonce_state_and_replay_rejection() {
    let secret = "upstream-broker-secret-42";
    let upstream = MockUpstreamIdp::start(secret).await;
    let Some(server) = BrokerServer::start("broker_jit", &upstream).await else {
        return;
    };
    let owner = server.client();
    let (_owner_id, org_id) = server
        .signup_owner(&owner, "owner@jit.test", "JIT Org")
        .await;

    let create_resp = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&json!({
            "alias": "oidc",
            "displayName": "Mock OIDC",
            "providerPreset": "generic_oidc",
            "issuerUrl": upstream.issuer(),
            "clientId": "broker-app-1",
            "clientSecret": secret,
            "discover": true,
            "enabled": true,
            "jitProvisioning": true,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // 1. Happy path: login -> upstream authorize -> callback -> JIT user + session cookie.
    let browser = server.client();
    let login_resp = browser
        .get(server.url(&format!(
            "/auth/broker/{org_id}/oidc/login?return_to=/dashboard"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let upstream_url = login_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(upstream_url.starts_with(&format!("{}/authorize?", upstream.issuer())));

    let callback_url = upstream.simulate_authorize_redirect(&upstream_url);
    let cb_resp = browser.get(&callback_url).send().await.unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cb_resp.headers().get("location").unwrap().to_str().unwrap(),
        "/dashboard"
    );
    let set_cookie = cb_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("hekatekey_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));

    // Verify PKCE code_verifier & decrypted client_secret were sent to token endpoint.
    let token_form = upstream.last_token_form().unwrap();
    assert_eq!(token_form["client_secret"], secret);
    assert!(!token_form["code_verifier"].is_empty());

    // Session works on /auth/me and belongs to the JIT-provisioned user!
    let me_resp = browser.get(server.url("/auth/me")).send().await.unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me: Value = me_resp.json().await.unwrap();
    assert_eq!(me["user"]["email"], "jit.user@example.com");
    assert_eq!(me["user"]["displayName"], "JIT User");
    assert_eq!(me["organization"]["organizationId"], org_id.to_string());

    // 2. Replay rejection: reusing the exact same callback URL fails!
    let replay_resp = browser.get(&callback_url).send().await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    // 3. State mismatch rejection: invalid/tampered state fails!
    let bad_state_resp = browser
        .get(server.url(&format!(
            "/auth/broker/{org_id}/oidc/callback?code=fake&state=tampered_state_value"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_state_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Nonce mismatch rejection: upstream returns ID token with wrong nonce!
    upstream.set_next_user(MockUserSpec {
        sub: "upstream-sub-bad-nonce".to_string(),
        email: "bad.nonce@example.com".to_string(),
        email_verified: true,
        name: "Bad Nonce".to_string(),
        override_nonce: Some("wrong-nonce-from-attacker".to_string()),
    });
    let login2 = browser
        .get(server.url(&format!("/auth/broker/{org_id}/oidc/login")))
        .send()
        .await
        .unwrap();
    let cb2 = upstream
        .simulate_authorize_redirect(login2.headers().get("location").unwrap().to_str().unwrap());
    let bad_nonce_resp = browser.get(&cb2).send().await.unwrap();
    assert_eq!(bad_nonce_resp.status(), StatusCode::BAD_REQUEST);

    server.db.cleanup().await;
}

#[tokio::test]
async fn verified_email_linking_succeeds_and_unverified_email_is_refused() {
    let secret = "link-secret-99";
    let upstream = MockUpstreamIdp::start(secret).await;
    let Some(server) = BrokerServer::start("broker_link", &upstream).await else {
        return;
    };
    let owner = server.client();
    let (owner_id, org_id) = server
        .signup_owner(&owner, "alice@link.test", "Link Org")
        .await;

    let create_resp = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&json!({
            "alias": "corp",
            "displayName": "Corp",
            "providerPreset": "generic_oidc",
            "issuerUrl": upstream.issuer(),
            "clientId": "link-client",
            "clientSecret": secret,
            "discover": true,
            "enabled": true,
            "jitProvisioning": false,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // 1. Unverified email matching existing account MUST be refused (403)!
    upstream.set_next_user(MockUserSpec {
        sub: "ext-alice-unverified".to_string(),
        email: "alice@link.test".to_string(),
        email_verified: false,
        name: "Alice".to_string(),
        override_nonce: None,
    });
    let browser = server.client();
    let login1 = browser
        .get(server.url(&format!("/auth/broker/{org_id}/corp/login")))
        .send()
        .await
        .unwrap();
    let cb1 = upstream
        .simulate_authorize_redirect(login1.headers().get("location").unwrap().to_str().unwrap());
    let resp1 = browser.get(&cb1).send().await.unwrap();
    assert_eq!(resp1.status(), StatusCode::FORBIDDEN);
    assert!(resp1.headers().get("set-cookie").is_none());

    // 2. Verified email matching existing account links cleanly to owner_id!
    upstream.set_next_user(MockUserSpec {
        sub: "ext-alice-verified".to_string(),
        email: "alice@link.test".to_string(),
        email_verified: true,
        name: "Alice".to_string(),
        override_nonce: None,
    });
    let login2 = browser
        .get(server.url(&format!("/auth/broker/{org_id}/corp/login")))
        .send()
        .await
        .unwrap();
    let cb2 = upstream
        .simulate_authorize_redirect(login2.headers().get("location").unwrap().to_str().unwrap());
    let resp2 = browser.get(&cb2).send().await.unwrap();
    assert_eq!(resp2.status(), StatusCode::SEE_OTHER);

    let me: Value = browser
        .get(server.url("/auth/me"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["user"]["userId"], owner_id.to_string());
    assert_eq!(me["user"]["email"], "alice@link.test");

    server.db.cleanup().await;
}

#[tokio::test]
async fn kc_idp_hint_redirects_directly_and_login_page_renders_idp_buttons() {
    let secret = "hint-secret-77";
    let upstream = MockUpstreamIdp::start(secret).await;
    let Some(server) = BrokerServer::start("broker_hint", &upstream).await else {
        return;
    };
    let owner = server.client();
    let (_owner_id, org_id) = server
        .signup_owner(&owner, "owner@hint.test", "Hint Org")
        .await;

    // Set realm slug `acme`.
    let slug_resp = owner
        .put(server.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug_resp.status(), StatusCode::OK);

    // Create enabled IdP `corp-sso`.
    let idp_resp = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&json!({
            "alias": "corp-sso",
            "displayName": "Corp SSO",
            "providerPreset": "generic_oidc",
            "issuerUrl": upstream.issuer(),
            "clientId": "hint-broker-client",
            "clientSecret": secret,
            "discover": true,
            "enabled": true,
            "jitProvisioning": true,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(idp_resp.status(), StatusCode::CREATED);

    // Create a public OAuth client for the org.
    let client_resp = owner
        .post(server.url(&format!("/admin/organizations/{org_id}/clients")))
        .json(&json!({
            "client_name": "Demo App",
            "redirect_uris": ["https://app.example/cb"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(client_resp.status(), StatusCode::CREATED);
    let oauth_client: Value = client_resp.json().await.unwrap();
    let client_id = oauth_client["clientId"].as_str().unwrap();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = s256_challenge(verifier);

    // 1. Without kc_idp_hint: /login renders Zero-JS "Continue with Corp SSO" button!
    let browser1 = server.client();
    let auth1 = browser1
        .get(server.url(&format!(
            "/realms/acme/protocol/openid-connect/auth?client_id={client_id}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&code_challenge={challenge}&code_challenge_method=S256"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(auth1.status(), StatusCode::SEE_OTHER);
    let login_loc = auth1.headers().get("location").unwrap().to_str().unwrap();
    assert!(login_loc.contains("/realms/acme/login?interaction="));
    let login_html = browser1
        .get(login_loc)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        login_html.contains("Continue with Corp SSO"),
        "hosted /login page must render enabled IdP button: {login_html}"
    );
    assert!(login_html.contains("id=\"idp-corp-sso\""));
    assert!(
        !login_html.contains("<script"),
        "hosted /login must remain Zero-JS"
    );

    // 2. With kc_idp_hint=corp-sso: /protocol/openid-connect/auth redirects straight to broker!
    let browser2 = server.client();
    let auth2 = browser2
        .get(server.url(&format!(
            "/realms/acme/protocol/openid-connect/auth?client_id={client_id}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&state=rp-state-1&code_challenge={challenge}&code_challenge_method=S256&kc_idp_hint=corp-sso"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(auth2.status(), StatusCode::SEE_OTHER);
    let broker_login_loc = auth2
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        broker_login_loc.contains("/realms/acme/broker/corp-sso/login?interaction="),
        "kc_idp_hint must redirect straight to broker login: {broker_login_loc}"
    );

    // Follow broker login -> upstream authorize -> Keycloak broker endpoint callback!
    let upstream_redirect = browser2.get(&broker_login_loc).send().await.unwrap();
    assert_eq!(upstream_redirect.status(), StatusCode::SEE_OTHER);
    let upstream_url = upstream_redirect
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let cb_url = upstream.simulate_authorize_redirect(upstream_url);
    assert!(
        cb_url.contains("/realms/acme/broker/corp-sso/endpoint?"),
        "realm broker callback must use Keycloak endpoint path: {cb_url}"
    );

    let after_cb = browser2.get(&cb_url).send().await.unwrap();
    assert_eq!(after_cb.status(), StatusCode::SEE_OTHER);
    let next_loc = after_cb
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    // Third-party client proceeds to consent screen (already authenticated via broker!)
    assert!(
        next_loc.contains("/consent?interaction=")
            || next_loc.starts_with("https://app.example/cb?code="),
        "broker callback must resume OAuth interaction: {next_loc}"
    );

    // A sign-in whose authorization request has expired starts no session.
    let late = server.client();
    let auth = late
        .get(server.url(&format!(
            "/realms/acme/protocol/openid-connect/auth?client_id={client_id}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&state=rp-state-2&code_challenge={challenge}&code_challenge_method=S256&kc_idp_hint=corp-sso"
        )))
        .send()
        .await
        .unwrap();
    let location =
        |response: &reqwest::Response| response.headers()["location"].to_str().unwrap().to_string();
    let upstream_redirect = late.get(location(&auth)).send().await.unwrap();
    let callback = upstream.simulate_authorize_redirect(&location(&upstream_redirect));
    sqlx::query("UPDATE hekatekey_interactions SET expires_at = now() - interval '1 minute'")
        .execute(&server.pool)
        .await
        .unwrap();
    let refused = late.get(&callback).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let me = late.get(server.url("/auth/me")).send().await.unwrap();
    assert_eq!(me.status(), StatusCode::UNAUTHORIZED);

    server.db.cleanup().await;
}

#[tokio::test]
async fn production_fetcher_blocks_ssrf_authorization_endpoint() {
    let Some((pool, db)) = isolated_pool("broker_ssrf").await else {
        return;
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    store_settings(
        &pool,
        &merged_settings(&base_url, &json!({ "publicUrl": base_url })),
    )
    .await;
    // Production default SafeFetcher (allow_loopback = false!).
    let state = HekatekeyState::new(pool.clone());
    state.install_root_key(&RootKey::generate());
    let app = router(state);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let owner = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();
    let signup: Value = owner
        .post(format!("{base_url}/auth/signup"))
        .json(&json!({
            "email": "owner@ssrf.test",
            "password": "correct horse battery staple",
            "organizationName": "SSRF Org"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let org_id = signup["organization"]["organizationId"].as_str().unwrap();

    // Configure an IdP pointing to cloud metadata IP 169.254.169.254.
    let create_resp = owner
        .post(format!(
            "{base_url}/organizations/current/identity-providers"
        ))
        .json(&json!({
            "alias": "evil-meta",
            "displayName": "Evil Meta",
            "providerPreset": "generic_oidc",
            "issuerUrl": "https://169.254.169.254",
            "authorizationEndpoint": "https://169.254.169.254/latest/meta-data",
            "tokenEndpoint": "https://169.254.169.254/token",
            "jwksUri": "https://169.254.169.254/jwks",
            "clientId": "evil-client",
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // Attempting broker login MUST be rejected by SSRF validator!
    let login_resp = owner
        .get(format!("{base_url}/auth/broker/{org_id}/evil-meta/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::BAD_REQUEST);

    db.cleanup().await;
}

/// Create a provider that provisions and links, and return the callback URL
/// of a sign-in `browser` started for `user`.
async fn started_sign_in(
    server: &BrokerServer,
    upstream: &MockUpstreamIdp,
    browser: &reqwest::Client,
    org_id: &str,
    user: MockUserSpec,
) -> String {
    upstream.set_next_user(user);
    let login = browser
        .get(server.url(&format!("/auth/broker/{org_id}/corp/login")))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::SEE_OTHER);
    upstream.simulate_authorize_redirect(login.headers().get("location").unwrap().to_str().unwrap())
}

#[tokio::test]
async fn a_federated_sign_in_stays_in_its_organization_and_its_browser() {
    let secret = "scope-secret-1";
    let upstream = MockUpstreamIdp::start(secret).await;
    let Some(server) = BrokerServer::start("broker_scope", &upstream).await else {
        return;
    };
    let outsider = server.client();
    server
        .signup_owner(&outsider, "outsider@elsewhere.test", "Elsewhere")
        .await;
    let owner = server.client();
    let (_, org_id) = server
        .signup_owner(&owner, "owner@scope.test", "Scope Org")
        .await;
    let org_id = org_id.to_string();
    let created = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&json!({
            "alias": "corp",
            "displayName": "Corp",
            "providerPreset": "generic_oidc",
            "issuerUrl": upstream.issuer(),
            "clientId": "scope-client",
            "clientSecret": secret,
            "discover": true,
            "enabled": true,
            "jitProvisioning": true,
            "linkByVerifiedEmail": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let user = |sub: &str, email: &str| MockUserSpec {
        sub: sub.to_string(),
        email: email.to_string(),
        email_verified: true,
        name: "Someone".to_string(),
        override_nonce: None,
    };

    // An account that exists outside the organization joins by invitation.
    let browser = server.client();
    let callback = started_sign_in(
        &server,
        &upstream,
        &browser,
        &org_id,
        user("s-1", "outsider@elsewhere.test"),
    )
    .await;
    let refused = browser.get(&callback).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(refused.headers().get("set-cookie").is_none());

    // Another browser cannot finish the sign-in; the one that started it can.
    let callback = started_sign_in(
        &server,
        &upstream,
        &browser,
        &org_id,
        user("s-2", "new@scope.test"),
    )
    .await;
    let elsewhere = server.client().get(&callback).send().await.unwrap();
    assert_eq!(elsewhere.status(), StatusCode::BAD_REQUEST);
    assert!(elsewhere.headers().get("set-cookie").is_none());
    let finished = browser.get(&callback).send().await.unwrap();
    assert_eq!(finished.status(), StatusCode::SEE_OTHER);

    // The session works in the organization and reaches nothing beyond it.
    let me = browser.get(server.url("/auth/me")).send().await.unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    for (path, body) in [
        (
            "/auth/switch-organization",
            json!({ "organizationId": org_id }),
        ),
        ("/organizations", json!({ "name": "Mine" })),
    ] {
        let response = browser
            .post(server.url(path))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }

    server.db.cleanup().await;
}
