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
//! - What a callback refuses, the userinfo endpoint, and GitHub's OAuth 2.0
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use hekatekey_identity::authorization::s256_challenge;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::seal::RootKey;
use hekatekey_server::outbound::Outbound;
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
    /// The `auth_time` of ID tokens.
    auth_time: Mutex<Value>,
    /// Sign ID tokens with a key the JWKS does not have.
    unpublished_key: Mutex<bool>,
    /// What the token endpoint answers instead of tokens.
    token_answer: Mutex<Option<(StatusCode, String)>>,
    /// What `/user` and `/user/emails` answer.
    userinfo: Mutex<(StatusCode, Value)>,
    emails: Mutex<(StatusCode, Value)>,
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
            auth_time: Mutex::new(Value::Null),
            unpublished_key: Mutex::new(false),
            token_answer: Mutex::new(None),
            userinfo: Mutex::new((StatusCode::NOT_FOUND, Value::Null)),
            emails: Mutex::new((StatusCode::NOT_FOUND, Value::Null)),
        });

        let app = Router::new()
            .route("/.well-known/openid-configuration", get(mock_discovery))
            .route("/jwks", get(mock_jwks))
            .route("/authorize", get(mock_authorize))
            .route("/token", post(mock_token))
            .route("/user", get(mock_userinfo))
            .route("/user/emails", get(mock_emails))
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

    /// Outbound connections trusting this provider's private CA and
    /// reaching `private_hosts`.
    fn outbound(&self, private_hosts: &[&str]) -> Arc<Outbound> {
        hekatekey_server::testing::tls::outbound(&self.ca_der, private_hosts)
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

async fn mock_userinfo(State(idp): State<Arc<MockIdpInner>>) -> (StatusCode, Json<Value>) {
    let (status, body) = idp.userinfo.lock().unwrap().clone();
    (status, Json(body))
}

async fn mock_emails(State(idp): State<Arc<MockIdpInner>>) -> (StatusCode, Json<Value>) {
    let (status, body) = idp.emails.lock().unwrap().clone();
    (status, Json(body))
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

async fn mock_token(State(idp): State<Arc<MockIdpInner>>, body: String) -> Response {
    let answer = idp.token_answer.lock().unwrap().clone();
    if let Some(answer) = answer {
        return answer.into_response();
    }
    issue_tokens(&idp, &body).into_response()
}

fn issue_tokens(idp: &MockIdpInner, body: &str) -> (StatusCode, Json<Value>) {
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
    });
    // An empty email or name is one the provider does not say.
    if !user.email.is_empty() {
        claims["email"] = json!(user.email);
        claims["email_verified"] = json!(user.email_verified);
    }
    if !user.name.is_empty() {
        claims["name"] = json!(user.name);
    }
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n);
    }
    let auth_time = idp.auth_time.lock().unwrap().clone();
    if !auth_time.is_null() {
        claims["auth_time"] = auth_time;
    }
    let unpublished = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let key = if *idp.unpublished_key.lock().unwrap() {
        &unpublished
    } else {
        &idp.signing_key
    };
    let id_token = key.sign(&json!({ "kid": idp.kid }), &claims).unwrap();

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
    state: HekatekeyState,
}

impl BrokerServer {
    async fn start(label: &str, upstream: &MockUpstreamIdp) -> Option<Self> {
        Self::start_with(label, upstream.outbound(&["localhost"])).await
    }

    async fn start_with(label: &str, outbound: Arc<Outbound>) -> Option<Self> {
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

        let state = HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()))
            .with_outbound(outbound);
        state.install_root_key(&RootKey::generate());
        let app = router(state.clone());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        Some(BrokerServer {
            base_url,
            pool,
            db,
            state,
        })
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

    // 3. Never a platform operator, however verified the email.
    hekatekey_postgres::storage(server.pool.clone())
        .admin
        .grant_platform_admin(owner_id)
        .await
        .unwrap();
    upstream.set_next_user(MockUserSpec {
        sub: "ext-alice-operator".to_string(),
        email: "alice@link.test".to_string(),
        email_verified: true,
        name: "Alice".to_string(),
        override_nonce: None,
    });
    let browser = server.client();
    let login3 = browser
        .get(server.url(&format!("/auth/broker/{org_id}/corp/login")))
        .send()
        .await
        .unwrap();
    let cb3 = upstream
        .simulate_authorize_redirect(login3.headers().get("location").unwrap().to_str().unwrap());
    let resp3 = browser.get(&cb3).send().await.unwrap();
    assert_eq!(resp3.status(), StatusCode::FORBIDDEN);
    assert!(resp3.headers().get("set-cookie").is_none());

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
    let (owner_id, org_id) = server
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

    // Without its session, the sign-in is finished while the provider and
    // its link to the account are as they were.
    let page = next_loc.to_string();
    let stopped = "UPDATE hekatekey_interactions SET state = state - 'session_id' \
                   WHERE state ? 'authenticated'";
    for (event, back) in [
        ("SELECT 1", None),
        (
            "UPDATE hekatekey_identity_providers SET enabled = false",
            Some("UPDATE hekatekey_identity_providers SET enabled = true"),
        ),
        ("DELETE FROM hekatekey_broker_federated_identities", None),
    ] {
        for sql in [
            "UPDATE hekatekey_sessions SET revoked_at = now()",
            stopped,
            event,
        ] {
            sqlx::query(sql).execute(&server.pool).await.unwrap();
        }
        let kept: Value = sqlx::query_scalar(
            "SELECT state FROM hekatekey_interactions WHERE state -> 'authenticated' <> 'null'",
        )
        .fetch_one(&server.pool)
        .await
        .unwrap();
        let answer = browser2.get(&page).send().await.unwrap();
        let to = answer.headers().get("location");
        let asked = to.is_some_and(|to| to.to_str().unwrap().contains("/login?"));
        assert_eq!(asked, event != "SELECT 1", "{event}: {to:?}");
        // As it was, for the next one.
        sqlx::query(
            "UPDATE hekatekey_interactions SET state = $1 WHERE state -> 'authenticated' = 'null'",
        )
        .bind(&kept)
        .execute(&server.pool)
        .await
        .unwrap();
        if let Some(back) = back {
            sqlx::query(back).execute(&server.pool).await.unwrap();
        }
    }

    // With its session, the same: that session ends and does not take the
    // place of the sign-in, but one the provider started before goes on.
    let location =
        |response: &reqwest::Response| response.headers()["location"].to_str().unwrap().to_string();
    let authorize = server.url(&format!(
        "/realms/acme/protocol/openid-connect/auth?client_id={client_id}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&state=rp-state-4&code_challenge={challenge}&code_challenge_method=S256&kc_idp_hint=corp-sso"
    ));
    let through = async || {
        let browser = server.client();
        let auth = browser.get(&authorize).send().await.unwrap();
        let login = browser.get(location(&auth)).send().await.unwrap();
        let callback = upstream.simulate_authorize_redirect(&location(&login));
        let after = browser.get(&callback).send().await.unwrap();
        (browser, location(&after))
    };
    let me = async |browser: &reqwest::Client| {
        let me = browser.get(server.url("/auth/me")).send().await;
        me.unwrap().status()
    };
    let (earlier, _) = through().await;
    let (browser, page) = through().await;
    assert!(page.contains("/consent"), "{page}");
    assert_eq!(me(&browser).await, StatusCode::OK);
    for enabled in [false, true] {
        let change = "UPDATE hekatekey_identity_providers SET enabled = $1";
        let change = sqlx::query(change).bind(enabled).execute(&server.pool);
        change.await.unwrap();
        // Also once it is enabled again: that sign-in is over.
        let answer = browser.get(&page).send().await.unwrap();
        assert!(location(&answer).contains("/login?"), "{enabled}");
        assert_eq!(me(&browser).await, StatusCode::UNAUTHORIZED);
        assert_eq!(me(&earlier).await, StatusCode::OK);
    }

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

    // What the organization demands of the member comes before the session,
    // and has nowhere to be asked without an authorization request.
    let demand = |action: &'static str| {
        let demand = sqlx::query(
            "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             SELECT org_id, user_id, $2 FROM hekatekey_memberships \
             WHERE org_id = $1 AND user_id <> $3",
        );
        demand
            .bind(org_id)
            .bind(action)
            .bind(owner_id)
            .execute(&server.pool)
    };
    assert_eq!(demand("UPDATE_PROFILE").await.unwrap().rows_affected(), 1);
    let alone = server.client();
    let login = server.url(&format!("/auth/broker/{org_id}/corp-sso/login"));
    let login = alone.get(login).send().await.unwrap();
    let callback = upstream.simulate_authorize_redirect(&location(&login));
    let refused = alone.get(&callback).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        status_of(&alone, server.url("/auth/me")).await,
        StatusCode::UNAUTHORIZED
    );

    let authorize = server.url(&format!(
        "/realms/acme/protocol/openid-connect/auth?client_id={client_id}&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid+email&state=rp-state-3&code_challenge={challenge}&code_challenge_method=S256&kc_idp_hint=corp-sso"
    ));
    let through = async || {
        let browser = server.client();
        let auth = browser.get(&authorize).send().await.unwrap();
        let login = browser.get(location(&auth)).send().await.unwrap();
        let callback = upstream.simulate_authorize_redirect(&location(&login));
        let after = browser.get(&callback).send().await.unwrap();
        (browser, location(&after))
    };
    let (browser, page) = through().await;
    assert!(page.contains("/login/action"), "{page}");
    let me = server.url("/auth/me");
    assert_eq!(
        status_of(&browser, me.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    let html = browser.get(&page).send().await.unwrap();
    let html = html.text().await.unwrap();
    let mut form: Vec<(String, String)> = html
        .split("<input")
        .filter(|input| input.contains("type=\"hidden\""))
        .map(|input| {
            let value = |name: &str| {
                let after = input.split(&format!("{name}=\"")).nth(1).unwrap();
                after.split('"').next().unwrap().to_string()
            };
            (value("name"), value("value"))
        })
        .collect();
    for (name, value) in [
        ("email", "jit.user@example.com"),
        ("firstName", "Jit"),
        ("lastName", "User"),
    ] {
        form.push((name.to_string(), value.to_string()));
    }
    let done = browser.post(&page).form(&form).send().await.unwrap();
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let mut next = location(&done);
    while next.starts_with(&server.base_url) && !next.contains("/consent") {
        let response = browser.get(&next).send().await.unwrap();
        next = location(&response);
    }
    assert_eq!(status_of(&browser, me.clone()).await, StatusCode::OK);

    // A password is not theirs to change: not asked, and that is recorded.
    demand("UPDATE_PASSWORD").await.unwrap();
    let (browser, page) = through().await;
    assert!(page.contains("/consent"), "{page}");
    assert_eq!(status_of(&browser, me).await, StatusCode::OK);
    let recorded = sqlx::query(
        "SELECT 1 FROM hekatekey_audit_events WHERE event_type = 'required_actions_not_asked'",
    );
    assert!(!recorded.fetch_all(&server.pool).await.unwrap().is_empty());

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
    // Production default SafeFetcher (no private host allowed).
    let state = HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()));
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

/// A provider on the private network, with a private CA: signing in through
/// it is the operator's decision, by name or by network, and an owner of an
/// organization who configures one cannot reach it otherwise.
#[tokio::test]
async fn a_private_provider_is_reached_only_when_the_operator_allows_it() {
    for (label, private_hosts, allowed) in [
        ("broker_priv_name", vec!["localhost"], true),
        ("broker_priv_net", vec!["127.0.0.0/8", "::1"], true),
        ("broker_priv_other", vec!["idp.corp", "10.0.0.0/8"], false),
        ("broker_priv_none", vec![], false),
    ] {
        let upstream = MockUpstreamIdp::start("s3cret").await;
        let Some(server) = BrokerServer::start_with(label, upstream.outbound(&private_hosts)).await
        else {
            return;
        };
        // Endpoints given, not discovered, so the provider is always stored.
        let (_, org_id) = corp(
            &server,
            &upstream,
            json!({
                "discover": false,
                "authorizationEndpoint": format!("{}/authorize", upstream.issuer()),
                "tokenEndpoint": format!("{}/token", upstream.issuer()),
                "jwksUri": format!("{}/jwks", upstream.issuer()),
            }),
        )
        .await;
        if allowed {
            let user = upstream.inner.next_user.lock().unwrap().clone();
            let (browser, status) = sign_in(&server, &upstream, &org_id, user).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{private_hosts:?}");
            assert_eq!(
                me(&server, &browser).await["user"]["email"],
                "jit.user@example.com"
            );
        } else {
            let response = server
                .client()
                .get(server.url(&format!("/auth/broker/{org_id}/corp/login")))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = response.text().await.unwrap();
            assert!(body.contains("does not fetch from"), "{body}");
        }
        server.db.cleanup().await;
    }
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

fn someone(sub: &str, email: &str, name: &str) -> MockUserSpec {
    MockUserSpec {
        sub: sub.to_string(),
        email: email.to_string(),
        email_verified: true,
        name: name.to_string(),
        override_nonce: None,
    }
}

/// An organization with the provider `corp`, `extra`'s members over the
/// defaults: its owner's browser and its id.
async fn corp(
    server: &BrokerServer,
    upstream: &MockUpstreamIdp,
    extra: Value,
) -> (reqwest::Client, String) {
    let owner = server.client();
    let (_, org_id) = server
        .signup_owner(&owner, "owner@corp.test", "Corp Org")
        .await;
    let mut body = json!({
        "alias": "corp",
        "displayName": "Corp",
        "providerPreset": "generic_oidc",
        "issuerUrl": upstream.issuer(),
        "clientId": "corp-client",
        "clientSecret": upstream.inner.expected_secret,
        "discover": true,
        "jitProvisioning": true,
    });
    for (name, value) in extra.as_object().unwrap() {
        body[name] = value.clone();
    }
    let created = owner
        .post(server.url("/organizations/current/identity-providers"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    (owner, org_id.to_string())
}

async fn configure(server: &BrokerServer, owner: &reqwest::Client, change: Value) {
    let updated = owner
        .put(server.url("/organizations/current/identity-providers/corp"))
        .json(&change)
        .send()
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
}

/// A whole sign-in of `user` in a new browser: the browser and the
/// callback's status.
async fn sign_in(
    server: &BrokerServer,
    upstream: &MockUpstreamIdp,
    org_id: &str,
    user: MockUserSpec,
) -> (reqwest::Client, StatusCode) {
    let browser = server.client();
    let callback = started_sign_in(server, upstream, &browser, org_id, user).await;
    let response = browser.get(&callback).send().await.unwrap();
    (browser, response.status())
}

async fn status_of(browser: &reqwest::Client, url: String) -> StatusCode {
    browser.get(url).send().await.unwrap().status()
}

async fn me(server: &BrokerServer, browser: &reqwest::Client) -> Value {
    let response = browser.get(server.url("/auth/me")).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test]
async fn a_callback_that_fails_starts_no_session() {
    let upstream = MockUpstreamIdp::start("refusal-secret").await;
    let Some(server) = BrokerServer::start("broker_refusals", &upstream).await else {
        return;
    };
    let (owner, org_id) = corp(&server, &upstream, json!({})).await;
    let ada = || someone("ada", "ada@corp.test", "Ada");
    let callback = format!("/auth/broker/{org_id}/corp/callback");

    // The provider refused, or its answer is not one.
    let browser = server.client();
    for query in [
        "error=access_denied&error_description=no",
        "state=abc",
        "code=abc",
        "code=abc&state=never-issued",
    ] {
        let status = status_of(&browser, server.url(&format!("{callback}?{query}"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }

    // The token endpoint fails, or gives no ID token.
    for (status, body, expected) in [
        (StatusCode::BAD_REQUEST, "{}", StatusCode::BAD_GATEWAY),
        (StatusCode::OK, "not json", StatusCode::BAD_GATEWAY),
        (StatusCode::OK, "{}", StatusCode::BAD_REQUEST),
    ] {
        *upstream.inner.token_answer.lock().unwrap() = Some((status, body.to_string()));
        let (browser, answered) = sign_in(&server, &upstream, &org_id, ada()).await;
        assert_eq!(answered, expected, "{status} {body}");
        let session = status_of(&browser, server.url("/auth/me")).await;
        assert_eq!(session, StatusCode::UNAUTHORIZED);
    }
    *upstream.inner.token_answer.lock().unwrap() = None;

    // The ID token's key is not the provider's.
    *upstream.inner.unpublished_key.lock().unwrap() = true;
    let (_, status) = sign_in(&server, &upstream, &org_id, ada()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    *upstream.inner.unpublished_key.lock().unwrap() = false;

    // The sign-in took too long.
    let browser = server.client();
    let late = started_sign_in(&server, &upstream, &browser, &org_id, ada()).await;
    sqlx::query("UPDATE hekatekey_broker_auth_states SET expires_at = now() - interval '1 minute'")
        .execute(&server.pool)
        .await
        .unwrap();
    assert_eq!(status_of(&browser, late).await, StatusCode::BAD_REQUEST);

    // No account can be made without an email, nor with provisioning off.
    let (_, status) = sign_in(&server, &upstream, &org_id, someone("x", "", "X")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let settings = |enabled: bool, jit: bool| json!({ "clientId": "corp-client", "enabled": enabled, "jitProvisioning": jit });
    configure(&server, &owner, settings(true, false)).await;
    let (_, status) = sign_in(&server, &upstream, &org_id, ada()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Whoever signed in before is known, until the membership is suspended.
    configure(&server, &owner, settings(true, true)).await;
    for _ in 0..2 {
        let (browser, status) = sign_in(&server, &upstream, &org_id, ada()).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            me(&server, &browser).await["user"]["email"],
            "ada@corp.test"
        );
    }
    sqlx::query("UPDATE hekatekey_memberships SET status = 'suspended' WHERE role = 'member'")
        .execute(&server.pool)
        .await
        .unwrap();
    let (_, status) = sign_in(&server, &upstream, &org_id, ada()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The provider was disabled during the sign-in; others never existed.
    let browser = server.client();
    let late = started_sign_in(&server, &upstream, &browser, &org_id, ada()).await;
    configure(&server, &owner, settings(false, true)).await;
    assert_eq!(status_of(&browser, late).await, StatusCode::NOT_FOUND);
    for path in [
        format!("/auth/broker/{org_id}/corp/login"),
        format!("/auth/broker/{}/corp/login", Uuid::new_v4()),
        format!(
            "/auth/broker/{}/corp/callback?code=a&state=b",
            Uuid::new_v4()
        ),
    ] {
        let status = status_of(&browser, server.url(&path)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    server.db.cleanup().await;
}

#[tokio::test]
async fn userinfo_completes_an_id_token_about_the_same_user() {
    let upstream = MockUpstreamIdp::start("userinfo-secret").await;
    let Some(server) = BrokerServer::start("broker_userinfo", &upstream).await else {
        return;
    };
    let userinfo = json!({ "userinfoEndpoint": format!("{}/user", upstream.issuer()) });
    let (_, org_id) = corp(&server, &upstream, userinfo).await;
    let answer = |body: Value| {
        *upstream.inner.userinfo.lock().unwrap() = (StatusCode::OK, body);
    };

    let about_ada = json!({
        "sub": "ada", "email": "Ada@Corp.test", "email_verified": true, "name": "Ada Lovelace"
    });
    answer(about_ada.clone());
    let (browser, status) = sign_in(&server, &upstream, &org_id, someone("ada", "", "")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let user = &me(&server, &browser).await["user"];
    assert_eq!(user["email"], "ada@corp.test");
    assert_eq!(user["displayName"], "Ada Lovelace");

    // Claims about someone else, or no claims at all, add nothing.
    for body in [about_ada, json!([])] {
        answer(body);
        let (_, status) = sign_in(&server, &upstream, &org_id, someone("bob", "", "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    server.db.cleanup().await;
}

#[tokio::test]
async fn github_signs_in_with_the_verified_primary_email() {
    let upstream = MockUpstreamIdp::start("github-secret").await;
    let Some(server) = BrokerServer::start("broker_github", &upstream).await else {
        return;
    };
    let base = upstream.issuer();
    let (_, org_id) = corp(
        &server,
        &upstream,
        json!({
            "providerPreset": "github",
            "issuerUrl": base,
            "authorizationEndpoint": format!("{base}/authorize"),
            "tokenEndpoint": format!("{base}/token"),
            "userinfoEndpoint": format!("{base}/user"),
            "discover": false,
            "linkByVerifiedEmail": true,
            "settings": { "confirmsEmails": true },
        }),
    )
    .await;
    let answers = |user: (StatusCode, Value), emails: (StatusCode, Value)| {
        *upstream.inner.userinfo.lock().unwrap() = user;
        *upstream.inner.emails.lock().unwrap() = emails;
    };
    let unused = || someone("unused", "", "");

    // The verified primary address counts, not the profile's.
    answers(
        (
            StatusCode::OK,
            json!({ "id": 42, "login": "ada", "email": "public@corp.test" }),
        ),
        (
            StatusCode::OK,
            json!([
                { "email": "old@corp.test", "primary": false, "verified": true },
                { "email": "Ada@Corp.test", "primary": true, "verified": true },
            ]),
        ),
    );
    let (browser, status) = sign_in(&server, &upstream, &org_id, unused()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let ada = me(&server, &browser).await["user"].clone();
    assert_eq!(ada["email"], "ada@corp.test");
    assert_eq!(ada["displayName"], "ada");

    // The id is the account, whatever the email becomes.
    let no_emails = || (StatusCode::NOT_FOUND, Value::Null);
    answers(
        (StatusCode::OK, json!({ "id": "42", "login": "renamed" })),
        no_emails(),
    );
    let (browser, status) = sign_in(&server, &upstream, &org_id, unused()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(me(&server, &browser).await["user"]["userId"], ada["userId"]);

    // An address GitHub did not verify links to no account.
    answers(
        (
            StatusCode::OK,
            json!({ "id": 7, "login": "other", "email": "owner@corp.test" }),
        ),
        (
            StatusCode::OK,
            json!([{ "email": "owner@corp.test", "primary": true, "verified": false }]),
        ),
    );
    let (_, status) = sign_in(&server, &upstream, &org_id, unused()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // No user, or none that can be read.
    for (user, expected) in [
        (
            (StatusCode::UNAUTHORIZED, json!({})),
            StatusCode::BAD_GATEWAY,
        ),
        ((StatusCode::OK, json!([])), StatusCode::BAD_GATEWAY),
        (
            (StatusCode::OK, json!({ "login": "no-id" })),
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        answers(user.clone(), no_emails());
        let (_, status) = sign_in(&server, &upstream, &org_id, unused()).await;
        assert_eq!(status, expected, "{user:?}");
    }
    *upstream.inner.token_answer.lock().unwrap() = Some((StatusCode::OK, "{}".to_string()));
    let (_, status) = sign_in(&server, &upstream, &org_id, unused()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    server.db.cleanup().await;
}

#[tokio::test]
async fn the_keycloak_admin_api_manages_identity_providers() {
    let upstream = MockUpstreamIdp::start("keycloak-secret").await;
    let Some(server) = BrokerServer::start("broker_kc_admin", &upstream).await else {
        return;
    };
    let owner = server.client();
    server.signup_owner(&owner, "owner@acme.test", "Acme").await;
    let slug = owner
        .put(server.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status(), StatusCode::OK);
    let instances = server.url("/admin/realms/acme/identity-provider/instances");
    let one = format!("{instances}/corp");
    let send = |request: reqwest::RequestBuilder| async move {
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json::<Value>().await.unwrap_or_default())
    };

    let base = upstream.issuer();
    let corp = json!({
        "alias": "corp",
        "displayName": "Corp",
        "providerId": "oidc",
        "linkOnly": true,
        "config": {
            "issuer": base,
            "authorizationUrl": format!("{base}/authorize"),
            "tokenUrl": format!("{base}/token"),
            "jwksUrl": format!("{base}/jwks"),
            "userInfoUrl": format!("{base}/user"),
            "clientId": "kc-client",
            "clientSecret": "keycloak-secret",
            "defaultScope": "openid email",
            "linkByVerifiedEmail": "true",
        }
    });
    for (case, body) in [
        ("no alias", json!({ "config": { "clientId": "x" } })),
        (
            "no client id",
            json!({ "alias": "a", "providerId": "google" }),
        ),
        (
            "an unknown kind",
            json!({ "alias": "a", "providerId": "nope", "config": { "clientId": "x" } }),
        ),
        (
            "no endpoints",
            json!({ "alias": "a", "config": { "clientId": "x" } }),
        ),
        ("not an object", json!([])),
    ] {
        let (status, answer) = send(owner.post(&instances).json(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {answer}");
    }
    let (status, _) = send(owner.post(&instances).json(&corp)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(owner.post(&instances).json(&corp)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, listed) = send(owner.get(&instances)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().unwrap().len(), 1);
    let (_, read) = send(owner.get(&one)).await;
    assert_eq!(listed[0], read);
    assert_eq!(read["linkOnly"], true);
    assert_eq!(read["trustEmail"], true);
    assert_eq!(read["config"]["jitProvisioning"], "false");
    assert_eq!(read["config"]["clientSecret"], "**********");
    assert_eq!(read["config"]["userInfoUrl"], format!("{base}/user"));

    // What a console read can be sent back with one change: the masked
    // secret keeps the stored one.
    let sealed = || {
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT secret_ciphertext FROM hekatekey_identity_providers",
        )
        .fetch_one(&server.pool)
    };
    let before = sealed().await.unwrap();
    let mut changed = read.clone();
    changed["displayName"] = json!("Corp SSO");
    changed["enabled"] = json!(false);
    let (status, _) = send(owner.put(&one).json(&changed)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, after) = send(owner.get(&one)).await;
    assert_eq!(after, changed);
    assert_eq!(sealed().await.unwrap(), before);

    // What a change leaves out stays; a new secret replaces the old one.
    let (status, _) = send(
        owner
            .put(&one)
            .json(&json!({ "trustEmail": false, "config": {
                "clientSecret": "another", "jitProvisioning": true, "linkByVerifiedEmail": "" } })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, last) = send(owner.get(&one)).await;
    assert_eq!(last["displayName"], "Corp SSO");
    assert_eq!(last["linkOnly"], false);
    assert_eq!(last["trustEmail"], false);
    assert_eq!(last["config"]["tokenUrl"], format!("{base}/token"));
    assert_ne!(sealed().await.unwrap(), before);

    // Each kind keeps its Keycloak name.
    for kind in ["google", "github", "microsoft", "apple"] {
        let body = json!({ "alias": kind, "providerId": kind, "config": { "clientId": "x" } });
        let (status, answer) = send(owner.post(&instances).json(&body)).await;
        assert_eq!(status, StatusCode::CREATED, "{kind}: {answer}");
        let (_, read) = send(owner.get(format!("{instances}/{kind}"))).await;
        assert_eq!(read["providerId"], kind);
        assert!(read["config"].get("clientSecret").is_none());
    }

    assert_eq!(send(owner.delete(&one)).await.0, StatusCode::NO_CONTENT);
    for request in [
        owner.get(&one),
        owner.put(&one).json(&corp),
        owner.delete(&one),
    ] {
        assert_eq!(send(request).await.0, StatusCode::NOT_FOUND);
    }

    server.db.cleanup().await;
}

#[tokio::test]
async fn a_sign_in_the_provider_cannot_finish_is_not_continued() {
    use hekatekey_identity::saml::{
        build_authn_request, encode_redirect_binding, AuthnRequestParams, NAMEID_FORMAT_EMAIL,
    };
    let upstream = MockUpstreamIdp::start("other-secret-1").await;
    let Some(server) = BrokerServer::start("broker_interaction", &upstream).await else {
        return;
    };
    let (_, corp_org) = corp(&server, &upstream, json!({})).await;
    let acme = server.client();
    let (_, acme_org) = server.signup_owner(&acme, "owner@acme.test", "Acme").await;
    let created = acme
        .post(server.url("/organizations/current/saml/clients"))
        .json(&json!({ "entityId": "https://sp.test", "acsUrl": "https://sp.test/acs" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    // A service provider's sign-in to acme, waiting on the login page.
    let sso = server.url(&format!("/saml/{acme_org}/idp/sso"));
    let request = build_authn_request(&AuthnRequestParams {
        id: "_request",
        issue_instant: Utc::now(),
        destination: &sso,
        acs_url: "https://sp.test/acs",
        sp_entity_id: "https://sp.test",
        name_id_format: NAMEID_FORMAT_EMAIL,
        force_authn: false,
    });
    let browser = server.client();
    let opened = browser
        .get(encode_redirect_binding(&sso, &request, None).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::SEE_OTHER);
    let location = opened.headers()["location"].to_str().unwrap();
    let (_, id) = location.split_once("interaction=").unwrap();
    let login = server.url(&format!(
        "/auth/broker/{corp_org}/corp/login?interaction={id}"
    ));
    let change = async |path: &str, value: Value| {
        sqlx::query(
            "UPDATE hekatekey_interactions SET state = jsonb_set(state, $1::text[], $2, false)",
        )
        .bind(path)
        .bind(value)
        .execute(&server.pool)
        .await
        .unwrap();
    };

    for (path, refused, allowed) in [
        // Another organization's sign-in.
        ("{request,saml,org_id}", json!(acme_org), json!(corp_org)),
        // A request that allows no page.
        ("{request,prompt,none}", json!(true), json!(false)),
    ] {
        change(path, refused.clone()).await;
        let status = status_of(&browser, login.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");

        change(path, allowed.clone()).await;
        upstream.set_next_user(someone("i-1", "new@corp.test", "New"));
        let started = browser.get(&login).send().await.unwrap();
        assert_eq!(started.status(), StatusCode::SEE_OTHER, "{path}");
        let callback =
            upstream.simulate_authorize_redirect(started.headers()["location"].to_str().unwrap());
        change(path, refused).await;
        let finished = browser.get(&callback).send().await.unwrap();
        assert_eq!(finished.status(), StatusCode::BAD_REQUEST, "{path}");
        assert!(finished.headers().get("set-cookie").is_none(), "{path}");
        change(path, allowed).await;
    }

    server.db.cleanup().await;
}

/// Neither what only an owner does, nor a locked account, comes through the
/// provider, and nothing stays of a sign-in that expired.
#[tokio::test]
async fn a_providers_word_has_limits() {
    let upstream = MockUpstreamIdp::start("limits-secret-1").await;
    let Some(server) = BrokerServer::start("broker_limits", &upstream).await else {
        return;
    };
    let link = json!({ "linkByVerifiedEmail": true });
    let (_, org_id) = corp(&server, &upstream, link).await;
    let someone_else = someone("l-1", "new@corp.test", "New");
    let (browser, _) = sign_in(&server, &upstream, &org_id, someone_else).await;
    let member = me(&server, &browser).await["user"]["userId"].clone();

    let owner = || someone("l-2", "owner@corp.test", "Owner");
    let (browser, status) = sign_in(&server, &upstream, &org_id, owner()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        me(&server, &browser).await["user"]["email"],
        "owner@corp.test"
    );
    let transferred = browser
        .post(server.url("/organizations/current/transfer-ownership"))
        .json(&json!({ "userId": member }))
        .send()
        .await
        .unwrap();
    assert_eq!(transferred.status(), StatusCode::FORBIDDEN);

    for _ in 0..20 {
        let wrong = json!({ "email": "owner@corp.test", "password": "wrong" });
        let login = server.client().post(server.url("/auth/login")).json(&wrong);
        assert_ne!(login.send().await.unwrap().status(), StatusCode::OK);
    }
    let (_, status) = sign_in(&server, &upstream, &org_id, owner()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    sqlx::query("UPDATE hekatekey_broker_auth_states SET expires_at = now() - interval '1 minute'")
        .execute(&server.pool)
        .await
        .unwrap();
    server.state.run_logout_worker_once().await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM hekatekey_broker_auth_states")
        .fetch_one(&server.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    server.db.cleanup().await;
}

/// What the application asks about the age of the sign-in is asked of the
/// provider, and the provider's `auth_time` is this server's.
#[tokio::test]
async fn a_sign_in_is_as_old_as_the_provider_says() {
    let upstream = MockUpstreamIdp::start("age-secret-1").await;
    let Some(server) = BrokerServer::start("broker_age", &upstream).await else {
        return;
    };
    let (owner, org_id) = corp(&server, &upstream, json!({})).await;
    let slug = server.url("/organizations/current/slug");
    let named = owner.put(slug).json(&json!({ "slug": "acme" }));
    assert_eq!(named.send().await.unwrap().status(), StatusCode::OK);
    let client = owner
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
    let client: Value = client.json().await.unwrap();
    let request = format!(
        "/realms/acme/protocol/openid-connect/auth?client_id={}&response_type=code\
         &redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&code_challenge={}\
         &code_challenge_method=S256&kc_idp_hint=corp",
        client["clientId"].as_str().unwrap(),
        s256_challenge("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
    );
    let location = |response: &reqwest::Response| {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        response.headers()["location"].to_str().unwrap().to_string()
    };
    upstream.set_next_user(someone("age-1", "new@corp.test", "New"));

    /// What the provider says in `auth_time`.
    #[derive(Clone, Debug)]
    enum Says {
        Ago(i64),
        Other(Value),
    }
    use Says::{Ago, Other};
    let fresh = [("prompt", "login"), ("max_age", "0")];
    let hour = [("max_age", "3600")];
    let nothing = || Other(Value::Null);

    // `waited`: how long ago the user was sent to the provider, in seconds.
    let sign_in = async |wanted: &str, asked: &[(&str, &str)], waited: i64, says: Says| {
        let case = format!("{wanted}, {waited}, {says:?}");
        let browser = server.client();
        let auth = browser.get(server.url(&format!("{request}{wanted}")));
        let login = location(&auth.send().await.unwrap());
        let authorize = location(&browser.get(login).send().await.unwrap());
        let params: Vec<(String, String)> = url::Url::parse(&authorize)
            .unwrap()
            .query_pairs()
            .into_owned()
            .filter(|(name, _)| ["prompt", "max_age"].contains(&name.as_str()))
            .collect();
        let asked: Vec<(String, String)> = asked
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        assert_eq!(params, asked, "{case}");
        sqlx::query(
            "UPDATE hekatekey_broker_auth_states
             SET expires_at = expires_at - make_interval(secs => $1)",
        )
        .bind(waited as f64)
        .execute(&server.pool)
        .await
        .unwrap();

        let auth_time = match says {
            Ago(seconds) => json!(Utc::now().timestamp() - seconds),
            Other(value) => value,
        };
        *upstream.inner.auth_time.lock().unwrap() = auth_time.clone();
        let callback = upstream.simulate_authorize_redirect(&authorize);
        let status = status_of(&browser, callback).await;
        let me = status_of(&browser, server.url("/auth/me")).await;
        if status == StatusCode::BAD_REQUEST {
            assert_eq!(me, StatusCode::UNAUTHORIZED, "{case}");
            return false;
        }
        assert_eq!(status, StatusCode::SEE_OTHER, "{case}");
        assert_eq!(me, StatusCode::OK, "{case}");
        let kept: chrono::DateTime<Utc> = sqlx::query_scalar(
            "SELECT auth_time FROM hekatekey_sessions ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&server.pool)
        .await
        .unwrap();
        // Of the provider, or this server's own when it does not say.
        match auth_time.as_f64() {
            Some(said) => assert_eq!(kept.timestamp(), said as i64, "{case}"),
            None => assert!((Utc::now() - kept).num_seconds() < 60, "{case}"),
        }
        true
    };

    for (wanted, asked, waited, says, accepted) in [
        ("", &[][..], 0, Ago(86_400), true),
        ("", &[], 0, nothing(), true),
        ("&max_age=3600", &hour, 0, Ago(3_720), false),
        ("&max_age=3600", &hour, 0, Ago(3_480), true),
        ("&max_age=3600", &hour, 0, nothing(), false),
        // `max_age` counts from now, however long the sign-in took.
        ("&max_age=3600", &hour, 300, Ago(3_720), false),
        ("&prompt=login", &fresh, 0, Ago(120), false),
        ("&prompt=login", &fresh, 0, Ago(0), true),
        ("&prompt=login", &fresh, 0, nothing(), false),
        ("&max_age=0", &fresh, 0, Ago(120), false),
        ("&max_age=0", &fresh, 0, nothing(), false),
        // A new sign-in is one since the user was sent there.
        ("&prompt=login", &fresh, 300, Ago(240), true),
        ("&max_age=0", &fresh, 300, Ago(240), true),
        ("&prompt=login", &fresh, 300, Ago(420), false),
        // A number may have a fraction; anything else is no time.
        (
            "&prompt=login",
            &fresh,
            0,
            Other(json!(1_000_000_000.5)),
            false,
        ),
        ("", &[], 0, Other(json!(1_000_000_000.5)), true),
        ("", &[], 0, Other(json!("1000000000")), false),
        ("", &[], 0, Ago(-600), false),
        ("&prompt=login", &fresh, 0, Other(json!(i64::MAX)), false),
        (
            "&prompt=login",
            &fresh,
            0,
            Other(json!(8_210_266_876_799_i64)),
            false,
        ),
    ] {
        let case = format!("{wanted}, {waited}, {says:?}");
        let answer = sign_in(wanted, asked, waited, says).await;
        assert_eq!(answer, accepted, "{case}");
    }

    server.db.cleanup().await;
}

/// A provider and a link of before the settings go on as they were.
#[tokio::test]
async fn a_provider_of_an_earlier_version_keeps_its_links() {
    let Some((pool, db)) = isolated_pool("broker_migrate").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let sql = hekatekey_postgres::broker_store::SETTINGS_MIGRATIONS;
    let all = hekatekey_postgres::schema::ALL_MIGRATIONS;
    let version = all.iter().find(|m| m.sql == sql).unwrap().version;
    sqlx::raw_sql(
        "DROP TABLE hekatekey_broker_tokens; \
         ALTER TABLE hekatekey_identity_providers DROP COLUMN settings CASCADE",
    )
    .execute(&pool)
    .await
    .unwrap();
    let storage = hekatekey_postgres::storage(pool.clone());
    let org = storage
        .orgs
        .create_organization("Acme")
        .await
        .unwrap()
        .org_id;
    let (user, provider) = (Uuid::now_v7(), Uuid::now_v7());
    let email = Some("ada@acme.test");
    storage.orgs.upsert_user(user, email, None).await.unwrap();
    let (role, active) = (Role::Member, MemberStatus::Active);
    let joined = storage.orgs.add_member(org, user, role, active).await;
    joined.unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_identity_providers \
             (id, org_id, alias, display_name, provider_preset, issuer_url, \
              authorization_endpoint, token_endpoint, jwks_uri, client_id, scopes) \
         VALUES ($1, $2, 'up', 'Up', 'generic_oidc', 'https://up.test', 'https://up.test/a', \
                 'https://up.test/t', 'https://up.test/k', 'app', '{openid}')",
    )
    .bind(provider)
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_broker_federated_identities \
             (id, account_id, org_id, provider_id, external_subject) \
         VALUES ($1, $2, $3, $4, 'ada')",
    )
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(org)
    .bind(provider)
    .execute(&pool)
    .await
    .unwrap();

    for _ in 0..2 {
        sqlx::query("DELETE FROM hekatekey_schema_migrations WHERE version = $1")
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    }
    let providers = &storage.identity_providers;
    let read = providers.get_by_alias(org, "up").await.unwrap().unwrap();
    assert_eq!(read.settings, Default::default());
    let mut update = hekatekey_identity::broker::UpdateIdentityProvider {
        display_name: "Upstream".into(),
        provider_preset: read.provider_preset,
        issuer_url: read.issuer_url.clone(),
        authorization_endpoint: read.authorization_endpoint.clone(),
        token_endpoint: read.token_endpoint.clone(),
        jwks_uri: read.jwks_uri.clone(),
        userinfo_endpoint: read.userinfo_endpoint.clone(),
        client_id: read.client_id.clone(),
        encrypted_client_secret: None,
        scopes: read.scopes.clone(),
        enabled: true,
        jit_provisioning: read.jit_provisioning,
        link_by_verified_email: read.link_by_verified_email,
        settings: read.settings.clone(),
    };
    update.settings.store_tokens = true;
    let updated = providers.update(org, "up", update).await.unwrap();
    assert_eq!(updated.links_dropped, 0);
    let links = &storage.broker_identities;
    let link = links.find_by_subject(provider, "ada").await.unwrap();
    assert_eq!(link.unwrap().account_id, user);
    db.cleanup().await;
}
