//! End-to-end integration tests for `hekatekey-lambda` running directly over
//! `tower_service::Service::call` with `lambda_http::Request` against DynamoDB
//! Local (`HEKATEKEY_TEST_DYNAMODB_ENDPOINT`).

use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::seal::{MlKem768Keypair, PassphraseKdfParams, HYBRID_ML_KEM_768_PROVIDER};
use hekatekey_lambda::{bootstrap_app, build_outbound, LambdaApp, LambdaConfig};
use hekatekey_resource::jose::{parse_public_jwk_set, JwsAlgorithm};
use hekatekey_resource::token::{verify_jwt, TokenValidation};
use hekatekey_server::outbound::OutboundError;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use http::{Method, Request as HttpRequest, StatusCode};
use lambda_http::aws_lambda_events::apigw::{
    ApiGatewayV2httpRequestContext, ApiGatewayV2httpRequestContextHttpDescription,
};
use lambda_http::request::RequestContext;
use lambda_http::{Body as LambdaBody, Request, Response};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower_service::Service;
use uuid::Uuid;

const ISSUER: &str = "https://auth.lambda.example";
const ADMIN_EMAIL: &str = "ops@lambda.example";
const ADMIN_PASSWORD: &str = "LambdaAdmin!2026#SecurePass";
const UNSEAL_PASSPHRASE: &str = "correct horse battery staple pqc";
const REAL_IP: &str = "203.0.113.77";

fn dynamodb_endpoint() -> Option<String> {
    std::env::var("HEKATEKEY_TEST_DYNAMODB_ENDPOINT").ok()
}

fn make_request(
    method: Method,
    uri: &str,
    source_ip: &str,
    headers: &[(&str, &str)],
    body: LambdaBody,
) -> Request {
    let mut ctx = ApiGatewayV2httpRequestContext::default();
    ctx.http = ApiGatewayV2httpRequestContextHttpDescription::default();
    ctx.http.source_ip = Some(source_ip.to_string());
    ctx.http.method = method.clone();

    let mut builder = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header(HOST, "auth.lambda.example");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(body).unwrap();
    req.extensions_mut()
        .insert(RequestContext::ApiGatewayV2(ctx));
    req
}

async fn invoke(app: &mut LambdaApp, req: Request) -> Response<LambdaBody> {
    let mut app = app.clone();
    tokio::spawn(async move { app.call(req).await.expect("lambda invocation succeeded") })
        .await
        .expect("invocation task joined")
}

fn body_json(resp: &Response<LambdaBody>) -> Value {
    match resp.body() {
        LambdaBody::Text(s) => serde_json::from_str(s).unwrap_or_else(|e| {
            panic!("invalid JSON body ({e}): {s}");
        }),
        LambdaBody::Binary(b) => serde_json::from_slice(b).expect("valid JSON binary body"),
        LambdaBody::Empty => Value::Null,
        _ => Value::Null,
    }
}

fn extract_cookie(resp: &Response<LambdaBody>, name: &str) -> Option<String> {
    for val in resp.headers().get_all(SET_COOKIE) {
        let s = val.to_str().ok()?;
        let pair = s.split(';').next()?.trim();
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(format!("{k}={v}"));
            }
        }
    }
    None
}

async fn drop_table(database_url: &str) {
    if let Ok(table) = hekatekey_dynamodb::connect::open(database_url).await {
        for _ in 0..30 {
            if table
                .client()
                .delete_table()
                .table_name(table.name())
                .send()
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
}

fn make_config(database_url: &str, seed_hex: &str, signing_alg: &str) -> LambdaConfig {
    let map: HashMap<String, String> = HashMap::from([
        ("HEKATEKEY_DATABASE_URL".into(), database_url.to_string()),
        ("HEKATEKEY_ISSUER".into(), ISSUER.to_string()),
        (
            "HEKATEKEY_ROOT_KEY_PROVIDER".into(),
            "hybrid-ml-kem-768".into(),
        ),
        (
            "HEKATEKEY_ROOT_KEY_PASSPHRASE".into(),
            UNSEAL_PASSPHRASE.to_string(),
        ),
        ("HEKATEKEY_ML_KEM_SEED_HEX".into(), seed_hex.to_string()),
        ("HEKATEKEY_AUTO_INIT".into(), "true".into()),
        ("HEKATEKEY_CREATE_TABLE".into(), "true".into()),
        (
            "HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL".into(),
            ADMIN_EMAIL.to_string(),
        ),
        (
            "HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD".into(),
            ADMIN_PASSWORD.to_string(),
        ),
        ("HEKATEKEY_BOOTSTRAP_ORG_NAME".into(), "LambdaCorp".into()),
        (
            "HEKATEKEY_SIGNING_ALGORITHM".into(),
            signing_alg.to_string(),
        ),
    ]);
    let mut cfg = LambdaConfig::from_lookup(|k| map.get(k).cloned()).unwrap();
    cfg.kdf_params = PassphraseKdfParams::insecure_for_tests();
    cfg
}

async fn login_admin(app: &mut LambdaApp) -> (String, String) {
    let login = invoke(
        app,
        make_request(
            Method::POST,
            "/auth/login",
            REAL_IP,
            &[
                (CONTENT_TYPE.as_str(), "application/json"),
                ("x-forwarded-for", "198.51.100.99, 1.2.3.4"),
            ],
            LambdaBody::Text(
                json!({
                    "email": ADMIN_EMAIL,
                    "password": ADMIN_PASSWORD,
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK, "{:?}", login.body());
    let set_cookie_header = login
        .headers()
        .get(SET_COOKIE)
        .expect("session cookie set")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie_header.contains("Secure"));
    assert!(set_cookie_header.contains("HttpOnly"));
    let session_cookie = extract_cookie(&login, "hekatekey_session").expect("session cookie");

    let me = invoke(
        app,
        make_request(
            Method::GET,
            "/auth/me",
            REAL_IP,
            &[(COOKIE.as_str(), &session_cookie)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(me.status(), StatusCode::OK);
    let org_id = body_json(&me)["organization"]["organizationId"]
        .as_str()
        .expect("organization.organizationId")
        .to_string();
    (session_cookie, org_id)
}

async fn check_alg(
    app: &mut LambdaApp,
    session_cookie: &str,
    expected_alg: JwsAlgorithm,
    expected_kty: &str,
) {
    let tok_resp = invoke(
        app,
        make_request(
            Method::POST,
            "/auth/token",
            REAL_IP,
            &[(COOKIE.as_str(), session_cookie), (ORIGIN.as_str(), ISSUER)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(
        tok_resp.status(),
        StatusCode::OK,
        "token mint failed for {expected_alg:?}: {:?}",
        tok_resp.body()
    );
    let jwt = body_json(&tok_resp)["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();

    let jwks_resp = invoke(
        app,
        make_request(
            Method::GET,
            "/.well-known/jwks.json",
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(jwks_resp.status(), StatusCode::OK);
    let jwks_json = body_json(&jwks_resp);
    let keys = jwks_json["keys"].as_array().expect("jwks keys");
    assert!(
        keys.iter()
            .any(|k| k["alg"] == expected_alg.as_str() && k["kty"] == expected_kty),
        "JWKS missing alg={} kty={}: {jwks_json}",
        expected_alg.as_str(),
        expected_kty
    );

    let parsed_jwks = parse_public_jwk_set(&jwks_json).expect("parse JWKS");
    let mut validation = TokenValidation::new(ISSUER, ISSUER);
    validation.algorithms = vec![expected_alg];
    let verified = verify_jwt(
        &jwt,
        &parsed_jwks,
        &validation,
        chrono::Utc::now().timestamp(),
    )
    .expect("hekatekey-resource verified token");
    assert_eq!(verified.iss, ISSUER);
}

#[tokio::test(flavor = "multi_thread")]
async fn lambda_cold_start_hybrid_ml_kem_768_pqc_and_classical_tokens_e2e() {
    let Some(endpoint) = dynamodb_endpoint() else {
        eprintln!("skipping: HEKATEKEY_TEST_DYNAMODB_ENDPOINT not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let table_name = format!("hekatekey_lambda_pqc_{}", Uuid::new_v4().simple());
    let database_url = format!("dynamodb://{}/{table_name}", endpoint.trim_end_matches('/'));
    let ml_kem = MlKem768Keypair::generate();
    let cfg = make_config(&database_url, &ml_kem.seed_hex(), "ML-DSA-65");

    let mut app = Box::pin(bootstrap_app(&cfg))
        .await
        .expect("first cold start");

    // Idempotent second cold start on the already-initialized table.
    let app_second = Box::pin(bootstrap_app(&cfg))
        .await
        .expect("second cold start unseals existing hybrid ML-KEM-768 seal");
    assert!(!app_second.state().is_sealed());
    drop(app_second);

    // Health, readiness, discovery.
    assert_eq!(
        invoke(
            &mut app,
            make_request(Method::GET, "/healthz", REAL_IP, &[], LambdaBody::Empty),
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        invoke(
            &mut app,
            make_request(Method::GET, "/readyz", REAL_IP, &[], LambdaBody::Empty),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let disc = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/.well-known/openid-configuration",
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(disc.status(), StatusCode::OK);
    assert_eq!(body_json(&disc)["issuer"], ISSUER);

    // Sign in with spoofed X-Forwarded-For and verify AWS source_ip wins in audit trail.
    let (session_cookie, _org_id) = login_admin(&mut app).await;
    let seal = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/admin/seal",
            REAL_IP,
            &[(COOKIE.as_str(), &session_cookie)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(seal.status(), StatusCode::OK);
    let seal_json = body_json(&seal);
    assert_eq!(seal_json["sealed"], false);
    assert_eq!(seal_json["provider"], HYBRID_ML_KEM_768_PROVIDER);

    let audit = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/organizations/current/audit-events",
            REAL_IP,
            &[(COOKIE.as_str(), &session_cookie)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(audit.status(), StatusCode::OK);
    let events = body_json(&audit)["events"]
        .as_array()
        .expect("audit events")
        .clone();
    assert!(events.iter().any(|ev| ev["ip"] == REAL_IP));
    assert!(!events
        .iter()
        .any(|ev| ev["ip"] == "1.2.3.4" || ev["ip"] == "198.51.100.99"));

    // Verify PQC (ML-DSA-65, ML-DSA-87) and classical (ES256, RS256) tokens with hekatekey-resource.
    check_alg(&mut app, &session_cookie, JwsAlgorithm::MlDsa65, "AKP").await;
    for (alg_name, alg_enum, kty) in [
        ("ML-DSA-87", JwsAlgorithm::MlDsa87, "AKP"),
        ("ES256", JwsAlgorithm::Es256, "EC"),
        ("RS256", JwsAlgorithm::Rs256, "RSA"),
    ] {
        let put_settings = invoke(
            &mut app,
            make_request(
                Method::PUT,
                "/admin/settings",
                REAL_IP,
                &[
                    (COOKIE.as_str(), &session_cookie),
                    (ORIGIN.as_str(), ISSUER),
                    (CONTENT_TYPE.as_str(), "application/json"),
                ],
                LambdaBody::Text(
                    json!({
                        "issuer": ISSUER,
                        "publicUrl": ISSUER,
                        "secureCookies": true,
                        "tokens": { "signingAlgorithm": alg_name }
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
        assert_eq!(put_settings.status(), StatusCode::OK);
        check_alg(&mut app, &session_cookie, alg_enum, kty).await;
    }

    drop(app);
    drop_table(&database_url).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lambda_oidc_browser_login_and_admin_client_crud_e2e() {
    let Some(endpoint) = dynamodb_endpoint() else {
        eprintln!("skipping: HEKATEKEY_TEST_DYNAMODB_ENDPOINT not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let table_name = format!("hekatekey_lambda_oidc_{}", Uuid::new_v4().simple());
    let database_url = format!("dynamodb://{}/{table_name}", endpoint.trim_end_matches('/'));
    let ml_kem = MlKem768Keypair::generate();
    let cfg = make_config(&database_url, &ml_kem.seed_hex(), "ML-DSA-65");
    let mut app = Box::pin(bootstrap_app(&cfg)).await.expect("bootstrap");

    let (session_cookie, org_id) = login_admin(&mut app).await;
    let clients_path = format!("/admin/organizations/{org_id}/clients");
    let create_client = invoke(
        &mut app,
        make_request(
            Method::POST,
            &clients_path,
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (ORIGIN.as_str(), ISSUER),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(
                json!({
                    "client_name": "Lambda Web App",
                    "redirect_uris": ["https://app.lambda.example/callback"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none"
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(create_client.status(), StatusCode::CREATED);
    let client_id = body_json(&create_client)["clientId"]
        .as_str()
        .expect("clientId")
        .to_string();

    // OIDC browser sign-in flow: authorize -> Set-Cookie interaction -> login submit.
    let verifier = "lambda_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let authz_uri = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.lambda.example%2Fcallback&scope=openid%20email&code_challenge={challenge}&code_challenge_method=S256&state=xyz123"
    );
    let authz = invoke(
        &mut app,
        make_request(Method::GET, &authz_uri, REAL_IP, &[], LambdaBody::Empty),
    )
    .await;
    assert_eq!(authz.status(), StatusCode::SEE_OTHER);
    let login_location = authz
        .headers()
        .get("location")
        .expect("redirect to login")
        .to_str()
        .unwrap()
        .to_string();
    let interaction_cookie = authz
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    assert!(!interaction_cookie.is_empty());

    let login_page = invoke(
        &mut app,
        make_request(
            Method::GET,
            &login_location,
            REAL_IP,
            &[(COOKIE.as_str(), &interaction_cookie)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(login_page.status(), StatusCode::OK);
    let page_html = match login_page.body() {
        LambdaBody::Text(s) => s.clone(),
        _ => panic!("expected HTML login page"),
    };
    let csrf = page_html
        .split_once("name=\"csrf\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(val, _)| val.to_string())
        .expect("csrf input");
    let interaction_id = login_location
        .split_once("interaction=")
        .map(|(_, rest)| rest.split('&').next().unwrap_or(rest).to_string())
        .expect("interaction query param");

    let form_body = format!(
        "interaction={interaction_id}&email={}&password={}&csrf={csrf}",
        ADMIN_EMAIL.replace('@', "%40"),
        ADMIN_PASSWORD.replace('!', "%21").replace('#', "%23")
    );
    let login_submit = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/login",
            REAL_IP,
            &[
                (COOKIE.as_str(), &interaction_cookie),
                (ORIGIN.as_str(), ISSUER),
                (CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded"),
            ],
            LambdaBody::Text(form_body),
        ),
    )
    .await;
    assert_eq!(login_submit.status(), StatusCode::SEE_OTHER);

    let del_client = invoke(
        &mut app,
        make_request(
            Method::DELETE,
            &format!("{clients_path}/{client_id}"),
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (ORIGIN.as_str(), ISSUER),
            ],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(del_client.status(), StatusCode::NO_CONTENT);

    drop(app);
    drop_table(&database_url).await;
}

#[test]
fn lambda_keycloak_realm_discovery_client_and_token_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .unwrap();
    rt.block_on(async {
        lambda_keycloak_realm_discovery_client_and_token_e2e_inner().await;
    });
}

async fn lambda_keycloak_realm_discovery_client_and_token_e2e_inner() {
    let Some(endpoint) = dynamodb_endpoint() else {
        eprintln!("skipping: HEKATEKEY_TEST_DYNAMODB_ENDPOINT not set");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let table_name = format!("hekatekey_lambda_kc_{}", Uuid::new_v4().simple());
    let database_url = format!("dynamodb://{}/{table_name}", endpoint.trim_end_matches('/'));
    let ml_kem = MlKem768Keypair::generate();
    let cfg = make_config(&database_url, &ml_kem.seed_hex(), "ML-DSA-65");
    let mut app = Box::pin(bootstrap_app(&cfg)).await.expect("bootstrap");

    let (session_cookie, _org_id) = login_admin(&mut app).await;
    let enable_kc = invoke(
        &mut app,
        make_request(
            Method::PUT,
            "/admin/settings",
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (ORIGIN.as_str(), ISSUER),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(
                json!({
                    "issuer": ISSUER,
                    "publicUrl": ISSUER,
                    "secureCookies": true,
                    "keycloakAdmin": { "passwordGrant": true },
                    "tokens": { "signingAlgorithm": "ML-DSA-65" }
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(enable_kc.status(), StatusCode::OK);

    let kc_token_resp = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/realms/master/protocol/openid-connect/token",
            REAL_IP,
            &[(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")],
            LambdaBody::Text(format!(
                "grant_type=password&client_id=admin-cli&username={}&password={}",
                ADMIN_EMAIL.replace('@', "%40"),
                ADMIN_PASSWORD.replace('!', "%21").replace('#', "%23")
            )),
        ),
    )
    .await;
    assert_eq!(kc_token_resp.status(), StatusCode::OK);
    let kc_bearer = format!(
        "Bearer {}",
        body_json(&kc_token_resp)["access_token"]
            .as_str()
            .expect("admin-cli access_token")
    );

    let create_realm = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/admin/realms",
            REAL_IP,
            &[
                (AUTHORIZATION.as_str(), &kc_bearer),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(
                json!({
                    "realm": "acme",
                    "displayName": "Acme Lambda Realm",
                    "enabled": true
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(create_realm.status(), StatusCode::CREATED);

    let realm_disc = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/realms/acme/.well-known/openid-configuration",
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(realm_disc.status(), StatusCode::OK);
    assert_eq!(
        body_json(&realm_disc)["issuer"],
        format!("{ISSUER}/realms/acme")
    );

    let kc_client_secret = "lambda-kc-secret-0123456789abcdef0123456789";
    let create_kc_client = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/admin/realms/acme/clients",
            REAL_IP,
            &[
                (AUTHORIZATION.as_str(), &kc_bearer),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(
                json!({
                    "clientId": "backend-svc",
                    "enabled": true,
                    "publicClient": false,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "secret": kc_client_secret
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(
        create_kc_client.status(),
        StatusCode::CREATED,
        "{:?}",
        create_kc_client.body()
    );

    let realm_tok = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/realms/acme/protocol/openid-connect/token",
            REAL_IP,
            &[(CONTENT_TYPE.as_str(), "application/x-www-form-urlencoded")],
            LambdaBody::Text(format!(
                "grant_type=client_credentials&client_id=backend-svc&client_secret={kc_client_secret}"
            )),
        ),
    )
    .await;
    assert_eq!(realm_tok.status(), StatusCode::OK, "{:?}", realm_tok.body());
    let realm_jwt = body_json(&realm_tok)["access_token"]
        .as_str()
        .expect("realm access_token")
        .to_string();

    let realm_jwks = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/realms/acme/protocol/openid-connect/certs",
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(realm_jwks.status(), StatusCode::OK);
    let realm_jwks_parsed =
        parse_public_jwk_set(&body_json(&realm_jwks)).expect("parse realm JWKS");
    let realm_issuer = format!("{ISSUER}/realms/acme");
    let verified = verify_jwt(
        &realm_jwt,
        &realm_jwks_parsed,
        &TokenValidation::new(&realm_issuer, "backend-svc"),
        chrono::Utc::now().timestamp(),
    )
    .or_else(|_| {
        verify_jwt(
            &realm_jwt,
            &realm_jwks_parsed,
            &TokenValidation::new(&realm_issuer, &realm_issuer),
            chrono::Utc::now().timestamp(),
        )
    });
    assert!(
        verified.is_ok(),
        "realm token verification failed: {verified:?}"
    );

    drop(app);
    drop_table(&database_url).await;
}

#[tokio::test]
async fn lambda_outbound_ssrf_blocks_imds_ecs_loopback_and_custom_runtime_api() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let outbound = build_outbound(
        &[
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "169.254.169.254".to_string(),
            "169.254.170.2".to_string(),
            "fd00:ec2::254".to_string(),
            "10.0.0.0/8".to_string(),
            "runtime.lambda.internal".to_string(),
        ],
        Some("10.99.0.1:9001"),
    )
    .unwrap();

    for blocked in [
        "https://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://127.0.0.1:9001/2018-06-01/runtime/invocation/next",
        "https://[::1]:9001/2018-06-01/runtime/invocation/next",
        "https://10.99.0.1:9001/2018-06-01/runtime/invocation/next",
    ] {
        let res = outbound.check(blocked).await;
        assert!(
            matches!(res, Err(OutboundError::ForbiddenAddress)),
            "expected ForbiddenAddress for {blocked}, got {res:?}"
        );
    }

    let outbound_host = build_outbound(
        &["runtime.lambda.internal".to_string()],
        Some("runtime.lambda.internal:9001"),
    )
    .unwrap();
    let res = outbound_host
        .check("https://runtime.lambda.internal:9001/2018-06-01/runtime/invocation/next")
        .await;
    assert!(
        matches!(res, Err(OutboundError::ForbiddenAddress)),
        "custom hostname AWS_LAMBDA_RUNTIME_API must be blocked, got {res:?}"
    );
}
