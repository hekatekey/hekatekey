//! End-to-end integration tests for `hekatekey-lambda` running directly over
//! `tower_service::Service::call` with `lambda_http::Request` against DynamoDB
//! Local (`HEKATEKEY_TEST_DYNAMODB_ENDPOINT`).

use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::seal::{MlKem768Keypair, PassphraseKdfParams, HYBRID_ML_KEM_768_PROVIDER};
use hekatekey_identity::signing_key::{
    generate_signing_key_for, KeyEncryptionKey, KeyEncryptionKeyRing, LocalEs256Signer,
    SigningAlgorithm,
};
use hekatekey_identity::token::sign_jws;
use hekatekey_lambda::{bootstrap_app, build_outbound, LambdaApp, LambdaConfig};
use hekatekey_resource::jose::{parse_public_jwk_set, JwsAlgorithm};
use hekatekey_resource::token::{verify_jwt, TokenValidation};
use hekatekey_server::outbound::OutboundError;
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE,
    STRICT_TRANSPORT_SECURITY,
};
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
                    "secret": kc_client_secret,
                    "protocolMappers": [{
                        "name": "backend-svc-audience",
                        "protocol": "openid-connect",
                        "protocolMapper": "oidc-audience-mapper",
                        "config": {
                            "included.client.audience": "backend-svc",
                            "access.token.claim": "true"
                        }
                    }]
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
    );
    assert!(
        verified.is_ok(),
        "realm token verification failed: {verified:?}"
    );

    // Verify RequiredActionStore and DirectoryStore are active on DynamoDB
    // (no 501 Not Implemented on Lambda + DynamoDB).
    let req_actions = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/admin/realms/acme/authentication/required-actions",
            REAL_IP,
            &[(AUTHORIZATION.as_str(), &kc_bearer)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(req_actions.status(), StatusCode::OK);
    let actions_json = body_json(&req_actions);
    let mut update_pw = actions_json
        .as_array()
        .expect("required-actions array")
        .iter()
        .find(|entry| entry["alias"] == "UPDATE_PASSWORD")
        .expect("UPDATE_PASSWORD action")
        .clone();
    update_pw["defaultAction"] = json!(true);
    let put_action = invoke(
        &mut app,
        make_request(
            Method::PUT,
            "/admin/realms/acme/authentication/required-actions/UPDATE_PASSWORD",
            REAL_IP,
            &[
                (AUTHORIZATION.as_str(), &kc_bearer),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(update_pw.to_string()),
        ),
    )
    .await;
    assert_eq!(put_action.status(), StatusCode::NO_CONTENT);

    let create_ldap = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/admin/realms/acme/components",
            REAL_IP,
            &[
                (AUTHORIZATION.as_str(), &kc_bearer),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(
                json!({
                    "name": "corp-ldap",
                    "providerId": "ldap",
                    "providerType": "org.keycloak.storage.UserStorageProvider",
                    "config": {
                        "vendor": ["other"],
                        "connectionUrl": ["ldaps://ldap.example.test:636"],
                        "usersDn": ["ou=people,dc=example,dc=test"],
                        "bindDn": ["cn=reader,dc=example,dc=test"],
                        "bindCredential": ["ldap-bind-secret"],
                        "editMode": ["READ_ONLY"],
                        "enabled": ["false"]
                    }
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(create_ldap.status(), StatusCode::CREATED);
    let ldap_location = create_ldap
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("component Location header");
    let comp_id = ldap_location
        .rsplit('/')
        .next()
        .expect("component id")
        .to_string();

    let get_ldap = invoke(
        &mut app,
        make_request(
            Method::GET,
            &format!("/admin/realms/acme/components/{comp_id}"),
            REAL_IP,
            &[(AUTHORIZATION.as_str(), &kc_bearer)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(get_ldap.status(), StatusCode::OK);
    assert_eq!(body_json(&get_ldap)["name"], "corp-ldap");

    let del_ldap = invoke(
        &mut app,
        make_request(
            Method::DELETE,
            &format!("/admin/realms/acme/components/{comp_id}"),
            REAL_IP,
            &[(AUTHORIZATION.as_str(), &kc_bearer)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(del_ldap.status(), StatusCode::NO_CONTENT);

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

#[test]
fn lambda_hsts_and_jar_rfc9101_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("build test runtime");
    rt.block_on(lambda_hsts_and_jar_rfc9101_e2e_inner());
}

async fn lambda_hsts_and_jar_rfc9101_e2e_inner() {
    let Some(endpoint) = dynamodb_endpoint() else {
        eprintln!(
            "skipping lambda_hsts_and_jar_rfc9101_e2e: HEKATEKEY_TEST_DYNAMODB_ENDPOINT unset"
        );
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Part 1: Plain HTTP issuer + plain HTTP request must NOT emit HSTS.
    let http_table = format!("hk_lambda_http_{}", Uuid::new_v4().simple());
    let http_db = format!("dynamodb://{endpoint}/{http_table}");
    let mut http_env = HashMap::new();
    http_env.insert("HEKATEKEY_DATABASE_URL".to_string(), http_db.clone());
    http_env.insert(
        "HEKATEKEY_ISSUER".to_string(),
        "http://127.0.0.1:8080".to_string(),
    );
    http_env.insert(
        "HEKATEKEY_ROOT_KEY_PASSPHRASE".to_string(),
        UNSEAL_PASSPHRASE.to_string(),
    );
    http_env.insert("HEKATEKEY_AUTO_INIT".to_string(), "true".to_string());
    http_env.insert("HEKATEKEY_CREATE_TABLE".to_string(), "true".to_string());
    http_env.insert(
        "HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL".to_string(),
        ADMIN_EMAIL.to_string(),
    );
    http_env.insert(
        "HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD".to_string(),
        ADMIN_PASSWORD.to_string(),
    );
    let http_cfg = LambdaConfig::from_lookup(|k| http_env.get(k).cloned()).unwrap();
    let mut http_app = bootstrap_app(&http_cfg)
        .await
        .expect("bootstrap http lambda app");
    let http_disc = invoke(
        &mut http_app,
        make_request(
            Method::GET,
            "/.well-known/openid-configuration",
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(http_disc.status(), StatusCode::OK);
    assert!(
        http_disc.headers().get(STRICT_TRANSPORT_SECURITY).is_none(),
        "plain http:// issuer must not emit HSTS"
    );
    drop(http_app);
    drop_table(&http_db).await;

    // Part 2: HTTPS issuer + Lambda Function URL emits HSTS AND verifies RFC 9101 JAR
    // cleanly for in-realm clients while isolating cross-realm clients.
    let table = format!("hk_lambda_jar_{}", Uuid::new_v4().simple());
    let database_url = format!("dynamodb://{endpoint}/{table}");
    let seed = MlKem768Keypair::generate();
    let seed_hex = seed.seed_hex();
    let cfg = make_config(&database_url, seed_hex.as_str(), "ES256");
    let mut app = bootstrap_app(&cfg).await.expect("bootstrap https app");

    // Verify HSTS on root discovery and healthz under HTTPS issuer.
    let disc = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/.well-known/openid-configuration",
            REAL_IP,
            &[("x-forwarded-proto", "https")],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(disc.status(), StatusCode::OK);
    assert_eq!(
        disc.headers()
            .get(STRICT_TRANSPORT_SECURITY)
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );

    // Log in as operator, enable Keycloak Admin, and create realm `jar-realm`.
    let login = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/auth/login",
            REAL_IP,
            &[("content-type", "application/json"), ("origin", ISSUER)],
            LambdaBody::Text(json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).to_string()),
        ),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let session_cookie = extract_cookie(&login, "hekatekey_session").unwrap();
    let me = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/auth/me",
            REAL_IP,
            &[(COOKIE.as_str(), &session_cookie)],
            LambdaBody::Empty,
        ),
    )
    .await;
    let default_org_id = body_json(&me)["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();

    let enable_kc = invoke(
        &mut app,
        make_request(
            Method::PUT,
            "/admin/settings",
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (CONTENT_TYPE.as_str(), "application/json"),
                (ORIGIN.as_str(), ISSUER),
            ],
            LambdaBody::Text(
                json!({
                    "issuer": ISSUER,
                    "publicUrl": ISSUER,
                    "secureCookies": true,
                    "keycloakAdmin": { "passwordGrant": true }
                })
                .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(enable_kc.status(), StatusCode::OK);

    let tok_resp = invoke(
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
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let bearer = format!(
        "Bearer {}",
        body_json(&tok_resp)["access_token"].as_str().unwrap()
    );

    let create_realm = invoke(
        &mut app,
        make_request(
            Method::POST,
            "/admin/realms",
            REAL_IP,
            &[
                (AUTHORIZATION.as_str(), &bearer),
                (CONTENT_TYPE.as_str(), "application/json"),
            ],
            LambdaBody::Text(json!({ "realm": "jar-realm", "enabled": true }).to_string()),
        ),
    )
    .await;
    assert_eq!(create_realm.status(), StatusCode::CREATED);

    // Look up jar-realm's organization ID via Keycloak Admin API.
    let realm_info = invoke(
        &mut app,
        make_request(
            Method::GET,
            "/admin/realms/jar-realm",
            REAL_IP,
            &[(AUTHORIZATION.as_str(), &bearer)],
            LambdaBody::Empty,
        ),
    )
    .await;
    assert_eq!(realm_info.status(), StatusCode::OK);
    let realm_org_id = body_json(&realm_info)["id"].as_str().unwrap().to_string();

    // Generate an ES256 keypair for RFC 9101 JAR signing.
    let kek = KeyEncryptionKey::from_bytes(&[7u8; 32]).unwrap();
    let generated = generate_signing_key_for(SigningAlgorithm::Es256, &kek).unwrap();
    let ring = KeyEncryptionKeyRing::new(kek);
    let signer = LocalEs256Signer::open(&ring, &generated.kid, &generated.sealed_private).unwrap();
    let jwk_json = serde_json::to_value(&generated.public_jwk).unwrap();

    // Register a JAR client inside `jar-realm` AND another JAR client inside `Default` org.
    let client_payload = json!({
        "client_name": "JAR ES256 Client",
        "redirect_uris": ["https://rp.example/cb"],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "request_object_signing_alg": "ES256",
        "scope": "openid",
        "jwks": { "keys": [jwk_json] },
    });
    let in_realm_client_resp = invoke(
        &mut app,
        make_request(
            Method::POST,
            &format!("/admin/organizations/{realm_org_id}/clients"),
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (CONTENT_TYPE.as_str(), "application/json"),
                (ORIGIN.as_str(), ISSUER),
            ],
            LambdaBody::Text(client_payload.to_string()),
        ),
    )
    .await;
    assert_eq!(in_realm_client_resp.status(), StatusCode::CREATED);
    let in_realm_client_id = body_json(&in_realm_client_resp)["clientId"]
        .as_str()
        .unwrap()
        .to_string();

    let other_org_client_resp = invoke(
        &mut app,
        make_request(
            Method::POST,
            &format!("/admin/organizations/{default_org_id}/clients"),
            REAL_IP,
            &[
                (COOKIE.as_str(), &session_cookie),
                (CONTENT_TYPE.as_str(), "application/json"),
                (ORIGIN.as_str(), ISSUER),
            ],
            LambdaBody::Text(client_payload.to_string()),
        ),
    )
    .await;
    assert_eq!(other_org_client_resp.status(), StatusCode::CREATED);
    let other_org_client_id = body_json(&other_org_client_resp)["clientId"]
        .as_str()
        .unwrap()
        .to_string();

    let now = chrono::Utc::now().timestamp();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(b"jar-verifier-0123456789"));
    let realm_issuer = format!("{ISSUER}/realms/jar-realm");
    let valid_claims = json!({
        "iss": in_realm_client_id,
        "sub": in_realm_client_id,
        "aud": realm_issuer,
        "client_id": in_realm_client_id,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": "https://rp.example/cb",
        "state": "jar-state",
        "nonce": "jar-nonce",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "iat": now,
        "exp": now + 60,
        "jti": Uuid::new_v4().to_string(),
    });
    let valid_jar = sign_jws(&signer, Some("oauth-authz-req+jwt"), &valid_claims)
        .await
        .expect("sign valid JAR");

    let auth_path = format!(
        "/realms/jar-realm/protocol/openid-connect/auth?client_id={}&request={}",
        in_realm_client_id, valid_jar
    );
    let jar_resp = invoke(
        &mut app,
        make_request(
            Method::GET,
            &auth_path,
            REAL_IP,
            &[("x-forwarded-proto", "https")],
            LambdaBody::Empty,
        ),
    )
    .await;
    let loc = jar_resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        jar_resp.status() == StatusCode::OK
            || (jar_resp.status().is_redirection() && !loc.contains("error=")),
        "valid in-realm JAR must be accepted, got status={} location={loc}",
        jar_resp.status()
    );
    assert_eq!(
        jar_resp
            .headers()
            .get(STRICT_TRANSPORT_SECURITY)
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains"),
        "HTTPS realm authorization endpoint must emit HSTS"
    );

    // Replaying the exact same JAR jti must be rejected.
    let replay_resp = invoke(
        &mut app,
        make_request(Method::GET, &auth_path, REAL_IP, &[], LambdaBody::Empty),
    )
    .await;
    let replay_loc = replay_resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        replay_loc.contains("error=invalid_request_object"),
        "replayed JAR jti must be rejected, got status={} location={replay_loc}",
        replay_resp.status()
    );

    // Cross-realm JAR (Default-org client targeting /realms/jar-realm) must be cleanly
    // rejected as invalid_request (cross-realm isolation), not a server verification error.
    let cross_claims = json!({
        "iss": other_org_client_id,
        "sub": other_org_client_id,
        "aud": realm_issuer,
        "client_id": other_org_client_id,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": "https://rp.example/cb",
        "state": "cross-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "iat": now,
        "exp": now + 60,
        "jti": Uuid::new_v4().to_string(),
    });
    let cross_jar = sign_jws(&signer, Some("oauth-authz-req+jwt"), &cross_claims)
        .await
        .expect("sign cross-realm JAR");
    let cross_resp = invoke(
        &mut app,
        make_request(
            Method::GET,
            &format!(
                "/realms/jar-realm/protocol/openid-connect/auth?client_id={}&request={}",
                other_org_client_id, cross_jar
            ),
            REAL_IP,
            &[],
            LambdaBody::Empty,
        ),
    )
    .await;
    let cross_loc = cross_resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        cross_loc.contains("error=invalid_request&")
            && !cross_loc.contains("could+not+be+verified"),
        "cross-realm JAR must return clean invalid_request, got status={} location={cross_loc}",
        cross_resp.status()
    );

    drop(app);
    drop_table(&database_url).await;
}
