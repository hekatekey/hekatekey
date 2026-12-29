//! This server signs ID tokens, UserInfo, JARM, JWT introspection and
//! back-channel logout only with ML-DSA-65 or ML-DSA-87. A client that
//! names RS256, ES256 or PS256 on a signed-response algorithm is refused
//! at registration, including under a FAPI profile. Inbound verification
//! (client JWT, request objects, DPoP) still accepts the classical
//! algorithms those proofs use.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_server::testing;
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::oauth::DpopKey;
use testing::oidc::*;
use testing::{database, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CLASSICAL: [&str; 3] = ["RS256", "ES256", "PS256"];
const RESPONSE_ALGS: [&str; 4] = [
    "id_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "authorization_signed_response_alg",
    "introspection_signed_response_alg",
];
const SIGNED_LISTS: [&str; 4] = [
    "id_token_signing_alg_values_supported",
    "userinfo_signing_alg_values_supported",
    "authorization_signing_alg_values_supported",
    "introspection_signing_alg_values_supported",
];

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn post_client(app: &App, user: &User, metadata: Value) -> (u16, Value) {
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&metadata)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}

async fn sign_in(app: &App, email: &str, client_id: &str, secret: &str) -> Value {
    let browser = Browser::new(app);
    let request = Authorize::new(client_id, REDIRECT).set("scope", "openid profile email");
    let login = browser.open(&request.url(&app.base)).await.page();
    let next = browser.login(&login, email, PASSWORD).await;
    let landing = match next.param("code") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    let code = landing.param("code").expect("authorization code");
    let (status, _, tokens) = exchange(
        app,
        client_id,
        Some(secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    tokens
}

fn alg_of(token: &str) -> String {
    decode_jwt(token).0["alg"]
        .as_str()
        .expect("alg")
        .to_string()
}

fn assert_only_pqc(list: &Value, name: &str) {
    let values: Vec<&str> = list
        .as_array()
        .unwrap_or_else(|| panic!("{name} is not a list: {list}"))
        .iter()
        .map(|v| v.as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        values,
        ["ML-DSA-65", "ML-DSA-87"],
        "{name} advertises a signature this server does not produce"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_cannot_ask_this_server_to_sign_with_rs256_es256_or_ps256() {
    let Some(db) = database("pqc_client_sign").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;

    for field in RESPONSE_ALGS {
        for alg in CLASSICAL {
            let mut metadata = web_client(REDIRECT);
            metadata[field] = json!(alg);
            let (status, body) = post_client(&app, &user, metadata).await;
            assert_eq!(status, 400, "{field} {alg} was accepted: {body}");
        }
    }

    let mut chosen = web_client(REDIRECT);
    chosen["id_token_signed_response_alg"] = json!("ML-DSA-87");
    chosen["userinfo_signed_response_alg"] = json!("ML-DSA-65");
    chosen["authorization_signed_response_alg"] = json!("ML-DSA-87");
    chosen["introspection_signed_response_alg"] = json!("ML-DSA-65");
    let (status, created) = post_client(&app, &user, chosen).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(
        created["metadata"]["id_token_signed_response_alg"],
        "ML-DSA-87"
    );
    let client_id = created["clientId"].as_str().unwrap().to_string();
    let secret = created["clientSecret"].as_str().unwrap().to_string();

    let tokens = sign_in(&app, &user.email, &client_id, &secret).await;
    let id_token = tokens["id_token"].as_str().unwrap();
    assert_eq!(alg_of(id_token), "ML-DSA-87");
    verify_with_jwks(&app, id_token).await;

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("response_mode", "query.jwt");
    let login = browser.open(&request.url(&app.base)).await.page();
    let next = browser.login(&login, &user.email, PASSWORD).await;
    let landing = match next.param("response") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    let jarm = landing.param("response").expect("JARM");
    assert_eq!(alg_of(&jarm), "ML-DSA-87");
    verify_with_jwks(&app, &jarm).await;

    let access = tokens["access_token"].as_str().unwrap();
    let userinfo = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(userinfo.status().as_u16(), 200);
    let userinfo_jwt = userinfo.text().await.unwrap();
    assert_eq!(alg_of(&userinfo_jwt), "ML-DSA-65");
    verify_with_jwks(&app, &userinfo_jwt).await;

    let introspected = reqwest::Client::new()
        .post(app.url("/oauth/introspect"))
        .header(
            reqwest::header::ACCEPT,
            "application/token-introspection+jwt",
        )
        .basic_auth(&client_id, Some(&secret))
        .form(&[("token", access)])
        .send()
        .await
        .unwrap();
    assert_eq!(introspected.status().as_u16(), 200);
    let introspection_jwt = introspected.text().await.unwrap();
    assert_eq!(alg_of(&introspection_jwt), "ML-DSA-65");
    verify_with_jwks(&app, &introspection_jwt).await;

    let mut plain = web_client(REDIRECT);
    plain["client_name"] = json!("Default Alg");
    let (status, created) = post_client(&app, &user, plain).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(
        created["metadata"]["id_token_signed_response_alg"],
        "ML-DSA-65"
    );
    let tokens = sign_in(
        &app,
        &user.email,
        created["clientId"].as_str().unwrap(),
        created["clientSecret"].as_str().unwrap(),
    )
    .await;
    assert_eq!(alg_of(tokens["id_token"].as_str().unwrap()), "ML-DSA-65");
    assert_eq!(
        alg_of(tokens["access_token"].as_str().unwrap()),
        "ML-DSA-65"
    );

    let discovery: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for name in SIGNED_LISTS {
        assert_only_pqc(&discovery[name], name);
    }
    let inbound = &discovery["request_object_signing_alg_values_supported"];
    assert!(inbound.as_array().unwrap().contains(&json!("ES256")));
    assert!(inbound.as_array().unwrap().contains(&json!("RS256")));
    let jwks: Value = reqwest::get(app.url("/.well-known/jwks.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let published: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key["alg"].as_str())
        .collect();
    for alg in ["ML-DSA-65", "ML-DSA-87", "ES256", "PS256", "RS256"] {
        assert!(published.contains(&alg), "JWKS still publishes {alg}");
    }
}

struct FapiClient {
    id: String,
    key: JwsSigningKey,
}

impl FapiClient {
    fn assertion(&self, app: &App) -> String {
        self.key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({
                    "iss": self.id,
                    "sub": self.id,
                    "aud": app.base,
                    "iat": now(),
                    "exp": now() + 60,
                    "jti": uuid::Uuid::new_v4().to_string()
                }),
            )
            .unwrap()
    }

    fn auth(&self, app: &App, form: &mut Vec<(&str, String)>) {
        form.push(("client_assertion_type", ASSERTION_TYPE.to_string()));
        form.push(("client_assertion", self.assertion(app)));
    }
}

async fn push(app: &App, form: &[(&str, String)], headers: &[(&str, String)]) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/par"))
        .form(form);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn token(
    app: &App,
    form: &[(&str, String)],
    headers: &[(&str, String)],
) -> (u16, HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(form);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    (
        status,
        headers,
        response.json().await.unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fapi_profile_signs_responses_with_ml_dsa_not_ps256() {
    let Some(db) = database("pqc_fapi_sign").await else {
        return;
    };
    let app = spawn(&db, json!({ "fapiProfile": "fapi2-security" })).await;
    let user = signup(&app, "ada@example.com", "Acme").await;

    let discovery: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for name in SIGNED_LISTS {
        assert_only_pqc(&discovery[name], name);
    }
    let requests = &discovery["request_object_signing_alg_values_supported"];
    assert!(requests.as_array().unwrap().contains(&json!("ES256")));
    assert!(requests.as_array().unwrap().contains(&json!("PS256")));
    let auth_algs = &discovery["token_endpoint_auth_signing_alg_values_supported"];
    assert!(auth_algs.as_array().unwrap().contains(&json!("ES256")));
    assert!(discovery["dpop_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("ES256")));

    for alg in CLASSICAL {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let mut metadata = web_client(REDIRECT);
        metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
        metadata["jwks"] = json!({ "keys": [key.public_jwk("k1").unwrap()] });
        metadata["id_token_signed_response_alg"] = json!(alg);
        let (status, body) = post_client(&app, &user, metadata).await;
        assert_eq!(status, 400, "FAPI accepted {alg}: {body}");
    }

    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let mut metadata = web_client(REDIRECT);
    metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
    metadata["jwks"] = json!({ "keys": [key.public_jwk("k1").unwrap()] });
    let (status, created) = post_client(&app, &user, metadata).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(
        created["metadata"]["id_token_signed_response_alg"],
        "ML-DSA-65"
    );
    let client = FapiClient {
        id: created["clientId"].as_str().unwrap().to_string(),
        key,
    };
    let dpop = DpopKey::generate();
    let request = Authorize::new(&client.id, REDIRECT);
    let mut form: Vec<(&str, String)> = request
        .params
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    client.auth(&app, &mut form);
    let proof = dpop.proof("POST", &format!("{}/oauth/par", app.base), None, None);
    let (status, pushed) = push(&app, &form, &[("DPoP", proof)]).await;
    assert_eq!(status, 201, "{pushed}");
    let request_uri = pushed["request_uri"].as_str().unwrap();
    let url = format!(
        "{}/oauth/authorize?client_id={}&request_uri={}",
        app.base,
        client.id,
        form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    );
    let browser = Browser::new(&app);
    let opened = browser.open(&url).await;
    let next = browser.login(&opened.page(), &user.email, PASSWORD).await;
    let landing = match next.param("code") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    let code = landing.param("code").expect("authorization code");
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", REDIRECT.to_string()),
        ("code_verifier", request.verifier.clone().unwrap()),
    ];
    client.auth(&app, &mut form);
    let proof = dpop.proof("POST", &format!("{}/oauth/token", app.base), None, None);
    let (status, _, tokens) = token(&app, &form, &[("DPoP", proof)]).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(alg_of(tokens["id_token"].as_str().unwrap()), "ML-DSA-65");
    assert_eq!(
        alg_of(tokens["access_token"].as_str().unwrap()),
        "ML-DSA-65"
    );
    verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
}
