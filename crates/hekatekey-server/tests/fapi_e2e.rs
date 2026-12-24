//! The FAPI 2.0 profiles over real HTTP: the Security Profile (final) and
//! Message Signing (final), switched on for the deployment, an
//! organization or a client — pushed authorization requests only, PKCE,
//! sender-constrained tokens (DPoP or mutual TLS), private_key_jwt or mTLS
//! client authentication with the issuer as the only audience, PS256 /
//! ES256 / EdDSA, 60-second codes, no refresh-token rotation, signed
//! request objects and JARM under Message Signing, and registration that
//! refuses what the profile forbids. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::oauth::DpopKey;
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A `private_key_jwt` client and its key.
struct Client {
    id: String,
    key: JwsSigningKey,
}

impl Client {
    /// A client assertion with `aud`.
    fn assertion_for(&self, aud: Value) -> String {
        self.key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({ "iss": self.id, "sub": self.id, "aud": aud, "iat": now(),
                         "exp": now() + 60, "jti": uuid::Uuid::new_v4().to_string() }),
            )
            .unwrap()
    }

    /// The FAPI assertion: `aud` the issuer, as a string.
    fn assertion(&self, app: &App) -> String {
        self.assertion_for(json!(app.base))
    }

    fn auth(&self, app: &App, form: &mut Vec<(&str, String)>) {
        form.push(("client_assertion_type", ASSERTION_TYPE.to_string()));
        form.push(("client_assertion", self.assertion(app)));
    }
}

async fn fapi_client(app: &App, user: &User, extra: Value) -> Client {
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let mut metadata = web_client(REDIRECT);
    metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
    metadata["jwks"] = json!({ "keys": [key.public_jwk("k1").unwrap()] });
    for (k, v) in extra.as_object().unwrap() {
        metadata[k] = v.clone();
    }
    let (id, _) = register(app, user, metadata).await;
    Client { id, key }
}

/// `POST /oauth/par` with `form` and `headers`.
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

/// `POST /oauth/token` with `form` and `headers`.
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

fn owned(request: &Authorize) -> Vec<(&str, String)> {
    request
        .params
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect()
}

fn front(app: &App, client_id: &str, request_uri: &str) -> String {
    format!(
        "{}/oauth/authorize?client_id={client_id}&request_uri={}",
        app.base,
        form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    )
}

/// Push `request` for `client` (with a DPoP proof when `dpop`), sign in
/// and consent: the landing at the client.
async fn authorize(
    app: &App,
    browser: &Browser,
    user: &User,
    client: &Client,
    request: &Authorize,
    dpop: Option<&DpopKey>,
) -> Landing {
    let mut form = owned(request);
    client.auth(app, &mut form);
    let headers: Vec<(&str, String)> = dpop
        .map(|key| {
            (
                "DPoP",
                key.proof("POST", &format!("{}/oauth/par", app.base), None, None),
            )
        })
        .into_iter()
        .collect();
    let (status, body) = push(app, &form, &headers).await;
    assert_eq!(status, 201, "{body}");
    let url = front(app, &client.id, body["request_uri"].as_str().unwrap());
    match browser.open(&url).await {
        Landing::Page(page) if page.has("input[name=email]") => {
            match browser.login(&page, &user.email, PASSWORD).await {
                Landing::Page(consent) => browser.approve(&consent).await,
                landing => landing,
            }
        }
        Landing::Page(consent) if consent.has("button#consent-approve") => {
            browser.approve(&consent).await
        }
        landing => landing,
    }
}

async fn redeem(
    app: &App,
    client: &Client,
    code: &str,
    verifier: &str,
    dpop: Option<&DpopKey>,
) -> (u16, HeaderMap, Value) {
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", REDIRECT.to_string()),
        ("code_verifier", verifier.to_string()),
    ];
    client.auth(app, &mut form);
    let headers: Vec<(&str, String)> = dpop
        .map(|key| {
            (
                "DPoP",
                key.proof("POST", &format!("{}/oauth/token", app.base), None, None),
            )
        })
        .into_iter()
        .collect();
    token(app, &form, &headers).await
}

// req: fapi2-sp-5.3.2.2-b, fapi2-sp-5.3.2.1-d, fapi2-sp-5.3.2.1-e, fapi2-sp-5.3.2.1-l, fapi2-sp-5.3.2.1-i, fapi2-sp-5.3.2.1-k
// req: fapi2-sp-5.3.2.2-g, fapi2-sp-5.3.2.2-l, fapi2-sp-5.3.2.3-a, fapi2-sp-5.4.1-b, fapi2-sp-5.3.2.1-f, fapi2-ms-5-a, fapi2-sp-5.3.2.2-m
#[tokio::test(flavor = "multi_thread")]
async fn a_fapi_client_signs_in_through_par_and_gets_dpop_bound_tokens() {
    let Some((pool, db)) = isolated_pool("fapi_flow").await else {
        return;
    };
    // A configured code lifetime above FAPI's 60 seconds is capped.
    let app = spawn(
        &pool,
        json!({ "fapiProfile": "fapi2-security", "oauth": { "authorizationCodeTtlSeconds": 600 } }),
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client = fapi_client(&app, &user, json!({})).await;
    let dpop = DpopKey::generate();
    let browser = Browser::new(&app);
    let request = Authorize::new(&client.id, REDIRECT);
    let landing = authorize(&app, &browser, &user, &client, &request, Some(&dpop)).await;
    assert_eq!(landing.param("iss").as_deref(), Some(app.base.as_str()));
    let code = landing.param("code").expect("a code");
    let (created, expires): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as("SELECT created_at, expires_at FROM hekatekey_authorization_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!((expires - created).num_seconds() <= 60);
    let (status, _, tokens) = redeem(
        &app,
        &client,
        &code,
        request.verifier.as_ref().unwrap(),
        Some(&dpop),
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"], dpop.thumbprint());
    // The ID token: PS256, never RS256, under FAPI (the client registered
    // nothing, and registration under the profile defaults to PS256).
    let (header, _) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(header["alg"], "PS256");

    // Consent is asked again on the next authorization, whatever was
    // granted before.
    let again = Authorize::new(&client.id, REDIRECT);
    let mut form = owned(&again);
    client.auth(&app, &mut form);
    let (_, pushed) = push(&app, &form, &[]).await;
    let page = browser
        .open(&front(
            &app,
            &client.id,
            pushed["request_uri"].as_str().unwrap(),
        ))
        .await
        .page();
    assert!(page.has("button#consent-approve"), "{}", page.url);

    // Refresh: the same refresh token, still DPoP-bound.
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    for _ in 0..2 {
        let mut form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh.clone()),
        ];
        client.auth(&app, &mut form);
        let proof = dpop.proof("POST", &format!("{}/oauth/token", app.base), None, None);
        let (status, _, body) = token(&app, &form, &[("DPoP", proof)]).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["refresh_token"], refresh, "not rotated");
        assert_eq!(body["token_type"], "DPoP");
    }
    let mut form = vec![
        ("grant_type", "refresh_token".to_string()),
        ("refresh_token", refresh.clone()),
    ];
    client.auth(&app, &mut form);
    let (status, _, body) = token(&app, &form, &[]).await;
    assert_eq!(status, 400, "sender-constrained tokens only: {body}");
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.2-c, fapi2-sp-5.3.2.2-d, fapi2-sp-5.3.2.2-e, fapi2-sp-5.3.2.2-f, fapi2-sp-5.3.2.2-a, fapi2-sp-5.3.2.1-h
// req: fapi2-sp-5.3.2.1-d, fapi2-sp-5.3.2.1-c, fapi2-sp-5.3.2.1-f, fapi2-sp-5.3.2.2-i, fapi2-sp-5.3.2.1-b, fapi2-sp-5.3.2.2-n
// req: fapi2-sp-5.4.1-b, fapi2-sp-5.4.1-c
#[tokio::test(flavor = "multi_thread")]
async fn the_profile_refuses_what_it_forbids() {
    let Some((pool, db)) = isolated_pool("fapi_refusals").await else {
        return;
    };
    let app = spawn(&pool, json!({ "fapiProfile": "fapi2-security" })).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client = fapi_client(&app, &user, json!({})).await;
    let browser = Browser::new(&app);

    // The front channel alone: invalid_request at the client.
    let landing = browser
        .open(&Authorize::new(&client.id, REDIRECT).url(&app.base))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));

    // Pushes: client authentication, redirect_uri, PKCE, code.
    let base = Authorize::new(&client.id, REDIRECT);
    let expect = |(status, body): (u16, Value), want: (u16, &str)| {
        assert_eq!(
            (status, body["error"].as_str().unwrap_or("")),
            want,
            "{body}"
        );
    };
    expect(
        push(&app, &owned(&base), &[]).await,
        (401, "invalid_client"),
    );
    for (request, want) in [
        (base.clone().remove("redirect_uri"), "invalid_request"),
        (
            base.clone()
                .remove("code_challenge")
                .remove("code_challenge_method"),
            "invalid_request",
        ),
        (
            base.clone().set("code_challenge_method", "plain"),
            "invalid_request",
        ),
        (
            base.clone().set("response_type", "code id_token"),
            "unsupported_response_type",
        ),
    ] {
        let mut form = owned(&request);
        client.auth(&app, &mut form);
        expect(push(&app, &form, &[]).await, (400, want));
    }
    // A 64-character nonce is fine.
    let long_nonce = base.clone().set("nonce", &"n".repeat(64));
    let mut form = owned(&long_nonce);
    client.auth(&app, &mut form);
    assert_eq!(push(&app, &form, &[]).await.0, 201);

    // The assertion: the issuer as a string only, PS256/ES256/EdDSA.
    for aud in [
        json!(format!("{}/oauth/token", app.base)),
        json!(format!("{}/oauth/par", app.base)),
        json!([app.base]),
    ] {
        let mut form = owned(&base);
        form.push(("client_assertion_type", ASSERTION_TYPE.to_string()));
        form.push(("client_assertion", client.assertion_for(aud.clone())));
        expect(push(&app, &form, &[]).await, (401, "invalid_client"));
    }
    let rsa = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let mut rsa_metadata = web_client(REDIRECT);
    rsa_metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
    rsa_metadata["jwks"] = json!({ "keys": [rsa.public_jwk("k1").unwrap()] });
    let (rsa_id, _) = register(&app, &user, rsa_metadata).await;
    let rs256 = Client {
        id: rsa_id,
        key: rsa,
    };
    let rs256_request = Authorize::new(&rs256.id, REDIRECT);
    let mut form = owned(&rs256_request);
    rs256.auth(&app, &mut form);
    expect(push(&app, &form, &[]).await, (401, "invalid_client"));

    // A client registered with a secret before the switch cannot use it.
    sqlx::query(
        "UPDATE hekatekey_oauth_clients SET metadata = jsonb_set(metadata, \
         '{token_endpoint_auth_method}', '\"client_secret_basic\"') WHERE client_id = $1",
    )
    .bind(&rs256.id)
    .execute(&pool)
    .await
    .unwrap();
    let response = reqwest::Client::new()
        .post(app.url("/oauth/par"))
        .basic_auth(&rs256.id, Some("anything"))
        .form(&owned(&Authorize::new(&rs256.id, REDIRECT)))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);

    // Token endpoint: sender-constrained or nothing; codes once.
    let request = Authorize::new(&client.id, REDIRECT);
    let landing = authorize(&app, &browser, &user, &client, &request, None).await;
    let code = landing.param("code").unwrap();
    let verifier = request.verifier.clone().unwrap();
    let (status, _, body) = redeem(&app, &client, &code, &verifier, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    let request = Authorize::new(&client.id, REDIRECT);
    let landing = authorize(&app, &browser, &user, &client, &request, None).await;
    let code = landing.param("code").unwrap();
    let verifier = request.verifier.clone().unwrap();
    let dpop = DpopKey::generate();
    let (status, _, body) = redeem(&app, &client, &code, &verifier, Some(&dpop)).await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = redeem(&app, &client, &code, &verifier, Some(&dpop)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    // No password grant, whatever the client.
    let mut form = vec![
        ("grant_type", "password".to_string()),
        ("username", user.email.clone()),
        ("password", PASSWORD.to_string()),
    ];
    client.auth(&app, &mut form);
    let (status, _, body) = token(&app, &form, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unsupported_grant_type"))
    );
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.1-e, fapi2-sp-5.3.2.1-f
#[tokio::test(flavor = "multi_thread")]
async fn a_mutual_tls_client_gets_certificate_bound_tokens() {
    let Some((pool, db)) = isolated_pool("fapi_mtls").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({
            "fapiProfile": "fapi2-security",
            "trustedProxies": ["127.0.0.1"],
            "mtls": { "enabled": true, "clientCertificateHeader": "X-Client-Cert" }
        }),
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let cert_key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "fapi-client");
    let cert = params.self_signed(&cert_key).unwrap();
    let mut jwk = DpopKey::generate()
        .public_jwk()
        .as_object()
        .unwrap()
        .clone();
    jwk.insert("x5c".into(), json!([STANDARD.encode(cert.der())]));
    let mut metadata = web_client(REDIRECT);
    metadata["token_endpoint_auth_method"] = json!("self_signed_tls_client_auth");
    metadata["jwks"] = json!({ "keys": [jwk] });
    let (client_id, _) = register(&app, &user, metadata).await;
    let header: String = form_urlencoded::byte_serialize(cert.pem().as_bytes()).collect();
    let tls = ("X-Client-Cert", header.replace('+', "%20"));

    let request = Authorize::new(&client_id, REDIRECT);
    let (status, body) = push(&app, &owned(&request), std::slice::from_ref(&tls)).await;
    assert_eq!(status, 201, "{body}");
    let browser = Browser::new(&app);
    let login = browser
        .open(&front(
            &app,
            &client_id,
            body["request_uri"].as_str().unwrap(),
        ))
        .await
        .page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", REDIRECT.to_string()),
        ("code_verifier", request.verifier.clone().unwrap()),
        ("client_id", client_id.clone()),
    ];
    let (status, _, tokens) = token(&app, &form, &[tls]).await;
    assert_eq!(status, 200, "{tokens}");
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(
        claims["cnf"]["x5t#S256"],
        hekatekey_identity::mtls::certificate_thumbprint(cert.der())
    );
    assert_eq!(tokens["token_type"], "Bearer");
    db.cleanup().await;
}

/// A request object for `client` over `request`'s parameters with
/// `extra` claims (`null` removes one).
fn request_object(app: &App, client: &Client, request: &Authorize, extra: Value) -> String {
    let mut claims: serde_json::Map<String, Value> = request
        .params
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    claims.insert("iss".into(), json!(client.id));
    claims.insert("aud".into(), json!(app.base));
    claims.insert("nbf".into(), json!(now()));
    claims.insert("exp".into(), json!(now() + 300));
    claims.insert("jti".into(), json!(uuid::Uuid::new_v4().to_string()));
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            claims.remove(k);
        } else {
            claims.insert(k.clone(), v.clone());
        }
    }
    client
        .key
        .sign(
            &json!({ "kid": "k1", "typ": "oauth-authz-req+jwt" }),
            &Value::Object(claims),
        )
        .unwrap()
}

// req: fapi2-ms-5.3.1-a, fapi2-ms-5.3.1-b, fapi2-ms-5.3.1-c, fapi2-ms-5.3.1-d, fapi2-ms-5.3.1-e, fapi2-ms-5.4.1-a, fapi2-ms-5.4.1-b
// req: fapi2-ms-5.6.1-a, fapi2-sp-5.3.2.1-m
#[tokio::test(flavor = "multi_thread")]
async fn message_signing_requires_signed_requests_and_signed_responses() {
    let Some((pool, db)) = isolated_pool("fapi_ms").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    // The organization raises its own clients to Message Signing.
    make_operator(&app, &user).await;
    let response = user
        .api
        .put(app.url(&format!("/admin/organizations/{}/settings", user.org)))
        .json(&json!({ "fapiProfile": "fapi2-message-signing" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let client = fapi_client(&app, &user, json!({})).await;
    let browser = Browser::new(&app);
    let dpop = DpopKey::generate();
    let par = format!("{}/oauth/par", app.base);
    let push_object = |object: String| {
        let app = &app;
        let client = &client;
        let dpop = &dpop;
        let par = par.clone();
        async move {
            let mut form = vec![("request", object)];
            client.auth(app, &mut form);
            push(
                app,
                &form,
                &[("DPoP", dpop.proof("POST", &par, None, None))],
            )
            .await
        }
    };

    // A plain push is refused: the parameters must come signed.
    let request = Authorize::new(&client.id, REDIRECT).set("response_mode", "jwt");
    let mut form = owned(&request);
    client.auth(&app, &mut form);
    let (status, body) = push(&app, &form, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // What the request object must carry.
    for extra in [
        json!({ "nbf": null }),
        json!({ "exp": null }),
        json!({ "aud": null }),
        json!({ "aud": "https://elsewhere.example.test" }),
        json!({ "nbf": now() - 3700, "exp": now() + 60 }),
        json!({ "exp": now() + 3700 }),
        json!({ "nbf": now() + 70, "exp": now() + 300 }),
        json!({ "redirect_uri": null }),
    ] {
        let (status, body) =
            push_object(request_object(&app, &client, &request, extra.clone())).await;
        assert_eq!(status, 400, "{extra}: {body}");
    }
    // An RS256 request object is refused whatever it carries.
    let rsa = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let forged = rsa
        .sign(&json!({ "kid": "k1" }), &json!({ "client_id": client.id }))
        .unwrap();
    assert_eq!(push_object(forged).await.0, 400);
    // nbf 8 seconds in the future and an aud array are accepted.
    let object = request_object(
        &app,
        &client,
        &request,
        json!({ "nbf": now() + 8, "aud": [app.base, "https://other.example.test"] }),
    );
    let (status, body) = push_object(object).await;
    assert_eq!(status, 201, "{body}");

    // The front channel answers with JARM only.
    let url = front(&app, &client.id, body["request_uri"].as_str().unwrap());
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let jwt = landing.param("response").expect("a JARM response");
    assert!(landing.param("iss").is_none(), "iss only inside the JWT");
    let (header, claims) = decode_jwt(&jwt);
    assert_eq!(header["alg"], "PS256");
    verify_with_jwks(&app, &jwt).await;
    assert_eq!(claims["iss"], app.base);
    let (status, _, tokens) = redeem(
        &app,
        &client,
        claims["code"].as_str().unwrap(),
        request.verifier.as_ref().unwrap(),
        Some(&dpop),
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id_token = tokens["id_token"].as_str().unwrap();
    assert_eq!(decode_jwt(id_token).0["alg"], "PS256");
    verify_with_jwks(&app, id_token).await;
    // A plain response mode is refused.
    let query = Authorize::new(&client.id, REDIRECT);
    let (status, body) = push_object(request_object(&app, &client, &query, json!({}))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.1-c, fapi2-sp-5.4.1-b
#[tokio::test(flavor = "multi_thread")]
async fn the_switch_is_the_strictest_of_deployment_organization_and_client() {
    let Some((pool, db)) = isolated_pool("fapi_switch").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &user).await;
    // Without a profile a secret client works as ever.
    let (secret_id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let secret = secret.unwrap();
    let request = Authorize::new(&secret_id, REDIRECT);
    let push_basic = |id: String, secret: String, request: Authorize| {
        let app = &app;
        async move {
            let response = reqwest::Client::new()
                .post(app.url("/oauth/par"))
                .basic_auth(&id, Some(&secret))
                .form(&owned(&request))
                .send()
                .await
                .unwrap();
            response.status().as_u16()
        }
    };
    assert_eq!(
        push_basic(secret_id.clone(), secret.clone(), request.clone()).await,
        201
    );
    // The client's policy raises it to FAPI: its secret no longer works.
    set_policy(
        &app,
        &user,
        &secret_id,
        json!({ "fapiProfile": "fapi2-security" }),
    )
    .await;
    assert_eq!(
        push_basic(secret_id.clone(), secret.clone(), request.clone()).await,
        401
    );
    // A policy cannot lower the organization's (or deployment's) profile.
    let response = user
        .api
        .put(app.url(&format!("/admin/organizations/{}/settings", user.org)))
        .json(&json!({ "fapiProfile": "fapi2-security" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    set_policy(&app, &user, &secret_id, json!({ "fapiProfile": "none" })).await;
    assert_eq!(push_basic(secret_id.clone(), secret, request).await, 401);

    // Registration into a FAPI organization refuses what cannot work.
    for bad in [
        json!({}),
        json!({ "token_endpoint_auth_method": "none", "application_type": "native",
                "redirect_uris": ["http://127.0.0.1/cb"] }),
        json!({ "token_endpoint_auth_method": "private_key_jwt",
                "jwks": { "keys": [DpopKey::generate().public_jwk()] },
                "id_token_signed_response_alg": "RS256" }),
        json!({ "token_endpoint_auth_method": "private_key_jwt",
                "jwks": { "keys": [DpopKey::generate().public_jwk()] },
                "token_endpoint_auth_signing_alg": "RS256" }),
    ] {
        let mut metadata = web_client(REDIRECT);
        for (k, v) in bad.as_object().unwrap() {
            metadata[k] = v.clone();
        }
        let response = user
            .api
            .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
            .json(&metadata)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "{bad}");
    }
    let client = fapi_client(&app, &user, json!({})).await;
    let view: Value = user
        .api
        .get(app.url(&format!(
            "/admin/organizations/{}/clients/{}",
            user.org, client.id
        )))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        view["metadata"]["id_token_signed_response_alg"], "PS256",
        "{view}"
    );
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.1-a, fapi2-sp-5.2.2.1-a, fapi2-sp-5.2.2.1.1-a
#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_of_a_fapi_deployment_offers_only_what_fapi_allows() {
    let Some((pool, db)) = isolated_pool("fapi_metadata").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({
            "fapiProfile": "fapi2-message-signing",
            "mtls": { "enabled": true },
            "mtlsBaseUrl": "https://mtls.id.example.test"
        }),
    )
    .await;
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let doc: Value = reqwest::get(app.url(path))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let list = |name: &str| -> Vec<String> {
            doc[name]
                .as_array()
                .unwrap_or_else(|| panic!("{name}"))
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        for name in [
            "token_endpoint_auth_methods_supported",
            "introspection_endpoint_auth_methods_supported",
            "revocation_endpoint_auth_methods_supported",
        ] {
            let mut methods = list(name);
            methods.sort();
            assert_eq!(
                methods,
                vec![
                    "private_key_jwt",
                    "self_signed_tls_client_auth",
                    "tls_client_auth"
                ],
                "{name}"
            );
        }
        for name in [
            "token_endpoint_auth_signing_alg_values_supported",
            "request_object_signing_alg_values_supported",
            "dpop_signing_alg_values_supported",
        ] {
            let mut algs = list(name);
            algs.sort();
            assert_eq!(algs, vec!["ES256", "EdDSA", "PS256"], "{name}");
        }
        for name in [
            "id_token_signing_alg_values_supported",
            "authorization_signing_alg_values_supported",
            "introspection_signing_alg_values_supported",
        ] {
            let mut algs = list(name);
            algs.sort();
            assert_eq!(algs, vec!["ES256", "PS256"], "{name}");
        }
        assert_eq!(doc["require_pushed_authorization_requests"], true);
        assert_eq!(doc["require_signed_request_object"], true);
        assert_eq!(
            list("response_modes_supported"),
            vec!["query.jwt", "fragment.jwt", "form_post.jwt", "jwt"]
        );
        assert_eq!(list("code_challenge_methods_supported"), vec!["S256"]);
        assert_eq!(
            doc["mtls_endpoint_aliases"]["pushed_authorization_request_endpoint"],
            "https://mtls.id.example.test/oauth/par"
        );
    }
    // use_mtls_endpoint_aliases is accepted client metadata.
    let user = signup(&app, "ada@example.com", "Acme").await;
    fapi_client(&app, &user, json!({ "use_mtls_endpoint_aliases": true })).await;
    db.cleanup().await;
}
