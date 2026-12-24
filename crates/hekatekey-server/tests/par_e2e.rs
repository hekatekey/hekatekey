//! Pushed authorization requests (RFC 9126) over real HTTP: the endpoint,
//! client authentication at it (secrets, `private_key_jwt`, mutual TLS),
//! request objects pushed to it, DPoP at it (RFC 9449 §10), and the
//! authorization endpoint's side — the `request_uri`, bound to its client,
//! short-lived and used once, whose parameters are the only ones that
//! apply. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

/// A signed-up owner and a confidential (client_secret_basic) client.
async fn setup(app: &App) -> (User, String, String) {
    let user = signup(app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (user, client_id, secret.unwrap())
}

/// How a push authenticates.
enum Auth<'a> {
    Basic(&'a str, &'a str),
    /// Form parameters only (`client_id`, an assertion, …).
    Form,
}

/// `POST /oauth/par` with `form`, and a DPoP proof when given.
async fn push(
    app: &App,
    auth: Auth<'_>,
    form: &[(&str, &str)],
    headers: &[(&str, String)],
) -> (u16, HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/par"))
        .form(form);
    if let Auth::Basic(id, secret) = auth {
        request = request.basic_auth(id, Some(secret));
    }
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

/// The authorization request parameters of `request` as a form.
fn pairs(request: &Authorize) -> Vec<(&str, &str)> {
    request
        .params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

fn front(app: &App, client_id: &str, request_uri: &str, extra: &str) -> String {
    format!(
        "{}/oauth/authorize?client_id={client_id}&request_uri={}{extra}",
        app.base,
        form_urlencoded::byte_serialize(request_uri.as_bytes()).collect::<String>()
    )
}

// req: rfc9126-2.2-a, rfc9126-2.2-b, rfc9126-2.1-b, rfc9126-4-a, rfc9126-4-b, rfc9126-4-d, rfc9126-7.3-a
// req: rfc9101-10.2-c, rfc9101-10.2-e, rfc9126-2.1-e
#[tokio::test(flavor = "multi_thread")]
async fn a_pushed_request_authorizes_once_and_only_its_parameters_apply() {
    let Some((pool, db)) = isolated_pool("par_flow").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let request = Authorize::new(&client_id, REDIRECT).set("state", "pushed-state");
    let (status, headers, body) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&request),
        &[],
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let request_uri = body["request_uri"].as_str().unwrap().to_string();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));
    assert_eq!(body["expires_in"], 60);

    // The front channel carries client_id and request_uri; anything else
    // in it is ignored — only the pushed parameters apply.
    let browser = Browser::new(&app);
    let url = front(
        &app,
        &client_id,
        &request_uri,
        "&state=from-query&scope=openid%20email&response_type=code",
    );
    // Loading it twice before signing in is fine (a reload).
    let first = browser.open(&url).await.page();
    assert!(first.url.contains("/login"), "{}", first.url);
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    assert_eq!(landing.param("state").as_deref(), Some("pushed-state"));
    let code = landing.param("code").unwrap();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["scope"], "openid", "the query's scope was ignored");

    // Used once: the second authorization from it is refused at the
    // client, with the pushed request's state.
    let landing = browser.open(&url).await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_request_uri")
    );
    assert_eq!(landing.param("state").as_deref(), Some("pushed-state"));
    db.cleanup().await;
}

// req: rfc9126-2.2-e, rfc9126-4-c, rfc9101-10.2-c, rfc9101-10.2-e, rfc9126-2.1-e, rfc9126-4-d
#[tokio::test(flavor = "multi_thread")]
async fn a_request_uri_belongs_to_its_client_and_expires() {
    let Some((pool, db)) = isolated_pool("par_bound").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let (other_id, _) = register(&app, &user, web_client(REDIRECT)).await;
    let request = Authorize::new(&client_id, REDIRECT);
    let (_, _, body) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&request),
        &[],
    )
    .await;
    let request_uri = body["request_uri"].as_str().unwrap().to_string();
    let browser = Browser::new(&app);

    // Another client cannot use it: an error page, never a redirect.
    let page = browser.get(&front(&app, &other_id, &request_uri, "")).await;
    assert_eq!(page.status, 400);
    assert!(page.location().is_none());
    assert_eq!(page.text("#error").as_deref(), Some("invalid_request_uri"));
    // Nor is one this server never issued.
    let page = browser
        .get(&front(
            &app,
            &client_id,
            "urn:ietf:params:oauth:request_uri:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "",
        ))
        .await;
    assert_eq!(page.status, 400);
    assert_eq!(page.text("#error").as_deref(), Some("invalid_request_uri"));

    // The authorization endpoint validates the pushed parameters again:
    // a redirect URI unregistered since the push no longer works.
    let (_, _, pushed) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&request),
        &[],
    )
    .await;
    let mut changed = web_client("https://app.example.test/other");
    changed["client_name"] = json!("Reports App");
    let response = user
        .api
        .put(app.url(&format!(
            "/admin/organizations/{}/clients/{client_id}",
            user.org
        )))
        .json(&changed)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let page = browser
        .get(&front(
            &app,
            &client_id,
            pushed["request_uri"].as_str().unwrap(),
            "",
        ))
        .await;
    assert_eq!(page.status, 400);
    assert!(page.location().is_none());

    // Expired: invalid_request_uri at the client.
    let response = user
        .api
        .put(app.url(&format!(
            "/admin/organizations/{}/clients/{client_id}",
            user.org
        )))
        .json(&web_client(REDIRECT))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    sqlx::query("UPDATE hekatekey_pushed_requests SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let landing = browser
        .open(&front(&app, &client_id, &request_uri, ""))
        .await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_request_uri")
    );
    assert_eq!(landing.param("state").as_deref(), Some("st-123"));
    db.cleanup().await;
}

// req: rfc9126-2.1-a, rfc9126-2.1-c, rfc9126-2.1-d, rfc9126-2.3-a, rfc9126-2.3-d, rfc9126-7.2-a, rfc9126-2.1-b
#[tokio::test(flavor = "multi_thread")]
async fn pushed_requests_are_validated_like_authorization_requests() {
    let Some((pool, db)) = isolated_pool("par_errors").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (_, client_id, secret) = setup(&app).await;
    let base = Authorize::new(&client_id, REDIRECT);
    let basic = || Auth::Basic(&client_id, &secret);

    let expect = |(status, _, body): (u16, HeaderMap, Value), want: (u16, &str)| {
        assert_eq!(
            (status, body["error"].as_str().unwrap_or("")),
            want,
            "{body}"
        );
        assert!(body["error_description"].is_string(), "{body}");
    };
    // A pushed request cannot name another one.
    let with_uri = base
        .clone()
        .add("request_uri", "urn:ietf:params:oauth:request_uri:x");
    expect(
        push(&app, basic(), &pairs(&with_uri), &[]).await,
        (400, "invalid_request"),
    );
    // Client authentication is the token endpoint's.
    expect(
        push(&app, Auth::Basic(&client_id, "wrong"), &pairs(&base), &[]).await,
        (401, "invalid_client"),
    );
    let mut no_auth = pairs(&base);
    no_auth.retain(|(k, _)| *k != "client_id");
    expect(
        push(&app, Auth::Form, &no_auth, &[]).await,
        (401, "invalid_client"),
    );
    // A confidential client cannot push as a public one.
    expect(
        push(&app, Auth::Form, &pairs(&base), &[]).await,
        (401, "invalid_client"),
    );
    // The same validation as the authorization endpoint's: redirect URIs
    // must be registered (even from an authenticated client), scopes
    // known, PKCE present and S256.
    for (request, want) in [
        (
            base.clone()
                .set("redirect_uri", "https://evil.example.test/callback"),
            "invalid_request",
        ),
        (base.clone().set("scope", "openid bogus"), "invalid_scope"),
        (
            base.clone().remove("code_challenge").remove("nonce"),
            "invalid_request",
        ),
        (
            base.clone().set("code_challenge_method", "plain"),
            "invalid_request",
        ),
        (
            base.clone().set("response_type", "token"),
            "unsupported_response_type",
        ),
        (base.clone().add("state", "twice"), "invalid_request"),
    ] {
        expect(
            push(&app, basic(), &pairs(&request), &[]).await,
            (400, want),
        );
    }
    // HTTP-level errors.
    let http = reqwest::Client::new();
    let get = http.get(app.url("/oauth/par")).send().await.unwrap();
    assert_eq!(get.status().as_u16(), 405);
    // Just over the 1 MiB body limit: the server answers 413 as soon as the
    // limit is crossed, so the unsent tail must fit in the socket buffers or
    // the client sees a connection reset instead of the response.
    let huge = "x".repeat(1024 * 1024 + 1024);
    let big = http
        .post(app.url("/oauth/par"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[("state", huge.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status().as_u16(), 413);
    db.cleanup().await;
}

// req: rfc9126-2-c, rfc9126-3-a, rfc9126-3-c, rfc9126-3-d, rfc9126-2.3-b, rfc9126-2.3-c, rfc9126-2-d, rfc9101-10.2-d
#[tokio::test(flavor = "multi_thread")]
async fn request_objects_and_client_assertions_at_the_endpoint() {
    let Some((pool, db)) = isolated_pool("par_jar").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let mut metadata = web_client(REDIRECT);
    metadata["token_endpoint_auth_method"] = json!("private_key_jwt");
    metadata["jwks"] = json!({ "keys": [key.public_jwk("k1").unwrap()] });
    metadata["require_signed_request_object"] = json!(true);
    let (client_id, _) = register(&app, &user, metadata).await;
    let now = chrono::Utc::now().timestamp();
    let assertion = |aud: &str| {
        key.sign(
            &json!({ "kid": "k1" }),
            &json!({ "iss": client_id, "sub": client_id, "aud": aud, "iat": now,
                     "exp": now + 60, "jti": uuid::Uuid::new_v4().to_string() }),
        )
        .unwrap()
    };
    let request = Authorize::new(&client_id, REDIRECT);
    let mut claims: serde_json::Map<String, Value> = request
        .params
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    claims.insert("state".into(), json!("inside"));
    claims.insert("iss".into(), json!(client_id));
    claims.insert("aud".into(), json!(app.base));
    claims.insert("exp".into(), json!(now + 60));
    let object = key
        .sign(
            &json!({ "kid": "k1", "typ": "oauth-authz-req+jwt" }),
            &Value::Object(claims.clone()),
        )
        .unwrap();
    let assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    // The object's parameters only; any audience RFC 9126 §2 names.
    for aud in [
        app.base.clone(),
        format!("{}/oauth/token", app.base),
        format!("{}/oauth/par", app.base),
    ] {
        let assertion = assertion(&aud);
        let (status, _, body) = push(
            &app,
            Auth::Form,
            &[
                ("client_assertion_type", assertion_type),
                ("client_assertion", &assertion),
                ("request", &object),
                ("state", "outside"),
                ("scope", "openid email"),
            ],
            &[],
        )
        .await;
        assert_eq!(status, 201, "aud {aud}: {body}");
        let stored: (sqlx::types::Json<Vec<(String, String)>>,) = sqlx::query_as(
            "SELECT parameters FROM hekatekey_pushed_requests ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let stored = stored.0 .0;
        assert!(stored.contains(&("state".into(), "inside".into())));
        assert!(stored.contains(&("scope".into(), "openid".into())));
        assert!(!stored
            .iter()
            .any(|(k, _)| k.starts_with("client_assertion")));
    }
    // This client requires signed request objects: a plain push is refused.
    let assertion_value = assertion(&app.base);
    let mut plain = pairs(&request);
    plain.push(("client_assertion_type", assertion_type));
    plain.push(("client_assertion", &assertion_value));
    let (status, _, body) = push(&app, Auth::Form, &plain, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    // An object signed by another key, or for another client.
    let stranger = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let forged = stranger
        .sign(&json!({ "kid": "k1" }), &Value::Object(claims.clone()))
        .unwrap();
    let mut other = claims.clone();
    other.insert("client_id".into(), json!("wsc_CCCCCCCCCCCCCCCCCCCCCC"));
    let foreign = key
        .sign(&json!({ "kid": "k1" }), &Value::Object(other))
        .unwrap();
    for bad in [forged, foreign] {
        let assertion = assertion(&app.base);
        let (status, _, body) = push(
            &app,
            Auth::Form,
            &[
                ("client_assertion_type", assertion_type),
                ("client_assertion", &assertion),
                ("request", &bad),
            ],
            &[],
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_request_object")),
            "{body}"
        );
    }
    db.cleanup().await;
}

// req: rfc9126-4-f, rfc9126-5-a, rfc9126-6-a, rfc9126-2-b
#[tokio::test(flavor = "multi_thread")]
async fn pushed_requests_can_be_required_server_wide_or_per_client() {
    let Some((pool, db)) = isolated_pool("par_required").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        metadata["pushed_authorization_request_endpoint"],
        format!("{}/oauth/par", app.base)
    );
    assert_eq!(metadata["require_pushed_authorization_requests"], false);

    // Per client.
    let mut strict = web_client(REDIRECT);
    strict["require_pushed_authorization_requests"] = json!(true);
    let (strict_id, strict_secret) = register(&app, &user, strict).await;
    let browser = Browser::new(&app);
    let landing = browser
        .open(&Authorize::new(&strict_id, REDIRECT).url(&app.base))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    assert_eq!(landing.param("state").as_deref(), Some("st-123"));
    let request = Authorize::new(&strict_id, REDIRECT);
    let (status, _, body) = push(
        &app,
        Auth::Basic(&strict_id, strict_secret.as_deref().unwrap()),
        &pairs(&request),
        &[],
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let page = browser
        .open(&front(
            &app,
            &strict_id,
            body["request_uri"].as_str().unwrap(),
            "",
        ))
        .await
        .page();
    assert!(page.url.contains("/login"));
    // Other clients are unaffected…
    let page = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await
        .page();
    assert!(page.url.contains("/login"));

    // …until the whole server requires it.
    let app = spawn(
        &pool,
        json!({ "oauth": { "requirePushedAuthorizationRequests": true } }),
    )
    .await;
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["require_pushed_authorization_requests"], true);
    let browser = Browser::new(&app);
    let landing = browser
        .open(&Authorize::new(&client_id, REDIRECT).url(&app.base))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    let (status, _, _) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&Authorize::new(&client_id, REDIRECT)),
        &[],
    )
    .await;
    assert_eq!(status, 201);
    db.cleanup().await;
}

// req: rfc9449-10.1-a, rfc9449-10.1-b, rfc9449-10.1-c, rfc9449-10.1-d
#[tokio::test(flavor = "multi_thread")]
async fn a_dpop_proof_at_the_endpoint_binds_the_code() {
    let Some((pool, db)) = isolated_pool("par_dpop").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let key = testing::oauth::DpopKey::generate();
    let other = testing::oauth::DpopKey::generate();
    let par_url = format!("{}/oauth/par", app.base);
    let token_url = format!("{}/oauth/token", app.base);
    let browser = Browser::new(&app);

    // A proof for the wrong URL, or a dpop_jkt naming another key, is
    // refused.
    let request = Authorize::new(&client_id, REDIRECT);
    let (status, _, body) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&request),
        &[("DPoP", key.proof("POST", &token_url, None, None))],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let mismatched = request.clone().add("dpop_jkt", &other.thumbprint());
    let (status, _, body) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&mismatched),
        &[("DPoP", key.proof("POST", &par_url, None, None))],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );

    // Either mechanism binds the code to the key.
    for (request, proof) in [
        (
            request.clone(),
            Some(key.proof("POST", &par_url, None, None)),
        ),
        (request.clone().add("dpop_jkt", &key.thumbprint()), None),
        (
            request.clone().add("dpop_jkt", &key.thumbprint()),
            Some(key.proof("POST", &par_url, None, None)),
        ),
    ] {
        let headers: Vec<(&str, String)> = proof.into_iter().map(|p| ("DPoP", p)).collect();
        let (status, _, body) = push(
            &app,
            Auth::Basic(&client_id, &secret),
            &pairs(&request),
            &headers,
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let url = front(&app, &client_id, body["request_uri"].as_str().unwrap(), "");
        let landing = match browser.open(&url).await {
            Landing::Page(login) => {
                let consent = browser.login(&login, &user.email, PASSWORD).await.page();
                browser.approve(&consent).await
            }
            landing => landing,
        };
        let code = landing.param("code").unwrap();
        let verifier = request.verifier.clone().unwrap();
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ];
        let without = reqwest::Client::new()
            .post(&token_url)
            .basic_auth(&client_id, Some(&secret))
            .form(&form)
            .send()
            .await
            .unwrap();
        let body: Value = without.json().await.unwrap();
        assert_eq!(body["error"], "invalid_dpop_proof", "{body}");
        // (the code is burnt by the refused attempt; a fresh flow proves
        // the positive case below)
    }
    let (_, _, body) = push(
        &app,
        Auth::Basic(&client_id, &secret),
        &pairs(&request),
        &[("DPoP", key.proof("POST", &par_url, None, None))],
    )
    .await;
    let landing = browser
        .open(&front(
            &app,
            &client_id,
            body["request_uri"].as_str().unwrap(),
            "",
        ))
        .await;
    let code = landing.param("code").unwrap();
    let verifier = request.verifier.clone().unwrap();
    let response = reqwest::Client::new()
        .post(&token_url)
        .basic_auth(&client_id, Some(&secret))
        .header("DPoP", key.proof("POST", &token_url, None, None))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .unwrap();
    let tokens: Value = response.json().await.unwrap();
    assert_eq!(tokens["token_type"], "DPoP", "{tokens}");
    db.cleanup().await;
}

// req: rfc9126-2.1-b
#[tokio::test(flavor = "multi_thread")]
async fn a_mutual_tls_client_pushes_with_its_certificate() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let Some((pool, db)) = isolated_pool("par_mtls").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({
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
        .push(rcgen::DnType::CommonName, "par-client");
    let cert = params.self_signed(&cert_key).unwrap();
    let mut jwk = testing::oauth::DpopKey::generate()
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
    let request = Authorize::new(&client_id, REDIRECT);
    let (status, _, body) = push(
        &app,
        Auth::Form,
        &pairs(&request),
        &[("X-Client-Cert", header.replace('+', "%20"))],
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, _, body) = push(&app, Auth::Form, &pairs(&request), &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    db.cleanup().await;
}
