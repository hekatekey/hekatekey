//! OpenID Connect logout over real HTTP: the end-session endpoint
//! (RP-Initiated Logout 1.0) and its pages, front-channel logout iframes,
//! and back-channel Logout Tokens delivered to a local HTTPS RP — from
//! RP-initiated logout and from every other way a session ends.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::signing_key::{open_signer, KeyEncryptionKeyRing, SigningAlgorithm};
use hekatekey_server::outbound::Outbound;
use hekatekey_server::HekatekeyState;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::{
    database, default_test_settings, serve, spawn, spawn_with, spawn_with_outbound, store_settings,
    App, Record, Stored as _, TestDb,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const REDIRECT: &str = "https://app.example.test/callback";
const BYE: &str = "https://app.example.test/bye";

// ── an RP's HTTPS back-channel logout endpoint ───────────────────────────

#[derive(Clone, Debug)]
struct Received {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

impl Received {
    fn logout_token(&self) -> String {
        form_urlencoded::parse(self.body.as_bytes())
            .find(|(k, _)| k == "logout_token")
            .map(|(_, v)| v.into_owned())
            .expect("a logout_token parameter")
    }
}

struct Rp {
    port: u16,
    ca_der: Vec<u8>,
    received: Arc<Mutex<Vec<Received>>>,
    /// Statuses to answer, in order; 200 once empty.
    answers: Arc<Mutex<VecDeque<u16>>>,
}

impl Rp {
    async fn start() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "rp test CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received: Arc<Mutex<Vec<Received>>> = Arc::default();
        let answers: Arc<Mutex<VecDeque<u16>>> = Arc::default();
        let (r, a) = (received.clone(), answers.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let (received, answers) = (r.clone(), a.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.lines();
                    let request_line = lines.next().unwrap_or_default().to_string();
                    let path = request_line.split(' ').nth(1).unwrap_or("/").to_string();
                    let mut headers: HashMap<String, String> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                        .collect();
                    headers.insert(
                        ":method".into(),
                        request_line.split(' ').next().unwrap_or_default().into(),
                    );
                    let length: usize = headers
                        .get("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + length {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
                    received.lock().unwrap().push(Received {
                        path,
                        headers,
                        body,
                    });
                    let status = answers.lock().unwrap().pop_front().unwrap_or(200);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncache-control: no-store\r\n\
                         content-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Rp {
            port,
            ca_der: ca.der().to_vec(),
            received,
            answers,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    fn answer(&self, status: u16) {
        self.answers.lock().unwrap().push_back(status);
    }
}

/// Outbound connections letting back-channel logout reach `rp` (a loopback
/// host with a private CA: both need the operator's say-so).
fn reaching(rp: &Rp) -> Arc<Outbound> {
    testing::tls::outbound(&rp.ca_der, &["localhost"])
}

// ── helpers ──────────────────────────────────────────────────────────────

/// A web client with a post-logout redirect URI and `extra` metadata.
fn logout_client(extra: Value) -> Value {
    let mut metadata = web_client(REDIRECT);
    metadata["post_logout_redirect_uris"] = json!([BYE, format!("{BYE}?from=hekatekey")]);
    if let Some(extra) = extra.as_object() {
        for (key, value) in extra {
            metadata[key] = value.clone();
        }
    }
    metadata
}

/// Signed-in tokens of one RP.
struct Tokens {
    id_token: String,
    claims: Value,
    refresh_token: String,
}

/// Sign `user` in to `client_id` in `browser` (logging in when needed) and
/// redeem the code.
async fn sign_in(
    app: &App,
    browser: &Browser,
    user: &User,
    client_id: &str,
    secret: &str,
    scope: &str,
) -> Tokens {
    let request = Authorize::new(client_id, REDIRECT).set("scope", scope);
    let mut landing = browser.open(&request.url(&app.base)).await;
    if let Landing::Page(page) = &landing {
        if page.has("input[name=email]") {
            landing = browser.login(page, &user.email, PASSWORD).await;
        }
    }
    if let Landing::Page(page) = &landing {
        if page.has("button#consent-approve") {
            landing = browser.approve(page).await;
        }
    }
    let code = landing.param("code").expect("a code");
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
    let id_token = tokens["id_token"].as_str().unwrap().to_string();
    let claims = verify_with_jwks(app, &id_token).await;
    Tokens {
        id_token,
        claims,
        refresh_token: tokens["refresh_token"].as_str().unwrap().to_string(),
    }
}

fn logout_url(app: &App, params: &[(&str, &str)]) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!("{}/oauth/logout?{query}", app.base)
}

async fn refresh_status(app: &App, client_id: &str, secret: &str, token: &str) -> u16 {
    reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .basic_auth(client_id, Some(secret))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", token)])
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Whether the browser still has a session: `prompt=none` answers with a
/// code, or with `login_required`.
async fn still_signed_in(app: &App, browser: &Browser, client_id: &str) -> bool {
    let request = Authorize::new(client_id, REDIRECT).set("prompt", "none");
    let landing = browser.open(&request.url(&app.base)).await;
    match landing.param("error") {
        Some(error) => {
            assert_eq!(error, "login_required");
            false
        }
        None => landing.param("code").is_some(),
    }
}

/// Confirm (or cancel) on a logout confirmation page.
async fn answer(browser: &Browser, page: &Page, decision: &str) -> Landing {
    assert!(
        page.has("button#logout-confirm") && page.has("button#logout-cancel"),
        "not a logout confirmation page ({}): {}",
        page.url,
        &page.body[..page.body.len().min(400)]
    );
    browser
        .submit(page, &[], Some(("decision", decision)))
        .await
}

/// Sign a token with this server's own active `alg` key (for hints the
/// server would not issue itself: expired, another issuer).
async fn sign_as_server(
    app: &App,
    root: &RootKey,
    alg: SigningAlgorithm,
    claims: &Value,
) -> String {
    let (key, sealed) = app
        .state
        .storage()
        .signing_keys
        .active_key_material(alg)
        .await
        .unwrap()
        .unwrap();
    let signer = open_signer(
        &KeyEncryptionKeyRing::new(root.key_encryption_key()),
        &key,
        &sealed,
    )
    .unwrap();
    hekatekey_identity::token::sign_jws(signer.as_ref(), Some("JWT"), claims)
        .await
        .unwrap()
}

/// Spawn with a root key the test keeps.
async fn spawn_keeping_root(db: &TestDb, patch: Value) -> (App, RootKey) {
    let root = RootKey::generate();
    let copy = RootKey::from_bytes(root.as_bytes()).unwrap();
    (spawn_with(db, patch, None, Some(root)).await, copy)
}

fn b64json(part: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

// ── discovery ────────────────────────────────────────────────────────────

// req: oidc-rp-initiated-logout-2.1-a, oidc-rp-initiated-logout-2.1-b
// req: oidc-backchannel-logout-2.1-a, oidc-backchannel-logout-2.1-b, oidc-backchannel-logout-2.1-c
// req: oidc-frontchannel-logout-3-b, oidc-frontchannel-logout-3-c, oidc-frontchannel-logout-3-d
#[tokio::test(flavor = "multi_thread")]
async fn discovery_advertises_logout_and_id_tokens_carry_the_session() {
    let Some(db) = database("logout_discovery").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        metadata["end_session_endpoint"],
        format!("{}/oauth/logout", app.base)
    );
    for flag in [
        "frontchannel_logout_supported",
        "frontchannel_logout_session_supported",
        "backchannel_logout_supported",
        "backchannel_logout_session_supported",
    ] {
        assert_eq!(metadata[flag], true, "{flag}");
    }
    // The RFC 8414 document is the same document.
    let as_metadata: Value = reqwest::get(app.url("/.well-known/oauth-authorization-server"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        as_metadata["end_session_endpoint"],
        metadata["end_session_endpoint"]
    );

    // ID tokens carry sid, the session's reference, the same across RPs
    // of one session.
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (a, a_secret) = register(&app, &user, logout_client(json!({}))).await;
    let (b, b_secret) = register(&app, &user, logout_client(json!({}))).await;
    let browser = Browser::new(&app);
    let first = sign_in(
        &app,
        &browser,
        &user,
        &a,
        a_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    let second = sign_in(
        &app,
        &browser,
        &user,
        &b,
        b_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    let sid = first.claims["sid"].as_str().expect("sid");
    assert_eq!(uuid::Uuid::parse_str(sid).unwrap().to_string(), sid);
    assert_eq!(second.claims["sid"], first.claims["sid"]);
    db.cleanup().await;
}

// ── RP-initiated logout ──────────────────────────────────────────────────

/// Records every security event.
#[derive(Default)]
struct Events(Mutex<Vec<SecurityEvent>>);

#[async_trait]
impl SecurityEventSink for Events {
    async fn emit(&self, event: SecurityEvent) -> Result<(), hekatekey_core::Error> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

// req: oidc-rp-initiated-logout-2-h, oidc-rp-initiated-logout-2-i, oidc-rp-initiated-logout-2-j
// req: oidc-rp-initiated-logout-2-k, oidc-rp-initiated-logout-2-c, oidc-rp-initiated-logout-2-b
// req: oidc-rp-initiated-logout-2-d, oidc-backchannel-logout-2.7-a, oidc-backchannel-logout-2.7-b
#[tokio::test(flavor = "multi_thread")]
async fn logout_asks_ends_the_session_and_returns_to_the_rp_with_state() {
    let Some(db) = database("logout_happy").await else {
        return;
    };
    // A server whose security events are captured.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut settings = default_test_settings();
    settings["issuer"] = json!(base);
    store_settings(&db, &settings).await;
    let events = Arc::new(Events::default());
    let state = HekatekeyState::with_storage(db.storage()).with_event_sink(events.clone());
    state.install_root_key(&RootKey::generate());
    let app = serve(state, listener, base);

    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let online = sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
    let offline = sign_in(
        &app,
        &browser,
        &user,
        &client_id,
        &secret,
        "openid offline_access",
    )
    .await;
    assert!(still_signed_in(&app, &browser, &client_id).await);

    // The confirmation: an unsupported ui_locales entry is no error, a
    // supported one picks the language.
    let page = browser
        .get(&logout_url(
            &app,
            &[
                ("id_token_hint", &online.id_token),
                ("post_logout_redirect_uri", BYE),
                ("state", "bye-state"),
                ("ui_locales", "fr-CA pt-BR"),
                ("logout_hint", "ada@example.com"),
            ],
        ))
        .await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Sair da conta?"), "pt-BR page");
    assert!(page.body.contains("ada@example.com"));
    assert!(page.body.contains("Reports App"), "names the RP");
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("script-src 'none'"));
    assert_eq!(page.headers["cache-control"], "no-store");
    // Nothing happened yet.
    assert!(still_signed_in(&app, &browser, &client_id).await);
    let page = browser
        .get(&logout_url(
            &app,
            &[
                ("id_token_hint", &online.id_token),
                ("post_logout_redirect_uri", BYE),
                ("state", "bye-state"),
            ],
        ))
        .await;
    let landing = answer(&browser, &page, "confirm").await;
    let (url, params) = landing.client();
    assert!(url.starts_with(BYE), "{url}");
    assert_eq!(
        params,
        vec![("state".to_string(), "bye-state".to_string())],
        "only state is added"
    );

    // Signed out of the OP; the session's grant is gone, offline access
    // (by default) is not.
    assert!(!still_signed_in(&app, &browser, &client_id).await);
    assert_eq!(
        refresh_status(&app, &client_id, &secret, &online.refresh_token).await,
        400
    );
    assert_eq!(
        refresh_status(&app, &client_id, &secret, &offline.refresh_token).await,
        200
    );
    // Audited, and announced as CAEP session-revoked.
    let audit: Value = user
        .api
        .get(app.url("/organizations/current/audit-events?eventType=logout"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let logged = audit.to_string();
    assert!(logged.contains("end_session_endpoint"), "{logged}");
    assert!(logged.contains(online.claims["sid"].as_str().unwrap()));
    let revoked: Vec<String> = events
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|event| serde_json::to_string(event).unwrap())
        .filter(|event| event.contains("session-revoked"))
        .collect();
    assert!(
        revoked
            .iter()
            .any(|event| event.contains(online.claims["sid"].as_str().unwrap())),
        "{revoked:?}"
    );

    // Signed out again, a POST with nothing to end goes straight back.
    let page = browser
        .post_form(
            "/oauth/logout",
            &[
                ("id_token_hint".into(), online.id_token.clone()),
                (
                    "post_logout_redirect_uri".into(),
                    format!("{BYE}?from=hekatekey"),
                ),
                ("state".into(), "again".into()),
            ],
        )
        .await;
    let (url, params) = browser.follow(page).await.client();
    assert!(
        url.starts_with(&format!("{BYE}?from=hekatekey&state=again")),
        "{url}"
    );
    assert_eq!(params.len(), 2);
    db.cleanup().await;
}

// req: oidc-rp-initiated-logout-2-d
#[tokio::test(flavor = "multi_thread")]
async fn a_cross_site_post_is_picked_up_by_the_browser_that_follows_it() {
    let Some(db) = database("logout_post").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let browser = Browser::new(&app);
    let tokens = sign_in(
        &app,
        &browser,
        &user,
        &client_id,
        secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    // The RP's form posts cross-site: no cookies come along.
    let cookieless = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = cookieless
        .post(app.url("/oauth/logout"))
        .form(&[
            ("id_token_hint", tokens.id_token.as_str()),
            ("post_logout_redirect_uri", BYE),
            ("state", "posted"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 303);
    let location = response.headers()["location"].to_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("{}/oauth/logout?request=", app.base)),
        "{location}"
    );
    assert!(
        !location.contains("id_token_hint"),
        "the hint stays out of URLs"
    );
    // The browser the RP redirected picks it up, with its cookies.
    let page = browser.get(&location).await;
    let (url, params) = answer(&browser, &page, "confirm").await.client();
    assert!(url.starts_with(BYE));
    assert_eq!(params, vec![("state".to_string(), "posted".to_string())]);
    // Used up.
    let again = browser.get(&location).await;
    assert_eq!(again.text("#error").as_deref(), Some("invalid_request"));
    // A POST that is not a form is accepted as a request to sign out
    // without returning.
    let page = browser
        .follow(browser.post_form("/oauth/logout", &[]).await)
        .await
        .page();
    assert!(page.has("#logged-out"));
    db.cleanup().await;
}

// req: oidc-rp-initiated-logout-2-a, oidc-rp-initiated-logout-2-e, oidc-rp-initiated-logout-2-f
// req: oidc-rp-initiated-logout-3-a, oidc-rp-initiated-logout-3-b, oidc-rp-initiated-logout-4-a
// req: oidc-rp-initiated-logout-4-b, oidc-rp-initiated-logout-4-c, oidc-rp-initiated-logout-2-b
// req: oidc-rp-initiated-logout-2-i
#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_logout_is_refused_and_an_unknown_client_still_asks() {
    let Some(db) = database("logout_unverified").await else {
        return;
    };
    let (app, root) = spawn_keeping_root(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let (other_id, _) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();

    let genuine = {
        let browser = Browser::new(&app);
        sign_in(&app, &browser, &user, &client_id, &secret, "openid").await
    };
    let (header, _) = decode_jwt(&genuine.id_token);
    let parts: Vec<&str> = genuine.id_token.split('.').collect();
    // Signature broken.
    let mut payload = b64json(parts[1]);
    payload["sub"] = json!("someone-else");
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        parts[2]
    );
    // alg none.
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({"alg": "none", "typ": "JWT"}).to_string()),
        parts[1]
    );
    // Signed with this server's key, but another issuer's.
    let mut foreign = genuine.claims.clone();
    foreign["iss"] = json!("https://evil.example");
    let alg = SigningAlgorithm::parse(header["alg"].as_str().unwrap()).unwrap();
    let foreign = sign_as_server(&app, &root, alg, &foreign).await;
    // Expired, but otherwise genuine: accepted (§2).
    let mut expired = genuine.claims.clone();
    expired["iat"] = json!(1_600_000_000);
    expired["exp"] = json!(1_600_000_600);
    let expired = sign_as_server(&app, &root, alg, &expired).await;

    type Case<'a> = (&'a str, Vec<(&'a str, String)>, Option<&'a str>);
    let cases: Vec<Case> = vec![
        (
            "no id_token_hint, no client_id",
            vec![("post_logout_redirect_uri", BYE.into())],
            Some("did not identify itself"),
        ),
        (
            "tampered hint",
            vec![
                ("id_token_hint", tampered),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("could not be verified"),
        ),
        (
            "alg none",
            vec![
                ("id_token_hint", unsigned),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("could not be verified"),
        ),
        (
            "another issuer",
            vec![
                ("id_token_hint", foreign),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("could not be verified"),
        ),
        (
            "client_id is not the hint's",
            vec![
                ("id_token_hint", genuine.id_token.clone()),
                ("client_id", other_id.clone()),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("two different applications"),
        ),
        (
            "unregistered redirect",
            vec![
                ("id_token_hint", genuine.id_token.clone()),
                (
                    "post_logout_redirect_uri",
                    "https://evil.example/bye".into(),
                ),
            ],
            Some("not registered"),
        ),
        (
            "registered redirect with a query added",
            vec![
                ("id_token_hint", genuine.id_token.clone()),
                ("post_logout_redirect_uri", format!("{BYE}?extra=1")),
            ],
            Some("not registered"),
        ),
        (
            "unknown client",
            vec![
                ("client_id", "wsc_nope".into()),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("not registered here"),
        ),
        (
            "repeated parameter",
            vec![
                ("id_token_hint", genuine.id_token.clone()),
                ("state", "a".into()),
                ("state", "b".into()),
                ("post_logout_redirect_uri", BYE.into()),
            ],
            Some("malformed"),
        ),
        (
            "expired hint",
            vec![
                ("id_token_hint", expired),
                ("post_logout_redirect_uri", BYE.into()),
                ("state", "s".into()),
            ],
            None,
        ),
        (
            "client_id instead of a hint",
            vec![
                ("client_id", client_id.clone()),
                ("post_logout_redirect_uri", BYE.into()),
                ("state", "s".into()),
            ],
            None,
        ),
    ];
    for (name, params, problem) in cases {
        let browser = Browser::new(&app);
        sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
        let pairs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let page = browser.get(&logout_url(&app, &pairs)).await;
        // Keycloak answers 400 and does not sign out. An unknown client
        // still asks, and confirming signs this browser out.
        let asks = problem == Some("not registered here");
        if problem.is_some() && !asks {
            assert_eq!(page.status, 400, "{name}");
            assert_eq!(
                page.text("#error").as_deref(),
                Some("invalid_request"),
                "{name}"
            );
            assert!(
                still_signed_in(&app, &browser, &client_id).await,
                "{name}: still signed in"
            );
            continue;
        }
        assert_eq!(page.status, 200, "{name}");
        match problem {
            Some(text) => assert!(
                page.text("#logout-problem")
                    .is_some_and(|p| p.contains(text)),
                "{name}"
            ),
            None => assert!(!page.has("#logout-problem"), "{name}"),
        }
        let landing = answer(&browser, &page, "confirm").await;
        match problem {
            Some(_) => {
                let page = landing.page();
                assert!(page.has("#logged-out"), "{name}");
                assert!(page.has("#logout-problem"), "{name}");
            }
            None => {
                let (url, params) = landing.client();
                assert!(url.starts_with(BYE), "{name}");
                assert_eq!(params, vec![("state".to_string(), "s".to_string())]);
            }
        }
        assert!(
            !still_signed_in(&app, &browser, &client_id).await,
            "{name}: signed out"
        );
    }
    db.cleanup().await;
}

// req: oidc-rp-initiated-logout-2-k
#[tokio::test(flavor = "multi_thread")]
async fn without_a_session_there_is_nothing_to_confirm() {
    let Some(db) = database("logout_nosession").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let tokens = {
        let browser = Browser::new(&app);
        sign_in(
            &app,
            &browser,
            &user,
            &client_id,
            secret.as_deref().unwrap(),
            "openid",
        )
        .await
    };
    let stranger = Browser::new(&app);
    let (url, params) = stranger
        .open(&logout_url(
            &app,
            &[
                ("id_token_hint", &tokens.id_token),
                ("post_logout_redirect_uri", BYE),
                ("state", "s1"),
            ],
        ))
        .await
        .client();
    assert!(url.starts_with(BYE));
    assert_eq!(params, vec![("state".to_string(), "s1".to_string())]);
    // No state: nothing is added.
    let (url, params) = stranger
        .open(&logout_url(
            &app,
            &[
                ("id_token_hint", &tokens.id_token),
                ("post_logout_redirect_uri", BYE),
            ],
        ))
        .await
        .client();
    assert_eq!(url, BYE);
    assert!(params.is_empty());
    // No redirect asked for (or state alone): the signed-out page.
    for params in [vec![], vec![("state", "only")]] {
        let page = stranger.open(&logout_url(&app, &params)).await.page();
        assert!(page.has("#logged-out"), "{}", page.body);
        assert!(!page.has("#logout-problem"));
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_confirmation_is_bound_to_its_browser_single_use_and_cancellable() {
    let Some(db) = database("logout_binding").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let tokens = sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
    let url = logout_url(
        &app,
        &[
            ("id_token_hint", &tokens.id_token),
            ("post_logout_redirect_uri", BYE),
        ],
    );
    let page = browser.get(&url).await;
    let form: Vec<(String, String)> = ["interaction", "csrf"]
        .iter()
        .map(|name| {
            (
                name.to_string(),
                page.attr(&format!("input[name={name}]"), "value").unwrap(),
            )
        })
        .chain([("decision".to_string(), "confirm".to_string())])
        .collect();
    // Another browser (no binding cookie) cannot answer it.
    let other = Browser::new(&app);
    let refused = other.post_form("/oauth/logout/confirm", &form).await;
    assert_eq!(refused.status, 400);
    assert_eq!(refused.text("#error").as_deref(), Some("invalid_request"));
    // Nor can a wrong CSRF token.
    let mut forged = form.clone();
    forged[1].1 = "wrong".into();
    assert_eq!(
        browser
            .post_form("/oauth/logout/confirm", &forged)
            .await
            .status,
        400
    );
    assert!(still_signed_in(&app, &browser, &client_id).await);
    // Cancelling keeps the session and does not return to the RP.
    let page = browser.get(&url).await;
    let kept = answer(&browser, &page, "cancel").await.page();
    assert!(kept.has("#logged-out") && kept.body.contains("still signed in"));
    assert!(still_signed_in(&app, &browser, &client_id).await);
    // A request is answered once.
    let page = browser.get(&url).await;
    let form: Vec<(String, String)> = ["interaction", "csrf"]
        .iter()
        .map(|name| {
            (
                name.to_string(),
                page.attr(&format!("input[name={name}]"), "value").unwrap(),
            )
        })
        .chain([("decision".to_string(), "confirm".to_string())])
        .collect();
    let done = browser.post_form("/oauth/logout/confirm", &form).await;
    assert_eq!(done.status, 303);
    assert_eq!(
        browser
            .post_form("/oauth/logout/confirm", &form)
            .await
            .status,
        400
    );
    db.cleanup().await;
}

// req: oidc-rp-initiated-logout-2-g, oidc-rp-initiated-logout-2-i
#[tokio::test(flavor = "multi_thread")]
async fn only_a_hint_for_this_very_session_may_skip_the_question_and_only_by_policy() {
    let Some(db) = database("logout_skip").await else {
        return;
    };
    let app = spawn(
        &db,
        json!({ "logout": { "skipConfirmationWithIdTokenHint": true } }),
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(
        &app,
        &user,
        logout_client(json!({ "subject_type": "pairwise" })),
    )
    .await;
    let secret = secret.unwrap();

    // A hint of an older session of the same user: suspect, so asked.
    let old = Browser::new(&app);
    let stale = sign_in(&app, &old, &user, &client_id, &secret, "openid").await;
    let browser = Browser::new(&app);
    let current = sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
    assert_ne!(stale.claims["sid"], current.claims["sid"]);
    let page = browser
        .get(&logout_url(
            &app,
            &[
                ("id_token_hint", &stale.id_token),
                ("post_logout_redirect_uri", BYE),
            ],
        ))
        .await;
    assert!(page.has("button#logout-confirm"), "asked");
    // A logout_hint naming someone else: asked.
    let page = browser
        .get(&logout_url(
            &app,
            &[
                ("id_token_hint", &current.id_token),
                ("logout_hint", "bob@example.com"),
            ],
        ))
        .await;
    assert!(page.has("button#logout-confirm"), "asked");
    // This session's own hint (pairwise sub and all): signed out at once.
    let landing = browser
        .open(&logout_url(
            &app,
            &[
                ("id_token_hint", &current.id_token),
                ("post_logout_redirect_uri", BYE),
                ("state", "quick"),
            ],
        ))
        .await;
    let (url, _) = landing.client();
    assert!(url.starts_with(BYE));
    assert!(!still_signed_in(&app, &browser, &client_id).await);
    assert!(
        still_signed_in(&app, &old, &client_id).await,
        "only this session"
    );
    db.cleanup().await;
}

/// Under a Keycloak realm a hint for this very session is the answer, as in
/// Keycloak; anything else is asked there too.
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_signs_out_at_once_for_a_hint_of_this_very_session() {
    let Some(db) = database("logout_realm_hint").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let slug = user.api.put(app.url("/organizations/current/slug"));
    let slug = slug.json(&json!({ "slug": "acme" })).send().await.unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let base = app.url("/realms/acme");
    let sign_in = |browser: Browser| {
        let (base, user, client_id, secret) = (&base, &user, &client_id, &secret);
        async move {
            let request = Authorize::new(client_id, REDIRECT).set("scope", "openid");
            let url = request
                .url(base)
                .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
            let page = browser.open(&url).await.page();
            let landing = match browser.login(&page, &user.email, PASSWORD).await {
                Landing::Page(consent) => browser.approve(&consent).await,
                landing => landing,
            };
            let code = landing.param("code").expect("a code");
            let tokens = reqwest::Client::new()
                .post(format!("{base}/protocol/openid-connect/token"))
                .basic_auth(client_id, Some(secret))
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", request.verifier.as_deref().unwrap()),
                ]);
            let tokens: Value = tokens.send().await.unwrap().json().await.unwrap();
            (browser, tokens["id_token"].as_str().unwrap().to_string())
        }
    };
    let (old, stale) = sign_in(Browser::new(&app)).await;
    let (browser, hint) = sign_in(Browser::new(&app)).await;
    let logout = |hint: &str, more: &[(&str, &str)]| {
        let mut params = vec![
            ("id_token_hint", hint),
            ("post_logout_redirect_uri", BYE),
            ("state", "s1"),
        ];
        params.extend_from_slice(more);
        logout_url(&app, &params).replace(
            "/oauth/logout?",
            "/realms/acme/protocol/openid-connect/logout?",
        )
    };

    let tampered = format!("{}.AAAA", hint.rsplit_once('.').unwrap().0);
    let someone_else = [("logout_hint", "bob@example.com")];
    let refused = browser.get(&logout(&tampered, &[])).await;
    assert_eq!(refused.status, 400, "an unverifiable hint is refused");
    assert_eq!(refused.text("#error").as_deref(), Some("invalid_request"));
    for url in [
        logout(&stale, &[]),
        logout(&hint, &someone_else),
        app.url("/realms/acme/protocol/openid-connect/logout"),
        // Outside the realm the deployment's setting decides.
        logout_url(&app, &[("client_id", &client_id)]),
    ] {
        let page = browser.get(&url).await;
        assert!(page.has("button#logout-confirm"), "asked");
    }
    assert!(still_signed_in(&app, &browser, &client_id).await);

    let (url, _) = browser.open(&logout(&hint, &[])).await.client();
    assert!(url.starts_with(BYE) && url.contains("state=s1"), "{url}");
    assert!(!still_signed_in(&app, &browser, &client_id).await);
    assert!(still_signed_in(&app, &old, &client_id).await);
    db.cleanup().await;
}

// ── front-channel ────────────────────────────────────────────────────────

// req: oidc-frontchannel-logout-3-a, oidc-frontchannel-logout-2-f, oidc-frontchannel-logout-2-h
// req: oidc-frontchannel-logout-2-c, oidc-frontchannel-logout-2-e, oidc-rp-initiated-logout-2-j
#[tokio::test(flavor = "multi_thread")]
async fn front_channel_logout_frames_every_rp_of_the_session_then_returns() {
    let Some(db) = database("logout_frontchannel").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (a, a_secret) = register(
        &app,
        &user,
        logout_client(json!({
            "frontchannel_logout_uri": "https://app.example.test/fc?tenant=1",
            "frontchannel_logout_session_required": true,
        })),
    )
    .await;
    let mut other = logout_client(json!({
        "frontchannel_logout_uri": "https://other.example.test/logout",
    }));
    other["redirect_uris"] = json!(["https://other.example.test/cb"]);
    other["post_logout_redirect_uris"] = json!([]);
    other["client_uri"] = json!("https://other.example.test");
    let (b, b_secret) = register(&app, &user, other).await;
    let (c, c_secret) = register(&app, &user, logout_client(json!({}))).await;
    let browser = Browser::new(&app);
    let tokens = sign_in(
        &app,
        &browser,
        &user,
        &a,
        a_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    // b and c in the same session (b's code goes to its own redirect).
    for (client, secret, redirect) in [
        (
            &b,
            b_secret.as_deref().unwrap(),
            "https://other.example.test/cb",
        ),
        (&c, c_secret.as_deref().unwrap(), REDIRECT),
    ] {
        let request = Authorize::new(client, redirect);
        let mut landing = browser.open(&request.url(&app.base)).await;
        if let Landing::Page(page) = &landing {
            landing = browser.approve(page).await;
        }
        assert!(landing.param("code").is_some(), "{client}: {secret}");
    }
    let sid = tokens.claims["sid"].as_str().unwrap().to_string();
    let page = browser
        .get(&logout_url(
            &app,
            &[
                ("id_token_hint", &tokens.id_token),
                ("post_logout_redirect_uri", BYE),
                ("state", "fc"),
            ],
        ))
        .await;
    let done = browser
        .submit(&page, &[], Some(("decision", "confirm")))
        .await
        .page();
    assert_eq!(done.status, 200);
    assert!(done.has("#logged-out"));
    let html = done.html();
    let frames: Vec<String> = html
        .select(&scraper::Selector::parse("iframe").unwrap())
        .map(|frame| frame.value().attr("src").unwrap().to_string())
        .collect();
    let issuer = app.base.clone();
    let expect = |uri: &str| {
        let separator = if uri.contains('?') { '&' } else { '?' };
        format!(
            "{uri}{separator}{}",
            form_urlencoded::Serializer::new(String::new())
                .append_pair("iss", &issuer)
                .append_pair("sid", &sid)
                .finish()
        )
    };
    assert_eq!(
        frames,
        vec![
            expect("https://app.example.test/fc?tenant=1"),
            expect("https://other.example.test/logout"),
        ],
        "one iframe per RP with a front-channel URI, iss and sid added, query kept"
    );
    // Only this page frames, and only those origins; it continues to the
    // RP by a nonce'd script.
    let csp = done.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("frame-src https://app.example.test https://other.example.test"),
        "{csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"));
    let nonce = done.attr("script", "nonce").expect("a nonce'd script");
    assert!(csp.contains(&format!("script-src 'nonce-{nonce}'")));
    assert_eq!(
        done.attr("body", "data-continue").as_deref(),
        Some(format!("{BYE}?state=fc").as_str())
    );
    assert!(!still_signed_in(&app, &browser, &a).await);

    // Registration: a front-channel URI off every redirect origin is
    // refused.
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&logout_client(json!({
            "frontchannel_logout_uri": "https://elsewhere.example/fc",
        })))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "invalid_client_metadata");
    db.cleanup().await;
}

// ── back-channel ─────────────────────────────────────────────────────────

// req: oidc-backchannel-logout-2.4-a, oidc-backchannel-logout-2.4-b, oidc-backchannel-logout-2.4-c
// req: oidc-backchannel-logout-2.4-d, oidc-backchannel-logout-2.4-e, oidc-backchannel-logout-2.4-f
// req: oidc-backchannel-logout-2.4-g, oidc-backchannel-logout-2.4-i, oidc-backchannel-logout-2.4-j
// req: oidc-backchannel-logout-2.4-k, oidc-backchannel-logout-2.4-n, oidc-backchannel-logout-2.5-a
// req: oidc-backchannel-logout-2.6-a, oidc-backchannel-logout-2.6-b, oidc-backchannel-logout-2.2-b
// req: oidc-backchannel-logout-2.2-e, oidc-backchannel-logout-2.1-c, oidc-rp-initiated-logout-2-j
#[tokio::test(flavor = "multi_thread")]
async fn back_channel_logout_tokens_reach_every_rp_of_the_session_once() {
    let Some(db) = database("logout_backchannel").await else {
        return;
    };
    let rp = Rp::start().await;
    let app = spawn_with_outbound(&db, json!({}), reaching(&rp)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (a, a_secret) = register(
        &app,
        &user,
        logout_client(json!({
            "backchannel_logout_uri": rp.url("/a/logout?tenant=1"),
            "backchannel_logout_session_required": true,
            "id_token_signed_response_alg": "ML-DSA-87",
        })),
    )
    .await;
    let (b, b_secret) = register(
        &app,
        &user,
        logout_client(json!({
            "backchannel_logout_uri": rp.url("/b/logout"),
            "subject_type": "pairwise",
        })),
    )
    .await;
    let (c, c_secret) = register(&app, &user, logout_client(json!({}))).await;
    let browser = Browser::new(&app);
    let ta = sign_in(
        &app,
        &browser,
        &user,
        &a,
        a_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    let tb = sign_in(
        &app,
        &browser,
        &user,
        &b,
        b_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    sign_in(
        &app,
        &browser,
        &user,
        &c,
        c_secret.as_deref().unwrap(),
        "openid",
    )
    .await;
    // Nothing is sent while the session lives.
    app.state.run_logout_worker_once().await.unwrap();
    assert!(rp.received().is_empty());

    let page = browser
        .get(&logout_url(&app, &[("id_token_hint", &ta.id_token)]))
        .await;
    answer(&browser, &page, "confirm").await.page();
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.ended, report.queued, report.delivered), (3, 2, 2));
    let mut received = rp.received();
    received.sort_by(|x, y| x.path.cmp(&y.path));
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].path, "/a/logout?tenant=1", "query kept");
    assert_eq!(received[1].path, "/b/logout");
    for (delivery, tokens, client, alg) in [
        (&received[0], &ta, &a, "ML-DSA-87"),
        (&received[1], &tb, &b, "ML-DSA-65"),
    ] {
        assert_eq!(delivery.headers[":method"], "POST");
        assert_eq!(
            delivery.headers["content-type"],
            "application/x-www-form-urlencoded"
        );
        let token = delivery.logout_token();
        let (header, _) = decode_jwt(&token);
        assert_eq!(header["typ"], "logout+jwt");
        assert_eq!(header["alg"], alg, "signed like the RP's ID tokens");
        let claims = verify_with_jwks(&app, &token).await;
        assert_eq!(claims["iss"], app.base.as_str());
        assert_eq!(claims["aud"], client.as_str());
        assert_eq!(claims["sub"], tokens.claims["sub"], "the sub this RP knows");
        assert_eq!(claims["sid"], tokens.claims["sid"]);
        assert!(claims["iat"].is_i64());
        assert!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() <= 120);
        assert!(uuid::Uuid::parse_str(claims["jti"].as_str().unwrap()).is_ok());
        assert_eq!(
            claims["events"],
            json!({ "http://schemas.openid.net/event/backchannel-logout": {} })
        );
        assert!(claims.get("nonce").is_none());
    }
    assert_ne!(ta.claims["sub"], tb.claims["sub"], "b is pairwise");
    // Exactly once.
    app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(rp.received().len(), 2);
    db.cleanup().await;
}

/// A Logout Token answers the ID token its RP got: under a Keycloak realm it
/// has the realm's issuer and the client's Keycloak `clientId`, whichever
/// process sends it later.
#[tokio::test]
async fn a_realm_client_gets_logout_tokens_with_the_realms_names() {
    let Some(db) = database("logout_realm").await else {
        return;
    };
    let rp = Rp::start().await;
    let app = spawn_with_outbound(&db, json!({}), reaching(&rp)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let slug = user.api.put(app.url("/organizations/current/slug"));
    let response = slug.json(&json!({ "slug": "acme" })).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let metadata = |path: &str| logout_client(json!({ "backchannel_logout_uri": rp.url(path) }));
    let (web, web_secret) = register(&app, &user, metadata("/realm")).await;
    let (plain, plain_secret) = register(&app, &user, metadata("/plain")).await;
    let keycloak = app.state.storage().keycloak.clone().unwrap();
    let org = uuid::Uuid::parse_str(&user.org).unwrap();
    for (name, id) in [("acme-web", &web), ("acme-plain", &plain)] {
        assert!(keycloak
            .set_keycloak_client_id(org, name, id)
            .await
            .unwrap());
    }

    // One browser session, one client under the realm and one not.
    let browser = Browser::new(&app);
    let base = app.url("/realms/acme");
    let oidc = format!("{base}/protocol/openid-connect");
    let request = Authorize::new("acme-web", REDIRECT);
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let tokens: Value = reqwest::Client::new()
        .post(format!("{oidc}/token"))
        .basic_auth("acme-web", web_secret.as_deref())
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id_token = tokens["id_token"].as_str().unwrap();
    let id = verify_with_jwks(&app, id_token).await;
    sign_in(
        &app,
        &browser,
        &user,
        &plain,
        plain_secret.as_deref().unwrap(),
        "openid",
    )
    .await;

    let page = browser
        .get(&format!("{oidc}/logout?id_token_hint={id_token}"))
        .await;
    assert!(page.has("#logged-out"), "{}", page.body);
    let report = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((report.queued, report.delivered), (2, 2));
    let received = rp.received();
    let token_at = |path: &str| {
        let delivery = received.iter().find(|r| r.path == path).expect(path);
        delivery.logout_token()
    };
    let claims = verify_with_jwks(&app, &token_at("/realm")).await;
    assert_eq!(claims["iss"], base);
    assert_eq!(claims["iss"], id["iss"]);
    assert_eq!(claims["aud"], "acme-web");
    assert_eq!(claims["aud"], id["aud"]);
    assert_eq!(claims["sub"], id["sub"]);
    assert_eq!(claims["sid"], id["sid"]);
    assert_eq!(claims["typ"], "Logout");
    let claims = verify_with_jwks(&app, &token_at("/plain")).await;
    assert_eq!(claims["iss"], app.base);
    assert_eq!(claims["aud"], plain.as_str(), "no realm, no clientId");
    assert!(claims.get("typ").is_none());
    db.cleanup().await;
}

// req: oidc-backchannel-logout-2.5-b, oidc-backchannel-logout-2.5-c, oidc-backchannel-logout-2.8-a
#[tokio::test(flavor = "multi_thread")]
async fn back_channel_logout_retries_only_recoverable_failures_with_backoff() {
    let Some(db) = database("logout_retry").await else {
        return;
    };
    let rp = Rp::start().await;
    let app = spawn_with_outbound(&db, json!({}), reaching(&rp)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (a, a_secret) = register(
        &app,
        &user,
        logout_client(json!({ "backchannel_logout_uri": rp.url("/logout") })),
    )
    .await;
    let a_secret = a_secret.unwrap();
    let store = db.storage();
    let store = &store;
    let open_session = || async {
        let sessions = &store.sessions;
        let user = user.user_id.parse().unwrap();
        let open = sessions.list_active_sessions_for_user(user).await.unwrap();
        let newest = open.into_iter().max_by_key(|open| open.created_at);
        newest.unwrap().session_id
    };
    let status_of = |session| async move {
        let logout = &store.logout;
        let sent = logout.backchannel_for_session(session).await.unwrap();
        assert_eq!(sent.len(), 1);
        (sent[0].status.clone(), sent[0].attempts)
    };

    // 503 then 204: retried later, then delivered (204 is success).
    let browser = Browser::new(&app);
    sign_in(&app, &browser, &user, &a, &a_secret, "openid").await;
    let session = open_session().await;
    browser.post_form("/auth/logout", &[]).await;
    rp.answer(503);
    rp.answer(204);
    let first = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!((first.delivered, first.failures), (0, 1));
    assert_eq!(status_of(session).await, ("pending".to_string(), 1));
    // Backed off, not due yet: nothing sent.
    app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(rp.received().len(), 1);
    db.age(Record::LogoutDeliveries, chrono::Duration::days(1))
        .await;
    let second = app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(second.delivered, 1);
    assert_eq!(status_of(session).await.0, "delivered");
    let jtis: Vec<String> = rp
        .received()
        .iter()
        .map(|r| {
            decode_jwt(&r.logout_token()).1["jti"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(jtis[0], jtis[1], "a retransmission is the same logout");

    // 400: the RP's logout failed; resending will not help.
    let browser = Browser::new(&app);
    sign_in(&app, &browser, &user, &a, &a_secret, "openid").await;
    let session = open_session().await;
    browser.post_form("/auth/logout", &[]).await;
    rp.answer(400);
    app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(status_of(session).await, ("failed".to_string(), 1));
    db.age(Record::LogoutDeliveries, chrono::Duration::days(1))
        .await;
    app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(rp.received().len(), 3, "not retransmitted");
    db.cleanup().await;
}

// req: oidc-backchannel-logout-2.7-b
#[tokio::test(flavor = "multi_thread")]
async fn offline_refresh_tokens_are_revoked_on_logout_only_by_policy() {
    let Some(db) = database("logout_offline").await else {
        return;
    };
    let app = spawn(&db, json!({ "logout": { "revokeOfflineTokens": true } })).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let offline = sign_in(
        &app,
        &browser,
        &user,
        &client_id,
        &secret,
        "openid offline_access",
    )
    .await;
    let page = browser
        .get(&logout_url(&app, &[("id_token_hint", &offline.id_token)]))
        .await;
    answer(&browser, &page, "confirm").await.page();
    assert_eq!(
        refresh_status(&app, &client_id, &secret, &offline.refresh_token).await,
        400
    );
    db.cleanup().await;
}

/// A member of `owner`'s organization, signed up through an invitation.
async fn member(app: &App, owner: &User, email: &str) -> User {
    let invitation: Value = owner
        .api
        .post(app.url("/organizations/current/invitations"))
        .json(&json!({ "email": email, "role": "member" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = invitation["token"].as_str().unwrap();
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let me: Value = api
        .post(app.url(&format!("/invitations/{token}/accept")))
        .json(&json!({ "password": PASSWORD, "displayName": "Member" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    User {
        email: email.to_string(),
        user_id: me["user"]["userId"].as_str().unwrap().to_string(),
        org: owner.org.clone(),
        api,
    }
}

// req: oidc-backchannel-logout-2.5-a
#[tokio::test(flavor = "multi_thread")]
async fn every_way_a_session_ends_sends_back_channel_logout() {
    let Some(db) = database("logout_triggers").await else {
        return;
    };
    let rp = Rp::start().await;
    let app = spawn_with_outbound(&db, json!({}), reaching(&rp)).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    make_operator(&app, &owner).await;
    let (client_id, secret) = register(
        &app,
        &owner,
        logout_client(json!({ "backchannel_logout_uri": rp.url("/logout") })),
    )
    .await;
    let secret = secret.unwrap();
    let scim: Value = owner
        .api
        .post(app.url(&format!("/admin/organizations/{}/scim-tokens", owner.org)))
        .json(&json!({ "name": "idp" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scim_token = scim["token"].as_str().unwrap().to_string();

    let triggers = [
        "sign-out",
        "session revoked by an administrator",
        "member signed out by an administrator",
        "password changed",
        "account disabled",
        "membership suspended",
        "scim deactivation",
    ];
    for (index, trigger) in triggers.iter().enumerate() {
        let user = member(&app, &owner, &format!("m{index}@example.com")).await;
        let browser = Browser::new(&app);
        let tokens = sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
        let sid = tokens.claims["sid"].as_str().unwrap().to_string();
        let before = rp.received().len();
        let status = match *trigger {
            "sign-out" => browser.post_form("/auth/logout", &[]).await.status,
            "session revoked by an administrator" => owner
                .api
                .delete(app.url(&format!(
                    "/admin/organizations/{}/sessions/{sid}",
                    owner.org
                )))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            "member signed out by an administrator" => owner
                .api
                .post(app.url(&format!(
                    "/admin/organizations/{}/users/{}/sign-out",
                    owner.org, user.user_id
                )))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            "password changed" => user
                .api
                .post(app.url("/auth/password"))
                .json(&json!({
                    "currentPassword": PASSWORD,
                    "newPassword": "another long passphrase",
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            "account disabled" => owner
                .api
                .post(app.url(&format!("/admin/users/{}/disable", user.user_id)))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            "membership suspended" => owner
                .api
                .post(app.url(&format!(
                    "/admin/organizations/{}/users/{}/suspend",
                    owner.org, user.user_id
                )))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            "scim deactivation" => reqwest::Client::new()
                .patch(app.url(&format!("/scim/v2/{}/Users/{}", owner.org, user.user_id)))
                .bearer_auth(&scim_token)
                .header("content-type", "application/scim+json")
                .json(&json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{ "op": "replace", "path": "active", "value": false }],
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            _ => unreachable!(),
        };
        assert!((200..300).contains(&status), "{trigger}: {status}");
        app.state.run_logout_worker_once().await.unwrap();
        let received = rp.received();
        assert_eq!(received.len(), before + 1, "{trigger}");
        let claims = verify_with_jwks(&app, &received[before].logout_token()).await;
        assert_eq!(claims["sid"], sid.as_str(), "{trigger}");
        assert_eq!(claims["sub"], user.user_id.as_str(), "{trigger}");
    }
    db.cleanup().await;
}

// req: oidc-backchannel-logout-2.2-a, oidc-backchannel-logout-2.2-c, oidc-backchannel-logout-2.2-e
// req: oidc-rp-initiated-logout-3.1-a
#[tokio::test(flavor = "multi_thread")]
async fn registration_validates_and_returns_the_logout_metadata() {
    let Some(db) = database("logout_registration").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    for bad in [
        json!({ "backchannel_logout_uri": "https://rp.example/bc#fragment" }),
        json!({ "backchannel_logout_uri": "/relative" }),
        json!({ "backchannel_logout_uri": "http://rp.example/bc" }),
        json!({ "post_logout_redirect_uris": ["https://rp.example/bye#x"] }),
    ] {
        let response = user
            .api
            .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
            .json(&logout_client(bad.clone()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "{bad}");
    }
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&logout_client(json!({
            "backchannel_logout_uri": "https://app.example.test/bc?x=1",
            "backchannel_logout_session_required": true,
            "frontchannel_logout_uri": "https://app.example.test/fc",
            "frontchannel_logout_session_required": true,
        })))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    let created: Value = response.json().await.unwrap();
    let metadata = &created["metadata"];
    assert_eq!(
        metadata["post_logout_redirect_uris"],
        json!([BYE, format!("{BYE}?from=hekatekey")])
    );
    assert_eq!(
        metadata["backchannel_logout_uri"],
        "https://app.example.test/bc?x=1"
    );
    assert_eq!(metadata["backchannel_logout_session_required"], true);
    assert_eq!(metadata["frontchannel_logout_session_required"], true);
    db.cleanup().await;
}

// ── session management ───────────────────────────────────────────────────

fn set_cookie_value(page: &Page, name: &str) -> Option<String> {
    page.headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| {
            v[name.len() + 1..]
                .split(';')
                .next()
                .unwrap_or_default()
                .to_string()
        })
}

// req: oidc-session-management-2-a, oidc-session-management-2-c, oidc-session-management-2-d
// req: oidc-session-management-3.2-g, oidc-session-management-3.2-j, oidc-session-management-3.2-k
// req: oidc-session-management-3.3-a
#[tokio::test(flavor = "multi_thread")]
async fn authentication_responses_carry_a_session_state_that_follows_the_session() {
    use hekatekey_identity::session_management::{check_session, OP_BROWSER_STATE_COOKIE};
    let Some(db) = database("logout_session_state").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let origins = |client: &str| {
        if client == client_id {
            vec!["https://app.example.test".to_string()]
        } else {
            Vec::new()
        }
    };
    let browser = Browser::new(&app);
    sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
    // A response straight from the session: its state, and the browser's.
    let silent = Authorize::new(&client_id, REDIRECT).set("prompt", "none");
    let first = browser.get(&silent.url(&app.base)).await;
    assert_eq!(first.status, 303);
    let params = query_params(&first.location().unwrap());
    let state = params
        .iter()
        .find(|(k, _)| k == "session_state")
        .map(|(_, v)| v.clone())
        .expect("session_state in the authentication response");
    assert!(!state.contains(' '));
    let opbs = set_cookie_value(&first, OP_BROWSER_STATE_COOKIE).expect("the browser state");
    let cookie = first
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|v| v.starts_with(OP_BROWSER_STATE_COOKIE))
        .unwrap();
    assert!(!cookie.contains("HttpOnly"), "the OP iframe reads it");
    let message = format!("{client_id} {state}");
    assert_eq!(
        check_session(&message, "https://app.example.test", origins, &opbs),
        "unchanged"
    );
    // The same session: the same browser state, a fresh salt.
    let again = browser.get(&silent.url(&app.base)).await;
    assert_eq!(
        set_cookie_value(&again, OP_BROWSER_STATE_COOKIE),
        Some(opbs.clone())
    );
    let state_again = query_params(&again.location().unwrap())
        .into_iter()
        .find(|(k, _)| k == "session_state")
        .unwrap()
        .1;
    assert_ne!(state_again, state);
    // Signing out clears it; signing in again makes another.
    let out = browser.post_form("/auth/logout", &[]).await;
    assert_eq!(
        set_cookie_value(&out, OP_BROWSER_STATE_COOKIE).as_deref(),
        Some("")
    );
    assert_eq!(
        check_session(&message, "https://app.example.test", origins, ""),
        "changed"
    );
    sign_in(&app, &browser, &user, &client_id, &secret, "openid").await;
    let later = browser.get(&silent.url(&app.base)).await;
    let opbs_later = set_cookie_value(&later, OP_BROWSER_STATE_COOKIE).unwrap();
    assert_ne!(opbs_later, opbs);
    assert_eq!(
        check_session(&message, "https://app.example.test", origins, &opbs_later),
        "changed"
    );

    // The OP iframe: framable by RPs, one nonce'd script, and the origins
    // it accepts per client.
    let iframe = browser.get("/oauth/check_session").await;
    assert_eq!(iframe.status, 200);
    let csp = iframe.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors *"), "{csp}");
    assert!(iframe.headers.get("x-frame-options").is_none());
    let nonce = iframe.attr("script", "nonce").unwrap();
    assert!(csp.contains(&format!("script-src 'nonce-{nonce}'")));
    let origins: Value = reqwest::get(app.url(&format!(
        "/oauth/check_session/origins?client_id={client_id}"
    )))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(origins, json!({ "origins": ["https://app.example.test"] }));
    let unknown: Value = reqwest::get(app.url("/oauth/check_session/origins?client_id=wsc_nope"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unknown, json!({ "origins": [] }));
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        metadata["check_session_iframe"],
        format!("{}/oauth/check_session", app.base)
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_ends_offline_access_granted_before() {
    let Some(db) = database("logout_password").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, logout_client(json!({}))).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let scope = "openid offline_access";
    let offline = sign_in(&app, &browser, &user, &client_id, &secret, scope).await;
    let changed = user
        .api
        .post(app.url("/auth/password"))
        .json(&json!({
            "currentPassword": PASSWORD,
            "newPassword": "another long passphrase",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status().as_u16(), 204);
    assert_eq!(
        refresh_status(&app, &client_id, &secret, &offline.refresh_token).await,
        400
    );
    db.cleanup().await;
}
