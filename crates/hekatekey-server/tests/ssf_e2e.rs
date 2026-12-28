//! End-to-end proof of the Shared Signals transmitter over real HTTP: the
//! metadata document and SET keys, the Stream Management API (create,
//! read, update, replace, delete, status, subjects, verification) with its
//! authentication and per-receiver isolation, poll delivery (RFC 8936) with
//! acknowledgement and errors, push delivery (RFC 8935) against a local
//! HTTPS receiver with retries, TLS verification and the private-address
//! guard, transmitter-initiated status changes, and every CAEP/RISC event
//! from the action that triggers it, per organization. Each test gets its
//! own scratch database; skipped when `HEKATEKEY_TEST_DATABASE_URL` is not
//! set.

use hekatekey_server::testing;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use chrono::{Duration, Utc};
use hekatekey_identity::admin::UserAdminStore as _;
use hekatekey_identity::jose::{parse_public_jwk_set, JwsAlgorithm};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::security_event::{
    CAEP_ASSURANCE_LEVEL_CHANGE, CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_ESTABLISHED,
    CAEP_SESSION_REVOKED, CAEP_TOKEN_CLAIMS_CHANGE, EMITTED_EVENT_TYPES, RISC_ACCOUNT_DISABLED,
    RISC_ACCOUNT_ENABLED, RISC_ACCOUNT_PURGED, RISC_IDENTIFIER_CHANGED,
};
use hekatekey_identity::ssf::set::{single_event, verify_set};
use hekatekey_identity::ssf::{SSF_STREAM_UPDATED, SSF_VERIFICATION};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use serde_json::{json, Map, Value};
use testing::{isolated_pool, oidc, spawn, spawn_with_outbound, App};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const ISSUER: &str = "https://issuer.example.test";
const PUSH: &str = "urn:ietf:rfc:8935";
const POLL: &str = "urn:ietf:rfc:8936";

// ── harness ──────────────────────────────────────────────────────────────

/// A received SET: event type, event payload, all claims.
type Received = (String, Map<String, Value>, Map<String, Value>);

/// Settings with the transmitter on; `ssf` members replace the defaults.
fn settings(ssf: Value) -> Value {
    let mut transmitter = json!({ "enabled": true, "minVerificationIntervalSeconds": 0 });
    for (key, value) in ssf.as_object().unwrap() {
        transmitter[key] = value.clone();
    }
    json!({
        "issuer": ISSUER,
        "scopeCatalog": ["reports:read", "reports:write", "ssf.manage", "ssf.read"],
        "ssf": transmitter,
    })
}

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

fn bearer(token: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// Signs up; returns the cookie-holding client and `/auth/me`.
async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let (status, _, me) =
        call(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(status, 201, "signup: {me}");
    (client, me)
}

async fn login(app: &App, email: &str) -> reqwest::Client {
    let client = browser();
    let (status, _, body) = call(
        client
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "login {email}: {body}");
    client
}

fn user_id(me: &Value) -> String {
    me["user"]["userId"].as_str().unwrap().to_string()
}

fn org_id(me: &Value) -> String {
    me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// An API key of the signed-in owner's organization with `scopes`;
/// returns `(key, key id)`.
async fn api_key(app: &App, owner: &reqwest::Client, scopes: Value) -> (String, String) {
    let (status, _, body) = call(
        owner
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "receiver", "scopes": scopes })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    (
        body["key"].as_str().unwrap().to_string(),
        body["apiKey"]["keyId"].as_str().unwrap().to_string(),
    )
}

/// A receiver credential with both SSF scopes.
async fn receiver(app: &App, owner: &reqwest::Client) -> (reqwest::Client, String) {
    let (key, key_id) = api_key(app, owner, json!(["ssf.manage", "ssf.read"])).await;
    (bearer(&key), key_id)
}

/// Creates a stream — after delivering whatever the outbox holds, as a
/// running worker would have, so earlier events (the sign-up) are not
/// taken for events of the new stream.
async fn create_stream(app: &App, receiver: &reqwest::Client, body: Value) -> Value {
    app.state.run_ssf_worker_once().await.unwrap();
    let (status, _, stream) = call(receiver.post(app.url("/ssf/streams")).json(&body)).await;
    assert_eq!(status, 201, "create stream: {stream}");
    stream
}

async fn poll_stream(
    app: &App,
    receiver: &reqwest::Client,
    stream_id: &str,
    body: Value,
) -> (u16, Value) {
    let (status, _, response) = call(
        receiver
            .post(app.url(&format!("/ssf/poll/{stream_id}")))
            .json(&body),
    )
    .await;
    (status, response)
}

async fn keys(app: &App) -> hekatekey_identity::jose::JwkSet {
    let (status, _, jwks) = call(reqwest::Client::new().get(app.url("/ssf/jwks.json"))).await;
    assert_eq!(status, 200);
    parse_public_jwk_set(&jwks).unwrap()
}

/// Every SET queued for the stream, verified and acknowledged one poll at
/// a time — so in queue order (a poll response's `sets` object has none) —
/// as `(event type, event payload, claims)`.
async fn drain(app: &App, receiver: &reqwest::Client, stream_id: &str) -> Vec<Received> {
    app.state.run_ssf_worker_once().await.unwrap();
    let jwks = keys(app).await;
    let mut out = Vec::new();
    let mut ack: Vec<String> = Vec::new();
    loop {
        let (status, body) = poll_stream(
            app,
            receiver,
            stream_id,
            json!({ "returnImmediately": true, "maxEvents": 1, "ack": ack }),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let sets = body["sets"].as_object().unwrap().clone();
        let Some((jti, set)) = sets.iter().next() else {
            return out;
        };
        let claims = verify_set(set.as_str().unwrap(), &jwks, &[JwsAlgorithm::Rs256], ISSUER)
            .unwrap_or_else(|e| panic!("SET {jti} does not verify: {e}"));
        assert_eq!(&claims["jti"], jti);
        let (event_type, payload) = single_event(&claims).unwrap();
        out.push((event_type.to_string(), payload.clone(), claims.clone()));
        ack = vec![jti.clone()];
    }
}

// ── a local HTTPS push receiver ──────────────────────────────────────────

#[derive(Clone, Debug)]
struct Pushed {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

struct PushReceiver {
    port: u16,
    ca_der: Vec<u8>,
    received: Arc<Mutex<Vec<Pushed>>>,
    /// Statuses to answer, in order; 202 once empty.
    answers: Arc<Mutex<VecDeque<(u16, String)>>>,
}

impl PushReceiver {
    async fn start() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "receiver test CA");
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
        let received: Arc<Mutex<Vec<Pushed>>> = Arc::default();
        let answers: Arc<Mutex<VecDeque<(u16, String)>>> = Arc::default();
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
                    let path = lines
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let headers: HashMap<String, String> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                        .collect();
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
                    received.lock().unwrap().push(Pushed {
                        path,
                        headers,
                        body,
                    });
                    let (status, body) = answers
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((202, String::new()));
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        PushReceiver {
            port,
            ca_der: ca.der().to_vec(),
            received,
            answers,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn received(&self) -> Vec<Pushed> {
        self.received.lock().unwrap().clone()
    }

    fn answer(&self, status: u16, body: &str) {
        self.answers
            .lock()
            .unwrap()
            .push_back((status, body.to_string()));
    }
}

// ── metadata ─────────────────────────────────────────────────────────────

// req: ssf-7.2-a, ssf-7.2-b, ssf-7.2.1-a, ssf-7.2.3-a, ssf-7.2.4-a, ssf-7.2.2-b, ssf-7.1-i
// req: ssf-7.1-e, ssf-7.1-g, ssf-7.2.3-b, ssf-8-d, ssf-8-c, ssf-7.1-h, ssf-7.2.2-a
#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_describes_the_transmitter_to_anyone() {
    let Some((pool, db)) = isolated_pool("ssf_metadata").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let anon = reqwest::Client::new();
    let (status, headers, doc) = call(anon.get(app.url("/.well-known/ssf-configuration"))).await;
    assert_eq!(status, 200, "{doc}");
    assert!(headers[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(doc["spec_version"], "1_0");
    assert_eq!(doc["jwks_uri"], format!("{ISSUER}/ssf/jwks.json"));
    assert_eq!(
        doc["configuration_endpoint"],
        format!("{ISSUER}/ssf/streams")
    );
    assert_eq!(doc["status_endpoint"], format!("{ISSUER}/ssf/status"));
    assert_eq!(doc["verification_endpoint"], format!("{ISSUER}/ssf/verify"));
    assert_eq!(
        doc["add_subject_endpoint"],
        format!("{ISSUER}/ssf/subjects/add")
    );
    assert_eq!(
        doc["remove_subject_endpoint"],
        format!("{ISSUER}/ssf/subjects/remove")
    );
    assert_eq!(doc["delivery_methods_supported"], json!([PUSH, POLL]));
    assert_eq!(
        doc["authorization_schemes"],
        json!([{ "spec_urn": "urn:ietf:rfc:6749" }])
    );
    assert_eq!(doc["default_subjects"], "ALL");
    assert!(doc.get("critical_subject_members").is_none());
    for value in doc.as_object().unwrap().values() {
        assert!(!value.as_array().is_some_and(Vec::is_empty), "{doc}");
        if let Some(url) = value.as_str().filter(|v| v.contains("://")) {
            assert!(url.starts_with("https://"), "{url}");
        }
    }
    // Not at the legacy RISC location.
    assert_eq!(
        call(anon.get(app.url("/.well-known/risc-configuration")))
            .await
            .0,
        404
    );
    // The key set: RS256, public halves only.
    let (status, _, jwks) = call(anon.get(app.url("/ssf/jwks.json"))).await;
    assert_eq!(status, 200);
    let key = &jwks["keys"][0];
    assert_eq!(
        (
            key["kty"].as_str(),
            key["alg"].as_str(),
            key["use"].as_str()
        ),
        (Some("RSA"), Some("RS256"), Some("sig"))
    );
    assert!(key.get("d").is_none());
    db.cleanup().await;
}

// req: ssf-7.2.1-b, ssf-7.2.4-a
#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_with_a_path_is_served_by_path_insertion() {
    let Some((pool, db)) = isolated_pool("ssf_path").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut patch = settings(json!({}));
    patch["issuer"] = json!("https://issuer.example.test/tenant/");
    let app = spawn(&pool, patch).await;
    let anon = reqwest::Client::new();
    let (status, _, doc) = call(anon.get(app.url("/.well-known/ssf-configuration/tenant"))).await;
    assert_eq!(status, 200);
    assert_eq!(doc["issuer"], "https://issuer.example.test/tenant");
    assert_eq!(
        doc["configuration_endpoint"],
        "https://issuer.example.test/tenant/ssf/streams"
    );
    assert_eq!(
        call(anon.get(app.url("/.well-known/ssf-configuration/other")))
            .await
            .0,
        404
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_transmitter_answers_nothing_and_records_nothing() {
    let Some((pool, db)) = isolated_pool("ssf_off").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut patch = settings(json!({ "enabled": false }));
    patch["issuer"] = json!("http://127.0.0.1");
    let app = spawn(&pool, patch).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    for path in ["/.well-known/ssf-configuration", "/ssf/jwks.json"] {
        assert_eq!(call(reqwest::Client::new().get(app.url(path))).await.0, 404);
    }
    assert_eq!(
        call(rx.post(app.url("/ssf/streams")).json(&json!({})))
            .await
            .0,
        404
    );
    let _ = login(&app, "ada@a.test").await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM hekatekey_security_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "no outbox writes while off");
    // Turning it on needs an https issuer.
    let invalid = hekatekey_server::settings::parse_global(&json!({
        "issuer": "http://id.example.com", "ssf": { "enabled": true }
    }));
    assert!(invalid.is_err());
    db.cleanup().await;
}

// ── the Stream Management API ────────────────────────────────────────────

// req: ssf-8.1.1.1-a, ssf-8.1.1.1-d, ssf-8.1.1.1-e, ssf-8.1.1.1-f, ssf-8.1.1-c, ssf-8.1.1-d
// req: ssf-8.1.1-g, ssf-8.1.1-h, ssf-8.1.1-j, ssf-8.1.1.2-a, ssf-8.1.1.2-b, ssf-8.1.1.2-c
// req: ssf-8.1.1.3-a, ssf-8.1.1.3-b, ssf-8.1.1.3-c, ssf-8.1.1.3-d, ssf-8.1.1.3-e, ssf-8.1.1.3-f
// req: ssf-8.1.1.4-a, ssf-8.1.1.4-b, ssf-8.1.1.4-c, ssf-8.1.1.4-d, ssf-8.1.1.4-e
// req: ssf-8.1.1.5-a, ssf-8.1.1.5-b, ssf-8.1.1-m, ssf-6.1.2-a, ssf-8.1.1-f
#[tokio::test(flavor = "multi_thread")]
async fn streams_are_created_read_updated_replaced_and_deleted() {
    let Some((pool, db)) = isolated_pool("ssf_streams").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, key_id) = receiver(&app, &owner).await;

    // Nothing yet: an empty list.
    let (status, _, list) = call(rx.get(app.url("/ssf/streams"))).await;
    assert_eq!((status, list), (200, json!([])));

    // Without `delivery`: poll, with a transmitter-supplied endpoint.
    let stream = create_stream(
        &app,
        &rx,
        json!({
            "events_requested": [CAEP_SESSION_REVOKED, "urn:example:unknown-event"],
            "description": "d".repeat(400),
            "iss": "https://ignored.example",
        }),
    )
    .await;
    let id = stream["stream_id"].as_str().unwrap().to_string();
    assert_eq!(stream["iss"], ISSUER);
    assert_eq!(stream["aud"], key_id);
    assert_eq!(stream["delivery"]["method"], POLL);
    assert_eq!(
        stream["delivery"]["endpoint_url"],
        format!("{ISSUER}/ssf/poll/{id}")
    );
    assert_eq!(stream["events_supported"], json!(EMITTED_EVENT_TYPES));
    assert_eq!(stream["events_delivered"], json!([CAEP_SESSION_REVOKED]));
    assert_eq!(
        stream["events_requested"],
        json!([CAEP_SESSION_REVOKED, "urn:example:unknown-event"])
    );
    assert_eq!(stream["description"].as_str().unwrap().len(), 256);
    assert_eq!(stream["min_verification_interval"], 0);

    // A second stream gets its own id and its own poll endpoint.
    let other = create_stream(&app, &rx, json!({})).await;
    assert_ne!(other["stream_id"], stream["stream_id"]);
    assert_ne!(
        other["delivery"]["endpoint_url"],
        stream["delivery"]["endpoint_url"]
    );

    let (status, _, read) = call(rx.get(app.url(&format!("/ssf/streams?stream_id={id}")))).await;
    assert_eq!((status, &read), (200, &stream));
    let (status, _, list) = call(rx.get(app.url("/ssf/streams"))).await;
    assert_eq!(status, 200);
    assert_eq!(list.as_array().unwrap().len(), 2);

    // Update: what is named changes, the rest stays.
    let (status, _, updated) = call(rx.patch(app.url("/ssf/streams")).json(&json!({
        "stream_id": id, "description": "updated", "aud": key_id,
        "events_delivered": [CAEP_SESSION_REVOKED],
    })))
    .await;
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["description"], "updated");
    assert_eq!(updated["events_requested"], stream["events_requested"]);
    assert_eq!(updated["delivery"], stream["delivery"]);
    // A transmitter-supplied value that does not match is refused; aud
    // cannot be changed.
    for body in [
        json!({"stream_id": id, "aud": "someone-else"}),
        json!({"stream_id": id, "events_delivered": [CAEP_CREDENTIAL_CHANGE]}),
        json!({"stream_id": id, "iss": "https://evil.example"}),
    ] {
        assert_eq!(
            call(rx.patch(app.url("/ssf/streams")).json(&body)).await.0,
            400,
            "{body}"
        );
    }
    assert_eq!(
        call(
            rx.patch(app.url("/ssf/streams"))
                .json(&json!({"description": "x"}))
        )
        .await
        .0,
        400,
        "stream_id is required"
    );
    let (status, _, _) = call(
        rx.patch(app.url("/ssf/streams"))
            .header(CONTENT_TYPE, "application/json")
            .body(";{ broken"),
    )
    .await;
    assert_eq!(status, 400);

    // Replace: what is omitted is gone.
    let (status, _, replaced) = call(rx.put(app.url("/ssf/streams")).json(&json!({
        "stream_id": id,
        "events_requested": [CAEP_CREDENTIAL_CHANGE],
        "delivery": {"method": POLL},
    })))
    .await;
    assert_eq!(status, 200, "{replaced}");
    assert_eq!(
        replaced["events_delivered"],
        json!([CAEP_CREDENTIAL_CHANGE])
    );
    assert!(replaced.get("description").is_none());
    assert_eq!(
        call(
            rx.put(app.url("/ssf/streams"))
                .json(&json!({"events_requested": []}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            rx.put(app.url("/ssf/streams"))
                .json(&json!({"stream_id": id, "aud": "x"}))
        )
        .await
        .0,
        400
    );

    // Unknown ids are 404 everywhere; broken bodies and methods 400.
    for (status, what) in [
        (
            call(rx.get(app.url("/ssf/streams?stream_id=unknown")))
                .await
                .0,
            "read",
        ),
        (
            call(
                rx.patch(app.url("/ssf/streams"))
                    .json(&json!({"stream_id": "unknown"})),
            )
            .await
            .0,
            "update",
        ),
        (
            call(
                rx.put(app.url("/ssf/streams"))
                    .json(&json!({"stream_id": "unknown"})),
            )
            .await
            .0,
            "replace",
        ),
        (
            call(rx.delete(app.url("/ssf/streams?stream_id=unknown")))
                .await
                .0,
            "delete",
        ),
    ] {
        assert_eq!(status, 404, "{what}");
    }
    let (status, _, _) = call(
        rx.post(app.url("/ssf/streams"))
            .header(CONTENT_TYPE, "application/json")
            .body(";{ broken"),
    )
    .await;
    assert_eq!(status, 400);
    let (status, _, _) = call(rx.post(app.url("/ssf/streams")).json(&json!({
        "delivery": {"method": "urn:example:carrier-pigeon"}
    })))
    .await;
    assert_eq!(status, 400);
    let (status, _, _) = call(rx.post(app.url("/ssf/streams")).json(&json!({
        "delivery": {"method": PUSH, "endpoint_url": "http://insecure.example/events"}
    })))
    .await;
    assert_eq!(status, 400);

    // Delete: 204 with no body, then gone.
    assert_eq!(call(rx.delete(app.url("/ssf/streams"))).await.0, 400);
    let response = rx
        .delete(app.url(&format!("/ssf/streams?stream_id={id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert!(response.text().await.unwrap().is_empty());
    assert_eq!(
        call(rx.get(app.url(&format!("/ssf/streams?stream_id={id}"))))
            .await
            .0,
        404
    );
    assert_eq!(
        call(rx.delete(app.url(&format!("/ssf/streams?stream_id={id}"))))
            .await
            .0,
        404
    );
    db.cleanup().await;
}

// req: ssf-8-a, ssf-8-b, ssf-8.1.2.1-i, ssf-8.1.2.1-j, ssf-7.1.1-a, ssf-8.1-a
#[tokio::test(flavor = "multi_thread")]
async fn streams_need_a_scoped_client_credential_and_belong_to_it() {
    let Some((pool, db)) = isolated_pool("ssf_auth").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner_a, _) = signup(&app, "ada@a.test", "A").await;
    let (owner_b, _) = signup(&app, "bob@b.test", "B").await;
    let (rx_a, _) = receiver(&app, &owner_a).await;
    let (rx_a2, _) = receiver(&app, &owner_a).await;
    let (rx_b, _) = receiver(&app, &owner_b).await;
    let (read_only, _) = api_key(&app, &owner_a, json!(["ssf.read"])).await;
    let read_only = bearer(&read_only);
    let (unscoped, _) = api_key(&app, &owner_a, json!(["reports:read"])).await;
    let unscoped = bearer(&unscoped);

    let stream = create_stream(&app, &rx_a, json!({})).await;
    let id = stream["stream_id"].as_str().unwrap();
    let read = format!("/ssf/streams?stream_id={id}");
    let status = format!("/ssf/status?stream_id={id}");
    let poll = format!("/ssf/poll/{id}");

    // No credential, a bad one: 401 with a challenge.
    for path in ["/ssf/streams", read.as_str(), status.as_str()] {
        let (code, headers, _) = call(reqwest::Client::new().get(app.url(path))).await;
        assert_eq!(code, 401, "{path}");
        assert!(headers.contains_key(reqwest::header::WWW_AUTHENTICATE));
        assert_eq!(
            call(bearer("invalid:token").get(app.url(path))).await.0,
            401
        );
    }
    assert_eq!(
        call(reqwest::Client::new().post(app.url(&poll)).json(&json!({})))
            .await
            .0,
        401
    );
    // A credential without the scope: 403.
    assert_eq!(call(unscoped.get(app.url(&read))).await.0, 403);
    assert_eq!(call(unscoped.get(app.url(&status))).await.0, 403);
    assert_eq!(
        call(unscoped.post(app.url(&poll)).json(&json!({}))).await.0,
        403
    );
    // ssf.read reads but does not manage.
    assert_eq!(call(read_only.get(app.url("/ssf/streams"))).await.0, 200);
    assert_eq!(
        call(read_only.post(app.url("/ssf/streams")).json(&json!({})))
            .await
            .0,
        403
    );
    // A signed-in person is not a receiver.
    assert_eq!(
        call(owner_a.post(app.url("/ssf/streams")).json(&json!({})))
            .await
            .0,
        403
    );
    // Another receiver — of the same organization or not — cannot see or
    // touch the stream.
    for other in [&rx_a2, &rx_b] {
        assert_eq!(call(other.get(app.url(&read))).await.0, 404);
        assert_eq!(call(other.get(app.url(&status))).await.0, 404);
        assert_eq!(
            call(other.post(app.url(&poll)).json(&json!({}))).await.0,
            404
        );
        assert_eq!(
            call(
                other
                    .post(app.url("/ssf/verify"))
                    .json(&json!({"stream_id": id}))
            )
            .await
            .0,
            404
        );
        assert_eq!(
            call(other.delete(app.url(&format!("/ssf/streams?stream_id={id}"))))
                .await
                .0,
            404
        );
        let (_, _, list) = call(other.get(app.url("/ssf/streams"))).await;
        assert_eq!(list, json!([]));
    }

    // An OAuth access token from the client-credentials grant works too,
    // and its client id is the stream's audience.
    let (key, key_id) = api_key(&app, &owner_a, json!(["ssf.manage", "ssf.read"])).await;
    let secret = key.splitn(4, '_').nth(3).unwrap().to_string();
    let (code, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&key_id, Some(&secret))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "ssf.manage ssf.read"),
            ]),
    )
    .await;
    assert_eq!(code, 200, "{token}");
    let by_token = bearer(token["access_token"].as_str().unwrap());
    let created = create_stream(&app, &by_token, json!({})).await;
    assert_eq!(created["aud"], key_id);
    db.cleanup().await;
}

// req: ssf-8.1.1.1-b, ssf-8.1.1.1-c
#[tokio::test(flavor = "multi_thread")]
async fn a_receiver_has_a_bounded_number_of_streams() {
    let Some((pool, db)) = isolated_pool("ssf_limit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({ "maxStreamsPerReceiver": 2 }))).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let first = create_stream(&app, &rx, json!({})).await;
    let second = create_stream(&app, &rx, json!({})).await;
    assert_ne!(first["stream_id"], second["stream_id"]);
    assert_eq!(
        call(rx.post(app.url("/ssf/streams")).json(&json!({})))
            .await
            .0,
        409
    );
    db.cleanup().await;
}

// req: ssf-8.1.2.1-a, ssf-8.1.2.1-k, ssf-8.1.2.1-l, ssf-8.1.2.2-a
#[tokio::test(flavor = "multi_thread")]
async fn a_receiver_reads_and_changes_its_stream_status() {
    let Some((pool, db)) = isolated_pool("ssf_status").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let id = create_stream(&app, &rx, json!({})).await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, body) = call(rx.get(app.url(&format!("/ssf/status?stream_id={id}")))).await;
    assert_eq!(
        (status, body),
        (200, json!({"stream_id": id, "status": "enabled"}))
    );
    for (wanted, reason) in [
        ("paused", Some("maintenance")),
        ("disabled", None),
        ("enabled", None),
    ] {
        let mut request = json!({"stream_id": id, "status": wanted});
        if let Some(reason) = reason {
            request["reason"] = json!(reason);
        }
        let (status, _, body) = call(rx.post(app.url("/ssf/status")).json(&request)).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["status"], wanted);
        assert_eq!(body["stream_id"], id.as_str());
        assert_eq!(body.get("reason").and_then(Value::as_str), reason);
    }
    assert_eq!(
        call(
            rx.post(app.url("/ssf/status"))
                .json(&json!({"stream_id": id, "status": "on"}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            rx.post(app.url("/ssf/status"))
                .json(&json!({"status": "paused"}))
        )
        .await
        .0,
        400
    );
    assert_eq!(call(rx.get(app.url("/ssf/status"))).await.0, 400);
    assert_eq!(
        call(rx.get(app.url("/ssf/status?stream_id=unknown")))
            .await
            .0,
        404
    );
    db.cleanup().await;
}

// ── verification and poll ────────────────────────────────────────────────

// req: ssf-8.1.4.2-a, ssf-8.1.4.2-b, ssf-8.1.4.1-a, ssf-8.1.1-l, ssf-8.1.1-k, ssf-4.1.6-a
// req: ssf-8.1.4-a, ssf-4.1.8-a
#[tokio::test(flavor = "multi_thread")]
async fn verification_events_echo_state_and_respect_the_interval() {
    let Some((pool, db)) = isolated_pool("ssf_verify").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(
        &pool,
        settings(json!({ "minVerificationIntervalSeconds": 2 })),
    )
    .await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, key_id) = receiver(&app, &owner).await;
    // Verification is honored even when the stream asked for no events.
    let stream = create_stream(&app, &rx, json!({})).await;
    assert_eq!(stream["min_verification_interval"], 2);
    let id = stream["stream_id"].as_str().unwrap().to_string();

    let response = rx
        .post(app.url("/ssf/verify"))
        .json(&json!({"stream_id": id, "state": "state-1"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    assert!(response.text().await.unwrap().is_empty());
    // Sooner than the interval: 429 with Retry-After.
    let (status, headers, _) = call(
        rx.post(app.url("/ssf/verify"))
            .json(&json!({"stream_id": id, "state": "too-soon"})),
    )
    .await;
    assert_eq!(status, 429);
    assert!(headers.contains_key(RETRY_AFTER));

    let events = drain(&app, &rx, &id).await;
    assert_eq!(events.len(), 1);
    let (event_type, payload, claims) = &events[0];
    assert_eq!(event_type, SSF_VERIFICATION);
    assert_eq!(
        payload,
        &Map::from_iter([("state".to_string(), json!("state-1"))])
    );
    assert_eq!(claims["sub_id"], json!({"format": "opaque", "id": id}));
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], key_id);
    assert!(claims.get("sub").is_none() && claims.get("exp").is_none());

    // Waiting out the interval is never refused.
    tokio::time::sleep(StdDuration::from_millis(2100)).await;
    assert_eq!(
        call(
            rx.post(app.url("/ssf/verify"))
                .json(&json!({"stream_id": id}))
        )
        .await
        .0,
        204
    );
    let events = drain(&app, &rx, &id).await;
    assert_eq!(events[0].1, Map::new(), "no state asked, none echoed");
    assert_eq!(
        call(rx.post(app.url("/ssf/verify")).json(&json!({"state": "x"})))
            .await
            .0,
        400
    );
    db.cleanup().await;
}

// req: ssf-8.1.2.1-c
#[tokio::test(flavor = "multi_thread")]
async fn polling_pages_acknowledges_takes_errors_and_can_wait() {
    let Some((pool, db)) = isolated_pool("ssf_poll").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(
        &pool,
        settings(json!({ "poll": { "maxEvents": 2, "maxWaitSeconds": 1 } })),
    )
    .await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let id = create_stream(
        &app,
        &rx,
        json!({"events_requested": [CAEP_SESSION_ESTABLISHED]}),
    )
    .await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    for _ in 0..3 {
        login(&app, "ada@a.test").await;
    }
    app.state.run_ssf_worker_once().await.unwrap();

    // The transmitter's cap wins over a bigger maxEvents.
    let (status, first) = poll_stream(
        &app,
        &rx,
        &id,
        json!({"maxEvents": 10, "returnImmediately": true}),
    )
    .await;
    assert_eq!(status, 200);
    let jtis: Vec<String> = first["sets"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(jtis.len(), 2);
    assert_eq!(first["moreAvailable"], true);
    // Unacknowledged SETs come back.
    let (_, again) = poll_stream(&app, &rx, &id, json!({"returnImmediately": true})).await;
    assert_eq!(again["sets"], first["sets"]);
    // Ack one, refuse the other: the third arrives.
    let (_, rest) = poll_stream(
        &app,
        &rx,
        &id,
        json!({
            "ack": [jtis[0]],
            "setErrs": { jtis[1].clone(): {"err": "invalid_key", "description": "unknown kid"} },
            "returnImmediately": true
        }),
    )
    .await;
    let rest_jtis: Vec<String> = rest["sets"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(rest_jtis.len(), 1);
    assert!(!jtis.contains(&rest_jtis[0]));
    assert!(rest.get("moreAvailable").is_none());
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT last_error FROM hekatekey_ssf_deliveries WHERE jti = $1")
            .bind(&jtis[1])
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(recorded.unwrap().contains("invalid_key"));
    // Acknowledge only.
    let (_, empty) = poll_stream(&app, &rx, &id, json!({"ack": rest_jtis, "maxEvents": 0})).await;
    assert_eq!(empty, json!({"sets": {}}));
    // A long poll waits (here up to a second) and then answers empty.
    let started = std::time::Instant::now();
    let (status, waited) = poll_stream(&app, &rx, &id, json!({"returnImmediately": false})).await;
    assert_eq!((status, waited), (200, json!({"sets": {}})));
    assert!(started.elapsed() >= StdDuration::from_millis(900));
    // A broken body is an RFC 8936 error.
    let too_many: serde_json::Map<String, Value> = (0..1001)
        .map(|i| (format!("j{i}"), json!({"err": "invalid_key"})))
        .collect();
    for body in [json!({"maxEvents": -1}), json!({"setErrs": too_many})] {
        let (status, error) = poll_stream(&app, &rx, &id, body).await;
        assert_eq!(status, 400);
        assert_eq!(error["err"], "invalid_request");
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_has_a_bounded_number_of_subjects() {
    let Some((pool, db)) = isolated_pool("ssf_subject_limit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({ "maxSubjectsPerStream": 2 }))).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let id = create_stream(&app, &rx, json!({})).await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let change = |what: &str, email: &str| {
        rx.post(app.url(&format!("/ssf/subjects/{what}")))
            .json(&json!({"stream_id": id, "subject": {"format": "email", "email": email}}))
    };
    assert_eq!(call(change("add", "one@a.test")).await.0, 200);
    assert_eq!(call(change("remove", "two@a.test")).await.0, 204);
    assert_eq!(call(change("add", "three@a.test")).await.0, 409);
    assert_eq!(call(change("remove", "three@a.test")).await.0, 409);
    // A subject the stream already names can still change.
    assert_eq!(call(change("remove", "one@a.test")).await.0, 204);
    assert_eq!(call(change("add", "two@a.test")).await.0, 200);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_polls_answer_as_soon_as_a_set_is_signed() {
    let Some((pool, db)) = isolated_pool("ssf_poll_wake").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({ "poll": { "maxWaitSeconds": 20 } }))).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let stream = create_stream(
            &app,
            &rx,
            json!({"events_requested": [CAEP_SESSION_ESTABLISHED]}),
        )
        .await;
        ids.push(stream["stream_id"].as_str().unwrap().to_string());
    }
    let worker = app.state.spawn_ssf_worker();
    let waiting = futures_util::future::join_all(
        ids.iter()
            .map(|id| poll_stream(&app, &rx, id, json!({"returnImmediately": false}))),
    );
    let signed_in = async {
        tokio::time::sleep(StdDuration::from_millis(300)).await;
        login(&app, "ada@a.test").await;
    };
    let (answers, ()) = tokio::time::timeout(StdDuration::from_secs(15), async {
        tokio::join!(waiting, signed_in)
    })
    .await
    .expect("every waiting poll answers");
    for (status, body) in answers {
        assert_eq!(status, 200);
        assert_eq!(body["sets"].as_object().unwrap().len(), 1, "{body}");
    }
    worker.abort();
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_poll_reads_the_queue_a_few_times_only() {
    let Some((pool, db)) = isolated_pool("ssf_poll_reads").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let wait = settings(json!({ "maxStreamsPerReceiver": 10, "poll": { "maxWaitSeconds": 6 } }));
    let app = spawn(&pool, wait).await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let mut ids = Vec::new();
    for _ in 0..10 {
        let stream = create_stream(&app, &rx, json!({})).await;
        ids.push(stream["stream_id"].as_str().unwrap().to_string());
    }
    // PostgreSQL publishes a connection's counters once it is idle.
    let scans = async || -> i64 {
        tokio::time::sleep(StdDuration::from_millis(1500)).await;
        sqlx::query_scalar(
            "SELECT coalesce(seq_scan, 0) + coalesce(idx_scan, 0) FROM pg_stat_user_tables \
             WHERE relname = 'hekatekey_ssf_deliveries'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = scans().await;
    let polls = ids
        .iter()
        .map(|id| poll_stream(&app, &rx, id, json!({"returnImmediately": false})));
    for (status, body) in futures_util::future::join_all(polls).await {
        assert_eq!((status, &body["sets"]), (200, &json!({})));
    }
    let read = scans().await - before;
    assert!(read <= 100, "{read} scans for ten polls of six seconds");
    db.cleanup().await;
}

// ── push ─────────────────────────────────────────────────────────────────

// req: ssf-6.1.1-a, rfc8417-5.1-c, ssf-8.1.2.1-c
#[tokio::test(flavor = "multi_thread")]
async fn push_delivers_with_the_receivers_header_retries_and_verifies_tls() {
    let Some((pool, db)) = isolated_pool("ssf_push").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let trusted = PushReceiver::start().await;
    let untrusted = PushReceiver::start().await;
    let app = spawn_with_outbound(
        &pool,
        settings(json!({ "push": { "timeoutMs": 5000 } })),
        testing::tls::outbound(&trusted.ca_der, &["localhost"]),
    )
    .await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let stream = create_stream(
        &app,
        &rx,
        json!({"delivery": {"method": PUSH, "endpoint_url": trusted.url("/events"),
                            "authorization_header": "Bearer receiver-secret"}}),
    )
    .await;
    assert_eq!(stream["delivery"]["endpoint_url"], trusted.url("/events"));
    assert!(stream["delivery"].get("authorization_header").is_none());
    let id = stream["stream_id"].as_str().unwrap().to_string();

    // First attempt fails with 503, the retry succeeds with the same SET.
    trusted.answer(503, "");
    assert_eq!(
        call(
            rx.post(app.url("/ssf/verify"))
                .json(&json!({"stream_id": id, "state": "p1"}))
        )
        .await
        .0,
        204
    );
    let report = app.state.run_ssf_worker_once().await.unwrap();
    assert_eq!(report.push_failures, 1);
    tokio::time::sleep(StdDuration::from_millis(2600)).await;
    let report = app.state.run_ssf_worker_once().await.unwrap();
    assert_eq!(report.pushed, 1, "{report:?}");
    let received = trusted.received();
    assert_eq!(received.len(), 2);
    assert_eq!(
        received[0].body, received[1].body,
        "a retry resends the same SET"
    );
    let request = &received[1];
    assert_eq!(request.path, "/events");
    assert_eq!(request.headers["content-type"], "application/secevent+jwt");
    assert_eq!(request.headers["authorization"], "Bearer receiver-secret");
    let claims = verify_set(
        &request.body,
        &keys(&app).await,
        &[JwsAlgorithm::Rs256],
        ISSUER,
    )
    .unwrap();
    assert_eq!(claims["events"][SSF_VERIFICATION]["state"], "p1");
    // Delivered SETs leave the queue.
    assert_eq!(app.state.run_ssf_worker_once().await.unwrap().pushed, 0);

    // A 400 with an RFC 8935 error is final: not retried, and the next SET
    // is not held behind it.
    trusted.answer(400, r#"{"err":"invalid_audience","description":"not us"}"#);
    call(
        rx.post(app.url("/ssf/verify"))
            .json(&json!({"stream_id": id, "state": "p2"})),
    )
    .await;
    app.state.run_ssf_worker_once().await.unwrap();
    call(
        rx.post(app.url("/ssf/verify"))
            .json(&json!({"stream_id": id, "state": "p3"})),
    )
    .await;
    app.state.run_ssf_worker_once().await.unwrap();
    let jwks = keys(&app).await;
    let states: Vec<String> = trusted.received()[2..]
        .iter()
        .map(|r| {
            let claims = verify_set(&r.body, &jwks, &[JwsAlgorithm::Rs256], ISSUER).unwrap();
            claims["events"][SSF_VERIFICATION]["state"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(states, vec!["p2", "p3"]);
    let error: String = sqlx::query_scalar(
        "SELECT last_error FROM hekatekey_ssf_deliveries WHERE status = 'failed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(error.contains("invalid_audience"), "{error}");

    // A receiver whose certificate this server does not trust never gets
    // the SET: the TLS handshake fails before any request is sent.
    let other = create_stream(
        &app,
        &rx,
        json!({"delivery": {"method": PUSH, "endpoint_url": untrusted.url("/events")}}),
    )
    .await;
    call(
        rx.post(app.url("/ssf/verify"))
            .json(&json!({"stream_id": other["stream_id"]})),
    )
    .await;
    let report = app.state.run_ssf_worker_once().await.unwrap();
    assert_eq!(report.push_failures, 1);
    assert!(untrusted.received().is_empty());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn push_never_reaches_private_addresses_unless_the_operator_allows_the_host() {
    let Some((pool, db)) = isolated_pool("ssf_ssrf").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let target = PushReceiver::start().await;
    let app = spawn_with_outbound(
        &pool,
        settings(json!({})),
        testing::tls::outbound(&target.ca_der, &[]),
    )
    .await;
    let (owner, _) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    for url in [
        target.url("/events"),
        format!("https://127.0.0.1:{}/events", target.port),
    ] {
        let stream = create_stream(
            &app,
            &rx,
            json!({"delivery": {"method": PUSH, "endpoint_url": url}}),
        )
        .await;
        call(
            rx.post(app.url("/ssf/verify"))
                .json(&json!({"stream_id": stream["stream_id"]})),
        )
        .await;
    }
    app.state.run_ssf_worker_once().await.unwrap();
    assert!(target.received().is_empty());
    let errors: Vec<String> =
        sqlx::query_scalar("SELECT last_error FROM hekatekey_ssf_deliveries ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(errors.len(), 2);
    for error in errors {
        assert!(error.contains("not one this server connects to"), "{error}");
    }
    db.cleanup().await;
}

// ── subjects ─────────────────────────────────────────────────────────────

// req: ssf-8.1.3.1-a, ssf-8.1.3.2-b, ssf-8.1.3.3-a, ssf-8.1.4.1-b, ssf-7.1-j, ssf-8.1.3.2-c
// req: ssf-9.1-b
#[tokio::test(flavor = "multi_thread")]
async fn added_and_removed_subjects_decide_what_a_stream_carries() {
    let Some((pool, db)) = isolated_pool("ssf_subjects").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({ "defaultSubjects": "NONE" }))).await;
    let (owner, me) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let (_, doc) = {
        let (s, _, d) =
            call(reqwest::Client::new().get(app.url("/.well-known/ssf-configuration"))).await;
        (s, d)
    };
    assert_eq!(doc["default_subjects"], "NONE");
    let id = create_stream(
        &app,
        &rx,
        json!({"events_requested": [CAEP_SESSION_ESTABLISHED]}),
    )
    .await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();

    // NONE: nothing until the subject is added.
    login(&app, "ada@a.test").await;
    assert!(drain(&app, &rx, &id).await.is_empty());

    let response = rx
        .post(app.url("/ssf/subjects/add"))
        .json(&json!({"stream_id": id, "subject": {"format": "email", "email": "ADA@a.test"}, "verified": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().is_empty());
    // An unknown account is accepted too, telling nothing about who exists.
    assert_eq!(
        call(rx.post(app.url("/ssf/subjects/add")).json(
            &json!({"stream_id": id, "subject": {"format": "email", "email": "nobody@a.test"}})
        ))
        .await
        .0,
        200
    );
    login(&app, "ada@a.test").await;
    let events = drain(&app, &rx, &id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2["sub_id"]["sub"], user_id(&me));

    let response = rx
        .post(app.url("/ssf/subjects/remove"))
        .json(&json!({"stream_id": id, "subject": {"format": "iss_sub", "iss": ISSUER, "sub": user_id(&me)}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    login(&app, "ada@a.test").await;
    assert!(drain(&app, &rx, &id).await.is_empty(), "removed");

    // The stream's own subject stays; bad subjects and ids are refused.
    assert_eq!(
        call(
            rx.post(app.url("/ssf/subjects/remove"))
                .json(&json!({"stream_id": id, "subject": {"format": "opaque", "id": id}}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(
            rx.post(app.url("/ssf/subjects/add"))
                .json(&json!({"stream_id": id, "subject": {"format": "handle", "handle": "x"}}))
        )
        .await
        .0,
        400
    );
    assert_eq!(
        call(rx.post(app.url("/ssf/subjects/add")).json(
            &json!({"stream_id": "unknown", "subject": {"format": "email", "email": "a@a.test"}})
        ))
        .await
        .0,
        404
    );
    db.cleanup().await;
}

// ── transmitter-initiated status ─────────────────────────────────────────

// req: ssf-8.1.2-a, ssf-8.1.5-a, ssf-8.1.5-b, ssf-8.1.5-c, ssf-8.1.2.1-d, ssf-8.1.2.1-e
// req: ssf-8.1.2.1-g, ssf-8.1.2.1-h
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_pausing_a_stream_announces_it_and_holds_events() {
    let Some((pool, db)) = isolated_pool("ssf_admin").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner, me) = signup(&app, "ada@a.test", "A").await;
    let org = org_id(&me);
    let (rx, _) = receiver(&app, &owner).await;
    let id = create_stream(
        &app,
        &rx,
        json!({"events_requested": [CAEP_SESSION_ESTABLISHED]}),
    )
    .await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _, streams) =
        call(owner.get(app.url(&format!("/admin/organizations/{org}/ssf/streams")))).await;
    assert_eq!(status, 200);
    assert_eq!(streams[0]["streamId"], id.as_str());
    let set_status = |status: &str| {
        owner
            .post(app.url(&format!(
                "/admin/organizations/{org}/ssf/streams/{id}/status"
            )))
            .json(&json!({"status": status, "reason": "maintenance"}))
    };

    let (status, _, body) = call(set_status("paused")).await;
    assert_eq!((status, body["status"].as_str()), (200, Some("paused")));
    login(&app, "ada@a.test").await;
    login(&app, "ada@a.test").await;
    // Paused: only the announcement goes out.
    let events = drain(&app, &rx, &id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, SSF_STREAM_UPDATED);
    assert_eq!(events[0].1["status"], "paused");
    assert_eq!(events[0].1["reason"], "maintenance");
    assert_eq!(events[0].2["sub_id"], json!({"format": "opaque", "id": id}));

    // Enabled again: the held events, in order, then the announcement.
    call(set_status("enabled")).await;
    let events = drain(&app, &rx, &id).await;
    let types: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        types,
        vec![
            CAEP_SESSION_ESTABLISHED,
            CAEP_SESSION_ESTABLISHED,
            SSF_STREAM_UPDATED
        ]
    );
    assert!(events[0].1["event_timestamp"].as_i64() <= events[1].1["event_timestamp"].as_i64());

    // Disabled: announced, and nothing is held.
    call(set_status("disabled")).await;
    login(&app, "ada@a.test").await;
    let events = drain(&app, &rx, &id).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1["status"], "disabled");
    call(set_status("enabled")).await;
    let events = drain(&app, &rx, &id).await;
    assert_eq!(events.len(), 1, "the disabled period left nothing behind");
    assert_eq!(events[0].0, SSF_STREAM_UPDATED);

    // Other organizations' administrators see nothing.
    let (other, _) = signup(&app, "eve@e.test", "E").await;
    assert_eq!(
        call(other.get(app.url(&format!("/admin/organizations/{org}/ssf/streams"))))
            .await
            .0,
        404
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_administrator_resumes_a_stream_an_administrator_stopped() {
    let Some((pool, db)) = isolated_pool("ssf_held").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner, me) = signup(&app, "ada@a.test", "A").await;
    let org = org_id(&me);
    let (rx, _) = receiver(&app, &owner).await;
    let id = create_stream(&app, &rx, json!({})).await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let by_admin = |status: &str| {
        owner
            .post(app.url(&format!(
                "/admin/organizations/{org}/ssf/streams/{id}/status"
            )))
            .json(&json!({"status": status, "reason": "by an administrator"}))
    };
    let by_receiver = |status: &str| {
        rx.post(app.url("/ssf/status"))
            .json(&json!({"stream_id": id, "status": status}))
    };

    for stopped in ["paused", "disabled"] {
        assert_eq!(call(by_admin(stopped)).await.0, 200);
        for wanted in ["enabled", "paused", "disabled"] {
            let (status, _, body) = call(by_receiver(wanted)).await;
            assert_eq!(status, 403, "{stopped} to {wanted}: {body}");
        }
        let (_, _, body) = call(rx.get(app.url(&format!("/ssf/status?stream_id={id}")))).await;
        assert_eq!(
            body,
            json!({"stream_id": id, "status": stopped, "reason": "by an administrator"})
        );
    }

    // Enabled by an administrator, the status is the receiver's again.
    assert_eq!(call(by_admin("enabled")).await.0, 200);
    for wanted in ["paused", "enabled"] {
        assert_eq!(call(by_receiver(wanted)).await.0, 200);
    }
    db.cleanup().await;
}

// ── events from their triggers ───────────────────────────────────────────

fn of_type<'a>(events: &'a [Received], event_type: &str) -> Vec<&'a Received> {
    events.iter().filter(|e| e.0 == event_type).collect()
}

// req: ssf-3.1-a, ssf-3.1.1-a, ssf-4.1.9-a, ssf-4.1.9-b, caep-3.1.1-a, caep-3.3.1-a, caep-3.3.1-b
// req: caep-3.2.1-a, caep-3.4.1-a, caep-3.4.1-b, caep-3.4.1-d, caep-3.6.1-b, caep-2-b, caep-4-a
// req: ssf-10.1-c, ssf-8.1.1-i, rfc8417-2.2-i
#[tokio::test(flavor = "multi_thread")]
async fn every_event_comes_from_its_trigger_to_the_right_organization() {
    let Some((pool, db)) = isolated_pool("ssf_events").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let all = json!({"events_requested": EMITTED_EVENT_TYPES});
    let (ada, ada_me) = signup(&app, "ada@a.test", "A").await;
    let org_a = org_id(&ada_me);
    let (rx_a, _) = receiver(&app, &ada).await;
    let stream_a = create_stream(&app, &rx_a, all.clone()).await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (eve, _) = signup(&app, "eve@b.test", "B").await;
    let (rx_b, _) = receiver(&app, &eve).await;
    let stream_b = create_stream(&app, &rx_b, all.clone()).await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Nothing so far: the signups happened before the streams existed and
    // were fanned out to nobody.
    app.state.run_ssf_worker_once().await.unwrap();
    drain(&app, &rx_a, &stream_a).await;
    drain(&app, &rx_b, &stream_b).await;

    // Bob joins A by invitation, signs in a second time, changes his
    // password (ending the first session).
    let (status, _, invitation) = call(
        ada.post(app.url("/organizations/current/invitations"))
            .json(&json!({"email": "bob@a.test", "role": "member"})),
    )
    .await;
    assert_eq!(status, 201, "{invitation}");
    let bob_first = browser();
    let (status, _, bob_me) = call(
        bob_first
            .post(app.url(&format!(
                "/invitations/{}/accept",
                invitation["token"].as_str().unwrap()
            )))
            .json(&json!({"password": PASSWORD})),
    )
    .await;
    assert_eq!(status, 200, "{bob_me}");
    let bob = user_id(&bob_me);
    let bob_second = login(&app, "bob@a.test").await;
    let (status, _, _) =
        call(bob_second.post(app.url("/auth/password")).json(
            &json!({"currentPassword": PASSWORD, "newPassword": "a brand new password 123"}),
        ))
        .await;
    assert_eq!(status, 204);
    let events = drain(&app, &rx_a, &stream_a).await;
    assert_eq!(of_type(&events, CAEP_SESSION_ESTABLISHED).len(), 2);
    let changed = of_type(&events, CAEP_CREDENTIAL_CHANGE);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].1["credential_type"], "password");
    assert_eq!(changed[0].1["change_type"], "update");
    assert_eq!(changed[0].1["initiating_entity"], "user");
    let revoked = of_type(&events, CAEP_SESSION_REVOKED);
    assert_eq!(revoked.len(), 1, "the other session");
    for (_, payload, claims) in &events {
        // One logical event per SET, each with its own txn; the account is
        // always named the same way.
        assert_eq!(
            claims["sub_id"],
            json!({"format": "iss_sub", "iss": ISSUER, "sub": bob})
        );
        assert!(claims["txn"].as_str().is_some());
        assert!(payload["event_timestamp"].is_i64());
    }
    let txns: std::collections::HashSet<_> =
        events.iter().map(|e| e.2["txn"].to_string()).collect();
    assert_eq!(txns.len(), events.len());
    assert!(
        drain(&app, &rx_b, &stream_b).await.is_empty(),
        "Bob is not in B"
    );

    // Role change, suspension, reactivation, MFA, removal.
    assert_eq!(
        call(
            ada.patch(app.url(&format!("/organizations/current/members/{bob}")))
                .json(&json!({"role": "admin"}))
        )
        .await
        .0,
        204
    );
    let admin = |action: &str| {
        app.url(&format!(
            "/admin/organizations/{org_a}/users/{bob}/{action}"
        ))
    };
    assert_eq!(call(ada.post(admin("suspend"))).await.0, 200);
    assert_eq!(call(ada.post(admin("reactivate"))).await.0, 204);
    let bob_client = browser();
    let (status, _, _) = call(
        bob_client
            .post(app.url("/auth/login"))
            .json(&json!({"email": "bob@a.test", "password": "a brand new password 123"})),
    )
    .await;
    assert_eq!(status, 200);
    let (_, _, enrollment) = call(
        bob_client
            .post(app.url("/auth/mfa/enroll"))
            .json(&json!({"password": "a brand new password 123"})),
    )
    .await;
    let secret = enrollment["secret"].as_str().unwrap().to_string();
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    assert_eq!(
        call(
            bob_client
                .post(app.url("/auth/mfa/confirm"))
                .json(&json!({"code": code}))
        )
        .await
        .0,
        200
    );
    // A two-factor sign-in.
    let mfa_client = browser();
    let (status, _, challenge) = call(
        mfa_client
            .post(app.url("/auth/login"))
            .json(&json!({"email": "bob@a.test", "password": "a brand new password 123"})),
    )
    .await;
    assert_eq!(status, 202);
    let next = generate_current_totp_code(&secret, Utc::now() + Duration::seconds(30)).unwrap();
    let (status, _, _) = call(
        mfa_client
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({"challengeToken": challenge["challengeToken"], "code": next})),
    )
    .await;
    assert_eq!(status, 200);
    let events = drain(&app, &rx_a, &stream_a).await;
    let claims = of_type(&events, CAEP_TOKEN_CLAIMS_CHANGE);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].1["claims"], json!({"role": "admin"}));
    assert_eq!(claims[0].1["initiating_entity"], "admin");
    assert_eq!(of_type(&events, RISC_ACCOUNT_DISABLED).len(), 1);
    assert_eq!(of_type(&events, RISC_ACCOUNT_ENABLED).len(), 1);
    assert_eq!(
        of_type(&events, CAEP_SESSION_REVOKED).len(),
        1,
        "suspension"
    );
    let app_credential = of_type(&events, CAEP_CREDENTIAL_CHANGE);
    assert_eq!(app_credential[0].1["credential_type"], "app");
    assert_eq!(app_credential[0].1["change_type"], "create");
    let assurance = of_type(&events, CAEP_ASSURANCE_LEVEL_CHANGE);
    assert_eq!(assurance[0].1["namespace"], "NIST-AAL");
    assert_eq!(assurance[0].1["current_level"], "nist-aal2");
    assert_eq!(assurance[0].1["change_direction"], "increase");
    let established = of_type(&events, CAEP_SESSION_ESTABLISHED);
    assert_eq!(established.len(), 2);
    assert_eq!(established[1].1["amr"], json!(["pwd", "otp", "mfa"]));

    assert_eq!(
        call(ada.delete(app.url(&format!("/admin/organizations/{org_a}/users/{bob}"))))
            .await
            .0,
        204
    );
    let events = drain(&app, &rx_a, &stream_a).await;
    assert_eq!(of_type(&events, RISC_ACCOUNT_PURGED).len(), 1);
    assert_eq!(of_type(&events, CAEP_SESSION_REVOKED).len(), 1);

    // Refresh-token reuse: the family is revoked, by policy.
    let (status, _, pair) = call(ada.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    let refresh = pair["refresh_token"].as_str().unwrap();
    for _ in 0..2 {
        call(
            reqwest::Client::new()
                .post(app.url("/oauth/token"))
                .form(&[("grant_type", "refresh_token"), ("refresh_token", refresh)]),
        )
        .await;
    }
    let events = drain(&app, &rx_a, &stream_a).await;
    let reuse = of_type(&events, CAEP_SESSION_REVOKED);
    assert_eq!(reuse.len(), 1);
    assert_eq!(reuse[0].1["initiating_entity"], "policy");

    // The same for a refresh token issued to an OAuth client.
    let owner = oidc::User {
        email: "ada@a.test".into(),
        user_id: user_id(&ada_me),
        org: org_a.clone(),
        api: ada.clone(),
    };
    let redirect = "https://app.example.test/callback";
    let (client_id, secret) = oidc::register(&app, &owner, oidc::web_client(redirect)).await;
    let request = oidc::Authorize::new(&client_id, redirect);
    let mut web = oidc::Browser::new(&app);
    web.alias = Some(ISSUER.into());
    let page = web.open(&request.url(&app.base)).await.page();
    let consent = web.login(&page, "ada@a.test", PASSWORD).await.page();
    let code = web.approve(&consent).await.param("code").unwrap();
    let (status, _, tokens) = oidc::exchange(
        &app,
        &client_id,
        secret.as_deref(),
        &code,
        redirect,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    drain(&app, &rx_a, &stream_a).await;
    let refresh = tokens["refresh_token"].as_str().unwrap();
    for expected in [200, 400] {
        let (status, _, body) = call(
            reqwest::Client::new()
                .post(app.url("/oauth/token"))
                .basic_auth(&client_id, secret.as_deref())
                .form(&[("grant_type", "refresh_token"), ("refresh_token", refresh)]),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
    let events = drain(&app, &rx_a, &stream_a).await;
    let reuse = of_type(&events, CAEP_SESSION_REVOKED);
    assert_eq!(reuse.len(), 1, "{events:?}");
    assert_eq!(reuse[0].1["initiating_entity"], "policy");

    // Signing a member out through the Keycloak Admin API, as an owner; and
    // everyone.
    let (status, _, cy) = call(
        ada.post(app.url("/organizations/current/invitations"))
            .json(&json!({"email": "cy@a.test", "role": "member"})),
    )
    .await;
    assert_eq!(status, 201, "{cy}");
    let (status, _, cy) = call(
        browser()
            .post(app.url(&format!(
                "/invitations/{}/accept",
                cy["token"].as_str().unwrap()
            )))
            .json(&json!({"password": PASSWORD})),
    )
    .await;
    assert_eq!(status, 200, "{cy}");
    let cy = user_id(&cy);
    let (status, _, pair) = call(ada.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    let keycloak = bearer(pair["access_token"].as_str().unwrap());
    drain(&app, &rx_a, &stream_a).await;
    let logout = app.url(&format!("/admin/realms/{org_a}/users/{cy}/logout"));
    assert_eq!(call(keycloak.post(logout)).await.0, 204);
    let events = drain(&app, &rx_a, &stream_a).await;
    let signed_out = of_type(&events, CAEP_SESSION_REVOKED);
    assert_eq!(signed_out.len(), 1, "{events:?}");
    assert_eq!(signed_out[0].1["initiating_entity"], "admin");
    assert_eq!(signed_out[0].2["sub_id"]["sub"], cy.as_str());
    let logout_all = app.url(&format!("/admin/realms/{org_a}/logout-all"));
    assert_eq!(call(keycloak.post(logout_all)).await.0, 200);
    let events = drain(&app, &rx_a, &stream_a).await;
    let everyone = of_type(&events, CAEP_SESSION_REVOKED);
    assert_eq!(everyone.len(), 1, "{events:?}");
    assert_eq!(everyone[0].2["sub_id"]["tenant"]["id"], org_a.as_str());

    // A platform operator disables and re-enables Ada (member of A only),
    // and suspends A.
    let (ops, ops_me) = signup(&app, "ops@ops.test", "Ops").await;
    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(Uuid::parse_str(&user_id(&ops_me)).unwrap())
        .await
        .unwrap();
    let ada_id = user_id(&ada_me);
    assert_eq!(
        call(ops.post(app.url(&format!("/admin/users/{ada_id}/disable"))))
            .await
            .0,
        200
    );
    assert_eq!(
        call(ops.post(app.url(&format!("/admin/users/{ada_id}/enable"))))
            .await
            .0,
        204
    );
    assert_eq!(
        call(ops.post(app.url(&format!("/admin/organizations/{org_a}/suspend"))))
            .await
            .0,
        200
    );
    assert_eq!(
        call(ops.post(app.url(&format!("/admin/organizations/{org_a}/reactivate"))))
            .await
            .0,
        204
    );
    let events = drain(&app, &rx_a, &stream_a).await;
    let disabled = of_type(&events, RISC_ACCOUNT_DISABLED);
    assert_eq!(disabled.len(), 1);
    assert_eq!(disabled[0].2["sub_id"]["sub"], ada_id.as_str());
    assert_eq!(of_type(&events, RISC_ACCOUNT_ENABLED).len(), 1);
    let org_wide: Vec<_> = of_type(&events, CAEP_SESSION_REVOKED)
        .into_iter()
        .filter(|e| e.2["sub_id"]["format"] == "complex")
        .collect();
    assert_eq!(org_wide.len(), 1, "{events:?}");
    assert_eq!(org_wide[0].2["sub_id"]["tenant"]["id"], org_a.as_str());
    // B's receiver heard none of it.
    assert!(drain(&app, &rx_b, &stream_b).await.is_empty());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn operators_rotate_the_set_key_and_both_keys_are_published() {
    let Some((pool, db)) = isolated_pool("ssf_keys").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (ops, me) = signup(&app, "ops@ops.test", "Ops").await;
    assert_eq!(
        call(ops.post(app.url("/admin/ssf/signing-keys/rotate")))
            .await
            .0,
        403
    );
    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(Uuid::parse_str(&user_id(&me)).unwrap())
        .await
        .unwrap();
    let before = keys(&app).await;
    let (status, _, rotated) = call(ops.post(app.url("/admin/ssf/signing-keys/rotate"))).await;
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["state"], "active");
    let (_, _, jwks) = call(reqwest::Client::new().get(app.url("/ssf/jwks.json"))).await;
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
    assert!(before.find(rotated["kid"].as_str().unwrap()).is_none());
    let (_, _, list) = call(ops.get(app.url("/admin/ssf/signing-keys"))).await;
    assert_eq!(list[1]["state"], "retiring");
    db.cleanup().await;
}

// ── the one event seam: SCIM, agents, token revocation ───────────────────

/// Every SCIM change a receiver should hear about, as CAEP/RISC events of
/// the organization.
// req: caep-3.3.1-a, caep-3.2.1-a
#[tokio::test(flavor = "multi_thread")]
async fn scim_provisioning_changes_become_security_events() {
    let Some((scim, db)) = testing::scim::setup_with("ssf_scim", settings(json!({}))).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = &scim.app;
    let (rx, _) = receiver(app, &scim.owner).await;
    let stream = create_stream(app, &rx, json!({"events_requested": EMITTED_EVENT_TYPES})).await
        ["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let user = scim
        .create_user(json!({
            "userName": "bjensen",
            "password": "an initial password 123",
            "emails": [{ "value": "bjensen@example.com", "type": "work", "primary": true }]
        }))
        .await;
    let id = user["id"].as_str().unwrap().to_string();
    let path = format!("/Users/{id}");
    let patch = |ops: Value| scim.patch(&path, ops);
    assert_eq!(
        patch(json!([{ "op": "replace", "path": "active", "value": false }]))
            .await
            .status,
        200
    );
    assert_eq!(
        patch(json!([{ "op": "replace", "path": "active", "value": true }]))
            .await
            .status,
        200
    );
    assert_eq!(
        patch(json!([{ "op": "replace", "path": "roles", "value": [{ "value": "admin" }] }]))
            .await
            .status,
        200
    );
    assert_eq!(
        patch(json!([{ "op": "replace", "path": "password", "value": "a newer password 456" }]))
            .await
            .status,
        200
    );
    assert_eq!(
        patch(json!([{ "op": "replace", "path": "emails",
            "value": [{ "value": "barbara@example.com", "type": "work", "primary": true }] }]))
        .await
        .status,
        200
    );
    assert_eq!(scim.delete(&path).await.status, 204);

    let events = drain(app, &rx, &stream).await;
    let types: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        types,
        vec![
            RISC_ACCOUNT_DISABLED,
            CAEP_SESSION_REVOKED,
            RISC_ACCOUNT_ENABLED,
            CAEP_TOKEN_CLAIMS_CHANGE,
            CAEP_CREDENTIAL_CHANGE,
            CAEP_SESSION_REVOKED,
            RISC_IDENTIFIER_CHANGED,
            CAEP_SESSION_REVOKED,
            RISC_ACCOUNT_PURGED,
        ],
        "{events:?}"
    );
    for (_, payload, claims) in &events {
        assert_eq!(claims["sub_id"]["sub"], id.as_str(), "{claims:?}");
        if payload.contains_key("initiating_entity") {
            assert_eq!(payload["initiating_entity"], "admin");
        }
    }
    assert_eq!(events[3].1["claims"], json!({"role": "admin"}));
    assert_eq!(events[4].1["credential_type"], "password");
    // The old identifier names the subject; the new one is the new value.
    let changed = &events[6];
    assert_eq!(changed.1["new-value"], "barbara@example.com");
    // The account was deleted with its last membership: the purge still
    // names it.
    assert_eq!(events[8].2["sub_id"]["iss"], ISSUER);
    db.cleanup().await;
}

/// The agent kill switch and deleting an agent's client are announced,
/// naming the agent; agents themselves cannot manage streams.
#[tokio::test(flavor = "multi_thread")]
async fn agents_stopped_or_deleted_are_announced_and_agents_are_not_receivers() {
    use testing::oauth::{agent_token, create_agent, DpopKey};
    let Some((pool, db)) = isolated_pool("ssf_agents").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let (owner, me) = signup(&app, "ada@a.test", "A").await;
    let org = org_id(&me);
    let (rx, _) = receiver(&app, &owner).await;
    let stream = create_stream(&app, &rx, json!({"events_requested": EMITTED_EVENT_TYPES})).await
        ["stream_id"]
        .as_str()
        .unwrap()
        .to_string();

    let key = DpopKey::generate();
    let agent = create_agent(
        &app,
        &owner,
        &key,
        json!({"scopes": ["ssf.manage", "ssf.read"]}),
    )
    .await;
    let agent_id = agent["agentId"].as_str().unwrap().to_string();
    let client_id = agent["clientId"].as_str().unwrap().to_string();
    // An agent's own token, even with the SSF scopes, is not a receiver's.
    let (status, _, token) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    assert_eq!(status, 200, "{token}");
    let token = token["access_token"].as_str().unwrap().to_string();
    let proof = key.proof("POST", &format!("{ISSUER}/ssf/streams"), Some(&token), None);
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/ssf/streams"))
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof)
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 403, "{body}");

    let (status, _, _) = call(
        owner
            .post(app.url(&format!("/organizations/current/agents/{agent_id}/disable")))
            .json(&json!({"reason": "prompt injection suspected"})),
    )
    .await;
    assert_eq!(status, 200);
    let events = drain(&app, &rx, &stream).await;
    let types: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(types, vec![CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED]);
    for (_, _, claims) in &events {
        assert_eq!(
            claims["sub_id"],
            json!({"format": "iss_sub", "iss": ISSUER, "sub": agent_id})
        );
    }
    assert_eq!(
        events[0].1["reason_admin"]["en"],
        "prompt injection suspected"
    );
    assert_eq!(events[0].1["initiating_entity"], "user", "the sponsor");

    let other = create_agent(&app, &owner, &DpopKey::generate(), json!({})).await;
    let (status, _, _) = call(owner.delete(app.url(&format!(
        "/admin/organizations/{org}/clients/{}",
        other["clientId"].as_str().unwrap()
    ))))
    .await;
    assert_eq!(status, 204);
    let events = drain(&app, &rx, &stream).await;
    let types: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(types, vec![CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED]);
    assert_eq!(events[1].2["sub_id"]["sub"], other["agentId"]);
    db.cleanup().await;
}

/// An agent stops with its sponsor: receivers hear it about the agent too.
#[tokio::test(flavor = "multi_thread")]
async fn agents_are_announced_when_their_sponsor_stops_and_returns() {
    use testing::oauth::{create_agent, DpopKey};
    let Some((scim, db)) = testing::scim::setup_with("ssf_sponsor", settings(json!({}))).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = &scim.app;
    let (rx, _) = receiver(app, &scim.owner).await;
    let stream = create_stream(app, &rx, json!({"events_requested": EMITTED_EVENT_TYPES})).await
        ["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let user = scim
        .create_user(json!({
            "userName": "sponsor",
            "emails": [{ "value": "sponsor@example.com", "type": "work", "primary": true }]
        }))
        .await;
    let sponsor = user["id"].as_str().unwrap().to_string();
    let sponsored = json!({ "sponsorUserId": sponsor });
    let agent = create_agent(app, &scim.owner, &DpopKey::generate(), sponsored.clone()).await;
    let stopped = create_agent(app, &scim.owner, &DpopKey::generate(), sponsored).await;
    create_agent(app, &scim.owner, &DpopKey::generate(), json!({})).await;
    let stop = format!(
        "/organizations/current/agents/{}/disable",
        stopped["agentId"].as_str().unwrap()
    );
    let (status, _, _) = call(scim.owner.post(app.url(&stop)).json(&json!({}))).await;
    assert_eq!(status, 200);
    drain(app, &rx, &stream).await;

    // Only the sponsor's agent that was still running, in every case.
    let agent_id = agent["agentId"].as_str().unwrap();
    let path = format!("/Users/{sponsor}");
    let active = |value: bool| json!([{ "op": "replace", "path": "active", "value": value }]);
    let about_agents = |events: Vec<Received>| -> Vec<(String, String)> {
        events
            .into_iter()
            .map(|(kind, _, claims)| (kind, claims["sub_id"]["sub"].as_str().unwrap().to_string()))
            .filter(|(_, subject)| *subject != sponsor)
            .collect()
    };
    let expected = |kinds: &[&str]| -> Vec<(String, String)> {
        kinds
            .iter()
            .map(|kind| (kind.to_string(), agent_id.to_string()))
            .collect()
    };
    assert_eq!(scim.patch(&path, active(false)).await.status, 200);
    assert_eq!(
        about_agents(drain(app, &rx, &stream).await),
        expected(&[CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED])
    );
    assert_eq!(scim.patch(&path, active(true)).await.status, 200);
    assert_eq!(
        about_agents(drain(app, &rx, &stream).await),
        expected(&[RISC_ACCOUNT_ENABLED])
    );
    assert_eq!(scim.delete(&path).await.status, 204);
    assert_eq!(
        about_agents(drain(app, &rx, &stream).await),
        expected(&[CAEP_SESSION_REVOKED, RISC_ACCOUNT_PURGED])
    );
    db.cleanup().await;
}

/// An account without an email goes with its only membership, however that
/// ends; receivers hear of the account, its sessions and its agents.
#[tokio::test(flavor = "multi_thread")]
async fn removing_a_member_whose_account_goes_too_is_announced() {
    use testing::oauth::{create_agent, DpopKey};
    let Some((scim, db)) = testing::scim::setup_with("ssf_removed", settings(json!({}))).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = &scim.app;
    let (rx, _) = receiver(app, &scim.owner).await;
    let stream = create_stream(app, &rx, json!({"events_requested": EMITTED_EVENT_TYPES})).await
        ["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    for way in ["remove", "admin", "leave"] {
        let email = format!("{way}@example.com");
        let user = json!({
            "userName": way, "password": PASSWORD, "emails": [{ "value": email }]
        });
        let user = scim.create_user(user).await;
        let id = user["id"].as_str().unwrap().to_string();
        let member = login(app, &email).await;
        let sponsored = json!({ "sponsorUserId": id });
        let agent = create_agent(app, &scim.owner, &DpopKey::generate(), sponsored).await;
        // Signed in, and then left without the email.
        let removed = json!([{ "op": "remove", "path": "emails" }]);
        let removed = scim.patch(&format!("/Users/{id}"), removed).await;
        assert_eq!(removed.status, 200, "{}", removed.text);
        drain(app, &rx, &stream).await;

        let request = match way {
            "remove" => scim
                .owner
                .delete(app.url(&format!("/organizations/current/members/{id}"))),
            "admin" => scim
                .owner
                .delete(app.url(&format!("/admin/organizations/{}/users/{id}", scim.org))),
            _ => member.post(app.url("/organizations/current/leave")),
        };
        let (status, _, body) = call(request).await;
        assert_eq!(status, 204, "{way}: {body}");
        let found = app.state.storage().orgs.get_user(id.parse().unwrap()).await;
        assert!(found.is_err(), "{way}: the account is gone");
        let events = drain(app, &rx, &stream).await;
        let said: Vec<(&str, &str)> = events
            .iter()
            .map(|(kind, _, claims)| (kind.as_str(), claims["sub_id"]["sub"].as_str().unwrap()))
            .collect();
        let agent = agent["agentId"].as_str().unwrap();
        assert_eq!(
            said,
            [
                (CAEP_SESSION_REVOKED, id.as_str()),
                (RISC_ACCOUNT_PURGED, id.as_str()),
                (CAEP_SESSION_REVOKED, agent),
                (RISC_ACCOUNT_PURGED, agent),
            ],
            "{way}"
        );
    }
    db.cleanup().await;
}

/// Revoking a grant — a refresh token, or an access token together with
/// the tokens exchanged from it — ends a session as receivers see it.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_grants_and_delegations_are_session_revoked() {
    const MCP: &str = "https://mcp.example.test/mcp";
    let Some((pool, db)) = isolated_pool("ssf_revoke").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut patch = settings(json!({}));
    patch["tokens"] = json!({"resources": [MCP]});
    let app = spawn(&pool, patch).await;
    let (owner, me) = signup(&app, "ada@a.test", "A").await;
    let (rx, _) = receiver(&app, &owner).await;
    let stream = create_stream(
        &app,
        &rx,
        json!({"events_requested": [CAEP_SESSION_REVOKED]}),
    )
    .await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    let revoke = |token: String| {
        let app = &app;
        async move {
            call(
                reqwest::Client::new()
                    .post(app.url("/oauth/revoke"))
                    .form(&[("token", token.as_str())]),
            )
            .await
            .0
        }
    };

    // A refresh token revoked by its application.
    let (status, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(
        revoke(pair["refresh_token"].as_str().unwrap().to_string()).await,
        200
    );
    let events = drain(&app, &rx, &stream).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2["sub_id"]["sub"], user_id(&me));
    // An access token with nothing exchanged from it: no event.
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    let access = pair["access_token"].as_str().unwrap().to_string();
    assert_eq!(revoke(access).await, 200);
    assert!(drain(&app, &rx, &stream).await.is_empty());
    // An access token a delegation was exchanged from.
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    let parent = pair["access_token"].as_str().unwrap().to_string();
    let (status, _, child) = call(reqwest::Client::new().post(app.url("/oauth/token")).form(&[
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", parent.as_str()),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:access_token",
        ),
        ("resource", MCP),
    ]))
    .await;
    assert_eq!(status, 200, "{child}");
    assert_eq!(revoke(parent).await, 200);
    let events = drain(&app, &rx, &stream).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].2["sub_id"]["sub"], user_id(&me));
    assert!(events[0].1["reason_admin"]["en"]
        .as_str()
        .unwrap()
        .contains("exchanged"));
    db.cleanup().await;
}

/// Sign-ins at the OpenID Provider's authorization endpoint are sessions
/// like any other: established on sign-in, and the browser's previous one
/// revoked when a new sign-in replaces it (`prompt=login`).
// req: caep-3.3.1-a
#[tokio::test(flavor = "multi_thread")]
async fn authorization_endpoint_sign_ins_are_session_events() {
    use testing::oidc::{register, web_client, Authorize, Browser, Landing};
    let Some((pool, db)) = isolated_pool("ssf_oidc").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, settings(json!({}))).await;
    let user = testing::oidc::signup(&app, "ada@a.test", "A").await;
    let redirect = "https://app.example.test/callback";
    let (client_id, _) = register(&app, &user, web_client(redirect)).await;
    let (rx, _) = receiver(&app, &user.api).await;
    let stream = create_stream(
        &app,
        &rx,
        json!({"events_requested": [CAEP_SESSION_ESTABLISHED, CAEP_SESSION_REVOKED]}),
    )
    .await["stream_id"]
        .as_str()
        .unwrap()
        .to_string();
    drain(&app, &rx, &stream).await;

    let mut browser = Browser::new(&app);
    browser.alias = Some(ISSUER.to_string());
    let request = Authorize::new(&client_id, redirect);
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser
        .login(&login, &user.email, testing::oidc::PASSWORD)
        .await
        .page();
    assert!(browser.approve(&consent).await.param("code").is_some());
    let events = drain(&app, &rx, &stream).await;
    let types: Vec<&str> = events.iter().map(|(t, _, _)| t.as_str()).collect();
    assert_eq!(types, vec![CAEP_SESSION_ESTABLISHED], "{events:?}");

    // prompt=login: a fresh sign-in replaces the browser's session.
    let page = browser
        .open(&request.clone().set("prompt", "login").url(&app.base))
        .await
        .page();
    let landing = browser
        .login(&page, &user.email, testing::oidc::PASSWORD)
        .await;
    assert!(matches!(landing, Landing::Client { .. }), "{landing:?}");
    let events = drain(&app, &rx, &stream).await;
    let mut types: Vec<&str> = events.iter().map(|(t, _, _)| t.as_str()).collect();
    types.sort();
    let mut expected = vec![CAEP_SESSION_ESTABLISHED, CAEP_SESSION_REVOKED];
    expected.sort();
    assert_eq!(types, expected, "{events:?}");
    db.cleanup().await;
}
