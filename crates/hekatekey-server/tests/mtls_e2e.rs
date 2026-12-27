//! Mutual TLS (RFC 8705) over real HTTP: `tls_client_auth` (PKI, subject
//! DN and SAN) and `self_signed_tls_client_auth` at the token endpoint;
//! certificate-bound access tokens (`cnf.x5t#S256`) enforced at this
//! server's own API and at a `hekatekey-resource` resource server; refresh
//! tokens bound to the certificate for the public session client; the
//! metadata document and its `mtls_endpoint_aliases`; DPoP and certificate
//! bindings never standing in for each other; the certificate header only
//! believed from a trusted proxy; and TLS terminated by hekatekey itself
//! with client certificates requested. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use std::net::SocketAddr;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hekatekey_identity::mtls::certificate_thumbprint;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use serde_json::{json, Value};
use testing::oauth::*;
use testing::{default_test_settings, isolated_pool, spawn, store_settings, App};

const HEADER: &str = "X-Client-Cert";

// ── certificates ─────────────────────────────────────────────────────────

struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    fn pem(&self) -> String {
        self.cert.pem()
    }

    /// A client certificate `CN=<cn>,O=Acme,C=US` with `sans`.
    fn issue(&self, cn: &str, sans: Vec<SanType>) -> Client {
        let key = KeyPair::generate().unwrap();
        let cert = client_params(cn, sans)
            .signed_by(&key, &self.cert, &self.key)
            .unwrap();
        Client { cert, key }
    }
}

fn client_params(cn: &str, sans: Vec<SanType>) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CountryName, "US");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Acme");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.subject_alt_names = sans;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
}

/// A client's certificate and key.
struct Client {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Client {
    fn self_signed(cn: &str) -> Client {
        Self::self_signed_for(cn, 2000, 4096)
    }

    /// Valid from the start of the year `from` to that of `until`.
    fn self_signed_for(cn: &str, from: i32, until: i32) -> Client {
        let key = KeyPair::generate().unwrap();
        let mut params = client_params(cn, Vec::new());
        params.not_before = rcgen::date_time_ymd(from, 1, 1);
        params.not_after = rcgen::date_time_ymd(until, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        Client { cert, key }
    }

    fn der(&self) -> Vec<u8> {
        self.cert.der().to_vec()
    }

    fn thumbprint(&self) -> String {
        certificate_thumbprint(self.cert.der())
    }

    /// The certificate as nginx's `$ssl_client_escaped_cert` forwards it.
    fn header(&self) -> String {
        percent_encode(&self.cert.pem())
    }

    /// A JWK Set registering this certificate (`x5c`).
    fn jwks(&self) -> Value {
        let jwk = DpopKey::generate().public_jwk();
        let mut jwk = jwk.as_object().unwrap().clone();
        jwk.insert("x5c".into(), json!([STANDARD.encode(self.der())]));
        json!({ "keys": [jwk] })
    }
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ── the server ───────────────────────────────────────────────────────────

/// Settings for a hekatekey behind a TLS-terminating proxy at 127.0.0.1
/// (where the tests connect from) forwarding the certificate in
/// `X-Client-Cert`, trusting `ca`.
fn behind_proxy(ca: &Ca) -> Value {
    json!({
        "trustedProxies": ["127.0.0.1"],
        "mtls": {
            "enabled": true,
            "clientCertificateHeader": HEADER,
            "trustedCaCertificates": [ca.pem()]
        }
    })
}

async fn sign_up_owner(app: &App) -> (reqwest::Client, String) {
    let (client, me) = signup(app, "owner@acme.test", "Acme").await;
    (client, org_id(&me))
}

/// Creates a client through the admin API; returns (client_id, secret).
async fn create_client(
    app: &App,
    owner: &(reqwest::Client, String),
    metadata: Value,
) -> (String, Option<String>) {
    let (status, _, created) = call(
        owner
            .0
            .post(app.url(&format!("/admin/organizations/{}/clients", owner.1)))
            .json(&metadata),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    (
        created["clientId"].as_str().unwrap().to_string(),
        created["clientSecret"].as_str().map(str::to_string),
    )
}

fn service(method: &str, extra: Value) -> Value {
    let mut metadata = json!({
        "grant_types": ["client_credentials"], "response_types": [],
        "scope": "reports:read", "token_endpoint_auth_method": method,
        "tls_client_certificate_bound_access_tokens": true
    });
    for (key, value) in extra.as_object().unwrap() {
        metadata[key] = value.clone();
    }
    metadata
}

/// `client_credentials` for `client_id`, over "mTLS" with `certificate`.
async fn mtls_token(
    app: &App,
    client_id: Option<&str>,
    certificate: Option<&Client>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    let mut form = vec![("grant_type", "client_credentials")];
    if let Some(id) = client_id {
        form.push(("client_id", id));
    }
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(&form);
    if let Some(certificate) = certificate {
        request = request.header(HEADER, certificate.header());
    }
    call(request).await
}

async fn whoami(
    app: &App,
    scheme: &str,
    token: &str,
    certificate: Option<&Client>,
    proof: Option<String>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .get(app.url("/whoami"))
        .header("Authorization", format!("{scheme} {token}"));
    if let Some(certificate) = certificate {
        request = request.header(HEADER, certificate.header());
    }
    if let Some(proof) = proof {
        request = request.header("DPoP", proof);
    }
    call(request).await
}

fn www_authenticate(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get_all("www-authenticate")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join(" | ")
}

// ── client authentication ────────────────────────────────────────────────

// req: rfc8705-2-c, rfc8705-3.1-a, rfc8705-3.1-b
#[tokio::test]
async fn tls_client_auth_needs_a_trusted_chain_and_the_registered_subject() {
    let Some((pool, db)) = isolated_pool("mtls_pki").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    let (by_dn, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "cn=client-1, o=ACME, c=us" }),
        ),
    )
    .await;
    let good = ca.issue("client-1", Vec::new());
    let (status, _, body) = mtls_token(&app, Some(&by_dn), Some(&good)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["token_type"], "Bearer",
        "certificate-bound tokens are Bearer tokens"
    );
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"], json!({ "x5t#S256": good.thumbprint() }));
    assert_eq!(claims["client_id"], by_dn);

    // No certificate, another subject, another CA: invalid_client.
    let failures = [
        (None, "no certificate"),
        (Some(ca.issue("client-2", Vec::new())), "another subject"),
        (
            Some(Ca::new("Acme Client CA").issue("client-1", Vec::new())),
            "an untrusted CA with the same names",
        ),
        (Some(Client::self_signed("client-1")), "self-signed"),
    ];
    for (certificate, why) in &failures {
        let (status, _, body) = mtls_token(&app, Some(&by_dn), certificate.as_ref()).await;
        assert_eq!(status, 401, "{why}: {body}");
        assert_eq!(body["error"], "invalid_client", "{why}");
    }

    // The SAN variants.
    let san = ca.issue(
        "anything",
        vec![
            SanType::DnsName("svc.acme.test".try_into().unwrap()),
            SanType::URI("spiffe://acme.test/svc".try_into().unwrap()),
            SanType::IpAddress("192.0.2.10".parse().unwrap()),
            SanType::Rfc822Name("svc@acme.test".try_into().unwrap()),
        ],
    );
    for (name, value, other) in [
        (
            "tls_client_auth_san_dns",
            "SVC.acme.test",
            "other.acme.test",
        ),
        (
            "tls_client_auth_san_uri",
            "spiffe://acme.test/svc",
            "spiffe://acme.test/x",
        ),
        ("tls_client_auth_san_ip", "192.0.2.10", "192.0.2.11"),
        (
            "tls_client_auth_san_email",
            "svc@ACME.test",
            "svc2@acme.test",
        ),
    ] {
        let (matching, _) = create_client(
            &app,
            &owner,
            service("tls_client_auth", json!({ name: value })),
        )
        .await;
        let (status, _, body) = mtls_token(&app, Some(&matching), Some(&san)).await;
        assert_eq!(status, 200, "{name}: {body}");
        let (mismatch, _) = create_client(
            &app,
            &owner,
            service("tls_client_auth", json!({ name: other })),
        )
        .await;
        let (status, _, body) = mtls_token(&app, Some(&mismatch), Some(&san)).await;
        assert_eq!(status, 401, "{name}: {body}");
    }
    db.cleanup().await;
}

// req: rfc8705-2-b
#[tokio::test]
async fn the_certificate_alone_never_selects_a_client() {
    let Some((pool, db)) = isolated_pool("mtls_client_id").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    let (client_id, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let certificate = ca.issue("c", Vec::new());
    let (status, _, body) = mtls_token(&app, None, Some(&certificate)).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let (status, _, _) = mtls_token(&app, Some(&client_id), Some(&certificate)).await;
    assert_eq!(status, 200);
    // A secret is not a certificate: the registered method only.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&client_id, Some("guess"))
            .header(HEADER, certificate.header())
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    db.cleanup().await;
}

// req: rfc8705-2-c
#[tokio::test]
async fn self_signed_tls_client_auth_matches_a_registered_certificate() {
    let Some((pool, db)) = isolated_pool("mtls_self_signed").await else {
        return;
    };
    let app = spawn(&pool, behind_proxy(&Ca::new("unused"))).await;
    let owner = sign_up_owner(&app).await;
    let mine = Client::self_signed("device-7");
    let (client_id, secret) = create_client(
        &app,
        &owner,
        service(
            "self_signed_tls_client_auth",
            json!({ "jwks": mine.jwks() }),
        ),
    )
    .await;
    assert!(secret.is_none(), "no secret for an mTLS client");
    let (status, _, body) = mtls_token(&app, Some(&client_id), Some(&mine)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        mine.thumbprint()
    );
    // Registered, but no longer valid, or not yet.
    for (from, until) in [(2000, 2001), (4095, 4096)] {
        let outside = Client::self_signed_for("device-8", from, until);
        let metadata = json!({ "jwks": outside.jwks() });
        let metadata = service("self_signed_tls_client_auth", metadata);
        let (id, _) = create_client(&app, &owner, metadata).await;
        let (status, _, body) = mtls_token(&app, Some(&id), Some(&outside)).await;
        assert_eq!(status, 401, "{from}: {body}");
        assert_eq!(body["error"], "invalid_client");
    }
    // Same subject, another key: not the registered certificate.
    let impostor = Client::self_signed("device-7");
    let (status, _, body) = mtls_token(&app, Some(&client_id), Some(&impostor)).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let (status, _, _) = mtls_token(&app, Some(&client_id), None).await;
    assert_eq!(status, 401);
    db.cleanup().await;
}

// req: rfc8705-2-a
#[tokio::test]
async fn the_certificate_header_is_ignored_unless_a_trusted_proxy_sent_it() {
    let Some((pool, db)) = isolated_pool("mtls_untrusted").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let mut settings = behind_proxy(&ca);
    // The tests connect from 127.0.0.1: here that is not a proxy.
    settings["trustedProxies"] = json!(["10.0.0.0/8"]);
    let app = spawn(&pool, settings).await;
    let owner = sign_up_owner(&app).await;
    let (client_id, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let (status, _, body) =
        mtls_token(&app, Some(&client_id), Some(&ca.issue("c", Vec::new()))).await;
    assert_eq!(
        status, 401,
        "a forged header is not a TLS handshake: {body}"
    );
    assert_eq!(body["error"], "invalid_client");
    db.cleanup().await;
}

// req: rfc8705-2.1.2-a, rfc8705-3.4-a
#[tokio::test]
async fn mtls_client_metadata_is_validated_and_offered_only_when_enabled() {
    let Some((pool, db)) = isolated_pool("mtls_registration").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    let url = app.url(&format!("/admin/organizations/{}/clients", owner.1));
    for (metadata, why) in [
        (service("tls_client_auth", json!({})), "no subject"),
        (
            service(
                "tls_client_auth",
                json!({
                    "tls_client_auth_subject_dn": "CN=c",
                    "tls_client_auth_san_dns": "c.acme.test"
                }),
            ),
            "two subjects",
        ),
        (
            service("self_signed_tls_client_auth", json!({})),
            "no certificates",
        ),
    ] {
        let (status, _, body) = call(owner.0.post(&url).json(&metadata)).await;
        assert_eq!(status, 400, "{why}: {body}");
    }
    // Read back as registered, default false otherwise.
    let (client_id, secret) = create_client(
        &app,
        &owner,
        json!({
            "grant_types": ["client_credentials"], "response_types": [],
            "scope": "reports:read", "token_endpoint_auth_method": "client_secret_basic"
        }),
    )
    .await;
    let (_, _, read) = call(owner.0.get(app.url(&format!(
        "/admin/organizations/{}/clients/{client_id}",
        owner.1
    ))))
    .await;
    assert!(read.to_string().contains("client_secret_basic"), "{read}");
    assert!(!read
        .to_string()
        .contains("tls_client_certificate_bound_access_tokens\":true"));
    let (status, _, body) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&client_id, secret.as_deref().unwrap())),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(claims_of(body["access_token"].as_str().unwrap())
        .get("cnf")
        .is_none());

    // With mTLS off, the methods are neither offered nor accepted.
    let (off_pool, off_db) = isolated_pool("mtls_registration_off").await.unwrap();
    let off = spawn(&off_pool, json!({})).await;
    let off_owner = sign_up_owner(&off).await;
    let (status, _, body) = call(
        off_owner
            .0
            .post(off.url(&format!("/admin/organizations/{}/clients", off_owner.1)))
            .json(&service(
                "tls_client_auth",
                json!({ "tls_client_auth_subject_dn": "CN=c" }),
            )),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    off_db.cleanup().await;
    db.cleanup().await;
}

// req: rfc8705-3.4-a
#[tokio::test]
async fn a_client_registered_for_bound_tokens_must_present_a_certificate() {
    let Some((pool, db)) = isolated_pool("mtls_bound_secret").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    // A secret client whose tokens are bound (RFC 8705 §3: binding does not
    // need mTLS client authentication).
    let (client_id, secret) =
        create_client(&app, &owner, service("client_secret_basic", json!({}))).await;
    let secret = secret.unwrap();
    let (status, _, body) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&client_id, &secret)),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_request");
    let certificate = Client::self_signed("anything");
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&client_id, Some(&secret))
            .header(HEADER, certificate.header())
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        certificate.thumbprint()
    );
    db.cleanup().await;
}

// ── bound tokens at this server's API ────────────────────────────────────

// req: rfc8705-3-a, rfc8705-3-b, rfc8705-3-c
#[tokio::test]
async fn hekatekeys_api_accepts_a_bound_token_only_with_its_certificate() {
    let Some((pool, db)) = isolated_pool("mtls_api").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    let (client_id, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let certificate = ca.issue("c", Vec::new());
    let (_, _, body) = mtls_token(&app, Some(&client_id), Some(&certificate)).await;
    let token = body["access_token"].as_str().unwrap().to_string();

    let (status, _, me) = whoami(&app, "Bearer", &token, Some(&certificate), None).await;
    assert_eq!(status, 200, "{me}");
    for (presented, why) in [
        (None, "no certificate"),
        (
            Some(ca.issue("c", Vec::new())),
            "another certificate of the same client",
        ),
    ] {
        let (status, headers, body) =
            whoami(&app, "Bearer", &token, presented.as_ref(), None).await;
        assert_eq!(status, 401, "{why}: {body}");
        let challenge = www_authenticate(&headers);
        assert!(
            challenge.starts_with("Bearer ") && challenge.contains("error=\"invalid_token\""),
            "{why}: {challenge}"
        );
    }

    // Introspection describes the binding (RFC 8705 §3.2).
    let (key_id, key) = create_api_key(&app, &owner.0, json!(["reports:read"])).await;
    let description = introspect(&app, &key_id, &secret_of(&key), &token).await;
    assert_eq!(description["active"], true, "{description}");
    assert_eq!(
        description["cnf"],
        json!({ "x5t#S256": certificate.thumbprint() })
    );
    db.cleanup().await;
}

// req: rfc8705-3-a, rfc8705-3-b
#[tokio::test]
async fn dpop_and_certificate_bindings_never_stand_in_for_each_other() {
    let Some((pool, db)) = isolated_pool("mtls_dpop").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let app = spawn(&pool, behind_proxy(&ca)).await;
    let owner = sign_up_owner(&app).await;
    let certificate = ca.issue("c", Vec::new());
    let key = DpopKey::generate();
    let (cert_client, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let (_, _, body) = mtls_token(&app, Some(&cert_client), Some(&certificate)).await;
    let cert_bound = body["access_token"].as_str().unwrap().to_string();
    let whoami_url = app.url("/whoami");

    // A certificate-bound token under DPoP with a valid proof, and the
    // certificate: not a DPoP-bound token, refused.
    let proof = key.proof("GET", &whoami_url, Some(&cert_bound), None);
    let (status, headers, _) =
        whoami(&app, "DPoP", &cert_bound, Some(&certificate), Some(proof)).await;
    assert_eq!(status, 401);
    assert!(www_authenticate(&headers).contains("DPoP"), "{headers:?}");
    // ... and a proof without the certificate.
    let proof = key.proof("GET", &whoami_url, Some(&cert_bound), None);
    let (status, _, _) = whoami(&app, "DPoP", &cert_bound, None, Some(proof)).await;
    assert_eq!(status, 401);

    // A DPoP-bound token (a secret client that sent a proof) presented as
    // Bearer over mTLS: the certificate proves nothing about the key.
    let (secret_client, secret) = create_client(
        &app,
        &owner,
        json!({
            "grant_types": ["client_credentials"], "response_types": [],
            "scope": "reports:read", "token_endpoint_auth_method": "client_secret_basic"
        }),
    )
    .await;
    let token_url = app.url("/oauth/token");
    let (status, _, body) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&secret_client, secret.as_deref().unwrap())),
        Some(key.proof("POST", &token_url, None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let dpop_bound = body["access_token"].as_str().unwrap().to_string();
    assert!(claims_of(&dpop_bound)["cnf"].get("x5t#S256").is_none());
    let (status, _, _) = whoami(&app, "Bearer", &dpop_bound, Some(&certificate), None).await;
    assert_eq!(status, 401);

    // A client registered for both gets a token bound to both, and needs
    // both.
    let (both_client, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US", "dpop_bound_access_tokens": true }),
        ),
    )
    .await;
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(&token_url)
            .header(HEADER, certificate.header())
            .header("DPoP", key.proof("POST", &token_url, None, None))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &both_client),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let both = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        claims_of(&both)["cnf"],
        json!({ "jkt": key.thumbprint(), "x5t#S256": certificate.thumbprint() })
    );
    let proof = || Some(key.proof("GET", &whoami_url, Some(&both), None));
    let (status, _, me) = whoami(&app, "DPoP", &both, Some(&certificate), proof()).await;
    assert_eq!(status, 200, "{me}");
    let (status, _, _) = whoami(&app, "DPoP", &both, None, proof()).await;
    assert_eq!(status, 401, "the proof does not replace the certificate");
    let (status, _, _) = whoami(&app, "Bearer", &both, Some(&certificate), None).await;
    assert_eq!(status, 401, "the certificate does not replace the proof");
    db.cleanup().await;
}

// ── refresh tokens of the public session client ──────────────────────────

// req: rfc8705-4-a
#[tokio::test]
async fn session_refresh_tokens_are_bound_to_the_certificate() {
    let Some((pool, db)) = isolated_pool("mtls_refresh").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let mut settings = behind_proxy(&ca);
    settings["mtls"]["bindSessionTokens"] = json!(true);
    let app = spawn(&pool, settings).await;
    let (browser, _) = signup(&app, "user@acme.test", "Acme").await;
    let certificate = Client::self_signed("laptop");
    let (status, _, pair) = call(
        browser
            .post(app.url("/auth/token"))
            .header(HEADER, certificate.header()),
    )
    .await;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(pair["token_type"], "Bearer");
    assert_eq!(
        claims_of(pair["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        certificate.thumbprint()
    );
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let refresh_with = |certificate: Option<&Client>, token: &str| {
        let mut request = reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .form(&[("grant_type", "refresh_token"), ("refresh_token", token)]);
        if let Some(certificate) = certificate {
            request = request.header(HEADER, certificate.header());
        }
        call(request)
    };
    // Without it, or with another: refused, and the token is not burned.
    let (status, _, body) = refresh_with(None, &refresh).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_grant");
    let (status, _, _) = refresh_with(Some(&Client::self_signed("laptop")), &refresh).await;
    assert_eq!(status, 400);
    // Nor does a refused request bind it to its DPoP key.
    let token_url = app.url("/oauth/token");
    let form = [("grant_type", "refresh_token"), ("refresh_token", &refresh)];
    let proof = DpopKey::generate().proof("POST", &token_url, None, None);
    let (status, _, body) = token_request(&app, &form, None, Some(proof)).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_grant")));
    let (status, _, next) = refresh_with(Some(&certificate), &refresh).await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(
        claims_of(next["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        certificate.thumbprint()
    );
    // Introspecting the refresh token shows its binding.
    let owner = (browser, String::new());
    let (key_id, key) = create_api_key(&app, &owner.0, json!(["reports:read"])).await;
    let described = introspect(
        &app,
        &key_id,
        &secret_of(&key),
        next["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        described["cnf"],
        json!({ "x5t#S256": certificate.thumbprint() })
    );
    assert_eq!(described["token_type"], "refresh_token");
    // Off: session tokens stay unbound even with a certificate.
    let (plain_pool, plain_db) = isolated_pool("mtls_refresh_off").await.unwrap();
    let plain = spawn(&plain_pool, behind_proxy(&ca)).await;
    let (browser, _) = signup(&plain, "user@acme.test", "Acme").await;
    let (_, _, pair) = call(
        browser
            .post(plain.url("/auth/token"))
            .header(HEADER, certificate.header()),
    )
    .await;
    assert!(claims_of(pair["access_token"].as_str().unwrap())
        .get("cnf")
        .is_none());
    plain_db.cleanup().await;
    db.cleanup().await;
}

// ── metadata ─────────────────────────────────────────────────────────────

// req: rfc8705-3.3-a, rfc8705-5-a
#[tokio::test]
async fn the_metadata_advertises_mtls_and_its_endpoint_aliases() {
    let Some((pool, db)) = isolated_pool("mtls_metadata").await else {
        return;
    };
    let ca = Ca::new("Acme Client CA");
    let mut settings = behind_proxy(&ca);
    settings["mtlsBaseUrl"] = json!("https://mtls.id.acme.test/");
    let app = spawn(&pool, settings).await;
    let (_, _, doc) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(doc["tls_client_certificate_bound_access_tokens"], true);
    for list in [
        "token_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
    ] {
        let methods = doc[list].as_array().unwrap();
        assert!(methods.contains(&json!("tls_client_auth")), "{list}");
        assert!(
            methods.contains(&json!("self_signed_tls_client_auth")),
            "{list}"
        );
    }
    assert_eq!(
        doc["mtls_endpoint_aliases"],
        json!({
            "token_endpoint": "https://mtls.id.acme.test/oauth/token",
            "introspection_endpoint": "https://mtls.id.acme.test/oauth/introspect",
            "revocation_endpoint": "https://mtls.id.acme.test/oauth/revoke",
            "userinfo_endpoint": "https://mtls.id.acme.test/oauth/userinfo",
            "device_authorization_endpoint": "https://mtls.id.acme.test/oauth/device_authorization",
            "pushed_authorization_request_endpoint": "https://mtls.id.acme.test/oauth/par"
        })
    );
    // A DPoP proof for the alias is a proof for the token endpoint.
    let owner = sign_up_owner(&app).await;
    let (client_id, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let key = DpopKey::generate();
    let certificate = ca.issue("c", Vec::new());
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .header(HEADER, certificate.header())
            .header(
                "DPoP",
                key.proof("POST", "https://mtls.id.acme.test/oauth/token", None, None),
            )
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &client_id),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .header(HEADER, certificate.header())
            .header(
                "DPoP",
                key.proof(
                    "POST",
                    "https://elsewhere.acme.test/oauth/token",
                    None,
                    None,
                ),
            )
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &client_id),
            ]),
    )
    .await;
    assert_eq!(status, 400);

    // Off by default: nothing advertised.
    let (off_pool, off_db) = isolated_pool("mtls_metadata_off").await.unwrap();
    let off = spawn(&off_pool, json!({})).await;
    let (_, _, doc) =
        call(reqwest::Client::new().get(off.url("/.well-known/oauth-authorization-server"))).await;
    assert!(doc
        .get("tls_client_certificate_bound_access_tokens")
        .is_none());
    assert!(doc.get("mtls_endpoint_aliases").is_none());
    assert!(!doc["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("tls_client_auth")));
    off_db.cleanup().await;
    db.cleanup().await;
}

#[test]
fn mtls_settings_are_validated() {
    for (patch, field) in [
        (
            json!({ "mtls": { "enabled": true, "trustedCaCertificates": ["nope"] } }),
            "mtls.trustedCaCertificates[0]",
        ),
        (
            json!({ "mtls": { "enabled": true, "clientCertificateHeaderFormat": "der" } }),
            "mtls.clientCertificateHeaderFormat",
        ),
        (
            json!({ "mtls": { "enabled": true, "clientCertificateHeader": "bad header" } }),
            "mtls.clientCertificateHeader",
        ),
        (
            json!({ "mtlsBaseUrl": "https://mtls.acme.test" }),
            "mtlsBaseUrl",
        ),
        (
            json!({ "mtls": { "enabled": true }, "mtlsBaseUrl": "http://mtls.acme.test" }),
            "mtlsBaseUrl",
        ),
    ] {
        let mut settings = default_test_settings();
        for (key, value) in patch.as_object().unwrap() {
            settings[key] = value.clone();
        }
        let error = hekatekey_server::settings::parse_global(&settings).unwrap_err();
        assert!(error.to_string().contains(field), "{field}: {error}");
    }
}

// ── a resource server ────────────────────────────────────────────────────

// req: rfc8705-3-a, rfc8705-3-b, rfc8705-3-c
#[tokio::test]
async fn a_resource_server_accepts_a_bound_token_only_with_its_certificate() {
    use axum::routing::get;
    use axum::{Json, Router};
    use hekatekey_resource::axum::{metadata_router, ResourceLayer, Token};
    use hekatekey_resource::{CertificateSource, ResourceServer, ResourceServerConfig};

    let Some((pool, db)) = isolated_pool("mtls_rs").await else {
        return;
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rs_base = format!("http://{}", listener.local_addr().unwrap());
    let resource = format!("{rs_base}/api");
    let ca = Ca::new("Acme Client CA");
    let mut settings = behind_proxy(&ca);
    settings["tokens"] = json!({ "resources": [resource] });
    let app = spawn(&pool, settings).await;

    let mut config = ResourceServerConfig::new(resource.clone(), app.base.clone());
    config.client_certificates = Some(CertificateSource {
        header: Some(HEADER.to_string()),
        header_format: hekatekey_identity::mtls::CertificateHeaderFormat::Pem,
        trusted_proxies: hekatekey_identity::proxy::TrustedProxies::parse_list("127.0.0.1")
            .unwrap(),
    });
    let rs = Arc::new(ResourceServer::new(config).unwrap());
    async fn handler(Token(auth): Token) -> Json<Value> {
        Json(json!({ "sub": auth.token.sub, "x5t": auth.certificate_thumbprint }))
    }
    let router = Router::new()
        .route("/api", get(handler))
        .layer(ResourceLayer::new(rs.clone()).require_scopes(&["reports:read"]))
        .merge(metadata_router(rs.clone()));
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let owner = sign_up_owner(&app).await;
    let (client_id, _) = create_client(
        &app,
        &owner,
        service(
            "tls_client_auth",
            json!({ "tls_client_auth_subject_dn": "CN=c,O=Acme,C=US" }),
        ),
    )
    .await;
    let certificate = ca.issue("c", Vec::new());
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .header(HEADER, certificate.header())
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &client_id),
                ("resource", &resource),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_string();
    let get_api = |certificate: Option<&Client>| {
        let mut request = reqwest::Client::new()
            .get(format!("{rs_base}/api"))
            .bearer_auth(&token);
        if let Some(certificate) = certificate {
            request = request.header(HEADER, certificate.header());
        }
        call(request)
    };
    let (status, _, body) = get_api(Some(&certificate)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["x5t"], certificate.thumbprint());
    for (presented, why) in [(None, "none"), (Some(ca.issue("c", Vec::new())), "another")] {
        let (status, headers, body) = get_api(presented.as_ref()).await;
        assert_eq!(status, 401, "{why}: {body}");
        assert_eq!(body["error"], "invalid_token", "{why}");
        assert!(www_authenticate(&headers).contains("error=\"invalid_token\""));
    }
    let (_, _, metadata) = call(reqwest::Client::new().get(rs.metadata_url())).await;
    assert_eq!(metadata["tls_client_certificate_bound_access_tokens"], true);

    // A resource that reads no certificates refuses bound tokens.
    let bare = ResourceServer::new(ResourceServerConfig::new(
        resource.clone(),
        app.base.clone(),
    ))
    .unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers.insert(HEADER, certificate.header().parse().unwrap());
    let refused = bare
        .authenticate(&axum::http::Method::GET, &"/api".parse().unwrap(), &headers)
        .await
        .unwrap_err();
    assert_eq!(refused.status, 401);
    assert_eq!(refused.error, "invalid_token");
    assert!(bare
        .client_certificate(Some("127.0.0.1".parse().unwrap()), &headers, None)
        .is_none());
    db.cleanup().await;
}

// ── TLS terminated by hekatekey ───────────────────────────────────────────

struct NativeServer {
    base: String,
    server_ca: Ca,
    port: u16,
}

async fn spawn_native(pool: &sqlx::PgPool, client_ca: &Ca, patch: Value) -> NativeServer {
    let server_ca = Ca::new("Server CA");
    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let server_cert = params
        .signed_by(&server_key, &server_ca.cert, &server_ca.key)
        .unwrap();
    let tls = hekatekey_server::mtls::tls::NativeTls::from_pem(
        &server_cert.pem(),
        &server_key.serialize_pem(),
        Some(&client_ca.pem()),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("https://localhost:{port}");
    let mut settings = default_test_settings();
    settings["issuer"] = json!(base);
    settings["mtls"] = json!({ "enabled": true });
    for (key, value) in patch.as_object().unwrap() {
        settings[key] = value.clone();
    }
    store_settings(pool, &settings).await;
    let state =
        hekatekey_server::HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()))
            .with_client_cas(tls.client_cas().clone());
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    let router = testing::router(state);
    tokio::spawn(async move {
        hekatekey_server::mtls::tls::serve(listener, router, tls, std::future::pending())
            .await
            .unwrap();
    });
    NativeServer {
        base,
        server_ca,
        port,
    }
}

impl NativeServer {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn client(&self, identity: Option<&Client>) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .cookie_store(true)
            .add_root_certificate(
                reqwest::Certificate::from_der(self.server_ca.cert.der()).unwrap(),
            )
            .resolve("localhost", SocketAddr::from(([127, 0, 0, 1], self.port)));
        if let Some(identity) = identity {
            let pem = format!("{}{}", identity.key.serialize_pem(), identity.cert.pem());
            builder = builder.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
        }
        builder.build().unwrap()
    }
}

// req: rfc8705-2-a, rfc8705-2-c, rfc8705-3-a, rfc8705-3-c
#[tokio::test]
async fn hekatekey_terminating_tls_requests_client_certificates_and_binds_to_them() {
    let Some((pool, db)) = isolated_pool("mtls_native").await else {
        return;
    };
    let client_ca = Ca::new("Acme Client CA");
    let server = spawn_native(&pool, &client_ca, json!({})).await;

    // Certificates are optional: a browser signs up without one.
    let browser = server.client(None);
    let (status, _, me) = call(browser.post(server.url("/auth/signup")).json(&json!({
        "email": "owner@acme.test", "password": PASSWORD, "organizationName": "Acme"
    })))
    .await;
    assert_eq!(status, 201, "{me}");
    let owner = (browser, org_id(&me));
    let (status, _, created) = call(
        owner
            .0
            .post(server.url(&format!("/admin/organizations/{}/clients", owner.1)))
            .json(&service(
                "tls_client_auth",
                json!({ "tls_client_auth_subject_dn": "CN=svc,O=Acme,C=US" }),
            )),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let client_id = created["clientId"].as_str().unwrap().to_string();

    // The CA comes from --tls-client-ca only (no trustedCaCertificates).
    let certificate = client_ca.issue("svc", Vec::new());
    let mtls = server.client(Some(&certificate));
    let (status, _, body) = call(mtls.post(server.url("/oauth/token")).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", &client_id),
    ]))
    .await;
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        claims_of(&token)["cnf"]["x5t#S256"],
        certificate.thumbprint()
    );
    let (status, _, _) = call(mtls.get(server.url("/whoami")).bearer_auth(&token)).await;
    assert_eq!(status, 200, "the same certificate at the API");
    let (status, _, _) = call(
        server
            .client(None)
            .get(server.url("/whoami"))
            .bearer_auth(&token),
    )
    .await;
    assert_eq!(status, 401, "no certificate at the API");
    let other = server.client(Some(&client_ca.issue("svc", Vec::new())));
    let (status, _, _) = call(other.get(server.url("/whoami")).bearer_auth(&token)).await;
    assert_eq!(status, 401, "another certificate at the API");
    // A header is not how a direct client presents a certificate.
    let (status, _, _) = call(
        server
            .client(None)
            .get(server.url("/whoami"))
            .bearer_auth(&token)
            .header(HEADER, certificate.header()),
    )
    .await;
    assert_eq!(status, 401);
    let (status, _, _) = call(server.client(None).post(server.url("/oauth/token")).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", &client_id),
    ]))
    .await;
    assert_eq!(status, 401, "no certificate, no mTLS authentication");

    // RFC 8705 §2: without the private key there is no handshake, and so
    // no request: a certificate sent with a CertificateVerify made by
    // another key never reaches a handler.
    assert!(raw_request(&server, &certificate, None)
        .await
        .starts_with("HTTP/1.1 200"));
    let stolen = raw_request(&server, &certificate, Some(KeyPair::generate().unwrap())).await;
    assert!(!stolen.starts_with("HTTP/"), "{stolen}");
    db.cleanup().await;
}

/// A raw HTTP/1.1 metadata request over TLS presenting `certificate`,
/// signing the handshake with `wrong_key` instead of its own when given.
/// Returns what came back (empty when the connection failed).
async fn raw_request(
    server: &NativeServer,
    certificate: &Client,
    wrong_key: Option<KeyPair>,
) -> String {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct Fixed(Arc<rustls::sign::CertifiedKey>);
    impl rustls::client::ResolvesClientCert for Fixed {
        fn resolve(
            &self,
            _: &[&[u8]],
            _: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let signing_key = wrong_key.as_ref().unwrap_or(&certificate.key);
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(signing_key.serialize_der().into()))
        .unwrap();
    let certified =
        rustls::sign::CertifiedKey::new(vec![CertificateDer::from(certificate.der())], key);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server.server_ca.cert.der().clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(Fixed(Arc::new(certified))));
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server.port))
        .await
        .unwrap();
    let Ok(mut tls) = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
    else {
        return String::new();
    };
    let request = "GET /.well-known/oauth-authorization-server HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
    if tls.write_all(request.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    String::from_utf8_lossy(&response).to_string()
}

/// The authorization-code grant of a public client registered for
/// certificate-bound tokens: the access token is bound to the certificate
/// the client presented at the token endpoint, and so is its refresh token
/// (RFC 8705 §3, §4).
// req: rfc8705-3.1-a, rfc8705-4-a
#[tokio::test(flavor = "multi_thread")]
async fn the_code_grant_binds_tokens_and_a_public_clients_refresh_token_to_its_certificate() {
    use testing::oidc::{Authorize, Browser, PASSWORD};
    let Some((pool, db)) = isolated_pool("mtls_code").await else {
        return;
    };
    let app = spawn(&pool, behind_proxy(&Ca::new("unused"))).await;
    let user = testing::oidc::signup(&app, "ada@acme.test", "Acme").await;
    let redirect = "http://127.0.0.1:5173/callback";
    let created: Value = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&json!({
            "client_name": "CLI",
            "application_type": "native",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "tls_client_certificate_bound_access_tokens": true,
            "scope": "openid offline_access"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = created["clientId"].as_str().expect("created").to_string();
    let device = Client::self_signed("laptop");
    let other = Client::self_signed("laptop");

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, redirect).set("scope", "openid offline_access");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let token = |form: Vec<(&'static str, String)>, certificate: Option<&Client>| {
        let mut request = reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .form(&form);
        if let Some(certificate) = certificate {
            request = request.header(HEADER, certificate.header());
        }
        call(request)
    };
    let exchange = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code),
        ("redirect_uri", redirect.to_string()),
        ("code_verifier", request.verifier.clone().unwrap()),
        ("client_id", client_id.clone()),
    ];
    // Without its certificate the client gets nothing (RFC 8705 §3.4).
    let (status, _, _) = token(exchange.clone(), None).await;
    assert_eq!(status, 400);
    let code = browser
        .open(&request.url(&app.base))
        .await
        .param("code")
        .expect("signed in and consented");
    let mut exchange = exchange;
    exchange[1].1 = code;
    let (status, _, tokens) = token(exchange, Some(&device)).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(
        claims_of(tokens["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        device.thumbprint()
    );
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let form = || {
        vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh.clone()),
            ("client_id", client_id.clone()),
        ]
    };
    let (status, _, body) = token(form(), Some(&other)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "{body}"
    );
    let (status, _, body) = token(form(), Some(&device)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["cnf"]["x5t#S256"],
        device.thumbprint()
    );
    db.cleanup().await;
}

/// The token a client hands to an agent is the agent's to present, with its
/// own key: it is not bound to the client's certificate, as others are.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_handed_to_an_agent_is_not_bound_to_the_clients_certificate() {
    use testing::oidc::{Authorize, Browser, PASSWORD};
    let Some((pool, db)) = isolated_pool("mtls_handoff").await else {
        return;
    };
    let app = spawn(&pool, behind_proxy(&Ca::new("unused"))).await;
    let user = testing::oidc::signup(&app, "ada@acme.test", "Acme").await;
    let redirect = "https://app.example.test/callback";
    let mine = Client::self_signed("web");
    let metadata = json!({
        "client_name": "Web",
        "redirect_uris": [redirect],
        "grant_types": ["authorization_code", TOKEN_EXCHANGE],
        "response_types": ["code"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "jwks": mine.jwks(),
        "tls_client_certificate_bound_access_tokens": true,
        "scope": "openid reports:read"
    });
    let owner = (user.api.clone(), user.org.clone());
    let (client_id, _) = create_client(&app, &owner, metadata).await;
    let agent = create_agent(&app, &user.api, &DpopKey::generate(), json!({})).await;
    let agent_id = agent["agentId"].as_str().unwrap();

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, redirect).set("scope", "openid reports:read");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let token = |form: Vec<(&'static str, String)>| {
        let mut form = form;
        form.push(("client_id", client_id.clone()));
        call(
            reqwest::Client::new()
                .post(app.url("/oauth/token"))
                .header(HEADER, mine.header())
                .form(&form),
        )
    };
    let (status, _, tokens) = token(vec![
        ("grant_type", "authorization_code".into()),
        ("code", code),
        ("redirect_uri", redirect.into()),
        ("code_verifier", request.verifier.clone().unwrap()),
    ])
    .await;
    assert_eq!(status, 200, "{tokens}");
    let subject = vec![
        ("grant_type", TOKEN_EXCHANGE.to_string()),
        (
            "subject_token",
            tokens["access_token"].as_str().unwrap().into(),
        ),
        ("subject_token_type", ACCESS_TOKEN_TYPE.into()),
    ];
    let (status, _, narrowed) = token(subject.clone()).await;
    assert_eq!(status, 200, "{narrowed}");
    let narrowed = claims_of(narrowed["access_token"].as_str().unwrap());
    assert_eq!(narrowed["cnf"]["x5t#S256"], mine.thumbprint());
    let mut handing = subject;
    handing.push(("requested_actor", agent_id.into()));
    let (status, _, handed) = token(handing).await;
    assert_eq!(status, 200, "{handed}");
    let handed = claims_of(handed["access_token"].as_str().unwrap());
    assert_eq!(handed["may_act"]["sub"], agent_id);
    assert!(handed.get("cnf").is_none(), "{handed}");
    db.cleanup().await;
}
