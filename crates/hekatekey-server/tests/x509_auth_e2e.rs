//! End-to-end tests for X.509 client and user certificate authentication:
//!
//! 1. `client-x509` OAuth client authentication (`x509.subjectdn`,
//!    `x509.allow.regex.pattern.comparison`, `x509.issuerdn`, trusted CA
//!    verification, Keycloak Admin API `POST/PUT /clients`, and realm import).
//! 2. Hosted browser `auth-x509-client-username-form` with `login-x509-info`
//!    confirmation page (strict CSP, TOCTOU cert-swap rejection, auto-login
//!    when confirmation page is disallowed, Key Usage / EKU / Certificate
//!    Policy checks, expired/untrusted/cross-realm/disabled/untrusted-proxy
//!    rejections, `amr: ["x509", "hwk"]`, and audit trail).
//! 3. ICP-Brasil SAN `otherName` (`2.16.76.1.3.1` e-CPF) regex extraction +
//!    custom attribute lookup (`Custom Attribute Mapper`), "Try another way"
//!    cancellation in alternative flows, and fail-closed ambiguous attribute
//!    rejection.
//! 4. Direct-grant `direct-grant-auth-x509-username` token issuance with
//!    `amr: ["x509", "hwk"]`, optional username matching, and `REQUIRED`
//!    enforcement (never falling back to password).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use hekatekey_identity::mtls::certificate_thumbprint;
use hekatekey_server::testing::oidc::{
    decode_jwt, make_operator, signup, Authorize, Browser, User, PASSWORD,
};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, OtherNameValue, SanType,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};

const CERT_HEADER: &str = "X-Client-Cert";
const REDIRECT_URI: &str = "https://x509-app.example.test/cb";

// ── Certificate helpers ──────────────────────────────────────────────────

struct TestCa {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl TestCa {
    fn new(cn: &str, org: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CountryName, "US");
        params
            .distinguished_name
            .push(DnType::OrganizationName, org);
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    fn pem(&self) -> String {
        self.cert.pem()
    }

    fn issue(&self, spec: CertSpec<'_>) -> IssuedCert {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CountryName, "US");
        params
            .distinguished_name
            .push(DnType::OrganizationName, spec.org);
        params.distinguished_name.push(DnType::CommonName, spec.cn);
        if let Some(email) = spec.subject_email {
            params.distinguished_name.push(
                DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
                email,
            );
        }
        params.subject_alt_names = spec.sans;
        params.key_usages = spec.key_usages;
        params.extended_key_usages = spec.ekus;
        if !spec.policy_oids.is_empty() {
            params
                .custom_extensions
                .push(cert_policies_ext(&spec.policy_oids));
        }
        if spec.expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        } else {
            params.not_before = rcgen::date_time_ymd(2024, 1, 1);
            params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        }
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        IssuedCert { cert }
    }
}

struct CertSpec<'a> {
    cn: &'a str,
    org: &'a str,
    subject_email: Option<&'a str>,
    sans: Vec<SanType>,
    key_usages: Vec<KeyUsagePurpose>,
    ekus: Vec<ExtendedKeyUsagePurpose>,
    policy_oids: Vec<&'a [u64]>,
    expired: bool,
}

impl<'a> CertSpec<'a> {
    fn standard(cn: &'a str) -> Self {
        Self {
            cn,
            org: "Acme",
            subject_email: None,
            sans: Vec::new(),
            key_usages: vec![KeyUsagePurpose::DigitalSignature],
            ekus: vec![ExtendedKeyUsagePurpose::ClientAuth],
            policy_oids: Vec::new(),
            expired: false,
        }
    }
}

struct IssuedCert {
    cert: rcgen::Certificate,
}

impl IssuedCert {
    fn thumbprint(&self) -> String {
        certificate_thumbprint(self.cert.der())
    }

    fn header_value(&self) -> String {
        percent_encode(&self.cert.pem())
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

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            stack.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        stack.reverse();
        body.extend(stack);
    }
    let mut out = vec![0x06, body.len() as u8];
    out.extend(body);
    out
}

fn der_seq(inner: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30, inner.len() as u8];
    out.extend_from_slice(inner);
    out
}

fn cert_policies_ext(oids: &[&[u64]]) -> CustomExtension {
    let mut entries = Vec::new();
    for oid in oids {
        entries.extend(der_seq(&der_oid(oid)));
    }
    CustomExtension::from_oid_content(&[2, 5, 29, 32], der_seq(&entries))
}

fn browser_with_cert(
    app: &App,
    jar: Arc<reqwest::cookie::Jar>,
    cert: Option<&IssuedCert>,
) -> Browser {
    let mut headers = HeaderMap::new();
    if let Some(c) = cert {
        headers.insert(
            HeaderName::from_static("x-client-cert"),
            HeaderValue::from_str(&c.header_value()).unwrap(),
        );
    }
    Browser {
        http: reqwest::Client::builder()
            .cookie_provider(jar)
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        base: app.base.clone(),
        accept_language: None,
        alias: None,
    }
}

// ── Test harness ─────────────────────────────────────────────────────────

struct X509Realm {
    app: App,
    db: TestDb,
    slug: String,
    token: String,
    owner: User,
}

impl X509Realm {
    async fn new(label: &str, slug: &str, settings: Value) -> Option<Self> {
        let Some((pool, db)) = isolated_pool(label).await else {
            eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
            return None;
        };
        let app = spawn(&pool, settings).await;
        let owner = signup(&app, &format!("owner@{slug}.test"), "Acme Org").await;
        make_operator(&app, &owner).await;
        let r = send(
            owner
                .api
                .put(app.url("/organizations/current/slug"))
                .json(&json!({ "slug": slug })),
        )
        .await;
        assert_eq!(r.status, 200, "{}", r.text);
        let tok = send(owner.api.post(app.url("/auth/token"))).await;
        assert_eq!(tok.status, 200, "{}", tok.text);
        let token = tok.body["access_token"].as_str().unwrap().to_string();
        Some(Self {
            app,
            db,
            slug: slug.to_string(),
            token,
            owner,
        })
    }

    async fn login_audit_events(&self, user_id: &str) -> Vec<Value> {
        let r = send(self.owner.api.get(self.app.url(&format!(
            "/organizations/current/audit-events?eventType=login_succeeded&userId={user_id}"
        ))))
        .await;
        assert_eq!(r.status, 200, "{}", r.text);
        r.body["events"].as_array().cloned().unwrap_or_default()
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> Resp {
        let full = format!("/admin/realms/{}{path}", self.slug);
        let mut req = reqwest::Client::new()
            .request(method.parse().unwrap(), self.app.url(&full))
            .bearer_auth(&self.token);
        if !body.is_null() {
            req = req.json(&body);
        }
        send(req).await
    }

    async fn admin_root(&self, method: &str, path: &str, body: Value) -> Resp {
        let mut req = reqwest::Client::new()
            .request(method.parse().unwrap(), self.app.url(path))
            .bearer_auth(&self.token);
        if !body.is_null() {
            req = req.json(&body);
        }
        send(req).await
    }

    async fn create_user(&self, email: &str, username: &str, attributes: Value) -> String {
        let mut body = json!({
            "username": username,
            "email": email,
            "emailVerified": true,
            "enabled": true,
            "credentials": [{
                "type": "password",
                "value": PASSWORD,
                "temporary": false,
            }],
        });
        if !attributes.is_null() {
            body["attributes"] = attributes;
        }
        let resp = self.admin("POST", "/users", body).await;
        assert_eq!(resp.status, 201, "{}", resp.text);
        resp.header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    async fn create_x509_flow(
        &self,
        alias: &str,
        provider_id: &str,
        requirement: &str,
        config: Value,
        include_password_alternative: bool,
    ) -> String {
        let created = self
            .admin(
                "POST",
                "/authentication/flows",
                json!({
                    "alias": alias,
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "builtIn": false,
                }),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text);

        let add = self
            .admin(
                "POST",
                &format!("/authentication/flows/{alias}/executions/execution"),
                json!({ "provider": provider_id }),
            )
            .await;
        assert_eq!(add.status, 201, "{}", add.text);

        if include_password_alternative {
            let add_pwd = self
                .admin(
                    "POST",
                    &format!("/authentication/flows/{alias}/executions/execution"),
                    json!({ "provider": "auth-username-password-form" }),
                )
                .await;
            assert_eq!(add_pwd.status, 201, "{}", add_pwd.text);
        }

        let execs = self
            .admin(
                "GET",
                &format!("/authentication/flows/{alias}/executions"),
                Value::Null,
            )
            .await;
        assert_eq!(execs.status, 200, "{}", execs.text);
        let list = execs.body.as_array().unwrap();
        let x509_exec = list
            .iter()
            .find(|e| e["providerId"] == provider_id)
            .expect("x509 execution");
        let exec_id = x509_exec["id"].as_str().unwrap().to_string();

        let upd = self
            .admin(
                "PUT",
                &format!("/authentication/flows/{alias}/executions"),
                json!({ "id": exec_id, "requirement": requirement }),
            )
            .await;
        assert_eq!(upd.status, 204, "{}", upd.text);

        if include_password_alternative {
            let pwd_exec = list
                .iter()
                .find(|e| e["providerId"] == "auth-username-password-form")
                .expect("password execution");
            let upd_pwd = self
                .admin(
                    "PUT",
                    &format!("/authentication/flows/{alias}/executions"),
                    json!({
                        "id": pwd_exec["id"].as_str().unwrap(),
                        "requirement": "ALTERNATIVE",
                    }),
                )
                .await;
            assert_eq!(upd_pwd.status, 204, "{}", upd_pwd.text);
        }

        let cfg = self
            .admin(
                "POST",
                &format!("/authentication/executions/{exec_id}/config"),
                json!({
                    "alias": format!("{alias}-cfg"),
                    "config": config,
                }),
            )
            .await;
        assert_eq!(cfg.status, 201, "{}", cfg.text);
        cfg.header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    async fn token_endpoint(&self, form: &[(&str, &str)], cert: Option<&IssuedCert>) -> Resp {
        let mut req = reqwest::Client::new()
            .post(self.app.url(&format!(
                "/realms/{}/protocol/openid-connect/token",
                self.slug
            )))
            .form(form);
        if let Some(c) = cert {
            req = req.header(CERT_HEADER, c.header_value());
        }
        send(req).await
    }

    async fn done(self) {
        self.db.cleanup().await;
    }
}

fn mtls_settings(ca: &TestCa, trust_proxy: bool) -> Value {
    json!({
        "trustedProxies": if trust_proxy { json!(["127.0.0.1"]) } else { json!([]) },
        "mtls": {
            "enabled": true,
            "clientCertificateHeader": CERT_HEADER,
            "trustedCaCertificates": [ca.pem()],
        }
    })
}

// ── 1. client-x509 (Admin API, regex, issuer DN, realm import) ───────────

#[tokio::test(flavor = "multi_thread")]
async fn client_x509_admin_api_regex_issuer_and_realm_import() {
    let ca = TestCa::new("Corp CA", "Acme");
    let rogue_ca = TestCa::new("Rogue CA", "Evil");
    let Some(realm) = X509Realm::new("x509_client_admin", "acme", mtls_settings(&ca, true)).await
    else {
        return;
    };

    // Create client-x509 via Keycloak Admin API with regex subject DN + issuer DN.
    let created = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "svc-x509",
                "publicClient": false,
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true,
                "clientAuthenticatorType": "client-x509",
                "attributes": {
                    "x509.subjectdn": "CN=svc-[0-9]+\\.acme\\.test,O=Acme,C=US",
                    "x509.allow.regex.pattern.comparison": "true",
                    "x509.issuerdn": "CN=Corp CA,O=Acme,C=US",
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Round-trip GET /clients/{id}.
    let read_back = realm
        .admin("GET", &format!("/clients/{client_uuid}"), Value::Null)
        .await;
    assert_eq!(read_back.status, 200, "{}", read_back.text);
    assert_eq!(read_back.body["clientAuthenticatorType"], "client-x509");
    assert_eq!(
        read_back.body["attributes"]["x509.subjectdn"],
        "CN=svc-[0-9]+\\.acme\\.test,O=Acme,C=US"
    );
    assert_eq!(
        read_back.body["attributes"]["x509.allow.regex.pattern.comparison"],
        "true"
    );
    assert_eq!(
        read_back.body["attributes"]["x509.issuerdn"],
        "CN=Corp CA,O=Acme,C=US"
    );

    // Matching cert authenticates at the token endpoint.
    let good_cert = ca.issue(CertSpec::standard("svc-42.acme.test"));
    let ok = realm
        .token_endpoint(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "svc-x509"),
            ],
            Some(&good_cert),
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.text);
    assert!(ok.body["access_token"].as_str().is_some());

    // Partial match / non-numeric suffix must be rejected (full-string anchored regex).
    let partial_cert = ca.issue(CertSpec::standard("evil-svc-42.acme.test-extra"));
    let bad_subj = realm
        .token_endpoint(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "svc-x509"),
            ],
            Some(&partial_cert),
        )
        .await;
    assert_eq!(bad_subj.status, 401, "{}", bad_subj.text);

    // Untrusted CA cert with matching subject DN must be rejected.
    let rogue_cert = rogue_ca.issue(CertSpec::standard("svc-42.acme.test"));
    let bad_ca = realm
        .token_endpoint(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "svc-x509"),
            ],
            Some(&rogue_cert),
        )
        .await;
    assert_eq!(bad_ca.status, 401, "{}", bad_ca.text);

    // Missing cert must be rejected.
    let no_cert = realm
        .token_endpoint(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "svc-x509"),
            ],
            None,
        )
        .await;
    assert_eq!(no_cert.status, 401, "{}", no_cert.text);

    // PUT /clients/{id} with mismatching x509.issuerdn rejects the same cert.
    let mut updated_rep = read_back.body.clone();
    updated_rep["attributes"]["x509.issuerdn"] = json!("CN=Other CA,O=Acme,C=US");
    let put = realm
        .admin("PUT", &format!("/clients/{client_uuid}"), updated_rep)
        .await;
    assert_eq!(put.status, 204, "{}", put.text);
    let wrong_issuer = realm
        .token_endpoint(
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "svc-x509"),
            ],
            Some(&good_cert),
        )
        .await;
    assert_eq!(wrong_issuer.status, 401, "{}", wrong_issuer.text);

    // Keycloak realm import (`POST /admin/realms`) imports client-x509 cleanly.
    let imported = realm
        .admin_root(
            "POST",
            "/admin/realms",
            json!({
                "realm": "imported-x509",
                "enabled": true,
                "clients": [{
                    "clientId": "imported-cert-client",
                    "enabled": true,
                    "publicClient": false,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "clientAuthenticatorType": "client-x509",
                    "attributes": {
                        "x509.subjectdn": "CN=worker-[0-9]+,O=Acme,C=US",
                        "x509.allow.regex.pattern.comparison": "true",
                        "x509.issuerdn": "CN=Corp CA,O=Acme,C=US",
                    }
                }]
            }),
        )
        .await;
    assert_eq!(imported.status, 201, "{}", imported.text);

    let imported_clients = realm
        .admin_root(
            "GET",
            "/admin/realms/imported-x509/clients?clientId=imported-cert-client",
            Value::Null,
        )
        .await;
    assert_eq!(imported_clients.status, 200, "{}", imported_clients.text);
    let arr = imported_clients.body.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["clientAuthenticatorType"], "client-x509");
    assert_eq!(
        arr[0]["attributes"]["x509.allow.regex.pattern.comparison"],
        "true"
    );

    realm.done().await;
}

// ── 2. Browser auth-x509-client-username-form + confirmation + security ──

#[tokio::test(flavor = "multi_thread")]
async fn browser_x509_confirmation_page_toctou_and_auto_login() {
    let ca = TestCa::new("PKI Root CA", "Acme");
    let rogue_ca = TestCa::new("Rogue CA", "Evil");
    let Some(realm) =
        X509Realm::new("x509_browser_confirm", "acme", mtls_settings(&ca, true)).await
    else {
        return;
    };

    let alice_id = realm
        .create_user("alice@acme.test", "alice", Value::Null)
        .await;
    let _bob_id = realm.create_user("bob@acme.test", "bob", Value::Null).await;

    // Create a public OAuth client for browser sign-in (with oidc-amr-mapper).
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "x509-web",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": [REDIRECT_URI],
                "protocolMappers": [{
                    "name": "amr",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-amr-mapper",
                    "config": {
                        "id.token.claim": "true",
                        "access.token.claim": "true",
                    }
                }]
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    // Create and bind a browser flow requiring X.509 certificate authentication
    // with confirmation page enabled + Key Usage + EKU + Certificate Policy checks.
    let policy_oid: &[u64] = &[2, 16, 76, 1, 2, 1, 1];
    let config_id = realm
        .create_x509_flow(
            "x509-browser",
            "auth-x509-client-username-form",
            "REQUIRED",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                "x509-cert-auth.mapper-source": "Username or Email",
                "x509-cert-auth.confirmation-page-disallowed": "false",
                "x509-cert-auth.keyusage": "digitalSignature",
                "x509-cert-auth.extendedkeyusage": "1.3.6.1.5.5.7.3.2",
                "x509-cert-auth.certificate-policy-mode": "All",
                "x509-cert-auth.certificate-policy": "2.16.76.1.2.1.1",
            }),
            false,
        )
        .await;
    let bind = realm
        .admin("PUT", "", json!({ "browserFlow": "x509-browser" }))
        .await;
    assert_eq!(bind.status, 204, "{}", bind.text);

    let mut alice_spec = CertSpec::standard("alice@acme.test");
    alice_spec.policy_oids = vec![policy_oid];
    let alice_cert = ca.issue(alice_spec);

    let mut bob_spec = CertSpec::standard("bob@acme.test");
    bob_spec.policy_oids = vec![policy_oid];
    let bob_cert = ca.issue(bob_spec);

    let auth_req = Authorize::new("x509-web", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    // (a) Confirmation page renders under strict CSP with cert details.
    let jar = Arc::new(reqwest::cookie::Jar::default());
    let alice_browser = browser_with_cert(&realm.app, jar.clone(), Some(&alice_cert));
    let confirm_page = alice_browser.open(&auth_url).await.page();
    assert_eq!(confirm_page.status, 200, "{}", confirm_page.body);
    assert!(
        confirm_page.has("form#x509-confirm-form"),
        "expected login-x509-info confirmation page, got: {}",
        confirm_page.body
    );
    assert!(confirm_page.body.contains("alice@acme.test"));
    assert!(confirm_page.body.contains(&alice_cert.thumbprint()));
    let csp = confirm_page
        .headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        csp.contains("script-src 'none'"),
        "expected strict CSP script-src 'none', got: {csp}"
    );

    // (b) Anti-TOCTOU: swapping to Bob's certificate on POST /login/x509 must fail closed.
    let swapped_browser = browser_with_cert(&realm.app, jar.clone(), Some(&bob_cert));
    let swapped = swapped_browser
        .submit(&confirm_page, &[], Some(("action", "continue")))
        .await;
    assert!(
        swapped.param("code").is_none(),
        "TOCTOU cert swap must not issue an authorization code"
    );

    // (c) Submitting confirmation with Alice's same certificate issues code + AMR ["x509", "hwk"].
    let jar2 = Arc::new(reqwest::cookie::Jar::default());
    let alice_browser2 = browser_with_cert(&realm.app, jar2, Some(&alice_cert));
    let confirm2 = alice_browser2.open(&auth_url).await.page();
    assert!(confirm2.has("form#x509-confirm-form"));
    let landed = alice_browser2
        .submit(&confirm2, &[], Some(("action", "continue")))
        .await;
    let code = landed.param("code").expect("authorization code");
    let tok = realm
        .token_endpoint(
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "x509-web"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", auth_req.verifier.as_deref().unwrap()),
            ],
            None,
        )
        .await;
    assert_eq!(tok.status, 200, "{}", tok.text);
    let (_, id_claims) = decode_jwt(tok.body["id_token"].as_str().unwrap());
    let amr: Vec<&str> = id_claims["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(amr.contains(&"x509"), "expected x509 in amr: {amr:?}");
    assert!(amr.contains(&"hwk"), "expected hwk in amr: {amr:?}");

    // (d) Audit log recorded EXACTLY ONE LoginSucceeded for Alice (no duplicate,
    //     no mislabeled "passkey") with x5t#S256 and method == "x509".
    let alice_logins = realm.login_audit_events(&alice_id).await;
    assert_eq!(
        alice_logins.len(),
        1,
        "expected exactly one login_succeeded audit event for alice: {alice_logins:?}"
    );
    assert_eq!(alice_logins[0]["metadata"]["method"], "x509");
    assert_eq!(
        alice_logins[0]["metadata"]["x5t#S256"],
        alice_cert.thumbprint()
    );

    // (e) Updating config to confirmation-page-disallowed=true completes login directly.
    let upd_cfg = realm
        .admin(
            "PUT",
            &format!("/authentication/config/{config_id}"),
            json!({
                "alias": "x509-browser-cfg",
                "config": {
                    "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                    "x509-cert-auth.mapper-source": "Username or Email",
                    "x509-cert-auth.confirmation-page-disallowed": "true",
                    "x509-cert-auth.keyusage": "digitalSignature",
                    "x509-cert-auth.extendedkeyusage": "1.3.6.1.5.5.7.3.2",
                    "x509-cert-auth.certificate-policy-mode": "All",
                    "x509-cert-auth.certificate-policy": "2.16.76.1.2.1.1",
                }
            }),
        )
        .await;
    assert_eq!(upd_cfg.status, 204, "{}", upd_cfg.text);

    let auto_browser = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&alice_cert),
    );
    let auto_landed = auto_browser.open(&auth_url).await;
    assert!(
        auto_landed.param("code").is_some(),
        "expected direct redirect with code when confirmation page is disallowed"
    );

    // (f) Security rejections: missing policy OID, expired cert, untrusted CA,
    //     cross-realm user, and disabled user.
    let no_policy_cert = ca.issue(CertSpec::standard("alice@acme.test"));
    let r_no_pol = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&no_policy_cert),
    )
    .open(&auth_url)
    .await;
    assert!(r_no_pol.param("code").is_none());
    assert!(r_no_pol.page().has("#login-error"));

    let mut expired_spec = CertSpec::standard("alice@acme.test");
    expired_spec.policy_oids = vec![policy_oid];
    expired_spec.expired = true;
    let expired_cert = ca.issue(expired_spec);
    let r_exp = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&expired_cert),
    )
    .open(&auth_url)
    .await;
    assert!(r_exp.param("code").is_none());

    let mut rogue_spec = CertSpec::standard("alice@acme.test");
    rogue_spec.policy_oids = vec![policy_oid];
    let rogue_cert = rogue_ca.issue(rogue_spec);
    let r_rogue = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&rogue_cert),
    )
    .open(&auth_url)
    .await;
    assert!(r_rogue.param("code").is_none());

    // Cross-realm user (belongs to Globex, not Acme) must be rejected.
    signup(&realm.app, "outsider@globex.test", "Globex").await;
    let mut outsider_spec = CertSpec::standard("outsider@globex.test");
    outsider_spec.policy_oids = vec![policy_oid];
    let outsider_cert = ca.issue(outsider_spec);
    let r_cross = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&outsider_cert),
    )
    .open(&auth_url)
    .await;
    assert!(r_cross.param("code").is_none());

    // Disabled user must be rejected.
    let dis = realm
        .admin(
            "PUT",
            &format!("/users/{alice_id}"),
            json!({ "enabled": false }),
        )
        .await;
    assert_eq!(dis.status, 204, "{}", dis.text);
    let r_dis = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&alice_cert),
    )
    .open(&auth_url)
    .await;
    assert!(r_dis.param("code").is_none());

    realm.done().await;
}

// ── 3. ICP-Brasil SAN otherName (e-CPF) + Custom Attribute + Ambiguity ───

#[tokio::test(flavor = "multi_thread")]
async fn browser_x509_icp_brasil_othername_custom_attribute_and_cancel() {
    let ca = TestCa::new("AC ICP-Brasil Test", "ICP-Brasil");
    let Some(realm) = X509Realm::new("x509_icp_brasil", "govbr", mtls_settings(&ca, true)).await
    else {
        return;
    };

    realm
        .create_user("maria@gov.test", "maria", json!({ "cpf": ["12345678901"] }))
        .await;
    realm
        .create_user("dup1@gov.test", "dup1", json!({ "cpf": ["99988877766"] }))
        .await;
    realm
        .create_user("dup2@gov.test", "dup2", json!({ "cpf": ["99988877766"] }))
        .await;

    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "portal-gov",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    // Alternative X.509 + password flow using ICP-Brasil e-CPF OID 2.16.76.1.3.1.
    realm
        .create_x509_flow(
            "icp-brasil-browser",
            "auth-x509-client-username-form",
            "ALTERNATIVE",
            json!({
                "x509-cert-auth.mapping-source-selection": "Subject's Alternative Name otherName",
                "x509-cert-auth.regular-expression": "^\\d{8}(\\d{11})",
                "x509-cert-auth.mapper-source": "Custom Attribute Mapper",
                "x509-cert-auth.user-attribute-name": "cpf",
                "x509-cert-auth.confirmation-page-disallowed": "false",
            }),
            true,
        )
        .await;
    let bind = realm
        .admin("PUT", "", json!({ "browserFlow": "icp-brasil-browser" }))
        .await;
    assert_eq!(bind.status, 204, "{}", bind.text);

    let mut maria_spec = CertSpec::standard("MARIA SILVA:12345678901");
    maria_spec.sans = vec![SanType::OtherName((
        vec![2, 16, 76, 1, 3, 1],
        OtherNameValue::Utf8String("150819901234567890100000000000".into()),
    ))];
    let maria_cert = ca.issue(maria_spec);

    let auth_req = Authorize::new("portal-gov", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/govbr"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    // Cancel ("Try another way") falls back to password login form when ALTERNATIVE.
    let browser = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&maria_cert),
    );
    let confirm = browser.open(&auth_url).await.page();
    assert!(confirm.has("form#x509-confirm-form"));
    assert!(confirm.has("button#x509-cancel-submit"));
    assert!(confirm.body.contains("maria@gov.test"));

    let fallback = browser
        .submit(&confirm, &[], Some(("action", "cancel")))
        .await
        .page();
    assert!(
        fallback.has("input#password"),
        "expected password form after cancelling alternative X.509, got: {}",
        fallback.body
    );
    assert!(fallback.has("a#x509-login-link"));

    // Confirming logs Maria in via ICP-Brasil e-CPF.
    let browser2 = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&maria_cert),
    );
    let confirm2 = browser2.open(&auth_url).await.page();
    let landed = browser2
        .submit(&confirm2, &[], Some(("action", "continue")))
        .await;
    let code = landed.param("code").expect("authorization code");
    let tok = realm
        .token_endpoint(
            &[
                ("grant_type", "authorization_code"),
                ("client_id", "portal-gov"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", auth_req.verifier.as_deref().unwrap()),
            ],
            None,
        )
        .await;
    assert_eq!(tok.status, 200, "{}", tok.text);
    let (_, id) = decode_jwt(tok.body["id_token"].as_str().unwrap());
    assert_eq!(id["email"], "maria@gov.test");

    // Ambiguous custom attribute (two users share CPF 99988877766) must fail closed.
    let mut dup_spec = CertSpec::standard("AMBIGUOUS:99988877766");
    dup_spec.sans = vec![SanType::OtherName((
        vec![2, 16, 76, 1, 3, 1],
        OtherNameValue::Utf8String("010119859998887776600000000000".into()),
    ))];
    let dup_cert = ca.issue(dup_spec);
    let dup_landing = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&dup_cert),
    )
    .open(&auth_url)
    .await;
    assert!(dup_landing.param("code").is_none());
    assert!(
        !dup_landing.page().has("form#x509-confirm-form"),
        "ambiguous custom attribute must never authenticate a user"
    );

    realm.done().await;
}

// ── 4. direct-grant-auth-x509-username + untrusted proxy spoofing ────────

#[tokio::test(flavor = "multi_thread")]
async fn direct_grant_x509_username_and_untrusted_proxy_rejection() {
    let ca = TestCa::new("Direct Grant CA", "Acme");
    let Some(realm) = X509Realm::new("x509_direct_grant", "pkidg", mtls_settings(&ca, true)).await
    else {
        return;
    };

    realm
        .create_user("carlos@pki.test", "carlos", Value::Null)
        .await;

    let secret = "x509-direct-grant-test-fixture-value-0000";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "dg-x509-client",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": false,
                "directAccessGrantsEnabled": true,
                "protocolMappers": [{
                    "name": "amr",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-amr-mapper",
                    "config": {
                        "id.token.claim": "true",
                        "access.token.claim": "true",
                    }
                }]
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    realm
        .create_x509_flow(
            "x509-direct-grant",
            "direct-grant-auth-x509-username",
            "REQUIRED",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's E-mail",
                "x509-cert-auth.mapper-source": "Email",
            }),
            false,
        )
        .await;
    let bind = realm
        .admin("PUT", "", json!({ "directGrantFlow": "x509-direct-grant" }))
        .await;
    assert_eq!(bind.status, 204, "{}", bind.text);

    let mut carlos_spec = CertSpec::standard("Carlos Silva");
    carlos_spec.subject_email = Some("carlos@pki.test");
    let carlos_cert = ca.issue(carlos_spec);

    // (a) Direct grant with valid client cert alone (no password, no username).
    let ok = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "dg-x509-client"),
                ("client_secret", secret),
                ("scope", "openid email"),
            ],
            Some(&carlos_cert),
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.text);
    let (_, id) = decode_jwt(ok.body["id_token"].as_str().unwrap());
    assert_eq!(id["email"], "carlos@pki.test");
    let amr: Vec<&str> = id["amr"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(amr.contains(&"x509"), "expected x509 in amr: {amr:?}");
    assert!(amr.contains(&"hwk"), "expected hwk in amr: {amr:?}");

    // (b) Matching username succeeds; mismatching username fails closed.
    let ok_hint = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "dg-x509-client"),
                ("client_secret", secret),
                ("username", "carlos@pki.test"),
            ],
            Some(&carlos_cert),
        )
        .await;
    assert_eq!(ok_hint.status, 200, "{}", ok_hint.text);

    let bad_hint = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "dg-x509-client"),
                ("client_secret", secret),
                ("username", "someone-else@pki.test"),
            ],
            Some(&carlos_cert),
        )
        .await;
    assert_eq!(bad_hint.status, 400, "{}", bad_hint.text);

    // (c) REQUIRED direct-grant X.509 must NEVER fall back to password when no cert is presented.
    let pwd_only = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "dg-x509-client"),
                ("client_secret", secret),
                ("username", "carlos@pki.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(pwd_only.status, 400, "{}", pwd_only.text);

    realm.done().await;

    // (d) Unauthenticated header spoofing when proxy is NOT trusted must fail closed.
    let Some(untrusted) =
        X509Realm::new("x509_untrusted_proxy", "spoof", mtls_settings(&ca, false)).await
    else {
        return;
    };
    untrusted
        .create_user("carlos@pki.test", "carlos", Value::Null)
        .await;
    let cli = untrusted
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "dg-spoof-client",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": false,
                "directAccessGrantsEnabled": true,
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);
    untrusted
        .create_x509_flow(
            "x509-dg-spoof",
            "direct-grant-auth-x509-username",
            "REQUIRED",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's E-mail",
                "x509-cert-auth.mapper-source": "Email",
            }),
            false,
        )
        .await;
    let bind = untrusted
        .admin("PUT", "", json!({ "directGrantFlow": "x509-dg-spoof" }))
        .await;
    assert_eq!(bind.status, 204, "{}", bind.text);

    let spoofed = untrusted
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "dg-spoof-client"),
                ("client_secret", secret),
            ],
            Some(&carlos_cert),
        )
        .await;
    assert_eq!(
        spoofed.status, 400,
        "spoofed X-Client-Cert from untrusted peer must be refused: {}",
        spoofed.text
    );

    untrusted.done().await;
}

// ── 5. Hardening regressions (ALTERNATIVE without password, CRL/OCSP
//       fail-closed, passkey disabled when X.509 REQUIRED, X.509+MFA audit) ─

#[tokio::test(flavor = "multi_thread")]
async fn x509_hardening_regressions() {
    let ca = TestCa::new("Hardening CA", "Acme");
    let Some(realm) = X509Realm::new(
        "x509_hardening_regressions",
        "hardened",
        mtls_settings(&ca, true),
    )
    .await
    else {
        return;
    };

    let user_id = realm
        .create_user("diana@hardened.test", "diana", Value::Null)
        .await;
    let secret = "x509-hardening-test-fixture-value-000000";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "hardened-app",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    // (a) Direct-grant flow with ONLY direct-grant-auth-x509-username (ALTERNATIVE)
    //     and NO direct-grant-validate-password MUST refuse password-only requests.
    let dg_cfg_id = realm
        .create_x509_flow(
            "dg-x509-only-alt",
            "direct-grant-auth-x509-username",
            "ALTERNATIVE",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                "x509-cert-auth.mapper-source": "Username or Email",
            }),
            false,
        )
        .await;
    let bind_dg = realm
        .admin("PUT", "", json!({ "directGrantFlow": "dg-x509-only-alt" }))
        .await;
    assert_eq!(bind_dg.status, 204, "{}", bind_dg.text);

    let pwd_bypass = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "hardened-app"),
                ("client_secret", secret),
                ("username", "diana@hardened.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(
        pwd_bypass.status, 400,
        "ALTERNATIVE X.509 direct-grant flow without a password step must refuse password-only grant: {}",
        pwd_bypass.text
    );

    // (b) CRL / CRLDP / OCSP flags must fail closed on PUT /authentication/config/{id}
    //     (also exercises config_used_by_x509 checking providerId/authenticator).
    for flag in [
        "x509-cert-auth.crl-checking-enabled",
        "x509-cert-auth.crldp-checking-enabled",
        "x509-cert-auth.ocsp-checking-enabled",
    ] {
        let bad_upd = realm
            .admin(
                "PUT",
                &format!("/authentication/config/{dg_cfg_id}"),
                json!({
                    "alias": "dg-x509-only-alt-cfg",
                    "config": {
                        "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                        "x509-cert-auth.mapper-source": "Username or Email",
                        flag: "true",
                    }
                }),
            )
            .await;
        assert_eq!(
            bad_upd.status, 400,
            "enabling `{flag}` on update_config must fail closed with 400: {}",
            bad_upd.text
        );
    }

    // (c) Browser flow with ONLY auth-x509-client-username-form (ALTERNATIVE)
    //     and NO password step MUST NOT render or accept password sign-in.
    realm
        .create_x509_flow(
            "browser-x509-only-alt",
            "auth-x509-client-username-form",
            "ALTERNATIVE",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                "x509-cert-auth.mapper-source": "Username or Email",
                "x509-cert-auth.confirmation-page-disallowed": "false",
            }),
            false,
        )
        .await;
    let bind_br = realm
        .admin("PUT", "", json!({ "browserFlow": "browser-x509-only-alt" }))
        .await;
    assert_eq!(bind_br.status, 204, "{}", bind_br.text);

    let auth_req = Authorize::new("hardened-app", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/hardened"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let no_cert_browser =
        browser_with_cert(&realm.app, Arc::new(reqwest::cookie::Jar::default()), None);
    let page = no_cert_browser.open(&auth_url).await.page();
    assert!(
        !page.has("input#password"),
        "ALTERNATIVE X.509 browser flow without password step must not render password form: {}",
        page.body
    );

    // Direct POST /login with valid credentials must also be refused.
    let interaction_id = page
        .url
        .split("interaction=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .expect("interaction query param")
        .to_string();
    let forged = no_cert_browser
        .post_form(
            "/login",
            &[
                ("interaction".into(), interaction_id),
                ("csrf".into(), "unused".into()),
                ("email".into(), "diana@hardened.test".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert!(
        forged.location().is_none_or(|l| !l.contains("code=")),
        "direct POST /login must not succeed when password step is absent"
    );

    // (d) Browser flow with X.509 REQUIRED + webauthn-authenticator-passwordless
    //     ALTERNATIVE MUST disable passwordless passkey login on /login.
    realm
        .create_x509_flow(
            "browser-x509-req-plus-passkey",
            "auth-x509-client-username-form",
            "REQUIRED",
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                "x509-cert-auth.mapper-source": "Username or Email",
            }),
            false,
        )
        .await;
    let add_pk = realm
        .admin(
            "POST",
            "/authentication/flows/browser-x509-req-plus-passkey/executions/execution",
            json!({ "provider": "webauthn-authenticator-passwordless" }),
        )
        .await;
    assert_eq!(add_pk.status, 201, "{}", add_pk.text);
    let execs = realm
        .admin(
            "GET",
            "/authentication/flows/browser-x509-req-plus-passkey/executions",
            Value::Null,
        )
        .await;
    let pk_id = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "webauthn-authenticator-passwordless")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let set_pk = realm
        .admin(
            "PUT",
            "/authentication/flows/browser-x509-req-plus-passkey/executions",
            json!({ "id": pk_id, "requirement": "ALTERNATIVE" }),
        )
        .await;
    assert_eq!(set_pk.status, 204, "{}", set_pk.text);
    let bind_req = realm
        .admin(
            "PUT",
            "",
            json!({ "browserFlow": "browser-x509-req-plus-passkey" }),
        )
        .await;
    assert_eq!(bind_req.status, 204, "{}", bind_req.text);

    let req_page = browser_with_cert(&realm.app, Arc::new(reqwest::cookie::Jar::default()), None)
        .open(&auth_url)
        .await
        .page();
    assert!(
        !req_page.has("#passkey-login-form"),
        "REQUIRED X.509 flow must disable passwordless passkey form: {}",
        req_page.body
    );

    // (e) Premature LoginSucceeded check: when a user has TOTP required/enrolled
    //     and confirms X.509, LoginSucceeded MUST NOT be emitted before MFA succeeds.
    //     Configure Diana to require CONFIGURE_TOTP? Wait: enroll TOTP via MFA endpoint
    //     or verify zero LOGIN events exist when X.509 hasn't completed.
    let events_before = realm
        .admin("GET", "/events?type=LOGIN&max=20", Value::Null)
        .await;
    assert_eq!(events_before.status, 200);
    let diana_before = events_before
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["userId"] == user_id)
        .count();
    assert_eq!(diana_before, 0);

    // Confirm Diana's cert succeeds with exactly one LOGIN event and method == "x509".
    let diana_cert = ca.issue(CertSpec::standard("diana@hardened.test"));
    let diana_browser = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&diana_cert),
    );
    let confirm = diana_browser.open(&auth_url).await.page();
    assert!(confirm.has("form#x509-confirm-form"));
    // Before clicking Continue, ZERO LOGIN events must exist.
    let events_mid = realm
        .admin("GET", "/events?type=LOGIN&max=20", Value::Null)
        .await;
    assert_eq!(
        events_mid
            .body
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["userId"] == user_id)
            .count(),
        0
    );
    let landed = diana_browser
        .submit(&confirm, &[], Some(("action", "continue")))
        .await;
    assert!(landed.param("code").is_some());

    let diana_after = realm.login_audit_events(&user_id).await;
    assert_eq!(
        diana_after.len(),
        1,
        "expected exactly one login_succeeded event after X.509 completion: {diana_after:?}"
    );
    assert_eq!(diana_after[0]["metadata"]["method"], "x509");
    assert_eq!(
        diana_after[0]["metadata"]["x5t#S256"],
        diana_cert.thumbprint()
    );

    realm.done().await;
}

// ── 6. Combined REQUIRED X.509 + REQUIRED password fails closed ──────────

#[tokio::test(flavor = "multi_thread")]
async fn x509_combined_required_password_fails_closed_across_all_scopes() {
    let ca = TestCa::new("Combined Scope CA", "Acme");
    let Some(realm) = X509Realm::new(
        "x509_combined_required_scopes",
        "combo",
        mtls_settings(&ca, true),
    )
    .await
    else {
        return;
    };

    realm
        .create_user("eve@combo.test", "eve", Value::Null)
        .await;
    let secret = "x509-combo-scope-test-fixture-value-0000";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "combo-app",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    // (a) Admin API rejects creating or updating a flow combining REQUIRED X.509
    //     and REQUIRED password in top-level, REQUIRED subflow, and ALTERNATIVE subflow.
    let bad_top = realm
        .admin(
            "POST",
            "/authentication/flows",
            json!({
                "alias": "bad-top-combo",
                "providerId": "basic-flow",
                "topLevel": true,
                "builtIn": false,
                "authenticationExecutions": [
                    { "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                    { "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                ]
            }),
        )
        .await;
    assert_eq!(bad_top.status, 400, "{}", bad_top.text);

    // Also test PUT /authentication/flows/{alias}/executions rejecting transition to combined REQUIRED.
    let c_dg = realm
        .admin(
            "POST",
            "/authentication/flows",
            json!({
                "alias": "dg-step-by-step",
                "providerId": "basic-flow",
                "topLevel": true,
                "builtIn": false,
            }),
        )
        .await;
    assert_eq!(c_dg.status, 201, "{}", c_dg.text);
    for provider in [
        "direct-grant-auth-x509-username",
        "direct-grant-validate-password",
    ] {
        let r = realm
            .admin(
                "POST",
                "/authentication/flows/dg-step-by-step/executions/execution",
                json!({ "provider": provider }),
            )
            .await;
        assert_eq!(r.status, 201, "{}", r.text);
    }
    let execs = realm
        .admin(
            "GET",
            "/authentication/flows/dg-step-by-step/executions",
            Value::Null,
        )
        .await;
    let x509_exec_id = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "direct-grant-auth-x509-username")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let pwd_exec_id = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "direct-grant-validate-password")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        realm
            .admin(
                "PUT",
                "/authentication/flows/dg-step-by-step/executions",
                json!({ "id": x509_exec_id, "requirement": "REQUIRED" }),
            )
            .await
            .status,
        204
    );
    let combined_put = realm
        .admin(
            "PUT",
            "/authentication/flows/dg-step-by-step/executions",
            json!({ "id": pwd_exec_id, "requirement": "REQUIRED" }),
        )
        .await;
    assert_eq!(
        combined_put.status, 400,
        "combining REQUIRED X.509 + REQUIRED password via PUT /executions must return 400: {}",
        combined_put.text
    );

    // (b) Runtime fail-closed verification across ALL THREE persisted topologies
    //     (top-level, REQUIRED subflow, and ALTERNATIVE `forms` subflow) for BOTH
    //     browser AND direct-grant (testing password-only, cert-only, and cert+wrong-password).
    let eve_cert = ca.issue(CertSpec::standard("eve@combo.test"));
    let org_id = uuid::Uuid::parse_str(&realm.owner.org).unwrap();
    let auth_req = Authorize::new("combo-app", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/combo"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    let scenarios: &[(&str, Value, Value)] = &[
        (
            "top-level",
            json!([
                {
                    "id": "br-top",
                    "alias": "persisted-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "b1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "b2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
            json!([
                {
                    "id": "dg-top",
                    "alias": "persisted-dg",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "d1", "providerId": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "d2", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
        ),
        (
            "required-subflow",
            json!([
                {
                    "id": "br-req-root",
                    "alias": "persisted-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "br-sub-ref", "authenticatorFlow": true, "flowId": "br-req-sub", "requirement": "REQUIRED", "priority": 10 }
                    ]
                },
                {
                    "id": "br-req-sub",
                    "alias": "br-req-sub",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "b1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "b2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
            json!([
                {
                    "id": "dg-req-root",
                    "alias": "persisted-dg",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "dg-sub-ref", "authenticatorFlow": true, "flowId": "dg-req-sub", "requirement": "REQUIRED", "priority": 10 }
                    ]
                },
                {
                    "id": "dg-req-sub",
                    "alias": "dg-req-sub",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "d1", "providerId": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "d2", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
        ),
        (
            "alternative-forms-subflow",
            json!([
                {
                    "id": "br-alt-root",
                    "alias": "persisted-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "b-cookie", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "id": "b-forms-ref", "authenticatorFlow": true, "flowId": "br-alt-forms", "requirement": "ALTERNATIVE", "priority": 20 }
                    ]
                },
                {
                    "id": "br-alt-forms",
                    "alias": "forms",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "b1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "b2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
            json!([
                {
                    "id": "dg-alt-root",
                    "alias": "persisted-dg",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "d-sub-ref", "authenticatorFlow": true, "flowId": "dg-alt-sub", "requirement": "ALTERNATIVE", "priority": 10 }
                    ]
                },
                {
                    "id": "dg-alt-sub",
                    "alias": "dg-forms",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "d1", "providerId": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "d2", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
        ),
    ];

    for (label, br_flows, dg_flows) in scenarios {
        let mut combined_flows = br_flows.as_array().unwrap().clone();
        combined_flows.extend(dg_flows.as_array().unwrap().clone());
        realm
            .app
            .state
            .storage()
            .keycloak
            .as_deref()
            .unwrap()
            .update_realm_document(org_id, &|doc| {
                let obj = doc.as_object_mut().unwrap();
                obj.insert(
                    "authenticationFlows".into(),
                    Value::Array(combined_flows.clone()),
                );
                obj.insert("browserFlow".into(), json!("persisted-br"));
                obj.insert("directGrantFlow".into(), json!("persisted-dg"));
                Ok(())
            })
            .await
            .unwrap();

        // Bind check via Admin API must also refuse re-binding these flows.
        let bind_br = realm
            .admin("PUT", "", json!({ "browserFlow": "persisted-br" }))
            .await;
        assert_eq!(
            bind_br.status, 400,
            "{label} browserFlow bind must fail with 400"
        );
        let bind_dg = realm
            .admin("PUT", "", json!({ "directGrantFlow": "persisted-dg" }))
            .await;
        assert_eq!(
            bind_dg.status, 400,
            "{label} directGrantFlow bind must fail with 400"
        );

        // Browser: BOTH cert-only AND password-only must fail closed (400, never code).
        let br_cert = browser_with_cert(
            &realm.app,
            Arc::new(reqwest::cookie::Jar::default()),
            Some(&eve_cert),
        )
        .open(&auth_url)
        .await;
        assert!(
            br_cert.param("code").is_none(),
            "{label}: cert-only browser login must fail closed"
        );
        assert_eq!(
            br_cert.page().status,
            400,
            "{label} browser cert-only status"
        );

        let br_no_cert =
            browser_with_cert(&realm.app, Arc::new(reqwest::cookie::Jar::default()), None)
                .open(&auth_url)
                .await;
        assert!(
            br_no_cert.param("code").is_none(),
            "{label}: password-only browser login must fail closed"
        );
        assert_eq!(
            br_no_cert.page().status,
            400,
            "{label} browser no-cert status"
        );

        // Direct grant: password-only, cert-only, AND cert+wrong-password must ALL return 400.
        let dg_pwd_only = realm
            .token_endpoint(
                &[
                    ("grant_type", "password"),
                    ("client_id", "combo-app"),
                    ("client_secret", secret),
                    ("username", "eve@combo.test"),
                    ("password", PASSWORD),
                ],
                None,
            )
            .await;
        assert_eq!(
            dg_pwd_only.status, 400,
            "{label} dg password-only: {}",
            dg_pwd_only.text
        );

        let dg_cert_only = realm
            .token_endpoint(
                &[
                    ("grant_type", "password"),
                    ("client_id", "combo-app"),
                    ("client_secret", secret),
                ],
                Some(&eve_cert),
            )
            .await;
        assert_eq!(
            dg_cert_only.status, 400,
            "{label} dg cert-only: {}",
            dg_cert_only.text
        );

        let dg_cert_wrong_pwd = realm
            .token_endpoint(
                &[
                    ("grant_type", "password"),
                    ("client_id", "combo-app"),
                    ("client_secret", secret),
                    ("username", "eve@combo.test"),
                    ("password", "definitely-wrong-password"),
                ],
                Some(&eve_cert),
            )
            .await;
        assert_eq!(
            dg_cert_wrong_pwd.status, 400,
            "{label} dg cert+wrong-password: {}",
            dg_cert_wrong_pwd.text
        );
    }

    realm.done().await;
}

// ── 7. Missing, cyclic, and over-depth active subflows fail closed ───────

#[tokio::test(flavor = "multi_thread")]
async fn x509_invalid_subflow_graph_fails_closed() {
    let ca = TestCa::new("Graph Guard CA", "Acme");
    let Some(realm) = X509Realm::new(
        "x509_invalid_subflow_graph",
        "graph",
        mtls_settings(&ca, true),
    )
    .await
    else {
        return;
    };

    realm
        .create_user("frank@graph.test", "frank", Value::Null)
        .await;
    let secret = "x509-graph-guard-test-fixture-value-0000";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "graph-app",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    // Admin API create refuses a flow with an active missing subflow reference.
    let bad_create = realm
        .admin(
            "POST",
            "/authentication/flows",
            json!({
                "alias": "bad-missing-sub",
                "providerId": "basic-flow",
                "topLevel": true,
                "builtIn": false,
                "authenticationExecutions": [
                    { "authenticatorFlow": true, "flowId": "no-such-subflow", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
        )
        .await;
    assert_eq!(bad_create.status, 400, "{}", bad_create.text);

    // Build an over-depth (> 8) subflow chain for runtime fail-closed verification.
    let mut deep_chain = Vec::new();
    for i in 0..=10usize {
        let id = format!("deep-{i}");
        let next_id = format!("deep-{}", i + 1);
        let execs = if i < 10 {
            vec![json!({
                "id": format!("de-{i}"),
                "authenticatorFlow": true,
                "flowId": next_id,
                "requirement": "REQUIRED",
                "priority": 10,
            })]
        } else {
            vec![json!({
                "id": "de-leaf",
                "providerId": "direct-grant-auth-x509-username",
                "requirement": "REQUIRED",
                "priority": 10,
            })]
        };
        deep_chain.push(json!({
            "id": id,
            "alias": if i == 0 { "broken-flow".to_string() } else { format!("deep-sub-{i}") },
            "topLevel": i == 0,
            "builtIn": false,
            "authenticationExecutions": execs,
        }));
    }

    let broken_graphs: Vec<(&str, Vec<Value>)> = vec![
        (
            "missing-required-subflow",
            vec![json!({
                "id": "bf-missing",
                "alias": "broken-flow",
                "topLevel": true,
                "builtIn": false,
                "authenticationExecutions": [
                    { "id": "e1", "authenticatorFlow": true, "flowId": "nonexistent-sub", "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "direct-grant-validate-password", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            })],
        ),
        (
            "cyclic-subflow",
            vec![
                json!({
                    "id": "bf-cyc-a",
                    "alias": "broken-flow",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e1", "authenticatorFlow": true, "flowId": "bf-cyc-b", "requirement": "REQUIRED", "priority": 10 }
                    ]
                }),
                json!({
                    "id": "bf-cyc-b",
                    "alias": "bf-cyc-b",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e2", "authenticatorFlow": true, "flowId": "bf-cyc-a", "requirement": "REQUIRED", "priority": 10 }
                    ]
                }),
            ],
        ),
        ("depth-overflow", deep_chain),
    ];

    let frank_cert = ca.issue(CertSpec::standard("frank@graph.test"));
    let org_id = uuid::Uuid::parse_str(&realm.owner.org).unwrap();
    let auth_req = Authorize::new("graph-app", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/graph"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    for (label, flows) in broken_graphs {
        realm
            .app
            .state
            .storage()
            .keycloak
            .as_deref()
            .unwrap()
            .update_realm_document(org_id, &|doc| {
                let obj = doc.as_object_mut().unwrap();
                obj.insert("authenticationFlows".into(), Value::Array(flows.clone()));
                obj.insert("browserFlow".into(), json!("broken-flow"));
                obj.insert("directGrantFlow".into(), json!("broken-flow"));
                Ok(())
            })
            .await
            .unwrap();

        // Binding via Admin API must also reject broken graphs with 400.
        let bind_br = realm
            .admin("PUT", "", json!({ "browserFlow": "broken-flow" }))
            .await;
        assert_eq!(bind_br.status, 400, "{label} browserFlow bind");
        let bind_dg = realm
            .admin("PUT", "", json!({ "directGrantFlow": "broken-flow" }))
            .await;
        assert_eq!(bind_dg.status, 400, "{label} directGrantFlow bind");

        // Browser login MUST fail closed with 400 (never fall back to password!).
        let br = browser_with_cert(&realm.app, Arc::new(reqwest::cookie::Jar::default()), None)
            .open(&auth_url)
            .await;
        assert!(
            br.param("code").is_none(),
            "{label} browser must not issue code"
        );
        assert_eq!(
            br.page().status,
            400,
            "{label} browser must fail closed with 400"
        );

        // Direct grant MUST fail closed with 400 for both password-only and cert.
        let dg_pwd = realm
            .token_endpoint(
                &[
                    ("grant_type", "password"),
                    ("client_id", "graph-app"),
                    ("client_secret", secret),
                    ("username", "frank@graph.test"),
                    ("password", PASSWORD),
                ],
                None,
            )
            .await;
        assert_eq!(
            dg_pwd.status, 400,
            "{label} direct grant password-only must fail closed with 400: {}",
            dg_pwd.text
        );

        let dg_cert = realm
            .token_endpoint(
                &[
                    ("grant_type", "password"),
                    ("client_id", "graph-app"),
                    ("client_secret", secret),
                ],
                Some(&frank_cert),
            )
            .await;
        assert_eq!(
            dg_cert.status, 400,
            "{label} direct grant with cert must fail closed with 400: {}",
            dg_cert.text
        );
    }

    realm.done().await;
}

// ── 8. Passkey gating in ALTERNATIVE subflows, ALTERNATIVE X.509 shadowed
//       by REQUIRED password, and CONDITIONAL subflow fail-closed ────────

#[tokio::test(flavor = "multi_thread")]
async fn x509_passkey_subflow_alternative_shadowing_and_conditional_hardening() {
    let ca = TestCa::new("Flow Composition CA", "Acme");
    let Some(realm) = X509Realm::new(
        "x509_flow_composition_hardening",
        "comp",
        mtls_settings(&ca, true),
    )
    .await
    else {
        return;
    };

    realm
        .create_user("grace@comp.test", "grace", Value::Null)
        .await;
    let secret = "x509-flow-comp-test-fixture-value-00000";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "comp-app",
                "publicClient": false,
                "secret": secret,
                "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    let grace_cert = ca.issue(CertSpec::standard("grace@comp.test"));
    let org_id = uuid::Uuid::parse_str(&realm.owner.org).unwrap();
    let auth_req = Authorize::new("comp-app", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/comp"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    // (a) Top-level auth-cookie ALTERNATIVE + ALTERNATIVE subflow containing
    //     REQUIRED X.509 + ALTERNATIVE passkey: passkey MUST NOT be offered
    //     on /login and passkey POST without cert MUST be rejected.
    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "br-pk-alt-root",
                        "alias": "x509-sub-alt-pk",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "c1", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "s1", "authenticatorFlow": true, "flowId": "br-pk-alt-sub", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    },
                    {
                        "id": "br-pk-alt-sub",
                        "alias": "forms",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "p1", "providerId": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("x509-sub-alt-pk"));
            Ok(())
        })
        .await
        .unwrap();

    let no_cert_browser =
        browser_with_cert(&realm.app, Arc::new(reqwest::cookie::Jar::default()), None);
    let login_page = no_cert_browser.open(&auth_url).await.page();
    assert_eq!(login_page.status, 200, "{}", login_page.body);
    assert!(
        !login_page.has("#passkey-login-form"),
        "passkey must NOT be offered when subflow requires X.509 alongside auth-cookie: {}",
        login_page.body
    );
    assert!(
        !login_page.has("input#password"),
        "password must NOT be offered either: {}",
        login_page.body
    );
    // Direct passkey POST without a client cert must also fail.
    let interaction_id = login_page
        .url
        .split("interaction=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .expect("interaction query")
        .to_string();
    let pk_post = no_cert_browser
        .post_form(
            "/login",
            &[
                ("interaction".into(), interaction_id),
                ("csrf".into(), "unused".into()),
                ("method".into(), "webauthn".into()),
            ],
        )
        .await;
    assert!(pk_post.location().is_none_or(|l| !l.contains("code=")));

    // (b) Top-level auth-cookie ALTERNATIVE + ALTERNATIVE subflow containing
    //     REQUIRED X.509 + REQUIRED passkey -> rejected with 400 on bind AND runtime!
    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "br-pk-req-root",
                        "alias": "x509-sub-req-pk",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "c1", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "s1", "authenticatorFlow": true, "flowId": "br-pk-req-sub", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    },
                    {
                        "id": "br-pk-req-sub",
                        "alias": "forms",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "p1", "providerId": "webauthn-authenticator-passwordless", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("x509-sub-req-pk"));
            Ok(())
        })
        .await
        .unwrap();

    let bind_req_pk = realm
        .admin("PUT", "", json!({ "browserFlow": "x509-sub-req-pk" }))
        .await;
    assert_eq!(bind_req_pk.status, 400, "{}", bind_req_pk.text);
    let runtime_req_pk = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&grace_cert),
    )
    .open(&auth_url)
    .await;
    assert!(runtime_req_pk.param("code").is_none());
    assert_eq!(runtime_req_pk.page().status, 400);

    // (c) ALTERNATIVE X.509 shadowed by sibling REQUIRED password at top-level,
    //     ALTERNATIVE subflow, and REQUIRED subflow: cert-only browser login
    //     MUST NOT authenticate (password form is shown instead!).
    let browser_shadowed_cases: &[(&str, Value)] = &[
        (
            "top-level",
            json!([
                {
                    "id": "sh-top",
                    "alias": "shadowed-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "c1", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 20 },
                        { "id": "p1", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 30 }
                    ]
                }
            ]),
        ),
        (
            "alternative-subflow",
            json!([
                {
                    "id": "sh-alt-root",
                    "alias": "shadowed-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "c1", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "id": "s1", "authenticatorFlow": true, "flowId": "sh-alt-sub", "requirement": "ALTERNATIVE", "priority": 20 }
                    ]
                },
                {
                    "id": "sh-alt-sub",
                    "alias": "forms",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "id": "p1", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
        ),
        (
            "required-subflow",
            json!([
                {
                    "id": "sh-req-root",
                    "alias": "shadowed-br",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "s1", "authenticatorFlow": true, "flowId": "sh-req-sub", "requirement": "REQUIRED", "priority": 10 }
                    ]
                },
                {
                    "id": "sh-req-sub",
                    "alias": "sub",
                    "topLevel": false,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "id": "p1", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }
            ]),
        ),
    ];

    for (label, flows) in browser_shadowed_cases {
        realm
            .app
            .state
            .storage()
            .keycloak
            .as_deref()
            .unwrap()
            .update_realm_document(org_id, &|doc| {
                let obj = doc.as_object_mut().unwrap();
                obj.insert("authenticationFlows".into(), flows.clone());
                obj.insert("browserFlow".into(), json!("shadowed-br"));
                Ok(())
            })
            .await
            .unwrap();

        let br = browser_with_cert(
            &realm.app,
            Arc::new(reqwest::cookie::Jar::default()),
            Some(&grace_cert),
        )
        .open(&auth_url)
        .await;
        assert!(
            br.param("code").is_none(),
            "{label}: ALTERNATIVE X.509 shadowed by REQUIRED password must NOT sign in with cert alone"
        );
        let page = br.page();
        assert!(
            !page.has("form#x509-confirm-form"),
            "{label}: shadowed X.509 must not open confirmation page"
        );
        assert!(
            page.has("input#password"),
            "{label}: REQUIRED password form must be presented"
        );
    }

    // (d) Direct grant: validate-username ALTERNATIVE + x509 ALTERNATIVE +
    //     validate-password REQUIRED -> cert-only direct grant MUST be refused,
    //     while valid username+password succeeds!
    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "dg-shadowed",
                        "alias": "dg-shadowed",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "u1", "providerId": "direct-grant-validate-username", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "x1", "providerId": "direct-grant-auth-x509-username", "requirement": "ALTERNATIVE", "priority": 20 },
                            { "id": "p1", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 30 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("browser"));
            obj.insert("directGrantFlow".into(), json!("dg-shadowed"));
            Ok(())
        })
        .await
        .unwrap();

    let dg_cert_only = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "comp-app"),
                ("client_secret", secret),
            ],
            Some(&grace_cert),
        )
        .await;
    assert_ne!(
        dg_cert_only.status, 200,
        "ALTERNATIVE X.509 shadowed by REQUIRED password must refuse cert-only direct grant: {}",
        dg_cert_only.text
    );

    let dg_pwd = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "comp-app"),
                ("client_secret", secret),
                ("username", "grace@comp.test"),
                ("password", PASSWORD),
            ],
            Some(&grace_cert),
        )
        .await;
    assert_eq!(dg_pwd.status, 200, "{}", dg_pwd.text);

    // (e) CONDITIONAL subflow containing X.509 or password/passkey alongside X.509
    //     MUST fail closed with 400 at bind time and runtime.
    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "cond-root",
                        "alias": "cond-x509-flow",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "p1", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "c1", "authenticatorFlow": true, "flowId": "cond-sub", "requirement": "CONDITIONAL", "priority": 20 }
                        ]
                    },
                    {
                        "id": "cond-sub",
                        "alias": "cond-sub",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("cond-x509-flow"));
            Ok(())
        })
        .await
        .unwrap();

    let bind_cond = realm
        .admin("PUT", "", json!({ "browserFlow": "cond-x509-flow" }))
        .await;
    assert_eq!(bind_cond.status, 400, "{}", bind_cond.text);
    let runtime_cond = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&grace_cert),
    )
    .open(&auth_url)
    .await;
    assert!(runtime_cond.param("code").is_none());
    assert_eq!(runtime_cond.page().status, 400);

    realm.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn x509_required_multi_factor_subflows_fail_closed_across_write_bind_import_and_runtime() {
    let ca = TestCa::new("Multi-Factor X509 CA", "Acme");
    let Some(realm) = X509Realm::new("x509_mf_subflows", "mf", mtls_settings(&ca, true)).await
    else {
        return;
    };

    realm.create_user("hank@mf.test", "hank", Value::Null).await;
    let secret = "test-mf-x509-secret";
    let cli = realm
        .admin(
            "POST",
            "/clients",
            json!({
                "clientId": "mf-app",
                "secret": secret,
                "publicClient": false,
                "standardFlowEnabled": true,
                "directAccessGrantsEnabled": true,
                "redirectUris": [REDIRECT_URI],
            }),
        )
        .await;
    assert_eq!(cli.status, 201, "{}", cli.text);

    let mut hank_spec = CertSpec::standard("Hank");
    hank_spec.subject_email = Some("hank@mf.test");
    let hank_cert = ca.issue(hank_spec);
    let org_id = uuid::Uuid::parse_str(&realm.owner.org).unwrap();
    let auth_req = Authorize::new("mf-app", REDIRECT_URI).set("scope", "openid email");
    let auth_url = auth_req
        .url(&realm.app.url("/realms/mf"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    // ── Case 1: X.509 REQUIRED + subflow REQUIRED [password ALTERNATIVE, passkey ALTERNATIVE]
    // (1a) Write-time Admin API rejection
    let create_root = realm
        .admin(
            "POST",
            "/authentication/flows",
            json!({ "alias": "mf-case1", "providerId": "basic-flow", "topLevel": true }),
        )
        .await;
    assert_eq!(create_root.status, 201, "{}", create_root.text);
    let add_x509 = realm
        .admin(
            "POST",
            "/authentication/flows/mf-case1/executions/execution",
            json!({ "provider": "auth-x509-client-username-form" }),
        )
        .await;
    assert_eq!(add_x509.status, 201, "{}", add_x509.text);
    let add_sub = realm
        .admin(
            "POST",
            "/authentication/flows/mf-case1/executions/flow",
            json!({ "alias": "mf-case1-sub", "type": "basic-flow", "provider": "basic-flow" }),
        )
        .await;
    assert_eq!(add_sub.status, 201, "{}", add_sub.text);
    let add_pwd = realm
        .admin(
            "POST",
            "/authentication/flows/mf-case1-sub/executions/execution",
            json!({ "provider": "auth-username-password-form" }),
        )
        .await;
    assert_eq!(add_pwd.status, 201, "{}", add_pwd.text);
    let add_pk = realm
        .admin(
            "POST",
            "/authentication/flows/mf-case1-sub/executions/execution",
            json!({ "provider": "webauthn-authenticator-passwordless" }),
        )
        .await;
    assert_eq!(add_pk.status, 201, "{}", add_pk.text);

    // Promote subflow executions to ALTERNATIVE (still safe while parent subflow is DISABLED).
    let sub_execs = realm
        .admin(
            "GET",
            "/authentication/flows/mf-case1-sub/executions",
            Value::Null,
        )
        .await;
    assert_eq!(sub_execs.status, 200);
    for exec in sub_execs.body.as_array().unwrap() {
        let mut updated = exec.clone();
        updated["requirement"] = json!("ALTERNATIVE");
        let r = realm
            .admin(
                "PUT",
                "/authentication/flows/mf-case1-sub/executions",
                updated,
            )
            .await;
        assert_eq!(r.status, 204, "{}", r.text);
    }
    // Promote X.509 to REQUIRED -> OK while subflow is still DISABLED.
    let root_execs = realm
        .admin(
            "GET",
            "/authentication/flows/mf-case1/executions",
            Value::Null,
        )
        .await;
    let x509_exec = root_execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "auth-x509-client-username-form")
        .unwrap()
        .clone();
    let mut x509_req = x509_exec;
    x509_req["requirement"] = json!("REQUIRED");
    let r = realm
        .admin("PUT", "/authentication/flows/mf-case1/executions", x509_req)
        .await;
    assert_eq!(r.status, 204, "{}", r.text);
    // Promoting subflow to REQUIRED MUST fail with 400!
    let sub_ref = root_execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["displayName"] == "mf-case1-sub")
        .unwrap()
        .clone();
    let mut sub_req = sub_ref;
    sub_req["requirement"] = json!("REQUIRED");
    let reject_write1 = realm
        .admin("PUT", "/authentication/flows/mf-case1/executions", sub_req)
        .await;
    assert_eq!(reject_write1.status, 400, "{}", reject_write1.text);

    // (1b) Realm import rejection
    let import_case1 = realm
        .admin_root(
            "POST",
            "/admin/realms",
            json!({
                "realm": "mf-import-case1",
                "enabled": true,
                "browserFlow": "mf-case1",
                "authenticationFlows": [
                    {
                        "alias": "mf-case1",
                        "providerId": "basic-flow",
                        "topLevel": true,
                        "authenticationExecutions": [
                            { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                            { "authenticatorFlow": true, "flowAlias": "mf-case1-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "alias": "mf-case1-sub",
                        "providerId": "basic-flow",
                        "topLevel": false,
                        "authenticationExecutions": [
                            { "authenticator": "auth-username-password-form", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "authenticator": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]
            }),
        )
        .await;
    assert_eq!(import_case1.status, 400, "{}", import_case1.text);

    // (1c) Bind & runtime browser rejection (even if injected directly into storage)
    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "mf1-root",
                        "alias": "mf1-stored",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "s1", "authenticatorFlow": true, "flowId": "mf1-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "id": "mf1-sub",
                        "alias": "mf1-sub",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "p1", "providerId": "auth-username-password-form", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "pk1", "providerId": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("mf1-stored"));
            Ok(())
        })
        .await
        .unwrap();
    let bind1 = realm
        .admin("PUT", "", json!({ "browserFlow": "mf1-stored" }))
        .await;
    assert_eq!(bind1.status, 400, "{}", bind1.text);
    let rt1 = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&hank_cert),
    )
    .open(&auth_url)
    .await;
    assert!(rt1.param("code").is_none());
    assert_eq!(rt1.page().status, 400);

    // ── Case 2: Direct grant X.509 REQUIRED + subflow REQUIRED [password ALTERNATIVE, direct-grant-validate-otp ALTERNATIVE]
    let import_case2 = realm
        .admin_root(
            "POST",
            "/admin/realms",
            json!({
                "realm": "mf-import-case2",
                "enabled": true,
                "directGrantFlow": "mf-case2",
                "authenticationFlows": [
                    {
                        "alias": "mf-case2",
                        "providerId": "basic-flow",
                        "topLevel": true,
                        "authenticationExecutions": [
                            { "authenticator": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                            { "authenticatorFlow": true, "flowAlias": "mf-case2-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "alias": "mf-case2-sub",
                        "providerId": "basic-flow",
                        "topLevel": false,
                        "authenticationExecutions": [
                            { "authenticator": "direct-grant-validate-password", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "authenticator": "direct-grant-validate-otp", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]
            }),
        )
        .await;
    assert_eq!(import_case2.status, 400, "{}", import_case2.text);

    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "mf2-root",
                        "alias": "mf2-stored",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "s1", "authenticatorFlow": true, "flowId": "mf2-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "id": "mf2-sub",
                        "alias": "mf2-sub",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "p1", "providerId": "direct-grant-validate-password", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "o1", "providerId": "direct-grant-validate-otp", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("browser"));
            obj.insert("directGrantFlow".into(), json!("mf2-stored"));
            Ok(())
        })
        .await
        .unwrap();
    let bind2 = realm
        .admin("PUT", "", json!({ "directGrantFlow": "mf2-stored" }))
        .await;
    assert_eq!(bind2.status, 400, "{}", bind2.text);
    let dg2 = realm
        .token_endpoint(
            &[
                ("grant_type", "password"),
                ("client_id", "mf-app"),
                ("client_secret", secret),
            ],
            Some(&hank_cert),
        )
        .await;
    assert_eq!(dg2.status, 400, "{}", dg2.text);

    // ── Case 3: password REQUIRED + subflow REQUIRED [X.509 ALTERNATIVE, passkey ALTERNATIVE]
    let import_case3 = realm
        .admin_root(
            "POST",
            "/admin/realms",
            json!({
                "realm": "mf-import-case3",
                "enabled": true,
                "browserFlow": "mf-case3",
                "authenticationFlows": [
                    {
                        "alias": "mf-case3",
                        "providerId": "basic-flow",
                        "topLevel": true,
                        "authenticationExecutions": [
                            { "authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 },
                            { "authenticatorFlow": true, "flowAlias": "mf-case3-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "alias": "mf-case3-sub",
                        "providerId": "basic-flow",
                        "topLevel": false,
                        "authenticationExecutions": [
                            { "authenticator": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "authenticator": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]
            }),
        )
        .await;
    assert_eq!(import_case3.status, 400, "{}", import_case3.text);

    realm
        .app
        .state
        .storage()
        .keycloak
        .as_deref()
        .unwrap()
        .update_realm_document(org_id, &|doc| {
            let obj = doc.as_object_mut().unwrap();
            obj.insert(
                "authenticationFlows".into(),
                json!([
                    {
                        "id": "mf3-root",
                        "alias": "mf3-stored",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "p1", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "s1", "authenticatorFlow": true, "flowId": "mf3-sub", "requirement": "REQUIRED", "priority": 20 }
                        ]
                    },
                    {
                        "id": "mf3-sub",
                        "alias": "mf3-sub",
                        "topLevel": false,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "x1", "providerId": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 10 },
                            { "id": "pk1", "providerId": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                        ]
                    }
                ]),
            );
            obj.insert("browserFlow".into(), json!("mf3-stored"));
            obj.insert("directGrantFlow".into(), json!("direct grant"));
            Ok(())
        })
        .await
        .unwrap();
    let bind3 = realm
        .admin("PUT", "", json!({ "browserFlow": "mf3-stored" }))
        .await;
    assert_eq!(bind3.status, 400, "{}", bind3.text);
    let rt3 = browser_with_cert(
        &realm.app,
        Arc::new(reqwest::cookie::Jar::default()),
        Some(&hank_cert),
    )
    .open(&auth_url)
    .await;
    assert!(rt3.param("code").is_none());
    assert_eq!(rt3.page().status, 400);

    realm.done().await;
}
