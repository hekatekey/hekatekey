//! A Keycloak realm with SAML clients, and the Service Providers behind
//! them.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::saml::logout::{
    build_logout_request, build_logout_response, LogoutRequestParams, LogoutStatus, SamlMessage,
};
use hekatekey_identity::saml::xmldsig::{cert_pem_to_base64_body, sign_enveloped_xml};
use hekatekey_identity::saml::{
    build_authn_request, build_self_signed_cert, encode_post_binding, encode_redirect_binding,
    generate_saml_id, parse_idp_metadata, validate_saml_response, AuthnRequestParams,
    ParsedIdpMetadata, SamlResponseValidationParams, SamlSigningAlgorithm, SamlXmlSigner,
    ValidatedSamlAssertion, DEFAULT_SAML_CLOCK_SKEW_SECONDS, NAMEID_FORMAT_UNSPECIFIED,
};
use hekatekey_identity::signing_key::{
    generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
    SigningAlgorithm,
};
use serde_json::{json, Value};

use super::oidc::{signup, Browser, Page, User, PASSWORD};
use super::scim::{send, Resp};
use super::tls::TestHttps;
use super::{database, spawn, spawn_with_outbound, App, TestDb};

pub const ENDPOINT: &str = "/realms/acme/protocol/saml";
pub const CLIENTS: &str = "/admin/realms/acme/clients";

/// An ECDSA key of a Service Provider's (or identity provider's) own.
pub fn signer(cn: &str) -> Arc<SamlXmlSigner> {
    let kek = KeyEncryptionKey::from_bytes(&[0x42; 32]).unwrap();
    let alg = SigningAlgorithm::Es256;
    let key = generate_signing_key_for(alg, &kek).unwrap();
    let ring = KeyEncryptionKeyRing::new(kek);
    let pkcs8 = open_private_key(&ring, &key.kid, &key.sealed_private).unwrap();
    let cert = build_self_signed_cert(&pkcs8, alg, cn, Utc::now(), &key.kid).unwrap();
    let alg = SamlSigningAlgorithm::EcdsaSha256;
    Arc::new(SamlXmlSigner::from_pkcs8_and_cert(alg, &pkcs8, &cert).unwrap())
}

/// `xml` over the HTTP-Redirect binding, signed (SAML Bindings §3.4.4.1).
pub fn signed_redirect(url: &str, xml: &str, relay: Option<&str>, key: &SamlXmlSigner) -> String {
    let encode = |raw: &str| form_urlencoded::byte_serialize(raw.as_bytes()).collect::<String>();
    let unsigned = encode_redirect_binding(url, xml, relay).unwrap();
    let signed = format!("{unsigned}&SigAlg={}", encode(key.algorithm().uri()));
    let (_, query) = signed.split_once('?').unwrap();
    let signature = STANDARD.encode(key.sign_bytes(query.as_bytes()).unwrap());
    format!("{signed}&Signature={}", encode(&signature))
}

/// A Service Provider: `https://{name}.test`, which signs what it sends.
#[derive(Clone)]
pub struct Sp {
    pub entity_id: String,
    pub key: Arc<SamlXmlSigner>,
}

impl Sp {
    pub fn new(name: &str) -> Self {
        Sp {
            entity_id: format!("https://{name}.test"),
            key: signer(name),
        }
    }

    pub fn acs(&self) -> String {
        format!("{}/acs", self.entity_id)
    }

    pub fn slo(&self) -> String {
        format!("{}/slo", self.entity_id)
    }

    /// Its Keycloak representation, `attributes` over the usual ones.
    pub fn client(&self, attributes: Value) -> Value {
        let mut client = json!({
            "clientId": self.entity_id,
            "protocol": "saml",
            "attributes": {
                "saml.signing.certificate": cert_pem_to_base64_body(self.key.cert_pem()).unwrap(),
                "saml_assertion_consumer_url_post": self.acs(),
                "saml_single_logout_service_url_post": self.slo(),
            }
        });
        for (name, value) in attributes.as_object().unwrap() {
            client["attributes"][name] = value.clone();
        }
        client
    }

    /// An `AuthnRequest` and its id.
    pub fn authn(&self, app: &App, issued: DateTime<Utc>, format: &str) -> (String, String) {
        let id = generate_saml_id();
        let xml = build_authn_request(&AuthnRequestParams {
            id: &id,
            issue_instant: issued,
            destination: &app.url(ENDPOINT),
            acs_url: &self.acs(),
            sp_entity_id: &self.entity_id,
            name_id_format: format,
            force_authn: false,
        });
        (id, xml)
    }

    /// The realm's endpoint with `xml` signed in the query.
    pub fn redirect(&self, app: &App, xml: &str, relay: Option<&str>) -> String {
        signed_redirect(&app.url(ENDPOINT), xml, relay, &self.key)
    }

    /// The form fields with `xml` signed inside.
    pub fn post(&self, id: &str, xml: &str) -> Vec<(String, String)> {
        let signed = sign_enveloped_xml(xml, id, &self.key).unwrap();
        vec![("SAMLRequest".into(), encode_post_binding(&signed))]
    }

    pub fn logout_request(&self, app: &App, name_id: &str, index: &str) -> SamlMessage {
        self.logout_request_at(app, name_id, index, Utc::now())
    }

    pub fn logout_request_at(
        &self,
        app: &App,
        name_id: &str,
        index: &str,
        now: DateTime<Utc>,
    ) -> SamlMessage {
        build_logout_request(&LogoutRequestParams {
            id: &generate_saml_id(),
            idp_entity_id: &self.entity_id,
            destination: &app.url(ENDPOINT),
            name_id,
            name_id_format: NAMEID_FORMAT_UNSPECIFIED,
            session_index: index,
            now,
            ttl: Duration::minutes(5),
        })
    }

    /// Its answer to the logout request `id`.
    pub fn logout_response(&self, app: &App, id: &str, partial: bool) -> SamlMessage {
        let to = app.url(ENDPOINT);
        let status = if partial {
            LogoutStatus::Partial
        } else {
            LogoutStatus::Success
        };
        build_logout_response(&self.entity_id, &to, id, status, Utc::now())
    }
}

/// The realm `acme`, administered with its owner's token.
pub struct SamlRealm {
    pub app: App,
    /// For the test files that still use SQL.
    pub pool: sqlx::PgPool,
    pub db: TestDb,
    pub owner: User,
    pub token: String,
}

impl SamlRealm {
    pub async fn new(label: &str) -> Option<Self> {
        Self::reaching(label, None).await
    }

    /// The realm of a deployment that connects to `server`, if any.
    pub async fn reaching(label: &str, server: Option<&TestHttps>) -> Option<Self> {
        let db = database(label).await?;
        let app = match server {
            Some(server) => spawn_with_outbound(&db, json!({}), server.outbound()).await,
            None => spawn(&db, json!({})).await,
        };
        Some(Self::on(app, db).await)
    }

    /// The realm on a server of the test's own.
    pub async fn on(app: App, db: TestDb) -> Self {
        let owner = signup(&app, "owner@acme.test", "Acme").await;
        let slug = app.url("/organizations/current/slug");
        let named = send(owner.api.put(slug).json(&json!({ "slug": "acme" }))).await;
        assert_eq!(named.status, 200, "{}", named.text);
        let token = send(owner.api.post(app.url("/auth/token"))).await;
        SamlRealm {
            token: token.body["access_token"].as_str().unwrap().to_string(),
            app,
            pool: db.pool(),
            db,
            owner,
        }
    }

    pub async fn finish(self) {
        self.db.cleanup().await;
    }

    /// The Admin API at `path`.
    pub async fn call(&self, method: &str, path: &str, body: Value) -> Resp {
        let http = reqwest::Client::new();
        let request = http.request(method.parse().unwrap(), self.app.url(path));
        send(request.bearer_auth(&self.token).json(&body)).await
    }

    /// Create a client; its path.
    pub async fn client(&self, body: Value) -> String {
        let created = self.call("POST", CLIENTS, body).await;
        assert_eq!(created.status, 201, "{}", created.text);
        let location = created.header("location").unwrap();
        format!("{CLIENTS}/{}", location.rsplit('/').next().unwrap())
    }

    pub async fn put(&self, path: &str, body: Value) {
        let updated = self.call("PUT", path, body).await;
        assert_eq!(updated.status, 204, "{}", updated.text);
    }

    pub async fn descriptor(&self) -> ParsedIdpMetadata {
        let page = Browser::new(&self.app)
            .get(&format!("{ENDPOINT}/descriptor"))
            .await;
        assert_eq!(page.status, 200, "{}", page.body);
        parse_idp_metadata(&page.body).unwrap()
    }

    /// The assertion `page` posts to `sp`, checked as `sp` would.
    pub async fn assertion(
        &self,
        page: &Page,
        sp: &Sp,
        request: Option<&str>,
    ) -> ValidatedSamlAssertion {
        assert_eq!(page.status, 200, "{}", page.body);
        assert_eq!(page.attr("form", "action"), Some(sp.acs()), "{}", page.body);
        let idp = self.descriptor().await;
        validate_saml_response(
            &page.attr("input[name=SAMLResponse]", "value").unwrap(),
            &SamlResponseValidationParams {
                idp_entity_id: &idp.entity_id,
                idp_x509_certs_pem: &idp.x509_certs_pem,
                sp_entity_id: &sp.entity_id,
                acs_url: &sp.acs(),
                expected_in_response_to: request,
                require_in_response_to: request.is_some(),
                want_assertions_signed: false,
                now: Utc::now(),
                clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
            },
        )
        .unwrap()
    }

    /// Sign the owner in to `sp`, asking for a `NameID` of `format`.
    pub async fn sign_in_as(
        &self,
        browser: &Browser,
        sp: &Sp,
        format: &str,
    ) -> ValidatedSamlAssertion {
        let (id, xml) = sp.authn(&self.app, Utc::now(), format);
        let url = sp.redirect(&self.app, &xml, None);
        let mut page = browser.open(&url).await.page();
        if page.has("input[name=password]") {
            let landing = browser.login(&page, &self.owner.email, PASSWORD).await;
            page = landing.page();
        }
        self.assertion(&page, sp, Some(&id)).await
    }

    pub async fn sign_in(&self, browser: &Browser, sp: &Sp) -> ValidatedSamlAssertion {
        self.sign_in_as(browser, sp, NAMEID_FORMAT_UNSPECIFIED)
            .await
    }

    /// Whether `browser` is still signed in.
    pub async fn signed_in(&self, browser: &Browser) -> bool {
        browser.get("/auth/me").await.status == 200
    }
}

/// The XML of the message field `field` of a posting page.
pub fn posted(page: &Page, field: &str) -> String {
    let value = page
        .attr(&format!("input[name={field}]"), "value")
        .unwrap_or_else(|| panic!("no {field}: {}", page.body));
    String::from_utf8(STANDARD.decode(value).unwrap()).unwrap()
}
