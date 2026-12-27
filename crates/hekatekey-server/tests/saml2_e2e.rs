//! Full HTTP end-to-end tests for SAML 2.0 Web SSO over live `hekatekey-server` + PostgreSQL:
//! - Admin CRUD for SAML IdPs (`/organizations/current/saml/providers`, including metadata XML import)
//!   and SAML SP clients (`/organizations/current/saml/clients`)
//! - Phase 1 (SP): `GET /saml/{org}/metadata`, `GET /saml/{org}/{alias}/login`,
//!   `POST /saml/{org}/{alias}/acs` (validates signed assertion, JIT-provisions user, sets
//!   `HttpOnly SameSite=Lax` cookie, verifies `/auth/me`, logs audit event, rejects replay & XSW!)
//! - Phase 2 (IdP): `GET /saml/{org}/idp/metadata`, `GET /realms/{realm}/protocol/saml/descriptor`,
//!   `GET/POST /saml/{org}/idp/sso` & `GET/POST /realms/{realm}/protocol/saml` issuing a signed
//!   SAML 2.0 Response in an auto-submit form with Zero-JS fallback + strict CSP, verified
//!   cryptographically against the published IdP metadata certificate!

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEvent;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::saml::xmldsig::sign_enveloped_xml;
use hekatekey_identity::saml::{
    build_authn_request, build_self_signed_cert, build_signed_saml_response, encode_post_binding,
    encode_redirect_binding, generate_idp_metadata, generate_saml_id, parse_authn_request_redirect,
    parse_idp_metadata, validate_saml_response, AuthnRequestParams, SamlError,
    SamlResponseBuildParams, SamlResponseValidationParams, SamlSigningAlgorithm, SamlXmlSigner,
    UpdateSamlServiceProvider, ValidatedSamlAssertion, AUTHN_CONTEXT_MFA, AUTHN_CONTEXT_PASSWORD,
    AUTHN_CONTEXT_PASSWORD_PROTECTED, DEFAULT_SAML_CLOCK_SKEW_SECONDS, NAMEID_FORMAT_EMAIL,
    STATUS_INVALID_NAME_ID_POLICY, STATUS_NO_AUTHN_CONTEXT, STATUS_NO_PASSIVE,
    STATUS_REQUEST_DENIED, STATUS_RESPONDER,
};
use hekatekey_identity::signing_key::{
    generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
    SigningAlgorithm,
};
use hekatekey_server::testing::oidc::{
    make_operator, set_organization, signup, Browser, Page, User,
};
use hekatekey_server::testing::scim::provision;
use hekatekey_server::testing::{database, spawn, App, Record, Stored as _, TestDb};
use hekatekey_server::{router, HekatekeyState};
use reqwest::header::SET_COOKIE;
use serde_json::{json, Value};

const PASSWORD: &str = "correct horse battery staple";
const ISSUER: &str = "https://id.hekatekey.test";

fn make_external_idp_signer(alg: SigningAlgorithm, cn: &str) -> SamlXmlSigner {
    let kek = KeyEncryptionKey::from_bytes(&[0x77; 32]).unwrap();
    let generated = generate_signing_key_for(alg, &kek).unwrap();
    let ring = KeyEncryptionKeyRing::new(kek);
    let pkcs8 = open_private_key(&ring, &generated.kid, &generated.sealed_private).unwrap();
    let cert_pem = build_self_signed_cert(&pkcs8, alg, cn, Utc::now(), &generated.kid).unwrap();
    let saml_alg = match alg {
        SigningAlgorithm::Rs256 => SamlSigningAlgorithm::RsaSha256,
        SigningAlgorithm::Es256 => SamlSigningAlgorithm::EcdsaSha256,
        _ => unreachable!(),
    };
    SamlXmlSigner::from_pkcs8_and_cert(saml_alg, &pkcs8, &cert_pem).unwrap()
}

fn browser_no_redirect() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn signup_owner(app: &App, email: &str, org_name: &str) -> (reqwest::Client, String) {
    let client = browser_no_redirect();
    let res = client
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": email,
            "password": PASSWORD,
            "organizationName": org_name,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);
    let body: Value = res.json().await.unwrap();
    let org_id = body["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    (client, org_id)
}

fn extract_hidden_input(html: &str, field_name: &str) -> Option<String> {
    let marker = format!("name=\"{field_name}\" value=\"");
    let start = html.find(&marker)? + marker.len();
    let rest = &html[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[tokio::test]
async fn saml2_http_sp_and_idp_full_end_to_end() {
    let Some(db) = database("server_saml2").await else {
        return;
    };
    let app = spawn(&db, json!({ "issuer": ISSUER })).await;
    let (admin, org_id) = signup_owner(&app, "owner@acme.test", "Acme SAML").await;

    // Assign organization slug `acme` so Keycloak-compatible `/realms/acme/protocol/saml` works too.
    let slug_res = admin
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug_res.status().as_u16(), 200);

    // ── PHASE 1: Service Provider (SP) HTTP flow ─────────────────────────

    // 1. Register upstream IdP using Metadata XML import.
    let okta_signer = make_external_idp_signer(SigningAlgorithm::Rs256, "https://okta.corp.test");
    let okta_meta = generate_idp_metadata(
        "https://okta.corp.test/app/1",
        "https://okta.corp.test/sso",
        None,
        false,
        &[okta_signer.cert_pem()],
    )
    .unwrap();

    let create_idp = admin
        .post(app.url("/organizations/current/saml/providers"))
        .json(&json!({
            "alias": "okta",
            "displayName": "Okta Corp",
            "metadataXml": okta_meta,
            "wantAssertionsSigned": true,
            "jitProvisioning": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_idp.status().as_u16(), 201);
    let idp_view: Value = create_idp.json().await.unwrap();
    assert_eq!(idp_view["alias"], "okta");
    assert_eq!(idp_view["entityId"], "https://okta.corp.test/app/1");

    // 2. Fetch SP metadata XML at `GET /saml/{org}/metadata`.
    let sp_meta_res = reqwest::get(app.url("/saml/acme/metadata?alias=okta"))
        .await
        .unwrap();
    assert_eq!(sp_meta_res.status().as_u16(), 200);
    let sp_meta_xml = sp_meta_res.text().await.unwrap();
    let expected_sp_entity = format!("{ISSUER}/saml/{org_id}/metadata");
    let expected_acs_url = format!("{ISSUER}/saml/{org_id}/okta/acs");
    assert!(sp_meta_xml.contains("SPSSODescriptor"));
    assert!(sp_meta_xml.contains(&expected_sp_entity));
    assert!(sp_meta_xml.contains(&expected_acs_url));

    // 3. Initiate SP-initiated login at `GET /saml/acme/okta/login`.
    let sp_browser = browser_no_redirect();
    let login_res = sp_browser
        .get(app.url("/saml/acme/okta/login?relay_state=/dashboard"))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status().as_u16(), 303);
    let location = login_res
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let loc_url = url::Url::parse(location).unwrap();
    assert_eq!(
        loc_url.origin().ascii_serialization(),
        "https://okta.corp.test"
    );
    let saml_req_b64 = loc_url
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .unwrap()
        .1
        .into_owned();
    let parsed_authn = parse_authn_request_redirect(&saml_req_b64).unwrap();
    assert_eq!(parsed_authn.issuer, expected_sp_entity);
    assert_eq!(
        parsed_authn.acs_url.as_deref(),
        Some(expected_acs_url.as_str())
    );

    // 4. Upstream IdP signs a SAML 2.0 Response and posts it to `POST /saml/acme/okta/acs`.
    let now = Utc::now();
    let built_response = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: "https://okta.corp.test/app/1",
            sp_entity_id: &expected_sp_entity,
            acs_url: &expected_acs_url,
            in_response_to: Some(&parsed_authn.id),
            name_id: "jit-user@acme.test",
            name_id_format: NAMEID_FORMAT_EMAIL,
            session_index: "_okta_sess_1",
            email: Some("jit-user@acme.test"),
            given_name: Some("Jit"),
            surname: Some("User"),
            display_name: Some("Jit User"),
            groups: &["engineering".to_string()],
            sign_response: true,
            sign_assertion: true,
            now,
            authn_instant: now,
            authn_context: hekatekey_identity::saml::AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        &okta_signer,
    )
    .unwrap();

    // Only the browser that started the sign-in can finish it.
    let elsewhere = browser_no_redirect()
        .post(app.url("/saml/acme/okta/acs"))
        .form(&[("SAMLResponse", built_response.base64.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(elsewhere.status().as_u16(), 400);
    assert!(elsewhere.headers().get(SET_COOKIE).is_none());

    let acs_res = sp_browser
        .post(app.url("/saml/acme/okta/acs"))
        .header("Origin", "https://okta.corp.test")
        .header("Sec-Fetch-Site", "cross-site")
        .form(&[
            ("SAMLResponse", built_response.base64.as_str()),
            ("RelayState", "/dashboard"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(
        acs_res.status().as_u16(),
        303,
        "ACS should accept cross-site IdP POST"
    );
    assert_eq!(
        acs_res.headers().get("location").unwrap().to_str().unwrap(),
        "/dashboard"
    );
    let set_cookie = acs_res.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("hekatekey_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));

    // Verify the session cookie authenticates `/auth/me` as the JIT-provisioned user!
    let me_res = sp_browser.get(app.url("/auth/me")).send().await.unwrap();
    assert_eq!(me_res.status().as_u16(), 200);
    let me: Value = me_res.json().await.unwrap();
    assert_eq!(me["user"]["email"], "jit-user@acme.test");
    assert_eq!(me["organization"]["organizationId"], org_id);

    // The session holds in this organization only.
    for (path, body) in [
        (
            "/auth/switch-organization",
            json!({ "organizationId": org_id }),
        ),
        ("/organizations", json!({ "name": "Mine" })),
    ] {
        let res = sp_browser
            .post(app.url(path))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 403, "{path}");
    }

    // 5. Replay of the exact same SAMLResponse MUST be rejected (400)!
    let replay_res = sp_browser
        .post(app.url("/saml/acme/okta/acs"))
        .form(&[("SAMLResponse", built_response.base64.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay_res.status().as_u16(),
        400,
        "replayed SAMLResponse must be rejected"
    );

    // ── PHASE 2: Identity Provider (IdP) HTTP flow ───────────────────────

    // 6. Register a downstream SAML SP client via Admin CRUD.
    let create_sp = admin
        .post(app.url("/organizations/current/saml/clients"))
        .json(&json!({
            "entityId": "https://legacy-sp.corp.test/metadata",
            "acsUrl": "https://legacy-sp.corp.test/saml/acs",
            "sloUrl": "https://legacy-sp.corp.test/saml/slo",
            "signResponse": true,
            "signAssertion": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_sp.status().as_u16(), 201);

    // 7. Fetch IdP Metadata XML at both `/saml/{org}/idp/metadata` AND Keycloak alias `/realms/acme/protocol/saml/descriptor`.
    let idp_meta_res = reqwest::get(app.url("/saml/acme/idp/metadata"))
        .await
        .unwrap();
    assert_eq!(idp_meta_res.status().as_u16(), 200);
    let idp_meta_xml = idp_meta_res.text().await.unwrap();
    let parsed_idp = parse_idp_metadata(&idp_meta_xml).unwrap();
    assert_eq!(parsed_idp.entity_id, format!("{ISSUER}/saml/acme/idp"));

    let kc_meta_res = reqwest::get(app.url("/realms/acme/protocol/saml/descriptor"))
        .await
        .unwrap();
    assert_eq!(kc_meta_res.status().as_u16(), 200);
    let kc_meta_xml = kc_meta_res.text().await.unwrap();
    let parsed_kc_idp = parse_idp_metadata(&kc_meta_xml).unwrap();
    assert_eq!(parsed_kc_idp.entity_id, format!("{ISSUER}/realms/acme"));

    // 8. Authenticated user visits `GET /saml/acme/idp/sso` with a deflated AuthnRequest.
    let sp_req_id = generate_saml_id();
    let sp_authn_xml = build_authn_request(&AuthnRequestParams {
        id: &sp_req_id,
        issue_instant: now,
        destination: &format!("{ISSUER}/saml/acme/idp/sso"),
        acs_url: "https://legacy-sp.corp.test/saml/acs",
        sp_entity_id: "https://legacy-sp.corp.test/metadata",
        name_id_format: NAMEID_FORMAT_EMAIL,
        force_authn: false,
    });
    let redirect_to_idp = encode_redirect_binding(
        &app.url("/saml/acme/idp/sso"),
        &sp_authn_xml,
        Some("sp_state_1"),
    )
    .unwrap();
    let idp_sso_res = admin.get(&redirect_to_idp).send().await.unwrap();
    assert_eq!(idp_sso_res.status().as_u16(), 200);
    let csp = idp_sso_res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("form-action https://legacy-sp.corp.test"));
    assert!(csp.contains("frame-ancestors 'none'"));

    let html = idp_sso_res.text().await.unwrap();
    assert!(html.contains("<noscript>"));
    assert!(html.contains("<button type=\"submit\">Continue</button>"));
    let saml_resp_b64 =
        extract_hidden_input(&html, "SAMLResponse").expect("SAMLResponse hidden input present");
    assert_eq!(
        extract_hidden_input(&html, "RelayState").as_deref(),
        Some("sp_state_1")
    );

    // Verify the issued SAMLResponse cryptographically against the IdP Metadata X.509 cert!
    let validated_idp_assertion = validate_saml_response(
        &saml_resp_b64,
        &SamlResponseValidationParams {
            idp_entity_id: &parsed_idp.entity_id,
            idp_x509_certs_pem: &parsed_idp.x509_certs_pem,
            sp_entity_id: "https://legacy-sp.corp.test/metadata",
            acs_url: "https://legacy-sp.corp.test/saml/acs",
            expected_in_response_to: Some(&sp_req_id),
            require_in_response_to: true,
            want_assertions_signed: true,
            now: Utc::now(),
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    )
    .expect("IdP signed SAMLResponse verifies against published IdP metadata certificate");
    assert_eq!(validated_idp_assertion.name_id, "owner@acme.test");
    // The SessionIndex is a reference, never the session cookie's value.
    let sessions = db.storage().admin;
    let sessions = sessions
        .list_active_sessions_for_org(org_id.parse().unwrap(), None)
        .await
        .unwrap();
    let index = validated_idp_assertion.session_index.unwrap();
    assert!(!sessions.is_empty());
    assert!(sessions
        .iter()
        .all(|open| !index.contains(&open.session_id.simple().to_string())));
    assert_eq!(
        validated_idp_assertion.email.as_deref(),
        Some("owner@acme.test")
    );

    // 9. Also test Keycloak alias `POST /realms/acme/protocol/saml` (HTTP-POST binding)!
    let kc_req_id = generate_saml_id();
    let kc_authn_xml = build_authn_request(&AuthnRequestParams {
        id: &kc_req_id,
        issue_instant: now,
        destination: &format!("{ISSUER}/realms/acme/protocol/saml"),
        acs_url: "https://legacy-sp.corp.test/saml/acs",
        sp_entity_id: "https://legacy-sp.corp.test/metadata",
        name_id_format: NAMEID_FORMAT_EMAIL,
        force_authn: false,
    });
    let kc_sso_res = admin
        .post(app.url("/realms/acme/protocol/saml"))
        .header("Origin", "https://legacy-sp.corp.test")
        .header("Sec-Fetch-Site", "cross-site")
        .form(&[
            ("SAMLRequest", encode_post_binding(&kc_authn_xml)),
            ("RelayState", "kc_state_2".to_string()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(kc_sso_res.status().as_u16(), 303);
    let resume = kc_sso_res.headers()["location"].to_str().unwrap();
    let kc_html = admin
        .get(app.url(resume))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let kc_resp_b64 = extract_hidden_input(&kc_html, "SAMLResponse").unwrap();
    let validated_kc = validate_saml_response(
        &kc_resp_b64,
        &SamlResponseValidationParams {
            idp_entity_id: &parsed_kc_idp.entity_id,
            idp_x509_certs_pem: &parsed_kc_idp.x509_certs_pem,
            sp_entity_id: "https://legacy-sp.corp.test/metadata",
            acs_url: "https://legacy-sp.corp.test/saml/acs",
            expected_in_response_to: Some(&kc_req_id),
            require_in_response_to: true,
            want_assertions_signed: true,
            now: Utc::now(),
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    )
    .expect("Keycloak-alias SAMLResponse verifies against realm descriptor certificate");
    assert_eq!(validated_kc.name_id, "owner@acme.test");

    // 10. Check audit trail recorded SAML events.
    let audit_res = admin
        .get(app.url("/organizations/current/audit-events"))
        .send()
        .await
        .unwrap();
    assert_eq!(audit_res.status().as_u16(), 200);
    let audit_body: Value = audit_res.json().await.unwrap();
    let event_types: Vec<&str> = audit_body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["eventType"].as_str())
        .collect();
    assert!(event_types.contains(&"saml_provider_created"));
    assert!(event_types.contains(&"saml_login_succeeded"));
    assert!(event_types.contains(&"saml_login_failed"));
    assert!(event_types.contains(&"saml_client_created"));
    assert!(event_types.contains(&"saml_assertion_issued"));

    // 11. Single Logout ends the session the request names, and no other.
    let named = validated_kc.session_index.unwrap();
    for (names, still_signed_in) in [
        (String::new(), true),
        (
            "<samlp:SessionIndex>_another</samlp:SessionIndex>".to_string(),
            true,
        ),
        (
            format!("<samlp:SessionIndex>{named}</samlp:SessionIndex>"),
            false,
        ),
    ] {
        let request = format!(
            "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
             xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{}\" Version=\"2.0\" \
             IssueInstant=\"{}\"><saml:Issuer>https://legacy-sp.corp.test/metadata</saml:Issuer>\
             <saml:NameID>owner@acme.test</saml:NameID>{names}</samlp:LogoutRequest>",
            generate_saml_id(),
            Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
        );
        let url = encode_redirect_binding(&app.url("/saml/acme/idp/slo"), &request, None).unwrap();
        let response = admin.get(&url).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let me = admin.get(app.url("/auth/me")).send().await.unwrap();
        assert_eq!(me.status().is_success(), still_signed_in, "{names:?}");
    }

    db.cleanup().await;
}

#[tokio::test]
async fn saml_provisioning_refuses_an_account_of_another_organization() {
    let Some(db) = database("server_saml2_accounts").await else {
        return;
    };
    let app = spawn(&db, json!({ "issuer": ISSUER })).await;
    signup_owner(&app, "outsider@elsewhere.test", "Elsewhere").await;
    let (admin, org_id) = signup_owner(&app, "owner@acme.test", "Acme").await;
    let signer = make_external_idp_signer(SigningAlgorithm::Es256, "https://idp.acme.test");
    let created = admin
        .post(app.url("/organizations/current/saml/providers"))
        .json(&json!({
            "alias": "corp",
            "displayName": "Corp",
            "entityId": "https://idp.acme.test",
            "ssoUrl": "https://idp.acme.test/sso",
            "x509CertsPem": [signer.cert_pem()],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    let browser = browser_no_redirect();
    let login = browser
        .get(app.url(&format!("/saml/{org_id}/corp/login")))
        .send()
        .await
        .unwrap();
    let location = url::Url::parse(login.headers()["location"].to_str().unwrap()).unwrap();
    let request = location
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .unwrap()
        .1
        .into_owned();
    let request = parse_authn_request_redirect(&request).unwrap();
    let response = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: "https://idp.acme.test",
            sp_entity_id: &request.issuer,
            acs_url: request.acs_url.as_deref().unwrap(),
            in_response_to: Some(&request.id),
            name_id: "outsider@elsewhere.test",
            name_id_format: NAMEID_FORMAT_EMAIL,
            session_index: "_s",
            email: Some("outsider@elsewhere.test"),
            given_name: None,
            surname: None,
            display_name: None,
            groups: &[],
            sign_response: true,
            sign_assertion: true,
            now: Utc::now(),
            authn_instant: Utc::now(),
            authn_context: hekatekey_identity::saml::AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        &signer,
    )
    .unwrap();
    let refused = browser
        .post(app.url(&format!("/saml/{org_id}/corp/acs")))
        .form(&[("SAMLResponse", response.base64.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 403);
    assert!(refused.headers().get(SET_COOKIE).is_none());

    db.cleanup().await;
}

/// `xml` over the HTTP-Redirect binding, signed (SAML Bindings §3.4.4.1).
fn signed_redirect(url: &str, xml: &str, signer: &SamlXmlSigner) -> String {
    let unsigned = encode_redirect_binding(url, xml, Some("state")).unwrap();
    let algorithm: String =
        form_urlencoded::byte_serialize(signer.algorithm().uri().as_bytes()).collect();
    let signed = format!("{unsigned}&SigAlg={algorithm}");
    let (_, query) = signed.split_once('?').unwrap();
    let signature = STANDARD.encode(signer.sign_bytes(query.as_bytes()).unwrap());
    let signature: String = form_urlencoded::byte_serialize(signature.as_bytes()).collect();
    format!("{signed}&Signature={signature}")
}

#[tokio::test]
async fn a_service_provider_with_a_certificate_must_sign_its_requests() {
    let Some(db) = database("server_saml2_signed").await else {
        return;
    };
    let app = spawn(&db, json!({ "issuer": ISSUER })).await;
    let (admin, _) = signup_owner(&app, "owner@acme.test", "Acme").await;
    let slug = admin
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let signer = make_external_idp_signer(SigningAlgorithm::Rs256, "signing-sp");
    let another = make_external_idp_signer(SigningAlgorithm::Rs256, "another-sp");
    let entity_id = "https://sp.corp.test/metadata";
    let created = admin
        .post(app.url("/organizations/current/saml/clients"))
        .json(&json!({
            "entityId": entity_id,
            "acsUrl": "https://sp.corp.test/saml/acs",
            "spX509CertPem": signer.cert_pem(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    let sso = app.url("/saml/acme/idp/sso");
    let published = format!("{ISSUER}/saml/acme/idp/sso");
    let id = generate_saml_id();
    let request = |destination: &str, issue_instant, force_authn| {
        build_authn_request(&AuthnRequestParams {
            id: &id,
            issue_instant,
            destination,
            acs_url: "https://sp.corp.test/saml/acs",
            sp_entity_id: entity_id,
            name_id_format: NAMEID_FORMAT_EMAIL,
            force_authn,
        })
    };
    let get = |url: String| {
        let admin = admin.clone();
        async move { admin.get(url).send().await.unwrap().status().as_u16() }
    };
    let xml = request(&published, Utc::now(), false);

    // HTTP-Redirect.
    assert_eq!(get(signed_redirect(&sso, &xml, &signer)).await, 200);
    assert_eq!(get(signed_redirect(&sso, &xml, &another)).await, 400);
    let unsigned = encode_redirect_binding(&sso, &xml, Some("state")).unwrap();
    assert_eq!(get(unsigned).await, 400);
    let changed = signed_redirect(&sso, &xml, &signer).replace("=state&", "=other&");
    assert_eq!(get(changed).await, 400, "RelayState is signed too");
    let elsewhere = request("https://elsewhere.test/sso", Utc::now(), false);
    assert_eq!(get(signed_redirect(&sso, &elsewhere, &signer)).await, 400);

    // HTTP-POST.
    for (body, expected) in [
        (sign_enveloped_xml(&xml, &id, &signer).unwrap(), 303),
        (sign_enveloped_xml(&xml, &id, &another).unwrap(), 400),
        (xml.clone(), 400),
    ] {
        let response = admin
            .post(&sso)
            .form(&[("SAMLRequest", encode_post_binding(&body))])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }

    db.cleanup().await;
}

// ── signing in on the hosted pages ───────────────────────────────────────

const SP: &str = "https://sp.corp.test/metadata";
const ACS: &str = "https://sp.corp.test/saml/acs";

/// An organization `acme` with one Service Provider, and its owner.
struct Acme {
    app: App,
    owner: User,
}

impl Acme {
    async fn new(db: &TestDb) -> Self {
        let app = spawn(db, json!({})).await;
        let owner = signup(&app, "owner@acme.test", "Acme").await;
        let slug = owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" }))
            .send()
            .await
            .unwrap();
        assert_eq!(slug.status().as_u16(), 200);
        let created = owner
            .api
            .post(app.url("/organizations/current/saml/clients"))
            .json(&json!({ "entityId": SP, "acsUrl": ACS }))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status().as_u16(), 201);
        Acme { app, owner }
    }

    /// A request for `endpoint` with `flags` (`ForceAuthn`, `IsPassive`).
    fn request(&self, endpoint: &str, flags: &[&str]) -> (String, String) {
        let id = generate_saml_id();
        let xml = build_authn_request(&AuthnRequestParams {
            id: &id,
            issue_instant: Utc::now(),
            destination: &self.app.url(endpoint),
            acs_url: ACS,
            sp_entity_id: SP,
            name_id_format: NAMEID_FORMAT_EMAIL,
            force_authn: false,
        });
        let flags: String = flags.iter().map(|f| format!(" {f}=\"true\"")).collect();
        let xml = xml.replacen(" Version=", &format!("{flags} Version="), 1);
        (id, xml)
    }

    /// [`Self::open`] a request for one of the authentication context
    /// `classes`.
    async fn open_for(&self, browser: &Browser, classes: &[&str]) -> (String, Page) {
        let (id, xml) = self.request("/saml/acme/idp/sso", &[]);
        let classes: String = classes
            .iter()
            .map(|class| format!("<saml:AuthnContextClassRef>{class}</saml:AuthnContextClassRef>"))
            .collect();
        let requested =
            format!("<samlp:RequestedAuthnContext>{classes}</samlp:RequestedAuthnContext>");
        let end = "</samlp:AuthnRequest>";
        let xml = xml.replace(end, &format!("{requested}{end}"));
        self.open_xml(browser, id, &xml).await
    }

    /// Open the request over HTTP-Redirect; returns its id and where it led.
    async fn open(&self, browser: &Browser, flags: &[&str]) -> (String, Page) {
        let (id, xml) = self.request("/saml/acme/idp/sso", flags);
        self.open_xml(browser, id, &xml).await
    }

    async fn open_xml(&self, browser: &Browser, id: String, xml: &str) -> (String, Page) {
        let url =
            encode_redirect_binding(&self.app.url("/saml/acme/idp/sso"), xml, Some("deep/link"))
                .unwrap();
        (id, browser.open(&url).await.page())
    }

    /// The assertion `page` posts to the Service Provider for request `id`.
    async fn assertion(&self, page: &Page, id: &str) -> Result<ValidatedSamlAssertion, SamlError> {
        self.assertion_of("/saml/acme/idp/metadata", page, id).await
    }

    async fn assertion_of(
        &self,
        metadata: &str,
        page: &Page,
        id: &str,
    ) -> Result<ValidatedSamlAssertion, SamlError> {
        assert_eq!(page.status, 200, "{}", page.body);
        assert_eq!(page.attr("form", "action").as_deref(), Some(ACS));
        assert_eq!(
            page.attr("input[name=RelayState]", "value").as_deref(),
            Some("deep/link")
        );
        let metadata = reqwest::get(self.app.url(metadata))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let idp = parse_idp_metadata(&metadata).unwrap();
        validate_saml_response(
            &page.attr("input[name=SAMLResponse]", "value").unwrap(),
            &SamlResponseValidationParams {
                idp_entity_id: &idp.entity_id,
                idp_x509_certs_pem: &idp.x509_certs_pem,
                sp_entity_id: SP,
                acs_url: ACS,
                expected_in_response_to: Some(id),
                require_in_response_to: true,
                want_assertions_signed: true,
                now: Utc::now(),
                clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
            },
        )
    }
}

/// The page refuses, in a signed response with second-level status `status`.
async fn assert_refused(acme: &Acme, page: &Page, id: &str, status: &str) {
    // The signature is checked before the status is read.
    match acme.assertion(page, id).await {
        Err(SamlError::StatusNotSuccess(top)) => assert_eq!(top, STATUS_RESPONDER),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let xml = STANDARD
        .decode(page.attr("input[name=SAMLResponse]", "value").unwrap())
        .unwrap();
    let xml = String::from_utf8(xml).unwrap();
    assert!(xml.contains(&format!("Value=\"{status}\"")), "{xml}");
    assert!(xml.contains(&format!("InResponseTo=\"{id}\"")), "{xml}");
    assert!(!xml.contains("Assertion "), "{xml}");
    // It answers this request only.
    assert!(matches!(
        acme.assertion(page, "_another").await,
        Err(SamlError::InResponseToMismatch)
    ));
}

#[tokio::test]
async fn a_signed_out_browser_signs_in_and_returns_to_the_service_provider() {
    let Some(db) = database("saml_sign_in").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);

    let (id, login) = acme.open(&browser, &[]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    assert!(login.body.contains("sp.corp.test"));
    let wrong = browser
        .login(&login, &acme.owner.email, "not the password")
        .await
        .page();
    assert!(wrong.has("#login-error"));
    let done = browser
        .login(&wrong, &acme.owner.email, PASSWORD)
        .await
        .page();
    let assertion = acme.assertion(&done, &id).await.unwrap();
    assert_eq!(assertion.name_id, acme.owner.email);

    // Signed in now: straight back, and a passive request works too.
    for flags in [&[][..], &["IsPassive"][..]] {
        let (id, page) = acme.open(&browser, flags).await;
        acme.assertion(&page, &id).await.unwrap();
    }

    // ForceAuthn asks again however recent the sign-in is.
    let (id, login) = acme.open(&browser, &["ForceAuthn"]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion(&done, &id).await.unwrap();

    // One request, one response.
    let again = browser.login(&login, &acme.owner.email, PASSWORD).await;
    assert_eq!(again.page().status, 400);

    db.cleanup().await;
}

/// The authentication context class the assertion of `page` claims.
fn class_of(page: &Page) -> String {
    let xml = STANDARD
        .decode(page.attr("input[name=SAMLResponse]", "value").unwrap())
        .unwrap();
    let xml = String::from_utf8(xml).unwrap();
    let (_, rest) = xml.split_once("<saml:AuthnContextClassRef>").unwrap();
    rest.split_once('<').unwrap().0.to_string()
}

#[tokio::test]
async fn an_assertion_has_the_authentication_context_asked_for_or_there_is_none() {
    let Some(db) = database("saml_authn_context").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);
    let smartcard = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI";

    // Nobody signs in for what cannot be had.
    let (id, page) = acme.open_for(&browser, &[smartcard]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_AUTHN_CONTEXT).await;

    let wanted = [smartcard, AUTHN_CONTEXT_PASSWORD];
    let (id, login) = acme.open_for(&browser, &wanted).await;
    let done = browser.login(&login, &acme.owner.email, PASSWORD).await;
    let done = done.page();
    acme.assertion(&done, &id).await.unwrap();
    assert_eq!(class_of(&done), AUTHN_CONTEXT_PASSWORD);
    let (_, page) = acme.open(&browser, &[]).await;
    assert_eq!(class_of(&page), AUTHN_CONTEXT_PASSWORD_PROTECTED);

    // The user has no second factor: not with this session, nor another.
    let (id, page) = acme.open_for(&browser, &[AUTHN_CONTEXT_MFA]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_AUTHN_CONTEXT).await;
    let another = Browser::new(&acme.app);
    let (id, login) = acme.open_for(&another, &[AUTHN_CONTEXT_MFA]).await;
    let done = another.login(&login, &acme.owner.email, PASSWORD).await;
    assert_refused(&acme, &done.page(), &id, STATUS_NO_AUTHN_CONTEXT).await;

    // With one, it is asked for though the browser is signed in.
    let post = async |path: &str, body: Value| {
        let request = acme.owner.api.post(acme.app.url(path)).json(&body);
        let answer = request.send().await.unwrap();
        assert_eq!(answer.status().as_u16(), 200, "{path}");
        answer.json::<Value>().await.unwrap_or_default()
    };
    let enrolled = post("/auth/mfa/enroll", json!({ "password": PASSWORD })).await;
    let secret = enrolled["secret"].as_str().unwrap().to_string();
    let code = |ahead: i64| {
        let at = Utc::now() + Duration::seconds(ahead);
        generate_current_totp_code(&secret, at).unwrap()
    };
    post("/auth/mfa/confirm", json!({ "code": code(0) })).await;
    let (id, login) = acme.open_for(&browser, &[AUTHN_CONTEXT_MFA]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let mfa = browser.login(&login, &acme.owner.email, PASSWORD).await;
    let mfa = mfa.page();
    assert!(mfa.has("input[name=code]"), "{}", mfa.url);
    let done = browser.submit(&mfa, &[("code", &code(30))], None).await;
    let done = done.page();
    acme.assertion(&done, &id).await.unwrap();
    assert_eq!(class_of(&done), AUTHN_CONTEXT_MFA);

    db.cleanup().await;
}

#[tokio::test]
async fn a_sign_in_takes_as_long_as_its_organization_allows() {
    let Some(db) = database("saml_sign_in_time").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    make_operator(&acme.app, &acme.owner).await;
    let settings = json!({ "interactionTtlSeconds": 120 });
    set_organization(&acme.app, &acme.owner, settings).await;
    let (_, login) = acme.open(&Browser::new(&acme.app), &[]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let allowed = db.lifetimes(Record::Interactions).await[0].num_seconds();
    assert!((60..=120).contains(&allowed), "{allowed}");
    db.cleanup().await;
}

#[tokio::test]
async fn a_passive_request_never_shows_a_page() {
    let Some(db) = database("saml_passive").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);
    let (id, page) = acme.open(&browser, &["IsPassive"]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_PASSIVE).await;

    // Nor with a session, when the request also wants a new sign-in.
    let (_, login) = acme.open(&browser, &[]).await;
    browser.login(&login, &acme.owner.email, PASSWORD).await;
    let (id, page) = acme.open(&browser, &["IsPassive", "ForceAuthn"]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_PASSIVE).await;

    db.cleanup().await;
}

#[tokio::test]
async fn a_posted_request_is_resumed_by_a_navigation() {
    let Some(db) = database("saml_post").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let jar = Arc::new(reqwest::cookie::Jar::default());
    let browser = Browser {
        http: reqwest::Client::builder()
            .cookie_provider(jar.clone())
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        ..Browser::new(&acme.app)
    };
    // The form comes from the Service Provider's site: the browser sends no
    // `SameSite=Lax` cookie with it, but keeps the ones it is given.
    let base = url::Url::parse(&acme.app.base).unwrap();
    let post = |endpoint: &'static str, flags: &'static [&'static str]| {
        let (acme, jar, browser, base) = (&acme, &jar, &browser, &base);
        async move {
            let (id, xml) = acme.request(endpoint, flags);
            let response = browser_no_redirect()
                .post(acme.app.url(endpoint))
                .header("Origin", "https://sp.corp.test")
                .header("Sec-Fetch-Site", "cross-site")
                .form(&[
                    ("SAMLRequest", encode_post_binding(&xml).as_str()),
                    ("RelayState", "deep/link"),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 303);
            for cookie in response.headers().get_all(SET_COOKIE) {
                jar.add_cookie_str(cookie.to_str().unwrap(), base);
            }
            let next = response.headers()["location"].to_str().unwrap().to_string();
            (id, browser.open(&next).await.page())
        }
    };
    let sso = "/saml/acme/idp/sso";

    let (id, page) = post(sso, &["IsPassive"]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_PASSIVE).await;

    let (id, login) = post(sso, &[]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion(&done, &id).await.unwrap();

    // The session the form could not carry is found on resuming.
    let (id, page) = post(sso, &["IsPassive"]).await;
    acme.assertion(&page, &id).await.unwrap();

    // The same under a Keycloak-compatible realm, pages included.
    let realm = "/realms/acme/protocol/saml";
    let (id, login) = post(realm, &["ForceAuthn"]).await;
    assert!(login.url.contains("/realms/acme/login"), "{}", login.url);
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion_of("/realms/acme/protocol/saml/descriptor", &done, &id)
        .await
        .unwrap();

    // Signed in, the realm answers a Redirect itself, and audits from where.
    let (id, xml) = acme.request(realm, &[]);
    let url = encode_redirect_binding(&acme.app.url(realm), &xml, Some("deep/link")).unwrap();
    let page = browser.open(&url).await.page();
    acme.assertion_of("/realms/acme/protocol/saml/descriptor", &page, &id)
        .await
        .unwrap();
    let events = db.audited(None).await;
    let of_request = |e: &&AuditEvent| e.metadata["inResponseTo"] == id.as_str();
    let audited: Vec<_> = events.iter().filter(of_request).collect();
    assert_eq!(audited.len(), 1);
    assert!(audited[0].ip.is_some());

    db.cleanup().await;
}

#[tokio::test]
async fn only_members_of_the_organization_get_an_assertion() {
    let Some(db) = database("saml_outsider").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let outsider = signup(&acme.app, "outsider@elsewhere.test", "Elsewhere").await;
    let browser = Browser::new(&acme.app);

    let (id, login) = acme.open(&browser, &[]).await;
    let refused = browser.login(&login, &outsider.email, PASSWORD).await;
    assert_refused(&acme, &refused.page(), &id, STATUS_REQUEST_DENIED).await;

    // Signed in elsewhere: a passive request is refused, and any other lets
    // the user sign in as a member.
    let browser = Browser::new(&acme.app);
    let signed_in = browser
        .http
        .post(acme.app.url("/auth/login"))
        .json(&json!({ "email": outsider.email, "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(signed_in.status().as_u16(), 200);
    let (id, page) = acme.open(&browser, &["IsPassive"]).await;
    assert_refused(&acme, &page, &id, STATUS_NO_PASSIVE).await;
    let (id, login) = acme.open(&browser, &[]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    let assertion = acme.assertion(&done, &id).await.unwrap();
    assert_eq!(assertion.name_id, acme.owner.email);

    db.cleanup().await;
}

#[tokio::test]
async fn a_second_factor_is_asked_before_the_assertion() {
    let Some(db) = database("saml_mfa").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let enrollment: Value = acme
        .owner
        .api
        .post(acme.app.url("/auth/mfa/enroll"))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enrollment["secret"].as_str().unwrap();
    let code = |at| hekatekey_identity::mfa::generate_current_totp_code(secret, at).unwrap();
    let confirmed = acme
        .owner
        .api
        .post(acme.app.url("/auth/mfa/confirm"))
        .json(&json!({ "code": code(Utc::now()) }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirmed.status().as_u16(), 200);

    let browser = Browser::new(&acme.app);
    let (id, login) = acme.open(&browser, &[]).await;
    let mfa = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    assert!(mfa.has("input[name=code]"), "{}", mfa.url);
    let next = code(Utc::now() + Duration::seconds(30));
    let done = browser.submit(&mfa, &[("code", &next)], None).await.page();
    acme.assertion(&done, &id).await.unwrap();

    db.cleanup().await;
}

#[tokio::test]
async fn a_sign_in_that_can_no_longer_finish_shows_an_error() {
    let Some(db) = database("saml_expired").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);

    let (_, login) = acme.open(&browser, &[]).await;
    db.age(Record::Interactions, Duration::days(1)).await;
    let expired = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    assert_eq!(expired.status, 400);
    assert!(!expired.has("input[name=SAMLResponse]"));

    // Another browser cannot take over the sign-in.
    let (_, login) = acme.open(&browser, &[]).await;
    assert_eq!(Browser::new(&acme.app).get(&login.url).await.status, 400);

    // The Service Provider must sign its requests now, and did not sign this.
    let org = acme.owner.org.parse().unwrap();
    let change = async |pem: Option<String>, enabled| {
        let saml = db.storage().saml;
        let sp = saml.get_service_provider_by_entity_id(org, SP).await;
        let sp = sp.unwrap().unwrap();
        let input = UpdateSamlServiceProvider {
            entity_id: sp.entity_id,
            acs_url: sp.acs_url,
            slo_url: sp.slo_url,
            sp_x509_cert_pem: pem,
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            name_id_format: sp.name_id_format,
            enabled,
            settings: sp.settings,
        };
        saml.update_service_provider(org, sp.id, &input)
            .await
            .unwrap();
    };
    let signer = make_external_idp_signer(SigningAlgorithm::Rs256, "signing-sp");
    change(Some(signer.cert_pem().to_string()), true).await;
    let unsigned = browser.get(&login.url).await;
    assert_eq!(unsigned.status, 400);
    change(None, true).await;

    // The Service Provider was disabled meanwhile.
    change(None, false).await;
    let gone = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    assert_eq!(gone.status, 400);
    assert!(!gone.has("input[name=SAMLResponse]"));

    db.cleanup().await;
}

/// The interaction a sign-in page is about.
fn interaction_of(page: &Page) -> String {
    page.attr("input[name=interaction]", "value").unwrap()
}

#[tokio::test]
async fn a_passive_request_cannot_be_finished_by_signing_in() {
    let Some(db) = database("saml_passive_post").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let sso = "/saml/acme/idp/sso";
    let browser = Browser::new(&acme.app);
    let post = async |flags: &[&str]| {
        let (id, xml) = acme.request(sso, flags);
        let fields = [
            ("SAMLRequest".to_string(), encode_post_binding(&xml)),
            ("RelayState".to_string(), "deep/link".to_string()),
        ];
        let page = browser.post_form(sso, &fields).await;
        assert_eq!(page.status, 303, "{}", page.body);
        (id, page.location().unwrap())
    };

    // No page is about it.
    let (id, resume) = post(&["IsPassive"]).await;
    for page in ["/login", "/login/mfa", "/login/organization", "/consent"] {
        let url = resume.replace("/oauth/authorize/resume", page);
        let shown = browser.get(&url).await;
        assert_eq!(shown.status, 400, "{page}: {}", shown.body);
    }
    let resumed = browser.get(&resume).await;
    assert_refused(&acme, &resumed, &id, STATUS_NO_PASSIVE).await;

    // However the user signed in within it, the answer is the same.
    let (id, resume) = post(&["IsPassive", "ForceAuthn"]).await;
    let signed_in = json!({
        "user_id": acme.owner.user_id, "auth_time": Utc::now(), "amr": ["pwd"]
    });
    let interaction = resume.rsplit_once("interaction=").unwrap().1;
    let interaction = interaction.parse().unwrap();
    let oidc = db.storage().oidc;
    let open = oidc.open_interaction(interaction, None, Utc::now()).await;
    let mut state = open.unwrap().unwrap().state;
    state["authenticated"] = signed_in;
    assert!(oidc.update_interaction(interaction, &state).await.unwrap());
    let resumed = browser.get(&resume).await;
    assert_refused(&acme, &resumed, &id, STATUS_NO_PASSIVE).await;

    db.cleanup().await;
}

#[tokio::test]
async fn a_session_another_organization_vouched_for_signs_in_again() {
    let Some(db) = database("saml_vouched").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);
    let (_, login) = acme.open(&browser, &[]).await;
    browser.login(&login, &acme.owner.email, PASSWORD).await;
    let other = signup(&acme.app, "owner@other.test", "Other").await;
    // It is a session of the other organization now, which signed the user in.
    add_membership(&db, &acme.owner, &other).await;
    let to = json!({ "organizationId": other.org });
    let switch = acme.app.url("/auth/switch-organization");
    let switched = browser.http.post(switch).json(&to).send().await.unwrap();
    assert_eq!(switched.status().as_u16(), 200);
    let user = acme.owner.user_id.parse().unwrap();
    let sessions = db.storage().admin;
    let sessions = sessions.list_active_sessions_for_org(other.org.parse().unwrap(), Some(user));
    let session = sessions.await.unwrap()[0].session_id;
    let amr = ["fed".to_string()];
    let oidc = db.storage().oidc;
    oidc.set_session_authentication(session, Utc::now(), &amr)
        .await
        .unwrap();

    let (id, login) = acme.open(&browser, &[]).await;
    assert!(login.has("input[name=password]"), "{}", login.url);
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion(&done, &id).await.unwrap();

    db.cleanup().await;
}

/// Make `user` a member of `other`'s organization.
async fn add_membership(db: &TestDb, user: &User, other: &User) {
    use hekatekey_identity::role::Role;
    db.storage()
        .orgs
        .add_member(
            other.org.parse().unwrap(),
            user.user_id.parse().unwrap(),
            Role::Member,
            hekatekey_identity::role::MemberStatus::Active,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn another_realm_does_not_continue_the_sign_in() {
    let Some(db) = database("saml_other_realm").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let other = signup(&acme.app, "owner@other.test", "Other").await;
    let slug = other
        .api
        .put(acme.app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "other" }));
    assert_eq!(slug.send().await.unwrap().status().as_u16(), 200);
    let browser = Browser::new(&acme.app);
    let (id, login) = acme.open(&browser, &[]).await;

    let shown = browser
        .get(&format!(
            "/realms/other/login?interaction={}",
            interaction_of(&login)
        ))
        .await;
    assert_eq!(shown.status, 400, "{}", shown.body);
    let fields = [
        ("interaction".to_string(), interaction_of(&login)),
        (
            "csrf".to_string(),
            login.attr("input[name=csrf]", "value").unwrap(),
        ),
        ("email".to_string(), acme.owner.email.clone()),
        ("password".to_string(), PASSWORD.to_string()),
    ];
    let posted = browser.post_form("/realms/other/login", &fields).await;
    assert_eq!(posted.status, 400, "{}", posted.body);
    let interaction = interaction_of(&login).parse().unwrap();
    let oidc = db.storage().oidc;
    let open = oidc.open_interaction(interaction, None, Utc::now()).await;
    let state = open.unwrap().unwrap().state;
    assert!(state["authenticated"].is_null(), "{state}");

    // It is still open where it started.
    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion(&done, &id).await.unwrap();

    db.cleanup().await;
}

#[tokio::test]
async fn a_sealed_server_leaves_the_sign_in_open() {
    let Some(db) = database("saml_sealed").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let browser = Browser::new(&acme.app);
    let (id, login) = acme.open(&browser, &[]).await;

    let sealed = HekatekeyState::with_storage(db.storage());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(sealed).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let resumed = browser
        .get(&format!(
            "http://{address}/oauth/authorize/resume?interaction={}",
            interaction_of(&login)
        ))
        .await;
    assert_eq!(resumed.status, 503, "{}", resumed.body);

    let done = browser
        .login(&login, &acme.owner.email, PASSWORD)
        .await
        .page();
    acme.assertion(&done, &id).await.unwrap();

    db.cleanup().await;
}

/// A user without an email is never named by one: a Service Provider that
/// asks for the email is refused, any other gets the user name or an id of its
/// own for the user.
#[tokio::test]
async fn a_user_without_an_email_is_named_as_the_service_provider_allows() {
    let Some(db) = database("saml_no_email").await else {
        return;
    };
    let acme = Acme::new(&db).await;
    let bob = provision(&acme.app, &acme.owner, "bob", None).await;
    let browser = Browser::new(&acme.app);
    let (id, login) = acme.open(&browser, &[]).await;
    let page = browser.login(&login, "bob", PASSWORD).await.page();
    assert_refused(&acme, &page, &id, STATUS_INVALID_NAME_ID_POLICY).await;

    for (format, name) in [
        (
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            Some("bob"),
        ),
        ("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", None),
    ] {
        let (id, xml) = acme.request("/saml/acme/idp/sso", &[]);
        let xml = xml.replace(NAMEID_FORMAT_EMAIL, format);
        let sso = acme.app.url("/saml/acme/idp/sso");
        let url = encode_redirect_binding(&sso, &xml, Some("deep/link")).unwrap();
        let page = browser.open(&url).await.page();
        let assertion = acme.assertion(&page, &id).await.unwrap();
        match name {
            Some(name) => assert_eq!(assertion.name_id, name),
            None => assert!(assertion.name_id.starts_with("G-") && assertion.name_id != bob),
        }
        assert_eq!(assertion.email, None);
    }
    db.cleanup().await;
}
