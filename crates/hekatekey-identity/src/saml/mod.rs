//! SAML 2.0 Web SSO domain logic (zero I/O, zero `unsafe`):
//! - Exclusive XML Canonicalization (`xml-exc-c14n#`) and XXE-proof parsing ([`c14n`])
//! - Enveloped XMLDSig signing & verification over `aws-lc-rs` ([`xmldsig`])
//! - SAML 2.0 Metadata XML parsing and generation ([`metadata`])
//! - Phase 1 — Service Provider (SP / Enterprise SSO Broker) ([`sp`])
//! - Phase 2 — Identity Provider (IdP) ([`idp`])
//! - Single logout messages, both ways ([`logout`])
//! - Which `NameID` a user has at a Service Provider ([`name_id`])
//! - A Service Provider as Keycloak's SAML client ([`keycloak`])
//! - The signing keys and how they are rolled over ([`keys`])
//! - Domain models & storage port traits ([`models`], [`store`])

pub mod authn_context;
pub mod c14n;
pub mod idp;
pub mod keycloak;
pub mod keycloak_key;
pub mod keys;
pub mod logout;
pub mod metadata;
pub mod models;
pub mod name_id;
pub mod sp;
pub mod store;
pub mod xmldsig;

pub use c14n::{
    canonicalize_exclusive, element_text, parse_protocol_message, parse_xml_strict,
    reject_dtd_and_entities, validate_unique_ids,
};
pub use idp::{
    build_signed_saml_response, parse_authn_request_post, parse_authn_request_redirect,
    parse_authn_request_xml, post_binding_csp, render_post_binding_html, BuiltSamlResponse,
    SamlAttribute, SamlResponseBuildParams,
};
pub use logout::{
    build_logout_request, build_logout_response, parse_logout_request_xml,
    parse_logout_response_xml, LogoutRequestParams, SamlMessage,
};
pub use metadata::{
    generate_idp_metadata, generate_sp_metadata, parse_idp_metadata, signed_idp_metadata,
};
pub use models::{
    validate_alias, validate_entity_id, validate_http_url, validate_signing_certs,
    validate_x509_cert_pem, GroupMapping, MetadataSource, MetadataUpdate, NewSamlIdentityProvider,
    NewSamlServiceProvider, ParsedAuthnRequest, ParsedIdpMetadata, ParsedLogoutRequest,
    SamlAuthRequestRecord, SamlBinding, SamlClientSettings, SamlIdentityProvider, SamlPrincipal,
    SamlProviderSettings, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider, ValidatedSamlAssertion,
};
pub use sp::{
    build_authn_request, encode_post_binding, encode_redirect_binding, generate_saml_id,
    validate_saml_response, validate_saml_response_xml, AuthnRequestParams,
    SamlResponseValidationParams, DEFAULT_SAML_CLOCK_SKEW_SECONDS,
};
pub use store::{
    KeyStepOutcome, SamlNameIdStore, SamlProviderStore, SamlRequestStore, SamlServiceProviderStore,
    SamlSessionStore, SamlSigningKeyStore, SamlStorage,
};
pub use xmldsig::{
    build_self_signed_cert, cert_pem_to_base64_body, certificate_fingerprint, der_to_pem,
    extract_public_key_from_der, extract_public_key_from_pem, jwk_from_certificate_pem,
    jwk_from_public_key_pem, key_id_from_certificate_pem, key_id_from_public_key_pem,
    parse_x509_cert_der, sign_enveloped_xml, verify_enveloped_signature, SamlSigningAlgorithm,
    SamlXmlSigner, X509PublicKey,
};

// ── SAML 2.0 & XMLDSig standard URIs ─────────────────────────────────────

pub const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_EC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

pub const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const BINDING_HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

pub const BINDING_SOAP: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

pub const NAMEID_FORMAT_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
pub const NAMEID_FORMAT_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
pub const NAMEID_FORMAT_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
pub const NAMEID_FORMAT_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

pub const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub const STATUS_RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
/// Second level: the user cannot be authenticated without showing a page.
pub const STATUS_NO_PASSIVE: &str = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
/// Second level: the identity provider declines to answer the request.
pub const STATUS_REQUEST_DENIED: &str = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
/// Second level: the user cannot sign in the way asked for.
pub const STATUS_NO_AUTHN_CONTEXT: &str = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext";
/// Second level: no identifier of the format asked for.
pub const STATUS_INVALID_NAME_ID_POLICY: &str =
    "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";
/// Second level: some participant's session may still be open.
pub const STATUS_PARTIAL_LOGOUT: &str = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
pub const ATTRNAME_FORMAT_BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
pub const AUTHN_CONTEXT_PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password";
/// The REFEDS MFA Profile: factors of two different types.
pub const AUTHN_CONTEXT_MFA: &str = "https://refeds.org/profile/mfa";
pub const AUTHN_CONTEXT_PASSWORD_PROTECTED: &str =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
/// Any method this list has no class for (passkeys, brokered sign-ins).
pub const AUTHN_CONTEXT_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

pub const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ALG_EXC_C14N_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
pub const TRANSFORM_ENVELOPED_SIGNATURE: &str =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const ALG_DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const ALG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

/// Longest `RelayState` taken from a Service Provider. The specification says
/// 80 bytes; deployed ones send the page to return to.
pub const MAX_RELAY_STATE_BYTES: usize = 2048;

/// Domain errors for SAML 2.0 XML processing, cryptography, and protocol validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SamlError {
    #[error("XML exceeds maximum allowed size")]
    XmlTooLarge,
    #[error("DTD and entity declarations are forbidden (XXE defense)")]
    XxeRejected,
    #[error("malformed XML: {0}")]
    InvalidXml(String),
    #[error("duplicate XML ID attribute detected: {0}")]
    DuplicateId(String),
    #[error("XML signature wrapping violation: {0}")]
    SignatureWrapping(String),
    #[error("unsupported XMLDSig algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid X.509 certificate: {0}")]
    InvalidCertificate(String),
    #[error("XML signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("SAML cryptographic error: {0}")]
    Crypto(String),
    #[error("invalid SAML metadata: {0}")]
    InvalidMetadata(String),
    #[error("invalid SAML request: {0}")]
    InvalidRequest(String),
    #[error("invalid SAML response: {0}")]
    InvalidResponse(String),
    #[error("SAML response status is not Success: {0}")]
    StatusNotSuccess(String),
    #[error("SAML Issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch { expected: String, actual: String },
    #[error("SAML Destination mismatch: expected {expected}, got {actual}")]
    DestinationMismatch { expected: String, actual: String },
    #[error("SAML Recipient mismatch: expected {expected}, got {actual}")]
    RecipientMismatch { expected: String, actual: String },
    #[error("SAML AudienceRestriction does not include expected SP {expected}")]
    AudienceMismatch { expected: String },
    #[error("SAML InResponseTo does not match expected AuthnRequest")]
    InResponseToMismatch,
    #[error("SAML assertion has expired (NotOnOrAfter)")]
    AssertionExpired,
    #[error("SAML assertion is not yet valid (NotBefore)")]
    AssertionNotYetValid,
    #[error("SAML encoding error: {0}")]
    Encoding(String),
    #[error("SAML validation error: {0}")]
    Validation(String),
}

impl From<SamlError> for hekatekey_core::Error {
    fn from(err: SamlError) -> Self {
        hekatekey_core::Error::bad_request(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing_key::{
        generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
        SigningAlgorithm,
    };
    use chrono::{Duration, Utc};

    fn test_signer(alg: SigningAlgorithm, cn: &str) -> SamlXmlSigner {
        let kek = KeyEncryptionKey::from_bytes(&[0x42; 32]).expect("valid kek");
        let generated = generate_signing_key_for(alg, &kek).expect("generate key");
        let ring = KeyEncryptionKeyRing::new(kek);
        let pkcs8 = open_private_key(&ring, &generated.kid, &generated.sealed_private)
            .expect("open private key");
        let cert_pem = build_self_signed_cert(&pkcs8, alg, cn, Utc::now(), &generated.kid)
            .expect("build cert");
        let saml_alg = match alg {
            SigningAlgorithm::Rs256 => SamlSigningAlgorithm::RsaSha256,
            SigningAlgorithm::Es256 => SamlSigningAlgorithm::EcdsaSha256,
            _ => unreachable!(),
        };
        SamlXmlSigner::from_pkcs8_and_cert(saml_alg, &pkcs8, &cert_pem).expect("signer")
    }

    #[test]
    fn c14n_exclusive_round_trip_and_namespace_pruning() {
        // Outer element declares unused `xmlns:unused` and `xmlns:samlp`.
        // Exclusive C14N of inner <saml:Assertion> must render only visibly utilized `saml`,
        // sort attributes lexicographically, expand self-closing tags, and strip comments.
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:unused="http://unused.example"><!-- comment --><saml:Assertion Version="2.0" ID="_a1"><saml:Issuer>https://idp.example</saml:Issuer><saml:Empty/></saml:Assertion></samlp:Response>"#;
        let doc = parse_xml_strict(xml).unwrap();
        let assertion = doc
            .root_element()
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "Assertion")
            .unwrap();
        let c14n = canonicalize_exclusive(assertion, None, &[]);
        assert_eq!(
            c14n,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0"><saml:Issuer>https://idp.example</saml:Issuer><saml:Empty></saml:Empty></saml:Assertion>"#
        );
        // Round-trip: canonicalizing the canonical output is idempotent.
        let doc2 = parse_xml_strict(&c14n).unwrap();
        let c14n2 = canonicalize_exclusive(doc2.root_element(), None, &[]);
        assert_eq!(c14n, c14n2);
    }

    #[test]
    fn xxe_doctype_and_entity_rejected_everywhere() {
        let xxe_doctype = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&xxe;</samlp:Response>"#;
        assert_eq!(
            parse_xml_strict(xxe_doctype).unwrap_err(),
            SamlError::XxeRejected
        );
        assert_eq!(
            parse_idp_metadata(xxe_doctype).unwrap_err(),
            SamlError::XxeRejected
        );
        assert_eq!(
            parse_authn_request_xml(xxe_doctype).unwrap_err(),
            SamlError::XxeRejected
        );

        let entity_only = r#"<!entity lol "lol"><root/>"#;
        assert_eq!(
            reject_dtd_and_entities(entity_only).unwrap_err(),
            SamlError::XxeRejected
        );
    }

    #[test]
    fn protocol_messages_refuse_comments_and_processing_instructions() {
        assert!(parse_protocol_message("<a><b>text</b></a>").is_ok());
        for xml in ["<a><!-- note --></a>", "<a><?pi data?></a>"] {
            assert!(matches!(
                parse_protocol_message(xml).unwrap_err(),
                SamlError::InvalidXml(_)
            ));
        }
        // Metadata files often carry comments; only messages are held to this.
        assert!(parse_xml_strict("<a><!-- note --></a>").is_ok());
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |levels: usize| format!("{}{}", "<a>".repeat(levels), "</a>".repeat(levels));
        assert!(parse_xml_strict(&nested(c14n::MAX_XML_DEPTH)).is_ok());
        assert!(matches!(
            parse_xml_strict(&nested(c14n::MAX_XML_DEPTH + 1)).unwrap_err(),
            SamlError::InvalidXml(_)
        ));
    }

    #[test]
    fn element_text_is_the_whole_text_or_nothing() {
        let text = |xml: &str| element_text(parse_xml_strict(xml).unwrap().root_element());
        assert_eq!(text("<a>one &amp; two</a>").as_deref(), Some("one & two"));
        assert_eq!(text("<a>one<b/>two</a>"), None);
        assert_eq!(text("<a>one<!-- note -->two</a>"), None);
        assert_eq!(text("<a/>"), None);
    }

    #[test]
    fn rsa_sha256_and_ecdsa_sha256_sign_and_verify_full_response() {
        let now = Utc::now();
        for alg in [SigningAlgorithm::Rs256, SigningAlgorithm::Es256] {
            let signer = test_signer(alg, "https://idp.example.com");
            let groups = vec!["engineering".to_string(), "security".to_string()];
            let built = build_signed_saml_response(
                &SamlResponseBuildParams {
                    idp_entity_id: "https://idp.example.com",
                    sp_entity_id: "https://sp.example.com/saml/acme/metadata",
                    acs_url: "https://sp.example.com/saml/acme/okta/acs",
                    in_response_to: Some("_req_123"),
                    name_id: "alice@example.com",
                    name_id_format: NAMEID_FORMAT_EMAIL,
                    session_index: "_sess_1",
                    email: Some("alice@example.com"),
                    given_name: Some("Alice"),
                    surname: Some("Lovelace"),
                    display_name: Some("Alice Lovelace"),
                    groups: &groups,
                    sign_response: true,
                    sign_assertion: true,
                    now,
                    authn_instant: now,
                    authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                    assertion_ttl: Duration::minutes(5),
                    ..SamlResponseBuildParams::default()
                },
                &signer,
            )
            .expect("build signed response");

            let validated = validate_saml_response(
                &built.base64,
                &SamlResponseValidationParams {
                    idp_entity_id: "https://idp.example.com",
                    idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                    sp_entity_id: "https://sp.example.com/saml/acme/metadata",
                    acs_url: "https://sp.example.com/saml/acme/okta/acs",
                    expected_in_response_to: Some("_req_123"),
                    require_in_response_to: true,
                    want_assertions_signed: true,
                    now,
                    clock_skew_seconds: 60,
                },
            )
            .expect("validate signed response");

            assert_eq!(validated.name_id, "alice@example.com");
            assert_eq!(validated.email.as_deref(), Some("alice@example.com"));
            assert_eq!(validated.given_name.as_deref(), Some("Alice"));
            assert_eq!(validated.surname.as_deref(), Some("Lovelace"));
            assert_eq!(validated.groups, vec!["engineering", "security"]);
            assert_eq!(validated.in_response_to.as_deref(), Some("_req_123"));
        }
    }

    #[test]
    fn xsw_attack_unsigned_sibling_assertion_rejected() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Es256, "https://idp.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_xsw"),
                name_id: "bob@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_bob",
                email: Some("bob@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: false,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        // Inject an unsigned evil sibling Assertion claiming admin@example.com right before the signed Assertion.
        let evil_assertion = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"_evil_1\" Version=\"2.0\" IssueInstant=\"{t}\">\
             <saml:Issuer>https://idp.example.com</saml:Issuer>\
             <saml:Subject><saml:NameID>admin@example.com</saml:NameID>\
             <saml:SubjectConfirmation Method=\"{CM_BEARER}\">\
             <saml:SubjectConfirmationData InResponseTo=\"_req_xsw\" NotOnOrAfter=\"{exp}\" Recipient=\"https://sp.example.com/acs\"/>\
             </saml:SubjectConfirmation></saml:Subject>\
             <saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example.com/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
             </saml:Assertion>",
            t = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            exp = (now + Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
        let wrapped = built.xml.replacen(
            "<saml:Assertion",
            &format!("{evil_assertion}<saml:Assertion"),
            1,
        );

        let err = validate_saml_response_xml(
            &wrapped,
            &SamlResponseValidationParams {
                idp_entity_id: "https://idp.example.com",
                idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                expected_in_response_to: Some("_req_xsw"),
                require_in_response_to: true,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SamlError::SignatureWrapping(_)),
            "expected XSW rejection, got {err:?}"
        );
    }

    #[test]
    fn xsw_attack_duplicate_id_rejected() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Es256, "https://idp.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_dup"),
                name_id: "bob@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_dup",
                email: Some("bob@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: false,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        // Inject a decoy <samlp:Extensions> element reusing the exact Assertion ID.
        let decoy = format!("<samlp:Extensions ID=\"{}\"/>", built.assertion_id);
        let with_dup = built
            .xml
            .replacen("<samlp:Status>", &format!("{decoy}<samlp:Status>"), 1);

        let err = validate_saml_response_xml(
            &with_dup,
            &SamlResponseValidationParams {
                idp_entity_id: "https://idp.example.com",
                idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                expected_in_response_to: Some("_req_dup"),
                require_in_response_to: true,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SamlError::DuplicateId(_)),
            "expected DuplicateId, got {err:?}"
        );
    }

    #[test]
    fn tampered_attribute_after_signing_rejected() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Rs256, "https://idp.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_tamper"),
                name_id: "bob@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_t",
                email: Some("bob@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: true,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        let tampered = built.xml.replace("bob@example.com", "ceo@example.com");
        let err = validate_saml_response_xml(
            &tampered,
            &SamlResponseValidationParams {
                idp_entity_id: "https://idp.example.com",
                idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                expected_in_response_to: Some("_req_tamper"),
                require_in_response_to: true,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SamlError::InvalidSignature(_)),
            "expected InvalidSignature, got {err:?}"
        );
    }

    #[test]
    fn expired_wrong_audience_wrong_recipient_and_untrusted_cert_rejected() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Es256, "https://idp.example.com");
        let other_signer = test_signer(SigningAlgorithm::Es256, "https://attacker.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_1"),
                name_id: "alice@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_1",
                email: Some("alice@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: true,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        let base_params = SamlResponseValidationParams {
            idp_entity_id: "https://idp.example.com",
            idp_x509_certs_pem: &[signer.cert_pem().to_string()],
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            expected_in_response_to: Some("_req_1"),
            require_in_response_to: true,
            want_assertions_signed: true,
            now,
            clock_skew_seconds: 60,
        };

        // 1. Expired (10 minutes in future, past 5m TTL + 60s skew)
        let mut expired_params = base_params.clone();
        expired_params.now = now + Duration::minutes(10);
        assert_eq!(
            validate_saml_response_xml(&built.xml, &expired_params).unwrap_err(),
            SamlError::AssertionExpired
        );

        // 2. Wrong Audience
        let mut wrong_aud = base_params.clone();
        wrong_aud.sp_entity_id = "https://other-sp.example.com/metadata";
        assert!(matches!(
            validate_saml_response_xml(&built.xml, &wrong_aud).unwrap_err(),
            SamlError::AudienceMismatch { .. }
        ));

        // 3. Wrong Recipient / Destination
        let mut wrong_rec = base_params.clone();
        wrong_rec.acs_url = "https://evil.example.com/acs";
        assert!(matches!(
            validate_saml_response_xml(&built.xml, &wrong_rec).unwrap_err(),
            SamlError::DestinationMismatch { .. } | SamlError::RecipientMismatch { .. }
        ));

        // 4. Wrong InResponseTo
        let mut wrong_irt = base_params.clone();
        wrong_irt.expected_in_response_to = Some("_different_req");
        assert_eq!(
            validate_saml_response_xml(&built.xml, &wrong_irt).unwrap_err(),
            SamlError::InResponseToMismatch
        );

        // 5. Untrusted signing cert (even though valid cert is embedded in XML KeyInfo!)
        let mut wrong_cert = base_params.clone();
        let untrusted = [other_signer.cert_pem().to_string()];
        wrong_cert.idp_x509_certs_pem = &untrusted;
        assert!(matches!(
            validate_saml_response_xml(&built.xml, &wrong_cert).unwrap_err(),
            SamlError::InvalidSignature(_)
        ));
    }

    #[test]
    fn an_assertion_says_until_when_it_is_accepted_and_how_old_the_sign_in_is() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Es256, "https://idp.test");
        let respond = |authn_instant, omit_authn_statement| {
            let params = SamlResponseBuildParams {
                idp_entity_id: "https://idp.test",
                sp_entity_id: "https://sp.test",
                acs_url: "https://sp.test/acs",
                name_id: "ada",
                name_id_format: NAMEID_FORMAT_PERSISTENT,
                session_index: "_s",
                sign_assertion: true,
                now,
                authn_instant,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                omit_authn_statement,
                ..SamlResponseBuildParams::default()
            };
            build_signed_saml_response(&params, &signer).unwrap().xml
        };
        let certs = [signer.cert_pem().to_string()];
        let validate = |xml: &str, now| {
            let params = SamlResponseValidationParams {
                idp_entity_id: "https://idp.test",
                idp_x509_certs_pem: &certs,
                sp_entity_id: "https://sp.test",
                acs_url: "https://sp.test/acs",
                expected_in_response_to: None,
                require_in_response_to: false,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            };
            validate_saml_response_xml(xml, &params)
        };
        let second = Duration::seconds(1);

        let long_ago = now - Duration::days(30);
        let xml = respond(long_ago, false);
        let valid = validate(&xml, now).unwrap();
        assert_eq!(
            valid.authn_instant.unwrap().timestamp(),
            long_ago.timestamp()
        );
        // Its last moment is after `not_on_or_after`, by the skew.
        assert_eq!(
            valid.accepted_until,
            valid.not_on_or_after + Duration::seconds(60)
        );
        assert!(validate(&xml, valid.accepted_until - second).is_ok());
        assert_eq!(
            validate(&xml, valid.accepted_until).unwrap_err(),
            SamlError::AssertionExpired
        );

        assert!(validate(&respond(now + second * 50, false), now).is_ok());
        assert_eq!(
            validate(&respond(now + second * 70, false), now).unwrap_err(),
            SamlError::AssertionNotYetValid
        );
        let silent = validate(&respond(now, true), now).unwrap();
        assert_eq!(silent.authn_instant, None);
    }

    #[test]
    fn metadata_and_authn_request_round_trips() {
        let signer = test_signer(SigningAlgorithm::Rs256, "https://idp.example.com");
        let idp_xml = generate_idp_metadata(
            "https://idp.example.com/saml/acme/idp",
            "https://idp.example.com/saml/acme/idp/sso",
            Some("https://idp.example.com/saml/acme/idp/slo"),
            false,
            &[signer.cert_pem()],
        )
        .unwrap();
        let parsed = parse_idp_metadata(&idp_xml).unwrap();
        assert_eq!(parsed.entity_id, "https://idp.example.com/saml/acme/idp");
        assert_eq!(
            parsed.sso_redirect_url.as_deref(),
            Some("https://idp.example.com/saml/acme/idp/sso")
        );
        assert_eq!(
            parsed.sso_post_url.as_deref(),
            Some("https://idp.example.com/saml/acme/idp/sso")
        );

        let sp_xml = generate_sp_metadata(
            "https://sp.example.com/saml/acme/metadata",
            "https://sp.example.com/saml/acme/okta/acs",
            NAMEID_FORMAT_EMAIL,
            None,
        );
        assert!(sp_xml.contains("SPSSODescriptor"));
        assert!(sp_xml.contains("https://sp.example.com/saml/acme/okta/acs"));

        let req_id = generate_saml_id();
        let req_xml = build_authn_request(&AuthnRequestParams {
            id: &req_id,
            issue_instant: Utc::now(),
            destination: "https://idp.example.com/sso",
            acs_url: "https://sp.example.com/acs",
            sp_entity_id: "https://sp.example.com/metadata",
            name_id_format: NAMEID_FORMAT_EMAIL,
            force_authn: false,
        });

        let redirect_url =
            encode_redirect_binding("https://idp.example.com/sso", &req_xml, Some("/dashboard"))
                .unwrap();
        let parsed_url = url::Url::parse(&redirect_url).unwrap();
        let saml_req_param = parsed_url
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .unwrap()
            .1
            .into_owned();
        let decoded = parse_authn_request_redirect(&saml_req_param).unwrap();
        assert_eq!(decoded.id, req_id);
        assert_eq!(decoded.issuer, "https://sp.example.com/metadata");
        assert_eq!(
            decoded.acs_url.as_deref(),
            Some("https://sp.example.com/acs")
        );

        let post_b64 = encode_post_binding(&req_xml);
        let decoded_post = parse_authn_request_post(&post_b64).unwrap();
        assert_eq!(decoded_post.id, req_id);
    }

    #[test]
    fn metadata_import_keeps_every_signing_certificate() {
        let [first, second, encryption] = ["one", "two", "three"].map(|cn| {
            test_signer(SigningAlgorithm::Rs256, cn)
                .cert_pem()
                .to_string()
        });
        let metadata = |certs: &[&str]| {
            generate_idp_metadata(
                "https://idp.test",
                "https://idp.test/sso",
                None,
                false,
                certs,
            )
            .unwrap()
        };
        let trusted = |xml: &str| parse_idp_metadata(xml).map(|idp| idp.x509_certs_pem);
        let clean = |certs: &[&str]| -> Vec<String> {
            certs.iter().map(|cert| cert.trim().to_string()).collect()
        };

        let both = metadata(&[&first, &second]);
        assert_eq!(
            both.matches("<md:KeyDescriptor use=\"signing\">").count(),
            2
        );
        let expected = clean(&[&first, &second]);
        assert_eq!(der_of(&trusted(&both).unwrap()), der_of(&expected));

        // Without `use` a certificate signs too, beside one that says so.
        let unmarked = both.replacen(" use=\"signing\"", "", 1);
        assert_eq!(der_of(&trusted(&unmarked).unwrap()), der_of(&expected));

        // One for encryption never signs; one published twice counts once.
        let mixed = metadata(&[&encryption, &first, &first]).replacen(
            "use=\"signing\"",
            "use=\"encryption\"",
            1,
        );
        assert_eq!(der_of(&trusted(&mixed).unwrap()), der_of(&clean(&[&first])));
        let only_encryption =
            metadata(&[&encryption]).replacen("use=\"signing\"", "use=\"encryption\"", 1);
        assert!(trusted(&only_encryption).is_err());
    }

    fn der_of(certs: &[String]) -> Vec<Vec<u8>> {
        certs
            .iter()
            .map(|cert| parse_x509_cert_der(cert).unwrap())
            .collect()
    }

    #[test]
    fn a_list_of_certificates_is_bounded_and_one_per_entry() {
        let certs: Vec<String> = (0..=models::MAX_SIGNING_CERTS)
            .map(|n| {
                test_signer(SigningAlgorithm::Es256, &n.to_string())
                    .cert_pem()
                    .to_string()
            })
            .collect();
        assert!(validate_signing_certs(&certs[1..]).is_ok());
        assert!(validate_signing_certs(&certs).is_err());
        assert!(validate_signing_certs::<String>(&[]).is_err());
        assert!(validate_signing_certs(&[certs[..2].join("\n")]).is_err());
    }

    #[test]
    fn xsw_assertion_hidden_in_extensions_and_sha1_rejected() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Rs256, "https://idp.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_ext"),
                name_id: "user@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_ext",
                email: Some("user@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: false,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        // Wrap the signed assertion inside <samlp:Extensions> instead of direct child of Response (XSW5/7).
        let moved = built
            .xml
            .replace("<saml:Assertion", "<samlp:Extensions><saml:Assertion")
            .replace("</saml:Assertion>", "</saml:Assertion></samlp:Extensions>");
        let err = validate_saml_response_xml(
            &moved,
            &SamlResponseValidationParams {
                idp_entity_id: "https://idp.example.com",
                idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                expected_in_response_to: Some("_req_ext"),
                require_in_response_to: true,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, SamlError::SignatureWrapping(_)),
            "got {err:?}"
        );

        // Downgrade signature method to RSA-SHA1: must be rejected as UnsupportedAlgorithm.
        let sha1_downgraded = built
            .xml
            .replace(ALG_RSA_SHA256, "http://www.w3.org/2000/09/xmldsig#rsa-sha1");
        let err2 = validate_saml_response_xml(
            &sha1_downgraded,
            &SamlResponseValidationParams {
                idp_entity_id: "https://idp.example.com",
                idp_x509_certs_pem: &[signer.cert_pem().to_string()],
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                expected_in_response_to: Some("_req_ext"),
                require_in_response_to: true,
                want_assertions_signed: true,
                now,
                clock_skew_seconds: 60,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err2, SamlError::UnsupportedAlgorithm(_)),
            "got {err2:?}"
        );
    }

    #[test]
    fn response_only_signature_respects_want_assertions_signed_policy() {
        let now = Utc::now();
        let signer = test_signer(SigningAlgorithm::Es256, "https://idp.example.com");
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_resp_only"),
                name_id: "carol@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_c",
                email: Some("carol@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: true,
                sign_assertion: false,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();

        let mut params = SamlResponseValidationParams {
            idp_entity_id: "https://idp.example.com",
            idp_x509_certs_pem: &[signer.cert_pem().to_string()],
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            expected_in_response_to: Some("_req_resp_only"),
            require_in_response_to: true,
            want_assertions_signed: true,
            now,
            clock_skew_seconds: 60,
        };
        assert!(matches!(
            validate_saml_response_xml(&built.xml, &params).unwrap_err(),
            SamlError::InvalidSignature(_)
        ));

        params.want_assertions_signed = false;
        let ok = validate_saml_response_xml(&built.xml, &params).unwrap();
        assert_eq!(ok.name_id, "carol@example.com");
    }

    #[test]
    fn post_binding_html_has_zero_js_fallback_escaping_and_strict_csp() {
        let html = render_post_binding_html(
            "https://sp.example.com/acs?x=1&y=\"2\"",
            "SAMLResponse",
            "PHNhbWw+Cg==",
            Some("relay<script>alert(1)</script>"),
            "nonce123",
        );
        assert!(html.contains("<noscript>"));
        assert!(html.contains("<button type=\"submit\">Continue</button>"));
        assert!(html.contains("nonce=\"nonce123\""));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let csp = post_binding_csp(&["https://sp.example.com/acs"], "nonce123");
        assert!(csp.contains("script-src 'nonce-nonce123'"));
        assert!(csp.contains("form-action https://sp.example.com"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn a_logout_request_is_read() {
        let lr_xml = format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
             ID=\"_lo_1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\" \
             Destination=\"https://idp.example.com/slo\">\
             <saml:Issuer>https://sp.example.com/metadata</saml:Issuer>\
             <saml:NameID>alice@example.com</saml:NameID>\
             <samlp:SessionIndex>_sess_1</samlp:SessionIndex>\
             </samlp:LogoutRequest>"
        );
        let parsed = parse_logout_request_xml(&lr_xml).unwrap();
        assert_eq!(parsed.id, "_lo_1");
        assert_eq!(parsed.issuer, "https://sp.example.com/metadata");
        assert_eq!(parsed.name_id, "alice@example.com");
        assert_eq!(parsed.session_indexes, ["_sess_1"]);
    }

    #[test]
    fn unsigned_response_in_response_to_is_ignored_when_only_assertion_is_signed() {
        let signer = test_signer(SigningAlgorithm::Rs256, "https://idp.example.com");
        let now = Utc::now();
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: None,
                name_id: "carol@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_idp_init",
                email: Some("carol@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: false,
                sign_assertion: true,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();
        let wrapped = built.xml.replacen(
            "<samlp:Response ",
            "<samlp:Response InResponseTo=\"_unsigned_req\" ",
            1,
        );
        let params = SamlResponseValidationParams {
            idp_entity_id: "https://idp.example.com",
            idp_x509_certs_pem: &[signer.cert_pem().to_string()],
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            expected_in_response_to: None,
            require_in_response_to: false,
            want_assertions_signed: true,
            now,
            clock_skew_seconds: 60,
        };
        let validated = validate_saml_response_xml(&wrapped, &params).unwrap();
        assert_eq!(validated.in_response_to, None);
    }

    #[test]
    fn every_audience_restriction_must_match_the_service_provider() {
        let signer = test_signer(SigningAlgorithm::Rs256, "https://idp.example.com");
        let now = Utc::now();
        let built = build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: "https://idp.example.com",
                sp_entity_id: "https://sp.example.com/metadata",
                acs_url: "https://sp.example.com/acs",
                in_response_to: Some("_req_aud"),
                name_id: "alice@example.com",
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_sess_aud",
                email: Some("alice@example.com"),
                given_name: None,
                surname: None,
                display_name: None,
                groups: &[],
                sign_response: false,
                sign_assertion: false,
                now,
                authn_instant: now,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            &signer,
        )
        .unwrap();
        let extra = "<saml:AudienceRestriction><saml:Audience>https://other-sp.example.com/metadata</saml:Audience></saml:AudienceRestriction></saml:Conditions>";
        let unsigned = built.xml.replacen("</saml:Conditions>", extra, 1);
        let signed = xmldsig::sign_enveloped_xml(&unsigned, &built.response_id, &signer).unwrap();
        let params = SamlResponseValidationParams {
            idp_entity_id: "https://idp.example.com",
            idp_x509_certs_pem: &[signer.cert_pem().to_string()],
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            expected_in_response_to: Some("_req_aud"),
            require_in_response_to: true,
            want_assertions_signed: false,
            now,
            clock_skew_seconds: 60,
        };
        assert!(matches!(
            validate_saml_response_xml(&signed, &params).unwrap_err(),
            SamlError::AudienceMismatch { .. }
        ));
    }

    #[test]
    fn saml_endpoint_urls_require_https_or_loopback_without_userinfo() {
        for good in [
            "https://idp.example.com/sso",
            "http://localhost:8080/sso",
            "http://127.0.0.1:8080/sso",
            "http://[::1]:8080/sso",
        ] {
            assert!(validate_http_url("ssoUrl", good).is_ok(), "{good}");
        }
        for bad in [
            "http://idp.example.com/sso",
            "https://user:pass@idp.example.com/sso",
            "https://idp.example.com/sso#frag",
            "javascript:alert(1)",
        ] {
            assert!(validate_http_url("ssoUrl", bad).is_err(), "{bad}");
        }
    }
}
