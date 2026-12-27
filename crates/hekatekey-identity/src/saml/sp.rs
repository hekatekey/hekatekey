//! Phase 1 — SAML 2.0 Service Provider (SP / Enterprise SSO Broker):
//! - `AuthnRequest` generation & HTTP-Redirect (DEFLATE + base64 + URL-encode) / HTTP-POST encoding
//! - Hardened `SAMLResponse` verification (XXE, duplicate ID, XSW defenses, XMLDSig RSA/ECDSA,
//!   Issuer, Destination, InResponseTo, Recipient, Audience, NotBefore/NotOnOrAfter, attribute extraction).

use std::collections::BTreeMap;
use std::io::Write as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rand_core::{OsRng, RngCore as _};
use roxmltree::Node;

use super::c14n::{
    element_text, parse_protocol_message, validate_unique_ids, xml_escape, MAX_XML_BYTES,
};
use super::models::ValidatedSamlAssertion;
use super::xmldsig::{extract_public_key_from_pem, verify_enveloped_signature, X509PublicKey};
use super::{SamlError, BINDING_HTTP_POST, CM_BEARER, NS_DS, NS_SAML, NS_SAMLP, STATUS_SUCCESS};

/// Default clock-skew tolerance for `NotBefore` / `NotOnOrAfter` checks (seconds).
pub const DEFAULT_SAML_CLOCK_SKEW_SECONDS: i64 = 60;

/// Generate a cryptographically random SAML 2.0 NCName-compliant ID (`_<32 hex chars>`).
/// Per XML Schema ID / SAML 2.0 Core §1.3.4, IDs must start with a letter or `_`.
pub fn generate_saml_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(33);
    out.push('_');
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parameters for building a SAML 2.0 `<samlp:AuthnRequest>`.
#[derive(Clone, Debug)]
pub struct AuthnRequestParams<'a> {
    pub id: &'a str,
    pub issue_instant: DateTime<Utc>,
    pub destination: &'a str,
    pub acs_url: &'a str,
    pub sp_entity_id: &'a str,
    pub name_id_format: &'a str,
    pub force_authn: bool,
}

/// Build an unsigned SAML 2.0 `<samlp:AuthnRequest>` XML document.
pub fn build_authn_request(params: &AuthnRequestParams<'_>) -> String {
    let instant = params
        .issue_instant
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let force_attr = if params.force_authn {
        " ForceAuthn=\"true\""
    } else {
        ""
    };
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{instant}\" \
         Destination=\"{dest}\" \
         AssertionConsumerServiceURL=\"{acs}\" \
         ProtocolBinding=\"{BINDING_HTTP_POST}\"{force_attr}>\
         <saml:Issuer>{issuer}</saml:Issuer>\
         <samlp:NameIDPolicy Format=\"{name_id_format}\" AllowCreate=\"true\"/>\
         </samlp:AuthnRequest>",
        id = xml_escape(params.id),
        dest = xml_escape(params.destination),
        acs = xml_escape(params.acs_url),
        issuer = xml_escape(params.sp_entity_id),
        name_id_format = xml_escape(params.name_id_format),
    )
}

/// A message as the redirect binding carries it: raw DEFLATE, then base64.
pub(super) fn deflate_base64(xml: &str) -> Result<String, SamlError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .map_err(|e| SamlError::Encoding(format!("DEFLATE write failed: {e}")))?;
    let deflated = encoder
        .finish()
        .map_err(|e| SamlError::Encoding(format!("DEFLATE finish failed: {e}")))?;
    Ok(STANDARD.encode(&deflated))
}

/// Encode a SAML `AuthnRequest` for HTTP-Redirect binding (SAML 2.0 Bindings §3.4.4.1):
/// raw DEFLATE (RFC 1951) -> standard base64 -> URL query parameter `SAMLRequest` (+ optional `RelayState`).
pub fn encode_redirect_binding(
    sso_url: &str,
    saml_request_xml: &str,
    relay_state: Option<&str>,
) -> Result<String, SamlError> {
    let b64 = deflate_base64(saml_request_xml)?;

    let mut parsed = url::Url::parse(sso_url)
        .map_err(|e| SamlError::Validation(format!("invalid IdP SSO URL: {e}")))?;
    {
        let mut pairs = parsed.query_pairs_mut();
        pairs.append_pair("SAMLRequest", &b64);
        if let Some(rs) = relay_state.filter(|s| !s.is_empty()) {
            pairs.append_pair("RelayState", rs);
        }
    }
    Ok(parsed.into())
}

/// Encode a SAML `AuthnRequest` for HTTP-POST binding (standard base64).
pub fn encode_post_binding(saml_request_xml: &str) -> String {
    STANDARD.encode(saml_request_xml.as_bytes())
}

/// Validation parameters for verifying a received SAML 2.0 `SAMLResponse`.
#[derive(Clone, Debug)]
pub struct SamlResponseValidationParams<'a> {
    /// Expected IdP `entityID` (`<saml:Issuer>`).
    pub idp_entity_id: &'a str,
    /// Trusted IdP X.509 certificates in PEM form (never read from the XML!).
    /// A signature by any of them is accepted.
    pub idp_x509_certs_pem: &'a [String],
    /// Our SP `entityID` (checked against `<saml:Audience>`).
    pub sp_entity_id: &'a str,
    /// Our exact ACS URL (checked against `Response/@Destination` and `SubjectConfirmationData/@Recipient`).
    pub acs_url: &'a str,
    /// Expected `InResponseTo` request ID (SP-initiated SSO). If `Some`, MUST match both
    /// `Response/@InResponseTo` (when present) and `SubjectConfirmationData/@InResponseTo`.
    pub expected_in_response_to: Option<&'a str>,
    /// If `true`, reject unsolicited responses without `InResponseTo`.
    pub require_in_response_to: bool,
    /// If `true`, the `<saml:Assertion>` itself MUST carry a valid enveloped XMLDSig signature.
    /// If `false`, either the `<samlp:Response>` or `<saml:Assertion>` (or both) MUST be signed.
    pub want_assertions_signed: bool,
    /// Current wall clock for `NotBefore` / `NotOnOrAfter` checks.
    pub now: DateTime<Utc>,
    /// Clock skew allowance in seconds (default 60s).
    pub clock_skew_seconds: i64,
}

/// Base64-decode, strictly parse, verify signatures with full XSW/XXE defenses,
/// validate all SAML 2.0 Web SSO profile invariants, and extract claims from the
/// **exact verified `<saml:Assertion>`** element.
pub fn validate_saml_response(
    saml_response_b64: &str,
    params: &SamlResponseValidationParams<'_>,
) -> Result<ValidatedSamlAssertion, SamlError> {
    let cleaned_b64: String = saml_response_b64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned_b64.is_empty() {
        return Err(SamlError::InvalidXml("empty SAMLResponse".into()));
    }
    // Base64 expands by 4/3; bound before decoding to prevent OOM.
    if cleaned_b64.len() > MAX_XML_BYTES * 2 {
        return Err(SamlError::XmlTooLarge);
    }
    let xml_bytes = STANDARD
        .decode(&cleaned_b64)
        .map_err(|e| SamlError::InvalidXml(format!("invalid SAMLResponse base64: {e}")))?;
    if xml_bytes.len() > MAX_XML_BYTES {
        return Err(SamlError::XmlTooLarge);
    }
    let xml = String::from_utf8(xml_bytes)
        .map_err(|_| SamlError::InvalidXml("SAMLResponse is not valid UTF-8".into()))?;

    validate_saml_response_xml(&xml, params)
}

fn trusted_keys(
    params: &SamlResponseValidationParams<'_>,
) -> Result<Vec<X509PublicKey>, SamlError> {
    params
        .idp_x509_certs_pem
        .iter()
        .map(|cert| extract_public_key_from_pem(cert))
        .collect()
}

/// Check that the Response `root` is this identity provider's answer to this
/// service provider: its `Destination`, `Issuer` and `InResponseTo`, which is
/// returned.
fn check_response_addressing<'a>(
    root: Node<'a, '_>,
    params: &SamlResponseValidationParams<'_>,
    response_signed: bool,
) -> Result<Option<&'a str>, SamlError> {
    // @Destination (required if Response is signed; if present MUST match acs_url).
    match root.attribute("Destination") {
        Some(dest) if dest == params.acs_url => {}
        Some(dest) => {
            return Err(SamlError::DestinationMismatch {
                expected: params.acs_url.to_string(),
                actual: dest.to_string(),
            });
        }
        None if response_signed => {
            return Err(SamlError::DestinationMismatch {
                expected: params.acs_url.to_string(),
                actual: String::new(),
            });
        }
        None => {}
    }

    // Issuer, if present.
    if let Some(resp_issuer) = direct_child(root, NS_SAML, "Issuer") {
        let issuer_text = element_text(resp_issuer).unwrap_or_default();
        let issuer_text = issuer_text.trim();
        if issuer_text != params.idp_entity_id {
            return Err(SamlError::IssuerMismatch {
                expected: params.idp_entity_id.to_string(),
                actual: issuer_text.to_string(),
            });
        }
    }

    // @InResponseTo.
    let resp_in_response_to = root
        .attribute("InResponseTo")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(expected_irt) = params.expected_in_response_to {
        if let Some(actual_irt) = resp_in_response_to {
            if actual_irt != expected_irt {
                return Err(SamlError::InResponseToMismatch);
            }
        } else {
            return Err(SamlError::InResponseToMismatch);
        }
    } else if params.require_in_response_to && resp_in_response_to.is_none() {
        return Err(SamlError::InResponseToMismatch);
    }
    Ok(resp_in_response_to)
}

/// Validate a decoded SAML 2.0 Response XML string.
pub fn validate_saml_response_xml(
    xml: &str,
    params: &SamlResponseValidationParams<'_>,
) -> Result<ValidatedSamlAssertion, SamlError> {
    // 1. XXE-proof parse + duplicate ID rejection across the entire XML document.
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;

    // 2. Root element MUST be <samlp:Response Version="2.0" ID="...">
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != "Response" {
        return Err(SamlError::InvalidResponse(
            "root element must be samlp:Response".into(),
        ));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(SamlError::InvalidResponse(
            "SAML Response Version must be 2.0".into(),
        ));
    }
    let response_id = root
        .attribute("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidResponse("Response missing ID".into()))?
        .to_string();

    // 3. XSW Defense: Count ALL <saml:Assertion> elements anywhere in the document.
    //    Must be EXACTLY ONE, and it MUST be a direct child of the root <samlp:Response>.
    //    This completely defeats XSW1–XSW8 (sibling decoy assertions, wrapped assertions,
    //    assertions hidden inside <Extensions> or <ds:Object>).
    let all_assertions: Vec<Node<'_, '_>> = doc
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().namespace() == Some(NS_SAML)
                && n.tag_name().name() == "Assertion"
        })
        .collect();
    // A refusal carries no assertion: report the status the identity provider
    // signed.
    if all_assertions.is_empty() {
        if let [signature] = direct_signatures(root)[..] {
            let trusted_keys = trusted_keys(params)?;
            verify_enveloped_signature(root, signature, &trusted_keys)?;
            check_response_addressing(root, params, true)?;
            let status = direct_child(root, NS_SAMLP, "Status")
                .and_then(|status| direct_child(status, NS_SAMLP, "StatusCode"))
                .and_then(|code| code.attribute("Value"))
                .filter(|status| *status != STATUS_SUCCESS);
            if let Some(status) = status {
                return Err(SamlError::StatusNotSuccess(status.to_string()));
            }
        }
    }
    if all_assertions.len() != 1 {
        return Err(SamlError::SignatureWrapping(format!(
            "SAML Response must contain exactly 1 Assertion, found {}",
            all_assertions.len()
        )));
    }
    let assertion = all_assertions[0];
    if assertion.parent().map(|p| p.id()) != Some(root.id()) {
        return Err(SamlError::SignatureWrapping(
            "Assertion is not a direct child of root samlp:Response".into(),
        ));
    }

    // Also forbid multiple <ds:Signature> elements on root or assertion.
    let root_sigs = direct_signatures(root);
    if root_sigs.len() > 1 {
        return Err(SamlError::SignatureWrapping(
            "Response contains multiple direct ds:Signature elements".into(),
        ));
    }
    let assertion_sigs = direct_signatures(assertion);
    if assertion_sigs.len() > 1 {
        return Err(SamlError::SignatureWrapping(
            "Assertion contains multiple direct ds:Signature elements".into(),
        ));
    }

    // 4. Verify XML Signature(s) against the configured trusted IdP certificates ONLY.
    let trusted_keys = trusted_keys(params)?;

    let response_signed = if let Some(&sig) = root_sigs.first() {
        verify_enveloped_signature(root, sig, &trusted_keys)?;
        true
    } else {
        false
    };

    let assertion_signed = if let Some(&sig) = assertion_sigs.first() {
        verify_enveloped_signature(assertion, sig, &trusted_keys)?;
        true
    } else {
        false
    };

    if params.want_assertions_signed && !assertion_signed {
        return Err(SamlError::InvalidSignature(
            "Assertion signature is required but missing".into(),
        ));
    }
    if !response_signed && !assertion_signed {
        return Err(SamlError::InvalidSignature(
            "neither Response nor Assertion is signed".into(),
        ));
    }

    // 5. Check <samlp:Status>/<samlp:StatusCode Value="...Success"/>.
    let status = direct_child(root, NS_SAMLP, "Status")
        .ok_or_else(|| SamlError::InvalidResponse("Response missing samlp:Status".into()))?;
    let status_code = direct_child(status, NS_SAMLP, "StatusCode")
        .ok_or_else(|| SamlError::InvalidResponse("Status missing samlp:StatusCode".into()))?;
    let status_val = status_code.attribute("Value").unwrap_or("");
    if status_val != STATUS_SUCCESS {
        return Err(SamlError::StatusNotSuccess(status_val.to_string()));
    }

    // 6. Check who sent the Response, where, and in answer to what.
    let resp_in_response_to = check_response_addressing(root, params, response_signed)?;

    // 7. Validate the EXACT verified <saml:Assertion>.
    if assertion.attribute("Version") != Some("2.0") {
        return Err(SamlError::InvalidResponse(
            "Assertion Version must be 2.0".into(),
        ));
    }
    let assertion_id = assertion
        .attribute("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidResponse("Assertion missing ID".into()))?
        .to_string();

    // Assertion Issuer MUST be present and match configured IdP entityID.
    let assertion_issuer = direct_child(assertion, NS_SAML, "Issuer")
        .and_then(element_text)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidResponse("Assertion missing saml:Issuer".into()))?;
    if assertion_issuer != params.idp_entity_id {
        return Err(SamlError::IssuerMismatch {
            expected: params.idp_entity_id.to_string(),
            actual: assertion_issuer.to_string(),
        });
    }

    let skew = Duration::seconds(params.clock_skew_seconds.max(0));

    // 8. Validate <saml:Subject>, <saml:NameID>, and Bearer <saml:SubjectConfirmationData>.
    let subject = direct_child(assertion, NS_SAML, "Subject")
        .ok_or_else(|| SamlError::InvalidResponse("Assertion missing saml:Subject".into()))?;
    let name_id_node = direct_child(subject, NS_SAML, "NameID")
        .ok_or_else(|| SamlError::InvalidResponse("Subject missing saml:NameID".into()))?;
    let name_id = element_text(name_id_node)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidResponse("empty saml:NameID".into()))?;
    let name_id_format = name_id_node
        .attribute("Format")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Find Bearer SubjectConfirmationData.
    let bearer_conf_data = subject
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "SubjectConfirmation"
                && c.attribute("Method") == Some(CM_BEARER)
        })
        .find_map(|sc| direct_child(sc, NS_SAML, "SubjectConfirmationData"))
        .ok_or_else(|| {
            SamlError::InvalidResponse(
                "Subject missing Bearer SubjectConfirmation/SubjectConfirmationData".into(),
            )
        })?;

    // Check Recipient == acs_url.
    let recipient = bearer_conf_data.attribute("Recipient").unwrap_or("");
    if recipient != params.acs_url {
        return Err(SamlError::RecipientMismatch {
            expected: params.acs_url.to_string(),
            actual: recipient.to_string(),
        });
    }

    // Check SubjectConfirmationData/@NotOnOrAfter (REQUIRED by SAML 2.0 Profiles §4.1.4.2).
    let scd_not_on_or_after_raw = bearer_conf_data.attribute("NotOnOrAfter").ok_or_else(|| {
        SamlError::InvalidResponse("SubjectConfirmationData missing NotOnOrAfter".into())
    })?;
    let scd_not_on_or_after = parse_saml_instant(scd_not_on_or_after_raw)?;
    if params.now - skew >= scd_not_on_or_after {
        return Err(SamlError::AssertionExpired);
    }

    // Check SubjectConfirmationData/@InResponseTo.
    let scd_in_response_to = bearer_conf_data
        .attribute("InResponseTo")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(expected_irt) = params.expected_in_response_to {
        if scd_in_response_to != Some(expected_irt) {
            return Err(SamlError::InResponseToMismatch);
        }
    } else if params.require_in_response_to && scd_in_response_to.is_none() {
        return Err(SamlError::InResponseToMismatch);
    }
    if let (Some(r_irt), Some(s_irt)) = (resp_in_response_to, scd_in_response_to) {
        if r_irt != s_irt {
            return Err(SamlError::InResponseToMismatch);
        }
    }
    let in_response_to = scd_in_response_to
        .or(response_signed.then_some(resp_in_response_to).flatten())
        .map(str::to_string);

    // 9. Validate <saml:Conditions>: NotBefore, NotOnOrAfter, AudienceRestriction.
    let conditions = direct_child(assertion, NS_SAML, "Conditions")
        .ok_or_else(|| SamlError::InvalidResponse("Assertion missing saml:Conditions".into()))?;
    if let Some(nb_raw) = conditions.attribute("NotBefore") {
        let not_before = parse_saml_instant(nb_raw)?;
        if params.now + skew < not_before {
            return Err(SamlError::AssertionNotYetValid);
        }
    }
    let mut effective_not_on_or_after = scd_not_on_or_after;
    if let Some(nooa_raw) = conditions.attribute("NotOnOrAfter") {
        let cond_nooa = parse_saml_instant(nooa_raw)?;
        if params.now - skew >= cond_nooa {
            return Err(SamlError::AssertionExpired);
        }
        if cond_nooa < effective_not_on_or_after {
            effective_not_on_or_after = cond_nooa;
        }
    }

    // Every AudienceRestriction MUST include our sp_entity_id (SAML 2.0 Core §2.5.1.4).
    let audience_restrictions: Vec<_> = conditions
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "AudienceRestriction"
        })
        .collect();
    let audience_matched = !audience_restrictions.is_empty()
        && audience_restrictions.iter().all(|ar| {
            ar.children().any(|aud| {
                aud.is_element()
                    && aud.tag_name().namespace() == Some(NS_SAML)
                    && aud.tag_name().name() == "Audience"
                    && element_text(aud).is_some_and(|text| text.trim() == params.sp_entity_id)
            })
        });
    if !audience_matched {
        return Err(SamlError::AudienceMismatch {
            expected: params.sp_entity_id.to_string(),
        });
    }

    // 10. When the user was authenticated, and the session's index.
    let statement = direct_child(assertion, NS_SAML, "AuthnStatement");
    let authn_instant = statement
        .and_then(|n| n.attribute("AuthnInstant"))
        .map(parse_saml_instant)
        .transpose()?;
    if authn_instant.is_some_and(|instant| params.now + skew < instant) {
        return Err(SamlError::AssertionNotYetValid);
    }
    let session_index = statement
        .and_then(|n| n.attribute("SessionIndex"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // 11. Extract attributes from <saml:AttributeStatement>.
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut friendly_attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for attr_stmt in assertion.children().filter(|c| {
        c.is_element()
            && c.tag_name().namespace() == Some(NS_SAML)
            && c.tag_name().name() == "AttributeStatement"
    }) {
        for attr in attr_stmt.children().filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "Attribute"
        }) {
            let Some(name) = attr
                .attribute("Name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let values: Vec<String> = attr
                .children()
                .filter(|v| {
                    v.is_element()
                        && v.tag_name().namespace() == Some(NS_SAML)
                        && v.tag_name().name() == "AttributeValue"
                })
                .filter_map(element_text)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if values.is_empty() {
                continue;
            }
            let friendly_name = attr.attribute("FriendlyName").map(str::trim);
            if let Some(name) = friendly_name.filter(|name| !name.is_empty()) {
                friendly_attributes
                    .entry(name.to_string())
                    .or_default()
                    .extend(values.iter().cloned());
            }
            attributes
                .entry(name.to_string())
                .or_default()
                .extend(values);
        }
    }

    let email = first_attr(
        &attributes,
        &[
            "email",
            "mail",
            "emailAddress",
            "urn:oid:0.9.2342.19200300.100.1.3",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
        ],
    );
    let given_name = first_attr(
        &attributes,
        &[
            "givenName",
            "firstName",
            "first_name",
            "urn:oid:2.5.4.42",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
        ],
    );
    let surname = first_attr(
        &attributes,
        &[
            "surname",
            "sn",
            "lastName",
            "last_name",
            "urn:oid:2.5.4.4",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
        ],
    );
    let display_name = first_attr(
        &attributes,
        &[
            "displayName",
            "name",
            "cn",
            "urn:oid:2.16.840.1.113730.3.1.241",
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
        ],
    );
    let groups = all_attrs(
        &attributes,
        &[
            "groups",
            "memberOf",
            "Group",
            "Role",
            "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            "http://schemas.xmlsoap.org/claims/Group",
        ],
    );

    Ok(ValidatedSamlAssertion {
        response_id,
        assertion_id,
        issuer: assertion_issuer.to_string(),
        in_response_to,
        name_id,
        name_id_format,
        session_index,
        email,
        given_name,
        surname,
        display_name,
        groups,
        attributes,
        friendly_attributes,
        authn_instant,
        not_on_or_after: effective_not_on_or_after,
        accepted_until: effective_not_on_or_after + skew,
    })
}

fn direct_child<'a, 'input>(
    parent: Node<'a, 'input>,
    ns: &str,
    local: &str,
) -> Option<Node<'a, 'input>> {
    parent.children().find(|c| {
        c.is_element() && c.tag_name().namespace() == Some(ns) && c.tag_name().name() == local
    })
}

fn direct_signatures<'a, 'input>(parent: Node<'a, 'input>) -> Vec<Node<'a, 'input>> {
    parent
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_DS)
                && c.tag_name().name() == "Signature"
        })
        .collect()
}

pub(crate) fn parse_saml_instant(raw: &str) -> Result<DateTime<Utc>, SamlError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| SamlError::InvalidResponse(format!("invalid SAML timestamp: {raw:?}")))
}

fn first_attr(attrs: &BTreeMap<String, Vec<String>>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(vals) = attrs.get(*key) {
            if let Some(first) = vals.first() {
                return Some(first.clone());
            }
        }
    }
    None
}

fn all_attrs(attrs: &BTreeMap<String, Vec<String>>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        if let Some(vals) = attrs.get(*key) {
            for v in vals {
                if !out.contains(v) {
                    out.push(v.clone());
                }
            }
        }
    }
    out
}
