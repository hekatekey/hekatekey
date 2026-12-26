//! Phase 2 — SAML 2.0 Identity Provider (IdP):
//! - `AuthnRequest` parsing (HTTP-Redirect raw DEFLATE + base64, and HTTP-POST base64)
//! - Signed SAML 2.0 `Response` / `Assertion` builder
//! - Auto-submit HTTP-POST HTML form with Zero-JS fallback button & strict CSP
//! - Single Logout (`LogoutRequest` parser & signed `LogoutResponse` builder)

use std::io::Read as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use flate2::read::DeflateDecoder;
use url::Url;

use super::c14n::{
    element_text, html_escape, parse_protocol_message, validate_unique_ids, xml_escape,
    MAX_XML_BYTES,
};
use super::models::{ParsedAuthnRequest, ParsedLogoutRequest};
use super::sp::{generate_saml_id, parse_saml_instant};
use super::xmldsig::{
    sign_enveloped_xml, verify_enveloped_signature, SamlSigningAlgorithm, SamlXmlSigner,
    X509PublicKey,
};
use super::{SamlError, CM_BEARER, NS_DS, NS_SAML, NS_SAMLP, STATUS_RESPONDER, STATUS_SUCCESS};

/// Maximum decompressed size for an incoming HTTP-Redirect `SAMLRequest` (zip-bomb guard).
const MAX_DEFLATED_REQUEST_BYTES: usize = 256 * 1024;

/// Decode and parse a SAML 2.0 `AuthnRequest` from HTTP-Redirect binding
/// (standard base64 -> raw DEFLATE inflate with size cap -> strict XXE-proof XML parse).
pub fn parse_authn_request_redirect(
    saml_request_b64: &str,
) -> Result<ParsedAuthnRequest, SamlError> {
    let xml = decode_redirect_xml(saml_request_b64)?;
    parse_authn_request_xml(&xml)
}

/// Decode and parse a SAML 2.0 `AuthnRequest` from HTTP-POST binding
/// (standard base64 -> strict XXE-proof XML parse).
pub fn parse_authn_request_post(saml_request_b64: &str) -> Result<ParsedAuthnRequest, SamlError> {
    let xml = decode_post_xml(saml_request_b64)?;
    parse_authn_request_xml(&xml)
}

/// A request as it arrived, for checking the Service Provider's signature.
#[derive(Clone, Copy, Debug)]
pub enum ReceivedRequest<'a> {
    /// The raw query string: the signature covers its exact encoding.
    Redirect { query: &'a str },
    /// The `SAMLRequest` form field: the signature is inside the XML.
    Post { saml_request: &'a str },
}

/// Verify that the holder of `key` signed the request.
pub fn verify_request_signature(
    request: ReceivedRequest<'_>,
    key: &X509PublicKey,
) -> Result<(), SamlError> {
    match request {
        ReceivedRequest::Redirect { query } => verify_redirect_signature(query, key),
        ReceivedRequest::Post { saml_request } => {
            let xml = decode_post_xml(saml_request)?;
            let doc = parse_protocol_message(&xml)?;
            validate_unique_ids(&doc)?;
            let root = doc.root_element();
            let mut signatures = root.children().filter(|c| {
                c.is_element()
                    && c.tag_name().namespace() == Some(NS_DS)
                    && c.tag_name().name() == "Signature"
            });
            match (signatures.next(), signatures.next()) {
                (Some(signature), None) => {
                    verify_enveloped_signature(root, signature, std::slice::from_ref(key))
                }
                _ => Err(SamlError::InvalidSignature(
                    "the request must carry exactly one signature".into(),
                )),
            }
        }
    }
}

/// The HTTP-Redirect binding's signature (SAML Bindings §3.4.4.1), over
/// `SAMLRequest=…[&RelayState=…]&SigAlg=…` as the query encodes them.
fn verify_redirect_signature(query: &str, key: &X509PublicKey) -> Result<(), SamlError> {
    // The raw value and the decoded one of the only parameter named `name`.
    let parameter = |name: &str| -> Result<Option<(&str, String)>, SamlError> {
        let mut found = None;
        for pair in query.split('&') {
            let Some((decoded_name, value)) = url::form_urlencoded::parse(pair.as_bytes()).next()
            else {
                continue;
            };
            if decoded_name != name {
                continue;
            }
            let raw = pair.split_once('=').map_or("", |(_, raw)| raw);
            if found.replace((raw, value.into_owned())).is_some() {
                return Err(SamlError::InvalidRequest(format!("repeated {name}")));
            }
        }
        Ok(found)
    };
    let missing = |name: &str| SamlError::InvalidSignature(format!("missing {name}"));
    let (request, _) = parameter("SAMLRequest")?.ok_or_else(|| missing("SAMLRequest"))?;
    let (raw_algorithm, algorithm) = parameter("SigAlg")?.ok_or_else(|| missing("SigAlg"))?;
    let (_, signature) = parameter("Signature")?.ok_or_else(|| missing("Signature"))?;
    let relay_state = parameter("RelayState")?
        .map(|(raw, _)| format!("&RelayState={raw}"))
        .unwrap_or_default();
    let signature: String = signature.chars().filter(|c| !c.is_whitespace()).collect();
    let signature = STANDARD
        .decode(signature)
        .map_err(|_| SamlError::InvalidSignature("invalid base64 in Signature".into()))?;
    key.verify(
        SamlSigningAlgorithm::parse_uri(&algorithm)?,
        format!("SAMLRequest={request}{relay_state}&SigAlg={raw_algorithm}").as_bytes(),
        &signature,
    )
}

fn decode_redirect_xml(b64: &str) -> Result<String, SamlError> {
    let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(SamlError::InvalidRequest("empty SAMLRequest".into()));
    }
    if cleaned.len() > MAX_XML_BYTES {
        return Err(SamlError::XmlTooLarge);
    }
    let deflated = STANDARD
        .decode(&cleaned)
        .map_err(|e| SamlError::InvalidRequest(format!("invalid SAMLRequest base64: {e}")))?;

    let decoder = DeflateDecoder::new(&deflated[..]);
    let mut limited = decoder.take((MAX_DEFLATED_REQUEST_BYTES + 1) as u64);
    let mut inflated = Vec::new();
    limited
        .read_to_end(&mut inflated)
        .map_err(|e| SamlError::InvalidRequest(format!("invalid DEFLATE SAMLRequest: {e}")))?;
    if inflated.len() > MAX_DEFLATED_REQUEST_BYTES {
        return Err(SamlError::XmlTooLarge);
    }
    String::from_utf8(inflated)
        .map_err(|_| SamlError::InvalidRequest("SAMLRequest is not valid UTF-8".into()))
}

fn decode_post_xml(b64: &str) -> Result<String, SamlError> {
    let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(SamlError::InvalidRequest("empty SAMLRequest".into()));
    }
    if cleaned.len() > MAX_XML_BYTES * 2 {
        return Err(SamlError::XmlTooLarge);
    }
    let bytes = STANDARD
        .decode(&cleaned)
        .map_err(|e| SamlError::InvalidRequest(format!("invalid SAMLRequest base64: {e}")))?;
    if bytes.len() > MAX_XML_BYTES {
        return Err(SamlError::XmlTooLarge);
    }
    String::from_utf8(bytes)
        .map_err(|_| SamlError::InvalidRequest("SAMLRequest is not valid UTF-8".into()))
}

/// Strictly parse an `<samlp:AuthnRequest>` XML string (XXE-proof).
pub fn parse_authn_request_xml(xml: &str) -> Result<ParsedAuthnRequest, SamlError> {
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != "AuthnRequest" {
        return Err(SamlError::InvalidRequest(
            "root element must be samlp:AuthnRequest".into(),
        ));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(SamlError::InvalidRequest(
            "AuthnRequest Version must be 2.0".into(),
        ));
    }
    let id = root
        .attribute("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidRequest("AuthnRequest missing ID".into()))?
        .to_string();

    let issuer = root
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "Issuer"
        })
        .and_then(element_text)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidRequest("AuthnRequest missing saml:Issuer".into()))?;

    let acs_url = root
        .attribute("AssertionConsumerServiceURL")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let destination = root
        .attribute("Destination")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    // xs:boolean is `true` or `1`.
    let flag = |name: &str| matches!(root.attribute(name).map(str::trim), Some("true" | "1"));
    let force_authn = flag("ForceAuthn");
    let is_passive = flag("IsPassive");
    let issue_instant = root
        .attribute("IssueInstant")
        .map(parse_saml_instant)
        .transpose()?;

    let name_id_policy_format = root
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAMLP)
                && c.tag_name().name() == "NameIDPolicy"
        })
        .and_then(|n| n.attribute("Format"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ParsedAuthnRequest {
        id,
        issuer,
        acs_url,
        destination,
        name_id_policy_format,
        force_authn,
        is_passive,
        issue_instant,
    })
}

/// Parameters for building a signed SAML 2.0 `<samlp:Response>` + `<saml:Assertion>`.
#[derive(Clone, Debug)]
pub struct SamlResponseBuildParams<'a> {
    pub idp_entity_id: &'a str,
    pub sp_entity_id: &'a str,
    pub acs_url: &'a str,
    pub in_response_to: Option<&'a str>,
    pub name_id: &'a str,
    pub name_id_format: &'a str,
    pub session_index: &'a str,
    pub email: Option<&'a str>,
    pub given_name: Option<&'a str>,
    pub surname: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub groups: &'a [String],
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub now: DateTime<Utc>,
    /// When the user authenticated, which may be long before `now`.
    pub authn_instant: DateTime<Utc>,
    /// How they did (an `AuthnContextClassRef`).
    pub authn_context: &'a str,
    pub assertion_ttl: Duration,
}

/// A built and signed SAML 2.0 Response ready for HTTP-POST delivery.
#[derive(Clone, Debug)]
pub struct BuiltSamlResponse {
    pub response_id: String,
    pub assertion_id: String,
    pub xml: String,
    pub base64: String,
}

/// Build and sign a SAML 2.0 Response containing an Assertion according to `params`.
pub fn build_signed_saml_response(
    params: &SamlResponseBuildParams<'_>,
    signer: &SamlXmlSigner,
) -> Result<BuiltSamlResponse, SamlError> {
    let response_id = generate_saml_id();
    let assertion_id = generate_saml_id();
    let issue_instant = params.now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let not_before = (params.now - Duration::seconds(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let not_on_or_after =
        (params.now + params.assertion_ttl).to_rfc3339_opts(SecondsFormat::Secs, true);

    let in_response_to_attr = params
        .in_response_to
        .map(|irt| format!(" InResponseTo=\"{}\"", xml_escape(irt)))
        .unwrap_or_default();

    // Build AttributeStatement entries.
    let mut attrs_xml = String::new();
    if let Some(email) = params.email.filter(|s| !s.is_empty()) {
        append_attr(&mut attrs_xml, "email", &[email]);
    }
    if let Some(given) = params.given_name.filter(|s| !s.is_empty()) {
        append_attr(&mut attrs_xml, "givenName", &[given]);
    }
    if let Some(surname) = params.surname.filter(|s| !s.is_empty()) {
        append_attr(&mut attrs_xml, "surname", &[surname]);
    }
    if let Some(display) = params.display_name.filter(|s| !s.is_empty()) {
        append_attr(&mut attrs_xml, "displayName", &[display]);
    }
    if !params.groups.is_empty() {
        let refs: Vec<&str> = params.groups.iter().map(String::as_str).collect();
        append_attr(&mut attrs_xml, "groups", &refs);
    }
    let attr_statement = if attrs_xml.is_empty() {
        String::new()
    } else {
        format!("<saml:AttributeStatement>{attrs_xml}</saml:AttributeStatement>")
    };

    let unsigned_assertion = format!(
        "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"{assertion_id}\" Version=\"2.0\" \
         IssueInstant=\"{issue_instant}\">\
         <saml:Issuer>{idp_issuer}</saml:Issuer>\
         <saml:Subject>\
         <saml:NameID Format=\"{name_id_format}\">{name_id}</saml:NameID>\
         <saml:SubjectConfirmation Method=\"{CM_BEARER}\">\
         <saml:SubjectConfirmationData{in_response_to_attr} \
         NotOnOrAfter=\"{not_on_or_after}\" Recipient=\"{acs}\"/>\
         </saml:SubjectConfirmation>\
         </saml:Subject>\
         <saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_on_or_after}\">\
         <saml:AudienceRestriction>\
         <saml:Audience>{sp_entity_id}</saml:Audience>\
         </saml:AudienceRestriction>\
         </saml:Conditions>\
         <saml:AuthnStatement AuthnInstant=\"{authn_instant}\" SessionIndex=\"{session_index}\">\
         <saml:AuthnContext>\
         <saml:AuthnContextClassRef>{authn_context}</saml:AuthnContextClassRef>\
         </saml:AuthnContext>\
         </saml:AuthnStatement>\
         {attr_statement}\
         </saml:Assertion>",
        idp_issuer = xml_escape(params.idp_entity_id),
        name_id_format = xml_escape(params.name_id_format),
        name_id = xml_escape(params.name_id),
        acs = xml_escape(params.acs_url),
        sp_entity_id = xml_escape(params.sp_entity_id),
        session_index = xml_escape(params.session_index),
        authn_instant = params
            .authn_instant
            .to_rfc3339_opts(SecondsFormat::Secs, true),
        authn_context = xml_escape(params.authn_context),
    );

    let assertion_xml = if params.sign_assertion {
        sign_enveloped_xml(&unsigned_assertion, &assertion_id, signer)?
    } else {
        unsigned_assertion
    };

    let unsigned_response = format!(
        "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{response_id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{acs}\"{in_response_to_attr}>\
         <saml:Issuer>{idp_issuer}</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status>\
         {assertion_xml}\
         </samlp:Response>",
        acs = xml_escape(params.acs_url),
        idp_issuer = xml_escape(params.idp_entity_id),
    );

    let final_xml = if params.sign_response {
        sign_enveloped_xml(&unsigned_response, &response_id, signer)?
    } else {
        unsigned_response
    };

    let base64 = STANDARD.encode(final_xml.as_bytes());
    Ok(BuiltSamlResponse {
        response_id,
        assertion_id,
        xml: final_xml,
        base64,
    })
}

/// Build and sign a SAML 2.0 Response that carries no assertion: `status` (a
/// second-level status code) says why. Always signed, whatever the Service
/// Provider's preferences: nothing else in it is.
pub fn build_signed_status_response(
    idp_entity_id: &str,
    acs_url: &str,
    in_response_to: &str,
    status: &str,
    now: DateTime<Utc>,
    signer: &SamlXmlSigner,
) -> Result<BuiltSamlResponse, SamlError> {
    let response_id = generate_saml_id();
    let issue_instant = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let unsigned = format!(
        "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{response_id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{acs}\" InResponseTo=\"{irt}\">\
         <saml:Issuer>{issuer}</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"{STATUS_RESPONDER}\">\
         <samlp:StatusCode Value=\"{status}\"/></samlp:StatusCode></samlp:Status>\
         </samlp:Response>",
        acs = xml_escape(acs_url),
        irt = xml_escape(in_response_to),
        issuer = xml_escape(idp_entity_id),
        status = xml_escape(status),
    );
    let xml = sign_enveloped_xml(&unsigned, &response_id, signer)?;
    let base64 = STANDARD.encode(xml.as_bytes());
    Ok(BuiltSamlResponse {
        response_id: response_id.clone(),
        assertion_id: response_id,
        xml,
        base64,
    })
}

fn append_attr(out: &mut String, name: &str, values: &[&str]) {
    out.push_str("<saml:Attribute Name=\"");
    out.push_str(&xml_escape(name));
    out.push_str("\">");
    for val in values {
        out.push_str("<saml:AttributeValue>");
        out.push_str(&xml_escape(val));
        out.push_str("</saml:AttributeValue>");
    }
    out.push_str("</saml:Attribute>");
}

/// Render an auto-submitting SAML 2.0 HTTP-POST HTML form with a Zero-JS fallback button.
///
/// Always pair with [`post_binding_csp`] as the `Content-Security-Policy` header.
pub fn render_post_binding_html(
    action_url: &str,
    field_name: &str,
    saml_payload_b64: &str,
    relay_state: Option<&str>,
    csp_nonce: &str,
) -> String {
    let relay_input = relay_state
        .filter(|s| !s.is_empty())
        .map(|rs| {
            format!(
                "<input type=\"hidden\" name=\"RelayState\" value=\"{}\"/>",
                html_escape(rs)
            )
        })
        .unwrap_or_default();

    format!(
        "<!DOCTYPE html>\
         <html lang=\"en\">\
         <head>\
         <meta charset=\"utf-8\"/>\
         <meta name=\"referrer\" content=\"no-referrer\"/>\
         <title>Signing in...</title>\
         </head>\
         <body>\
         <form method=\"post\" action=\"{action}\" id=\"saml-post-form\">\
         <input type=\"hidden\" name=\"{field}\" value=\"{payload}\"/>\
         {relay_input}\
         <noscript><p>JavaScript is disabled. Click Continue to complete sign-in.</p></noscript>\
         <button type=\"submit\">Continue</button>\
         </form>\
         <script nonce=\"{nonce}\">document.getElementById('saml-post-form').submit();</script>\
         </body>\
         </html>",
        action = html_escape(action_url),
        field = html_escape(field_name),
        payload = html_escape(saml_payload_b64),
        nonce = html_escape(csp_nonce),
    )
}

/// Strict `Content-Security-Policy` header for [`render_post_binding_html`].
/// Constrains `form-action` to the exact target origin and allows only the nonce'd script.
pub fn post_binding_csp(action_url: &str, csp_nonce: &str) -> String {
    let form_origin = Url::parse(action_url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .filter(|o| o != "null")
        .unwrap_or_else(|| "'self'".to_string());
    format!(
        "default-src 'none'; script-src 'nonce-{csp_nonce}'; form-action {form_origin}; \
         frame-ancestors 'none'; base-uri 'none'"
    )
}

/// Parse a SAML 2.0 `<samlp:LogoutRequest>` received via HTTP-Redirect binding.
pub fn parse_logout_request_redirect(
    saml_request_b64: &str,
) -> Result<ParsedLogoutRequest, SamlError> {
    let xml = decode_redirect_xml(saml_request_b64)?;
    parse_logout_request_xml(&xml)
}

/// Parse a SAML 2.0 `<samlp:LogoutRequest>` received via HTTP-POST binding.
pub fn parse_logout_request_post(saml_request_b64: &str) -> Result<ParsedLogoutRequest, SamlError> {
    let xml = decode_post_xml(saml_request_b64)?;
    parse_logout_request_xml(&xml)
}

/// Parse a SAML 2.0 `<samlp:LogoutRequest>` XML document (XXE-proof).
pub fn parse_logout_request_xml(xml: &str) -> Result<ParsedLogoutRequest, SamlError> {
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != "LogoutRequest" {
        return Err(SamlError::InvalidRequest(
            "root element must be samlp:LogoutRequest".into(),
        ));
    }
    let id = root
        .attribute("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidRequest("LogoutRequest missing ID".into()))?
        .to_string();
    let issuer = root
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "Issuer"
        })
        .and_then(element_text)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidRequest("LogoutRequest missing saml:Issuer".into()))?;
    let name_id = root
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAML)
                && c.tag_name().name() == "NameID"
        })
        .and_then(element_text)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SamlError::InvalidRequest("LogoutRequest missing saml:NameID".into()))?;
    let session_index = root
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAMLP)
                && c.tag_name().name() == "SessionIndex"
        })
        .and_then(element_text)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let destination = root
        .attribute("Destination")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ParsedLogoutRequest {
        id,
        issuer,
        name_id,
        session_index,
        destination,
    })
}

/// Build and sign a SAML 2.0 `<samlp:LogoutResponse>`.
pub fn build_signed_logout_response(
    idp_entity_id: &str,
    destination: &str,
    in_response_to: &str,
    now: DateTime<Utc>,
    signer: &SamlXmlSigner,
) -> Result<BuiltSamlResponse, SamlError> {
    let response_id = generate_saml_id();
    let issue_instant = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let unsigned = format!(
        "<samlp:LogoutResponse xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
         ID=\"{response_id}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{dest}\" InResponseTo=\"{irt}\">\
         <saml:Issuer>{issuer}</saml:Issuer>\
         <samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status>\
         </samlp:LogoutResponse>",
        dest = xml_escape(destination),
        irt = xml_escape(in_response_to),
        issuer = xml_escape(idp_entity_id),
    );
    let xml = sign_enveloped_xml(&unsigned, &response_id, signer)?;
    let base64 = STANDARD.encode(xml.as_bytes());
    Ok(BuiltSamlResponse {
        response_id: response_id.clone(),
        assertion_id: response_id,
        xml,
        base64,
    })
}
