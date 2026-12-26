//! Single logout messages (SAML Profiles §4.4), in both directions:
//! `LogoutRequest` and `LogoutResponse`, by the redirect, POST and SOAP
//! bindings. What this server sends is always signed.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use roxmltree::Node;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use super::c14n::{element_text, parse_protocol_message, validate_unique_ids, xml_escape};
use super::idp::{verify_signed_element, ReceivedRequest};
use super::models::{ParsedLogoutRequest, ParsedLogoutResponse};
use super::sp::{deflate_base64, generate_saml_id, parse_saml_instant};
use super::xmldsig::{sign_enveloped_xml, SamlXmlSigner, X509PublicKey};
use super::{
    SamlError, NS_SAML, NS_SAMLP, STATUS_PARTIAL_LOGOUT, STATUS_REQUEST_DENIED, STATUS_RESPONDER,
    STATUS_SUCCESS,
};

const NS_SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";

/// How far a Service Provider's clock may be ahead of this server's.
const MAX_CLOCK_SKEW: Duration = Duration::minutes(5);
/// How old a message may be when it arrives.
const MAX_MESSAGE_AGE: Duration = Duration::minutes(10);
/// Until when a message's id is remembered: it is too old after that.
pub const REPLAY_WINDOW: Duration = Duration::minutes(15);
/// How many sessions one `LogoutRequest` may name.
const MAX_SESSION_INDEXES: usize = 32;

/// Whether a message issued at `issued` arrives in time. Every message says
/// when it was issued (SAML Core §3.2.1).
pub fn check_issue_instant(
    issued: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), SamlError> {
    let issued = issued.ok_or_else(|| SamlError::InvalidRequest("missing IssueInstant".into()))?;
    if issued > now + MAX_CLOCK_SKEW {
        return Err(SamlError::InvalidRequest(
            "the message was issued in the future".into(),
        ));
    }
    if issued < now - MAX_MESSAGE_AGE {
        return Err(SamlError::InvalidRequest("the message is too old".into()));
    }
    Ok(())
}

impl ParsedLogoutRequest {
    /// Whether the request may still be acted on.
    pub fn check_time(&self, now: DateTime<Utc>) -> Result<(), SamlError> {
        check_issue_instant(self.issue_instant, now)?;
        if self
            .not_on_or_after
            .is_some_and(|end| end <= now - MAX_CLOCK_SKEW)
        {
            return Err(SamlError::InvalidRequest(
                "the logout request has expired".into(),
            ));
        }
        Ok(())
    }
}

/// An unsigned message to send, and the id its answer names.
#[derive(Clone, Debug)]
pub struct SamlMessage {
    pub id: String,
    pub xml: String,
    parameter: &'static str,
}

impl SamlMessage {
    /// `SAMLRequest` or `SAMLResponse`.
    pub fn parameter(&self) -> &'static str {
        self.parameter
    }

    /// Signed, as the POST binding's form field.
    pub fn post(&self, signer: &SamlXmlSigner) -> Result<String, SamlError> {
        Ok(STANDARD.encode(sign_enveloped_xml(&self.xml, &self.id, signer)?))
    }

    /// Signed, as the redirect binding's URL (SAML Bindings §3.4.4.1): the
    /// signature is over the query, not in the XML.
    pub fn redirect(
        &self,
        url: &str,
        relay_state: Option<&str>,
        signer: &SamlXmlSigner,
    ) -> Result<String, SamlError> {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.append_pair(self.parameter, &deflate_base64(&self.xml)?);
        if let Some(relay_state) = relay_state.filter(|s| !s.is_empty()) {
            query.append_pair("RelayState", relay_state);
        }
        query.append_pair("SigAlg", signer.algorithm().uri());
        let signed = query.finish();
        let signature = STANDARD.encode(signer.sign_bytes(signed.as_bytes())?);
        let signature: String = form_urlencoded::byte_serialize(signature.as_bytes()).collect();
        let separator = if url.contains('?') { '&' } else { '?' };
        Ok(format!("{url}{separator}{signed}&Signature={signature}"))
    }

    /// Signed, in a SOAP 1.1 envelope.
    pub fn soap(&self, signer: &SamlXmlSigner) -> Result<String, SamlError> {
        let signed = sign_enveloped_xml(&self.xml, &self.id, signer)?;
        Ok(format!(
            "<soap:Envelope xmlns:soap=\"{NS_SOAP}\"><soap:Body>{signed}</soap:Body></soap:Envelope>"
        ))
    }
}

/// What a `LogoutRequest` to a Service Provider says.
#[derive(Clone, Debug)]
pub struct LogoutRequestParams<'a> {
    pub id: &'a str,
    pub idp_entity_id: &'a str,
    pub destination: &'a str,
    /// The `NameID` the assertion had.
    pub name_id: &'a str,
    pub name_id_format: &'a str,
    pub session_index: &'a str,
    pub now: DateTime<Utc>,
    pub ttl: Duration,
}

pub fn build_logout_request(params: &LogoutRequestParams<'_>) -> SamlMessage {
    let instant = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Secs, true);
    SamlMessage {
        id: params.id.to_string(),
        xml: format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
             ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{issued}\" NotOnOrAfter=\"{end}\" \
             Destination=\"{destination}\">\
             <saml:Issuer>{issuer}</saml:Issuer>\
             <saml:NameID Format=\"{format}\">{name_id}</saml:NameID>\
             <samlp:SessionIndex>{session_index}</samlp:SessionIndex>\
             </samlp:LogoutRequest>",
            id = xml_escape(params.id),
            issued = instant(params.now),
            end = instant(params.now + params.ttl),
            destination = xml_escape(params.destination),
            issuer = xml_escape(params.idp_entity_id),
            format = xml_escape(params.name_id_format),
            name_id = xml_escape(params.name_id),
            session_index = xml_escape(params.session_index),
        ),
        parameter: "SAMLRequest",
    }
}

/// How a logout went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LogoutStatus {
    Success,
    /// Another participant did not confirm its own logout, or another
    /// session stays open.
    Partial,
    /// A session stays open, and nothing was ended.
    Denied,
}

/// The answer to a Service Provider's `LogoutRequest`.
pub fn build_logout_response(
    idp_entity_id: &str,
    destination: &str,
    in_response_to: &str,
    status: LogoutStatus,
    now: DateTime<Utc>,
) -> SamlMessage {
    let id = generate_saml_id();
    let (code, detail) = match status {
        LogoutStatus::Success => (STATUS_SUCCESS, None),
        LogoutStatus::Partial => (STATUS_SUCCESS, Some(STATUS_PARTIAL_LOGOUT)),
        LogoutStatus::Denied => (STATUS_RESPONDER, Some(STATUS_REQUEST_DENIED)),
    };
    let detail = detail
        .map(|detail| format!("<samlp:StatusCode Value=\"{detail}\"/>"))
        .unwrap_or_default();
    let status = format!("<samlp:StatusCode Value=\"{code}\">{detail}</samlp:StatusCode>");
    SamlMessage {
        xml: format!(
            "<samlp:LogoutResponse xmlns:samlp=\"{NS_SAMLP}\" xmlns:saml=\"{NS_SAML}\" \
             ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{instant}\" \
             Destination=\"{destination}\" InResponseTo=\"{in_response_to}\">\
             <saml:Issuer>{issuer}</saml:Issuer>\
             <samlp:Status>{status}</samlp:Status>\
             </samlp:LogoutResponse>",
            instant = now.to_rfc3339_opts(SecondsFormat::Secs, true),
            destination = xml_escape(destination),
            in_response_to = xml_escape(in_response_to),
            issuer = xml_escape(idp_entity_id),
        ),
        id,
        parameter: "SAMLResponse",
    }
}

fn child<'a, 'i>(parent: Node<'a, 'i>, namespace: &str, name: &str) -> Option<Node<'a, 'i>> {
    parent.children().find(|c| {
        c.is_element() && c.tag_name().namespace() == Some(namespace) && c.tag_name().name() == name
    })
}

fn text(node: Node<'_, '_>) -> Option<String> {
    element_text(node)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn attribute(node: Node<'_, '_>, name: &str) -> Option<String> {
    node.attribute(name)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn instant(node: Node<'_, '_>, name: &str) -> Result<Option<DateTime<Utc>>, SamlError> {
    node.attribute(name).map(parse_saml_instant).transpose()
}

/// `root` as a SAML 2.0 protocol message called `name`.
fn check_message(root: Node<'_, '_>, name: &str) -> Result<(), SamlError> {
    if root.tag_name().namespace() != Some(NS_SAMLP) || root.tag_name().name() != name {
        return Err(SamlError::InvalidRequest(format!(
            "root element must be samlp:{name}"
        )));
    }
    if root.attribute("Version") != Some("2.0") {
        return Err(SamlError::InvalidRequest(format!(
            "{name} Version must be 2.0"
        )));
    }
    Ok(())
}

/// Whether a request document is a `LogoutRequest`: Keycloak takes every
/// message at one URL.
pub fn is_logout_request(xml: &str) -> Result<bool, SamlError> {
    let doc = parse_protocol_message(xml)?;
    let root = doc.root_element().tag_name();
    Ok(root.namespace() == Some(NS_SAMLP) && root.name() == "LogoutRequest")
}

/// Parse a `<samlp:LogoutRequest>` that arrived as `encoded`.
pub fn parse_logout_request(
    received: ReceivedRequest<'_>,
    encoded: &str,
) -> Result<ParsedLogoutRequest, SamlError> {
    parse_logout_request_xml(&received.xml(encoded)?)
}

/// Parse a `<samlp:LogoutRequest>` document (XXE-proof).
pub fn parse_logout_request_xml(xml: &str) -> Result<ParsedLogoutRequest, SamlError> {
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;
    let root = doc.root_element();
    check_message(root, "LogoutRequest")?;
    let missing = |what: &str| SamlError::InvalidRequest(format!("LogoutRequest missing {what}"));
    let mut session_indexes: Vec<String> = Vec::new();
    for index in root
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_SAMLP)
                && c.tag_name().name() == "SessionIndex"
        })
        .filter_map(text)
    {
        if session_indexes.contains(&index) {
            continue;
        }
        if session_indexes.len() == MAX_SESSION_INDEXES {
            return Err(SamlError::InvalidRequest(format!(
                "LogoutRequest names more than {MAX_SESSION_INDEXES} sessions"
            )));
        }
        session_indexes.push(index);
    }
    Ok(ParsedLogoutRequest {
        id: attribute(root, "ID").ok_or_else(|| missing("ID"))?,
        issuer: child(root, NS_SAML, "Issuer")
            .and_then(text)
            .ok_or_else(|| missing("saml:Issuer"))?,
        name_id: child(root, NS_SAML, "NameID")
            .and_then(text)
            .ok_or_else(|| missing("saml:NameID"))?,
        session_indexes,
        destination: attribute(root, "Destination"),
        issue_instant: instant(root, "IssueInstant")?,
        not_on_or_after: instant(root, "NotOnOrAfter")?,
    })
}

/// Parse a `<samlp:LogoutResponse>` that arrived as `encoded`.
pub fn parse_logout_response(
    received: ReceivedRequest<'_>,
    encoded: &str,
) -> Result<ParsedLogoutResponse, SamlError> {
    parse_logout_response_xml(&received.xml(encoded)?)
}

/// Parse a `<samlp:LogoutResponse>` document (XXE-proof).
pub fn parse_logout_response_xml(xml: &str) -> Result<ParsedLogoutResponse, SamlError> {
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;
    logout_response(doc.root_element())
}

fn logout_response(root: Node<'_, '_>) -> Result<ParsedLogoutResponse, SamlError> {
    check_message(root, "LogoutResponse")?;
    let missing = |what: &str| SamlError::InvalidResponse(format!("LogoutResponse missing {what}"));
    let status = child(root, NS_SAMLP, "Status")
        .and_then(|status| child(status, NS_SAMLP, "StatusCode"))
        .ok_or_else(|| missing("samlp:StatusCode"))?;
    // A partial logout is a success on top.
    let partial = child(status, NS_SAMLP, "StatusCode")
        .is_some_and(|code| code.attribute("Value") == Some(STATUS_PARTIAL_LOGOUT));
    Ok(ParsedLogoutResponse {
        issuer: child(root, NS_SAML, "Issuer")
            .and_then(text)
            .ok_or_else(|| missing("saml:Issuer"))?,
        in_response_to: attribute(root, "InResponseTo").ok_or_else(|| missing("InResponseTo"))?,
        destination: attribute(root, "Destination"),
        issue_instant: instant(root, "IssueInstant")?,
        success: status.attribute("Value") == Some(STATUS_SUCCESS) && !partial,
    })
}

/// The `LogoutResponse` in a SOAP envelope, signed by the holder of `key`
/// when there is one. Only the element checked is read.
pub fn parse_soap_logout_response(
    xml: &str,
    key: Option<&X509PublicKey>,
) -> Result<ParsedLogoutResponse, SamlError> {
    let doc = parse_protocol_message(xml)?;
    validate_unique_ids(&doc)?;
    let root = doc.root_element();
    let invalid = |what: &str| SamlError::InvalidResponse(what.into());
    if root.tag_name().namespace() != Some(NS_SOAP) || root.tag_name().name() != "Envelope" {
        return Err(invalid("the answer is not a SOAP envelope"));
    }
    let body = child(root, NS_SOAP, "Body").ok_or_else(|| invalid("no SOAP body"))?;
    let mut contents = body.children().filter(Node::is_element);
    let (Some(message), None) = (contents.next(), contents.next()) else {
        return Err(invalid("the SOAP body must hold one message"));
    };
    if let Some(key) = key {
        verify_signed_element(message, key)?;
    }
    logout_response(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::idp::verify_message_signature;
    use crate::saml::keys::generate_saml_signing_key;
    use crate::saml::xmldsig::{extract_public_key_from_pem, SamlSigningAlgorithm};
    use crate::saml::NAMEID_FORMAT_TRANSIENT;

    fn signer() -> (SamlXmlSigner, X509PublicKey) {
        let key = generate_saml_signing_key(Utc::now()).unwrap();
        let signer = SamlXmlSigner::from_pkcs8_and_cert(
            SamlSigningAlgorithm::RsaSha256,
            &key.private_pkcs8,
            &key.certificate_pem,
        )
        .unwrap();
        let public = extract_public_key_from_pem(&key.certificate_pem).unwrap();
        (signer, public)
    }

    fn request(now: DateTime<Utc>) -> SamlMessage {
        build_logout_request(&LogoutRequestParams {
            id: "_r1",
            idp_entity_id: "https://idp.test",
            destination: "https://sp.test/slo?a=1&b=2",
            name_id: "G-1 <&>",
            name_id_format: NAMEID_FORMAT_TRANSIENT,
            session_index: "_s1",
            now,
            ttl: Duration::minutes(5),
        })
    }

    #[test]
    fn a_logout_request_goes_by_either_browser_binding() {
        let (signer, key) = signer();
        let now = Utc::now();
        let message = request(now);

        let field = message.post(&signer).unwrap();
        let received = ReceivedRequest::Post {
            saml_request: &field,
        };
        verify_message_signature(received, "SAMLRequest", &key).unwrap();
        let parsed = parse_logout_request(received, &field).unwrap();
        assert_eq!(parsed.name_id, "G-1 <&>");
        assert_eq!(parsed.session_indexes, ["_s1"]);
        assert!(parsed.check_time(now).is_ok());

        let url = message
            .redirect("https://sp.test/slo?a=1", Some("back & forth"), &signer)
            .unwrap();
        let query = url.split_once("?a=1&").unwrap().1;
        let received = ReceivedRequest::Redirect { query };
        verify_message_signature(received, "SAMLRequest", &key).unwrap();
        let encoded = form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "SAMLRequest")
            .unwrap()
            .1;
        assert_eq!(parse_logout_request(received, &encoded).unwrap(), parsed);

        // The relay state is part of what is signed, and so is the kind.
        let moved = query.replace("back", "over");
        let received = ReceivedRequest::Redirect { query: &moved };
        assert!(verify_message_signature(received, "SAMLRequest", &key).is_err());
        let renamed = query.replace("SAMLRequest", "SAMLResponse");
        let received = ReceivedRequest::Redirect { query: &renamed };
        assert!(verify_message_signature(received, "SAMLResponse", &key).is_err());
    }

    #[test]
    fn a_logout_request_has_a_window() {
        let now = Utc::now();
        let parsed = parse_logout_request_xml(&request(now).xml).unwrap();
        assert!(parsed.check_time(now + Duration::minutes(9)).is_ok());
        assert!(parsed.check_time(now + Duration::minutes(11)).is_err());
        assert!(parsed.check_time(now - Duration::minutes(6)).is_err());
        let undated = ParsedLogoutRequest {
            issue_instant: None,
            ..parsed.clone()
        };
        assert!(undated.check_time(now).is_err());
        let expired = ParsedLogoutRequest {
            not_on_or_after: Some(now - Duration::minutes(5)),
            ..parsed
        };
        assert!(expired.check_time(now).is_err());
    }

    #[test]
    fn a_logout_request_names_each_session_once_and_not_too_many() {
        let naming = |indexes: Vec<String>| {
            let all: String = indexes
                .iter()
                .map(|i| format!("<samlp:SessionIndex>{i}</samlp:SessionIndex>"))
                .collect();
            let one = "<samlp:SessionIndex>_s1</samlp:SessionIndex>";
            parse_logout_request_xml(&request(Utc::now()).xml.replace(one, &all))
        };
        let repeated = naming(vec!["_a".into(), "_b".into(), "_a".into()]).unwrap();
        assert_eq!(repeated.session_indexes, ["_a", "_b"]);
        let same = naming(vec!["_a".into(); 100]).unwrap();
        assert_eq!(same.session_indexes, ["_a"]);
        let named = |n: usize| naming((0..n).map(|i| format!("_{i}")).collect());
        assert!(named(MAX_SESSION_INDEXES).is_ok());
        assert!(named(MAX_SESSION_INDEXES + 1).is_err());
    }

    #[test]
    fn a_soap_answer_is_read_from_the_element_that_was_signed() {
        let (signer, key) = signer();
        let answer = |status| {
            build_logout_response(
                "https://sp.test",
                "https://idp.test",
                "_r1",
                status,
                Utc::now(),
            )
        };
        let soap = answer(LogoutStatus::Success).soap(&signer).unwrap();
        let parsed = parse_soap_logout_response(&soap, Some(&key)).unwrap();
        assert_eq!(
            (parsed.in_response_to.as_str(), parsed.success),
            ("_r1", true)
        );
        for status in [LogoutStatus::Partial, LogoutStatus::Denied] {
            let answer = answer(status).soap(&signer).unwrap();
            let parsed = parse_soap_logout_response(&answer, Some(&key)).unwrap();
            assert!(!parsed.success, "{status:?}");
        }

        // Changed after signing, unsigned, or with a second message beside it.
        let changed = soap.replace("InResponseTo=\"_r1\"", "InResponseTo=\"_r2\"");
        assert!(parse_soap_logout_response(&changed, Some(&key)).is_err());
        let bare = format!(
            "<soap:Envelope xmlns:soap=\"{NS_SOAP}\"><soap:Body>{}</soap:Body></soap:Envelope>",
            answer(LogoutStatus::Success).xml
        );
        assert!(parse_soap_logout_response(&bare, Some(&key)).is_err());
        assert!(parse_soap_logout_response(&bare, None).is_ok());
        let second = answer(LogoutStatus::Success).xml;
        let wrapped = soap.replace("<soap:Body>", &format!("<soap:Body>{second}"));
        assert!(parse_soap_logout_response(&wrapped, Some(&key)).is_err());
    }
}
