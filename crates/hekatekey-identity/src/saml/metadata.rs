//! SAML 2.0 Metadata XML parsing (IdP metadata import) and generation
//! (SP metadata and IdP metadata descriptors).

use chrono::Duration;
use roxmltree::Node;

use super::c14n::{element_text, parse_xml_strict, validate_unique_ids, xml_escape};
use super::models::{validate_signing_certs, ParsedIdpMetadata};
use super::sp::parse_saml_instant;
use super::xmldsig::{
    cert_pem_to_base64_body, der_to_pem, extract_public_key_from_pem, parse_x509_cert_der,
    verify_enveloped_signature,
};
use super::{
    SamlError, BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, NAMEID_FORMAT_EMAIL,
    NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT, NAMEID_FORMAT_UNSPECIFIED, NS_DS, NS_MD,
    NS_SAMLP,
};

/// The `<md:EntityDescriptor>` read: the root, or the first of an
/// `<md:EntitiesDescriptor>`.
fn entity_descriptor<'a, 'input>(root: Node<'a, 'input>) -> Result<Node<'a, 'input>, SamlError> {
    let descriptor = if root.tag_name().namespace() == Some(NS_MD)
        && root.tag_name().name() == "EntityDescriptor"
    {
        root
    } else if root.tag_name().namespace() == Some(NS_MD)
        && root.tag_name().name() == "EntitiesDescriptor"
    {
        root.children()
            .find(|c| {
                c.is_element()
                    && c.tag_name().namespace() == Some(NS_MD)
                    && c.tag_name().name() == "EntityDescriptor"
            })
            .ok_or_else(|| {
                SamlError::InvalidMetadata("EntitiesDescriptor contains no EntityDescriptor".into())
            })?
    } else {
        return Err(SamlError::InvalidMetadata(
            "root element must be md:EntityDescriptor".into(),
        ));
    };
    Ok(descriptor)
}

/// Whether one of the keys of `certs_pem` signed the metadata document: the
/// whole of it, or the `<md:EntityDescriptor>` [`parse_idp_metadata`] reads.
/// A certificate inside the document is never asked.
pub fn metadata_is_signed_by(xml: &str, certs_pem: &[String]) -> bool {
    signed_by(xml, certs_pem).unwrap_or(false)
}

fn signed_by(xml: &str, certs_pem: &[String]) -> Result<bool, SamlError> {
    let doc = parse_xml_strict(xml)?;
    validate_unique_ids(&doc)?;
    let keys = certs_pem
        .iter()
        .map(|cert| extract_public_key_from_pem(cert))
        .collect::<Result<Vec<_>, _>>()?;
    let root = doc.root_element();
    for element in [root, entity_descriptor(root)?] {
        let mut signatures = element.children().filter(|c| {
            c.tag_name().namespace() == Some(NS_DS) && c.tag_name().name() == "Signature"
        });
        if let (Some(signature), None) = (signatures.next(), signatures.next()) {
            if verify_enveloped_signature(element, signature, &keys).is_ok() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// An `xs:duration` of days, hours, minutes and seconds. Months and years
/// have no fixed length: such a cache time is longer than any used here.
fn parse_duration(raw: &str) -> Option<Duration> {
    let (days, time) = match raw.trim().strip_prefix('P')?.split_once('T') {
        Some((days, time)) => (days, time),
        None => (raw.trim().strip_prefix('P')?, ""),
    };
    let mut total = 0i64;
    for (part, units) in [
        (days, [('Y', 31_536_000), ('M', 2_592_000), ('D', 86_400)]),
        (time, [('H', 3600), ('M', 60), ('S', 1)]),
    ] {
        let mut number = String::new();
        for c in part.chars() {
            if c.is_ascii_digit() || c == '.' {
                number.push(c);
                continue;
            }
            let (_, seconds) = units.iter().find(|(unit, _)| *unit == c)?;
            let whole: i64 = number.split('.').next()?.parse().ok()?;
            total = total.checked_add(whole.checked_mul(*seconds)?)?;
            number.clear();
        }
        if !number.is_empty() {
            return None;
        }
    }
    Duration::try_seconds(total)
}

/// Parse an upstream IdP's SAML 2.0 `<md:EntityDescriptor>` metadata XML.
///
/// Rejects DTD/XXE declarations before parsing. Extracts `entityID`, HTTP-Redirect
/// and HTTP-POST `SingleSignOnService` URLs, every signing X.509 certificate (normalized
/// to PEM and validated for RSA/P-256 support), and advertised `NameIDFormat`s.
pub fn parse_idp_metadata(xml: &str) -> Result<ParsedIdpMetadata, SamlError> {
    let doc = parse_xml_strict(xml)?;
    let root = doc.root_element();
    let entity_desc = entity_descriptor(root)?;

    let entity_id = entity_desc
        .attribute("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SamlError::InvalidMetadata("EntityDescriptor is missing entityID attribute".into())
        })?
        .to_string();

    let idp_desc = entity_desc
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_MD)
                && c.tag_name().name() == "IDPSSODescriptor"
        })
        .ok_or_else(|| {
            SamlError::InvalidMetadata("EntityDescriptor is missing md:IDPSSODescriptor".into())
        })?;

    // Extract SSO service URLs for HTTP-Redirect and HTTP-POST bindings.
    let mut sso_redirect_url = None;
    let mut sso_post_url = None;
    let mut name_id_formats = Vec::new();
    let mut signing_certs = Vec::new();

    for child in idp_desc.children().filter(|c| c.is_element()) {
        if child.tag_name().namespace() != Some(NS_MD) {
            continue;
        }
        match child.tag_name().name() {
            "SingleSignOnService" => {
                let binding = child.attribute("Binding").unwrap_or("");
                let location = child
                    .attribute("Location")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if binding == BINDING_HTTP_REDIRECT && sso_redirect_url.is_none() {
                    sso_redirect_url = location;
                } else if binding == BINDING_HTTP_POST && sso_post_url.is_none() {
                    sso_post_url = location;
                }
            }
            "NameIDFormat" => {
                if let Some(fmt) = element_text(child)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    name_id_formats.push(fmt);
                }
            }
            "KeyDescriptor" => {
                // Without `use` the key serves both purposes (SAML Metadata
                // §2.4.1.1).
                if matches!(child.attribute("use"), None | Some("signing")) {
                    if let Some(cert) = find_x509_certificate_text(child) {
                        signing_certs.push(der_to_pem(&parse_x509_cert_der(&cert)?));
                    }
                }
            }
            _ => {}
        }
    }

    if sso_redirect_url.is_none() && sso_post_url.is_none() {
        return Err(SamlError::InvalidMetadata(
            "IDPSSODescriptor has no HTTP-Redirect or HTTP-POST SingleSignOnService".into(),
        ));
    }

    if signing_certs.is_empty() {
        return Err(SamlError::InvalidMetadata(
            "IDPSSODescriptor has no signing X509Certificate".into(),
        ));
    }
    let x509_certs_pem = validate_signing_certs(&signing_certs)?;

    // Each limits what is inside it.
    let covering = [root, entity_desc, idp_desc];
    let valid_until = covering
        .iter()
        .filter_map(|element| element.attribute("validUntil"))
        .map(parse_saml_instant)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .min();
    let cache_duration = covering
        .iter()
        .filter_map(|element| element.attribute("cacheDuration"))
        .filter_map(parse_duration)
        .min();

    Ok(ParsedIdpMetadata {
        entity_id,
        sso_redirect_url,
        sso_post_url,
        x509_certs_pem,
        name_id_formats,
        valid_until,
        cache_duration,
    })
}

fn find_x509_certificate_text(key_descriptor: roxmltree::Node<'_, '_>) -> Option<String> {
    key_descriptor
        .descendants()
        .find(|n| {
            n.is_element()
                && n.tag_name().namespace() == Some(NS_DS)
                && n.tag_name().name() == "X509Certificate"
        })
        .and_then(element_text)
        .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Generate SAML 2.0 Service Provider metadata XML (`<md:EntityDescriptor>` / `<md:SPSSODescriptor>`).
pub fn generate_sp_metadata(
    entity_id: &str,
    acs_url: &str,
    name_id_format: &str,
    signing_cert_pem: Option<&str>,
) -> String {
    let key_descriptor = signing_cert_pem
        .and_then(|pem| signing_key_descriptor(pem).ok())
        .unwrap_or_default();

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <md:EntityDescriptor xmlns:md=\"{NS_MD}\" entityID=\"{entity_id}\">\
         <md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" \
         protocolSupportEnumeration=\"{NS_SAMLP}\">\
         {key_descriptor}\
         <md:NameIDFormat>{name_id_format}</md:NameIDFormat>\
         <md:AssertionConsumerService Binding=\"{BINDING_HTTP_POST}\" \
         Location=\"{acs_url}\" index=\"0\" isDefault=\"true\"/>\
         </md:SPSSODescriptor>\
         </md:EntityDescriptor>",
        entity_id = xml_escape(entity_id),
        acs_url = xml_escape(acs_url),
        name_id_format = xml_escape(name_id_format),
    )
}

fn signing_key_descriptor(cert_pem: &str) -> Result<String, SamlError> {
    let cert_b64 = cert_pem_to_base64_body(cert_pem)?;
    Ok(format!(
        "<md:KeyDescriptor use=\"signing\">\
         <ds:KeyInfo xmlns:ds=\"{NS_DS}\">\
         <ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data>\
         </ds:KeyInfo>\
         </md:KeyDescriptor>"
    ))
}

/// Generate SAML 2.0 Identity Provider metadata XML (`<md:EntityDescriptor>` / `<md:IDPSSODescriptor>`),
/// with one signing `KeyDescriptor` per certificate in the order given.
pub fn generate_idp_metadata(
    entity_id: &str,
    sso_url: &str,
    slo_url: Option<&str>,
    want_requests_signed: bool,
    signing_certs_pem: &[&str],
) -> Result<String, SamlError> {
    let key_descriptors = signing_certs_pem
        .iter()
        .map(|cert| signing_key_descriptor(cert))
        .collect::<Result<String, _>>()?;
    let slo_xml = slo_url
        .map(|url| {
            let escaped = xml_escape(url);
            format!(
                "<md:SingleLogoutService Binding=\"{BINDING_HTTP_REDIRECT}\" Location=\"{escaped}\"/>\
                 <md:SingleLogoutService Binding=\"{BINDING_HTTP_POST}\" Location=\"{escaped}\"/>"
            )
        })
        .unwrap_or_default();

    let escaped_sso = xml_escape(sso_url);
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <md:EntityDescriptor xmlns:md=\"{NS_MD}\" entityID=\"{entity_id}\">\
         <md:IDPSSODescriptor WantAuthnRequestsSigned=\"{want_requests_signed}\" \
         protocolSupportEnumeration=\"{NS_SAMLP}\">\
         {key_descriptors}\
         {slo_xml}\
         <md:NameIDFormat>{NAMEID_FORMAT_EMAIL}</md:NameIDFormat>\
         <md:NameIDFormat>{NAMEID_FORMAT_PERSISTENT}</md:NameIDFormat>\
         <md:NameIDFormat>{NAMEID_FORMAT_TRANSIENT}</md:NameIDFormat>\
         <md:NameIDFormat>{NAMEID_FORMAT_UNSPECIFIED}</md:NameIDFormat>\
         <md:SingleSignOnService Binding=\"{BINDING_HTTP_REDIRECT}\" Location=\"{escaped_sso}\"/>\
         <md:SingleSignOnService Binding=\"{BINDING_HTTP_POST}\" Location=\"{escaped_sso}\"/>\
         </md:IDPSSODescriptor>\
         </md:EntityDescriptor>",
        entity_id = xml_escape(entity_id),
    ))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::saml::xmldsig::sign_enveloped_xml;
    use crate::saml::{build_self_signed_cert, SamlSigningAlgorithm, SamlXmlSigner};
    use crate::signing_key::{
        generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
        SigningAlgorithm,
    };

    fn signer() -> SamlXmlSigner {
        let kek = KeyEncryptionKey::from_bytes(&[1; 32]).unwrap();
        let alg = SigningAlgorithm::Es256;
        let key = generate_signing_key_for(alg, &kek).unwrap();
        let ring = KeyEncryptionKeyRing::new(kek);
        let pkcs8 = open_private_key(&ring, &key.kid, &key.sealed_private).unwrap();
        let cert = build_self_signed_cert(&pkcs8, alg, "idp", Utc::now(), &key.kid).unwrap();
        SamlXmlSigner::from_pkcs8_and_cert(SamlSigningAlgorithm::EcdsaSha256, &pkcs8, &cert)
            .unwrap()
    }

    fn document(cert: &str, attributes: &str) -> String {
        generate_idp_metadata(
            "https://idp.test",
            "https://idp.test/sso",
            None,
            false,
            &[cert],
        )
        .unwrap()
        .replace(
            "<md:EntityDescriptor ",
            &format!("<md:EntityDescriptor ID=\"_m\" {attributes} "),
        )
    }

    #[test]
    fn a_document_is_vouched_for_by_a_key_known_beforehand() {
        let (old, new) = (signer(), signer());
        let known = [old.cert_pem().to_string()];
        let plain = document(new.cert_pem(), "");
        assert!(!metadata_is_signed_by(&plain, &known));
        let by_old = sign_enveloped_xml(&plain, "_m", &old).unwrap();
        assert!(metadata_is_signed_by(&by_old, &known));
        // By the key it announces: anybody can do that.
        let by_new = sign_enveloped_xml(&plain, "_m", &new).unwrap();
        assert!(!metadata_is_signed_by(&by_new, &known));
        let changed = by_old.replace("https://idp.test/sso", "https://evil.test/sso");
        assert!(!metadata_is_signed_by(&changed, &known));
        // The signed descriptor beside the one that is read.
        let evil = document(new.cert_pem(), "").replace("ID=\"_m\"", "ID=\"_e\"");
        let body = |xml: &str| xml.split_once("?>").unwrap().1.to_string();
        let both = format!(
            "<md:EntitiesDescriptor xmlns:md=\"{NS_MD}\">{}{}</md:EntitiesDescriptor>",
            body(&evil),
            body(&by_old),
        );
        assert!(!metadata_is_signed_by(&both, &known));
        assert!(!metadata_is_signed_by("<not", &known));
    }

    #[test]
    fn the_shortest_life_counts() {
        let cert = signer();
        let parsed = parse_idp_metadata(&document(
            cert.cert_pem(),
            "validUntil=\"2027-01-02T03:04:05Z\" cacheDuration=\"PT1H30M\"",
        ))
        .unwrap();
        assert_eq!(parsed.valid_until.unwrap().timestamp(), 1_798_859_045);
        assert_eq!(parsed.cache_duration, Some(Duration::minutes(90)));
        let parsed = parse_idp_metadata(&document(cert.cert_pem(), "")).unwrap();
        assert_eq!((parsed.valid_until, parsed.cache_duration), (None, None));
        let bad = document(cert.cert_pem(), "validUntil=\"tomorrow\"");
        assert!(parse_idp_metadata(&bad).is_err());
        assert_eq!(parse_duration("P1DT2S"), Some(Duration::seconds(86_402)));
        for bad in ["", "P1", "1D", "PT1X", "P99999999999999999999D"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }
}
