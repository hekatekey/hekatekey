//! SAML 2.0 Metadata XML parsing (IdP metadata import) and generation
//! (SP metadata and IdP metadata descriptors).

use super::c14n::{element_text, parse_xml_strict, xml_escape};
use super::models::ParsedIdpMetadata;
use super::xmldsig::{
    cert_pem_to_base64_body, der_to_pem, extract_public_key_from_der, parse_x509_cert_der,
};
use super::{
    SamlError, BINDING_HTTP_POST, BINDING_HTTP_REDIRECT, NAMEID_FORMAT_EMAIL,
    NAMEID_FORMAT_PERSISTENT, NAMEID_FORMAT_TRANSIENT, NAMEID_FORMAT_UNSPECIFIED, NS_DS, NS_MD,
    NS_SAMLP,
};

/// Parse an upstream IdP's SAML 2.0 `<md:EntityDescriptor>` metadata XML.
///
/// Rejects DTD/XXE declarations before parsing. Extracts `entityID`, HTTP-Redirect
/// and HTTP-POST `SingleSignOnService` URLs, the signing X.509 certificate (normalized
/// to PEM and validated for RSA/P-256 support), and advertised `NameIDFormat`s.
pub fn parse_idp_metadata(xml: &str) -> Result<ParsedIdpMetadata, SamlError> {
    let doc = parse_xml_strict(xml)?;
    let root = doc.root_element();

    // Locate <md:EntityDescriptor> (either root or first child inside <md:EntitiesDescriptor>).
    let entity_desc = if root.tag_name().namespace() == Some(NS_MD)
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
    let mut signing_cert_b64: Option<String> = None;
    let mut fallback_cert_b64: Option<String> = None;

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
                let use_attr = child.attribute("use");
                if matches!(use_attr, None | Some("signing")) {
                    if let Some(cert) = find_x509_certificate_text(child) {
                        if use_attr == Some("signing") && signing_cert_b64.is_none() {
                            signing_cert_b64 = Some(cert);
                        } else if fallback_cert_b64.is_none() {
                            fallback_cert_b64 = Some(cert);
                        }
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

    let raw_cert = signing_cert_b64.or(fallback_cert_b64).ok_or_else(|| {
        SamlError::InvalidMetadata("IDPSSODescriptor has no signing X509Certificate".into())
    })?;
    let der = parse_x509_cert_der(&raw_cert)?;
    // Ensure the certificate has a supported public key (RSA or ECDSA P-256).
    extract_public_key_from_der(&der)?;
    let x509_cert_pem = der_to_pem(&der);

    Ok(ParsedIdpMetadata {
        entity_id,
        sso_redirect_url,
        sso_post_url,
        x509_cert_pem,
        name_id_formats,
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
        .and_then(|pem| cert_pem_to_base64_body(pem).ok())
        .map(|b64| {
            format!(
                "<md:KeyDescriptor use=\"signing\">\
                 <ds:KeyInfo xmlns:ds=\"{NS_DS}\">\
                 <ds:X509Data><ds:X509Certificate>{b64}</ds:X509Certificate></ds:X509Data>\
                 </ds:KeyInfo>\
                 </md:KeyDescriptor>"
            )
        })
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

/// Generate SAML 2.0 Identity Provider metadata XML (`<md:EntityDescriptor>` / `<md:IDPSSODescriptor>`).
pub fn generate_idp_metadata(
    entity_id: &str,
    sso_url: &str,
    slo_url: Option<&str>,
    signing_cert_pem: &str,
) -> Result<String, SamlError> {
    let cert_b64 = cert_pem_to_base64_body(signing_cert_pem)?;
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
         <md:IDPSSODescriptor WantAuthnRequestsSigned=\"false\" \
         protocolSupportEnumeration=\"{NS_SAMLP}\">\
         <md:KeyDescriptor use=\"signing\">\
         <ds:KeyInfo xmlns:ds=\"{NS_DS}\">\
         <ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data>\
         </ds:KeyInfo>\
         </md:KeyDescriptor>\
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
