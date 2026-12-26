//! Pure domain models and validation helpers for SAML 2.0 Service Provider (SP)
//! and Identity Provider (IdP) configurations and assertions.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::xmldsig::{extract_public_key_from_pem, parse_x509_cert_der};
use super::{SamlError, NAMEID_FORMAT_EMAIL};

/// SAML 2.0 transport binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlBinding {
    HttpRedirect,
    HttpPost,
}

/// An upstream SAML 2.0 Identity Provider configured for an organization
/// (Phase 1 — HekateKey acting as SAML 2.0 Service Provider).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlIdentityProvider {
    pub id: Uuid,
    pub org_id: Uuid,
    /// URL-safe unique slug per organization (e.g., `okta`, `entra-id`).
    pub alias: String,
    pub display_name: String,
    pub entity_id: String,
    pub sso_url: String,
    /// The certificates it may sign with: several while it changes keys.
    pub x509_certs_pem: Vec<String>,
    pub name_id_format: String,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Input to create a [`SamlIdentityProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSamlIdentityProvider {
    pub org_id: Uuid,
    pub alias: String,
    pub display_name: String,
    pub entity_id: String,
    pub sso_url: String,
    /// The certificates it may sign with: several while it changes keys.
    pub x509_certs_pem: Vec<String>,
    pub name_id_format: String,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
}

/// Input to update a [`SamlIdentityProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSamlIdentityProvider {
    pub display_name: String,
    pub entity_id: String,
    pub sso_url: String,
    /// The certificates it may sign with: several while it changes keys.
    pub x509_certs_pem: Vec<String>,
    pub name_id_format: String,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
}

/// A downstream SAML 2.0 Service Provider client configured for an organization
/// (Phase 2 — HekateKey acting as SAML 2.0 Identity Provider).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    pub id: Uuid,
    pub org_id: Uuid,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub name_id_format: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Input to create a [`SamlServiceProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSamlServiceProvider {
    pub org_id: Uuid,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub name_id_format: String,
    pub enabled: bool,
}

/// Input to update a [`SamlServiceProvider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSamlServiceProvider {
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub name_id_format: String,
    pub enabled: bool,
}

/// Stored outgoing SP `AuthnRequest` state for single-use `InResponseTo` verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlAuthRequestRecord {
    pub request_id: String,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub relay_state: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Fields extracted from an upstream IdP's `<md:EntityDescriptor>` metadata XML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedIdpMetadata {
    pub entity_id: String,
    pub sso_redirect_url: Option<String>,
    pub sso_post_url: Option<String>,
    /// The certificates it may sign with: several while it changes keys.
    pub x509_certs_pem: Vec<String>,
    pub name_id_formats: Vec<String>,
}

impl ParsedIdpMetadata {
    /// Preferred SSO URL (HTTP-Redirect if available, else HTTP-POST).
    pub fn preferred_sso_url(&self) -> Option<&str> {
        self.sso_redirect_url
            .as_deref()
            .or(self.sso_post_url.as_deref())
    }

    /// Preferred NameID format (first advertised, defaulting to emailAddress).
    pub fn preferred_name_id_format(&self) -> &str {
        self.name_id_formats
            .first()
            .map(String::as_str)
            .unwrap_or(NAMEID_FORMAT_EMAIL)
    }
}

/// Verified SAML 2.0 assertion claims returned ONLY after signature, XSW, audience,
/// recipient, destination, InResponseTo, and time-window checks have all passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSamlAssertion {
    pub response_id: String,
    pub assertion_id: String,
    pub issuer: String,
    pub in_response_to: Option<String>,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    pub email: Option<String>,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub not_on_or_after: DateTime<Utc>,
}

/// Parsed SAML 2.0 `<samlp:AuthnRequest>` received by HekateKey when acting as IdP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAuthnRequest {
    pub id: String,
    pub issuer: String,
    pub acs_url: Option<String>,
    pub destination: Option<String>,
    pub name_id_policy_format: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
    pub issue_instant: Option<DateTime<Utc>>,
}

/// Parsed SAML 2.0 `<samlp:LogoutRequest>` received by HekateKey when acting as IdP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLogoutRequest {
    pub id: String,
    pub issuer: String,
    pub name_id: String,
    pub session_index: Option<String>,
    pub destination: Option<String>,
}

/// Validate a SAML provider alias (`1..=64` ASCII lowercase alphanumeric, `-`, `_`, `.`).
pub fn validate_alias(alias: &str) -> Result<String, SamlError> {
    let trimmed = alias.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(SamlError::Validation(
            "alias must be between 1 and 64 characters".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SamlError::Validation(
            "alias may only contain lowercase letters, digits, '-', '_' and '.'".into(),
        ));
    }
    if matches!(
        trimmed.as_str(),
        "metadata" | "idp" | "acs" | "login" | "slo"
    ) {
        return Err(SamlError::Validation(format!(
            "alias {trimmed:?} is reserved"
        )));
    }
    Ok(trimmed)
}

/// Validate an HTTP or HTTPS URL (rejecting `javascript:`, `data:`, etc.).
pub fn validate_http_url(field: &str, raw: &str) -> Result<String, SamlError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| SamlError::Validation(format!("{field} must be a valid absolute URL")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(SamlError::Validation(format!(
            "{field} must use http or https scheme with a host"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a non-empty SAML entityID URI.
pub fn validate_entity_id(raw: &str) -> Result<String, SamlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(SamlError::Validation(
            "entity_id must be between 1 and 1024 characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate that a PEM certificate parses cleanly and contains an RSA or P-256 public key.
/// Only the first of several would ever be used, so more than one is refused.
pub fn validate_x509_cert_pem(raw: &str) -> Result<String, SamlError> {
    if raw.matches("-----BEGIN CERTIFICATE-----").count() > 1 {
        return Err(SamlError::Validation(
            "expected one certificate, found several".into(),
        ));
    }
    extract_public_key_from_pem(raw)?;
    Ok(raw.trim().to_string())
}

/// More certificates than an identity provider changing keys has; every one
/// may be tried on every response.
pub const MAX_SIGNING_CERTS: usize = 10;

/// Validate the certificates an identity provider may sign with: each like
/// [`validate_x509_cert_pem`], repeated ones kept once, in order.
pub fn validate_signing_certs<S: AsRef<str>>(raw: &[S]) -> Result<Vec<String>, SamlError> {
    let mut seen = Vec::new();
    let mut certs = Vec::new();
    for cert in raw {
        let cert = validate_x509_cert_pem(cert.as_ref())?;
        let der = parse_x509_cert_der(&cert)?;
        if !seen.contains(&der) {
            seen.push(der);
            certs.push(cert);
        }
    }
    if certs.is_empty() || certs.len() > MAX_SIGNING_CERTS {
        return Err(SamlError::Validation(format!(
            "between 1 and {MAX_SIGNING_CERTS} signing certificates are required"
        )));
    }
    Ok(certs)
}
