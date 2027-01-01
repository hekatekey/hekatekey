//! Pure domain models and validation helpers for SAML 2.0 Service Provider (SP)
//! and Identity Provider (IdP) configurations and assertions.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::authn_context::RequestedAuthnContext;
use super::xmldsig::{extract_public_key_from_pem, parse_x509_cert_der};
use super::{SamlError, NAMEID_FORMAT_EMAIL};
use crate::idp_mapper::SyncMode;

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
    pub settings: SamlProviderSettings,
    /// Until when what its metadata said holds. `None`: it set no end, or
    /// there is no metadata URL.
    pub metadata_valid_until: Option<DateTime<Utc>>,
    /// The metadata was signed by a certificate known to be the provider's:
    /// from then on an unsigned document changes nothing.
    pub metadata_signed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// What an administrator decides about an identity provider besides how to
/// reach it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SamlProviderSettings {
    /// Its word on an email is enough to sign in to the member who has it.
    pub link_by_email: bool,
    /// Accept responses to no request of ours. Nothing then says that the
    /// user of the browser wanted to sign in.
    pub allow_idp_initiated: bool,
    /// The groups it decides about, at every sign-in. No others.
    pub group_mappings: Vec<GroupMapping>,
    /// Where its metadata is read from.
    pub metadata: Option<MetadataSource>,
    /// What tells its users apart.
    pub principal: SamlPrincipal,
    /// Synchronization mode for profile updates and IdP mappers (`IMPORT`, `FORCE`, `LEGACY`).
    #[serde(default)]
    pub sync_mode: SyncMode,
}

/// Where an assertion says which user of the provider it is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlPrincipal {
    /// In the `NameID` of its subject.
    #[default]
    Subject,
    /// In the attribute with this `Name`.
    Attribute(String),
    /// In the attribute with this `FriendlyName`.
    FriendlyAttribute(String),
}

/// Members of the provider's group `value` are in group `group_id` here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMapping {
    pub value: String,
    pub group_id: Uuid,
}

/// More than any organization maps by hand.
pub const MAX_GROUP_MAPPINGS: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataSource {
    pub url: String,
    /// Who signs the document. Without it, a key the provider already signs
    /// with must have signed a document that changes them.
    pub certificate_pem: Option<String>,
}

impl SamlProviderSettings {
    /// The mapped groups, and whether a user the provider puts in `asserted`
    /// belongs to each.
    pub fn memberships(&self, asserted: &[String]) -> BTreeMap<Uuid, bool> {
        let mut memberships = BTreeMap::new();
        for mapping in &self.group_mappings {
            *memberships.entry(mapping.group_id).or_default() |= asserted.contains(&mapping.value);
        }
        memberships
    }
}

/// What a metadata document read again changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataUpdate {
    pub sso_url: String,
    pub x509_certs_pem: Vec<String>,
    pub valid_until: Option<DateTime<Utc>>,
    /// When to read it again.
    pub refresh_at: DateTime<Utc>,
    /// See [`SamlIdentityProvider::metadata_signed`].
    pub signed: bool,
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
    pub settings: SamlProviderSettings,
    pub metadata_valid_until: Option<DateTime<Utc>>,
    /// When to read the metadata URL again, if there is one.
    pub metadata_refresh_at: Option<DateTime<Utc>>,
    pub metadata_signed: bool,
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
    pub settings: SamlProviderSettings,
    pub metadata_valid_until: Option<DateTime<Utc>>,
    /// When to read the metadata URL again, if there is one.
    pub metadata_refresh_at: Option<DateTime<Utc>>,
    pub metadata_signed: bool,
}

impl UpdateSamlIdentityProvider {
    /// Whether a subject of `provider` still is the same person after this.
    /// If not, the links are somebody else's: number 5 of one entity, or of
    /// one attribute, is not number 5 of another.
    pub fn keeps_subjects(&self, provider: &SamlIdentityProvider) -> bool {
        self.entity_id == provider.entity_id
            && self.settings.principal == provider.settings.principal
    }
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
    pub settings: SamlClientSettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SamlServiceProvider {
    /// Whether every message of the Service Provider must be signed.
    pub fn requires_signature(&self) -> bool {
        let certificate = self.sp_x509_cert_pem.is_some();
        self.settings.signed_messages.required(certificate)
    }

    /// Whether `url` is a registered assertion consumer service. Exact: an
    /// assertion never goes to a URL that only looks like one.
    pub fn accepts_acs(&self, url: &str) -> bool {
        let root = self.settings.root_url.as_deref().unwrap_or_default();
        self.acs_url == url
            || self.settings.redirect_uris.iter().any(|uri| {
                if uri.starts_with('/') {
                    url.strip_prefix(root.trim_end_matches('/')) == Some(uri) && !root.is_empty()
                } else {
                    uri == url
                }
            })
    }

    /// Where the browser takes a logout message, and by which binding. The
    /// redirect binding is used when the client allows it and the message it
    /// answers came that way, or when it is all there is.
    pub fn logout_destination(&self, prefer_redirect: bool) -> Option<(&str, SamlBinding)> {
        let post = self
            .slo_url
            .as_deref()
            .map(|url| (url, SamlBinding::HttpPost));
        let redirect = self
            .settings
            .slo_redirect_url
            .as_deref()
            .map(|url| (url, SamlBinding::HttpRedirect));
        if prefer_redirect && !self.settings.force_post_binding {
            redirect.or(post)
        } else {
            post.or(redirect)
        }
    }

    /// Whether single logout reaches the client through the browser.
    pub fn logs_out_in_browser(&self) -> bool {
        self.settings.frontchannel_logout && self.logout_destination(true).is_some()
    }

    /// Where logout requests go without the browser.
    pub fn backchannel_logout(&self) -> Option<BackchannelLogoutUrl<'_>> {
        match (&self.settings.slo_soap_url, &self.slo_url) {
            (Some(url), _) => Some(BackchannelLogoutUrl::Soap(url)),
            (None, Some(url)) => Some(BackchannelLogoutUrl::Post(url)),
            (None, None) => None,
        }
    }
}

/// Where a logout request goes from server to server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackchannelLogoutUrl<'a> {
    /// The SOAP binding: the client's answer comes back at once.
    Soap(&'a str),
    /// The form the browser would have posted.
    Post(&'a str),
}

/// Which messages of a Service Provider must be signed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignedMessages {
    /// All of them once a certificate is registered.
    #[default]
    WithCertificate,
    /// All of them: without a certificate, every one is refused.
    Always,
    Never,
}

impl SignedMessages {
    /// Whether messages must be signed, given that there is a certificate or
    /// not.
    pub fn required(self, certificate: bool) -> bool {
        match self {
            SignedMessages::WithCertificate => certificate,
            SignedMessages::Always => true,
            SignedMessages::Never => false,
        }
    }
}

/// What an assertion says about the user besides the `NameID`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AssertionAttributes {
    /// `email`, `givenName`, `surname`, `displayName` and `groups`.
    #[default]
    Profile,
    /// Keycloak's default: one `Role` attribute per role.
    Roles,
    None,
}

/// A Keycloak SAML protocol mapper attached to a SAML Service Provider client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SamlProtocolMapper {
    pub id: Uuid,
    pub name: String,
    pub protocol_mapper: String,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

/// How a Service Provider is served beyond its URLs and certificate. The
/// default is a client registered with the native API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SamlClientSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Keycloak's `adminUrl`: the assertion consumer and logout URL unless
    /// one is given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_url: Option<String>,
    /// More assertion consumer URLs a request may name; one that starts with
    /// `/` is under `root_url`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    /// `acs_url` is what the client falls back to, not one it was given.
    pub acs_is_fallback: bool,
    /// The same of `slo_url`.
    pub slo_is_fallback: bool,
    pub signed_messages: SignedMessages,
    pub attributes: AssertionAttributes,
    pub force_name_id_format: bool,
    pub force_post_binding: bool,
    pub authn_statement: bool,
    pub one_time_use: bool,
    /// How long an assertion can be used, in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion_lifespan: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slo_redirect_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slo_soap_url: Option<String>,
    pub frontchannel_logout: bool,
    /// The last path segment of the client's IdP-initiated sign-in URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idp_initiated_url_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idp_initiated_relay_state: Option<String>,
    /// SAML protocol mappers configured on this client.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub protocol_mappers: Vec<SamlProtocolMapper>,
    /// Additional SAML default client scope names linked to this client.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub default_client_scopes: Vec<String>,
    /// SAML optional client scope names linked to this client.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub optional_client_scopes: Vec<String>,
}

impl Default for SamlClientSettings {
    fn default() -> Self {
        SamlClientSettings {
            name: None,
            description: None,
            root_url: None,
            base_url: None,
            admin_url: None,
            redirect_uris: Vec::new(),
            acs_is_fallback: false,
            slo_is_fallback: false,
            signed_messages: SignedMessages::default(),
            attributes: AssertionAttributes::default(),
            force_name_id_format: false,
            force_post_binding: true,
            authn_statement: true,
            one_time_use: false,
            assertion_lifespan: None,
            slo_redirect_url: None,
            slo_soap_url: None,
            frontchannel_logout: true,
            idp_initiated_url_name: None,
            idp_initiated_relay_state: None,
            protocol_mappers: Vec::new(),
            default_client_scopes: Vec::new(),
            optional_client_scopes: Vec::new(),
        }
    }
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
    pub settings: SamlClientSettings,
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
    pub settings: SamlClientSettings,
}

/// Stored outgoing SP `AuthnRequest` state for single-use `InResponseTo` verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlAuthRequestRecord {
    pub request_id: String,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    /// Where the browser goes once signed in.
    pub relay_state: Option<String>,
    /// The application's request the sign-in is for.
    pub interaction_id: Option<Uuid>,
    /// The provider must have authenticated the user since then: it was asked
    /// to (`ForceAuthn`).
    pub authenticated_since: Option<DateTime<Utc>>,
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
    /// The earliest `validUntil` that covers the identity provider.
    pub valid_until: Option<DateTime<Utc>>,
    /// The shortest `cacheDuration`.
    pub cache_duration: Option<chrono::Duration>,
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
    /// The same values by the `FriendlyName` of their attribute.
    pub friendly_attributes: BTreeMap<String, Vec<String>>,
    /// When the provider authenticated the user, if it says so.
    pub authn_instant: Option<DateTime<Utc>>,
    pub not_on_or_after: DateTime<Utc>,
    /// Until when this very assertion passes validation, clock skew included:
    /// how long its id must be remembered.
    pub accepted_until: DateTime<Utc>,
}

/// The longest subject of an assertion. SAML gives a persistent `NameID` 256
/// characters (Core, 8.3.7).
pub const MAX_SUBJECT_BYTES: usize = 1024;

impl ValidatedSamlAssertion {
    /// The user, by what `principal` names. `None` when the assertion does
    /// not have it, or has more than one value for it, and when it is blank
    /// or longer than [`MAX_SUBJECT_BYTES`].
    pub fn principal(&self, principal: &SamlPrincipal) -> Option<&str> {
        let values = match principal {
            SamlPrincipal::Subject => std::slice::from_ref(&self.name_id),
            SamlPrincipal::Attribute(name) => self.attributes.get(name)?,
            SamlPrincipal::FriendlyAttribute(name) => self.friendly_attributes.get(name)?,
        };
        let (first, rest) = values.split_first()?;
        let usable = !first.trim().is_empty() && first.len() <= MAX_SUBJECT_BYTES;
        (usable && rest.iter().all(|value| value == first)).then_some(first)
    }
}

/// Parsed SAML 2.0 `<samlp:AuthnRequest>` received by HekateKey when acting as IdP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAuthnRequest {
    pub id: String,
    pub issuer: String,
    pub acs_url: Option<String>,
    pub destination: Option<String>,
    pub name_id_policy_format: Option<String>,
    pub protocol_binding: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
    pub authn_context: Option<RequestedAuthnContext>,
    pub issue_instant: Option<DateTime<Utc>>,
}

/// Parsed SAML 2.0 `<samlp:LogoutRequest>` received by HekateKey when acting as IdP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLogoutRequest {
    pub id: String,
    pub issuer: String,
    pub name_id: String,
    /// The sessions to end; empty means every one the requester knows.
    pub session_indexes: Vec<String>,
    pub destination: Option<String>,
    pub issue_instant: Option<DateTime<Utc>>,
    pub not_on_or_after: Option<DateTime<Utc>>,
}

/// A `<samlp:LogoutResponse>` a Service Provider answered with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLogoutResponse {
    pub issuer: String,
    pub in_response_to: String,
    pub destination: Option<String>,
    pub issue_instant: Option<DateTime<Utc>>,
    /// The Service Provider ended its session.
    pub success: bool,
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

/// Validate an HTTPS URL, or HTTP on a loopback host only, without userinfo or fragments.
pub fn validate_http_url(field: &str, raw: &str) -> Result<String, SamlError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| SamlError::Validation(format!("{field} must be a valid absolute URL")))?;
    let Some(host) = parsed.host() else {
        return Err(SamlError::Validation(format!(
            "{field} must use https (or loopback http) with a host"
        )));
    };
    let loopback = match host {
        url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    let scheme_ok = parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback);
    if !scheme_ok {
        return Err(SamlError::Validation(format!(
            "{field} must use https (or loopback http for local development)"
        )));
    }
    let has_at_in_authority = trimmed
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .is_some_and(|authority| authority.contains('@'));
    if !parsed.username().is_empty() || parsed.password().is_some() || has_at_in_authority {
        return Err(SamlError::Validation(format!(
            "{field} must not contain userinfo"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(SamlError::Validation(format!(
            "{field} must not contain a fragment"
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
    // It stands for every client in a user's persistent identifiers.
    if trimmed == "*" {
        return Err(SamlError::Validation("entity_id cannot be *".into()));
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
