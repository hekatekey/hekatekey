//! X.509 user & client certificate authentication rules (Keycloak
//! `auth-x509-client-username-form`, `direct-grant-auth-x509-username`, and
//! `client-x509`).
//!
//! Pure domain logic with zero I/O:
//! - Bounded regex compilation (`regex` crate linear-time engine, capped length
//!   and NFA/DFA memory — zero ReDoS).
//! - All nine Keycloak X.509 user mapping sources (Subject DN, Subject email,
//!   Subject CN, SAN email, SAN otherName/UPN including ICP-Brasil e-CPF and
//!   e-CNPJ OIDs, Issuer DN, Certificate Serial Number, SHA-256 Thumbprint, and
//!   Certificate PEM).
//! - Key Usage, Extended Key Usage, Certificate Policy OID, validity window,
//!   and PKI chain enforcement.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use x509_cert::ext::pkix::KeyUsages;

use super::{verify_client_chain, ClientCertificate, DistinguishedName, PkiError, TrustAnchors};

/// Maximum length of a configured X.509 regular expression pattern.
pub const MAX_REGEX_LEN: usize = 512;

/// Maximum compiled NFA/DFA size for bounded X.509 regular expressions (512 KiB).
const MAX_REGEX_BYTES: usize = 512 * 1024;

/// Maximum length of an extracted user identity string.
pub const MAX_EXTRACTED_IDENTITY_LEN: usize = 16_384;

/// Microsoft User Principal Name (`subjectAltName` `otherName` OID).
pub const OID_MICROSOFT_UPN: &str = "1.3.6.1.4.1.311.20.2.3";

/// ICP-Brasil e-CPF `subjectAltName` `otherName` OID
/// (`DDMMYYYY` birth date + 11-digit CPF + 11-digit NIS + RG).
pub const OID_ICP_BRASIL_CPF: &str = "2.16.76.1.3.1";

/// ICP-Brasil e-CNPJ `subjectAltName` `otherName` OID (14-digit CNPJ).
pub const OID_ICP_BRASIL_CNPJ: &str = "2.16.76.1.3.3";

/// RFC 5280 `id-kp-clientAuth`.
pub const OID_EXT_KEY_USAGE_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";

/// RFC 5280 `id-kp-emailProtection`.
pub const OID_EXT_KEY_USAGE_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";

/// Microsoft Smartcard Logon Extended Key Usage OID.
pub const OID_EXT_KEY_USAGE_SMARTCARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";

/// Compile a bounded, linear-time regular expression safe against catastrophic
/// backtracking and memory exhaustion.
pub fn compile_bounded_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.is_empty() {
        return Err("regular expression must not be empty".to_string());
    }
    if pattern.len() > MAX_REGEX_LEN {
        return Err(format!(
            "regular expression exceeds maximum length of {MAX_REGEX_LEN} bytes"
        ));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|e| format!("invalid regular expression: {e}"))
}

/// Compile a bounded, linear-time regular expression anchored to match the
/// entire input string (`^(?:<pattern>)$`), equivalent to Java's
/// `Pattern.matcher(input).matches()`.
pub fn compile_bounded_full_regex(pattern: &str) -> Result<Regex, String> {
    compile_bounded_regex(pattern)?;
    let anchored = format!("^(?:{pattern})$");
    RegexBuilder::new(&anchored)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|e| format!("invalid regular expression: {e}"))
}

/// Whether `regex` matches the entire `input` string (equivalent to Java's
/// `Pattern.matcher(input).matches()`, preventing unanchored substring bypasses
/// and handling ungrouped top-level alternations such as `CN=a|CN=ab`).
pub fn matches_full_regex(regex: &Regex, input: &str) -> bool {
    compile_bounded_full_regex(regex.as_str())
        .map(|anchored| anchored.is_match(input))
        .unwrap_or_else(|_| {
            regex
                .find(input)
                .is_some_and(|m| m.start() == 0 && m.end() == input.len())
        })
}

// ── client-x509 OAuth client policy ──────────────────────────────────────

/// Extended `client-x509` matching policy for `tls_client_auth` OAuth clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientX509Policy {
    /// Subject DN (RFC 4514) or bounded regex when `allow_regex` is `true`.
    pub subject_dn: String,
    /// `x509.allow.regex.pattern.comparison`.
    pub allow_regex: bool,
    /// Optional `x509.issuerdn` (RFC 4514) checked against `certificate.issuer()`.
    pub issuer_dn: Option<String>,
}

impl ClientX509Policy {
    /// Validate syntax eagerly at client creation/update/import time.
    pub fn validate(&self) -> Result<(), String> {
        let subj = self.subject_dn.trim();
        if subj.is_empty() {
            return Err("x509.subjectdn must not be empty".to_string());
        }
        if self.allow_regex {
            compile_bounded_full_regex(subj)?;
        } else {
            let dn = DistinguishedName::parse(subj)
                .map_err(|e| format!("tls_client_auth_subject_dn: {e}"))?;
            if dn.is_empty() {
                return Err("tls_client_auth_subject_dn must name at least one attribute".into());
            }
        }
        if let Some(issuer) = self.issuer_dn.as_deref() {
            let issuer = issuer.trim();
            if issuer.is_empty() {
                return Err("x509.issuerdn must not be empty".to_string());
            }
            let dn = DistinguishedName::parse(issuer).map_err(|e| format!("x509.issuerdn: {e}"))?;
            if dn.is_empty() {
                return Err("x509.issuerdn must name at least one attribute".to_string());
            }
        }
        Ok(())
    }

    /// Whether `certificate` satisfies this client's subject (and optional
    /// issuer) policy. Chain verification against trusted CAs must be enforced
    /// separately via [`verify_client_chain`].
    pub fn matches(&self, certificate: &ClientCertificate) -> bool {
        if let Some(issuer_raw) = self.issuer_dn.as_deref() {
            let Ok(expected_issuer) = DistinguishedName::parse(issuer_raw.trim()) else {
                return false;
            };
            if !expected_issuer.matches(certificate.issuer()) {
                return false;
            }
        }
        if self.allow_regex {
            let Ok(re) = compile_bounded_full_regex(self.subject_dn.trim()) else {
                return false;
            };
            let subject_str = certificate.subject().to_string();
            re.is_match(&subject_str)
        } else {
            let Ok(expected_subject) = DistinguishedName::parse(self.subject_dn.trim()) else {
                return false;
            };
            expected_subject.matches(certificate.subject())
        }
    }
}

// ── X.509 user certificate authentication ────────────────────────────────

/// Source field extracted from a user's X.509 client certificate (matching all
/// nine Keycloak `X509ClientCertificateAuthenticator` mapping sources).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X509MappingSource {
    /// Subject DN (`CN=...,O=...,C=...`).
    #[default]
    MatchSubjectDN,
    /// Subject DN `emailAddress` attribute (OID `1.2.840.113549.1.9.1`).
    MatchSubjectEmail,
    /// Subject DN Common Name (`CN`, OID `2.5.4.3`).
    MatchSubjectCN,
    /// `subjectAltName` `rfc822Name` email entry.
    MatchSANEmail,
    /// `subjectAltName` `otherName` entry (Microsoft UPN, ICP-Brasil CPF/CNPJ, etc.).
    MatchSANOtherName,
    /// Issuer DN.
    MatchIssuerDN,
    /// Certificate serial number (unsigned decimal, matching Java `BigInteger.toString`).
    MatchSerialNumber,
    /// Certificate SHA-256 thumbprint (lowercase hex).
    MatchSha256Thumbprint,
    /// Full certificate PEM text.
    MatchPem,
}

impl X509MappingSource {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "match subjectdn" | "subjectdn" | "match_subject_dn" | "subject's dn" => {
                Ok(Self::MatchSubjectDN)
            }
            "match subject's e-mail"
            | "subject's e-mail"
            | "subject's email"
            | "subjectemail"
            | "match_subject_email" => Ok(Self::MatchSubjectEmail),
            "match subject's common name"
            | "subject's common name"
            | "subject's cn"
            | "subjectcn"
            | "match_subject_cn" => Ok(Self::MatchSubjectCN),
            "match subjectaltname email"
            | "subjectaltname email"
            | "subject's alternative name email"
            | "sanemail"
            | "match_san_email" => Ok(Self::MatchSANEmail),
            "match subjectaltname othername (upn)"
            | "subjectaltname othername (upn)"
            | "match subjectaltname othername"
            | "subjectaltname othername"
            | "subject's alternative name othername"
            | "subject's alternative name othername (upn)"
            | "sanothername"
            | "match_san_other_name" => Ok(Self::MatchSANOtherName),
            "match issuerdn" | "issuerdn" | "issuer's dn" | "match_issuer_dn" => {
                Ok(Self::MatchIssuerDN)
            }
            "match certificate serial number"
            | "serial number"
            | "serialnumber"
            | "match_serial_number" => Ok(Self::MatchSerialNumber),
            "match sha-256 thumbprint"
            | "sha-256 thumbprint"
            | "sha256thumbprint"
            | "match_sha256_thumbprint" => Ok(Self::MatchSha256Thumbprint),
            "match certificate pem" | "certificate pem" | "pem" | "match_pem" => Ok(Self::MatchPem),
            other => Err(format!("unsupported X.509 mapping source `{other}`")),
        }
    }
}

/// How the extracted identity string is matched to a realm user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X509UserMapper {
    #[default]
    UsernameOrEmail,
    Username,
    Email,
    CustomAttribute(String),
}

/// RFC 5280 Key Usage flags checked by [`X509UserAuthConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum X509KeyUsage {
    DigitalSignature,
    NonRepudiation,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

impl X509KeyUsage {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "digitalsignature" | "digital_signature" => Ok(Self::DigitalSignature),
            "nonrepudiation" | "non_repudiation" | "contentcommitment" | "content_commitment" => {
                Ok(Self::NonRepudiation)
            }
            "keyencipherment" | "key_encipherment" => Ok(Self::KeyEncipherment),
            "dataencipherment" | "data_encipherment" => Ok(Self::DataEncipherment),
            "keyagreement" | "key_agreement" => Ok(Self::KeyAgreement),
            "keycertsign" | "key_cert_sign" => Ok(Self::KeyCertSign),
            "crlsign" | "crl_sign" => Ok(Self::CrlSign),
            "encipheronly" | "encipher_only" => Ok(Self::EncipherOnly),
            "decipheronly" | "decipher_only" => Ok(Self::DecipherOnly),
            other => Err(format!("unsupported X.509 key usage `{other}`")),
        }
    }

    fn flag(self) -> KeyUsages {
        match self {
            Self::DigitalSignature => KeyUsages::DigitalSignature,
            Self::NonRepudiation => KeyUsages::NonRepudiation,
            Self::KeyEncipherment => KeyUsages::KeyEncipherment,
            Self::DataEncipherment => KeyUsages::DataEncipherment,
            Self::KeyAgreement => KeyUsages::KeyAgreement,
            Self::KeyCertSign => KeyUsages::KeyCertSign,
            Self::CrlSign => KeyUsages::CRLSign,
            Self::EncipherOnly => KeyUsages::EncipherOnly,
            Self::DecipherOnly => KeyUsages::DecipherOnly,
        }
    }

    fn present_in(self, ku: x509_cert::ext::pkix::KeyUsage) -> bool {
        ku.0.contains(self.flag())
    }
}

/// Whether all configured certificate policies must be present or at least one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum X509PolicyMode {
    #[default]
    All,
    Any,
}

/// Why an X.509 user certificate was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum X509AuthError {
    #[error("certificate is outside its validity period")]
    ExpiredOrNotYetValid,
    #[error("certificate chain validation failed: {0}")]
    UntrustedChain(#[from] PkiError),
    #[error("certificate is missing required key usage")]
    KeyUsageMismatch,
    #[error("certificate is missing required extended key usage")]
    ExtendedKeyUsageMismatch,
    #[error("certificate does not satisfy required certificate policy OIDs")]
    CertificatePolicyMismatch,
    #[error("certificate does not contain the configured identity field")]
    MissingIdentitySource,
    #[error("certificate identity did not match the configured regular expression")]
    RegexNoMatch,
    #[error("invalid X.509 authenticator configuration: {0}")]
    InvalidConfig(String),
}

/// Parsed configuration for Keycloak's `auth-x509-client-username-form` and
/// `direct-grant-auth-x509-username` authenticators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X509UserAuthConfig {
    pub mapping_source: X509MappingSource,
    /// Optional explicit `subjectAltName` `otherName` OID filter (e.g.
    /// `2.16.76.1.3.1` for ICP-Brasil CPF or `2.16.76.1.3.3` for CNPJ).
    pub other_name_oid: Option<String>,
    /// Optional bounded regex applied to the extracted source value. If the
    /// regex defines capture group 1, group 1 is returned; otherwise the full
    /// match is returned.
    pub regular_expression: Option<String>,
    pub user_mapper: X509UserMapper,
    /// When `false` (default), the browser flow renders `login-x509-info`
    /// confirmation before completing sign-in.
    pub confirmation_page_disallowed: bool,
    /// Format Subject/Issuer DNs in canonical lowercase RFC 4514 form.
    pub canonical_dn: bool,
    /// Required RFC 5280 Key Usage flags (all must be set when non-empty).
    pub required_key_usages: Vec<X509KeyUsage>,
    /// Required Extended Key Usage OIDs (all must be present when non-empty).
    pub required_extended_key_usages: Vec<String>,
    /// Required Certificate Policy OIDs.
    pub required_certificate_policies: Vec<String>,
    pub certificate_policy_mode: X509PolicyMode,
}

impl Default for X509UserAuthConfig {
    fn default() -> Self {
        Self {
            mapping_source: X509MappingSource::MatchSubjectDN,
            other_name_oid: None,
            regular_expression: None,
            user_mapper: X509UserMapper::UsernameOrEmail,
            confirmation_page_disallowed: false,
            canonical_dn: false,
            required_key_usages: Vec::new(),
            required_extended_key_usages: Vec::new(),
            required_certificate_policies: Vec::new(),
            certificate_policy_mode: X509PolicyMode::All,
        }
    }
}

fn cfg_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn cfg_bool(map: &Map<String, Value>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => default,
        },
        _ => default,
    }
}

fn is_dotted_oid(raw: &str) -> bool {
    let parts: Vec<&str> = raw.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 16 && part.bytes().all(|b| b.is_ascii_digit())
        })
}

fn resolve_eku_oid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "clientauth" | "client_auth" | "id-kp-clientauth" => {
            Ok(OID_EXT_KEY_USAGE_CLIENT_AUTH.to_string())
        }
        "emailprotection" | "email_protection" | "id-kp-emailprotection" => {
            Ok(OID_EXT_KEY_USAGE_EMAIL_PROTECTION.to_string())
        }
        "smartcardlogon" | "smartcard_logon" => Ok(OID_EXT_KEY_USAGE_SMARTCARD_LOGON.to_string()),
        _ if is_dotted_oid(trimmed) => Ok(trimmed.to_string()),
        other => Err(format!(
            "unsupported X.509 extended key usage `{other}` (expected OID or clientAuth/smartcardLogon/emailProtection)"
        )),
    }
}

impl X509UserAuthConfig {
    /// Parse a Keycloak `authenticatorConfig.config` JSON map into a validated
    /// [`X509UserAuthConfig`].
    pub fn from_map(map: &Map<String, Value>) -> Result<Self, String> {
        let mapping_source = match cfg_str(map, "x509-cert-auth.mapping-source-selection") {
            Some(raw) => X509MappingSource::parse(raw)?,
            None => X509MappingSource::MatchSubjectDN,
        };

        let other_name_oid = match cfg_str(map, "x509-cert-auth.mapping-source-other-name-oid") {
            Some(oid) if is_dotted_oid(oid) => Some(oid.to_string()),
            Some(bad) => {
                return Err(format!(
                    "x509-cert-auth.mapping-source-other-name-oid `{bad}` must be a dotted OID"
                ));
            }
            None => None,
        };

        let regular_expression = match cfg_str(map, "x509-cert-auth.regular-expression") {
            Some(pat) => {
                compile_bounded_regex(pat)?;
                Some(pat.to_string())
            }
            None => None,
        };

        let user_mapper = match cfg_str(map, "x509-cert-auth.mapper-source") {
            None => X509UserMapper::UsernameOrEmail,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "username or email" | "username_or_email" => X509UserMapper::UsernameOrEmail,
                "username" => X509UserMapper::Username,
                "email" => X509UserMapper::Email,
                "custom attribute"
                | "custom attribute mapper"
                | "custom_attribute"
                | "custom_attribute_mapper"
                | "user attribute" => {
                    let attr = cfg_str(map, "x509-cert-auth.user-attribute-name").ok_or_else(
                        || {
                            "x509-cert-auth.user-attribute-name is required when mapper-source is Custom Attribute"
                                .to_string()
                        },
                    )?;
                    if attr.len() > 128 {
                        return Err("x509-cert-auth.user-attribute-name is too long".to_string());
                    }
                    X509UserMapper::CustomAttribute(attr.to_string())
                }
                other => return Err(format!("unsupported X.509 user mapper `{other}`")),
            },
        };

        // Fail closed when revocation checking is requested: CRL, CRLDP, and
        // OCSP revocation checks are not yet implemented, so enabling them must
        // never silently accept potentially revoked certificates.
        for key in [
            "x509-cert-auth.crl-checking-enabled",
            "crl-checking-enabled",
            "x509-cert-auth.crldp-checking-enabled",
            "crldp-checking-enabled",
            "x509-cert-auth.ocsp-checking-enabled",
            "ocsp-checking-enabled",
        ] {
            if cfg_bool(map, key, false) {
                return Err(format!(
                    "`{key}` is enabled, but CRL/OCSP certificate revocation checking is not supported"
                ));
            }
        }

        let confirmation_page_disallowed =
            cfg_bool(map, "x509-cert-auth.confirmation-page-disallowed", false);
        let canonical_dn = cfg_bool(map, "x509-cert-auth.canonical-dn-enabled", false);

        let mut required_key_usages = Vec::new();
        if let Some(raw) = cfg_str(map, "x509-cert-auth.keyusage") {
            for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let ku = X509KeyUsage::parse(token)?;
                if !required_key_usages.contains(&ku) {
                    required_key_usages.push(ku);
                }
            }
        }

        let mut required_extended_key_usages = Vec::new();
        if let Some(raw) = cfg_str(map, "x509-cert-auth.extendedkeyusage") {
            for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let oid = resolve_eku_oid(token)?;
                if !required_extended_key_usages.contains(&oid) {
                    required_extended_key_usages.push(oid);
                }
            }
        }

        let mut required_certificate_policies = Vec::new();
        if let Some(raw) = cfg_str(map, "x509-cert-auth.certificate-policy") {
            for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !is_dotted_oid(token) {
                    return Err(format!(
                        "x509-cert-auth.certificate-policy contains invalid OID `{token}`"
                    ));
                }
                let oid = token.to_string();
                if !required_certificate_policies.contains(&oid) {
                    required_certificate_policies.push(oid);
                }
            }
        }

        let certificate_policy_mode = match cfg_str(map, "x509-cert-auth.certificate-policy-mode") {
            None => X509PolicyMode::All,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "all" => X509PolicyMode::All,
                "any" => X509PolicyMode::Any,
                other => {
                    return Err(format!(
                        "x509-cert-auth.certificate-policy-mode `{other}` must be `All` or `Any`"
                    ));
                }
            },
        };

        Ok(Self {
            mapping_source,
            other_name_oid,
            regular_expression,
            user_mapper,
            confirmation_page_disallowed,
            canonical_dn,
            required_key_usages,
            required_extended_key_usages,
            required_certificate_policies,
            certificate_policy_mode,
        })
    }

    /// Cryptographically validate `cert` against `anchors` at `now` (Unix
    /// seconds), enforcing validity window, PKI chain, Key Usage, Extended Key
    /// Usage, and Certificate Policy OIDs.
    pub fn validate_certificate(
        &self,
        cert: &ClientCertificate,
        anchors: &TrustAnchors,
        now: u64,
    ) -> Result<(), X509AuthError> {
        let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
        if !cert.is_valid_at(now_i64) {
            return Err(X509AuthError::ExpiredOrNotYetValid);
        }
        verify_client_chain(cert, anchors, now)?;

        if !self.required_key_usages.is_empty() {
            let Some(ku) = cert.key_usage() else {
                return Err(X509AuthError::KeyUsageMismatch);
            };
            if !self
                .required_key_usages
                .iter()
                .all(|req| req.present_in(ku))
            {
                return Err(X509AuthError::KeyUsageMismatch);
            }
        }

        if !self.required_extended_key_usages.is_empty() {
            let present = cert.extended_key_usages();
            if !self
                .required_extended_key_usages
                .iter()
                .all(|req| present.iter().any(|p| p == req))
            {
                return Err(X509AuthError::ExtendedKeyUsageMismatch);
            }
        }

        if !self.required_certificate_policies.is_empty() {
            let present = cert.certificate_policies();
            let ok = match self.certificate_policy_mode {
                X509PolicyMode::All => self
                    .required_certificate_policies
                    .iter()
                    .all(|req| present.iter().any(|p| p == req)),
                X509PolicyMode::Any => self
                    .required_certificate_policies
                    .iter()
                    .any(|req| present.iter().any(|p| p == req)),
            };
            if !ok {
                return Err(X509AuthError::CertificatePolicyMismatch);
            }
        }

        Ok(())
    }

    /// Extract the user identity string from `cert` according to
    /// `mapping_source`, `other_name_oid`, and `regular_expression`.
    pub fn extract_identity(&self, cert: &ClientCertificate) -> Result<String, X509AuthError> {
        let candidates: Vec<String> = match self.mapping_source {
            X509MappingSource::MatchSubjectDN => {
                let s = if self.canonical_dn {
                    cert.subject().canonical_string()
                } else {
                    cert.subject().to_string()
                };
                if s.is_empty() {
                    Vec::new()
                } else {
                    vec![s]
                }
            }
            X509MappingSource::MatchSubjectEmail => cert
                .subject()
                .email_address()
                .map(|s| vec![s.to_string()])
                .unwrap_or_default(),
            X509MappingSource::MatchSubjectCN => cert
                .subject()
                .common_name()
                .map(|s| vec![s.to_string()])
                .unwrap_or_default(),
            X509MappingSource::MatchSANEmail => cert.emails().to_vec(),
            X509MappingSource::MatchSANOtherName => {
                if let Some(target_oid) = self.other_name_oid.as_deref() {
                    cert.other_names()
                        .iter()
                        .filter(|entry| entry.oid == target_oid)
                        .map(|entry| entry.value.clone())
                        .collect()
                } else {
                    // Prefer Microsoft UPN if present, then any otherName (e.g. ICP-Brasil).
                    let mut out: Vec<String> = cert
                        .other_names()
                        .iter()
                        .filter(|entry| entry.oid == OID_MICROSOFT_UPN)
                        .map(|entry| entry.value.clone())
                        .collect();
                    for entry in cert.other_names() {
                        if entry.oid != OID_MICROSOFT_UPN {
                            out.push(entry.value.clone());
                        }
                    }
                    out
                }
            }
            X509MappingSource::MatchIssuerDN => {
                let s = if self.canonical_dn {
                    cert.issuer().canonical_string()
                } else {
                    cert.issuer().to_string()
                };
                if s.is_empty() {
                    Vec::new()
                } else {
                    vec![s]
                }
            }
            X509MappingSource::MatchSerialNumber => vec![cert.serial_number_decimal()],
            X509MappingSource::MatchSha256Thumbprint => vec![cert.sha256_hex().to_string()],
            X509MappingSource::MatchPem => vec![cert.pem()],
        };

        if candidates.is_empty() {
            return Err(X509AuthError::MissingIdentitySource);
        }

        let extracted = if let Some(pattern) = self.regular_expression.as_deref() {
            let re = compile_bounded_regex(pattern).map_err(X509AuthError::InvalidConfig)?;
            let mut matched = None;
            for candidate in &candidates {
                if let Some(caps) = re.captures(candidate) {
                    let capture = caps.get(1).or_else(|| caps.get(0));
                    if let Some(m) = capture {
                        let val = m.as_str().trim();
                        if !val.is_empty() {
                            matched = Some(val.to_string());
                            break;
                        }
                    }
                }
            }
            matched.ok_or(X509AuthError::RegexNoMatch)?
        } else {
            let first = candidates[0].trim();
            if first.is_empty() {
                return Err(X509AuthError::MissingIdentitySource);
            }
            first.to_string()
        };

        if extracted.len() > MAX_EXTRACTED_IDENTITY_LEN {
            return Err(X509AuthError::MissingIdentitySource);
        }
        Ok(extracted)
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DistinguishedName as RcDn, DnType,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, OtherNameValue, SanType,
        SerialNumber,
    };
    use serde_json::json;
    use x509_cert::der::asn1::ObjectIdentifier;
    use x509_cert::der::Encode;

    use super::*;

    fn build_ca() -> (rcgen::Certificate, KeyPair, TrustAnchors) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        let mut dn = RcDn::new();
        dn.push(DnType::CountryName, "BR");
        dn.push(DnType::OrganizationName, "Acme PKI");
        dn.push(DnType::CommonName, "Corp Root CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let anchors = TrustAnchors::from_ders(vec![ca_cert.der().to_vec()]).unwrap();
        (ca_cert, ca_key, anchors)
    }

    /// Encode a raw RFC 5280 `CertificatePolicies` extension (OID `2.5.29.32`)
    /// containing `oids`.
    fn cert_policies_ext(oids: &[&str]) -> CustomExtension {
        // CertificatePolicies ::= SEQUENCE OF PolicyInformation
        // PolicyInformation ::= SEQUENCE { policyIdentifier OBJECT IDENTIFIER }
        let mut items = Vec::new();
        for oid_str in oids {
            let oid: ObjectIdentifier = oid_str.parse().unwrap();
            let oid_der = oid.to_der().unwrap();
            // Wrap in SEQUENCE (tag 0x30)
            items.push(0x30);
            items.push(oid_der.len() as u8);
            items.extend_from_slice(&oid_der);
        }
        let mut outer = vec![0x30, items.len() as u8];
        outer.extend_from_slice(&items);
        CustomExtension::from_oid_content(&[2, 5, 29, 32], outer)
    }

    fn build_rich_user_cert(
        ca: &rcgen::Certificate,
        ca_key: &KeyPair,
        expired: bool,
    ) -> ClientCertificate {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        let mut dn = RcDn::new();
        dn.push(DnType::CommonName, "Maria Silva:12345678901");
        dn.push(DnType::OrganizationName, "ICP-Brasil");
        dn.push(DnType::CountryName, "BR");
        dn.push(
            DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
            "maria.subject@acme.test",
        );
        params.distinguished_name = dn;
        params.serial_number = Some(SerialNumber::from(vec![0x01, 0x00, 0x01])); // 65537
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::EmailProtection,
            ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 2]),
        ];
        params.custom_extensions = vec![cert_policies_ext(&["2.16.76.1.2.1.42", "1.2.3.4.5"])];

        // SAN: rfc822Name + Microsoft UPN + ICP-Brasil e-CPF + ICP-Brasil e-CNPJ
        params.subject_alt_names = vec![
            SanType::Rfc822Name("maria.san@acme.test".try_into().unwrap()),
            SanType::OtherName((
                vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3],
                OtherNameValue::Utf8String("maria.upn@corp.example".to_string()),
            )),
            SanType::OtherName((
                vec![2, 16, 76, 1, 3, 1],
                OtherNameValue::Utf8String("150819901234567890100000000000".to_string()),
            )),
            SanType::OtherName((
                vec![2, 16, 76, 1, 3, 3],
                OtherNameValue::Utf8String("11222333000181".to_string()),
            )),
        ];

        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }

        let signed = params.signed_by(&key, ca, ca_key).unwrap();
        ClientCertificate::parse(vec![signed.der().to_vec()]).unwrap()
    }

    #[test]
    fn extracts_all_nine_keycloak_x509_mapping_sources_and_icp_brasil_oids() {
        let (ca, ca_key, anchors) = build_ca();
        let cert = build_rich_user_cert(&ca, &ca_key, false);
        let now = chrono::Utc::now().timestamp() as u64;

        // 1. SubjectDN + regex
        let cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.mapping-source-selection": "Match SubjectDN",
                "x509-cert-auth.regular-expression": "CN=([^:,]+):(\\d{11})",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        cfg.validate_certificate(&cert, &anchors, now).unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "Maria Silva");

        // 2. SubjectEmail
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match Subject's e-mail" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.extract_identity(&cert).unwrap(),
            "maria.subject@acme.test"
        );

        // 3. SubjectCN + CPF capture
        let cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.mapping-source-selection": "Match Subject's Common Name",
                "x509-cert-auth.regular-expression": ":(\\d{11})$",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "12345678901");

        // 4. SAN Email
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match SubjectAltName email" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "maria.san@acme.test");

        // 5a. SAN otherName (default UPN preference)
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match SubjectAltName otherName (UPN)" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.extract_identity(&cert).unwrap(),
            "maria.upn@corp.example"
        );

        // 5b. SAN otherName ICP-Brasil e-CPF OID 2.16.76.1.3.1 (OctetString)
        let cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.mapping-source-selection": "Match SubjectAltName otherName (UPN)",
                "x509-cert-auth.mapping-source-other-name-oid": OID_ICP_BRASIL_CPF,
                "x509-cert-auth.regular-expression": "^\\d{8}(\\d{11})",
                "x509-cert-auth.mapper-source": "Custom Attribute",
                "x509-cert-auth.user-attribute-name": "cpf",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "12345678901");
        assert_eq!(
            cfg.user_mapper,
            X509UserMapper::CustomAttribute("cpf".to_string())
        );

        // 5c. SAN otherName ICP-Brasil e-CNPJ OID 2.16.76.1.3.3
        let cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.mapping-source-selection": "Match SubjectAltName otherName (UPN)",
                "x509-cert-auth.mapping-source-other-name-oid": OID_ICP_BRASIL_CNPJ,
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "11222333000181");

        // 6. IssuerDN (canonical lowercase)
        let cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.mapping-source-selection": "Match IssuerDN",
                "x509-cert-auth.canonical-dn-enabled": "true",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        let issuer = cfg.extract_identity(&cert).unwrap();
        assert!(issuer.contains("cn=corp root ca"), "{issuer}");

        // 7. Serial Number (unsigned decimal)
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match Certificate Serial Number" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.extract_identity(&cert).unwrap(), "65537");

        // 8. SHA-256 Thumbprint (lowercase hex)
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match SHA-256 Thumbprint" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        let fp = cfg.extract_identity(&cert).unwrap();
        assert_eq!(fp.len(), 64);
        assert_eq!(fp, cert.sha256_hex());

        // 9. Certificate PEM
        let cfg = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.mapping-source-selection": "Match Certificate PEM" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        let pem = cfg.extract_identity(&cert).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("\n-----END CERTIFICATE-----"));
    }

    #[test]
    fn enforces_validity_chain_key_usage_eku_and_certificate_policies() {
        let (ca, ca_key, anchors) = build_ca();
        let (_, _, other_anchors) = build_ca();
        let valid_cert = build_rich_user_cert(&ca, &ca_key, false);
        let expired_cert = build_rich_user_cert(&ca, &ca_key, true);
        let now = chrono::Utc::now().timestamp() as u64;

        let strict_cfg = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.keyusage": "digitalSignature, nonRepudiation",
                "x509-cert-auth.extendedkeyusage": "clientAuth, smartcardLogon",
                "x509-cert-auth.certificate-policy": "2.16.76.1.2.1.42, 1.2.3.4.5",
                "x509-cert-auth.certificate-policy-mode": "All",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        strict_cfg
            .validate_certificate(&valid_cert, &anchors, now)
            .unwrap();

        // Expired certificate rejected.
        assert_eq!(
            strict_cfg.validate_certificate(&expired_cert, &anchors, now),
            Err(X509AuthError::ExpiredOrNotYetValid)
        );

        // Untrusted CA rejected.
        assert!(matches!(
            strict_cfg.validate_certificate(&valid_cert, &other_anchors, now),
            Err(X509AuthError::UntrustedChain(_))
        ));

        // Missing Key Usage rejected.
        let need_enc = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.keyusage": "keyEncipherment" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            need_enc.validate_certificate(&valid_cert, &anchors, now),
            Err(X509AuthError::KeyUsageMismatch)
        );

        // Missing Extended Key Usage rejected.
        let need_code_sign = X509UserAuthConfig::from_map(
            json!({ "x509-cert-auth.extendedkeyusage": "1.3.6.1.5.5.7.3.3" })
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            need_code_sign.validate_certificate(&valid_cert, &anchors, now),
            Err(X509AuthError::ExtendedKeyUsageMismatch)
        );

        // Policy mode All vs Any.
        let all_missing = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.certificate-policy": "2.16.76.1.2.1.42, 2.16.76.1.2.999",
                "x509-cert-auth.certificate-policy-mode": "All",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            all_missing.validate_certificate(&valid_cert, &anchors, now),
            Err(X509AuthError::CertificatePolicyMismatch)
        );

        let any_present = X509UserAuthConfig::from_map(
            json!({
                "x509-cert-auth.certificate-policy": "2.16.76.1.2.1.42, 2.16.76.1.2.999",
                "x509-cert-auth.certificate-policy-mode": "Any",
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        any_present
            .validate_certificate(&valid_cert, &anchors, now)
            .unwrap();
    }

    #[test]
    fn client_x509_policy_enforces_full_regex_match_issuer_dn_and_regex_bounds() {
        let (ca, ca_key, _) = build_ca();
        let cert = build_rich_user_cert(&ca, &ca_key, false);

        // Oversized regex refused at validation time.
        let huge = "a".repeat(MAX_REGEX_LEN + 1);
        assert!(compile_bounded_regex(&huge).is_err());

        // Partial substring pattern does NOT match full DN (anchored semantics).
        let partial = ClientX509Policy {
            subject_dn: "CN=Maria Silva".to_string(),
            allow_regex: true,
            issuer_dn: None,
        };
        partial.validate().unwrap();
        assert!(!partial.matches(&cert));

        // Full-string regex with matching issuer DN succeeds.
        let full = ClientX509Policy {
            subject_dn: r".*CN=Maria Silva:\d{11}.*".to_string(),
            allow_regex: true,
            issuer_dn: Some("CN=Corp Root CA,O=Acme PKI,C=BR".to_string()),
        };
        full.validate().unwrap();
        assert!(full.matches(&cert));

        // Wrong issuer DN is refused even when subject regex matches.
        let wrong_issuer = ClientX509Policy {
            issuer_dn: Some("CN=Other CA,O=Acme PKI,C=BR".to_string()),
            ..full
        };
        wrong_issuer.validate().unwrap();
        assert!(!wrong_issuer.matches(&cert));

        // Ungrouped alternation must match the longer branch cleanly without
        // prematurely matching the shorter prefix.
        let alt = compile_bounded_regex("CN=a|CN=ab").unwrap();
        assert!(matches_full_regex(&alt, "CN=a"));
        assert!(matches_full_regex(&alt, "CN=ab"));
        assert!(!matches_full_regex(&alt, "CN=abc"));
        assert!(!matches_full_regex(&alt, "XCN=a"));

        // CRL / CRLDP / OCSP revocation flags must fail closed.
        for key in [
            "x509-cert-auth.crl-checking-enabled",
            "crl-checking-enabled",
            "x509-cert-auth.crldp-checking-enabled",
            "crldp-checking-enabled",
            "x509-cert-auth.ocsp-checking-enabled",
            "ocsp-checking-enabled",
        ] {
            let mut m = serde_json::Map::new();
            m.insert(key.to_string(), json!("true"));
            assert!(
                X509UserAuthConfig::from_map(&m).is_err(),
                "revocation flag `{key}=true` must fail closed"
            );
            m.insert(key.to_string(), json!("false"));
            assert!(
                X509UserAuthConfig::from_map(&m).is_ok(),
                "revocation flag `{key}=false` should be accepted"
            );
        }
    }
}
