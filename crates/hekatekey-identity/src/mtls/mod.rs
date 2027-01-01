//! Mutual-TLS client certificates (RFC 8705) — everything about them that
//! needs no I/O:
//!
//! - [`ClientCertificate`]: a presented certificate (and the chain sent with
//!   it), parsed once: its subject distinguished name, its subjectAltName
//!   entries, its validity and its `x5t#S256` thumbprint (RFC 8705 §3.1,
//!   [`certificate_thumbprint`]).
//! - [`TlsClientAuthSubject`]: what a `tls_client_auth` client registered
//!   (exactly one of `tls_client_auth_subject_dn` / `_san_dns` / `_san_uri`
//!   / `_san_ip` / `_san_email`, RFC 8705 §2.1.2) and whether a certificate
//!   matches it. Distinguished names are compared as RFC 4517
//!   `distinguishedNameMatch` does — RDN by RDN, attribute by attribute,
//!   with each attribute type's matching rule — never as strings; see
//!   [`DistinguishedName`].
//! - [`verify_client_chain`]: the PKI method's chain validation against the
//!   configured certificate authorities, with `webpki` (the same library
//!   rustls validates server certificates with; RFC 8705 §7.5).
//! - [`registered_certificate_matches`]: the self-signed method's check,
//!   that the presented certificate is one the client registered in the
//!   `x5c` of a key of its `jwks` / `jwks_uri` (RFC 8705 §2.2.2).
//! - [`parse_forwarded_certificate`]: the certificate as a TLS-terminating
//!   proxy forwards it in a header (PEM, URL-encoded or not; RFC 9440
//!   `Client-Cert`; Envoy's `x-forwarded-client-cert`). Whether the header
//!   may be believed at all — only from a trusted proxy — is the caller's
//!   decision ([`crate::proxy::TrustedProxies`]).
//!
//! Possession of the private key is never checked here: that is what the
//! TLS handshake's CertificateVerify proves (RFC 8705 §2), whether this
//! process or a proxy terminates it.

pub(crate) mod dn;
mod forwarded;
mod pki;
pub mod x509_auth;

use std::net::IpAddr;
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use x509_cert::der::{Decode, Tag, Tagged};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{CertificatePolicies, ExtendedKeyUsage, KeyUsage, SubjectAltName};

use crate::jose::JwkSet;

pub use dn::{DistinguishedName, DnError};
pub use forwarded::{
    parse_forwarded_certificate, pem_certificates, CertificateHeaderFormat,
    ForwardedCertificateError, MAX_CHAIN_CERTIFICATES, MAX_FORWARDED_HEADER_BYTES,
};
pub use pki::{verify_client_chain, PkiError, TrustAnchors};
pub use x509_auth::{
    compile_bounded_regex, matches_full_regex, ClientX509Policy, X509AuthError, X509KeyUsage,
    X509MappingSource, X509PolicyMode, X509UserAuthConfig, X509UserMapper,
    OID_EXT_KEY_USAGE_CLIENT_AUTH, OID_EXT_KEY_USAGE_EMAIL_PROTECTION,
    OID_EXT_KEY_USAGE_SMARTCARD_LOGON, OID_ICP_BRASIL_CNPJ, OID_ICP_BRASIL_CPF, OID_MICROSOFT_UPN,
};

/// The `cnf` member of a certificate-bound token (RFC 8705 §3.1).
pub const X5T_S256: &str = "x5t#S256";

/// The certificate chain (leaf first, DER) a TLS layer received from the
/// client and verified possession of. Whoever terminates TLS in this
/// process puts it in the request's extensions; readers take it from there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCertificates(pub Arc<Vec<Vec<u8>>>);

/// `x5t#S256`: the base64url (unpadded) SHA-256 of a certificate's DER
/// encoding (RFC 8705 §3.1).
pub fn certificate_thumbprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// Whether two thumbprints are the same, in constant time.
pub fn thumbprints_match(a: &str, b: &str) -> bool {
    use subtle_eq::ct_eq;
    ct_eq(a.as_bytes(), b.as_bytes())
}

mod subtle_eq {
    /// Constant-time equality of two byte strings of public length.
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

/// Why a certificate could not be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertificateError {
    #[error("no certificate")]
    Empty,
    #[error("the certificate is not a valid DER X.509 certificate: {0}")]
    Malformed(String),
    #[error("more than {MAX_CHAIN_CERTIFICATES} certificates in the chain")]
    ChainTooLong,
}

/// One `subjectAltName` `otherName` entry (e.g. Microsoft UPN
/// `1.3.6.1.4.1.311.20.2.3` or ICP-Brasil CPF/CNPJ `2.16.76.1.3.1` / `2.16.76.1.3.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanOtherName {
    pub oid: String,
    pub value: String,
}

/// A client's TLS certificate, parsed. See the module doc comment.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientCertificate {
    der: Vec<u8>,
    intermediates: Vec<Vec<u8>>,
    thumbprint: String,
    sha256_hex: String,
    subject: DistinguishedName,
    issuer: DistinguishedName,
    serial_number: Vec<u8>,
    dns_names: Vec<String>,
    uris: Vec<String>,
    ip_addresses: Vec<IpAddr>,
    emails: Vec<String>,
    other_names: Vec<SanOtherName>,
    key_usage: Option<KeyUsage>,
    extended_key_usages: Vec<String>,
    certificate_policies: Vec<String>,
    not_before: i64,
    not_after: i64,
}

impl std::fmt::Debug for ClientCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCertificate")
            .field("subject", &self.subject.to_string())
            .field("issuer", &self.issuer.to_string())
            .field("x5t#S256", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl ClientCertificate {
    /// Parse `chain`: the client's certificate first, then whatever
    /// intermediates it sent (unverified; see [`verify_client_chain`]).
    pub fn parse(mut chain: Vec<Vec<u8>>) -> Result<Self, CertificateError> {
        if chain.is_empty() {
            return Err(CertificateError::Empty);
        }
        if chain.len() > MAX_CHAIN_CERTIFICATES {
            return Err(CertificateError::ChainTooLong);
        }
        let der = chain.remove(0);
        let cert = x509_cert::Certificate::from_der(&der)
            .map_err(|e| CertificateError::Malformed(e.to_string()))?;
        let tbs = &cert.tbs_certificate;
        let subject = DistinguishedName::from_name(&tbs.subject);
        let issuer = DistinguishedName::from_name(&tbs.issuer);
        let digest = Sha256::digest(&der);
        let thumbprint = URL_SAFE_NO_PAD.encode(digest);
        let sha256_hex = encode_hex_lower(&digest);
        let serial_number = tbs.serial_number.as_bytes().to_vec();

        let key_usage = tbs
            .get::<KeyUsage>()
            .map_err(|e| CertificateError::Malformed(format!("keyUsage: {e}")))?
            .map(|(_, ku)| ku);
        let extended_key_usages = tbs
            .get::<ExtendedKeyUsage>()
            .map_err(|e| CertificateError::Malformed(format!("extendedKeyUsage: {e}")))?
            .map(|(_, eku)| eku.0.into_iter().map(|oid| oid.to_string()).collect())
            .unwrap_or_default();
        let certificate_policies = tbs
            .get::<CertificatePolicies>()
            .map_err(|e| CertificateError::Malformed(format!("certificatePolicies: {e}")))?
            .map(|(_, policies)| {
                policies
                    .0
                    .into_iter()
                    .map(|info| info.policy_identifier.to_string())
                    .collect()
            })
            .unwrap_or_default();

        let mut parsed = ClientCertificate {
            thumbprint,
            sha256_hex,
            der,
            intermediates: chain,
            subject,
            issuer,
            serial_number,
            dns_names: Vec::new(),
            uris: Vec::new(),
            ip_addresses: Vec::new(),
            emails: Vec::new(),
            other_names: Vec::new(),
            key_usage,
            extended_key_usages,
            certificate_policies,
            not_before: unix(&tbs.validity.not_before),
            not_after: unix(&tbs.validity.not_after),
        };
        let san = tbs
            .get::<SubjectAltName>()
            .map_err(|e| CertificateError::Malformed(format!("subjectAltName: {e}")))?;
        for name in san.map(|(_, san)| san.0).unwrap_or_default() {
            match name {
                GeneralName::DnsName(dns) => parsed.dns_names.push(dns.to_string()),
                GeneralName::UniformResourceIdentifier(uri) => parsed.uris.push(uri.to_string()),
                GeneralName::Rfc822Name(email) => parsed.emails.push(email.to_string()),
                GeneralName::IpAddress(octets) => {
                    let bytes = octets.as_bytes();
                    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                        parsed.ip_addresses.push(IpAddr::from(v4));
                    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
                        parsed.ip_addresses.push(IpAddr::from(v6));
                    }
                }
                GeneralName::OtherName(other) => {
                    if let Some(value) = decode_other_name_value(&other.value) {
                        parsed.other_names.push(SanOtherName {
                            oid: other.type_id.to_string(),
                            value,
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(parsed)
    }

    /// The certificate's DER encoding.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The certificate encoded as standard PEM.
    pub fn pem(&self) -> String {
        let encoded = STANDARD.encode(&self.der);
        let mut out = String::with_capacity(encoded.len() + 64);
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("-----END CERTIFICATE-----");
        out
    }

    /// The certificates sent after it (DER), as sent.
    pub fn intermediates(&self) -> &[Vec<u8>] {
        &self.intermediates
    }

    /// `x5t#S256` of the certificate (base64url unpadded).
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Lowercase 64-character hex SHA-256 thumbprint of the certificate DER.
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }

    pub fn subject(&self) -> &DistinguishedName {
        &self.subject
    }

    pub fn issuer(&self) -> &DistinguishedName {
        &self.issuer
    }

    /// Certificate serial number as uppercase hexadecimal.
    pub fn serial_number_hex(&self) -> String {
        encode_hex_upper(&self.serial_number)
    }

    /// Certificate serial number as an unsigned decimal integer (matching
    /// Keycloak's `X509Certificate.getSerialNumber().toString()`).
    pub fn serial_number_decimal(&self) -> String {
        bytes_to_decimal(&self.serial_number)
    }

    /// subjectAltName `dNSName` entries, as encoded.
    pub fn dns_names(&self) -> &[String] {
        &self.dns_names
    }

    /// subjectAltName `uniformResourceIdentifier` entries, as encoded.
    pub fn uris(&self) -> &[String] {
        &self.uris
    }

    /// subjectAltName `iPAddress` entries.
    pub fn ip_addresses(&self) -> &[IpAddr] {
        &self.ip_addresses
    }

    /// subjectAltName `rfc822Name` entries, as encoded.
    pub fn emails(&self) -> &[String] {
        &self.emails
    }

    /// subjectAltName `otherName` entries decoded as UTF-8 strings (e.g.
    /// Microsoft UPN and ICP-Brasil CPF/CNPJ extensions).
    pub fn other_names(&self) -> &[SanOtherName] {
        &self.other_names
    }

    /// RFC 5280 `KeyUsage` extension, if present.
    pub fn key_usage(&self) -> Option<KeyUsage> {
        self.key_usage
    }

    /// Extended Key Usage OIDs (dotted strings), if the extension is present.
    pub fn extended_key_usages(&self) -> &[String] {
        &self.extended_key_usages
    }

    /// Certificate Policy OIDs (dotted strings), if the extension is present.
    pub fn certificate_policies(&self) -> &[String] {
        &self.certificate_policies
    }

    /// Whether `now` (Unix seconds) is within the validity period.
    pub fn is_valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

fn decode_other_name_value(value: &x509_cert::der::Any) -> Option<String> {
    let bytes = value.value();
    match value.tag() {
        Tag::Utf8String | Tag::Ia5String | Tag::PrintableString | Tag::OctetString => {
            std::str::from_utf8(bytes)
                .ok()
                .map(|s| s.trim_end_matches('\0').to_string())
                .filter(|s| !s.is_empty())
        }
        Tag::BmpString => {
            let (pairs, remainder) = bytes.as_chunks::<2>();
            if !remainder.is_empty() {
                return None;
            }
            let units: Vec<u16> = pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
            String::from_utf16(&units)
                .ok()
                .map(|s| s.trim_end_matches('\0').to_string())
                .filter(|s| !s.is_empty())
        }
        _ => None,
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Convert big-endian unsigned integer bytes into base-10 ASCII digits.
fn bytes_to_decimal(bytes: &[u8]) -> String {
    let trimmed = bytes.iter().skip_while(|&&b| b == 0).copied();
    let mut digits: Vec<u8> = vec![0];
    for byte in trimmed {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            let val = u32::from(*d) * 256 + carry;
            *d = (val % 10) as u8;
            carry = val / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits
        .into_iter()
        .rev()
        .map(|d| (b'0' + d) as char)
        .collect()
}

fn unix(time: &x509_cert::time::Time) -> i64 {
    i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

// ── tls_client_auth ──────────────────────────────────────────────────────

/// The certificate subject a `tls_client_auth` client registered: exactly
/// one of the RFC 8705 §2.1.2 metadata values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsClientAuthSubject {
    /// `tls_client_auth_subject_dn`.
    SubjectDn(DistinguishedName),
    /// `tls_client_auth_san_dns`.
    SanDns(String),
    /// `tls_client_auth_san_uri`.
    SanUri(String),
    /// `tls_client_auth_san_ip`.
    SanIp(IpAddr),
    /// `tls_client_auth_san_email`.
    SanEmail(String),
}

impl TlsClientAuthSubject {
    /// The metadata name this subject is registered under.
    pub fn metadata_name(&self) -> &'static str {
        match self {
            TlsClientAuthSubject::SubjectDn(_) => "tls_client_auth_subject_dn",
            TlsClientAuthSubject::SanDns(_) => "tls_client_auth_san_dns",
            TlsClientAuthSubject::SanUri(_) => "tls_client_auth_san_uri",
            TlsClientAuthSubject::SanIp(_) => "tls_client_auth_san_ip",
            TlsClientAuthSubject::SanEmail(_) => "tls_client_auth_san_email",
        }
    }

    /// Whether `certificate` has this subject:
    ///
    /// - a DN: `distinguishedNameMatch` (see [`DistinguishedName`]);
    /// - a DNS name: some `dNSName` entry equal ignoring ASCII case and a
    ///   trailing dot — literally: a wildcard entry matches only the same
    ///   wildcard, never a name under it;
    /// - a URI: some `uniformResourceIdentifier` entry equal after RFC 3986
    ///   syntax normalization (scheme and host case, percent-encoding);
    /// - an IP address: some `iPAddress` entry with the same address,
    ///   however either was written (`::1` = `0:0:0:0:0:0:0:1`);
    /// - an email: some `rfc822Name` entry with the same local part (case
    ///   significant) and domain (case ignored).
    pub fn matches(&self, certificate: &ClientCertificate) -> bool {
        match self {
            TlsClientAuthSubject::SubjectDn(dn) => dn.matches(certificate.subject()),
            TlsClientAuthSubject::SanDns(expected) => certificate
                .dns_names()
                .iter()
                .any(|name| dns_equal(name, expected)),
            TlsClientAuthSubject::SanUri(expected) => certificate
                .uris()
                .iter()
                .any(|uri| uri_equal(uri, expected)),
            TlsClientAuthSubject::SanIp(expected) => certificate
                .ip_addresses()
                .iter()
                .any(|ip| ip.to_canonical() == expected.to_canonical()),
            TlsClientAuthSubject::SanEmail(expected) => certificate
                .emails()
                .iter()
                .any(|email| email_equal(email, expected)),
        }
    }

    /// Parse one registered value. `name` is the metadata member.
    pub fn parse(name: &str, value: &str) -> Result<Self, String> {
        let value = value.trim();
        if value.is_empty() {
            return Err(format!("{name} must not be empty"));
        }
        match name {
            "tls_client_auth_subject_dn" => {
                let dn = DistinguishedName::parse(value).map_err(|e| format!("{name}: {e}"))?;
                if dn.is_empty() {
                    return Err(format!("{name} must name at least one attribute"));
                }
                Ok(TlsClientAuthSubject::SubjectDn(dn))
            }
            "tls_client_auth_san_dns" => {
                let ok = value.len() <= 253
                    && value.trim_end_matches('.').split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'*')
                    });
                if !ok {
                    return Err(format!("{name} must be a DNS name"));
                }
                Ok(TlsClientAuthSubject::SanDns(value.to_string()))
            }
            "tls_client_auth_san_uri" => {
                url::Url::parse(value).map_err(|_| format!("{name} must be an absolute URI"))?;
                Ok(TlsClientAuthSubject::SanUri(value.to_string()))
            }
            "tls_client_auth_san_ip" => value
                .parse::<IpAddr>()
                .map(TlsClientAuthSubject::SanIp)
                .map_err(|_| format!("{name} must be an IPv4 or IPv6 address")),
            "tls_client_auth_san_email" => {
                let valid = value
                    .rsplit_once('@')
                    .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty());
                if !valid {
                    return Err(format!("{name} must be an email address"));
                }
                Ok(TlsClientAuthSubject::SanEmail(value.to_string()))
            }
            other => Err(format!(
                "{other} is not a tls_client_auth subject parameter"
            )),
        }
    }
}

fn dns_equal(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn uri_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn email_equal(a: &str, b: &str) -> bool {
    match (a.rsplit_once('@'), b.rsplit_once('@')) {
        (Some((local_a, domain_a)), Some((local_b, domain_b))) => {
            local_a == local_b && domain_a.eq_ignore_ascii_case(domain_b)
        }
        _ => false,
    }
}

// ── self_signed_tls_client_auth ──────────────────────────────────────────

/// The certificates in a key set: the first `x5c` entry (the key's own
/// certificate, RFC 7517 §4.7) of every key that has one.
pub fn registered_certificates(keys: &JwkSet) -> Vec<Vec<u8>> {
    keys.keys
        .iter()
        .filter_map(|key| key.raw.get("x5c")?.as_array()?.first()?.as_str())
        .filter_map(|encoded| STANDARD.decode(encoded).ok())
        .collect()
}

/// Whether the certificate `der` is one of those registered in `keys`
/// (RFC 8705 §2.2: "the certificate that it presented during the handshake
/// matches one of the certificates configured or registered for that
/// particular client"). Byte-for-byte: a new certificate for the same key
/// must be registered too.
pub fn registered_certificate_matches(keys: &JwkSet, der: &[u8]) -> bool {
    registered_certificates(keys)
        .iter()
        .any(|registered| subtle_eq::ct_eq(registered, der))
}

#[cfg(test)]
mod tests;
