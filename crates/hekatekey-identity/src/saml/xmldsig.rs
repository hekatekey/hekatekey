//! Enveloped XML Digital Signature (XMLDSig) generation and verification over `aws-lc-rs`.
//!
//! Supported algorithms:
//! - RSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, minimum 2048-bit modulus)
//! - ECDSA-SHA256 (`http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, P-256 IEEE P1363 raw `r || s`)
//! - Digest: SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`)
//! - Canonicalization: Exclusive C14N 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`)
//!
//! Security properties:
//! - Zero `unsafe` Rust; uses `aws-lc-rs` and `x509-cert` (never `ring`, `rsa`, `p256`, or `crypto-bigint`).
//! - Never trusts embedded `<ds:X509Certificate>` from untrusted XML — always verifies
//!   against the caller-supplied trusted X.509 certificate configured for the IdP/SP.
//! - Rejects duplicate IDs, non-enveloped signatures, multi-reference signatures, XPath
//!   transforms, and unsupported algorithms (such as SHA-1).
//! - Compares SHA-256 digests in constant time (`subtle::ConstantTimeEq`).

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, RsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Datelike as _, Duration, Utc};
use roxmltree::Node;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use x509_cert::der::{Decode as _, Encode as _};

use super::c14n::{canonicalize_exclusive, element_text, parse_xml_strict, validate_unique_ids};
use super::{
    SamlError, ALG_DIGEST_SHA256, ALG_ECDSA_SHA256, ALG_EXC_C14N, ALG_EXC_C14N_COMMENTS,
    ALG_RSA_SHA256, NS_DS, NS_EC, TRANSFORM_ENVELOPED_SIGNATURE,
};
use crate::signing_key::SigningAlgorithm;

/// OID for `rsaEncryption` (1.2.840.113549.1.1.1).
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
/// OID for `id-ecPublicKey` (1.2.840.10045.2.1).
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// OID for `secp256r1` / `prime256v1` (1.2.840.10045.3.1.7).
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

/// XMLDSig signing algorithm supported for SAML 2.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SamlSigningAlgorithm {
    RsaSha256,
    EcdsaSha256,
}

impl SamlSigningAlgorithm {
    pub fn uri(self) -> &'static str {
        match self {
            SamlSigningAlgorithm::RsaSha256 => ALG_RSA_SHA256,
            SamlSigningAlgorithm::EcdsaSha256 => ALG_ECDSA_SHA256,
        }
    }

    pub fn parse_uri(uri: &str) -> Result<Self, SamlError> {
        match uri {
            ALG_RSA_SHA256 => Ok(SamlSigningAlgorithm::RsaSha256),
            ALG_ECDSA_SHA256 => Ok(SamlSigningAlgorithm::EcdsaSha256),
            other => Err(SamlError::UnsupportedAlgorithm(other.to_string())),
        }
    }
}

/// Public key extracted from a trusted X.509 certificate for XMLDSig verification.
#[derive(Clone, Debug)]
pub enum X509PublicKey {
    /// DER-encoded `RSAPublicKey` sequence (modulus + exponent).
    Rsa(Vec<u8>),
    /// Uncompressed P-256 point (`0x04 || x || y`).
    EcP256(Vec<u8>),
}

/// Parse a PEM-encoded X.509 certificate (or raw base64 DER body) into DER bytes.
pub fn parse_x509_cert_der(cert_pem_or_b64: &str) -> Result<Vec<u8>, SamlError> {
    let trimmed = cert_pem_or_b64.trim();
    if trimmed.is_empty() {
        return Err(SamlError::InvalidCertificate("empty certificate".into()));
    }
    let b64: String = if trimmed.contains("-----BEGIN CERTIFICATE-----") {
        let mut inside = false;
        let mut body = String::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l == "-----BEGIN CERTIFICATE-----" {
                inside = true;
                continue;
            }
            if l == "-----END CERTIFICATE-----" {
                break;
            }
            if inside {
                body.push_str(l);
            }
        }
        body
    } else {
        trimmed.chars().filter(|c| !c.is_whitespace()).collect()
    };

    if b64.is_empty() {
        return Err(SamlError::InvalidCertificate(
            "certificate contains no base64 payload".into(),
        ));
    }
    STANDARD
        .decode(&b64)
        .map_err(|e| SamlError::InvalidCertificate(format!("invalid base64: {e}")))
}

/// The SHA-256 fingerprint of a certificate, in lowercase hex.
pub fn certificate_fingerprint(cert_pem: &str) -> Result<String, SamlError> {
    let digest = Sha256::digest(parse_x509_cert_der(cert_pem)?);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Format DER certificate bytes as PEM (`-----BEGIN CERTIFICATE-----...`).
pub fn der_to_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----");
    pem
}

/// Strip PEM headers and whitespace to produce the single-line base64 body
/// expected inside `<ds:X509Certificate>`.
pub fn cert_pem_to_base64_body(cert_pem: &str) -> Result<String, SamlError> {
    let der = parse_x509_cert_der(cert_pem)?;
    Ok(STANDARD.encode(&der))
}

/// Extract the public key (RSA or ECDSA P-256) from a trusted X.509 PEM certificate.
pub fn extract_public_key_from_pem(cert_pem: &str) -> Result<X509PublicKey, SamlError> {
    let der = parse_x509_cert_der(cert_pem)?;
    extract_public_key_from_der(&der)
}

/// Extract the public key (RSA or ECDSA P-256) from DER X.509 certificate bytes.
pub fn extract_public_key_from_der(der: &[u8]) -> Result<X509PublicKey, SamlError> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| SamlError::InvalidCertificate(format!("malformed X.509 DER: {e}")))?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let oid = spki.algorithm.oid.to_string();
    let raw_key = spki.subject_public_key.raw_bytes().to_vec();

    match oid.as_str() {
        OID_RSA_ENCRYPTION => {
            if raw_key.is_empty() {
                return Err(SamlError::InvalidCertificate(
                    "empty RSA public key in certificate".into(),
                ));
            }
            let seq =
                x509_cert::der::asn1::SequenceOf::<x509_cert::der::asn1::UintRef<'_>, 2>::from_der(
                    &raw_key,
                )
                .map_err(|e| {
                    SamlError::InvalidCertificate(format!("malformed RSA public key: {e}"))
                })?;
            let (Some(n), Some(e)) = (seq.get(0), seq.get(1)) else {
                return Err(SamlError::InvalidCertificate(
                    "incomplete RSA public key in certificate".into(),
                ));
            };
            let n_bytes = n.as_bytes();
            let leading = n_bytes.iter().take_while(|b| **b == 0).count();
            let Some(&first) = n_bytes.get(leading) else {
                return Err(SamlError::InvalidCertificate(
                    "zero RSA modulus in certificate".into(),
                ));
            };
            let bits = (n_bytes.len() - leading) * 8 - (first.leading_zeros() as usize);
            if bits < crate::signing_key::MIN_RSA_BITS || e.as_bytes().is_empty() {
                return Err(SamlError::InvalidCertificate(format!(
                    "RSA public key must be at least {} bits (got {bits})",
                    crate::signing_key::MIN_RSA_BITS
                )));
            }
            Ok(X509PublicKey::Rsa(raw_key))
        }
        OID_EC_PUBLIC_KEY => {
            let params_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| {
                    any.decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                        .ok()
                })
                .map(|o| o.to_string());
            if params_oid.as_deref() != Some(OID_PRIME256V1) {
                return Err(SamlError::InvalidCertificate(format!(
                    "unsupported EC curve OID: {}",
                    params_oid.unwrap_or_else(|| "missing".into())
                )));
            }
            if raw_key.len() != 65 || raw_key[0] != 0x04 {
                return Err(SamlError::InvalidCertificate(
                    "invalid uncompressed P-256 public key point".into(),
                ));
            }
            Ok(X509PublicKey::EcP256(raw_key))
        }
        other => Err(SamlError::InvalidCertificate(format!(
            "unsupported certificate public key algorithm OID: {other}"
        ))),
    }
}

impl X509PublicKey {
    /// Verify `signature` over `message` under `alg`, enforcing strict algorithm/key matching.
    pub fn verify(
        &self,
        alg: SamlSigningAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SamlError> {
        match (self, alg) {
            (X509PublicKey::Rsa(pub_der), SamlSigningAlgorithm::RsaSha256) => {
                let key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pub_der);
                key.verify(message, signature).map_err(|_| {
                    SamlError::InvalidSignature("RSA-SHA256 verification failed".into())
                })
            }
            (X509PublicKey::EcP256(point), SamlSigningAlgorithm::EcdsaSha256) => {
                if signature.len() != 64 {
                    return Err(SamlError::InvalidSignature(
                        "ECDSA-SHA256 signature must be 64-byte IEEE P1363 (r || s)".into(),
                    ));
                }
                let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
                key.verify(message, signature).map_err(|_| {
                    SamlError::InvalidSignature("ECDSA-SHA256 verification failed".into())
                })
            }
            _ => Err(SamlError::InvalidSignature(
                "signature algorithm does not match certificate key type".into(),
            )),
        }
    }
}

/// A public JWK for the certificate's key: RSA or P-256, `use: sig`, and
/// no `alg` or `kid`. The assertion's header chooses the algorithm. A
/// header without `kid` matches this only key.
pub fn jwk_from_certificate_pem(pem: &str) -> Result<serde_json::Value, SamlError> {
    let der = parse_x509_cert_der(pem)?;
    let key = extract_public_key_from_der(&der)?;
    let cert = x509_cert::Certificate::from_der(&der)
        .map_err(|e| SamlError::InvalidCertificate(format!("malformed X.509 DER: {e}")))?;
    let raw = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    match key {
        X509PublicKey::Rsa(_) => rsa_jwk(raw),
        X509PublicKey::EcP256(point) => Ok(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(&point[1..33]),
            "y": b64url(&point[33..65]),
            "use": "sig",
        })),
    }
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Unsigned big-endian, without the leading zeros ASN.1 adds for the sign bit.
fn unsigned(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(0);
    if start >= bytes.len() {
        &bytes[bytes.len().saturating_sub(1)..]
    } else {
        &bytes[start..]
    }
}

fn rsa_jwk(raw: &[u8]) -> Result<serde_json::Value, SamlError> {
    let seq =
        x509_cert::der::asn1::SequenceOf::<x509_cert::der::asn1::UintRef<'_>, 2>::from_der(raw)
            .map_err(|e| SamlError::InvalidCertificate(format!("malformed RSA public key: {e}")))?;
    let (Some(modulus), Some(exponent)) = (seq.get(0), seq.get(1)) else {
        return Err(SamlError::InvalidCertificate(
            "incomplete RSA public key in certificate".into(),
        ));
    };
    let n_bytes = modulus.as_bytes();
    let leading = n_bytes.iter().take_while(|byte| **byte == 0).count();
    let Some(&first) = n_bytes.get(leading) else {
        return Err(SamlError::InvalidCertificate(
            "zero RSA modulus in certificate".into(),
        ));
    };
    let bits = (n_bytes.len() - leading) * 8 - (first.leading_zeros() as usize);
    if bits < crate::signing_key::MIN_RSA_BITS || exponent.as_bytes().is_empty() {
        return Err(SamlError::InvalidCertificate(format!(
            "RSA public key must be at least {} bits (got {bits})",
            crate::signing_key::MIN_RSA_BITS
        )));
    }
    Ok(serde_json::json!({
        "kty": "RSA",
        "n": b64url(unsigned(modulus.as_bytes())),
        "e": b64url(unsigned(exponent.as_bytes())),
        "use": "sig",
    }))
}

/// Keycloak `KeyUtils.createKeyId`: base64url SHA-256 of the
/// SubjectPublicKeyInfo, without padding (`Base64Url.java:32`).
fn key_id(spki_der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(spki_der))
}

/// That id for a `BEGIN PUBLIC KEY` PEM. The hashed bytes are the PEM body.
pub fn key_id_from_public_key_pem(pem: &str) -> Result<String, SamlError> {
    let der = pem_body(
        pem,
        "-----BEGIN PUBLIC KEY-----",
        "-----END PUBLIC KEY-----",
    )?;
    Ok(key_id(&der))
}

/// That id for the public key inside a certificate. Keycloak hashes
/// `X509Certificate.getPublicKey().getEncoded()`, the SubjectPublicKeyInfo.
pub fn key_id_from_certificate_pem(pem: &str) -> Result<String, SamlError> {
    let der = parse_x509_cert_der(pem)?;
    let cert = x509_cert::Certificate::from_der(&der)
        .map_err(|e| SamlError::InvalidCertificate(format!("malformed X.509 DER: {e}")))?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| SamlError::InvalidCertificate(format!("encoding the public key: {e}")))?;
    Ok(key_id(&spki))
}

/// A public JWK for a PEM `SubjectPublicKeyInfo` (`BEGIN PUBLIC KEY`):
/// RSA of at least 2048 bits or P-256, `use: sig`, and no `alg` or `kid`.
pub fn jwk_from_public_key_pem(pem: &str) -> Result<serde_json::Value, SamlError> {
    let der = pem_body(
        pem,
        "-----BEGIN PUBLIC KEY-----",
        "-----END PUBLIC KEY-----",
    )?;
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(&der).map_err(|e| {
        SamlError::InvalidCertificate(format!("malformed SubjectPublicKeyInfo: {e}"))
    })?;
    let oid = spki.algorithm.oid.to_string();
    let raw = spki.subject_public_key.raw_bytes();
    match oid.as_str() {
        OID_RSA_ENCRYPTION => rsa_jwk(raw),
        OID_EC_PUBLIC_KEY => {
            let params_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| {
                    any.decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                        .ok()
                })
                .map(|curve| curve.to_string());
            if params_oid.as_deref() != Some(OID_PRIME256V1) {
                return Err(SamlError::InvalidCertificate(format!(
                    "unsupported EC curve OID: {}",
                    params_oid.unwrap_or_else(|| "missing".into())
                )));
            }
            if raw.len() != 65 || raw[0] != 0x04 {
                return Err(SamlError::InvalidCertificate(
                    "invalid uncompressed P-256 public key point".into(),
                ));
            }
            Ok(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": b64url(&raw[1..33]),
                "y": b64url(&raw[33..65]),
                "use": "sig",
            }))
        }
        other => Err(SamlError::InvalidCertificate(format!(
            "unsupported public key algorithm OID: {other}"
        ))),
    }
}

fn pem_body(pem: &str, begin: &str, end: &str) -> Result<Vec<u8>, SamlError> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err(SamlError::InvalidCertificate("empty public key".into()));
    }
    let b64 = if trimmed.contains(begin) {
        let mut inside = false;
        let mut body = String::new();
        for line in trimmed.lines() {
            let line = line.trim();
            if line == begin {
                inside = true;
                continue;
            }
            if line == end {
                break;
            }
            if inside {
                body.push_str(line);
            }
        }
        body
    } else if trimmed.contains("-----BEGIN") {
        return Err(SamlError::InvalidCertificate(
            "public key PEM must be a SubjectPublicKeyInfo".into(),
        ));
    } else {
        trimmed.chars().filter(|c| !c.is_whitespace()).collect()
    };
    if b64.is_empty() {
        return Err(SamlError::InvalidCertificate(
            "public key contains no base64 payload".into(),
        ));
    }
    STANDARD
        .decode(b64)
        .map_err(|e| SamlError::InvalidCertificate(format!("invalid base64: {e}")))
}

/// An in-process XMLDSig signer backed by `aws-lc-rs`, paired with its X.509 certificate.
pub struct SamlXmlSigner {
    key: SamlPrivateKey,
    cert_b64: String,
    cert_pem: String,
}

enum SamlPrivateKey {
    Rsa(RsaKeyPair),
    EcP256(EcdsaKeyPair),
}

/// Nobody could verify what a key signs under another key's certificate.
fn require_same_key(signing: &[u8], certified: &[u8]) -> Result<(), SamlError> {
    if signing == certified {
        Ok(())
    } else {
        Err(SamlError::Crypto(
            "the certificate is not of this signing key".into(),
        ))
    }
}

impl std::fmt::Debug for SamlXmlSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlXmlSigner")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

impl SamlXmlSigner {
    /// Create a signer from a PKCS#8 DER private key (RSA-2048+ or ECDSA P-256)
    /// and its matching X.509 PEM certificate.
    pub fn from_pkcs8_and_cert(
        alg: SamlSigningAlgorithm,
        pkcs8_der: &[u8],
        cert_pem: &str,
    ) -> Result<Self, SamlError> {
        let cert_b64 = cert_pem_to_base64_body(cert_pem)?;
        // Validate that the certificate parses cleanly and matches the algorithm.
        let pub_key = extract_public_key_from_pem(cert_pem)?;
        let key = match (alg, &pub_key) {
            (SamlSigningAlgorithm::RsaSha256, X509PublicKey::Rsa(certified)) => {
                let pair = RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|e| {
                    SamlError::Crypto(format!("invalid RSA PKCS#8 private key: {e}"))
                })?;
                if pair.public_modulus_len() < 256 {
                    return Err(SamlError::Crypto(
                        "RSA signing key must be at least 2048 bits".into(),
                    ));
                }
                require_same_key(pair.public_key().as_ref(), certified)?;
                SamlPrivateKey::Rsa(pair)
            }
            (SamlSigningAlgorithm::EcdsaSha256, X509PublicKey::EcP256(certified)) => {
                let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
                    .map_err(|e| {
                        SamlError::Crypto(format!("invalid ECDSA P-256 PKCS#8 private key: {e}"))
                    })?;
                require_same_key(pair.public_key().as_ref(), certified)?;
                SamlPrivateKey::EcP256(pair)
            }
            _ => {
                return Err(SamlError::Crypto(
                    "signing algorithm does not match certificate public key type".into(),
                ))
            }
        };
        Ok(Self {
            key,
            cert_b64,
            cert_pem: cert_pem.to_string(),
        })
    }

    pub fn algorithm(&self) -> SamlSigningAlgorithm {
        match &self.key {
            SamlPrivateKey::Rsa(_) => SamlSigningAlgorithm::RsaSha256,
            SamlPrivateKey::EcP256(_) => SamlSigningAlgorithm::EcdsaSha256,
        }
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_base64(&self) -> &str {
        &self.cert_b64
    }

    /// Sign raw canonicalized `<ds:SignedInfo>` bytes.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, SamlError> {
        let rng = SystemRandom::new();
        match &self.key {
            SamlPrivateKey::Rsa(pair) => {
                let mut sig = vec![0u8; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
                    .map_err(|_| SamlError::Crypto("RSA-SHA256 signing failed".into()))?;
                Ok(sig)
            }
            SamlPrivateKey::EcP256(pair) => {
                let sig = pair
                    .sign(&rng, message)
                    .map_err(|_| SamlError::Crypto("ECDSA-SHA256 signing failed".into()))?;
                Ok(sig.as_ref().to_vec())
            }
        }
    }
}

/// Generate a self-signed X.509 v3 certificate in PEM form for an existing PKCS#8 DER
/// RSA-2048 or ECDSA P-256 key.
pub fn build_self_signed_cert(
    pkcs8_der: &[u8],
    alg: SigningAlgorithm,
    common_name: &str,
    not_before: DateTime<Utc>,
    kid: &str,
) -> Result<String, SamlError> {
    let rcgen_alg: &'static rcgen::SignatureAlgorithm = match alg {
        SigningAlgorithm::Rs256 => &rcgen::PKCS_RSA_SHA256,
        SigningAlgorithm::Es256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        other => {
            return Err(SamlError::UnsupportedAlgorithm(format!(
                "SAML X.509 certificate requires RS256 or ES256, got {}",
                other.as_str()
            )))
        }
    };

    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()),
    );
    let key_pair = rcgen::KeyPair::from_der_and_sign_algo(&key_der, rcgen_alg)
        .map_err(|e| SamlError::Crypto(format!("loading key into rcgen: {e}")))?;

    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, common_name);
    params.distinguished_name = dn;

    // Deterministic positive 16-byte serial number derived from kid.
    let hash = Sha256::digest(kid.as_bytes());
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&hash[..16]);
    serial[0] &= 0x7F;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));

    // Validity: 10 years from key creation (backdated 1 day for clock skew).
    let start = not_before - Duration::days(1);
    let end = not_before + Duration::days(3650);
    params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| SamlError::Crypto(format!("generating self-signed X.509 cert: {e}")))?;
    Ok(cert.pem())
}

/// Produce an enveloped `<ds:Signature>` XML fragment signing the root element of `unsigned_xml`
/// (which must carry `ID="<target_id>"`), and insert it right after the first direct-child
/// `<saml:Issuer>...</saml:Issuer>` (or right after the opening tag if no Issuer child exists).
pub fn sign_enveloped_xml(
    unsigned_xml: &str,
    target_id: &str,
    signer: &SamlXmlSigner,
) -> Result<String, SamlError> {
    let doc = parse_xml_strict(unsigned_xml)?;
    validate_unique_ids(&doc)?;
    let root = doc.root_element();
    if root.attribute("ID") != Some(target_id) {
        return Err(SamlError::InvalidXml(format!(
            "root element ID does not match expected target_id {target_id}"
        )));
    }

    // 1. Canonicalize target element (which does not yet contain <ds:Signature>)
    //    and compute SHA-256 digest.
    let canonical_target = canonicalize_exclusive(root, None, &[]);
    let digest = Sha256::digest(canonical_target.as_bytes());
    let digest_b64 = STANDARD.encode(digest);

    // 2. Build <ds:SignedInfo> with explicit xmlns:ds so exc-c14n is invariant to outer scope.
    let signed_info_xml = format!(
        "<ds:SignedInfo xmlns:ds=\"{NS_DS}\">\
         <ds:CanonicalizationMethod Algorithm=\"{ALG_EXC_C14N}\"/>\
         <ds:SignatureMethod Algorithm=\"{sig_alg}\"/>\
         <ds:Reference URI=\"#{target_id}\">\
         <ds:Transforms>\
         <ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED_SIGNATURE}\"/>\
         <ds:Transform Algorithm=\"{ALG_EXC_C14N}\"/>\
         </ds:Transforms>\
         <ds:DigestMethod Algorithm=\"{ALG_DIGEST_SHA256}\"/>\
         <ds:DigestValue>{digest_b64}</ds:DigestValue>\
         </ds:Reference>\
         </ds:SignedInfo>",
        sig_alg = signer.algorithm().uri(),
    );

    // 3. Canonicalize <ds:SignedInfo> and sign.
    let si_doc = parse_xml_strict(&signed_info_xml)?;
    let canonical_si = canonicalize_exclusive(si_doc.root_element(), None, &[]);
    let signature_bytes = signer.sign_bytes(canonical_si.as_bytes())?;
    let signature_b64 = STANDARD.encode(&signature_bytes);

    // 4. Construct <ds:Signature> block.
    // Note: SignedInfo inside Signature omits duplicate xmlns:ds since Signature declares it;
    // under exc-c14n, SignedInfo visibly utilizes `ds`, so canonicalizing SignedInfo inside
    // Signature produces the exact same bytes as step 3!
    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"{NS_DS}\">\
         <ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"{ALG_EXC_C14N}\"/>\
         <ds:SignatureMethod Algorithm=\"{sig_alg}\"/>\
         <ds:Reference URI=\"#{target_id}\">\
         <ds:Transforms>\
         <ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED_SIGNATURE}\"/>\
         <ds:Transform Algorithm=\"{ALG_EXC_C14N}\"/>\
         </ds:Transforms>\
         <ds:DigestMethod Algorithm=\"{ALG_DIGEST_SHA256}\"/>\
         <ds:DigestValue>{digest_b64}</ds:DigestValue>\
         </ds:Reference>\
         </ds:SignedInfo>\
         <ds:SignatureValue>{signature_b64}</ds:SignatureValue>\
         <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>\
         </ds:Signature>",
        sig_alg = signer.algorithm().uri(),
        cert_b64 = signer.cert_base64(),
    );

    // 5. Insert <ds:Signature> directly after the direct-child <Issuer> element (per SAML 2.0 XSD),
    //    or right after the root opening tag if no direct-child Issuer is present.
    let insert_pos = root
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "Issuer")
        .map(|issuer| issuer.range().end)
        .unwrap_or_else(|| {
            let root_slice = &unsigned_xml[root.range()];
            root.range().start + root_slice.find('>').map(|i| i + 1).unwrap_or(0)
        });

    let mut signed = String::with_capacity(unsigned_xml.len() + signature_xml.len());
    signed.push_str(&unsigned_xml[..insert_pos]);
    signed.push_str(&signature_xml);
    signed.push_str(&unsigned_xml[insert_pos..]);
    Ok(signed)
}

/// Verify an enveloped `<ds:Signature>` that is a direct child of `target_element`.
///
/// Security invariants enforced:
/// 1. `target_element` must have a non-empty `ID` attribute.
/// 2. `signature_node` must be a direct child of `target_element` (`{NS_DS}Signature`).
/// 3. `<ds:SignedInfo>` must use Exclusive C14N and an allowed signature algorithm
///    (`rsa-sha256` or `ecdsa-sha256`).
/// 4. `<ds:SignedInfo>` must contain **exactly one** `<ds:Reference>` whose `URI`
///    equals `#<target_element/@ID>`.
/// 5. Transforms must include `enveloped-signature` and only allow `enveloped-signature`
///    and `xml-exc-c14n#` (no XPath or arbitrary transforms).
/// 6. `<ds:DigestMethod>` must be SHA-256 and `<ds:DigestValue>` must match the
///    SHA-256 of `canonicalize_exclusive(target_element, exclude=signature_node)` in
///    constant time.
/// 7. `<ds:SignatureValue>` must verify over `canonicalize_exclusive(signed_info)`
///    using one of `trusted_keys` (never an embedded `<ds:X509Certificate>`).
pub fn verify_enveloped_signature(
    target_element: Node<'_, '_>,
    signature_node: Node<'_, '_>,
    trusted_keys: &[X509PublicKey],
) -> Result<(), SamlError> {
    // 1. Verify direct parent-child enveloped relationship and target ID.
    if signature_node.parent().map(|p| p.id()) != Some(target_element.id()) {
        return Err(SamlError::SignatureWrapping(
            "Signature is not a direct child of the target element".into(),
        ));
    }
    if signature_node.tag_name().namespace() != Some(NS_DS)
        || signature_node.tag_name().name() != "Signature"
    {
        return Err(SamlError::InvalidSignature(
            "expected ds:Signature element".into(),
        ));
    }
    let target_id = target_element
        .attribute("ID")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SamlError::SignatureWrapping(
                "signed element is missing a non-empty ID attribute".into(),
            )
        })?;

    // 2. Locate <ds:SignedInfo> and <ds:SignatureValue>.
    let signed_info = direct_child(signature_node, NS_DS, "SignedInfo")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:SignedInfo".into()))?;
    let sig_value_node = direct_child(signature_node, NS_DS, "SignatureValue")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:SignatureValue".into()))?;

    // 3. Check <ds:CanonicalizationMethod>.
    let c14n_method = direct_child(signed_info, NS_DS, "CanonicalizationMethod")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:CanonicalizationMethod".into()))?;
    let c14n_alg = c14n_method.attribute("Algorithm").unwrap_or("");
    if c14n_alg != ALG_EXC_C14N && c14n_alg != ALG_EXC_C14N_COMMENTS {
        return Err(SamlError::UnsupportedAlgorithm(format!(
            "unsupported canonicalization algorithm: {c14n_alg}"
        )));
    }
    let si_inclusive = extract_inclusive_prefixes(c14n_method)?;

    // 4. Check <ds:SignatureMethod>.
    let sig_method = direct_child(signed_info, NS_DS, "SignatureMethod")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:SignatureMethod".into()))?;
    let sig_alg = SamlSigningAlgorithm::parse_uri(sig_method.attribute("Algorithm").unwrap_or(""))?;

    // 5. Require EXACTLY ONE <ds:Reference> pointing strictly to `#<target_id>`.
    let references: Vec<Node<'_, '_>> = signed_info
        .children()
        .filter(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(NS_DS)
                && c.tag_name().name() == "Reference"
        })
        .collect();
    if references.len() != 1 {
        return Err(SamlError::SignatureWrapping(format!(
            "SignedInfo must contain exactly 1 Reference, found {}",
            references.len()
        )));
    }
    let reference = references[0];
    let uri = reference.attribute("URI").unwrap_or("");
    let expected_uri = format!("#{target_id}");
    if uri != expected_uri {
        return Err(SamlError::SignatureWrapping(format!(
            "Reference URI {uri:?} does not match target element ID {expected_uri:?}"
        )));
    }

    // 6. Validate Transforms (must include enveloped-signature; at most one exc-c14n allowed alongside).
    let mut has_enveloped = false;
    let mut has_c14n = false;
    let mut ref_inclusive: Vec<String> = Vec::new();
    if let Some(transforms) = direct_child(reference, NS_DS, "Transforms") {
        for transform in transforms.children().filter(|c| c.is_element()) {
            if transform.tag_name().namespace() != Some(NS_DS)
                || transform.tag_name().name() != "Transform"
            {
                return Err(SamlError::InvalidSignature(
                    "unexpected element inside ds:Transforms".into(),
                ));
            }
            match transform.attribute("Algorithm").unwrap_or("") {
                TRANSFORM_ENVELOPED_SIGNATURE => has_enveloped = true,
                ALG_EXC_C14N | ALG_EXC_C14N_COMMENTS => {
                    if has_c14n {
                        return Err(SamlError::InvalidSignature(
                            "duplicate canonicalization transform in ds:Transforms".into(),
                        ));
                    }
                    has_c14n = true;
                    ref_inclusive = extract_inclusive_prefixes(transform)?;
                }
                other => {
                    return Err(SamlError::UnsupportedAlgorithm(format!(
                        "unsupported XMLDSig transform: {other}"
                    )));
                }
            }
        }
    }
    if !has_enveloped {
        return Err(SamlError::SignatureWrapping(
            "Reference is missing required enveloped-signature transform".into(),
        ));
    }

    // 7. Check <ds:DigestMethod> (SHA-256 only) and decode <ds:DigestValue> before verifying.
    let digest_method = direct_child(reference, NS_DS, "DigestMethod")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:DigestMethod".into()))?;
    let digest_alg = digest_method.attribute("Algorithm").unwrap_or("");
    if digest_alg != ALG_DIGEST_SHA256 {
        return Err(SamlError::UnsupportedAlgorithm(format!(
            "unsupported digest algorithm: {digest_alg}"
        )));
    }
    let digest_val_node = direct_child(reference, NS_DS, "DigestValue")
        .ok_or_else(|| SamlError::InvalidSignature("missing ds:DigestValue".into()))?;
    let expected_digest = decode_xml_base64(&element_text(digest_val_node).unwrap_or_default())
        .map_err(|_| SamlError::InvalidSignature("invalid base64 in ds:DigestValue".into()))?;

    // 8. Canonicalize <ds:SignedInfo> and verify <ds:SignatureValue> against the
    //    trusted keys BEFORE canonicalizing the full target subtree.
    let si_inc_refs: Vec<&str> = si_inclusive.iter().map(String::as_str).collect();
    let canonical_si = canonicalize_exclusive(signed_info, None, &si_inc_refs);
    let sig_bytes = decode_xml_base64(&element_text(sig_value_node).unwrap_or_default())
        .map_err(|_| SamlError::InvalidSignature("invalid base64 in ds:SignatureValue".into()))?;

    if !trusted_keys.iter().any(|key| {
        key.verify(sig_alg, canonical_si.as_bytes(), &sig_bytes)
            .is_ok()
    }) {
        return Err(SamlError::InvalidSignature(
            "no trusted certificate verifies the signature".into(),
        ));
    }

    // 9. Canonicalize target_element and verify <ds:DigestValue> in constant time.
    // Canonicalization here leaves comments out, which a signature that says
    // it covers them does not allow.
    let with_comments = signed_info
        .descendants()
        .any(|n| n.attribute("Algorithm") == Some(ALG_EXC_C14N_COMMENTS));
    if with_comments && target_element.descendants().any(|n| n.is_comment()) {
        return Err(SamlError::InvalidSignature(
            "comments are not supported under a signature that covers them".into(),
        ));
    }
    let ref_inc_refs: Vec<&str> = ref_inclusive.iter().map(String::as_str).collect();
    let canonical_target =
        canonicalize_exclusive(target_element, Some(signature_node.id()), &ref_inc_refs);
    let actual_digest = Sha256::digest(canonical_target.as_bytes());

    if expected_digest.len() != actual_digest.len()
        || expected_digest
            .as_slice()
            .ct_eq(&actual_digest[..])
            .unwrap_u8()
            != 1
    {
        return Err(SamlError::InvalidSignature(
            "XML digest mismatch (content was modified or wrapped)".into(),
        ));
    }
    Ok(())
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

const MAX_INCLUSIVE_PREFIXES: usize = 64;
const MAX_PREFIX_LIST_BYTES: usize = 1024;

fn extract_inclusive_prefixes(parent: Node<'_, '_>) -> Result<Vec<String>, SamlError> {
    let Some(inc) = direct_child(parent, NS_EC, "InclusiveNamespaces") else {
        return Ok(Vec::new());
    };
    let raw = inc.attribute("PrefixList").unwrap_or("");
    if raw.len() > MAX_PREFIX_LIST_BYTES {
        return Err(SamlError::InvalidSignature(
            "InclusiveNamespaces PrefixList exceeds maximum length".into(),
        ));
    }
    let mut unique = std::collections::BTreeSet::new();
    for token in raw.split_whitespace() {
        unique.insert(token);
        if unique.len() > MAX_INCLUSIVE_PREFIXES {
            return Err(SamlError::InvalidSignature(
                "InclusiveNamespaces PrefixList exceeds maximum prefix count".into(),
            ));
        }
    }
    Ok(unique.into_iter().map(str::to_string).collect())
}

fn decode_xml_base64(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(&clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{
        parse_public_jwk_set, test_rsa_pkcs8, CompactJws, JwsAlgorithm, JwsSigningKey,
        VerificationKeys,
    };
    use crate::signing_key::SigningAlgorithm;

    #[test]
    fn a_certificate_jwk_verifies_the_key_inside_it() {
        let pkcs8 = test_rsa_pkcs8();
        let pem = build_self_signed_cert(
            &pkcs8,
            SigningAlgorithm::Rs256,
            "web",
            chrono::Utc::now(),
            "web",
        )
        .unwrap();
        let jwk = jwk_from_certificate_pem(&pem).unwrap();
        let set = parse_public_jwk_set(&serde_json::json!({ "keys": [jwk] })).unwrap();
        let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &pkcs8).unwrap();
        let token = key
            .sign(&serde_json::json!({}), &serde_json::json!({ "ok": true }))
            .unwrap();
        let jws = CompactJws::parse(&token).unwrap();
        assert!(jws
            .verify(VerificationKeys::Public(&set), &[JwsAlgorithm::Rs256])
            .is_ok());
    }

    #[test]
    fn a_public_key_pem_verifies_the_same_key() {
        let pkcs8 = test_rsa_pkcs8();
        let certificate = build_self_signed_cert(
            &pkcs8,
            SigningAlgorithm::Rs256,
            "web",
            chrono::Utc::now(),
            "web",
        )
        .unwrap();
        let value = jwk_from_certificate_pem(&certificate).unwrap();
        let jwk = crate::signing_key::Jwk {
            kty: "RSA".into(),
            n: value["n"].as_str().map(str::to_string),
            e: value["e"].as_str().map(str::to_string),
            alg: "RS256".into(),
            use_: "sig".into(),
            ..crate::signing_key::Jwk::default()
        };
        let der = jwk.spki_der().unwrap();
        let body = STANDARD.encode(&der);
        let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
        for chunk in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PUBLIC KEY-----");
        let parsed = jwk_from_public_key_pem(&pem).unwrap();
        let set = parse_public_jwk_set(&serde_json::json!({ "keys": [parsed] })).unwrap();
        let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &pkcs8).unwrap();
        let token = key
            .sign(&serde_json::json!({}), &serde_json::json!({ "ok": true }))
            .unwrap();
        let jws = CompactJws::parse(&token).unwrap();
        assert!(jws
            .verify(VerificationKeys::Public(&set), &[JwsAlgorithm::Rs256])
            .is_ok());
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(&der));
        assert_eq!(key_id_from_public_key_pem(&pem).unwrap(), expected);
        assert_eq!(key_id_from_certificate_pem(&certificate).unwrap(), expected);
    }
}
