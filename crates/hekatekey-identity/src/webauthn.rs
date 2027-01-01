//! WebAuthn Level 2 / Passkeys (FIDO2) — pure-domain registration,
//! assertion verification, COSE public key parsing, minimal RFC 8949 CBOR
//! decoding, and the [`WebAuthnStore`] storage port. Zero I/O.
//!
//! All cryptographic verification (ES256 / P-256 ASN.1 DER, EdDSA / Ed25519,
//! RS256 / RSASSA-PKCS1-v1_5) runs on `aws-lc-rs`, matching the rest of the
//! workspace (`jose`, `signing_key`).
//!
//! # Security properties enforced here
//!
//! - **Exact `clientDataJSON` validation**: `type` must be `"webauthn.create"`
//!   (registration) or `"webauthn.get"` (authentication); `challenge` is
//!   compared in constant time; `origin` must exactly match a configured
//!   origin; `crossOrigin: true` is refused.
//! - **RP ID hash binding**: `authData[0..32]` must equal `SHA-256(rp_id)` in
//!   constant time, preventing phishing across origins/RPs.
//! - **Presence & verification flags**: User Presence (`UP`, bit 0) is always
//!   required; User Verification (`UV`, bit 2) is enforced whenever the
//!   challenge requires it.
//! - **Clone detection**: per WebAuthn L2 §7.2 step 21, when either the stored
//!   or received `signCount` is non-zero, `received` must strictly exceed
//!   `stored` (0 → 0 remains allowed for synced passkeys).
//! - **Single-use challenges**: [`WebAuthnStore::consume_challenge`] and
//!   [`WebAuthnStore::consume_challenge_by_value`] atomically mark a challenge
//!   consumed so concurrent completions cannot replay it.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

/// Default lifetime of a WebAuthn registration or login challenge (5 minutes).
pub const DEFAULT_WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 5 * 60;

/// Maximum credential ID length permitted by WebAuthn Level 2 §5.1.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// Maximum label length for a registered passkey.
pub const MAX_PASSKEY_LABEL_LEN: usize = 120;

/// Minimum RSA modulus size in bytes (2048 bits).
const MIN_RSA_MODULUS_BYTES: usize = 256;

/// Maximum nesting depth when decoding untrusted CBOR payloads.
const MAX_CBOR_DEPTH: usize = 16;

/// Maximum number of items in a single CBOR array or map.
const MAX_CBOR_ITEMS: usize = 128;

/// Maximum raw attestation / authenticator data payload size (64 KiB).
const MAX_WEBAUTHN_PAYLOAD_BYTES: usize = 64 * 1024;

/// Authenticator data flags (WebAuthn Level 2 / Level 3 §6.1).
pub const FLAG_USER_PRESENT: u8 = 0x01;
pub const FLAG_USER_VERIFIED: u8 = 0x04;
pub const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
pub const FLAG_BACKUP_STATE: u8 = 0x10;
pub const FLAG_ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
pub const FLAG_EXTENSION_DATA: u8 = 0x80;

/// Allowed WebAuthn `AuthenticatorTransport` values (WebAuthn L2/L3 §5.10.4).
const KNOWN_TRANSPORTS: [&str; 6] = ["usb", "nfc", "ble", "smart-card", "hybrid", "internal"];

// ── errors ───────────────────────────────────────────────────────────────

/// Why a WebAuthn registration or assertion was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebAuthnError {
    #[error("invalid base64url encoding in `{0}`")]
    InvalidBase64(&'static str),
    #[error("WebAuthn payload is larger than allowed")]
    PayloadTooLarge,
    #[error("invalid clientDataJSON: {0}")]
    InvalidClientData(String),
    #[error("unexpected clientDataJSON type: expected `{expected}`, got `{actual}`")]
    InvalidType {
        expected: &'static str,
        actual: String,
    },
    #[error("challenge mismatch")]
    ChallengeMismatch,
    #[error("origin `{actual}` is not allowed for this relying party")]
    OriginMismatch { actual: String },
    #[error("cross-origin WebAuthn ceremonies are not allowed")]
    CrossOriginNotAllowed,
    #[error("invalid CBOR encoding: {0}")]
    InvalidCbor(String),
    #[error("invalid attestationObject: {0}")]
    InvalidAttestationObject(String),
    #[error("invalid authenticatorData: {0}")]
    InvalidAuthenticatorData(String),
    #[error("RP ID hash does not match this relying party")]
    RpIdHashMismatch,
    #[error("user presence flag (UP) was not set")]
    UserPresenceRequired,
    #[error("user verification flag (UV) was required but not set")]
    UserVerificationRequired,
    #[error("attested credential data flag (AT) was not set")]
    MissingAttestedCredentialData,
    #[error("unsupported COSE algorithm {0}")]
    UnsupportedAlgorithm(i64),
    #[error("invalid COSE public key: {0}")]
    InvalidCoseKey(String),
    #[error("assertion signature verification failed")]
    InvalidSignature,
    #[error("authenticator signCount rollback detected (stored {stored}, received {received})")]
    SignCountRollback { stored: u32, received: u32 },
    #[error("credential ID does not match attested or stored credential")]
    CredentialIdMismatch,
}

impl From<WebAuthnError> for Error {
    fn from(e: WebAuthnError) -> Self {
        match &e {
            WebAuthnError::InvalidSignature
            | WebAuthnError::SignCountRollback { .. }
            | WebAuthnError::ChallengeMismatch
            | WebAuthnError::OriginMismatch { .. }
            | WebAuthnError::CrossOriginNotAllowed
            | WebAuthnError::RpIdHashMismatch
            | WebAuthnError::UserPresenceRequired
            | WebAuthnError::UserVerificationRequired => Error::Forbidden(e.to_string()),
            _ => Error::invalid("webauthn", e.to_string()),
        }
    }
}

// ── COSE algorithms & keys ───────────────────────────────────────────────

/// COSE signature algorithms supported for WebAuthn credentials (IANA COSE
/// Algorithms registry).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoseAlgorithm {
    /// ECDSA w/ SHA-256 on NIST P-256 (COSE alg `-7`).
    Es256,
    /// EdDSA on Ed25519 (COSE alg `-8`).
    EdDsa,
    /// RSASSA-PKCS1-v1_5 w/ SHA-256 (COSE alg `-257`).
    Rs256,
}

impl CoseAlgorithm {
    /// Default algorithm preference order advertised in
    /// `PublicKeyCredentialCreationOptions.pubKeyCredParams`.
    pub const ALL: [CoseAlgorithm; 3] = [
        CoseAlgorithm::Es256,
        CoseAlgorithm::EdDsa,
        CoseAlgorithm::Rs256,
    ];

    /// The IANA COSE algorithm identifier.
    pub const fn cose_id(self) -> i64 {
        match self {
            CoseAlgorithm::Es256 => -7,
            CoseAlgorithm::EdDsa => -8,
            CoseAlgorithm::Rs256 => -257,
        }
    }

    pub const fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(CoseAlgorithm::Es256),
            -8 => Some(CoseAlgorithm::EdDsa),
            -257 => Some(CoseAlgorithm::Rs256),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            CoseAlgorithm::Es256 => "ES256",
            CoseAlgorithm::EdDsa => "EdDSA",
            CoseAlgorithm::Rs256 => "RS256",
        }
    }
}

impl std::fmt::Display for CoseAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A parsed COSE public key ready for `aws-lc-rs` signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosePublicKey {
    /// EC2 (kty=2), P-256 (crv=1), ES256 (alg=-7).
    Es256 { x: [u8; 32], y: [u8; 32] },
    /// OKP (kty=1), Ed25519 (crv=6), EdDSA (alg=-8).
    Ed25519 { x: [u8; 32] },
    /// RSA (kty=3), RS256 (alg=-257).
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl CosePublicKey {
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self {
            CosePublicKey::Es256 { .. } => CoseAlgorithm::Es256,
            CosePublicKey::Ed25519 { .. } => CoseAlgorithm::EdDsa,
            CosePublicKey::Rs256 { .. } => CoseAlgorithm::Rs256,
        }
    }

    /// Decode a CBOR-encoded COSE_Key (RFC 9052 §7).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, WebAuthnError> {
        let value = cbor::decode_exact(bytes)?;
        Self::from_cbor_value(&value)
    }

    fn from_cbor_value(value: &cbor::CborValue) -> Result<Self, WebAuthnError> {
        let map = value
            .as_map()
            .ok_or_else(|| WebAuthnError::InvalidCoseKey("COSE key must be a CBOR map".into()))?;
        let get_int = |k: i64| -> Option<i64> {
            map.iter()
                .find(|(key, _)| key.as_i64() == Some(k))
                .and_then(|(_, v)| v.as_i64())
        };
        let get_bytes = |k: i64| -> Option<&[u8]> {
            map.iter()
                .find(|(key, _)| key.as_i64() == Some(k))
                .and_then(|(_, v)| v.as_bytes())
        };

        let kty =
            get_int(1).ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `kty` (1)".into()))?;
        let alg_id =
            get_int(3).ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `alg` (3)".into()))?;
        let alg = CoseAlgorithm::from_cose_id(alg_id)
            .ok_or(WebAuthnError::UnsupportedAlgorithm(alg_id))?;

        match (kty, alg) {
            // EC2 + ES256 (P-256)
            (2, CoseAlgorithm::Es256) => {
                let crv = get_int(-1)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `crv` (-1)".into()))?;
                if crv != 1 {
                    return Err(WebAuthnError::InvalidCoseKey(format!(
                        "ES256 requires P-256 curve (crv=1), got {crv}"
                    )));
                }
                let x_slice = get_bytes(-2)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `x` (-2)".into()))?;
                let y_slice = get_bytes(-3)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `y` (-3)".into()))?;
                let x: [u8; 32] = x_slice.try_into().map_err(|_| {
                    WebAuthnError::InvalidCoseKey("P-256 `x` must be 32 bytes".into())
                })?;
                let y: [u8; 32] = y_slice.try_into().map_err(|_| {
                    WebAuthnError::InvalidCoseKey("P-256 `y` must be 32 bytes".into())
                })?;
                Ok(CosePublicKey::Es256 { x, y })
            }
            // OKP + EdDSA (Ed25519)
            (1, CoseAlgorithm::EdDsa) => {
                let crv = get_int(-1)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `crv` (-1)".into()))?;
                if crv != 6 {
                    return Err(WebAuthnError::InvalidCoseKey(format!(
                        "EdDSA requires Ed25519 curve (crv=6), got {crv}"
                    )));
                }
                let x_slice = get_bytes(-2)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `x` (-2)".into()))?;
                let x: [u8; 32] = x_slice.try_into().map_err(|_| {
                    WebAuthnError::InvalidCoseKey("Ed25519 `x` must be 32 bytes".into())
                })?;
                Ok(CosePublicKey::Ed25519 { x })
            }
            // RSA + RS256
            (3, CoseAlgorithm::Rs256) => {
                let n = get_bytes(-1)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `n` (-1)".into()))?;
                let e = get_bytes(-2)
                    .ok_or_else(|| WebAuthnError::InvalidCoseKey("missing `e` (-2)".into()))?;
                let n_trimmed = strip_leading_zeros(n);
                let e_trimmed = strip_leading_zeros(e);
                if n_trimmed.len() < MIN_RSA_MODULUS_BYTES {
                    return Err(WebAuthnError::InvalidCoseKey(
                        "RSA modulus must be at least 2048 bits".into(),
                    ));
                }
                if e_trimmed.is_empty() {
                    return Err(WebAuthnError::InvalidCoseKey(
                        "RSA exponent must be non-empty".into(),
                    ));
                }
                Ok(CosePublicKey::Rs256 {
                    n: n_trimmed.to_vec(),
                    e: e_trimmed.to_vec(),
                })
            }
            (kty, alg) => Err(WebAuthnError::InvalidCoseKey(format!(
                "COSE key type {kty} does not match algorithm {alg}"
            ))),
        }
    }

    /// Verify a WebAuthn assertion signature over `signed_data`
    /// (`authenticatorData || SHA-256(clientDataJSON)`) using `aws-lc-rs`.
    pub fn verify(&self, signed_data: &[u8], sig: &[u8]) -> Result<(), WebAuthnError> {
        let ok = match self {
            CosePublicKey::Es256 { x, y } => {
                let mut uncompressed = [0u8; 65];
                uncompressed[0] = 0x04;
                uncompressed[1..33].copy_from_slice(x);
                uncompressed[33..65].copy_from_slice(y);
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, uncompressed)
                    .verify(signed_data, sig)
                    .is_ok()
            }
            CosePublicKey::Ed25519 { x } => UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(signed_data, sig)
                .is_ok(),
            CosePublicKey::Rs256 { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, signed_data, sig)
                .is_ok(),
        };
        if ok {
            Ok(())
        } else {
            Err(WebAuthnError::InvalidSignature)
        }
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

// ── Relying Party configuration ──────────────────────────────────────────

/// Relying Party identity and origin policy used during WebAuthn ceremonies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// Effective domain identifier (e.g. `"auth.example.com"` or `"localhost"`).
    pub rp_id: String,
    /// Human-readable display name shown by authenticators.
    pub rp_name: String,
    /// Exact allowed `scheme://host[:port]` origins.
    pub allowed_origins: Vec<String>,
}

impl RelyingParty {
    /// Build a [`RelyingParty`] from a deployment's configured base URL,
    /// optional RP ID override, RP name, and additional allowed origins.
    pub fn from_base_url(
        base_url: &str,
        rp_id_override: Option<&str>,
        rp_name: &str,
        extra_origins: &[String],
    ) -> Result<Self, Error> {
        let parsed = Url::parse(base_url)
            .map_err(|_| Error::invalid("baseUrl", "must be a valid absolute URL"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| Error::invalid("baseUrl", "URL has no host"))?
            .to_ascii_lowercase();
        let primary_origin = normalize_origin(&parsed)?;
        let rp_id = match rp_id_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => explicit.to_ascii_lowercase(),
            None => host.clone(),
        };
        if !host_matches_rp_id(&host, &rp_id) {
            return Err(Error::invalid(
                "webauthn.rpId",
                format!("rpId `{rp_id}` is not a valid domain suffix of `{host}`"),
            ));
        }
        let mut allowed_origins = vec![primary_origin];
        for raw in extra_origins {
            let extra_url = Url::parse(raw).map_err(|_| {
                Error::invalid("webauthn.allowedOrigins", format!("invalid origin `{raw}`"))
            })?;
            let extra_host = extra_url
                .host_str()
                .ok_or_else(|| {
                    Error::invalid(
                        "webauthn.allowedOrigins",
                        format!("origin `{raw}` has no host"),
                    )
                })?
                .to_ascii_lowercase();
            if !host_matches_rp_id(&extra_host, &rp_id) {
                return Err(Error::invalid(
                    "webauthn.allowedOrigins",
                    format!("origin `{raw}` host `{extra_host}` does not match rpId `{rp_id}`"),
                ));
            }
            let normalized = normalize_origin(&extra_url)?;
            if !allowed_origins.contains(&normalized) {
                allowed_origins.push(normalized);
            }
        }
        let name = rp_name.trim();
        if name.is_empty() {
            return Err(Error::invalid(
                "webauthn.rpName",
                "rpName must not be empty",
            ));
        }
        Ok(RelyingParty {
            rp_id,
            rp_name: name.to_string(),
            allowed_origins,
        })
    }

    /// SHA-256 hash of `rp_id` (UTF-8 bytes), compared against `authData[0..32]`.
    pub fn rp_id_hash(&self) -> [u8; 32] {
        Sha256::digest(self.rp_id.as_bytes()).into()
    }

    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        self.allowed_origins.iter().any(|allowed| allowed == origin)
    }
}

/// Normalize a URL to its exact origin (`scheme://host[:port]`).
pub fn normalize_origin(url: &Url) -> Result<String, Error> {
    let scheme = url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(Error::invalid(
            "origin",
            "WebAuthn origin must use http or https",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| Error::invalid("origin", "origin has no host"))?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    match url.port() {
        Some(port) if port != default_port => Ok(format!("{scheme}://{host}:{port}")),
        _ => Ok(format!("{scheme}://{host}")),
    }
}

/// Whether `host` equals `rp_id` or is a subdomain of `rp_id` (WebAuthn L2 §5).
pub fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let rp_id = rp_id.to_ascii_lowercase();
    if host == rp_id {
        return true;
    }
    // IP addresses cannot have subdomains.
    if host.parse::<std::net::IpAddr>().is_ok() || rp_id.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.strip_suffix(&rp_id)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

// ── challenges & WebAuthn JSON options ───────────────────────────────────

/// Whether a stored WebAuthn challenge is for registration or authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebAuthnChallengeKind {
    Registration,
    Authentication,
}

impl WebAuthnChallengeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            WebAuthnChallengeKind::Registration => "registration",
            WebAuthnChallengeKind::Authentication => "authentication",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "registration" => Some(WebAuthnChallengeKind::Registration),
            "authentication" => Some(WebAuthnChallengeKind::Authentication),
            _ => None,
        }
    }
}

/// Generate a fresh 32-byte CSPRNG WebAuthn challenge, encoded as base64url
/// without padding.
pub fn generate_challenge() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hex digest of a base64url challenge string, used as a lookup key.
pub fn hash_challenge(challenge: &str) -> String {
    Sha256::digest(challenge.trim().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Standard W3C `PublicKeyCredentialRpEntity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRpEntity {
    pub id: String,
    pub name: String,
}

/// Standard W3C `PublicKeyCredentialUserEntity` (JSON serialization).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialUserEntity {
    /// Base64url-encoded user handle (the account's 16-byte UUID).
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// Standard W3C `PublicKeyCredentialParameters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialParameters {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: i64,
}

/// Standard W3C `PublicKeyCredentialDescriptor` (JSON serialization).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialDescriptor {
    #[serde(rename = "type")]
    pub kind: String,
    /// Base64url-encoded credential ID.
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<String>,
}

/// Standard W3C `AuthenticatorSelectionCriteria`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    pub resident_key: String,
    pub require_resident_key: bool,
    pub user_verification: String,
}

/// W3C WebAuthn `PublicKeyCredentialCreationOptions` in JSON form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialCreationOptions {
    pub challenge: String,
    pub rp: PublicKeyCredentialRpEntity,
    pub user: PublicKeyCredentialUserEntity,
    pub pub_key_cred_params: Vec<PublicKeyCredentialParameters>,
    pub timeout: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_credentials: Vec<PublicKeyCredentialDescriptor>,
    pub authenticator_selection: AuthenticatorSelectionCriteria,
    pub attestation: String,
}

/// W3C WebAuthn `PublicKeyCredentialRequestOptions` in JSON form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialRequestOptions {
    pub challenge: String,
    pub timeout: u64,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_credentials: Vec<PublicKeyCredentialDescriptor>,
    pub user_verification: String,
}

/// Build `PublicKeyCredentialCreationOptions` JSON for registering a passkey.
#[allow(clippy::too_many_arguments)]
pub fn build_registration_options(
    rp: &RelyingParty,
    account_id: Uuid,
    account_name: &str,
    display_name: Option<&str>,
    challenge: &str,
    existing_credentials: &[WebAuthnCredential],
    require_user_verification: bool,
    require_resident_key: bool,
    timeout: Duration,
) -> PublicKeyCredentialCreationOptions {
    let user_handle = URL_SAFE_NO_PAD.encode(account_id.as_bytes());
    let display = display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(account_name);
    let exclude_credentials = existing_credentials
        .iter()
        .map(|cred| PublicKeyCredentialDescriptor {
            kind: "public-key".to_string(),
            id: URL_SAFE_NO_PAD.encode(&cred.credential_id),
            transports: cred.transports.clone(),
        })
        .collect();
    let pub_key_cred_params = CoseAlgorithm::ALL
        .iter()
        .map(|alg| PublicKeyCredentialParameters {
            kind: "public-key".to_string(),
            alg: alg.cose_id(),
        })
        .collect();
    PublicKeyCredentialCreationOptions {
        challenge: challenge.to_string(),
        rp: PublicKeyCredentialRpEntity {
            id: rp.rp_id.clone(),
            name: rp.rp_name.clone(),
        },
        user: PublicKeyCredentialUserEntity {
            id: user_handle,
            name: account_name.to_string(),
            display_name: display.to_string(),
        },
        pub_key_cred_params,
        timeout: timeout.num_milliseconds().max(1_000) as u64,
        exclude_credentials,
        authenticator_selection: AuthenticatorSelectionCriteria {
            authenticator_attachment: None,
            resident_key: if require_resident_key {
                "required".to_string()
            } else {
                "preferred".to_string()
            },
            require_resident_key,
            user_verification: if require_user_verification {
                "required".to_string()
            } else {
                "preferred".to_string()
            },
        },
        attestation: "none".to_string(),
    }
}

/// Build `PublicKeyCredentialRequestOptions` JSON for passkey login or MFA.
///
/// Pass an empty `allowed_credentials` slice for discoverable / passwordless
/// passkey sign-in; pass the account's registered credentials for per-account
/// MFA or email-hinted sign-in.
pub fn build_authentication_options(
    rp: &RelyingParty,
    challenge: &str,
    allowed_credentials: &[WebAuthnCredential],
    require_user_verification: bool,
    timeout: Duration,
) -> PublicKeyCredentialRequestOptions {
    let allow_credentials = allowed_credentials
        .iter()
        .map(|cred| PublicKeyCredentialDescriptor {
            kind: "public-key".to_string(),
            id: URL_SAFE_NO_PAD.encode(&cred.credential_id),
            transports: cred.transports.clone(),
        })
        .collect();
    PublicKeyCredentialRequestOptions {
        challenge: challenge.to_string(),
        timeout: timeout.num_milliseconds().max(1_000) as u64,
        rp_id: rp.rp_id.clone(),
        allow_credentials,
        user_verification: if require_user_verification {
            "required".to_string()
        } else {
            "preferred".to_string()
        },
    }
}

// ── clientDataJSON & authenticatorData ───────────────────────────────────

/// Decoded `CollectedClientData` (WebAuthn L2 §5.8.1).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectedClientData {
    #[serde(rename = "type")]
    pub kind: String,
    pub challenge: String,
    pub origin: String,
    #[serde(default)]
    pub cross_origin: Option<bool>,
}

/// Decode `clientDataJSON` from base64url without verifying its fields yet.
/// Useful for extracting `challenge` before looking up a server-side challenge
/// row when the caller omits `challengeId`.
pub fn parse_client_data_json(
    client_data_json_b64: &str,
) -> Result<(Vec<u8>, CollectedClientData), WebAuthnError> {
    let raw = decode_b64_bounded("clientDataJSON", client_data_json_b64)?;
    let parsed: CollectedClientData = serde_json::from_slice(&raw)
        .map_err(|e| WebAuthnError::InvalidClientData(e.to_string()))?;
    Ok((raw, parsed))
}

fn verify_client_data(
    client_data: &CollectedClientData,
    expected_type: &'static str,
    expected_challenge: &str,
    rp: &RelyingParty,
) -> Result<(), WebAuthnError> {
    if client_data.kind != expected_type {
        return Err(WebAuthnError::InvalidType {
            expected: expected_type,
            actual: client_data.kind.clone(),
        });
    }
    let challenge_eq: bool = client_data
        .challenge
        .as_bytes()
        .ct_eq(expected_challenge.as_bytes())
        .into();
    if !challenge_eq {
        return Err(WebAuthnError::ChallengeMismatch);
    }
    if client_data.cross_origin == Some(true) {
        return Err(WebAuthnError::CrossOriginNotAllowed);
    }
    if !rp.is_origin_allowed(&client_data.origin) {
        return Err(WebAuthnError::OriginMismatch {
            actual: client_data.origin.clone(),
        });
    }
    Ok(())
}

/// Parsed fields of `authenticatorData` (WebAuthn L2 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested_credential_data: Option<ParsedAttestedCredentialData>,
}

/// Parsed `attestedCredentialData` (WebAuthn L2 §6.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub public_key: CosePublicKey,
}

impl ParsedAuthenticatorData {
    pub fn user_present(&self) -> bool {
        (self.flags & FLAG_USER_PRESENT) != 0
    }

    pub fn user_verified(&self) -> bool {
        (self.flags & FLAG_USER_VERIFIED) != 0
    }

    pub fn backup_eligible(&self) -> bool {
        (self.flags & FLAG_BACKUP_ELIGIBLE) != 0
    }

    pub fn backup_state(&self) -> bool {
        (self.flags & FLAG_BACKUP_STATE) != 0
    }
}

/// Parse raw `authenticatorData` bytes according to WebAuthn Level 2 §6.1.
pub fn parse_authenticator_data(bytes: &[u8]) -> Result<ParsedAuthenticatorData, WebAuthnError> {
    if bytes.len() < 37 {
        return Err(WebAuthnError::InvalidAuthenticatorData(format!(
            "expected at least 37 bytes, got {}",
            bytes.len()
        )));
    }
    let rp_id_hash: [u8; 32] = bytes[0..32].try_into().expect("32 bytes");
    let flags = bytes[32];
    let sign_count = u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
    let mut rest = &bytes[37..];

    let attested_credential_data = if (flags & FLAG_ATTESTED_CREDENTIAL_DATA) != 0 {
        if rest.len() < 18 {
            return Err(WebAuthnError::InvalidAuthenticatorData(
                "truncated attestedCredentialData header".into(),
            ));
        }
        let aaguid: [u8; 16] = rest[0..16].try_into().expect("16 bytes");
        let cred_id_len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
        if cred_id_len == 0 || cred_id_len > MAX_CREDENTIAL_ID_LEN {
            return Err(WebAuthnError::InvalidAuthenticatorData(format!(
                "invalid credentialIdLength {cred_id_len}"
            )));
        }
        rest = &rest[18..];
        if rest.len() < cred_id_len {
            return Err(WebAuthnError::InvalidAuthenticatorData(
                "truncated credentialId".into(),
            ));
        }
        let credential_id = rest[..cred_id_len].to_vec();
        rest = &rest[cred_id_len..];

        let (cose_val, after_key) = cbor::decode_prefix(rest)?;
        let consumed = rest.len() - after_key.len();
        let public_key_cose = rest[..consumed].to_vec();
        let public_key = CosePublicKey::from_cbor_value(&cose_val)?;
        rest = after_key;

        Some(ParsedAttestedCredentialData {
            aaguid,
            credential_id,
            public_key_cose,
            public_key,
        })
    } else {
        None
    };

    if (flags & FLAG_EXTENSION_DATA) != 0 {
        let (ext_val, after_ext) = cbor::decode_prefix(rest)?;
        if ext_val.as_map().is_none() {
            return Err(WebAuthnError::InvalidAuthenticatorData(
                "authenticator extensions must be a CBOR map".into(),
            ));
        }
        if !after_ext.is_empty() {
            return Err(WebAuthnError::InvalidAuthenticatorData(
                "unexpected trailing bytes after extensions".into(),
            ));
        }
    } else if !rest.is_empty() {
        return Err(WebAuthnError::InvalidAuthenticatorData(
            "unexpected trailing bytes in authenticatorData".into(),
        ));
    }

    Ok(ParsedAuthenticatorData {
        rp_id_hash,
        flags,
        sign_count,
        attested_credential_data,
    })
}

// ── registration verification ────────────────────────────────────────────

/// Authenticator response payload submitted to complete registration.
#[derive(Clone, Debug)]
pub struct RegistrationResponse {
    /// Optional base64url credential ID; if supplied, must match the attested
    /// credential ID inside `authData`.
    pub id: Option<String>,
    /// Base64url-encoded `clientDataJSON`.
    pub client_data_json: String,
    /// Base64url-encoded CBOR `attestationObject`.
    pub attestation_object: String,
    /// Optional transport hints reported by the browser.
    pub transports: Vec<String>,
}

/// Verified credential material returned by [`verify_registration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRegistration {
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: CoseAlgorithm,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub transports: Vec<String>,
}

/// Verify a WebAuthn registration ceremony (WebAuthn Level 2 §7.1).
pub fn verify_registration(
    rp: &RelyingParty,
    expected_challenge: &str,
    require_user_verification: bool,
    response: &RegistrationResponse,
) -> Result<VerifiedRegistration, WebAuthnError> {
    let (_raw_client_data, client_data) = parse_client_data_json(&response.client_data_json)?;
    verify_client_data(&client_data, "webauthn.create", expected_challenge, rp)?;

    let att_bytes = decode_b64_bounded("attestationObject", &response.attestation_object)?;
    let att_cbor = cbor::decode_exact(&att_bytes)?;
    let att_map = att_cbor.as_map().ok_or_else(|| {
        WebAuthnError::InvalidAttestationObject("attestationObject must be a CBOR map".into())
    })?;

    let fmt = att_map
        .iter()
        .find(|(k, _)| k.as_str() == Some("fmt"))
        .and_then(|(_, v)| v.as_str())
        .ok_or_else(|| {
            WebAuthnError::InvalidAttestationObject("missing or non-string `fmt`".into())
        })?;
    if fmt.is_empty() {
        return Err(WebAuthnError::InvalidAttestationObject(
            "`fmt` must not be empty".into(),
        ));
    }
    let att_stmt = att_map
        .iter()
        .find(|(k, _)| k.as_str() == Some("attStmt"))
        .map(|(_, v)| v)
        .ok_or_else(|| WebAuthnError::InvalidAttestationObject("missing `attStmt`".into()))?;
    if att_stmt.as_map().is_none() {
        return Err(WebAuthnError::InvalidAttestationObject(
            "`attStmt` must be a CBOR map".into(),
        ));
    }
    let auth_data_bytes = att_map
        .iter()
        .find(|(k, _)| k.as_str() == Some("authData"))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or_else(|| {
            WebAuthnError::InvalidAttestationObject("missing or non-bytes `authData`".into())
        })?;

    let auth_data = parse_authenticator_data(auth_data_bytes)?;
    let expected_rp_hash = rp.rp_id_hash();
    let rp_hash_eq: bool = auth_data.rp_id_hash.ct_eq(&expected_rp_hash).into();
    if !rp_hash_eq {
        return Err(WebAuthnError::RpIdHashMismatch);
    }
    if !auth_data.user_present() {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if require_user_verification && !auth_data.user_verified() {
        return Err(WebAuthnError::UserVerificationRequired);
    }

    let attested = auth_data
        .attested_credential_data
        .as_ref()
        .ok_or(WebAuthnError::MissingAttestedCredentialData)?;

    if let Some(claimed_id) = &response.id {
        let decoded_id = decode_b64_bounded("id", claimed_id)?;
        if decoded_id != attested.credential_id {
            return Err(WebAuthnError::CredentialIdMismatch);
        }
    }

    let transports = sanitize_transports(&response.transports);

    Ok(VerifiedRegistration {
        credential_id: attested.credential_id.clone(),
        public_key_cose: attested.public_key_cose.clone(),
        algorithm: attested.public_key.algorithm(),
        sign_count: auth_data.sign_count,
        aaguid: attested.aaguid,
        user_verified: auth_data.user_verified(),
        backup_eligible: auth_data.backup_eligible(),
        backup_state: auth_data.backup_state(),
        transports,
    })
}

/// Keep only known WebAuthn transport tokens, deduplicated and in order.
pub fn sanitize_transports(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in raw {
        let lower = t.trim().to_ascii_lowercase();
        if KNOWN_TRANSPORTS.contains(&lower.as_str()) && !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}

/// Normalize a user-supplied passkey label, defaulting to `"Passkey"`.
pub fn normalize_label(raw: Option<&str>) -> Result<String, Error> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok("Passkey".to_string()),
        Some(label) if label.chars().count() > MAX_PASSKEY_LABEL_LEN => Err(Error::invalid(
            "label",
            format!("label must be at most {MAX_PASSKEY_LABEL_LEN} characters"),
        )),
        Some(label) => Ok(label.to_string()),
    }
}

// ── authentication verification ──────────────────────────────────────────

/// Authenticator response payload submitted to complete an assertion.
#[derive(Clone, Debug)]
pub struct AuthenticationResponse {
    /// Base64url-encoded credential ID.
    pub id: String,
    /// Base64url-encoded `clientDataJSON`.
    pub client_data_json: String,
    /// Base64url-encoded `authenticatorData`.
    pub authenticator_data: String,
    /// Base64url-encoded signature bytes.
    pub signature: String,
    /// Optional base64url-encoded `userHandle`.
    pub user_handle: Option<String>,
}

/// Verified assertion outcome returned by [`verify_authentication`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthentication {
    pub new_sign_count: u32,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// Verify a WebAuthn authentication assertion (WebAuthn Level 2 §7.2).
///
/// Checks credential ID match, `clientDataJSON`, RP ID hash, UP/UV flags,
/// cryptographic signature over `authData || SHA-256(clientDataJSON)` via
/// `aws-lc-rs`, and monotonic `signCount` rollback detection.
pub fn verify_authentication(
    rp: &RelyingParty,
    expected_challenge: &str,
    require_user_verification: bool,
    credential: &WebAuthnCredential,
    response: &AuthenticationResponse,
) -> Result<VerifiedAuthentication, WebAuthnError> {
    let claimed_id = decode_b64_bounded("id", &response.id)?;
    if claimed_id != credential.credential_id {
        return Err(WebAuthnError::CredentialIdMismatch);
    }

    let (raw_client_data, client_data) = parse_client_data_json(&response.client_data_json)?;
    verify_client_data(&client_data, "webauthn.get", expected_challenge, rp)?;

    let auth_data_bytes = decode_b64_bounded("authenticatorData", &response.authenticator_data)?;
    let auth_data = parse_authenticator_data(&auth_data_bytes)?;

    let expected_rp_hash = rp.rp_id_hash();
    let rp_hash_eq: bool = auth_data.rp_id_hash.ct_eq(&expected_rp_hash).into();
    if !rp_hash_eq {
        return Err(WebAuthnError::RpIdHashMismatch);
    }
    if !auth_data.user_present() {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if require_user_verification && !auth_data.user_verified() {
        return Err(WebAuthnError::UserVerificationRequired);
    }

    let cose_key = CosePublicKey::from_cbor(&credential.public_key_cose)?;
    if cose_key.algorithm() != credential.algorithm {
        return Err(WebAuthnError::InvalidCoseKey(
            "stored COSE key algorithm disagrees with credential metadata".into(),
        ));
    }

    let sig_bytes = decode_b64_bounded("signature", &response.signature)?;
    let client_data_hash = Sha256::digest(&raw_client_data);
    let mut signed_data = Vec::with_capacity(auth_data_bytes.len() + 32);
    signed_data.extend_from_slice(&auth_data_bytes);
    signed_data.extend_from_slice(&client_data_hash);

    // Verify signature BEFORE signCount check so unauthenticated callers
    // cannot forge clone-detection alerts.
    cose_key.verify(&signed_data, &sig_bytes)?;

    // WebAuthn L2 §7.2 step 21: signCount rollback / cloning check.
    if (auth_data.sign_count > 0 || credential.sign_count > 0)
        && auth_data.sign_count <= credential.sign_count
    {
        return Err(WebAuthnError::SignCountRollback {
            stored: credential.sign_count,
            received: auth_data.sign_count,
        });
    }

    Ok(VerifiedAuthentication {
        new_sign_count: auth_data.sign_count,
        user_verified: auth_data.user_verified(),
        backup_eligible: auth_data.backup_eligible(),
        backup_state: auth_data.backup_state(),
    })
}

fn decode_b64_bounded(field: &'static str, encoded: &str) -> Result<Vec<u8>, WebAuthnError> {
    if encoded.len() > MAX_WEBAUTHN_PAYLOAD_BYTES * 2 {
        return Err(WebAuthnError::PayloadTooLarge);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|_| WebAuthnError::InvalidBase64(field))?;
    if decoded.len() > MAX_WEBAUTHN_PAYLOAD_BYTES {
        return Err(WebAuthnError::PayloadTooLarge);
    }
    Ok(decoded)
}

// ── domain records & storage port ────────────────────────────────────────

/// A registered WebAuthn credential / passkey belonging to an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub id: Uuid,
    pub account_id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: CoseAlgorithm,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub label: String,
    /// Whether it signs in without a password. Every one registered here does;
    /// a security key that was only a second factor elsewhere does not.
    pub passwordless: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Whether `handle`, the `userHandle` of an assertion, is of `account_id`: its
/// 16 bytes, as registered here, or its text, as Keycloak registers them.
pub fn is_handle_of(handle: &[u8], account_id: Uuid) -> bool {
    handle == account_id.as_bytes() || handle == account_id.to_string().as_bytes()
}

/// Input to [`WebAuthnStore::create_credential`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewWebAuthnCredential {
    pub account_id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: CoseAlgorithm,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub label: String,
    /// Whether it signs in without a password. Every one registered here does;
    /// a security key that was only a second factor elsewhere does not.
    pub passwordless: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// A short-lived, single-use WebAuthn registration or authentication challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnChallenge {
    pub id: Uuid,
    pub challenge: String,
    pub kind: WebAuthnChallengeKind,
    pub account_id: Option<Uuid>,
    pub org_id: Option<Uuid>,
    pub require_user_verification: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Storage port for WebAuthn passkeys and single-use ceremony challenges.
#[async_trait]
pub trait WebAuthnStore: Send + Sync {
    /// Persist a new single-use challenge expiring `ttl` from now.
    async fn create_challenge(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        account_id: Option<Uuid>,
        org_id: Option<Uuid>,
        require_user_verification: bool,
        ttl: Duration,
    ) -> Result<WebAuthnChallenge, Error>;

    /// Atomically consume an open (unconsumed, unexpired) challenge by its ID
    /// and expected `kind`. Returns `None` if unknown, wrong kind, expired, or
    /// already consumed. Guaranteed single-use under concurrency.
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error>;

    /// Atomically consume an open challenge by its base64url challenge value
    /// (matched via [`hash_challenge`]) and expected `kind`.
    async fn consume_challenge_by_value(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error>;

    /// Housekeeping: delete challenges that expired before `before`.
    async fn purge_expired_challenges(&self, before: DateTime<Utc>) -> Result<u64, Error>;

    /// Persist a verified passkey credential. Fails with a validation error if
    /// `credential_id` is already registered.
    async fn create_credential(
        &self,
        credential: NewWebAuthnCredential,
    ) -> Result<WebAuthnCredential, Error>;

    /// Look up a credential by its internal UUID.
    async fn get_credential_by_id(&self, id: Uuid) -> Result<Option<WebAuthnCredential>, Error>;

    /// Look up a credential by the authenticator's raw `credential_id` bytes.
    async fn get_credential_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, Error>;

    /// List all credentials registered for `account_id`, oldest first.
    async fn list_credentials_for_account(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<WebAuthnCredential>, Error>;

    /// Atomically advance `sign_count` (enforcing monotonic progression except
    /// `0 -> 0`), update backup flags, and stamp `last_used_at`. Returns
    /// `Ok(false)` if the credential does not exist or a concurrent assertion
    /// already advanced `sign_count` to `>= new_sign_count`.
    async fn update_credential_usage(
        &self,
        id: Uuid,
        new_sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
        used_at: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Delete one credential belonging to `account_id`. Returns `true` if a
    /// row was deleted, `false` if no matching credential exists for that
    /// account. Deleting one ends the account's sign-ins in progress in the
    /// same step ([`crate::session::SessionStore::end_sign_ins`]).
    async fn delete_credential(&self, account_id: Uuid, id: Uuid) -> Result<bool, Error>;
}

// ── minimal pure-Rust RFC 8949 CBOR codec ────────────────────────────────

/// Minimal, bounds-checked, zero-unsafe RFC 8949 CBOR decoder (and encoder for
/// COSE keys / test fixtures) covering every CBOR construct used by WebAuthn
/// `attestationObject`, `COSE_Key`, and authenticator extensions.
pub mod cbor {
    use super::{WebAuthnError, MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

    /// A decoded CBOR data item.
    #[derive(Clone, Debug, PartialEq)]
    pub enum CborValue {
        Integer(i128),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<CborValue>),
        Map(Vec<(CborValue, CborValue)>),
        Bool(bool),
        Null,
        Float(f64),
    }

    impl CborValue {
        pub fn as_i64(&self) -> Option<i64> {
            match self {
                CborValue::Integer(n) => i64::try_from(*n).ok(),
                _ => None,
            }
        }

        pub fn as_bytes(&self) -> Option<&[u8]> {
            match self {
                CborValue::Bytes(b) => Some(b),
                _ => None,
            }
        }

        pub fn as_str(&self) -> Option<&str> {
            match self {
                CborValue::Text(s) => Some(s),
                _ => None,
            }
        }

        pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
            match self {
                CborValue::Map(m) => Some(m),
                _ => None,
            }
        }
    }

    /// Decode a single CBOR item from the start of `input`, returning the value
    /// and the unconsumed suffix.
    pub fn decode_prefix(input: &[u8]) -> Result<(CborValue, &[u8]), WebAuthnError> {
        decode_item(input, 0)
    }

    /// Decode a single CBOR item and fail if any trailing bytes remain.
    pub fn decode_exact(input: &[u8]) -> Result<CborValue, WebAuthnError> {
        let (val, rest) = decode_item(input, 0)?;
        if !rest.is_empty() {
            return Err(WebAuthnError::InvalidCbor(
                "unexpected trailing bytes".into(),
            ));
        }
        Ok(val)
    }

    fn decode_item(input: &[u8], depth: usize) -> Result<(CborValue, &[u8]), WebAuthnError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(WebAuthnError::InvalidCbor(
                "maximum nesting depth exceeded".into(),
            ));
        }
        let (&initial, rest) = input
            .split_first()
            .ok_or_else(|| WebAuthnError::InvalidCbor("unexpected end of input".into()))?;
        let major = initial >> 5;
        let ai = initial & 0x1f;

        match major {
            // Major type 0: unsigned integer
            0 => {
                let (val, rest) = read_arg(ai, rest)?;
                Ok((CborValue::Integer(i128::from(val)), rest))
            }
            // Major type 1: negative integer (-1 - n)
            1 => {
                let (val, rest) = read_arg(ai, rest)?;
                Ok((CborValue::Integer(-1 - i128::from(val)), rest))
            }
            // Major type 2: byte string
            2 => {
                if ai == 31 {
                    return Err(WebAuthnError::InvalidCbor(
                        "indefinite-length byte strings are not supported".into(),
                    ));
                }
                let (len, rest) = read_len(ai, rest)?;
                if rest.len() < len {
                    return Err(WebAuthnError::InvalidCbor("truncated byte string".into()));
                }
                Ok((CborValue::Bytes(rest[..len].to_vec()), &rest[len..]))
            }
            // Major type 3: UTF-8 text string
            3 => {
                if ai == 31 {
                    return Err(WebAuthnError::InvalidCbor(
                        "indefinite-length text strings are not supported".into(),
                    ));
                }
                let (len, rest) = read_len(ai, rest)?;
                if rest.len() < len {
                    return Err(WebAuthnError::InvalidCbor("truncated text string".into()));
                }
                let text = std::str::from_utf8(&rest[..len])
                    .map_err(|_| WebAuthnError::InvalidCbor("invalid UTF-8 text string".into()))?
                    .to_string();
                Ok((CborValue::Text(text), &rest[len..]))
            }
            // Major type 4: array
            4 => {
                if ai == 31 {
                    return Err(WebAuthnError::InvalidCbor(
                        "indefinite-length arrays are not supported".into(),
                    ));
                }
                let (count, mut rest) = read_len(ai, rest)?;
                if count > MAX_CBOR_ITEMS {
                    return Err(WebAuthnError::InvalidCbor("CBOR array too large".into()));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let (item, next) = decode_item(rest, depth + 1)?;
                    items.push(item);
                    rest = next;
                }
                Ok((CborValue::Array(items), rest))
            }
            // Major type 5: map
            5 => {
                if ai == 31 {
                    return Err(WebAuthnError::InvalidCbor(
                        "indefinite-length maps are not supported".into(),
                    ));
                }
                let (count, mut rest) = read_len(ai, rest)?;
                if count > MAX_CBOR_ITEMS {
                    return Err(WebAuthnError::InvalidCbor("CBOR map too large".into()));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let (k, next) = decode_item(rest, depth + 1)?;
                    let (v, next) = decode_item(next, depth + 1)?;
                    entries.push((k, v));
                    rest = next;
                }
                Ok((CborValue::Map(entries), rest))
            }
            // Major type 6: semantic tag (unwrap tagged value)
            6 => {
                let (_tag, rest) = read_arg(ai, rest)?;
                decode_item(rest, depth + 1)
            }
            // Major type 7: simple values & floats
            7 => match ai {
                20 => Ok((CborValue::Bool(false), rest)),
                21 => Ok((CborValue::Bool(true), rest)),
                22 | 23 => Ok((CborValue::Null, rest)),
                24 => {
                    let (&_simple, rest) = rest
                        .split_first()
                        .ok_or_else(|| WebAuthnError::InvalidCbor("truncated simple".into()))?;
                    Ok((CborValue::Null, rest))
                }
                25 => {
                    if rest.len() < 2 {
                        return Err(WebAuthnError::InvalidCbor("truncated f16".into()));
                    }
                    Ok((CborValue::Float(0.0), &rest[2..]))
                }
                26 => {
                    if rest.len() < 4 {
                        return Err(WebAuthnError::InvalidCbor("truncated f32".into()));
                    }
                    let bits = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                    Ok((
                        CborValue::Float(f64::from(f32::from_bits(bits))),
                        &rest[4..],
                    ))
                }
                27 => {
                    if rest.len() < 8 {
                        return Err(WebAuthnError::InvalidCbor("truncated f64".into()));
                    }
                    let bits = u64::from_be_bytes([
                        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                    ]);
                    Ok((CborValue::Float(f64::from_bits(bits)), &rest[8..]))
                }
                other => Err(WebAuthnError::InvalidCbor(format!(
                    "unsupported simple value {other}"
                ))),
            },
            _ => unreachable!(),
        }
    }

    fn read_arg(ai: u8, input: &[u8]) -> Result<(u64, &[u8]), WebAuthnError> {
        match ai {
            0..=23 => Ok((u64::from(ai), input)),
            24 => {
                let (&b, rest) = input
                    .split_first()
                    .ok_or_else(|| WebAuthnError::InvalidCbor("truncated u8 arg".into()))?;
                Ok((u64::from(b), rest))
            }
            25 => {
                if input.len() < 2 {
                    return Err(WebAuthnError::InvalidCbor("truncated u16 arg".into()));
                }
                Ok((
                    u64::from(u16::from_be_bytes([input[0], input[1]])),
                    &input[2..],
                ))
            }
            26 => {
                if input.len() < 4 {
                    return Err(WebAuthnError::InvalidCbor("truncated u32 arg".into()));
                }
                Ok((
                    u64::from(u32::from_be_bytes([input[0], input[1], input[2], input[3]])),
                    &input[4..],
                ))
            }
            27 => {
                if input.len() < 8 {
                    return Err(WebAuthnError::InvalidCbor("truncated u64 arg".into()));
                }
                Ok((
                    u64::from_be_bytes([
                        input[0], input[1], input[2], input[3], input[4], input[5], input[6],
                        input[7],
                    ]),
                    &input[8..],
                ))
            }
            other => Err(WebAuthnError::InvalidCbor(format!(
                "invalid additional info {other}"
            ))),
        }
    }

    fn read_len(ai: u8, input: &[u8]) -> Result<(usize, &[u8]), WebAuthnError> {
        let (n, rest) = read_arg(ai, input)?;
        let len = usize::try_from(n)
            .map_err(|_| WebAuthnError::InvalidCbor("length overflows usize".into()))?;
        Ok((len, rest))
    }

    /// Encode a CBOR value (canonical big-endian integer widths).
    pub fn encode(value: &CborValue) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_into(value, &mut buf);
        buf
    }

    fn write_type_and_arg(major: u8, arg: u64, buf: &mut Vec<u8>) {
        let m = major << 5;
        if arg <= 23 {
            buf.push(m | (arg as u8));
        } else if arg <= u64::from(u8::MAX) {
            buf.push(m | 24);
            buf.push(arg as u8);
        } else if arg <= u64::from(u16::MAX) {
            buf.push(m | 25);
            buf.extend_from_slice(&(arg as u16).to_be_bytes());
        } else if arg <= u64::from(u32::MAX) {
            buf.push(m | 26);
            buf.extend_from_slice(&(arg as u32).to_be_bytes());
        } else {
            buf.push(m | 27);
            buf.extend_from_slice(&arg.to_be_bytes());
        }
    }

    fn encode_into(value: &CborValue, buf: &mut Vec<u8>) {
        match value {
            CborValue::Integer(n) => {
                if *n >= 0 {
                    write_type_and_arg(0, *n as u64, buf);
                } else {
                    write_type_and_arg(1, (-1 - *n) as u64, buf);
                }
            }
            CborValue::Bytes(b) => {
                write_type_and_arg(2, b.len() as u64, buf);
                buf.extend_from_slice(b);
            }
            CborValue::Text(s) => {
                write_type_and_arg(3, s.len() as u64, buf);
                buf.extend_from_slice(s.as_bytes());
            }
            CborValue::Array(items) => {
                write_type_and_arg(4, items.len() as u64, buf);
                for item in items {
                    encode_into(item, buf);
                }
            }
            CborValue::Map(entries) => {
                write_type_and_arg(5, entries.len() as u64, buf);
                for (k, v) in entries {
                    encode_into(k, buf);
                    encode_into(v, buf);
                }
            }
            CborValue::Bool(false) => buf.push(0xf4),
            CborValue::Bool(true) => buf.push(0xf5),
            CborValue::Null => buf.push(0xf6),
            CborValue::Float(f) => {
                buf.push(0xfb);
                buf.extend_from_slice(&f.to_bits().to_be_bytes());
            }
        }
    }
}

/// Encode a [`CosePublicKey`] into canonical CBOR bytes. Useful for fixtures
/// and virtual authenticators in tests.
pub fn encode_cose_public_key(key: &CosePublicKey) -> Vec<u8> {
    use cbor::CborValue;
    let entries = match key {
        CosePublicKey::Es256 { x, y } => vec![
            (CborValue::Integer(1), CborValue::Integer(2)),
            (CborValue::Integer(3), CborValue::Integer(-7)),
            (CborValue::Integer(-1), CborValue::Integer(1)),
            (CborValue::Integer(-2), CborValue::Bytes(x.to_vec())),
            (CborValue::Integer(-3), CborValue::Bytes(y.to_vec())),
        ],
        CosePublicKey::Ed25519 { x } => vec![
            (CborValue::Integer(1), CborValue::Integer(1)),
            (CborValue::Integer(3), CborValue::Integer(-8)),
            (CborValue::Integer(-1), CborValue::Integer(6)),
            (CborValue::Integer(-2), CborValue::Bytes(x.to_vec())),
        ],
        CosePublicKey::Rs256 { n, e } => vec![
            (CborValue::Integer(1), CborValue::Integer(3)),
            (CborValue::Integer(3), CborValue::Integer(-257)),
            (CborValue::Integer(-1), CborValue::Bytes(n.clone())),
            (CborValue::Integer(-2), CborValue::Bytes(e.clone())),
        ],
    };
    cbor::encode(&CborValue::Map(entries))
}

/// Unused-import guard for `BTreeMap` if extensions parsing expands later.
#[allow(dead_code)]
fn _cose_map_placeholder() -> BTreeMap<i64, Vec<u8>> {
    BTreeMap::new()
}

// ── unit tests (deterministic virtual authenticator) ─────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
    use aws_lc_rs::signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
        RSA_PKCS1_SHA256,
    };

    enum VirtualKey {
        Es256(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
        Rs256(RsaKeyPair),
    }

    struct VirtualAuthenticator {
        credential_id: Vec<u8>,
        aaguid: [u8; 16],
        key: VirtualKey,
        sign_count: u32,
        rp_id: String,
        origin: String,
    }

    impl VirtualAuthenticator {
        fn new(alg: CoseAlgorithm, rp_id: &str, origin: &str) -> Self {
            let rng = SystemRandom::new();
            let key = match alg {
                CoseAlgorithm::Es256 => {
                    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                        .expect("es256 keygen");
                    VirtualKey::Es256(
                        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref())
                            .expect("es256 parse"),
                    )
                }
                CoseAlgorithm::EdDsa => {
                    let der = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 keygen");
                    VirtualKey::Ed25519(
                        Ed25519KeyPair::from_pkcs8(der.as_ref()).expect("ed25519 parse"),
                    )
                }
                CoseAlgorithm::Rs256 => {
                    let secret =
                        PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("rsa keygen");
                    let der = secret.as_der().expect("rsa der");
                    VirtualKey::Rs256(RsaKeyPair::from_pkcs8(der.as_ref()).expect("rsa parse"))
                }
            };
            let mut credential_id = vec![0u8; 32];
            OsRng.fill_bytes(&mut credential_id);
            VirtualAuthenticator {
                credential_id,
                aaguid: [0x11; 16],
                key,
                sign_count: 0,
                rp_id: rp_id.to_string(),
                origin: origin.to_string(),
            }
        }

        fn cose_public_key(&self) -> CosePublicKey {
            match &self.key {
                VirtualKey::Es256(pair) => {
                    let pt = pair.public_key().as_ref();
                    assert_eq!(pt.len(), 65);
                    assert_eq!(pt[0], 0x04);
                    CosePublicKey::Es256 {
                        x: pt[1..33].try_into().unwrap(),
                        y: pt[33..65].try_into().unwrap(),
                    }
                }
                VirtualKey::Ed25519(pair) => CosePublicKey::Ed25519 {
                    x: pair.public_key().as_ref().try_into().unwrap(),
                },
                VirtualKey::Rs256(pair) => {
                    let pk = pair.public_key();
                    CosePublicKey::Rs256 {
                        n: pk.modulus().big_endian_without_leading_zero().to_vec(),
                        e: pk.exponent().big_endian_without_leading_zero().to_vec(),
                    }
                }
            }
        }

        fn sign(&self, data: &[u8]) -> Vec<u8> {
            let rng = SystemRandom::new();
            match &self.key {
                VirtualKey::Es256(pair) => pair.sign(&rng, data).unwrap().as_ref().to_vec(),
                VirtualKey::Ed25519(pair) => pair.sign(data).as_ref().to_vec(),
                VirtualKey::Rs256(pair) => {
                    let mut sig = vec![0u8; pair.public_modulus_len()];
                    pair.sign(&RSA_PKCS1_SHA256, &rng, data, &mut sig).unwrap();
                    sig
                }
            }
        }

        fn register(&self, challenge: &str, flags: u8) -> RegistrationResponse {
            self.register_with_overrides(challenge, flags, &self.rp_id, &self.origin, None)
        }

        fn register_with_overrides(
            &self,
            challenge: &str,
            flags: u8,
            rp_id: &str,
            origin: &str,
            cross_origin: Option<bool>,
        ) -> RegistrationResponse {
            let mut client_data = serde_json::json!({
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": origin,
            });
            if let Some(co) = cross_origin {
                client_data["crossOrigin"] = serde_json::json!(co);
            }
            let client_data_bytes = serde_json::to_vec(&client_data).unwrap();

            let cose_bytes = encode_cose_public_key(&self.cose_public_key());
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
            auth_data.push(flags);
            auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
            if (flags & FLAG_ATTESTED_CREDENTIAL_DATA) != 0 {
                auth_data.extend_from_slice(&self.aaguid);
                auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
                auth_data.extend_from_slice(&self.credential_id);
                auth_data.extend_from_slice(&cose_bytes);
            }

            let att_obj = cbor::encode(&cbor::CborValue::Map(vec![
                (
                    cbor::CborValue::Text("fmt".into()),
                    cbor::CborValue::Text("none".into()),
                ),
                (
                    cbor::CborValue::Text("attStmt".into()),
                    cbor::CborValue::Map(vec![]),
                ),
                (
                    cbor::CborValue::Text("authData".into()),
                    cbor::CborValue::Bytes(auth_data),
                ),
            ]));

            RegistrationResponse {
                id: Some(URL_SAFE_NO_PAD.encode(&self.credential_id)),
                client_data_json: URL_SAFE_NO_PAD.encode(client_data_bytes),
                attestation_object: URL_SAFE_NO_PAD.encode(att_obj),
                transports: vec!["internal".into(), "hybrid".into()],
            }
        }

        fn assert_login(
            &mut self,
            challenge: &str,
            flags: u8,
            increment: u32,
        ) -> AuthenticationResponse {
            self.sign_count = self.sign_count.wrapping_add(increment);
            self.assert_with_overrides(
                challenge,
                flags,
                &self.rp_id.clone(),
                &self.origin.clone(),
                self.sign_count,
            )
        }

        fn assert_with_overrides(
            &self,
            challenge: &str,
            flags: u8,
            rp_id: &str,
            origin: &str,
            sign_count: u32,
        ) -> AuthenticationResponse {
            let client_data = serde_json::json!({
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": origin,
            });
            let client_data_bytes = serde_json::to_vec(&client_data).unwrap();
            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
            auth_data.push(flags);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());

            let mut signed = Vec::with_capacity(auth_data.len() + 32);
            signed.extend_from_slice(&auth_data);
            signed.extend_from_slice(&Sha256::digest(&client_data_bytes));
            let sig = self.sign(&signed);

            AuthenticationResponse {
                id: URL_SAFE_NO_PAD.encode(&self.credential_id),
                client_data_json: URL_SAFE_NO_PAD.encode(client_data_bytes),
                authenticator_data: URL_SAFE_NO_PAD.encode(auth_data),
                signature: URL_SAFE_NO_PAD.encode(sig),
                user_handle: None,
            }
        }
    }

    fn test_rp() -> RelyingParty {
        RelyingParty::from_base_url("https://auth.example.com", None, "Hekatekey", &[]).unwrap()
    }

    fn stored_from_verified(account_id: Uuid, reg: &VerifiedRegistration) -> WebAuthnCredential {
        WebAuthnCredential {
            id: Uuid::now_v7(),
            account_id,
            credential_id: reg.credential_id.clone(),
            public_key_cose: reg.public_key_cose.clone(),
            algorithm: reg.algorithm,
            sign_count: reg.sign_count,
            transports: reg.transports.clone(),
            label: "Test key".into(),
            passwordless: true,
            backup_eligible: reg.backup_eligible,
            backup_state: reg.backup_state,
            created_at: Utc::now(),
            last_used_at: None,
        }
    }

    #[test]
    fn es256_ed25519_and_rs256_register_and_authenticate_end_to_end() {
        let rp = test_rp();
        let account_id = Uuid::now_v7();

        for alg in CoseAlgorithm::ALL {
            let mut authn =
                VirtualAuthenticator::new(alg, "auth.example.com", "https://auth.example.com");
            let reg_challenge = generate_challenge();
            let reg_opts = build_registration_options(
                &rp,
                account_id,
                "alice@example.com",
                Some("Alice"),
                &reg_challenge,
                &[],
                true,
                true,
                Duration::minutes(5),
            );
            assert_eq!(reg_opts.rp.id, "auth.example.com");
            assert_eq!(reg_opts.challenge, reg_challenge);

            let reg_resp = authn.register(
                &reg_challenge,
                FLAG_USER_PRESENT
                    | FLAG_USER_VERIFIED
                    | FLAG_BACKUP_ELIGIBLE
                    | FLAG_ATTESTED_CREDENTIAL_DATA,
            );
            let verified_reg = verify_registration(&rp, &reg_challenge, true, &reg_resp)
                .unwrap_or_else(|e| panic!("{alg} registration failed: {e}"));
            assert_eq!(verified_reg.algorithm, alg);
            assert!(verified_reg.user_verified);
            assert!(verified_reg.backup_eligible);
            assert!(!verified_reg.backup_state);

            let mut cred = stored_from_verified(account_id, &verified_reg);

            // First assertion (signCount 0 -> 1)
            let login_challenge = generate_challenge();
            let req_opts = build_authentication_options(
                &rp,
                &login_challenge,
                &[],
                true,
                Duration::minutes(5),
            );
            assert!(req_opts.allow_credentials.is_empty());

            let assertion =
                authn.assert_login(&login_challenge, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, 1);
            let verified_auth =
                verify_authentication(&rp, &login_challenge, true, &cred, &assertion)
                    .unwrap_or_else(|e| panic!("{alg} authentication failed: {e}"));
            assert_eq!(verified_auth.new_sign_count, 1);
            assert!(verified_auth.user_verified);
            cred.sign_count = verified_auth.new_sign_count;

            // Second assertion (signCount 1 -> 2)
            let login_challenge_2 = generate_challenge();
            let assertion_2 = authn.assert_login(
                &login_challenge_2,
                FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
                1,
            );
            let verified_auth_2 =
                verify_authentication(&rp, &login_challenge_2, true, &cred, &assertion_2)
                    .unwrap_or_else(|e| panic!("{alg} second authentication failed: {e}"));
            assert_eq!(verified_auth_2.new_sign_count, 2);
        }
    }

    #[test]
    fn synced_passkey_zero_sign_count_is_accepted() {
        let rp = test_rp();
        let mut authn = VirtualAuthenticator::new(
            CoseAlgorithm::Es256,
            "auth.example.com",
            "https://auth.example.com",
        );
        let reg_ch = generate_challenge();
        let reg_resp = authn.register(
            &reg_ch,
            FLAG_USER_PRESENT
                | FLAG_USER_VERIFIED
                | FLAG_BACKUP_ELIGIBLE
                | FLAG_BACKUP_STATE
                | FLAG_ATTESTED_CREDENTIAL_DATA,
        );
        let reg = verify_registration(&rp, &reg_ch, true, &reg_resp).unwrap();
        let cred = stored_from_verified(Uuid::now_v7(), &reg);
        assert_eq!(cred.sign_count, 0);

        let login_ch = generate_challenge();
        let assertion = authn.assert_login(&login_ch, FLAG_USER_PRESENT | FLAG_USER_VERIFIED, 0);
        let verified = verify_authentication(&rp, &login_ch, true, &cred, &assertion).unwrap();
        assert_eq!(verified.new_sign_count, 0);
    }

    #[test]
    fn rejects_wrong_origin_and_cross_origin() {
        let rp = test_rp();
        let authn = VirtualAuthenticator::new(
            CoseAlgorithm::Es256,
            "auth.example.com",
            "https://evil.example.com",
        );
        let ch = generate_challenge();
        let resp = authn.register(&ch, FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA);
        assert!(matches!(
            verify_registration(&rp, &ch, false, &resp),
            Err(WebAuthnError::OriginMismatch { .. })
        ));

        let cross = authn.register_with_overrides(
            &ch,
            FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA,
            "auth.example.com",
            "https://auth.example.com",
            Some(true),
        );
        assert_eq!(
            verify_registration(&rp, &ch, false, &cross),
            Err(WebAuthnError::CrossOriginNotAllowed)
        );
    }

    #[test]
    fn rejects_wrong_rp_id_hash_on_registration_and_authentication() {
        let rp = test_rp();
        let authn = VirtualAuthenticator::new(
            CoseAlgorithm::Es256,
            "auth.example.com",
            "https://auth.example.com",
        );
        let ch = generate_challenge();
        let bad_reg = authn.register_with_overrides(
            &ch,
            FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA,
            "other.example.com",
            "https://auth.example.com",
            None,
        );
        assert_eq!(
            verify_registration(&rp, &ch, false, &bad_reg),
            Err(WebAuthnError::RpIdHashMismatch)
        );

        let good_reg = authn.register(&ch, FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA);
        let verified = verify_registration(&rp, &ch, false, &good_reg).unwrap();
        let cred = stored_from_verified(Uuid::now_v7(), &verified);

        let login_ch = generate_challenge();
        let bad_auth = authn.assert_with_overrides(
            &login_ch,
            FLAG_USER_PRESENT,
            "other.example.com",
            "https://auth.example.com",
            1,
        );
        assert_eq!(
            verify_authentication(&rp, &login_ch, false, &cred, &bad_auth),
            Err(WebAuthnError::RpIdHashMismatch)
        );
    }

    #[test]
    fn rejects_challenge_mismatch_and_replay() {
        let rp = test_rp();
        let mut authn = VirtualAuthenticator::new(
            CoseAlgorithm::EdDsa,
            "auth.example.com",
            "https://auth.example.com",
        );
        let ch1 = generate_challenge();
        let ch2 = generate_challenge();
        let reg = verify_registration(
            &rp,
            &ch1,
            false,
            &authn.register(&ch1, FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA),
        )
        .unwrap();
        let cred = stored_from_verified(Uuid::now_v7(), &reg);

        // Assertion signed for ch1 must fail when server expects ch2.
        let assertion = authn.assert_login(&ch1, FLAG_USER_PRESENT, 1);
        assert_eq!(
            verify_authentication(&rp, &ch2, false, &cred, &assertion),
            Err(WebAuthnError::ChallengeMismatch)
        );
    }

    #[test]
    fn rejects_sign_count_rollback_and_equal_nonzero_counter() {
        let rp = test_rp();
        let authn = VirtualAuthenticator::new(
            CoseAlgorithm::Es256,
            "auth.example.com",
            "https://auth.example.com",
        );
        let ch = generate_challenge();
        let reg = verify_registration(
            &rp,
            &ch,
            false,
            &authn.register(&ch, FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA),
        )
        .unwrap();
        let mut cred = stored_from_verified(Uuid::now_v7(), &reg);
        cred.sign_count = 10;

        // Equal counter (10 == 10) -> cloning/replay!
        let login_ch = generate_challenge();
        let eq_assertion = authn.assert_with_overrides(
            &login_ch,
            FLAG_USER_PRESENT,
            "auth.example.com",
            "https://auth.example.com",
            10,
        );
        assert_eq!(
            verify_authentication(&rp, &login_ch, false, &cred, &eq_assertion),
            Err(WebAuthnError::SignCountRollback {
                stored: 10,
                received: 10,
            })
        );

        // Lower counter (5 < 10) -> rollback!
        let lower_assertion = authn.assert_with_overrides(
            &login_ch,
            FLAG_USER_PRESENT,
            "auth.example.com",
            "https://auth.example.com",
            5,
        );
        assert_eq!(
            verify_authentication(&rp, &login_ch, false, &cred, &lower_assertion),
            Err(WebAuthnError::SignCountRollback {
                stored: 10,
                received: 5,
            })
        );

        // Lower counter of 0 when stored is 10 -> rollback!
        let zero_assertion = authn.assert_with_overrides(
            &login_ch,
            FLAG_USER_PRESENT,
            "auth.example.com",
            "https://auth.example.com",
            0,
        );
        assert_eq!(
            verify_authentication(&rp, &login_ch, false, &cred, &zero_assertion),
            Err(WebAuthnError::SignCountRollback {
                stored: 10,
                received: 0,
            })
        );
    }

    #[test]
    fn rejects_tampered_signature_and_missing_flags() {
        let rp = test_rp();
        let mut authn = VirtualAuthenticator::new(
            CoseAlgorithm::Es256,
            "auth.example.com",
            "https://auth.example.com",
        );
        let ch = generate_challenge();
        // Missing UP flag
        let no_up = authn.register(&ch, FLAG_ATTESTED_CREDENTIAL_DATA);
        assert_eq!(
            verify_registration(&rp, &ch, false, &no_up),
            Err(WebAuthnError::UserPresenceRequired)
        );
        // Missing UV flag when required
        let no_uv = authn.register(&ch, FLAG_USER_PRESENT | FLAG_ATTESTED_CREDENTIAL_DATA);
        assert_eq!(
            verify_registration(&rp, &ch, true, &no_uv),
            Err(WebAuthnError::UserVerificationRequired)
        );

        let reg = verify_registration(&rp, &ch, false, &no_uv).unwrap();
        let cred = stored_from_verified(Uuid::now_v7(), &reg);

        let login_ch = generate_challenge();
        let mut assertion = authn.assert_login(&login_ch, FLAG_USER_PRESENT, 1);
        // UV required fails when only UP set
        assert_eq!(
            verify_authentication(&rp, &login_ch, true, &cred, &assertion),
            Err(WebAuthnError::UserVerificationRequired)
        );
        // Flip a byte in the signature -> InvalidSignature
        let mut sig_bytes = URL_SAFE_NO_PAD.decode(&assertion.signature).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0xff;
        assertion.signature = URL_SAFE_NO_PAD.encode(sig_bytes);
        assert_eq!(
            verify_authentication(&rp, &login_ch, false, &cred, &assertion),
            Err(WebAuthnError::InvalidSignature)
        );
    }

    #[test]
    fn relying_party_from_base_url_validates_rp_id_suffix_and_origins() {
        let rp = RelyingParty::from_base_url(
            "https://auth.example.com/idp",
            Some("example.com"),
            "Acme",
            &["https://app.example.com".to_string()],
        )
        .unwrap();
        assert_eq!(rp.rp_id, "example.com");
        assert_eq!(
            rp.allowed_origins,
            vec!["https://auth.example.com", "https://app.example.com"]
        );

        // Unrelated RP ID is refused.
        assert!(RelyingParty::from_base_url(
            "https://auth.example.com",
            Some("other.org"),
            "Acme",
            &[]
        )
        .is_err());

        // Loopback with port works cleanly for local dev/tests.
        let local =
            RelyingParty::from_base_url("http://127.0.0.1:54321", None, "Dev", &[]).unwrap();
        assert_eq!(local.rp_id, "127.0.0.1");
        assert_eq!(local.allowed_origins, vec!["http://127.0.0.1:54321"]);
    }

    #[test]
    fn cbor_decoder_rejects_deep_nesting_and_trailing_bytes() {
        // 32 nested 1-element arrays exceeds MAX_CBOR_DEPTH (16)
        let mut deep = vec![0x81u8; 32];
        deep.push(0x00);
        assert!(matches!(
            cbor::decode_exact(&deep),
            Err(WebAuthnError::InvalidCbor(_))
        ));

        // Trailing bytes after a valid integer
        assert!(matches!(
            cbor::decode_exact(&[0x01, 0x02]),
            Err(WebAuthnError::InvalidCbor(_))
        ));
    }
}
