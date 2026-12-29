//! Access-token signing keys: what they are, how their private half is kept
//! encrypted at rest, how they rotate, and the [`TokenSigner`] seam a
//! hardware-backed signer plugs into.
//!
//! [`SigningKey`] is the record (metadata plus the PUBLIC half, never the
//! private one); [`SigningKeyStore`] is the trait boundary a host implements
//! over its own storage (`hekatekey-postgres`'s `PgSigningKeyStore`
//! is the reference implementation); [`TokenSigner`] is what
//! [`crate::token::mint_access_token`] actually calls, so the private key
//! never has to be visible to the minting code at all.
//!
//! # Algorithms
//!
//! ML-DSA-65 and ML-DSA-87 (NIST FIPS 204, `draft-ietf-jose-pqc-algorithms`,
//! signed and verified by aws-lc-rs), ES256 (ECDSA over P-256 with SHA-256,
//! RFC 7518 §3.4) and RS256 (RSASSA-PKCS1-v1_5 with SHA-256 and a 2048-bit
//! modulus, RFC 7518 §3.3). ML-DSA-65 is the default for access tokens and
//! ID tokens; the server crate decides per client (a relying party that
//! cannot verify ML-DSA registers ES256 or RS256). RS256 exists because OpenID Connect Core §15.1 makes it
//! mandatory for ID tokens and RFC 9068 §2.1 lists it among the algorithms a
//! JWT access-token issuer must support. PS256 (RSASSA-PSS with SHA-256,
//! RFC 7518 §3.5) is the RSA algorithm FAPI 2.0 §5.4.1 allows; it has an
//! RSA key of its own. One key per algorithm is active at a time; they
//! rotate independently and are published side by side, each JWK naming
//! its one `alg`.
//!
//! RSA private-key operations do NOT use the pure-Rust `rsa` crate, whose
//! signing has a published timing side channel (RUSTSEC-2023-0071): `rsa`
//! only GENERATES the key (a local, one-off operation) and exports it as
//! PKCS#8; signing and verification go through `ring`, whose RSA code is
//! constant-time and blinded. Verification refuses moduli under 2048 bits
//! (RFC 7518 §3.3).
//!
//! # The private half is encrypted at rest
//!
//! [`seal_private_key`]/[`open_private_key`] use envelope encryption: a
//! fresh random AES-256-GCM data key per signing key encrypts the 32-byte private
//! scalar, and that data key is itself encrypted ("wrapped") under a
//! deployment-wide key-encryption key ([`KeyEncryptionKey`]). Both
//! encryptions bind the key's `kid` as associated data, so ciphertext
//! copied from one row onto another fails to decrypt instead of silently
//! signing under the wrong `kid`.
//!
//! The key-encryption key itself is never stored in clear: the reference
//! server derives it from a root key that is kept sealed (see
//! [`crate::seal`]) and only exists in memory after an operator unseals the
//! process.
//!
//! **The private half is destroyed the moment a key stops being active.** A
//! key only signs while [`SigningKeyState::Active`]; once rotation demotes
//! it to `Retiring` it is only ever used to VERIFY, which needs nothing but
//! the public half. A store therefore clears the sealed private material at
//! that transition (see [`SigningKeyStore::rotate`]), which also means a
//! key-encryption-key rotation never has to re-encrypt anything but the
//! active key and the next one, if there is one.
//!
//! # Rotation
//!
//! `Next -> Active -> Retiring -> Retired`, one way, never back
//! ([`SigningKeyState::can_transition_to`]). Exactly one key is active at a
//! time and signs every new token. A rotation has two steps:
//!
//! 1. [`SigningKeyStore::publish_next`] puts the new key in the JWKS as
//!    `Next`. It signs nothing until `activate_after`
//!    ([`activation_delay`]): by then every key set cached without it has
//!    expired, so nobody meets a token whose `kid` they cannot find.
//! 2. [`SigningKeyStore::activate_next`] makes it active and demotes the
//!    previous key to retiring, with a `retire_after` far enough in the
//!    future ([`retirement_delay`]) that every token it ever signed has
//!    expired by then. Until that instant the retiring key stays in the
//!    JWKS. After it, it is retired: out of the JWKS, kept only as an audit
//!    record.
//!
//! [`SigningKeyStore::rotate`] does both at once, for a key that must not
//! sign any more. Verifiers with a cached key set then refuse the new tokens
//! until they fetch it again.
//!
//! # What this module is NOT
//!
//! Not a KMS/HSM integration. [`TokenSigner`] is the seam for one — an
//! implementation that forwards the signing input to a cloud KMS `Sign`
//! call and publishes the KMS key's public half — but none ships here:
//! [`LocalEs256Signer`] and [`LocalRs256Signer`] (in-process keys opened
//! from the store) are the only implementations. Not a scheduler either: a
//! host decides when to rotate, and calls
//! [`SigningKeyStore::activate_next`] regularly to finish what it started.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The JWS `alg` a key signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    /// ECDSA using P-256 and SHA-256 (RFC 7518 §3.4).
    #[serde(rename = "ES256")]
    Es256,
    /// RSASSA-PKCS1-v1_5 using SHA-256, 2048-bit keys (RFC 7518 §3.3).
    #[serde(rename = "RS256")]
    Rs256,
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256, 2048-bit keys (RFC
    /// 7518 §3.5) — what FAPI 2.0 §5.4.1 allows of RSA. Its own key, apart
    /// from the RS256 one.
    #[serde(rename = "PS256")]
    Ps256,
    /// Post-quantum ML-DSA-65 (NIST FIPS 204, security level 3;
    /// `draft-ietf-jose-pqc-algorithms`).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// Post-quantum ML-DSA-87 (NIST FIPS 204, security level 5;
    /// `draft-ietf-jose-pqc-algorithms`).
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl SigningAlgorithm {
    /// The JOSE spelling, as it appears in a JWS header and a JWK.
    pub fn as_str(self) -> &'static str {
        match self {
            SigningAlgorithm::Es256 => "ES256",
            SigningAlgorithm::Rs256 => "RS256",
            SigningAlgorithm::Ps256 => "PS256",
            SigningAlgorithm::MlDsa65 => "ML-DSA-65",
            SigningAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The length of a signature.
    pub fn signature_bytes(self) -> usize {
        match self {
            SigningAlgorithm::Es256 => 64,
            SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256 => 256,
            SigningAlgorithm::MlDsa65 => 3309,
            SigningAlgorithm::MlDsa87 => 4627,
        }
    }

    /// Every algorithm a key can be generated for, in publication order.
    pub const ALL: [SigningAlgorithm; 5] = [
        SigningAlgorithm::Es256,
        SigningAlgorithm::Rs256,
        SigningAlgorithm::Ps256,
        SigningAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87,
    ];

    /// Whether FAPI 2.0 (§5.4.1: PS256, ES256 or EdDSA) allows it for server-signed responses.
    pub fn is_fapi(self) -> bool {
        matches!(self, SigningAlgorithm::Es256 | SigningAlgorithm::Ps256)
    }

    /// Whether this algorithm is post-quantum (NIST FIPS 204).
    pub fn is_post_quantum(self) -> bool {
        matches!(self, SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87)
    }

    /// Whether its keys are RSA keys.
    pub fn is_rsa(self) -> bool {
        matches!(self, SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256)
    }

    /// Strict parse: anything but a supported algorithm's exact JOSE name
    /// is `None`. In particular `none`, `HS256` (the classic "verify an
    /// asymmetric token with the public key as an HMAC secret" confusion)
    /// and every lower-case variant are rejected — this is the verifier's
    /// algorithm allowlist.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ES256" => Some(SigningAlgorithm::Es256),
            "RS256" => Some(SigningAlgorithm::Rs256),
            "PS256" => Some(SigningAlgorithm::Ps256),
            "ML-DSA-65" => Some(SigningAlgorithm::MlDsa65),
            "ML-DSA-87" => Some(SigningAlgorithm::MlDsa87),
            _ => None,
        }
    }

    /// Algorithms this server will sign with. A realm, an organization and
    /// the deployment may choose only these. `parse` stays wider: it is the
    /// verifier allowlist for tokens already issued and for inbound signatures.
    pub fn parse_selectable(raw: &str) -> Option<Self> {
        Self::parse(raw).filter(|alg| alg.is_post_quantum())
    }
}

/// Where a key is in its life. See the module doc comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningKeyState {
    /// Published, but signs nothing before `activate_after`. At most one key
    /// per algorithm.
    Next,
    /// Signs every new token. Exactly one key is active at a time.
    Active,
    /// No longer signs; still published so tokens it signed keep verifying
    /// until `retire_after`.
    Retiring,
    /// Unpublished. Kept as an audit record only.
    Retired,
}

impl SigningKeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            SigningKeyState::Next => "next",
            SigningKeyState::Active => "active",
            SigningKeyState::Retiring => "retiring",
            SigningKeyState::Retired => "retired",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "next" => Some(SigningKeyState::Next),
            "active" => Some(SigningKeyState::Active),
            "retiring" => Some(SigningKeyState::Retiring),
            "retired" => Some(SigningKeyState::Retired),
            _ => None,
        }
    }

    /// The only legal moves: `Next -> Active -> Retiring -> Retired`, and
    /// `Next -> Retired` for a key replaced before it signed. A key never
    /// goes back to signing once demoted — reactivating one whose private
    /// half has been destroyed is impossible anyway, and reactivating one
    /// that has not would undo exactly the containment a rotation after a
    /// suspected compromise is for.
    pub fn can_transition_to(self, next: SigningKeyState) -> bool {
        matches!(
            (self, next),
            (SigningKeyState::Next, SigningKeyState::Active)
                | (SigningKeyState::Next, SigningKeyState::Retired)
                | (SigningKeyState::Active, SigningKeyState::Retiring)
                | (SigningKeyState::Retiring, SigningKeyState::Retired)
        )
    }
}

/// The public half of a key, in JWK form (RFC 7517; RFC 7518 §6.2 for EC,
/// §6.3 for RSA). Members that do not apply to the key type are absent,
/// never empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    /// RSA modulus, base64url of its minimal big-endian octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    /// RSA public exponent (`AQAB` for 65537).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    /// Post-quantum Algorithm Key Pair (`kty: "AKP"`) public key bytes, base64url.
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub akp_pub: Option<String>,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub use_: String,
}

/// The smallest RSA modulus accepted anywhere (RFC 7518 §3.3).
pub const MIN_RSA_BITS: usize = 2048;

impl Jwk {
    /// Rebuild the ES256 P-256 uncompressed SEC1 public point (`0x04 || x || y`).
    /// `None` when the JWK is not a valid P-256 public point.
    pub fn ec_p256_uncompressed_point(&self) -> Option<[u8; 65]> {
        if self.kty != "EC" || self.crv.as_deref() != Some("P-256") {
            return None;
        }
        let x = URL_SAFE_NO_PAD.decode(self.x.as_deref()?).ok()?;
        let y = URL_SAFE_NO_PAD.decode(self.y.as_deref()?).ok()?;
        if x.len() != 32 || y.len() != 32 {
            return None;
        }
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x);
        out[33..65].copy_from_slice(&y);
        Some(out)
    }

    /// The RSA public components `(n, e)` as big-endian octets. `None`
    /// unless this is an RSA key with a modulus of at least
    /// [`MIN_RSA_BITS`].
    pub fn rsa_components(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        if self.kty != "RSA" {
            return None;
        }
        let n = URL_SAFE_NO_PAD.decode(self.n.as_deref()?).ok()?;
        let e = URL_SAFE_NO_PAD.decode(self.e.as_deref()?).ok()?;
        let leading = n.iter().take_while(|byte| **byte == 0).count();
        let &first = n.get(leading)?;
        let bits = (n.len() - leading) * 8 - (first.leading_zeros() as usize);
        if bits < MIN_RSA_BITS || e.is_empty() || e.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some((n, e))
    }

    /// The key as an X.509 `SubjectPublicKeyInfo`, DER (RFC 5280 §4.1):
    /// RSA (RFC 3279), P-256 (RFC 5480) or ML-DSA (RFC 9881). `None` unless
    /// it is a valid public key of one of these.
    pub fn spki_der(&self) -> Option<Vec<u8>> {
        use x509_cert::der::asn1::{Any, BitString, ObjectIdentifier, SequenceOf, UintRef};
        use x509_cert::der::Encode;
        use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
        const RSA_ENCRYPTION: ObjectIdentifier =
            ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
        const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        const PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
        const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
        let (oid, parameters, key) = match self.kty.as_str() {
            "RSA" => {
                let (n, e) = self.rsa_components()?;
                let mut key = SequenceOf::<UintRef<'_>, 2>::new();
                key.add(UintRef::new(&n).ok()?).ok()?;
                key.add(UintRef::new(&e).ok()?).ok()?;
                (RSA_ENCRYPTION, Some(Any::null()), key.to_der().ok()?)
            }
            "EC" => {
                let point = self.ec_p256_uncompressed_point()?;
                let curve = Any::encode_from(&PRIME256V1).ok()?;
                (EC_PUBLIC_KEY, Some(curve), point.to_vec())
            }
            "AKP" => {
                let key = URL_SAFE_NO_PAD.decode(self.akp_pub.as_deref()?).ok()?;
                // FIPS 204, table 2.
                let (oid, len) = match SigningAlgorithm::parse(&self.alg)? {
                    SigningAlgorithm::MlDsa65 => (ML_DSA_65, 1952),
                    SigningAlgorithm::MlDsa87 => (ML_DSA_87, 2592),
                    _ => return None,
                };
                if key.len() != len {
                    return None;
                }
                (oid, None, key)
            }
            _ => return None,
        };
        SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned { oid, parameters },
            subject_public_key: BitString::from_bytes(&key).ok()?,
        }
        .to_der()
        .ok()
    }

    /// Verify `signature` over `message` with this key under `alg`.
    /// `false` for any mismatch: another key type, a key too small, a
    /// malformed or wrong signature. An ES256 signature must be the 64-octet
    /// `R || S` form (RFC 7518 §3.4), never DER.
    pub fn verify(&self, alg: SigningAlgorithm, message: &[u8], signature: &[u8]) -> bool {
        if self.alg != alg.as_str() {
            return false;
        }
        match alg {
            SigningAlgorithm::Es256 => {
                let Some(point) = self.ec_p256_uncompressed_point() else {
                    return false;
                };
                if signature.len() != 64 {
                    return false;
                }
                aws_lc_rs::signature::UnparsedPublicKey::new(
                    &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
                    &point,
                )
                .verify(message, signature)
                .is_ok()
            }
            SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256 => {
                let Some((n, e)) = self.rsa_components() else {
                    return false;
                };
                let params = if alg == SigningAlgorithm::Ps256 {
                    &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256
                } else {
                    &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256
                };
                aws_lc_rs::signature::RsaPublicKeyComponents { n: &n, e: &e }
                    .verify(params, message, signature)
                    .is_ok()
            }
            SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
                if self.kty != "AKP" || self.alg != alg.as_str() {
                    return false;
                }
                let Some(pub_b64) = self.akp_pub.as_deref() else {
                    return false;
                };
                let Ok(pub_bytes) = URL_SAFE_NO_PAD.decode(pub_b64) else {
                    return false;
                };
                let variant = match alg {
                    SigningAlgorithm::MlDsa65 => crate::pqc::MlDsaVariant::MlDsa65,
                    SigningAlgorithm::MlDsa87 => crate::pqc::MlDsaVariant::MlDsa87,
                    _ => return false,
                };
                crate::pqc::ml_dsa_verify(variant, &pub_bytes, message, signature)
            }
        }
    }
}

/// A JWK Set (RFC 7517 §5) — what `/.well-known/jwks.json` serves and what
/// [`crate::token::verify_access_token`] takes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

impl Jwks {
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|key| key.kid == kid)
    }
}

/// A signing key as a store returns it: metadata and the public half.
/// Never the private half — see [`SigningKeyStore::active_key_material`]
/// for the one method that returns that, sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKey {
    /// RFC 7638 JWK thumbprint of the public key — deterministic, so the
    /// same key always has the same `kid`, and unique in practice.
    pub kid: String,
    pub alg: SigningAlgorithm,
    pub state: SigningKeyState,
    pub public_jwk: Jwk,
    pub created_at: DateTime<Utc>,
    /// Set on a key published before it signs: the instant from which it may
    /// become the active key.
    pub activate_after: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
    /// Set when the key is demoted to retiring: the instant after which it
    /// may leave the JWKS. `None` before that.
    pub retire_after: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Whether `key` belongs in the published JWKS as of `now`: the active key,
/// the next one, and every retiring key whose `retire_after` has not yet passed. Zero
/// I/O — same "storage returns truth, a pure function decides what it
/// means" split as [`crate::session::is_session_active`]. A retiring key
/// past its `retire_after` is unpublished here even before a store has
/// gotten around to marking it retired.
pub fn is_publishable(key: &SigningKey, now: DateTime<Utc>) -> bool {
    match key.state {
        SigningKeyState::Next | SigningKeyState::Active => true,
        SigningKeyState::Retiring => key.retire_after.is_some_and(|at| at > now),
        SigningKeyState::Retired => false,
    }
}

/// The JWKS for `keys` as of `now` — [`is_publishable`] applied, active key
/// first.
pub fn publishable_jwks(keys: &[SigningKey], now: DateTime<Utc>) -> Jwks {
    let mut published: Vec<&SigningKey> =
        keys.iter().filter(|key| is_publishable(key, now)).collect();
    published.sort_by_key(|key| key.state != SigningKeyState::Active);
    Jwks {
        keys: published
            .into_iter()
            .map(|key| key.public_jwk.clone())
            .collect(),
    }
}

/// How long a new key must be published before it signs: until every key set
/// fetched without it has expired everywhere.
///
/// - `key_set_cache_ttl` — how long an instance keeps serving the key set it
///   loaded.
/// - `max_age` — how long a client may cache that answer.
/// - `leeway` — the clock skew between instances: the one that activates the
///   key need not be the one that published it.
pub fn activation_delay(
    key_set_cache_ttl: Duration,
    max_age: Duration,
    leeway: Duration,
) -> Duration {
    key_set_cache_ttl + max_age + leeway
}

/// How long a demoted key must stay published: long enough that every
/// token it could still have signed has expired everywhere.
///
/// - `max_jwt_ttl` — the longest lifetime of ANY JWT this deployment signs
///   with the key (access token, ID token, JARM response, logout token):
///   one key per algorithm signs them all, so passing only the access-token
///   lifetime would unpublish a key while ID tokens it signed are still valid.
/// - `signer_cache_ttl` — how long an instance may keep signing with a key
///   it cached before noticing another instance rotated (a multi-instance
///   deployment keeps minting with the old key for up to this long after
///   the rotation commits).
/// - `leeway` — the clock skew verifiers tolerate on `exp`.
pub fn retirement_delay(
    max_jwt_ttl: Duration,
    signer_cache_ttl: Duration,
    leeway: Duration,
) -> Duration {
    max_jwt_ttl + signer_cache_ttl + leeway
}

/// What one rotation does to the existing keys — computed purely from the
/// current rows so the state machine is unit-tested, then applied by a
/// store inside one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationPlan {
    /// The currently-active key(s), to become retiring with
    /// [`Self::retire_after`] (and their private half destroyed). More than
    /// one only if storage somehow held several active keys; all are
    /// demoted, never left signing.
    pub demote_to_retiring: Vec<String>,
    /// Keys to become retired: a next key, replaced before it signed (its
    /// private half destroyed), then retiring keys past their
    /// `retire_after`.
    pub mark_retired: Vec<String>,
    /// When the keys in [`Self::demote_to_retiring`] leave the JWKS.
    pub retire_after: DateTime<Utc>,
}

/// Plan an immediate rotation at `now`: every active key is demoted to retiring until
/// `now + delay` (see [`retirement_delay`]), and every retiring key whose
/// window has closed is retired, and so is a next key that never signed. The
/// new key itself is not in the plan — the store inserts it as active in the
/// same transaction.
pub fn plan_rotation(existing: &[SigningKey], now: DateTime<Utc>, delay: Duration) -> RotationPlan {
    let mut mark_retired = kids_in(existing, SigningKeyState::Next);
    mark_retired.extend(expired_retiring(existing, now));
    RotationPlan {
        demote_to_retiring: kids_in(existing, SigningKeyState::Active),
        mark_retired,
        retire_after: now + delay,
    }
}

/// Plan the switch to a published key: the next key of `existing` (the keys
/// of ONE algorithm) whose `activate_after` has come, and what it does to the
/// others. `None` when no key is due.
pub fn plan_activation(
    existing: &[SigningKey],
    now: DateTime<Utc>,
    delay: Duration,
) -> Option<(SigningKey, RotationPlan)> {
    let next = existing.iter().find(|key| is_due(key, now))?;
    Some((
        next.clone(),
        RotationPlan {
            demote_to_retiring: kids_in(existing, SigningKeyState::Active),
            mark_retired: expired_retiring(existing, now),
            retire_after: now + delay,
        },
    ))
}

/// Whether `key` is a published key that may start signing at `now`.
pub fn is_due(key: &SigningKey, now: DateTime<Utc>) -> bool {
    key.state == SigningKeyState::Next && key.activate_after.is_none_or(|at| at <= now)
}

fn kids_in(keys: &[SigningKey], state: SigningKeyState) -> Vec<String> {
    keys.iter()
        .filter(|key| key.state == state)
        .map(|key| key.kid.clone())
        .collect()
}

/// Retiring keys whose `retire_after` is at or before `now` — the
/// housekeeping half of a rotation, also safe to run on its own.
pub fn expired_retiring(existing: &[SigningKey], now: DateTime<Utc>) -> Vec<String> {
    existing
        .iter()
        .filter(|key| key.state == SigningKeyState::Retiring)
        .filter(|key| key.retire_after.is_none_or(|at| at <= now))
        .map(|key| key.kid.clone())
        .collect()
}

// ── private-key sealing ──────────────────────────────────────────────────

/// The deployment's key-encryption key: 32 bytes of AES-256 key material a
/// host supplies from its own secret store (the reference server takes it
/// in its typed token configuration). Deliberately not `Debug`/`Clone`
/// — it must not end up in a log line or in more places than it has to.
pub struct KeyEncryptionKey {
    cipher: Aes256Gcm,
    id: String,
}

impl KeyEncryptionKey {
    /// From raw key bytes. Errors unless exactly 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 32 {
            return Err(Error::Internal(format!(
                "a signing-key encryption key must be exactly 32 bytes, got {}",
                bytes.len()
            )));
        }
        // A short, stable identifier so a sealed row records WHICH
        // key-encryption key sealed it: the first 8 bytes of SHA-256 over a
        // domain-separated input. Reveals nothing usable about a 256-bit
        // random key, and lets an opener pick the right key from a ring of
        // current + previous ones during a key-encryption-key rotation.
        let mut hasher = Sha256::new();
        hasher.update(b"hekatekey-signing-kek-id:");
        hasher.update(bytes);
        let digest = hasher.finalize();
        let id = digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let key_arr: Zeroizing<[u8; 32]> = Zeroizing::new(bytes.try_into().map_err(|_| {
            Error::Internal(
                "the signing-key encryption key must be 32 bytes (256 bits)".to_string(),
            )
        })?);
        Ok(Self {
            cipher: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key_arr)),
            id,
        })
    }

    /// From standard base64.
    pub fn from_base64(encoded: &str) -> Result<Self, Error> {
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|e| {
                    Error::Internal(format!(
                        "the signing-key encryption key is not valid base64: {e}"
                    ))
                })?,
        );
        Self::from_bytes(&bytes)
    }

    /// See [`Self::from_bytes`] — safe to store and to log.
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl std::fmt::Debug for KeyEncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEncryptionKey")
            .field("id", &self.id)
            .field("cipher", &"[REDACTED]")
            .finish()
    }
}

/// The current key-encryption key plus any previous ones still needed to
/// OPEN a key sealed before a key-encryption-key rotation. Sealing always
/// uses [`Self::current`].
pub struct KeyEncryptionKeyRing {
    pub current: KeyEncryptionKey,
    pub previous: Vec<KeyEncryptionKey>,
}

impl std::fmt::Debug for KeyEncryptionKeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEncryptionKeyRing")
            .field("current", &self.current)
            .field("previous_count", &self.previous.len())
            .finish()
    }
}

impl KeyEncryptionKeyRing {
    pub fn new(current: KeyEncryptionKey) -> Self {
        Self {
            current,
            previous: Vec::new(),
        }
    }

    fn by_id(&self, id: &str) -> Option<&KeyEncryptionKey> {
        std::iter::once(&self.current)
            .chain(self.previous.iter())
            .find(|kek| kek.id == id)
    }
}

/// A private key as storage keeps it: nothing here decrypts without the
/// key-encryption key named by [`Self::kek_id`].
#[derive(Clone, PartialEq, Eq)]
pub struct SealedPrivateKey {
    pub kek_id: String,
    pub wrapped_dek: Vec<u8>,
    pub dek_nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
}

impl std::fmt::Debug for SealedPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedPrivateKey")
            .field("kek_id", &self.kek_id)
            .finish_non_exhaustive()
    }
}

fn aad(kid: &str) -> Vec<u8> {
    format!("hekatekey-signing-key:{kid}").into_bytes()
}

/// Encrypt `private_scalar` (a raw 32-byte P-256 secret) for storage under
/// `kek`, bound to `kid`. See the module doc comment for the construction.
pub fn seal_private_key(
    kek: &KeyEncryptionKey,
    kid: &str,
    private_scalar: &[u8],
) -> Result<SealedPrivateKey, Error> {
    let aad = aad(kid);
    let dek: Zeroizing<[u8; 32]> = Zeroizing::new(Aes256Gcm::generate_key(&mut OsRng).into());
    let dek_cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*dek));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = dek_cipher
        .encrypt(
            &nonce,
            Payload {
                msg: private_scalar,
                aad: &aad,
            },
        )
        .map_err(|e| Error::Internal(format!("signing-key encryption failed: {e}")))?;
    let dek_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let wrapped_dek = kek
        .cipher
        .encrypt(
            &dek_nonce,
            Payload {
                msg: dek.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|e| Error::Internal(format!("signing-key DEK wrap failed: {e}")))?;
    Ok(SealedPrivateKey {
        kek_id: kek.id.clone(),
        wrapped_dek,
        dek_nonce: dek_nonce.to_vec(),
        ciphertext,
        nonce: nonce.to_vec(),
    })
}

/// Decrypt what [`seal_private_key`] produced. Fails — never returns wrong
/// bytes — when the ring has no key with the sealed row's `kek_id`, when
/// the row was sealed for a different `kid`, or when anything was tampered
/// with.
pub fn open_private_key(
    ring: &KeyEncryptionKeyRing,
    kid: &str,
    sealed: &SealedPrivateKey,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let kek = ring.by_id(&sealed.kek_id).ok_or_else(|| {
        Error::Internal(format!(
            "signing key {kid} was sealed under key-encryption key {}, which is not configured \
             (set it as the previous signing-keys master key, or rotate the signing key)",
            sealed.kek_id
        ))
    })?;
    let dek_nonce_arr: [u8; 12] = sealed
        .dek_nonce
        .as_slice()
        .try_into()
        .map_err(|_| Error::Internal(format!("signing key {kid}: malformed sealed row")))?;
    let nonce_arr: [u8; 12] = sealed
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| Error::Internal(format!("signing key {kid}: malformed sealed row")))?;
    let aad = aad(kid);
    let dek_nonce_val = Nonce::from(dek_nonce_arr);
    let dek = Zeroizing::new(
        kek.cipher
            .decrypt(
                &dek_nonce_val,
                Payload {
                    msg: &sealed.wrapped_dek,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                Error::Internal(format!(
                    "signing key {kid}: DEK unwrap failed (wrong key or tampered row)"
                ))
            })?,
    );
    let dek_arr: Zeroizing<[u8; 32]> = Zeroizing::new(
        dek.as_slice()
            .try_into()
            .map_err(|_| Error::Internal(format!("signing key {kid}: malformed sealed row")))?,
    );
    let dek_cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*dek_arr));
    let nonce_val = Nonce::from(nonce_arr);
    dek_cipher
        .decrypt(
            &nonce_val,
            Payload {
                msg: &sealed.ciphertext,
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| {
            Error::Internal(format!(
                "signing key {kid}: decryption failed (wrong key or tampered row)"
            ))
        })
}

// ── key generation ───────────────────────────────────────────────────────

/// RFC 7638 JWK thumbprint of a P-256 public key: SHA-256 over the
/// lexicographically-ordered required members, base64url. The members are
/// base64url strings and fixed names, so none needs JSON escaping.
fn jwk_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// RFC 7638 thumbprint of an RSA public key (`e`, `kty`, `n`, in that
/// order).
fn rsa_jwk_thumbprint(n: &str, e: &str) -> String {
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// The RFC 7638 thumbprint of `jwk`'s required members, or `None` for a key
/// type this crate does not publish.
pub fn thumbprint(jwk: &Jwk) -> Option<String> {
    match jwk.kty.as_str() {
        "EC" if jwk.crv.as_deref() == Some("P-256") => {
            Some(jwk_thumbprint(jwk.x.as_deref()?, jwk.y.as_deref()?))
        }
        "RSA" => Some(rsa_jwk_thumbprint(jwk.n.as_deref()?, jwk.e.as_deref()?)),
        "AKP" => Some(crate::pqc::akp_thumbprint(
            &jwk.alg,
            jwk.akp_pub.as_deref()?,
        )),
        _ => None,
    }
}

fn public_jwk_from_uncompressed(uncompressed: &[u8]) -> Jwk {
    assert!(
        uncompressed.len() == 65 && uncompressed[0] == 0x04,
        "P-256 public key must be 65-byte uncompressed SEC1 point"
    );
    let x = URL_SAFE_NO_PAD.encode(&uncompressed[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&uncompressed[33..65]);
    Jwk {
        kid: jwk_thumbprint(&x, &y),
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x: Some(x),
        y: Some(y),
        n: None,
        e: None,
        akp_pub: None,
        alg: SigningAlgorithm::Es256.as_str().to_string(),
        use_: "sig".to_string(),
    }
}

fn ml_dsa_public_jwk(alg: SigningAlgorithm, pub_bytes: &[u8]) -> Jwk {
    let pub_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
    Jwk {
        kid: crate::pqc::akp_thumbprint(alg.as_str(), &pub_b64),
        kty: "AKP".to_string(),
        crv: None,
        x: None,
        y: None,
        n: None,
        e: None,
        akp_pub: Some(pub_b64),
        alg: alg.as_str().to_string(),
        use_: "sig".to_string(),
    }
}

/// The public JWK of an RSA key given its modulus and exponent as
/// big-endian octets. Leading zero octets are stripped: Base64urlUInt is
/// the minimal encoding (RFC 7518 §2), so 65537 is `AQAB`.
fn rsa_public_jwk(n: &[u8], e: &[u8]) -> Jwk {
    rsa_public_jwk_for(SigningAlgorithm::Rs256, n, e)
}

fn rsa_public_jwk_for(alg: SigningAlgorithm, n: &[u8], e: &[u8]) -> Jwk {
    let minimal = |bytes: &[u8]| -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len().saturating_sub(1));
        bytes[start..].to_vec()
    };
    let n = URL_SAFE_NO_PAD.encode(minimal(n));
    let e = URL_SAFE_NO_PAD.encode(minimal(e));
    Jwk {
        kid: rsa_jwk_thumbprint(&n, &e),
        kty: "RSA".to_string(),
        crv: None,
        x: None,
        y: None,
        n: Some(n),
        e: Some(e),
        akp_pub: None,
        alg: alg.as_str().to_string(),
        use_: "sig".to_string(),
    }
}

/// A freshly generated key, ready for [`SigningKeyStore::rotate`]: its
/// public half and its private half already sealed. The plaintext private
/// key exists only inside [`generate_signing_key_for`].
#[derive(Clone, Debug)]
pub struct NewSigningKey {
    pub kid: String,
    pub alg: SigningAlgorithm,
    pub public_jwk: Jwk,
    pub sealed_private: SealedPrivateKey,
}

/// Generate a new ES256 key from the OS CSPRNG and seal its private half
/// under `kek`.
pub fn generate_signing_key(kek: &KeyEncryptionKey) -> Result<NewSigningKey, Error> {
    generate_signing_key_for(SigningAlgorithm::Es256, kek)
}

/// Generate a new key for `alg` and seal its private half under `kek`: for
/// ES256 the raw 32-byte scalar, for RS256 the PKCS#8 DER of a 2048-bit key.
pub fn generate_signing_key_for(
    alg: SigningAlgorithm,
    kek: &KeyEncryptionKey,
) -> Result<NewSigningKey, Error> {
    let (jwk, private) = generate_key_pair(alg)?;
    let sealed_private = seal_private_key(kek, &jwk.kid, &private)?;
    Ok(NewSigningKey {
        kid: jwk.kid.clone(),
        alg,
        public_jwk: jwk,
        sealed_private,
    })
}

/// A new key for `alg`: its public half, and its private half in the form
/// that is sealed.
pub(crate) fn generate_key_pair(alg: SigningAlgorithm) -> Result<(Jwk, Zeroizing<Vec<u8>>), Error> {
    Ok(match alg {
        SigningAlgorithm::Es256 => {
            use aws_lc_rs::signature::KeyPair as _;
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let der = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &rng,
            )
            .map_err(|_| Error::Internal("ES256 key generation failed".to_string()))?;
            let pair = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                der.as_ref(),
            )
            .map_err(|_| Error::Internal("ES256 key parsing failed".to_string()))?;
            let jwk = public_jwk_from_uncompressed(pair.public_key().as_ref());
            (jwk, Zeroizing::new(der.as_ref().to_vec()))
        }
        SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256 => {
            use aws_lc_rs::encoding::AsDer as _;
            use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
            let secret = PrivateDecryptingKey::generate(KeySize::Rsa2048)
                .map_err(|e| Error::Internal(format!("RSA key generation failed: {e}")))?;
            let der = secret
                .as_der()
                .map_err(|e| Error::Internal(format!("RSA key encoding failed: {e}")))?;
            let pair = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(der.as_ref())
                .map_err(|e| Error::Internal(format!("RSA key parsing failed: {e}")))?;
            use aws_lc_rs::signature::KeyPair as _;
            let public = pair.public_key();
            let jwk = rsa_public_jwk_for(
                alg,
                public.modulus().big_endian_without_leading_zero(),
                public.exponent().big_endian_without_leading_zero(),
            );
            (jwk, Zeroizing::new(der.as_ref().to_vec()))
        }
        SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
            let variant = match alg {
                SigningAlgorithm::MlDsa65 => crate::pqc::MlDsaVariant::MlDsa65,
                SigningAlgorithm::MlDsa87 => crate::pqc::MlDsaVariant::MlDsa87,
                _ => unreachable!(),
            };
            let seed = crate::pqc::generate_ml_dsa_seed();
            let pub_bytes = crate::pqc::ml_dsa_public_key_bytes(variant, &seed)?;
            let jwk = ml_dsa_public_jwk(alg, &pub_bytes);
            (jwk, Zeroizing::new(seed.as_slice().to_vec()))
        }
    })
}

// ── signing ──────────────────────────────────────────────────────────────

/// Signs a JWS signing input (`base64url(header).base64url(payload)`). The
/// seam between minting a token and holding a key: [`LocalEs256Signer`]
/// holds the key in process; a KMS-backed implementation (not shipped —
/// see the module doc comment) would forward `signing_input` to the KMS's
/// sign call instead, and return the signature in JWS form (for ES256, the
/// fixed 64-byte `r || s`, NOT the DER encoding a KMS typically returns).
#[async_trait]
pub trait TokenSigner: Send + Sync {
    /// The `kid` placed in the JWS header. Must be in the published JWKS.
    fn kid(&self) -> &str;
    fn alg(&self) -> SigningAlgorithm;
    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error>;
}

/// An ES256 key held in process memory, opened from its sealed PKCS#8 DER
/// form. Signs through `aws-lc-rs` (constant-time P-256 ECDSA).
pub struct LocalEs256Signer {
    kid: String,
    key: aws_lc_rs::signature::EcdsaKeyPair,
}

impl LocalEs256Signer {
    /// Open `sealed` (the private half of key `kid`) with `ring`.
    pub fn open(
        ring: &KeyEncryptionKeyRing,
        kid: &str,
        sealed: &SealedPrivateKey,
    ) -> Result<Self, Error> {
        use aws_lc_rs::signature::KeyPair as _;
        let der = open_private_key(ring, kid, sealed)?;
        let key = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &der,
        )
        .map_err(|_| Error::Internal(format!("signing key {kid}: invalid ES256 PKCS#8 key")))?;
        // The opened key must be the one the kid names: a row whose public
        // half and private half disagree would mint tokens nobody can
        // verify.
        if public_jwk_from_uncompressed(key.public_key().as_ref()).kid != kid {
            return Err(Error::Internal(format!(
                "signing key {kid}: private half does not match its public half"
            )));
        }
        Ok(Self {
            kid: kid.to_string(),
            key,
        })
    }
}

impl std::fmt::Debug for LocalEs256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEs256Signer")
            .field("kid", &self.kid)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl TokenSigner for LocalEs256Signer {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn alg(&self) -> SigningAlgorithm {
        SigningAlgorithm::Es256
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = self
            .key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), signing_input)
            .map_err(|_| {
                Error::Internal(format!("signing key {}: ES256 signing failed", self.kid))
            })?;
        Ok(signature.as_ref().to_vec())
    }
}

/// An RS256/PS256 key held in process memory, opened from its sealed PKCS#8
/// form. Signs through `aws-lc-rs` (constant-time, blinded RSA).
pub struct LocalRs256Signer {
    kid: String,
    key: aws_lc_rs::signature::RsaKeyPair,
    /// RS256 (PKCS#1 v1.5) or PS256 (PSS): the same kind of key.
    alg: SigningAlgorithm,
}

impl LocalRs256Signer {
    /// Open `sealed` (the private half of key `kid`) with `ring_keys`.
    pub fn open(
        ring_keys: &KeyEncryptionKeyRing,
        kid: &str,
        sealed: &SealedPrivateKey,
    ) -> Result<Self, Error> {
        let der = open_private_key(ring_keys, kid, sealed)?;
        let key = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(&der)
            .map_err(|e| Error::Internal(format!("signing key {kid}: invalid RSA key: {e}")))?;
        use aws_lc_rs::signature::KeyPair as _;
        let public = key.public_key();
        if rsa_public_jwk(
            public.modulus().big_endian_without_leading_zero(),
            public.exponent().big_endian_without_leading_zero(),
        )
        .kid != kid
        {
            return Err(Error::Internal(format!(
                "signing key {kid}: private half does not match its public half"
            )));
        }
        Ok(Self {
            kid: kid.to_string(),
            key,
            alg: SigningAlgorithm::Rs256,
        })
    }
}

impl LocalRs256Signer {
    /// The same key signing under PS256 (RSASSA-PSS).
    pub fn pss(mut self) -> Self {
        self.alg = SigningAlgorithm::Ps256;
        self
    }
}

impl std::fmt::Debug for LocalRs256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRs256Signer")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl TokenSigner for LocalRs256Signer {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn alg(&self) -> SigningAlgorithm {
        self.alg
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signature = vec![0u8; self.key.public_modulus_len()];
        let padding: &dyn aws_lc_rs::signature::RsaEncoding = if self.alg == SigningAlgorithm::Ps256
        {
            &aws_lc_rs::signature::RSA_PSS_SHA256
        } else {
            &aws_lc_rs::signature::RSA_PKCS1_SHA256
        };
        self.key
            .sign(
                padding,
                &aws_lc_rs::rand::SystemRandom::new(),
                signing_input,
                &mut signature,
            )
            .map_err(|_| {
                Error::Internal(format!("signing key {}: RSA signing failed", self.kid))
            })?;
        Ok(signature)
    }
}

/// A post-quantum ML-DSA-65 / ML-DSA-87 (FIPS 204) signer held in process
/// memory, opened from its sealed 32-byte seed.
pub struct LocalMlDsaSigner {
    kid: String,
    alg: SigningAlgorithm,
    pair: crate::pqc::MlDsaKeyPair,
}

impl LocalMlDsaSigner {
    pub fn open(
        ring_keys: &KeyEncryptionKeyRing,
        kid: &str,
        alg: SigningAlgorithm,
        sealed: &SealedPrivateKey,
    ) -> Result<Self, Error> {
        let variant = match alg {
            SigningAlgorithm::MlDsa65 => crate::pqc::MlDsaVariant::MlDsa65,
            SigningAlgorithm::MlDsa87 => crate::pqc::MlDsaVariant::MlDsa87,
            other => {
                return Err(Error::Internal(format!(
                    "signing key {kid}: {} is not an ML-DSA algorithm",
                    other.as_str()
                )))
            }
        };
        let raw = open_private_key(ring_keys, kid, sealed)?;
        let seed_arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            Error::Internal(format!("signing key {kid}: ML-DSA seed must be 32 bytes"))
        })?;
        let seed = Zeroizing::new(seed_arr);
        let pair = crate::pqc::MlDsaKeyPair::from_seed(variant, &seed)?;
        if ml_dsa_public_jwk(alg, pair.public_key_bytes()).kid != kid {
            return Err(Error::Internal(format!(
                "signing key {kid}: ML-DSA seed does not match its public key"
            )));
        }
        Ok(Self {
            kid: kid.to_string(),
            alg,
            pair,
        })
    }
}

impl std::fmt::Debug for LocalMlDsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMlDsaSigner")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .field("pair", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl TokenSigner for LocalMlDsaSigner {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn alg(&self) -> SigningAlgorithm {
        self.alg
    }

    async fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, Error> {
        self.pair.sign(signing_input)
    }
}

/// Open the signer for `key` from its sealed private half: the in-process
/// signer matching the key's algorithm.
pub fn open_signer(
    ring_keys: &KeyEncryptionKeyRing,
    key: &SigningKey,
    sealed: &SealedPrivateKey,
) -> Result<std::sync::Arc<dyn TokenSigner>, Error> {
    Ok(match key.alg {
        SigningAlgorithm::Es256 => {
            std::sync::Arc::new(LocalEs256Signer::open(ring_keys, &key.kid, sealed)?)
        }
        SigningAlgorithm::Rs256 => {
            std::sync::Arc::new(LocalRs256Signer::open(ring_keys, &key.kid, sealed)?)
        }
        SigningAlgorithm::Ps256 => {
            std::sync::Arc::new(LocalRs256Signer::open(ring_keys, &key.kid, sealed)?.pss())
        }
        SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => std::sync::Arc::new(
            LocalMlDsaSigner::open(ring_keys, &key.kid, key.alg, sealed)?,
        ),
    })
}

// ── storage boundary ─────────────────────────────────────────────────────

/// What a host implements to keep signing keys in its own storage.
///
/// Deployment-wide, not per organization: one issuer, one key set. Every
/// method is therefore unscoped by design — this is the one identity store
/// with no `org_id` parameter, because a signing key is not organization data.
/// Each [`SigningAlgorithm`] has its own active key; rotating one algorithm
/// never touches the other's keys.
#[async_trait]
pub trait SigningKeyStore: Send + Sync {
    /// Every key, any state, newest first (an admin view and the input to
    /// [`plan_rotation`]/[`publishable_jwks`]).
    async fn list_keys(&self) -> Result<Vec<SigningKey>, Error>;

    /// The active key for `alg` and its sealed private half, or `None` when
    /// there is no active key for it yet (a fresh deployment).
    ///
    /// **Trust boundary**: the only method that returns private material,
    /// sealed. A host must only hand the result to
    /// [`LocalEs256Signer::open`] (or its own equivalent), never to a
    /// response, a log line or an error message.
    async fn active_key_material(
        &self,
        alg: SigningAlgorithm,
    ) -> Result<Option<(SigningKey, SealedPrivateKey)>, Error>;

    /// Publish `new_key` as the next key of its algorithm, to sign from
    /// `activate_after` on ([`Self::activate_next`]). When a next key is
    /// already published it is kept and returned: asking again never
    /// postpones a rotation. With no active key there is nothing to wait
    /// for, and `new_key` becomes active at once.
    async fn publish_next(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        activate_after: DateTime<Utc>,
    ) -> Result<SigningKey, Error>;

    /// Apply [`plan_activation`] (with `retire_delay`) atomically to the keys
    /// of `alg`: the next key becomes active if its time has come, and the
    /// previous one retiring, its sealed private half destroyed. Returns the
    /// new active key, or `None` when no key was due. Safe for several
    /// instances to call at once.
    async fn activate_next(
        &self,
        alg: SigningAlgorithm,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<Option<SigningKey>, Error>;

    /// Rotate at once, atomically, at `now`: apply [`plan_rotation`] (with
    /// `retire_delay`) to the existing keys of `new_key`'s algorithm — demoting the active key to
    /// retiring and destroying its sealed private half, retiring a next key
    /// and expired retiring keys — and insert `new_key` as the one active key. Two
    /// concurrent rotations must serialize; neither may leave two keys
    /// active.
    async fn rotate(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<SigningKey, Error>;

    /// Insert `candidate` as the active key of its algorithm ONLY if no key of that algorithm is active, and
    /// return whichever key is active afterwards — the bootstrap path of a
    /// fresh deployment, safe for several instances to race on (the losers
    /// get the winner's key back and discard their candidate).
    async fn ensure_active(&self, candidate: NewSigningKey) -> Result<SigningKey, Error>;

    /// Mark retiring keys past `retire_after` as retired. Returns how many.
    /// Optional housekeeping — [`is_publishable`] already hides them.
    async fn retire_expired(&self, now: DateTime<Utc>) -> Result<u64, Error>;
}

/// Rotate the signing key at once: generate a fresh ES256 key sealed under `kek`
/// and hand it to [`SigningKeyStore::rotate`], which demotes the current
/// active key to retiring for `retire_delay` (compute it with
/// [`retirement_delay`]). Returns the new active key. The whole operation a
/// rotation route, a CLI command or a scheduled job calls — see the crate
/// README's runbook.
pub async fn rotate_signing_key(
    store: &dyn SigningKeyStore,
    kek: &KeyEncryptionKey,
    now: DateTime<Utc>,
    retire_delay: Duration,
) -> Result<SigningKey, Error> {
    rotate_signing_key_for(SigningAlgorithm::Es256, store, kek, now, retire_delay).await
}

/// [`rotate_signing_key`] for the key of algorithm `alg`.
pub async fn rotate_signing_key_for(
    alg: SigningAlgorithm,
    store: &dyn SigningKeyStore,
    kek: &KeyEncryptionKey,
    now: DateTime<Utc>,
    retire_delay: Duration,
) -> Result<SigningKey, Error> {
    let new_key = generate_signing_key_for(alg, kek)?;
    store.rotate(new_key, now, retire_delay).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kek(byte: u8) -> KeyEncryptionKey {
        KeyEncryptionKey::from_bytes(&[byte; 32]).unwrap()
    }

    fn key(kid: &str, state: SigningKeyState, retire_after: Option<DateTime<Utc>>) -> SigningKey {
        let generated = generate_signing_key(&kek(1)).unwrap();
        SigningKey {
            kid: kid.to_string(),
            alg: SigningAlgorithm::Es256,
            state,
            public_jwk: Jwk {
                kid: kid.to_string(),
                ..generated.public_jwk
            },
            created_at: Utc::now(),
            activate_after: None,
            activated_at: Some(Utc::now()),
            retire_after,
            retired_at: None,
        }
    }

    #[test]
    fn only_es256_rs256_and_ps256_are_accepted_algorithms() {
        assert_eq!(
            SigningAlgorithm::parse("ES256"),
            Some(SigningAlgorithm::Es256)
        );
        assert_eq!(
            SigningAlgorithm::parse("RS256"),
            Some(SigningAlgorithm::Rs256)
        );
        assert_eq!(
            SigningAlgorithm::parse("PS256"),
            Some(SigningAlgorithm::Ps256)
        );
        for rejected in [
            "none", "None", "HS256", "rs256", "es256", "ES384", "ps256", "PS384", "",
        ] {
            assert_eq!(SigningAlgorithm::parse(rejected), None, "{rejected}");
        }
    }

    #[test]
    fn a_public_key_is_a_subject_public_key_info() {
        use aws_lc_rs::signature::{self, ParsedPublicKey, VerificationAlgorithm};
        let algorithms: [(SigningAlgorithm, &'static dyn VerificationAlgorithm); 5] = [
            (SigningAlgorithm::Es256, &signature::ECDSA_P256_SHA256_FIXED),
            (
                SigningAlgorithm::Rs256,
                &signature::RSA_PKCS1_2048_8192_SHA256,
            ),
            (
                SigningAlgorithm::Ps256,
                &signature::RSA_PSS_2048_8192_SHA256,
            ),
            (SigningAlgorithm::MlDsa65, &signature::ML_DSA_65),
            (SigningAlgorithm::MlDsa87, &signature::ML_DSA_87),
        ];
        for (alg, verifier) in algorithms {
            let jwk = generate_signing_key_for(alg, &kek(1)).unwrap().public_jwk;
            let der = jwk.spki_der().unwrap();
            assert!(ParsedPublicKey::new(verifier, &der).is_ok(), "{alg:?}");
            let another = Jwk {
                kty: "oct".into(),
                ..jwk
            };
            assert_eq!(another.spki_der(), None);
        }
    }

    #[test]
    fn the_state_machine_only_moves_forward() {
        use SigningKeyState::*;
        assert!(Next.can_transition_to(Active));
        assert!(Next.can_transition_to(Retired));
        assert!(Active.can_transition_to(Retiring));
        assert!(Retiring.can_transition_to(Retired));
        for (from, to) in [
            (Active, Retired),
            (Active, Next),
            (Next, Retiring),
            (Retiring, Active),
            (Retired, Active),
            (Retired, Retiring),
            (Active, Active),
        ] {
            assert!(!from.can_transition_to(to), "{from:?} -> {to:?}");
        }
    }

    #[test]
    fn a_new_key_is_published_before_it_signs() {
        let now = Utc::now();
        let wait = activation_delay(
            Duration::seconds(60),
            Duration::seconds(300),
            Duration::seconds(30),
        );
        assert_eq!(wait, Duration::seconds(390));
        let next = SigningKey {
            activate_after: Some(now + wait),
            activated_at: None,
            ..key("next", SigningKeyState::Next, None)
        };
        let keys = [next, key("signing", SigningKeyState::Active, None)];
        let published = publishable_jwks(&keys, now).keys;
        let published: Vec<_> = published.iter().map(|k| k.kid.as_str()).collect();
        assert_eq!(published, ["signing", "next"], "the active key first");

        let delay = Duration::minutes(10);
        let early = now + wait - Duration::seconds(1);
        assert_eq!(plan_activation(&keys, early, delay), None);
        let (activated, plan) = plan_activation(&keys, now + wait, delay).unwrap();
        assert_eq!(activated.kid, "next");
        assert_eq!(plan.demote_to_retiring, ["signing"]);
        assert!(plan.mark_retired.is_empty());
        assert_eq!(plan.retire_after, now + wait + delay);

        // An immediate rotation replaces both.
        let plan = plan_rotation(&keys, now, delay);
        assert_eq!(plan.demote_to_retiring, ["signing"]);
        assert_eq!(plan.mark_retired, ["next"]);
    }

    #[test]
    fn a_generated_key_seals_and_opens_to_a_signer_whose_signatures_verify() {
        let kek = kek(7);
        let new = generate_signing_key(&kek).unwrap();
        assert_eq!(new.kid, new.public_jwk.kid);
        assert_eq!(new.sealed_private.kek_id, kek.id());

        let ring = KeyEncryptionKeyRing::new(kek);
        let signer = LocalEs256Signer::open(&ring, &new.kid, &new.sealed_private).unwrap();
        let signature = tokio_test_block_on(signer.sign(b"payload")).unwrap();
        assert_eq!(signature.len(), 64, "JWS ES256 is raw r||s, not DER");

        assert!(new
            .public_jwk
            .verify(SigningAlgorithm::Es256, b"payload", &signature));
        assert!(!new
            .public_jwk
            .verify(SigningAlgorithm::Es256, b"tampered", &signature));
    }

    #[test]
    fn a_sealed_key_does_not_open_under_another_kid_or_another_kek() {
        let new = generate_signing_key(&kek(7)).unwrap();
        let ring = KeyEncryptionKeyRing::new(kek(7));
        assert!(open_private_key(&ring, "some-other-kid", &new.sealed_private).is_err());

        // A different key-encryption key with the SAME id cannot exist; one
        // with a different id is simply not found.
        let other = KeyEncryptionKeyRing::new(kek(8));
        assert!(open_private_key(&other, &new.kid, &new.sealed_private).is_err());

        // But a previous key in the ring still opens it — the
        // key-encryption-key rotation path.
        let rotated = KeyEncryptionKeyRing {
            current: kek(8),
            previous: vec![kek(7)],
        };
        assert!(open_private_key(&rotated, &new.kid, &new.sealed_private).is_ok());

        let mut tampered = new.sealed_private.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(open_private_key(&ring, &new.kid, &tampered).is_err());
    }

    // req: rfc7517-9.2-a
    #[test]
    fn the_sealed_form_never_prints_its_bytes() {
        let k = kek(7);
        let kek_dbg = format!("{k:?}");
        assert!(kek_dbg.contains("[REDACTED]"), "{kek_dbg}");
        assert!(kek_dbg.contains(k.id()), "{kek_dbg}");

        let new = generate_signing_key(&k).unwrap();
        let printed = format!("{:?}", new.sealed_private);
        assert!(!printed.contains("ciphertext"));

        let ring = KeyEncryptionKeyRing::new(k);
        let ring_dbg = format!("{ring:?}");
        assert!(ring_dbg.contains("[REDACTED]"), "{ring_dbg}");

        let signer = LocalEs256Signer::open(&ring, &new.kid, &new.sealed_private).unwrap();
        let signer_dbg = format!("{signer:?}");
        assert!(signer_dbg.contains("[REDACTED]"), "{signer_dbg}");
    }

    #[test]
    fn kid_is_the_rfc_7638_thumbprint() {
        // RFC 7638 §3.1 gives an RSA example; for EC the same rule applies:
        // required members only, lexicographic order, no whitespace.
        let new = generate_signing_key(&kek(1)).unwrap();
        assert_eq!(
            new.kid,
            jwk_thumbprint(
                new.public_jwk.x.as_deref().unwrap(),
                new.public_jwk.y.as_deref().unwrap()
            )
        );
        assert_eq!(new.kid.len(), 43, "base64url of 32 bytes, unpadded");
    }

    #[test]
    fn rotation_demotes_the_active_key_and_retires_expired_retiring_ones() {
        let now = Utc::now();
        let keys = vec![
            key("a", SigningKeyState::Active, None),
            key(
                "b",
                SigningKeyState::Retiring,
                Some(now + Duration::minutes(5)),
            ),
            key(
                "c",
                SigningKeyState::Retiring,
                Some(now - Duration::seconds(1)),
            ),
            key("d", SigningKeyState::Retired, Some(now - Duration::days(1))),
        ];
        let plan = plan_rotation(&keys, now, Duration::minutes(20));
        assert_eq!(plan.demote_to_retiring, vec!["a".to_string()]);
        assert_eq!(plan.mark_retired, vec!["c".to_string()]);
        assert_eq!(plan.retire_after, now + Duration::minutes(20));
    }

    #[test]
    fn the_jwks_holds_the_active_key_first_and_unexpired_retiring_keys() {
        let now = Utc::now();
        let keys = vec![
            key(
                "old",
                SigningKeyState::Retiring,
                Some(now + Duration::minutes(5)),
            ),
            key("gone", SigningKeyState::Retiring, Some(now)),
            key("dead", SigningKeyState::Retired, None),
            key("new", SigningKeyState::Active, None),
        ];
        let jwks = publishable_jwks(&keys, now);
        let kids: Vec<&str> = jwks.keys.iter().map(|key| key.kid.as_str()).collect();
        assert_eq!(kids, vec!["new", "old"]);
    }

    #[test]
    fn the_retirement_delay_outlasts_every_token_the_old_key_signed() {
        let delay = retirement_delay(
            Duration::minutes(10),
            Duration::seconds(60),
            Duration::seconds(30),
        );
        assert_eq!(delay, Duration::seconds(600 + 60 + 30));
    }

    #[test]
    fn a_jwk_on_another_curve_is_not_a_verifying_key() {
        let mut jwk = generate_signing_key(&kek(1)).unwrap().public_jwk;
        jwk.crv = Some("P-384".to_string());
        assert!(jwk.ec_p256_uncompressed_point().is_none());
    }

    #[test]
    fn a_key_encryption_key_must_be_32_bytes() {
        assert!(KeyEncryptionKey::from_bytes(&[0u8; 16]).is_err());
        assert!(KeyEncryptionKey::from_base64("not base64!").is_err());
        let encoded = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        assert_eq!(
            KeyEncryptionKey::from_base64(&encoded).unwrap().id(),
            kek(3).id()
        );
    }

    // req: fapi2-sp-5.4.1-d
    // req: rfc7518-3.3-a, rfc7518-6.3.1-a, rfc7518-6.3.1.2-a, rfc7518-2-a, oidc-core-15.1-b
    #[test]
    fn an_rs256_key_is_2048_bits_minimal_and_its_signatures_verify() {
        let kek = kek(9);
        let new = generate_signing_key_for(SigningAlgorithm::Rs256, &kek).unwrap();
        assert_eq!(new.alg, SigningAlgorithm::Rs256);
        let jwk = &new.public_jwk;
        assert_eq!(jwk.kty, "RSA");
        assert_eq!(jwk.alg, "RS256");
        assert_eq!(jwk.use_, "sig");
        assert_eq!(jwk.e.as_deref(), Some("AQAB"), "65537, minimal octets");
        let n = URL_SAFE_NO_PAD.decode(jwk.n.as_deref().unwrap()).unwrap();
        assert_eq!(n.len(), 256, "2048-bit modulus, no leading zero octet");
        assert_ne!(n[0], 0);
        assert!(jwk.crv.is_none() && jwk.x.is_none() && jwk.y.is_none());
        let json = serde_json::to_value(jwk).unwrap();
        assert!(json.get("d").is_none() && json.get("p").is_none() && json.get("crv").is_none());
        assert_eq!(thumbprint(jwk).as_deref(), Some(new.kid.as_str()));

        let ring = KeyEncryptionKeyRing::new(kek);
        let signer = LocalRs256Signer::open(&ring, &new.kid, &new.sealed_private).unwrap();
        assert_eq!(signer.alg(), SigningAlgorithm::Rs256);
        let signature = tokio_test_block_on(signer.sign(b"payload")).unwrap();
        assert_eq!(signature.len(), 256);
        assert!(jwk.verify(SigningAlgorithm::Rs256, b"payload", &signature));
        assert!(!jwk.verify(SigningAlgorithm::Rs256, b"tampered", &signature));
        assert!(!jwk.verify(SigningAlgorithm::Es256, b"payload", &signature));
        // The sealed PKCS#8 opens only under its own kid.
        assert!(LocalRs256Signer::open(&ring, "another-kid", &new.sealed_private).is_err());
    }

    // req: fapi2-sp-5.4.1-d, fapi2-sp-5.4.1-b
    // req: rfc7518-3.5-a
    #[test]
    fn a_ps256_key_is_its_own_2048_bit_key_and_signs_with_pss() {
        let kek = kek(8);
        let new = generate_signing_key_for(SigningAlgorithm::Ps256, &kek).unwrap();
        assert_eq!(new.alg, SigningAlgorithm::Ps256);
        let jwk = &new.public_jwk;
        assert_eq!((jwk.kty.as_str(), jwk.alg.as_str()), ("RSA", "PS256"));
        let n = URL_SAFE_NO_PAD.decode(jwk.n.as_deref().unwrap()).unwrap();
        assert_eq!(n.len(), 256, "2048-bit modulus");
        let ring = KeyEncryptionKeyRing::new(kek);
        let key = SigningKey {
            kid: new.kid.clone(),
            alg: SigningAlgorithm::Ps256,
            state: SigningKeyState::Active,
            public_jwk: jwk.clone(),
            created_at: Utc::now(),
            activate_after: None,
            activated_at: Some(Utc::now()),
            retire_after: None,
            retired_at: None,
        };
        let signer = open_signer(&ring, &key, &new.sealed_private).unwrap();
        assert_eq!(signer.alg(), SigningAlgorithm::Ps256);
        let first = tokio_test_block_on(signer.sign(b"payload")).unwrap();
        let second = tokio_test_block_on(signer.sign(b"payload")).unwrap();
        assert_ne!(first, second, "PSS is randomized");
        assert!(jwk.verify(SigningAlgorithm::Ps256, b"payload", &first));
        assert!(!jwk.verify(SigningAlgorithm::Rs256, b"payload", &first));
        assert!(!jwk.verify(SigningAlgorithm::Ps256, b"tampered", &first));
        assert!(SigningAlgorithm::Ps256.is_fapi() && SigningAlgorithm::Es256.is_fapi());
        assert!(!SigningAlgorithm::Rs256.is_fapi());
        // Under 2048 bits, never.
        let small = rsa_public_jwk_for(SigningAlgorithm::Ps256, &[0x80u8; 128], &[1, 0, 1]);
        assert!(!small.verify(SigningAlgorithm::Ps256, b"x", &[0u8; 128]));
    }

    // req: rfc7518-3.3-b
    #[test]
    fn rsa_keys_under_2048_bits_are_never_used_to_verify() {
        let jwk = rsa_public_jwk(&[0x80u8; 128], &[1, 0, 1]);
        assert!(jwk.rsa_components().is_none());
        assert!(!jwk.verify(SigningAlgorithm::Rs256, b"x", &[0u8; 128]));
    }

    // req: fapi2-sp-5.4.1-e
    // req: rfc7518-3.4-b, rfc7518-3.4-a, rfc7518-3.4-c
    #[test]
    fn es256_signatures_are_64_octet_r_s_and_der_is_refused() {
        let kek = kek(3);
        let new = generate_signing_key(&kek).unwrap();
        let ring = KeyEncryptionKeyRing::new(kek);
        let signer = LocalEs256Signer::open(&ring, &new.kid, &new.sealed_private).unwrap();
        for _ in 0..16 {
            let signature = tokio_test_block_on(signer.sign(b"m")).unwrap();
            assert_eq!(signature.len(), 64);
            assert!(new
                .public_jwk
                .verify(SigningAlgorithm::Es256, b"m", &signature));
            let der_key = open_private_key(&ring, &new.kid, &new.sealed_private).unwrap();
            let asn1_pair = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &der_key,
            )
            .unwrap();
            let der = asn1_pair
                .sign(&aws_lc_rs::rand::SystemRandom::new(), b"m")
                .unwrap();
            assert!(!new
                .public_jwk
                .verify(SigningAlgorithm::Es256, b"m", der.as_ref()));
        }
    }

    // req: rfc7517-4-b, rfc7517-4-c, rfc7517-5-c, rfc7517-5-d
    #[test]
    fn jwk_sets_ignore_unknown_members_and_refuse_duplicate_ones() {
        let jwk = generate_signing_key(&kek(2)).unwrap().public_jwk;
        let mut member = serde_json::to_value(&jwk).unwrap();
        member["x-vendor"] = serde_json::json!("ignored");
        let set = serde_json::json!({ "keys": [member], "x-set": { "ignored": true } });
        let parsed: Jwks = serde_json::from_value(set).unwrap();
        assert_eq!(parsed.keys[0], jwk);
        let text = serde_json::to_string(&jwk).unwrap();
        let duplicated = text.replacen("{", r#"{"kty":"RSA","#, 1);
        assert!(serde_json::from_str::<Jwk>(&duplicated).is_err());
        let set_duplicated = format!(r#"{{"keys":[],"keys":[{text}]}}"#);
        assert!(serde_json::from_str::<Jwks>(&set_duplicated).is_err());
    }

    // req: rfc7518-6.2.1-a, rfc7518-6.2.1.2-a, rfc7518-6.2.1.3-a, rfc7517-4-a, rfc7517-4.1-a, rfc7517-5-a, rfc7517-5-b, rfc7517-7-a, oidc-discovery-3-h, oidc-discovery-3-k, rfc8414-2-e, oidc-core-10.1-e, oidc-core-15.2-f, rfc7515-4.1.4-a
    #[test]
    fn published_keys_are_public_signing_keys_with_full_members() {
        let now = Utc::now();
        let keys: Vec<SigningKey> = [SigningAlgorithm::Es256, SigningAlgorithm::Rs256]
            .into_iter()
            .map(|alg| {
                let new = generate_signing_key_for(alg, &kek(4)).unwrap();
                SigningKey {
                    kid: new.kid.clone(),
                    alg,
                    state: SigningKeyState::Active,
                    public_jwk: new.public_jwk,
                    created_at: now,
                    activate_after: None,
                    activated_at: Some(now),
                    retire_after: None,
                    retired_at: None,
                }
            })
            .collect();
        let set = serde_json::to_value(publishable_jwks(&keys, now)).unwrap();
        let members = set.as_object().unwrap();
        assert_eq!(members.len(), 1, "a JWK Set is an object with a keys array");
        for key in set["keys"].as_array().unwrap() {
            let key = key.as_object().unwrap();
            assert!(key.contains_key("kty") && key.contains_key("kid"));
            assert_eq!(key["use"], "sig");
            for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
                assert!(!key.contains_key(private), "{private}");
            }
            if key["kty"] == "EC" {
                assert_eq!(key["crv"], "P-256");
                for coordinate in ["x", "y"] {
                    let bytes = URL_SAFE_NO_PAD
                        .decode(key[coordinate].as_str().unwrap())
                        .unwrap();
                    assert_eq!(bytes.len(), 32, "full size, even with leading zeros");
                }
            }
        }
    }

    // req: rfc7638-3.3-a, rfc7638-3.3-b
    #[test]
    fn thumbprints_match_the_rfc_7638_example() {
        // RFC 7638 §3.1.
        let jwk = Jwk {
            kty: "RSA".to_string(),
            n: Some(
                "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
                    .to_string(),
            ),
            e: Some("AQAB".to_string()),
            kid: "2011-04-29".to_string(),
            alg: "RS256".to_string(),
            ..Jwk::default()
        };
        assert_eq!(
            thumbprint(&jwk).as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        // Members outside the required set never change it.
        let mut with_use = jwk.clone();
        with_use.use_ = "sig".to_string();
        assert_eq!(thumbprint(&with_use), thumbprint(&jwk));
        assert_eq!(
            thumbprint(&Jwk {
                kty: "oct".to_string(),
                ..Jwk::default()
            }),
            None
        );
    }

    #[test]
    fn ml_dsa_65_and_87_keys_seal_open_sign_and_verify() {
        let kek = kek(42);
        let ring = KeyEncryptionKeyRing::new(crate::signing_key::tests::kek(42));
        for alg in [SigningAlgorithm::MlDsa65, SigningAlgorithm::MlDsa87] {
            assert!(alg.is_post_quantum());
            assert_eq!(SigningAlgorithm::parse(alg.as_str()), Some(alg));
            let new = generate_signing_key_for(alg, &kek).unwrap();
            assert_eq!(new.public_jwk.kty, "AKP");
            assert_eq!(new.public_jwk.alg, alg.as_str());
            assert!(new.public_jwk.akp_pub.is_some());
            assert_eq!(
                thumbprint(&new.public_jwk).as_deref(),
                Some(new.kid.as_str())
            );

            let key = SigningKey {
                kid: new.kid.clone(),
                alg,
                state: SigningKeyState::Active,
                public_jwk: new.public_jwk.clone(),
                created_at: Utc::now(),
                activate_after: None,
                activated_at: Some(Utc::now()),
                retire_after: None,
                retired_at: None,
            };
            let signer = open_signer(&ring, &key, &new.sealed_private).unwrap();
            assert_eq!(signer.alg(), alg);
            let sig = tokio_test_block_on(signer.sign(b"header.payload")).unwrap();
            assert!(new.public_jwk.verify(alg, b"header.payload", &sig));
            assert!(!new.public_jwk.verify(alg, b"tampered", &sig));
            assert!(!new
                .public_jwk
                .verify(SigningAlgorithm::Es256, b"header.payload", &sig));
        }
    }

    /// The signer is async only so a KMS implementation can be; the local
    /// one never awaits, so polling it once completes it.
    fn tokio_test_block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn rsa_components_refuses_empty_or_all_zero_modulus() {
        for n in ["", "AA", "AAAA"] {
            let jwk = Jwk {
                kty: "RSA".into(),
                use_: "sig".into(),
                alg: "RS256".into(),
                kid: "k1".into(),
                crv: None,
                x: None,
                y: None,
                n: Some(n.into()),
                e: Some("AQAB".into()),
                akp_pub: None,
            };
            assert!(jwk.rsa_components().is_none(), "n={n:?}");
            assert!(jwk.spki_der().is_none(), "n={n:?}");
        }
    }
}
