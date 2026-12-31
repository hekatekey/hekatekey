//! JSON Web Signatures and keys as clients present them: the verification
//! half of JOSE (RFC 7515 JWS, RFC 7517 JWK, RFC 7518 algorithms) for
//! everything a client signs — client assertions (RFC 7523), request
//! objects (RFC 9101), software statements (RFC 7591) and authorization
//! grants (RFC 7523 §2.1) — plus a small signer used by tests and by
//! anything that needs to produce the same shapes.
//!
//! This is deliberately separate from [`crate::token`], which verifies this
//! deployment's OWN access tokens against its own ES256 key set. Here the
//! keys belong to someone else and arrive in whatever shape the client
//! registered, so every rule below is about refusing what must not be
//! trusted:
//!
//! - **The algorithm comes from an allowlist the caller passes**, never
//!   from the token alone. `none` is never on any list; an HMAC algorithm
//!   is only accepted with [`VerificationKeys::Secret`], an asymmetric one
//!   only with [`VerificationKeys::Public`] — so a public key can never be
//!   used as an HMAC secret (the classic algorithm-confusion attack,
//!   RFC 8725 §2.1).
//! - **The key must fit the algorithm**: `kty` (and `crv` for EC/OKP),
//!   plus the key's own `alg`, `use` and `key_ops` when it states them.
//! - **`kid`**: when the header names one, exactly that key is used, and it
//!   must be in the client's set; without one every fitting key is tried.
//! - **`crit`** is refused outright: no JWS extension is understood here.
//! - **JWE** (five segments) is recognised and refused with its own error,
//!   so a caller can answer "encryption not supported" precisely.
//! - A client's key set may only hold PUBLIC keys ([`parse_public_jwk_set`]):
//!   private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`) and symmetric
//!   keys (`oct`, `k`) are refused, and a set mixing signing and
//!   encryption keys must say `use` on every key.
//!
//! RSA keys shorter than 2048 bits are refused by the verifier (`ring`'s
//! `RSA_*_2048_8192_*` parameters).

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair as _};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

/// Nothing a client legitimately signs comes close; refusing bigger input
/// before decoding bounds the work an anonymous caller can cause.
pub const MAX_JWS_BYTES: usize = 64 * 1024;

/// A JWS `alg` this module can verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JwsAlgorithm {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    Es512,
    EdDsa,
    MlDsa65,
    MlDsa87,
    Hs256,
    Hs384,
    Hs512,
}

impl JwsAlgorithm {
    pub const ALL: [JwsAlgorithm; 15] = [
        JwsAlgorithm::Rs256,
        JwsAlgorithm::Rs384,
        JwsAlgorithm::Rs512,
        JwsAlgorithm::Ps256,
        JwsAlgorithm::Ps384,
        JwsAlgorithm::Ps512,
        JwsAlgorithm::Es256,
        JwsAlgorithm::Es384,
        JwsAlgorithm::Es512,
        JwsAlgorithm::EdDsa,
        JwsAlgorithm::MlDsa65,
        JwsAlgorithm::MlDsa87,
        JwsAlgorithm::Hs256,
        JwsAlgorithm::Hs384,
        JwsAlgorithm::Hs512,
    ];

    /// Every public-key algorithm, in the order metadata lists them.
    pub const ASYMMETRIC: [JwsAlgorithm; 12] = [
        JwsAlgorithm::Rs256,
        JwsAlgorithm::Rs384,
        JwsAlgorithm::Rs512,
        JwsAlgorithm::Ps256,
        JwsAlgorithm::Ps384,
        JwsAlgorithm::Ps512,
        JwsAlgorithm::Es256,
        JwsAlgorithm::Es384,
        JwsAlgorithm::Es512,
        JwsAlgorithm::EdDsa,
        JwsAlgorithm::MlDsa65,
        JwsAlgorithm::MlDsa87,
    ];

    /// Every shared-secret (HMAC) algorithm.
    pub const SYMMETRIC: [JwsAlgorithm; 3] = [
        JwsAlgorithm::Hs256,
        JwsAlgorithm::Hs384,
        JwsAlgorithm::Hs512,
    ];

    /// Every post-quantum signature algorithm (NIST FIPS 204).
    pub const POST_QUANTUM: [JwsAlgorithm; 2] = [JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87];

    pub fn as_str(self) -> &'static str {
        match self {
            JwsAlgorithm::Rs256 => "RS256",
            JwsAlgorithm::Rs384 => "RS384",
            JwsAlgorithm::Rs512 => "RS512",
            JwsAlgorithm::Ps256 => "PS256",
            JwsAlgorithm::Ps384 => "PS384",
            JwsAlgorithm::Ps512 => "PS512",
            JwsAlgorithm::Es256 => "ES256",
            JwsAlgorithm::Es384 => "ES384",
            JwsAlgorithm::Es512 => "ES512",
            JwsAlgorithm::EdDsa => "EdDSA",
            JwsAlgorithm::MlDsa65 => "ML-DSA-65",
            JwsAlgorithm::MlDsa87 => "ML-DSA-87",
            JwsAlgorithm::Hs256 => "HS256",
            JwsAlgorithm::Hs384 => "HS384",
            JwsAlgorithm::Hs512 => "HS512",
        }
    }

    /// Exact, case-sensitive (RFC 7515 §4.1.1: `alg` is case-sensitive).
    /// `none` and anything unknown are `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.as_str() == raw)
    }

    pub fn is_symmetric(self) -> bool {
        Self::SYMMETRIC.contains(&self)
    }

    /// Whether this algorithm is post-quantum (NIST FIPS 204).
    pub fn is_post_quantum(self) -> bool {
        Self::POST_QUANTUM.contains(&self)
    }

    /// The `kty` a key must have to verify this algorithm.
    fn key_type(self) -> &'static str {
        match self {
            JwsAlgorithm::Rs256
            | JwsAlgorithm::Rs384
            | JwsAlgorithm::Rs512
            | JwsAlgorithm::Ps256
            | JwsAlgorithm::Ps384
            | JwsAlgorithm::Ps512 => "RSA",
            JwsAlgorithm::Es256 | JwsAlgorithm::Es384 | JwsAlgorithm::Es512 => "EC",
            JwsAlgorithm::EdDsa => "OKP",
            JwsAlgorithm::MlDsa65 | JwsAlgorithm::MlDsa87 => "AKP",
            JwsAlgorithm::Hs256 | JwsAlgorithm::Hs384 | JwsAlgorithm::Hs512 => "oct",
        }
    }

    /// The curve an EC/OKP key must be on, where the algorithm fixes one.
    fn curve(self) -> Option<&'static str> {
        match self {
            JwsAlgorithm::Es256 => Some("P-256"),
            JwsAlgorithm::Es384 => Some("P-384"),
            JwsAlgorithm::Es512 => Some("P-521"),
            JwsAlgorithm::EdDsa => Some("Ed25519"),
            _ => None,
        }
    }
}

impl std::fmt::Display for JwsAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse a list of algorithm names, dropping unknown ones.
pub fn parse_algorithms<S: AsRef<str>>(names: &[S]) -> Vec<JwsAlgorithm> {
    names
        .iter()
        .filter_map(|name| JwsAlgorithm::parse(name.as_ref()))
        .collect()
}

// ── keys ─────────────────────────────────────────────────────────────────

/// Why a key set was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwkError {
    #[error("a JWK Set must be a JSON object with a `keys` array")]
    NotAKeySet,
    #[error("key {index}: {reason}")]
    InvalidKey { index: usize, reason: String },
    #[error("key {index} carries private or symmetric key material; only public keys are allowed")]
    PrivateMaterial { index: usize },
    #[error(
        "the set mixes signing and encryption keys, so every key must state `use` (key {index} does not)"
    )]
    MissingUse { index: usize },
    #[error("two keys share the `kid` {0:?}")]
    DuplicateKid(String),
}

/// One public key (RFC 7517), as much of it as verification needs, plus
/// the member names it was published with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    /// `sig` or `enc` (RFC 7517 §4.2), when stated.
    pub use_: Option<String>,
    pub alg: Option<String>,
    pub key_ops: Option<Vec<String>>,
    pub crv: Option<String>,
    /// Decoded key material: RSA `n`/`e`, EC `x`/`y`, OKP `x`, AKP `pub`.
    n: Vec<u8>,
    e: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
    akp_pub: Vec<u8>,
    /// The key as published, for echoing it back unchanged.
    pub raw: Map<String, Value>,
}

impl Jwk {
    /// Whether this key may verify signatures made with `alg`.
    pub fn fits(&self, alg: JwsAlgorithm) -> bool {
        if alg.is_symmetric() || self.kty != alg.key_type() {
            return false;
        }
        if let Some(curve) = alg.curve() {
            if self.crv.as_deref() != Some(curve) {
                return false;
            }
        }
        if self.alg.as_deref().is_some_and(|own| own != alg.as_str()) {
            return false;
        }
        if self.use_.as_deref().is_some_and(|usage| usage != "sig") {
            return false;
        }
        if let Some(ops) = &self.key_ops {
            if !ops.iter().any(|op| op == "verify") {
                return false;
            }
        }
        true
    }

    fn is_encryption_key(&self) -> bool {
        self.use_.as_deref() == Some("enc")
            || self.key_ops.as_ref().is_some_and(|ops| {
                ops.iter()
                    .any(|op| matches!(op.as_str(), "encrypt" | "wrapKey" | "deriveKey"))
            })
    }

    fn verify(&self, alg: JwsAlgorithm, message: &[u8], sig: &[u8]) -> bool {
        use signature::{RsaPublicKeyComponents, UnparsedPublicKey};
        let rsa = |params: &'static signature::RsaParameters| {
            RsaPublicKeyComponents {
                n: &self.n,
                e: &self.e,
            }
            .verify(params, message, sig)
            .is_ok()
        };
        match alg {
            JwsAlgorithm::Rs256 => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            JwsAlgorithm::Rs384 => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            JwsAlgorithm::Rs512 => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            JwsAlgorithm::Ps256 => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            JwsAlgorithm::Ps384 => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            JwsAlgorithm::Ps512 => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            JwsAlgorithm::Es256 | JwsAlgorithm::Es384 | JwsAlgorithm::Es512 => {
                let params = match alg {
                    JwsAlgorithm::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
                    JwsAlgorithm::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
                    _ => &signature::ECDSA_P521_SHA512_FIXED,
                };
                let mut point = Vec::with_capacity(1 + self.x.len() + self.y.len());
                point.push(0x04);
                point.extend_from_slice(&self.x);
                point.extend_from_slice(&self.y);
                UnparsedPublicKey::new(params, point)
                    .verify(message, sig)
                    .is_ok()
            }
            JwsAlgorithm::EdDsa => UnparsedPublicKey::new(&signature::ED25519, &self.x)
                .verify(message, sig)
                .is_ok(),
            JwsAlgorithm::MlDsa65 => crate::pqc::ml_dsa_verify(
                crate::pqc::MlDsaVariant::MlDsa65,
                &self.akp_pub,
                message,
                sig,
            ),
            JwsAlgorithm::MlDsa87 => crate::pqc::ml_dsa_verify(
                crate::pqc::MlDsaVariant::MlDsa87,
                &self.akp_pub,
                message,
                sig,
            ),
            JwsAlgorithm::Hs256 | JwsAlgorithm::Hs384 | JwsAlgorithm::Hs512 => false,
        }
    }
}

/// A set of public keys (RFC 7517 §5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// The key named `kid`.
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|key| key.kid.as_deref() == Some(kid))
    }

    /// Whether any key could verify `alg`.
    pub fn supports(&self, alg: JwsAlgorithm) -> bool {
        self.keys.iter().any(|key| key.fits(alg))
    }

    /// The set as published (`{"keys": [...]}`).
    pub fn to_value(&self) -> Value {
        Value::Object(Map::from_iter([(
            "keys".to_string(),
            Value::Array(
                self.keys
                    .iter()
                    .map(|key| Value::Object(key.raw.clone()))
                    .collect(),
            ),
        )]))
    }
}

/// Members that only a private or symmetric key has (RFC 7518 §6.2.2,
/// §6.3.2, §6.4.1; RFC 8037 §2 for OKP `d`; JOSE PQC AKP `priv`).
const PRIVATE_MEMBERS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

fn b64_member(key: &Map<String, Value>, name: &str) -> Result<Vec<u8>, String> {
    let raw = key
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{name}` is required"))?;
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| format!("`{name}` is not base64url"))
}

fn opt_string(key: &Map<String, Value>, name: &str) -> Result<Option<String>, String> {
    match key.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{name}` must be a string")),
    }
}

fn parse_key(key: &Map<String, Value>) -> Result<Jwk, String> {
    let kty = opt_string(key, "kty")?.ok_or("`kty` is required")?;
    let use_ = opt_string(key, "use")?;
    if let Some(usage) = &use_ {
        if usage != "sig" && usage != "enc" {
            return Err(format!("`use` must be `sig` or `enc`, not {usage:?}"));
        }
    }
    let key_ops = match key.get("key_ops") {
        None => None,
        Some(Value::Array(ops)) => Some(
            ops.iter()
                .map(|op| op.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or("`key_ops` must be an array of strings")?,
        ),
        Some(_) => return Err("`key_ops` must be an array of strings".to_string()),
    };
    let crv = opt_string(key, "crv")?;
    let mut jwk = Jwk {
        kid: opt_string(key, "kid")?,
        alg: opt_string(key, "alg")?,
        use_,
        key_ops,
        crv,
        n: Vec::new(),
        e: Vec::new(),
        x: Vec::new(),
        y: Vec::new(),
        akp_pub: Vec::new(),
        raw: key.clone(),
        kty: kty.clone(),
    };
    match kty.as_str() {
        "RSA" => {
            jwk.n = b64_member(key, "n")?;
            jwk.e = b64_member(key, "e")?;
            if jwk.n.is_empty() || jwk.e.is_empty() {
                return Err("`n` and `e` must not be empty".to_string());
            }
        }
        "EC" => {
            let size = match jwk.crv.as_deref() {
                Some("P-256") => 32,
                Some("P-384") => 48,
                Some("P-521") => 66,
                Some(other) => return Err(format!("unsupported EC curve {other:?}")),
                None => return Err("`crv` is required for an EC key".to_string()),
            };
            jwk.x = b64_member(key, "x")?;
            jwk.y = b64_member(key, "y")?;
            if jwk.x.len() != size || jwk.y.len() != size {
                return Err("`x`/`y` have the wrong length for the curve".to_string());
            }
        }
        "OKP" => {
            match jwk.crv.as_deref() {
                Some("Ed25519") | Some("X25519") => {}
                Some("Ed448") | Some("X448") => {}
                _ => return Err("`crv` must name an RFC 8037 curve".to_string()),
            }
            jwk.x = b64_member(key, "x")?;
        }
        "AKP" => {
            let expected_len = match jwk.alg.as_deref() {
                Some("ML-DSA-65") => 1952,
                Some("ML-DSA-87") => 2592,
                _ => return Err("`alg` must be `ML-DSA-65` or `ML-DSA-87` for an AKP key".into()),
            };
            jwk.akp_pub = b64_member(key, "pub")?;
            if jwk.akp_pub.len() != expected_len {
                return Err(format!(
                    "`pub` has the wrong length for {} (expected {expected_len} bytes)",
                    jwk.alg.as_deref().unwrap_or_default()
                ));
            }
        }
        "oct" => {}
        other => return Err(format!("unsupported key type {other:?}")),
    }
    Ok(jwk)
}

impl Jwk {
    /// The RFC 7638 JWK SHA-256 thumbprint, base64url: SHA-256 over the
    /// required members of the key type in lexicographic order, without
    /// whitespace. What DPoP binds a token to (`cnf.jkt`, RFC 9449 §6.1)
    /// and what `dpop_jkt` names. `None` for a key type without a defined
    /// thumbprint input (`oct`).
    pub fn thumbprint(&self) -> Option<String> {
        use sha2::{Digest, Sha256};
        let member = |name: &str| self.raw.get(name).and_then(Value::as_str);
        let required: Vec<(&str, &str)> = match self.kty.as_str() {
            "EC" => vec![
                ("crv", member("crv")?),
                ("kty", "EC"),
                ("x", member("x")?),
                ("y", member("y")?),
            ],
            "OKP" => vec![("crv", member("crv")?), ("kty", "OKP"), ("x", member("x")?)],
            "RSA" => vec![("e", member("e")?), ("kty", "RSA"), ("n", member("n")?)],
            "AKP" => vec![
                ("alg", member("alg")?),
                ("kty", "AKP"),
                ("pub", member("pub")?),
            ],
            _ => return None,
        };
        let canonical = format!(
            "{{{}}}",
            required
                .iter()
                .map(|(k, v)| format!("{}:{}", Value::from(*k), Value::from(*v)))
                .collect::<Vec<_>>()
                .join(",")
        );
        Some(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
    }
}

/// Parse one PUBLIC key (e.g. the `jwk` header of a DPoP proof, RFC 9449
/// §4.2): the same rules as one member of [`parse_public_jwk_set`] —
/// private and symmetric material refused.
pub fn parse_public_jwk(value: &Value) -> Result<Jwk, JwkError> {
    let set = parse_public_jwk_set(&serde_json::json!({ "keys": [value] }))?;
    set.keys.into_iter().next().ok_or(JwkError::NotAKeySet)
}

/// Parse and validate a client's key set: a JSON object with a `keys`
/// array of PUBLIC keys. Refuses private or symmetric material, malformed
/// keys, duplicate `kid`s, and a set mixing signing and encryption keys in
/// which some key does not state `use` (OpenID Connect Registration §2,
/// `jwks_uri`).
pub fn parse_public_jwk_set(value: &Value) -> Result<JwkSet, JwkError> {
    let keys = value
        .as_object()
        .and_then(|set| set.get("keys"))
        .and_then(Value::as_array)
        .ok_or(JwkError::NotAKeySet)?;
    let mut parsed = Vec::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        let object = key.as_object().ok_or_else(|| JwkError::InvalidKey {
            index,
            reason: "not a JSON object".to_string(),
        })?;
        if object.get("kty").and_then(Value::as_str) == Some("oct")
            || PRIVATE_MEMBERS
                .iter()
                .any(|name| object.contains_key(*name))
        {
            return Err(JwkError::PrivateMaterial { index });
        }
        parsed.push(parse_key(object).map_err(|reason| JwkError::InvalidKey { index, reason })?);
    }
    if parsed.iter().any(Jwk::is_encryption_key) {
        if let Some(index) = parsed.iter().position(|key| key.use_.is_none()) {
            return Err(JwkError::MissingUse { index });
        }
    }
    // Keys sharing a `kid` must still be told apart by what they are for
    // (FAPI 2.0 §5.4.3: the verifier selects by kty, use, alg, crv): two
    // that nothing distinguishes are refused.
    type Description<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );
    let mut described: Vec<Description<'_>> = parsed
        .iter()
        .filter_map(|key| {
            Some((
                key.kid.as_deref()?,
                key.kty.as_str(),
                key.use_.as_deref(),
                key.alg.as_deref(),
                key.crv.as_deref(),
            ))
        })
        .collect();
    described.sort_unstable();
    if let Some(pair) = described.windows(2).find(|pair| pair[0] == pair[1]) {
        return Err(JwkError::DuplicateKid(pair[0].0.to_string()));
    }
    Ok(JwkSet { keys: parsed })
}

// ── compact JWS ──────────────────────────────────────────────────────────

/// Why a JWS was refused. Messages are safe to return to the client that
/// sent it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    #[error("not a compact JWS")]
    Malformed,
    #[error("the JWT is larger than allowed")]
    TooLarge,
    #[error("encrypted JWTs (JWE) are not supported")]
    Encrypted,
    #[error("the JWT is not signed (alg {0:?} is not allowed)")]
    AlgorithmNotAllowed(String),
    #[error("the JWS header lists critical extensions this server does not understand")]
    CriticalHeader,
    #[error("no key of the client matches the JWT's kid/alg")]
    NoMatchingKey,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("the payload is not a JSON object")]
    NotJsonObject,
}

/// The protected header, as far as verification reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsHeader {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
    pub raw: Map<String, Value>,
}

/// A compact JWS split into its parts; nothing in it is trusted until
/// [`CompactJws::verify`] returns.
#[derive(Debug, Clone)]
pub struct CompactJws {
    pub header: JwsHeader,
    payload: Vec<u8>,
    signing_input: String,
    signature: Vec<u8>,
}

/// Whether `raw` has the shape of a compact JWE (five segments).
pub fn looks_like_jwe(raw: &str) -> bool {
    raw.split('.').count() == 5
}

impl CompactJws {
    /// Split and decode, without verifying. Refuses oversize input, JWE,
    /// and anything not exactly three base64url segments with a JSON
    /// object header naming an `alg`.
    pub fn parse(raw: &str) -> Result<Self, JwsError> {
        if raw.len() > MAX_JWS_BYTES {
            return Err(JwsError::TooLarge);
        }
        if looks_like_jwe(raw) {
            return Err(JwsError::Encrypted);
        }
        let mut parts = raw.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwsError::Malformed);
        };
        let decode = |part: &str| {
            URL_SAFE_NO_PAD
                .decode(part)
                .map_err(|_| JwsError::Malformed)
        };
        let header_raw =
            parse_json_object_strict(&decode(header_b64)?).ok_or(JwsError::Malformed)?;
        let alg = header_raw
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(JwsError::Malformed)?
            .to_string();
        let optional_string = |name: &str| -> Result<Option<String>, JwsError> {
            match header_raw.get(name) {
                None => Ok(None),
                Some(Value::String(value)) => Ok(Some(value.clone())),
                Some(_) => Err(JwsError::Malformed),
            }
        };
        let header = JwsHeader {
            kid: optional_string("kid")?,
            typ: optional_string("typ")?,
            alg,
            raw: header_raw.clone(),
        };
        Ok(CompactJws {
            header,
            payload: decode(payload_b64)?,
            signing_input: format!("{header_b64}.{payload_b64}"),
            signature: decode(sig_b64)?,
        })
    }

    /// The algorithm the header claims, if it is one this module knows.
    pub fn algorithm(&self) -> Option<JwsAlgorithm> {
        JwsAlgorithm::parse(&self.header.alg)
    }

    /// Verify with `keys`, accepting only algorithms in `allowed`. Returns
    /// the algorithm that verified.
    #[tracing::instrument(skip_all, name = "identity.jws.verify", fields(alg = %self.header.alg))]
    pub fn verify(
        &self,
        keys: VerificationKeys<'_>,
        allowed: &[JwsAlgorithm],
    ) -> Result<JwsAlgorithm, JwsError> {
        let alg = self
            .algorithm()
            .filter(|alg| allowed.contains(alg))
            .ok_or_else(|| JwsError::AlgorithmNotAllowed(self.header.alg.clone()))?;
        if self.header.raw.contains_key("crit") {
            return Err(JwsError::CriticalHeader);
        }
        let message = self.signing_input.as_bytes();
        match keys {
            VerificationKeys::Secret(secret) => {
                let algorithm = match alg {
                    JwsAlgorithm::Hs256 => aws_lc_rs::hmac::HMAC_SHA256,
                    JwsAlgorithm::Hs384 => aws_lc_rs::hmac::HMAC_SHA384,
                    JwsAlgorithm::Hs512 => aws_lc_rs::hmac::HMAC_SHA512,
                    _ => return Err(JwsError::NoMatchingKey),
                };
                if secret.is_empty() {
                    return Err(JwsError::NoMatchingKey);
                }
                aws_lc_rs::hmac::verify(
                    &aws_lc_rs::hmac::Key::new(algorithm, secret),
                    message,
                    &self.signature,
                )
                .map(|()| alg)
                .map_err(|_| JwsError::BadSignature)
            }
            VerificationKeys::Public(set) => {
                if alg.is_symmetric() {
                    return Err(JwsError::NoMatchingKey);
                }
                // Every key of the `kid` (several may share one, told apart
                // by kty/use/alg/crv — FAPI 2.0 §5.4.3), or every key.
                let candidates: Vec<&Jwk> = match &self.header.kid {
                    Some(kid) => set
                        .keys
                        .iter()
                        .filter(|key| key.kid.as_deref() == Some(kid.as_str()))
                        .collect(),
                    None => set.keys.iter().collect(),
                };
                let fitting: Vec<&Jwk> = candidates.into_iter().filter(|k| k.fits(alg)).collect();
                if fitting.is_empty() {
                    return Err(JwsError::NoMatchingKey);
                }
                if fitting
                    .iter()
                    .any(|key| key.verify(alg, message, &self.signature))
                {
                    Ok(alg)
                } else {
                    Err(JwsError::BadSignature)
                }
            }
        }
    }

    /// The payload as a JSON object. Only meaningful after
    /// [`Self::verify`].
    pub fn claims(&self) -> Result<Map<String, Value>, JwsError> {
        parse_json_object_strict(&self.payload).ok_or(JwsError::NotJsonObject)
    }

    /// The payload as a JSON object WITHOUT verification — only to read
    /// which key to verify with (e.g. `iss` to find a trusted issuer).
    pub fn unverified_claims(&self) -> Result<Map<String, Value>, JwsError> {
        self.claims()
    }
}

/// What a signature is checked against.
#[derive(Debug, Clone, Copy)]
pub enum VerificationKeys<'a> {
    /// A client's public keys: asymmetric algorithms only.
    Public(&'a JwkSet),
    /// A shared secret (`client_secret_jwt`): HMAC algorithms only.
    Secret(&'a [u8]),
}

// ── registered claims ────────────────────────────────────────────────────

/// Why the claims of a verified JWT were refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimError {
    #[error("the `{0}` claim is missing")]
    Missing(&'static str),
    #[error("the `{0}` claim is malformed")]
    Malformed(&'static str),
    #[error("the JWT has expired")]
    Expired,
    #[error("the JWT is not valid yet")]
    NotYetValid,
    #[error("the JWT was issued in the future")]
    IssuedInFuture,
    #[error("the JWT's lifetime is longer than allowed")]
    LifetimeTooLong,
    #[error("the `{claim}` claim has the wrong value")]
    Mismatch { claim: &'static str },
}

/// A string claim, required.
pub fn string_claim<'a>(
    claims: &'a Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, ClaimError> {
    match claims.get(name) {
        None | Some(Value::Null) => Err(ClaimError::Missing(name)),
        Some(Value::String(s)) if !s.is_empty() => Ok(s),
        Some(_) => Err(ClaimError::Malformed(name)),
    }
}

/// A NumericDate claim (RFC 7519 §2), optional. Fractions are truncated.
pub fn numeric_claim(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<i64>, ClaimError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                return Ok(Some(i));
            }
            let Some(f) = n.as_f64() else {
                return Err(ClaimError::Malformed(name));
            };
            // i64::MAX is 2^63 - 1, which rounds up to 2^63 (9223372036854775808.0) in f64.
            const MAX_EXCLUSIVE: f64 = 9_223_372_036_854_775_808.0;
            if !f.is_finite() || f < (i64::MIN as f64) || f >= MAX_EXCLUSIVE {
                return Err(ClaimError::Malformed(name));
            }
            Ok(Some(f.trunc() as i64))
        }
        Some(_) => Err(ClaimError::Malformed(name)),
    }
}

/// Deserialize a JSON object while rejecting duplicate member names anywhere in
/// the object (RFC 7515 §4, RFC 7519 §4).
fn parse_json_object_strict(bytes: &[u8]) -> Option<Map<String, Value>> {
    struct StrictValue;

    impl<'de> serde::de::DeserializeSeed<'de> for StrictValue {
        type Value = Value;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct StrictVisitor;

            impl<'de> serde::de::Visitor<'de> for StrictVisitor {
                type Value = Value;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                    Ok(Value::Bool(v))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                    Ok(Value::Number(v.into()))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                    Ok(Value::Number(v.into()))
                }

                fn visit_f64<E>(self, v: f64) -> Result<Value, E>
                where
                    E: serde::de::Error,
                {
                    serde_json::Number::from_f64(v)
                        .map(Value::Number)
                        .ok_or_else(|| E::custom("non-finite JSON number"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                    Ok(Value::String(v.to_string()))
                }

                fn visit_string<E>(self, v: String) -> Result<Value, E> {
                    Ok(Value::String(v))
                }

                fn visit_none<E>(self) -> Result<Value, E> {
                    Ok(Value::Null)
                }

                fn visit_unit<E>(self) -> Result<Value, E> {
                    Ok(Value::Null)
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut items = Vec::new();
                    while let Some(item) = seq.next_element_seed(StrictValue)? {
                        items.push(item);
                    }
                    Ok(Value::Array(items))
                }

                fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut out = Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if out.contains_key(&key) {
                            return Err(serde::de::Error::custom("duplicate JSON key"));
                        }
                        let value = map.next_value_seed(StrictValue)?;
                        out.insert(key, value);
                    }
                    Ok(Value::Object(out))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = serde::de::DeserializeSeed::deserialize(StrictValue, &mut de).ok()?;
    de.end().ok()?;
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// The `aud` values: one string or an array of strings (RFC 7519 §4.1.3).
pub fn audiences(claims: &Map<String, Value>) -> Result<Vec<String>, ClaimError> {
    match claims.get("aud") {
        None | Some(Value::Null) => Err(ClaimError::Missing("aud")),
        Some(Value::String(one)) => Ok(vec![one.clone()]),
        Some(Value::Array(many)) if !many.is_empty() => many
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or(ClaimError::Malformed("aud")),
        Some(_) => Err(ClaimError::Malformed("aud")),
    }
}

/// Time rules applied to a JWT's `exp`/`nbf`/`iat`.
#[derive(Debug, Clone, Copy)]
pub struct TimeRules {
    pub now: DateTime<Utc>,
    /// Clock-skew tolerance, both ways.
    pub leeway_seconds: i64,
    pub require_exp: bool,
    /// `exp` may be at most this far after `now` (bounds how long a replay
    /// cache has to remember a `jti`). `None`: unbounded.
    pub max_lifetime_seconds: Option<i64>,
}

impl TimeRules {
    /// How long a replay cache must remember the `jti` of a token expiring at
    /// `exp`: as long as [`check_times`] still accepts it, leeway included.
    pub fn accepted_until(&self, exp: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(exp.saturating_add(self.leeway_seconds).saturating_add(1), 0)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }
}

/// Check `exp`, `nbf` and `iat` (RFC 7519 §4.1.4-4.1.6). Returns `exp`.
pub fn check_times(
    claims: &Map<String, Value>,
    rules: &TimeRules,
) -> Result<Option<i64>, ClaimError> {
    let now = rules.now.timestamp();
    // Saturating: the claims are attacker-chosen and may sit at i64::MAX.
    let exp = numeric_claim(claims, "exp")?;
    match exp {
        None if rules.require_exp => return Err(ClaimError::Missing("exp")),
        Some(exp) if now > exp.saturating_add(rules.leeway_seconds) => {
            return Err(ClaimError::Expired)
        }
        Some(exp) => {
            if let Some(max) = rules.max_lifetime_seconds {
                if exp > now.saturating_add(max).saturating_add(rules.leeway_seconds) {
                    return Err(ClaimError::LifetimeTooLong);
                }
            }
        }
        None => {}
    }
    if let Some(nbf) = numeric_claim(claims, "nbf")? {
        if nbf > now.saturating_add(rules.leeway_seconds) {
            return Err(ClaimError::NotYetValid);
        }
    }
    if let Some(iat) = numeric_claim(claims, "iat")? {
        if iat > now.saturating_add(rules.leeway_seconds) {
            return Err(ClaimError::IssuedInFuture);
        }
    }
    Ok(exp)
}

// ── signing ──────────────────────────────────────────────────────────────

/// A key that signs compact JWSs. Used by tests (as the client side of
/// every flow) and by anything that must produce these shapes. Keys are
/// generated with, or loaded into, `ring`.
pub enum JwsSigningKey {
    Hmac {
        alg: JwsAlgorithm,
        secret: Zeroizing<Vec<u8>>,
    },
    Ecdsa {
        alg: JwsAlgorithm,
        pair: signature::EcdsaKeyPair,
    },
    Ed25519(signature::Ed25519KeyPair),
    Rsa {
        alg: JwsAlgorithm,
        pair: signature::RsaKeyPair,
    },
    MlDsa {
        alg: JwsAlgorithm,
        pair: crate::pqc::MlDsaKeyPair,
    },
}

impl std::fmt::Debug for JwsSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JwsSigningKey({})", self.algorithm())
    }
}

fn signing_error(e: impl std::fmt::Display) -> hekatekey_core::Error {
    hekatekey_core::Error::Internal(format!("JWS signing key: {e}"))
}

impl JwsSigningKey {
    /// An HMAC key (`client_secret_jwt`).
    pub fn hmac(alg: JwsAlgorithm, secret: &[u8]) -> Self {
        JwsSigningKey::Hmac {
            alg,
            secret: Zeroizing::new(secret.to_vec()),
        }
    }

    /// A fresh P-256 (`ES256`), P-384 (`ES384`) or P-521 (`ES512`) key.
    pub fn generate_ec(alg: JwsAlgorithm) -> Result<Self, hekatekey_core::Error> {
        let params = match alg {
            JwsAlgorithm::Es256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            JwsAlgorithm::Es384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            JwsAlgorithm::Es512 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
            other => return Err(signing_error(format!("{other} is not an EC algorithm"))),
        };
        let rng = SystemRandom::new();
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(params, &rng).map_err(signing_error)?;
        let pair =
            signature::EcdsaKeyPair::from_pkcs8(params, pkcs8.as_ref()).map_err(signing_error)?;
        Ok(JwsSigningKey::Ecdsa { alg, pair })
    }

    /// A P-256 (`ES256`), P-384 (`ES384`) or P-521 (`ES512`) key from
    /// PKCS#8 DER: a service's `private_key_jwt` key loaded from a file.
    pub fn ec_from_pkcs8(alg: JwsAlgorithm, der: &[u8]) -> Result<Self, hekatekey_core::Error> {
        let params = match alg {
            JwsAlgorithm::Es256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            JwsAlgorithm::Es384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            JwsAlgorithm::Es512 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
            other => return Err(signing_error(format!("{other} is not an EC algorithm"))),
        };
        let pair = signature::EcdsaKeyPair::from_pkcs8(params, der).map_err(signing_error)?;
        Ok(JwsSigningKey::Ecdsa { alg, pair })
    }

    /// A fresh Ed25519 (`EdDSA`) key.
    pub fn generate_ed25519() -> Result<Self, hekatekey_core::Error> {
        let rng = SystemRandom::new();
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(signing_error)?;
        let pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(signing_error)?;
        Ok(JwsSigningKey::Ed25519(pair))
    }

    /// An RSA key from PKCS#8 DER, signing with `alg` (RS*/PS*).
    pub fn rsa_from_pkcs8(alg: JwsAlgorithm, der: &[u8]) -> Result<Self, hekatekey_core::Error> {
        if JwsAlgorithm::parse(alg.as_str()).map(JwsAlgorithm::key_type) != Some("RSA") {
            return Err(signing_error(format!("{alg} is not an RSA algorithm")));
        }
        let pair = signature::RsaKeyPair::from_pkcs8(der).map_err(signing_error)?;
        Ok(JwsSigningKey::Rsa { alg, pair })
    }

    /// A fresh post-quantum ML-DSA-65 or ML-DSA-87 (FIPS 204) key.
    pub fn generate_ml_dsa(alg: JwsAlgorithm) -> Result<Self, hekatekey_core::Error> {
        let variant = match alg {
            JwsAlgorithm::MlDsa65 => crate::pqc::MlDsaVariant::MlDsa65,
            JwsAlgorithm::MlDsa87 => crate::pqc::MlDsaVariant::MlDsa87,
            other => return Err(signing_error(format!("{other} is not an ML-DSA algorithm"))),
        };
        Ok(JwsSigningKey::MlDsa {
            alg,
            pair: crate::pqc::MlDsaKeyPair::from_seed(
                variant,
                &crate::pqc::generate_ml_dsa_seed(),
            )?,
        })
    }

    pub fn algorithm(&self) -> JwsAlgorithm {
        match self {
            JwsSigningKey::Hmac { alg, .. }
            | JwsSigningKey::Ecdsa { alg, .. }
            | JwsSigningKey::Rsa { alg, .. }
            | JwsSigningKey::MlDsa { alg, .. } => *alg,
            JwsSigningKey::Ed25519(_) => JwsAlgorithm::EdDsa,
        }
    }

    /// Base64url-encoded `(n, e)` for an RSA signing key.
    pub fn rsa_components(&self) -> Option<(String, String)> {
        match self {
            JwsSigningKey::Rsa { pair, .. } => {
                let public = pair.public_key();
                Some((
                    URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
                    URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
                ))
            }
            _ => None,
        }
    }

    /// The public JWK (`None` for an HMAC key), with `kid`, `alg` and
    /// `use: sig`.
    pub fn public_jwk(&self, kid: &str) -> Option<Value> {
        let b64 = |bytes: &[u8]| Value::String(URL_SAFE_NO_PAD.encode(bytes));
        let mut key = Map::new();
        match self {
            JwsSigningKey::Hmac { .. } => return None,
            JwsSigningKey::Ecdsa { alg, pair } => {
                let point = pair.public_key().as_ref();
                let size = (point.len() - 1) / 2;
                key.insert("kty".into(), "EC".into());
                key.insert(
                    "crv".into(),
                    alg.curve().expect("EC algorithm has a curve").into(),
                );
                key.insert("x".into(), b64(&point[1..1 + size]));
                key.insert("y".into(), b64(&point[1 + size..]));
            }
            JwsSigningKey::Ed25519(pair) => {
                key.insert("kty".into(), "OKP".into());
                key.insert("crv".into(), "Ed25519".into());
                key.insert("x".into(), b64(pair.public_key().as_ref()));
            }
            JwsSigningKey::Rsa { pair, .. } => {
                let public = pair.public_key();
                key.insert("kty".into(), "RSA".into());
                key.insert(
                    "n".into(),
                    b64(public.modulus().big_endian_without_leading_zero()),
                );
                key.insert(
                    "e".into(),
                    b64(public.exponent().big_endian_without_leading_zero()),
                );
            }
            JwsSigningKey::MlDsa { pair, .. } => {
                key.insert("kty".into(), "AKP".into());
                key.insert("pub".into(), b64(pair.public_key_bytes()));
            }
        }
        key.insert("kid".into(), kid.into());
        key.insert("alg".into(), self.algorithm().as_str().into());
        key.insert("use".into(), "sig".into());
        Some(Value::Object(key))
    }

    /// Sign `claims` as a compact JWS. `header` holds any members besides
    /// `alg` (e.g. `kid`, `typ`); `alg` is inserted from the key's algorithm.
    #[tracing::instrument(skip_all, name = "identity.jws.sign", fields(alg = %self.algorithm()))]
    pub fn sign(&self, header: &Value, claims: &Value) -> Result<String, hekatekey_core::Error> {
        let mut header = header.as_object().cloned().unwrap_or_default();
        header.insert("alg".into(), self.algorithm().as_str().into());
        self.sign_raw_header(&Value::Object(header), claims)
    }

    /// Sign `claims` with `header` serialized verbatim without overwriting `alg`.
    /// Intended for tests that verify how verifiers reject missing or mismatched
    /// `alg` header parameters.
    #[doc(hidden)]
    pub fn sign_raw_header(
        &self,
        header: &Value,
        claims: &Value,
    ) -> Result<String, hekatekey_core::Error> {
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).map_err(signing_error)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(signing_error)?)
        );
        let rng = SystemRandom::new();
        let signature = match self {
            JwsSigningKey::Hmac { alg, secret } => {
                let algorithm = match alg {
                    JwsAlgorithm::Hs256 => aws_lc_rs::hmac::HMAC_SHA256,
                    JwsAlgorithm::Hs384 => aws_lc_rs::hmac::HMAC_SHA384,
                    JwsAlgorithm::Hs512 => aws_lc_rs::hmac::HMAC_SHA512,
                    other => return Err(signing_error(format!("{other} is not HMAC"))),
                };
                aws_lc_rs::hmac::sign(
                    &aws_lc_rs::hmac::Key::new(algorithm, secret),
                    signing_input.as_bytes(),
                )
                .as_ref()
                .to_vec()
            }
            JwsSigningKey::Ecdsa { pair, .. } => pair
                .sign(&rng, signing_input.as_bytes())
                .map_err(signing_error)?
                .as_ref()
                .to_vec(),
            JwsSigningKey::Ed25519(pair) => pair.sign(signing_input.as_bytes()).as_ref().to_vec(),
            JwsSigningKey::Rsa { alg, pair } => {
                let padding: &'static dyn signature::RsaEncoding = match alg {
                    JwsAlgorithm::Rs256 => &signature::RSA_PKCS1_SHA256,
                    JwsAlgorithm::Rs384 => &signature::RSA_PKCS1_SHA384,
                    JwsAlgorithm::Rs512 => &signature::RSA_PKCS1_SHA512,
                    JwsAlgorithm::Ps256 => &signature::RSA_PSS_SHA256,
                    JwsAlgorithm::Ps384 => &signature::RSA_PSS_SHA384,
                    _ => &signature::RSA_PSS_SHA512,
                };
                let mut out = vec![0u8; pair.public_modulus_len()];
                pair.sign(padding, &rng, signing_input.as_bytes(), &mut out)
                    .map_err(signing_error)?;
                out
            }
            JwsSigningKey::MlDsa { pair, .. } => pair.sign(signing_input.as_bytes())?,
        };
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        ))
    }
}

/// A 2048-bit RSA key in PKCS#8 DER, for tests only: `ring` cannot
/// generate RSA keys, and RS256 is mandatory to implement (RFC 7523 §5,
/// OpenID Connect Registration §2). Never use it for anything real — it is
/// published in this source file.
#[doc(hidden)]
pub fn test_rsa_pkcs8() -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(TEST_RSA_PKCS8_B64.split_whitespace().collect::<String>())
        .expect("test key is base64")
}

const TEST_RSA_PKCS8_B64: &str = include_str!("jose_test_rsa_key.b64");

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc_7638_thumbprints() {
        // RFC 7638 §3.1.
        let key = parse_public_jwk(&json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        }))
        .unwrap();
        assert_eq!(
            key.thumbprint().as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        assert!(matches!(
            parse_public_jwk(&json!({ "kty": "EC", "crv": "P-256", "x": "a", "y": "b", "d": "c" })),
            Err(JwkError::PrivateMaterial { .. })
        ));
    }

    fn set_of(keys: &[&JwsSigningKey]) -> JwkSet {
        let keys: Vec<Value> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| k.public_jwk(&format!("k{i}")).unwrap())
            .collect();
        parse_public_jwk_set(&json!({ "keys": keys })).unwrap()
    }

    fn rsa(alg: JwsAlgorithm) -> JwsSigningKey {
        JwsSigningKey::rsa_from_pkcs8(alg, &test_rsa_pkcs8()).unwrap()
    }

    // req: rfc7523-5-a, oidc-registration-2-aa, oidc-registration-2-ae
    #[test]
    fn every_asymmetric_algorithm_signs_and_verifies() {
        let keys = vec![
            rsa(JwsAlgorithm::Rs256),
            rsa(JwsAlgorithm::Rs384),
            rsa(JwsAlgorithm::Rs512),
            rsa(JwsAlgorithm::Ps256),
            rsa(JwsAlgorithm::Ps384),
            rsa(JwsAlgorithm::Ps512),
            JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap(),
            JwsSigningKey::generate_ec(JwsAlgorithm::Es384).unwrap(),
            JwsSigningKey::generate_ec(JwsAlgorithm::Es512).unwrap(),
            JwsSigningKey::generate_ed25519().unwrap(),
        ];
        for key in &keys {
            let set = set_of(&[key]);
            let token = key.sign(&json!({"kid": "k0"}), &json!({"a": 1})).unwrap();
            let jws = CompactJws::parse(&token).unwrap();
            assert_eq!(
                jws.verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
                Ok(key.algorithm()),
                "{}",
                key.algorithm()
            );
            assert_eq!(jws.claims().unwrap()["a"], 1);
            // Not on the allowlist: refused before any key is tried.
            let others: Vec<_> = JwsAlgorithm::ASYMMETRIC
                .into_iter()
                .filter(|a| *a != key.algorithm())
                .collect();
            assert!(matches!(
                jws.verify(VerificationKeys::Public(&set), &others),
                Err(JwsError::AlgorithmNotAllowed(_))
            ));
        }
    }

    #[test]
    fn the_es512_example_of_rfc_7515_verifies() {
        // RFC 7515 appendix A.4.
        let key = json!({
            "kty": "EC",
            "crv": "P-521",
            "x": "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
            "y": "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2",
        });
        let set = parse_public_jwk_set(&json!({ "keys": [key] })).unwrap();
        let signed = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn";
        let verify = |signed: &str| {
            let jws = CompactJws::parse(signed).unwrap();
            jws.verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC)
        };
        assert_eq!(verify(signed), Ok(JwsAlgorithm::Es512));
        assert!(verify(&signed.replace("UGF5bG9hZA", "cGF5bG9hZA")).is_err());
    }

    #[test]
    fn an_ec_key_loads_from_pkcs8() {
        let rng = SystemRandom::new();
        let der = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        let key = JwsSigningKey::ec_from_pkcs8(JwsAlgorithm::Es256, der.as_ref()).unwrap();
        let set = set_of(&[&key]);
        let token = key.sign(&json!({"kid": "k0"}), &json!({"a": 1})).unwrap();
        assert_eq!(
            CompactJws::parse(&token)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Ok(JwsAlgorithm::Es256)
        );
        assert!(JwsSigningKey::ec_from_pkcs8(JwsAlgorithm::Es384, der.as_ref()).is_err());
        assert!(JwsSigningKey::ec_from_pkcs8(JwsAlgorithm::Rs256, der.as_ref()).is_err());
    }

    // req: rfc7523-3-n, rfc9101-6.2-d
    #[test]
    fn unsigned_and_confused_algorithms_are_refused() {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let set = set_of(&[&key]);
        // alg=none with an empty signature.
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"a":1}"#);
        let none = CompactJws::parse(&format!("{header}.{payload}.")).unwrap();
        assert_eq!(
            none.verify(VerificationKeys::Public(&set), &JwsAlgorithm::ALL),
            Err(JwsError::AlgorithmNotAllowed("none".into()))
        );
        // HS256 "signed" with the public key's bytes is not accepted with a
        // public key set: HMAC needs a Secret, which a JWK set is not.
        let jwk = key.public_jwk("k0").unwrap();
        let confused = JwsSigningKey::hmac(JwsAlgorithm::Hs256, jwk.to_string().as_bytes())
            .sign(&json!({"kid": "k0"}), &json!({"a": 1}))
            .unwrap();
        assert_eq!(
            CompactJws::parse(&confused)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ALL),
            Err(JwsError::NoMatchingKey)
        );
        // And an asymmetric alg with a secret is refused too.
        let es = key.sign(&json!({}), &json!({})).unwrap();
        assert_eq!(
            CompactJws::parse(&es)
                .unwrap()
                .verify(VerificationKeys::Secret(b"secret"), &JwsAlgorithm::ALL),
            Err(JwsError::NoMatchingKey)
        );
        // Lowercase is not the same algorithm (case-sensitive).
        assert_eq!(JwsAlgorithm::parse("es256"), None);
    }

    // req: rfc7523-3-o
    #[test]
    fn a_tampered_or_foreign_signature_is_refused() {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let other = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let set = set_of(&[&key]);
        let token = other.sign(&json!({}), &json!({"sub": "x"})).unwrap();
        assert_eq!(
            CompactJws::parse(&token)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::BadSignature)
        );
        let good = key.sign(&json!({}), &json!({"sub": "x"})).unwrap();
        let mut parts: Vec<&str> = good.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(br#"{"sub":"y"}"#);
        parts[1] = &forged;
        assert_eq!(
            CompactJws::parse(&parts.join("."))
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::BadSignature)
        );
        // HMAC with the wrong secret.
        let mac = JwsSigningKey::hmac(JwsAlgorithm::Hs256, b"right secret right secret 32byte")
            .sign(&json!({}), &json!({}))
            .unwrap();
        let jws = CompactJws::parse(&mac).unwrap();
        assert_eq!(
            jws.verify(
                VerificationKeys::Secret(b"right secret right secret 32byte"),
                &JwsAlgorithm::SYMMETRIC
            ),
            Ok(JwsAlgorithm::Hs256)
        );
        assert_eq!(
            jws.verify(VerificationKeys::Secret(b"wrong"), &JwsAlgorithm::SYMMETRIC),
            Err(JwsError::BadSignature)
        );
    }

    // req: rfc9101-6.2-b, rfc9101-6.2-c
    #[test]
    fn a_named_kid_selects_exactly_that_key_of_the_client() {
        let a = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let b = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let set = set_of(&[&a, &b]); // a = k0, b = k1
        let signed_by_b = b.sign(&json!({"kid": "k1"}), &json!({})).unwrap();
        assert!(CompactJws::parse(&signed_by_b)
            .unwrap()
            .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC)
            .is_ok());
        // Claiming another key's kid does not fall back to trying the rest.
        let mislabelled = b.sign(&json!({"kid": "k0"}), &json!({})).unwrap();
        assert_eq!(
            CompactJws::parse(&mislabelled)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::BadSignature)
        );
        // A kid that is not the client's.
        let unknown = b.sign(&json!({"kid": "zz"}), &json!({})).unwrap();
        assert_eq!(
            CompactJws::parse(&unknown)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::NoMatchingKey)
        );
        // No kid: every fitting key is tried.
        let bare = b.sign(&json!({}), &json!({})).unwrap();
        assert!(CompactJws::parse(&bare)
            .unwrap()
            .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC)
            .is_ok());
    }

    #[test]
    fn a_key_only_verifies_the_algorithm_and_use_it_states() {
        let key = rsa(JwsAlgorithm::Rs256);
        let mut jwk = key.public_jwk("k").unwrap();
        jwk["alg"] = "PS256".into();
        let set = parse_public_jwk_set(&json!({ "keys": [jwk] })).unwrap();
        let token = key.sign(&json!({"kid": "k"}), &json!({})).unwrap();
        assert_eq!(
            CompactJws::parse(&token)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::NoMatchingKey)
        );
        let mut enc = key.public_jwk("k").unwrap();
        enc["use"] = "enc".into();
        let set = parse_public_jwk_set(&json!({ "keys": [enc] })).unwrap();
        assert_eq!(
            CompactJws::parse(&token)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::NoMatchingKey)
        );
    }

    #[test]
    fn critical_headers_and_jwe_are_refused() {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let set = set_of(&[&key]);
        let token = key.sign(&json!({"crit": ["exp"]}), &json!({})).unwrap();
        assert_eq!(
            CompactJws::parse(&token)
                .unwrap()
                .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC),
            Err(JwsError::CriticalHeader)
        );
        assert!(matches!(
            CompactJws::parse("a.b.c.d.e"),
            Err(JwsError::Encrypted)
        ));
        assert!(matches!(CompactJws::parse("a.b"), Err(JwsError::Malformed)));
        assert!(matches!(
            CompactJws::parse(&"a".repeat(MAX_JWS_BYTES + 1)),
            Err(JwsError::TooLarge)
        ));
    }

    // req: oidc-registration-2-o, cimd-4.1-c
    #[test]
    fn a_client_key_set_holds_only_public_keys() {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let mut private = key.public_jwk("k").unwrap();
        private["d"] = "AAAA".into();
        assert_eq!(
            parse_public_jwk_set(&json!({ "keys": [private] })),
            Err(JwkError::PrivateMaterial { index: 0 })
        );
        assert_eq!(
            parse_public_jwk_set(&json!({ "keys": [{"kty": "oct", "k": "c2VjcmV0"}] })),
            Err(JwkError::PrivateMaterial { index: 0 })
        );
        let mut rsa_private = rsa(JwsAlgorithm::Rs256).public_jwk("r").unwrap();
        rsa_private["p"] = "AQAB".into();
        assert!(parse_public_jwk_set(&json!({ "keys": [rsa_private] })).is_err());
    }

    // req: oidc-registration-2-n
    #[test]
    fn a_set_mixing_signing_and_encryption_keys_must_state_use_on_every_key() {
        let sig = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let mut unlabelled = sig.public_jwk("s").unwrap();
        unlabelled.as_object_mut().unwrap().remove("use");
        let mut enc = JwsSigningKey::generate_ec(JwsAlgorithm::Es256)
            .unwrap()
            .public_jwk("e")
            .unwrap();
        enc["use"] = "enc".into();
        enc.as_object_mut().unwrap().remove("alg");
        assert_eq!(
            parse_public_jwk_set(&json!({ "keys": [unlabelled.clone(), enc.clone()] })),
            Err(JwkError::MissingUse { index: 0 })
        );
        let labelled = sig.public_jwk("s").unwrap();
        assert!(parse_public_jwk_set(&json!({ "keys": [labelled, enc] })).is_ok());
        // Signing keys alone need no `use`.
        assert!(parse_public_jwk_set(&json!({ "keys": [unlabelled] })).is_ok());
    }

    // req: rfc7591-2-m
    #[test]
    fn a_malformed_key_set_is_refused() {
        for bad in [
            json!([]),
            json!({}),
            json!({"keys": {}}),
            json!({"keys": ["x"]}),
            json!({"keys": [{"kty": "RSA", "n": "AQAB"}]}),
            json!({"keys": [{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}]}),
            json!({"keys": [{"kty": "XYZ"}]}),
            json!({"keys": [{"kty": "OKP", "crv": "Ed25519"}]}),
            json!({"keys": [{"n": "AQAB", "e": "AQAB"}]}),
            json!({"keys": [{"kty": "RSA", "n": "AQAB", "e": "AQAB", "use": "both"}]}),
        ] {
            assert!(parse_public_jwk_set(&bad).is_err(), "{bad}");
        }
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256)
            .unwrap()
            .public_jwk("same")
            .unwrap();
        assert_eq!(
            parse_public_jwk_set(&json!({ "keys": [key.clone(), key] })),
            Err(JwkError::DuplicateKid("same".into()))
        );
        assert!(parse_public_jwk_set(&json!({ "keys": [] })).is_ok());
    }

    // req: fapi2-sp-5.4.3-a
    #[test]
    fn keys_sharing_a_kid_are_told_apart_by_what_they_are_for() {
        // An EC and an RSA key under one kid, and a signing and an
        // encryption key under another: each JWS finds its key.
        let ec = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let rs = rsa(JwsAlgorithm::Ps256);
        let mut enc = JwsSigningKey::generate_ec(JwsAlgorithm::Es256)
            .unwrap()
            .public_jwk("k2")
            .unwrap();
        enc["use"] = json!("enc");
        enc.as_object_mut().unwrap().remove("alg");
        let mut sig = ec.public_jwk("k2").unwrap();
        sig["use"] = json!("sig");
        let set = parse_public_jwk_set(&json!({ "keys": [
            ec.public_jwk("k1").unwrap(), rs.public_jwk("k1").unwrap(), enc, sig
        ] }))
        .unwrap();
        for (key, kid) in [(&ec, "k1"), (&rs, "k1"), (&ec, "k2")] {
            let token = key.sign(&json!({ "kid": kid }), &json!({})).unwrap();
            assert!(
                CompactJws::parse(&token)
                    .unwrap()
                    .verify(VerificationKeys::Public(&set), &JwsAlgorithm::ASYMMETRIC)
                    .is_ok(),
                "{} under {kid}",
                key.algorithm()
            );
        }
    }

    #[test]
    fn extreme_time_claims_are_refused_or_bounded_without_overflowing() {
        // An attacker-chosen NumericDate near i64::MAX (or a huge float,
        // which saturates to it) must never panic on `exp + leeway`.
        let now = Utc::now();
        let rules = TimeRules {
            now,
            leeway_seconds: 30,
            require_exp: true,
            max_lifetime_seconds: Some(3600),
        };
        let claims = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            check_times(&claims(json!({"exp": i64::MAX})), &rules),
            Err(ClaimError::LifetimeTooLong)
        );
        assert_eq!(
            check_times(&claims(json!({"exp": 1e300})), &rules),
            Err(ClaimError::Malformed("exp"))
        );
        assert_eq!(
            check_times(&claims(json!({"exp": i64::MIN})), &rules),
            Err(ClaimError::Expired)
        );
        let unbounded = TimeRules {
            max_lifetime_seconds: None,
            ..rules
        };
        assert_eq!(
            check_times(&claims(json!({"exp": i64::MAX})), &unbounded),
            Ok(Some(i64::MAX))
        );
    }

    // req: rfc7523-3-k, rfc7523-3-l, rfc7523-3-j
    #[test]
    fn time_claims_are_checked_with_leeway() {
        let now = Utc::now();
        let t = now.timestamp();
        let rules = TimeRules {
            now,
            leeway_seconds: 30,
            require_exp: true,
            max_lifetime_seconds: Some(3600),
        };
        let claims = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            check_times(&claims(json!({"exp": t + 60})), &rules),
            Ok(Some(t + 60))
        );
        assert_eq!(
            check_times(&claims(json!({})), &rules),
            Err(ClaimError::Missing("exp"))
        );
        assert_eq!(
            check_times(&claims(json!({"exp": t - 31})), &rules),
            Err(ClaimError::Expired)
        );
        assert!(check_times(&claims(json!({"exp": t - 29})), &rules).is_ok());
        // A replay cache remembers a token for as long as it is accepted.
        let exp = t - 30;
        assert!(check_times(&claims(json!({"exp": exp})), &rules).is_ok());
        assert!(rules.accepted_until(exp).timestamp() > t);
        assert_eq!(rules.accepted_until(i64::MAX), DateTime::<Utc>::MAX_UTC);
        assert_eq!(
            check_times(&claims(json!({"exp": t + 60, "nbf": t + 31})), &rules),
            Err(ClaimError::NotYetValid)
        );
        assert_eq!(
            check_times(&claims(json!({"exp": t + 60, "iat": t + 120})), &rules),
            Err(ClaimError::IssuedInFuture)
        );
        assert_eq!(
            check_times(&claims(json!({"exp": t + 7200})), &rules),
            Err(ClaimError::LifetimeTooLong)
        );
        assert_eq!(
            check_times(&claims(json!({"exp": "soon"})), &rules),
            Err(ClaimError::Malformed("exp"))
        );
    }

    #[test]
    fn audiences_are_a_string_or_a_list_of_strings() {
        let claims = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(
            audiences(&claims(json!({"aud": "a"}))),
            Ok(vec!["a".into()])
        );
        assert_eq!(
            audiences(&claims(json!({"aud": ["a", "b"]}))),
            Ok(vec!["a".into(), "b".into()])
        );
        assert_eq!(
            audiences(&claims(json!({}))),
            Err(ClaimError::Missing("aud"))
        );
        assert!(audiences(&claims(json!({"aud": [1]}))).is_err());
        assert!(audiences(&claims(json!({"aud": []}))).is_err());
    }

    #[test]
    fn ml_dsa_65_and_87_jws_round_trip_and_reject_private_akp_jwk() {
        for alg in [JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
            let key = JwsSigningKey::generate_ml_dsa(alg).unwrap();
            let pub_jwk = key.public_jwk("pqc-1").unwrap();
            assert_eq!(pub_jwk["kty"], "AKP");
            assert_eq!(pub_jwk["alg"], alg.as_str());

            let jwks = parse_public_jwk_set(&json!({ "keys": [pub_jwk.clone()] })).unwrap();
            assert!(jwks.supports(alg));
            assert!(jwks.keys[0].thumbprint().is_some());

            let token = key
                .sign(&json!({ "kid": "pqc-1" }), &json!({ "sub": "ada" }))
                .unwrap();
            let parsed = CompactJws::parse(&token).unwrap();
            assert_eq!(
                parsed
                    .verify(VerificationKeys::Public(&jwks), &[alg])
                    .unwrap(),
                alg
            );

            // Private `priv` member must be rejected in public JWK sets.
            let mut leaked = pub_jwk.as_object().unwrap().clone();
            leaked.insert("priv".into(), json!("secret"));
            assert!(matches!(
                parse_public_jwk_set(&json!({ "keys": [Value::Object(leaked)] })),
                Err(JwkError::PrivateMaterial { index: 0 })
            ));
        }
    }

    #[test]
    fn compact_jws_rejects_duplicate_json_keys_and_non_string_header_fields() {
        let dup_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","alg":"RS256"}"#);
        let ok_payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"ada"}"#);
        let sig = URL_SAFE_NO_PAD.encode(b"sig");
        assert!(matches!(
            CompactJws::parse(&format!("{dup_header}.{ok_payload}.{sig}")),
            Err(JwsError::Malformed)
        ));

        let bad_kid = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":123}"#);
        assert!(matches!(
            CompactJws::parse(&format!("{bad_kid}.{ok_payload}.{sig}")),
            Err(JwsError::Malformed)
        ));

        let ok_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
        let dup_payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"ada","sub":"bob"}"#);
        let parsed = CompactJws::parse(&format!("{ok_header}.{dup_payload}.{sig}")).unwrap();
        assert!(matches!(parsed.claims(), Err(JwsError::NotJsonObject)));
    }
}
