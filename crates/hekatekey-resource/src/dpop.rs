//! DPoP proof verification (RFC 9449), shared by the authorization server's
//! token endpoint and by resource servers.
//!
//! [`DpopVerifier::verify`] runs every check of RFC 9449 §4.3, in its order:
//!
//! 1. exactly one `DPoP` header ([`proof_from_headers`]);
//! 2. a well-formed compact JWS whose header has `typ: dpop+jwt`, an `alg`
//!    from the configured asymmetric allowlist, and a `jwk` that is a public
//!    key able to verify that `alg` (never `none`, never a MAC, never a JWK
//!    with private members — see [`crate::jose`]);
//! 3. the signature, with that embedded key;
//! 4. the required claims `jti`, `htm`, `htu`, `iat`;
//! 5. `htm` equal to the request method, and `htu` equal to the request URI
//!    ignoring query and fragment, after RFC 3986 syntax- and scheme-based
//!    normalization of both ([`normalize_htu`]);
//! 6. the server nonce, when the server uses them ([`NonceIssuer`]):
//!    missing or not one this server issued in the current or previous
//!    rotation window is [`DpopError::UseNonce`] (`use_dpop_nonce`);
//! 7. `iat` within the acceptance window (a few seconds of future skew, at
//!    most [`DpopPolicy::max_age_seconds`] in the past);
//! 8. at a protected resource, `ath` equal to base64url(SHA-256(access
//!    token)) ([`ProofRequest::access_token`]);
//! 9. `jti` not seen before for this key within the window ([`ReplayCache`]).
//!
//! Binding the proof to a token — `cnf.jkt` at a resource, a bound refresh
//! token or a `dpop_jkt` at the authorization server — is the caller's
//! comparison against [`VerifiedProof::jkt`] ([`check_bound_key`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::jose::{
    asymmetric_only, b64_decode, b64_encode, parse_public_jwk, sha256_b64, CompactJws, Jwk,
    JwkError, JwkSet, JwsAlgorithm, JwsError, VerificationKeys,
};

/// The request header carrying a proof.
pub const DPOP_HEADER: &str = "dpop";
/// The response header carrying a server nonce.
pub const DPOP_NONCE_HEADER: &str = "dpop-nonce";
/// The `typ` of a DPoP proof.
pub const DPOP_PROOF_TYP: &str = "dpop+jwt";
/// Longest `jti` accepted (a UUID or 32 random bytes is far below).
pub const MAX_JTI_LEN: usize = 256;

/// Why a proof was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DpopError {
    #[error("more than one DPoP header")]
    MultipleHeaders,
    #[error("the DPoP proof is not a well-formed JWT: {0}")]
    Malformed(&'static str),
    #[error("the DPoP proof's typ is not dpop+jwt")]
    WrongType,
    #[error("the DPoP proof's algorithm is not allowed")]
    AlgorithmNotAllowed,
    #[error("the DPoP proof has no usable public jwk header")]
    BadKey,
    #[error("the DPoP proof's jwk contains a private key")]
    PrivateKey,
    #[error("the DPoP proof's signature does not verify")]
    BadSignature,
    #[error("the DPoP proof lacks the {0} claim")]
    MissingClaim(&'static str),
    #[error("the DPoP proof's htm does not match the request method")]
    MethodMismatch,
    #[error("the DPoP proof's htu does not match the request URI")]
    UriMismatch,
    #[error("the DPoP proof is too old or issued in the future")]
    IatOutOfWindow,
    #[error("the DPoP proof's ath does not match the access token")]
    AthMismatch,
    #[error("the DPoP proof was already used")]
    Replayed,
    #[error("the DPoP proof is not signed by the key the token is bound to")]
    KeyMismatch,
    #[error("a DPoP proof with a server-provided nonce is required")]
    UseNonce,
    #[error("the DPoP replay cache is unavailable")]
    Unavailable,
}

impl DpopError {
    /// The OAuth error code: `use_dpop_nonce` for nonce problems,
    /// `invalid_dpop_proof` for everything else about the proof.
    pub fn error_code(&self) -> &'static str {
        match self {
            DpopError::UseNonce => "use_dpop_nonce",
            _ => "invalid_dpop_proof",
        }
    }
}

/// What a verifier accepts.
#[derive(Clone, Debug)]
pub struct DpopPolicy {
    /// Allowed `alg` values. Default: every algorithm [`JwsAlgorithm`]
    /// knows (all asymmetric).
    pub algorithms: Vec<JwsAlgorithm>,
    /// How far in the past `iat` may be. Default 60 seconds.
    pub max_age_seconds: i64,
    /// How far in the future `iat` may be (clock skew). Default 10 seconds
    /// (FAPI 2.0 §5.3.2.1 asks for 10 s to be accepted).
    pub max_future_seconds: i64,
    /// Whether every proof must carry a nonce this server issued.
    pub require_nonce: bool,
}

impl Default for DpopPolicy {
    fn default() -> Self {
        DpopPolicy {
            algorithms: JwsAlgorithm::ASYMMETRIC.to_vec(),
            max_age_seconds: 60,
            max_future_seconds: 10,
            require_nonce: false,
        }
    }
}

impl DpopPolicy {
    /// Restrict accepted DPoP proof algorithms to post-quantum signature
    /// algorithms (`ML-DSA-65`, `ML-DSA-87`).
    pub fn restrict_to_pqc(&mut self) {
        self.algorithms.retain(|alg| alg.is_post_quantum());
    }

    /// Return a copy of this policy restricted to post-quantum signature
    /// algorithms (`ML-DSA-65`, `ML-DSA-87`).
    pub fn pqc_only(mut self) -> Self {
        self.restrict_to_pqc();
        self
    }

    /// The `dpop_signing_alg_values_supported` / `algs` list.
    pub fn algorithm_names(&self) -> Vec<String> {
        self.algorithms
            .iter()
            .map(|alg| alg.as_str().to_string())
            .collect()
    }
}

/// The request a proof must match.
#[derive(Clone, Copy, Debug)]
pub struct ProofRequest<'a> {
    /// The HTTP method, e.g. `POST`.
    pub method: &'a str,
    /// The absolute URI of the request as the client addressed it. Query and
    /// fragment are ignored.
    pub url: &'a str,
    /// At a protected resource, the access token presented with the proof:
    /// `ath` is then required and checked. `None` at the token endpoint.
    pub access_token: Option<&'a str>,
    /// The thumbprint of the key that access token is bound to (`cnf.jkt`):
    /// a proof by another key is refused. `None` at the token endpoint.
    pub bound_to: Option<&'a str>,
}

/// A proof that passed every check.
#[derive(Clone, Debug)]
pub struct VerifiedProof {
    /// The embedded public key.
    pub jwk: Jwk,
    /// The algorithm the proof is signed with.
    pub alg: JwsAlgorithm,
    /// Its RFC 7638 thumbprint — what `cnf.jkt` binds to.
    pub jkt: String,
    pub jti: String,
    pub iat: i64,
    pub nonce: Option<String>,
}

/// The single DPoP proof in `headers`: `Ok(None)` when there is none, an
/// error when there are several (RFC 9449 §4.3 step 1).
pub fn proof_from_headers(headers: &http::HeaderMap) -> Result<Option<&str>, DpopError> {
    let mut values = headers.get_all(DPOP_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DpopError::MultipleHeaders);
    }
    let value = first
        .to_str()
        .map_err(|_| DpopError::Malformed("not ASCII"))?
        .trim();
    if value.is_empty() || value.contains(',') {
        // A comma means a list of values folded into one field: still more
        // than one proof.
        return Err(DpopError::MultipleHeaders);
    }
    Ok(Some(value))
}

/// `base64url(SHA-256(ASCII(access_token)))` — the `ath` claim.
pub fn access_token_hash(access_token: &str) -> String {
    sha256_b64(access_token.as_bytes())
}

/// Whether `proof` is signed by the key a token or grant is bound to
/// (`expected_jkt`, when there is one): no binding accepts any proof or
/// none; a binding requires a proof with exactly that thumbprint. This is
/// the `cnf.jkt` check at a resource, the bound-refresh-token check and the
/// `dpop_jkt` check (RFC 9449 §10) at the authorization server.
pub fn check_bound_key(
    expected_jkt: Option<&str>,
    proof: Option<&VerifiedProof>,
) -> Result<(), DpopError> {
    match (expected_jkt, proof) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(DpopError::KeyMismatch),
        (Some(expected), Some(proof)) => {
            if bool::from(expected.as_bytes().ct_eq(proof.jkt.as_bytes())) {
                Ok(())
            } else {
                Err(DpopError::KeyMismatch)
            }
        }
    }
}

// ── htu normalization ────────────────────────────────────────────────────

fn default_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" => Some("80"),
        "https" => Some("443"),
        _ => None,
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encoding normalization (RFC 3986 §6.2.2.1–2): hex digits upper
/// case, unreserved characters decoded. `None` on a malformed escape.
fn normalize_percent(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = input.get(i + 1..i + 3)?;
            let value = u8::from_str_radix(hex, 16).ok()?;
            if is_unreserved(value) {
                out.push(value as char);
            } else {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
            }
            i += 3;
        } else {
            let ch = input[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(out)
}

/// RFC 3986 §5.2.4.
fn remove_dot_segments(path: &str) -> String {
    let mut output: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.split('/').collect();
    let last = segments.len() - 1;
    for (index, segment) in segments.iter().enumerate() {
        match *segment {
            "." => {
                if index == last {
                    output.push("");
                }
            }
            ".." => {
                if output.len() > 1 {
                    output.pop();
                }
                if index == last {
                    output.push("");
                }
            }
            other => output.push(other),
        }
    }
    let joined = output.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

/// An absolute `http(s)` URI in the form `htu` is compared in (RFC 9449
/// §4.3, RFC 3986 §6.2.2–6.2.3): query and fragment removed, scheme and
/// host lower-cased, the scheme's default port removed, percent-encodings
/// normalized, dot segments removed, an empty path made `/`. `None` for
/// anything that is not an absolute `http`/`https` URI.
pub fn normalize_htu(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let uri = uri.split(['#', '?']).next()?;
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = default_port(&scheme)?;
    let (authority, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, after) = stripped.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (format!("[{}]", host.to_ascii_lowercase()), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_ascii_lowercase(), Some(port)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() || host == "[]" {
        return None;
    }
    let port = match port {
        None | Some("") => None,
        Some(p) if !p.bytes().all(|b| b.is_ascii_digit()) => return None,
        Some(p) => {
            let trimmed = p.trim_start_matches('0');
            let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
            (trimmed != default).then(|| trimmed.to_string())
        }
    };
    let host = normalize_percent(&host)?;
    let path = normalize_percent(if path.is_empty() { "/" } else { path })?;
    let path = remove_dot_segments(&path);
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}{path}"),
        None => format!("{scheme}://{host}{path}"),
    })
}

// ── server nonces ────────────────────────────────────────────────────────

/// Stateless server nonces (RFC 9449 §8, §9): a nonce names a rotation
/// window and carries an HMAC of it under a server secret, so every
/// instance sharing the secret accepts every other's nonces, nothing is
/// stored, and a nonce cannot be predicted without the secret. A nonce is
/// accepted during its own window and the next one, i.e. between one and
/// two rotation periods.
#[derive(Clone)]
pub struct NonceIssuer {
    key: [u8; 32],
    rotation_seconds: i64,
}

impl std::fmt::Debug for NonceIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NonceIssuer")
            .field("rotation_seconds", &self.rotation_seconds)
            .finish_non_exhaustive()
    }
}

const NONCE_MAC_BYTES: usize = 16;

impl NonceIssuer {
    /// Nonces under `key`, rotating every `rotation_seconds` (at least 1).
    pub fn new(key: [u8; 32], rotation_seconds: i64) -> Self {
        NonceIssuer {
            key,
            rotation_seconds: rotation_seconds.max(1),
        }
    }

    /// With a fresh random key (one process, or tests).
    pub fn random(rotation_seconds: i64) -> Self {
        use rand_core::RngCore;
        let mut key = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut key);
        Self::new(key, rotation_seconds)
    }

    pub fn rotation_seconds(&self) -> i64 {
        self.rotation_seconds
    }

    fn mac(&self, window: i64) -> [u8; NONCE_MAC_BYTES] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length");
        mac.update(b"hekatekey-dpop-nonce:");
        mac.update(&window.to_be_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; NONCE_MAC_BYTES];
        out.copy_from_slice(&full[..NONCE_MAC_BYTES]);
        out
    }

    fn window(&self, now: i64) -> i64 {
        now.div_euclid(self.rotation_seconds)
    }

    /// The nonce to hand out at `now` (unix seconds).
    pub fn issue(&self, now: i64) -> String {
        let window = self.window(now);
        let mut bytes = window.to_be_bytes().to_vec();
        bytes.extend_from_slice(&self.mac(window));
        b64_encode(&bytes)
    }

    /// Whether `nonce` is one this issuer handed out in the current or the
    /// previous window.
    pub fn accepts(&self, nonce: &str, now: i64) -> bool {
        let Ok(bytes) = b64_decode(nonce) else {
            return false;
        };
        if bytes.len() != 8 + NONCE_MAC_BYTES {
            return false;
        }
        let window = i64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        let current = self.window(now);
        if window != current && window != current - 1 {
            return false;
        }
        bool::from(self.mac(window).ct_eq(&bytes[8..]))
    }
}

// ── replay ───────────────────────────────────────────────────────────────

/// Where seen proofs are remembered. An implementation shared by every
/// instance (a database table, a cache cluster) is what makes replay
/// detection hold across a deployment; [`MemoryReplayCache`] covers one
/// process.
#[async_trait]
pub trait ReplayCache: Send + Sync {
    /// Remember the proof `key` until `expires_at` (unix seconds).
    /// `Ok(true)` if it was not already remembered, `Ok(false)` if it was (a
    /// replay). An error refuses the proof: replay detection fails closed.
    ///
    /// `key` alone tells proofs apart. `jkt` is the thumbprint of the key
    /// that signed it, for a cache with a size bound to share out.
    async fn insert_if_absent(&self, jkt: &str, key: &str, expires_at: i64)
        -> Result<bool, String>;
}

/// How many keys it takes, at the least, to fill a [`MemoryReplayCache`].
const KEYS_TO_FILL: usize = 10;

/// An in-process [`ReplayCache`] with a size bound, of which the proofs of
/// one key take at most a tenth. Where there is no room even after dropping
/// expired entries it refuses new proofs rather than forgetting live ones.
pub struct MemoryReplayCache {
    seen: Mutex<Seen>,
    capacity: usize,
    per_key: usize,
    clock: fn() -> i64,
}

/// Live proofs and until when, by the thumbprint of their key.
#[derive(Default)]
struct Seen {
    by_jkt: HashMap<String, HashMap<String, i64>>,
    proofs: usize,
}

impl Seen {
    fn drop_expired(&mut self, now: i64) {
        self.by_jkt.retain(|_, proofs| {
            proofs.retain(|_, until| *until > now);
            !proofs.is_empty()
        });
        self.proofs = self.by_jkt.values().map(HashMap::len).sum();
    }

    fn drop_expired_of(&mut self, jkt: &str, now: i64) {
        if let Some(proofs) = self.by_jkt.get_mut(jkt) {
            let before = proofs.len();
            proofs.retain(|_, until| *until > now);
            self.proofs -= before - proofs.len();
        }
    }

    fn of(&self, jkt: &str) -> usize {
        self.by_jkt.get(jkt).map_or(0, HashMap::len)
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl MemoryReplayCache {
    /// A cache of `capacity` proofs, a tenth of them for any one key.
    pub fn new(capacity: usize) -> Self {
        MemoryReplayCache {
            seen: Mutex::default(),
            capacity: capacity.max(1),
            per_key: (capacity / KEYS_TO_FILL).max(1),
            clock: unix_now,
        }
    }
}

impl Default for MemoryReplayCache {
    fn default() -> Self {
        Self::new(100_000)
    }
}

#[async_trait]
impl ReplayCache for MemoryReplayCache {
    async fn insert_if_absent(
        &self,
        jkt: &str,
        key: &str,
        expires_at: i64,
    ) -> Result<bool, String> {
        let now = (self.clock)();
        let mut seen = self.seen.lock().map_err(|_| "poisoned".to_string())?;
        let until = seen.by_jkt.get(jkt).and_then(|proofs| proofs.get(key));
        if until.is_some_and(|until| *until > now) {
            return Ok(false);
        }
        if seen.of(jkt) >= self.per_key {
            seen.drop_expired_of(jkt, now);
            if seen.of(jkt) >= self.per_key {
                return Err("the key's share of the replay cache is full".to_string());
            }
        }
        if seen.proofs >= self.capacity {
            seen.drop_expired(now);
            if seen.proofs >= self.capacity {
                return Err("replay cache full".to_string());
            }
        }
        let proofs = seen.by_jkt.entry(jkt.to_string()).or_default();
        if proofs.insert(key.to_string(), expires_at).is_none() {
            seen.proofs += 1;
        }
        Ok(true)
    }
}

// ── the verifier ─────────────────────────────────────────────────────────

/// Policy, nonces and replay cache together.
#[derive(Clone)]
pub struct DpopVerifier {
    pub policy: DpopPolicy,
    nonces: Option<NonceIssuer>,
    replay: Arc<dyn ReplayCache>,
}

impl DpopVerifier {
    /// A verifier without server nonces.
    pub fn new(policy: DpopPolicy, replay: Arc<dyn ReplayCache>) -> Self {
        DpopVerifier {
            policy,
            nonces: None,
            replay,
        }
    }

    /// Accept (and, when the policy requires them, demand) nonces from
    /// `nonces`.
    pub fn with_nonces(mut self, nonces: NonceIssuer) -> Self {
        self.nonces = Some(nonces);
        self
    }

    /// The nonce to send in `DPoP-Nonce` now, when this verifier uses them.
    pub fn fresh_nonce(&self, now: i64) -> Option<String> {
        self.nonces.as_ref().map(|nonces| nonces.issue(now))
    }

    /// Every check of the module doc comment, including replay. Only a
    /// proof that passes all the others is remembered.
    pub async fn verify(
        &self,
        proof: &str,
        request: &ProofRequest<'_>,
        now: i64,
    ) -> Result<VerifiedProof, DpopError> {
        let verified = verify_proof(proof, request, &self.policy, self.nonces.as_ref(), now)?;
        let key = sha256_b64(format!("{}:{}", verified.jkt, verified.jti).as_bytes());
        let expires_at = verified.iat.max(now) + self.policy.max_age_seconds + 1;
        let remembered = self
            .replay
            .insert_if_absent(&verified.jkt, &key, expires_at);
        match remembered.await {
            Ok(true) => Ok(verified),
            Ok(false) => Err(DpopError::Replayed),
            Err(e) => {
                tracing::error!(error = %e, "DPoP replay cache unavailable; refusing the proof");
                Err(DpopError::Unavailable)
            }
        }
    }
}

fn claim_str<'a>(
    claims: &'a serde_json::Map<String, Value>,
    name: &'static str,
) -> Result<&'a str, DpopError> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(DpopError::MissingClaim(name))
}

/// Every check but replay (see [`DpopVerifier::verify`]). Pure.
pub fn verify_proof(
    proof: &str,
    request: &ProofRequest<'_>,
    policy: &DpopPolicy,
    nonces: Option<&NonceIssuer>,
    now: i64,
) -> Result<VerifiedProof, DpopError> {
    let jws = CompactJws::parse(proof).map_err(|_| DpopError::Malformed("compact JWS"))?;
    match jws.header.typ.as_deref() {
        Some(typ) if typ.eq_ignore_ascii_case(DPOP_PROOF_TYP) => {}
        Some(_) => return Err(DpopError::WrongType),
        None => return Err(DpopError::MissingClaim("typ")),
    }
    let allowed = asymmetric_only(&policy.algorithms);
    let alg = jws
        .algorithm()
        .filter(|alg| allowed.contains(alg))
        .ok_or(DpopError::AlgorithmNotAllowed)?;
    let jwk_value = jws
        .header
        .raw
        .get("jwk")
        .ok_or(DpopError::MissingClaim("jwk"))?;
    let jwk = parse_public_jwk(jwk_value).map_err(|e| match e {
        JwkError::PrivateMaterial { .. } => DpopError::PrivateKey,
        _ => DpopError::BadKey,
    })?;
    if !jwk.fits(alg) {
        return Err(DpopError::BadKey);
    }
    let jkt = jwk.thumbprint().ok_or(DpopError::BadKey)?;
    // The embedded key is THE key: whatever `kid` the header names, the
    // signature is checked against it alone.
    let mut key = jwk.clone();
    key.kid = jws.header.kid.clone();
    let keys = JwkSet { keys: vec![key] };
    jws.verify(VerificationKeys::Public(&keys), &[alg])
        .map_err(|e| match e {
            JwsError::CriticalHeader => DpopError::Malformed("crit"),
            _ => DpopError::BadSignature,
        })?;
    let claims = jws.claims().map_err(|_| DpopError::Malformed("payload"))?;
    let jti = claim_str(&claims, "jti")?;
    if jti.len() > MAX_JTI_LEN {
        return Err(DpopError::Malformed("jti too long"));
    }
    let htm = claim_str(&claims, "htm")?;
    let htu = claim_str(&claims, "htu")?;
    let iat = claims
        .get("iat")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .ok_or(DpopError::MissingClaim("iat"))?;

    if htm != request.method {
        return Err(DpopError::MethodMismatch);
    }
    match (normalize_htu(htu), normalize_htu(request.url)) {
        (Some(presented), Some(expected)) if presented == expected => {}
        _ => return Err(DpopError::UriMismatch),
    }

    let nonce = claims.get("nonce").and_then(Value::as_str);
    match (nonces, nonce) {
        (Some(issuer), Some(nonce)) => {
            if !issuer.accepts(nonce, now) {
                return Err(DpopError::UseNonce);
            }
        }
        (Some(_), None) if policy.require_nonce => return Err(DpopError::UseNonce),
        (None, _) if policy.require_nonce => return Err(DpopError::UseNonce),
        _ => {}
    }

    if iat > now + policy.max_future_seconds || iat < now - policy.max_age_seconds {
        return Err(DpopError::IatOutOfWindow);
    }

    if let Some(bound_to) = request.bound_to {
        if !bool::from(bound_to.as_bytes().ct_eq(jkt.as_bytes())) {
            return Err(DpopError::KeyMismatch);
        }
    }

    if let Some(token) = request.access_token {
        let ath = claim_str(&claims, "ath")?;
        if !bool::from(ath.as_bytes().ct_eq(access_token_hash(token).as_bytes())) {
            return Err(DpopError::AthMismatch);
        }
    }

    Ok(VerifiedProof {
        jkt,
        jwk,
        alg,
        jti: jti.to_string(),
        iat,
        nonce: nonce.map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::test_keys::EcKey;
    use serde_json::json;

    const URL: &str = "https://server.example.com/token";
    const NOW: i64 = 1_700_000_000;

    fn proof_with(key: &EcKey, header: Value, claims: Value) -> String {
        key.sign(&header, &claims)
    }

    fn header(key: &EcKey) -> Value {
        json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": key.public_jwk() })
    }

    fn claims() -> Value {
        json!({ "jti": "e1j3V_bKic8-LAEB", "htm": "POST", "htu": URL, "iat": NOW })
    }

    fn request() -> ProofRequest<'static> {
        ProofRequest {
            method: "POST",
            url: URL,
            access_token: None,
            bound_to: None,
        }
    }

    fn check(proof: &str) -> Result<VerifiedProof, DpopError> {
        verify_proof(proof, &request(), &DpopPolicy::default(), None, NOW)
    }

    #[test]
    fn a_valid_proof_verifies_and_yields_the_thumbprint() {
        let key = EcKey::generate();
        let verified = check(&proof_with(&key, header(&key), claims())).unwrap();
        assert_eq!(verified.jkt, key.thumbprint());
        assert_eq!(verified.jti, "e1j3V_bKic8-LAEB");
    }

    // req: rfc9449-4.2-a, rfc9449-4.3-e, rfc9449-11.6-a, rfc9449-11.6-b
    #[test]
    fn none_mac_and_unlisted_algorithms_are_refused() {
        let key = EcKey::generate();
        for alg in ["none", "HS256", "ES256K", "es256"] {
            let mut h = header(&key);
            h["alg"] = json!(alg);
            assert_eq!(
                check(&proof_with(&key, h, claims())).unwrap_err(),
                DpopError::AlgorithmNotAllowed,
                "{alg}"
            );
        }
        // An algorithm the verifier knows but the policy disallows.
        let policy = DpopPolicy {
            algorithms: vec![JwsAlgorithm::EdDsa, JwsAlgorithm::Hs256],
            ..DpopPolicy::default()
        };
        let proof = proof_with(&key, header(&key), claims());
        assert_eq!(
            verify_proof(&proof, &request(), &policy, None, NOW).unwrap_err(),
            DpopError::AlgorithmNotAllowed
        );
        // An unsigned `none` token with an empty signature.
        let unsigned = format!(
            "{}.{}.",
            crate::jose::b64_encode(
                &serde_json::to_vec(&json!({"typ":"dpop+jwt","alg":"none","jwk":key.public_jwk()}))
                    .unwrap()
            ),
            crate::jose::b64_encode(&serde_json::to_vec(&claims()).unwrap())
        );
        assert_eq!(
            check(&unsigned).unwrap_err(),
            DpopError::AlgorithmNotAllowed
        );
    }

    // req: rfc9449-4.2-b, rfc9449-4.3-g
    #[test]
    fn a_jwk_with_private_material_is_refused() {
        let key = EcKey::generate();
        let mut h = header(&key);
        h["jwk"]["d"] = json!(crate::jose::b64_encode(&[0x42u8; 32]));
        assert_eq!(
            check(&proof_with(&key, h, claims())).unwrap_err(),
            DpopError::PrivateKey
        );
    }

    // req: rfc9449-4.2-c
    #[test]
    fn each_required_header_parameter_is_required() {
        let key = EcKey::generate();
        for (name, error) in [
            ("typ", DpopError::MissingClaim("typ")),
            ("alg", DpopError::Malformed("compact JWS")),
            ("jwk", DpopError::MissingClaim("jwk")),
        ] {
            let mut h = header(&key);
            h.as_object_mut().unwrap().remove(name);
            assert_eq!(
                check(&proof_with(&key, h, claims())).unwrap_err(),
                error,
                "{name}"
            );
        }
    }

    // req: rfc9449-4.2-d, rfc9449-4.3-c
    #[test]
    fn each_required_claim_is_required() {
        let key = EcKey::generate();
        for name in ["jti", "htm", "htu", "iat"] {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(name);
            assert_eq!(
                check(&proof_with(&key, header(&key), c)).unwrap_err(),
                DpopError::MissingClaim(name),
                "{name}"
            );
        }
    }

    // req: rfc9449-4.3-d, rfc9449-11.5-a
    #[test]
    fn the_typ_must_be_dpop_jwt() {
        let key = EcKey::generate();
        for typ in ["JWT", "at+jwt", "dpop"] {
            let mut h = header(&key);
            h["typ"] = json!(typ);
            assert_eq!(
                check(&proof_with(&key, h, claims())).unwrap_err(),
                DpopError::WrongType
            );
        }
        let mut h = header(&key);
        h["typ"] = json!("DPoP+JWT");
        assert!(
            check(&proof_with(&key, h, claims())).is_ok(),
            "media types are case-insensitive"
        );
    }

    // req: rfc9449-4.3-f
    #[test]
    fn a_signature_by_another_key_is_refused() {
        let key = EcKey::generate();
        let other = EcKey::generate();
        // Signed by `other`, but embeds `key`'s public half.
        assert_eq!(
            check(&proof_with(&other, header(&key), claims())).unwrap_err(),
            DpopError::BadSignature
        );
    }

    // req: rfc9449-4.3-h
    #[test]
    fn htm_must_match_the_method() {
        let key = EcKey::generate();
        let mut c = claims();
        c["htm"] = json!("GET");
        assert_eq!(
            check(&proof_with(&key, header(&key), c)).unwrap_err(),
            DpopError::MethodMismatch
        );
        let mut c = claims();
        c["htm"] = json!("post");
        assert_eq!(
            check(&proof_with(&key, header(&key), c)).unwrap_err(),
            DpopError::MethodMismatch
        );
    }

    // req: rfc9449-4.3-i, rfc9449-4.3-m
    #[test]
    fn htu_is_compared_after_normalization_ignoring_query_and_fragment() {
        let key = EcKey::generate();
        for htu in [
            "https://server.example.com/token",
            "HTTPS://Server.Example.COM:443/token",
            "https://server.example.com/token?x=1#frag",
            "https://server.example.com/./a/../token",
            "https://server.example.com/%74oken",
        ] {
            let mut c = claims();
            c["htu"] = json!(htu);
            assert!(check(&proof_with(&key, header(&key), c)).is_ok(), "{htu}");
        }
        for htu in [
            "https://server.example.com/token/",
            "http://server.example.com/token",
            "https://server.example.com:8443/token",
            "https://other.example.com/token",
            "https://server.example.com/Token",
            "/token",
        ] {
            let mut c = claims();
            c["htu"] = json!(htu);
            assert_eq!(
                check(&proof_with(&key, header(&key), c)).unwrap_err(),
                DpopError::UriMismatch,
                "{htu}"
            );
        }
    }

    #[test]
    fn normalization_follows_rfc_3986() {
        assert_eq!(
            normalize_htu("HTTP://Example.COM:80").as_deref(),
            Some("http://example.com/")
        );
        assert_eq!(
            normalize_htu("https://example.com/a%2fb%7e?q").as_deref(),
            Some("https://example.com/a%2Fb~")
        );
        assert_eq!(
            normalize_htu("https://[::1]:8443/x").as_deref(),
            Some("https://[::1]:8443/x")
        );
        assert_eq!(
            normalize_htu("https://example.com/a/b/../../c/./d").as_deref(),
            Some("https://example.com/c/d")
        );
        for bad in [
            "ftp://x/",
            "https://",
            "https://u@x/",
            "x",
            "https://x:y/",
            "https://x/%zz",
        ] {
            assert_eq!(normalize_htu(bad), None, "{bad}");
        }
    }

    // req: rfc9449-4.3-k, rfc9449-11.1-a, rfc9449-11.1-b
    #[test]
    fn iat_must_be_recent_with_small_future_skew() {
        let key = EcKey::generate();
        for (iat, ok) in [
            (NOW, true),
            (NOW - 59, true),
            (NOW - 61, false),
            (NOW + 4, true),
            (NOW + 10, true),
            (NOW + 11, false),
            (NOW + 30, false),
        ] {
            let mut c = claims();
            c["iat"] = json!(iat);
            let result = check(&proof_with(&key, header(&key), c));
            assert_eq!(result.is_ok(), ok, "iat offset {}", iat - NOW);
            if !ok {
                assert_eq!(result.unwrap_err(), DpopError::IatOutOfWindow);
            }
        }
    }

    // req: rfc9449-4.2-h
    #[test]
    fn additional_header_parameters_and_claims_are_tolerated() {
        let key = EcKey::generate();
        let mut h = header(&key);
        h["kid"] = json!("ignored");
        h["x-extra"] = json!(true);
        let mut c = claims();
        c["extension"] = json!({ "any": "thing" });
        assert!(check(&proof_with(&key, h, c)).is_ok());
    }

    // req: rfc9449-4.2-e, rfc9449-4.2-f, rfc9449-7-b
    #[test]
    fn ath_is_required_and_checked_when_a_token_is_presented() {
        let key = EcKey::generate();
        let token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
        let request = ProofRequest {
            access_token: Some(token),
            ..request()
        };
        let policy = DpopPolicy::default();
        assert_eq!(
            verify_proof(
                &proof_with(&key, header(&key), claims()),
                &request,
                &policy,
                None,
                NOW
            )
            .unwrap_err(),
            DpopError::MissingClaim("ath")
        );
        let mut c = claims();
        c["ath"] = json!(access_token_hash("another token"));
        assert_eq!(
            verify_proof(
                &proof_with(&key, header(&key), c),
                &request,
                &policy,
                None,
                NOW
            )
            .unwrap_err(),
            DpopError::AthMismatch
        );
        let mut c = claims();
        c["ath"] = json!(access_token_hash(token));
        assert!(verify_proof(
            &proof_with(&key, header(&key), c),
            &request,
            &policy,
            None,
            NOW
        )
        .is_ok());
        // RFC 9449 §4.2 example value.
        assert_eq!(
            access_token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
            "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
        );
    }

    // req: rfc9449-4.2-g, rfc9449-4.3-j, rfc9449-8-d, rfc9449-11.3-a
    #[test]
    fn server_nonces_are_required_and_must_match() {
        let key = EcKey::generate();
        let issuer = NonceIssuer::random(60);
        let policy = DpopPolicy {
            require_nonce: true,
            ..DpopPolicy::default()
        };
        let verify = |c: Value| {
            verify_proof(
                &proof_with(&key, header(&key), c),
                &request(),
                &policy,
                Some(&issuer),
                NOW,
            )
        };
        assert_eq!(verify(claims()).unwrap_err(), DpopError::UseNonce);
        let mut c = claims();
        c["nonce"] = json!("not-one-of-ours");
        assert_eq!(verify(c).unwrap_err(), DpopError::UseNonce);
        let mut c = claims();
        c["nonce"] = json!(NonceIssuer::random(60).issue(NOW));
        assert_eq!(
            verify(c).unwrap_err(),
            DpopError::UseNonce,
            "another server's nonce"
        );
        let mut c = claims();
        c["nonce"] = json!(issuer.issue(NOW));
        assert_eq!(verify(c).unwrap().nonce, Some(issuer.issue(NOW)));
        assert_eq!(DpopError::UseNonce.error_code(), "use_dpop_nonce");
        assert_eq!(DpopError::BadSignature.error_code(), "invalid_dpop_proof");
    }

    // req: rfc9449-8-b
    #[test]
    fn nonces_rotate_expire_and_are_unpredictable() {
        let issuer = NonceIssuer::random(60);
        let nonce = issuer.issue(NOW);
        assert!(issuer.accepts(&nonce, NOW));
        assert!(
            issuer.accepts(&nonce, NOW + 60),
            "still good in the next window"
        );
        assert!(!issuer.accepts(&nonce, NOW + 180), "gone two windows later");
        assert!(!issuer.accepts(&nonce, NOW - 120), "not before its window");
        assert_ne!(issuer.issue(NOW + 120), nonce, "rotates");
        // Two issuers with different secrets never produce the same nonce for
        // the same window: without the secret the value cannot be derived.
        let others: std::collections::HashSet<String> = (0..64)
            .map(|_| NonceIssuer::random(60).issue(NOW))
            .collect();
        assert_eq!(others.len(), 64);
        assert!(!others.contains(&nonce));
        // Tampering with the window part invalidates the MAC.
        let mut bytes = b64_decode(&nonce).unwrap();
        bytes[7] ^= 1;
        assert!(!issuer.accepts(&b64_encode(&bytes), NOW));
    }

    // req: rfc9449-4.3-a, rfc9449-4.3-b
    #[test]
    fn exactly_one_well_formed_dpop_header_is_accepted() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(proof_from_headers(&headers), Ok(None));
        headers.append(DPOP_HEADER, "a.b.c".parse().unwrap());
        assert_eq!(proof_from_headers(&headers), Ok(Some("a.b.c")));
        headers.append(DPOP_HEADER, "d.e.f".parse().unwrap());
        assert_eq!(
            proof_from_headers(&headers),
            Err(DpopError::MultipleHeaders)
        );
        let mut folded = http::HeaderMap::new();
        folded.insert(DPOP_HEADER, "a.b.c, d.e.f".parse().unwrap());
        assert_eq!(proof_from_headers(&folded), Err(DpopError::MultipleHeaders));
        for bad in ["", "not-a-jwt", "a.b", "a.b.c.d"] {
            assert!(matches!(check(bad), Err(DpopError::Malformed(_))), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_replayed_proof_is_refused() {
        let key = EcKey::generate();
        let verifier = DpopVerifier::new(
            DpopPolicy::default(),
            Arc::new(MemoryReplayCache::default()),
        );
        let mut c = claims();
        c["iat"] = json!(unix_now());
        let proof = proof_with(&key, header(&key), c);
        verifier
            .verify(&proof, &request(), unix_now())
            .await
            .unwrap();
        assert_eq!(
            verifier
                .verify(&proof, &request(), unix_now())
                .await
                .unwrap_err(),
            DpopError::Replayed
        );
    }

    // req: rfc9449-4.3-l, rfc9449-6-b
    #[tokio::test]
    async fn a_proof_by_another_key_is_not_remembered() {
        let (key, other) = (EcKey::generate(), EcKey::generate());
        let cache = Arc::new(MemoryReplayCache::new(1));
        let verifier = DpopVerifier::new(DpopPolicy::default(), cache);
        let bound_to = key.thumbprint();
        let request = ProofRequest {
            bound_to: Some(&bound_to),
            ..request()
        };
        let proof = |key: &EcKey| {
            let mut c = claims();
            c["iat"] = json!(unix_now());
            proof_with(key, header(key), c)
        };
        assert_eq!(
            verifier
                .verify(&proof(&other), &request, unix_now())
                .await
                .unwrap_err(),
            DpopError::KeyMismatch
        );
        // The one place in the cache is still free.
        verifier
            .verify(&proof(&key), &request, unix_now())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_full_replay_cache_fails_closed() {
        let cache = MemoryReplayCache::new(1);
        let far = unix_now() + 1000;
        assert_eq!(cache.insert_if_absent("k", "a", far).await, Ok(true));
        assert!(cache.insert_if_absent("l", "b", far).await.is_err());
        assert_eq!(cache.insert_if_absent("k", "a", far).await, Ok(false));
    }

    #[tokio::test]
    async fn a_key_at_its_share_of_the_replay_cache_leaves_room_for_others() {
        let cache = MemoryReplayCache::new(20);
        let far = unix_now() + 1000;
        for proof in ["a", "b"] {
            assert_eq!(cache.insert_if_absent("busy", proof, far).await, Ok(true));
        }
        for proof in 0..20 {
            let proof = proof.to_string();
            assert!(cache.insert_if_absent("busy", &proof, far).await.is_err());
        }
        // What it holds is still remembered, and another key has its place.
        assert_eq!(cache.insert_if_absent("busy", "a", far).await, Ok(false));
        assert_eq!(cache.insert_if_absent("other", "c", far).await, Ok(true));
    }

    #[tokio::test]
    async fn expired_proofs_make_room_in_the_replay_cache() {
        let (past, far) = (unix_now() - 1, unix_now() + 1000);
        // In a key's share, the proof itself included.
        let cache = MemoryReplayCache::new(20);
        for proof in ["a", "b", "a", "c"] {
            assert_eq!(cache.insert_if_absent("k", proof, past).await, Ok(true));
        }
        // In the whole.
        let cache = MemoryReplayCache::new(2);
        for jkt in ["k", "l", "m", "n"] {
            assert_eq!(cache.insert_if_absent(jkt, "a", past).await, Ok(true));
        }
        for jkt in ["o", "p"] {
            assert_eq!(cache.insert_if_absent(jkt, "a", far).await, Ok(true));
        }
        assert!(cache.insert_if_absent("q", "a", far).await.is_err());
    }

    // req: rfc9449-10-b
    #[test]
    fn a_bound_key_requires_a_proof_by_exactly_that_key() {
        let key = EcKey::generate();
        let proof = check(&proof_with(&key, header(&key), claims())).unwrap();
        assert!(check_bound_key(None, None).is_ok());
        assert!(check_bound_key(None, Some(&proof)).is_ok());
        assert!(check_bound_key(Some(&key.thumbprint()), Some(&proof)).is_ok());
        assert_eq!(
            check_bound_key(Some(&EcKey::generate().thumbprint()), Some(&proof)),
            Err(DpopError::KeyMismatch)
        );
        assert_eq!(
            check_bound_key(Some(&key.thumbprint()), None),
            Err(DpopError::KeyMismatch)
        );
    }

    #[test]
    fn pqc_only_policy_keeps_only_post_quantum_algorithms_and_rejects_es256() {
        let policy = DpopPolicy::default().pqc_only();
        assert_eq!(
            policy.algorithms,
            vec![JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87]
        );
        let key = EcKey::generate();
        let proof = proof_with(&key, header(&key), claims());
        let err = verify_proof(&proof, &request(), &policy, None, NOW).unwrap_err();
        assert_eq!(err, DpopError::AlgorithmNotAllowed);
    }
}
