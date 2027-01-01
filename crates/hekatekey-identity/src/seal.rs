//! The root of trust: a random 32-byte root key that never touches storage
//! in clear, and the [`KeyProvider`] seam that wraps and unwraps it.
//!
//! Every signing key's private half is encrypted under a key-encryption key
//! ([`crate::signing_key::KeyEncryptionKey`]). That key has to come from
//! somewhere, and "a column next to the ciphertext it protects" is not a
//! place: whoever reads the database would read both. So Hekatekey works the
//! way HashiCorp Vault does:
//!
//! 1. At initialization a [`RootKey`] is drawn from the OS CSPRNG, handed to
//!    a [`KeyProvider`] to be wrapped, and only the resulting
//!    [`SealedRootKey`] is stored.
//! 2. A server starts **sealed**: it holds no root key, so it cannot open a
//!    signing key and cannot mint tokens.
//! 3. An operator **unseals** it by supplying what the provider needs (for
//!    [`PassphraseKeyProvider`], the passphrase). The root key is unwrapped
//!    into memory, the key-encryption key is derived from it
//!    ([`RootKey::key_encryption_key`]), and token minting starts.
//!
//! The root key is not used directly as the key-encryption key: the latter
//! is derived with a domain-separated hash, so the same root can later seed
//! other keys (each under its own label) without any two sharing material.
//!
//! # Providers
//!
//! [`PassphraseKeyProvider`] is the only one implemented: the unseal key is
//! Argon2id(passphrase, random salt) and wraps the root key with
//! AES-256-GCM. A cloud KMS provider fits the same trait — `seal` would call
//! the KMS `Encrypt` and `unseal` its `Decrypt`, storing the key id in
//! [`SealedRootKey::params`] and leaving `salt`/`verifier` empty — so it can
//! be added without touching anything that consumes a [`RootKey`].

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub use crate::pqc::{HybridMlKem768KeyProvider, MlKem768Keypair, HYBRID_ML_KEM_768_PROVIDER};

use crate::signing_key::KeyEncryptionKey;

/// Shortest passphrase [`PassphraseKeyProvider`] accepts. The passphrase is
/// the only thing between a copy of the database and every signing key, and
/// Argon2 slows guessing down, it does not make a short secret long.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Longest passphrase accepted (a bound on Argon2 input, nothing more).
pub const MAX_PASSPHRASE_CHARS: usize = 1024;

/// The provider name [`PassphraseKeyProvider`] stores.
pub const PASSPHRASE_PROVIDER: &str = "passphrase";

const ROOT_KEY_AAD: &[u8] = b"hekatekey-root-key:v1";
const VERIFIER_LABEL: &[u8] = b"hekatekey-unseal-verifier:v1:";
const KEK_LABEL: &[u8] = b"hekatekey-kek:v1:";

/// Why sealing or unsealing failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The passphrase (or other unseal input) does not open this seal.
    #[error("the unseal passphrase is wrong")]
    WrongPassphrase,
    /// The passphrase is outside the accepted length.
    #[error(
        "the unseal passphrase must be {MIN_PASSPHRASE_CHARS} to {MAX_PASSPHRASE_CHARS} characters"
    )]
    WeakPassphrase,
    /// The stored record was made by another provider than the one asked
    /// to open it.
    #[error("this seal was made by the `{0}` provider")]
    WrongProvider(String),
    /// The stored record is damaged or was not written by this code.
    #[error("the stored seal is malformed: {0}")]
    Malformed(String),
}

impl From<SealError> for hekatekey_core::Error {
    fn from(e: SealError) -> Self {
        match e {
            SealError::WrongPassphrase => hekatekey_core::Error::forbidden(e.to_string()),
            SealError::WeakPassphrase => {
                hekatekey_core::Error::invalid("passphrase", e.to_string())
            }
            other => hekatekey_core::Error::Internal(other.to_string()),
        }
    }
}

/// The 32 random bytes everything else is derived from. Zeroed on drop,
/// deliberately not `Clone`/`Debug`.
pub struct RootKey(Zeroizing<[u8; 32]>);

impl RootKey {
    /// A fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        RootKey(bytes)
    }

    /// From exactly 32 bytes (a provider's unwrap output).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealError> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| SealError::Malformed("a root key is 32 bytes".to_string()))?;
        Ok(RootKey(Zeroizing::new(array)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key-encryption key signing keys are sealed under:
    /// SHA-256(`hekatekey-kek:v1:` || root).
    pub fn key_encryption_key(&self) -> KeyEncryptionKey {
        let mut hasher = Sha256::new();
        hasher.update(KEK_LABEL);
        hasher.update(self.0.as_ref());
        let derived: Zeroizing<[u8; 32]> = Zeroizing::new(hasher.finalize().into());
        KeyEncryptionKey::from_bytes(derived.as_ref()).expect("SHA-256 output is 32 bytes")
    }

    /// The secret DPoP server nonces are MACed under:
    /// SHA-256(`hekatekey-dpop-nonce:v1:` || root). Every instance unsealed
    /// with the same root key derives the same secret, so a nonce one
    /// instance handed out is accepted by all of them.
    pub fn dpop_nonce_key(&self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"hekatekey-dpop-nonce:v1:");
        hasher.update(self.0.as_ref());
        Zeroizing::new(hasher.finalize().into())
    }

    /// The key TOTP seeds are sealed under (see [`crate::totp_seed`]):
    /// SHA-256(`hekatekey-totp-seed:v1:` || root).
    pub fn totp_seed_key(&self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"hekatekey-totp-seed:v1:");
        hasher.update(self.0.as_ref());
        Zeroizing::new(hasher.finalize().into())
    }

    /// The secret key OTP challenges and phone-verification tokens are MACed
    /// under: SHA-256(`hekatekey-otp-challenge-v1:` || root). Every instance
    /// unsealed with the same root key derives the same secret, so an OTP
    /// challenge stored by one instance can be verified by any other without
    /// exposing offline brute-force material.
    pub fn otp_hmac_key(&self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"hekatekey-otp-challenge-v1:");
        hasher.update(self.0.as_ref());
        Zeroizing::new(hasher.finalize().into())
    }
}

impl ZeroizeOnDrop for RootKey {}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey([REDACTED])")
    }
}

/// A root key as storage keeps it. Nothing here opens without the
/// provider's secret input.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedRootKey {
    /// Which [`KeyProvider`] made this ([`KeyProvider::kind`]).
    pub provider: String,
    /// Provider parameters (Argon2 costs for the passphrase provider; a key
    /// id for a KMS provider).
    pub params: serde_json::Value,
    /// Random KDF salt (empty for a provider that needs none).
    pub salt: Vec<u8>,
    /// AES-GCM nonce of [`Self::wrapped_key`].
    pub nonce: Vec<u8>,
    /// The root key, encrypted.
    pub wrapped_key: Vec<u8>,
    /// Lets a wrong passphrase be reported as such rather than as damage.
    pub verifier: Vec<u8>,
}

impl std::fmt::Debug for SealedRootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedRootKey")
            .field("provider", &self.provider)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

/// Wraps and unwraps the root key. The seam a KMS-backed provider plugs
/// into; see the module doc comment.
#[async_trait]
pub trait KeyProvider: Send + Sync {
    /// Stored in [`SealedRootKey::provider`]; an unseal attempt by another
    /// provider is refused up front.
    fn kind(&self) -> &'static str;

    /// Wrap `root` for storage.
    async fn seal(&self, root: &RootKey) -> Result<SealedRootKey, SealError>;

    /// Unwrap a stored root key.
    async fn unseal(&self, sealed: &SealedRootKey) -> Result<RootKey, SealError>;
}

/// Argon2id cost parameters, stored with the seal so they can be raised for
/// new seals without breaking old ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseKdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl Default for PassphraseKdfParams {
    /// 64 MiB, 3 passes, 1 lane: an unseal happens once per process start,
    /// so it can afford far more than a per-login hash.
    fn default() -> Self {
        PassphraseKdfParams {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Upper bound on Argon2id memory accepted for a seal or an unseal: 1 GiB.
/// The costs are read back from the stored row, so without a bound a
/// tampered or corrupted row could make every process start allocate
/// gigabytes or spin for hours before the passphrase check even runs.
pub const MAX_ARGON2_M_KIB: u32 = 1024 * 1024;
/// Upper bound on Argon2id passes.
pub const MAX_ARGON2_T_COST: u32 = 16;
/// Upper bound on Argon2id lanes.
pub const MAX_ARGON2_P_COST: u32 = 16;

/// Argon2id parameters for a seal or an unseal, refused when any cost is
/// above [`MAX_ARGON2_M_KIB`] / [`MAX_ARGON2_T_COST`] / [`MAX_ARGON2_P_COST`]
/// (or below Argon2's own minimums).
pub(crate) fn bounded_argon2_params(
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Params, SealError> {
    if m_kib > MAX_ARGON2_M_KIB || t_cost > MAX_ARGON2_T_COST || p_cost > MAX_ARGON2_P_COST {
        return Err(SealError::Malformed(format!(
            "argon2 parameters out of bounds (m={m_kib} KiB, t={t_cost}, p={p_cost}; \
             max m={MAX_ARGON2_M_KIB} KiB, t={MAX_ARGON2_T_COST}, p={MAX_ARGON2_P_COST})"
        )));
    }
    Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| SealError::Malformed(format!("argon2 parameters: {e}")))
}

impl PassphraseKdfParams {
    /// Cheap parameters for tests only.
    pub fn insecure_for_tests() -> Self {
        PassphraseKdfParams {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Unseals with an operator passphrase. See the module doc comment.
pub struct PassphraseKeyProvider {
    passphrase: Zeroizing<String>,
    params: PassphraseKdfParams,
}

impl ZeroizeOnDrop for PassphraseKeyProvider {}

impl std::fmt::Debug for PassphraseKeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassphraseKeyProvider")
            .field("passphrase", &"[REDACTED]")
            .field("params", &self.params)
            .finish()
    }
}

impl PassphraseKeyProvider {
    /// A provider for `passphrase`. A trailing newline (as read from a file)
    /// is stripped; its length is checked here so a bad one is refused
    /// before any work.
    pub fn new(passphrase: &str) -> Result<Self, SealError> {
        let passphrase = passphrase.strip_suffix('\n').unwrap_or(passphrase);
        let passphrase = passphrase.strip_suffix('\r').unwrap_or(passphrase);
        let chars = passphrase.chars().count();
        if !(MIN_PASSPHRASE_CHARS..=MAX_PASSPHRASE_CHARS).contains(&chars) {
            return Err(SealError::WeakPassphrase);
        }
        Ok(PassphraseKeyProvider {
            passphrase: Zeroizing::new(passphrase.to_string()),
            params: PassphraseKdfParams::default(),
        })
    }

    /// Use other Argon2 costs when sealing (unsealing always uses the costs
    /// stored with the seal).
    pub fn with_params(mut self, params: PassphraseKdfParams) -> Self {
        self.params = params;
        self
    }

    async fn derive(
        &self,
        salt: &[u8],
        params: PassphraseKdfParams,
    ) -> Result<Zeroizing<[u8; 32]>, SealError> {
        let argon_params = bounded_argon2_params(params.m_cost, params.t_cost, params.p_cost)?;
        let passphrase = self.passphrase.clone();
        let salt = salt.to_vec();
        run_kdf_blocking(move || {
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
            let mut out = Zeroizing::new([0u8; 32]);
            argon
                .hash_password_into(passphrase.as_bytes(), &salt, out.as_mut())
                .map_err(|e| SealError::Malformed(format!("argon2: {e}")))?;
            Ok(out)
        })
        .await
    }
}

struct BlockingState<T> {
    result: Option<Result<T, SealError>>,
    waker: Option<Waker>,
}

struct BlockingFuture<T> {
    state: Arc<Mutex<BlockingState<T>>>,
}

impl<T> Future for BlockingFuture<T> {
    type Output = Result<T, SealError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(result) = guard.result.take() {
            return Poll::Ready(result);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Maximum concurrent blocking KDF threads so unseal/seal bursts cannot
/// exhaust memory or OS threads.
const MAX_CONCURRENT_KDF: usize = 2;

struct KdfLimiter {
    active: usize,
    waiters: std::collections::VecDeque<Waker>,
}

static KDF_LIMITER: std::sync::LazyLock<Mutex<KdfLimiter>> = std::sync::LazyLock::new(|| {
    Mutex::new(KdfLimiter {
        active: 0,
        waiters: std::collections::VecDeque::new(),
    })
});

struct KdfPermit;

impl Drop for KdfPermit {
    fn drop(&mut self) {
        let waiters: Vec<Waker> = {
            let mut guard = KDF_LIMITER.lock().unwrap_or_else(|e| e.into_inner());
            guard.active = guard.active.saturating_sub(1);
            guard.waiters.drain(..).collect()
        };
        for waker in waiters {
            waker.wake();
        }
    }
}

struct AcquireKdfPermit;

impl Future for AcquireKdfPermit {
    type Output = KdfPermit;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = KDF_LIMITER.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active < MAX_CONCURRENT_KDF {
            guard.active += 1;
            Poll::Ready(KdfPermit)
        } else {
            if !guard.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                guard.waiters.push_back(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

/// Run a CPU- and memory-intensive KDF computation off the async executor
/// without tying `hekatekey-identity` to a specific async runtime.
pub(crate) async fn run_kdf_blocking<T, F>(f: F) -> Result<T, SealError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, SealError> + Send + 'static,
{
    let permit = AcquireKdfPermit.await;
    let state = Arc::new(Mutex::new(BlockingState {
        result: None,
        waker: None,
    }));
    let worker_state = Arc::clone(&state);
    std::thread::Builder::new()
        .name("hekatekey-kdf".to_string())
        .spawn(move || {
            let _permit = permit;
            let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
                Ok(res) => res,
                Err(_) => Err(SealError::Malformed("kdf worker panicked".to_string())),
            };
            let waker = {
                let mut guard = worker_state.lock().unwrap_or_else(|e| e.into_inner());
                guard.result = Some(outcome);
                guard.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        })
        .map_err(|e| SealError::Malformed(format!("spawning kdf worker: {e}")))?;

    BlockingFuture { state }.await
}

fn verifier(unseal_key: &[u8; 32]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(VERIFIER_LABEL);
    hasher.update(unseal_key);
    hasher.finalize().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

#[async_trait]
impl KeyProvider for PassphraseKeyProvider {
    fn kind(&self) -> &'static str {
        PASSPHRASE_PROVIDER
    }

    async fn seal(&self, root: &RootKey) -> Result<SealedRootKey, SealError> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let unseal_key = self.derive(&salt, self.params).await?;
        let cipher = Aes256Gcm::new_from_slice(unseal_key.as_ref())
            .map_err(|_| SealError::Malformed("invalid unseal key length".to_string()))?;
        let nonce_val = Nonce::from(nonce);
        let wrapped_key = cipher
            .encrypt(
                &nonce_val,
                Payload {
                    msg: root.as_bytes(),
                    aad: ROOT_KEY_AAD,
                },
            )
            .map_err(|_| SealError::Malformed("encrypting the root key".to_string()))?;
        Ok(SealedRootKey {
            provider: PASSPHRASE_PROVIDER.to_string(),
            params: serde_json::to_value(self.params)
                .map_err(|e| SealError::Malformed(e.to_string()))?,
            salt: salt.to_vec(),
            nonce: nonce.to_vec(),
            wrapped_key,
            verifier: verifier(&unseal_key),
        })
    }

    async fn unseal(&self, sealed: &SealedRootKey) -> Result<RootKey, SealError> {
        if sealed.provider != PASSPHRASE_PROVIDER {
            return Err(SealError::WrongProvider(sealed.provider.clone()));
        }
        let params: PassphraseKdfParams = serde_json::from_value(sealed.params.clone())
            .map_err(|e| SealError::Malformed(format!("parameters: {e}")))?;
        if sealed.nonce.len() != 12 || sealed.salt.is_empty() {
            return Err(SealError::Malformed("nonce or salt".to_string()));
        }
        let unseal_key = self.derive(&sealed.salt, params).await?;
        if !constant_time_eq(&verifier(&unseal_key), &sealed.verifier) {
            return Err(SealError::WrongPassphrase);
        }
        let cipher = Aes256Gcm::new_from_slice(unseal_key.as_ref())
            .map_err(|_| SealError::Malformed("invalid unseal key length".to_string()))?;
        let nonce_arr: [u8; 12] = sealed
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| SealError::Malformed("nonce or salt".to_string()))?;
        let nonce_val = Nonce::from(nonce_arr);
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce_val,
                    Payload {
                        msg: &sealed.wrapped_key,
                        aad: ROOT_KEY_AAD,
                    },
                )
                .map_err(|_| {
                    SealError::Malformed(
                        "the passphrase matches but the wrapped key does not open".to_string(),
                    )
                })?,
        );
        RootKey::from_bytes(&plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn provider(passphrase: &str) -> PassphraseKeyProvider {
        PassphraseKeyProvider::new(passphrase)
            .unwrap()
            .with_params(PassphraseKdfParams::insecure_for_tests())
    }

    #[test]
    fn a_sealed_root_key_unseals_with_the_same_passphrase_only() {
        let root = RootKey::generate();
        let sealed = block_on(provider("correct horse battery").seal(&root)).unwrap();
        assert_eq!(sealed.provider, "passphrase");
        assert_ne!(sealed.wrapped_key.as_slice(), root.as_bytes().as_slice());

        let opened = block_on(provider("correct horse battery").unseal(&sealed)).unwrap();
        assert_eq!(opened.as_bytes(), root.as_bytes());
        assert_eq!(
            opened.key_encryption_key().id(),
            root.key_encryption_key().id()
        );

        assert_eq!(
            block_on(provider("incorrect horse battery").unseal(&sealed)).unwrap_err(),
            SealError::WrongPassphrase
        );
    }

    #[test]
    fn unseal_refuses_unbounded_argon2_costs_from_the_stored_row() {
        let root = RootKey::generate();
        let sealed = block_on(provider("correct horse battery").seal(&root)).unwrap();
        for (key, value) in [
            ("m_cost", MAX_ARGON2_M_KIB + 1),
            ("t_cost", MAX_ARGON2_T_COST + 1),
            ("p_cost", MAX_ARGON2_P_COST + 1),
            ("m_cost", u32::MAX),
        ] {
            let mut tampered = sealed.clone();
            tampered.params[key] = serde_json::json!(value);
            assert!(
                matches!(
                    block_on(provider("correct horse battery").unseal(&tampered)),
                    Err(SealError::Malformed(_))
                ),
                "{key}={value}"
            );
        }
        let greedy = PassphraseKeyProvider::new("correct horse battery")
            .unwrap()
            .with_params(PassphraseKdfParams {
                m_cost: MAX_ARGON2_M_KIB + 1,
                t_cost: 1,
                p_cost: 1,
            });
        assert!(matches!(
            block_on(greedy.seal(&root)),
            Err(SealError::Malformed(_))
        ));
    }

    #[test]
    fn a_trailing_newline_from_a_file_is_ignored() {
        let root = RootKey::generate();
        let sealed = block_on(provider("correct horse battery\n").seal(&root)).unwrap();
        assert!(block_on(provider("correct horse battery").unseal(&sealed)).is_ok());
    }

    #[test]
    fn short_passphrases_are_refused() {
        assert_eq!(
            PassphraseKeyProvider::new("short").err(),
            Some(SealError::WeakPassphrase)
        );
        assert!(PassphraseKeyProvider::new(&"x".repeat(MIN_PASSPHRASE_CHARS)).is_ok());
    }

    #[test]
    fn tampering_is_detected() {
        let root = RootKey::generate();
        let mut sealed = block_on(provider("correct horse battery").seal(&root)).unwrap();
        sealed.wrapped_key[0] ^= 1;
        assert!(matches!(
            block_on(provider("correct horse battery").unseal(&sealed)),
            Err(SealError::Malformed(_))
        ));
        let mut other = block_on(provider("correct horse battery").seal(&root)).unwrap();
        other.provider = "aws-kms".to_string();
        assert!(matches!(
            block_on(provider("correct horse battery").unseal(&other)),
            Err(SealError::WrongProvider(_))
        ));
    }

    #[test]
    fn two_seals_of_one_key_differ() {
        let root = RootKey::generate();
        let a = block_on(provider("correct horse battery").seal(&root)).unwrap();
        let b = block_on(provider("correct horse battery").seal(&root)).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.wrapped_key, b.wrapped_key);
    }

    #[test]
    fn derived_keys_are_domain_separated() {
        let root = RootKey::generate();
        let dpop = root.dpop_nonce_key();
        let _kek = root.key_encryption_key();
        assert_ne!(dpop.as_slice(), root.as_bytes().as_slice());
        assert_eq!(dpop.as_slice(), root.dpop_nonce_key().as_slice());
        assert_ne!(
            dpop.as_slice(),
            RootKey::generate().dpop_nonce_key().as_slice()
        );
    }

    #[test]
    fn nothing_secret_is_printed() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<RootKey>();
        assert_zeroize_on_drop::<PassphraseKeyProvider>();
        assert_zeroize_on_drop::<aes_gcm::aes::Aes256>();

        let root = RootKey::from_bytes(&[0xAB; 32]).unwrap();
        let root_dbg = format!("{root:?}");
        assert_eq!(root_dbg, "RootKey([REDACTED])");
        assert!(!root_dbg.contains("171") && !root_dbg.contains("ab"));

        let secret_passphrase = "ultra-secret-unseal-passphrase-99";
        let prov = provider(secret_passphrase);
        let prov_dbg = format!("{prov:?}");
        assert!(prov_dbg.contains("[REDACTED]"), "{prov_dbg}");
        assert!(!prov_dbg.contains(secret_passphrase), "{prov_dbg}");

        let sealed = block_on(prov.seal(&root)).unwrap();
        assert!(!format!("{sealed:?}").contains("wrapped_key"));
    }

    #[test]
    fn kdf_work_runs_off_the_async_executor_thread() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let caller_thread = std::thread::current().id();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let blocking = tokio::spawn(async move {
                run_kdf_blocking(move || {
                    let _ = rx.recv();
                    Ok(std::thread::current().id())
                })
                .await
            });
            // On a single-threaded runtime, this spawned task can only make
            // progress and release `tx` if `run_kdf_blocking` did not block
            // the executor thread.
            let sibling = tokio::spawn(async move {
                tokio::task::yield_now().await;
                tx.send(()).unwrap();
            });
            let (worker_res, sibling_res) = tokio::join!(blocking, sibling);
            sibling_res.unwrap();
            let worker_thread = worker_res.unwrap().unwrap();
            assert_ne!(worker_thread, caller_thread);
        });
    }

    #[test]
    fn unseal_allows_concurrent_async_tasks_on_single_threaded_runtime() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let root = RootKey::generate();
            let prod_provider = PassphraseKeyProvider::new("correct horse battery")
                .unwrap()
                .with_params(PassphraseKdfParams {
                    m_cost: 32 * 1024,
                    t_cost: 2,
                    p_cost: 1,
                });
            let sealed = prod_provider.seal(&root).await.unwrap();

            let ran_while_unsealing = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = Arc::clone(&ran_while_unsealing);
            let unseal_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done_ref = Arc::clone(&unseal_done);

            // On a single-threaded executor, this task cannot run until
            // `unseal` yields `Poll::Pending`. If `unseal` blocked the worker
            // thread, `unseal_done` would already be `true` before this runs.
            let sibling = tokio::spawn(async move {
                if !done_ref.load(std::sync::atomic::Ordering::SeqCst) {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            });

            let opened = prod_provider.unseal(&sealed).await.unwrap();
            unseal_done.store(true, std::sync::atomic::Ordering::SeqCst);
            sibling.await.unwrap();

            assert_eq!(opened.as_bytes(), root.as_bytes());
            assert!(ran_while_unsealing.load(std::sync::atomic::Ordering::SeqCst));
        });
    }
}
