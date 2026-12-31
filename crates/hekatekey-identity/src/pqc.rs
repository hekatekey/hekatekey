//! Post-quantum cryptography (NIST FIPS 203 & FIPS 204):
//!
//! - **ML-DSA-65 / ML-DSA-87** (FIPS 204): lattice-based digital signatures
//!   for JWT access tokens, ID tokens, and client assertions, represented as
//!   Algorithm Key Pair (`kty: "AKP"`) JWKs per `draft-ietf-jose-pqc-algorithms`.
//! - **ML-KEM-768** (FIPS 203): lattice-based key encapsulation combined with
//!   Argon2id in [`HybridMlKem768KeyProvider`] for post-quantum hybrid sealing
//!   of the deployment [`RootKey`].

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Version};
use async_trait::async_trait;
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, UnparsedPublicKey,
    ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use hekatekey_core::Error;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::seal::{
    bounded_argon2_params, run_kdf_blocking, KeyProvider, PassphraseKdfParams, RootKey, SealError,
    SealedRootKey,
};

// ── ML-DSA (FIPS 204) ────────────────────────────────────────────────────

/// Supported NIST FIPS 204 parameter sets for JWS / JWT signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaVariant {
    /// ML-DSA-65 (NIST security level 3, recommended default for PQC tokens).
    MlDsa65,
    /// ML-DSA-87 (NIST security level 5, highest security margin).
    MlDsa87,
}

impl MlDsaVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

impl MlDsaVariant {
    fn signing_algorithm(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
            Self::MlDsa87 => &ML_DSA_87_SIGNING,
        }
    }

    fn verification_algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa65 => &ML_DSA_65,
            Self::MlDsa87 => &ML_DSA_87,
        }
    }

    /// Length in bytes of an encoded FIPS 204 signature.
    pub fn signature_len(self) -> usize {
        self.signing_algorithm().signature_len()
    }
}

/// An ML-DSA key pair expanded once from its 32-byte FIPS 204 seed (`ξ`),
/// backed by aws-lc-rs (`aws_lc_rs::signature::PqdsaKeyPair`).
///
/// The seed is the only persisted form of an ML-DSA private key in Hekatekey,
/// so the stored bytes are identical whichever backend expands them: FIPS 204
/// `ML-DSA.KeyGen_internal(ξ)` is deterministic.
pub struct MlDsaKeyPair {
    variant: MlDsaVariant,
    pair: PqdsaKeyPair,
}

impl MlDsaKeyPair {
    /// Expand `seed` into a key pair.
    pub fn from_seed(variant: MlDsaVariant, seed: &[u8; 32]) -> Result<Self, Error> {
        let pair = PqdsaKeyPair::from_seed(variant.signing_algorithm(), seed).map_err(|e| {
            Error::Internal(format!("{} key expansion failed: {e}", variant.as_str()))
        })?;
        Ok(Self { variant, pair })
    }

    pub fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// The raw FIPS 204 public key (`pk`), as published in the `AKP` JWK.
    pub fn public_key_bytes(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// Sign `message` with an empty context string, as
    /// `draft-ietf-jose-pqc-algorithms` requires for JWS. aws-lc signs in
    /// FIPS 204 "hedged" mode (fresh randomness per signature), so two
    /// signatures over the same input differ; both verify.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; self.variant.signature_len()];
        let len = self
            .pair
            .sign(message, &mut sig)
            .map_err(|_| Error::Internal(format!("{} signing failed", self.variant.as_str())))?;
        sig.truncate(len);
        Ok(sig)
    }
}

impl std::fmt::Debug for MlDsaKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsaKeyPair({})", self.variant.as_str())
    }
}

/// Generate a fresh 32-byte ML-DSA seed from the OS CSPRNG.
pub fn generate_ml_dsa_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    seed
}

/// Derive the raw FIPS 204 public verifying-key bytes from a 32-byte seed.
pub fn ml_dsa_public_key_bytes(variant: MlDsaVariant, seed: &[u8; 32]) -> Result<Vec<u8>, Error> {
    Ok(MlDsaKeyPair::from_seed(variant, seed)?
        .public_key_bytes()
        .to_vec())
}

/// RFC 7638-style SHA-256 thumbprint of an `AKP` JWK (`alg`, `kty`, `pub`).
pub fn akp_thumbprint(alg: &str, pub_b64: &str) -> String {
    let canonical = format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{pub_b64}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Sign `message` with a 32-byte ML-DSA seed (empty context per JOSE PQC draft).
/// Expands the seed on every call; long-lived signers hold an [`MlDsaKeyPair`].
pub fn ml_dsa_sign(
    variant: MlDsaVariant,
    seed: &[u8; 32],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    MlDsaKeyPair::from_seed(variant, seed)?.sign(message)
}

/// Verify an ML-DSA signature against raw public key bytes (empty context).
pub fn ml_dsa_verify(
    variant: MlDsaVariant,
    pub_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> bool {
    if sig_bytes.len() != variant.signature_len()
        || pub_bytes.len() != variant.signing_algorithm().public_key_len()
    {
        return false;
    }
    UnparsedPublicKey::new(variant.verification_algorithm(), pub_bytes)
        .verify(message, sig_bytes)
        .is_ok()
}

// ── ML-KEM-768 Hybrid Root-Key Seal (FIPS 203) ───────────────────────────

/// [`KeyProvider::kind`] of [`HybridMlKem768KeyProvider`].
pub const HYBRID_ML_KEM_768_PROVIDER: &str = "hybrid-ml-kem-768-passphrase";

const HYBRID_SALT_LEN: usize = 16;
const HYBRID_NONCE_LEN: usize = 12;
const DEFAULT_M_KIB: u32 = 64 * 1024;
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 1;

#[derive(Serialize, Deserialize)]
struct HybridParams {
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
    /// Base64url-encoded 1088-byte ML-KEM-768 ciphertext.
    kem_ct: String,
}

/// An ML-KEM-768 keypair stored compactly by its 64-byte FIPS 203 seed.
pub struct MlKem768Keypair {
    seed: Zeroizing<[u8; 64]>,
    dk: DecapsulationKey<MlKem768>,
    ek: EncapsulationKey<MlKem768>,
}

impl MlKem768Keypair {
    /// Generate a fresh ML-KEM-768 keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(*seed)
    }

    /// Deterministically reconstruct an ML-KEM-768 keypair from its 64-byte seed.
    pub fn from_seed(seed: [u8; 64]) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let ek = dk.encapsulation_key().clone();
        Self {
            seed: Zeroizing::new(seed),
            dk,
            ek,
        }
    }

    /// Parse a 64-byte ML-KEM-768 seed encoded as 128 hex characters or
    /// base64 / base64url (with or without padding). Trailing whitespace and
    /// newlines are ignored; the input is never repeated in error messages.
    pub fn parse_seed(raw: &str) -> Result<Zeroizing<[u8; 64]>, SealError> {
        let trimmed = raw.trim();
        let bytes = if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut decoded = Zeroizing::new(Vec::with_capacity(64));
            let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
            for &[hi_byte, lo_byte] in pairs {
                let hi = hex_nibble(hi_byte).ok_or_else(|| {
                    SealError::Malformed("ML-KEM-768 seed is not valid hex".into())
                })?;
                let lo = hex_nibble(lo_byte).ok_or_else(|| {
                    SealError::Malformed("ML-KEM-768 seed is not valid hex".into())
                })?;
                decoded.push((hi << 4) | lo);
            }
            decoded
        } else {
            let decoded = URL_SAFE_NO_PAD
                .decode(trimmed)
                .or_else(|_| URL_SAFE.decode(trimmed))
                .or_else(|_| STANDARD.decode(trimmed))
                .map_err(|_| {
                    SealError::Malformed(
                        "ML-KEM-768 seed must be 64 bytes encoded as 128-character hex or base64"
                            .into(),
                    )
                })?;
            Zeroizing::new(decoded)
        };
        let arr: [u8; 64] = bytes.as_slice().try_into().map_err(|_| {
            SealError::Malformed("ML-KEM-768 seed must decode to exactly 64 bytes".into())
        })?;
        Ok(Zeroizing::new(arr))
    }

    /// Reconstruct an ML-KEM-768 keypair from a hex- or base64-encoded 64-byte seed.
    pub fn from_seed_str(raw: &str) -> Result<Self, SealError> {
        let seed = Self::parse_seed(raw)?;
        Ok(Self::from_seed(*seed))
    }

    /// Encode the 64-byte private seed as 128 lowercase hex characters (zeroized on drop).
    pub fn seed_hex(&self) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(128);
        for &b in self.seed.as_ref() {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Zeroizing::new(out)
    }

    /// The 64-byte private seed (keep secret; never log).
    pub fn seed(&self) -> &[u8; 64] {
        &self.seed
    }

    /// The public encapsulation key.
    pub fn encapsulation_key(&self) -> &EncapsulationKey<MlKem768> {
        &self.ek
    }

    /// The private decapsulation key.
    pub fn decapsulation_key(&self) -> &DecapsulationKey<MlKem768> {
        &self.dk
    }
}

impl ZeroizeOnDrop for MlKem768Keypair {}

impl std::fmt::Debug for MlKem768Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem768Keypair([REDACTED])")
    }
}

/// Post-quantum hybrid [`KeyProvider`] combining **ML-KEM-768** (FIPS 203)
/// with **Argon2id** passphrase hardening and **AES-256-GCM** wrapping.
///
/// The AES-256-GCM wrapping key is derived as:
/// `SHA-256("hekatekey-hybrid-seal:v1:" || argon2id(passphrase, salt) || ml_kem_shared_secret)`.
/// Both the passphrase AND the ML-KEM-768 decapsulation key are required to
/// unseal the deployment [`RootKey`].
pub struct HybridMlKem768KeyProvider {
    passphrase: Zeroizing<String>,
    keypair: MlKem768Keypair,
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl HybridMlKem768KeyProvider {
    /// Construct a hybrid provider with OWASP Argon2id defaults (64 MiB, t=3, p=1)
    /// and the given [`MlKem768Keypair`]. Trailing line endings (as read from a
    /// secret file) are stripped from `passphrase`.
    pub fn new(passphrase: impl Into<String>, keypair: MlKem768Keypair) -> Result<Self, SealError> {
        let raw = Zeroizing::new(passphrase.into());
        let stripped = raw.strip_suffix('\n').unwrap_or(&raw);
        let stripped = stripped.strip_suffix('\r').unwrap_or(stripped);
        let passphrase = Zeroizing::new(stripped.to_string());
        let chars = passphrase.chars().count();
        if !(crate::seal::MIN_PASSPHRASE_CHARS..=crate::seal::MAX_PASSPHRASE_CHARS).contains(&chars)
        {
            return Err(SealError::WeakPassphrase);
        }
        Ok(Self {
            passphrase,
            keypair,
            m_kib: DEFAULT_M_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        })
    }

    /// Use custom Argon2id costs when sealing (unsealing always uses the costs
    /// stored with the seal).
    pub fn with_params(mut self, params: PassphraseKdfParams) -> Self {
        self.m_kib = params.m_cost;
        self.t_cost = params.t_cost;
        self.p_cost = params.p_cost;
        self
    }

    /// Lower Argon2id parameters for tests only.
    #[cfg(test)]
    fn with_test_cost(mut self) -> Self {
        self.m_kib = 1024;
        self.t_cost = 1;
        self.p_cost = 1;
        self
    }

    async fn derive_hybrid_wrapping_key(
        &self,
        salt: &[u8],
        m_kib: u32,
        t_cost: u32,
        p_cost: u32,
        kem_shared: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, SealError> {
        let params = bounded_argon2_params(m_kib, t_cost, p_cost)?;
        let passphrase = self.passphrase.clone();
        let salt = salt.to_vec();
        let kem_shared = Zeroizing::new(kem_shared.to_vec());
        run_kdf_blocking(move || {
            let mut argon_out = Zeroizing::new([0u8; 32]);
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(passphrase.as_bytes(), &salt, argon_out.as_mut())
                .map_err(|e| SealError::Malformed(format!("argon2: {e}")))?;

            let mut combiner = Sha256::new();
            combiner.update(b"hekatekey-hybrid-seal:v1:");
            combiner.update(argon_out.as_ref());
            combiner.update(kem_shared.as_slice());
            Ok(Zeroizing::new(combiner.finalize().into()))
        })
        .await
    }

    fn aad(salt: &[u8], kem_ct: &[u8]) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HYBRID_ML_KEM_768_PROVIDER.len() + salt.len() + kem_ct.len());
        out.extend_from_slice(HYBRID_ML_KEM_768_PROVIDER.as_bytes());
        out.extend_from_slice(salt);
        out.extend_from_slice(kem_ct);
        out
    }
}

impl ZeroizeOnDrop for HybridMlKem768KeyProvider {}

impl std::fmt::Debug for HybridMlKem768KeyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridMlKem768KeyProvider")
            .field("passphrase", &"[REDACTED]")
            .field("keypair", &self.keypair)
            .field("m_kib", &self.m_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .finish()
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    zeroize::Zeroize::zeroize(bytes);
}

#[async_trait]
impl KeyProvider for HybridMlKem768KeyProvider {
    fn kind(&self) -> &'static str {
        HYBRID_ML_KEM_768_PROVIDER
    }

    async fn seal(&self, root: &RootKey) -> Result<SealedRootKey, SealError> {
        let mut salt = [0u8; HYBRID_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; HYBRID_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let (ct, mut shared) = self.keypair.encapsulation_key().encapsulate();
        let wrapping = self
            .derive_hybrid_wrapping_key(
                &salt,
                self.m_kib,
                self.t_cost,
                self.p_cost,
                shared.as_ref(),
            )
            .await;
        zeroize_bytes(shared.as_mut());
        let wrapping = wrapping?;
        let ct_bytes: &[u8] = ct.as_ref();

        let cipher = Aes256Gcm::new_from_slice(wrapping.as_ref())
            .map_err(|_| SealError::Malformed("invalid wrapping key length".into()))?;
        let aad = Self::aad(&salt, ct_bytes);
        let nonce = Nonce::from(nonce_bytes);
        let wrapped_key = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: root.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| SealError::Malformed("hybrid seal encryption failed".into()))?;

        let mut verifier_hash = Sha256::new();
        verifier_hash.update(b"hekatekey-hybrid-verifier:v1:");
        verifier_hash.update(wrapping.as_ref());
        let verifier = verifier_hash.finalize().to_vec();

        let params = json!(HybridParams {
            m_kib: self.m_kib,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
            kem_ct: URL_SAFE_NO_PAD.encode(ct_bytes),
        });

        Ok(SealedRootKey {
            provider: HYBRID_ML_KEM_768_PROVIDER.to_string(),
            params,
            salt: salt.to_vec(),
            nonce: nonce_bytes.to_vec(),
            wrapped_key,
            verifier,
        })
    }

    async fn unseal(&self, sealed: &SealedRootKey) -> Result<RootKey, SealError> {
        if sealed.provider != HYBRID_ML_KEM_768_PROVIDER {
            return Err(SealError::WrongProvider(sealed.provider.clone()));
        }
        if sealed.nonce.len() != HYBRID_NONCE_LEN || sealed.salt.len() != HYBRID_SALT_LEN {
            return Err(SealError::Malformed("wrong nonce or salt length".into()));
        }
        let params: HybridParams = serde_json::from_value(sealed.params.clone())
            .map_err(|e| SealError::Malformed(format!("hybrid params: {e}")))?;
        let ct_vec = URL_SAFE_NO_PAD
            .decode(&params.kem_ct)
            .map_err(|_| SealError::Malformed("invalid base64url kem_ct".into()))?;
        let ct: Ciphertext<MlKem768> = ct_vec
            .as_slice()
            .try_into()
            .map_err(|_| SealError::Malformed("wrong ML-KEM-768 ciphertext length".into()))?;

        let mut shared = self.keypair.decapsulation_key().decapsulate(&ct);
        let wrapping = self
            .derive_hybrid_wrapping_key(
                &sealed.salt,
                params.m_kib,
                params.t_cost,
                params.p_cost,
                shared.as_ref(),
            )
            .await;
        zeroize_bytes(shared.as_mut());
        let wrapping = wrapping?;

        let cipher = Aes256Gcm::new_from_slice(wrapping.as_ref())
            .map_err(|_| SealError::Malformed("invalid wrapping key length".into()))?;
        let aad = Self::aad(&sealed.salt, &ct_vec);
        let nonce_arr: [u8; HYBRID_NONCE_LEN] = sealed
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| SealError::Malformed("wrong nonce length".into()))?;
        let nonce = Nonce::from(nonce_arr);
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &sealed.wrapped_key,
                        aad: &aad,
                    },
                )
                .map_err(|_| SealError::WrongPassphrase)?,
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

    #[test]
    fn ml_dsa_65_and_87_sign_verify_and_reject_tampering() {
        for variant in [MlDsaVariant::MlDsa65, MlDsaVariant::MlDsa87] {
            let seed = generate_ml_dsa_seed();
            let pk = ml_dsa_public_key_bytes(variant, &seed).unwrap();
            let sig = ml_dsa_sign(variant, &seed, b"hekatekey-pqc-token").unwrap();

            assert!(ml_dsa_verify(variant, &pk, b"hekatekey-pqc-token", &sig));
            assert!(!ml_dsa_verify(variant, &pk, b"tampered", &sig));

            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 0xff;
            assert!(!ml_dsa_verify(
                variant,
                &pk,
                b"hekatekey-pqc-token",
                &bad_sig
            ));

            let other_pk = ml_dsa_public_key_bytes(variant, &generate_ml_dsa_seed()).unwrap();
            assert!(!ml_dsa_verify(
                variant,
                &other_pk,
                b"hekatekey-pqc-token",
                &sig
            ));

            let wrong_variant = match variant {
                MlDsaVariant::MlDsa65 => MlDsaVariant::MlDsa87,
                MlDsaVariant::MlDsa87 => MlDsaVariant::MlDsa65,
            };
            assert!(!ml_dsa_verify(
                wrong_variant,
                &pk,
                b"hekatekey-pqc-token",
                &sig
            ));
        }
    }

    #[test]
    fn hybrid_ml_kem_768_seal_round_trip_and_dual_factor_security() {
        let root = RootKey::generate();
        let kp = MlKem768Keypair::generate();
        let kp_clone = MlKem768Keypair::from_seed(*kp.seed());

        let provider = HybridMlKem768KeyProvider::new("correct horse battery staple", kp)
            .unwrap()
            .with_test_cost();
        let sealed = block_on(provider.seal(&root)).unwrap();
        assert_eq!(sealed.provider, HYBRID_ML_KEM_768_PROVIDER);

        // Same passphrase + same ML-KEM-768 key unseals.
        let unsealer = HybridMlKem768KeyProvider::new("correct horse battery staple", kp_clone)
            .unwrap()
            .with_test_cost();
        let opened = block_on(unsealer.unseal(&sealed)).unwrap();
        assert_eq!(opened.as_bytes(), root.as_bytes());

        // Wrong passphrase fails even with the right ML-KEM-768 key.
        let wrong_pass = HybridMlKem768KeyProvider::new(
            "wrong passphrase but long enough",
            MlKem768Keypair::from_seed(*unsealer.keypair.seed()),
        )
        .unwrap()
        .with_test_cost();
        assert!(matches!(
            block_on(wrong_pass.unseal(&sealed)),
            Err(SealError::WrongPassphrase)
        ));

        // Wrong ML-KEM-768 key fails even with the right passphrase.
        let wrong_kem = HybridMlKem768KeyProvider::new(
            "correct horse battery staple",
            MlKem768Keypair::generate(),
        )
        .unwrap()
        .with_test_cost();
        assert!(matches!(
            block_on(wrong_kem.unseal(&sealed)),
            Err(SealError::WrongPassphrase)
        ));
    }

    #[test]
    fn hybrid_unseal_refuses_unbounded_argon2_costs_from_the_stored_row() {
        let root = RootKey::generate();
        let kp = MlKem768Keypair::generate();
        let seed = *kp.seed();
        let provider = HybridMlKem768KeyProvider::new("correct horse battery staple", kp)
            .unwrap()
            .with_test_cost();
        let sealed = block_on(provider.seal(&root)).unwrap();
        for (key, value) in [
            ("m_kib", crate::seal::MAX_ARGON2_M_KIB + 1),
            ("t_cost", crate::seal::MAX_ARGON2_T_COST + 1),
            ("p_cost", crate::seal::MAX_ARGON2_P_COST + 1),
            ("m_kib", u32::MAX),
        ] {
            let mut tampered = sealed.clone();
            tampered.params[key] = json!(value);
            let unsealer = HybridMlKem768KeyProvider::new(
                "correct horse battery staple",
                MlKem768Keypair::from_seed(seed),
            )
            .unwrap()
            .with_test_cost();
            // Refused before any Argon2 work (a u32::MAX KiB run would OOM).
            assert!(
                matches!(
                    block_on(unsealer.unseal(&tampered)),
                    Err(SealError::Malformed(_))
                ),
                "{key}={value}"
            );
        }
        // Sealing with out-of-bounds costs is refused too.
        let mut greedy = HybridMlKem768KeyProvider::new(
            "correct horse battery staple",
            MlKem768Keypair::from_seed(seed),
        )
        .unwrap();
        greedy.t_cost = crate::seal::MAX_ARGON2_T_COST + 1;
        assert!(matches!(
            block_on(greedy.seal(&root)),
            Err(SealError::Malformed(_))
        ));
    }

    #[test]
    fn pqc_secret_types_zeroize_and_redact_debug() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<MlKem768Keypair>();
        assert_zeroize_on_drop::<HybridMlKem768KeyProvider>();

        let kp = MlKem768Keypair::from_seed([0xCD; 64]);
        let kp_dbg = format!("{kp:?}");
        assert!(kp_dbg.contains("[REDACTED]"), "{kp_dbg}");
        assert!(!kp_dbg.contains("205") && !kp_dbg.contains("cd"));

        let passphrase = "super-secret-hybrid-passphrase";
        let prov = HybridMlKem768KeyProvider::new(passphrase, kp).unwrap();
        let prov_dbg = format!("{prov:?}");
        assert!(prov_dbg.contains("[REDACTED]"), "{prov_dbg}");
        assert!(!prov_dbg.contains(passphrase), "{prov_dbg}");
    }

    #[test]
    fn ml_kem_seed_parses_hex_and_base64_and_never_echoes_bad_input() {
        let kp = MlKem768Keypair::generate();
        let hex = kp.seed_hex();
        assert_eq!(hex.len(), 128);
        let from_hex = MlKem768Keypair::from_seed_str(&format!("{}\n", hex.as_str())).unwrap();
        assert_eq!(from_hex.seed(), kp.seed());

        let b64 = STANDARD.encode(kp.seed());
        let from_b64 = MlKem768Keypair::from_seed_str(&b64).unwrap();
        assert_eq!(from_b64.seed(), kp.seed());

        let b64url = URL_SAFE_NO_PAD.encode(kp.seed());
        let from_b64url = MlKem768Keypair::from_seed_str(&b64url).unwrap();
        assert_eq!(from_b64url.seed(), kp.seed());

        let err = MlKem768Keypair::from_seed_str("secret-bad-seed-value")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("secret-bad-seed-value"), "{err}");

        // Short 32-byte base64 is rejected.
        let short = STANDARD.encode([0x42u8; 32]);
        assert!(MlKem768Keypair::from_seed_str(&short).is_err());

        // Trailing newline on passphrase is stripped cleanly.
        let root = RootKey::generate();
        let sealed = block_on(
            HybridMlKem768KeyProvider::new(
                "correct horse battery\n",
                MlKem768Keypair::from_seed(*kp.seed()),
            )
            .unwrap()
            .with_params(PassphraseKdfParams::insecure_for_tests())
            .seal(&root),
        )
        .unwrap();
        let opened = block_on(
            HybridMlKem768KeyProvider::new(
                "correct horse battery",
                MlKem768Keypair::from_seed(*kp.seed()),
            )
            .unwrap()
            .unseal(&sealed),
        )
        .unwrap();
        assert_eq!(opened.as_bytes(), root.as_bytes());
    }
}
