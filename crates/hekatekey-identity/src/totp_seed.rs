//! How TOTP seeds are stored: AES-256-GCM under a key derived from the root
//! key ([`crate::seal::RootKey::totp_seed_key`]), bound to the user.
//!
//! A seed has to be read back to check a code, so it cannot be hashed. An
//! [`crate::mfa::MfaStore`] keeps a [`TotpSeedKeeper`], which gets the key
//! when the process is unsealed; until then no seed can be stored or used.

use std::sync::RwLock;

use aes_gcm::aead::rand_core::OsRng;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_core::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// What a sealed seed starts with. Base32 has no `.`, so a seed stored
/// before seeds were sealed cannot be mistaken for one.
pub const SEALED_PREFIX: &str = "v1.";
const NONCE_LEN: usize = 12;

/// Seals and opens the TOTP seeds of a store.
#[derive(Default)]
pub struct TotpSeedKeeper {
    cipher: RwLock<Option<Aes256Gcm>>,
}

impl std::fmt::Debug for TotpSeedKeeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSeedKeeper([REDACTED])")
    }
}

fn aad(user_id: Uuid) -> Vec<u8> {
    format!("hekatekey-totp-seed:{user_id}").into_bytes()
}

fn unreadable(user_id: Uuid) -> Error {
    Error::Internal(format!(
        "the TOTP seed of user {user_id} does not open (wrong key or damaged row)"
    ))
}

impl TotpSeedKeeper {
    /// Whether `stored` is a sealed seed, and not one stored before seeds
    /// were sealed or imported from another server.
    pub fn is_sealed(stored: &str) -> bool {
        stored.starts_with(SEALED_PREFIX)
    }

    pub fn install_key(&self, key: &[u8; 32]) {
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
        *self.cipher.write().expect("seed key lock") = Some(cipher);
    }

    fn cipher(&self) -> Result<Aes256Gcm, Error> {
        let cipher = self.cipher.read().expect("seed key lock").clone();
        cipher.ok_or_else(|| {
            Error::Internal("this server is sealed: unseal it before using TOTP".to_string())
        })
    }

    /// `secret_base32` as it is stored for `user_id`.
    pub fn seal(&self, user_id: Uuid, secret_base32: &str) -> Result<String, Error> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: secret_base32.as_bytes(),
            aad: &aad(user_id),
        };
        let ciphertext = self
            .cipher()?
            .encrypt(&nonce, payload)
            .map_err(|e| Error::Internal(format!("sealing a TOTP seed: {e}")))?;
        let mut sealed = nonce.to_vec();
        sealed.extend(ciphertext);
        Ok(format!("{SEALED_PREFIX}{}", URL_SAFE_NO_PAD.encode(sealed)))
    }

    /// The base32 seed in `stored`. Only sealed seeds are opened; the server
    /// must be unsealed first.
    pub fn open(&self, user_id: Uuid, stored: &str) -> Result<Zeroizing<String>, Error> {
        let cipher = self.cipher()?;
        let Some(sealed) = stored.strip_prefix(SEALED_PREFIX) else {
            return Err(unreadable(user_id));
        };
        let sealed = URL_SAFE_NO_PAD
            .decode(sealed)
            .map_err(|_| unreadable(user_id))?;
        let (nonce, ciphertext) = sealed
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(|| unreadable(user_id))?;
        let payload = Payload {
            msg: ciphertext,
            aad: &aad(user_id),
        };
        let seed = cipher
            .decrypt(&Nonce::from(*nonce), payload)
            .map_err(|_| unreadable(user_id))?;
        String::from_utf8(seed)
            .map(Zeroizing::new)
            .map_err(|_| unreadable(user_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "JBSWY3DPEHPK3PXP";

    fn keeper(key: u8) -> TotpSeedKeeper {
        let keeper = TotpSeedKeeper::default();
        keeper.install_key(&[key; 32]);
        keeper
    }

    #[test]
    fn a_seed_opens_only_for_its_user_and_key() {
        let user = Uuid::now_v7();
        let stored = keeper(1).seal(user, SEED).unwrap();
        assert!(TotpSeedKeeper::is_sealed(&stored));
        assert!(!stored.contains(SEED));
        assert_eq!(keeper(1).open(user, &stored).unwrap().as_str(), SEED);
        assert!(keeper(1).open(Uuid::now_v7(), &stored).is_err());
        assert!(keeper(2).open(user, &stored).is_err());
        assert!(keeper(1).open(user, "v1.AAAA").is_err());
    }

    #[test]
    fn without_the_key_nothing_is_sealed_or_opened() {
        let user = Uuid::now_v7();
        let stored = keeper(1).seal(user, SEED).unwrap();
        let sealed = TotpSeedKeeper::default();
        assert!(sealed.seal(user, SEED).is_err());
        assert!(sealed.open(user, &stored).is_err());
    }

    #[test]
    fn an_unsealed_seed_is_refused() {
        assert!(!TotpSeedKeeper::is_sealed(SEED));
        assert!(keeper(1).open(Uuid::now_v7(), SEED).is_err());
        assert!(TotpSeedKeeper::default()
            .open(Uuid::now_v7(), SEED)
            .is_err());
    }
}
