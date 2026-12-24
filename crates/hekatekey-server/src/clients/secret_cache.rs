//! Recently verified client secrets, so a confidential client does not pay
//! a full Argon2id verification on every token request.
//!
//! Client secrets stay Argon2id-hashed at rest. After a presented secret
//! verifies against the stored hash, this process remembers, for
//! [`TTL`], an HMAC-SHA-256 of `(client id, secret)` under a random key
//! drawn at start and never stored or logged, together with the exact
//! stored hash it was checked against. A later request is accepted without
//! Argon2id only if:
//!
//! - the stored hash read from the database for this request is the same
//!   string (a rotated, removed or replaced secret changes it, so rotation
//!   takes effect on the next request on every instance), and
//! - the HMAC of the presented secret equals the remembered one (compared
//!   in constant time).
//!
//! Anything else, including every wrong secret, goes through Argon2id as
//! before, so guessing costs exactly what it did. What the cache holds is
//! no more useful to an attacker who can read process memory than the
//! presented plaintext, which passes through the same memory on every
//! request; the MAC key never leaves the process. Generated secrets are 256
//! random bits, and the MAC is keyed, so the entries cannot be brute-forced
//! offline either.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// How long a verification is remembered.
pub(crate) const TTL: Duration = Duration::from_secs(300);

/// Entries kept at most; when full, expired entries are dropped first and,
/// if none expired, nothing new is remembered until some do.
const CAPACITY: usize = 10_000;

struct Entry {
    stored_hash: String,
    mac: [u8; 32],
    verified_at: Instant,
}

/// See the module doc comment.
pub(crate) struct VerifiedSecrets {
    key: [u8; 32],
    entries: Mutex<HashMap<String, Entry>>,
}

impl Default for VerifiedSecrets {
    fn default() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        VerifiedSecrets {
            key,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl VerifiedSecrets {
    fn mac(&self, client_id: &str, secret: &str) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("HMAC takes any key length");
        mac.update(&(client_id.len() as u64).to_be_bytes());
        mac.update(client_id.as_bytes());
        mac.update(secret.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// Whether `secret` verified against exactly `stored_hash` for
    /// `client_id` within [`TTL`].
    pub(crate) fn contains(&self, client_id: &str, stored_hash: &str, secret: &str) -> bool {
        let mac = self.mac(client_id, secret);
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.get(client_id).is_some_and(|entry| {
            entry.verified_at.elapsed() < TTL
                && entry
                    .stored_hash
                    .as_bytes()
                    .ct_eq(stored_hash.as_bytes())
                    .into()
                && bool::from(entry.mac.ct_eq(&mac))
        })
    }

    /// Remember that `secret` verified against `stored_hash`.
    pub(crate) fn insert(&self, client_id: &str, stored_hash: &str, secret: &str) {
        let mac = self.mac(client_id, secret);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= CAPACITY && !entries.contains_key(client_id) {
            entries.retain(|_, entry| entry.verified_at.elapsed() < TTL);
            if entries.len() >= CAPACITY {
                return;
            }
        }
        entries.insert(
            client_id.to_string(),
            Entry {
                stored_hash: stored_hash.to_string(),
                mac,
                verified_at: Instant::now(),
            },
        );
    }

    /// Forget `client_id` (its secret failed to verify).
    pub(crate) fn remove(&self, client_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(client_id);
    }

    #[cfg(test)]
    fn age(&self, client_id: &str, by: Duration) {
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(client_id) {
            entry.verified_at -= by;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_only_the_exact_secret_hash_and_client() {
        let cache = VerifiedSecrets::default();
        assert!(!cache.contains("c1", "hash-a", "s3cret"));
        cache.insert("c1", "hash-a", "s3cret");
        assert!(cache.contains("c1", "hash-a", "s3cret"));
        assert!(!cache.contains("c1", "hash-a", "wrong"), "another secret");
        assert!(!cache.contains("c1", "hash-b", "s3cret"), "a rotated hash");
        assert!(!cache.contains("c2", "hash-a", "s3cret"), "another client");
    }

    #[test]
    fn entries_expire_and_can_be_removed() {
        let cache = VerifiedSecrets::default();
        cache.insert("c1", "hash-a", "s3cret");
        cache.age("c1", TTL);
        assert!(!cache.contains("c1", "hash-a", "s3cret"));
        cache.insert("c1", "hash-a", "s3cret");
        cache.remove("c1");
        assert!(!cache.contains("c1", "hash-a", "s3cret"));
    }

    #[test]
    fn two_processes_derive_different_macs() {
        let (a, b) = (VerifiedSecrets::default(), VerifiedSecrets::default());
        assert_ne!(a.mac("c1", "s3cret"), b.mac("c1", "s3cret"));
    }
}
