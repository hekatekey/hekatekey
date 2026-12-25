//! Private Argon2id hashing primitive shared by [`crate::credential`] (user
//! passwords) and [`crate::client`] (M2M client secrets) — both are exactly
//! the same problem ("turn a caller-supplied plaintext secret into
//! something safe to persist, and later compare a plaintext against it
//! without ever storing the plaintext"), so there is exactly one
//! implementation of it in this crate, not two copies that could drift.
//!
//! Not part of this crate's public API (`pub(crate)` only) — callers use
//! [`crate::credential::hash_password`]/[`crate::credential::verify_password`]
//! or [`crate::client::hash_client_secret`]/[`crate::client::verify_client_secret_hash`],
//! whichever names read correctly at their call site. Both pairs are thin
//! wrappers over this module.
//!
//! **Algorithm**: Argon2id via `Argon2::default()` — the `argon2` crate's
//! default is already Argon2id with the OWASP-recommended parameters
//! (memory-hard, side-channel-resistant hybrid of Argon2i/Argon2d), so this
//! module does not hand-tune `m`/`t`/`p` costs. A host that has measured its
//! own hardware and wants different parameters can construct its own
//! `Argon2` instance and is not forced through this module at all — nothing
//! about the [`Authenticator`](crate::credential::Authenticator)/
//! [`crate::client::ClientStore`] traits requires using these exact
//! functions, they're simply the reference choice.
//!
//! **Salt**: a fresh random salt per call, drawn from the OS CSPRNG
//! (`OsRng`) inside [`hash`] — never a fixed or caller-supplied salt. The
//! salt is embedded in the returned PHC-format string (`$argon2id$v=19$...`)
//! alongside the params, so [`verify`] needs nothing but the plaintext and
//! that one stored string.
//!
//! **Concurrency**: each Argon2id call fills `Argon2::default()`'s 19 MiB of
//! memory, so at most one call per available CPU runs at a time (the rest
//! wait their turn). Without that bound a burst of sign-ins or
//! client-secret checks — or a flood of wrong secrets — runs one 19 MiB
//! hash per blocking thread at once, and a server with a memory limit is
//! killed for it, while the CPUs that do the work are no faster. Callers
//! already run these functions on a blocking thread, where waiting is fine.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use hekatekey_core::Error;
use std::sync::{Condvar, LazyLock, Mutex};

/// Counts Argon2id calls in progress; see the module doc comment.
struct Permits {
    in_use: Mutex<usize>,
    freed: Condvar,
    max: usize,
}

static PERMITS: LazyLock<Permits> = LazyLock::new(|| Permits {
    in_use: Mutex::new(0),
    freed: Condvar::new(),
    max: std::thread::available_parallelism().map_or(1, |n| n.get()),
});

/// Run `f` once fewer than [`Permits::max`] Argon2id calls are running.
fn bounded<T>(f: impl FnOnce() -> T) -> T {
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            let mut in_use = PERMITS.in_use.lock().unwrap_or_else(|e| e.into_inner());
            *in_use -= 1;
            PERMITS.freed.notify_one();
        }
    }
    {
        let mut in_use = PERMITS.in_use.lock().unwrap_or_else(|e| e.into_inner());
        while *in_use >= PERMITS.max {
            in_use = PERMITS
                .freed
                .wait(in_use)
                .unwrap_or_else(|e| e.into_inner());
        }
        *in_use += 1;
    }
    let _release = Release;
    f()
}

/// Hash `plaintext` with a fresh random salt. Returns the PHC-format string
/// (algorithm + params + salt + hash, all self-describing) — that whole
/// string is what a store persists; [`verify`] takes it back as-is.
#[tracing::instrument(skip_all, name = "identity.argon2.hash")]
pub(crate) fn hash(plaintext: &str) -> Result<String, Error> {
    let salt = SaltString::generate(&mut OsRng);
    bounded(|| {
        Argon2::default()
            .hash_password(plaintext.as_bytes(), &salt)
            .map(|hash| hash.to_string())
    })
    .map_err(|e| Error::Internal(format!("password hashing failed: {e}")))
}

/// Compare `plaintext` against a previously-[`hash`]ed PHC string.
/// Constant-time at the byte-comparison level (`PasswordVerifier` compares
/// the computed hash against the stored one without early-exit branching on
/// the first mismatched byte) — but see this module's and
/// [`crate::credential`]'s doc comments for the OTHER timing channel this
/// function alone does NOT close (whether a lookup happened before the
/// comparison at all). Returns `false` — never an error — for a malformed
/// stored hash, exactly like a wrong plaintext: a caller comparing "verified
/// vs not" must not be able to distinguish "corrupt data" from "wrong
/// secret" either.
#[tracing::instrument(skip_all, name = "identity.argon2.verify")]
pub(crate) fn verify(plaintext: &str, stored_hash: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => bounded(|| {
            Argon2::default()
                .verify_password(plaintext.as_bytes(), &parsed)
                .is_ok()
        }),
        Err(_) => false,
    }
}

/// A hash of a fixed, never-secret plaintext, computed once per process.
/// Used to burn the same Argon2 CPU cost a real lookup+verify would take,
/// on the path where there was no real row to compare against at all (no
/// such user/client) — see [`crate::credential::PasswordAuthenticator::authenticate`]
/// and [`crate::client::ClientStore::verify_client_secret`]'s default
/// implementation for why that matters. The plaintext itself is
/// intentionally not a secret (it is never validated against anything) —
/// only its cost profile matters.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash("hekatekey-identity-dummy-hash-constant-time-padding")
        .expect("hashing a fixed literal never fails")
});

pub(crate) fn dummy_hash() -> &'static str {
    &DUMMY_HASH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_then_verify_round_trips() {
        let h = hash("correct horse battery staple").unwrap();
        assert!(verify("correct horse battery staple", &h));
    }

    #[test]
    fn verify_rejects_wrong_plaintext() {
        let h = hash("correct horse battery staple").unwrap();
        assert!(!verify("wrong password", &h));
    }

    #[test]
    fn verify_rejects_garbage_hash_without_erroring() {
        assert!(!verify("anything", "not-a-real-phc-string"));
    }

    #[test]
    fn two_hashes_of_the_same_plaintext_differ_because_the_salt_is_random() {
        let a = hash("same input").unwrap();
        let b = hash("same input").unwrap();
        assert_ne!(a, b, "salt must be freshly random per call");
        assert!(verify("same input", &a));
        assert!(verify("same input", &b));
    }

    #[test]
    fn concurrent_calls_beyond_the_bound_all_complete() {
        let h = hash("p").unwrap();
        let threads: Vec<_> = (0..PERMITS.max * 3)
            .map(|_| {
                let h = h.clone();
                std::thread::spawn(move || verify("p", &h))
            })
            .collect();
        assert!(threads.into_iter().all(|t| t.join().unwrap()));
    }

    #[test]
    fn dummy_hash_is_stable_and_never_verifies_a_real_password() {
        assert_eq!(dummy_hash(), dummy_hash());
        assert!(!verify("whatever a caller might type", dummy_hash()));
    }
}
