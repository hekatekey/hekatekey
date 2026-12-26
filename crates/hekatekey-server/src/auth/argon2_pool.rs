//! Bounded asynchronous Argon2id / PBKDF2 execution pool.
//!
//! Argon2id is memory-hard (~19 MiB per call) and CPU-intensive by design.
//! Running it directly on Tokio's async worker threads starves unrelated HTTP
//! requests, while spawning unbounded `spawn_blocking` tasks under a
//! credential-stuffing burst parks hundreds of blocking threads and risks OOM.
//!
//! This module acquires a permit from a process-wide [`tokio::sync::Semaphore`]
//! (clamped to `available_parallelism().clamp(2, 16)`) **before** dispatching
//! the hash/verify closure onto [`tokio::task::spawn_blocking`]. Waiting
//! callers remain lightweight async futures while active Argon2id evaluations
//! stay strictly bounded off the async executor.

use std::sync::{Arc, LazyLock};

use hekatekey_core::Error;
use hekatekey_identity::client::{
    hash_client_secret as sync_hash_client_secret,
    verify_client_secret_hash as sync_verify_client_secret_hash,
};
use hekatekey_identity::credential::{
    hash_password as sync_hash_password, password_needs_rehash,
    verify_password as sync_verify_password, verify_password_equalized, AuthError, CredentialStore,
};
use hekatekey_identity::org_store::{OrganizationStore, User};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// Maximum concurrent Argon2id evaluations allowed in this process.
pub fn max_concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 16)
}

static ARGON2_SEMAPHORE: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(max_concurrency())));

/// Number of Argon2id concurrency permits currently available.
pub fn available_permits() -> usize {
    ARGON2_SEMAPHORE.available_permits()
}

/// Acquire a process-wide Argon2id permit asynchronously, then run `f` on
/// Tokio's blocking thread pool while holding the permit until completion.
async fn run_bounded<T, F>(f: F) -> Result<T, Error>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = Arc::clone(&ARGON2_SEMAPHORE)
        .acquire_owned()
        .await
        .map_err(|e| Error::Internal(format!("argon2 concurrency semaphore closed: {e}")))?;

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| Error::Internal(format!("argon2 blocking task failed: {e}")))
}

/// Hash a user password off the async executor under the Argon2id semaphore.
pub async fn hash_password(plaintext: String) -> Result<String, Error> {
    run_bounded(move || sync_hash_password(&plaintext)).await?
}

/// Verify a user password against a stored PHC hash (Argon2id or imported
/// PBKDF2) off the async executor under the Argon2id semaphore.
pub async fn verify_password(plaintext: String, password_hash: String) -> Result<bool, Error> {
    run_bounded(move || sync_verify_password(&plaintext, &password_hash)).await
}

/// Hash an API-key or OAuth client secret off the async executor under the
/// Argon2id semaphore.
pub async fn hash_client_secret(plaintext: String) -> Result<String, Error> {
    run_bounded(move || sync_hash_client_secret(&plaintext)).await?
}

/// Verify a presented API-key or OAuth client secret against a stored Argon2id
/// hash off the async executor under the Argon2id semaphore.
pub async fn verify_client_secret_hash(
    plaintext: String,
    stored_hash: String,
) -> Result<bool, Error> {
    run_bounded(move || sync_verify_client_secret_hash(&plaintext, &stored_hash)).await
}

/// Verify a presented client secret against `stored` when present, or burn the
/// same Argon2id cost against `dummy_hash` when absent so unknown/revoked
/// clients cannot be distinguished by timing.
pub async fn verify_client_secret_or_dummy(
    stored: Option<String>,
    presented: String,
    dummy_hash: &'static str,
) -> Result<bool, Error> {
    run_bounded(move || match stored {
        Some(hash) => sync_verify_client_secret_hash(&presented, &hash),
        None => {
            let _ = sync_verify_client_secret_hash(&presented, dummy_hash);
            false
        }
    })
    .await
}

/// Verify `plaintext` against `stored` (or a dummy native Argon2id hash when
/// `None`) off the async executor, then sleep asynchronously for any
/// equalization padding after releasing the Argon2 concurrency permit so a
/// burst of probes against imported accounts cannot starve native sign-ins.
async fn verify_password_equalized_async(
    plaintext: Zeroizing<String>,
    stored: Option<String>,
) -> Result<bool, Error> {
    let check =
        run_bounded(move || verify_password_equalized(&plaintext, stored.as_deref())).await?;
    if !check.pad_for.is_zero() {
        tokio::time::sleep(check.pad_for).await;
    }
    Ok(check.matched)
}

/// Authenticate `(email, password)` with constant-time account-existence
/// padding, equalized imported-hash verification timing, and automatic rehash
/// of imported/outdated hashes, running all Argon2id/PBKDF2 work through the
/// bounded async pool so Tokio worker threads are never blocked.
pub async fn authenticate_password<O, C>(
    orgs: &Arc<O>,
    credentials: &Arc<C>,
    email: &str,
    password: &str,
) -> Result<User, AuthError>
where
    O: OrganizationStore + ?Sized,
    C: CredentialStore + ?Sized,
{
    let user = orgs.get_user_by_email(email).await;
    let hash = match &user {
        Ok(user) => credentials.get_password_hash(user.user_id).await.ok(),
        Err(_) => None,
    };

    let verified =
        verify_password_equalized_async(Zeroizing::new(password.to_string()), hash.clone())
            .await
            .unwrap_or(false);

    match (user, verified) {
        (Ok(user), true) => {
            if let Some(current) = hash.filter(|hash| password_needs_rehash(hash)) {
                match hash_password(password.to_string()).await {
                    Ok(fresh) => {
                        if let Err(e) = credentials
                            .rehash_password(user.user_id, &current, &fresh)
                            .await
                        {
                            tracing::warn!(
                                user_id = %user.user_id,
                                error = %e,
                                "rehashing an imported password failed"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            user_id = %user.user_id,
                            error = %e,
                            "rehashing an imported password failed"
                        );
                    }
                }
            }
            Ok(user)
        }
        _ => Err(AuthError::InvalidCredentials),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;

    static TEST_DUMMY_CLIENT_HASH: LazyLock<String> = LazyLock::new(|| {
        sync_hash_client_secret("hekatekey-server-test-dummy-client-secret").unwrap_or_default()
    });

    fn fast_pbkdf2_hash(password: &str) -> String {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use base64::Engine;
        let salt = b"0123456789abcdef";
        let mut out = [0u8; 32];
        aws_lc_rs::pbkdf2::derive(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(1000).expect("non-zero"),
            salt,
            password.as_bytes(),
            &mut out,
        );
        format!(
            "$pbkdf2-sha256$i=1000${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(out)
        )
    }

    #[test]
    fn max_concurrency_is_clamped_between_2_and_16() {
        let limit = max_concurrency();
        assert!((2..=16).contains(&limit), "unexpected limit: {limit}");
    }

    #[tokio::test]
    async fn hash_and_verify_password_and_client_secret_round_trip() {
        let pw_hash = hash_password("correct-horse-battery-staple".to_string())
            .await
            .expect("hash password");
        assert!(
            verify_password("correct-horse-battery-staple".to_string(), pw_hash.clone())
                .await
                .expect("verify password")
        );
        assert!(!verify_password("wrong-pass".to_string(), pw_hash)
            .await
            .expect("verify wrong password"));

        let sec_hash = hash_client_secret("client-secret-value".to_string())
            .await
            .expect("hash client secret");
        assert!(
            verify_client_secret_hash("client-secret-value".to_string(), sec_hash.clone())
                .await
                .expect("verify client secret")
        );
        assert!(!verify_client_secret_or_dummy(
            None,
            "client-secret-value".to_string(),
            &TEST_DUMMY_CLIENT_HASH,
        )
        .await
        .expect("dummy verify"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn imported_pbkdf2_verification_is_padded_asynchronously() {
        let imported = fast_pbkdf2_hash("imported-secret");
        // Warm the baseline and sample the expected padding for a fast hash.
        // Paused past the baseline on a busy machine, one has nothing left to
        // pad: try again.
        let sample = (0..50)
            .map(|_| verify_password_equalized("wrong", Some(&imported)))
            .find(|check| !check.pad_for.is_zero())
            .expect("a cheap hash is padded up to the native baseline");
        assert!(!sample.matched);

        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(2)).await;
                ticks_bg.fetch_add(1, Ordering::Relaxed);
            }
        });

        let started = Instant::now();
        let wrong = verify_password_equalized_async(
            Zeroizing::new("wrong".to_string()),
            Some(imported.clone()),
        )
        .await
        .expect("equalized wrong verify");
        let elapsed = started.elapsed();
        assert!(!wrong);
        // Allow generous margin below the sampled baseline to avoid CI jitter
        // while still failing if padding is skipped (PBKDF2-1000 is sub-ms).
        assert!(
            elapsed >= sample.pad_for / 2,
            "imported PBKDF2 verify finished too quickly: {elapsed:?} vs pad {:?}",
            sample.pad_for
        );

        let right = verify_password_equalized_async(
            Zeroizing::new("imported-secret".to_string()),
            Some(imported),
        )
        .await
        .expect("equalized right verify");
        assert!(right);

        tokio::time::timeout(Duration::from_secs(5), ticker)
            .await
            .expect("async ticker must not be starved by equalization sleep")
            .expect("ticker panicked");
        assert_eq!(ticks.load(Ordering::Relaxed), 3);
    }

    /// On a single-threaded Tokio runtime (`current_thread`), if Argon2id ran
    /// inline on the async worker thread, the concurrent ticker task would be
    /// starved until every verification finished. Running through
    /// `argon2_pool` keeps the runtime responsive while completing all
    /// concurrent verifications beyond `max_concurrency()`.
    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_async_verifications_do_not_block_tokio_runtime() {
        let hash = hash_password("burst-credential-check".to_string())
            .await
            .expect("hash");

        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(2)).await;
                ticks_bg.fetch_add(1, Ordering::Relaxed);
            }
        });

        let burst = max_concurrency() + 2;
        let mut handles = Vec::with_capacity(burst);
        for i in 0..burst {
            let h = hash.clone();
            let candidate = if i % 2 == 0 {
                "burst-credential-check".to_string()
            } else {
                format!("wrong-{i}")
            };
            handles.push(tokio::spawn(async move {
                let ok = verify_password(candidate, h).await.expect("verify");
                (i % 2 == 0) == ok
            }));
        }

        // The ticker must finish promptly on the single async worker thread
        // while Argon2id verifications are executing on the blocking pool.
        tokio::time::timeout(Duration::from_secs(5), ticker)
            .await
            .expect("async ticker must not be starved by Argon2id")
            .expect("ticker task panicked");
        assert_eq!(ticks.load(Ordering::Relaxed), 5);

        for handle in handles {
            assert!(handle.await.expect("verify task panicked"));
        }

        // Other unit tests in this binary may concurrently hold permits on the
        // process-wide semaphore, so assert permits stay within bounds rather
        // than assuming exclusive ownership of the global pool.
        let permits = available_permits();
        assert!(permits > 0 && permits <= max_concurrency());
    }
}
