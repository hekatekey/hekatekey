//! Password-based authentication — the one piece of this crate's original
//! doc comment ("authentication is entirely a host concern... nothing here
//! models a credential") that this module deliberately supersedes. See the
//! crate root doc comment for the current, narrower scope of that
//! exclusion: SSO/SAML/OIDC/LDAP federation stays a host concern (no broker
//! lives here), but first-party password auth — username/password login
//! independent of any federated identity provider — is common enough, and easy enough
//! to get wrong, that it belongs here the same way the org/role model does.
//!
//! # Trust boundary — read this before wiring this module up
//!
//! This is the most security-sensitive code in the crate. Three properties
//! this module exists to guarantee, and that a host must not undermine:
//!
//! 1. **Plaintext never gets stored, logged, or round-tripped.**
//!    [`hash_password`] is the only sanctioned way a plaintext password
//!    becomes something a [`CredentialStore`] persists — the store's own
//!    trait methods take a hash, never a plaintext, precisely so an
//!    implementation cannot accidentally `INSERT` the raw password. Never
//!    add a `Debug`/`Display` impl, a `tracing` field, or a serde
//!    `Serialize` derive to anything carrying a plaintext password anywhere
//!    in a host's call stack.
//! 2. **A failed login never reveals *why* it failed.** [`AuthError`] has
//!    exactly one variant on purpose: [`AuthError::InvalidCredentials`].
//!    "This email doesn't have an account" and "this email exists but the
//!    password was wrong" are indistinguishable to anything outside this
//!    module — see [`PasswordAuthenticator::authenticate`]'s doc comment
//!    for how it enforces that even at the timing level, not just the
//!    error-message level.
//! 3. **A stored hash is not a "read normally" value.** [`CredentialStore::get_password_hash`]'s
//!    doc comment is the same "primitive, not authorization" trust-boundary
//!    discipline [`crate::org_store::OrganizationStore::get_user`] already
//!    established for this crate — a hash is safe to *store*, but a host
//!    exposing it in a response body, a log line, or an error message has
//!    thrown away the whole point of hashing it.
//!
//! # What this module is NOT
//!
//! Not SSO, not SAML/OIDC/LDAP federation, not password-reset email flows,
//! not password-strength policy (a host validates its own minimum-length/
//! complexity rules before calling [`hash_password`] — this module hashes
//! whatever plaintext it's handed). Those are all real features a
//! production auth system eventually wants; none of them belong in a
//! portable open-core crate the way "hash a password and check it later
//! without ever holding the plaintext" does. A host that needs federation
//! implements it as its own [`Authenticator`] (or composes one in front of
//! [`PasswordAuthenticator`]) — this crate only guarantees the trait shape,
//! never a broker. (MFA/TOTP is now in scope — see [`crate::mfa`] — this
//! module's own doc comment is the one that predates it.)

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::org_store::{OrganizationStore, User};
use crate::secret_hash;
use crate::session::PasswordSeen;

/// Hash a plaintext password. Argon2id with a fresh random salt — see
/// `secret_hash.rs`'s doc comment for the algorithm/parameter choice. The
/// returned string is self-describing (PHC format) and is exactly what a
/// [`CredentialStore`] implementation persists via
/// [`CredentialStore::set_password_hash`].
pub fn hash_password(plaintext_password: &str) -> Result<String, Error> {
    secret_hash::hash(plaintext_password)
}

/// Compare a plaintext password against a previously-[`hash_password`]ed
/// string. Never call this directly on the login path — use
/// [`Authenticator::authenticate`] (via [`PasswordAuthenticator`]), which
/// additionally closes the "does this email exist" timing channel this
/// function alone does not. This is exposed for a host that legitimately
/// needs the raw compare (e.g. re-authenticating an already-known user
/// before a sensitive action, where the user's identity — and therefore
/// whether their `user_id` exists — is not in question).
///
/// Besides Hekatekey's own Argon2id hashes, this accepts the imported
/// formats [`crate::keycloak_import`] writes: PBKDF2 (`$pbkdf2-sha1$...`,
/// `$pbkdf2-sha256$...`, `$pbkdf2-sha512$...`) and Argon2 with other parameters. Every comparison
/// is constant-time; [`password_needs_rehash`] says when a verified hash
/// should be replaced by [`hash_password`]'s.
pub fn verify_password(plaintext_password: &str, password_hash: &str) -> bool {
    if password_hash.starts_with("$pbkdf2-") {
        return verify_pbkdf2(plaintext_password, password_hash);
    }
    secret_hash::verify(plaintext_password, password_hash)
}

/// Outcome of [`verify_password_equalized`]: whether the password matched,
/// and how long the caller should wait before answering so an imported or
/// malformed hash does not return faster than a native Argon2id check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordVerification {
    pub matched: bool,
    pub pad_for: Duration,
}

/// Compare `plaintext_password` against `stored_hash` (or a dummy native
/// Argon2id hash when `None`), returning the remaining delay needed to match
/// the process's measured native Argon2id verification time.
///
/// - `None` or a native Argon2id hash (`!password_needs_rehash`) runs one
///   measured native Argon2id verification and returns `pad_for = Duration::ZERO`.
/// - An imported (PBKDF2 or foreign-parameter Argon2) or malformed hash runs
///   [`verify_password`] without updating the native baseline and reports the
///   remaining delay up to the native baseline in `pad_for`.
///
/// Blocking callers sleep with `std::thread::sleep(res.pad_for)`; async
/// callers (such as `hekatekey-server`'s `argon2_pool`) release their blocking
/// thread and hash permit first, then sleep with `tokio::time::sleep(res.pad_for)`
/// so probes against imported accounts neither return early nor starve native
/// sign-ins.
pub fn verify_password_equalized(
    plaintext_password: &str,
    stored_hash: Option<&str>,
) -> PasswordVerification {
    match stored_hash {
        None => {
            let _ = secret_hash::verify_measured(plaintext_password, secret_hash::dummy_hash());
            PasswordVerification {
                matched: false,
                pad_for: Duration::ZERO,
            }
        }
        Some(hash) if !password_needs_rehash(hash) => {
            let matched = secret_hash::verify_measured(plaintext_password, hash);
            PasswordVerification {
                matched,
                pad_for: Duration::ZERO,
            }
        }
        Some(hash) => {
            let target = secret_hash::native_verify_duration();
            let started = Instant::now();
            let matched = verify_password(plaintext_password, hash);
            let pad_for = target.saturating_sub(started.elapsed());
            PasswordVerification { matched, pad_for }
        }
    }
}

/// Whether `password_hash` is anything other than an Argon2id hash with
/// [`hash_password`]'s current parameters: an imported PBKDF2 hash, an
/// Argon2i/Argon2d hash, or Argon2id with other costs. After a successful
/// [`verify_password`], such a hash is replaced (see
/// [`PasswordAuthenticator::authenticate`]).
pub fn password_needs_rehash(password_hash: &str) -> bool {
    use argon2::password_hash::PasswordHash;
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return true;
    };
    if parsed.algorithm.as_str() != "argon2id" || parsed.salt.is_none() || parsed.hash.is_none() {
        return true;
    }
    let Ok(params) = argon2::Params::try_from(&parsed) else {
        return true;
    };
    let current = argon2::Params::default();
    params.m_cost() != current.m_cost()
        || params.t_cost() != current.t_cost()
        || params.p_cost() != current.p_cost()
        || params
            .output_len()
            .unwrap_or(argon2::Params::DEFAULT_OUTPUT_LEN)
            != current
                .output_len()
                .unwrap_or(argon2::Params::DEFAULT_OUTPUT_LEN)
}

/// The most PBKDF2 iterations an imported hash may ask for. Keycloak's
/// defaults are 27,500 (`pbkdf2-sha256`, older releases) and 210,000
/// (`pbkdf2-sha512`); a stored hash asking for far more would turn every
/// sign-in attempt into a CPU-exhaustion lever, so it never verifies.
pub const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;

/// The longest derived key, and salt, of an imported hash: PBKDF2 repeats all
/// its iterations for every block of the key. Keycloak derives 64 bytes.
pub const MAX_HASH_BYTES: usize = 64;

/// `$pbkdf2-<sha256|sha512>$i=<iterations>$<salt>$<hash>`, salt and hash in
/// unpadded standard base64 (the PHC string format). Constant-time:
/// `aws_lc_rs::pbkdf2::verify` compares the derived key without early exit.
fn verify_pbkdf2(plaintext_password: &str, password_hash: &str) -> bool {
    match parse_pbkdf2(password_hash) {
        Some((algorithm, iterations, salt, derived)) => aws_lc_rs::pbkdf2::verify(
            algorithm,
            iterations,
            &salt,
            plaintext_password.as_bytes(),
            &derived,
        )
        .is_ok(),
        None => false,
    }
}

type Pbkdf2Parts = (
    aws_lc_rs::pbkdf2::Algorithm,
    std::num::NonZeroU32,
    Vec<u8>,
    Vec<u8>,
);

pub(crate) fn parse_pbkdf2(password_hash: &str) -> Option<Pbkdf2Parts> {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine;
    let mut parts = password_hash.split('$');
    if !parts.next()?.is_empty() {
        return None;
    }
    let algorithm = match parts.next()? {
        "pbkdf2-sha1" => aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1,
        "pbkdf2-sha256" => aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        "pbkdf2-sha512" => aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return None,
    };
    let iterations: u32 = parts.next()?.strip_prefix("i=")?.parse().ok()?;
    if iterations > MAX_PBKDF2_ITERATIONS {
        return None;
    }
    let iterations = std::num::NonZeroU32::new(iterations)?;
    let salt = STANDARD_NO_PAD.decode(parts.next()?).ok()?;
    let derived = STANDARD_NO_PAD.decode(parts.next()?).ok()?;
    if parts.next().is_some() || salt.is_empty() || derived.len() < 16 {
        return None;
    }
    if salt.len() > MAX_HASH_BYTES || derived.len() > MAX_HASH_BYTES {
        return None;
    }
    Some((algorithm, iterations, salt, derived))
}

/// A failed authentication attempt. Deliberately one variant — see this
/// module's doc comment. Do not add `UserNotFound`/`WrongPassword` variants;
/// that distinction is exactly what this type exists to NOT expose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("invalid email or password")]
    InvalidCredentials,
}

impl From<AuthError> for Error {
    fn from(_: AuthError) -> Self {
        // 403, not 401: this crate has no notion of a challenge/WWW-Authenticate
        // handshake to attach a 401 to (that's an HTTP-layer concept, and
        // this crate stays HTTP-free like the rest of the workspace's
        // domain crates) — a host's HTTP layer is free to remap this to 401
        // at its own edge if that's the convention it wants on the wire.
        Error::Forbidden("invalid email or password".to_string())
    }
}

/// Trait boundary for persisting/reading a user's password hash — the
/// identity analogue of [`OrganizationStore`], scoped to exactly one
/// concern (`hekatekey-postgres`'s `PgCredentialStore` is the
/// reference implementation, over its OWN table,
/// `hekatekey_credentials` — never the same table as
/// `hekatekey_users`; see that crate's `schema.rs` for why).
///
/// Every method here takes or returns a HASH, never a plaintext password —
/// the type signatures alone make "this store received a plaintext" a
/// compile error at any call site that tries.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    /// Set (or replace) `user_id`'s password hash. Idempotent — calling
    /// this again (e.g. on password change) simply overwrites the prior
    /// hash; there is no separate "create vs update" split, same reasoning
    /// [`OrganizationStore::upsert_user`]'s doc comment gives for why that
    /// trait has no create/update split either.
    ///
    /// In the same step the hash it replaces joins the previous passwords,
    /// of which the newest `keep` stay and the rest is forgotten.
    ///
    /// Only while the password is the one that was `seen`, if that is given;
    /// else nothing is changed and the answer is `false`.
    async fn set_password_hash(
        &self,
        user_id: Uuid,
        password_hash: &str,
        keep: usize,
        seen: Option<PasswordSeen>,
    ) -> Result<bool, Error>;

    /// Store the same password as `rehashed` if the hash is still `current`.
    /// Not an error if it is not: the password was changed while the old one
    /// was being hashed again, and the new one stays.
    async fn rehash_password(
        &self,
        user_id: Uuid,
        current: &str,
        rehashed: &str,
    ) -> Result<(), Error>;

    /// Errors with [`Error::NotFound`] if `user_id` has no
    /// password set at all (a user who only ever signs in through a host's
    /// own federated-SSO path, for instance, may legitimately have no row
    /// here).
    ///
    /// **Trust boundary**: the single most sensitive read in this crate. A
    /// host MUST NEVER: return this value from an API handler, write it to
    /// a log line (structured or not), include it in an error message, or
    /// pass it anywhere except into [`verify_password`]'s internal
    /// comparison. The ONLY sanctioned caller is
    /// [`PasswordAuthenticator::authenticate`] (or a host's equivalent
    /// authentication entry point built the same way) — never a general
    /// "get user credential info" admin endpoint, even one gated behind
    /// `SuperAdmin`. If an operator genuinely needs to know "does this user
    /// have a password set", expose a separate boolean-shaped query, not
    /// this one.
    async fn get_password_hash(&self, user_id: Uuid) -> Result<String, Error>;

    /// Remove `user_id`'s password entirely (e.g. a host is migrating them
    /// to SSO-only). Not an error if no row existed — same "deleting
    /// something absent is a no-op, not a failure" shape
    /// [`OrganizationStore::remove_member`] does NOT follow (that one does
    /// error) but is the right call here because callers legitimately call
    /// this defensively ("make sure this user can't password-login anymore")
    /// without first checking whether a password was ever set.
    ///
    /// Removing one ends the user's sign-ins in progress in the same step.
    async fn delete_password_hash(&self, user_id: Uuid) -> Result<(), Error>;

    /// When the password was last set. Storing the same one hashed again
    /// ([`CredentialStore::rehash_password`]) does not count. The epoch when
    /// that was not kept, `None` without a password.
    async fn password_set_at(&self, user_id: Uuid) -> Result<Option<DateTime<Utc>>, Error>;

    /// The previous passwords, the most recently retired first. The same
    /// trust boundary as [`CredentialStore::get_password_hash`].
    async fn previous_passwords(&self, user_id: Uuid) -> Result<Vec<PreviousPassword>, Error>;
}

/// A password an account used before.
#[derive(Clone)]
pub struct PreviousPassword {
    pub password_hash: String,
    pub set_at: DateTime<Utc>,
}

/// Resolves `(email, password)` to an authenticated [`User`] — the
/// portable, storage-agnostic authentication entry point. A host implements
/// this directly only if it needs something [`PasswordAuthenticator`]
/// doesn't already give it (e.g. composing a federated-SSO check in front
/// of the password path); the overwhelming majority of hosts use
/// [`PasswordAuthenticator`] as-is.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, email: &str, password: &str) -> Result<User, AuthError>;
}

/// The reference [`Authenticator`]: email/password login composed from any
/// [`OrganizationStore`] (for the email -> [`User`] lookup) and any
/// [`CredentialStore`] (for the password hash) — generic over both, so it
/// works unchanged whether a host is running the Postgres reference
/// implementations of both traits or its own DynamoDB-backed ones.
pub struct PasswordAuthenticator<O: ?Sized, C: ?Sized> {
    org_store: Arc<O>,
    credential_store: Arc<C>,
}

impl<O: ?Sized, C: ?Sized> PasswordAuthenticator<O, C> {
    pub fn new(org_store: Arc<O>, credential_store: Arc<C>) -> Self {
        Self {
            org_store,
            credential_store,
        }
    }
}

#[async_trait]
impl<O: ?Sized, C: ?Sized> Authenticator for PasswordAuthenticator<O, C>
where
    O: OrganizationStore,
    C: CredentialStore,
{
    /// The one function in this crate that is allowed to call
    /// [`OrganizationStore::get_user_by_email`] and
    /// [`CredentialStore::get_password_hash`] — both traits' doc comments
    /// point back here as the sanctioned caller.
    ///
    /// **Constant-time with respect to account existence and migration state.**
    /// Whether `email` matches no user at all, matches a user with no password
    /// credential row, matches a user with an imported PBKDF2/foreign-Argon2
    /// hash, or matches a user with a native Argon2id hash whose password is
    /// wrong, this function takes at least the native Argon2id verification
    /// duration before returning the SAME [`AuthError::InvalidCredentials`].
    /// Do not "optimize" this by early-returning before the verify call or by
    /// skipping the equalization wait.
    async fn authenticate(&self, email: &str, password: &str) -> Result<User, AuthError> {
        let user = self.org_store.get_user_by_email(email).await;

        let hash = match &user {
            Ok(user) => self
                .credential_store
                .get_password_hash(user.user_id)
                .await
                .ok(),
            Err(_) => None,
        };

        let check = verify_password_equalized(password, hash.as_deref());
        if !check.pad_for.is_zero() {
            std::thread::sleep(check.pad_for);
        }
        let verified = check.matched;

        match (user, verified) {
            (Ok(user), true) => {
                // An imported (Keycloak) or outdated hash becomes Hekatekey's
                // Argon2id now that the plaintext is known to be right. Only
                // after a successful verification, so this extra work never
                // happens on a path that could reveal whether an account
                // exists. A failure here leaves the old hash working.
                if let Some(current) = hash.filter(|hash| password_needs_rehash(hash)) {
                    match hash_password(password) {
                        Ok(fresh) => {
                            if let Err(e) = self
                                .credential_store
                                .rehash_password(user.user_id, &current, &fresh)
                                .await
                            {
                                tracing::warn!(user_id = %user.user_id, error = %e, "rehashing an imported password failed");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(user_id = %user.user_id, error = %e, "rehashing an imported password failed")
                        }
                    }
                }
                Ok(user)
            }
            _ => Err(AuthError::InvalidCredentials),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_password_then_verify_password_round_trips() {
        let hash = hash_password("hunter2").unwrap();
        assert!(verify_password("hunter2", &hash));
        assert!(!verify_password("wrong", &hash));
    }

    fn pbkdf2_phc(
        algorithm: aws_lc_rs::pbkdf2::Algorithm,
        name: &str,
        iterations: u32,
        password: &str,
    ) -> String {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use base64::Engine;
        let salt = b"0123456789abcdef";
        let mut out = vec![0u8; if name == "pbkdf2-sha512" { 64 } else { 32 }];
        aws_lc_rs::pbkdf2::derive(
            algorithm,
            std::num::NonZeroU32::new(iterations).unwrap(),
            salt,
            password.as_bytes(),
            &mut out,
        );
        format!(
            "${name}$i={iterations}${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(&out)
        )
    }

    #[test]
    fn pbkdf2_hashes_verify_and_need_a_rehash() {
        for (algorithm, name) in [
            (aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256, "pbkdf2-sha256"),
            (aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512, "pbkdf2-sha512"),
        ] {
            let hash = pbkdf2_phc(algorithm, name, 1000, "s3cret pass");
            assert!(verify_password("s3cret pass", &hash), "{name}");
            assert!(!verify_password("s3cret pasS", &hash), "{name}");
            assert!(password_needs_rehash(&hash), "{name}");
        }
    }

    #[test]
    fn pbkdf2_hash_over_the_iteration_cap_or_malformed_never_verifies() {
        let hash = pbkdf2_phc(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            "pbkdf2-sha256",
            1000,
            "pw",
        );
        let too_many = hash.replace("i=1000", &format!("i={}", MAX_PBKDF2_ITERATIONS + 1));
        assert!(!verify_password("pw", &too_many));
        assert!(!verify_password("pw", "$pbkdf2-sha256$i=0$AAAA$AAAA"));
        assert!(!verify_password("pw", "$pbkdf2-md5$i=10$AAAA$AAAA"));
        assert!(!verify_password("pw", &format!("{hash}$extra")));
    }

    #[test]
    fn only_current_argon2id_hashes_skip_the_rehash() {
        assert!(!password_needs_rehash(&hash_password("pw").unwrap()));
        // Keycloak's Argon2 defaults (m=7168, t=5): verifies, but is rehashed.
        use argon2::password_hash::{PasswordHasher, SaltString};
        let params = argon2::Params::new(7168, 5, 1, Some(32)).unwrap();
        let keycloak =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password(b"pw", &SaltString::from_b64("c2FsdHNhbHRzYWx0").unwrap())
                .unwrap()
                .to_string();
        assert!(verify_password("pw", &keycloak));
        assert!(password_needs_rehash(&keycloak));
        assert!(password_needs_rehash("garbage"));
    }

    /// The check of a hash cheaper than a native one, which leaves time to
    /// pad. On a busy machine the thread can be paused past the native
    /// baseline, and then there is rightly nothing left to pad: try again.
    fn padded(password: &str, hash: &str) -> PasswordVerification {
        (0..50)
            .map(|_| verify_password_equalized(password, Some(hash)))
            .find(|check| !check.pad_for.is_zero())
            .expect("a cheap hash is padded up to the native baseline")
    }

    #[test]
    fn imported_and_malformed_hashes_request_padding_up_to_native_baseline() {
        let native = hash_password("hunter2").unwrap();
        let none_check = verify_password_equalized("wrong", None);
        assert!(!none_check.matched);
        assert!(none_check.pad_for.is_zero());

        let native_ok = verify_password_equalized("hunter2", Some(&native));
        assert!(native_ok.matched);
        assert!(native_ok.pad_for.is_zero());

        let fast_pbkdf2 = pbkdf2_phc(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            "pbkdf2-sha256",
            1000,
            "s3cret pass",
        );
        let imported_ok = padded("s3cret pass", &fast_pbkdf2);
        assert!(imported_ok.matched);
        let imported_wrong = padded("wrong", &fast_pbkdf2);
        assert!(!imported_wrong.matched);

        // Malformed hashes and Argon2 PHC strings missing their digest must
        // never short-circuit faster than a native verification.
        let garbage = padded("pw", "garbage");
        assert!(!garbage.matched);

        let truncated_native = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0";
        assert!(password_needs_rehash(truncated_native));
        let truncated = padded("pw", truncated_native);
        assert!(!truncated.matched);
    }

    #[test]
    fn auth_error_converts_to_a_403_shaped_platform_error_with_no_distinguishing_detail() {
        let platform_err: Error = AuthError::InvalidCredentials.into();
        assert_eq!(platform_err.status_code(), 403);
        assert_eq!(
            platform_err.to_string(),
            "Forbidden: invalid email or password"
        );
    }
}
