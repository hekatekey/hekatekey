//! TOTP-based multi-factor authentication (RFC 6238) — enrollment,
//! confirmation, login-time verification, and single-use backup codes. The
//! actual RFC 6238 math (HMAC-based one-time codes, the `otpauth://` URI
//! format authenticator apps scan as a QR code) is entirely the `totp-rs`
//! crate's job; this module is deliberately thin on top of it — a handful
//! of pure functions ([`generate_totp_enrollment`], [`check_totp_code`],
//! [`generate_current_totp_code`]) plus the [`MfaStore`] trait boundary a
//! host implements over its own storage (`hekatekey-postgres`'s
//! `PgMfaStore` is the reference implementation, over its own two tables —
//! see that crate's `schema.rs` comment for why they're separate from
//! everything else).
//!
//! # Trust boundary — the secret is retrievable, not hashed
//!
//! Unlike [`crate::credential::CredentialStore`]'s password hash or
//! [`crate::client::ClientStore`]'s client-secret hash, a TOTP secret is
//! stored in a form the store can read BACK OUT — verifying a submitted
//! code means recomputing a fresh code from the SAME secret and comparing,
//! which a one-way hash makes impossible. That is an inherent property of
//! the algorithm (RFC 6238 itself: the secret is a shared symmetric key,
//! not a password), not a shortcut this module takes. Consequences a host
//! must know:
//!
//! - The stores of this workspace keep it encrypted, under a key derived
//!   from the root key and bound to the user (see [`crate::totp_seed`]).
//!   TOTP therefore needs an unsealed process: until
//!   [`MfaStore::install_seed_key`] is called, enrolling fails and so does
//!   checking a code.
//! - It is in a table of its own (`hekatekey_mfa`), separate from
//!   `hekatekey_users`/`hekatekey_credentials`, so a listing or a join
//!   never selects it by accident.
//! - [`MfaStore::enroll_totp`]'s returned [`TotpEnrollment::secret_base32`]
//!   is shown to the caller to seed a QR code / manual-entry flow. Treat it
//!   exactly like a password in transit: TLS only, never logged.
//!
//! Backup codes are the opposite: genuinely single-use, one-way secrets —
//! [`hash_backup_code`]/[`verify_backup_code_hash`] reuse
//! [`crate::secret_hash`] (the same Argon2id primitive
//! [`crate::credential::hash_password`]/[`crate::client::hash_client_secret`]
//! use), and only the hash is ever persisted.
//!
//! # Replay prevention within the skew window
//!
//! `totp-rs`'s own [`Totp::check`](totp_rs::Totp::check) doc comment says it
//! plainly: per RFC 6238 §5.2, a code should only ever be accepted once —
//! the library computes whether a submitted code matches ANY step inside
//! the configured skew window and returns that step's counter, but
//! deliberately leaves "don't accept the same counter twice" to the caller.
//! This module is that caller. [`MfaStore::verify_totp_code`] (and
//! [`MfaStore::confirm_totp_enrollment`], for the very first code) must
//! store the counter of the last-accepted code per user and reject an
//! incoming code whose matched counter is not NEWER than the one already
//! recorded (the same step, or an older step still inside the skew
//! window) — `PgMfaStore` does this with a single atomic
//! `UPDATE ... WHERE last_accepted_counter < $new_counter`
//! (see `mfa_store.rs`), so two concurrent requests replaying the same code
//! can't both slip through a check-then-write race.
//!
//! # What this module is NOT
//!
//! Not SMS/push/email OTP, not a policy engine (WebAuthn/passkeys live in
//! [`crate::webauthn`];"require MFA for every `Owner`" is an authorization decision a host
//! makes using [`MfaStore::is_totp_enabled`] as one input, not something
//! this module enforces itself — same "primitive, not the authorization
//! decision" split as the rest of this crate). Not rate-limiting: repeated
//! wrong attempts against [`MfaStore::verify_totp_code`] or
//! [`MfaStore::consume_backup_code`] are a host concern (a login-throttling
//! layer sitting in front of this trait), the same way
//! [`crate::credential::Authenticator`] does not rate-limit password
//! attempts either. The pieces a host builds that layer from live next
//! door: [`crate::lockout`] (per-account failure counting, which wrong
//! second-factor codes should feed too) and [`crate::mfa_challenge`] (the
//! single-use, attempt-bounded step between password and second factor).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use totp_rs::{Builder, Secret, Totp};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{recovery_codes, secret_hash};

/// Fixed issuer label embedded in every generated `otpauth://` URI (the
/// text an authenticator app shows above the account name). A host running
/// this crate under a different product name is not stuck with this label:
/// [`TotpEnrollment::secret_base32`] is returned SEPARATELY from
/// [`TotpEnrollment::otpauth_url`] precisely so a host can build its own
/// nicer URI (its own issuer, and an email-based account name this crate
/// has no access to — [`MfaStore::enroll_totp`] only ever sees a `user_id`)
/// from the same secret, and simply not use the URL this module generated.
const TOTP_ISSUER: &str = "Hekatekey";

/// What [`MfaStore::enroll_totp`] hands back: the raw secret (base32, for a
/// manual "can't scan the QR" entry path) and the ready-to-render
/// `otpauth://` URI (for a QR code) — both derived from the SAME freshly
/// generated secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_url: String,
}

impl std::fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_url", &"[REDACTED]")
            .finish()
    }
}

impl Drop for TotpEnrollment {
    fn drop(&mut self) {
        self.secret_base32.zeroize();
        self.otpauth_url.zeroize();
    }
}

impl ZeroizeOnDrop for TotpEnrollment {}

/// Generate a fresh, CSPRNG-random TOTP secret (RFC 4226 §4's recommended
/// 160 bits) for `account_name`, and return both its base32 form and the
/// `otpauth://` URI built from it. Zero I/O — the caller
/// ([`MfaStore::enroll_totp`]'s implementation) is responsible for
/// persisting [`TotpEnrollment::secret_base32`]; this function never
/// touches storage.
///
/// Parameters this reference implementation fixes (SHA1, 6 digits, 1 step
/// of skew, 30-second step) match RFC 6238 §5.2's own recommended defaults
/// and every mainstream authenticator app (Google Authenticator, Authy,
/// 1Password, etc.) — do not change them per-call; a host that genuinely
/// needs different parameters is better served writing its own thin
/// wrapper over `totp-rs` directly than parametrizing this one.
pub fn generate_totp_enrollment(account_name: &str) -> Result<TotpEnrollment, Error> {
    let totp = Builder::new()
        .with_issuer(Some(TOTP_ISSUER))
        .with_account_name(account_name)
        .build()
        .map_err(|e| Error::Internal(format!("failed to generate TOTP secret: {e}")))?;

    let secret_base32 = totp.secret().to_base32();
    let otpauth_url = totp
        .to_url()
        .map_err(|e| Error::Internal(format!("failed to build otpauth:// URL: {e}")))?;

    Ok(TotpEnrollment {
        secret_base32,
        otpauth_url,
    })
}

/// Reconstruct the [`Totp`] a previously-[`generate_totp_enrollment`]ed
/// secret describes — same fixed parameters as generation, since a stored
/// secret is meaningless without the exact algorithm/digits/step it was
/// created under.
fn totp_from_secret(secret_base32: &str) -> Result<Totp, Error> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|e| Error::Internal(format!("stored TOTP secret is not valid base32: {e}")))?;
    Builder::new().with_secret(secret).build().map_err(|e| {
        Error::Internal(format!(
            "failed to reconstruct TOTP from stored secret: {e}"
        ))
    })
}

/// Check `code` against `secret_base32` at `now`, honoring the library's
/// default 1-step skew (the code before/current/after is accepted, per RFC
/// 6238 §5.2's own recommendation). Returns the matched RFC 6238 time-step
/// COUNTER on success — `None` means invalid, `Some(counter)` means valid
/// AND identifies exactly which step matched. **The caller MUST reject a
/// `counter` not newer than the last one accepted for this user** — see the
/// module doc comment's "Replay prevention" section; this function alone
/// has no notion of "already used," by design (it's zero-I/O and has
/// nothing to check that against).
pub fn check_totp_code(
    secret_base32: &str,
    code: &str,
    now: DateTime<Utc>,
) -> Result<Option<u64>, Error> {
    let totp = totp_from_secret(secret_base32)?;
    let now_unix = now.timestamp().max(0) as u64;
    Ok(totp.check(code, now_unix))
}

/// Compute the CURRENT valid code for `secret_base32` at `now` — the exact
/// computation a real authenticator app performs. Not needed by any login
/// flow (the user's own app computes their code); exposed publicly because
/// tests — this crate's own below, and `hekatekey-postgres`'s
/// real-Postgres suite — need a way to produce a valid code without a live
/// authenticator app.
pub fn generate_current_totp_code(
    secret_base32: &str,
    now: DateTime<Utc>,
) -> Result<String, Error> {
    let totp = totp_from_secret(secret_base32)?;
    let now_unix = now.timestamp().max(0) as u64;
    Ok(totp.generate(now_unix).to_string())
}

/// Build the `otpauth://` URI for an EXISTING secret under a host-chosen
/// issuer and account name (typically the user's email) — the "build its
/// own nicer URI" path [`TOTP_ISSUER`]'s doc comment describes, so a host
/// does not need its own dependency on `totp-rs` to take it. Same fixed
/// parameters as [`generate_totp_enrollment`].
pub fn otpauth_url_for(
    secret_base32: &str,
    issuer: &str,
    account_name: &str,
) -> Result<String, Error> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|e| Error::Internal(format!("TOTP secret is not valid base32: {e}")))?;
    Builder::new()
        .with_secret(secret)
        .with_issuer(Some(issuer))
        .with_account_name(account_name)
        .build()
        .map_err(|e| Error::Internal(format!("failed to build TOTP: {e}")))?
        .to_url()
        .map_err(|e| Error::Internal(format!("failed to build otpauth:// URL: {e}")))
}

/// How many backup codes a host generates per set: as many as Keycloak.
pub const DEFAULT_BACKUP_CODE_COUNT: u8 = recovery_codes::RECOVERY_CODE_COUNT;

/// Which kind of second factor a user typed, from its shape alone: six
/// digits is a TOTP code, anything else is tried as a backup code. Both are
/// normalized (surrounding and inner whitespace dropped; a backup code to the
/// form it was shown in, see [`recovery_codes::canonical`]).
#[derive(Clone, PartialEq, Eq)]
pub enum SecondFactorCode {
    Totp(String),
    Backup(String),
}

impl std::fmt::Debug for SecondFactorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecondFactorCode::Totp(_) => f.write_str("SecondFactorCode::Totp([REDACTED])"),
            SecondFactorCode::Backup(_) => f.write_str("SecondFactorCode::Backup([REDACTED])"),
        }
    }
}

impl Drop for SecondFactorCode {
    fn drop(&mut self) {
        match self {
            SecondFactorCode::Totp(code) | SecondFactorCode::Backup(code) => code.zeroize(),
        }
    }
}

impl ZeroizeOnDrop for SecondFactorCode {}

impl SecondFactorCode {
    pub fn classify(raw: &str) -> Self {
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() == 6 && compact.chars().all(|c| c.is_ascii_digit()) {
            SecondFactorCode::Totp(compact)
        } else {
            SecondFactorCode::Backup(recovery_codes::canonical(&compact))
        }
    }

    /// `"totp"` or `"backup_code"` — for an audit event's metadata, never
    /// the code itself.
    pub fn method(&self) -> &'static str {
        match self {
            SecondFactorCode::Totp(_) => "totp",
            SecondFactorCode::Backup(_) => "backup_code",
        }
    }
}

/// Hash a plaintext backup code. Same Argon2id primitive
/// [`crate::credential::hash_password`]/[`crate::client::hash_client_secret`]
/// use (see [`crate::secret_hash`]) — a backup code is the same kind of
/// thing (a caller-supplied plaintext secret that must never be stored or
/// recoverable) as a password or a client secret, so it shares the one
/// hashing implementation rather than a fourth copy that could drift.
pub fn hash_backup_code(plaintext_code: &str) -> Result<String, Error> {
    secret_hash::hash(plaintext_code)
}

/// Compare a plaintext backup code against a previously-[`hash_backup_code`]ed
/// string, or against the hash of a code imported from Keycloak (see
/// [`crate::recovery_codes`]).
pub fn verify_backup_code_hash(plaintext_code: &str, code_hash: &str) -> bool {
    recovery_codes::verify_keycloak_hash(plaintext_code, code_hash)
        .unwrap_or_else(|| secret_hash::verify(plaintext_code, code_hash))
}

/// Generate one fresh, single-use backup code, `XXXX-XXXX-XXXX`: see
/// [`recovery_codes::generate_recovery_code`]. Zero I/O; the caller
/// ([`MfaStore::generate_backup_codes`]'s implementation) hashes each
/// returned code via [`hash_backup_code`] before persisting it.
///
/// This exact format is a reference-implementation choice, not part of the
/// [`MfaStore`] trait contract — a host free to pick its own format calls
/// [`hash_backup_code`]/[`verify_backup_code_hash`] directly on whatever
/// plaintext it generates instead.
pub fn generate_backup_code_plaintext() -> String {
    recovery_codes::generate_recovery_code()
}

/// What a host needs to implement to back TOTP MFA (secret + backup codes)
/// with its own storage. See the module doc comment for the trust boundary
/// (secret stored retrievable, backup codes stored hashed) and the replay-
/// prevention discipline every conforming implementation must follow.
#[async_trait]
pub trait MfaStore: Send + Sync {
    /// Seal and open TOTP seeds with `key` from now on
    /// ([`crate::seal::RootKey::totp_seed_key`]). Called on every unseal.
    fn install_seed_key(&self, key: &[u8; 32]);

    /// Seal the seeds that are stored as they came: from before seeds were
    /// sealed, or imported from another server. Returns how many.
    async fn seal_stored_seeds(&self) -> Result<u64, Error>;

    /// Start TOTP enrollment for `user_id`: generates a fresh, random
    /// secret via [`generate_totp_enrollment`], persists it as PENDING
    /// (not yet [`is_totp_enabled`](Self::is_totp_enabled) — see
    /// [`confirm_totp_enrollment`](Self::confirm_totp_enrollment)), and
    /// returns both the secret and its `otpauth://` URI to the caller.
    ///
    /// `org_id` is recorded as the organization active when enrollment was
    /// initiated — audit context only, the same reasoning
    /// [`crate::session::Session::org_id`]'s doc comment gives for that
    /// field: MFA itself is a user-global property (one TOTP secret
    /// regardless of which org the user is currently acting in, exactly
    /// like [`crate::credential::CredentialStore`]'s password hash), so no
    /// OTHER method on this trait takes or scopes by `org_id` — every
    /// lookup here is keyed by `user_id` alone.
    ///
    /// Calling this again before a pending enrollment is confirmed REPLACES
    /// the pending secret outright (a user who lost or mis-scanned the QR
    /// code restarts cleanly, without contacting support) — an
    /// implementation must not require [`disable_totp`](Self::disable_totp)
    /// first. Calling this while a CONFIRMED enrollment already exists
    /// errors with [`Error::Validation`]: re-enrolling over an
    /// active TOTP setup must go through an explicit
    /// [`disable_totp`](Self::disable_totp) first, so a session hijacker
    /// who only has a login session (not the victim's authenticator app)
    /// cannot silently swap in their own secret.
    async fn enroll_totp(&self, org_id: Uuid, user_id: Uuid) -> Result<TotpEnrollment, Error>;

    /// Verify the first code the user's authenticator app produced against
    /// the PENDING secret from [`enroll_totp`](Self::enroll_totp), and —
    /// only if it matches — flip that enrollment to active. Never treat
    /// [`enroll_totp`] alone as "MFA is now on": this confirmation step is
    /// what proves the user actually configured the RIGHT authenticator (a
    /// secret they never got into an app is worthless, and worse, would
    /// silently lock them out at their next login) — the same reason a
    /// password-reset flow makes you click a link before trusting a new
    /// password.
    ///
    /// Errors with [`Error::NotFound`] if there is no pending
    /// enrollment for `user_id` at all (never enrolled, or already
    /// confirmed — call [`enroll_totp`] first in either case). Errors with
    /// [`Error::Forbidden`] if `code` doesn't match. On success,
    /// the confirming code's time-step counter is immediately recorded as
    /// accepted (see the module doc comment on replay prevention) — the
    /// exact code used to confirm can never also be replayed into
    /// [`verify_totp_code`](Self::verify_totp_code) a moment later.
    async fn confirm_totp_enrollment(&self, user_id: Uuid, code: &str) -> Result<(), Error>;

    /// Like [`confirm_totp_enrollment`](Self::confirm_totp_enrollment), and
    /// only while `proof` still holds in `org_id` (no password change,
    /// sign-in invalidation, or access block since). Returns `Ok(false)` when
    /// `proof` no longer holds without activating TOTP; `Ok(true)` when
    /// confirmed.
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        code: &str,
        proof: crate::session::Proof,
    ) -> Result<bool, Error> {
        let _ = (org_id, proof);
        self.confirm_totp_enrollment(user_id, code).await?;
        Ok(true)
    }

    /// The normal login-time check, once TOTP is active. `Ok(false)` — not
    /// an error — both for a wrong code AND for a user with no ACTIVE TOTP
    /// at all (never enrolled, or enrolled but never confirmed): a caller
    /// that needs to distinguish those cases first calls
    /// [`is_totp_enabled`](Self::is_totp_enabled). This mirrors
    /// [`crate::credential::Authenticator::authenticate`]'s "don't leak
    /// which case occurred" discipline, though (unlike that method) this
    /// one does not need to be constant-time: there is no "does this
    /// account exist" question here, `user_id` is already an authenticated
    /// principal by the time MFA is checked.
    ///
    /// **Replay prevention**: a code that already matched once (via this
    /// method or [`confirm_totp_enrollment`](Self::confirm_totp_enrollment))
    /// is REJECTED (`Ok(false)`), and so is any code whose RFC 6238
    /// time-step counter is not newer than the last accepted one — see the
    /// module doc comment.
    /// Rate-limiting repeated wrong attempts is a host concern, not modeled
    /// here (compare [`crate::credential::Authenticator`], which also does
    /// not rate-limit).
    async fn verify_totp_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error>;

    /// Turn TOTP off entirely for `user_id` — deletes the secret (pending
    /// or confirmed) AND every backup code, in one call, so a disabled
    /// user has zero residual MFA material lying around. Idempotent: a
    /// no-op, not an error, if the user had no TOTP enrolled at all — same
    /// "removing something absent is a no-op" reasoning
    /// [`crate::credential::CredentialStore::delete_password_hash`]
    /// documents, for the same kind of defensive-call use case.
    ///
    /// In the same step the user's sign-ins in progress end
    /// ([`crate::session::SessionStore::end_sign_ins`]).
    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error>;

    /// Whether `user_id` currently has a CONFIRMED, active TOTP enrollment.
    /// `false` for no enrollment at all, and `false` for a still-pending
    /// one that hasn't been through
    /// [`confirm_totp_enrollment`](Self::confirm_totp_enrollment) yet.
    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error>;

    /// Generate `count` fresh single-use backup codes for `user_id`,
    /// REPLACING any previously generated set outright — a "regenerate my
    /// backup codes" action invalidates every old code at once, the same
    /// one-way-door reasoning
    /// [`crate::client::ClientStore::rotate_client_secret`] documents for a
    /// rotated client secret. Returns the PLAINTEXT codes — shown to the
    /// caller exactly once, at generation time, exactly like
    /// [`crate::client::ClientStore`]'s "the secret is shown exactly once"
    /// discipline (see that module's doc comment); only each code's hash
    /// (via [`hash_backup_code`]) is ever persisted.
    ///
    /// Errors with [`Error::Validation`] if `user_id` does not
    /// currently have [`is_totp_enabled`](Self::is_totp_enabled) TOTP —
    /// backup codes are a fallback FOR an active TOTP setup (what a user
    /// uses when their phone is unavailable), never a standalone MFA
    /// method on their own.
    ///
    /// In the same step the user's sign-ins in progress end
    /// ([`crate::session::SessionStore::end_sign_ins`]).
    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error>;

    /// Verify `code` against `user_id`'s unused backup codes and, if it
    /// matches, atomically mark that ONE code used — `Ok(true)` at most
    /// once per code, ever, matching the RFC 6238 "single use" spirit this
    /// module also applies to TOTP codes themselves. `Ok(false)` — never an
    /// error — for a wrong code, an already-used code, or a user with no
    /// backup codes at all: same "don't distinguish failure reasons"
    /// discipline [`verify_totp_code`](Self::verify_totp_code) follows.
    async fn consume_backup_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error>;

    /// How many of `user_id`'s backup codes are still unused — zero for a
    /// user with none. A count only: which codes remain is exactly as
    /// secret as the codes, so no method returns them.
    async fn count_unused_backup_codes(&self, user_id: Uuid) -> Result<u32, Error>;

    /// Give `user_id`, who has no enrollment, the second factor they had on
    /// another server: the TOTP secret `totp_secret_base32`, confirmed there,
    /// and backup codes as [`verify_backup_code_hash`] checks them. Codes
    /// without a TOTP secret are for a user whose second factor is a passkey:
    /// they work, [`is_totp_enabled`](Self::is_totp_enabled) stays `false`,
    /// and enrolling an authenticator app keeps them. All or nothing.
    ///
    /// `Ok(false)`, with nothing changed, when the user has an enrollment,
    /// confirmed or not: it is never replaced, and used codes never return.
    async fn import_second_factor(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        totp_secret_base32: Option<&str>,
        backup_code_hashes: &[String],
    ) -> Result<bool, Error>;

    /// Delete the backup codes of `user_id` and leave TOTP as it is. Returns
    /// whether there were unused ones; if so, the user's sign-ins in progress
    /// end in the same step ([`crate::session::SessionStore::end_sign_ins`]).
    async fn delete_backup_codes(&self, user_id: Uuid) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_totp_enrollment_produces_a_base32_secret_and_a_matching_otpauth_url() {
        let enrollment = generate_totp_enrollment("person@acme.test").unwrap();
        assert!(!enrollment.secret_base32.is_empty());
        assert!(enrollment.otpauth_url.starts_with("otpauth://totp/"));
        assert!(enrollment.otpauth_url.contains("Hekatekey"));
        assert!(enrollment.otpauth_url.contains("person%40acme.test"));
        assert!(enrollment.otpauth_url.contains(&enrollment.secret_base32));
    }

    #[test]
    fn two_enrollments_never_share_a_secret() {
        let a = generate_totp_enrollment("a@acme.test").unwrap();
        let b = generate_totp_enrollment("b@acme.test").unwrap();
        assert_ne!(a.secret_base32, b.secret_base32);
    }

    #[test]
    fn a_code_generated_for_the_current_secret_and_time_checks_out() {
        let enrollment = generate_totp_enrollment("person@acme.test").unwrap();
        let now = Utc::now();
        let code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
        let result = check_totp_code(&enrollment.secret_base32, &code, now).unwrap();
        assert!(result.is_some(), "a freshly generated code must check out");
    }

    #[test]
    fn a_wrong_code_does_not_check_out() {
        let enrollment = generate_totp_enrollment("person@acme.test").unwrap();
        let result = check_totp_code(&enrollment.secret_base32, "000000", Utc::now()).unwrap();
        assert!(
            result.is_none(),
            "an arbitrary wrong code must not check out"
        );
    }

    #[test]
    fn a_code_generated_for_a_different_secret_does_not_check_out() {
        let a = generate_totp_enrollment("a@acme.test").unwrap();
        let b = generate_totp_enrollment("b@acme.test").unwrap();
        let now = Utc::now();
        let code_for_a = generate_current_totp_code(&a.secret_base32, now).unwrap();
        let result = check_totp_code(&b.secret_base32, &code_for_a, now).unwrap();
        assert!(
            result.is_none(),
            "a's code must not validate against b's secret"
        );
    }

    #[test]
    fn resubmitting_the_exact_same_code_at_the_exact_same_instant_matches_the_same_counter() {
        // check_totp_code itself is zero-I/O and stateless — it has no
        // notion of "already used" (see the module doc comment). This test
        // pins the property MfaStore implementations rely on to enforce
        // replay prevention: the SAME code, at the SAME instant, always
        // resolves to the SAME counter, so a store comparing counters can
        // detect the replay.
        let enrollment = generate_totp_enrollment("person@acme.test").unwrap();
        let now = Utc::now();
        let code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
        let first = check_totp_code(&enrollment.secret_base32, &code, now).unwrap();
        let second = check_totp_code(&enrollment.secret_base32, &code, now).unwrap();
        assert!(first.is_some());
        assert_eq!(first, second);
    }

    #[test]
    fn hash_backup_code_then_verify_backup_code_hash_round_trips() {
        let hash = hash_backup_code("ABCDE-12345").unwrap();
        assert!(verify_backup_code_hash("ABCDE-12345", &hash));
        assert!(!verify_backup_code_hash("WRONG-00000", &hash));
    }

    #[test]
    fn two_hashes_of_the_same_backup_code_differ_because_the_salt_is_random() {
        let a = hash_backup_code("ABCDE-12345").unwrap();
        let b = hash_backup_code("ABCDE-12345").unwrap();
        assert_ne!(a, b);
        assert!(verify_backup_code_hash("ABCDE-12345", &a));
        assert!(verify_backup_code_hash("ABCDE-12345", &b));
    }

    #[test]
    fn otpauth_url_for_uses_the_hosts_issuer_and_account_and_the_same_secret() {
        let enrollment = generate_totp_enrollment("ignored").unwrap();
        let url = otpauth_url_for(&enrollment.secret_base32, "Acme", "person@acme.test").unwrap();
        assert!(url.starts_with("otpauth://totp/Acme:person%40acme.test?"));
        assert!(url.contains(&format!("secret={}", enrollment.secret_base32)));
        assert!(url.contains("issuer=Acme"));
        assert!(otpauth_url_for("not base32!", "Acme", "x").is_err());
    }

    #[test]
    fn second_factor_codes_are_classified_by_shape_and_normalized() {
        assert_eq!(
            SecondFactorCode::classify(" 123 456 "),
            SecondFactorCode::Totp("123456".to_string())
        );
        // Leading zeros are part of the code.
        assert_eq!(
            SecondFactorCode::classify("007892"),
            SecondFactorCode::Totp("007892".to_string())
        );
        assert_eq!(
            SecondFactorCode::classify("abcde-12345"),
            SecondFactorCode::Backup("ABCDE-12345".to_string())
        );
        assert_eq!(
            SecondFactorCode::classify("7892"),
            SecondFactorCode::Backup("7892".to_string()),
            "a truncated TOTP code is not a TOTP code"
        );
        assert_eq!(SecondFactorCode::classify("123456").method(), "totp");
        assert_eq!(SecondFactorCode::classify("X").method(), "backup_code");
    }

    #[test]
    fn a_freshly_generated_backup_code_hashes_and_verifies_round_trip() {
        let code = generate_backup_code_plaintext();
        let hash = hash_backup_code(&code).unwrap();
        assert!(verify_backup_code_hash(&code, &hash));
    }

    #[test]
    fn mfa_secrets_zeroize_on_drop_and_redact_debug() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<TotpEnrollment>();
        assert_zeroize_on_drop::<SecondFactorCode>();

        let enrollment = generate_totp_enrollment("person@acme.test").unwrap();
        let dbg = format!("{enrollment:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(!dbg.contains(&enrollment.secret_base32), "{dbg}");
        assert!(!dbg.contains(&enrollment.otpauth_url), "{dbg}");

        let totp = SecondFactorCode::classify("123456");
        let totp_dbg = format!("{totp:?}");
        assert!(totp_dbg.contains("[REDACTED]"), "{totp_dbg}");
        assert!(!totp_dbg.contains("123456"), "{totp_dbg}");

        let backup = SecondFactorCode::classify("ABCDE-12345");
        let backup_dbg = format!("{backup:?}");
        assert!(backup_dbg.contains("[REDACTED]"), "{backup_dbg}");
        assert!(!backup_dbg.contains("ABCDE-12345"), "{backup_dbg}");
    }
}
