//! Second factors other than passkeys: one-time codes of authenticator apps,
//! of which a user may have several, and single-use backup codes. The codes
//! and the rules about devices are in [`crate::otp`]; this is the boundary
//! [`MfaStore`] a host implements over its own storage.
//!
//! # Trust boundary: the secrets are retrievable, not hashed
//!
//! Checking a one-time code means computing it again from the secret the
//! app has (RFC 4226, RFC 6238), so a store must be able to read it back.
//! What that means for a host:
//!
//! - The stores of this workspace keep it encrypted, under a key derived
//!   from the root key and bound to the user (see [`crate::totp_seed`]).
//!   One-time codes therefore need an unsealed process: until
//!   [`MfaStore::install_seed_key`] is called, enrolling fails and so does
//!   checking a code.
//! - It is apart from the account and the password, so a listing or a join
//!   never selects it by accident.
//! - [`MfaStore::enroll_totp`]'s returned [`OtpEnrollment::secret_base32`]
//!   is shown to the caller to seed a QR code / manual-entry flow. Treat it
//!   exactly like a password in transit: TLS only, never logged.
//!
//! Backup codes are the opposite: genuinely single-use, one-way secrets.
//! [`hash_backup_code`]/[`verify_backup_code_hash`] reuse
//! [`crate::secret_hash`] (the same Argon2id primitive
//! [`crate::credential::hash_password`] uses), and only the hash is ever
//! persisted.
//!
//! # What this module is NOT
//!
//! Not SMS/push/email codes, and not a policy engine: "require a second
//! factor of every `Owner`" is a decision a host makes with
//! [`MfaStore::is_totp_enabled`] as one input. Not rate-limiting: repeated
//! wrong attempts are a host concern, for which [`crate::lockout`]
//! (per-account failure counting) and [`crate::mfa_challenge`] (the
//! single-use, attempt-bounded step between password and second factor) are
//! the pieces.

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::otp::{ImportedOtp, NewOtp, OtpCheck, OtpDevice, OtpEnrollment, OtpParameters};
use crate::{recovery_codes, secret_hash};

/// The code of a TOTP device with the default parameters at `now`, as its app
/// computes it: for tests, which have no app.
pub fn generate_current_totp_code(
    secret_base32: &str,
    now: DateTime<Utc>,
) -> Result<String, Error> {
    OtpParameters::default().code_now(secret_base32, now)
}

/// How many backup codes a host generates per set: as many as Keycloak.
pub const DEFAULT_BACKUP_CODE_COUNT: u8 = recovery_codes::RECOVERY_CODE_COUNT;

/// Which kind of second factor a user typed, from its shape alone: six or
/// eight digits are a one-time code, anything else is tried as a backup code. Both are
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
        if matches!(compact.len(), 6 | 8) && compact.chars().all(|c| c.is_ascii_digit()) {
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

/// What a host needs to implement to back one-time codes and backup codes with its
/// own storage: it loads the [`OtpAccount`](crate::otp::OtpAccount) of the
/// user, calls the method of the same purpose and saves it, all in one
/// transaction. Devices are of the user, whichever organization they act in,
/// like their password.
#[async_trait]
pub trait MfaStore: Send + Sync {
    /// Seal and open secrets with `key` from now on
    /// ([`crate::seal::RootKey::totp_seed_key`]). Called on every unseal.
    fn install_seed_key(&self, key: &[u8; 32]);

    /// Seal the seeds that are stored as they came: from before seeds were
    /// sealed, or imported from another server. Returns how many.
    async fn seal_stored_seeds(&self) -> Result<u64, Error>;

    /// Begin to enroll a device of `user_id`: a new random secret, pending
    /// until its first code comes ([`confirm_totp_enrollment`]
    /// (Self::confirm_totp_enrollment)), for
    /// [`PENDING_OTP_TTL_SECS`](crate::otp::PENDING_OTP_TTL_SECS) at most and
    /// only while the user's sign-ins are not ended. It replaces an
    /// enrollment in progress.
    ///
    /// [`Error::Validation`] when the user has a device and `new` is not
    /// [`additional`](NewOtp::additional): whoever has only a session of the
    /// victim cannot bring in their own device. `org_id`, the organization
    /// they were acting in, is kept for audit alone.
    async fn enroll_totp(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new: NewOtp,
    ) -> Result<OtpEnrollment, Error>;

    /// Finish the enrollment in progress with the first `code` of the device,
    /// which proves that the app has the right secret, and name it `label`.
    /// That code is used up. Returns the device's id.
    ///
    /// [`Error::NotFound`] when there is no enrollment to finish,
    /// [`Error::Forbidden`] when `code` is wrong, [`Error::Validation`] when
    /// the label cannot be one (a second device must have one), and
    /// [`Error::Conflict`] when another device of the user has it. Each
    /// leaves the enrollment in progress.
    async fn confirm_totp_enrollment(
        &self,
        user_id: Uuid,
        code: &str,
        label: &str,
    ) -> Result<Uuid, Error>;

    /// Like [`confirm_totp_enrollment`](Self::confirm_totp_enrollment), and
    /// only while `proof` still holds in `org_id` (no password change,
    /// sign-in invalidation, or access block since): `Ok(None)`, with nothing
    /// changed, when it does not.
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        (code, label): (&str, &str),
        proof: crate::session::Proof,
    ) -> Result<Option<Uuid>, Error>;

    /// Whether `code` is one of the devices `check` lets it be of, which then
    /// is used up as `check` says. `Ok(false)`, not an error, for a wrong or
    /// used code and for a user without devices alike. Of two requests with
    /// one code at most one gets `true`, unless the code is reusable.
    /// Limiting the attempts is a host concern.
    async fn verify_totp_code(
        &self,
        user_id: Uuid,
        code: &str,
        check: &OtpCheck,
    ) -> Result<bool, Error>;

    /// Remove every device of `user_id`, the enrollment in progress and every
    /// backup code. Nothing to do is no error.
    ///
    /// In the same step the user's sign-ins in progress end
    /// ([`crate::session::SessionStore::end_sign_ins`]).
    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error>;

    /// Whether `user_id` has a device (not one that is being enrolled).
    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error>;

    /// The devices of `user_id`, the preferred one first.
    async fn otp_devices(&self, user_id: Uuid) -> Result<Vec<OtpDevice>, Error>;

    /// Those of `user_ids` who have a device.
    async fn with_otp_device(&self, user_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error>;

    /// Remove one device of `user_id` and leave the others as they are; with
    /// the last one go the backup codes, as with
    /// [`disable_totp`](Self::disable_totp). Returns whether there was one;
    /// if so, the user's sign-ins in progress end in the same step
    /// ([`crate::session::SessionStore::end_sign_ins`]).
    async fn remove_otp_device(&self, user_id: Uuid, device: Uuid) -> Result<bool, Error>;

    /// Returns whether there is such a device. [`Error::Conflict`] when
    /// another one of the user has that label.
    async fn rename_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        label: &str,
    ) -> Result<bool, Error>;

    /// Put a device of `user_id` right after the device `after`, or first.
    /// Returns whether both are there.
    async fn move_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        after: Option<Uuid>,
    ) -> Result<bool, Error>;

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

    /// Give `user_id` the second factors they had on another server: `devices`
    /// and backup codes as [`verify_backup_code_hash`] checks them. Codes
    /// without a device are for a user whose second factor is a passkey: they
    /// work, [`is_totp_enabled`](Self::is_totp_enabled) stays `false`, and
    /// enrolling an authenticator app keeps them. All or nothing.
    ///
    /// `Ok(false)`, with nothing changed, when the user has a device, an
    /// enrollment in progress or backup codes: they are never replaced, and
    /// used codes never return.
    async fn import_second_factor(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        devices: &[ImportedOtp],
        backup_code_hashes: &[String],
    ) -> Result<bool, Error>;

    /// Delete the backup codes of `user_id` and leave the devices as they are. Returns
    /// whether there were unused ones; if so, the user's sign-ins in progress
    /// end in the same step ([`crate::session::SessionStore::end_sign_ins`]).
    async fn delete_backup_codes(&self, user_id: Uuid) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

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
            SecondFactorCode::classify("12345678"),
            SecondFactorCode::Totp("12345678".to_string())
        );
        assert_eq!(
            SecondFactorCode::classify("abcde-12345"),
            SecondFactorCode::Backup("ABCDE-12345".to_string())
        );
        assert_eq!(
            SecondFactorCode::classify("7892"),
            SecondFactorCode::Backup("7892".to_string()),
            "a truncated one-time code is not one"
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
        assert_zeroize_on_drop::<OtpEnrollment>();
        assert_zeroize_on_drop::<SecondFactorCode>();

        let enrollment = OtpEnrollment::generate(OtpParameters::default());
        let dbg = format!("{enrollment:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(!dbg.contains(&enrollment.secret_base32), "{dbg}");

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
