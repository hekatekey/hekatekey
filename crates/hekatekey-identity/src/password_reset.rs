//! Self-service password reset: a single-use, short-lived token emailed to
//! the account's address, redeemed for a new password.
//!
//! **The token is never stored.** [`generate_password_reset_token`] returns
//! 32 random bytes as hex; only [`hash_password_reset_token`]'s SHA-256 of it
//! reaches storage — the same construction, and the same reasoning (256 bits
//! of entropy leave nothing to brute force, so a fast hash and an indexed
//! equality lookup are right) as [`crate::invitation`].
//!
//! **Lifecycle.** A reset is created pending and ends used (redeemed),
//! superseded (a newer reset was requested for the same user) or expired
//! (its `expires_at` passed). Requesting a reset supersedes every earlier
//! pending one for that user, so at most one link works at a time — an old
//! email sitting in an inbox stops being a credential the moment a new one
//! is requested. Expiry is derived from the clock by
//! [`password_reset_state`]; no sweeper is needed.
//!
//! **Single use under concurrency.** A store's
//! [`PasswordResetStore::mark_password_reset_used`] must be one conditional
//! update that succeeds only while the reset is still pending; the caller
//! marks the token used BEFORE changing the password, so two concurrent
//! redemptions of one token can never both set a password.
//!
//! **What a host does around this module** (the reference HTTP flow lives
//! in `hekatekey-server`): answer the request identically whether or not the
//! email names an account (no enumeration), cap requests per account with
//! [`may_request_password_reset`] (no mail-bombing), only issue a reset for
//! an account that already HAS a password credential (a reset must never
//! become a way to add a first-party password to an account a host
//! provisions from an external identity provider), and after a successful
//! reset revoke every session of the user.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::session::{PasswordSeen, Proof};

/// How long a reset link stays usable unless a host picks otherwise. One
/// hour is the ceiling OWASP ASVS and NIST 800-63B guidance converge on for
/// an emailed recovery secret.
pub const DEFAULT_PASSWORD_RESET_TTL_MINUTES: i64 = 60;

/// How many resets one account may request within
/// [`PASSWORD_RESET_WINDOW_MINUTES`] before further requests are silently
/// dropped.
pub const DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW: u32 = 3;

/// The sliding window [`DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW`] counts over.
pub const PASSWORD_RESET_WINDOW_MINUTES: i64 = 60;

/// Length of a token from [`generate_password_reset_token`]: 32 bytes as hex.
pub const PASSWORD_RESET_TOKEN_LEN: usize = 64;

/// Prefix distinguishing administrator-initiated `execute-actions-email`
/// `UPDATE_PASSWORD` tokens from self-service reset tokens. Because storage
/// hashes the full token string (including this prefix), a self-service token
/// cannot be transformed into an admin-prefixed token.
pub const ADMIN_PASSWORD_RESET_TOKEN_PREFIX: &str = "adm.";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReset {
    pub reset_id: Uuid,
    pub user_id: Uuid,
    /// The address the link was mailed to.
    pub email: String,
    /// SHA-256 of the token, as hex — see [`hash_password_reset_token`].
    /// Not a secret (the token has 256 bits of entropy), but also never
    /// something an API needs to return.
    pub token_hash: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    /// Set when a newer reset was requested for the same user, or the
    /// account's email became another one.
    pub superseded_at: Option<DateTime<Utc>>,
    /// When the password was set that it is to replace, if there was one.
    pub password_set_at: Option<DateTime<Utc>>,
    /// The organization whose administrator asked for it, for an account
    /// that had no password: the only link that gives a first one.
    pub first_password_of: Option<Uuid>,
}

impl PasswordReset {
    /// It holds as long as a sign-in from when it was created would.
    pub fn proof(&self) -> Proof {
        Proof {
            began_at: self.created_at,
            password: Some(PasswordSeen(self.password_set_at)),
            own_event: None,
        }
    }
}

/// Where a reset is in its lifecycle as of a given instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordResetState {
    Pending,
    Used,
    Superseded,
    Expired,
}

impl PasswordResetState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PasswordResetState::Pending => "pending",
            PasswordResetState::Used => "used",
            PasswordResetState::Superseded => "superseded",
            PasswordResetState::Expired => "expired",
        }
    }
}

/// The state of `reset` as of `now`. Used and superseded are final and win
/// over expiry; an untouched reset at or past `expires_at` is expired.
pub fn password_reset_state(reset: &PasswordReset, now: DateTime<Utc>) -> PasswordResetState {
    if reset.used_at.is_some() {
        PasswordResetState::Used
    } else if reset.superseded_at.is_some() {
        PasswordResetState::Superseded
    } else if reset.expires_at <= now {
        PasswordResetState::Expired
    } else {
        PasswordResetState::Pending
    }
}

/// Whether one more reset may be issued for an account that has already
/// requested `recent_requests` within the current window.
pub fn may_request_password_reset(recent_requests: u32, max_per_window: u32) -> bool {
    recent_requests < max_per_window
}

/// A fresh self-service reset token: 32 bytes from the operating system's
/// CSPRNG, as 64 lowercase hex characters (URL-safe as is).
pub fn generate_password_reset_token() -> String {
    // Same construction as an invitation token; one implementation, so the
    // two can never drift apart in entropy or alphabet.
    crate::invitation::generate_invitation_token()
}

/// A fresh administrator-initiated `execute-actions-email` password reset
/// token (`"adm."` + 64 lowercase hex characters, 256 bits of CSPRNG entropy).
/// Storage hashes the complete string including the prefix so a self-service
/// token can never be re-tagged as admin-initiated.
pub fn generate_admin_password_reset_token() -> String {
    format!(
        "{ADMIN_PASSWORD_RESET_TOKEN_PREFIX}{}",
        generate_password_reset_token()
    )
}

/// Whether `token` has the well-formed shape of an administrator-initiated
/// reset token produced by [`generate_admin_password_reset_token`].
pub fn is_admin_password_reset_token(token: &str) -> bool {
    token
        .strip_prefix(ADMIN_PASSWORD_RESET_TOKEN_PREFIX)
        .is_some_and(|rest| {
            rest.len() == PASSWORD_RESET_TOKEN_LEN && rest.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// What storage keeps for `token`: its SHA-256, as hex.
pub fn hash_password_reset_token(token: &str) -> String {
    crate::invitation::hash_invitation_token(token)
}

/// Whether `token` has the shape [`generate_password_reset_token`] or
/// [`generate_admin_password_reset_token`] produces. A caller rejects anything
/// else before touching storage.
pub fn is_well_formed_password_reset_token(token: &str) -> bool {
    (token.len() == PASSWORD_RESET_TOKEN_LEN && token.bytes().all(|b| b.is_ascii_hexdigit()))
        || is_admin_password_reset_token(token)
}

/// Whether `presented_token` hashes to `stored_hash`, compared in constant
/// time. A store looks a reset up BY hash, so a match is already implied;
/// this re-check keeps the final accept/reject decision free of any
/// data-dependent early exit regardless of how a store implements its
/// lookup.
pub fn password_reset_token_matches(presented_token: &str, stored_hash: &str) -> bool {
    constant_time_eq(
        hash_password_reset_token(presented_token).as_bytes(),
        stored_hash.as_bytes(),
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        // Both sides are fixed-length hex digests in every legitimate call,
        // so the length itself is not secret.
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// The path of the web application's reset page for `token`, relative to
/// the deployment's public base URL. The token travels in the URL
/// fragment, which browsers never send to a server — so it cannot end up
/// in a reverse proxy's access log or a `Referer` header; the page reads it
/// client-side and posts it in the request body.
pub fn password_reset_path(token: &str) -> String {
    format!("/reset-password#token={token}")
}

/// The path of the hosted reset page for `token`, relative to the issuer, and
/// of the `interaction` it goes on with. The page runs no script, so the token
/// is in the query; opening it spends nothing, and it is good once and for a
/// short time.
pub fn hosted_password_reset_path(token: &str, interaction: Option<Uuid>) -> String {
    match interaction {
        Some(id) => format!("/login/reset-password?interaction={id}&token={token}"),
        None => format!("/login/reset-password?token={token}"),
    }
}

/// What a host needs to implement to back password resets with its own
/// storage. Resets are user-global, never organization-scoped: a password
/// credential belongs to the user, not to one of their memberships (see
/// [`crate::credential`]).
#[async_trait]
pub trait PasswordResetStore: Send + Sync {
    /// Record a pending reset for `user_id`, mailed to `email` and valid for
    /// `ttl`, and supersede
    /// every earlier pending reset of that user — atomically, so a user
    /// never has two usable links at once, even under concurrent requests.
    /// `token_hash` must be the output of [`hash_password_reset_token`].
    /// Errors with [`Error::NotFound`] if the user doesn't exist or has
    /// another email by now (whatever the case; an account without one takes
    /// any). A write that gives the account another email supersedes its
    /// resets with it, used ones too, so that none is given back. The reset
    /// keeps when the password it is to replace was set, and
    /// `first_password_of`.
    async fn create_password_reset(
        &self,
        user_id: Uuid,
        email: &str,
        token_hash: &str,
        ttl: Duration,
        first_password_of: Option<Uuid>,
    ) -> Result<PasswordReset, Error>;

    /// The reset with this token hash, whatever its state (a caller runs
    /// [`password_reset_state`]). Errors with
    /// [`Error::NotFound`] when none matches.
    async fn get_password_reset_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<PasswordReset, Error>;

    /// How many resets were created for `user_id` at or after `since`,
    /// whatever their state — the input to [`may_request_password_reset`].
    async fn count_password_resets_since(
        &self,
        user_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<u32, Error>;

    /// Mark the reset used if, and only if, it is still pending right now
    /// (not used, not superseded, not expired) — one conditional update, so
    /// two concurrent redemptions cannot both succeed. Returns whether it
    /// was marked.
    async fn mark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error>;

    /// Make a reset marked used pending again: what it was used for did not
    /// happen. Not when a newer one was created meanwhile, so that there is
    /// never more than one usable. Returns whether it is pending again.
    async fn unmark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        used: bool,
        superseded: bool,
        expires_in: Duration,
        now: DateTime<Utc>,
    ) -> PasswordReset {
        PasswordReset {
            reset_id: Uuid::nil(),
            user_id: Uuid::nil(),
            email: "a@x.test".to_string(),
            token_hash: hash_password_reset_token("t"),
            created_at: now,
            expires_at: now + expires_in,
            used_at: used.then_some(now),
            superseded_at: superseded.then_some(now),
            password_set_at: None,
            first_password_of: None,
        }
    }

    #[test]
    fn state_follows_use_supersession_and_the_clock() {
        let now = Utc::now();
        let soon = Duration::minutes(30);
        assert_eq!(
            password_reset_state(&sample(false, false, soon, now), now),
            PasswordResetState::Pending
        );
        assert_eq!(
            password_reset_state(&sample(false, false, -Duration::minutes(1), now), now),
            PasswordResetState::Expired
        );
        // Exactly at expiry is already expired.
        assert_eq!(
            password_reset_state(&sample(false, false, Duration::zero(), now), now),
            PasswordResetState::Expired
        );
        assert_eq!(
            password_reset_state(&sample(true, false, -soon, now), now),
            PasswordResetState::Used
        );
        assert_eq!(
            password_reset_state(&sample(false, true, soon, now), now),
            PasswordResetState::Superseded
        );
        // Used wins over superseded.
        assert_eq!(
            password_reset_state(&sample(true, true, soon, now), now),
            PasswordResetState::Used
        );
    }

    #[test]
    fn a_link_generated_thirty_minutes_ago_is_valid_and_sixty_one_is_not() {
        let created = Utc::now();
        let reset = sample(
            false,
            false,
            Duration::minutes(DEFAULT_PASSWORD_RESET_TTL_MINUTES),
            created,
        );
        assert_eq!(
            password_reset_state(&reset, created + Duration::minutes(30)),
            PasswordResetState::Pending
        );
        assert_eq!(
            password_reset_state(&reset, created + Duration::minutes(61)),
            PasswordResetState::Expired
        );
    }

    #[test]
    fn the_default_ttl_is_at_most_one_hour() {
        const { assert!(DEFAULT_PASSWORD_RESET_TTL_MINUTES > 0) };
        const { assert!(DEFAULT_PASSWORD_RESET_TTL_MINUTES <= 60) };
    }

    #[test]
    fn requests_are_allowed_up_to_the_window_cap() {
        let max = DEFAULT_MAX_PASSWORD_RESETS_PER_WINDOW;
        assert!(may_request_password_reset(0, max));
        assert!(may_request_password_reset(max - 1, max));
        assert!(!may_request_password_reset(max, max));
        assert!(!may_request_password_reset(max + 5, max));
        assert!(!may_request_password_reset(0, 0));
    }

    #[test]
    fn tokens_are_random_well_formed_hex_and_hash_deterministically() {
        let first = generate_password_reset_token();
        let second = generate_password_reset_token();
        assert_ne!(first, second);
        assert!(is_well_formed_password_reset_token(&first));
        assert_eq!(
            hash_password_reset_token(&first),
            hash_password_reset_token(&first)
        );
        assert_ne!(hash_password_reset_token(&first), first);
    }

    #[test]
    fn malformed_tokens_are_recognised() {
        assert!(!is_well_formed_password_reset_token(""));
        assert!(!is_well_formed_password_reset_token("abc"));
        assert!(!is_well_formed_password_reset_token(&"g".repeat(64)));
        assert!(!is_well_formed_password_reset_token(&"a".repeat(65)));
        assert!(is_well_formed_password_reset_token(&"aB09".repeat(16)));
    }

    #[test]
    fn a_token_matches_only_its_own_hash() {
        let token = generate_password_reset_token();
        let other = generate_password_reset_token();
        let stored = hash_password_reset_token(&token);
        assert!(password_reset_token_matches(&token, &stored));
        assert!(!password_reset_token_matches(&other, &stored));
        assert!(!password_reset_token_matches(&token, ""));
        assert!(!password_reset_token_matches(&token, &stored[..63]));
    }

    #[test]
    fn admin_reset_tokens_are_distinct_and_prefix_cannot_be_forged() {
        let self_service = generate_password_reset_token();
        let admin = generate_admin_password_reset_token();
        assert!(!is_admin_password_reset_token(&self_service));
        assert!(is_admin_password_reset_token(&admin));
        assert!(is_well_formed_password_reset_token(&admin));
        assert!(!is_well_formed_password_reset_token("adm.short"));
        assert!(!is_admin_password_reset_token("adm.short"));

        let self_service_hash = hash_password_reset_token(&self_service);
        let forged = format!("{ADMIN_PASSWORD_RESET_TOKEN_PREFIX}{self_service}");
        assert!(is_admin_password_reset_token(&forged));
        assert!(!password_reset_token_matches(&forged, &self_service_hash));
    }

    #[test]
    fn the_reset_path_keeps_the_token_in_the_fragment() {
        let path = password_reset_path("abc");
        assert_eq!(path, "/reset-password#token=abc");
        assert!(!path.contains('?'));
    }

    #[test]
    fn the_hosted_reset_path_names_the_sign_in_it_goes_on_with() {
        let path = hosted_password_reset_path("abc", None);
        assert_eq!(path, "/login/reset-password?token=abc");
        let path = hosted_password_reset_path("abc", Some(Uuid::nil()));
        assert_eq!(
            path,
            format!(
                "/login/reset-password?interaction={}&token=abc",
                Uuid::nil()
            )
        );
    }
}
