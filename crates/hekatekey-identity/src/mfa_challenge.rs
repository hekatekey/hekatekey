//! The half-signed-in state between "the password was right" and "the
//! second factor was right" — a short-lived, single-use challenge a host
//! hands back instead of a session when the account has MFA
//! ([`crate::mfa::MfaStore::is_totp_enabled`]). [`MfaChallengeStore`] is
//! the trait boundary (`hekatekey-postgres`'s
//! `PgMfaChallengeStore` is the reference implementation).
//!
//! # Why a server-side challenge, not "tell the client MFA is required"
//!
//! The second step must prove it is the continuation of a password check
//! that actually passed, for THIS user, recently, and only once. A client-
//! held flag proves none of that; a random token nobody stored proves none
//! of that either (the server could not tell which user it belongs to, or
//! that a password check ever preceded it). So the first step persists a
//! row — user, org they are signing into, expiry — and returns a random
//! token that names it; the second step looks the row up by the token's
//! hash and completes the sign-in from what the ROW says, never from
//! anything else in the request.
//!
//! # Properties a conforming host keeps
//!
//! - **Stored as a hash.** Only [`hash_challenge_token`]'s SHA-256 of the
//!   token is persisted, like an invitation token: a database read cannot
//!   be replayed into a sign-in. SHA-256 rather than Argon2 because the
//!   token is 256 random bits (nothing to brute-force) and must be looked
//!   up by equality.
//! - **Short-lived.** [`DEFAULT_MFA_CHALLENGE_TTL_SECS`] (5 minutes): long
//!   enough to unlock a phone and read a code, short enough that a leaked
//!   token is worthless soon after.
//! - **Single use.** [`MfaChallengeStore::consume_challenge`] is an atomic
//!   compare-and-set; two concurrent completions of one challenge yield at
//!   most one session.
//! - **Bounded guesses.** [`MfaChallengeStore::record_failed_attempt`]
//!   burns the challenge after [`MAX_MFA_CHALLENGE_ATTEMPTS`] wrong codes,
//!   so one password check buys a handful of second-factor guesses, not an
//!   unlimited stream. (Each wrong code also counts toward the account's
//!   [`crate::lockout`] — a host wires both.)

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::session::{PasswordSeen, Proof};

/// How long a challenge stays usable.
pub const DEFAULT_MFA_CHALLENGE_TTL_SECS: i64 = 5 * 60;
/// Wrong codes one challenge tolerates before it is burned.
pub const MAX_MFA_CHALLENGE_ATTEMPTS: u32 = 5;

/// What the first step of a sign-in was. The second step must be something
/// else, and the session says what both were.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirstFactor {
    /// The password kept here.
    Password,
    /// A password the organization's directory (LDAP) verified.
    Directory,
    /// An identity provider's word.
    IdentityProvider,
    /// A passkey that did not verify its user.
    Passkey,
    /// A code sent to the user.
    SentCode,
    /// An X.509 client certificate.
    Certificate,
}

impl FirstFactor {
    pub const ALL: [Self; 6] = [
        Self::Password,
        Self::Directory,
        Self::IdentityProvider,
        Self::Passkey,
        Self::SentCode,
        Self::Certificate,
    ];

    /// As it is stored.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Directory => "directory",
            Self::IdentityProvider => "identity_provider",
            Self::Passkey => "passkey",
            Self::SentCode => "sent_code",
            Self::Certificate => "certificate",
        }
    }

    /// An unknown one is an error, never a password.
    pub fn parse(stored: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|factor| factor.as_str() == stored)
            .ok_or_else(|| Error::Database(format!("unknown first factor {stored:?}")))
    }

    /// Whether a passkey may be the second step: after a passkey it is the
    /// same factor again.
    pub fn allows_passkey_next(self) -> bool {
        self != Self::Passkey
    }
}

/// What the first step of a sign-in proved: the sign-in rests on it to its
/// end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstStep {
    pub factor: FirstFactor,
    pub began_at: DateTime<Utc>,
    pub password_set_at: Option<DateTime<Utc>>,
}

/// A stored challenge. The token itself is never part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaChallenge {
    pub challenge_id: Uuid,
    pub user_id: Uuid,
    /// The organization the completed sign-in will act in.
    pub org_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub failed_attempts: u32,
    /// Set once — by a successful completion or by burning.
    pub consumed_at: Option<DateTime<Utc>>,
    /// The [`FirstStep`].
    pub first_factor: FirstFactor,
    pub began_at: DateTime<Utc>,
    pub password_set_at: Option<DateTime<Utc>>,
}

impl MfaChallenge {
    pub fn proof(&self) -> Proof {
        Proof {
            began_at: self.began_at,
            password: Some(PasswordSeen(self.password_set_at)),
            own_event: None,
        }
    }
}

/// Whether `challenge` can still complete a sign-in at `now`.
pub fn is_challenge_open(challenge: &MfaChallenge, now: DateTime<Utc>) -> bool {
    challenge.consumed_at.is_none()
        && now < challenge.expires_at
        && challenge.failed_attempts < MAX_MFA_CHALLENGE_ATTEMPTS
}

/// A fresh challenge token: 32 bytes from the OS CSPRNG, lowercase hex.
/// Shown to the client once; persist only [`hash_challenge_token`] of it.
pub fn generate_challenge_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of `token`, lowercase hex — what a store keys challenges by.
pub fn hash_challenge_token(token: &str) -> String {
    Sha256::digest(token.trim().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[async_trait]
pub trait MfaChallengeStore: Send + Sync {
    /// Persist a new open challenge for `user_id` signing into `org_id`,
    /// identified by `token_hash`, expiring `ttl` from now by this host's
    /// clock, the one [`find_open_challenge`](Self::find_open_challenge) is
    /// asked with.
    async fn create_challenge(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        token_hash: &str,
        ttl: Duration,
        first: FirstStep,
    ) -> Result<MfaChallenge, Error>;

    /// The challenge `token_hash` names, if it is still open at `now`
    /// ([`is_challenge_open`]). `None` — never an error — for unknown,
    /// expired, consumed and burned alike: the caller has nothing useful to
    /// tell a client about which.
    async fn find_open_challenge(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<MfaChallenge>, Error>;

    /// Atomically mark the challenge consumed if (and only if) it is still
    /// open at `now`. `true` exactly once per challenge, ever.
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Count one wrong code against the challenge; burn it (mark consumed)
    /// once the count reaches [`MAX_MFA_CHALLENGE_ATTEMPTS`]. Returns the
    /// new count.
    async fn record_failed_attempt(&self, challenge_id: Uuid) -> Result<u32, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(now: DateTime<Utc>) -> MfaChallenge {
        MfaChallenge {
            challenge_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            created_at: now,
            expires_at: now + Duration::seconds(DEFAULT_MFA_CHALLENGE_TTL_SECS),
            failed_attempts: 0,
            consumed_at: None,
            first_factor: FirstFactor::Password,
            began_at: now,
            password_set_at: None,
        }
    }

    #[test]
    fn a_challenge_is_open_until_it_expires_is_consumed_or_is_burned() {
        let now = Utc::now();
        let open = challenge(now);
        assert!(is_challenge_open(&open, now));
        assert!(is_challenge_open(&open, now + Duration::seconds(299)));
        assert!(!is_challenge_open(&open, now + Duration::seconds(300)));

        let consumed = MfaChallenge {
            consumed_at: Some(now),
            ..open.clone()
        };
        assert!(!is_challenge_open(&consumed, now));

        let burned = MfaChallenge {
            failed_attempts: MAX_MFA_CHALLENGE_ATTEMPTS,
            ..open
        };
        assert!(!is_challenge_open(&burned, now));
    }

    #[test]
    fn a_first_factor_is_stored_by_name_and_an_unknown_one_is_refused() {
        for factor in FirstFactor::ALL {
            assert_eq!(FirstFactor::parse(factor.as_str()).unwrap(), factor);
            assert_eq!(factor.allows_passkey_next(), factor != FirstFactor::Passkey);
        }
        assert!(FirstFactor::parse("").is_err());
        assert!(FirstFactor::parse("Password").is_err());
    }

    #[test]
    fn tokens_are_random_hex_and_hash_deterministically() {
        let a = generate_challenge_token();
        let b = generate_challenge_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert_eq!(hash_challenge_token(&a), hash_challenge_token(&a));
        assert_eq!(
            hash_challenge_token(&a),
            hash_challenge_token(&format!(" {a}\n"))
        );
        assert_ne!(hash_challenge_token(&a), hash_challenge_token(&b));
        assert_ne!(hash_challenge_token(&a), a, "the hash is not the token");
    }
}
