//! Server-side session registry — what an identity server keeps
//! server-side per login: not a JWT (this crate mints
//! nothing self-contained/stateless), but a revocable row a host can look
//! up, expire, and kill on demand. Minting/verifying a JWT (or any other
//! bearer-token FORMAT) in front of this is entirely a host decision — see
//! "What this module is NOT" below.
//!
//! [`Session`] is the record; [`SessionStore`] is the trait boundary a host
//! implements over its own storage (`hekatekey-postgres`'s
//! `PgSessionStore` is the reference implementation).
//!
//! # The token and the session id
//!
//! A client presents a [`SessionToken`]: 256 random bits, shown once, in the
//! cookie that establishes the session, and never stored. The row is found by
//! [`SessionToken::session_id`], a one-way function of it, so reading the
//! database does not give anyone a session. Treat the token like a password:
//! TLS only, never in a log line, an error message or a URL.
//!
//! [`SessionStore::get_session`] intentionally returns the raw stored row
//! (including an already-revoked or already-expired one) rather than
//! silently treating either as "not found" — see that method's own doc
//! comment for why, and use [`is_session_active`] to decide whether a row a
//! caller just fetched is actually usable, the same "storage returns truth,
//! a pure function decides what it means" split `rules.rs` already
//! established for organization membership.
//!
//! # What this module is NOT
//!
//! Not a JWT/access-token minter — no signing key, no claims, no `exp`
//! encoded INTO a token a client can decode; every property (`expires_at`,
//! `revoked_at`, who it belongs to) lives server-side, in the row this
//! module's [`SessionStore`] persists, which a host queries by the id of
//! the token presented. A host that wants a short-lived, self-contained,
//! horizontally-verifiable access token in front of this (the way many
//! deployments pair a long-lived server-side "refresh session" with
//! short-lived stateless JWTs) builds that layer itself — [`Session`] is
//! exactly the "refresh session" half of that pattern, deliberately, since
//! that's the half that actually needs to be revocable and this crate can
//! guarantee once, here, the same way it guarantees the org invariants in
//! `rules.rs`.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const SESSION_ID_DOMAIN: &[u8] = b"hekatekey-identity/session-id/v1\0";

/// What the client of a session holds. Neither `Debug` nor `Display`: see
/// the module doc comment.
pub struct SessionToken(Zeroizing<[u8; 32]>);

impl SessionToken {
    /// A fresh token from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    /// The token a client sent, or `None` if it does not look like one.
    pub fn parse(raw: &str) -> Option<Self> {
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(raw).ok()?);
        Some(Self(Zeroizing::new(bytes.as_slice().try_into().ok()?)))
    }

    /// The token as the client keeps it.
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.0.as_ref()))
    }

    /// The id of its session: the first 128 bits of a domain-separated
    /// SHA-256 of it.
    pub fn session_id(&self) -> Uuid {
        let digest = Sha256::new()
            .chain_update(SESSION_ID_DOMAIN)
            .chain_update(self.0.as_ref())
            .finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Uuid::from_bytes(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// [`SessionToken::session_id`] of the token the client presents.
    pub session_id: Uuid,
    pub user_id: Uuid,
    /// The organization active in this session at creation time. A user
    /// belonging to several organizations (see
    /// [`crate::org_store::OrganizationStore::list_organizations_for_user`])
    /// switching their active org is, deliberately, "end this session,
    /// start a new one with the new `org_id`" rather than a mutable field —
    /// same reasoning [`crate::group::GroupStore`]'s doc comment gives for
    /// leaving group re-parenting out: a mutable "active org" invites
    /// exactly the kind of stale-authorization-cached-on-a-live-session bug
    /// this whole registry exists to avoid.
    pub org_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// `None` while still valid; set the moment
    /// [`SessionStore::revoke_session`] (or
    /// [`SessionStore::revoke_all_sessions_for_user`]) is called on it.
    /// Never unset once set — a revoked session is revoked forever, there
    /// is no "un-revoke."
    pub revoked_at: Option<DateTime<Utc>>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    /// When the session ends unless it is used before; `None`: it has no
    /// idle limit.
    pub idle_expires_at: Option<DateTime<Utc>>,
    /// The user asked to be remembered at sign-in: the session follows the
    /// remember-me lifetimes.
    pub remember_me: bool,
}

/// How long a new session lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimits {
    /// From sign-in, however much it is used.
    pub max: Duration,
    /// Without use; `None`: no idle limit.
    pub idle: Option<Duration>,
    pub remember_me: bool,
}

impl SessionLimits {
    /// `max` and nothing else.
    pub fn lasting(max: Duration) -> Self {
        SessionLimits {
            max,
            idle: None,
            remember_me: false,
        }
    }
}

/// Whether the use of `session` at `now` must be stored. At most every
/// `interval`; more often under a short idle limit, whose end is then never
/// more than a tenth early.
pub fn needs_touch(
    session: &Session,
    now: DateTime<Utc>,
    interval: Duration,
    idle: Option<Duration>,
) -> bool {
    if idle.is_some() != session.idle_expires_at.is_some() {
        return true;
    }
    let every = idle.map_or(interval, |idle| interval.min(idle / 10));
    now - session.last_seen_at > every
}

/// Whether `session` is still usable as of `now` — neither revoked nor
/// past its `expires_at` or its idle limit. Zero I/O: the caller has already fetched the
/// [`Session`] row (via [`SessionStore::get_session`]); this function only
/// interprets it. Every caller that authenticates a request BY session
/// token must run this check — [`SessionStore::get_session`] itself does
/// not reject an expired/revoked row, deliberately (see that method's doc
/// comment).
pub fn is_session_active(session: &Session, now: DateTime<Utc>) -> bool {
    session.revoked_at.is_none()
        && session.expires_at > now
        && session.idle_expires_at.is_none_or(|at| at > now)
}

/// What a host needs to implement to back session data with its own
/// storage.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Create a new active session, `session_id` (of a fresh
    /// [`SessionToken`]), for `user_id` with `org_id` as its
    /// active organization, lasting `limits` from now. `ip_address`/
    /// `user_agent` are opaque metadata this trait never interprets (a
    /// host may want them for an audit trail or a "your active sessions"
    /// UI) — pass `None` for either if unavailable.
    async fn create_session(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        org_id: Uuid,
        limits: SessionLimits,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<Session, Error>;

    /// Errors with [`Error::NotFound`] if no session exists
    /// with this id at all.
    ///
    /// **Deliberately does NOT filter out an expired or already-revoked
    /// session** — it returns the row as stored, truthfully, whatever its
    /// state. Two reasons: (1) a caller that wants to tell an end user
    /// "your session expired" (as opposed to a generic "not found") needs
    /// the actual row to say that; (2) collapsing "revoked" and "doesn't
    /// exist" into the same `EntityNotFound` here would hide a real
    /// distinction from a caller building an audit/security surface (e.g.
    /// "who revoked this, and when"), the same information an admin
    /// console still shows for a killed session. Every caller authenticating
    /// a request by token MUST run [`is_session_active`] on the result
    /// before treating it as valid — this method alone is not an
    /// authentication check.
    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error>;

    /// Bump `last_seen_at` to now. A host typically calls this once per
    /// request (or throttled, see [`needs_touch`]) on the session backing
    /// that request. The session's idle limit becomes `idle` from now
    /// (`None`: none), unless it has already passed: a session that ended
    /// idle never comes back. Never changes `expires_at`. Errors with [`Error::NotFound`] if the
    /// session doesn't exist; a caller touching an expired-but-not-yet-
    /// revoked session is not an error at the storage level (that's what
    /// [`is_session_active`] is for) — this method only ever updates the
    /// timestamp.
    async fn touch_session(&self, session_id: Uuid, idle: Option<Duration>) -> Result<(), Error>;

    /// Revoke exactly one session. Errors with
    /// [`Error::NotFound`] if it doesn't exist. Idempotent in
    /// effect if called twice on an already-revoked session (still
    /// succeeds, `revoked_at` unchanged from its first value) — a caller
    /// doesn't need to check current state before calling this.
    async fn revoke_session(&self, session_id: Uuid) -> Result<(), Error>;

    /// Revoke every currently-active session belonging to `user_id` — the
    /// "sign out everywhere" / "I think my account is compromised"
    /// operation. Returns the number of sessions actually revoked by this
    /// call (already-revoked sessions are not re-counted). Never errors for
    /// "user has zero active sessions" — that's a valid, unremarkable
    /// outcome (returns `0`).
    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<u64, Error>;

    /// Every session belonging to `user_id` that is currently active per
    /// [`is_session_active`], evaluated server-side against the same clock
    /// every other `now()`-stamped column in this crate's Postgres
    /// reference implementation uses — an implementation filters out
    /// expired and revoked rows itself rather than making every caller
    /// re-filter this method's own result with [`is_session_active`] again.
    /// The point of a "your active sessions" UI is exactly this list.
    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session(revoked_at: Option<DateTime<Utc>>, expires_at: DateTime<Utc>) -> Session {
        Session {
            session_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            created_at: Utc::now(),
            last_seen_at: Utc::now(),
            expires_at,
            revoked_at,
            ip_address: None,
            user_agent: None,
            idle_expires_at: None,
            remember_me: false,
        }
    }

    #[test]
    fn an_idle_session_is_not_active() {
        let now = Utc::now();
        let mut session = sample_session(None, now + Duration::hours(1));
        session.idle_expires_at = Some(now);
        assert!(!is_session_active(&session, now));
        session.idle_expires_at = Some(now + Duration::seconds(1));
        assert!(is_session_active(&session, now));
    }

    #[test]
    fn use_is_stored_often_enough_for_the_idle_limit() {
        let now = Utc::now();
        let five = Duration::minutes(5);
        let mut session = sample_session(None, now + Duration::hours(9));
        let seen = |session: &mut Session, ago| session.last_seen_at = now - Duration::seconds(ago);
        seen(&mut session, 299);
        assert!(!needs_touch(&session, now, five, None));
        seen(&mut session, 301);
        assert!(needs_touch(&session, now, five, None));
        // An idle limit that came or went is stored at the next use.
        seen(&mut session, 0);
        let idle = Some(Duration::minutes(10));
        assert!(needs_touch(&session, now, five, idle));
        session.idle_expires_at = Some(now + five);
        assert!(needs_touch(&session, now, five, None));
        seen(&mut session, 59);
        assert!(!needs_touch(&session, now, five, idle));
        seen(&mut session, 61);
        assert!(needs_touch(&session, now, five, idle));
    }

    #[test]
    fn a_token_reads_back_and_names_its_session_one_way() {
        let token = SessionToken::generate();
        let sent = token.encode();
        let read = SessionToken::parse(&sent).unwrap();
        assert_eq!(read.session_id(), token.session_id());
        assert_ne!(SessionToken::generate().session_id(), token.session_id());
        // The id is not a token.
        assert!(SessionToken::parse(&token.session_id().to_string()).is_none());
        assert!(SessionToken::parse("").is_none());
    }

    #[test]
    fn an_unrevoked_unexpired_session_is_active() {
        let now = Utc::now();
        let session = sample_session(None, now + Duration::hours(1));
        assert!(is_session_active(&session, now));
    }

    #[test]
    fn an_expired_session_is_not_active_even_if_never_revoked() {
        let now = Utc::now();
        let session = sample_session(None, now - Duration::seconds(1));
        assert!(!is_session_active(&session, now));
    }

    #[test]
    fn a_revoked_session_is_not_active_even_if_not_yet_expired() {
        let now = Utc::now();
        let session = sample_session(Some(now), now + Duration::hours(1));
        assert!(!is_session_active(&session, now));
    }
}
