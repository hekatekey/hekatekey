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
//! # The token IS the session id, and it is a bearer credential
//!
//! [`Session::session_id`] doubles as the opaque session token a client
//! presents on every subsequent request (`SessionStore::get_session` takes
//! it directly) — there is no separate "token" field to keep in sync with
//! the row's identity. It is minted with [`Uuid::now_v7`]: time-ordered in
//! its upper bits (which is why it's a fine primary key — sequential
//! inserts, no random-insert index fragmentation, same reasoning
//! `PgOrganizationStore::create_organization` already uses `Uuid::now_v7`
//! for `org_id`) but still carrying 74 bits of CSPRNG randomness in its
//! lower bits — the same practical unguessability a `Uuid::new_v4` token
//! would have, per RFC 9562. That said: **treat a session id/token exactly
//! like a password once minted.** It must travel only over TLS, must never
//! appear in a log line, error message, or URL query string a host writes,
//! and anything holding it can act as the session's user until it's
//! revoked or expires. [`SessionStore::get_session`] intentionally returns
//! the raw stored row (including an already-revoked or already-expired
//! one) rather than silently treating either as "not found" — see that
//! method's own doc comment for why, and use [`is_session_active`] to
//! decide whether a row a caller just fetched is actually usable, the same
//! "storage returns truth, a pure function decides what it means" split
//! `rules.rs` already established for organization membership.
//!
//! # What this module is NOT
//!
//! Not a JWT/access-token minter — no signing key, no claims, no `exp`
//! encoded INTO a token a client can decode; every property (`expires_at`,
//! `revoked_at`, who it belongs to) lives server-side, in the row this
//! module's [`SessionStore`] persists, which a host queries by presenting
//! the opaque id back. A host that wants a short-lived, self-contained,
//! horizontally-verifiable access token in front of this (the way many
//! deployments pair a long-lived server-side "refresh session" with
//! short-lived stateless JWTs) builds that layer itself — [`Session`] is
//! exactly the "refresh session" half of that pattern, deliberately, since
//! that's the half that actually needs to be revocable and this crate can
//! guarantee once, here, the same way it guarantees the org invariants in
//! `rules.rs`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Also the opaque bearer token a client presents — see the module doc
    /// comment.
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
}

/// Whether `session` is still usable as of `now` — neither revoked nor
/// past its `expires_at`. Zero I/O: the caller has already fetched the
/// [`Session`] row (via [`SessionStore::get_session`]); this function only
/// interprets it. Every caller that authenticates a request BY session
/// token must run this check — [`SessionStore::get_session`] itself does
/// not reject an expired/revoked row, deliberately (see that method's doc
/// comment).
pub fn is_session_active(session: &Session, now: DateTime<Utc>) -> bool {
    session.revoked_at.is_none() && session.expires_at > now
}

/// What a host needs to implement to back session data with its own
/// storage.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Create a new active session for `user_id` with `org_id` as its
    /// active organization, valid for `ttl` from now. `ip_address`/
    /// `user_agent` are opaque metadata this trait never interprets (a
    /// host may want them for an audit trail or a "your active sessions"
    /// UI) — pass `None` for either if unavailable.
    async fn create_session(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        ttl: Duration,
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
    /// request (or throttled, e.g. at most once a minute) on the session
    /// backing that request — purely observational, never changes
    /// `expires_at`. Errors with [`Error::NotFound`] if the
    /// session doesn't exist; a caller touching an expired-but-not-yet-
    /// revoked session is not an error at the storage level (that's what
    /// [`is_session_active`] is for) — this method only ever updates the
    /// timestamp.
    async fn touch_session(&self, session_id: Uuid) -> Result<(), Error>;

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
        }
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
