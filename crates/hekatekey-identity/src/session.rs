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
//! caller just fetched is actually usable under its organization's current
//! limits, the same "storage returns truth,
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

use crate::admin::AccessState;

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
    /// [`Proof::began_at`] of the sign-in it comes from.
    pub proved_at: DateTime<Utc>,
    /// [`Proof::own_event`], in this organization: its user ended their
    /// other sign-ins from it ([`SessionStore::end_sign_ins`]).
    pub own_event_at: Option<DateTime<Utc>>,
}

/// When the password a sign-in saw was set
/// ([`crate::credential::CredentialStore::password_set_at`]). Compared for
/// equality: one that is being checked while it is replaced does not count,
/// whatever the clocks say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordSeen(pub Option<DateTime<Utc>>);

/// What a new session, or a step on the way to one, rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// When the user began to prove who they are, by the storage's clock
    /// ([`AccessState::read_at`]); of an open session, its
    /// [`Session::proved_at`].
    pub began_at: DateTime<Utc>,
    /// The account's password as the sign-in found it; `None`, for an open
    /// session: any that was set before `began_at`, or before its own event.
    pub password: Option<PasswordSeen>,
    #[serde(default)]
    pub own_event: Option<OwnEvent>,
}

/// An event that ended an account's sign-ins, but for the one from which its
/// own user caused it. That one had been ended by nothing until then, as far
/// as was looked: for the account, and in `org_id`. Elsewhere it still counts
/// from when it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnEvent {
    pub at: DateTime<Utc>,
    pub org_id: Option<Uuid>,
}

/// What [`SessionStore::end_sign_ins`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignInsEnded {
    /// When, by the storage's clock.
    pub at: DateTime<Utc>,
    /// The event of the same scope before this one, if there was any.
    pub before: Option<DateTime<Utc>>,
}

impl Proof {
    /// What an open session proves.
    pub fn by_session(session: &Session) -> Self {
        Proof {
            began_at: session.proved_at,
            password: None,
            own_event: session.own_event_at.map(|at| OwnEvent {
                at,
                org_id: Some(session.org_id),
            }),
        }
    }

    /// Whether it still holds in `org_id`, whose `access` it is: no event
    /// ended the sign-ins in progress since, and the password is the one it
    /// saw.
    pub fn holds(
        &self,
        access: &AccessState,
        org_id: Uuid,
        password_set_at: Option<DateTime<Utc>>,
    ) -> bool {
        let same_password = match self.password {
            Some(PasswordSeen(seen)) => seen == password_set_at,
            None => password_set_at.is_none_or(|set_at| set_at < self.latest()),
        };
        let own = self.own_event.filter(|own| own.org_id == Some(org_id));
        same_password
            && self.outlives(access.account_sign_ins_since)
            && outlives(self.began_at, own, access.sign_ins_since)
            && !access.is_stale(self.began_at)
    }

    /// Whether an account's event at `event` did not end it. At the same
    /// instant it did.
    pub fn outlives(&self, event: Option<DateTime<Utc>>) -> bool {
        outlives(self.began_at, self.own_event, event)
    }

    fn latest(&self) -> DateTime<Utc> {
        self.own_event
            .map_or(self.began_at, |own| own.at.max(self.began_at))
    }

    /// [`Session::proved_at`] of a session on it, which held when the
    /// password was from `password_set_at`: by another server's clock, or if
    /// it was set while the sign-in began, that may be later.
    pub fn proved_at(&self, password_set_at: Option<DateTime<Utc>>) -> DateTime<Utc> {
        match password_set_at {
            Some(set_at) if set_at >= self.latest() => set_at + Duration::microseconds(1),
            _ => self.began_at,
        }
    }
}

fn outlives(began_at: DateTime<Utc>, own: Option<OwnEvent>, event: Option<DateTime<Utc>>) -> bool {
    event.is_none_or(|event| event < began_at || own.is_some_and(|own| event <= own.at))
}

/// A session to create.
#[derive(Clone, Debug)]
pub struct NewSession<'a> {
    /// Of a fresh [`SessionToken`].
    pub session_id: Uuid,
    pub user_id: Uuid,
    /// The active organization.
    pub org_id: Uuid,
    /// From now.
    pub limits: SessionLimits,
    /// Opaque metadata for an audit trail or a list of sessions.
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub proof: Proof,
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

/// What an organization allows of its sessions now. A session is judged by it
/// as well as by the limits it was started with: whichever ends it first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRule {
    pub regular: SessionLimits,
    /// `None`: the organization remembers nobody, and a remembered session
    /// has ended.
    pub remembered: Option<SessionLimits>,
}

impl SessionRule {
    /// The same `limits` for every session.
    pub fn every(limits: SessionLimits) -> Self {
        SessionRule {
            regular: limits,
            remembered: Some(limits),
        }
    }
}

/// The part of a [`Session`] that says whether it still lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLife {
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub idle_expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub remember_me: bool,
}

impl SessionLife {
    /// Neither revoked nor past the limits it was stored with. What a store
    /// can tell; whether the session is active is [`Self::is_active`].
    pub fn is_open(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none()
            && self.expires_at > now
            && self.idle_expires_at.is_none_or(|at| at > now)
    }

    /// The limits `rule` has for this session; `None`: it is not allowed.
    pub fn limits(&self, rule: &SessionRule) -> Option<SessionLimits> {
        if self.remember_me {
            rule.remembered
        } else {
            Some(rule.regular)
        }
    }

    /// When the session ends, however much it is used.
    pub fn ends_at(&self, rule: &SessionRule) -> DateTime<Utc> {
        self.limits(rule).map_or(self.created_at, |limits| {
            self.expires_at.min(self.created_at + limits.max)
        })
    }

    /// Whether the session still lasts at `now` under `rule`.
    pub fn is_active(&self, rule: &SessionRule, now: DateTime<Utc>) -> bool {
        let Some(limits) = self.limits(rule) else {
            return false;
        };
        self.is_open(now)
            && self.ends_at(rule) > now
            && limits
                .idle
                .is_none_or(|idle| self.last_seen_at + idle > now)
    }
}

impl Session {
    pub fn life(&self) -> SessionLife {
        SessionLife {
            created_at: self.created_at,
            last_seen_at: self.last_seen_at,
            expires_at: self.expires_at,
            idle_expires_at: self.idle_expires_at,
            revoked_at: self.revoked_at,
            remember_me: self.remember_me,
        }
    }
}

/// Whether the use of `session` at `now` must be stored. At most every
/// `interval`; more often under a short idle limit, whose end is then never
/// more than a tenth early.
pub fn needs_touch(
    session: &SessionLife,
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

/// Whether `session` is still usable as of `now` — neither revoked nor past
/// its end or its idle limit, those it was started with or those its
/// organization has now. Zero I/O: the caller has already fetched the
/// [`Session`] row (via [`SessionStore::get_session`]); this function only
/// interprets it. Every caller that authenticates a request BY session
/// token must run this check — [`SessionStore::get_session`] itself does
/// not reject an expired/revoked row, deliberately (see that method's doc
/// comment).
pub fn is_session_active(session: &Session, rule: &SessionRule, now: DateTime<Utc>) -> bool {
    session.life().is_active(rule, now)
}

/// What a host needs to implement to back session data with its own
/// storage.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Create a new active session, or `None` if its proof no longer holds
    /// ([`Proof::holds`]) or the user is blocked in the organization.
    ///
    /// The two are one step for every event that ends sign-ins in progress:
    /// either the session is refused, or the event finds it. An event that
    /// also revokes sessions therefore ends the sign-ins first.
    ///
    /// A session that takes the place of another started at an earlier
    /// sign-in counts its `max` from then: the caller shortens it.
    async fn create_session(&self, new: NewSession<'_>) -> Result<Option<Session>, Error>;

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
    /// outcome (returns `0`). Also ends their sign-ins in progress.
    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<u64, Error>;

    /// End the user's sign-ins in progress in `org_id`, or everywhere
    /// ([`crate::admin::AccessState::sign_ins_since`]). Their sessions stay, but
    /// no longer prove enough for another one, except `keep`, in the same
    /// step: the one from which its user asks for it. It is not kept if it
    /// was over, or proved no more, already.
    ///
    /// The sign-in in progress of whoever asked goes on with the answer as
    /// its [`Proof::own_event`], if it outlived the event before this one.
    async fn end_sign_ins(
        &self,
        user_id: Uuid,
        org_id: Option<Uuid>,
        keep: Option<Uuid>,
    ) -> Result<SignInsEnded, Error>;

    /// Every session belonging to `user_id` that is open
    /// ([`SessionLife::is_open`]), newest first, evaluated against the
    /// store's own clock. They may be in several organizations, whose
    /// current limits the store does not know: a caller showing them keeps
    /// those [`is_session_active`] accepts.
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
            proved_at: Utc::now(),
            own_event_at: None,
        }
    }

    #[test]
    fn a_proof_holds_until_an_event_or_another_password() {
        let at = DateTime::UNIX_EPOCH + Duration::days(20_000);
        let second = Duration::seconds(1);
        let org = Uuid::now_v7();
        let access = |account, here| AccessState {
            account_sign_ins_since: account,
            sign_ins_since: here,
            ..AccessState::default()
        };
        let signing_in = |seen| Proof {
            began_at: at,
            password: Some(PasswordSeen(seen)),
            own_event: None,
        };
        let quiet = access(None, None);
        assert!(signing_in(Some(at)).holds(&quiet, org, Some(at)));
        // Another password, older or newer, one more or one less.
        for (seen, now) in [
            (Some(at), Some(at - second)),
            (Some(at), Some(at + second)),
            (Some(at), None),
            (None, Some(at - second)),
        ] {
            let holds = signing_in(seen).holds(&quiet, org, now);
            assert!(!holds, "{seen:?} {now:?}");
        }
        // Of a session only the time is known; at the same instant the
        // event wins.
        let mut session = sample_session(None, at + second);
        (session.org_id, session.proved_at) = (org, at);
        let proof = Proof::by_session(&session);
        assert!(proof.holds(&quiet, org, None));
        assert!(proof.holds(&quiet, org, Some(at - second)));
        assert!(!proof.holds(&quiet, org, Some(at)));
        let (before, after) = (Some(at - second), Some(at + second));
        assert!(proof.holds(&access(before, before), org, None));
        assert!(!proof.holds(&access(Some(at), None), org, None));
        assert!(!proof.holds(&access(None, Some(at)), org, None));
        assert_eq!(proof.proved_at(before), at);
        assert!(proof.proved_at(Some(at)) > at);

        // Its own event does not end it, and hides none of another
        // organization, nor a later one.
        session.own_event_at = after;
        let own = Proof::by_session(&session);
        assert!(own.holds(&access(after, None), org, Some(at)));
        assert!(own.holds(&access(None, after), org, None));
        assert!(own.holds(&access(after, None), Uuid::now_v7(), None));
        assert!(!own.holds(&access(after, Some(at)), Uuid::now_v7(), None));
        let later = Some(at + second * 2);
        assert!(!own.holds(&access(later, None), org, None));
        assert!(!own.holds(&access(after, later), org, None));
        assert!(!own.holds(&access(after, None), org, later));
    }

    fn is_session_active(session: &Session, now: DateTime<Utc>) -> bool {
        let rule = SessionRule::every(SessionLimits::lasting(Duration::days(365)));
        super::is_session_active(session, &rule, now)
    }

    #[test]
    fn a_session_ends_by_its_own_limits_or_by_the_organizations_whichever_is_first() {
        let now = Utc::now();
        let hours = Duration::hours;
        let mut session = sample_session(None, now + hours(5));
        session.created_at = now - hours(3);
        session.last_seen_at = now - hours(1);
        let limits = |max, idle: Option<i64>| SessionLimits {
            max: hours(max),
            idle: idle.map(hours),
            remember_me: false,
        };
        let mut rule = SessionRule {
            regular: limits(4, Some(2)),
            remembered: None,
        };
        assert!(super::is_session_active(&session, &rule, now));
        assert_eq!(session.life().ends_at(&rule), now + hours(1));
        rule.regular = limits(3, None);
        assert!(!super::is_session_active(&session, &rule, now));
        rule.regular = limits(4, Some(1));
        assert!(!super::is_session_active(&session, &rule, now));
        // A longer limit does not extend it.
        rule.regular = limits(100, None);
        assert_eq!(session.life().ends_at(&rule), now + hours(5));
        // A remembered session needs an organization that remembers.
        session.remember_me = true;
        assert!(!super::is_session_active(&session, &rule, now));
        rule.remembered = Some(limits(4, None));
        assert!(super::is_session_active(&session, &rule, now));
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
        assert!(!needs_touch(&session.life(), now, five, None));
        seen(&mut session, 301);
        assert!(needs_touch(&session.life(), now, five, None));
        // An idle limit that came or went is stored at the next use.
        seen(&mut session, 0);
        let idle = Some(Duration::minutes(10));
        assert!(needs_touch(&session.life(), now, five, idle));
        session.idle_expires_at = Some(now + five);
        assert!(needs_touch(&session.life(), now, five, None));
        seen(&mut session, 59);
        assert!(!needs_touch(&session.life(), now, five, idle));
        seen(&mut session, 61);
        assert!(needs_touch(&session.life(), now, five, idle));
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
