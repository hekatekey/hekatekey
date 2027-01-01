//! Refresh tokens with rotation and reuse detection, plus the access-token
//! denylist that backs RFC 7009 revocation of an access token.
//!
//! # Shape
//!
//! A refresh token is an opaque random string (`wsr_` + 32 CSPRNG bytes,
//! base64url — the prefix makes a leaked one recognisable to a secret
//! scanner, the same reason API keys start with `wsk_`), stored only as
//! its SHA-256 ([`hash_refresh_token`]; a 256-bit random token needs no
//! slow hash, the same reasoning `crate::invitation` gives). Every refresh
//! token belongs to a [`RefreshFamily`]: one family per sign-in that asked
//! for tokens, carrying the organization, the user, the server-side session
//! it came from, the granted scopes and an absolute expiry.
//!
//! # Rotation and reuse detection
//!
//! Every successful use ROTATES: the presented token is marked used and a
//! new one (next generation, same family) is issued in the same
//! transaction. A token is therefore good exactly once. Presenting one that
//! was already used means two parties hold the same token — the legitimate
//! client and whoever copied it — and the server cannot tell which is which,
//! so it revokes the WHOLE family ([`RefreshRejection::ReuseDetected`]):
//! every refresh token of it stops working, and every access token carrying
//! its id as `sid` stops being accepted by the issuer. Both parties must
//! sign in again; that is the point (OAuth 2.0 Security BCP, RFC 9700
//! §4.14.2). There is deliberately no grace window for a "concurrent
//! refresh" race: a client that refreshes twice in parallel with the same
//! token is indistinguishable from a replay, and a grace window is exactly
//! the gap a replay would use.
//!
//! # Lifetimes
//!
//! Two bounds, both enforced by [`evaluate_refresh`]:
//! - **idle timeout** — each token expires `idle_timeout` after it was
//!   issued or last renewed, so a family nobody refreshed for that long dies;
//! - **absolute lifetime** — the family expires at `absolute_expires_at`
//!   however often it is refreshed, and never later than the session it
//!   came from ([`family_absolute_expiry`]).
//!
//! Both are stored with the token, and judged again by what is in force when
//! it is used ([`RefreshRule`]): whichever ends it first.
//!
//! A family is also dead the moment its session is (revoked by sign-out,
//! "sign out everywhere", a password change, or expired): the store
//! evaluates the session in the same transaction as the exchange, so
//! ending a session ends its families without any extra hook, and records
//! [`FamilyRevocationReason::SessionEnded`] the first time a dead family is
//! presented.
//!
//! # Organization scoping
//!
//! A refresh token is looked up by its hash alone — the token IS the
//! credential, its holder does not name an organization, and the hash is
//! globally unique. That lookup is the one unscoped read here; everything a
//! token grants comes from its family's `org_id`, never from the request.

use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::client::ScopeSet;
use crate::session::{SessionLife, SessionRule};

/// Every refresh token starts with this and an underscore.
pub const REFRESH_TOKEN_PREFIX: &str = "wsr";

/// A fresh refresh token from the OS CSPRNG. Shown to the client once;
/// storage only ever sees [`hash_refresh_token`] of it.
pub fn generate_refresh_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{REFRESH_TOKEN_PREFIX}_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// What storage keeps for `token`: its SHA-256, as hex.
pub fn hash_refresh_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `raw` has the shape of a refresh token (routing only — a
/// revocation endpoint uses it to pick which store to ask first).
pub fn looks_like_refresh_token(raw: &str) -> bool {
    raw.strip_prefix(REFRESH_TOKEN_PREFIX)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|rest| rest.len() == 43)
}

/// Why a family was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyRevocationReason {
    /// An already-used token of the family was presented again.
    ReuseDetected,
    /// The session the family came from ended.
    SessionEnded,
    /// The user is no longer an active member of the family's organization.
    MembershipEnded,
    /// Explicitly revoked (RFC 7009 revocation, sign-out).
    Revoked,
}

impl FamilyRevocationReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FamilyRevocationReason::ReuseDetected => "reuse_detected",
            FamilyRevocationReason::SessionEnded => "session_ended",
            FamilyRevocationReason::MembershipEnded => "membership_ended",
            FamilyRevocationReason::Revoked => "revoked",
        }
    }

    /// Unknown values read back as [`Self::Revoked`]: the family is revoked
    /// either way, and the reason is informational.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "reuse_detected" => FamilyRevocationReason::ReuseDetected,
            "session_ended" => FamilyRevocationReason::SessionEnded,
            "membership_ended" => FamilyRevocationReason::MembershipEnded,
            _ => FamilyRevocationReason::Revoked,
        }
    }
}

/// What an authorization-code grant established, carried by its refresh
/// family so a refresh can reissue the same ID token claims (OpenID Connect
/// Core §12.2) and keep the token's audience.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantContext {
    /// Every granted scope token (OpenID Connect scopes included), sorted.
    pub scopes: Vec<String>,
    /// RFC 8707 resources the access tokens are for.
    pub resources: Vec<String>,
    pub auth_time: Option<DateTime<Utc>>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub nonce: Option<String>,
    /// Whether ID tokens are issued (the grant was an OpenID Connect one).
    pub openid: bool,
    /// The session's public reference (the ID token's `sid`).
    pub sid: Option<String>,
    /// The `claims` request of the authorization.
    pub claims: Option<serde_json::Value>,
    /// RFC 9396: the authorization details granted (enriched), which every
    /// access token of the family carries.
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    /// Client scopes a token exchange limited this family to. Absent on a
    /// sign-in, so a refresh still applies the client's default scopes.
    /// Present on a family started by token exchange: a refresh applies
    /// these and no other client scope.
    #[serde(default)]
    pub issued: Option<Vec<String>>,
    /// The agent the user delegated this grant to (a CIBA request an agent
    /// made): its access tokens name the agent in `act` and `agent_id`.
    #[serde(default)]
    pub agent_id: Option<Uuid>,
    /// Notes of the sign-in that protocol mappers read (`client_id`,
    /// `clientHost`, `clientAddress`). Empty when the grant recorded none.
    #[serde(default)]
    pub notes: BTreeMap<String, String>,
    /// Whether this family was started by a downscoped token exchange, so
    /// refreshed access tokens preserve the `downscoped` restriction.
    #[serde(default)]
    pub downscoped: bool,
    /// Upper bound on the member role this family may exercise (set by token
    /// exchange so refreshing cannot exceed the exchanged token's role).
    #[serde(default)]
    pub role_ceiling: Option<crate::role::Role>,
}

/// One sign-in's chain of refresh tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshFamily {
    pub family_id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    /// The server-side session this family was issued from. Never sent to a
    /// client (it is the session cookie's value).
    pub session_id: Uuid,
    /// The client the family was issued to:
    /// [`crate::token::FIRST_PARTY_CLIENT_ID`] for a session's own pair, an
    /// OAuth client id for the authorization-code grant. Every refresh must
    /// come from this client (RFC 6749 §10.4).
    pub client_id: String,
    /// Offline access (OpenID Connect Core §11): the family does not end
    /// with its session.
    pub offline: bool,
    /// Set for families from the authorization-code grant.
    pub context: Option<GrantContext>,
    pub scopes: ScopeSet,
    pub created_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<FamilyRevocationReason>,
}

/// One refresh token of a family, as stored (never the token itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub family_id: Uuid,
    /// 1 for the token issued with the family, +1 per rotation.
    pub generation: i32,
    pub created_at: DateTime<Utc>,
    /// When it was last renewed without rotation; else `created_at`.
    pub renewed_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

/// How long refresh tokens live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshPolicy {
    pub idle_timeout: Duration,
    pub absolute_lifetime: Duration,
}

impl Default for RefreshPolicy {
    /// 14 days idle, 30 days absolute.
    fn default() -> Self {
        RefreshPolicy {
            idle_timeout: Duration::days(14),
            absolute_lifetime: Duration::days(30),
        }
    }
}

/// What is in force now for the refresh tokens of a client in an
/// organization, and for the sessions they are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshRule {
    pub policy: RefreshPolicy,
    pub session: SessionRule,
}

impl RefreshRule {
    /// When `family` ends, however much it is refreshed.
    pub fn family_ends_at(&self, family: &RefreshFamily) -> DateTime<Utc> {
        let longest = family.created_at + self.policy.absolute_lifetime;
        family.absolute_expires_at.min(longest)
    }

    /// When `token` stops being usable for lack of use.
    pub fn token_ends_at(
        &self,
        family: &RefreshFamily,
        token: &RefreshTokenRecord,
    ) -> DateTime<Utc> {
        token
            .idle_expires_at
            .min(token.renewed_at + self.policy.idle_timeout)
            .min(self.family_ends_at(family))
    }
}

/// A new family's absolute expiry: `now + absolute_lifetime`, but never
/// past the session it comes from — a refresh token must not outlive the
/// sign-in that produced it.
pub fn family_absolute_expiry(
    now: DateTime<Utc>,
    policy: RefreshPolicy,
    session_expires_at: DateTime<Utc>,
) -> DateTime<Utc> {
    (now + policy.absolute_lifetime).min(session_expires_at)
}

/// When a token issued at `now` in a family expiring at `absolute` stops
/// being usable for lack of use.
pub fn next_idle_expiry(
    now: DateTime<Utc>,
    idle_timeout: Duration,
    absolute: DateTime<Utc>,
) -> DateTime<Utc> {
    (now + idle_timeout).min(absolute)
}

/// Why a presented refresh token was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshRejection {
    /// The family was already revoked.
    FamilyRevoked,
    /// The token was already used: revoke the family.
    ReuseDetected,
    /// The family reached its absolute expiry.
    FamilyExpired,
    /// This token went unused past its idle timeout.
    IdleExpired,
    /// The family's session is no longer active: revoke the family.
    SessionEnded,
}

impl RefreshRejection {
    /// Whether this rejection must also revoke the family, and why.
    pub fn revokes_family(self) -> Option<FamilyRevocationReason> {
        match self {
            RefreshRejection::ReuseDetected => Some(FamilyRevocationReason::ReuseDetected),
            RefreshRejection::SessionEnded => Some(FamilyRevocationReason::SessionEnded),
            _ => None,
        }
    }
}

/// What to do with a presented refresh token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshDecision {
    /// Mark it used and issue the next generation, which expires (idle) at
    /// `next_idle_expires_at`.
    Rotate {
        next_idle_expires_at: DateTime<Utc>,
    },
    Reject(RefreshRejection),
}

/// Decide what a presented token gets, from the rows a store just read.
/// Zero I/O. Order matters and is part of the contract:
///
/// 1. an already-revoked family refuses everything;
/// 2. an already-used token is reuse — checked BEFORE expiry, so a replay
///    of an old token still burns the family even when the family would
///    have been refused for expiry anyway (a replay is evidence of theft
///    whatever the clock says);
/// 3. a dead session ends the family;
/// 4. absolute, then idle, expiry.
pub fn evaluate_refresh(
    family: &RefreshFamily,
    token: &RefreshTokenRecord,
    session: Option<&SessionLife>,
    rule: &RefreshRule,
    now: DateTime<Utc>,
) -> RefreshDecision {
    if family.revoked_at.is_some() {
        return RefreshDecision::Reject(RefreshRejection::FamilyRevoked);
    }
    if token.used_at.is_some() {
        return RefreshDecision::Reject(RefreshRejection::ReuseDetected);
    }
    if !family.offline && !session_lasts(session, &rule.session, now) {
        return RefreshDecision::Reject(RefreshRejection::SessionEnded);
    }
    let ends_at = rule.family_ends_at(family);
    if now >= ends_at {
        return RefreshDecision::Reject(RefreshRejection::FamilyExpired);
    }
    if now >= rule.token_ends_at(family, token) {
        return RefreshDecision::Reject(RefreshRejection::IdleExpired);
    }
    RefreshDecision::Rotate {
        next_idle_expires_at: next_idle_expiry(now, rule.policy.idle_timeout, ends_at),
    }
}

fn session_lasts(session: Option<&SessionLife>, rule: &SessionRule, now: DateTime<Utc>) -> bool {
    session.is_some_and(|session| session.is_active(rule, now))
}

/// Whether a stored token would currently be accepted — what an
/// introspection response's `active` is for a refresh token. Same rules as
/// [`evaluate_refresh`], without deciding anything.
pub fn is_refresh_token_active(
    family: &RefreshFamily,
    token: &RefreshTokenRecord,
    session: Option<&SessionLife>,
    rule: &RefreshRule,
    now: DateTime<Utc>,
) -> bool {
    matches!(
        evaluate_refresh(family, token, session, rule, now),
        RefreshDecision::Rotate { .. }
    )
}

/// Whether access tokens carrying this family's id as `sid` are still
/// honored by the issuer: the family is not revoked, not past the absolute
/// expiry it was given, and its session is active. A shorter lifetime set
/// since for offline access applies when it is next refreshed; until then an
/// access token has its own, short, expiry.
pub fn is_family_live(status: &FamilyStatus, rule: &SessionRule, now: DateTime<Utc>) -> bool {
    let family = &status.family;
    family.revoked_at.is_none()
        && (family.offline || session_lasts(status.session.as_ref(), rule, now))
        && now < family.absolute_expires_at
}

/// A family to create.
#[derive(Clone, Debug)]
pub struct NewRefreshFamily {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub scopes: ScopeSet,
    pub absolute_expires_at: DateTime<Utc>,
    /// See [`RefreshFamily::client_id`].
    pub client_id: String,
    pub offline: bool,
    pub context: Option<GrantContext>,
}

/// The outcome of [`RefreshTokenStore::exchange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshExchange {
    /// The presented token was rotated; the new token (whose hash the
    /// caller passed in) is valid until `next_idle_expires_at`.
    Rotated {
        family: RefreshFamily,
        generation: i32,
        next_idle_expires_at: DateTime<Utc>,
    },
    /// No token with that hash exists.
    Unknown,
    /// Refused. If [`RefreshRejection::revokes_family`] says so, the store
    /// has ALREADY revoked the family in the same transaction.
    Rejected {
        family: RefreshFamily,
        rejection: RefreshRejection,
    },
}

/// A family and its session — what the issuer needs to decide whether to
/// keep honoring an access token of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyStatus {
    pub family: RefreshFamily,
    /// `None`: the session is gone.
    pub session: Option<SessionLife>,
}

/// What a host implements to keep refresh-token families in its own
/// storage.
#[async_trait]
pub trait RefreshTokenStore: Send + Sync {
    /// Create a family and its generation-1 token (`first_token_hash`, from
    /// [`hash_refresh_token`]), expiring (idle) at `first_idle_expires_at`.
    async fn create_family(
        &self,
        new: NewRefreshFamily,
        first_token_hash: &str,
        first_idle_expires_at: DateTime<Utc>,
    ) -> Result<RefreshFamily, Error>;

    /// The refresh grant, atomically: find the token by
    /// `presented_hash`, lock it, evaluate [`evaluate_refresh`] (with the
    /// family's session read in the same transaction, and judged with the
    /// token by `rule`), and either mark it used and insert
    /// `next_hash` as the next generation, or apply the rejection —
    /// revoking the whole family when [`RefreshRejection::revokes_family`]
    /// says to. Two concurrent exchanges of the same token must serialize:
    /// exactly one rotates, the other sees reuse.
    async fn exchange(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error>;

    /// [`Self::exchange`] without rotation (FAPI 2.0 §5.3.2.1-9 forbids
    /// rotating refresh tokens): the same evaluation, in the same
    /// transaction, but an accepted token stays the current one — its idle
    /// expiry moves forward instead — and the result reports it as
    /// [`RefreshExchange::Rotated`] with its own generation. A token already
    /// rotated out by an earlier exchange is still reuse.
    async fn renew(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error>;

    /// A token's family and record, and the session — for introspection. `None` when no token has that hash.
    async fn inspect(
        &self,
        token_hash: &str,
    ) -> Result<Option<(FamilyStatus, RefreshTokenRecord)>, Error>;

    /// A family and its session. `None` when unknown.
    async fn family_status(&self, family_id: Uuid) -> Result<Option<FamilyStatus>, Error>;

    /// Revoke a family (idempotent: an already-revoked family keeps its
    /// first `revoked_at`/reason). Returns whether this call revoked it.
    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<bool, Error>;

    /// Revoke every live family issued from `session_id`. Returns how many.
    async fn revoke_families_for_session(
        &self,
        session_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<u64, Error>;
}

/// Revoked access tokens, by `jti`, until they would have expired anyway.
///
/// Only the ISSUER consults this (its own middleware and its introspection
/// endpoint); a resource server verifying tokens offline against the JWKS
/// cannot, and lives with up to one access-token lifetime of staleness —
/// which is why access tokens are short-lived.
#[async_trait]
pub trait AccessTokenDenylist: Send + Sync {
    /// Deny `jti` of `org_id` until `expires_at` (the token's own `exp`).
    /// Idempotent.
    async fn deny(&self, jti: Uuid, org_id: Uuid, expires_at: DateTime<Utc>) -> Result<(), Error>;

    async fn is_denied(&self, jti: Uuid) -> Result<bool, Error>;

    /// Drop entries whose token has expired by `now`. Returns how many.
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: fapi2-sp-5.4.1-f
    // req: rfc6750-5.2-a
    #[test]
    fn refresh_tokens_are_256_random_bits_stored_only_as_a_hash() {
        let tokens: std::collections::HashSet<String> =
            (0..2000).map(|_| generate_refresh_token()).collect();
        assert_eq!(tokens.len(), 2000, "no collision among 2000 draws");
        for token in tokens.iter().take(20) {
            assert!(looks_like_refresh_token(token));
            let random = token.strip_prefix("wsr_").unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(random).unwrap().len(), 32);
            let stored = hash_refresh_token(token);
            assert_eq!(stored.len(), 64);
            assert!(!stored.contains(random));
        }
    }

    fn family(now: DateTime<Utc>) -> RefreshFamily {
        RefreshFamily {
            family_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            client_id: crate::token::FIRST_PARTY_CLIENT_ID.to_string(),
            offline: false,
            context: None,
            scopes: ScopeSet::parse(&["read"]).unwrap(),
            created_at: now,
            absolute_expires_at: now + Duration::days(30),
            revoked_at: None,
            revoked_reason: None,
        }
    }

    fn token(now: DateTime<Utc>) -> RefreshTokenRecord {
        RefreshTokenRecord {
            family_id: Uuid::nil(),
            generation: 1,
            created_at: now,
            renewed_at: now,
            idle_expires_at: now + Duration::days(14),
            used_at: None,
        }
    }

    const IDLE: Duration = Duration::days(14);

    fn rule() -> RefreshRule {
        RefreshRule {
            policy: RefreshPolicy {
                idle_timeout: IDLE,
                absolute_lifetime: Duration::days(30),
            },
            session: SessionRule::every(crate::session::SessionLimits::lasting(Duration::days(90))),
        }
    }

    fn evaluate_refresh(
        family: &RefreshFamily,
        token: &RefreshTokenRecord,
        session_active: bool,
        now: DateTime<Utc>,
        _idle: Duration,
    ) -> RefreshDecision {
        let session = session(session_active, now);
        super::evaluate_refresh(family, token, session.as_ref(), &rule(), now)
    }

    fn session(active: bool, now: DateTime<Utc>) -> Option<SessionLife> {
        active.then_some(SessionLife {
            created_at: now,
            last_seen_at: now,
            expires_at: now + Duration::days(90),
            idle_expires_at: None,
            revoked_at: None,
            remember_me: false,
        })
    }

    fn is_family_live(family: &RefreshFamily, session_active: bool, now: DateTime<Utc>) -> bool {
        let status = FamilyStatus {
            family: family.clone(),
            session: session(session_active, family.created_at),
        };
        super::is_family_live(&status, &rule().session, now)
    }

    #[test]
    fn a_limit_shortened_since_applies_to_what_was_issued_before() {
        let now = Utc::now();
        let day = Duration::days(1);
        let (mut old, mut record) = (family(now - day * 5), token(now - day * 5));
        old.offline = true;
        let judged = |fam: &RefreshFamily, token: &RefreshTokenRecord, idle, max| {
            let mut rule = rule();
            rule.policy.idle_timeout = day * idle;
            rule.policy.absolute_lifetime = day * max;
            super::evaluate_refresh(fam, token, None, &rule, now)
        };
        let rejected = RefreshDecision::Reject;
        assert_eq!(
            judged(&old, &record, 14, 6),
            RefreshDecision::Rotate {
                next_idle_expires_at: old.created_at + day * 6
            }
        );
        let expired = rejected(RefreshRejection::FamilyExpired);
        assert_eq!(judged(&old, &record, 14, 5), expired);
        let idle = rejected(RefreshRejection::IdleExpired);
        assert_eq!(judged(&old, &record, 5, 30), idle);
        // A renewed token counts from its renewal.
        record.renewed_at = now - day;
        assert!(matches!(
            judged(&old, &record, 5, 30),
            RefreshDecision::Rotate { .. }
        ));
        // A longer one does not bring anything back.
        old.absolute_expires_at = now;
        assert_eq!(judged(&old, &record, 14, 3000), expired);
    }

    #[test]
    fn a_fresh_token_rotates_with_an_idle_expiry_capped_by_the_family() {
        let now = Utc::now();
        let mut fam = family(now);
        assert_eq!(
            evaluate_refresh(&fam, &token(now), true, now, IDLE),
            RefreshDecision::Rotate {
                next_idle_expires_at: now + IDLE
            }
        );
        fam.absolute_expires_at = now + Duration::days(3);
        assert_eq!(
            evaluate_refresh(&fam, &token(now), true, now, IDLE),
            RefreshDecision::Rotate {
                next_idle_expires_at: now + Duration::days(3)
            }
        );
    }

    // req: rfc9700-4.14.2-c, rfc9700-2.2.2-a
    #[test]
    fn a_used_token_is_reuse_and_revokes_the_family() {
        let now = Utc::now();
        let mut used = token(now);
        used.used_at = Some(now - Duration::minutes(1));
        let decision = evaluate_refresh(&family(now), &used, true, now, IDLE);
        assert_eq!(
            decision,
            RefreshDecision::Reject(RefreshRejection::ReuseDetected)
        );
        assert_eq!(
            RefreshRejection::ReuseDetected.revokes_family(),
            Some(FamilyRevocationReason::ReuseDetected)
        );
    }

    #[test]
    fn reuse_is_detected_even_after_the_family_expired() {
        // A replay is evidence of theft whatever the clock says.
        let now = Utc::now();
        let mut fam = family(now - Duration::days(40));
        fam.absolute_expires_at = now - Duration::days(10);
        let mut used = token(now - Duration::days(40));
        used.used_at = Some(now - Duration::days(39));
        assert_eq!(
            evaluate_refresh(&fam, &used, true, now, IDLE),
            RefreshDecision::Reject(RefreshRejection::ReuseDetected)
        );
    }

    #[test]
    fn a_revoked_family_refuses_everything_without_re_revoking() {
        let now = Utc::now();
        let mut fam = family(now);
        fam.revoked_at = Some(now);
        let mut used = token(now);
        used.used_at = Some(now);
        for record in [token(now), used] {
            let decision = evaluate_refresh(&fam, &record, true, now, IDLE);
            assert_eq!(
                decision,
                RefreshDecision::Reject(RefreshRejection::FamilyRevoked)
            );
        }
        assert_eq!(RefreshRejection::FamilyRevoked.revokes_family(), None);
    }

    // req: oidc-core-11-c
    #[test]
    fn an_offline_family_outlives_its_session_and_an_online_one_does_not() {
        let now = Utc::now();
        let mut offline = family(now);
        offline.offline = true;
        assert!(matches!(
            evaluate_refresh(&offline, &token(now), false, now, IDLE),
            RefreshDecision::Rotate { .. }
        ));
        assert!(is_family_live(&offline, false, now));
        assert!(!is_family_live(&family(now), false, now));
        offline.revoked_at = Some(now);
        assert!(!is_family_live(&offline, false, now));
    }

    #[test]
    fn a_dead_session_ends_the_family() {
        let now = Utc::now();
        assert_eq!(
            evaluate_refresh(&family(now), &token(now), false, now, IDLE),
            RefreshDecision::Reject(RefreshRejection::SessionEnded)
        );
        assert_eq!(
            RefreshRejection::SessionEnded.revokes_family(),
            Some(FamilyRevocationReason::SessionEnded)
        );
    }

    // req: rfc9700-4.14.2-f
    #[test]
    fn absolute_and_idle_expiry_are_both_enforced_but_do_not_revoke() {
        let now = Utc::now();
        let mut fam = family(now);
        fam.absolute_expires_at = now;
        assert_eq!(
            evaluate_refresh(&fam, &token(now), true, now, IDLE),
            RefreshDecision::Reject(RefreshRejection::FamilyExpired)
        );
        let mut idle = token(now);
        idle.idle_expires_at = now - Duration::seconds(1);
        assert_eq!(
            evaluate_refresh(&family(now), &idle, true, now, IDLE),
            RefreshDecision::Reject(RefreshRejection::IdleExpired)
        );
        assert_eq!(RefreshRejection::FamilyExpired.revokes_family(), None);
        assert_eq!(RefreshRejection::IdleExpired.revokes_family(), None);
    }

    #[test]
    fn a_family_never_outlives_its_session() {
        let now = Utc::now();
        let policy = RefreshPolicy::default();
        assert_eq!(
            family_absolute_expiry(now, policy, now + Duration::days(7)),
            now + Duration::days(7)
        );
        assert_eq!(
            family_absolute_expiry(now, policy, now + Duration::days(90)),
            now + Duration::days(30)
        );
    }

    #[test]
    fn liveness_follows_revocation_session_and_expiry() {
        let now = Utc::now();
        let fam = family(now);
        assert!(is_family_live(&fam, true, now));
        assert!(!is_family_live(&fam, false, now));
        assert!(!is_family_live(&fam, true, fam.absolute_expires_at));
        let mut revoked = fam.clone();
        revoked.revoked_at = Some(now);
        assert!(!is_family_live(&revoked, true, now));
        let session = session(true, now);
        assert!(is_refresh_token_active(
            &fam,
            &token(now),
            session.as_ref(),
            &rule(),
            now
        ));
    }

    // req: oauth-2.1-4.3-e, rfc6749-10.4-g
    #[test]
    fn tokens_are_prefixed_random_and_hashed_deterministically() {
        let a = generate_refresh_token();
        let b = generate_refresh_token();
        assert_ne!(a, b);
        assert!(looks_like_refresh_token(&a));
        assert!(!looks_like_refresh_token("wsk_abc"));
        assert_eq!(hash_refresh_token(&a), hash_refresh_token(&a));
        assert_ne!(hash_refresh_token(&a), hash_refresh_token(&b));
        assert_eq!(hash_refresh_token(&a).len(), 64);
        assert!(!hash_refresh_token(&a).contains(&a));
    }

    #[test]
    fn revocation_reasons_round_trip_and_unknown_reads_as_revoked() {
        for reason in [
            FamilyRevocationReason::ReuseDetected,
            FamilyRevocationReason::SessionEnded,
            FamilyRevocationReason::MembershipEnded,
            FamilyRevocationReason::Revoked,
        ] {
            assert_eq!(FamilyRevocationReason::parse(reason.as_str()), reason);
        }
        assert_eq!(
            FamilyRevocationReason::parse("whatever"),
            FamilyRevocationReason::Revoked
        );
    }
}
