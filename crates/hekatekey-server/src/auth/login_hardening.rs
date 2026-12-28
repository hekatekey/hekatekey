//! Brute-force protection and the security audit trail for the sign-in
//! routes: per-account lockout, a per-source rate limit that fails closed,
//! the client address those two need, and one place that writes audit
//! events.
//!
//! The rules live in `hekatekey-identity` (`lockout`, `rate_limit`, `audit`)
//! and the storage in `hekatekey-postgres`; this module decides how
//! an HTTP request maps onto them and what a caller is told.
//!
//! **What a caller is told.** A locked account answers exactly like a wrong
//! password and exactly like an unknown email — same status, same body, and
//! the same Argon2 cost, because the password is checked whether or not the
//! account is locked (see [`check_password`]). Anything else would turn the
//! lockout into an oracle for which emails have accounts. The per-source
//! limit, by contrast, is about the caller and not about any account, so it
//! answers honestly: 429 with `Retry-After`.
//!
//! **Where the client address comes from:** [`super::client_ip`] — the TCP
//! peer, unless it is one of the deployment's own proxies
//! ([`LoginHardeningConfig::trusted_proxies`], empty by default).
//!
//! **Configuration** is a plain [`LoginHardeningConfig`], built from the
//! settings documents in the database (see [`crate::settings`]); rate limit
//! and trusted proxies are deployment-wide, the MFA challenge lifetime may be
//! overridden per organization, and an organization may have a lockout of its
//! own, which counts apart (see [`counts`]).

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::{AuditEventType, AuditStore, NewAuditEvent};
use hekatekey_identity::lockout::{
    is_locked, Cleared, FailedFactor, LockoutKey, LockoutPolicy, LockoutStore,
};
use hekatekey_identity::mfa::MfaStore;
use hekatekey_identity::mfa_challenge::DEFAULT_MFA_CHALLENGE_TTL_SECS;
use hekatekey_identity::org_store::User;
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy, RateLimitStore};
use hekatekey_identity::storage::{MfaChallengeStorage, Storage};
use hekatekey_identity::webauthn::WebAuthnStore;
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard};
use uuid::Uuid;

use super::client_ip::{client_ip, TrustedProxies};
use super::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

/// Every this many rate-limit hits, expired counters and challenges are
/// swept in the background. Correctness never depends on it.
const PURGE_EVERY_N_HITS: u64 = 500;

/// How many accounts have their credentials checked at the same time, at
/// most; two that share a turn only wait for each other.
const TURNS: usize = 4096;
/// The same for each organization with directories.
const DIRECTORY_TURNS: u64 = 64;

type DirectoryTurns = HashMap<(Uuid, u64), Arc<Mutex<()>>>;

/// The one message every failed sign-in gets, whatever the reason.
pub(crate) const WRONG_CREDENTIALS: &str = "wrong email or password";

/// Settings for this module. Every field has a sensible [`Default`]; the
/// running values come from [`crate::settings`].
#[derive(Debug, Clone)]
pub struct LoginHardeningConfig {
    /// When an account locks and for how long (5 failures within 30
    /// minutes lock it for 15, by default). `None`: never.
    pub lockout: Option<LockoutPolicy>,
    /// Per client address, per endpoint (30 requests per 5 minutes by
    /// default).
    pub rate_limit: RateLimitPolicy,
    /// The deployment's own reverse proxies, whose forwarded header is
    /// believed (empty by default: the TCP peer, always).
    pub trusted_proxies: TrustedProxies,
    /// How long a sign-in waits for its second factor (5 minutes).
    pub mfa_challenge_ttl: Duration,
    /// The name an authenticator app shows above the account.
    pub totp_issuer: String,
}

impl Default for LoginHardeningConfig {
    fn default() -> Self {
        LoginHardeningConfig {
            lockout: Some(LockoutPolicy::default()),
            rate_limit: RateLimitPolicy {
                max_requests: 30,
                window: Duration::seconds(300),
            },
            trusted_proxies: TrustedProxies::default(),
            mfa_challenge_ttl: Duration::seconds(DEFAULT_MFA_CHALLENGE_TTL_SECS),
            totp_issuer: "Hekatekey".to_string(),
        }
    }
}

/// The stores this module and the MFA routes use.
pub struct LoginHardening {
    pub(crate) lockouts: Arc<dyn LockoutStore>,
    pub(crate) rate_limits: Arc<dyn RateLimitStore>,
    pub(crate) audit: Arc<dyn AuditStore>,
    pub(crate) mfa: Arc<dyn MfaStore>,
    pub(crate) challenges: Arc<dyn MfaChallengeStorage>,
    pub(crate) webauthn: Arc<dyn WebAuthnStore>,
    hits: AtomicU64,
    /// See [`turn`].
    turns: Box<[Mutex<()>]>,
    /// See [`turn_at_directory`].
    directory_turns: std::sync::Mutex<DirectoryTurns>,
}

impl LoginHardening {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        LoginHardening {
            lockouts: storage.lockouts.clone(),
            rate_limits: storage.rate_limits.clone(),
            audit: storage.audit.clone(),
            mfa: storage.mfa.clone(),
            challenges: storage.mfa_challenges.clone(),
            webauthn: storage.webauthn.clone(),
            hits: AtomicU64::new(0),
            turns: (0..TURNS).map(|_| Mutex::new(())).collect(),
            directory_turns: std::sync::Mutex::default(),
        }
    }
}

// ── client address ───────────────────────────────────────────────────────

/// The rate-limit bucket for an address: IPv4 as is, IPv6 by its /64 — a
/// single IPv6 subscriber is routinely handed a whole /64, so counting
/// per address would give one attacker 2^64 separate allowances.
pub fn rate_limit_bucket(ip: Option<IpAddr>) -> String {
    match ip.map(|ip| ip.to_canonical()) {
        None => "unknown".to_string(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// Where a request came from: the client address (per
/// [`super::client_ip::client_ip`]) and its `User-Agent`, for rate limits
/// and audit events. `ip` is `None` only when the server was not started
/// with connect info (`into_make_service_with_connect_info`); rate limits
/// then share one bucket.
#[derive(Debug, Clone, Default)]
pub struct ClientContext {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

impl ClientContext {
    /// That of a request with `headers` on a connection from `peer`.
    pub(crate) async fn at(
        state: &HekatekeyState,
        peer: SocketAddr,
        headers: &HeaderMap,
    ) -> Result<Self, ApiError> {
        let settings = state.global_settings().await?;
        Ok(ClientContext {
            ip: Some(client_ip(
                peer,
                headers,
                &settings.hardening.trusted_proxies,
            )),
            user_agent: user_agent(headers),
        })
    }

    pub(crate) fn ip_string(&self) -> Option<String> {
        self.ip.map(|ip| ip.to_canonical().to_string())
    }

    /// Start an audit event carrying this request's address and agent.
    pub(crate) fn event(&self, event_type: AuditEventType) -> NewAuditEvent {
        NewAuditEvent::new(event_type)
            .ip(self.ip_string())
            .user_agent(self.user_agent.clone())
    }
}

impl FromRequestParts<HekatekeyState> for ClientContext {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &HekatekeyState,
    ) -> Result<Self, ApiError> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(peer)| *peer);
        match peer {
            Some(peer) => ClientContext::at(state, peer, &parts.headers).await,
            None => Ok(ClientContext {
                ip: None,
                user_agent: user_agent(&parts.headers),
            }),
        }
    }
}

fn user_agent(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::USER_AGENT)?;
    value.to_str().ok().map(str::to_string)
}

// ── rate limit ───────────────────────────────────────────────────────────

/// Count this request against `scope` for the client's address and refuse
/// it when over the limit — or when the count could not be taken at all.
///
/// **Fails closed.** A store error answers 503 and is logged; it never lets
/// the request through. See `hekatekey_identity::rate_limit`'s module doc
/// comment for why.
///
/// `Some` is the finished refusal (429 with `Retry-After` and
/// `X-RateLimit-*`, or 503), for the handler to return as is; `None` lets
/// the request proceed.
pub(crate) async fn enforce_rate_limit(
    auth: &HekatekeyState,
    scope: &'static str,
    client: &ClientContext,
) -> Option<Response> {
    let policy = match auth.global_settings().await {
        Ok(settings) => settings.hardening.rate_limit,
        Err(rejection) => return Some(rejection.into_response()),
    };
    enforce_rate_limit_with(auth, scope, client, policy).await
}

/// [`enforce_rate_limit`] with the `oauthRateLimit` policy — for the token,
/// introspection and revocation endpoints (RFC 7009 §5, RFC 6749 §10.10:
/// the same denial-of-service countermeasures on each).
pub(crate) async fn enforce_oauth_rate_limit(
    auth: &HekatekeyState,
    scope: &'static str,
    client: &ClientContext,
) -> Option<Response> {
    let policy = match auth.global_settings().await {
        Ok(settings) => settings.oauth_rate_limit,
        Err(rejection) => return Some(rejection.into_response()),
    };
    enforce_rate_limit_with(auth, scope, client, policy).await
}

/// [`enforce_rate_limit`] with its own `policy` — for a limit of a
/// feature's own (the device page's user-code attempts).
pub(crate) async fn enforce_rate_limit_policy(
    auth: &HekatekeyState,
    scope: &'static str,
    client: &ClientContext,
    policy: RateLimitPolicy,
) -> Option<Response> {
    enforce_rate_limit_with(auth, scope, client, policy).await
}

async fn enforce_rate_limit_with(
    auth: &HekatekeyState,
    scope: &'static str,
    client: &ClientContext,
    policy: RateLimitPolicy,
) -> Option<Response> {
    if client.ip.is_none() {
        tracing::warn!(
            scope,
            "no client address for a rate-limited route; every such request shares one bucket \
             (serve with into_make_service_with_connect_info)"
        );
    }
    let bucket = rate_limit_bucket(client.ip);
    let refused = count_request(auth, scope, &bucket, client, policy).await;
    refused.err().map(IntoResponse::into_response)
}

/// A request over a limit.
pub(crate) struct OverLimit {
    /// 429, or 503 when it could not be counted.
    pub status: StatusCode,
    pub message: &'static str,
    /// `Retry-After` and, when counted, `X-RateLimit-*`.
    pub headers: HeaderMap,
}

impl IntoResponse for OverLimit {
    fn into_response(self) -> Response {
        let body = ErrorResponse {
            error: self.message.to_string(),
            code: None,
        };
        let mut response = (self.status, Json(body)).into_response();
        response.headers_mut().extend(self.headers);
        response
    }
}

/// Count one request in `bucket` of `scope`, whatever that names. As
/// [`enforce_rate_limit`], for a limit that is not of an address.
pub(crate) async fn count_request(
    auth: &HekatekeyState,
    scope: &'static str,
    bucket: &str,
    client: &ClientContext,
    policy: RateLimitPolicy,
) -> Result<(), OverLimit> {
    let hardening = &auth.hardening;
    let key = format!("{scope}:{bucket}");
    maybe_purge(hardening);
    let decision = match check_rate_limit(hardening.rate_limits.as_ref(), &key, &policy, Utc::now())
        .await
    {
        Ok(decision) => decision,
        Err(e) => {
            tracing::error!(error = %e, scope, "rate limiter unavailable; refusing the request");
            return Err(OverLimit {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: "sign-in is temporarily unavailable; try again shortly",
                headers: HeaderMap::from_iter([(
                    header::RETRY_AFTER,
                    HeaderValue::from_static("5"),
                )]),
            });
        }
    };
    if decision.allowed {
        return Ok(());
    }
    // One audit row per source per window (the first refusal), not one per
    // refused request: a flood must not become a flood of audit writes.
    if decision.count == policy.max_requests.saturating_add(1) {
        record(
            auth,
            client
                .event(AuditEventType::RateLimited)
                .metadata(serde_json::json!({ "scope": scope, "limit": decision.limit })),
        )
        .await;
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::RETRY_AFTER,
        HeaderValue::from(decision.retry_after_secs),
    );
    headers.insert("x-ratelimit-limit", HeaderValue::from(decision.limit));
    headers.insert(
        "x-ratelimit-remaining",
        HeaderValue::from(decision.remaining),
    );
    headers.insert(
        "x-ratelimit-reset",
        HeaderValue::from(decision.reset_at.timestamp()),
    );
    Err(OverLimit {
        status: StatusCode::TOO_MANY_REQUESTS,
        message: "too many requests; try again later",
        headers,
    })
}

fn maybe_purge(hardening: &LoginHardening) {
    if hardening.hits.fetch_add(1, Ordering::Relaxed) % PURGE_EVERY_N_HITS != PURGE_EVERY_N_HITS - 1
    {
        return;
    }
    let rate_limits = hardening.rate_limits.clone();
    let challenges = hardening.challenges.clone();
    let webauthn = hardening.webauthn.clone();
    tokio::spawn(async move {
        let now = Utc::now();
        if let Err(e) = rate_limits.purge_expired(now).await {
            tracing::warn!(error = %e, "purging expired rate-limit counters");
        }
        if let Err(e) = challenges.purge_expired(now - Duration::hours(1)).await {
            tracing::warn!(error = %e, "purging expired MFA challenges");
        }
        if let Err(e) = webauthn
            .purge_expired_challenges(now - Duration::hours(1))
            .await
        {
            tracing::warn!(error = %e, "purging expired WebAuthn challenges");
        }
    });
}

// ── audit ────────────────────────────────────────────────────────────────

/// Write one audit event. A failed write is logged at error level and does
/// not fail the request: refusing sign-ins because the audit table is
/// unwritable would make an audit outage a sign-in outage, and the
/// structured log line still carries the event.
pub(crate) async fn record(auth: &HekatekeyState, event: NewAuditEvent) {
    let event_type = event.event_type.as_str();
    if let Err(e) = auth.hardening.audit.record(event).await {
        tracing::error!(error = %e, event_type, "could not write an audit event");
    }
}

/// Record that `user` did something to an organization (`org_id`), to an
/// account (`target`) or to the deployment (neither).
pub(crate) async fn record_action(
    auth: &HekatekeyState,
    client: &ClientContext,
    user: &super::CurrentUser,
    event_type: AuditEventType,
    org_id: Option<Uuid>,
    target: Option<Uuid>,
    metadata: serde_json::Value,
) {
    let event = client
        .event(event_type)
        .maybe_org(org_id)
        .actor_user(user.user_id)
        .maybe_target_user(target)
        .metadata(metadata);
    record(auth, event).await;
}

// ── lockout ──────────────────────────────────────────────────────────────

/// The failed attempts a sign-in of `user_id` at `org_id` is held to: those
/// at the organization, when its settings have a lockout of their own, and
/// the account's in the whole deployment, unless it belongs to that
/// organization alone. A sign-in that names no organization of the account's
/// is at the only one there is, or at none.
async fn counts(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
) -> Result<Vec<(LockoutKey, LockoutPolicy)>, ApiError> {
    let organizations = auth.orgs.list_organizations_for_user(user_id).await;
    let organizations =
        organizations.map_err(|e| internal_error("listing a user's organizations", e))?;
    let only = match organizations.as_slice() {
        [only] => Some(only.org_id),
        _ => None,
    };
    let at = org_id
        .filter(|org_id| organizations.iter().any(|org| org.org_id == *org_id))
        .or(only);
    let own = match at {
        Some(org_id) => auth.org_settings(org_id).await?.brute_force.clone(),
        None => None,
    };
    let everywhere = own.is_none() || only.is_none();
    let mut counts = Vec::new();
    if let (Some(org_id), Some(policy)) = (at, own.and_then(|own| own.policy())) {
        counts.push((LockoutKey::organization(user_id, org_id), policy));
    }
    if everywhere {
        let policy = auth.global_settings().await?.hardening.lockout;
        counts.extend(policy.map(|policy| (LockoutKey::deployment(user_id), policy)));
    }
    Ok(counts)
}

/// The lockout of whoever belongs to `org_id` alone.
pub(crate) async fn policy_at(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<Option<LockoutPolicy>, ApiError> {
    match &auth.org_settings(org_id).await?.brute_force {
        Some(own) => Ok(own.policy()),
        None => Ok(auth.global_settings().await?.hardening.lockout),
    }
}

/// Wait for the other checks of the same account's credentials (`who`: its
/// id, or the name nobody has) in this process, and keep the next ones
/// waiting while the answer lives. Without it, requests at the same time
/// would all be checked before the first one is counted. Another instance
/// may be checking one more each.
pub(crate) async fn turn(auth: &HekatekeyState, who: impl Hash) -> MutexGuard<'_, ()> {
    let turns = &auth.hardening.turns;
    let mut hasher = DefaultHasher::new();
    who.hash(&mut hasher);
    turns[(hasher.finish() % turns.len() as u64) as usize]
        .lock()
        .await
}

/// [`turn`] for a password that `org_id`'s directories check. Apart from the
/// others, so that a slow directory keeps only its own organization waiting.
pub(crate) async fn turn_at_directory(
    auth: &HekatekeyState,
    org_id: Uuid,
    who: impl Hash,
) -> OwnedMutexGuard<()> {
    let mut hasher = DefaultHasher::new();
    who.hash(&mut hasher);
    let key = (org_id, hasher.finish() % DIRECTORY_TURNS);
    let turn = {
        let turns = &auth.hardening.directory_turns;
        let mut turns = turns.lock().unwrap_or_else(PoisonError::into_inner);
        turns.entry(key).or_default().clone()
    };
    turn.lock_owned().await
}

/// Count a failed credential check (password or second factor) against
/// `user_id` at `org_id`, and record `locked_out` when this one locked it.
/// Errors are logged, not returned: the caller is already answering "no".
pub(crate) async fn record_credential_failure(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    factor: FailedFactor,
    client: &ClientContext,
) {
    let counts = counts(auth, user_id, org_id).await.unwrap_or_else(|_| {
        tracing::warn!(
            "settings unavailable; counting the failure under the default lockout policy"
        );
        vec![(LockoutKey::deployment(user_id), LockoutPolicy::default())]
    });
    for (key, policy) in counts {
        let lockouts = &auth.hardening.lockouts;
        let counted = lockouts.record_failed_attempt(key, &policy, factor, Utc::now());
        match counted.await {
            Ok(outcome) if outcome.newly_locked => {
                tracing::warn!(%user_id, org_id = ?key.org_id, "account locked after repeated failed sign-in attempts");
                record(
                    auth,
                    client
                        .event(AuditEventType::LockedOut)
                        .maybe_org(key.org_id.or(org_id))
                        .target_user(user_id)
                        .metadata(serde_json::json!({
                            "attempts": outcome.state.failed_attempts,
                            "lockedUntil": outcome.state.locked_until,
                            "permanent": outcome.state.permanent,
                        })),
                )
                .await;
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, %user_id, "could not count a failed sign-in"),
        }
    }
}

/// Whether `user_id` is locked right now for a sign-in at `org_id`. A store
/// error is an error (500), not "unlocked".
pub(crate) async fn is_account_locked(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
) -> Result<bool, ApiError> {
    has_lock(auth, user_id, org_id, Locks::Any).await
}

/// Which locks refuse a sign-in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Locks {
    Any,
    /// Those only an administrator ends, not the ones that pass.
    Permanent,
}

async fn has_lock(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    locks: Locks,
) -> Result<bool, ApiError> {
    for (key, _) in counts(auth, user_id, org_id).await? {
        let state = auth.hardening.lockouts.get_lockout_state(key).await;
        let state = state.map_err(|e| internal_error("reading the account lockout", e))?;
        if state.permanent || (locks == Locks::Any && is_locked(&state, Utc::now())) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `user_id` is locked for the sign-in that starts in an organization
/// they are joining: `org_id`, or a new one. The locks are the ones that hold
/// for a member of it, what they left there before included, not those of the
/// organizations they come from. Recorded as [`is_locked_at`] does.
pub(crate) async fn is_locked_on_joining(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    client: &ClientContext,
) -> Result<bool, ApiError> {
    let mut keys = Vec::new();
    if auth.global_settings().await?.hardening.lockout.is_some() {
        keys.push(LockoutKey::deployment(user_id));
    }
    if let Some(org_id) = org_id {
        let settings = auth.org_settings(org_id).await?;
        if settings
            .brute_force
            .as_ref()
            .is_some_and(|own| own.policy().is_some())
        {
            keys.push(LockoutKey::organization(user_id, org_id));
        }
    }
    for key in keys {
        let state = auth.hardening.lockouts.get_lockout_state(key).await;
        let state = state.map_err(|e| internal_error("reading the account lockout", e))?;
        if state.permanent || is_locked(&state, Utc::now()) {
            record_locked(auth, user_id, org_id, client).await;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Record that a lock refused a sign-in whose credentials were right.
async fn record_locked(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    client: &ClientContext,
) {
    let event = client
        .event(AuditEventType::LoginFailed)
        .maybe_org(org_id)
        .target_user(user_id)
        .metadata(serde_json::json!({ "reason": "locked", "credentialsMatched": true }));
    record(auth, event).await;
}

/// End what a forgotten password locked, everywhere, once its owner set
/// another. A permanent lock is an administrator's to end, and wrong second
/// factors still count.
pub(crate) async fn clear_after_reset(auth: &HekatekeyState, user_id: Uuid) {
    let lockouts = &auth.hardening.lockouts;
    if let Err(e) = lockouts.clear_password_failures(user_id).await {
        tracing::warn!(error = %e, %user_id, "could not clear failed sign-in attempts");
    }
}

/// Forget failed attempts after a completed sign-in at `org_id`. Logged, not
/// returned: the user has proven who they are, and a stale counter only
/// costs them.
pub(crate) async fn clear_failures(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
    what: Cleared,
) {
    let failed = |e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, %user_id, "could not clear failed sign-in attempts");
    };
    let counts = match counts(auth, user_id, org_id).await {
        Ok(counts) => counts,
        Err(e) => return failed(&e.message()),
    };
    for (key, _) in counts {
        if let Err(e) = auth.hardening.lockouts.clear(key, what).await {
            failed(&e);
        }
    }
}

pub(crate) fn wrong_credentials() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, WRONG_CREDENTIALS.to_string())
}

/// The password half of a sign-in, with the lockout applied. `Some(user)`
/// only when the password is right AND the account is not locked; every
/// failure is `None` and the caller answers [`wrong_credentials`]. `known` is
/// whose `name` was typed (see `super::sign_in_name`), if anyone's; `org_id`
/// where, if the sign-in is at one organization.
///
/// Constant work with respect to what failed: the lockout is read whether or
/// not the name is anyone's (an unknown one reads the nil id's state, which
/// never exists), and the password is checked — one Argon2 verification,
/// against a dummy hash for an unknown name — whether or not the account is
/// locked. The only extra work on
/// the known-account path is the failure write, a single-row upsert that is
/// small against the Argon2 cost.
pub(crate) async fn check_password(
    auth: &HekatekeyState,
    name: &str,
    known: Option<User>,
    org_id: Option<Uuid>,
    password: &str,
    client: &ClientContext,
) -> Result<Option<User>, ApiError> {
    let known_id = known.as_ref().map(|user| user.user_id);
    let _turn = match known_id {
        Some(user_id) => turn(auth, user_id).await,
        None => turn(auth, name.trim().to_lowercase()).await,
    };
    let locked = is_account_locked(auth, known_id.unwrap_or(Uuid::nil()), org_id).await?;

    // The password of a member of a directory is only tried where their
    // organization is known (`crate::ldap::sign_in`).
    let elsewhere = match &auth.storage.directories {
        Some(store) => store
            .organization_of(known_id.unwrap_or(Uuid::nil()))
            .await
            .map_err(|e| internal_error("reading where a password is kept", e))?
            .is_some(),
        None => false,
    };
    let known = known.filter(|_| !elsewhere);
    let verified =
        super::argon2_pool::authenticate_password(&auth.credentials, known, password).await;

    match (verified, locked) {
        (Some(user), false) => Ok(Some(user)),
        (verified, true) => {
            record(
                auth,
                client
                    .event(AuditEventType::LoginFailed)
                    .maybe_target_user(known_id)
                    .metadata(serde_json::json!({
                        "reason": "locked",
                        "credentialsMatched": verified.is_some(),
                    })),
            )
            .await;
            Ok(None)
        }
        (None, false) => {
            if let Some(user_id) = known_id {
                record_credential_failure(auth, user_id, org_id, FailedFactor::Password, client)
                    .await;
            }
            record(
                auth,
                client
                    .event(AuditEventType::LoginFailed)
                    .maybe_target_user(known_id)
                    .metadata(serde_json::json!({
                        "reason": if known_id.is_some() { "invalid_password" } else { "unknown_account" },
                    })),
            )
            .await;
            Ok(None)
        }
    }
}

/// Whether `user_id`, whose credentials were right, is locked at the
/// organization the sign-in turned out to be at. Recorded as any refusal of a
/// locked account.
pub(crate) async fn is_locked_at(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    client: &ClientContext,
) -> Result<bool, ApiError> {
    is_held_at(auth, user_id, org_id, Locks::Any, client).await
}

/// [`is_locked_at`], by `locks` alone.
pub(crate) async fn is_held_at(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    locks: Locks,
    client: &ClientContext,
) -> Result<bool, ApiError> {
    let locked = has_lock(auth, user_id, Some(org_id), locks).await?;
    if locked {
        record_locked(auth, user_id, Some(org_id), client).await;
    }
    Ok(locked)
}

/// Record a completed sign-in: clears the failures it makes up for and writes
/// `login_succeeded`. `method` is `password`, `totp`, `backup_code` or
/// `passkey`; only a right second factor clears the wrong ones.
pub(crate) async fn record_sign_in(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    client: &ClientContext,
    method: &'static str,
) {
    let what = match method {
        "totp" | "backup_code" => Cleared::Everything,
        _ => Cleared::Password,
    };
    clear_failures(auth, user_id, Some(org_id), what).await;
    record(
        auth,
        client
            .event(AuditEventType::LoginSucceeded)
            .org(org_id)
            .actor_user(user_id)
            .metadata(serde_json::json!({ "method": method })),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ipv6_is_bucketed_by_its_64_and_mapped_ipv4_by_the_ipv4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(rate_limit_bucket(Some(a)), rate_limit_bucket(Some(b)));
        assert_ne!(rate_limit_bucket(Some(a)), rate_limit_bucket(Some(c)));
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped());
        assert_eq!(rate_limit_bucket(Some(mapped)), "203.0.113.7");
        assert_eq!(rate_limit_bucket(None), "unknown");
        assert_eq!(
            rate_limit_bucket(Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            "0:0:0:0::/64"
        );
    }

    #[test]
    fn defaults_match_the_documented_policy() {
        let config = LoginHardeningConfig::default();
        assert_eq!(config.lockout, Some(LockoutPolicy::default()));
        assert_eq!(config.rate_limit.max_requests, 30);
        assert_eq!(config.rate_limit.window, Duration::seconds(300));
        assert!(
            config.trusted_proxies.is_empty(),
            "the peer, unless told otherwise"
        );
        assert_eq!(config.mfa_challenge_ttl, Duration::minutes(5));
        assert_eq!(config.totp_issuer, "Hekatekey");
    }
}
