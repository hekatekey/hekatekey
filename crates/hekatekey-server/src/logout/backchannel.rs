//! Back-Channel Logout 1.0: telling RPs, server to server, that a session
//! they signed in through has ended.
//!
//! The worker ([`run_once`], started by [`spawn`]) does, in each pass:
//!
//! 1. **Notice ended sessions.** Every (session, RP) pair recorded when the
//!    RP got a code in that session is looked at once its session is
//!    revoked or deleted — whichever path ended it (RP-initiated logout,
//!    sign-out, an administrator, a disabled or deleted account, a password
//!    reset, SCIM deactivation, a suspended organization). An RP with a
//!    `backchannel_logout_uri` gets a logout request queued, in the same
//!    transaction that marks the pair handled
//!    (`PgLogoutStore::end_grant`), so it is queued exactly once.
//! 2. **Send due requests** (only while unsealed: Logout Tokens are signed
//!    with the ID-token keys). Each is an HTTP `POST` of
//!    `logout_token=<JWT>` as `application/x-www-form-urlencoded` to the
//!    registered URI, query included (§2.5). The Logout Token is signed at
//!    each attempt (so a retry is not sent expired) with the same `jti`. The
//!    endpoint is chosen by the RP, so the HTTP client is the guarded one
//!    of `crate::outbound` (https with a verified certificate, no
//!    redirects, no special-use address unless the operator
//!    allowed the host).
//! 3. **Retry** only what may succeed later — no answer, 5xx, 429 — with
//!    exponential backoff (`hekatekey_identity::ssf::delivery::retry_delay`)
//!    up to `logout.backchannel.maxAttempts`; a 400 (the RP's logout
//!    failed) or any other answer is final (§2.5, §2.8).
//! 4. **Tell SAML Service Providers** ([`crate::saml::logout`]), under the
//!    same rules.
//! 5. Once an hour, prune what is finished.
//!
//! Several instances may run the worker at once: grants are handled by an
//! atomic update and requests are leased.

use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use chrono::{Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::logout::{
    classify_backchannel_response, BackchannelOutcome, LogoutSubject, LogoutTokenClaims,
    LOGOUT_TOKEN_TYP,
};
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::ssf::delivery::retry_delay;
use hekatekey_identity::storage::BackchannelLogout;

use super::settings::LogoutSettings;
use crate::outbound::{Outbound, OutboundError};
use crate::state::HekatekeyState;

/// The longest the worker sleeps between passes.
pub const TICK: StdDuration = StdDuration::from_secs(2);
/// Ended grants and requests handled per batch.
const BATCH: u32 = 100;
/// How often housekeeping runs, and how long finished rows are kept.
const PRUNE_EVERY: StdDuration = StdDuration::from_secs(3600);
const KEEP_FOR: Duration = Duration::days(7);
/// Most of an RP's response read.
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

/// What one pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Ended (session, RP) pairs handled.
    pub ended: u32,
    /// Logout requests queued for them.
    pub queued: u32,
    /// Logout requests the RPs accepted.
    pub delivered: u32,
    /// Attempts that failed (retried later or given up).
    pub failures: u32,
}

/// The HTTP client for logout endpoints.
pub struct BackchannelClient {
    outbound: Arc<Outbound>,
    timeout: StdDuration,
}

impl BackchannelClient {
    pub fn new(outbound: Arc<Outbound>, timeout: StdDuration) -> Self {
        BackchannelClient { outbound, timeout }
    }

    /// POST `logout_token` to `uri`. Never errors: every failure is an
    /// outcome.
    pub async fn send(&self, uri: &str, logout_token: &str) -> BackchannelOutcome {
        match self.post_form(uri, "logout_token", logout_token).await {
            Ok((status, _)) => classify_backchannel_response(status),
            Err(outcome) => outcome,
        }
    }

    /// POST `value` as form field `name`. The answer's status and the
    /// beginning of its body, or why there was none.
    pub(crate) async fn post_form(
        &self,
        uri: &str,
        name: &str,
        value: &str,
    ) -> Result<(u16, Vec<u8>), BackchannelOutcome> {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair(name, value)
            .finish();
        self.post(uri, "application/x-www-form-urlencoded", None, body)
            .await
    }

    /// POST a SOAP 1.1 envelope with a SAML message (SAML Bindings §3.2.3).
    pub(crate) async fn post_soap(
        &self,
        uri: &str,
        envelope: String,
    ) -> Result<(u16, Vec<u8>), BackchannelOutcome> {
        const ACTION: &str = "http://www.oasis-open.org/committees/security";
        self.post(uri, "text/xml; charset=utf-8", Some(ACTION), envelope)
            .await
    }

    async fn post(
        &self,
        uri: &str,
        content_type: &str,
        soap_action: Option<&str>,
        body: String,
    ) -> Result<(u16, Vec<u8>), BackchannelOutcome> {
        let exchange = async {
            let mut response = self
                .outbound
                .send(reqwest::Method::POST, uri, |request| {
                    let request = request
                        .header(reqwest::header::CONTENT_TYPE, content_type)
                        .body(body);
                    match soap_action {
                        Some(action) => request.header("SOAPAction", action),
                        None => request,
                    }
                })
                .await?;
            let status = response.status().as_u16();
            // Read (a bounded part of) the body so the connection completes.
            let mut read = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                read.extend_from_slice(&chunk);
                if read.len() >= MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Ok::<_, OutboundError>((status, read))
        };
        let retry = |reason| Err(BackchannelOutcome::Retry { reason });
        match tokio::time::timeout(self.timeout, exchange).await {
            Err(_) => retry("timed out".into()),
            Ok(Err(e @ OutboundError::NotHttps)) => Err(BackchannelOutcome::Rejected {
                reason: e.to_string(),
            }),
            Ok(Err(e)) => retry(e.to_string()),
            Ok(Ok(answer)) => Ok(answer),
        }
    }
}

/// Handle ended (session, RP) pairs: queue back-channel logouts.
pub async fn notice_ended_sessions(state: &HekatekeyState) -> Result<(u32, u32), Error> {
    let store = &state.logout.store;
    let (mut ended, mut queued) = (0, 0);
    loop {
        let grants = store.ended_grants(BATCH).await?;
        let count = grants.len();
        for grant in grants {
            let uri =
                match crate::clients::lookup_client_even_disabled(state, &grant.client_id).await {
                    Ok(client) => client.metadata.backchannel_logout_uri.clone(),
                    Err(_) => None,
                };
            if store.end_grant(&grant, uri.as_deref()).await? {
                ended += 1;
                if uri.is_some() {
                    queued += 1;
                }
            }
        }
        if count < BATCH as usize {
            return Ok((ended, queued));
        }
    }
}

/// Sign the Logout Token for `logout` (each attempt signs anew; the `jti`
/// stays the logout's id), with the issuer and the client id of the ID token
/// the RP got: those of the realm it signed in under, if any. `Ok(None)` when
/// the RP no longer exists.
pub async fn logout_token(
    state: &HekatekeyState,
    settings: &LogoutSettings,
    issuer: &str,
    logout: &BackchannelLogout,
) -> Result<Option<String>, Error> {
    let Some(name) = &logout.realm else {
        return signed_logout_token(state, settings, issuer, logout).await;
    };
    let (realm, issuer) = crate::keycloak::Realm::load(state, name, logout.org_id)
        .await
        .map_err(|e| Error::Internal(format!("settings: {e:?}")))?
        .ok_or_else(|| Error::Internal("the realm has no issuer".into()))?;
    crate::keycloak::scoped(realm, signed_logout_token(state, settings, &issuer, logout)).await
}

async fn signed_logout_token(
    state: &HekatekeyState,
    settings: &LogoutSettings,
    issuer: &str,
    logout: &BackchannelLogout,
) -> Result<Option<String>, Error> {
    let Ok(client) = crate::clients::lookup_client_even_disabled(state, &logout.client_id).await
    else {
        return Ok(None);
    };
    let subjects = state.oauth.subject_resolver().await?;
    // §2.6: signed like the RP's ID tokens. ML-DSA-65 or ML-DSA-87 only.
    let registered = client
        .metadata
        .id_token_signed_response_alg
        .as_deref()
        .and_then(SigningAlgorithm::parse);
    let effective = state
        .org_settings(client.org_id.unwrap_or(logout.org_id))
        .await
        .map_err(|e| Error::Internal(format!("settings: {e:?}")))?;
    let alg = if effective.tokens.pqc_only {
        match registered {
            Some(alg) if alg.is_post_quantum() => alg,
            _ => effective.tokens.response_signing_algorithm,
        }
    } else if crate::fapi::profile_for_org(state, &client, Some(logout.org_id))
        .await
        .map_err(|e| Error::Internal(format!("FAPI profile: {e:?}")))?
        .is_fapi()
    {
        crate::fapi::fapi_signing_algorithm(registered)
    } else {
        registered.unwrap_or(effective.tokens.response_signing_algorithm)
    };
    let mut claims = LogoutTokenClaims::new(
        &LogoutSubject {
            issuer: issuer.to_string(),
            client_id: crate::keycloak::client_ids::published(&client.client_id).await?,
            subject: subjects.subject_for(&client, logout.user_id),
            sid: session_ref(logout.session_id).to_string(),
            jti: logout.logout_id,
        },
        Utc::now(),
        settings.logout_token_ttl,
    );
    // Keycloak includes sid unless the client set this attribute to false.
    // sub stays, so the token still names the person.
    if client.metadata.backchannel_logout_session_required == Some(false) {
        claims.sid = None;
    }
    if client.metadata.backchannel_logout_revoke_offline_tokens == Some(true) {
        // Keycloak puts this on the Logout Token. It does not revoke
        // offline families here; that stays the deployment policy.
        claims.events.insert(
            "revoke_offline_access".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    if crate::keycloak::current().is_some() {
        claims.typ = Some("Logout".into());
    }
    state
        .tokens
        .sign(alg, Some(LOGOUT_TOKEN_TYP), &claims)
        .await
        .map(Some)
}

/// Send one queued request. `Ok(true)` when the RP accepted it.
async fn deliver(
    state: &HekatekeyState,
    client: &BackchannelClient,
    settings: &LogoutSettings,
    issuer: &str,
    logout: BackchannelLogout,
) -> Result<bool, Error> {
    let store = &state.logout.store;
    let Some(token) = logout_token(state, settings, issuer, &logout).await? else {
        store
            .backchannel_failed(logout.logout_id, None, "the client no longer exists")
            .await?;
        return Ok(false);
    };
    let attempt = u32::try_from(logout.attempts).unwrap_or(0) + 1;
    match client.send(&logout.uri, &token).await {
        BackchannelOutcome::Delivered => {
            store.backchannel_delivered(logout.logout_id).await?;
            tracing::debug!(client_id = %logout.client_id, logout_id = %logout.logout_id,
                "back-channel logout delivered");
            Ok(true)
        }
        BackchannelOutcome::Retry { reason } if attempt < settings.backchannel_max_attempts => {
            // §2.5: back off, so a struggling RP is not overwhelmed.
            let delay = retry_delay(attempt, None, jitter());
            tracing::info!(client_id = %logout.client_id, attempt, %reason,
                "back-channel logout failed; will retry");
            store
                .backchannel_failed(logout.logout_id, Some(delay), &reason)
                .await?;
            Ok(false)
        }
        BackchannelOutcome::Retry { reason } | BackchannelOutcome::Rejected { reason } => {
            tracing::warn!(client_id = %logout.client_id, attempt, %reason,
                "back-channel logout given up");
            store
                .backchannel_failed(logout.logout_id, None, &reason)
                .await?;
            Ok(false)
        }
    }
}

/// A fraction in `[0, 1)` for retry jitter; needs no cryptographic quality.
pub(crate) fn jitter() -> f64 {
    f64::from(Utc::now().timestamp_subsec_nanos() % 1000) / 1000.0
}

/// One pass. See the module doc comment.
pub async fn run_once(state: &HekatekeyState) -> Result<PassReport, Error> {
    let settings = state
        .settings
        .snapshot()
        .await
        .map_err(|e| Error::Internal(format!("loading settings: {e}")))?
        .global();
    let mut report = PassReport::default();
    let (ended, queued) = notice_ended_sessions(state).await?;
    report.ended = ended;
    report.queued = queued;

    let logout_settings = settings.logout.clone();
    let sealed = state.is_sealed();
    if let Some(issuer) = settings.issuer.clone().filter(|_| !sealed) {
        let client = Arc::new(BackchannelClient::new(
            state.outbound.clone(),
            logout_settings.backchannel_timeout,
        ));
        let lease = Duration::from_std(logout_settings.backchannel_timeout)
            .unwrap_or(Duration::seconds(5))
            + Duration::seconds(30);
        loop {
            let claimed = state.logout.store.claim_backchannel(BATCH, lease).await?;
            let count = claimed.len();
            let mut tasks = tokio::task::JoinSet::new();
            for logout in claimed {
                let (state, client, settings, issuer) = (
                    state.clone(),
                    client.clone(),
                    logout_settings.clone(),
                    issuer.clone(),
                );
                tasks.spawn(
                    async move { deliver(&state, &client, &settings, &issuer, logout).await },
                );
            }
            while let Some(result) = tasks.join_next().await {
                match result {
                    Ok(Ok(true)) => report.delivered += 1,
                    Ok(Ok(false)) => report.failures += 1,
                    Ok(Err(e)) => {
                        tracing::error!(error = %e, "back-channel logout bookkeeping failed")
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "back-channel logout task failed")
                    }
                }
            }
            if count < BATCH as usize {
                break;
            }
        }
    }
    if !sealed {
        // Its assertions named their own issuer.
        let client = Arc::new(BackchannelClient::new(
            state.outbound.clone(),
            logout_settings.backchannel_timeout,
        ));
        let (delivered, failures) =
            crate::saml::logout::deliver_ended(state, &client, &logout_settings).await?;
        report.delivered += delivered;
        report.failures += failures;
    }

    let prune_due = {
        let mut last = state.logout.last_prune.lock().expect("prune lock");
        let due = last.is_none_or(|at| at.elapsed() >= PRUNE_EVERY);
        if due {
            *last = Some(Instant::now());
        }
        due
    };
    if prune_due {
        let before = Utc::now() - KEEP_FOR;
        let pruned = state.logout.store.prune(before).await?
            + state.saml.store.prune_participants(before).await?;
        // Of sign-ins through identity providers: nothing reads these rows
        // once they expired.
        let now = Utc::now();
        let expired = state.saml.store.purge_expired_requests(now).await?
            + state.storage.broker_states.purge_expired(now).await?;
        tracing::debug!(pruned, expired, "session housekeeping");
    }
    Ok(report)
}

/// Run passes forever: after every wake-up (a session ended in this
/// process) and at least every [`TICK`] (sessions ended by another
/// instance, retries coming due).
pub fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    spawn_with_shutdown(state, std::future::pending())
}

/// Run back-channel logout delivery passes until `shutdown` resolves.
pub fn spawn_with_shutdown<F>(state: HekatekeyState, shutdown: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let state = Arc::new(state);
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            if let Err(e) = run_once(&state).await {
                tracing::error!(error = %e, "back-channel logout pass failed");
            }
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("back-channel logout worker shutting down");
                    break;
                }
                _ = state.logout.wake.notified() => {}
                _ = tokio::time::sleep(TICK) => {}
            }
        }
    })
}
