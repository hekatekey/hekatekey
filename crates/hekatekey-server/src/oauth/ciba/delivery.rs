use super::*;
use chrono::DateTime;
use hekatekey_identity::backchannel::BackchannelDelivery;
use hekatekey_identity::cimd::CimdError;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::Role;
use tracing::Instrument;

use crate::auth::required_actions::{outstanding, NOT_SET_UP};

/// Maximum interval between background CIBA delivery passes.
pub const CIBA_DELIVERY_TICK: StdDuration = StdDuration::from_secs(2);
/// Maximum due ping/push deliveries claimed per batch.
const CIBA_DELIVERY_BATCH: u32 = 100;
/// Maximum attempts before a transient delivery failure is marked failed.
const CIBA_MAX_DELIVERY_ATTEMPTS: u32 = 8;
/// Initial exponential backoff delay (seconds) after a transient failure.
const CIBA_BASE_BACKOFF_SECS: i64 = 2;
/// Maximum exponential backoff delay (seconds) between retries.
const CIBA_MAX_BACKOFF_SECS: i64 = 60;
/// Upper bound of `ciba.notification.timeoutMs` (30s in `grant_settings`),
/// ensuring leases always cover the maximum allowed notification timeout.
const CIBA_MAX_NOTIFICATION_TIMEOUT_SECS: i64 = 30;
/// Extra safety margin (seconds) added to the HTTP timeout for worker leases.
const CIBA_LEASE_MARGIN_SECS: i64 = 30;

/// What one pass of the CIBA notification delivery worker did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CibaDeliveryReport {
    /// Callbacks accepted by the client (`2xx`).
    pub delivered: u32,
    /// Callbacks that hit a transient error and were scheduled for retry.
    pub retried: u32,
    /// Callbacks permanently refused, expired, or out of retry attempts.
    pub failed: u32,
}

// ── deciding ─────────────────────────────────────────────────────────────

/// Whether `session` satisfies what `request` asks of the approver's
/// authentication: the right user, and a second factor when its
/// `acr_values` ask for one and the user has one; and whether it can start the
/// session of the approval, which `signed_in` stands for. Nobody
/// decides before doing what the organization demands: signing in again asks
/// for it. Nor by a session of another organization while their account is
/// locked in this one.
pub(super) async fn session_fits(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    session: &BrowserSession,
    signed_in: &SignedIn,
) -> Result<bool, ApiError> {
    if session.user_id != request.user_id || crate::auth::federated::is_impersonated(&session.amr) {
        return Ok(false);
    }
    let asked = outstanding(state, request.org_id, request.user_id, &session.amr).await?;
    if !asked.is_empty() {
        return Ok(false);
    }
    if session.org_id != request.org_id
        && (crate::auth::federated::is_restricted(&session.amr)
            || login_hardening::is_account_locked(state, request.user_id, Some(request.org_id))
                .await?)
    {
        return Ok(false);
    }
    if session.amr.iter().any(|m| m == "pwd")
        && crate::auth::new_password::expired(state, request.org_id, session.user_id).await?
    {
        return Ok(false);
    }
    let known_acrs: Vec<_> = request
        .parameters
        .acr_values
        .iter()
        .filter_map(|value| acr_level(value))
        .collect();
    let wants_two_factor = !known_acrs.is_empty()
        && known_acrs
            .iter()
            .all(|&level| level >= acr_level(ACR_TWO_FACTOR).unwrap_or(usize::MAX));
    if wants_two_factor && !session.amr.iter().any(|m| m == "mfa") {
        let enrolled = state
            .hardening
            .mfa
            .is_totp_enabled(session.user_id)
            .await
            .map_err(|e| crate::internal_error("reading MFA status", e))?;
        if enrolled {
            return Ok(false);
        }
    }
    signed_in
        .is_usable(state, request.user_id, request.org_id)
        .await
}

/// The scopes of `request` a user whose role is now `role` is asked for, and
/// can approve: what the role, or the agent asking, lost since the client
/// asked is left out.
async fn scopes_within(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    role: Option<Role>,
    agent: Option<&hekatekey_identity::agent::Agent>,
) -> Result<Vec<String>, ApiError> {
    let scopes = within_role(state, request.org_id, role, &request.parameters.scopes).await?;
    if request.agent_id.is_none() {
        return Ok(scopes);
    }
    within_live_agent(state, request.org_id, agent, scopes).await
}

/// [`scopes_within`] the role the user has now.
pub(super) async fn scopes_now(
    state: &HekatekeyState,
    request: &BackchannelRequest,
) -> Result<Vec<String>, ApiError> {
    let role = member_in_good_standing(state, request.org_id, request.user_id).await?;
    let agent = match request.agent_id {
        Some(agent_id) => live_agent(state, request.org_id, agent_id).await?,
        None => None,
    };
    scopes_within(state, request, role, agent.as_ref()).await
}

/// How a decision was made, for the audit log.
#[derive(Clone, Copy)]
pub(super) enum Channel<'a> {
    /// The approval page, with the [`shown`] its form sent back.
    Page(&'a str),
    Inbox,
}

/// What the approval page of `request` shows with `scopes`, for its form to
/// send back: a digest that is good for this request and these scopes only.
pub(super) fn shown(request: &BackchannelRequest, scopes: &[String]) -> String {
    interaction::sha256_hex(&format!("{} {}", request.csrf, scopes.join(" ")))
}

impl Channel<'_> {
    fn as_str(self) -> &'static str {
        match self {
            Channel::Page(_) => "approval_page",
            Channel::Inbox => "inbox",
        }
    }
}

/// What a decision came to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Decided {
    Approved,
    Denied,
    /// The request was no longer open (decided already, or expired).
    Closed,
    /// Not decided: the page approved shows other scopes than an approval is
    /// for now.
    Changed,
}

/// Approve or decline `request` as `session`'s user.
pub(super) async fn decide(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    request: &BackchannelRequest,
    session: &BrowserSession,
    signed_in: &SignedIn,
    approve: bool,
    channel: Channel<'_>,
) -> Result<Decided, ApiError> {
    let now = Utc::now();
    let client = crate::clients::lookup_client(state, &request.client_id, None)
        .await
        .ok();
    let agent = match request.agent_id {
        Some(agent_id) => live_agent(state, request.org_id, agent_id).await?,
        None => None,
    };
    let role = member_in_good_standing(state, request.org_id, request.user_id).await?;
    let scopes = scopes_within(state, request, role, agent.as_ref()).await?;
    let still_allowed = role.is_some()
        && client.is_some()
        && (request.agent_id.is_none()
            || agent
                .as_ref()
                .is_some_and(|a| a.may_act_for_user(request.user_id, true)));
    let metadata = |outcome: &str| {
        json!({
            "grant": GRANT_CIBA,
            "clientId": request.client_id,
            "agentId": request.agent_id,
            "approvalId": request.approval_id,
            "scope": scopes.join(" "),
            "bindingMessage": request.parameters.binding_message,
            "authorizationDetails": request.parameters.authorization_details,
            "channel": channel.as_str(),
            "outcome": outcome,
        })
    };
    if !approve || !still_allowed {
        if !state
            .provider
            .backchannel
            .deny(request.approval_id, now)
            .await
            .map_err(|e| crate::internal_error("declining a request", e))?
        {
            return Ok(Decided::Closed);
        }
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::AuthorizationDenied)
                .org(request.org_id)
                .actor_user(request.user_id)
                .metadata(metadata(if approve {
                    "no_longer_allowed"
                } else {
                    "declined"
                })),
        )
        .await;
        deliver_now(state, request, client_ctx.clone());
        return Ok(Decided::Denied);
    }
    if matches!(channel, Channel::Page(seen) if seen != shown(request, &scopes)) {
        return Ok(Decided::Changed);
    }
    let settings = state.org_settings(request.org_id).await?;
    let details = request
        .parameters
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| Value::Array(settings.grants.details.enrich(entries)));
    let (user_id, org_id) = (request.user_id, request.org_id);
    let grant_session =
        crate::auth::routes::start_session(state, user_id, org_id, client_ctx, signed_in).await?;
    let grant = ApprovedGrant {
        user_id: request.user_id,
        org_id: request.org_id,
        session_id: grant_session.session_id,
        scopes: scopes.clone(),
        resources: request.parameters.resources.clone(),
        auth_time: session.auth_time,
        acr: Some(acr_for(&session.amr).to_string()),
        amr: session.amr.clone(),
        authorization_details: details,
        agent_id: request.agent_id,
    };
    if !state
        .provider
        .backchannel
        .approve(request.approval_id, &grant, now)
        .await
        .map_err(|e| crate::internal_error("approving a request", e))?
    {
        let _ = state
            .sessions
            .revoke_session(grant_session.session_id)
            .await;
        return Ok(Decided::Closed);
    }
    super::super::device::grant_session_established(
        state,
        request.user_id,
        request.org_id,
        grant_session.session_id,
        &session.amr,
    )
    .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationGranted)
            .org(request.org_id)
            .actor_user(request.user_id)
            .metadata(metadata("approved")),
    )
    .await;
    deliver_now(state, request, client_ctx.clone());
    Ok(Decided::Approved)
}

// ── durable ping/push delivery ───────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum DeliveryClassification {
    Delivered,
    Retry(String),
    Permanent(String),
}

fn classify_send_result(result: Result<u16, NotificationSendError>) -> DeliveryClassification {
    match result {
        Ok(status) if (200..300).contains(&status) => DeliveryClassification::Delivered,
        Ok(status) if status == 408 || status == 429 || status >= 500 => {
            DeliveryClassification::Retry(format!("client returned HTTP {status}"))
        }
        Ok(status) => {
            DeliveryClassification::Permanent(format!("client refused with HTTP {status}"))
        }
        Err(NotificationSendError::Permanent(err)) => DeliveryClassification::Permanent(err),
        Err(NotificationSendError::Transient(err)) => DeliveryClassification::Retry(err),
    }
}

fn backoff_delay(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(6);
    let secs = CIBA_BASE_BACKOFF_SECS
        .saturating_mul(1_i64 << shift)
        .min(CIBA_MAX_BACKOFF_SECS);
    Duration::seconds(secs)
}

fn can_retry(attempt: u32, now: DateTime<Utc>, expires_at: DateTime<Utc>) -> bool {
    attempt < CIBA_MAX_DELIVERY_ATTEMPTS && now + backoff_delay(attempt) < expires_at
}

async fn delivery_lease(state: &HekatekeyState) -> Duration {
    // `ciba.notification.timeoutMs` is global-only (capped at 30 s in settings);
    // flooring at the schema ceiling guarantees the lease never expires mid-send.
    let timeout = state
        .global_settings()
        .await
        .map(|s| s.grants.ciba_notification_timeout)
        .unwrap_or(StdDuration::from_secs(
            CIBA_MAX_NOTIFICATION_TIMEOUT_SECS as u64,
        ));
    let bounded = Duration::from_std(timeout)
        .unwrap_or(Duration::seconds(CIBA_MAX_NOTIFICATION_TIMEOUT_SECS))
        .max(Duration::seconds(CIBA_MAX_NOTIFICATION_TIMEOUT_SECS));
    bounded + Duration::seconds(CIBA_LEASE_MARGIN_SECS)
}

/// Attempt one immediate leased delivery for `request` carrying the caller's
/// `client_ctx` (IP and user agent for audit events) without waking the
/// background worker into racing for the same lease. If the immediate claim
/// itself hits a store error, the worker is woken to pick it up.
pub(super) fn deliver_now(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    client_ctx: ClientContext,
) {
    if !request.delivery_mode.notifies() {
        return;
    }
    let state = state.clone();
    let approval_id = request.approval_id;
    let callback_span = tracing::info_span!(
        "ciba.deliver_callback",
        %approval_id,
    );
    tokio::spawn(
        async move {
            let lease = delivery_lease(&state).await;
            match state
                .provider
                .backchannel
                .claim_pending_deliveries(1, Utc::now(), lease, Some(approval_id))
                .await
            {
                Ok(items) => {
                    for item in items {
                        if let Err(e) = deliver_one(&state, item, &client_ctx).await {
                            tracing::warn!(
                                %approval_id,
                                error = %e,
                                "CIBA immediate delivery bookkeeping failed"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        %approval_id,
                        error = %e,
                        "CIBA immediate delivery claim failed; worker will retry"
                    );
                    state.provider.notifiers.wake.notify_one();
                }
            }
        }
        .instrument(callback_span),
    );
}

enum DeliveryOutcome {
    Delivered,
    Retried,
    Failed,
}

struct MintedPush {
    body: Value,
    family_id: Uuid,
    access_token_jti: Option<Uuid>,
    access_token_expires_at: Option<DateTime<Utc>>,
}

/// §10.3.1: mint the tokens for a push client without consuming the grant yet;
/// consumption happens atomically only once the client acknowledges receipt.
async fn mint_push_payload(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    client: &OAuthClient,
    grant: ApprovedGrant,
    auth_req_id: &str,
    client_ctx: &ClientContext,
) -> Result<MintedPush, OAuthError> {
    let (profile, lifetimes) =
        crate::fapi::profile_and_lifetimes_for_org(state, client, Some(grant.org_id))
            .await
            .map_err(|e| OAuthError::server("loading the client's profile", e.message()))?;
    if profile.is_fapi()
        || client.metadata.requires_dpop()
        || client.metadata.requires_certificate_bound_tokens()
    {
        return Err(OAuthError::unauthorized_client(
            "sender-constrained or FAPI clients cannot receive CIBA tokens by push",
        ));
    }
    let authenticated = AuthenticatedClient {
        method: client.auth_method(),
        client: client.clone(),
        certificate: None,
        profile,
        lifetimes,
    };
    let (response, family_id, issued) = issue(
        state,
        client_ctx,
        CibaIssueInput {
            authenticated: &authenticated,
            request,
            grant,
            token_request: &TokenRequest::default(),
            proof: None,
            push_auth_req_id: Some(auth_req_id.to_string()),
        },
    )
    .await?;
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .map_err(|e| OAuthError::server("reading the token response", e))?;
    let mut body: Value =
        serde_json::from_slice(&bytes).map_err(|e| OAuthError::server("token response", e))?;
    body["auth_req_id"] = Value::String(auth_req_id.to_string());
    Ok(MintedPush {
        body,
        family_id,
        access_token_jti: Uuid::parse_str(&issued.claims.jti).ok(),
        access_token_expires_at: issued.claims.expires_at(),
    })
}

async fn revoke_undelivered_push(state: &HekatekeyState, org_id: Uuid, minted: &MintedPush) {
    let store = state.tokens.refresh_store();
    if let Err(e) = store
        .revoke_family(minted.family_id, FamilyRevocationReason::Revoked)
        .await
    {
        tracing::warn!(
            family_id = %minted.family_id,
            error = %e,
            "could not revoke unsent CIBA push refresh family"
        );
    }
    if let (Some(jti), Some(expires_at)) = (minted.access_token_jti, minted.access_token_expires_at)
    {
        if let Err(e) = store.deny(jti, org_id, expires_at).await {
            tracing::warn!(
                %jti,
                error = %e,
                "could not deny unsent CIBA push access token"
            );
        }
    }
}

async fn record_retry_or_fail(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    attempt: u32,
    now: DateTime<Utc>,
    reason: &str,
) -> Result<DeliveryOutcome, hekatekey_core::Error> {
    if can_retry(attempt, now, request.expires_at) {
        let next_at = now + backoff_delay(attempt);
        state
            .provider
            .backchannel
            .retry_delivery(&request.auth_req_id_hash, attempt, next_at, reason)
            .await?;
        Ok(DeliveryOutcome::Retried)
    } else {
        state
            .provider
            .backchannel
            .fail_delivery(&request.auth_req_id_hash, attempt, reason)
            .await?;
        Ok(DeliveryOutcome::Failed)
    }
}

async fn deliver_one(
    state: &HekatekeyState,
    item: BackchannelDelivery,
    client_ctx: &ClientContext,
) -> Result<DeliveryOutcome, hekatekey_core::Error> {
    let request = &item.request;
    let now = Utc::now();
    if request.is_expired(now) {
        state
            .provider
            .backchannel
            .fail_delivery(&request.auth_req_id_hash, item.attempts, "request expired")
            .await?;
        return Ok(DeliveryOutcome::Failed);
    }
    if state.is_sealed() {
        state
            .provider
            .backchannel
            .retry_delivery(
                &request.auth_req_id_hash,
                item.attempts,
                now + Duration::seconds(5),
                "server is sealed",
            )
            .await?;
        return Ok(DeliveryOutcome::Retried);
    }
    let Some(endpoint) = request.notification_endpoint.clone() else {
        state
            .provider
            .backchannel
            .fail_delivery(
                &request.auth_req_id_hash,
                item.attempts + 1,
                "missing notification endpoint",
            )
            .await?;
        return Ok(DeliveryOutcome::Failed);
    };
    let Some(secrets) = open_callback(state, request) else {
        if state.is_sealed() {
            state
                .provider
                .backchannel
                .retry_delivery(
                    &request.auth_req_id_hash,
                    item.attempts,
                    now + Duration::seconds(5),
                    "server is sealed",
                )
                .await?;
            return Ok(DeliveryOutcome::Retried);
        }
        state
            .provider
            .backchannel
            .fail_delivery(
                &request.auth_req_id_hash,
                item.attempts + 1,
                "callback secrets could not be opened",
            )
            .await?;
        return Ok(DeliveryOutcome::Failed);
    };
    let client = match crate::clients::lookup_client(state, &request.client_id, None).await {
        Ok(client) => client,
        Err(crate::clients::ClientLookupError::Unknown)
        | Err(crate::clients::ClientLookupError::Disabled)
        | Err(crate::clients::ClientLookupError::MetadataDocument(
            CimdError::InvalidUrl(_) | CimdError::InvalidDocument(_) | CimdError::HostNotAllowed,
        )) => {
            state
                .provider
                .backchannel
                .fail_delivery(
                    &request.auth_req_id_hash,
                    item.attempts + 1,
                    "client no longer exists",
                )
                .await?;
            return Ok(DeliveryOutcome::Failed);
        }
        Err(e) => {
            return record_retry_or_fail(
                state,
                request,
                item.attempts + 1,
                now,
                &format!("client lookup failed: {e}"),
            )
            .await;
        }
    };
    let Ok(settings) = state.org_settings(request.org_id).await else {
        return record_retry_or_fail(
            state,
            request,
            item.attempts + 1,
            now,
            "organization settings unavailable",
        )
        .await;
    };
    let timeout = settings.grants.ciba_notification_timeout;

    let mut minted: Option<MintedPush> = None;
    let mut should_consume = false;
    let body = match (request.delivery_mode, request.status) {
        (DeliveryMode::Push, BackchannelStatus::Approved) => {
            let user_ok =
                match member_in_good_standing(state, request.org_id, request.user_id).await {
                    Ok(standing) => standing.is_some(),
                    Err(e) => {
                        return record_retry_or_fail(
                            state,
                            request,
                            item.attempts + 1,
                            now,
                            &format!("member standing check failed: {}", e.message()),
                        )
                        .await;
                    }
                };
            let agent_ok = match request.agent_id {
                Some(agent_id) => {
                    match crate::auth::token_routes::live_agent(state, request.org_id, agent_id)
                        .await
                    {
                        Ok(agent) => agent.is_some_and(|a| {
                            a.may_act_for_user(request.user_id, true)
                                && request.grant.as_ref().is_none_or(|g| {
                                    g.resources.iter().all(|r| a.allows_resource(r))
                                })
                        }),
                        Err(e) => {
                            return record_retry_or_fail(
                                state,
                                request,
                                item.attempts + 1,
                                now,
                                &format!("agent standing check failed: {}", e.message()),
                            )
                            .await;
                        }
                    }
                }
                None => true,
            };
            if !user_ok || !agent_ok {
                json!({
                    "error": "access_denied",
                    "error_description": "the authorization is no longer valid",
                    "auth_req_id": secrets.auth_req_id,
                })
            } else if let Some(grant) = request.grant.clone() {
                match mint_push_payload(
                    state,
                    request,
                    &client,
                    grant,
                    &secrets.auth_req_id,
                    client_ctx,
                )
                .await
                {
                    Ok(payload) => {
                        let body = payload.body.clone();
                        minted = Some(payload);
                        should_consume = true;
                        body
                    }
                    Err(e) if e.status.is_server_error() => {
                        if state.is_sealed() {
                            state
                                .provider
                                .backchannel
                                .retry_delivery(
                                    &request.auth_req_id_hash,
                                    item.attempts,
                                    now + Duration::seconds(5),
                                    "server is sealed",
                                )
                                .await?;
                            return Ok(DeliveryOutcome::Retried);
                        }
                        let next_attempt = item.attempts + 1;
                        if can_retry(next_attempt, now, request.expires_at) {
                            tracing::warn!(
                                approval_id = %request.approval_id,
                                attempt = next_attempt,
                                error = %e.description,
                                "transient error minting push tokens; scheduling retry"
                            );
                            return record_retry_or_fail(
                                state,
                                request,
                                next_attempt,
                                now,
                                &e.description,
                            )
                            .await;
                        }
                        tracing::warn!(
                            approval_id = %request.approval_id,
                            error = %e.description,
                            "pushing tokens failed after exhausting retries"
                        );
                        json!({
                            "error": "transaction_failed",
                            "error_description": "the tokens could not be issued",
                            "auth_req_id": secrets.auth_req_id,
                        })
                    }
                    Err(e) => {
                        tracing::warn!(
                            approval_id = %request.approval_id,
                            error = %e.description,
                            "pushing tokens failed"
                        );
                        json!({
                            "error": "transaction_failed",
                            "error_description": "the tokens could not be issued",
                            "auth_req_id": secrets.auth_req_id,
                        })
                    }
                }
            } else {
                json!({
                    "error": "transaction_failed",
                    "error_description": "the approved grant is missing",
                    "auth_req_id": secrets.auth_req_id,
                })
            }
        }
        (DeliveryMode::Push, BackchannelStatus::Denied) => json!({
            "error": "access_denied",
            "error_description": "the user declined the request",
            "auth_req_id": secrets.auth_req_id,
        }),
        (DeliveryMode::Ping, _) => json!({ "auth_req_id": secrets.auth_req_id }),
        _ => {
            state
                .provider
                .backchannel
                .complete_delivery(&request.auth_req_id_hash, now, false)
                .await?;
            return Ok(DeliveryOutcome::Delivered);
        }
    };

    let sender = state.provider.notifiers.client_sender(&state.outbound);
    let send_result = sender.send(&endpoint, &secrets.token, &body, timeout).await;
    match classify_send_result(send_result) {
        DeliveryClassification::Delivered => {
            state
                .provider
                .backchannel
                .complete_delivery(&request.auth_req_id_hash, Utc::now(), should_consume)
                .await?;
            if should_consume {
                state.metrics.record_token_issued(GRANT_CIBA);
            }
            Ok(DeliveryOutcome::Delivered)
        }
        DeliveryClassification::Retry(reason) => {
            if let Some(payload) = &minted {
                revoke_undelivered_push(state, request.org_id, payload).await;
            }
            let next_attempt = item.attempts + 1;
            tracing::warn!(
                approval_id = %request.approval_id,
                attempt = next_attempt,
                error = %reason,
                "a CIBA notification could not be delivered; scheduling retry"
            );
            record_retry_or_fail(state, request, next_attempt, Utc::now(), &reason).await
        }
        DeliveryClassification::Permanent(reason) => {
            if let Some(payload) = &minted {
                revoke_undelivered_push(state, request.org_id, payload).await;
            }
            let next_attempt = item.attempts + 1;
            tracing::warn!(
                approval_id = %request.approval_id,
                attempt = next_attempt,
                error = %reason,
                "a CIBA notification was refused"
            );
            state
                .provider
                .backchannel
                .fail_delivery(&request.auth_req_id_hash, next_attempt, &reason)
                .await?;
            Ok(DeliveryOutcome::Failed)
        }
    }
}

/// Run one pass of the CIBA notification delivery worker, claiming and
/// delivering due ping/push callbacks across active-active replicas.
pub async fn run_once(state: &HekatekeyState) -> Result<CibaDeliveryReport, hekatekey_core::Error> {
    let mut report = CibaDeliveryReport::default();
    if state.is_sealed() {
        return Ok(report);
    }
    let lease = delivery_lease(state).await;
    let background_ctx = ClientContext {
        ip: None,
        user_agent: None,
    };
    loop {
        let claimed = state
            .provider
            .backchannel
            .claim_pending_deliveries(CIBA_DELIVERY_BATCH, Utc::now(), lease, None)
            .await?;
        let count = claimed.len();
        if count == 0 {
            break;
        }
        let mut tasks = tokio::task::JoinSet::new();
        for item in claimed {
            let state = state.clone();
            let ctx = background_ctx.clone();
            let approval_id = item.request.approval_id;
            let span = tracing::info_span!("ciba.deliver_callback", %approval_id);
            tasks.spawn(async move { deliver_one(&state, item, &ctx).await }.instrument(span));
        }
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(DeliveryOutcome::Delivered)) => report.delivered += 1,
                Ok(Ok(DeliveryOutcome::Retried)) => report.retried += 1,
                Ok(Ok(DeliveryOutcome::Failed)) => report.failed += 1,
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "CIBA delivery bookkeeping failed");
                }
                Err(e) => {
                    tracing::error!(error = %e, "CIBA delivery task panicked");
                }
            }
        }
        if count < CIBA_DELIVERY_BATCH as usize {
            break;
        }
    }
    Ok(report)
}

/// Run CIBA ping/push delivery passes continuously until the runtime exits.
pub fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    spawn_with_shutdown(state, std::future::pending())
}

/// Run CIBA ping/push delivery passes until `shutdown` resolves.
pub fn spawn_with_shutdown<F>(state: HekatekeyState, shutdown: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let state = Arc::new(state);
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            if let Err(e) = run_once(&state).await {
                tracing::error!(error = %e, "CIBA delivery pass failed");
            }
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("CIBA delivery worker shutting down");
                    break;
                }
                _ = state.provider.notifiers.wake.notified() => {}
                _ = tokio::time::sleep(CIBA_DELIVERY_TICK) => {}
            }
        }
    })
}

pub(super) struct CibaIssueInput<'a> {
    authenticated: &'a AuthenticatedClient,
    request: &'a BackchannelRequest,
    grant: ApprovedGrant,
    token_request: &'a TokenRequest,
    proof: Option<&'a VerifiedProof>,
    push_auth_req_id: Option<String>,
}

/// Mint the tokens of an approved request.
pub(super) async fn issue(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    input: CibaIssueInput<'_>,
) -> Result<(Response, Uuid, super::super::code_grant::Issued), OAuthError> {
    let CibaIssueInput {
        authenticated,
        request,
        grant,
        token_request,
        proof,
        push_auth_req_id,
    } = input;
    // The organization may have demanded something since the approval.
    let asked = outstanding(state, grant.org_id, grant.user_id, &grant.amr)
        .await
        .map_err(|_| OAuthError::server("reading required actions", "lookup failed"))?;
    if !asked.is_empty() {
        return Err(OAuthError::invalid_grant(NOT_SET_UP));
    }
    let settings = state
        .org_settings(grant.org_id)
        .await
        .map_err(|e| OAuthError::server("loading organization settings", e.message()))?;
    if !settings.grants.ciba_enabled {
        return Err(OAuthError::unauthorized_client(
            "backchannel authentication is not enabled for this organization",
        ));
    }
    if let Some(agent_id) = grant.agent_id {
        let agent = crate::auth::token_routes::live_agent(state, grant.org_id, agent_id)
            .await
            .map_err(|e| OAuthError::server("checking agent status", e.message()))?;
        let allowed = agent.is_some_and(|agent| {
            agent.may_act_for_user(grant.user_id, true)
                && grant.resources.iter().all(|r| agent.allows_resource(r))
        });
        if !allowed {
            return Err(OAuthError::invalid_grant(
                "the authorization is no longer valid",
            ));
        }
    }
    let offline = grant.scopes.iter().any(|s| s == "offline_access");
    super::super::code_grant::issue_user_grant(
        state,
        client_ctx,
        authenticated,
        super::super::code_grant::UserGrant {
            label: GRANT_CIBA,
            user_id: grant.user_id,
            org_id: grant.org_id,
            session_id: grant.session_id,
            scopes: grant.scopes,
            resources: grant.resources,
            auth_time: grant.auth_time,
            acr: grant.acr,
            amr: grant.amr,
            nonce: None,
            claims: request.parameters.claims.clone(),
            openid: true,
            offline_access: offline,
            authorization_details: grant.authorization_details,
            additional_params: Default::default(),
            agent_id: grant.agent_id,
            push_auth_req_id,
        },
        token_request,
        proof,
    )
    .await
}

// ── the token endpoint ───────────────────────────────────────────────────

/// `grant_type=urn:openid:params:grant-type:ciba` (§10.1, §11).
pub(crate) async fn ciba_grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    if authenticated.client.backchannel_delivery_mode() == Some(DeliveryMode::Push) {
        return Err(OAuthError::unauthorized_client(
            "a push-mode client receives its tokens at its notification endpoint",
        ));
    }
    let auth_req_id = request
        .auth_req_id
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("auth_req_id is required"))?;
    let hash = hash_auth_req_id(auth_req_id);
    let now = Utc::now();
    // §11: an auth_req_id of another client is invalid_grant — checked
    // before the poll is recorded, so it cannot touch the other's timing.
    let owned = state
        .provider
        .backchannel
        .get(&hash)
        .await
        .map_err(|e| OAuthError::server("reading a backchannel request", e))?
        .is_some_and(|r| r.client_id == authenticated.client.client_id);
    if !owned {
        return Err(OAuthError::invalid_grant("the auth_req_id is invalid"));
    }
    let (backchannel, decision) = match state
        .provider
        .backchannel
        .poll(&hash, now)
        .await
        .map_err(|e| OAuthError::server("reading a backchannel request", e))?
    {
        BackchannelPoll::Unknown => {
            return Err(OAuthError::invalid_grant("the auth_req_id is invalid"))
        }
        BackchannelPoll::Found { request, decision } => (request, decision),
    };
    if backchannel.client_id != authenticated.client.client_id {
        return Err(OAuthError::invalid_grant("the auth_req_id is invalid"));
    }
    match backchannel.status {
        BackchannelStatus::Consumed => {
            return Err(OAuthError::invalid_grant(
                "the auth_req_id was already used",
            ))
        }
        BackchannelStatus::Denied => {
            return Err(polling_error(
                "access_denied",
                "the user declined the request",
            ))
        }
        _ if backchannel.is_expired(now) => {
            return Err(polling_error(
                "expired_token",
                "the request has expired; start again",
            ))
        }
        BackchannelStatus::Pending => {
            return Err(match decision {
                PollDecision::SlowDown { interval } => polling_error(
                    "slow_down",
                    &format!("polling too fast: wait {interval} seconds between requests"),
                ),
                PollDecision::OnTime => {
                    polling_error("authorization_pending", "the user has not decided yet")
                }
            })
        }
        BackchannelStatus::Approved => {}
    }
    let grant = state
        .provider
        .backchannel
        .consume(&hash, now)
        .await
        .map_err(|e| OAuthError::server("consuming a backchannel request", e))?
        .ok_or_else(|| OAuthError::invalid_grant("the auth_req_id was already used"))?;
    let (response, _, _) = issue(
        state,
        client_ctx,
        CibaIssueInput {
            authenticated,
            request: &backchannel,
            grant,
            token_request: request,
            proof,
            push_auth_req_id: None,
        },
    )
    .await?;
    Ok(response)
}

#[cfg(test)]
mod delivery_tests {
    use super::*;

    #[test]
    fn classify_send_result_distinguishes_success_retry_and_permanent() {
        assert_eq!(
            classify_send_result(Ok(200)),
            DeliveryClassification::Delivered
        );
        assert_eq!(
            classify_send_result(Ok(204)),
            DeliveryClassification::Delivered
        );
        assert!(matches!(
            classify_send_result(Ok(408)),
            DeliveryClassification::Retry(_)
        ));
        assert!(matches!(
            classify_send_result(Ok(429)),
            DeliveryClassification::Retry(_)
        ));
        assert!(matches!(
            classify_send_result(Ok(503)),
            DeliveryClassification::Retry(_)
        ));
        assert!(matches!(
            classify_send_result(Ok(302)),
            DeliveryClassification::Permanent(_)
        ));
        assert!(matches!(
            classify_send_result(Ok(400)),
            DeliveryClassification::Permanent(_)
        ));
        assert!(matches!(
            classify_send_result(Ok(404)),
            DeliveryClassification::Permanent(_)
        ));
        assert!(matches!(
            classify_send_result(Err(NotificationSendError::Transient("timed out".into()))),
            DeliveryClassification::Retry(_)
        ));
        assert!(matches!(
            classify_send_result(Err(NotificationSendError::Transient(
                "could not connect".into()
            ))),
            DeliveryClassification::Retry(_)
        ));
        assert!(matches!(
            classify_send_result(Err(NotificationSendError::Permanent(
                "the endpoint is not https".into()
            ))),
            DeliveryClassification::Permanent(_)
        ));
        assert!(matches!(
            classify_send_result(Err(NotificationSendError::Permanent(
                "the endpoint is a special-use address".into()
            ))),
            DeliveryClassification::Permanent(_)
        ));
    }

    #[test]
    fn backoff_delay_grows_exponentially_and_caps() {
        assert_eq!(backoff_delay(1), Duration::seconds(2));
        assert_eq!(backoff_delay(2), Duration::seconds(4));
        assert_eq!(backoff_delay(3), Duration::seconds(8));
        assert_eq!(backoff_delay(4), Duration::seconds(16));
        assert_eq!(backoff_delay(5), Duration::seconds(32));
        assert_eq!(backoff_delay(6), Duration::seconds(60));
        assert_eq!(backoff_delay(10), Duration::seconds(60));
    }
}
