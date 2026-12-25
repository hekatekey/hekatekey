use super::*;
use tracing::Instrument;

// ── deciding ─────────────────────────────────────────────────────────────

/// Whether `session` satisfies what `request` asks of the approver's
/// authentication: the right user, and a second factor when its
/// `acr_values` ask for one and the user has one.
pub(super) async fn session_fits(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    session: &BrowserSession,
) -> Result<bool, ApiError> {
    if session.user_id != request.user_id {
        return Ok(false);
    }
    let wants_two_factor = !request.parameters.acr_values.is_empty()
        && request.parameters.acr_values.iter().all(|value| {
            acr_level(value).is_some() && acr_level(value) >= acr_level(ACR_TWO_FACTOR)
        });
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
    Ok(true)
}

/// How a decision was made, for the audit log.
#[derive(Clone, Copy)]
pub(super) enum Channel {
    Page,
    Inbox,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Channel::Page => "approval_page",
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
}

/// Approve or decline `request` as `session`'s user.
pub(super) async fn decide(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    request: &BackchannelRequest,
    session: &BrowserSession,
    approve: bool,
    channel: Channel,
) -> Result<Decided, ApiError> {
    let now = Utc::now();
    let client = crate::clients::lookup_client(state, &request.client_id, None)
        .await
        .ok();
    let agent = match request.agent_id {
        Some(agent_id) => {
            crate::auth::token_routes::live_agent(state, request.org_id, agent_id).await?
        }
        None => None,
    };
    let still_allowed = member_in_good_standing(state, request.org_id, request.user_id)
        .await?
        .is_some()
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
            "scope": request.parameters.scopes.join(" "),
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
        deliver(state, request, client.as_ref(), None).await;
        return Ok(Decided::Denied);
    }
    let settings = state.org_settings(request.org_id).await?;
    let details = request
        .parameters
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| Value::Array(settings.grants.details.enrich(entries)));
    let grant_session = crate::auth::routes::start_oidc_session(
        state,
        request.user_id,
        request.org_id,
        client_ctx,
        session.auth_time,
        &session.amr,
    )
    .await?;
    let grant = ApprovedGrant {
        user_id: request.user_id,
        org_id: request.org_id,
        session_id: grant_session.session_id,
        scopes: request.parameters.scopes.clone(),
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
    deliver(state, request, client.as_ref(), Some(client_ctx.clone())).await;
    Ok(Decided::Approved)
}

/// Tell the client, by its delivery mode (§10): nothing for poll; a ping;
/// or the pushed tokens (`approved` carries the context to mint them) or
/// error.
pub(super) async fn deliver(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    client: Option<&OAuthClient>,
    approved: Option<ClientContext>,
) {
    if request.delivery_mode == DeliveryMode::Poll {
        return;
    }
    let (Some(endpoint), Some(secrets), Some(client)) = (
        request.notification_endpoint.clone(),
        open_callback(state, request),
        client,
    ) else {
        tracing::warn!(approval_id = %request.approval_id, "a ping or push could not be prepared");
        return;
    };
    let Ok(settings) = state.org_settings(request.org_id).await else {
        tracing::warn!(approval_id = %request.approval_id, "a ping or push could not be prepared");
        return;
    };
    let timeout = settings.grants.ciba_notification_timeout;
    let body = match (request.delivery_mode, approved) {
        (DeliveryMode::Push, Some(client_ctx)) => {
            match push_tokens(state, request, client, &secrets.auth_req_id, &client_ctx).await {
                Ok(body) => body,
                Err(e) => {
                    tracing::warn!(error = %e.description, "pushing tokens failed");
                    json!({
                        "error": "transaction_failed",
                        "error_description": "the tokens could not be issued",
                        "auth_req_id": secrets.auth_req_id,
                    })
                }
            }
        }
        (DeliveryMode::Push, None) => json!({
            "error": "access_denied",
            "error_description": "the user declined the request",
            "auth_req_id": secrets.auth_req_id,
        }),
        _ => json!({ "auth_req_id": secrets.auth_req_id }),
    };
    let sender = state.provider.notifiers.client_sender(&settings.grants);
    let callback_span = tracing::info_span!(
        "ciba.deliver_callback",
        approval_id = %request.approval_id,
    );
    tokio::spawn(
        async move {
            match sender.send(&endpoint, &secrets.token, &body, timeout).await {
                Ok(status) if (200..300).contains(&status) => {}
                Ok(status) => tracing::warn!(status, "a CIBA notification was refused"),
                Err(e) => tracing::warn!(error = %e, "a CIBA notification could not be delivered"),
            }
        }
        .instrument(callback_span),
    );
}

/// §10.3.1: mint the tokens for a push client now.
pub(super) async fn push_tokens(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    client: &OAuthClient,
    auth_req_id: &str,
    client_ctx: &ClientContext,
) -> Result<Value, OAuthError> {
    let grant = state
        .provider
        .backchannel
        .consume(&request.auth_req_id_hash, Utc::now())
        .await
        .map_err(|e| OAuthError::server("consuming a request", e))?
        .ok_or_else(|| OAuthError::invalid_grant("the request is no longer approved"))?;
    let profile = crate::fapi::profile_for(state, client)
        .await
        .map_err(|e| OAuthError::server("loading the client's profile", e.message()))?;
    let authenticated = AuthenticatedClient {
        method: client.auth_method(),
        client: client.clone(),
        certificate: None,
        profile,
    };
    let (response, _, _) = issue(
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
    state.metrics.record_token_issued(GRANT_CIBA);
    Ok(body)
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
