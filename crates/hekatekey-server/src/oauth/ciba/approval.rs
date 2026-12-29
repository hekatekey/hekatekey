use super::*;

// ── the approval page ────────────────────────────────────────────────────

pub(super) async fn load_open(
    state: &HekatekeyState,
    approval_id: Uuid,
) -> Result<Option<BackchannelRequest>, ApiError> {
    state
        .provider
        .backchannel
        .get_by_approval(approval_id)
        .await
        .map_err(|e| crate::internal_error("loading a backchannel request", e))
}

/// Start the hosted sign-in for `request` (the wrong user, nobody, or not
/// strongly enough): it ends back on the approval page.
pub(super) async fn sign_in_for(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    request: &BackchannelRequest,
) -> Response {
    let settings = match state.org_settings(request.org_id).await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    let login_hint = match state.orgs.get_user(request.user_id).await {
        Ok(user) => crate::auth::sign_in_name::of_user(state, Some(request.org_id), &user)
            .await
            .unwrap_or_default(),
        Err(_) => None,
    };
    let client = match crate::clients::lookup_client(state, &request.client_id, None).await {
        Ok(client) => client,
        Err(e) => return crate::internal_error("client lookup", e).into_response(),
    };
    let subject = match crate::clients::subject_seen_by(state, &client, request.user_id).await {
        Ok(subject) => subject,
        Err(e) => return e.into_response(),
    };
    let (secret, cookie) = interaction::browser_binding(headers, settings.auth.secure_cookies);
    let authorization = AuthorizationRequest {
        client_id: request.client_id.clone(),
        redirect_uri: None,
        effective_redirect_uri: String::new(),
        response_mode: ResponseMode::Query,
        state: None,
        scopes: request.parameters.scopes.clone(),
        openid: true,
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        prompt: Prompt::default(),
        max_age: None,
        id_token_hint_sub: Some(subject),
        login_hint,
        ui_locales: Vec::new(),
        claims_locales: Vec::new(),
        acr_values: request.parameters.acr_values.clone(),
        display: None,
        claims: None,
        resources: Vec::new(),
        organization: Some(RequestedOrganization {
            raw: request.org_id.to_string(),
            org_id: Some(request.org_id),
        }),
        dpop_jkt: None,
        authorization_details: None,
        device: None,
        approval: Some(request.approval_id),
        saml: None,
        // A sign-in only: no code comes of it, nothing pushed.
        pushed_request: None,
        signed_request: false,
        kc_action: None,
        idp_hint: None,
        fapi_profile: crate::fapi::FapiProfile::None,
        response_type_none: false,
        additional_params: Default::default(),
    };
    let created = match interaction::create(
        state,
        &secret,
        authorization,
        settings.oauth.interaction_ttl,
    )
    .await
    {
        Ok(created) => created,
        Err(e) => return e.into_response(),
    };
    let response = authorize::run_interaction(state, headers, client_ctx, created).await;
    interaction::with_cookies(response, cookie.into_iter().collect())
}

/// The sign-in an approval started has finished (called by the flow):
/// back to the approval page, signed in.
pub(crate) async fn signed_in_for_approval(
    state: &HekatekeyState,
    flow: &mut Flow,
    approval_id: Uuid,
) -> Result<Response, authorize::Rejection> {
    let base = render::base_path(state).await;
    let mut page = format!("{base}/approve/{approval_id}");
    if let Some(interaction) = &flow.interaction {
        let done = interaction.state.authenticated.as_ref();
        if done.is_some_and(|done| done.evidence.is_some_and(|e| e.has_own_event())) {
            // Until the decision, only the sign-in itself proves enough.
            page = format!("{page}?interaction={}", interaction.id);
        } else {
            complete(state, interaction.id).await;
        }
    }
    Ok(interaction::with_cookies(
        super::super::see_other(&page),
        std::mem::take(&mut flow.cookies),
    ))
}

async fn complete(state: &HekatekeyState, interaction_id: Uuid) {
    let oidc = &state.provider.oidc;
    let _ = oidc.complete_interaction(interaction_id, Utc::now()).await;
}

/// What the approver proved: the sign-in for this approval, if it is the open
/// `interaction` of this browser, or else their session.
async fn approver(
    state: &HekatekeyState,
    headers: &HeaderMap,
    approval_id: Uuid,
    session: &BrowserSession,
    interaction: Option<Uuid>,
) -> Result<SignedIn, ApiError> {
    let signed_in = session.signed_in();
    let Some(id) = interaction else {
        return Ok(signed_in);
    };
    let interaction = interaction::load(state, id, headers).await?;
    let progress = interaction.map(|interaction| interaction.state);
    let done = progress
        .filter(|progress| {
            progress.request.approval == Some(approval_id)
                && progress.session_id == Some(session.session_id)
        })
        .and_then(|progress| progress.authenticated);
    let held = match done.and_then(|done| done.evidence) {
        Some(evidence) => evidence.check(state, session.user_id, None).await?,
        None => None,
    };
    Ok(match held {
        Some(proof) => SignedIn { proof, ..signed_in },
        None => signed_in,
    })
}

pub(super) async fn outcome(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    locale: Locale,
    outcome: &str,
) -> Response {
    let client_name = crate::clients::lookup_client(state, &request.client_id, None)
        .await
        .ok()
        .map(|c| c.display_name(Some(locale.tag())));
    super::super::device::outcome_page(
        state,
        Some(request.org_id),
        locale,
        "approval",
        outcome,
        client_name,
    )
    .await
}

pub(super) fn closed_outcome(request: &BackchannelRequest) -> &'static str {
    match request.status {
        BackchannelStatus::Approved | BackchannelStatus::Consumed => "approved",
        BackchannelStatus::Denied => "denied",
        BackchannelStatus::Pending => "expired",
    }
}

#[derive(Deserialize, Default)]
pub struct ApproveQuery {
    #[serde(default)]
    pub lang: Option<String>,
    /// The sign-in that ends here.
    #[serde(default)]
    pub interaction: Option<Uuid>,
}

/// The approval page: what is asked, by whom, with approve and deny.
#[utoipa::path(get, path = "/approve/{approval_id}", security(()), tag = "oauth",
    params(("approval_id" = Uuid, Path, description = "The request, as the user knows it"),
           ("lang" = Option<String>, Query, description = "`en` or `pt-BR`"),
           ("interaction" = Option<Uuid>, Query, description = "The sign-in that led here")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String),
              (status = 303, description = "To sign-in first")))]
pub async fn approve_page(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path(approval_id): Path<Uuid>,
    axum::extract::Query(query): axum::extract::Query<ApproveQuery>,
) -> Response {
    let locale = render::locale_for(&headers, &[], query.lang.as_deref());
    let request = match load_open(&state, approval_id).await {
        Ok(Some(request)) => request,
        Ok(None) => {
            return render::error_page(
                &state,
                &headers,
                None,
                locale,
                "invalid_request",
                "approve.error.unknown",
            )
            .await
        }
        Err(e) => return e.into_response(),
    };
    if !request.is_open(Utc::now()) {
        return outcome(&state, &request, locale, closed_outcome(&request)).await;
    }
    let session = match interaction::browser_session(&state, &headers).await {
        Ok(session) => session,
        Err(e) => return e.into_response(),
    };
    let fits = match &session {
        Some(session) => {
            let fits = async {
                let approver = approver(&state, &headers, approval_id, session, query.interaction);
                session_fits(&state, &request, session, &approver.await?).await
            };
            match fits.await {
                Ok(fits) => fits,
                Err(e) => return e.into_response(),
            }
        }
        None => false,
    };
    if !fits {
        return sign_in_for(&state, &headers, &client_ctx, &request).await;
    }
    render_approval(&state, &request, locale, query.interaction).await
}

pub(super) async fn render_approval(
    state: &HekatekeyState,
    request: &BackchannelRequest,
    locale: Locale,
    interaction: Option<Uuid>,
) -> Response {
    let client = match crate::clients::lookup_client(state, &request.client_id, None).await {
        Ok(client) => client,
        Err(_) => {
            return outcome(state, request, locale, "denied").await;
        }
    };
    let agent = match request.agent_id {
        Some(agent_id) => state.agents.get_agent(request.org_id, agent_id).await.ok(),
        None => None,
    };
    let user = match state.orgs.get_user(request.user_id).await {
        Ok(user) => super::super::pages::user_context(state, request.org_id, &user)
            .await
            .ok(),
        Err(_) => None,
    };
    let organization = state.orgs.get_organization(request.org_id).await.ok();
    let global = render::theme_for(state, None).await;
    let own = render::theme_for(state, Some(request.org_id)).await;
    let strings = i18n::strings(locale, &[&global.text, &own.text]);
    let settings = match state.org_settings(request.org_id).await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    let details = request
        .parameters
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| super::super::rar::describe(&settings.grants.details, entries))
        .unwrap_or_default();
    let scopes = match scopes_now(state, request).await {
        Ok(scopes) => scopes,
        Err(e) => return e.into_response(),
    };
    let descriptions = match authorize::scope_descriptions(&client, &scopes, &strings).await {
        Ok(descriptions) => descriptions,
        Err(e) => return e.into_response(),
    };
    let base = render::base_path(state).await;
    let page = format!("{base}/approve/{}", request.approval_id);
    let sign_in = interaction.map(|id| format!("interaction={id}"));
    let action = match &sign_in {
        Some(sign_in) => format!("{page}?{sign_in}"),
        None => page.clone(),
    };
    render_page(
        state,
        Some(request.org_id),
        locale,
        Page::Approve,
        json!({
            "interaction": request.approval_id.to_string(),
            "csrf": format!("{}.{}", request.csrf, shown(request, &scopes)),
            "client": super::super::pages::client_context(&client, locale),
            "agent": agent.map(|a| json!({ "name": a.name, "description": a.description })),
            "binding_message": request.parameters.binding_message,
            "scopes": descriptions,
            "authorization_details": details,
            "user": user,
            "organization": { "name": organization.map(|o| o.name) },
            "expires_at": request.expires_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            "form": { "error": null },
            "urls": {
                "action": action,
                "languages": render::language_links(locale, |option| {
                    let sign_in = sign_in.iter().map(|sign_in| format!("&{sign_in}"));
                    format!("{page}?lang={}{}", option.tag(), sign_in.collect::<String>())
                }),
            },
        }),
        StatusCode::OK,
    )
    .await
}

/// Approve or decline on the page.
#[utoipa::path(post, path = "/approve/{approval_id}", security(()), tag = "oauth",
    params(("approval_id" = Uuid, Path, description = "The request"),
           ("interaction" = Option<Uuid>, Query, description = "The sign-in that led here")),
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "interaction, csrf, decision=approve|deny"),
    responses((status = 200, description = "The outcome page", content_type = "text/html", body = String),
              (status = 303, description = "To sign-in first")))]
pub async fn approve_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path(approval_id): Path<Uuid>,
    axum::extract::Query(query): axum::extract::Query<ApproveQuery>,
    body: Bytes,
) -> Response {
    let locale = render::locale_for(&headers, &[], None);
    let params = Params::parse(&body);
    let request = match load_open(&state, approval_id).await {
        Ok(Some(request)) => request,
        Ok(None) => {
            return render::error_page(
                &state,
                &headers,
                None,
                locale,
                "invalid_request",
                "approve.error.unknown",
            )
            .await
        }
        Err(e) => return e.into_response(),
    };
    // The request's own, and what the page showed.
    let csrf = params.get("csrf").ok().flatten().unwrap_or_default();
    let (csrf, seen) = csrf.split_once('.').unwrap_or((csrf, ""));
    if !hekatekey_identity::authorization::constant_time_eq(
        csrf.as_bytes(),
        request.csrf.as_bytes(),
    ) {
        return render::error_page(
            &state,
            &headers,
            None,
            locale,
            "invalid_request",
            "error.invalid_request",
        )
        .await;
    }
    if !request.is_open(Utc::now()) {
        return outcome(&state, &request, locale, closed_outcome(&request)).await;
    }
    // Not (or no longer) signed in as the right user, strongly enough: back
    // to the page, which signs in first.
    let base = render::base_path(&state).await;
    let again = super::super::see_other(&format!("{base}/approve/{approval_id}"));
    let session = match interaction::browser_session(&state, &headers).await {
        Ok(Some(session)) => session,
        Ok(None) => return again,
        Err(e) => return e.into_response(),
    };
    let signed_in = approver(&state, &headers, approval_id, &session, query.interaction);
    let signed_in = match signed_in.await {
        Ok(signed_in) => signed_in,
        Err(e) => return e.into_response(),
    };
    match session_fits(&state, &request, &session, &signed_in).await {
        Ok(true) => {}
        Ok(false) => return again,
        Err(e) => return e.into_response(),
    }
    let approve = params.get("decision").ok().flatten() == Some("approve");
    let decided = decide(
        &state,
        &client_ctx,
        &request,
        &session,
        &signed_in,
        approve,
        Channel::Page(seen),
    )
    .await;
    if let Some(id) = query.interaction.filter(|_| {
        matches!(
            decided,
            Ok(Decided::Approved | Decided::Denied | Decided::Closed)
        )
    }) {
        if let Ok(Some(interaction)) = interaction::load(&state, id, &headers).await {
            if interaction.state.request.approval == Some(approval_id) {
                complete(&state, id).await;
            }
        }
    }
    match decided {
        Ok(Decided::Approved) => outcome(&state, &request, locale, "approved").await,
        Ok(Decided::Denied) => outcome(&state, &request, locale, "denied").await,
        Ok(Decided::Closed) => outcome(&state, &request, locale, "expired").await,
        Ok(Decided::Changed) => again,
        // The sign-in ended since it was looked at.
        Err(e) if e.code == Some(crate::SIGN_IN_AGAIN) => again,
        Err(e) => e.into_response(),
    }
}

// ── the inbox API ────────────────────────────────────────────────────────

/// A request awaiting the current user.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
    /// The approval id (`/approve/{id}`, `POST /auth/approvals/{id}`).
    pub id: Uuid,
    pub client_id: String,
    pub client_name: String,
    /// The agent asking, when an agent asks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_message: Option<String>,
    pub scopes: Vec<String>,
    /// RFC 9396 entries as the client sent them.
    #[schema(value_type = Option<Vec<Object>>)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<Value>,
    /// The same entries rendered for people: `name`, `title`, `fields`.
    #[schema(value_type = Vec<Object>)]
    pub described: Vec<Value>,
    pub acr_values: Vec<String>,
    /// Whether approving needs a stronger or a newer sign-in than this
    /// session's (use `approveUrl` in a browser then).
    pub step_up_required: bool,
    pub approve_url: String,
    pub created_at: chrono::DateTime<Utc>,
    pub expires_at: chrono::DateTime<Utc>,
}

pub(super) async fn current_session(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<BrowserSession, ApiError> {
    interaction::session_by_id(state, user.session_id)
        .await?
        .ok_or_else(ApiError::unauthorized)
}

/// The backchannel requests awaiting the signed-in user — for a
/// first-party app to show and decide. Needs the user's own session (or a
/// token of it), never a token issued to an application.
#[utoipa::path(get, path = "/auth/approvals", tag = "auth",
    responses((status = 200, description = "Pending requests, newest first", body = [PendingApproval]),
              (status = 401, description = "Not signed in", body = ErrorResponse),
              (status = 403, description = "A token issued to an application", body = ErrorResponse)))]
pub async fn list_approvals(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<PendingApproval>>, ApiError> {
    let session = current_session(&state, &user).await?;
    let signed_in = session.signed_in();
    let config = token_config(&state, None)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "tokens are not configured"))?;
    let pending = state
        .provider
        .backchannel
        .pending_for_user(user.user_id, Utc::now())
        .await
        .map_err(|e| crate::internal_error("listing approvals", e))?;
    let mut out = Vec::with_capacity(pending.len());
    for request in pending {
        let client = crate::clients::lookup_client(&state, &request.client_id, None)
            .await
            .ok();
        let agent = match request.agent_id {
            Some(agent_id) => state.agents.get_agent(request.org_id, agent_id).await.ok(),
            None => None,
        };
        let settings = state.org_settings(request.org_id).await?;
        let described = request
            .parameters
            .authorization_details
            .as_ref()
            .and_then(Value::as_array)
            .map(|entries| super::super::rar::describe(&settings.grants.details, entries))
            .unwrap_or_default();
        out.push(PendingApproval {
            id: request.approval_id,
            client_id: request.client_id.clone(),
            client_name: client
                .map(|c| c.display_name(None))
                .unwrap_or_else(|| request.client_id.clone()),
            agent_id: request.agent_id,
            agent_name: agent.map(|a| a.name),
            binding_message: request.parameters.binding_message.clone(),
            scopes: scopes_now(&state, &request).await?,
            authorization_details: request.parameters.authorization_details.clone(),
            described,
            acr_values: request.parameters.acr_values.clone(),
            step_up_required: !session_fits(&state, &request, &session, &signed_in).await?,
            approve_url: config.endpoint_url(&format!("/approve/{}", request.approval_id)),
            created_at: request.created_at,
            expires_at: request.expires_at,
        });
    }
    Ok(Json(out))
}

/// A decision from the inbox.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecision {
    /// `approve` or `deny`.
    pub decision: String,
}

/// What the decision came to.
#[derive(Serialize, ToSchema)]
pub struct ApprovalOutcome {
    /// `approved`, `denied`, or `closed` (decided already, or expired).
    pub status: String,
}

/// Approve or decline a request awaiting the signed-in user.
#[utoipa::path(post, path = "/auth/approvals/{approval_id}", tag = "auth",
    params(("approval_id" = Uuid, Path, description = "The request")),
    request_body = ApprovalDecision,
    responses((status = 200, description = "Decided", body = ApprovalOutcome),
              (status = 400, description = "Not approve or deny", body = ErrorResponse),
              (status = 403, description = "With the code `sign_in_again`: a stronger or a new sign-in is needed, for which `approveUrl` asks. Or a token issued to an application", body = ErrorResponse),
              (status = 404, description = "No such request for this user", body = ErrorResponse)))]
pub async fn decide_approval(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client_ctx: ClientContext,
    Path(approval_id): Path<Uuid>,
    Json(body): Json<ApprovalDecision>,
) -> Result<Json<ApprovalOutcome>, ApiError> {
    let approve = match body.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "decision must be approve or deny",
            ))
        }
    };
    let request = load_open(&state, approval_id)
        .await?
        .filter(|request| request.user_id == user.user_id)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such request"))?;
    let session = current_session(&state, &user).await?;
    let signed_in = session.signed_in();
    if approve && !session_fits(&state, &request, &session, &signed_in).await? {
        return Err(ApiError::sign_in_again(
            "approve this request on its approval page, which asks for the sign-in it needs",
        ));
    }
    let decided = if request.is_open(Utc::now()) {
        decide(
            &state,
            &client_ctx,
            &request,
            &session,
            &signed_in,
            approve,
            Channel::Inbox,
        )
        .await?
    } else {
        Decided::Closed
    };
    Ok(Json(ApprovalOutcome {
        status: match decided {
            Decided::Approved => "approved",
            Decided::Denied => "denied",
            Decided::Closed | Decided::Changed => "closed",
        }
        .to_string(),
    }))
}
