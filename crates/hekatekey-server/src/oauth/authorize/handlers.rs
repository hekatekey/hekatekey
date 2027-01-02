use super::*;

// ── handlers ─────────────────────────────────────────────────────────────

/// The URL of the page for `step` in interaction `id`.
pub(crate) fn step_url(
    config: &TokenConfig,
    policy: &ClientPolicy,
    step: &Step,
    id: Uuid,
) -> Option<String> {
    let path = match step {
        Step::Login => {
            if let Some(own) = &policy.headless_login_uri {
                return Some(super::super::append_query(
                    own,
                    &[("interaction", &id.to_string())],
                ));
            }
            "/login"
        }
        Step::Registration => "/login/register",
        Step::SecondFactor => "/login/mfa",
        Step::BrokerReview => "/login/broker-review",
        Step::BrokerConfirmLink => "/login/broker-confirm-link",
        Step::Organization { .. } => "/login/organization",
        Step::Consent { .. } => "/consent",
        Step::RequiredAction { .. } => "/login/action",
        Step::Resume => "/oauth/authorize/resume",
        Step::Done(_) => return None,
    };
    Some(format!("{}{path}?interaction={id}", config.issuer))
}

fn sealed() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "this server is sealed; an operator must unseal it before tokens can be issued",
    )
}

/// Run the flow for a fresh request (no interaction yet): answer directly,
/// or store an interaction and send the browser to its first page.
pub(super) async fn start(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    params: Params,
) -> Response {
    let config = match token_config(state, None).await {
        Ok(Some(config)) => config,
        Ok(None) => return not_configured(),
        Err(e) => return e.into_response(),
    };
    if state.is_sealed() {
        return sealed().into_response();
    }
    let ui_locales: Vec<String> = params
        .get("ui_locales")
        .ok()
        .flatten()
        .unwrap_or_default()
        .split(' ')
        .map(str::to_string)
        .collect();
    let kc_locale = crate::ui::render::selected_kc_locale(params.get("kc_locale").ok().flatten());
    let locale = crate::ui::render::locale_for(
        headers,
        &ui_locales,
        kc_locale.map(crate::ui::i18n::Locale::tag),
    );
    let (request, client, policy) =
        match parse_request(state, &config, params, headers, Origin::Front).await {
            Ok(parsed) => parsed,
            Err(rejection) => {
                return rejection_response(state, headers, client_ctx, rejection, locale).await
            }
        };
    let (browser, left) = match browser_sessions(state, headers).await {
        Ok(sessions) => sessions,
        Err(e) => return e.into_response(),
    };
    let mut flow = Flow {
        request,
        client,
        policy,
        config,
        interaction: None,
        browser,
        left,
        cookies: Vec::new(),
        in_browser: true,
        pending_step_up: None,
        kc_locale,
    };
    let step = match advance(state, headers, client_ctx, &mut flow).await {
        Ok(step) => step,
        Err(rejection) => {
            let response = rejection_response(state, headers, client_ctx, rejection, locale).await;
            return crate::ui::render::with_chosen_locale_cookie(
                state,
                response,
                kc_locale.map(|picked| picked.tag()),
            )
            .await;
        }
    };
    if let Step::Done(response) = step {
        return crate::ui::render::with_chosen_locale_cookie(
            state,
            response,
            kc_locale.map(|picked| picked.tag()),
        )
        .await;
    }
    // A page is needed: store the interaction, bound to this browser.
    let secure = match state.global_settings().await {
        Ok(settings) => settings.auth.secure_cookies,
        Err(e) => return e.into_response(),
    };
    let (secret, binding_cookie) = interaction::browser_binding(headers, secure);
    let ttl = match super::super::resources::settings_of(state, flow.client.org_id).await {
        Ok(settings) => settings.oauth.interaction_ttl,
        Err(e) => return e.into_response(),
    };
    let hint = matches!(step, Step::Login).then(|| take_hint(&mut flow.request));
    let mut created = match interaction::create(state, &secret, flow.request.clone(), ttl).await {
        Ok(created) => created,
        Err(e) => return e.into_response(),
    };
    let mut needs_save = false;
    if let Some((org_id, pending)) = flow.pending_step_up.take() {
        created.state.organization_id = Some(org_id);
        created.state.pending_second_factor = Some(pending);
        needs_save = true;
    }
    if let Some(picked) = kc_locale {
        created.state.locale = Some(picked.tag().to_string());
        needs_save = true;
    }
    if needs_save {
        if let Err(e) = interaction::save(state, &created).await {
            return e.into_response();
        }
    }
    let mut cookies = std::mem::take(&mut flow.cookies);
    cookies.extend(binding_cookie);
    if let Some(picked) = kc_locale {
        if let Some(cookie) = crate::ui::render::locale_cookie(secure, picked.tag()) {
            cookies.push(cookie);
        }
    }

    if let Some(hint) = hint {
        if let Some(url) = provider_to_go_to(state, &flow, hint.as_deref(), created.id).await {
            return interaction::with_cookies(super::super::see_other(&url), cookies);
        }
    }

    let Some(location) = step_url(&flow.config, &flow.policy, &step, created.id) else {
        return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no page for this step")
            .into_response();
    };
    interaction::with_cookies(super::super::see_other(&location), cookies)
}

/// The hint that asks for the sign-in page (Keycloak's empty `kc_idp_hint`).
const NO_PROVIDER: &str = "";

/// The request's identity provider hint. It counts once, and so does the
/// default provider: whoever comes back without having signed in there gets
/// the page.
fn take_hint(request: &mut AuthorizationRequest) -> Option<String> {
    request.idp_hint.replace(NO_PROVIDER.to_string())
}

/// Where to sign in with the identity provider `hint` (`kc_idp_hint`) names,
/// or without one the default, if the organization the request is for has it.
/// A default that cannot say when the user signed in is not for a request that
/// asks for a new or recent sign-in.
async fn provider_to_go_to(
    state: &HekatekeyState,
    flow: &Flow,
    hint: Option<&str>,
    interaction: Uuid,
) -> Option<String> {
    let org_id = flow
        .request
        .organization
        .as_ref()
        .and_then(|o| o.org_id)
        .or(flow.client.org_id)?;
    let offered = crate::broker::offered(state, org_id).await.ok()?;
    let since = crate::broker::account::authenticated_since(&flow.request, chrono::Utc::now());
    let any_age = since.is_none();
    let mut named = offered.iter().filter(|p| match hint {
        Some(hint) => p.alias == hint,
        None => p.is_default && (any_age || p.dates_sign_ins),
    });
    // Two from before an alias was one provider's: the page says so.
    let provider_alias = match (named.next(), named.next()) {
        (Some(provider), None) => provider.alias.clone(),
        (None, None) if hint.is_none() => {
            let login_hint = flow.request.login_hint.as_deref()?;
            crate::keycloak::admin::organizations::discover_provider(state, org_id, login_hint)
                .await
                .ok()??
        }
        _ => return None,
    };
    let url = crate::broker::sign_in_url(&flow.config.issuer, org_id, &provider_alias, interaction);
    Some(match flow.request.login_hint.as_deref() {
        Some(login) => super::super::append_query(&url, &[("login_hint", login)]),
        None => url,
    })
}

/// The authorization endpoint (RFC 6749 §3.1), `GET`. Parameters in the
/// query; see the module doc comment for what is accepted.
#[utoipa::path(get, path = "/oauth/authorize", security(()), tag = "oauth",
    params(("client_id" = String, Query, description = "The client"),
           ("response_type" = String, Query, description = "`code`"),
           ("redirect_uri" = Option<String>, Query, description = "A registered redirect URI"),
           ("scope" = Option<String>, Query, description = "Space-separated scopes"),
           ("state" = Option<String>, Query, description = "Returned unchanged"),
           ("code_challenge" = Option<String>, Query, description = "PKCE S256 challenge"),
           ("code_challenge_method" = Option<String>, Query, description = "`S256`")),
    responses((status = 303, description = "To the client (code or error) or to a sign-in page"),
              (status = 400, description = "Error page: unknown client or redirect URI")))]
#[tracing::instrument(skip_all, name = "oauth.authorize", fields(http.method = "GET"))]
pub async fn authorize_get(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let params = Params::parse(query.unwrap_or_default().as_bytes());
    start(&state, &headers, &client_ctx, params).await
}

/// The authorization endpoint, `POST` with a form body (OpenID Connect
/// Core §3.1.2.1). Same parameters as `GET`.
#[utoipa::path(post, path = "/oauth/authorize", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded"),
    responses((status = 303, description = "To the client (code or error) or to a sign-in page"),
              (status = 400, description = "Error page: unknown client or redirect URI")))]
#[tracing::instrument(skip_all, name = "oauth.authorize", fields(http.method = "POST"))]
pub async fn authorize_post(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !form {
        let locale = crate::ui::render::locale_for(&headers, &[], None);
        return crate::ui::render::error_page(
            &state,
            &headers,
            None,
            locale,
            "invalid_request",
            "error.invalid_request",
        )
        .await;
    }
    start(&state, &headers, &client_ctx, Params::parse(&body)).await
}

#[derive(Deserialize)]
pub struct InteractionQuery {
    pub interaction: Uuid,
    /// A language picked on the page.
    #[serde(default)]
    pub lang: Option<String>,
}

/// Continue an interaction in the browser (after the headless API, or any
/// page): runs the flow and redirects to the next page or the client.
#[utoipa::path(get, path = "/oauth/authorize/resume", security(()), tag = "oauth",
    params(("interaction" = String, Query, description = "The interaction id")),
    responses((status = 303, description = "To the next page or the client"),
              (status = 400, description = "Unknown or expired interaction")))]
pub async fn authorize_resume(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<InteractionQuery>,
) -> Response {
    continue_in_browser(&state, &headers, &client_ctx, query.interaction).await
}

/// Load interaction `id` (bound to this browser) and advance it.
pub(crate) async fn continue_in_browser(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    id: Uuid,
) -> Response {
    let locale = crate::ui::render::locale_for(headers, &[], None);
    let interaction = match interaction::load(state, id, headers).await {
        Ok(Some(interaction)) => interaction,
        Ok(None) => {
            return crate::ui::render::error_page(
                state,
                headers,
                None,
                locale,
                "invalid_request",
                "error.interaction_expired",
            )
            .await
        }
        Err(e) => return e.into_response(),
    };
    run_interaction(state, headers, client_ctx, interaction).await
}

/// Advance a loaded interaction in the browser and answer with the next
/// page's redirect, the client response, or an error.
pub(crate) fn run_interaction<'a>(
    state: &'a HekatekeyState,
    headers: &'a HeaderMap,
    client_ctx: &'a ClientContext,
    interaction: Interaction,
) -> crate::Boxed<'a, Response> {
    Box::pin(run_interaction_future(
        state,
        headers,
        client_ctx,
        interaction,
    ))
}

async fn run_interaction_future(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    interaction: Interaction,
) -> Response {
    let locale = crate::ui::render::locale_for(
        headers,
        &interaction.state.request.ui_locales,
        interaction.state.locale.as_deref(),
    );
    let mut flow = match flow_for(state, headers, interaction, true).await {
        Ok(flow) => flow,
        Err(rejection) => {
            return rejection_response(state, headers, client_ctx, rejection, locale).await
        }
    };
    let id = flow.interaction.as_ref().map(|i| i.id).unwrap_or_default();
    match advance(state, headers, client_ctx, &mut flow).await {
        Ok(Step::Done(response)) => response,
        Ok(Step::Login) if flow.request.idp_hint.as_deref() != Some(NO_PROVIDER) => {
            let hint = take_hint(&mut flow.request);
            if let Some(interaction) = &mut flow.interaction {
                interaction.state.request.idp_hint = flow.request.idp_hint.clone();
                if let Err(e) = interaction::save(state, interaction).await {
                    return e.into_response();
                }
            }
            let location = match provider_to_go_to(state, &flow, hint.as_deref(), id).await {
                Some(url) => Some(url),
                None => step_url(&flow.config, &flow.policy, &Step::Login, id),
            };
            interaction::with_cookies(
                super::super::see_other(&location.unwrap_or_default()),
                std::mem::take(&mut flow.cookies),
            )
        }
        Ok(step) => match step_url(&flow.config, &flow.policy, &step, id) {
            Some(location) => interaction::with_cookies(
                super::super::see_other(&location),
                std::mem::take(&mut flow.cookies),
            ),
            None => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no page for this step")
                .into_response(),
        },
        Err(rejection) => {
            // Whatever failed, this interaction is over.
            if let Some(interaction) = &flow.interaction {
                let _ = state
                    .provider
                    .oidc
                    .complete_interaction(interaction.id, Utc::now())
                    .await;
            }
            let response = rejection_response(state, headers, client_ctx, rejection, locale).await;
            interaction::with_cookies(response, std::mem::take(&mut flow.cookies))
        }
    }
}

/// The client a stored request belongs to.
pub(crate) async fn client_of(
    state: &HekatekeyState,
    request: &AuthorizationRequest,
) -> Result<OAuthClient, ApiError> {
    if let Some(sign_in) = &request.saml {
        return crate::saml::sign_in::client(state, sign_in).await;
    }
    crate::clients::lookup_client(state, &request.client_id, None)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "the client is no longer registered",
            )
        })
}

/// The browser's session, or else the one it had that is past its limits.
async fn browser_sessions(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<(Option<BrowserSession>, Option<BrowserSession>), crate::ApiError> {
    match interaction::browser_session(state, headers).await? {
        Some(session) => Ok((Some(session), None)),
        None => {
            let left = interaction::browser_session_to_end(state, headers).await?;
            Ok((None, left))
        }
    }
}

/// A flow over a loaded interaction.
pub(crate) async fn flow_for(
    state: &HekatekeyState,
    headers: &HeaderMap,
    interaction: Interaction,
    in_browser: bool,
) -> Result<Flow, Rejection> {
    // Refused here, the interaction stays open and can be resumed later.
    if state.is_sealed() {
        return Err(Rejection::Server(sealed()));
    }
    let config = token_config(state, None).await?.ok_or_else(|| {
        Rejection::Server(ApiError::new(
            StatusCode::NOT_FOUND,
            "OAuth is not configured",
        ))
    })?;
    let client = client_of(state, &interaction.state.request)
        .await
        .map_err(|_| page("invalid_request", "error.invalid_client"))?;
    let policy = super::super::resources::client_policy(state, &client).await?;
    let (browser, left) = if in_browser {
        browser_sessions(state, headers).await?
    } else {
        (None, None)
    };
    Ok(Flow {
        request: interaction.state.request.clone(),
        client,
        policy,
        config,
        interaction: Some(interaction),
        browser,
        left,
        cookies: Vec::new(),
        in_browser,
        pending_step_up: None,
        kc_locale: None,
    })
}

/// Descriptions for the consent screen, per scope. In a realm a client scope
/// is shown with its own text, or not at all, as it says
/// (`display.on.consent.screen`, `consent.screen.text`). A client is a line
/// of its own only when its attribute is the word `true`.
pub(crate) async fn scope_descriptions(
    client: &OAuthClient,
    scopes: &[String],
    strings: &BTreeMap<String, String>,
) -> Result<Vec<Value>, ApiError> {
    let client_id = client.client_id.as_str();
    let client_scopes = match crate::keycloak::current() {
        Some(realm) => {
            crate::keycloak::claims::configuration(&realm, client_id)
                .await
                .map_err(|e| crate::internal_error("the client's scopes", e))?
                .scopes
        }
        None => Vec::new(),
    };
    let client_scope = |name: &str| {
        client_scopes
            .iter()
            .find(|s| !s.api && s.matches_requested(name))
    };
    // `OrderedModelComparator`: lower `gui.order` first. A scope with no
    // order, or one that is not a client scope, sorts as 10000, and equal
    // orders keep the order they were asked in.
    let mut shown: Vec<(i32, Value)> = scopes
        .iter()
        .filter(|name| client_scope(name).is_none_or(|s| s.on_consent_screen()))
        .map(|scope| {
            let order = client_scope(scope)
                .map(|scope| scope.gui_order())
                .unwrap_or(10_000);
            // `${…}` names a message of Keycloak's themes: the built-in
            // scopes, which have texts here.
            if let Some(text) = client_scope(scope)
                .and_then(|s| s.consent_text())
                .filter(|text| !text.starts_with("${"))
            {
                return (
                    order,
                    serde_json::json!({ "name": scope, "description": text }),
                );
            }
            let key = format!("scope.{scope}");
            let description = strings.get(&key).cloned().unwrap_or_else(|| {
                format!(
                    "{} `{scope}`",
                    strings.get("scope.api").cloned().unwrap_or_default()
                )
            });
            (
                order,
                serde_json::json!({ "name": scope, "description": description }),
            )
        })
        .collect();
    if let Some((order, text)) = client_consent_line(client).await? {
        shown.push((
            order,
            serde_json::json!({ "name": client_id, "description": text }),
        ));
    }
    shown.sort_by_key(|(order, _)| *order);
    Ok(shown.into_iter().map(|(_, scope)| scope).collect())
}

/// The client as one consent line (`ClientModel.isDisplayOnConsentScreen`).
/// Off unless `display.on.consent.screen` is the word `true`. The text is
/// `consent.screen.text` when it is not blank, else the client name, else
/// the Keycloak `clientId`.
async fn client_consent_line(client: &OAuthClient) -> Result<Option<(i32, String)>, ApiError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(None);
    };
    let extras = realm
        .keycloak()
        .client_extras(&client.client_id)
        .await
        .map_err(|e| crate::internal_error("the client's consent line", e))?;
    let attr = |name: &str| {
        extras
            .as_ref()
            .and_then(|extras| extras.pointer(&format!("/attributes/{name}")))
            .and_then(Value::as_str)
    };
    if !attr("display.on.consent.screen").is_some_and(|value| value.eq_ignore_ascii_case("true")) {
        return Ok(None);
    }
    let order = hekatekey_identity::keycloak_storage::gui_order_of(attr("gui.order"));
    let text = match attr("consent.screen.text") {
        Some(text) if !text.trim().is_empty() => text.to_string(),
        _ => match client
            .metadata
            .localized_value("client_name", None)
            .filter(|name| !name.trim().is_empty())
        {
            Some(name) => name.to_string(),
            None => crate::keycloak::client_ids::published(&client.client_id)
                .await
                .map_err(|e| crate::internal_error("the client's id", e))?,
        },
    };
    Ok(Some((order, text)))
}
