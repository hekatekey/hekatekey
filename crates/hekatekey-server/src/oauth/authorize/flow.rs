use std::collections::BTreeMap;

use super::*;

// ── responses ────────────────────────────────────────────────────────────

/// Lifetime of a JWT-secured authorization response (JARM §2.1
/// recommends at most ten minutes; the redirect takes seconds).
pub(crate) const JARM_TTL_SECONDS: i64 = 300;

/// JARM §2.1: the response parameters as one JWT for `client_id`, signed
/// with its `authorization_signed_response_alg` when that is ML-DSA-65 or
/// ML-DSA-87, else its organization's or deployment's
/// `responseSigningAlgorithm`. `iss` goes only inside the JWT (FAPI 2.0
/// Message Signing §5.4.1).
pub(super) async fn jarm_response(
    state: &HekatekeyState,
    issuer: &str,
    client_id: &str,
    org_id: Option<Uuid>,
    params: &[(&str, String)],
) -> Result<String, ApiError> {
    use hekatekey_identity::signing_key::SigningAlgorithm;
    let client = crate::clients::lookup_client(state, client_id, None)
        .await
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "unknown client"))?;
    let registered = client
        .metadata
        .authorization_signed_response_alg
        .as_deref()
        .and_then(SigningAlgorithm::parse);
    let effective_org = client
        .org_id
        .or(org_id)
        .or_else(|| crate::keycloak::current().map(|realm| realm.org_id));
    let settings = match effective_org {
        Some(org_id) => state.org_settings(org_id).await?,
        None => state.global_settings().await?,
    };
    let alg = if settings.tokens.pqc_only {
        match registered {
            Some(alg) if alg.is_post_quantum() => alg,
            _ => settings.tokens.response_signing_algorithm,
        }
    } else if crate::fapi::profile_for_org(state, &client, org_id)
        .await?
        .is_fapi()
    {
        crate::fapi::fapi_signing_algorithm(registered)
    } else {
        registered.unwrap_or(settings.tokens.response_signing_algorithm)
    };
    let audience = crate::keycloak::client_ids::published(&client.client_id)
        .await
        .map_err(|e| crate::internal_error("client lookup", e))?;
    let now = Utc::now().timestamp();
    let mut claims = serde_json::Map::new();
    claims.insert("iss".into(), Value::String(issuer.to_string()));
    claims.insert("aud".into(), Value::String(audience));
    claims.insert("iat".into(), Value::from(now));
    claims.insert("exp".into(), Value::from(now + JARM_TTL_SECONDS));
    for (name, value) in params {
        claims.insert((*name).to_string(), Value::String(value.clone()));
    }
    state
        .tokens
        .sign(alg, None, &Value::Object(claims))
        .await
        .map_err(|e| crate::internal_error("signing the authorization response", e))
}

pub(crate) struct ClientResponse<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub mode: ResponseMode,
    pub params: Vec<(&'a str, String)>,
    pub theme_org: Option<Uuid>,
    pub locale: Locale,
}

/// Answer the client: a redirect with the parameters in the query or the
/// fragment, the form_post page (OAuth 2.0 Form Post Response Mode), or either of those
/// carrying one signed JWT in `response` (JARM). `iss` is added (RFC 9207)
/// unless the client attribute `exclude.issuer.from.auth.response` is `true`.
/// A JARM response keeps `iss` inside the JWT: Keycloak sets that claim
/// after the flag, and the outer redirect is only `response`.
pub(crate) async fn respond_to_client(
    state: &HekatekeyState,
    headers: &HeaderMap,
    reply: ClientResponse<'_>,
) -> Response {
    let all: Vec<(&str, String)> = if reply.mode.is_jwt() {
        match jarm_response(
            state,
            reply.issuer,
            reply.client_id,
            reply.theme_org,
            &reply.params,
        )
        .await
        {
            Ok(jwt) => vec![("response", jwt)],
            Err(e) => return e.into_response(),
        }
    } else {
        let mut all = reply.params;
        // Keycloak's JARM builder sets `iss` on the JWT after this flag, so
        // the flag only drops the RFC 9207 parameter on a plain redirect.
        if !client_flag(state, reply.client_id, EXCLUDE_ISSUER).await {
            all.push(("iss", reply.issuer.to_string()));
        }
        all
    };
    match reply.mode {
        ResponseMode::Query | ResponseMode::QueryJwt => {
            let pairs: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
            super::super::see_other(&super::super::append_query(reply.redirect_uri, &pairs))
        }
        ResponseMode::Fragment | ResponseMode::FragmentJwt => {
            let pairs: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
            super::super::see_other(&append_fragment(reply.redirect_uri, &pairs))
        }
        ResponseMode::FormPost | ResponseMode::FormPostJwt => {
            crate::ui::render::form_post(
                state,
                headers,
                reply.theme_org,
                reply.locale,
                reply.redirect_uri,
                &all,
            )
            .await
        }
    }
}

/// `uri` with `params` form-encoded in its fragment (OAuth 2.0 Multiple
/// Response Type Encoding Practices §2.1). A registered redirect URI has
/// no fragment (RFC 6749 §3.1.2), so the fragment is `params` alone.
fn append_fragment(uri: &str, params: &[(&str, &str)]) -> String {
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        encoded.append_pair(name, value);
    }
    let base = uri.split_once('#').map_or(uri, |(base, _)| base);
    format!("{base}#{}", encoded.finish())
}

/// Answer an authorization error at the client, and audit it.
pub(crate) async fn client_error_response(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    error: ClientError,
    locale: Locale,
) -> Response {
    let issuer = match token_config(state, None).await {
        Ok(Some(config)) => config.issuer,
        Ok(None) => return not_configured(),
        Err(e) => return e.into_response(),
    };
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationDenied)
            .metadata(serde_json::json!({ "clientId": error.client_id, "error": error.error })),
    )
    .await;
    let mut params = vec![
        ("error", error.error.to_string()),
        (
            "error_description",
            sanitize_description(&error.description),
        ),
    ];
    if let Some(value) = &error.state {
        params.push(("state", value.clone()));
    }
    respond_to_client(
        state,
        headers,
        ClientResponse {
            issuer: &issuer,
            client_id: &error.client_id,
            redirect_uri: &error.redirect_uri,
            mode: error.mode,
            params,
            theme_org: None,
            locale,
        },
    )
    .await
}

pub(super) fn not_configured() -> Response {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "OAuth is not configured on this deployment: set the `issuer` or `publicUrl` setting",
    )
    .into_response()
}

pub(crate) async fn rejection_response(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    rejection: Rejection,
    locale: Locale,
) -> Response {
    match rejection {
        Rejection::Page {
            code,
            description_key,
        } => {
            crate::ui::render::error_page(state, headers, None, locale, code, description_key).await
        }
        Rejection::Client(error) => {
            client_error_response(state, headers, client_ctx, error, locale).await
        }
        Rejection::Device {
            device_code_hash,
            error,
        } => {
            super::super::device::ended_without_approval(
                state,
                headers,
                client_ctx,
                &device_code_hash,
                error,
                locale,
            )
            .await
        }
        Rejection::Saml { sign_in, refusal } => {
            crate::saml::sign_in::refuse(state, client_ctx, &sign_in, refusal)
                .await
                .unwrap_or_else(IntoResponse::into_response)
        }
        Rejection::Server(e) => e.into_response(),
    }
}

// ── the flow ─────────────────────────────────────────────────────────────

/// Where a browser flow stands.
pub(crate) struct Flow {
    pub request: AuthorizationRequest,
    pub client: OAuthClient,
    /// The provider's policy for the client.
    pub policy: ClientPolicy,
    pub config: TokenConfig,
    pub interaction: Option<Interaction>,
    pub browser: Option<BrowserSession>,
    /// The browser's session when it is past its limits: a new sign-in takes
    /// its place.
    pub left: Option<BrowserSession>,
    /// `Set-Cookie` values for the response.
    pub cookies: Vec<HeaderValue>,
    /// Whether this request can set cookies in the user's browser (a
    /// top-level browser request, not the headless JSON API).
    pub in_browser: bool,
    /// When `advance` triggers second-factor step-up before an interaction
    /// exists yet (from an existing LoA 1 browser session), this holds the
    /// target organization and challenge to persist onto the newly created
    /// interaction.
    pub pending_step_up: Option<(Uuid, interaction::PendingSecondFactor)>,
    /// Accepted `kc_locale` parameter carried from the initial authorization
    /// request so SSO flows without a hosted-page interaction still store it.
    pub kc_locale: Option<Locale>,
}

/// An organization the user may pick.
#[derive(Clone, Debug, Serialize)]
pub struct OrganizationChoice {
    pub id: Uuid,
    pub name: String,
    pub role: String,
}

/// What the user must do next.
pub(crate) enum Step {
    Login,
    Registration,
    SecondFactor,
    BrokerReview,
    BrokerConfirmLink,
    Organization {
        choices: Vec<OrganizationChoice>,
        not_member: bool,
    },
    Consent {
        user_id: Uuid,
        org_id: Uuid,
        scopes: Vec<String>,
    },
    /// A required action's page.
    RequiredAction {
        action: RequiredAction,
        why: Why,
        user_id: Uuid,
        org_id: Uuid,
    },
    /// The headless API finished; the browser must come back to
    /// `/oauth/authorize/resume` to establish the session and get the code.
    Resume,
    /// Answered: a code or an error went to the client.
    Done(Response),
}

/// Why a required action is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// Keycloak's application-initiated action (`kc_action`), which the user
    /// may cancel.
    Initiated,
    /// The organization demands it.
    Demanded,
    /// The password they signed in with has expired.
    Expired,
}

/// Who is signing in, and how they authenticated.
pub(super) struct Identity {
    user_id: Uuid,
    auth_time: DateTime<Utc>,
    amr: Vec<String>,
    /// Authenticated in this interaction (vs. an existing session).
    fresh: bool,
    /// The only organization a federated sign-in holds in.
    federated_org: Option<Uuid>,
    proof: Held,
    /// Authenticator provider id → unix seconds, for a sign-in that just
    /// finished. Written onto the new session. Empty when an older session
    /// is reused: its note already has the times.
    execution_times: BTreeMap<String, i64>,
}

pub(super) fn error(flow: &Flow, error: &'static str, description: &str) -> Rejection {
    if let Some(device) = &flow.request.device {
        return Rejection::Device {
            device_code_hash: device.device_code_hash.clone(),
            error,
        };
    }
    if flow.request.approval.is_some() {
        return page(error, "approve.error.signin");
    }
    if let Some(sign_in) = &flow.request.saml {
        return Rejection::Saml {
            sign_in: Box::new(sign_in.clone()),
            refusal: crate::saml::sign_in::Refusal::of(sign_in, error),
        };
    }
    Rejection::Client(ClientError {
        redirect_uri: flow.request.effective_redirect_uri.clone(),
        mode: flow.request.response_mode,
        state: flow.request.state.clone(),
        error,
        description: description.to_string(),
        client_id: flow.client.client_id.clone(),
    })
}

/// Configured `(name, loa)` floor from `minimum.acr.value`
/// (`AcrUtils.getLoaForAcr` on the map already in force). An empty or
/// unmapped name is not a floor: Keycloak warns and leaves the request as it
/// was.
async fn minimum_acr(
    state: &HekatekeyState,
    client: &OAuthClient,
    map: &AcrLoaMap,
) -> Result<Option<(String, u32)>, ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(None);
    };
    let Some(extras) = keycloak
        .client_extras(&client.client_id)
        .await
        .map_err(|e| crate::internal_error("reading client attributes", e))?
    else {
        return Ok(None);
    };
    let Some(name) = extras
        .pointer("/attributes/minimum.acr.value")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    else {
        return Ok(None);
    };
    Ok(map.loa_for_acr(name).map(|level| (name.to_string(), level)))
}

const EXCLUDE_SESSION_STATE: &str = "exclude.session.state.from.auth.response";
const EXCLUDE_ISSUER: &str = "exclude.issuer.from.auth.response";

/// Keycloak `Boolean.parseBoolean`: only the word `true`, in any letter case.
fn keycloak_true(document: &Value, name: &str) -> bool {
    document
        .pointer(&format!("/attributes/{name}"))
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Whether client `client_id` stored `name` as `true`. A missing document
/// leaves the parameter on the response.
async fn client_flag(state: &HekatekeyState, client_id: &str, name: &str) -> bool {
    state
        .keycloak()
        .client_extras(client_id)
        .await
        .ok()
        .flatten()
        .is_some_and(|extras| keycloak_true(&extras, name))
}

/// Whether an existing session is not enough and the user must
/// authenticate (again) for this request.
pub(super) async fn needs_fresh_login(
    state: &HekatekeyState,
    client: &OAuthClient,
    request: &AuthorizationRequest,
    interaction: Option<&Interaction>,
    session: &BrowserSession,
) -> Result<bool, ApiError> {
    // `max_age=0` is `prompt=login` (OpenID Connect Core §3.1.2.1); any
    // other max_age (the request's, or the client's `default_max_age`,
    // already folded in) compares at sub-second precision.
    if request.prompt.login || request.max_age == Some(0) {
        return Ok(true);
    }
    if client.needs_reauthentication(session.auth_time, request.max_age, Utc::now()) {
        return Ok(true);
    }
    let done = interaction.is_some_and(|i| i.state.kc_action_status.is_some());
    if let Some(action) = required_action::requested(request).filter(|_| !done) {
        if !may_run(state, action, session.org_id, interaction, session).await? {
            return Ok(true);
        }
    }
    // A Service Provider serves one organization: whoever is signed in
    // without belonging to it can still sign in as someone who does.
    if let Some(sign_in) = &request.saml {
        // Another organization's identity provider or impersonated session
        // vouches for nobody here.
        let vouched_elsewhere =
            crate::auth::federated::is_restricted(&session.amr) && session.org_id != sign_in.org_id;
        if vouched_elsewhere
            || eligible_organizations(state, session.user_id, Some(sign_in.org_id))
                .await?
                .is_empty()
        {
            return Ok(true);
        }
    }
    let subject = crate::clients::subject_seen_by(state, client, session.user_id).await?;
    if request
        .id_token_hint_sub
        .as_deref()
        .is_some_and(|hint| hint != subject)
    {
        return Ok(true);
    }
    let wanted = request.claims_request().requested_subjects();
    Ok(!wanted.is_empty() && !wanted.contains(&subject))
}

/// Effective `acr.loa.map` for `client` in `org_id` (client overrides realm).
async fn acr_loa_map(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Uuid,
) -> Result<AcrLoaMap, ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(AcrLoaMap::default());
    };
    let realm_doc = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading realm acr.loa.map", e))?;
    let realm_map = AcrLoaMap::from_attributes(realm_doc.get("attributes"));
    let client_doc = keycloak
        .client_extras(&client.client_id)
        .await
        .map_err(|e| crate::internal_error("reading client acr.loa.map", e))?;
    let client_map =
        AcrLoaMap::from_attributes(client_doc.as_ref().and_then(|doc| doc.get("attributes")));
    Ok(AcrLoaMap::merge(realm_map, client_map))
}

/// Whether the user of `session` may run `action` without signing in again:
/// they did a short while ago (Keycloak's `maxAuthAge` of an action,
/// `RequiredActionProvider.getMaxAuthAge`, 300 s by default) when its page was
/// opened, and nothing ended their sign-ins since.
async fn may_run(
    state: &HekatekeyState,
    action: RequiredAction,
    org_id: Uuid,
    interaction: Option<&Interaction>,
    session: &BrowserSession,
) -> Result<bool, ApiError> {
    if crate::auth::federated::is_impersonated(&session.amr) {
        return Ok(false);
    }
    let opened = interaction.and_then(|i| i.state.action_opened);
    if opened != Some((action, session.session_id))
        && required_action::needs_login(state, action, org_id, session.auth_time).await?
    {
        return Ok(false);
    }
    let evidence = Evidence::by_session(state, session.user_id, session.session_id, Some(org_id));
    Ok(evidence.await?.is_some())
}

/// Decide the next step, doing everything that needs no user input on the
/// way (establishing the session, reading consent, issuing the code).
pub(crate) fn advance<'a>(
    state: &'a HekatekeyState,
    headers: &'a HeaderMap,
    client_ctx: &'a ClientContext,
    flow: &'a mut Flow,
) -> crate::Boxed<'a, Result<Step, Rejection>> {
    Box::pin(advance_future(state, headers, client_ctx, flow))
}

async fn advance_future(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    flow: &mut Flow,
) -> Result<Step, Rejection> {
    let request = flow.request.clone();
    let prompt_none = request.prompt.none;
    if flow.interaction.as_ref().is_some_and(|i| i.state.denied) {
        return Err(error(flow, "access_denied", "the user declined"));
    }

    // Without a page there is no sign-in to finish: only a session counts.
    if prompt_none
        && flow.interaction.as_ref().is_some_and(|i| {
            i.state.authenticated.is_some() || i.state.pending_second_factor.is_some()
        })
    {
        return Err(error(flow, "login_required", "the user is not signed in"));
    }

    // A registration request always starts at its form, even when this browser
    // already has a session. Once the new account is authenticated, the normal
    // organization, required-action and consent steps apply to it.
    if request.prompt.create
        && flow
            .interaction
            .as_ref()
            .is_none_or(|interaction| interaction.state.authenticated.is_none())
    {
        let realm_org = crate::keycloak::current().map(|realm| realm.org_id);
        let org_id = match realm_org {
            Some(org_id) => Some(org_id),
            None => super::host_org(state, headers)
                .await?
                .or(flow.client.org_id),
        };
        let Some(org_id) = org_id else {
            return Err(Rejection::Page {
                code: "invalid_request",
                description_key: "error.registration_not_allowed",
            });
        };
        if !state.org_settings(org_id).await?.registration_allowed {
            return Err(Rejection::Page {
                code: "invalid_request",
                description_key: "error.registration_not_allowed",
            });
        }
        return Ok(Step::Registration);
    }

    // 1. Who.
    let held = match forget_ended_sign_in(state, client_ctx, flow, None).await? {
        InProgress::Ended => return Ok(Step::Login),
        InProgress::Nothing => None,
        InProgress::Held(held) => Some(held),
    };
    let from_interaction = flow
        .interaction
        .as_ref()
        .and_then(|i| i.state.authenticated.clone());
    let identity = if let Some((done, proof)) = from_interaction.zip(held) {
        Identity {
            proof,
            user_id: done.user_id,
            auth_time: done.auth_time,
            amr: done.amr,
            fresh: true,
            federated_org: done.federated_org,
            execution_times: done.execution_times,
        }
    } else if flow
        .interaction
        .as_ref()
        .is_some_and(|i| i.state.pending_second_factor.is_some())
    {
        return Ok(Step::SecondFactor);
    } else if let Some(pending) = flow
        .interaction
        .as_ref()
        .and_then(|i| i.state.pending_broker.as_ref())
    {
        return Ok(match pending.kind {
            crate::oauth::interaction::PendingBrokerKind::ReviewProfile => Step::BrokerReview,
            crate::oauth::interaction::PendingBrokerKind::ConfirmLink => Step::BrokerConfirmLink,
        });
    } else {
        let again = flow
            .interaction
            .as_ref()
            .is_some_and(|i| i.state.signs_in_again);
        let usable = match flow.browser.as_ref().filter(|_| !again) {
            Some(session)
                if !needs_fresh_login(
                    state,
                    &flow.client,
                    &request,
                    flow.interaction.as_ref(),
                    session,
                )
                .await? =>
            {
                Some(session.clone())
            }
            _ => None,
        };
        match usable {
            Some(session) => Identity {
                user_id: session.user_id,
                auth_time: session.auth_time,
                amr: session.amr.clone(),
                fresh: false,
                federated_org: crate::auth::federated::is_restricted(&session.amr)
                    .then_some(session.org_id),
                proof: session.proof,
                execution_times: BTreeMap::new(),
            },
            None if prompt_none => {
                return Err(error(flow, "login_required", "the user is not signed in"))
            }
            None => return Ok(Step::Login),
        }
    };
    let subject = crate::clients::subject_seen_by(state, &flow.client, identity.user_id).await?;
    if let Some(hint) = &request.id_token_hint_sub {
        if *hint != subject {
            return Err(error(
                flow,
                "login_required",
                "the signed-in user is not the one id_token_hint names",
            ));
        }
    }
    let wanted = request.claims_request().requested_subjects();
    if !wanted.is_empty() && !wanted.contains(&subject) {
        return Err(error(
            flow,
            "access_denied",
            "the requested sub is not the signed-in user",
        ));
    }
    if crate::auth::admin_routes::user_disabled(state, identity.user_id).await? {
        return Err(error(flow, "access_denied", "this account is disabled"));
    }

    // 2. Which organization.
    let scoped_org = super::host_org(state, headers).await?;
    let client_org = flow
        .client
        .org_id
        .filter(|_| !flow.policy.all_organizations);
    let only_org = match (client_org, scoped_org) {
        (Some(client_org), Some(scoped_org)) if client_org != scoped_org => {
            return Err(error(
                flow,
                "access_denied",
                "this client does not belong to this realm or domain",
            ));
        }
        (Some(org), _) | (None, Some(org)) => Some(org),
        (None, None) => None,
    };
    let mut choices = eligible_organizations(state, identity.user_id, only_org).await?;
    if let Some(org) = identity.federated_org {
        choices.retain(|choice| choice.id == org);
    }
    let requested = request.organization.clone();
    if flow.client.source == hekatekey_identity::oauth_client::ClientSource::MetadataDocument {
        if let Some(req_org) = requested.as_ref().and_then(|req| req.org_id) {
            if !crate::clients::metadata_document_permitted_for_org(state, &flow.client, req_org)
                .await?
            {
                return Err(error(
                    flow,
                    "access_denied",
                    "client ID metadata documents from this host are not accepted by this organization",
                ));
            }
        }
        let had_memberships = !choices.is_empty();
        choices = filter_metadata_document_orgs(state, &flow.client, choices).await?;
        if choices.is_empty() && had_memberships {
            return Err(error(
                flow,
                "access_denied",
                "client ID metadata documents from this host are not accepted by this organization",
            ));
        }
    }
    if choices.is_empty() {
        return Err(error(
            flow,
            "access_denied",
            "the user is not an active member of any organization this client serves",
        ));
    }
    choices.sort_by_key(|choice| choice.name.to_lowercase());
    let eligible = |org: Uuid| choices.iter().any(|choice| choice.id == org);
    let picked = flow
        .interaction
        .as_ref()
        .and_then(|i| i.state.organization_id);
    let org_id = if let Some(org) = picked.filter(|org| eligible(*org)) {
        org
    } else if let Some(requested) = &requested {
        match requested.org_id.filter(|org| eligible(*org)) {
            Some(org) => org,
            None if prompt_none => {
                return Err(error(
                    flow,
                    "login_required",
                    "the user is not a member of the requested organization",
                ))
            }
            None => {
                return Ok(Step::Organization {
                    choices,
                    not_member: true,
                })
            }
        }
    } else if request.prompt.select_account {
        return Ok(Step::Organization {
            choices,
            not_member: false,
        });
    } else if let Some(org) = flow
        .browser
        .as_ref()
        .filter(|session| session.user_id == identity.user_id)
        .map(|session| session.org_id)
        .filter(|org| eligible(*org))
    {
        org
    } else if choices.len() == 1 {
        choices[0].id
    } else if prompt_none {
        return Err(error(
            flow,
            "account_selection_required",
            "the user must choose an organization",
        ));
    } else {
        return Ok(Step::Organization {
            choices,
            not_member: false,
        });
    };

    // Re-check per-organization metadata document domain policy once the
    // target organization is selected.
    if !crate::clients::metadata_document_permitted_for_org(state, &flow.client, org_id).await? {
        return Err(error(
            flow,
            "access_denied",
            "client ID metadata documents from this host are not accepted by this organization",
        ));
    }

    // Enforce the target organization's FAPI 2.0 profile when stricter than
    // what was validated before organization selection (e.g. CIMD or
    // allOrganizations clients).
    let org_profile = crate::fapi::profile_for_org(state, &flow.client, Some(org_id)).await?;
    if org_profile > request.fapi_profile {
        if org_profile.is_fapi() {
            if !crate::fapi::is_fapi_auth_method(flow.client.auth_method()) {
                return Err(error(
                    flow,
                    "unauthorized_client",
                    "this organization requires a FAPI 2.0 client authentication method",
                ));
            }
            if request.pushed_request.is_none() {
                return Err(error(
                    flow,
                    "invalid_request",
                    "this organization requires pushed authorization requests (FAPI 2.0)",
                ));
            }
            if request.code_challenge.is_none()
                || request.code_challenge_method.as_deref() != Some("S256")
            {
                return Err(error(
                    flow,
                    "invalid_request",
                    "this organization requires PKCE with S256 (FAPI 2.0)",
                ));
            }
        }
        if org_profile.signs_messages() {
            if !request.signed_request {
                return Err(error(
                    flow,
                    "invalid_request",
                    "under FAPI 2.0 Message Signing the authorization request must be a signed request object",
                ));
            }
            if !request.response_mode.is_jwt() {
                return Err(error(
                    flow,
                    "invalid_request",
                    "under FAPI 2.0 Message Signing the response_mode must be jwt, query.jwt or form_post.jwt",
                ));
            }
        }
    }

    // Signing in again would not help.
    if crate::auth::evidence::not_yet(state, org_id).await? {
        return Err(page("access_denied", "error.sign_in_not_yet"));
    }
    // Persist the user's chosen locale only after org membership, ACR, and
    // FAPI checks succeed so non-members never hit a membership 500 and SSO
    // flows without an interaction still honor `kc_locale`. Restricted
    // (impersonated or federated) sessions never mutate the user's profile.
    if crate::keycloak::current().is_some_and(|realm| realm.org_id == org_id)
        && !crate::auth::federated::is_restricted(&identity.amr)
    {
        let chosen_tag = flow
            .interaction
            .as_ref()
            .and_then(|interaction| interaction.state.locale.as_deref())
            .or_else(|| flow.kc_locale.map(Locale::tag));
        crate::oauth::pages::remember_chosen_locale_tag(state, chosen_tag, identity.user_id)
            .await
            .map_err(Rejection::Server)?;
    }
    if flow.in_browser {
        if let Some(cookie) =
            crate::oauth::pages::locale_cookie_for_user(state, headers, identity.user_id)
                .await
                .map_err(Rejection::Server)?
        {
            flow.cookies.push(cookie);
        }
    }
    let in_progress = forget_ended_sign_in(state, client_ctx, flow, Some(org_id)).await?;
    if matches!(in_progress, InProgress::Ended) {
        return Ok(Step::Login);
    }

    // A directory's user with an expired password has a new one first, and
    // no session until then.
    if flow
        .interaction
        .as_ref()
        .is_some_and(|i| i.state.must_change_password)
    {
        if !flow.in_browser {
            return Err(error(
                flow,
                "interaction_required",
                "the user must change their password",
            ));
        }
        return Ok(Step::RequiredAction {
            action: RequiredAction::UpdatePassword,
            why: Why::Expired,
            user_id: identity.user_id,
            org_id,
        });
    }
    // Another organization's session enters this one only while the sign-in
    // behind it is recent enough for a session here.
    if !identity.fresh {
        let elsewhere = flow.browser.as_ref().filter(|b| b.org_id != org_id);
        if let Some(session) = elsewhere {
            let lifetimes = &state.org_settings(org_id).await?.tokens.sessions;
            let remember_me = lifetimes.remembers(session.remember_me);
            let limits =
                lifetimes.session_since(remember_me, session.signed_in().since(), Utc::now());
            if limits.is_none() {
                if prompt_none {
                    return Err(error(
                        flow,
                        "login_required",
                        "the user signed in too long ago for this organization",
                    ));
                }
                return Ok(Step::Login);
            }
            // It signs in here as any other sign-in does.
            let user_id = identity.user_id;
            // Clients renew silently all the time: that is no attempt to record.
            let locked = if prompt_none {
                login_hardening::is_account_locked(state, user_id, Some(org_id)).await?
            } else {
                login_hardening::is_locked_at(state, user_id, org_id, client_ctx).await?
            };
            if locked {
                return Err(error(
                    flow,
                    "access_denied",
                    "the user cannot sign in to this organization now",
                ));
            }
        }
    }

    // A cross-org session running a requested action must also satisfy the
    // destination organization's maxAuthAge and sign-in proof before it
    // replaces the origin session.
    let action_done = flow
        .interaction
        .as_ref()
        .is_some_and(|i| i.state.kc_action_status.is_some());
    if !identity.fresh && !action_done {
        if let Some(action) = required_action::requested(&request) {
            if let Some(session) = flow.browser.as_ref().filter(|b| b.org_id != org_id) {
                if !may_run(state, action, org_id, flow.interaction.as_ref(), session).await? {
                    if prompt_none {
                        return Err(error(
                            flow,
                            "login_required",
                            "the user must sign in again for this action",
                        ));
                    }
                    return Ok(Step::Login);
                }
            }
        }
    }

    let used_password = identity.amr.iter().any(|amr| amr == "pwd");
    // Asked again where the sign-in ends, after the pages of its actions. A
    // provider's was refused for any lock when it began
    // (`IdentityBrokerService.validateUser`); a lock that passes, by wrong
    // passwords since, does not hold it up, a permanent one does: it disables
    // the user in Keycloak (`AuthenticationProcessor.validateUser`).
    let locks = match crate::auth::federated::is_federated(&identity.amr) && !used_password {
        true => login_hardening::Locks::Permanent,
        false => login_hardening::Locks::Any,
    };
    if identity.fresh
        && session_here(state, flow, identity.user_id, org_id)
            .await?
            .is_none()
        && login_hardening::is_held_at(state, identity.user_id, org_id, locks, client_ctx).await?
    {
        return Err(error(
            flow,
            "access_denied",
            "the user cannot sign in to this organization now",
        ));
    }

    // Level-of-Authentication (LoA) step-up, `acr.loa.map`, `default.acr.values`,
    // and `minimum.acr.value` resolution.
    let loa_map = acr_loa_map(state, &flow.client, org_id).await?;
    let defaults = flow.client.effective_acr_values(None);
    let (essential, requested) = request.acr_selection(&defaults);
    let acr_essential = !essential.is_empty();
    let achieved_loa = session_loa(&identity.amr);
    let minimum = minimum_acr(state, &flow.client, &loa_map).await?;
    // Keycloak `AuthorizationEndpoint.java:379-386`: essential ACR claims
    // strictly below the client's `minimum.acr.value` are rejected.
    if let Some((_, floor)) = &minimum {
        if acr_essential
            && essential.iter().any(|name| {
                loa_map
                    .loa_for_acr(name)
                    .is_some_and(|level| level < *floor)
            })
        {
            return Err(error(
                flow,
                "invalid_request",
                "essential acr claim is below the client's minimum.acr.value",
            ));
        }
    }
    let acr_values = if acr_essential {
        essential.clone()
    } else {
        requested.clone()
    };
    let min_req = loa_map.min_requested_loa(&acr_values);
    let floor_loa = minimum.as_ref().map(|(_, floor)| *floor);
    let required_loa = match (min_req, floor_loa) {
        (Some(req), Some(floor)) => Some(req.max(floor)),
        (Some(req), None) => Some(req),
        (None, Some(floor)) => Some(floor),
        (None, None) => None,
    };
    if acr_essential
        && !acr_values.is_empty()
        && !min_req.is_some_and(|loa| loa <= MAX_ACHIEVABLE_LOA)
    {
        return Err(error(
            flow,
            "unmet_authentication_requirements",
            "the requested authentication context cannot be met",
        ));
    }
    if required_loa.is_some_and(|loa| loa > achieved_loa) {
        let totp = state
            .hardening
            .mfa
            .is_totp_enabled(identity.user_id)
            .await
            .map_err(|e| crate::internal_error("reading MFA status", e))?;
        let has_passkeys = !state
            .storage
            .webauthn
            .list_credentials_for_account(identity.user_id)
            .await
            .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?
            .is_empty();
        let primary_amr = identity
            .amr
            .first()
            .filter(|m| matches!(m.as_str(), "otp" | "x509"))
            .cloned();
        let primary_otp_channel = flow
            .interaction
            .as_ref()
            .and_then(|i| i.state.authenticated.as_ref())
            .and_then(|done| done.primary_otp_channel);
        let has_otp_mfa = if totp || has_passkeys {
            false
        } else {
            !super::super::otp::eligible_mfa_otp_channels(
                state,
                Some(org_id),
                identity.user_id,
                primary_amr.as_deref(),
                primary_otp_channel,
            )
            .await?
            .is_empty()
        };
        if totp || has_passkeys || has_otp_mfa {
            if prompt_none {
                return Err(error(
                    flow,
                    if acr_essential || floor_loa.is_some_and(|floor| achieved_loa < floor) {
                        "unmet_authentication_requirements"
                    } else {
                        "interaction_required"
                    },
                    "step-up authentication is required",
                ));
            }
            let evidence = if identity.fresh {
                flow.interaction
                    .as_ref()
                    .and_then(|i| i.state.authenticated.as_ref())
                    .and_then(|done| done.evidence)
            } else {
                match flow.browser.as_ref() {
                    Some(session) => {
                        Evidence::by_session(
                            state,
                            session.user_id,
                            session.session_id,
                            Some(org_id),
                        )
                        .await?
                    }
                    None => None,
                }
            };
            let Some(evidence) = evidence else {
                return Ok(Step::Login);
            };
            let token = hekatekey_identity::mfa_challenge::generate_challenge_token();
            let hash = hekatekey_identity::mfa_challenge::hash_challenge_token(&token);
            let challenge_ttl = state
                .org_settings(org_id)
                .await?
                .hardening
                .mfa_challenge_ttl;
            state
                .hardening
                .challenges
                .create_challenge(
                    identity.user_id,
                    org_id,
                    &hash,
                    challenge_ttl,
                    evidence.began_at(),
                    evidence.password().0,
                )
                .await
                .map_err(|e| crate::internal_error("starting a step-up MFA challenge", e))?;
            login_hardening::record(
                state,
                client_ctx
                    .event(AuditEventType::MfaChallengeIssued)
                    .org(org_id)
                    .target_user(identity.user_id),
            )
            .await;
            let pending = interaction::PendingSecondFactor {
                user_id: identity.user_id,
                challenge_hash: hash,
                federated_org: identity.federated_org,
                evidence: Some(evidence),
                primary_amr,
                primary_otp_channel,
                completed_at: Some(identity.auth_time),
            };
            if let Some(interaction) = flow.interaction.as_mut() {
                interaction.state.authenticated = None;
                interaction.state.organization_id = Some(org_id);
                interaction.state.pending_second_factor = Some(pending);
                interaction::save(state, interaction).await?;
            } else {
                flow.pending_step_up = Some((org_id, pending));
            }
            return Ok(Step::SecondFactor);
        }
        let floor_unmet = floor_loa.is_some_and(|floor| achieved_loa < floor);
        let allow_enroll = !floor_unmet
            && (crate::keycloak::current().is_some()
                || (!loa_map.is_empty() && acr_values.iter().any(|value| loa_map.contains(value))));
        if allow_enroll && required_loa.is_some_and(|loa| loa <= MAX_ACHIEVABLE_LOA) {
            let blocked = crate::auth::required_actions::barriers(
                state,
                org_id,
                identity.user_id,
                &[RequiredAction::ConfigureTotp],
                None,
            )
            .await?;
            if blocked.is_empty() {
                return demand(
                    state,
                    flow,
                    &identity,
                    org_id,
                    RequiredAction::ConfigureTotp,
                    Why::Demanded,
                )
                .await;
            }
        }
        if acr_essential || floor_unmet {
            return Err(error(
                flow,
                "unmet_authentication_requirements",
                if floor_unmet {
                    "the sign-in does not reach the minimum authentication level"
                } else {
                    "the requested authentication context cannot be met"
                },
            ));
        }
    }
    // `AcrUtils.enforceMinimumAcr`: drop voluntary requested values below the
    // floor and upgrade to the configured minimum name when none meet it.
    let enforced_values: Vec<String> = match &minimum {
        Some((min_name, floor)) if !acr_essential => {
            let kept: Vec<String> = acr_values
                .iter()
                .filter(|name| {
                    loa_map
                        .loa_for_acr(name)
                        .is_none_or(|level| level >= *floor)
                })
                .cloned()
                .collect();
            if kept.is_empty() {
                vec![min_name.clone()]
            } else {
                kept
            }
        }
        _ => acr_values.clone(),
    };
    let achieved = loa_map.emit_acr(&enforced_values, achieved_loa, acr_essential);
    if acr_essential
        && !essential.is_empty()
        && !loa_map.satisfies_essential(&essential, achieved_loa, &achieved)
    {
        return Err(error(
            flow,
            "unmet_authentication_requirements",
            "the requested authentication context cannot be met",
        ));
    }

    let demands = demands(state, org_id, identity.user_id, &identity.amr).await?;
    // An approval starts a session of its own, for whoever asked for it: by
    // a session that can start no other, or that what is demanded of the user
    // would end, the user signs in again first.
    if !identity.fresh && (request.device.is_some() || request.approval.is_some()) {
        let session = flow.browser.as_ref().map(|session| session.signed_in());
        let usable = match session {
            Some(session) if !demands.asked.iter().any(|a| a.changes_credentials()) => {
                session.is_usable(state, identity.user_id, org_id).await?
            }
            _ => false,
        };
        if !usable {
            sign_in_again(state, flow).await?;
            return Ok(Step::Login);
        }
    }

    // What the organization demands of the user, a new password for one that
    // has expired included, comes before any session of theirs, whichever way
    // they signed in and whatever they opened.
    if let Some(action) = demands.asked.first() {
        let expired = *action == RequiredAction::UpdatePassword && demands.password_expired;
        let why = if expired { Why::Expired } else { Why::Demanded };
        return demand(state, flow, &identity, org_id, *action, why).await;
    }

    // 3. The session this authorization belongs to (`None` on the headless
    // API, which cannot set the cookie: the browser establishes it when it
    // resumes, after consent).
    let session_id = match establish_session(state, client_ctx, flow, &identity, org_id).await? {
        Established::Session(session_id) => Some(session_id),
        Established::Later => None,
        Established::Ended if prompt_none => {
            return Err(error(
                flow,
                "login_required",
                "the user must sign in again for this organization",
            ))
        }
        Established::Ended => {
            sign_in_again(state, flow).await?;
            return Ok(Step::Login);
        }
    };

    // A sign-in for a backchannel approval ends here: the approval page
    // (which asks the question itself) takes over, now signed in.
    if let Some(approval) = request.approval {
        return super::super::ciba::signed_in_for_approval(state, flow, approval)
            .await
            .map(Step::Done);
    }

    // A SAML sign-in ends here too: the Service Provider was registered by
    // the organization, so there is no consent to ask for.
    if let Some(sign_in) = &request.saml {
        let Some(session_id) = session_id else {
            return Ok(Step::Resume);
        };
        return crate::saml::sign_in::deliver(
            state,
            client_ctx,
            flow,
            sign_in,
            crate::saml::sign_in::Subject {
                user_id: identity.user_id,
                auth_time: identity.auth_time,
                amr: &identity.amr,
                session_id,
            },
        )
        .await
        .map(Step::Done);
    }

    // Keycloak's application-initiated action, before consent
    // (`AuthenticationManager.nextRequiredAction`): its page, until the
    // interaction recorded an outcome.
    if crate::auth::federated::is_impersonated(&identity.amr) {
        if required_action::requested(&flow.request).is_some() {
            return Err(error(
                flow,
                "access_denied",
                "an impersonated session cannot execute account actions",
            ));
        }
    } else if identity.federated_org.is_some()
        || crate::auth::federated::is_federated(&identity.amr)
    {
        let by_directory = crate::auth::federated::is_by_directory(&identity.amr);
        let user = by_directory.then_some(identity.user_id);
        required_action::refuse_credential_change(state, flow, user).await?;
    }
    required_action::refuse_disabled(state, flow, org_id).await?;
    if let Some(step) = required_action::pending(flow, identity.user_id, org_id, session_id) {
        return Ok(step);
    }

    // RFC 9396: the details must be acceptable in the chosen organization.
    if let Some(details) = &request.authorization_details {
        let registry = super::super::rar::registry_for(state, Some(org_id)).await?;
        if let Err(e) = super::super::rar::check_value(details, &registry, &flow.client) {
            return Err(error(
                flow,
                hekatekey_identity::authorization_details::INVALID_AUTHORIZATION_DETAILS,
                e.description(),
            ));
        }
    }

    // 4. Consent. Authorization details are a per-transaction question, and
    // a device is always confirmed (RFC 8628 §5.4): neither is covered by an
    // earlier grant, nor skipped for a first-party client.
    let per_request = request.authorization_details.is_some() || request.device.is_some();
    let consented_here = flow.interaction.as_ref().is_some_and(|i| i.state.consented);
    let skip_consent =
        consented_here || (flow.policy.first_party && !request.prompt.consent && !per_request);
    // The user is asked for, and approves, only what their role holds here.
    // With nothing to approve, the grant is the request, and each token gets
    // what the role holds then.
    let mut scopes = request.scopes.clone();
    if crate::auth::federated::is_impersonated(&identity.amr)
        && scopes.iter().any(|scope| scope == "offline_access")
    {
        return Err(error(
            flow,
            "access_denied",
            "an impersonated session cannot request offline_access",
        ));
    }
    if consented_here || !skip_consent {
        let role = member_in_good_standing(state, org_id, identity.user_id).await?;
        scopes = within_role(state, org_id, role, &request.scopes).await?;
    }
    if let Some(offered) = flow
        .interaction
        .as_ref()
        .filter(|_| consented_here)
        .and_then(|i| i.state.offered_scopes.as_ref())
    {
        scopes.retain(|scope| offered.contains(scope));
    }
    flow.request.scopes = scopes.clone();
    if let Some(realm) = crate::keycloak::current() {
        let login_with_email = state.org_settings(org_id).await?.login_with_email_allowed;
        if let Some(token) = crate::keycloak::claims::refused_username_scope(
            &realm,
            &flow.client.client_id,
            &scopes,
            identity.user_id,
            login_with_email,
        )
        .await
        .map_err(|e| crate::internal_error("a parameterized username", e))?
        {
            return Err(error(
                flow,
                "invalid_scope",
                &format!("the scope `{token}` is not available to this client"),
            ));
        }
    }
    // Under a FAPI profile every authorization is its own decision: the
    // user consents each time (FAPI 2.0 §5.3.2.2-13, an informed decision
    // per request), never on a remembered grant.
    let needs_consent = if skip_consent {
        false
    } else if request.prompt.consent
        || per_request
        || request.fapi_profile.max(org_profile).is_fapi()
        || crate::keycloak::claims::has_always_consent_scope(&flow.client.client_id, &scopes)
            .await
            .map_err(|e| crate::internal_error("checking always-consent scopes", e))?
    {
        true
    } else {
        let grant = state
            .provider
            .authorization
            .get_consent(identity.user_id, &flow.client.client_id, org_id)
            .await
            .map_err(|e| crate::internal_error("reading consent", e))?;
        !grant.is_some_and(|grant| grant.covers(&scopes))
    };
    if needs_consent {
        if prompt_none {
            return Err(error(
                flow,
                "consent_required",
                "the user has not consented",
            ));
        }
        return Ok(Step::Consent {
            user_id: identity.user_id,
            org_id,
            scopes,
        });
    }

    // 5. Resources, now that the organization is known.
    for resource in &request.resources {
        if !resource_available(state, &flow.config, resource, Some(org_id)).await? {
            return Err(error(
                flow,
                "invalid_target",
                "the resource is not registered",
            ));
        }
    }

    // 6. The code — or, for a device, its approval.
    if request.device.is_some() {
        let approved = super::super::device::approve(
            state,
            headers,
            client_ctx,
            flow,
            super::super::device::Approver {
                user_id: identity.user_id,
                acr: achieved,
                signed_in: SignedIn {
                    auth_time: identity.auth_time,
                    amr: identity.amr.clone(),
                    remember_me: flow.browser.as_ref().is_some_and(|b| b.remember_me),
                    proof: identity.proof,
                },
            },
            org_id,
        )
        .await?;
        let Some(response) = approved else {
            sign_in_again(state, flow).await?;
            return Ok(Step::Login);
        };
        return Ok(Step::Done(response));
    }
    let Some(session_id) = session_id else {
        return Ok(Step::Resume);
    };
    let response = issue_code(
        state,
        headers,
        client_ctx,
        flow,
        CodeSubject {
            identity: &identity,
            org_id,
            session_id,
            acr: achieved,
        },
    )
    .await?;
    Ok(Step::Done(response))
}

/// The step for `action`, which `org_id` asks of `identity`.
async fn demand(
    state: &HekatekeyState,
    flow: &Flow,
    identity: &Identity,
    org_id: Uuid,
    action: RequiredAction,
    why: Why,
) -> Result<Step, Rejection> {
    if crate::auth::federated::is_impersonated(&identity.amr) {
        return Err(error(
            flow,
            "access_denied",
            "an impersonated session cannot complete account actions",
        ));
    }
    // Credentials are set only by who has just signed in.
    let too_old = action.changes_credentials()
        && !identity.fresh
        && !match &flow.browser {
            Some(session) => {
                may_run(state, action, org_id, flow.interaction.as_ref(), session).await?
            }
            None => false,
        };
    if flow.request.prompt.none {
        if too_old && why == Why::Expired {
            return Err(error(
                flow,
                "login_required",
                "the user must sign in again to change their password",
            ));
        }
        return Err(error(
            flow,
            "interaction_required",
            "the user has required actions to complete",
        ));
    }
    if !identity.fresh {
        let valid = match &flow.browser {
            Some(session) => {
                Evidence::by_session(state, session.user_id, session.session_id, Some(org_id))
                    .await?
                    .is_some()
            }
            None => false,
        };
        if !valid {
            return Ok(Step::Login);
        }
    }
    if action.changes_credentials() {
        // An identity provider's word does not set the account's credentials;
        // the user's own sign-in does.
        let by_directory = crate::auth::federated::is_by_directory(&identity.amr);
        let directory_user = by_directory.then_some(identity.user_id);
        // One that has expired is kept here, in place of the directory's: it
        // is what they signed in with, and what they change.
        let changes_own = by_directory && why == Why::Expired;
        if (identity.federated_org.is_some() || crate::auth::federated::is_federated(&identity.amr))
            && !changes_own
            && !required_action::directory_password(state, action, directory_user).await?
        {
            if identity.fresh {
                return Err(error(
                    flow,
                    "access_denied",
                    "a required action needs the account's own credentials to sign in",
                ));
            }
            return Ok(Step::Login);
        }
        if too_old {
            return Ok(Step::Login);
        }
    }
    // The headless API has no page for it: the browser runs it on resume.
    if !flow.in_browser {
        return Ok(Step::Resume);
    }
    Ok(Step::RequiredAction {
        action,
        why,
        user_id: identity.user_id,
        org_id,
    })
}

/// The organizations `user_id` may authorize this client in.
pub(crate) async fn eligible_organizations(
    state: &HekatekeyState,
    user_id: Uuid,
    client_org: Option<Uuid>,
) -> Result<Vec<OrganizationChoice>, ApiError> {
    Ok(crate::auth::routes::active_organizations(state, user_id)
        .await?
        .into_iter()
        .filter(|org| client_org.is_none_or(|only| org.organization_id == only))
        .map(|org| OrganizationChoice {
            id: org.organization_id,
            name: org.name,
            role: org.role,
        })
        .collect())
}

/// Retain only organizations whose metadata document domain policy permits
/// `client`.
async fn filter_metadata_document_orgs(
    state: &HekatekeyState,
    client: &OAuthClient,
    choices: Vec<OrganizationChoice>,
) -> Result<Vec<OrganizationChoice>, ApiError> {
    if client.source != hekatekey_identity::oauth_client::ClientSource::MetadataDocument {
        return Ok(choices);
    }
    let mut allowed = Vec::with_capacity(choices.len());
    for choice in choices {
        if crate::clients::metadata_document_permitted_for_org(state, client, choice.id).await? {
            allowed.push(choice);
        }
    }
    Ok(allowed)
}

/// The `organizations` claim for `user_id` at `client`: the organizations
/// the user may authorize this client in (see
/// `hekatekey_identity::oidc::ORGANIZATIONS`).
pub(crate) async fn organizations_claim(
    state: &HekatekeyState,
    client: &OAuthClient,
    user_id: Uuid,
) -> Result<Value, ApiError> {
    let policy = super::super::resources::client_policy(state, client).await?;
    let only_org = client.org_id.filter(|_| !policy.all_organizations);
    let choices = eligible_organizations(state, user_id, only_org).await?;
    let choices = filter_metadata_document_orgs(state, client, choices).await?;
    Ok(hekatekey_identity::oidc::organizations_claim(
        choices
            .into_iter()
            .map(|choice| hekatekey_identity::oidc::OrganizationClaim {
                id: choice.id,
                name: choice.name,
                role: choice.role,
            })
            .collect(),
    ))
}

/// The sign-in an interaction is in the middle of.
enum InProgress {
    Nothing,
    Ended,
    Held(Held),
}

/// Undo the sign-in of this interaction when it may no longer be finished
/// ([`crate::auth::evidence`]), in `org_id` once it is known, or when the
/// session it started was ended.
async fn forget_ended_sign_in(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    flow: &mut Flow,
    org_id: Option<Uuid>,
) -> Result<InProgress, Rejection> {
    let Some(interaction) = flow.interaction.as_ref() else {
        return Ok(InProgress::Nothing);
    };
    let progress = &interaction.state;
    let authenticated = progress.authenticated.as_ref();
    let pending = progress.pending_second_factor.as_ref();
    let Some((user_id, evidence)) = authenticated
        .map(|done| (done.user_id, done.evidence))
        .or_else(|| pending.map(|pending| (pending.user_id, pending.evidence)))
    else {
        return Ok(InProgress::Nothing);
    };
    let mut held = match evidence {
        Some(evidence) => evidence.check(state, user_id, org_id).await?,
        None => None,
    };
    if let Some(session_id) = progress.session_id.filter(|_| held.is_some()) {
        let session = super::super::interaction::session_by_id(state, session_id);
        if session.await?.is_none() {
            held = None;
        }
    }
    if let Some(held) = held {
        return Ok(InProgress::Held(held));
    }
    crate::auth::evidence::record_ended(state, client_ctx, user_id, org_id).await;
    sign_in_again(state, flow).await?;
    Ok(InProgress::Ended)
}

/// Start the sign-in of this interaction over: the session it started ends,
/// and one from before it does not take its place.
async fn sign_in_again(state: &HekatekeyState, flow: &mut Flow) -> Result<(), Rejection> {
    let Some(interaction) = flow.interaction.as_mut() else {
        return Ok(());
    };
    if let Some(session_id) = interaction.state.session_id {
        match state.sessions.revoke_session(session_id).await {
            Err(e) if !e.is_not_found() => {
                return Err(crate::internal_error("ending a session", e).into())
            }
            _ => {}
        }
        flow.cookies.clear();
    }
    interaction.state.forget_sign_in();
    interaction.state.signs_in_again = true;
    super::super::interaction::save(state, interaction).await?;
    Ok(())
}

pub(super) enum Established {
    Session(Uuid),
    /// One is needed, but this request cannot set a cookie (headless).
    Later,
    /// The sign-in ended before it had one.
    Ended,
}

/// The session this interaction already started for the user in `org_id`. One
/// in another organization, chosen before, is not: the sign-in goes on here.
async fn session_here(
    state: &HekatekeyState,
    flow: &Flow,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<Option<Uuid>, ApiError> {
    let started = flow.interaction.as_ref().and_then(|i| i.state.session_id);
    let Some(session_id) = started else {
        return Ok(None);
    };
    let session = super::super::interaction::session_by_id(state, session_id).await?;
    Ok(session
        .filter(|session| session.user_id == user_id && session.org_id == org_id)
        .map(|_| session_id))
}

/// The session for (`identity`, `org_id`): the browser's current one when it
/// fits, else a new one (the previous revoked).
pub(super) async fn establish_session(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    flow: &mut Flow,
    identity: &Identity,
    org_id: Uuid,
) -> Result<Established, Rejection> {
    if let Some(existing) = session_here(state, flow, identity.user_id, org_id).await? {
        return Ok(Established::Session(existing));
    }
    if !identity.fresh {
        if let Some(session) = &flow.browser {
            if session.user_id == identity.user_id && session.org_id == org_id {
                return Ok(Established::Session(session.session_id));
            }
        }
    }
    if !flow.in_browser {
        return Ok(Established::Later);
    }
    // A session that only changes organization stays remembered.
    let remember_me = if identity.fresh {
        let interaction = flow.interaction.as_ref();
        interaction.is_some_and(|i| i.state.remember_me)
    } else {
        flow.browser.as_ref().is_some_and(|b| b.remember_me)
    };
    let signed_in = SignedIn {
        auth_time: identity.auth_time,
        amr: identity.amr.clone(),
        remember_me,
        proof: identity.proof,
    };
    let started = try_start_session(state, identity.user_id, org_id, client_ctx, &signed_in);
    let Some(new) = started.await? else {
        return Ok(Established::Ended);
    };
    if let Some(previous) = flow.browser.as_ref().or(flow.left.as_ref()) {
        if previous.session_id != new.session_id {
            let next = crate::saml::logout::Replacement {
                user_id: identity.user_id,
                org_id,
                session_id: Some(new.session_id),
            };
            let ended = (previous.session_id, previous.user_id, previous.org_id);
            crate::saml::logout::replaced(state, ended, next).await;
            if let Err(e) = state.sessions.revoke_session(previous.session_id).await {
                tracing::warn!(error = %e, "could not end the previous session");
            } else {
                crate::ssf::events::session_revoked(
                    state,
                    previous.user_id,
                    previous.org_id,
                    previous.session_id,
                    hekatekey_identity::security_event::InitiatingEntity::User,
                    "Replaced by a new sign-in at the authorization endpoint",
                )
                .await;
            }
        }
    }
    // CAEP session-established for receivers of this organization's
    // stream (SSF), as for a sign-in through the API.
    let second_factor = if identity.amr.iter().any(|m| m == "otp") {
        Some("totp")
    } else if identity.amr.iter().any(|m| m == "hwk") && identity.amr.iter().any(|m| m == "pwd") {
        Some("webauthn")
    } else if identity.amr.iter().any(|m| m == "mfa") && identity.amr.iter().any(|m| m == "pwd") {
        Some("backup_code")
    } else {
        None
    };
    crate::ssf::events::session_established(
        state,
        identity.user_id,
        org_id,
        new.session_id,
        second_factor,
    )
    .await;
    if !identity.execution_times.is_empty() {
        let note = serde_json::to_string(&identity.execution_times)
            .map_err(|e| crate::internal_error("recording authenticator times", e))?;
        let notes = BTreeMap::from([(
            hekatekey_identity::keycloak_import::AMR_COMPLETED_NOTE.to_string(),
            note,
        )]);
        state
            .sessions
            .set_session_notes(new.session_id, &notes)
            .await
            .map_err(|e| crate::internal_error("recording authenticator times", e))?;
    }
    flow.cookies.push(new.cookie.clone());
    if identity.fresh {
        let x509_meta = if identity.amr.iter().any(|m| m == "x509") {
            flow.interaction
                .as_mut()
                .and_then(|i| i.state.x509_audit.take())
        } else {
            None
        };
        if let Some(meta) = x509_meta {
            crate::mtls::x509_user::record_success_meta(
                state,
                client_ctx,
                org_id,
                identity.user_id,
                &meta,
                Some(&flow.request.client_id),
            )
            .await;
        } else {
            login_hardening::record_sign_in(
                state,
                identity.user_id,
                org_id,
                client_ctx,
                if identity.amr.iter().any(|m| m == "x509") {
                    "x509"
                } else if identity.amr.iter().any(|m| m == "otp") {
                    "totp"
                } else if identity.amr.iter().any(|m| m == "hwk")
                    && identity.amr.iter().any(|m| m == "pwd")
                {
                    "webauthn"
                } else if identity.amr.iter().any(|m| m == "hwk") {
                    "passkey"
                } else if identity.amr.iter().any(|m| m == "mfa") {
                    "backup_code"
                } else if identity.amr.iter().any(|m| m == "pwd") {
                    "password"
                } else if identity.federated_org.is_some() {
                    "federated"
                } else {
                    "passkey"
                },
            )
            .await;
        }
    }
    if let Some(interaction) = flow.interaction.as_mut() {
        interaction.state.session_id = Some(new.session_id);
        interaction::save(state, interaction).await?;
    }
    flow.browser = super::super::interaction::session_by_id(state, new.session_id).await?;
    Ok(Established::Session(new.session_id))
}

pub(super) struct CodeSubject<'a> {
    identity: &'a Identity,
    org_id: Uuid,
    session_id: Uuid,
    acr: String,
}

pub(super) async fn issue_code(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    flow: &mut Flow,
    subject: CodeSubject<'_>,
) -> Result<Response, Rejection> {
    let CodeSubject {
        identity,
        org_id,
        session_id,
        acr,
    } = subject;
    if let Some(interaction) = &flow.interaction {
        // Exactly one completion per interaction (a double submit gets the
        // error page, not a second code).
        let completed = state
            .provider
            .oidc
            .complete_interaction(interaction.id, Utc::now())
            .await
            .map_err(|e| crate::internal_error("completing the interaction", e))?;
        if !completed {
            return Err(page("invalid_request", "error.interaction_expired"));
        }
    }
    // RFC 9126 §4, §7.3: a pushed request authorizes once.
    if let Some(hash) = &flow.request.pushed_request {
        let first = state
            .provider
            .pushed
            .consume_pushed_request(hash, Utc::now())
            .await
            .map_err(|e| crate::internal_error("consuming a pushed request", e))?;
        if !first {
            return Err(error(
                flow,
                "invalid_request_uri",
                "the request_uri was already used",
            ));
        }
    }
    let settings = state.org_settings(org_id).await?;
    let request = &flow.request;
    // `response_type=none` (OAuth 2.0 Multiple Response Types): the browser
    // session is enough. No code and no token. Implicit and hybrid types are
    // refused earlier, because they would put a token in the front channel.
    let issued_code = if request.response_type_none {
        None
    } else {
        // RFC 9396 §7.1: what is granted is what was asked, enriched.
        let authorization_details = request
            .authorization_details
            .as_ref()
            .and_then(Value::as_array)
            .map(|entries| Value::Array(settings.grants.details.enrich(entries)));
        let code = generate_authorization_code();
        // FAPI 2.0 §5.3.2.1-11: at most 60 seconds.
        let effective_fapi = crate::fapi::profile_for_org(state, &flow.client, Some(org_id))
            .await?
            .max(request.fapi_profile);
        let code_ttl = if effective_fapi.is_fapi() {
            settings.oauth.code_ttl.min(chrono::Duration::seconds(
                crate::fapi::FAPI_MAX_CODE_TTL_SECONDS,
            ))
        } else {
            settings.oauth.code_ttl
        };
        let now = Utc::now();
        let offline = request.scopes.iter().any(|scope| scope == "offline_access");
        state
            .provider
            .authorization
            .create_code(&AuthorizationCode {
                code_hash: hash_authorization_code(&code),
                client_id: flow.client.client_id.clone(),
                redirect_uri: request.redirect_uri.clone(),
                effective_redirect_uri: request.effective_redirect_uri.clone(),
                user_id: identity.user_id,
                org_id,
                session_id,
                scopes: request.scopes.clone(),
                resources: request.resources.clone(),
                code_challenge: request.code_challenge.clone(),
                code_challenge_method: request.code_challenge_method.clone(),
                nonce: request.nonce.clone(),
                auth_time: identity.auth_time,
                acr: Some(acr),
                amr: identity.amr.clone(),
                claims: match request.max_age {
                    Some(_) => Some(asking_for_auth_time(request.claims.clone())),
                    None => request.claims.clone(),
                },
                openid: request.openid,
                offline_access: offline,
                dpop_jkt: request.dpop_jkt.clone(),
                authorization_details,
                additional_params: request.additional_params.clone(),
                created_at: now,
                expires_at: now + code_ttl,
                consumed_at: None,
            })
            .await
            .map_err(|e| crate::internal_error("storing the authorization code", e))?;
        Some(code)
    };
    // The RPs of this session: front- and back-channel logout reach them.
    // `response_type=none` still signs the browser in, so the client is one of them.
    crate::logout::record_grant(
        state,
        session_id,
        &flow.client.client_id,
        identity.user_id,
        org_id,
    )
    .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationGranted)
            .org(org_id)
            .actor_user(identity.user_id)
            .metadata(serde_json::json!({
                "clientId": flow.client.client_id,
                "scope": request.scopes.join(" "),
                "responseType": if request.response_type_none { "none" } else { "code" },
            })),
    )
    .await;
    let mut params = Vec::new();
    if let Some(code) = issued_code {
        params.push(("code", code));
    }
    if let Some(value) = &request.state {
        params.push(("state", value.clone()));
    }
    // OpenID Connect Session Management: the state the RP's iframe checks,
    // and the browser state the OP iframe checks it against.
    // Under a Keycloak realm, `session_state` is the session's `sid`, which
    // Keycloak's login status iframe checks against `KEYCLOAK_SESSION`.
    if request.openid {
        // Keycloak omits `session_state` only when the client attribute is
        // `true`. The browser-state cookie still records the session.
        let exclude_session_state =
            client_flag(state, &flow.client.client_id, EXCLUDE_SESSION_STATE).await;
        if !exclude_session_state {
            let session_state = if crate::keycloak::current().is_some() {
                Some(crate::keycloak::login_status::sid(session_id))
            } else {
                crate::logout::session::authorization_session_state(
                    &flow.client.client_id,
                    &request.effective_redirect_uri,
                    session_id,
                )
            };
            if let Some(session_state) = session_state {
                params.push(("session_state", session_state));
            }
        }
        let remembered = flow.browser.as_ref().is_some_and(|b| b.remember_me);
        let lasting = settings.tokens.sessions.cookie(remembered);
        flow.cookies
            .extend(crate::logout::session::browser_state_cookie(
                &settings.auth,
                session_id,
                lasting,
            ));
        flow.cookies
            .extend(crate::keycloak::login_status::session_cookie(
                &settings.auth,
                session_id,
                lasting,
            ));
    }
    params.extend(crate::ui::required_action::response_params(flow));
    let locale = crate::ui::render::locale_for(headers, &request.ui_locales, None);
    let response = respond_to_client(
        state,
        headers,
        ClientResponse {
            issuer: &flow.config.issuer,
            client_id: &flow.client.client_id,
            redirect_uri: &request.effective_redirect_uri,
            mode: request.response_mode,
            params,
            theme_org: Some(org_id),
            locale,
        },
    )
    .await;
    Ok(interaction::with_cookies(
        response,
        std::mem::take(&mut flow.cookies),
    ))
}
