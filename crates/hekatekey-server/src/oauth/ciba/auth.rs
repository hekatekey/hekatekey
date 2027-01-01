use super::*;

// ── the backchannel authentication endpoint ──────────────────────────────

/// `POST /oauth/bc-authorize` success (§7.3).
#[derive(Serialize, ToSchema)]
pub struct BackchannelAuthenticationResponse {
    pub auth_req_id: String,
    pub expires_in: i64,
    /// Poll and ping clients only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<i64>,
}

pub(super) fn ciba_error(status: StatusCode, code: &'static str, description: &str) -> OAuthError {
    OAuthError::new(status, code, description.to_string())
}

pub(super) fn not_enabled() -> OAuthError {
    ciba_error(
        StatusCode::NOT_FOUND,
        "invalid_request",
        "backchannel authentication is not enabled on this server",
    )
}

/// Where the authentication parameters come from: the form, or a signed
/// request object.
pub(super) enum Source {
    Form(Params),
    Object(Map<String, Value>),
}

impl Source {
    pub(super) fn get(&self, name: &str) -> Result<Option<String>, OAuthError> {
        match self {
            Source::Form(params) => params
                .get(name)
                .map(|v| v.map(str::to_string))
                .map_err(|_| OAuthError::invalid_request(format!("{name} must appear once"))),
            Source::Object(claims) => Ok(match claims.get(name) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => Some(other.to_string()),
            }),
        }
    }

    pub(super) fn raw(&self, name: &str) -> Option<Value> {
        match self {
            Source::Form(params) => params
                .get(name)
                .ok()
                .flatten()
                .map(|v| Value::String(v.to_string())),
            Source::Object(claims) => claims.get(name).cloned().filter(|v| !v.is_null()),
        }
    }

    pub(super) fn all(&self, name: &str) -> Vec<String> {
        match self {
            Source::Form(params) => params.all(name).into_iter().map(str::to_string).collect(),
            Source::Object(claims) => match claims.get(name) {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            },
        }
    }
}

/// §7.1.1: verify a signed authentication request of `client`.
pub(super) async fn verify_signed_request(
    state: &HekatekeyState,
    client: &OAuthClient,
    profile: crate::fapi::FapiProfile,
    raw: &str,
) -> Result<Map<String, Value>, OAuthError> {
    let invalid = |why: String| {
        OAuthError::invalid_request(format!("the signed authentication request: {why}"))
    };
    if hekatekey_identity::jose::looks_like_jwe(raw.trim()) {
        return Err(invalid(
            "encrypted request objects are not supported".into(),
        ));
    }
    let jws = single_jwt(raw.trim()).map_err(|e| invalid(e.to_string()))?;
    let mut allowed: Vec<JwsAlgorithm> = match client
        .metadata
        .backchannel_authentication_request_signing_alg
        .as_deref()
        .and_then(JwsAlgorithm::parse)
    {
        Some(alg) => vec![alg],
        None => JwsAlgorithm::ASYMMETRIC.to_vec(),
    };
    if profile.is_fapi() {
        // FAPI 2.0 §5.4.1: PS256, ES256 or EdDSA.
        allowed.retain(|alg| crate::fapi::is_fapi_algorithm(*alg));
    }
    if jws.algorithm().is_some_and(JwsAlgorithm::is_symmetric) {
        return Err(invalid(
            "it must be signed with an asymmetric algorithm".into(),
        ));
    }
    let settings = state
        .global_settings()
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    if settings.tokens.pqc_only {
        allowed.retain(|alg| alg.is_post_quantum());
    }
    let mut verified = Err(invalid("the client has no registered keys".into()));
    for force in [false, true] {
        let keys = state
            .oauth
            .client_keys(client, force, &settings)
            .await
            .map_err(|e| invalid(format!("the client's keys: {e}")))?;
        let Some(keys) = keys else { break };
        verified = jws
            .verify(VerificationKeys::Public(&keys), &allowed)
            .map(|_| ())
            .map_err(|e| invalid(e.to_string()));
        if verified.is_ok() || client.inline_jwks().is_some() {
            break;
        }
    }
    verified?;
    let claims = jws.claims().map_err(|e| invalid(e.to_string()))?;
    let config = token_config(state, client.org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .ok_or_else(not_enabled)?;
    match audiences(&claims) {
        Ok(auds) if auds.iter().any(|aud| aud == &config.issuer) => {}
        _ => return Err(invalid("aud must be this issuer".into())),
    }
    let iss = string_claim(&claims, "iss").ok();
    let name = crate::keycloak::client_ids::named_in(&client.client_id, iss)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))?;
    if iss != Some(name.as_str()) {
        return Err(invalid("iss must be the client_id".into()));
    }
    for required in ["exp", "iat", "nbf", "jti"] {
        if !claims.contains_key(required) {
            return Err(invalid(format!("the {required} claim is required")));
        }
    }
    let now = Utc::now();
    let leeway = if profile.is_fapi() {
        crate::fapi::fapi_leeway_seconds(config.clock_leeway().num_seconds())
    } else {
        config.clock_leeway().num_seconds()
    };
    let exp = check_times(
        &claims,
        &TimeRules {
            now,
            leeway_seconds: leeway,
            require_exp: true,
            max_lifetime_seconds: Some(settings.clients.assertion_max_lifetime.num_seconds()),
        },
    )
    .map_err(|e| invalid(e.to_string()))?;
    // A request object is a short-lived thing (FAPI-CIBA §5.2.2): valid
    // from at most an hour ago, for at most an hour.
    let nbf = numeric_claim(&claims, "nbf")
        .map_err(|e| invalid(e.to_string()))?
        .ok_or_else(|| invalid("nbf must be a number".into()))?;
    if now.timestamp().saturating_sub(nbf) > MAX_REQUEST_OBJECT_LIFETIME {
        return Err(invalid("nbf is more than 60 minutes in the past".into()));
    }
    if exp.is_some_and(|exp| exp - nbf > MAX_REQUEST_OBJECT_LIFETIME) {
        return Err(invalid("exp is more than 60 minutes after nbf".into()));
    }
    let jti = string_claim(&claims, "jti").map_err(|e| invalid(e.to_string()))?;
    let until = exp
        .and_then(|exp| chrono::DateTime::from_timestamp(exp.saturating_add(leeway) + 1, 0))
        .unwrap_or(now + Duration::hours(1));
    let first_use = state
        .oauth
        .replay
        .record(&format!("ciba:{}", client.client_id), jti, until)
        .await
        .map_err(|e| OAuthError::server("recording a request object", e))?;
    if !first_use {
        return Err(invalid("this request object was already used".into()));
    }
    let mut parameters = claims;
    for claim in REQUEST_JWT_CLAIMS {
        parameters.remove(claim);
    }
    Ok(parameters)
}

/// The user `client` knows as `sub`. A pairwise `sub` is a hash, so it is
/// compared with the one of each member of `org_id`.
async fn user_of_subject(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Uuid,
    sub: &str,
) -> Result<Option<Uuid>, OAuthError> {
    let subjects = state
        .oauth
        .subject_resolver()
        .await
        .map_err(|e| OAuthError::server("subject identifiers", e))?;
    if let Ok(user_id) = Uuid::parse_str(sub) {
        return Ok(Some(user_id).filter(|id| subjects.subject_for(client, *id) == sub));
    }
    let members = state
        .orgs
        .list_members(org_id)
        .await
        .map_err(|e| OAuthError::server("listing the members", e))?;
    Ok(members
        .into_iter()
        .map(|member| member.user_id)
        .find(|id| subjects.subject_for(client, *id) == sub))
}

/// The user a hint names, as a member of `org_id` (§7.2).
pub(super) async fn resolve_user(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Uuid,
    hint: &UserHint,
) -> Result<Uuid, OAuthError> {
    let unknown = || {
        ciba_error(
            StatusCode::BAD_REQUEST,
            "unknown_user_id",
            "the hint does not name a user this client may ask",
        )
    };
    let user_id = match hint {
        UserHint::LoginHint(hint) => {
            if let Ok(id) = Uuid::parse_str(hint.trim()) {
                id
            } else {
                crate::auth::sign_in_name::member_id(state, org_id, hint)
                    .await
                    .map_err(|e| OAuthError::server("looking up the user", e.message()))?
                    .ok_or_else(unknown)?
            }
        }
        UserHint::IdTokenHint(token) => {
            let config = token_config(state, None)
                .await
                .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
                .ok_or_else(not_enabled)?;
            let jwks = state
                .tokens
                .jwks()
                .await
                .map_err(|e| OAuthError::server("loading the key set", e))?;
            // §14: an expired ID token is still a good hint; it must be
            // ours and issued to this client.
            let claims = hekatekey_identity::oidc::verify_id_token_hint_with_pqc(
                token,
                &jwks,
                &config.issuer,
                config.settings.pqc_only,
            )
            .map_err(|_| {
                OAuthError::invalid_request("id_token_hint is not an ID token this server issued")
            })?;
            let audience = crate::keycloak::client_ids::published(&client.client_id)
                .await
                .map_err(|e| OAuthError::server("client lookup", e))?;
            if !claims.aud.contains(&audience) {
                return Err(OAuthError::invalid_request(
                    "id_token_hint was not issued to this client",
                ));
            }
            user_of_subject(state, client, org_id, &claims.sub)
                .await?
                .ok_or_else(unknown)?
        }
        UserHint::LoginHintToken(_) => {
            return Err(ciba_error(
                StatusCode::BAD_REQUEST,
                "unknown_user_id",
                "login_hint_token is not supported by this server; use login_hint",
            ))
        }
    };
    match member_in_good_standing(state, org_id, user_id).await {
        Ok(Some(_)) => Ok(user_id),
        Ok(None) => Err(unknown()),
        Err(_) => Err(OAuthError::server(
            "checking membership",
            "membership check failed",
        )),
    }
}

/// The backchannel authentication endpoint (CIBA Core §7). See the module
/// doc comment.
#[utoipa::path(
    post,
    path = "/oauth/bc-authorize",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "client authentication; scope (with openid); one of login_hint, id_token_hint, login_hint_token; binding_message, requested_expiry, acr_values, client_notification_token, resource, authorization_details, claims — or a signed `request`"),
    responses(
        (status = 200, description = "Accepted", body = BackchannelAuthenticationResponse),
        (status = 400, description = "invalid_request, invalid_scope, unknown_user_id, invalid_binding_message, invalid_authorization_details, unauthorized_client", body = crate::auth::token_routes::OAuthErrorBody),
        (status = 401, description = "invalid_client", body = crate::auth::token_routes::OAuthErrorBody),
        (status = 403, description = "access_denied", body = crate::auth::token_routes::OAuthErrorBody),
        (status = 404, description = "CIBA is not enabled"),
    )
)]
pub async fn backchannel_authentication(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(&state, "oauth-bc-authorize", &client_ctx).await
    {
        return refused;
    }
    match authenticate_request(&state, &client_ctx, certificate, &headers, &body).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

/// The realm's CIBA policy, when this request came in under that realm.
/// A native `/oauth/bc-authorize` has none: the deployment's lifetime and
/// interval stay, and any one hint is accepted.
#[derive(Clone, Copy)]
struct RealmCibaPolicy {
    expires_in: Option<i64>,
    interval: Option<i64>,
    hint: Option<RealmHint>,
    /// The realm's delivery mode. `Absent` is not a realm request.
    delivery: RealmDelivery,
}

/// `cibaBackchannelTokenDeliveryMode`. Keycloak's supported policy modes
/// are poll and ping; an unset attribute is poll.
#[derive(Clone, Copy)]
enum RealmDelivery {
    Absent,
    Poll,
    Ping,
    Unsupported,
}

#[derive(Clone, Copy)]
enum RealmHint {
    Login,
    IdToken,
    LoginToken,
    Unknown,
}

impl RealmCibaPolicy {
    fn absent() -> Self {
        Self {
            expires_in: None,
            interval: None,
            hint: None,
            delivery: RealmDelivery::Absent,
        }
    }
}

async fn realm_ciba_policy(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<RealmCibaPolicy, OAuthError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(RealmCibaPolicy::absent());
    };
    if realm.org_id != org_id {
        return Ok(RealmCibaPolicy::absent());
    }
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| OAuthError::server("the realm's CIBA policy", e))?;
    let attributes = document.get("attributes");
    let attr = |name: &str| attributes.and_then(|value| value.get(name));
    Ok(RealmCibaPolicy {
        expires_in: bounded_attribute(attr("cibaExpiresIn"), 1, 3600),
        interval: bounded_attribute(attr("cibaInterval"), 1, 60),
        hint: realm_hint(attr("cibaAuthRequestedUserHint")),
        delivery: realm_delivery(attr("cibaBackchannelTokenDeliveryMode")),
    })
}

/// poll and ping, or poll when the attribute is absent. Anything else,
/// including push, is not a realm CIBA mode.
fn realm_delivery(value: Option<&Value>) -> RealmDelivery {
    match attribute_text(value).as_deref() {
        None | Some("poll") => RealmDelivery::Poll,
        Some("ping") => RealmDelivery::Ping,
        Some(_) => RealmDelivery::Unsupported,
    }
}

/// The mode a client with the CIBA grant and no mode of its own inherits.
fn realm_backed_mode(realm: RealmDelivery) -> Result<DeliveryMode, OAuthError> {
    match realm {
        RealmDelivery::Poll => Ok(DeliveryMode::Poll),
        RealmDelivery::Ping => Ok(DeliveryMode::Ping),
        RealmDelivery::Unsupported => Err(OAuthError::invalid_request(
            "unsupported CIBA backchannel token delivery mode",
        )),
        RealmDelivery::Absent => Err(OAuthError::unauthorized_client(
            "this client is not registered for backchannel authentication",
        )),
    }
}

/// A realm attribute as text: a trimmed string, or a JSON number.
/// Blank is none.
fn attribute_text(value: Option<&Value>) -> Option<String> {
    let text = match value? {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

/// `value` as a whole integer from `min` to `max`. Anything else is none,
/// and the deployment's number stays. A lifetime above 3600 seconds, or a
/// poll every 0 seconds, is not honored.
fn bounded_attribute(value: Option<&Value>, min: i64, max: i64) -> Option<i64> {
    attribute_text(value)?
        .parse::<i64>()
        .ok()
        .filter(|seconds| (min..=max).contains(seconds))
}

fn realm_hint(value: Option<&Value>) -> Option<RealmHint> {
    let text = attribute_text(value)?;
    Some(match text.as_str() {
        "login_hint" => RealmHint::Login,
        "id_token_hint" => RealmHint::IdToken,
        "login_hint_token" => RealmHint::LoginToken,
        _ => RealmHint::Unknown,
    })
}

/// The hint the realm named, when it named one. An unknown name is
/// refused. The named parameter must be present; `single_hint` still
/// refuses a second one. An unset attribute accepts any one of the three.
fn selected_hint(policy: RealmCibaPolicy, source: &Source) -> Result<(), OAuthError> {
    let Some(hint) = policy.hint else {
        return Ok(());
    };
    let name = match hint {
        RealmHint::Login => "login_hint",
        RealmHint::IdToken => "id_token_hint",
        RealmHint::LoginToken => "login_hint_token",
        RealmHint::Unknown => return Err(OAuthError::invalid_request("invalid user hint")),
    };
    match source.get(name)? {
        Some(value) if !value.trim().is_empty() => Ok(()),
        _ => Err(OAuthError::invalid_request(format!(
            "missing parameter: {name}"
        ))),
    }
}

pub(super) async fn authenticate_request(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    certificate: PresentedCertificate,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, OAuthError> {
    let settings = state
        .global_settings()
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    if !settings.grants.ciba_enabled {
        return Err(not_enabled());
    }
    if state.is_sealed() {
        return Err(ciba_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "this server is sealed",
        ));
    }
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Err(OAuthError::invalid_request(
            "the body must be application/x-www-form-urlencoded",
        ));
    }
    let params = Params::parse(body);
    if let Some(name) = params.first_repeated(&["resource"]) {
        return Err(OAuthError::invalid_request(format!(
            "`{name}` appears more than once"
        )));
    }
    let get = |name: &str| params.get(name).ok().flatten();

    // ── the client ──
    let credentials = PresentedCredentials::from_request(
        headers,
        get("client_id"),
        get("client_secret"),
        get("client_assertion_type"),
        get("client_assertion"),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(certificate.0.clone())
    .with_client_context(client_ctx.clone());
    if credentials.is_empty() || !credentials.is_for_oauth_client() {
        return Err(OAuthError::invalid_client(credentials.basic.is_some()));
    }
    let authenticated =
        authenticator::authenticate(state, &credentials, AuthEndpoint::BackchannelAuthentication)
            .await
            .map_err(crate::clients::jwt_bearer::client_auth_error)?;
    let client = authenticated.client.clone();
    let agent = crate::auth::agent_routes::agent_for_client(state, &client).await?;
    let mode = match (&agent, client.backchannel_delivery_mode()) {
        (Some(_), None) => DeliveryMode::Poll,
        (_, Some(mode)) if mode == DeliveryMode::Push || client.allows_grant(GRANT_CIBA) => mode,
        (None, None) if client.allows_grant(GRANT_CIBA) => {
            let org_id = client.org_id.ok_or_else(|| {
                OAuthError::unauthorized_client("a client of no organization cannot use CIBA")
            })?;
            let policy = realm_ciba_policy(state, org_id).await?;
            realm_backed_mode(policy.delivery)?
        }
        _ => {
            return Err(OAuthError::unauthorized_client(
                "this client is not registered for backchannel authentication",
            ))
        }
    };
    let org_id = client.org_id.ok_or_else(|| {
        OAuthError::unauthorized_client("a client of no organization cannot use CIBA")
    })?;
    // FAPI-CIBA §5.2.2 and RFC 9449/8705: push tokens are handed over
    // without a token request, so they cannot be sender-constrained.
    let fapi = authenticated.profile.is_fapi();
    let sender_constrained =
        client.metadata.requires_dpop() || client.metadata.requires_certificate_bound_tokens();
    if (fapi || sender_constrained) && mode == DeliveryMode::Push {
        return Err(OAuthError::unauthorized_client(
            "sender-constrained or FAPI clients must use poll or ping CIBA delivery, not push",
        ));
    }

    // ── the parameters (§7.1, §7.1.1) ──
    // FAPI-CIBA §5.2.2: a FAPI client's authentication requests are signed.
    let signed_required = fapi
        || client
            .metadata
            .backchannel_authentication_request_signing_alg
            .is_some();
    let source = match get("request") {
        Some(raw) => {
            if let Some(outside) = AUTHENTICATION_PARAMETERS
                .iter()
                .find(|name| !params.all(name).is_empty())
            {
                return Err(OAuthError::invalid_request(format!(
                    "with a signed request, `{outside}` must be inside it"
                )));
            }
            Source::Object(verify_signed_request(state, &client, authenticated.profile, raw).await?)
        }
        None if signed_required => {
            return Err(OAuthError::invalid_request(
                "this client must send a signed authentication request (request)",
            ))
        }
        None => Source::Form(params.clone()),
    };
    // Keycloak BackchannelAuthenticationEndpoint refuses a present
    // user_code. This server does not issue or check one. A repeated
    // form key counts as present. A JSON null does not.
    let user_code_sent = match &source {
        Source::Form(params) => params
            .get("user_code")
            .map(|value| value.is_some())
            .unwrap_or(true),
        Source::Object(claims) => claims
            .get("user_code")
            .is_some_and(|value| !value.is_null()),
    };
    if user_code_sent {
        return Err(OAuthError::invalid_request("User code not supported"));
    }
    let scope = source.get("scope")?;
    let scopes = requested_scopes(state, &client, scope.as_deref()).await?;
    if !scopes.iter().any(|s| s == "openid") {
        return Err(OAuthError::invalid_scope(
            "a backchannel authentication request must include the openid scope",
        ));
    }
    if let Some(agent) = &agent {
        // An agent's ceiling is on API scopes: the client scopes of a realm
        // release claims, as the OpenID Connect ones do.
        let api = crate::clients::jwt_bearer::registered_scopes(&client);
        let outside = scopes.iter().find(|scope| {
            !hekatekey_identity::oidc::OPENID_SCOPES.contains(&scope.as_str())
                && api.allows(scope)
                && !agent.allowed_scopes.allows(scope)
        });
        if let Some(outside) = outside {
            return Err(OAuthError::invalid_scope(format!(
                "this agent may not hold `{outside}`"
            )));
        }
    }
    let notification_token = source.get("client_notification_token")?;
    if mode.notifies() {
        match &notification_token {
            None => {
                return Err(OAuthError::invalid_request(
                    "client_notification_token is required for ping and push clients",
                ))
            }
            Some(token) if !is_valid_client_notification_token(token) => {
                return Err(OAuthError::invalid_request(
                    "client_notification_token must be at most 1024 characters of b64token syntax",
                ))
            }
            _ => {}
        }
    }
    let policy = realm_ciba_policy(state, org_id).await?;
    selected_hint(policy, &source)?;
    let hint = single_hint(
        source.get("login_hint")?.as_deref(),
        source.get("id_token_hint")?.as_deref(),
        source.get("login_hint_token")?.as_deref(),
    )
    .map_err(OAuthError::invalid_request)?;
    let user_id = resolve_user(state, &client, org_id, &hint).await?;
    if let Some(agent) = &agent {
        if agent.org_id != org_id || !agent.may_act_for_user(user_id, true) {
            return Err(ciba_error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "this agent may not act for this user (its mayActFor)",
            ));
        }
    }
    // The user is asked for only what their role holds.
    let role = member_in_good_standing(state, org_id, user_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))?;
    let scopes = within_role(state, org_id, role, &scopes)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let binding_message = source.get("binding_message")?;
    if let Some(message) = &binding_message {
        if !is_valid_binding_message(message) {
            return Err(ciba_error(
                StatusCode::BAD_REQUEST,
                "invalid_binding_message",
                "binding_message must be 1 to 100 characters of plain text",
            ));
        }
    }
    let requested_expiry = match source.raw("requested_expiry") {
        None => None,
        Some(value) => Some(parse_requested_expiry(&value).ok_or_else(|| {
            OAuthError::invalid_request("requested_expiry must be a positive integer")
        })?),
    };
    let org_settings = state
        .org_settings(org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let grants = &org_settings.grants;
    // A realm lifetime replaces the default and caps a longer request.
    // A shorter requested_expiry is kept. No realm attribute: the
    // deployment's default and its max, as before.
    let policy_expires = policy
        .expires_in
        .map(|seconds| seconds.min(grants.ciba_max_expiry));
    let expires_in = requested_expiry
        .unwrap_or(policy_expires.unwrap_or(grants.ciba_default_expiry))
        .min(policy_expires.unwrap_or(grants.ciba_max_expiry));
    let interval = policy.interval.unwrap_or(grants.ciba_interval);
    let acr_values: Vec<String> = source
        .get("acr_values")?
        .unwrap_or_default()
        .split(' ')
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect();
    let resources = requested_resources(state, Some(org_id), &source.all("resource")).await?;
    if let Some(agent) = &agent {
        // The agent's resource ceiling, as for its own tokens: an agent
        // limited to resources must name one of them.
        if resources.is_empty() && !agent.allowed_resources.is_empty() {
            return Err(OAuthError::invalid_target(
                "this agent must name one of its resources with `resource`",
            ));
        }
        if let Some(outside) = resources.iter().find(|r| !agent.allows_resource(r)) {
            return Err(OAuthError::invalid_target(format!(
                "this agent may not get tokens for `{outside}`"
            )));
        }
    }
    let authorization_details = match source.raw("authorization_details") {
        None => None,
        Some(value) => {
            let entries = match &value {
                Value::String(raw) => super::super::rar::check(raw, &grants.details, &client),
                other => super::super::rar::check_value(other, &grants.details, &client),
            }
            .map_err(|e| invalid_details(e.description()))?;
            Some(Value::Array(entries))
        }
    };
    let claims = match source.raw("claims") {
        None => None,
        Some(value) => {
            let text = match &value {
                Value::String(raw) => raw.clone(),
                other => other.to_string(),
            };
            ClaimsRequest::parse(&text).map_err(|e| OAuthError::invalid_request(e.to_string()))?;
            serde_json::from_str::<Value>(&text).ok()
        }
    };

    // ── store and tell ──
    let auth_req_id = generate_auth_req_id();
    let approval_id = Uuid::new_v4();
    let sealed = match (&notification_token, mode.notifies()) {
        (Some(token), true) => Some(seal_callback(
            state,
            approval_id,
            &CallbackSecrets {
                token: token.clone(),
                auth_req_id: auth_req_id.clone(),
            },
        )?),
        _ => None,
    };
    let expires_at = Utc::now() + Duration::seconds(expires_in);
    let parameters = BackchannelParameters {
        scopes,
        resources,
        acr_values,
        binding_message,
        authorization_details,
        claims,
    };
    state
        .provider
        .backchannel
        .create(NewBackchannelRequest {
            auth_req_id_hash: hash_auth_req_id(&auth_req_id),
            approval_id,
            client_id: client.client_id.clone(),
            org_id,
            user_id,
            agent_id: agent.as_ref().map(|a| a.agent_id),
            delivery_mode: mode,
            notification_endpoint: mode
                .notifies()
                .then(|| {
                    client
                        .metadata
                        .backchannel_client_notification_endpoint
                        .clone()
                })
                .flatten(),
            notification_token_sealed: sealed,
            parameters: parameters.clone(),
            csrf: interaction::random_token(),
            interval_seconds: interval,
            expires_at,
        })
        .await
        .map_err(|e| OAuthError::server("storing a backchannel request", e))?;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationRequested)
            .org(org_id)
            .target_user(user_id)
            .metadata(json!({
                "grant": GRANT_CIBA,
                "clientId": client.client_id,
                "agentId": agent.as_ref().map(|a| a.agent_id),
                "approvalId": approval_id,
                "scope": parameters.scopes.join(" "),
                "bindingMessage": parameters.binding_message,
                "authorizationDetails": parameters.authorization_details,
            })),
    )
    .await;
    notify_user(
        state,
        UserNoticeInput {
            client: &client,
            agent: agent.as_ref(),
            org_id,
            user_id,
            approval_id,
            parameters: &parameters,
            expires_at,
        },
    )
    .await;
    let mut response = (
        StatusCode::OK,
        Json(BackchannelAuthenticationResponse {
            auth_req_id,
            expires_in,
            interval: (mode != DeliveryMode::Push).then_some(interval),
        }),
    )
        .into_response();
    super::super::no_store(&mut response);
    Ok(response)
}

pub(super) struct UserNoticeInput<'a> {
    client: &'a OAuthClient,
    agent: Option<&'a Agent>,
    org_id: Uuid,
    user_id: Uuid,
    approval_id: Uuid,
    parameters: &'a BackchannelParameters,
    expires_at: chrono::DateTime<Utc>,
}

/// Tell the user (in the background): email, and every plugged-in notifier.
pub(super) async fn notify_user(state: &HekatekeyState, input: UserNoticeInput<'_>) {
    let UserNoticeInput {
        client,
        agent,
        org_id,
        user_id,
        approval_id,
        parameters,
        expires_at,
    } = input;
    let Ok(Some(config)) = token_config(state, None).await else {
        return;
    };
    let Ok(settings) = state.org_settings(org_id).await else {
        return;
    };
    let Ok(user) = state.orgs.get_user(user_id).await else {
        return;
    };
    let email = match user.email {
        Some(email) => Some(email),
        None => crate::auth::sign_in_name::directory_email(&state.storage, Some(org_id), user_id)
            .await
            .unwrap_or_default(),
    };
    let summary = parameters
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| super::super::rar::summary_lines(&settings.grants.details, entries))
        .unwrap_or_default();
    let notice = ApprovalNotice {
        approval_id,
        user_id,
        email,
        org_id,
        client_name: client.display_name(None),
        agent_name: agent.map(|a| a.name.clone()),
        binding_message: parameters.binding_message.clone(),
        summary,
        approve_url: config.endpoint_url(&format!("/approve/{approval_id}")),
        expires_at,
    };
    let mut notifiers = state.provider.notifiers.approval_notifiers();
    if settings.grants.ciba_notify_by_email {
        let notifier = EmailNotifier(state.clone(), settings);
        notifiers.insert(0, Arc::new(notifier));
    }
    tokio::spawn(async move {
        for notifier in notifiers {
            if let Err(e) = notifier.notify(&notice).await {
                tracing::warn!(error = %e, approval_id = %notice.approval_id, "an approval notifier failed");
            }
        }
    });
}

/// The default notifier: an email with the approval link.
pub(super) struct EmailNotifier(HekatekeyState, Arc<crate::settings::EffectiveSettings>);

#[async_trait]
impl ApprovalNotifier for EmailNotifier {
    async fn notify(&self, notice: &ApprovalNotice) -> Result<(), hekatekey_core::Error> {
        let Some(message) = approval_email(notice) else {
            return Ok(());
        };
        let mailer = crate::keycloak::mail::mailer_of(&self.0, notice.org_id, &self.1).await?;
        mailer.send(&message).await
    }
}
