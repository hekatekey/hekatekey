use super::*;

// ── parsing ──────────────────────────────────────────────────────────────

/// `scope`-token grammar (RFC 6749 §3.3): %x21 / %x23-5B / %x5D-7E.
pub(super) fn is_scope_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

/// Where an authorization request's parameters come from.
pub(crate) enum Origin {
    /// The front channel, `GET|POST /oauth/authorize`: a plain request, a
    /// request object (RFC 9101), or the `request_uri` of a pushed request
    /// (RFC 9126), resolved here.
    Front,
    /// `POST /oauth/par`: `client` authenticated (held to `profile`), and
    /// the parameters are the request object's when `signed`.
    Pushed {
        client: Box<OAuthClient>,
        signed: bool,
        profile: crate::fapi::FapiProfile,
    },
}

/// A pushed request an authorization request came from.
pub(super) struct PushedSource {
    request_uri_hash: String,
    signed: bool,
    /// Why it cannot be used (expired, or already used): answered at the
    /// client's redirect URI as `invalid_request_uri`.
    unusable: Option<&'static str>,
}

/// Resolve a front-channel `request_uri` naming a pushed request of
/// `client`: its stored parameters replace the request's (RFC 9126 §4:
/// only the pushed parameters apply). A value this server never issued, or
/// one another client pushed, is an error page — there is no redirect URI
/// to trust.
pub(super) async fn resolve_pushed(
    state: &HekatekeyState,
    client: &OAuthClient,
    request_uri: &str,
) -> Result<(Params, PushedSource), Rejection> {
    use hekatekey_identity::par::hash_request_uri;
    let hash = hash_request_uri(request_uri);
    let stored = state
        .provider
        .pushed
        .find_pushed_request(&hash)
        .await
        .map_err(|e| Rejection::Server(crate::internal_error("reading a pushed request", e)))?;
    let Some(stored) = stored.filter(|stored| stored.client_id == client.client_id) else {
        return Err(page("invalid_request_uri", "error.invalid_request_uri"));
    };
    let now = Utc::now();
    let unusable = if stored.consumed_at.is_some() {
        Some("the request_uri was already used")
    } else if stored.is_expired(now) {
        Some("the request_uri has expired")
    } else {
        None
    };
    let mut pairs = stored.parameters.clone();
    if !pairs.iter().any(|(name, _)| name == "client_id") {
        pairs.push(("client_id".to_string(), client.client_id.clone()));
    }
    Ok((
        Params::from_pairs(pairs),
        PushedSource {
            request_uri_hash: hash,
            signed: stored.signed,
            unusable,
        },
    ))
}

struct ResolvedClient {
    client: OAuthClient,
    policy: ClientPolicy,
    profile: crate::fapi::FapiProfile,
    pushed_client_signed: Option<bool>,
}

struct ResolvedParams {
    params: Params,
    pushed: Option<PushedSource>,
    signed: bool,
    from_par: bool,
    object_error: Option<(&'static str, String)>,
}

struct PkceParams {
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

struct OidcParams {
    prompt: Prompt,
    max_age: Option<i64>,
    ui_locales: Vec<String>,
    claims_locales: Vec<String>,
    acr_values: Vec<String>,
    display: Option<String>,
    kc_action: Option<String>,
    idp_hint: Option<String>,
    login_hint: Option<String>,
    claims: Option<Value>,
    id_token_hint_sub: Option<String>,
}

fn get_param(params: &Params, name: &str) -> Option<String> {
    params.get(name).ok().flatten().map(str::to_string)
}

fn split_space(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(' ')
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

/// Validate `params` into an [`AuthorizationRequest`] and its client. See
/// the module doc comment for the order.
pub(crate) async fn parse_request(
    state: &HekatekeyState,
    config: &TokenConfig,
    params: Params,
    headers: &HeaderMap,
    origin: Origin,
) -> Result<(AuthorizationRequest, OAuthClient, ClientPolicy), Rejection> {
    // PAR answers the caller, so an excess or oversized parameter is
    // `invalid_request`. The browser path still drops it. Captured before
    // `origin` moves into the client lookup.
    let fail_fast = matches!(origin, Origin::Pushed { .. });
    // 1. The client and where to answer it.
    let resolved_client = resolve_client_and_profile(state, &params, origin).await?;
    let client = resolved_client.client;
    let policy = resolved_client.policy;
    let profile = resolved_client.profile;

    // 2. Pushed requests (RFC 9126) and request objects (RFC 9101).
    let resolved = resolve_par_or_jar(
        state,
        &client,
        profile,
        params,
        resolved_client.pushed_client_signed,
    )
    .await?;
    let (requested_redirect, effective_redirect_uri) =
        validate_client_redirect(state, &client, &resolved.params).await?;

    // 3. From here on, errors go to the client.
    let state_param = get_param(&resolved.params, "state");
    let mut target = RequestTarget {
        redirect_uri: effective_redirect_uri.clone(),
        mode: ResponseMode::Query,
        state: state_param.clone(),
        client_id: client.client_id.clone(),
    };
    let response_mode = parse_response_mode(&client, profile, &resolved.params, &mut target)?;
    let response_type_none =
        validate_transport_and_response_type(state, &client, profile, &resolved, &target).await?;

    let (scopes, openid) = parse_scopes(state, &client, &resolved.params, &target).await?;
    let pkce = parse_pkce(
        &client,
        &policy,
        profile,
        openid,
        response_type_none,
        &resolved.params,
        &target,
    )?;
    let oidc = parse_oidc_parameters(state, config, &client, &resolved.params, &target).await?;
    let resources =
        parse_resources(state, config, &client, &policy, &resolved.params, &target).await?;
    let (dpop_jkt, authorization_details) =
        parse_dpop_and_rar(state, &client, &policy, &resolved.params, &target).await?;
    let organization =
        parse_organization(state, &client, &policy, &resolved.params, headers, &target).await?;

    Ok((
        AuthorizationRequest {
            client_id: client.client_id.clone(),
            redirect_uri: requested_redirect,
            effective_redirect_uri,
            response_mode,
            state: state_param,
            scopes,
            openid,
            nonce: pkce.nonce,
            code_challenge: pkce.code_challenge,
            code_challenge_method: pkce.code_challenge_method,
            prompt: oidc.prompt,
            max_age: oidc.max_age,
            id_token_hint_sub: oidc.id_token_hint_sub,
            login_hint: oidc.login_hint,
            ui_locales: oidc.ui_locales,
            claims_locales: oidc.claims_locales,
            acr_values: oidc.acr_values,
            display: oidc.display,
            claims: oidc.claims,
            resources,
            organization,
            dpop_jkt,
            authorization_details,
            device: None,
            approval: None,
            saml: None,
            pushed_request: resolved.pushed.map(|source| source.request_uri_hash),
            signed_request: resolved.signed,
            fapi_profile: profile,
            kc_action: oidc.kc_action,
            idp_hint: oidc.idp_hint,
            response_type_none,
            additional_params: if fail_fast {
                super::additional::require_additional_params(&resolved.params)
                    .map_err(|description| target.error("invalid_request", description))?
            } else {
                super::additional::kept_additional_params(&resolved.params)
            },
        },
        client,
        policy,
    ))
}

async fn resolve_client_and_profile(
    state: &HekatekeyState,
    params: &Params,
    origin: Origin,
) -> Result<ResolvedClient, Rejection> {
    let (client, pushed_client_signed, pushed_profile) = match origin {
        Origin::Pushed {
            client,
            signed,
            profile,
        } => (*client, Some(signed), Some(profile)),
        Origin::Front => {
            let client_id = match params.get("client_id") {
                Ok(Some(id)) => id.to_string(),
                Ok(None) | Err(_) => return Err(page("invalid_request", "error.invalid_client")),
            };
            let client = match crate::clients::lookup_client(state, &client_id, None).await {
                Ok(client) => client,
                Err(crate::clients::ClientLookupError::Server(e)) => {
                    return Err(Rejection::Server(crate::internal_error("client lookup", e)))
                }
                Err(_) => return Err(page("invalid_request", "error.invalid_client")),
            };
            (client, None, None)
        }
    };
    let policy = super::super::resources::client_policy(state, &client).await?;
    let profile = match pushed_profile {
        Some(profile) => profile,
        None => crate::fapi::profile_for(state, &client).await?,
    };
    Ok(ResolvedClient {
        client,
        policy,
        profile,
        pushed_client_signed,
    })
}

/// Pushed requests (RFC 9126) and request objects (RFC 9101): when the request
/// carries one, its parameters are the ONLY ones used (RFC 9126 §4,
/// RFC 9101 §5, §6.3).
async fn resolve_par_or_jar(
    state: &HekatekeyState,
    client: &OAuthClient,
    profile: crate::fapi::FapiProfile,
    mut params: Params,
    pushed_client_signed: Option<bool>,
) -> Result<ResolvedParams, Rejection> {
    if let Some(signed) = pushed_client_signed {
        return Ok(ResolvedParams {
            params,
            pushed: None,
            signed,
            from_par: true,
            object_error: None,
        });
    }
    let pushed_uri = params
        .get("request_uri")
        .ok()
        .flatten()
        .filter(|uri| uri.starts_with(hekatekey_identity::par::REQUEST_URI_PREFIX))
        .map(str::to_string);
    if let Some(uri) = pushed_uri {
        if params.get("request").ok().flatten().is_some() {
            return Err(page("invalid_request", "error.invalid_request"));
        }
        let (stored, source) = resolve_pushed(state, client, &uri).await?;
        let signed = source.signed;
        return Ok(ResolvedParams {
            params: stored,
            pushed: Some(source),
            signed,
            from_par: true,
            object_error: None,
        });
    }
    let mut signed = false;
    let object_error = match crate::clients::request_object::verify_authorization_request_under(
        state,
        client,
        params.get("client_id").ok().flatten(),
        params.get("request").ok().flatten(),
        params.get("request_uri").ok().flatten(),
        profile,
        true,
    )
    .await
    {
        Ok(Some(object)) => {
            params = params_from_request_object(object, &client.client_id);
            signed = true;
            None
        }
        Ok(None) => None,
        Err(e) => Some((e.code(), e.description())),
    };
    Ok(ResolvedParams {
        params,
        pushed: None,
        signed,
        from_par: false,
        object_error,
    })
}

fn params_from_request_object(
    object: hekatekey_identity::request_object::RequestParameters,
    client_id: &str,
) -> Params {
    let mut pairs: Vec<(String, String)> = object
        .parameters
        .keys()
        .filter_map(|name| object.get(name).map(|value| (name.clone(), value)))
        .collect();
    pairs.retain(|(name, _)| name != "request" && name != "request_uri");
    if !pairs.iter().any(|(name, _)| name == "client_id") {
        pairs.push(("client_id".to_string(), client_id.to_string()));
    }
    Params::from_pairs(pairs)
}

async fn validate_client_redirect(
    state: &HekatekeyState,
    client: &OAuthClient,
    params: &Params,
) -> Result<(Option<String>, String), Rejection> {
    let requested_redirect = params
        .get("redirect_uri")
        .map_err(|_| page("invalid_request", "error.invalid_redirect_uri"))?
        .map(str::to_string);
    let loopback_http = state
        .global_settings()
        .await?
        .oauth
        .allow_loopback_http_redirects;
    let effective_redirect_uri = resolve_redirect_uri(client, requested_redirect.as_deref())
        .filter(|uri| redirect_scheme_allowed(client, uri, loopback_http))
        .ok_or_else(|| page("invalid_request", "error.invalid_redirect_uri"))?;
    Ok((requested_redirect, effective_redirect_uri))
}

fn parse_response_mode(
    client: &OAuthClient,
    profile: crate::fapi::FapiProfile,
    params: &Params,
    target: &mut RequestTarget,
) -> Result<ResponseMode, Rejection> {
    let response_mode = match params.get("response_mode") {
        Ok(None) => ResponseMode::Query,
        Ok(Some(raw)) => match ResponseMode::parse(raw) {
            // The JWT modes answer even this error signed.
            Some(mode) if !client.metadata.allows_response_mode(raw) => {
                target.mode = mode;
                return Err(target.error(
                    "invalid_request",
                    format!("this client may not use response_mode={raw} (response_modes)"),
                ));
            }
            Some(mode) => mode,
            None => {
                return Err(target.error(
                    "invalid_request",
                    "response_mode must be query, fragment, form_post, jwt, query.jwt, fragment.jwt or form_post.jwt",
                ))
            }
        },
        Err(_) => return Err(target.error("invalid_request", "response_mode must appear once")),
    };
    target.mode = response_mode;
    // FAPI 2.0 Message Signing §5.4.1: JWT-secured responses only.
    if profile.signs_messages() && !response_mode.is_jwt() {
        return Err(target.error(
            "invalid_request",
            "under FAPI 2.0 Message Signing the response_mode must be jwt, query.jwt or form_post.jwt",
        ));
    }
    Ok(response_mode)
}

async fn validate_transport_and_response_type(
    state: &HekatekeyState,
    client: &OAuthClient,
    profile: crate::fapi::FapiProfile,
    resolved: &ResolvedParams,
    target: &RequestTarget,
) -> Result<bool, Rejection> {
    if let Some((error, description)) = &resolved.object_error {
        return Err(target.error(error, description.clone()));
    }
    if let Some(reason) = resolved.pushed.as_ref().and_then(|source| source.unusable) {
        return Err(target.error("invalid_request_uri", reason));
    }
    // RFC 9126 §5, §6: pushed authorization requests only, server-wide or
    // for this client.
    let par_required = state
        .global_settings()
        .await?
        .oauth
        .require_pushed_authorization_requests
        || client.metadata.requires_pushed_requests()
        // FAPI 2.0 §5.3.2.2-3.
        || profile.is_fapi();
    if par_required && !resolved.from_par {
        return Err(target.error(
            "invalid_request",
            "this client must push its authorization requests to the pushed authorization request endpoint",
        ));
    }
    // RFC 9101 §10.5, RFC 9126 §2.3: a pushed request that had to be a
    // signed request object.
    if resolved.from_par && !resolved.signed {
        let settings = match client.org_id {
            Some(org) => state.org_settings(org).await?,
            None => state.global_settings().await?,
        };
        if settings.clients.require_signed_request_object
            || client.metadata.require_signed_request_object == Some(true)
            || profile.signs_messages()
        {
            return Err(target.error(
                "invalid_request",
                "this client must send its authorization request as a signed request object",
            ));
        }
    }
    if let Some(name) = resolved.params.first_repeated(&["resource"]) {
        return Err(target.error(
            "invalid_request",
            format!("{name} must appear at most once"),
        ));
    }
    // `none` establishes the session and redirects with no code and no
    // token (OAuth 2.0 Multiple Response Types). Implicit and hybrid types
    // put a token in the front channel and stay refused.
    let response_type_none = match get_param(&resolved.params, "response_type").as_deref() {
        None => return Err(target.error("invalid_request", "response_type is required")),
        Some("code") => false,
        Some("none") => {
            if profile.is_fapi() {
                return Err(target.error(
                    "unsupported_response_type",
                    "response_type=none is not part of the FAPI 2.0 profile",
                ));
            }
            true
        }
        Some(
            "token"
            | "id_token"
            | "id_token token"
            | "code id_token"
            | "code token"
            | "code id_token token",
        ) => {
            return Err(target.error(
                "unsupported_response_type",
                "implicit and hybrid response types are not supported",
            ))
        }
        Some(_) => {
            return Err(target.error(
                "unsupported_response_type",
                "only response_type=code and response_type=none are supported",
            ))
        }
    };
    if !response_type_none
        && (!client.allows_response_type("code") || !client.allows_grant(GRANT_AUTHORIZATION_CODE))
    {
        return Err(target.error(
            "unauthorized_client",
            "this client may not use the authorization code grant",
        ));
    }
    Ok(response_type_none)
}

async fn parse_scopes(
    state: &HekatekeyState,
    client: &OAuthClient,
    params: &Params,
    target: &RequestTarget,
) -> Result<(Vec<String>, bool), Rejection> {
    // Scope: the OpenID Connect scopes, and the API scopes the client
    // registered (as far as the catalog still has them).
    let catalog = state
        .global_settings()
        .await?
        .scope_catalog
        .scopes()
        .clone();
    let registered = crate::clients::jwt_bearer::registered_scopes(client).intersect(&catalog);
    let api = |name: &str| is_valid_scope_name(name) && registered.allows(name);
    let unavailable = |name: &str| {
        target.error(
            "invalid_scope",
            format!(
                "the scope `{}` is not available to this client",
                sanitize_description(name)
            ),
        )
    };
    let in_realm = crate::keycloak::current().is_some();
    let mut scopes: Vec<String> = Vec::new();
    for token in get_param(params, "scope")
        .unwrap_or_default()
        .split(' ')
        .filter(|t| !t.is_empty())
    {
        if !is_scope_token(token) {
            return Err(target.error("invalid_scope", "a scope value has forbidden characters"));
        }
        if !in_realm && !OPENID_SCOPES.contains(&token) && !api(token) {
            return Err(unavailable(token));
        }
        scopes.push(token.to_string());
    }
    // In a realm the OpenID Connect scopes are the client's client scopes.
    // `with_defaults` already sorted them and kept each parameterized
    // scope's values in the order the request named them.
    let mut from_realm = false;
    if let Some(found) = crate::keycloak::claims::requested_scopes(&client.client_id, &scopes, api)
        .await
        .map_err(|e| crate::internal_error("the client's scopes", e))?
    {
        scopes = found.map_err(|name| unavailable(&name))?;
        from_realm = true;
    }
    if !from_realm {
        scopes.sort();
        scopes.dedup();
    }
    let openid = scopes.iter().any(|scope| scope == "openid");
    // On a realm client Keycloak keeps `offline_access` when the request
    // does not ask for `openid`. Outside a realm it is an OpenID scope and
    // is dropped unless `openid` was asked. It is also dropped when the
    // client cannot be given a refresh token.
    if (!from_realm && !openid) || !client.allows_grant(GRANT_REFRESH_TOKEN) {
        scopes.retain(|scope| scope != "offline_access");
    }
    Ok((scopes, openid))
}

fn parse_pkce(
    client: &OAuthClient,
    policy: &ClientPolicy,
    profile: crate::fapi::FapiProfile,
    openid: bool,
    response_type_none: bool,
    params: &Params,
    target: &RequestTarget,
) -> Result<PkceParams, Rejection> {
    let nonce = get_param(params, "nonce");
    let code_challenge = get_param(params, "code_challenge");
    let code_challenge_method = get_param(params, "code_challenge_method");
    match (&code_challenge, code_challenge_method.as_deref()) {
        (None, Some(_)) => {
            return Err(target.error(
                "invalid_request",
                "code_challenge_method without code_challenge",
            ))
        }
        (Some(_), Some(m)) if m != PKCE_METHOD_S256 => {
            return Err(target.error(
                "invalid_request",
                "code_challenge_method must be S256 (plain is not supported)",
            ))
        }
        (Some(_), None) => {
            return Err(target.error(
                "invalid_request",
                "code_challenge_method is required (S256)",
            ))
        }
        (Some(value), _) if !is_valid_pkce_value(value) => {
            return Err(target.error(
                "invalid_request",
                "code_challenge must be 43 to 128 unreserved characters",
            ))
        }
        _ => {}
    }
    // FAPI 2.0 §5.3.2.2-5: PKCE always, no exception.
    if code_challenge.is_none() && profile.is_fapi() {
        return Err(target.error(
            "invalid_request",
            "code_challenge is required (PKCE with S256, FAPI 2.0)",
        ));
    }
    // No code is issued, so there is nothing for PKCE to bind.
    if code_challenge.is_none() && !response_type_none {
        let confidential = client.client_type() == ClientType::Confidential;
        if !(confidential && openid && !policy.require_pkce) {
            return Err(target.error(
                "invalid_request",
                "code_challenge is required (PKCE with S256)",
            ));
        }
    }
    Ok(PkceParams {
        nonce,
        code_challenge,
        code_challenge_method,
    })
}

fn parse_prompt(params: &Params, target: &RequestTarget) -> Result<Prompt, Rejection> {
    let mut prompt = Prompt::default();
    for value in get_param(params, "prompt")
        .unwrap_or_default()
        .split(' ')
        .filter(|v| !v.is_empty())
    {
        match value {
            "none" => prompt.none = true,
            "login" => prompt.login = true,
            "consent" => prompt.consent = true,
            "select_account" => prompt.select_account = true,
            // Initiating User Registration via OpenID Connect 1.0 §4.1, as
            // Keycloak answers it for a realm without self-registration
            // (`AuthorizationEndpoint.java:248-251`): an error page, not a
            // response to the client. A Hekatekey organization (the realm)
            // gains members by invitation only.
            "create" => return Err(page("invalid_request", "error.registration_not_allowed")),
            _ => {}
        }
    }
    if prompt.none && (prompt.login || prompt.consent || prompt.select_account) {
        return Err(target.error(
            "invalid_request",
            "prompt=none cannot be combined with other values",
        ));
    }
    Ok(prompt)
}

async fn parse_oidc_parameters(
    state: &HekatekeyState,
    config: &TokenConfig,
    client: &OAuthClient,
    params: &Params,
    target: &RequestTarget,
) -> Result<OidcParams, Rejection> {
    let prompt = parse_prompt(params, target)?;
    let max_age_param = match get_param(params, "max_age") {
        None => None,
        Some(raw) => match raw.parse::<i64>() {
            Ok(value) if value >= 0 => Some(value),
            _ => {
                return Err(
                    target.error("invalid_request", "max_age must be a non-negative integer")
                )
            }
        },
    };
    // The client's registered default_max_age applies when the request
    // names none (OpenID Connect Registration §2).
    let max_age = client.effective_max_age(max_age_param);
    let ui_locales = split_space(get_param(params, "ui_locales"));
    let claims_locales = split_space(get_param(params, "claims_locales"));
    let acr_values =
        client.effective_acr_values(Some(&split_space(get_param(params, "acr_values"))));
    let display = get_param(params, "display");
    // Keycloak's `kc_action` (`AuthorizationEndpoint.java:484-491`): the
    // alias before any `:parameter`. A realm parameter only.
    let kc_action = crate::keycloak::current()
        .and(get_param(params, "kc_action"))
        .and_then(|raw| raw.split(':').next().map(str::to_string))
        .filter(|alias| !alias.is_empty());
    // An empty `kc_idp_hint` says something, unlike OAuth's parameters.
    let mut pairs = params.pairs().iter();
    let no_provider = pairs.any(|(name, value)| name == "kc_idp_hint" && value.is_empty());
    let idp_hint = get_param(params, "kc_idp_hint")
        .or_else(|| no_provider.then(String::new))
        .or_else(|| get_param(params, "idp_hint"))
        .and_then(|raw| crate::broker::parse_hint(&raw));
    let login_hint = get_param(params, "login_hint").filter(|hint| hint.len() <= 320);

    let claims = match get_param(params, "claims") {
        None => None,
        Some(raw) => match ClaimsRequest::parse(&raw) {
            Ok(_) => serde_json::from_str::<Value>(&raw).ok(),
            Err(e) => return Err(target.error("invalid_request", e.to_string())),
        },
    };
    let id_token_hint_sub =
        verify_id_token_hint_param(state, config, client, params, target).await?;
    Ok(OidcParams {
        prompt,
        max_age,
        ui_locales,
        claims_locales,
        acr_values,
        display,
        kc_action,
        idp_hint,
        login_hint,
        claims,
        id_token_hint_sub,
    })
}

async fn verify_id_token_hint_param(
    state: &HekatekeyState,
    config: &TokenConfig,
    client: &OAuthClient,
    params: &Params,
    target: &RequestTarget,
) -> Result<Option<String>, Rejection> {
    let Some(hint) = get_param(params, "id_token_hint") else {
        return Ok(None);
    };
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| Rejection::Server(crate::internal_error("loading the key set", e)))?;
    let audience = crate::keycloak::client_ids::published(&client.client_id)
        .await
        .map_err(|e| Rejection::Server(crate::internal_error("client lookup", e)))?;
    match verify_id_token_hint(&hint, &jwks, &config.issuer) {
        Ok(claims) if claims.aud.contains(&audience) => Ok(Some(claims.sub)),
        _ => Err(target.error(
            "invalid_request",
            "id_token_hint is not an ID token this server issued to this client",
        )),
    }
}

async fn parse_resources(
    state: &HekatekeyState,
    config: &TokenConfig,
    client: &OAuthClient,
    policy: &ClientPolicy,
    params: &Params,
    target: &RequestTarget,
) -> Result<Vec<String>, Rejection> {
    let mut resources: Vec<String> = Vec::new();
    for resource in params.all("resource") {
        if validate_resource_indicator(resource).is_err() {
            return Err(target.error(
                "invalid_target",
                "resource must be an absolute URI without a fragment",
            ));
        }
        // A client of one organization: check now. Otherwise the
        // organization is known only after sign-in; checked then.
        let only_org = client.org_id.filter(|_| !policy.all_organizations);
        if only_org.is_some() && !resource_available(state, config, resource, only_org).await? {
            return Err(target.error("invalid_target", "the resource is not registered"));
        }
        if !resources.iter().any(|known| known == resource) {
            resources.push(resource.to_string());
        }
    }
    Ok(resources)
}

async fn parse_dpop_and_rar(
    state: &HekatekeyState,
    client: &OAuthClient,
    policy: &ClientPolicy,
    params: &Params,
    target: &RequestTarget,
) -> Result<(Option<String>, Option<Value>), Rejection> {
    // dpop_jkt (RFC 9449 §10): the code is redeemable only with a proof by
    // this key.
    let dpop_jkt = match get_param(params, "dpop_jkt") {
        None => None,
        Some(raw) if crate::auth::dpop::is_valid_dpop_jkt(&raw) => Some(raw),
        Some(_) => {
            return Err(target.error(
                "invalid_request",
                "dpop_jkt must be a base64url SHA-256 JWK thumbprint",
            ))
        }
    };

    // authorization_details (RFC 9396), against the registry of the
    // client's organization (for a client of several organizations, the
    // global one now, the chosen organization's after sign-in).
    let authorization_details =
        match get_param(params, "authorization_details") {
            None => None,
            Some(raw) => {
                let only_org = client.org_id.filter(|_| !policy.all_organizations);
                let registry = super::super::rar::registry_for(state, only_org).await?;
                match super::super::rar::check(&raw, &registry, client) {
                    Ok(entries) => Some(Value::Array(entries)),
                    Err(e) => return Err(target.error(
                        hekatekey_identity::authorization_details::INVALID_AUTHORIZATION_DETAILS,
                        e.description().to_string(),
                    )),
                }
            }
        };
    Ok((dpop_jkt, authorization_details))
}

async fn parse_organization(
    state: &HekatekeyState,
    client: &OAuthClient,
    policy: &ClientPolicy,
    params: &Params,
    headers: &HeaderMap,
    target: &RequestTarget,
) -> Result<Option<RequestedOrganization>, Rejection> {
    let scoped_org = host_org(state, headers).await?;
    let organization = match get_param(params, "organization") {
        Some(raw) => {
            let org_id = match Uuid::parse_str(&raw) {
                Ok(id) => state.orgs_exists(id).await?.then_some(id),
                Err(_) => state
                    .provider
                    .oidc
                    .organization_by_slug(&raw)
                    .await
                    .map(|found| found.map(|(org_id, _)| org_id))
                    .map_err(|e| {
                        Rejection::Server(crate::internal_error("organization lookup", e))
                    })?,
            };
            if let Some(host_org_id) = scoped_org {
                if org_id != Some(host_org_id) {
                    return Err(target.error(
                        "invalid_request",
                        "organization does not match this realm or domain",
                    ));
                }
            }
            Some(RequestedOrganization { raw, org_id })
        }
        None => scoped_org.map(|org_id| RequestedOrganization {
            raw: "custom-domain".to_string(),
            org_id: Some(org_id),
        }),
    };
    if let (Some(client_org), Some(requested), false) =
        (client.org_id, &organization, policy.all_organizations)
    {
        if requested.org_id.is_some() && requested.org_id != Some(client_org) {
            return Err(target.error(
                "invalid_request",
                "this client belongs to another organization",
            ));
        }
    }
    Ok(organization)
}

/// RFC 9700 §2.6, checked again at request time whatever the registration
/// allowed: an authorization response never travels over plain `http`,
/// except to a native client's loopback interface (RFC 8252 §7.3) — or,
/// with the development setting `oauth.allowLoopbackHttpRedirects`
/// (`loopback_http`), to any client's loopback interface.
pub(crate) fn redirect_scheme_allowed(
    client: &OAuthClient,
    uri: &str,
    loopback_http: bool,
) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.scheme() != "http" {
        return true;
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    loopback
        && (loopback_http
            || client.application_type()
                == hekatekey_identity::oauth_client::ApplicationType::Native)
}

/// The registered redirect URI a request's `redirect_uri` names (exact, or a
/// native client's loopback IP at any port); or, when the request names
/// none, the only one the client registered (RFC 6749 §3.1.2.3).
pub(crate) fn resolve_redirect_uri(
    client: &OAuthClient,
    requested: Option<&str>,
) -> Option<String> {
    match requested {
        Some(requested) => client
            .redirect_uri_matches(requested)
            .then(|| requested.to_string()),
        None => match client.metadata.redirect_uris.as_slice() {
            [only] if client.redirect_uri_matches(only) => Some(only.clone()),
            _ => None,
        },
    }
}

/// The organization whose custom domain the request came in on.
pub(crate) async fn host_org(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, ApiError> {
    if let Some(realm) = crate::keycloak::current() {
        return Ok(Some(realm.org_id));
    }
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    Ok(state.settings().await?.org_for_host(host))
}

pub(super) fn is_default_audience(config: &TokenConfig, resource: &str) -> bool {
    resource == config.issuer || resource == config.audience()
}

/// Whether `resource` may be an audience for tokens in `org_id`.
pub(crate) async fn resource_available(
    state: &HekatekeyState,
    config: &TokenConfig,
    resource: &str,
    org_id: Option<Uuid>,
) -> Result<bool, ApiError> {
    if is_default_audience(config, resource) {
        return Ok(true);
    }
    Ok(state
        .provider
        .authorization
        .find_resource(resource, org_id)
        .await
        .map_err(|e| crate::internal_error("resource lookup", e))?
        .is_some())
}
