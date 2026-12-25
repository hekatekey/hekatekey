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

/// Validate `params` into an [`AuthorizationRequest`] and its client. See
/// the module doc comment for the order.
pub(crate) async fn parse_request(
    state: &HekatekeyState,
    config: &TokenConfig,
    params: Params,
    headers: &HeaderMap,
    origin: Origin,
) -> Result<(AuthorizationRequest, OAuthClient, ClientPolicy), Rejection> {
    let mut params = params;
    // 1. The client and where to answer it.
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

    // 2. Pushed requests (RFC 9126) and request objects (RFC 9101): when
    // the request carries one, its parameters are the ONLY ones used
    // (RFC 9126 §4, RFC 9101 §5, §6.3). Where to answer a bad one is the
    // redirect_uri it names, if that one is registered.
    let mut pushed: Option<PushedSource> = None;
    let mut signed = pushed_client_signed.unwrap_or(false);
    let pushed_uri = params
        .get("request_uri")
        .ok()
        .flatten()
        .filter(|uri| uri.starts_with(hekatekey_identity::par::REQUEST_URI_PREFIX))
        .map(str::to_string);
    let object_error = if pushed_client_signed.is_some() {
        None
    } else if let Some(uri) = pushed_uri {
        if params.get("request").ok().flatten().is_some() {
            return Err(page("invalid_request", "error.invalid_request"));
        }
        let (stored, source) = resolve_pushed(state, &client, &uri).await?;
        params = stored;
        signed = source.signed;
        pushed = Some(source);
        None
    } else {
        match crate::clients::request_object::verify_authorization_request_under(
            state,
            &client,
            params.get("client_id").ok().flatten(),
            params.get("request").ok().flatten(),
            params.get("request_uri").ok().flatten(),
            profile,
        )
        .await
        {
            Ok(Some(object)) => {
                let mut pairs: Vec<(String, String)> = object
                    .parameters
                    .keys()
                    .filter_map(|name| object.get(name).map(|value| (name.clone(), value)))
                    .collect();
                pairs.retain(|(name, _)| name != "request" && name != "request_uri");
                if !pairs.iter().any(|(name, _)| name == "client_id") {
                    pairs.push(("client_id".to_string(), client.client_id.clone()));
                }
                params = Params::from_pairs(pairs);
                signed = true;
                None
            }
            Ok(None) => None,
            Err(e) => Some((e.code(), e.description())),
        }
    };
    let requested_redirect = params
        .get("redirect_uri")
        .map_err(|_| page("invalid_request", "error.invalid_redirect_uri"))?
        .map(str::to_string);
    let loopback_http = state
        .global_settings()
        .await?
        .oauth
        .allow_loopback_http_redirects;
    let effective_redirect_uri = resolve_redirect_uri(&client, requested_redirect.as_deref())
        .filter(|uri| redirect_scheme_allowed(&client, uri, loopback_http))
        .ok_or_else(|| page("invalid_request", "error.invalid_redirect_uri"))?;

    // 3. From here on, errors go to the client.
    let state_param = params.get("state").ok().flatten().map(str::to_string);
    let mut target = RequestTarget {
        redirect_uri: effective_redirect_uri.clone(),
        mode: ResponseMode::Query,
        state: state_param.clone(),
        client_id: client.client_id.clone(),
    };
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
    if let Some((error, description)) = object_error {
        return Err(target.error(error, description));
    }
    if let Some(reason) = pushed.as_ref().and_then(|source| source.unusable) {
        return Err(target.error("invalid_request_uri", reason));
    }
    // RFC 9126 §5, §6: pushed authorization requests only, server-wide or
    // for this client.
    let from_par = pushed.is_some() || pushed_client_signed.is_some();
    let par_required = state
        .global_settings()
        .await?
        .oauth
        .require_pushed_authorization_requests
        || client.metadata.requires_pushed_requests()
        // FAPI 2.0 §5.3.2.2-3.
        || profile.is_fapi();
    if par_required && !from_par {
        return Err(target.error(
            "invalid_request",
            "this client must push its authorization requests to the pushed authorization request endpoint",
        ));
    }
    // RFC 9101 §10.5, RFC 9126 §2.3: a pushed request that had to be a
    // signed request object.
    if from_par && !signed {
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
    if let Some(name) = params.first_repeated(&["resource"]) {
        return Err(target.error(
            "invalid_request",
            format!("{name} must appear at most once"),
        ));
    }
    let get = |name: &str| params.get(name).ok().flatten().map(str::to_string);

    match get("response_type").as_deref() {
        None => return Err(target.error("invalid_request", "response_type is required")),
        Some("code") => {}
        Some(_) => {
            return Err(target.error(
                "unsupported_response_type",
                "only response_type=code is supported",
            ))
        }
    }
    if !client.allows_response_type("code") || !client.allows_grant(GRANT_AUTHORIZATION_CODE) {
        return Err(target.error(
            "unauthorized_client",
            "this client may not use the authorization code grant",
        ));
    }

    // Scope: the OpenID Connect scopes, and the API scopes the client
    // registered (as far as the catalog still has them).
    let catalog = state
        .global_settings()
        .await?
        .scope_catalog
        .scopes()
        .clone();
    let registered = crate::clients::jwt_bearer::registered_scopes(&client).intersect(&catalog);
    let mut scopes: Vec<String> = Vec::new();
    for token in get("scope")
        .unwrap_or_default()
        .split(' ')
        .filter(|t| !t.is_empty())
    {
        if !is_scope_token(token) {
            return Err(target.error("invalid_scope", "a scope value has forbidden characters"));
        }
        let known = OPENID_SCOPES.contains(&token)
            || (is_valid_scope_name(token) && registered.allows(token));
        if !known {
            return Err(target.error(
                "invalid_scope",
                format!(
                    "the scope `{}` is not available to this client",
                    sanitize_description(token)
                ),
            ));
        }
        scopes.push(token.to_string());
    }
    scopes.sort();
    scopes.dedup();
    let openid = scopes.iter().any(|scope| scope == "openid");
    // offline_access is ignored unless a refresh token can come of it
    // (OpenID Connect Core §11): the client must hold the refresh grant.
    if !openid || !client.allows_grant(GRANT_REFRESH_TOKEN) {
        scopes.retain(|scope| scope != "offline_access");
    }

    // PKCE.
    let nonce = get("nonce");
    let challenge = get("code_challenge");
    let method = get("code_challenge_method");
    match (&challenge, method.as_deref()) {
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
    if challenge.is_none() && profile.is_fapi() {
        return Err(target.error(
            "invalid_request",
            "code_challenge is required (PKCE with S256, FAPI 2.0)",
        ));
    }
    if challenge.is_none() {
        let confidential = client.client_type() == ClientType::Confidential;
        let nonce_exception = confidential && openid && nonce.is_some();
        let registered_exception = confidential && openid && !policy.require_pkce;
        if !(nonce_exception || registered_exception) {
            return Err(target.error(
                "invalid_request",
                "code_challenge is required (PKCE with S256)",
            ));
        }
    }

    // prompt, max_age, display, locales, acr.
    let mut prompt = Prompt::default();
    for value in get("prompt")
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
    let max_age_param = match get("max_age") {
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
    let split = |raw: Option<String>| -> Vec<String> {
        raw.unwrap_or_default()
            .split(' ')
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect()
    };
    // The client's registered default_max_age applies when the request
    // names none (OpenID Connect Registration §2).
    let max_age = client.effective_max_age(max_age_param);
    let ui_locales = split(get("ui_locales"));
    let claims_locales = split(get("claims_locales"));
    let acr_values = client.effective_acr_values(Some(&split(get("acr_values"))));
    let display = get("display");
    // Keycloak's `kc_action` (`AuthorizationEndpoint.java:484-491`): the
    // alias before any `:parameter`. A realm parameter only.
    let kc_action = crate::keycloak::current()
        .and(get("kc_action"))
        .and_then(|raw| raw.split(':').next().map(str::to_string))
        .filter(|alias| !alias.is_empty());
    let idp_hint = get("kc_idp_hint")
        .or_else(|| get("idp_hint"))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= hekatekey_identity::broker::MAX_ALIAS_LEN);
    let login_hint = get("login_hint").filter(|hint| hint.len() <= 320);

    // claims.
    let claims = match get("claims") {
        None => None,
        Some(raw) => match ClaimsRequest::parse(&raw) {
            Ok(_) => serde_json::from_str::<Value>(&raw).ok(),
            Err(e) => return Err(target.error("invalid_request", e.to_string())),
        },
    };

    // id_token_hint: an ID token this issuer signed for this client.
    let id_token_hint_sub = match get("id_token_hint") {
        None => None,
        Some(hint) => {
            let jwks =
                state.tokens.jwks().await.map_err(|e| {
                    Rejection::Server(crate::internal_error("loading the key set", e))
                })?;
            match verify_id_token_hint(&hint, &jwks, &config.issuer) {
                Ok(claims) if claims.aud.contains(&client.client_id) => Some(claims.sub),
                _ => {
                    return Err(target.error(
                        "invalid_request",
                        "id_token_hint is not an ID token this server issued to this client",
                    ))
                }
            }
        }
    };

    // resource (RFC 8707).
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

    // dpop_jkt (RFC 9449 §10): the code is redeemable only with a proof by
    // this key.
    let dpop_jkt = match get("dpop_jkt") {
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
        match get("authorization_details") {
            None => None,
            Some(raw) => {
                let only_org = client.org_id.filter(|_| !policy.all_organizations);
                let registry = super::super::rar::registry_for(state, only_org).await?;
                match super::super::rar::check(&raw, &registry, &client) {
                    Ok(entries) => Some(Value::Array(entries)),
                    Err(e) => return Err(target.error(
                        hekatekey_identity::authorization_details::INVALID_AUTHORIZATION_DETAILS,
                        e.description().to_string(),
                    )),
                }
            }
        };

    // organization (vendor extension) or the custom domain.
    let organization = match get("organization") {
        Some(raw) => {
            let org_id = match Uuid::parse_str(&raw) {
                Ok(id) => state.orgs_exists(id).await?.then_some(id),
                Err(_) => state
                    .provider
                    .oidc
                    .organization_by_slug(&raw)
                    .await
                    .map_err(|e| {
                        Rejection::Server(crate::internal_error("organization lookup", e))
                    })?,
            };
            Some(RequestedOrganization { raw, org_id })
        }
        None => host_org(state, headers)
            .await?
            .map(|org_id| RequestedOrganization {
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

    Ok((
        AuthorizationRequest {
            client_id: client.client_id.clone(),
            redirect_uri: requested_redirect,
            effective_redirect_uri,
            response_mode,
            state: state_param,
            scopes,
            openid,
            nonce,
            code_challenge: challenge,
            code_challenge_method: method,
            prompt,
            max_age,
            id_token_hint_sub,
            login_hint,
            ui_locales,
            claims_locales,
            acr_values,
            display,
            claims,
            resources,
            organization,
            dpop_jkt,
            authorization_details,
            device: None,
            approval: None,
            pushed_request: pushed.map(|source| source.request_uri_hash),
            fapi_profile: profile,
            kc_action,
            idp_hint,
        },
        client,
        policy,
    ))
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
            [only] => Some(only.clone()),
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
