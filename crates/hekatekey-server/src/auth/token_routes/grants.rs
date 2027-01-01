use super::*;
use crate::auth::evidence::{self, Evidence};
use crate::auth::required_actions;
use crate::auth::routes::{try_start_session, SignedIn};

// ── first pair from a session ────────────────────────────────────────────

/// Exchange the signed-in session for an access token and a refresh token.
/// Needs the session cookie itself (an access token cannot mint itself a
/// refresh token) and, like every cookie-authenticated write, a
/// same-origin request. The refresh family lives no longer than the session
/// and dies with it. With a `DPoP` proof (for `POST {issuer}/auth/token`)
/// the access token is DPoP-bound and so is the refresh family: every
/// refresh must then prove the same key.
#[utoipa::path(
    post,
    path = "/auth/token",
    tag = "tokens",
    responses(
        (status = 200, description = "A token pair", body = TokenResponse),
        (status = 400, description = "invalid_dpop_proof or use_dpop_nonce", body = OAuthErrorBody),
        (status = 401, description = "Not signed in with a session cookie", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
#[tracing::instrument(skip_all, name = "oauth.session_token", fields(org_id = %user.org_id))]
pub async fn session_token(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
) -> Result<Response, TokenRouteError> {
    let auth = &state;
    let config = unsealed(auth, Some(user.org_id)).await?;
    let nonce = auth.dpop.fresh_nonce(&config);
    let proof = auth
        .dpop
        .verify(
            &config,
            &headers,
            "POST",
            "/auth/token",
            None,
            ProofSite::TokenEndpoint,
        )
        .await
        .map_err(|e| proof_error(&e, nonce.clone()))?;
    let service = &auth.tokens;
    let cookie_session = cookie_session_id(&headers);
    if cookie_session != Some(user.session_id) {
        return Err(unauthorized().into());
    }
    let signed_in = SignedIn::by_session(auth, user.session_id).await?;
    required_actions::require_none(auth, user.org_id, user.user_id, &signed_in.amr).await?;
    let session = auth
        .sessions
        .get_session(user.session_id)
        .await
        .map_err(|_| unauthorized())?
        .life();
    let now = Utc::now();
    let lifetimes = &config.settings.sessions;
    let policy = lifetimes.refresh(false, session.remember_me, &ClientLifetimes::default());
    let absolute = family_absolute_expiry(now, policy, session.ends_at(&lifetimes.rule()));
    let scopes = role_scopes(auth, user.org_id, user.role).await?;
    let refresh_token = generate_refresh_token();
    let family = service
        .refresh
        .create_family(
            NewRefreshFamily {
                org_id: user.org_id,
                user_id: user.user_id,
                session_id: user.session_id,
                scopes: scopes.clone(),
                absolute_expires_at: absolute,
                client_id: FIRST_PARTY_CLIENT_ID.to_string(),
                offline: false,
                context: None,
            },
            &hash_refresh_token(&refresh_token),
            next_idle_expiry(now, policy.idle_timeout, absolute),
        )
        .await
        .map_err(|e| internal_error("starting a token family", e))?;
    if let Some(proof) = &proof {
        auth.dpop
            .bindings()
            .bind_family(family.family_id, &proof.jkt)
            .await
            .map_err(|e| internal_error("binding a token family", e))?;
    }
    // RFC 8705 §4: the session client is public; with `mtls.bindSessionTokens`
    // its refresh family is bound to the certificate it presented.
    let x5t = certificate
        .thumbprint()
        .filter(|_| config.settings.mtls.bind_session_tokens)
        .map(str::to_string);
    if let Some(x5t) = &x5t {
        bind_refresh_family_to_certificate(auth, family.family_id, x5t)
            .await
            .map_err(|e| internal_error("binding a token family", e.description))?;
    }
    let (access_token, claims) = service
        .mint_with(
            config.access_token_alg(),
            config.user_grant(
                user.user_id,
                user.org_id,
                scopes,
                user.role,
                family.family_id,
                absolute,
            ),
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt),
                cnf_x5t: x5t,
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| internal_error("minting an access token", e))?;
    login_hardening::record(
        auth,
        client
            .event(AuditEventType::TokenIssued)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({
                "grant": "session",
                "clientId": FIRST_PARTY_CLIENT_ID,
                "familyId": family.family_id,
                "jti": claims.jti,
            })),
    )
    .await;
    let mut response = token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: Some(refresh_token),
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    });
    auth.metrics.record_token_issued("session");
    set_dpop_nonce(&mut response, nonce);
    Ok(response)
}

// ── the token endpoint ───────────────────────────────────────────────────

/// The OAuth 2.0 token endpoint (RFC 6749 §3.2), form-encoded.
///
/// - `grant_type=client_credentials` — authenticate as an API key's client
///   (`client_id` = the key's id, `client_secret` = its secret or the whole
///   `wsk_...` key; HTTP Basic preferred), or as an agent with a
///   `private_key_jwt` assertion. Returns an access token for the client's
///   organization with the client's scopes, or the subset asked for in
///   `scope`, for the resource named by `resource` (RFC 8707; a registered
///   resource) or the default audience. No refresh token.
/// - `grant_type=refresh_token` — exchange a refresh token (from
///   `POST /auth/token` or a previous refresh). Every use returns a NEW
///   refresh token and invalidates the one presented; presenting one twice
///   revokes the whole chain. A DPoP-bound refresh token needs a proof by
///   its key.
/// - `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` — RFC
///   8693: exchange a subject token (and an actor token) for a narrower
///   or delegated access token; see `token_exchange`.
///
/// With a `DPoP` header (a proof for `POST {issuer}/oauth/token`) the access
/// token is DPoP-bound: `token_type` is `DPoP` and it carries `cnf.jkt`.
#[utoipa::path(
    post,
    path = "/oauth/token",
    security(()),
    tag = "tokens",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Tokens issued", body = TokenResponse),
        (status = 400, description = "invalid_request, invalid_grant, invalid_scope, invalid_target, invalid_dpop_proof, use_dpop_nonce, unauthorized_client or unsupported_grant_type", body = OAuthErrorBody),
        (status = 401, description = "invalid_client", body = OAuthErrorBody),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
#[tracing::instrument(
    skip_all,
    name = "oauth.token_endpoint",
    fields(grant_type = tracing::field::Empty)
)]
pub async fn token_endpoint(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Result<Response, TokenRouteError> {
    if let Some(refused) =
        super::super::login_hardening::enforce_oauth_rate_limit(&state, "oauth-token", &client)
            .await
    {
        state.metrics.record_auth_failure("rate_limited");
        return Ok(refused);
    }
    // Refresh grants are per organization, but which one is only known
    // after the token is looked up; the seal check needs no organization.
    let config = unsealed(&state, None).await?;
    let nonce = state.dpop.fresh_nonce(&config);
    let mut observed_grant_type: Option<String> = None;
    let result = async {
        // Credentials in the query string are never read (RFC 6749
        // §2.3.1); a request that tries is refused outright rather than
        // silently falling back to the body.
        if let Some(query) = uri.query() {
            let query = crate::oauth::params::Params::parse(query.as_bytes());
            if [
                "client_secret",
                "client_assertion",
                "code",
                "refresh_token",
                "password",
                "otp",
                "totp",
            ]
            .iter()
            .any(|name| !query.all(name).is_empty())
            {
                return Err(OAuthError::invalid_request(
                    "credentials must be sent in the request body, never in the URL",
                ));
            }
        }
        let mut request = parse_token_form(&headers, &body)?;
        if let Some(grant_type) = request.grant_type.as_deref() {
            tracing::Span::current().record("grant_type", grant_type);
            observed_grant_type = Some(grant_type.to_string());
        }
        request.client_certificate = certificate.0.clone();
        let proof = state
            .dpop
            .verify(
                &config,
                &headers,
                "POST",
                "/oauth/token",
                None,
                ProofSite::TokenEndpoint,
            )
            .await
            .map_err(|e| proof_error(&e, None))?;
        Box::pin(token_grant(
            &state,
            &client,
            &config,
            &headers,
            request,
            proof.as_ref(),
        ))
        .await
    }
    .await;
    match &result {
        Ok(resp) if resp.status().is_success() => {
            if let Some(grant_type) = observed_grant_type.as_deref() {
                state.metrics.record_token_issued(grant_type);
            }
        }
        Err(err) => {
            state.metrics.record_auth_failure(err.code());
        }
        _ => {}
    }
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    set_dpop_nonce(&mut response, nonce);
    Ok(response)
}

/// The form body of a token request: `application/x-www-form-urlencoded`,
/// every parameter at most once except the repeatable `resource`,
/// `audience` and `permission`. Parameters without a value are treated as omitted and
/// unknown ones are ignored (RFC 6749 §3.2).
pub(crate) fn parse_token_form(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<TokenRequest, OAuthError> {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Err(OAuthError::invalid_request(
            "the body must be application/x-www-form-urlencoded",
        ));
    }
    let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(body).map_err(|_| {
        OAuthError::invalid_request("the body is not valid application/x-www-form-urlencoded")
    })?;
    let mut resource = Vec::new();
    let mut audience = Vec::new();
    let mut permission = Vec::new();
    let mut single: Vec<(String, String)> = Vec::new();
    for (name, value) in pairs {
        if value.is_empty() {
            continue;
        }
        match name.as_str() {
            "resource" => resource.push(value),
            "audience" => audience.push(value),
            "permission" => permission.push(value),
            _ => {
                if single.iter().any(|(seen, _)| *seen == name) {
                    return Err(OAuthError::invalid_request(format!(
                        "`{name}` appears more than once"
                    )));
                }
                single.push((name, value));
            }
        }
    }
    let encoded = serde_urlencoded::to_string(&single)
        .map_err(|e| OAuthError::server("re-encoding a form", e))?;
    let mut request: TokenRequest = serde_urlencoded::from_str(&encoded)
        .map_err(|_| OAuthError::invalid_request("malformed token request"))?;
    request.resource = resource;
    request.audience = audience;
    request.permission = permission;
    Ok(request)
}

/// Who is calling the token endpoint.
pub(crate) enum TokenClient {
    /// No client authentication: the first-party session client, which is
    /// public.
    Public,
    /// An API key's client (secret).
    ApiKey(AuthenticatedClient),
    /// An OAuth client (`crate::clients`), and the agent behind it when it
    /// is an agent's.
    OAuth {
        client: Box<crate::clients::authenticator::AuthenticatedClient>,
        agent: Option<Box<hekatekey_identity::agent::Agent>>,
    },
}

/// Authenticate the caller of the token endpoint by exactly one method: an
/// OAuth client by whatever it registered (`crate::clients::authenticator`:
/// secrets, `private_key_jwt` — how agents authenticate —,
/// `client_secret_jwt`, `none`), an API key's client by HTTP Basic or
/// `client_secret_post`, or nothing (the public first-party client).
pub(crate) async fn authenticate_token_client(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    request: &TokenRequest,
) -> Result<TokenClient, OAuthError> {
    let credentials = crate::clients::authenticator::PresentedCredentials::from_request(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(request.client_certificate.clone())
    .with_client_context(client_ctx.clone());
    if credentials.is_for_oauth_client() {
        let client = crate::clients::authenticator::authenticate(
            auth,
            &credentials,
            crate::clients::authenticator::AuthEndpoint::Token,
        )
        .await
        .map_err(crate::clients::jwt_bearer::client_auth_error)?;
        let agent = super::super::agent_routes::agent_for_client(auth, &client.client).await?;
        return Ok(TokenClient::OAuth {
            client: Box::new(client),
            agent: agent.map(Box::new),
        });
    }
    match presented_client(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )? {
        Some(presented) => Ok(TokenClient::ApiKey(
            authenticate_client(auth, &presented, client_ctx).await?,
        )),
        None => Ok(TokenClient::Public),
    }
}

/// The grants. Token exchange is dispatched first (every kind of client
/// may use it); then OAuth clients and the JWT-bearer grant go to
/// `crate::clients::jwt_bearer`; API keys and the first-party client keep
/// the paths below.
pub(super) async fn token_grant(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    config: &TokenConfig,
    headers: &HeaderMap,
    request: TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let Some(grant_type) = request.grant_type.as_deref() else {
        return Err(OAuthError::invalid_request("grant_type is required"));
    };
    if grant_type == hekatekey_identity::delegation::TOKEN_EXCHANGE_GRANT {
        return Box::pin(super::super::token_exchange::grant(
            auth, client_ctx, config, headers, &request, proof,
        ))
        .await;
    }
    let credentials = crate::clients::authenticator::PresentedCredentials::from_request(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(request.client_certificate.clone());
    if credentials.is_for_oauth_client()
        || grant_type == hekatekey_identity::oauth_client::GRANT_JWT_BEARER
    {
        return Box::pin(crate::clients::jwt_bearer::oauth_client_grant(
            auth,
            client_ctx,
            &credentials,
            &request,
            proof,
        ))
        .await;
    }
    let presented = presented_client(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )?;
    match grant_type {
        "client_credentials" => {
            let presented = presented.ok_or_else(|| OAuthError::invalid_client(false))?;
            let client = authenticate_client(auth, &presented, client_ctx).await?;
            Box::pin(api_key_client_credentials(
                auth, client_ctx, client, &request, proof,
            ))
            .await
        }
        "refresh_token" => {
            // Refresh tokens are issued to the first-party session, a
            // public client: no client authentication is required. Bad
            // credentials that ARE presented are still refused rather than
            // ignored.
            if let Some(presented) = &presented {
                authenticate_client(auth, presented, client_ctx).await?;
            }
            let presented_token = request
                .refresh_token
                .as_deref()
                .filter(|t| !t.is_empty())
                .ok_or_else(|| OAuthError::invalid_request("refresh_token is required"))?;
            Box::pin(refresh_grant_with(
                auth,
                client_ctx,
                presented_token,
                request.scope.as_deref(),
                proof,
                request.client_certificate.as_deref(),
                None,
            ))
            .await
        }
        // Keycloak UMA 2.0 `AuthzClient.authorization(userAccessToken)` calls
        // the token endpoint with `Authorization: Bearer <access_token>` and no
        // client credentials. Never fall back here if any client credentials
        // were presented.
        crate::keycloak::uma::GRANT
            if crate::keycloak::current().is_some()
                && presented.is_none()
                && credentials.basic.is_none()
                && request.client_id.is_none()
                && request.client_secret.is_none()
                && request.client_assertion.is_none()
                && request.client_assertion_type.is_none() =>
        {
            if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
                return Err(OAuthError::invalid_request(
                    "multiple Authorization headers are not allowed",
                ));
            }
            let bearer = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                });
            if let Some(bearer_token) = bearer {
                return Box::pin(crate::keycloak::uma::bearer_ticket_grant(
                    auth,
                    bearer_token,
                    &request,
                    proof,
                ))
                .await;
            }
            Err(OAuthError::invalid_client(
                headers.contains_key(header::AUTHORIZATION),
            ))
        }
        // Only the realm's clients have these, and this is none of them.
        // A published id that did not resolve stays off the OAuth-client
        // path, so password and UMA report invalid_client.
        "password" | crate::keycloak::uma::GRANT if crate::keycloak::current().is_some() => {
            Err(OAuthError::invalid_client(
                headers.contains_key(header::AUTHORIZATION),
            ))
        }
        _ => Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "supported: authorization_code, refresh_token, client_credentials, urn:ietf:params:oauth:grant-type:jwt-bearer, urn:ietf:params:oauth:grant-type:token-exchange",
        )),
    }
}

/// `requested` as a scope set within `ceiling` (default: all of it).
pub(crate) fn requested_scopes(
    requested: Option<&str>,
    ceiling: &ScopeSet,
) -> Result<ScopeSet, OAuthError> {
    match requested {
        None => Ok(ceiling.clone()),
        Some(raw) => {
            let requested = parse_scope_string(raw)
                .filter(|scopes| !scopes.is_empty())
                .ok_or_else(|| OAuthError::invalid_scope("malformed or empty scope"))?;
            if !is_subset(&requested, ceiling) {
                return Err(OAuthError::invalid_scope(
                    "the requested scope exceeds what this client was granted",
                ));
            }
            Ok(requested)
        }
    }
}

pub(super) async fn api_key_client_credentials(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    client: AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    // A suspended organization's clients get no new tokens.
    if super::super::admin_routes::access_blocked(auth, None, client.org_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))?
    {
        return Err(OAuthError::unauthorized_client(
            "this organization is suspended",
        ));
    }
    let settings = auth
        .dpop
        .bindings()
        .client_token_settings(client.client_id)
        .await
        .map_err(|e| OAuthError::server("loading client settings", e))?
        .unwrap_or_default();
    if settings.dpop_bound_access_tokens && proof.is_none() {
        return Err(OAuthError::dpop_required(
            "this client must send a DPoP proof (dpop_bound_access_tokens)",
        ));
    }
    let config = org_config(auth, client.org_id).await?;
    let scopes = requested_scopes(request.scope.as_deref(), &client.scopes)?;
    let audience =
        requested_audience(auth, &config, Some(client.org_id), &request.resource).await?;
    let (access_token, claims) = auth
        .tokens
        .mint_with(
            config.access_token_alg(),
            config.client_grant(client.client_id, client.org_id, scopes),
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                audience: Some(audience),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    login_hardening::record(
        auth,
        client_ctx
            .event(AuditEventType::TokenIssued)
            .org(client.org_id)
            .actor_client(client.client_id)
            .metadata(serde_json::json!({
                "grant": "client_credentials",
                "clientId": client.client_id,
                "jti": claims.jti,
            })),
    )
    .await;
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: None,
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    }))
}

/// RFC 9449 §5: a refresh family bound to a DPoP key is refreshed only with
/// a proof by that key; an unbound family refreshed with a proof becomes
/// bound to it, by the caller ([`bind_refresh_family_to_key`]). Checked BEFORE the token rotates, so a thief without the key
/// cannot burn the legitimate client's token.
///
/// The requested `scope` is checked here too, for the same reason: a
/// refresh refused after rotating would lose the client its token.
///
/// RFC 8705 §4 likewise: a family bound to a TLS client certificate is
/// refreshed only by a request presenting that certificate, and its access
/// tokens stay bound to it.
pub(super) async fn check_refresh_binding(
    auth: &HekatekeyState,
    presented: &str,
    scope: Option<&str>,
    proof: Option<&VerifiedProof>,
    certificate: Option<&ClientCertificate>,
) -> Result<InspectedRefreshToken, OAuthError> {
    let Some(inspected) = auth
        .tokens
        .refresh_store()
        .inspect_bound(&hash_refresh_token(presented))
        .await
        .map_err(|e| OAuthError::server("reading a refresh token", e))?
    else {
        return Err(OAuthError::invalid_grant("the refresh token is invalid"));
    };
    let status = &inspected.status;
    // Only the first-party session's families are refreshed here; an OAuth
    // client's refresh token needs that client's authentication
    // (`crate::oauth::code_grant`).
    if status.family.client_id != FIRST_PARTY_CLIENT_ID {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    if crate::keycloak::current().is_some_and(|realm| realm.org_id != status.family.org_id) {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued in another realm",
        ));
    }
    // A used token goes on, to be recognized as reused.
    if inspected.token.used_at.is_none()
        && auth
            .storage
            .admin
            .access_state(None, status.family.org_id)
            .await
            .map_err(|e| OAuthError::server("checking account access", e))?
            .is_stale(inspected.token.created_at)
    {
        return Err(OAuthError::stale_refresh_token());
    }
    if let Some(raw) = scope {
        // Narrowing a user token is not offered: this server resolves a
        // user token's permissions from the member's role, so a narrower
        // `scope` claim would describe less than the token can do here.
        // (Token exchange is the way to a narrower token.) A wider one is
        // never granted (RFC 6749 §6, RFC 9700 §4.14.2).
        // What the role no longer holds may be left out, as in the last
        // response's `scope`.
        let family = &status.family;
        let held = held_scopes(auth, family)
            .await
            .map_err(|_| OAuthError::server("checking access", "access check failed"))?;
        let repeats = parse_scope_string(raw).is_some_and(|requested| {
            requested.is_subset_of(&family.scopes)
                && family.scopes.intersect(&held).is_subset_of(&requested)
        });
        if !repeats {
            return Err(OAuthError::invalid_scope(
                "a refresh may only repeat the originally granted scope",
            ));
        }
    }
    check_refresh_key(inspected.dpop_jkt.as_deref(), proof)?;
    if let Some(x5t) = &inspected.tls_x5t_s256 {
        if !certificate.is_some_and(|presented| thumbprints_match(presented.thumbprint(), x5t)) {
            return Err(OAuthError::invalid_grant(
                "this refresh token is bound to a TLS client certificate: \
                 refresh over mutual TLS with that certificate",
            ));
        }
    }
    Ok(inspected)
}

/// Whether the request proves the key its refresh token is bound to, if any.
pub(crate) fn check_refresh_key(
    bound: Option<&str>,
    proof: Option<&VerifiedProof>,
) -> Result<(), OAuthError> {
    // One bound to no key is bound to the proof's, last of all.
    if bound.is_none() {
        return Ok(());
    }
    hekatekey_resource::dpop::check_bound_key(bound, proof).map_err(|_| {
        OAuthError::dpop_required(
            "this refresh token is DPoP-bound: send a DPoP proof signed by its key",
        )
    })
}

/// Bind a refresh family still bound to no key to the one of `proof`. For
/// good, so it comes after everything that can refuse the request.
pub(crate) async fn bind_refresh_family_to_key(
    auth: &HekatekeyState,
    inspected: &InspectedRefreshToken,
    proof: &VerifiedProof,
) -> Result<(), OAuthError> {
    if inspected.dpop_jkt.is_some() {
        return Ok(());
    }
    let bound = auth
        .dpop
        .bindings()
        .bind_family(inspected.status.family.family_id, &proof.jkt)
        .await
        .map_err(|e| OAuthError::server("binding a refresh token", e))?;
    // Another request may have bound it first.
    check_refresh_key(bound.as_deref(), Some(proof))
}

/// What the role of `family`'s user holds now.
async fn held_scopes(auth: &HekatekeyState, family: &RefreshFamily) -> Result<ScopeSet, ApiError> {
    match member_in_good_standing(auth, family.org_id, family.user_id).await? {
        Some(role) => role_scopes(auth, family.org_id, role).await,
        None => Ok(ScopeSet::empty()),
    }
}

/// What the refresh tokens of one family are judged by, and the session
/// they are in.
pub(crate) struct RefreshUse {
    pub rule: RefreshRule,
    session: Option<(Uuid, SessionLife)>,
}

/// How a refresh token of `status`'s family is judged now, for a client with
/// `own` lifetimes.
pub(crate) async fn refresh_use(
    auth: &HekatekeyState,
    status: &FamilyStatus,
    own: &ClientLifetimes,
) -> Result<RefreshUse, OAuthError> {
    let family = &status.family;
    // Offline access does not need its session, nor keep it.
    let session = status.session.filter(|_| !family.offline);
    let remembered = session.is_some_and(|session| session.remember_me);
    let config = org_config(auth, family.org_id).await?;
    Ok(RefreshUse {
        rule: config
            .settings
            .sessions
            .refresh_rule(family.offline, remembered, own),
        session: session.map(|session| (family.session_id, session)),
    })
}

/// The lifetimes client `client_id` has of its own.
pub(crate) async fn lifetimes_of(
    auth: &HekatekeyState,
    client_id: &str,
) -> Result<ClientLifetimes, OAuthError> {
    if client_id == FIRST_PARTY_CLIENT_ID {
        return Ok(ClientLifetimes::default());
    }
    let policy = auth.provider.oidc.client_policy(client_id).await;
    policy
        .map(|policy| policy.lifetimes)
        .map_err(|e| OAuthError::server("loading a client", e))
}

impl RefreshUse {
    pub(crate) fn is_active(
        &self,
        status: &FamilyStatus,
        token: &RefreshTokenRecord,
        now: DateTime<Utc>,
    ) -> bool {
        is_refresh_token_active(
            &status.family,
            token,
            status.session.as_ref(),
            &self.rule,
            now,
        )
    }

    /// When `family` ends, with its session at the latest.
    pub(crate) fn ends_at(&self, family: &RefreshFamily) -> DateTime<Utc> {
        let own = self.rule.family_ends_at(family);
        self.session.map_or(own, |(_, session)| {
            own.min(session.ends_at(&self.rule.session))
        })
    }

    /// When `token` can no longer be used.
    pub(crate) fn token_ends_at(
        &self,
        family: &RefreshFamily,
        token: &RefreshTokenRecord,
    ) -> DateTime<Utc> {
        let idle = self.rule.token_ends_at(family, token);
        idle.min(self.ends_at(family))
    }

    /// The token was good: its session was used, and stays (as in Keycloak).
    pub(crate) async fn record(&self, auth: &HekatekeyState) {
        if let Some((session_id, session)) = &self.session {
            crate::auth::session_used(auth, *session_id, session, &self.rule.session, Utc::now())
                .await;
        }
    }
}

/// Bind refresh family `family_id` to the certificate with thumbprint
/// `x5t` (RFC 8705 §4) — for a grant issuing a refresh token to a public
/// client with certificate-bound tokens. A family already bound to another
/// certificate is refused.
pub(crate) async fn bind_refresh_family_to_certificate(
    auth: &HekatekeyState,
    family_id: Uuid,
    x5t: &str,
) -> Result<(), OAuthError> {
    let bound = auth
        .dpop
        .bindings()
        .bind_family_certificate(family_id, x5t)
        .await
        .map_err(|e| OAuthError::server("binding a refresh token", e))?;
    if bound
        .as_deref()
        .is_some_and(|bound| thumbprints_match(bound, x5t))
    {
        Ok(())
    } else {
        Err(OAuthError::invalid_grant(
            "the refresh token is bound to another certificate",
        ))
    }
}

/// The refresh grant. `certificate`: the request's TLS client certificate
/// (a certificate-bound family needs it); `bind_to`: the `x5t#S256` the
/// client's access tokens must be bound to (its
/// `tls_client_certificate_bound_access_tokens`), besides the family's own
/// binding.
pub(crate) async fn refresh_grant_with(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    presented: &str,
    scope: Option<&str>,
    proof: Option<&VerifiedProof>,
    certificate: Option<&ClientCertificate>,
    bind_to: Option<String>,
) -> Result<Response, OAuthError> {
    let service = &auth.tokens;
    let inspected = check_refresh_binding(auth, presented, scope, proof, certificate).await?;
    let status = &inspected.status;
    let cnf_x5t = inspected.tls_x5t_s256.clone().or(bind_to);
    // Everything that can fail is read before the token rotates.
    let used = refresh_use(auth, status, &ClientLifetimes::default()).await?;
    let config = org_config(auth, status.family.org_id).await?;
    let settings = auth
        .org_settings(status.family.org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let role = member_in_good_standing(auth, status.family.org_id, status.family.user_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))?;
    if let (Some(_), Some(proof)) = (role, proof) {
        bind_refresh_family_to_key(auth, &inspected, proof).await?;
    }
    let next = generate_refresh_token();
    let outcome = service
        .refresh
        .exchange(
            &hash_refresh_token(presented),
            &hash_refresh_token(&next),
            &used.rule,
        )
        .await
        .map_err(|e| OAuthError::server("exchanging a refresh token", e))?;
    let family = match outcome {
        RefreshExchange::Rotated { family, .. } => family,
        RefreshExchange::Unknown => {
            return Err(OAuthError::invalid_grant("the refresh token is invalid"))
        }
        RefreshExchange::Rejected { family, rejection } => {
            if rejection == RefreshRejection::ReuseDetected {
                tracing::warn!(family_id = %family.family_id, org_id = %family.org_id, "refresh token reuse detected; family revoked");
                login_hardening::record(
                    auth,
                    client_ctx
                        .event(AuditEventType::RefreshReuseDetected)
                        .org(family.org_id)
                        .target_user(family.user_id)
                        .metadata(serde_json::json!({
                            "familyId": family.family_id,
                            "clientId": family.client_id,
                        })),
                )
                .await;
                crate::ssf::events::refresh_reuse_detected(
                    auth,
                    family.user_id,
                    family.org_id,
                    family.session_id,
                )
                .await;
            }
            return Err(OAuthError::invalid_grant(
                "the refresh token is invalid, expired or revoked",
            ));
        }
    };
    used.record(auth).await;
    // Whether the user may still act in the organization is checked at every
    // refresh, not frozen at sign-in.
    let Some(role) = role else {
        let _ = service
            .refresh
            .revoke_family(family.family_id, FamilyRevocationReason::MembershipEnded)
            .await;
        login_hardening::record(
            auth,
            client_ctx
                .event(AuditEventType::TokenRevoked)
                .org(family.org_id)
                .target_user(family.user_id)
                .metadata(serde_json::json!({
                    "familyId": family.family_id,
                    "reason": "membership_ended",
                })),
        )
        .await;
        return Err(OAuthError::invalid_grant(
            "the user is no longer a member of this organization",
        ));
    };
    let context = family.context.as_ref();
    let role = context
        .and_then(|ctx| ctx.role_ceiling)
        .map_or(role, |cap| role.lesser(cap));
    let scopes = family.scopes.intersect(&settings.scopes_for_role(role));
    let (access_token, claims) = service
        .mint_with_downscoped(
            config.access_token_alg(),
            config.user_grant(
                family.user_id,
                family.org_id,
                scopes,
                role,
                family.family_id,
                used.ends_at(&family),
            ),
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                cnf_x5t,
                ..ClaimExtras::default()
            },
            context.is_some_and(|ctx| ctx.downscoped),
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    login_hardening::record(
        auth,
        client_ctx
            .event(AuditEventType::TokenIssued)
            .org(family.org_id)
            .actor_user(family.user_id)
            .metadata(serde_json::json!({
                "grant": "refresh_token",
                "clientId": family.client_id,
                "familyId": family.family_id,
                "jti": claims.jti,
            })),
    )
    .await;
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: Some(next),
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    }))
}

// ── the Keycloak admin-cli password grant ────────────────────────────────

/// The resource owner password credentials grant (RFC 6749 §4.3) for a
/// platform operator, as Keycloak's admin tools sign in: only behind
/// `POST /realms/master/protocol/openid-connect/token` with
/// `client_id=admin-cli`, and only with the `keycloakAdmin.passwordGrant`
/// setting on (see `crate::keycloak::admin::token`). OAuth 2.1 drops this
/// grant; it exists here for that bootstrap path alone.
///
/// The sign-in is the same as `POST /auth/login`'s (lockout, rate limit,
/// disabled accounts, audit), it starts an ordinary session in the
/// operator's first active organization, and the token pair is the one
/// `POST /auth/token` would issue for that session. An account with MFA
/// cannot pass: a password grant has no second step.
#[tracing::instrument(skip_all, name = "oauth.operator_password_grant")]
pub(crate) async fn operator_password_grant(
    state: &HekatekeyState,
    client: &ClientContext,
    username: &str,
    password: &str,
) -> Result<Response, TokenRouteError> {
    let auth = state;
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(auth, "oauth-token", client).await
    {
        auth.metrics.record_auth_failure("rate_limited");
        return Ok(refused);
    }
    // Operators are the deployment's, not an organization's: only an email.
    let known = crate::auth::sign_in_name::resolve(auth, None, username)
        .await
        .map_err(TokenRouteError::Api)?;
    let began_at = evidence::begin(auth).await?;
    let before = match &known {
        Some(user) => Some(Evidence::of(auth, user.user_id).await?),
        None => None,
    };
    let Some(user) = login_hardening::check_password(auth, username, known, None, password, client)
        .await
        .map_err(TokenRouteError::Api)?
    else {
        auth.metrics.record_auth_failure("login_failed");
        return Err(OAuthError::invalid_grant("Invalid user credentials").into());
    };
    if crate::auth::admin_routes::user_disabled(auth, user.user_id).await? {
        return Err(OAuthError::invalid_grant("Account disabled").into());
    }
    let operator = auth
        .storage
        .admin
        .is_platform_admin(user.user_id)
        .await
        .map_err(|e| internal_error("checking platform operator", e))?;
    if !operator {
        return Err(OAuthError::unauthorized_client(
            "only platform operators sign in to the master realm",
        )
        .into());
    }
    let mfa = auth
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    if mfa {
        return Err(OAuthError::invalid_grant(
            "this account uses multi-factor authentication, which the password grant cannot \
             satisfy: use client_credentials with an API key instead",
        )
        .into());
    }
    let organizations = crate::auth::routes::active_organizations(auth, user.user_id).await?;
    if organizations.is_empty() {
        return Err(OAuthError::invalid_grant("this account belongs to no organization").into());
    }
    // The first that asks nothing of them: what one organization asks of its
    // members does not keep an operator out of the deployment. Except a new
    // password or factor that somebody told them to set.
    // Nor does being locked in one of them.
    let mut open = None;
    let mut locked = false;
    let mut asked = Vec::new();
    let amr = ["pwd".to_string()];
    for organization in &organizations {
        let org_id = organization.organization_id;
        let there = required_actions::outstanding(auth, org_id, user.user_id, &amr).await?;
        if there.is_empty() && open.is_none() {
            if login_hardening::is_account_locked(auth, user.user_id, Some(org_id)).await? {
                locked = true;
            } else {
                open = Some(org_id);
            }
        }
        asked.extend(there.into_iter().map(|action| (org_id, action)));
    }
    if required_actions::credentials_demanded(auth, user.user_id, &asked).await? {
        open = None;
    }
    let Some(org_id) = open else {
        if locked && asked.is_empty() {
            return Err(OAuthError::invalid_grant("Invalid user credentials").into());
        }
        return Err(OAuthError::invalid_grant(required_actions::NOT_SET_UP).into());
    };
    let membership = auth
        .orgs
        .get_membership(org_id, user.user_id)
        .await
        .map_err(|e| internal_error("reading a membership", e))?;
    let config = unsealed(auth, Some(org_id)).await?;
    // The password may have been replaced while it was being checked.
    let settled = evidence::settle(auth, client, user.user_id, org_id, before, began_at);
    let Some((_, held)) = settled.await? else {
        return Err(OAuthError::invalid_grant("Invalid user credentials").into());
    };
    let signed_in = SignedIn::by_password(None, held);
    let Some(session) = try_start_session(auth, user.user_id, org_id, client, &signed_in).await?
    else {
        return Err(OAuthError::invalid_grant("Invalid user credentials").into());
    };
    login_hardening::record_sign_in(auth, user.user_id, org_id, client, "password").await;
    let session_row = auth
        .sessions
        .get_session(session.session_id)
        .await
        .map_err(|e| internal_error("reading a session", e))?
        .life();
    let now = Utc::now();
    let lifetimes = &config.settings.sessions;
    let policy = lifetimes.refresh(false, session_row.remember_me, &ClientLifetimes::default());
    let absolute = family_absolute_expiry(now, policy, session_row.ends_at(&lifetimes.rule()));
    let scopes = role_scopes(auth, org_id, membership.role).await?;
    let refresh_token = generate_refresh_token();
    let family = auth
        .tokens
        .refresh
        .create_family(
            NewRefreshFamily {
                org_id,
                user_id: user.user_id,
                session_id: session.session_id,
                scopes: scopes.clone(),
                absolute_expires_at: absolute,
                client_id: FIRST_PARTY_CLIENT_ID.to_string(),
                offline: false,
                context: None,
            },
            &hash_refresh_token(&refresh_token),
            next_idle_expiry(now, policy.idle_timeout, absolute),
        )
        .await
        .map_err(|e| internal_error("starting a token family", e))?;
    let (access_token, claims) = auth
        .tokens
        .mint_with(
            config.access_token_alg(),
            config.user_grant(
                user.user_id,
                org_id,
                scopes,
                membership.role,
                family.family_id,
                absolute,
            ),
            ClaimExtras::default(),
        )
        .await
        .map_err(|e| internal_error("minting an access token", e))?;
    login_hardening::record(
        auth,
        client
            .event(AuditEventType::TokenIssued)
            .org(org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({
                "grant": "password",
                "clientId": "admin-cli",
                "familyId": family.family_id,
                "jti": claims.jti,
            })),
    )
    .await;
    auth.metrics.record_token_issued("password");
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: Some(refresh_token),
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    }))
}
