use super::*;
use hekatekey_identity::oauth_client::ClientSource;
use hekatekey_identity::oidc::OPENID_SCOPES;

use crate::keycloak::claims::{grant_scope, ClientScopes};

// ── introspection + revocation ───────────────────────────────────────────

/// Who is calling introspection: the organization, the API key's client
/// when it is one, and whether it reads the organization's tokens.
#[derive(Clone, Debug)]
pub(super) struct Caller {
    org_id: Uuid,
    api_key: Option<Uuid>,
    /// Whether it may introspect every default-audience access token of the
    /// organization: API keys and the OAuth clients an administrator
    /// registered, but not agents, which any member may register.
    organization_wide: bool,
    /// The caller's client id: the `aud` of a JWT response (RFC 9701 §5).
    client_id: String,
    /// The OAuth client's `introspection_signed_response_alg` (RFC 9701
    /// §6).
    signing_alg: Option<SigningAlgorithm>,
    /// Keycloak `client.introspection.response.allow.jwt.claim.enabled`
    /// is exactly true on the authenticated client.
    jwt_claim: bool,
}

/// The client calling introspection: an OAuth client or an API key's client
/// authenticating in the request, or an API key (or client token) the
/// middleware already resolved.
pub(super) async fn caller(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    principal: Option<&Principal>,
    verified: Option<&super::super::VerifiedToken>,
    request: &TokenOperationRequest,
    certificate: &PresentedCertificate,
) -> Result<Option<Caller>, OAuthError> {
    let credentials = crate::clients::authenticator::PresentedCredentials::from_request(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(certificate.0.clone())
    .with_client_context(client_ctx.clone());
    if credentials.is_for_oauth_client() {
        let client = crate::clients::authenticator::authenticate(
            auth,
            &credentials,
            crate::clients::authenticator::AuthEndpoint::Introspection,
        )
        .await
        .map_err(crate::clients::jwt_bearer::client_auth_error)?;
        // A public client cannot introspect (RFC 7662 §2.1 requires the
        // caller to be authorized), and a metadata document client belongs
        // to no organization.
        if client.method == hekatekey_identity::oauth_client::TokenEndpointAuthMethod::None {
            return Err(OAuthError::invalid_client(false));
        }
        let org_id = client
            .client
            .org_id
            .ok_or_else(|| OAuthError::invalid_client(false))?;
        let organization_wide = client.client.source == ClientSource::Admin
            && crate::auth::agent_routes::agent_for_client(auth, &client.client)
                .await?
                .is_none();
        let registered = client
            .client
            .metadata
            .introspection_signed_response_alg
            .as_deref()
            .and_then(SigningAlgorithm::parse);
        return Ok(Some(Caller {
            org_id,
            api_key: None,
            organization_wide,
            client_id: client.client.client_id.clone(),
            // FAPI 2.0 §5.4.1: PS256 or ES256 for a FAPI client.
            signing_alg: if client.profile.is_fapi() {
                Some(crate::fapi::fapi_signing_algorithm(registered))
            } else {
                registered
            },
            jwt_claim: client.client.metadata.introspection_response_jwt_claim == Some(true),
        }));
    }
    if let Some(presented) = presented_client(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
    )? {
        let client = authenticate_client(auth, &presented, client_ctx).await?;
        return Ok(Some(Caller {
            org_id: client.org_id,
            api_key: Some(client.client_id),
            organization_wide: true,
            client_id: client.client_id.to_string(),
            signing_alg: None,
            jwt_claim: false,
        }));
    }
    match principal {
        Some(Principal::ApiKey {
            org_id, client_id, ..
        }) => {
            if let Some(verified) =
                verified.filter(|v| Uuid::parse_str(&v.0.client_id).ok() != Some(*client_id))
            {
                if crate::keycloak::current().is_some_and(|realm| realm.org_id != *org_id) {
                    return Err(OAuthError::invalid_client(false));
                }
                let client = match auth
                    .oauth
                    .store
                    .get_in_org(*org_id, &verified.0.client_id)
                    .await
                {
                    Ok(client) => client,
                    Err(e) if e.is_not_found() => return Err(OAuthError::invalid_client(false)),
                    Err(e) => return Err(OAuthError::server("client lookup", e)),
                };
                if !client.enabled
                    || client.auth_method()
                        == hekatekey_identity::oauth_client::TokenEndpointAuthMethod::None
                {
                    return Err(OAuthError::invalid_client(false));
                }
                let (profile, _) = crate::fapi::profile_and_lifetimes(auth, &client)
                    .await
                    .map_err(|e| OAuthError::server("loading the client's profile", e.message()))?;
                let organization_wide = client.source == ClientSource::Admin
                    && crate::auth::agent_routes::agent_for_client(auth, &client)
                        .await?
                        .is_none();
                let registered = client
                    .metadata
                    .introspection_signed_response_alg
                    .as_deref()
                    .and_then(SigningAlgorithm::parse);
                return Ok(Some(Caller {
                    org_id: *org_id,
                    api_key: None,
                    organization_wide,
                    client_id: client.client_id,
                    signing_alg: if profile.is_fapi() {
                        Some(crate::fapi::fapi_signing_algorithm(registered))
                    } else {
                        registered
                    },
                    jwt_claim: client.metadata.introspection_response_jwt_claim == Some(true),
                }));
            }
            Ok(Some(Caller {
                org_id: *org_id,
                api_key: Some(*client_id),
                organization_wide: true,
                client_id: client_id.to_string(),
                signing_alg: None,
                jwt_claim: false,
            }))
        }
        _ => Ok(None),
    }
}

/// The media type (and, without `application/`, the JWT `typ`) of a
/// JWT introspection response (RFC 9701 §5).
pub const INTROSPECTION_JWT_MEDIA_TYPE: &str = "application/token-introspection+jwt";

/// Keycloak adds `jwt` only when the whole `Accept` header is exactly
/// `application/jwt` (`AccessTokenIntrospectionProvider`, 26.8.4). A list,
/// a parameter, or RFC 9701's `application/token-introspection+jwt` does not.
fn accept_is_exactly_application_jwt(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::ACCEPT).iter();
    let Some(only) = values.next() else {
        return false;
    };
    values.next().is_none() && only.to_str().ok() == Some("application/jwt")
}

/// The `jwt` string on an introspection response.
///
/// An ordinary access token is the one the caller presented. A lightweight
/// access token left mapper claims out. Keycloak signs those claims back
/// onto `jwt` (`session.tokens().encode`) and keeps `sub`, `exp` and `jti`.
/// `username` stays on the JSON body: Keycloak adds it after encoding.
async fn introspection_jwt(
    auth: &HekatekeyState,
    config: &TokenConfig,
    presented: &str,
    introspected: &Introspected,
) -> Result<String, OAuthError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(presented.to_string());
    };
    let lightweight = auth
        .storage()
        .jwt_replay
        .contains(
            hekatekey_identity::storage::LIGHTWEIGHT_ACCESS,
            &introspected.claims.jti,
        )
        .await
        .map_err(|e| OAuthError::server("introspecting a token", e))?;
    if !lightweight {
        return Ok(presented.to_string());
    }
    let (mut mapped, mapped_audiences) = crate::keycloak::claims::introspection_claims(
        &realm,
        &introspected.claims,
        introspected.user_id,
    )
    .await
    .map_err(|e| OAuthError::server("introspecting a token", e))?;
    let mut claims = introspected.claims.as_ref().clone();
    let issuing_client_id = claims.client_id.clone();
    claims.client_id = crate::keycloak::client_ids::claim(&issuing_client_id)
        .await
        .map_err(|e| OAuthError::server("introspecting a token", e))?;
    if !mapped_audiences.is_empty() {
        let mut aud_list: Vec<String> = match &claims.aud {
            hekatekey_identity::token::Audience::One(one) => vec![one.clone()],
            hekatekey_identity::token::Audience::Many(many) => many.clone(),
        };
        for aud in mapped_audiences {
            if !aud_list.contains(&aud) {
                aud_list.push(aud);
            }
        }
        claims.aud = if aud_list.len() == 1 {
            hekatekey_identity::token::Audience::One(aud_list.remove(0))
        } else {
            hekatekey_identity::token::Audience::Many(aud_list)
        };
    }
    claims.auth_time = mapped.remove("auth_time").and_then(|v| v.as_i64());
    claims.acr = mapped
        .remove("acr")
        .and_then(|v| v.as_str().map(str::to_string));
    claims.amr = mapped.remove("amr").and_then(|v| {
        v.as_array().map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
    });
    mapped.remove("client_id");
    for (name, value) in mapped {
        if name == "username" {
            continue;
        }
        claims.extra.entry(name).or_insert(value);
    }
    let realm_config = super::service::org_config(auth, realm.org_id).await.ok();
    let default_alg = realm_config
        .as_ref()
        .map(|cfg| cfg.settings.signing_algorithm)
        .unwrap_or(config.settings.signing_algorithm);
    let client_alg = crate::clients::lookup_client_even_disabled(auth, &issuing_client_id)
        .await
        .ok()
        .and_then(|client| client.metadata.access_token_signed_response_alg);
    let signing_alg = crate::fapi::access_token_algorithm(
        client_alg.as_deref(),
        default_alg,
        config.settings.pqc_only,
    );
    auth.tokens
        .sign(
            signing_alg,
            Some(hekatekey_identity::token::ACCESS_TOKEN_TYP),
            &claims,
        )
        .await
        .map_err(|e| OAuthError::server("signing the introspection jwt", e))
}

/// Whether the request's `Accept` asks for a JWT response (RFC 9701 §4).
pub(super) fn wants_introspection_jwt(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|range| {
            range.split(';').next().is_some_and(|media| {
                media
                    .trim()
                    .eq_ignore_ascii_case(INTROSPECTION_JWT_MEDIA_TYPE)
            })
        })
}

/// Token introspection (RFC 7662). The caller authenticates as a client
/// (HTTP Basic or `client_id`/`client_secret`, or an API key as a bearer
/// token). A token of any other organization is reported inactive, and so
/// is a token issued for a specific resource unless the caller is that
/// resource (its API key's token settings name it): a resource learns
/// nothing about tokens that are not for it (RFC 7662 §4).
///
/// With `Accept: application/token-introspection+jwt` the answer is a
/// signed JWT (RFC 9701): `iss`, `aud` (the caller's client id), `iat` and
/// the response in `token_introspection`, typed `token-introspection+jwt`
/// and signed with the caller's `introspection_signed_response_alg` (by
/// default the deployment's `tokens.responseSigningAlgorithm`).
#[utoipa::path(
    post,
    path = "/oauth/introspect",
    tag = "tokens",
    request_body(content = TokenOperationRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "`active` and, when active, the token's claims; a signed JWT (`application/token-introspection+jwt`, RFC 9701) when asked for", body = IntrospectionResponse),
        (status = 400, description = "invalid_request", body = OAuthErrorBody),
        (status = 401, description = "invalid_client", body = OAuthErrorBody),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
    )
)]
pub async fn introspect(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    principal: Option<axum::Extension<Principal>>,
    verified: Option<axum::Extension<super::super::VerifiedToken>>,
    form: Result<Form<TokenOperationRequest>, FormRejection>,
) -> Result<Response, TokenRouteError> {
    if let Some(refused) =
        super::super::login_hardening::enforce_oauth_rate_limit(&state, "oauth-introspect", &client)
            .await
    {
        return Ok(refused);
    }
    let config = configured(&state).await?;
    let Form(request) = form.map_err(form_error)?;
    let auth = &state;
    let jwt = wants_introspection_jwt(&headers);
    let caller = caller(
        auth,
        &client,
        &headers,
        principal.as_deref(),
        verified.as_deref(),
        &request,
        &certificate,
    )
    .await?
    .ok_or_else(|| {
        // RFC 9701 §5: a JWT response goes to an authenticated caller
        // only; a request that authenticates nobody is a 400.
        if jwt {
            OAuthError::invalid_request(
                "a JWT introspection response needs the caller to authenticate",
            )
        } else {
            OAuthError::invalid_client(false)
        }
    })?;
    let token = request
        .token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| OAuthError::invalid_request("token is required"))?;
    let audience = published(&caller.client_id).await?;
    let signing_alg = caller.signing_alg;
    let caller_org_id = caller.org_id;
    let jwt_claim = caller.jwt_claim;
    if jwt && crate::keycloak::current().is_some_and(|realm| realm.org_id != caller_org_id) {
        return Err(OAuthError::invalid_client(false).into());
    }
    let (mut body, introspected) = introspect_token(auth, &config, caller, token).await?;
    // An ordinary access token is echoed. A lightweight one is signed again
    // with the introspection claims it left out.
    if !jwt && accept_is_exactly_application_jwt(&headers) && jwt_claim {
        if let Some(live) = introspected.as_ref() {
            body.jwt = Some(introspection_jwt(auth, &config, token, live).await?);
        }
    }
    let mut response = if jwt {
        let org_settings = auth
            .org_settings(caller_org_id)
            .await
            .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
        let alg = match signing_alg {
            Some(alg) if !org_settings.tokens.pqc_only || alg.is_post_quantum() => alg,
            _ => org_settings.tokens.response_signing_algorithm,
        };
        let claims = serde_json::json!({
            "iss": config.issuer,
            "aud": audience,
            "iat": Utc::now().timestamp(),
            "token_introspection": body,
        });
        let signed = auth
            .tokens
            .sign(alg, Some("token-introspection+jwt"), &claims)
            .await
            .map_err(|e| OAuthError::server("signing the introspection response", e))?;
        let mut response = signed.into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(INTROSPECTION_JWT_MEDIA_TYPE),
        );
        response
    } else {
        Json(body).into_response()
    };
    no_store(&mut response);
    // For a realm's endpoint, which says more of it.
    if let Some(introspected) = introspected {
        response.extensions_mut().insert(introspected);
    }
    Ok(response)
}

/// [`crate::keycloak::client_ids::published`], for an answer.
async fn published(client_id: &str) -> Result<String, OAuthError> {
    crate::keycloak::client_ids::published(client_id)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))
}

/// The live access token an introspection response is about.
#[derive(Clone, Debug)]
pub(crate) struct Introspected {
    pub(crate) claims: Arc<AccessTokenClaims>,
    /// The account the token is for, when `sub` is a pairwise identifier.
    pub(crate) user_id: Option<Uuid>,
}

/// Scope introspection to the caller's organization and authority (RFC 7662 §4):
/// resource-bound API keys see only tokens addressed to their resource.
/// On a realm, an OAuth client sees an access token only when its client id
/// is in `aud`, or when the token was issued to that client
/// (`AccessTokenIntrospectionProvider.verifyAudience`). The attribute
/// `allow.token.introspection.without.audience.check` is not honored.
/// Elsewhere, admin-provisioned confidential OAuth clients and default
/// organization API keys see default-audience access tokens of their
/// organization. Agents and dynamically registered clients see only tokens
/// issued to themselves or addressed to them in `aud`. Refresh tokens are
/// visible only to the owning client (or a default organization API key for
/// first-party sessions).
pub(super) async fn introspect_token(
    auth: &HekatekeyState,
    config: &TokenConfig,
    caller: Caller,
    token: &str,
) -> Result<(IntrospectionResponse, Option<Introspected>), OAuthError> {
    let service = &auth.tokens;
    let inactive = || (IntrospectionResponse::default(), None);
    let now = Utc::now();
    let caller_resource = match caller.api_key {
        Some(client_id) => auth
            .dpop
            .bindings()
            .client_token_settings(client_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e))?
            .and_then(|settings| settings.resource_uri),
        None => None,
    };
    if looks_like_refresh_token(token) {
        if caller_resource.is_some() {
            return Ok(inactive());
        }
        let Some((status, record)) = service
            .refresh
            .inspect(&hash_refresh_token(token))
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e))?
        else {
            return Ok(inactive());
        };
        let family = &status.family;
        if family.org_id != caller.org_id
            || crate::keycloak::current().is_some_and(|realm| realm.org_id != family.org_id)
        {
            return Ok(inactive());
        }
        let own = lifetimes_of(auth, &family.client_id).await?;
        let judged = refresh_use(auth, &status, &own).await?;
        if !judged.is_active(&status, &record, now) {
            return Ok(inactive());
        }
        if disabled(auth, &family.client_id).await? {
            return Ok(inactive());
        }
        let authorized_caller = family.client_id == caller.client_id
            || (caller.api_key.is_some() && family.client_id == FIRST_PARTY_CLIENT_ID);
        if !authorized_caller {
            return Ok(inactive());
        }
        let standing = member_standing(auth, family.org_id, family.user_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let client_clock = client_not_before(auth, &family.client_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let user_clock = user_not_before(auth, family.org_id, family.user_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let issued = record.created_at.timestamp();
        let client_stale = hekatekey_identity::keycloak_representation::client::issued_before(
            client_clock,
            issued,
        );
        let user_stale =
            hekatekey_identity::keycloak_representation::client::issued_before(user_clock, issued);
        let Some(role) = standing
            .role_for_token(record.created_at)
            .filter(|_| !client_stale && !user_stale)
        else {
            return Ok(inactive());
        };
        let agent = match family.context.as_ref().and_then(|ctx| ctx.agent_id) {
            Some(agent_id) => {
                let Some(agent) = live_agent(auth, family.org_id, agent_id)
                    .await
                    .map_err(|e| OAuthError::server("introspecting a token", e.message()))?
                else {
                    return Ok(inactive());
                };
                Some(agent)
            }
            None => None,
        };
        let bindings = auth.dpop.bindings();
        let bound = bindings
            .family_jkt(family.family_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e))?;
        let bound_certificate = bindings
            .family_x5t(family.family_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e))?;
        let scopes = within_role(auth, family.org_id, Some(role), &family.scopes.to_stored())
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let scopes = match agent.as_ref() {
            Some(agent) => within_live_agent(auth, family.org_id, Some(agent), scopes).await,
            None => Ok(scopes),
        }
        .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let granted = family.context.as_ref().map(|context| &context.scopes);
        let settings = auth
            .org_settings(family.org_id)
            .await
            .map_err(|e| OAuthError::server("introspecting a token", e.message()))?;
        let scope = grant_scope(
            &family.client_id,
            settings.scope_catalog.scopes(),
            &scopes,
            granted,
            (family.user_id, role),
        )
        .await
        .map_err(|e| OAuthError::server("introspecting a token", e))?;
        let answer = IntrospectionResponse {
            active: true,
            // What a refresh would issue now.
            scope: Some(scope),
            client_id: Some(published(&family.client_id).await?),
            exp: Some(judged.token_ends_at(family, &record).timestamp()),
            iat: Some(record.created_at.timestamp()),
            sub: Some(family.user_id.to_string()),
            iss: Some(config.issuer.clone()),
            org_id: Some(family.org_id),
            kind: Some("user".to_string()),
            token_type: Some("refresh_token".to_string()),
            cnf: Confirmation::of(bound, bound_certificate)
                .and_then(|cnf| serde_json::to_value(cnf).ok()),
            ..IntrospectionResponse::default()
        };
        return Ok((answer, None));
    }
    if !looks_like_jwt(token) {
        return Ok(inactive());
    }
    // Everything the middleware checks, so introspection and this server
    // agree on whether a token is live — for tokens of every audience.
    let Ok(ResolvedToken {
        principal, claims, ..
    }) = resolve_access_token(auth, token, AudienceRule::Any).await
    else {
        return Ok(inactive());
    };
    if claims.org_id != caller.org_id
        || crate::keycloak::current().is_some_and(|realm| realm.org_id != claims.org_id)
        || disabled(auth, &claims.client_id).await?
    {
        return Ok(inactive());
    }
    let azp = claims.extra.get("azp").and_then(serde_json::Value::as_str);
    let general = claims.aud.is_general(&config.audience(), azp);
    let caller_name = published(&caller.client_id).await?;
    let names_caller = claims.aud.contains(&caller.client_id) || claims.aud.contains(&caller_name);
    // Keycloak requires the authenticating client id in `aud` and does not
    // put the issuing client there unless a mapper names it. A realm client
    // may still read a token it issued after a mapper narrows `aud`. Once
    // the audience is specific, every other caller needs its own id in
    // `aud`. A caller bound to a resource sees only a token for that
    // resource. The skip-audience attribute is not a way through.
    let issued_to_caller = claims.client_id == caller.client_id;
    let realm_client = crate::keycloak::current().is_some() && caller.api_key.is_none();
    let authorized_caller = if let Some(resource) = &caller_resource {
        claims.aud.contains(resource)
    } else if realm_client {
        names_caller || issued_to_caller
    } else if !general {
        names_caller
    } else if issued_to_caller || caller.organization_wide {
        true
    } else {
        names_caller
    };
    if !authorized_caller {
        return Ok(inactive());
    }
    // What the token may do now, as at this server's own API: the principal
    // holds of its API scopes what the role, client or agent still has.
    let client_scopes = ClientScopes::of_token(&claims)
        .await
        .map_err(|e| OAuthError::server("introspecting a token", e))?
        .said;
    let scopes: Vec<&str> = claims
        .scope
        .split_whitespace()
        .filter(|scope| {
            OPENID_SCOPES.contains(scope)
                || principal.allows(scope)
                || client_scopes.iter().any(|name| name == scope)
        })
        .collect();
    let answer = IntrospectionResponse {
        active: true,
        scope: Some(scopes.join(" ")),
        client_id: Some(published(&claims.client_id).await?),
        token_type: Some(token_type_of(&claims)),
        exp: Some(claims.exp),
        iat: Some(claims.iat),
        nbf: Some(claims.nbf),
        sub: Some(claims.sub.clone()),
        aud: serde_json::to_value(&claims.aud).ok(),
        iss: Some(claims.iss.clone()),
        jti: Some(claims.jti.clone()),
        org_id: Some(claims.org_id),
        kind: Some(claims.kind.as_str().to_string()),
        cnf: claims
            .cnf
            .as_ref()
            .and_then(|cnf| serde_json::to_value(cnf).ok()),
        act: claims
            .act
            .as_ref()
            .and_then(|act| serde_json::to_value(act).ok()),
        agent_id: claims.agent_id,
        auth_time: claims.auth_time,
        acr: claims.acr.clone(),
        authorization_details: claims.authorization_details.clone(),
        jwt: None,
    };
    let user_id = match &principal {
        Principal::User { user_id, .. } => Some(*user_id),
        _ => None,
    };
    let introspected = Introspected {
        claims: Arc::new(claims),
        user_id,
    };
    Ok((answer, Some(introspected)))
}

/// Whether the client a token was issued to has been disabled
/// (`AccessTokenIntrospectionProvider.java:295`).
async fn disabled(auth: &HekatekeyState, client_id: &str) -> Result<bool, OAuthError> {
    if !hekatekey_identity::oauth_client::looks_like_client_id(client_id) {
        return Ok(false);
    }
    let client = auth
        .oauth
        .store
        .get(client_id)
        .await
        .map_err(|e| OAuthError::server("introspecting a token", e))?;
    Ok(client.is_none_or(|client| !client.enabled))
}

/// Who is asking to revoke (RFC 7009 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Revoker {
    /// No client authentication: the first-party session client, which is a
    /// public client (it holds no secret). It may revoke only tokens issued
    /// to itself — refresh tokens and session access tokens.
    Public,
    /// An authenticated confidential client (an API key's client). It may
    /// revoke only access tokens issued to itself.
    Confidential { client_id: Uuid, org_id: Uuid },
    /// An authenticated OAuth client (see `crate::clients`). It may revoke
    /// only tokens issued to itself.
    OAuth { client_id: String },
}

impl Revoker {
    /// Whether a token issued to `token_client_id` in `org_id` may be
    /// revoked by this caller.
    pub(super) fn may_revoke(&self, token_client_id: &str, org_id: Uuid) -> bool {
        match self {
            Revoker::Public => token_client_id == FIRST_PARTY_CLIENT_ID,
            Revoker::Confidential {
                client_id,
                org_id: client_org,
            } => token_client_id == client_id.to_string() && org_id == *client_org,
            Revoker::OAuth { client_id } => token_client_id == client_id,
        }
    }
}

/// Token revocation (RFC 7009).
///
/// A confidential client authenticates (HTTP Basic, `client_id` +
/// `client_secret`, or its API key as a bearer token) and may revoke only
/// tokens issued to it. Without client authentication the caller is the
/// first-party session client — a public client, which may send
/// `client_id=hekatekey-session` — and may revoke only tokens issued to it:
/// refresh tokens and the access tokens `POST /auth/token` minted. A refresh
/// token revokes its whole family (every refresh token and access token of
/// that sign-in); an access token is denylisted until it expires. Presented
/// client credentials that do not verify are `invalid_client`. Otherwise the
/// answer is always 200 (RFC 7009 §2.2), whether the token was unknown,
/// already invalid, or issued to another client (then nothing is revoked).
#[utoipa::path(
    post,
    path = "/oauth/revoke",
    security(()),
    tag = "tokens",
    request_body(content = TokenOperationRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Revoked, or nothing to revoke"),
        (status = 400, description = "invalid_request", body = OAuthErrorBody),
        (status = 401, description = "invalid_client", body = OAuthErrorBody),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
    )
)]
pub async fn revoke(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    principal: Option<axum::Extension<Principal>>,
    verified: Option<axum::Extension<super::super::VerifiedToken>>,
    form: Result<Form<TokenOperationRequest>, FormRejection>,
) -> Result<Response, TokenRouteError> {
    if let Some(refused) =
        super::super::login_hardening::enforce_oauth_rate_limit(&state, "oauth-revoke", &client)
            .await
    {
        return Ok(refused);
    }
    let config = configured(&state).await?;
    let Form(request) = form.map_err(form_error)?;
    let auth = &state;
    // The public client names itself without a secret.
    let public_client_named = request.client_id.as_deref() == Some(FIRST_PARTY_CLIENT_ID)
        && request.client_secret.is_none();
    let (client_id, client_secret) = if public_client_named {
        (None, None)
    } else {
        (
            request.client_id.as_deref(),
            request.client_secret.as_deref(),
        )
    };
    let credentials = crate::clients::authenticator::PresentedCredentials::from_request(
        &headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(certificate.0.clone())
    .with_client_context(client.clone());
    let oauth_client = if credentials.is_for_oauth_client() {
        Some(
            crate::clients::authenticator::authenticate(
                auth,
                &credentials,
                crate::clients::authenticator::AuthEndpoint::Revocation,
            )
            .await
            .map_err(crate::clients::jwt_bearer::client_auth_error)?,
        )
    } else {
        None
    };
    let revoker = match oauth_client {
        Some(client) => Revoker::OAuth {
            client_id: client.client.client_id,
        },
        None => match presented_client(&headers, client_id, client_secret)? {
            Some(presented) => {
                let client = authenticate_client(auth, &presented, &client).await?;
                Revoker::Confidential {
                    client_id: client.client_id,
                    org_id: client.org_id,
                }
            }
            None => match principal.as_deref() {
                Some(Principal::ApiKey {
                    client_id, org_id, ..
                }) => {
                    if let Some(verified) = verified
                        .as_deref()
                        .filter(|v| Uuid::parse_str(&v.0.client_id).ok() != Some(*client_id))
                    {
                        if crate::keycloak::current().is_some_and(|realm| realm.org_id != *org_id) {
                            return Err(OAuthError::invalid_client(false).into());
                        }
                        Revoker::OAuth {
                            client_id: verified.0.client_id.clone(),
                        }
                    } else {
                        Revoker::Confidential {
                            client_id: *client_id,
                            org_id: *org_id,
                        }
                    }
                }
                _ => Revoker::Public,
            },
        },
    };
    let token = request
        .token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| OAuthError::invalid_request("token is required"))?;
    revoke_token(auth, &client, &config, revoker, token).await?;
    let mut response = StatusCode::OK.into_response();
    no_store(&mut response);
    Ok(response)
}

pub(super) async fn revoke_token(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    config: &TokenConfig,
    revoker: Revoker,
    token: &str,
) -> Result<(), OAuthError> {
    let service = &auth.tokens;
    if looks_like_refresh_token(token) {
        if let Some((status, _)) = service
            .refresh
            .inspect(&hash_refresh_token(token))
            .await
            .map_err(|e| OAuthError::server("revoking a token", e))?
        {
            // A family is revocable by the client it was issued to, within its realm.
            if crate::keycloak::current().is_none_or(|realm| realm.org_id == status.family.org_id)
                && revoker.may_revoke(&status.family.client_id, status.family.org_id)
            {
                let revoked = service
                    .refresh
                    .revoke_family(status.family.family_id, FamilyRevocationReason::Revoked)
                    .await
                    .map_err(|e| OAuthError::server("revoking a token", e))?;
                if revoked {
                    login_hardening::record(
                        auth,
                        client_ctx
                            .event(AuditEventType::TokenRevoked)
                            .org(status.family.org_id)
                            .target_user(status.family.user_id)
                            .metadata(serde_json::json!({
                                "familyId": status.family.family_id,
                                "clientId": status.family.client_id,
                                "reason": "revoked",
                            })),
                    )
                    .await;
                    crate::ssf::events::session_revoked(
                        auth,
                        status.family.user_id,
                        status.family.org_id,
                        status.family.session_id,
                        hekatekey_identity::security_event::InitiatingEntity::User,
                        "The grant was revoked: its refresh token was revoked (RFC 7009)",
                    )
                    .await;
                }
            }
        }
        return Ok(());
    }
    if !looks_like_jwt(token) {
        return Ok(());
    }
    // Only a token this deployment really signed, and that has not already
    // expired, is worth a denylist row — anything else cannot be used
    // anyway, and accepting it would let anyone fill the table.
    let claims = match service.verify_any_audience(config, token).await {
        Ok(claims) => claims,
        Err(TokenVerifyError::Token(_)) => return Ok(()),
        Err(TokenVerifyError::Server(e)) => return Err(OAuthError::server("revoking a token", e)),
    };
    let (Ok(jti), Some(expires_at)) = (Uuid::parse_str(&claims.jti), claims.expires_at()) else {
        return Ok(());
    };
    if crate::keycloak::current().is_some_and(|realm| realm.org_id != claims.org_id)
        || !revoker.may_revoke(&claims.client_id, claims.org_id)
    {
        return Ok(());
    }
    service
        .refresh
        .deny(jti, claims.org_id, expires_at)
        .await
        .map_err(|e| OAuthError::server("revoking a token", e))?;
    // Every token exchanged from this one goes with it (RFC 7009 §2.1).
    let derived = auth
        .dpop
        .bindings()
        .revoke_descendants(jti)
        .await
        .map_err(|e| OAuthError::server("revoking derived tokens", e))?;
    login_hardening::record(
        auth,
        client_ctx
            .event(AuditEventType::TokenRevoked)
            .org(claims.org_id)
            .metadata(serde_json::json!({
                "jti": claims.jti,
                "clientId": claims.client_id,
                "reason": "revoked",
            })),
    )
    .await;
    if derived > 0 {
        crate::ssf::events::delegated_tokens_revoked(auth, &claims).await;
    }
    // Opportunistic housekeeping: rows past their token's exp are dead.
    if let Err(e) = service.refresh.purge_expired(Utc::now()).await {
        tracing::warn!(error = %e, "could not purge expired denylist entries");
    }
    Ok(())
}
