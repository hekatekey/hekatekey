//! The token endpoint's side of the authorization-code grant: redeeming a
//! code, refreshing tokens of OAuth clients, and ID tokens.
//!
//! # Redeeming a code (RFC 6749 §4.1.3, OAuth 2.1 §4.1.3)
//!
//! The client authenticates by its registered method (a public client
//! names itself with `client_id`); the code is consumed atomically and
//! must have been issued to that client, be unexpired, carry the same
//! `redirect_uri` the authorization request did, and — when it was issued
//! with a PKCE challenge — come with the verifier (and without one when it
//! was not). A code presented a second time is refused, and whatever its
//! first redemption produced is revoked: the refresh family (so its
//! refresh tokens and access tokens stop working) and the access token's
//! `jti` (RFC 6749 §4.1.2, OAuth 2.1 §4.1.3).
//!
//! # What is issued
//!
//! - an access token (RFC 9068) whose `aud` is the requested resource(s)
//!   (RFC 8707) or, without one, the deployment's audience; UserInfo accepts
//!   any OpenID Connect access token carrying the `openid` scope. Its API
//!   scopes are those of the grant the member's role
//!   holds now (`roleScopes`), at issue and at every refresh: the grant
//!   itself keeps what was approved, and `scope` in the response says what
//!   the token carries;
//! - a refresh token when the client holds the `refresh_token` grant,
//!   rotated on every use (every family has one, even when no refresh token
//!   is handed out, so the session and revocation govern the access token);
//!   with offline access it outlives the session;
//! - for an OpenID Connect request, an ID token signed with the client's
//!   registered algorithm (by default the deployment's
//!   `tokens.responseSigningAlgorithm`).

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::{
    hash_authorization_code, validate_resource_indicator, verify_pkce, CodeRedemption,
    IssuedFromCode,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::oauth_client::{
    OAuthClient, TokenEndpointAuthMethod, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN,
};
use hekatekey_identity::oidc::{
    claims_for, wants_organizations, ClaimsRequest, IdTokenClaims, IdTokenGrant, ID_TOKEN_TYP,
    ORGANIZATIONS,
};
use hekatekey_identity::protocol_mapper::{SignIn, CLIENT_REQUEST_PARAM_PREFIX};
use hekatekey_identity::refresh::{
    family_absolute_expiry, generate_refresh_token, hash_refresh_token, next_idle_expiry,
    FamilyRevocationReason, GrantContext, NewRefreshFamily, RefreshExchange, RefreshFamily,
    RefreshRejection,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::token::{AccessTokenClaims, AccessTokenGrant, TokenSubjectKind};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::token_routes::{
    bind_refresh_family_to_key, check_refresh_key, member_standing, org_config, token_response,
    token_type_of, within_agent, within_role, ClaimExtras, OAuthError, TokenConfig, TokenRequest,
    TokenResponse,
};
use crate::auth::HekatekeyState;
use crate::clients::authenticator::AuthenticatedClient;
use crate::keycloak::claims::{
    enrich_id_token, known_scopes, permits_offline_access, RealmContext, Scopes, Source,
};
use crate::ApiError;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_resource::dpop::VerifiedProof;

/// The requested resources of a token request, each validated.
fn requested_resources(request: &TokenRequest) -> Result<Vec<String>, OAuthError> {
    let mut out: Vec<String> = Vec::new();
    for resource in &request.resource {
        validate_resource_indicator(resource).map_err(|_| {
            OAuthError::new(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "resource must be an absolute URI without a fragment",
            )
        })?;
        if !out.iter().any(|known| known == resource) {
            out.push(resource.clone());
        }
    }
    Ok(out)
}

fn invalid_target(description: &str) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, "invalid_target", description)
}

/// The user's role in `org_id`, if they are still an active, unblocked
/// member.
async fn active_role(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<Option<Role>, OAuthError> {
    crate::auth::token_routes::member_in_good_standing(auth, org_id, user_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))
}

/// `grant_type=authorization_code`.
pub(crate) async fn authorization_code_grant(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let client = &authenticated.client;
    if !client.allows_grant(GRANT_AUTHORIZATION_CODE) {
        return Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "this client may not use the authorization code grant",
        ));
    }
    let code = request
        .code
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("code is required"))?;
    let redemption = auth
        .provider
        .authorization
        .redeem_code(&hash_authorization_code(code), Utc::now())
        .await
        .map_err(|e| OAuthError::server("redeeming the code", e))?;
    let code_record = match redemption {
        CodeRedemption::Unknown => {
            return Err(OAuthError::invalid_grant(
                "the authorization code is invalid",
            ))
        }
        CodeRedemption::AlreadyUsed { code, issued } => {
            revoke_issued(
                auth,
                client_ctx,
                &code.client_id,
                code.org_id,
                code.user_id,
                &issued,
            )
            .await;
            return Err(OAuthError::invalid_grant(
                "the authorization code was already used; the tokens issued from it are revoked",
            ));
        }
        CodeRedemption::Redeemed(code) => code,
    };
    if code_record.client_id != client.client_id {
        return Err(OAuthError::invalid_grant(
            "the authorization code was issued to another client",
        ));
    }
    if code_record.is_expired(Utc::now()) {
        return Err(OAuthError::invalid_grant(
            "the authorization code has expired",
        ));
    }
    let redirect = request.redirect_uri.as_deref();
    let redirect_ok = match (&code_record.redirect_uri, redirect) {
        (Some(expected), Some(sent)) => expected == sent,
        (Some(_), None) => false,
        (None, None) => true,
        (None, Some(sent)) => sent == code_record.effective_redirect_uri,
    };
    if !redirect_ok {
        return Err(OAuthError::invalid_grant(
            "redirect_uri does not match the authorization request",
        ));
    }
    let verifier = request.code_verifier.as_deref();
    match (&code_record.code_challenge, verifier) {
        (Some(challenge), Some(verifier)) => {
            let method = code_record
                .code_challenge_method
                .as_deref()
                .unwrap_or_default();
            if !verify_pkce(method, challenge, verifier) {
                return Err(OAuthError::invalid_grant("code_verifier does not match"));
            }
        }
        (Some(_), None) => {
            return Err(OAuthError::invalid_grant(
                "code_verifier is required (the authorization used PKCE)",
            ))
        }
        (None, Some(_)) => {
            return Err(OAuthError::invalid_grant(
                "code_verifier was sent but the authorization used no PKCE",
            ))
        }
        (None, None) => {}
    }
    // RFC 9449 §10: a code authorized for a DPoP key needs a proof by it.
    crate::auth::dpop::check_dpop_jkt(code_record.dpop_jkt.as_deref(), proof)?;
    let (response, family_id, issued) = Box::pin(issue_user_grant(
        auth,
        client_ctx,
        authenticated,
        UserGrant {
            label: "authorization_code",
            user_id: code_record.user_id,
            org_id: code_record.org_id,
            session_id: code_record.session_id,
            scopes: code_record.scopes.clone(),
            resources: code_record.resources.clone(),
            auth_time: code_record.auth_time,
            acr: code_record.acr.clone(),
            amr: code_record.amr.clone(),
            nonce: code_record.nonce.clone(),
            claims: code_record.claims.clone(),
            openid: code_record.openid,
            offline_access: code_record.offline_access,
            authorization_details: code_record.authorization_details.clone(),
            additional_params: code_record.additional_params.clone(),
            agent_id: None,
            push_auth_req_id: None,
        },
        request,
        proof,
    ))
    .await?;
    let issued = IssuedFromCode {
        family_id: Some(family_id),
        access_token_jti: Uuid::parse_str(&issued.claims.jti).ok(),
        access_token_expires_at: issued.claims.expires_at(),
    };
    let replayed = auth
        .provider
        .authorization
        .record_issued(&code_record.code_hash, &issued)
        .await
        .map_err(|e| OAuthError::server("recording the code's tokens", e))?;
    if replayed {
        revoke_issued(
            auth,
            client_ctx,
            &code_record.client_id,
            code_record.org_id,
            code_record.user_id,
            &issued,
        )
        .await;
        return Err(OAuthError::invalid_grant(
            "the authorization code was used more than once; its tokens are revoked",
        ));
    }
    Ok(response)
}

/// A user's approved grant, from whichever flow approved it: the
/// authorization code, device code or CIBA grant.
pub(crate) struct UserGrant {
    /// The grant type, for the audit log.
    pub label: &'static str,
    pub user_id: Uuid,
    pub org_id: Uuid,
    /// The session the grant belongs to: its tokens end with it (unless
    /// offline access was granted).
    pub session_id: Uuid,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub nonce: Option<String>,
    pub claims: Option<Value>,
    pub openid: bool,
    /// Whether offline access was granted: the tokens have it while it is for
    /// one with the user's roles.
    pub offline_access: bool,
    /// RFC 9396, as granted (enriched).
    pub authorization_details: Option<Value>,
    /// Extra authorization parameters, by name.
    pub additional_params: std::collections::BTreeMap<String, String>,
    /// The agent the user delegated the grant to.
    pub agent_id: Option<Uuid>,
    /// CIBA push mode (§10.3.1): the `auth_req_id` the ID token names, and
    /// the refresh token's hash with it.
    pub push_auth_req_id: Option<String>,
}

/// RFC 9396 §6.2: the token request's `authorization_details`, when it
/// sends any, must be covered by what was granted; the tokens then carry
/// only those. `Ok(granted)` when it sends none.
pub(crate) fn narrow_authorization_details(
    granted: Option<&Value>,
    request: &TokenRequest,
) -> Result<Option<Value>, OAuthError> {
    use hekatekey_identity::authorization_details::{covers, parse, INVALID_AUTHORIZATION_DETAILS};
    let Some(raw) = request.authorization_details.as_deref() else {
        return Ok(granted.cloned());
    };
    let invalid = |description: String| {
        OAuthError::new(
            StatusCode::BAD_REQUEST,
            INVALID_AUTHORIZATION_DETAILS,
            description,
        )
    };
    let requested = parse(raw).map_err(|e| invalid(e.description().to_string()))?;
    let granted: Vec<Value> = granted
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !covers(&granted, &requested) {
        return Err(invalid(
            "authorization_details asks for more than was granted".to_string(),
        ));
    }
    Ok(Some(Value::Array(requested)))
}

/// A refresh that names scopes keeps only those names in an exchange's
/// issued list. A stored `name:value` stays when the request names it or
/// its base, and a stored base stays when the request names `name:value`.
fn narrow_issued_scopes(issued: &[String], requested: &[String]) -> Vec<String> {
    issued
        .iter()
        .filter(|name| requested.iter().any(|asked| scope_names_match(name, asked)))
        .cloned()
        .collect()
}

fn scope_names_match(issued: &str, asked: &str) -> bool {
    issued == asked
        || parameterized_base(issued) == Some(asked)
        || parameterized_base(asked) == Some(issued)
}

fn parameterized_base(token: &str) -> Option<&str> {
    let (name, value) = token.split_once(':')?;
    (!name.is_empty() && !value.is_empty()).then_some(name)
}

/// A token response with `authorization_details` added (RFC 9396 §7: the
/// granted details are returned with the tokens).
pub(crate) fn token_response_with_details(
    body: TokenResponse,
    details: Option<&Value>,
) -> Response {
    let Some(details) = details else {
        return token_response(body);
    };
    let mut json = serde_json::to_value(&body).unwrap_or_default();
    if let Some(object) = json.as_object_mut() {
        object.insert("authorization_details".into(), details.clone());
    }
    let mut response = (StatusCode::OK, axum::Json(json)).into_response();
    crate::auth::token_routes::no_store(&mut response);
    response
}

/// Mint the tokens of `grant` for `authenticated`: checks the user can
/// still act in the organization and the grant's session is live, narrows
/// resources (RFC 8707) and authorization details (RFC 9396) to what the
/// token request asks, starts the refresh family (DPoP- or
/// certificate-bound as the request is), and signs the access token (and
/// ID token). Returns the response, the family and what was minted.
pub(crate) async fn issue_user_grant(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    grant: UserGrant,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<(Response, Uuid, Issued), OAuthError> {
    let authenticated = authenticated
        .for_org(auth, grant.org_id)
        .await
        .map_err(|_| OAuthError::server("loading FAPI profile", "profile lookup failed"))?;
    crate::clients::jwt_bearer::require_sender_constraint(&authenticated, proof)?;
    let authenticated = &authenticated;
    let client = &authenticated.client;
    let Some(role) = active_role(auth, grant.user_id, grant.org_id).await? else {
        return Err(OAuthError::invalid_grant(
            "the user can no longer act in this organization",
        ));
    };
    let session = super::interaction::session_by_id(auth, grant.session_id)
        .await
        .map_err(|_| OAuthError::server("reading the session", "session lookup failed"))?
        .ok_or_else(|| OAuthError::invalid_grant("the sign-in behind this grant has ended"))?;
    let config = org_config(auth, grant.org_id).await?;

    // RFC 8707: a token request may narrow the resources of the grant.
    let requested = requested_resources(request)?;
    let resources = if requested.is_empty() {
        grant.resources.clone()
    } else if grant.resources.is_empty() {
        for resource in &requested {
            let ok =
                super::authorize::resource_available(auth, &config, resource, Some(grant.org_id))
                    .await
                    .map_err(|_| OAuthError::server("resource lookup", "lookup failed"))?;
            if !ok {
                return Err(invalid_target("the resource is not registered"));
            }
        }
        requested
    } else {
        if !requested.iter().all(|r| grant.resources.contains(r)) {
            return Err(invalid_target(
                "the resource was not part of the authorization",
            ));
        }
        requested
    };
    let details = narrow_authorization_details(grant.authorization_details.as_ref(), request)?;

    let offline = grant.offline_access
        && permits_offline_access(&client.client_id, grant.user_id, role)
            .await
            .map_err(|e| OAuthError::server("the client's scopes and the user", e))?;

    let now = Utc::now();
    let policy =
        config
            .settings
            .sessions
            .refresh(offline, session.remember_me, &authenticated.lifetimes);
    let absolute = if offline {
        now + policy.absolute_lifetime
    } else {
        family_absolute_expiry(now, policy, session.expires_at)
    };
    let context = GrantContext {
        scopes: grant.scopes.clone(),
        resources: grant.resources.clone(),
        auth_time: Some(grant.auth_time),
        acr: grant.acr.clone(),
        amr: grant.amr.clone(),
        nonce: grant.nonce.clone(),
        openid: grant.openid,
        sid: Some(session_ref(grant.session_id).to_string()),
        claims: grant.claims.clone(),
        authorization_details: grant.authorization_details.clone(),
        issued: None,
        agent_id: grant.agent_id,
        notes: {
            let client_id = crate::keycloak::client_ids::published(&client.client_id)
                .await
                .map_err(|e| OAuthError::server("the client", e))?;
            let mut notes =
                crate::keycloak::claims::session_notes(&client_id, session.ip_address.clone());
            for (name, value) in &session.notes {
                notes.entry(name.clone()).or_insert_with(|| value.clone());
            }
            for (name, value) in &grant.additional_params {
                let note = format!("{CLIENT_REQUEST_PARAM_PREFIX}{name}");
                notes.entry(note).or_insert_with(|| value.clone());
            }
            notes
        },
        downscoped: false,
        role_ceiling: None,
    };
    let refresh_token = generate_refresh_token();
    let family = auth
        .tokens
        .refresh_store()
        .create_family(
            NewRefreshFamily {
                org_id: grant.org_id,
                user_id: grant.user_id,
                session_id: grant.session_id,
                scopes: ScopeSet::from_stored(&grant.scopes),
                absolute_expires_at: absolute,
                client_id: client.client_id.clone(),
                offline,
                context: Some(context.clone()),
            },
            &hash_refresh_token(&refresh_token),
            next_idle_expiry(now, policy.idle_timeout, absolute),
        )
        .await
        .map_err(|e| OAuthError::server("starting a token family", e))?;
    // RFC 9449 §5: a family started with a proof is DPoP-bound: a public
    // client's to that key, a confidential client's (sender-constrained by
    // its authentication already) to DPoP itself — every refresh needs a
    // proof, by whatever key the client uses now.
    if let Some(proof) = proof {
        auth.dpop
            .bindings()
            .bind_family(family.family_id, &proof.jkt)
            .await
            .map_err(|e| OAuthError::server("binding a token family", e))?;
    }
    // RFC 8705 §4: a public client registered for certificate-bound tokens
    // gets a refresh token bound to its certificate too (a confidential
    // client's refresh token is bound to it by its authentication).
    let cnf_x5t = authenticated.certificate_binding_with(proof.is_some());
    if let Some(x5t) = &cnf_x5t {
        if authenticated.method == TokenEndpointAuthMethod::None {
            crate::auth::token_routes::bind_refresh_family_to_certificate(
                auth,
                family.family_id,
                x5t,
            )
            .await?;
        }
    }
    let mut issuing = context.clone();
    issuing.authorization_details = details.clone();
    let returns_refresh_token =
        client.allows_grant(GRANT_REFRESH_TOKEN) && client.metadata.issues_refresh_token();
    let mut id_extra = Map::new();
    if let Some(auth_req_id) = &grant.push_auth_req_id {
        id_extra.insert(
            hekatekey_identity::backchannel::AUTH_REQ_ID_CLAIM.into(),
            Value::String(auth_req_id.clone()),
        );
        if returns_refresh_token {
            let alg = id_token_algorithm(authenticated.profile, client, &config);
            id_extra.insert(
                hekatekey_identity::backchannel::RT_HASH_CLAIM.into(),
                Value::String(hekatekey_identity::oidc::half_hash(alg, &refresh_token)),
            );
        }
    }
    let issued = issue(
        auth,
        &config,
        MintGrantInput {
            authenticated,
            family: &family,
            ends_at: absolute,
            role,
            context: &issuing,
            scopes: &grant.scopes,
            resources: &resources,
            nonce: grant.nonce.clone(),
            proof,
            cnf_x5t,
            id_extra,
        },
    )
    .await?;
    login_hardening::record(
        auth,
        client_ctx
            .event(AuditEventType::TokenIssued)
            .org(grant.org_id)
            .actor_user(grant.user_id)
            .metadata(serde_json::json!({
                "grant": grant.label,
                "clientId": client.client_id,
                "familyId": family.family_id,
                "jti": issued.claims.jti,
                "idToken": issued.id_token.is_some(),
                "agentId": grant.agent_id,
                "authorizationDetails": details.is_some(),
            })),
    )
    .await;
    let response = token_response_with_details(
        TokenResponse {
            token_type: token_type_of(&issued.claims),
            access_token: issued.access_token.clone(),
            expires_in: issued.claims.exp - issued.claims.iat,
            refresh_token: returns_refresh_token.then_some(refresh_token),
            scope: issued.claims.scope.clone(),
            id_token: issued.id_token.clone(),
            issued_token_type: None,
        },
        details.as_ref(),
    );
    Ok((response, family.family_id, issued))
}

/// Revoke what a replayed code produced.
async fn revoke_issued(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    client_id: &str,
    org_id: Uuid,
    user_id: Uuid,
    issued: &IssuedFromCode,
) {
    let store = auth.tokens.refresh_store();
    if let Some(family) = issued.family_id {
        if let Err(e) = store
            .revoke_family(family, FamilyRevocationReason::ReuseDetected)
            .await
        {
            tracing::error!(error = %e, "could not revoke the family of a replayed code");
        }
    }
    if let (Some(jti), Some(expires_at)) = (issued.access_token_jti, issued.access_token_expires_at)
    {
        if let Err(e) = store.deny(jti, org_id, expires_at).await {
            tracing::error!(error = %e, "could not revoke the access token of a replayed code");
        }
    }
    tracing::warn!(%client_id, %org_id, "authorization code replayed; its tokens are revoked");
    login_hardening::record(
        auth,
        client_ctx
            .event(AuditEventType::AuthorizationCodeReplayed)
            .org(org_id)
            .target_user(user_id)
            .metadata(serde_json::json!({
                "clientId": client_id,
                "familyId": issued.family_id,
                "jti": issued.access_token_jti,
            })),
    )
    .await;
}

pub(crate) struct Issued {
    pub access_token: String,
    pub claims: AccessTokenClaims,
    pub id_token: Option<String>,
    /// Whether its refresh tokens outlive the session.
    pub offline: bool,
}

struct MintGrantInput<'a> {
    authenticated: &'a AuthenticatedClient,
    family: &'a RefreshFamily,
    /// When the grant ends.
    ends_at: DateTime<Utc>,
    role: Role,
    context: &'a GrantContext,
    scopes: &'a [String],
    resources: &'a [String],
    nonce: Option<String>,
    proof: Option<&'a VerifiedProof>,
    cnf_x5t: Option<String>,
    id_extra: Map<String, Value>,
}

/// Mint the access token (and ID token) of a grant.
async fn issue(
    auth: &HekatekeyState,
    config: &TokenConfig,
    input: MintGrantInput<'_>,
) -> Result<Issued, OAuthError> {
    let MintGrantInput {
        authenticated,
        family,
        ends_at,
        role,
        context,
        scopes,
        resources,
        nonce,
        proof,
        cnf_x5t,
        id_extra,
    } = input;
    let client = &authenticated.client;
    let scopes = within_role(auth, family.org_id, Some(role), scopes)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let scopes = within_agent(auth, family.org_id, context.agent_id, scopes)
        .await
        .map_err(|_| OAuthError::server("agent lookup", "agent lookup failed"))?;
    let source = match crate::keycloak::current() {
        Some(realm) => Some(Arc::new(
            Source::load(&realm, &client.client_id, Some(family.user_id))
                .await
                .map_err(|e| OAuthError::server("the client's scopes and the user", e))?,
        )),
        None => None,
    };
    let settings = auth
        .org_settings(family.org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let api = settings.scope_catalog.scopes();
    let scopes = known_scopes(source.as_deref(), api, &scopes);
    // UserInfo takes a token of any audience: one with a `resource` is for
    // that resource alone (RFC 8707 §2.2).
    let (audience, more) = match resources.split_first() {
        Some((first, rest)) => (first.clone(), rest.to_vec()),
        None => (config.audience(), Vec::new()),
    };
    let grant = AccessTokenGrant {
        issuer: config.issuer.clone(),
        audience,
        kind: TokenSubjectKind::User,
        subject: family.user_id,
        org_id: family.org_id,
        scopes: ScopeSet::from_stored(&scopes),
        client_id: client.client_id.clone(),
        role: Some(role),
        family_id: Some(family.family_id),
        ttl: TokenConfig::within(
            config.access_token_ttl_for(&authenticated.lifetimes),
            ends_at,
        ),
        more_audiences: more,
        auth_time: context.auth_time.map(|at| at.timestamp()),
        acr: context.acr.clone(),
        amr: (!context.amr.is_empty()).then(|| context.amr.clone()),
    };
    let audiences: Vec<String> = std::iter::once(grant.audience.clone())
        .chain(grant.more_audiences.iter().cloned())
        .collect();
    let (act, agent_id) = match context.agent_id {
        Some(agent) => (
            Some(
                hekatekey_identity::delegation::DelegationChain::extend(
                    &agent.to_string(),
                    TokenSubjectKind::Agent,
                    None,
                )
                .act,
            ),
            Some(agent),
        ),
        None => (None, None),
    };
    // RFC 9396 §9.1: the entries for this token's audiences.
    let authorization_details = context
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|details| {
            Value::Array(hekatekey_identity::authorization_details::for_audience(
                details, &audiences,
            ))
        });
    let realm = RealmContext {
        source: source.clone(),
        requested: Some(scopes.to_vec()),
        granted: Some(context.scopes.clone()),
        issued: context.issued.clone(),
        roles: None,
        sign_in: sign_in(context),
    };
    let (access_token, claims) = auth
        .tokens
        .mint_with_downscoped(
            crate::fapi::access_token_algorithm(
                client.metadata.access_token_signed_response_alg.as_deref(),
                config.access_token_alg(),
                config.settings.pqc_only,
            ),
            grant,
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                cnf_x5t,
                act,
                agent_id,
                authorization_details,
                realm,
                ..ClaimExtras::default()
            },
            context.downscoped,
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    let id_token = if context.openid {
        Some(
            id_token_with(
                auth,
                authenticated,
                family,
                context,
                IdTokenInput {
                    access_token: &access_token,
                    access_exp: claims.exp,
                    nonce,
                    more: id_extra,
                    in_realm: source
                        .as_deref()
                        .map(|source| (source, scopes.as_slice(), role)),
                },
            )
            .await
            .map_err(|e| OAuthError::server("signing the ID token", e.message()))?,
        )
    } else {
        None
    };
    Ok(Issued {
        access_token,
        claims,
        id_token,
        offline: family.offline,
    })
}

/// The algorithm of `client`'s ID tokens: its registered
/// `id_token_signed_response_alg` when that is ML-DSA-65 or ML-DSA-87,
/// else `default` (the realm or deployment `tokens.responseSigningAlgorithm`).
/// A stored RS256, ES256 or PS256 does not sign. `profile` is unused: FAPI
/// does not switch this server back to a classical signature.
pub(crate) fn id_token_algorithm(
    profile: crate::fapi::FapiProfile,
    client: &OAuthClient,
    config: &crate::auth::token_routes::TokenConfig,
) -> SigningAlgorithm {
    let registered = client
        .metadata
        .id_token_signed_response_alg
        .as_deref()
        .and_then(SigningAlgorithm::parse);
    let alg = if profile.is_fapi() {
        crate::fapi::fapi_signing_algorithm(registered)
    } else {
        registered.unwrap_or(config.settings.response_signing_algorithm)
    };
    if config.settings.pqc_only && !alg.is_post_quantum() {
        config.settings.response_signing_algorithm
    } else {
        alg
    }
}

/// The sign-in behind `context`, for protocol mappers.
///
/// `nonce` is the one from the authorization. A refresh omits it from the
/// ID token (OpenID Connect Core §12.2) and still hands it to the access
/// token, which is where `oidc-nonce-backwards-compatible-mapper` reads it.
fn sign_in(context: &GrantContext) -> SignIn {
    SignIn {
        session_id: context.sid.clone(),
        nonce: context.nonce.clone(),
        claims_request: context.claims.clone(),
        notes: context.notes.clone(),
        ..SignIn::default()
    }
}

/// What one ID token of a grant is made with.
struct IdTokenInput<'a> {
    access_token: &'a str,
    /// `exp` of the access token just minted for this grant.
    access_exp: i64,
    nonce: Option<String>,
    /// Claims of its own (CIBA push mode's).
    more: Map<String, Value>,
    /// What a realm's ID token is made from, with the scopes requested and
    /// the user's role.
    in_realm: Option<(&'a Source, &'a [String], Role)>,
}

/// Sign an ID token for `family`'s user, for `client`.
async fn id_token_with(
    auth: &HekatekeyState,
    authenticated: &AuthenticatedClient,
    family: &RefreshFamily,
    context: &GrantContext,
    input: IdTokenInput<'_>,
) -> Result<String, ApiError> {
    let IdTokenInput {
        access_token,
        access_exp,
        nonce,
        more,
        in_realm,
    } = input;
    let client = &authenticated.client;
    let config = crate::auth::token_routes::token_config(auth, Some(family.org_id))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "tokens are not configured"))?;
    // Claims a `claims` request asked for in the ID token itself.
    // A realm adds a standard claim from this parameter only through
    // `oidc-claims-param-token-mapper`, and only when `essential` is
    // boolean true. A native client still releases every named claim the
    // profile has (OpenID Connect Core §5.5).
    let requested = context
        .claims
        .as_ref()
        .and_then(|value| ClaimsRequest::from_value(value).ok())
        .unwrap_or_default();
    let mut extra: Map<String, Value> = if requested.id_token.is_empty() || in_realm.is_some() {
        Map::new()
    } else {
        let profile = super::profile::member_profile(auth, family.org_id, family.user_id)
            .await?
            .unwrap_or_default();
        claims_for(&profile, &[], Some(&requested.id_token))
    };
    if wants_organizations(&[], Some(&requested.id_token)) {
        extra.insert(
            ORGANIZATIONS.into(),
            super::authorize::organizations_claim(auth, client, family.user_id).await?,
        );
    }
    // The organization the grant acts in (a Hekatekey claim, as in access
    // tokens), and the grant itself: what token exchange needs to accept
    // this ID token as a subject token.
    extra.insert("org_id".into(), Value::String(family.org_id.to_string()));
    extra.insert(
        crate::auth::token_exchange::GRANT_ID_CLAIM.into(),
        Value::String(family.family_id.to_string()),
    );
    extra.extend(more);
    let effective_profile = crate::fapi::profile_for_org(auth, client, Some(family.org_id))
        .await?
        .max(authenticated.profile);
    let alg = id_token_algorithm(effective_profile, client, &config);
    let subjects = auth
        .oauth
        .subject_resolver()
        .await
        .map_err(|e| crate::internal_error("subject identifiers", e))?;
    let client_id = crate::keycloak::client_ids::published(&client.client_id)
        .await
        .map_err(|e| crate::internal_error("client lookup", e))?;
    let now = Utc::now();
    // Keycloak TokenManager.generateIDToken copies the access token exp,
    // including when access.token.lifespan shortened that token. A native
    // client keeps oauth.idTokenTtlSeconds.
    let realm_token = in_realm.is_some();
    let ttl = if realm_token {
        chrono::Duration::seconds((access_exp - now.timestamp()).max(1))
    } else {
        auth.org_settings(family.org_id).await?.oauth.id_token_ttl
    };
    let mut claims = IdTokenClaims::new(
        IdTokenGrant {
            issuer: config.issuer.clone(),
            subject: subjects.subject_for(client, family.user_id),
            client_id,
            auth_time: context.auth_time.unwrap_or(family.created_at),
            nonce: nonce.clone(),
            acr: context.acr.clone(),
            amr: context.amr.clone(),
            sid: context.sid.clone(),
            access_token: Some(access_token.to_string()),
            code: None,
            alg,
            ttl,
            extra,
        },
        now,
    );
    if realm_token {
        claims.exp = access_exp;
    }
    if let (Some(realm), Some((source, scopes, role))) = (crate::keycloak::current(), in_realm) {
        enrich_id_token(
            &realm,
            (
                source,
                Scopes {
                    requested: scopes,
                    granted: Some(&context.scopes),
                    issued: None,
                },
            ),
            Some(role),
            sign_in(context),
            &|name| {
                requested.id_token.contains_key(name)
                    || (name == "auth_time" && client.requires_auth_time())
            },
            &mut claims,
            alg,
        )
        .await
        .map_err(|e| crate::internal_error("the ID token's claims", e))?;
    }
    auth.tokens
        .sign(alg, Some(ID_TOKEN_TYP), &claims)
        .await
        .map_err(|e| crate::internal_error("signing the ID token", e))
}

/// The ID token of a client's own (`client_credentials`) token: its
/// service account is the subject, and there is no sign-in to describe.
/// `in_realm` is what a realm's ID token is made from, with the scopes
/// requested and the notes of the client's sign-in.
pub(crate) async fn service_account_id_token(
    auth: &HekatekeyState,
    authenticated: &AuthenticatedClient,
    config: &TokenConfig,
    access: &hekatekey_identity::token::AccessTokenClaims,
    access_token: &str,
    in_realm: Option<(&Source, &[String], SignIn)>,
) -> Result<String, OAuthError> {
    let client_id = crate::keycloak::client_ids::published(&authenticated.client.client_id)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))?;
    let mut extra = Map::new();
    extra.insert("org_id".into(), Value::String(access.org_id.to_string()));
    let effective_profile =
        crate::fapi::profile_for_org(auth, &authenticated.client, Some(access.org_id))
            .await
            .map_err(|_| OAuthError::server("loading FAPI profile", "profile lookup failed"))?
            .max(authenticated.profile);
    let alg = id_token_algorithm(effective_profile, &authenticated.client, config);
    let now = Utc::now();
    let realm_token = in_realm.is_some();
    let ttl = if realm_token {
        chrono::Duration::seconds((access.exp - now.timestamp()).max(1))
    } else {
        auth.org_settings(access.org_id)
            .await
            .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
            .oauth
            .id_token_ttl
    };
    let mut claims = IdTokenClaims::new(
        IdTokenGrant {
            issuer: config.issuer.clone(),
            subject: access.sub.clone(),
            client_id,
            auth_time: now,
            nonce: None,
            acr: None,
            amr: Vec::new(),
            sid: None,
            access_token: Some(access_token.to_string()),
            code: None,
            alg,
            ttl,
            extra,
        },
        now,
    );
    if realm_token {
        claims.exp = access.exp;
    }
    if let (Some(realm), Some((source, scopes, sign_in))) = (crate::keycloak::current(), in_realm) {
        let scopes = Scopes {
            requested: scopes,
            granted: None,
            issued: None,
        };
        enrich_id_token(
            &realm,
            (source, scopes),
            None,
            sign_in,
            &|_| false,
            &mut claims,
            alg,
        )
        .await
        .map_err(|e| OAuthError::server("the ID token's claims", e))?;
    }
    auth.tokens
        .sign(alg, Some(ID_TOKEN_TYP), &claims)
        .await
        .map_err(|e| OAuthError::server("signing the ID token", e))
}

/// `grant_type=refresh_token` from an authenticated OAuth client: the
/// token must belong to a family issued to that same client (RFC 6749
/// §6, §10.4; OpenID Connect Core §12.1) — a token of another client, or of
/// a first-party session, is `invalid_grant`.
pub(crate) async fn oauth_client_refresh(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let client = &authenticated.client;
    let presented = request
        .refresh_token
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("refresh_token is required"))?;
    let store = auth.tokens.refresh_store();
    let Some(inspected) = store
        .inspect_bound(&hash_refresh_token(presented))
        .await
        .map_err(|e| OAuthError::server("reading a refresh token", e))?
    else {
        return Err(OAuthError::invalid_grant("the refresh token is invalid"));
    };
    let status = &inspected.status;
    if crate::keycloak::current().is_some_and(|realm| realm.org_id != status.family.org_id) {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued in another realm",
        ));
    }
    if client.client_id != status.family.client_id {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    if !client.allows_grant(GRANT_REFRESH_TOKEN) {
        return Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "this client may not use the refresh token grant",
        ));
    }
    let authenticated = authenticated
        .for_org(auth, status.family.org_id)
        .await
        .map_err(|_| OAuthError::server("loading FAPI profile", "profile lookup failed"))?;
    crate::clients::jwt_bearer::require_sender_constraint(&authenticated, proof)?;
    let authenticated = &authenticated;
    let context = status.family.context.clone().unwrap_or_default();
    let scopes: Vec<String> = match request.scope.as_deref() {
        None => context.scopes.clone(),
        Some(raw) => {
            let requested: Vec<String> = raw
                .split(' ')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if requested.is_empty() || !requested.iter().all(|s| context.scopes.contains(s)) {
                return Err(OAuthError::invalid_scope(
                    "a refresh may only ask for scopes of the original grant",
                ));
            }
            let mut requested = requested;
            requested.sort();
            requested.dedup();
            requested
        }
    };
    let requested = requested_resources(request)?;
    let resources = if requested.is_empty() {
        context.resources.clone()
    } else if context.resources.is_empty()
        || requested.iter().all(|r| context.resources.contains(r))
    {
        if context.resources.is_empty() {
            let config = org_config(auth, status.family.org_id).await?;
            for resource in &requested {
                let ok = super::authorize::resource_available(
                    auth,
                    &config,
                    resource,
                    Some(status.family.org_id),
                )
                .await
                .map_err(|_| OAuthError::server("resource lookup", "lookup failed"))?;
                if !ok {
                    return Err(invalid_target("the resource is not registered"));
                }
            }
        }
        requested
    } else {
        return Err(invalid_target("the resource was not part of the grant"));
    };

    // RFC 9449 §5: a public client's bound family is refreshed only with
    // a proof by its key; an unbound one refreshed with a proof becomes
    // bound to it. Checked before rotating, so a thief without the key
    // cannot burn the client's token. A confidential client's refresh
    // token is bound to the client by its authentication, not to a key:
    // a DPoP-bound family of it needs a proof by any key.
    let public = authenticated.method == TokenEndpointAuthMethod::None;
    let bound = inspected.dpop_jkt.as_deref();
    if public {
        check_refresh_key(bound, proof)?;
    } else if bound.is_some() && proof.is_none() {
        return Err(OAuthError::dpop_required(
            "this refresh token is DPoP-bound: send a DPoP proof",
        ));
    }
    // RFC 8705 §4: a certificate-bound family is refreshed only over mutual
    // TLS with that certificate, and its access tokens stay bound to it.
    let bound_x5t = inspected.tls_x5t_s256.clone();
    if let Some(x5t) = &bound_x5t {
        let presented = authenticated.certificate.as_deref().map(|c| c.thumbprint());
        if !presented
            .is_some_and(|presented| hekatekey_identity::mtls::thumbprints_match(presented, x5t))
        {
            return Err(OAuthError::invalid_grant(
                "this refresh token is bound to a TLS client certificate: \
                 refresh over mutual TLS with that certificate",
            ));
        }
    }
    let cnf_x5t = bound_x5t.or_else(|| authenticated.certificate_binding_with(proof.is_some()));
    // FAPI 2.0 §5.3.2.1-9: no rotation — the same refresh token again,
    // still bound to the client (and its DPoP key or certificate).
    let rotate = !authenticated.profile.is_fapi();
    let next = if rotate {
        generate_refresh_token()
    } else {
        presented.to_string()
    };
    let used =
        crate::auth::token_routes::refresh_use(auth, status, &authenticated.lifetimes).await?;
    // Whether the user may still act in the organization is checked now,
    // not frozen at sign-in. The tokens are minted before the rotation, so
    // that the rotation and its `token_issued` audit event commit in one
    // transaction; they are handed out only if the rotation commits. The
    // family fields they are minted from never change.
    let family = &status.family;
    let standing = member_standing(auth, family.org_id, family.user_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))?;
    // A used token goes on, to be recognized as reused. The client's clock
    // and the user's are checked with the realm's; the same second is
    // accepted.
    let client_clock = crate::auth::token_routes::client_not_before(auth, &family.client_id)
        .await
        .map_err(|e| OAuthError::server("checking access", e.message()))?;
    let user_clock =
        crate::auth::token_routes::user_not_before(auth, family.org_id, family.user_id)
            .await
            .map_err(|e| OAuthError::server("checking access", e.message()))?;
    let issued = inspected.token.created_at.timestamp();
    let stale = standing.is_stale(inspected.token.created_at)
        || hekatekey_identity::keycloak_representation::client::issued_before(client_clock, issued)
        || hekatekey_identity::keycloak_representation::client::issued_before(user_clock, issued);
    if inspected.token.used_at.is_none() && stale {
        return Err(OAuthError::stale_refresh_token());
    }
    let role = standing
        .role
        .map(|role| context.role_ceiling.map_or(role, |cap| role.lesser(cap)));
    let config = org_config(auth, status.family.org_id).await?;
    let mut issuing = context.clone();
    issuing.authorization_details =
        narrow_authorization_details(context.authorization_details.as_ref(), request)?;
    // An exchange stores the scopes it issued. A refresh that asks for
    // fewer of them must not hand that full list to the mappers.
    if request.scope.is_some() {
        if let Some(issued) = issuing.issued.as_mut() {
            *issued = narrow_issued_scopes(issued, &scopes);
        }
    }
    let issued = match role {
        // OpenID Connect Core §12.2: a refreshed ID token keeps iss, sub,
        // aud, azp and auth_time, and carries no nonce.
        Some(role) => Some(
            issue(
                auth,
                &config,
                MintGrantInput {
                    authenticated,
                    family: &status.family,
                    ends_at: used.ends_at(&status.family),
                    role,
                    context: &issuing,
                    scopes: &scopes,
                    resources: &resources,
                    nonce: None,
                    proof,
                    cnf_x5t,
                    id_extra: Map::new(),
                },
            )
            .await?,
        ),
        None => None,
    };
    let audit = issued.as_ref().map(|issued| {
        client_ctx
            .event(AuditEventType::TokenIssued)
            .org(status.family.org_id)
            .actor_user(status.family.user_id)
            .metadata(serde_json::json!({
                "grant": "refresh_token",
                "clientId": client.client_id,
                "familyId": status.family.family_id,
                "jti": issued.claims.jti,
            }))
    });
    if let Some(proof) = proof.filter(|_| public && role.is_some()) {
        bind_refresh_family_to_key(auth, &inspected, proof).await?;
    }
    let outcome = if rotate {
        store
            .exchange_recording(
                &hash_refresh_token(presented),
                &hash_refresh_token(&next),
                &used.rule,
                audit,
            )
            .await
    } else {
        store
            .renew_recording(&hash_refresh_token(presented), &used.rule, audit)
            .await
    }
    .map_err(|e| OAuthError::server("exchanging a refresh token", e))?;
    let family = match outcome {
        RefreshExchange::Rotated { family, .. } => {
            used.record(auth).await;
            family
        }
        RefreshExchange::Unknown => {
            return Err(OAuthError::invalid_grant("the refresh token is invalid"))
        }
        RefreshExchange::Rejected { family, rejection } => {
            if rejection == RefreshRejection::ReuseDetected {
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
    let Some(issued) = issued else {
        let _ = store
            .revoke_family(family.family_id, FamilyRevocationReason::MembershipEnded)
            .await;
        login_hardening::record(
            auth,
            client_ctx
                .event(AuditEventType::TokenRevoked)
                .org(family.org_id)
                .target_user(family.user_id)
                .metadata(serde_json::json!({ "familyId": family.family_id, "reason": "membership_ended" })),
        )
        .await;
        return Err(OAuthError::invalid_grant(
            "the user can no longer act in this organization",
        ));
    };
    Ok(token_response_with_details(
        TokenResponse {
            token_type: token_type_of(&issued.claims),
            access_token: issued.access_token,
            expires_in: issued.claims.exp - issued.claims.iat,
            refresh_token: authenticated
                .client
                .metadata
                .issues_refresh_token()
                .then_some(next),
            scope: issued.claims.scope,
            id_token: issued.id_token,
            issued_token_type: None,
        },
        issuing.authorization_details.as_ref(),
    ))
}
