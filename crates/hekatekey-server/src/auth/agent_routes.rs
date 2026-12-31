//! Agents over HTTP: registering them, listing them, rotating their keys and
//! the kill switch; and how an agent authenticates at the token endpoint and
//! gets its own access token. See `hekatekey_identity::agent` for the model.
//!
//! # Routes (organization-scoped, signed-in users)
//!
//! - `POST /organizations/current/agents` — register an agent. Owners and
//!   admins may name any active member as sponsor. Other members register
//!   only agents that they sponsor themselves, that have no scope beyond
//!   their own role's, and that act for nobody else; viewers none.
//! - `GET /organizations/current/agents`, `GET .../agents/{id}`.
//! - `PUT .../agents/{id}/keys` — replace its public keys (sponsor, owners,
//!   admins).
//! - `POST .../agents/{id}/disable` — the kill switch (sponsor, owners,
//!   admins). Immediate and one-way: this server refuses every token of the
//!   agent — its own and every one delegated through it — from then on, and
//!   introspection reports them inactive. A resource verifying tokens
//!   offline stops accepting them at their `exp` (at most the access-token
//!   lifetime).
//!
//! Every change is an audit event.
//!
//! # An agent is an OAuth client
//!
//! Registering an agent creates an OAuth client in the organization
//! (`crate::clients`) with `token_endpoint_auth_method: private_key_jwt`,
//! the agent's public keys as `jwks`, the `client_credentials` and
//! token-exchange grants, its scopes as `scope`, and
//! `dpop_bound_access_tokens` (on unless registered off). The agent
//! authenticates like any client of that kind — a `client_assertion` with
//! `iss` = `sub` = its `client_id`, single-use `jti`, audience this issuer
//! (see `crate::clients::authenticator`) — and only while it is active and
//! its sponsor is a member in good standing. Deleting the client deletes
//! the agent.
//!
//! # Its own tokens (`client_credentials`)
//!
//! Scopes within the agent's `scopes` and, when its sponsor is neither an
//! owner nor an admin, within what the sponsor's role holds now; `resource`
//! among its `allowedResources` (without `resource`: the default audience,
//! allowed only for an agent without allowed resources); DPoP-bound unless
//! the agent was registered with `dpopBoundAccessTokens: false`. The token has
//! `kind: agent`, `sub` = `client_id` = `agent_id` = the agent id.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::agent::{
    is_valid_agent_name, Agent, DelegationScope, NewAgent, MAX_AGENT_DESCRIPTION,
};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::oauth_client::{
    generate_client_id, validate_metadata, ClientMetadata, ClientSource, NewOAuthClient,
    OAuthClient, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::token::{AccessTokenGrant, TokenSubjectKind};
use hekatekey_resource::dpop::VerifiedProof;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::login_hardening::{record, ClientContext};
use super::token_routes::{
    member_in_good_standing, org_config, requested_scopes, role_scopes, token_response,
    token_type_of, ClaimExtras, OAuthError, TokenConfig, TokenRequest, TokenResponse,
};
use super::{CurrentUser, HekatekeyState};
use crate::clients::authenticator::AuthenticatedClient;
use crate::{internal_error, ApiError, ErrorResponse};

/// The longest an agent may be registered for.
const MAX_AGENT_LIFETIME_DAYS: i64 = 366;

// ── wire types ───────────────────────────────────────────────────────────

/// Register an agent.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAgentRequest {
    pub name: String,
    /// What the agent is for (up to 1000 characters).
    #[serde(default)]
    pub description: String,
    /// The member accountable for the agent, whose role limits its scopes
    /// unless it is owner or admin. Default: the caller.
    pub sponsor_user_id: Option<Uuid>,
    /// The most any of its tokens may carry; each in the scope catalog and,
    /// unless an owner or admin registers it, among the caller's role's.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Registered resource indicators it may get tokens for. Empty: only
    /// the default audience.
    #[serde(default)]
    pub resources: Vec<String>,
    /// Its public keys, as a JWK Set (`{"keys": [...]}`); private members
    /// are refused.
    #[schema(value_type = Object)]
    pub jwks: serde_json::Value,
    /// Require DPoP on every token it obtains. Default true.
    pub dpop_bound_access_tokens: Option<bool>,
    /// For whom it may act through token exchange: `none`, `sponsor`
    /// (default) or `members` (owners and admins only).
    pub may_act_for: Option<String>,
    /// When it expires (at most a year ahead). Default: 90 days.
    pub expires_at: Option<DateTime<Utc>>,
}

/// An agent as its organization sees it. Never private material (there is
/// none: agents register public keys only).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentView {
    pub agent_id: Uuid,
    /// The OAuth client it authenticates as (`private_key_jwt`).
    pub client_id: String,
    pub sponsor_user_id: Uuid,
    pub name: String,
    pub description: String,
    pub scopes: Vec<String>,
    pub resources: Vec<String>,
    #[schema(value_type = Object)]
    pub jwks: serde_json::Value,
    pub dpop_bound_access_tokens: bool,
    pub may_act_for: String,
    /// `active`, `expired` or `disabled`.
    pub status: String,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
    pub disabled_reason: Option<String>,
}

fn view(agent: Agent, client: Option<&OAuthClient>) -> AgentView {
    AgentView {
        client_id: agent.client_id.clone(),
        status: agent.status(Utc::now()).as_str().to_string(),
        agent_id: agent.agent_id,
        sponsor_user_id: agent.sponsor_user_id,
        name: agent.name,
        description: agent.description,
        scopes: agent.allowed_scopes.to_stored(),
        resources: agent.allowed_resources,
        jwks: client
            .and_then(|c| c.metadata.jwks.clone())
            .unwrap_or(serde_json::Value::Null),
        dpop_bound_access_tokens: client.is_some_and(|c| c.metadata.requires_dpop()),
        may_act_for: agent.may_act_for.as_str().to_string(),
        created_by: agent.created_by,
        created_at: agent.created_at,
        expires_at: agent.expires_at,
        disabled_at: agent.disabled_at,
        disabled_reason: agent.disabled_reason,
    }
}

/// Replace an agent's keys.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentKeysRequest {
    #[schema(value_type = Object)]
    pub jwks: serde_json::Value,
}

/// Disable an agent.
#[derive(Debug, Deserialize, ToSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct DisableAgentRequest {
    /// Why (kept with the agent and in the audit log; up to 500 characters).
    #[serde(default)]
    pub reason: String,
}

// ── helpers ──────────────────────────────────────────────────────────────

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

fn check_jwks_bounds(jwks: &serde_json::Value) -> Result<(), ApiError> {
    if jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .is_none_or(|keys| keys.is_empty() || keys.len() > 10)
    {
        return Err(bad_request(
            "jwks must be a JWK Set of 1 to 10 public keys: {\"keys\": [...]}",
        ));
    }
    Ok(())
}

/// The OAuth client metadata of an agent, validated like any
/// registration under this organization's settings.
fn agent_client_metadata(
    settings: &crate::settings::EffectiveSettings,
    name: &str,
    scopes: &ScopeSet,
    jwks: &serde_json::Value,
    dpop_bound_access_tokens: bool,
) -> Result<ClientMetadata, ApiError> {
    check_jwks_bounds(jwks)?;
    let body = serde_json::json!({
        "client_name": name,
        "token_endpoint_auth_method": "private_key_jwt",
        "grant_types": [GRANT_CLIENT_CREDENTIALS, hekatekey_identity::delegation::TOKEN_EXCHANGE_GRANT],
        "response_types": [],
        "scope": scopes.to_stored().join(" "),
        "jwks": jwks,
        "dpop_bound_access_tokens": dpop_bound_access_tokens,
    });
    let metadata = ClientMetadata::from_json(&body).map_err(|e| bad_request(e.description))?;
    validate_metadata(metadata, &crate::clients::registration_policy(settings))
        .map_err(|e| bad_request(e.description))
}

async fn client_of(auth: &HekatekeyState, agent: &Agent) -> Result<Option<OAuthClient>, ApiError> {
    auth.oauth
        .store
        .get(&agent.client_id)
        .await
        .map_err(|e| internal_error("loading an agent's client", e))
}

async fn require_sponsor_authority(
    auth: &HekatekeyState,
    user: &CurrentUser,
    sponsor_user_id: Uuid,
) -> Result<(), ApiError> {
    if user.user_id == sponsor_user_id {
        return Ok(());
    }
    if !user.role.can_manage() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the sponsor, owners and admins manage this agent",
        ));
    }
    match auth.orgs.get_membership(user.org_id, sponsor_user_id).await {
        Ok(member) if member.role == Role::Owner => {
            if !matches!(user.role, Role::Owner | Role::SuperAdmin) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "only an owner may manage an agent sponsored by an owner",
                ));
            }
            super::federated::require_direct_sign_in(auth, user).await?;
        }
        Ok(_) => {}
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(internal_error("loading the agent's sponsor", e)),
    }
    Ok(())
}

fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "no such agent")
}

async fn load(auth: &HekatekeyState, org_id: Uuid, agent_id: Uuid) -> Result<Agent, ApiError> {
    match auth.agents.get_agent(org_id, agent_id).await {
        Ok(agent) => Ok(agent),
        Err(e) if e.status_code() == 404 => Err(not_found()),
        Err(e) => Err(internal_error("loading an agent", e)),
    }
}

// ── routes ───────────────────────────────────────────────────────────────

/// Register an agent in the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/agents",
    tag = "organizations",
    request_body = CreateAgentRequest,
    responses(
        (status = 201, description = "Registered", body = AgentView),
        (status = 400, description = "Invalid name, scopes, resources, keys or expiry", body = ErrorResponse),
        (status = 403, description = "Not allowed to register this agent", body = ErrorResponse),
    )
)]
#[tracing::instrument(skip_all, name = "agent.create", fields(org_id = %user.org_id))]
pub async fn create_agent(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<CreateAgentRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    let sponsor = body.sponsor_user_id.unwrap_or(user.user_id);
    if sponsor == user.user_id {
        if user.role == Role::Viewer {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "members may register agents they sponsor themselves; owners and admins may name another sponsor",
            ));
        }
    } else {
        require_sponsor_authority(auth, &user, sponsor).await?;
    }
    if member_in_good_standing(auth, user.org_id, sponsor)
        .await?
        .is_none()
    {
        return Err(bad_request(
            "the sponsor must be an active member of this organization",
        ));
    }
    if !is_valid_agent_name(&body.name) {
        return Err(bad_request("name must be 1 to 100 characters"));
    }
    if body.description.chars().count() > MAX_AGENT_DESCRIPTION {
        return Err(bad_request("description is at most 1000 characters"));
    }
    let settings = auth.global_settings().await?;
    let scopes = settings
        .scope_catalog
        .check(&body.scopes)
        .map_err(|e| bad_request(e.to_string()))?;
    for resource in &body.resources {
        if !crate::oauth::resources::is_registered(auth, resource, user.org_id).await? {
            return Err(bad_request(format!(
                "`{resource}` is not a registered resource (see /organizations/current/resources)"
            )));
        }
    }
    let may_act_for = match body.may_act_for.as_deref() {
        None => DelegationScope::Sponsor,
        Some(raw) => DelegationScope::parse(raw)
            .ok_or_else(|| bad_request("mayActFor must be none, sponsor or members"))?,
    };
    if !user.role.can_manage() {
        if !scopes.is_subset_of(&role_scopes(auth, user.org_id, user.role).await?) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "members may give an agent only the scopes their own role holds",
            ));
        }
        if may_act_for == DelegationScope::Members {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only owners and admins may register an agent that acts for every member",
            ));
        }
    }
    let now = Utc::now();
    let expires_at = body.expires_at.unwrap_or(now + Duration::days(90));
    if expires_at <= now || expires_at > now + Duration::days(MAX_AGENT_LIFETIME_DAYS) {
        return Err(bad_request(
            "expiresAt must be in the future and at most a year ahead",
        ));
    }
    let mut resources = body.resources.clone();
    resources.dedup();
    let org_settings = auth.org_settings(user.org_id).await?;
    let metadata = agent_client_metadata(
        &org_settings,
        body.name.trim(),
        &scopes,
        &body.jwks,
        body.dpop_bound_access_tokens.unwrap_or(true),
    )?;
    let oauth_client = auth
        .oauth
        .store
        .create(NewOAuthClient {
            client_id: generate_client_id(),
            org_id: user.org_id,
            metadata,
            source: ClientSource::Admin,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: Some(user.user_id),
        })
        .await
        .map_err(|e| internal_error("creating an agent's client", e))?;
    let created = auth
        .agents
        .create_agent(NewAgent {
            client_id: oauth_client.client_id.clone(),
            org_id: user.org_id,
            sponsor_user_id: sponsor,
            name: body.name.trim().to_string(),
            description: body.description.trim().to_string(),
            allowed_scopes: scopes,
            allowed_resources: resources,
            may_act_for,
            created_by: user.user_id,
            expires_at: Some(expires_at),
        })
        .await;
    let agent = match created {
        Ok(agent) => agent,
        Err(e) => {
            let _ = auth.oauth.store.delete(&oauth_client.client_id).await;
            return Err(internal_error("registering an agent", e));
        }
    };
    record(
        auth,
        client
            .event(AuditEventType::AgentCreated)
            .org(user.org_id)
            .actor_user(user.user_id)
            .target_user(sponsor)
            .metadata(serde_json::json!({
                "agentId": agent.agent_id,
                "clientId": agent.client_id,
                "name": agent.name,
                "scopes": agent.allowed_scopes.to_stored(),
                "resources": agent.allowed_resources,
                "mayActFor": agent.may_act_for.as_str(),
            })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(view(agent, Some(&oauth_client)))).into_response())
}

/// Every agent of the current organization, newest first.
#[utoipa::path(
    get,
    path = "/organizations/current/agents",
    tag = "organizations",
    responses((status = 200, description = "Agents", body = [AgentView]))
)]
pub async fn list_agents(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<AgentView>>, ApiError> {
    let agents = state
        .agents
        .list_agents(user.org_id)
        .await
        .map_err(|e| internal_error("listing agents", e))?;
    let mut views = Vec::with_capacity(agents.len());
    for agent in agents {
        let client = client_of(&state, &agent).await?;
        views.push(view(agent, client.as_ref()));
    }
    Ok(Json(views))
}

/// One agent of the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/agents/{agent_id}",
    tag = "organizations",
    params(("agent_id" = Uuid, Path, description = "The agent id")),
    responses(
        (status = 200, description = "The agent", body = AgentView),
        (status = 404, description = "No such agent", body = ErrorResponse),
    )
)]
pub async fn get_agent(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<AgentView>, ApiError> {
    let agent = load(&state, user.org_id, agent_id).await?;
    let client = client_of(&state, &agent).await?;
    Ok(Json(view(agent, client.as_ref())))
}

/// Replace an agent's public keys. Sponsor, owners and admins.
#[utoipa::path(
    put,
    path = "/organizations/current/agents/{agent_id}/keys",
    tag = "organizations",
    params(("agent_id" = Uuid, Path, description = "The agent id")),
    request_body = AgentKeysRequest,
    responses(
        (status = 200, description = "Replaced", body = AgentView),
        (status = 400, description = "Invalid keys", body = ErrorResponse),
        (status = 403, description = "Not the sponsor, an owner or an admin", body = ErrorResponse),
        (status = 404, description = "No such agent", body = ErrorResponse),
    )
)]
pub async fn rotate_agent_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Path(agent_id): Path<Uuid>,
    Json(body): Json<AgentKeysRequest>,
) -> Result<Json<AgentView>, ApiError> {
    let auth = &state;
    let agent = load(auth, user.org_id, agent_id).await?;
    require_sponsor_authority(auth, &user, agent.sponsor_user_id).await?;
    if !agent.is_active(Utc::now()) {
        return Err(bad_request("an inactive agent's keys cannot be replaced"));
    }
    check_jwks_bounds(&body.jwks)?;
    let oauth_client = client_of(auth, &agent).await?.ok_or_else(not_found)?;
    let mut metadata = oauth_client.metadata.clone();
    metadata.jwks = Some(body.jwks.clone());
    metadata.jwks_uri = None;
    let settings = auth.org_settings(user.org_id).await?;
    let metadata = validate_metadata(metadata, &crate::clients::registration_policy(&settings))
        .map_err(|e| bad_request(e.description))?;
    auth.oauth
        .store
        .update_metadata(&agent.client_id, &metadata)
        .await
        .map_err(|e| internal_error("replacing agent keys", e))?;
    record(
        auth,
        client
            .event(AuditEventType::AgentKeysRotated)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "agentId": agent_id })),
    )
    .await;
    let agent = load(auth, user.org_id, agent_id).await?;
    let client = client_of(auth, &agent).await?;
    Ok(Json(view(agent, client.as_ref())))
}

/// The kill switch: disable an agent now and for good. Sponsor, owners and
/// admins.
#[utoipa::path(
    post,
    path = "/organizations/current/agents/{agent_id}/disable",
    tag = "organizations",
    params(("agent_id" = Uuid, Path, description = "The agent id")),
    request_body = DisableAgentRequest,
    responses(
        (status = 200, description = "Disabled (or already was)", body = AgentView),
        (status = 403, description = "Not the sponsor, an owner or an admin", body = ErrorResponse),
        (status = 404, description = "No such agent", body = ErrorResponse),
    )
)]
#[tracing::instrument(
    skip_all,
    name = "agent.disable",
    fields(org_id = %user.org_id, agent_id = %agent_id)
)]
pub async fn disable_agent(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Path(agent_id): Path<Uuid>,
    body: Option<Json<DisableAgentRequest>>,
) -> Result<Json<AgentView>, ApiError> {
    let auth = &state;
    let agent = load(auth, user.org_id, agent_id).await?;
    require_sponsor_authority(auth, &user, agent.sponsor_user_id).await?;
    let reason: String = body
        .map(|Json(b)| b.reason)
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    let disabled = auth
        .agents
        .disable_agent(user.org_id, agent_id, &reason)
        .await
        .map_err(|e| internal_error("disabling an agent", e))?;
    if disabled {
        auth.metrics.record_agent_kill_switch();
        record(
            auth,
            client
                .event(AuditEventType::AgentDisabled)
                .org(user.org_id)
                .actor_user(user.user_id)
                .metadata(serde_json::json!({ "agentId": agent_id, "reason": reason })),
        )
        .await;
        crate::ssf::events::agent_stopped(
            auth,
            agent_id,
            user.org_id,
            false,
            if agent.sponsor_user_id == user.user_id {
                hekatekey_identity::security_event::InitiatingEntity::User
            } else {
                hekatekey_identity::security_event::InitiatingEntity::Admin
            },
            &reason,
        )
        .await;
    }
    let agent = load(auth, user.org_id, agent_id).await?;
    let client = client_of(auth, &agent).await?;
    Ok(Json(view(agent, client.as_ref())))
}

// ── at the token endpoint ────────────────────────────────────────────────

/// The agent behind an authenticated OAuth client, if it is an agent's:
/// `Ok(None)` for an ordinary client, `invalid_client` for an agent that
/// is disabled or expired or whose sponsor is no longer a member in good
/// standing.
pub(crate) async fn agent_for_client(
    auth: &HekatekeyState,
    client: &OAuthClient,
) -> Result<Option<Agent>, OAuthError> {
    let Some(agent) = auth
        .agents
        .find_by_client(&client.client_id)
        .await
        .map_err(|e| OAuthError::server("agent lookup", e))?
    else {
        return Ok(None);
    };
    let live = super::token_routes::live_agent(auth, agent.org_id, agent.agent_id)
        .await
        .map_err(|_| OAuthError::server("agent lookup", "agent lookup failed"))?;
    match live {
        Some(agent) => Ok(Some(agent)),
        None => {
            let mut error = OAuthError::invalid_client(false);
            error.description =
                "this agent is disabled or expired, or its sponsor is no longer a member"
                    .to_string();
            Err(error)
        }
    }
}

/// `client_credentials` for an authenticated agent: its own token.
pub(crate) async fn agent_client_credentials(
    auth: &HekatekeyState,
    agent: &Agent,
    client: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    if client.client.metadata.requires_dpop() && proof.is_none() {
        return Err(OAuthError::dpop_required(
            "this agent must send a DPoP proof (dpop_bound_access_tokens)",
        ));
    }
    if client.missing_bound_certificate() {
        return Err(crate::clients::jwt_bearer::missing_certificate());
    }
    let config = org_config(auth, agent.org_id).await?;
    let scopes = requested_scopes(request.scope.as_deref(), &agent.allowed_scopes)?;
    let audience = agent_audience(auth, &config, agent, &request.resource).await?;
    let (access_token, claims) = auth
        .tokens
        .mint_with(
            crate::fapi::access_token_algorithm(
                client
                    .client
                    .metadata
                    .access_token_signed_response_alg
                    .as_deref(),
                config.access_token_alg(),
                config.settings.pqc_only,
            ),
            agent_grant(&config, agent, client, scopes),
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                cnf_x5t: client.certificate_binding_with(proof.is_some()),
                agent_id: Some(agent.agent_id),
                audience: Some(audience),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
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

/// The audience an agent's token may carry for `requested` resources.
pub(crate) async fn agent_audience(
    state: &HekatekeyState,
    config: &TokenConfig,
    agent: &Agent,
    requested: &[String],
) -> Result<hekatekey_identity::token::Audience, OAuthError> {
    if requested.is_empty() && !agent.allowed_resources.is_empty() {
        return Err(OAuthError::invalid_target(
            "this agent must name one of its resources with `resource`",
        ));
    }
    let audience =
        crate::auth::token_routes::requested_audience(state, config, Some(agent.org_id), requested)
            .await?;
    if let Some(outside) = requested.iter().find(|r| !agent.allows_resource(r)) {
        return Err(OAuthError::invalid_target(format!(
            "this agent may not get tokens for `{outside}`"
        )));
    }
    Ok(audience)
}

/// An agent's own token.
pub(crate) fn agent_grant(
    config: &TokenConfig,
    agent: &Agent,
    client: &AuthenticatedClient,
    scopes: ScopeSet,
) -> AccessTokenGrant {
    AccessTokenGrant {
        issuer: config.issuer.clone(),
        audience: config.audience(),
        kind: TokenSubjectKind::Agent,
        subject: agent.agent_id,
        org_id: agent.org_id,
        scopes,
        client_id: agent.client_id.clone(),
        role: None,
        family_id: None,
        ttl: config.access_token_ttl_for(&client.lifetimes),
        more_audiences: Vec::new(),
        auth_time: None,
        acr: None,
        amr: None,
    }
}
