//! SCIM tokens, under `/admin/organizations/{org_id}/scim-tokens`: owners
//! and admins of the organization (signed in to it) and platform operators
//! mint, list and revoke the bearer tokens their identity provider
//! provisions with. A token is shown once; the server keeps its SHA-256.
//! Minting and revoking are audit events of the organization.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::admin::{authorize_admin_read, effective_admin_role, AdminDenied};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::scim::token::{
    generate_scim_token, hash_scim_token, is_valid_domain, NewScimToken, ScimToken,
    DEFAULT_PROVISIONING_DOMAIN,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::render::Base;
use crate::auth::login_hardening::{record, ClientContext};
use crate::auth::CurrentUser;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

/// A SCIM token as listed (never the token itself).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScimTokenView {
    pub token_id: Uuid,
    pub name: String,
    /// Whose `externalId` values the token reads and writes.
    pub provisioning_domain: String,
    /// A read-only token can only read Users, Groups and discovery.
    pub read_only: bool,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// The organization's SCIM base URL, to configure the identity
    /// provider with.
    pub scim_base_url: String,
    /// The token: only in the response that created it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

fn view(token: ScimToken, base: &Base, plaintext: Option<String>) -> ScimTokenView {
    ScimTokenView {
        token_id: token.token_id,
        name: token.name,
        provisioning_domain: token.provisioning_domain,
        read_only: token.read_only,
        created_by: token.created_by,
        created_at: token.created_at,
        expires_at: token.expires_at,
        last_used_at: token.last_used_at,
        revoked_at: token.revoked_at,
        scim_base_url: base.0.clone(),
        token: plaintext,
    }
}

/// A token to mint.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewScimTokenRequest {
    /// What the token is for (1–100 characters), e.g. `Entra ID`.
    pub name: String,
    /// The provisioning domain (1–64 of `a-z 0-9 . _ -`); default
    /// `default`. Tokens that replace each other (rotation) share one, so
    /// `externalId` values survive; two identity providers feeding one
    /// organization use two.
    pub provisioning_domain: Option<String>,
    /// Only read (default `false`).
    #[serde(default)]
    pub read_only: bool,
    /// Lifetime in days; default and maximum: the
    /// `scim.tokenMaxLifetimeDays` setting.
    pub expires_in_days: Option<i64>,
}

async fn require_scim_admin(
    state: &HekatekeyState,
    user: &CurrentUser,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let operator =
        crate::auth::federated::is_operator(state, user.user_id, user.session_id).await?;
    match authorize_admin_read(effective_admin_role(
        operator,
        user.org_id,
        user.role,
        org_id,
    )) {
        Ok(_) => {}
        Err(AdminDenied::OutsideOrganization) => {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "no such organization"))
        }
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only owners and admins manage the organization's SCIM tokens",
            ))
        }
    }
    match state.orgs.get_organization(org_id).await {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => {
            Err(ApiError::new(StatusCode::NOT_FOUND, "no such organization"))
        }
        Err(e) => Err(internal_error("loading an organization", e)),
    }
}

async fn base(state: &HekatekeyState, org_id: Uuid) -> Result<Base, ApiError> {
    let settings = state.org_settings(org_id).await?;
    Ok(Base::new(settings.issuer.as_deref(), org_id))
}

/// The organization's SCIM tokens, newest first (revoked ones included).
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/scim-tokens",
    tag = "scim",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "The tokens", body = [ScimTokenView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn list_scim_tokens(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<ScimTokenView>>, ApiError> {
    require_scim_admin(&state, &user, org_id).await?;
    let base = base(&state, org_id).await?;
    let tokens = state
        .storage
        .scim
        .list_tokens(org_id)
        .await
        .map_err(|e| internal_error("listing SCIM tokens", e))?;
    Ok(Json(
        tokens
            .into_iter()
            .map(|token| view(token, &base, None))
            .collect(),
    ))
}

/// Mint a SCIM token. The token is in the response and never again.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/scim-tokens",
    tag = "scim",
    params(("org_id" = Uuid, Path, description = "The organization")),
    request_body = NewScimTokenRequest,
    responses(
        (status = 201, description = "Minted; `token` is shown once", body = ScimTokenView),
        (status = 400, description = "Invalid name, domain or lifetime", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn create_scim_token(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path(org_id): Path<Uuid>,
    Json(request): Json<NewScimTokenRequest>,
) -> Result<(StatusCode, Json<ScimTokenView>), ApiError> {
    require_scim_admin(&state, &user, org_id).await?;
    let name = request.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "name must be 1 to 100 characters",
        ));
    }
    let domain = request
        .provisioning_domain
        .map(|d| d.trim().to_string())
        .unwrap_or_else(|| DEFAULT_PROVISIONING_DOMAIN.to_string());
    if !is_valid_domain(&domain) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "provisioningDomain must be 1 to 64 characters of a-z, 0-9, '.', '_', '-'",
        ));
    }
    let settings = state.org_settings(org_id).await?;
    let max = settings.scim.token_max_lifetime;
    let max_days = max.num_days();
    let lifetime = match request.expires_in_days {
        None => max,
        Some(days) if (1..=max_days).contains(&days) => Duration::try_days(days).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "expiresInDays must be between 1 and {max_days} (the scim.tokenMaxLifetimeDays setting)"
                ),
            )
        })?,
        Some(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "expiresInDays must be between 1 and {max_days} (the scim.tokenMaxLifetimeDays setting)"
                ),
            ))
        }
    };
    let token = generate_scim_token();
    let stored = state
        .storage
        .scim
        .create_token(&NewScimToken {
            org_id,
            name,
            provisioning_domain: domain,
            read_only: request.read_only,
            created_by: Some(user.user_id),
            expires_at: Utc::now() + lifetime,
            token_hash: hash_scim_token(&token),
        })
        .await
        .map_err(|e| internal_error("storing a SCIM token", e))?;
    record(
        &state,
        context
            .event(AuditEventType::ScimTokenCreated)
            .org(org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({
                "credentialId": stored.token_id.to_string(),
                "name": stored.name,
                "provisioningDomain": stored.provisioning_domain,
                "readOnly": stored.read_only,
            })),
    )
    .await;
    let base = Base::new(settings.issuer.as_deref(), org_id);
    Ok((StatusCode::CREATED, Json(view(stored, &base, Some(token)))))
}

/// Revoke a SCIM token: it stops working at once.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/scim-tokens/{token_id}",
    tag = "scim",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("token_id" = Uuid, Path, description = "The token"),
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or unrevoked token", body = ErrorResponse),
    )
)]
pub async fn revoke_scim_token(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path((org_id, token_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    require_scim_admin(&state, &user, org_id).await?;
    let revoked = state
        .storage
        .scim
        .revoke_token(org_id, token_id)
        .await
        .map_err(|e| internal_error("revoking a SCIM token", e))?;
    if !revoked {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such SCIM token"));
    }
    record(
        &state,
        context
            .event(AuditEventType::ScimTokenRevoked)
            .org(org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "credentialId": token_id.to_string() })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
