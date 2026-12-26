//! Organization administration routes for upstream Identity Providers
//! (`/organizations/current/identity-providers`).
//!
//! Owners and admins of the current organization manage its configured
//! upstream OIDC providers. Upstream `clientSecret` values are envelope-
//! encrypted under the deployment's sealed root key before writing and are
//! never returned in API responses (`hasClientSecret: bool` is returned
//! instead).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    IdentityProvider, NewIdentityProvider, ProviderPreset, UpdateIdentityProvider,
};
use hekatekey_identity::rules;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{prepare_provider, ProviderInput};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::CurrentUser;
use crate::{internal_error, ApiError, ErrorResponse, HekatekeyState};

/// An upstream Identity Provider as returned by the API — never exposes the
/// `clientSecret`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProviderView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub alias: String,
    pub display_name: String,
    /// `google`, `github`, `microsoft`, `apple`, or `generic_oidc`.
    pub provider_preset: String,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub has_client_secret: bool,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<IdentityProvider> for IdentityProviderView {
    fn from(p: IdentityProvider) -> Self {
        IdentityProviderView {
            id: p.id,
            organization_id: p.org_id,
            alias: p.alias,
            display_name: p.display_name,
            provider_preset: p.provider_preset.as_str().to_string(),
            issuer_url: p.issuer_url,
            authorization_endpoint: p.authorization_endpoint,
            token_endpoint: p.token_endpoint,
            jwks_uri: p.jwks_uri,
            userinfo_endpoint: p.userinfo_endpoint,
            client_id: p.client_id,
            has_client_secret: p.encrypted_client_secret.is_some(),
            scopes: p.scopes,
            enabled: p.enabled,
            jit_provisioning: p.jit_provisioning,
            link_by_verified_email: p.link_by_verified_email,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Request body for creating an upstream Identity Provider.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateIdentityProviderRequest {
    pub alias: String,
    pub display_name: Option<String>,
    /// `google`, `github`, `microsoft`, `apple`, or `generic_oidc`.
    #[serde(default = "default_preset")]
    pub provider_preset: String,
    pub issuer_url: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub link_by_verified_email: bool,
    /// When `true`, fetch `{issuerUrl}/.well-known/openid-configuration` to
    /// fill any omitted endpoints.
    #[serde(default)]
    pub discover: bool,
}

/// Request body for replacing an upstream Identity Provider's configuration.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateIdentityProviderRequest {
    pub display_name: Option<String>,
    pub provider_preset: Option<String>,
    pub issuer_url: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// Omit to keep the existing encrypted secret; pass `""` to clear it; pass
    /// a non-empty string to replace it.
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub link_by_verified_email: bool,
    #[serde(default)]
    pub discover: bool,
}

fn default_preset() -> String {
    "generic_oidc".to_string()
}

fn default_true() -> bool {
    true
}

fn require_manager(user: &CurrentUser) -> Result<(), ApiError> {
    if rules::can_manage_org(user.role) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins can manage identity providers",
        ))
    }
}

fn parse_preset(raw: &str) -> Result<ProviderPreset, ApiError> {
    ProviderPreset::parse(raw).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "unknown providerPreset {raw:?}: use google, github, microsoft, apple, or generic_oidc"
            ),
        )
    })
}

/// List upstream Identity Providers configured for the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/identity-providers",
    tag = "broker",
    responses(
        (status = 200, description = "Configured identity providers", body = Vec<IdentityProviderView>),
        (status = 403, description = "Requires owner or admin role", body = ErrorResponse),
    )
)]
pub async fn list_identity_providers(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<IdentityProviderView>>, ApiError> {
    require_manager(&user)?;
    let providers = state
        .storage
        .identity_providers
        .list(user.org_id)
        .await
        .map_err(|e| internal_error("listing identity providers", e))?;
    Ok(Json(
        providers
            .into_iter()
            .map(IdentityProviderView::from)
            .collect(),
    ))
}

/// Configure a new upstream Identity Provider for the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/identity-providers",
    tag = "broker",
    request_body = CreateIdentityProviderRequest,
    responses(
        (status = 201, description = "Identity provider created", body = IdentityProviderView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Requires owner or admin role", body = ErrorResponse),
        (status = 409, description = "Alias already exists", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn create_identity_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client_ctx: ClientContext,
    Json(body): Json<CreateIdentityProviderRequest>,
) -> Result<(StatusCode, Json<IdentityProviderView>), ApiError> {
    require_manager(&user)?;
    let preset = parse_preset(&body.provider_preset)?;
    let id = Uuid::now_v7();
    let prepared = prepare_provider(
        &state,
        user.org_id,
        id,
        ProviderInput {
            alias: body.alias,
            display_name: body.display_name,
            preset,
            issuer_url: body.issuer_url,
            authorization_endpoint: body.authorization_endpoint,
            token_endpoint: body.token_endpoint,
            jwks_uri: body.jwks_uri,
            userinfo_endpoint: body.userinfo_endpoint,
            client_id: body.client_id,
            client_secret: body.client_secret,
            scopes: body.scopes,
            enabled: body.enabled,
            jit_provisioning: body.jit_provisioning,
            link_by_verified_email: body.link_by_verified_email,
            discover: body.discover,
        },
        None,
    )
    .await?;

    if state
        .storage
        .identity_providers
        .get_by_alias(user.org_id, &prepared.alias)
        .await
        .map_err(|e| internal_error("checking identity provider alias", e))?
        .is_some()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an identity provider with that alias already exists",
        ));
    }

    let created = state
        .storage
        .identity_providers
        .create(NewIdentityProvider {
            id,
            org_id: user.org_id,
            alias: prepared.alias,
            display_name: prepared.display_name,
            provider_preset: prepared.preset,
            issuer_url: prepared.issuer_url,
            authorization_endpoint: prepared.authorization_endpoint,
            token_endpoint: prepared.token_endpoint,
            jwks_uri: prepared.jwks_uri,
            userinfo_endpoint: prepared.userinfo_endpoint,
            client_id: prepared.client_id,
            encrypted_client_secret: prepared.encrypted_client_secret,
            scopes: prepared.scopes,
            enabled: prepared.enabled,
            jit_provisioning: prepared.jit_provisioning,
            link_by_verified_email: prepared.link_by_verified_email,
        })
        .await
        .map_err(|e| match e.status_code() {
            409 => ApiError::new(StatusCode::CONFLICT, e.to_string()),
            400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
            _ => internal_error("creating identity provider", e),
        })?;

    login_hardening::record(
        &state,
        client_ctx
            .event(AuditEventType::IdentityProviderCreated)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(json!({
                "providerId": created.id,
                "alias": created.alias,
                "preset": created.provider_preset.as_str(),
                "issuer": created.issuer_url,
            })),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(IdentityProviderView::from(created)),
    ))
}

/// Get one upstream Identity Provider by alias.
#[utoipa::path(
    get,
    path = "/organizations/current/identity-providers/{alias}",
    tag = "broker",
    params(("alias" = String, Path, description = "Identity provider alias")),
    responses(
        (status = 200, description = "Identity provider", body = IdentityProviderView),
        (status = 403, description = "Requires owner or admin role", body = ErrorResponse),
        (status = 404, description = "No such identity provider", body = ErrorResponse),
    )
)]
pub async fn get_identity_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(alias): Path<String>,
) -> Result<Json<IdentityProviderView>, ApiError> {
    require_manager(&user)?;
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(user.org_id, &alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such identity provider"))?;
    Ok(Json(IdentityProviderView::from(provider)))
}

/// Update an upstream Identity Provider by alias.
#[utoipa::path(
    put,
    path = "/organizations/current/identity-providers/{alias}",
    tag = "broker",
    params(("alias" = String, Path, description = "Identity provider alias")),
    request_body = UpdateIdentityProviderRequest,
    responses(
        (status = 200, description = "Identity provider updated", body = IdentityProviderView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Requires owner or admin role", body = ErrorResponse),
        (status = 404, description = "No such identity provider", body = ErrorResponse),
        (status = 503, description = "Server is sealed", body = ErrorResponse),
    )
)]
pub async fn update_identity_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client_ctx: ClientContext,
    Path(alias): Path<String>,
    Json(body): Json<UpdateIdentityProviderRequest>,
) -> Result<Json<IdentityProviderView>, ApiError> {
    require_manager(&user)?;
    let existing = state
        .storage
        .identity_providers
        .get_by_alias(user.org_id, &alias)
        .await
        .map_err(|e| internal_error("loading identity provider", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such identity provider"))?;

    let preset = match body.provider_preset.as_deref() {
        Some(raw) => parse_preset(raw)?,
        None => existing.provider_preset,
    };

    let before = existing.clone();
    let prepared = prepare_provider(
        &state,
        user.org_id,
        existing.id,
        ProviderInput {
            alias: existing.alias.clone(),
            display_name: body.display_name.or(Some(existing.display_name)),
            preset,
            issuer_url: body.issuer_url.or(Some(existing.issuer_url)),
            authorization_endpoint: body
                .authorization_endpoint
                .or(Some(existing.authorization_endpoint)),
            token_endpoint: body.token_endpoint.or(Some(existing.token_endpoint)),
            jwks_uri: body.jwks_uri.or(existing.jwks_uri),
            userinfo_endpoint: body.userinfo_endpoint.or(existing.userinfo_endpoint),
            client_id: body.client_id,
            client_secret: body.client_secret,
            scopes: body.scopes.or(Some(existing.scopes)),
            enabled: body.enabled,
            jit_provisioning: body.jit_provisioning,
            link_by_verified_email: body.link_by_verified_email,
            discover: body.discover,
        },
        Some(&before),
    )
    .await?;

    let updated = state
        .storage
        .identity_providers
        .update(
            user.org_id,
            &alias,
            UpdateIdentityProvider {
                display_name: prepared.display_name,
                provider_preset: prepared.preset,
                issuer_url: prepared.issuer_url,
                authorization_endpoint: prepared.authorization_endpoint,
                token_endpoint: prepared.token_endpoint,
                jwks_uri: prepared.jwks_uri,
                userinfo_endpoint: prepared.userinfo_endpoint,
                client_id: prepared.client_id,
                encrypted_client_secret: prepared.encrypted_client_secret,
                scopes: prepared.scopes,
                enabled: prepared.enabled,
                jit_provisioning: prepared.jit_provisioning,
                link_by_verified_email: prepared.link_by_verified_email,
            },
        )
        .await
        .map_err(|e| internal_error("updating identity provider", e))?;

    login_hardening::record(
        &state,
        client_ctx
            .event(AuditEventType::IdentityProviderUpdated)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(json!({
                "providerId": updated.id,
                "alias": updated.alias,
                "enabled": updated.enabled,
            })),
    )
    .await;

    Ok(Json(IdentityProviderView::from(updated)))
}

/// Delete an upstream Identity Provider by alias.
#[utoipa::path(
    delete,
    path = "/organizations/current/identity-providers/{alias}",
    tag = "broker",
    params(("alias" = String, Path, description = "Identity provider alias")),
    responses(
        (status = 204, description = "Identity provider deleted"),
        (status = 403, description = "Requires owner or admin role", body = ErrorResponse),
        (status = 404, description = "No such identity provider", body = ErrorResponse),
    )
)]
pub async fn delete_identity_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client_ctx: ClientContext,
    Path(alias): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_manager(&user)?;
    let deleted = state
        .storage
        .identity_providers
        .delete(user.org_id, &alias)
        .await
        .map_err(|e| internal_error("deleting identity provider", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no such identity provider",
        ));
    }

    login_hardening::record(
        &state,
        client_ctx
            .event(AuditEventType::IdentityProviderDeleted)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(json!({ "alias": alias })),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
