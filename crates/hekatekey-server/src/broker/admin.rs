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
    IdentityProvider, ProviderInput, ProviderPreset, ProviderSettings,
};
use hekatekey_identity::rules;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use super::prepare_provider;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::CurrentUser;
use crate::{internal_error, ApiError, ErrorResponse, HekatekeyState};

/// What sets a provider apart beyond its endpoints. A setting that the
/// provider's kind does not have is refused.
#[derive(Deserialize, ToSchema)]
#[schema(as = IdentityProviderSettings)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)] // The shape of a `ProviderSettings` in a request.
pub struct ProviderSettingsBody {
    /// `client_secret_post`, `client_secret_basic`,
    /// `client_secret_basic_unencoded` or `client_secret_jwt`.
    client_auth: Option<String>,
    /// `client_secret_jwt`: `HS256`, `HS384` or `HS512`.
    client_assertion_alg: Option<String>,
    /// The token endpoint when absent.
    client_assertion_audience: Option<String>,
    /// Apple: with `keyId`, the client secret is the key's `.p8` file.
    team_id: Option<String>,
    key_id: Option<String>,
    /// Microsoft: a directory's id or domain, `common`, `organizations` or
    /// `consumers`.
    tenant_id: Option<String>,
    /// Google: Workspace domains, comma-separated, or `*` for any.
    hosted_domain: Option<String>,
    /// Google: ask for a refresh token.
    offline_access: Option<bool>,
    #[schema(value_type = Option<ClaimNamesBody>)]
    claims: Option<ClaimNamesBody>,
    #[schema(value_type = Option<ClaimFilterBody>)]
    claim_filter: Option<ClaimFilterBody>,
    /// GitHub, GitLab and OpenShift: an installation's address.
    base_url: Option<String>,
    /// GitHub: the address of an installation's API.
    api_url: Option<String>,
    /// GitHub and GitLab: the installation confirms its users' emails, so
    /// that one it marks verified counts as such.
    confirms_emails: Option<bool>,
    /// PayPal and Gov.br: sandbox / staging environment.
    sandbox: Option<bool>,
    /// Stack Overflow: the application's request key.
    request_key: Option<String>,
    /// Facebook: more fields of the profile, comma-separated.
    profile_fields: Option<String>,
    /// Keep the tokens the provider issues, for applications to read.
    store_tokens: Option<bool>,
    /// The applications that may read them, by `clientId`. None unless named.
    token_readers: Option<Vec<String>>,
    /// Those applications get the refresh token too.
    share_refresh_token: Option<bool>,
    /// Give the users this provider creates the role that reads them.
    grant_read_token: Option<bool>,
    /// Sign-in goes straight to this provider.
    default_provider: Option<bool>,
    hide_on_login: Option<bool>,
    /// First-broker-login profile review mode: `off`, `missing`, or `on`.
    update_profile_on_first_login: Option<String>,
}

/// Generic OAuth 2.0: the claims, or paths (`profile.email`), that describe
/// the user.
#[derive(Deserialize, ToSchema)]
#[schema(as = IdentityProviderClaimNames)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(dead_code)]
pub struct ClaimNamesBody {
    subject: Option<String>,
    username: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    email: Option<String>,
}

/// Only users with this claim; `value` is a regular expression for the whole
/// of it.
#[derive(Deserialize, ToSchema)]
#[schema(as = IdentityProviderClaimFilter)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct ClaimFilterBody {
    name: String,
    value: String,
}

/// The settings of a request. One this server does not know is refused: it
/// may be the misspelled name of one that keeps somebody out.
fn known_settings<'de, D: Deserializer<'de>>(body: D) -> Result<ProviderSettings, D::Error> {
    known_settings_if_any(body).map(Option::unwrap_or_default)
}

fn known_settings_if_any<'de, D: Deserializer<'de>>(
    body: D,
) -> Result<Option<ProviderSettings>, D::Error> {
    let body = Value::deserialize(body)?;
    if body.is_null() {
        return Ok(None);
    }
    ProviderSettingsBody::deserialize(&body).map_err(D::Error::custom)?;
    let settings = ProviderSettings::deserialize(body).map_err(D::Error::custom)?;
    Ok(Some(settings))
}

/// An upstream Identity Provider as returned by the API — never exposes the
/// `clientSecret`.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProviderView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub alias: String,
    pub display_name: String,
    /// `google`, `github`, `microsoft`, `apple`, `facebook`, `linkedin`, `gitlab`,
    /// `x`, `bitbucket`, `paypal`, `openshift`, `stack_overflow`, `amazon`,
    /// `tiktok`, `discord`, `govbr`, `slack`, `mercadolivre`,
    /// `generic_oidc` or `generic_oauth2`.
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
    #[schema(value_type = ProviderSettingsBody)]
    pub settings: ProviderSettings,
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
            settings: p.settings,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Request body for creating an upstream Identity Provider.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIdentityProviderRequest {
    pub alias: String,
    pub display_name: Option<String>,
    /// `google`, `github`, `microsoft`, `apple`, `facebook`, `linkedin`, `gitlab`,
    /// `x`, `bitbucket`, `paypal`, `openshift`, `stack_overflow`, `amazon`,
    /// `tiktok`, `discord`, `govbr`, `slack`, `mercadolivre`,
    /// `generic_oidc` or `generic_oauth2`.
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
    #[serde(default, deserialize_with = "known_settings")]
    #[schema(value_type = Option<ProviderSettingsBody>)]
    pub settings: ProviderSettings,
    /// When `true`, fetch `{issuerUrl}/.well-known/openid-configuration` to
    /// fill any omitted endpoints.
    #[serde(default)]
    pub discover: bool,
}

/// Request body for replacing an upstream Identity Provider's configuration.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIdentityProviderRequest {
    /// The alias it has: an alias does not change.
    pub alias: Option<String>,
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
    /// Omit to keep the existing settings.
    #[serde(default, deserialize_with = "known_settings_if_any")]
    #[schema(value_type = Option<ProviderSettingsBody>)]
    pub settings: Option<ProviderSettings>,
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

fn store_error(e: hekatekey_core::Error) -> ApiError {
    match e.status_code() {
        409 => ApiError::new(StatusCode::CONFLICT, e.to_string()),
        400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        _ => internal_error("storing an identity provider", e),
    }
}

fn parse_preset(raw: &str) -> Result<ProviderPreset, ApiError> {
    ProviderPreset::parse(raw).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "unknown providerPreset {raw:?}: use one of {}",
                ProviderPreset::ALL.map(ProviderPreset::as_str).join(", ")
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
            settings: body.settings,
            discover: body.discover,
        },
        None,
    )
    .await?;

    if super::alias_taken(&state, user.org_id, &prepared.alias).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an identity provider with that alias already exists",
        ));
    }

    let created = state
        .storage
        .identity_providers
        .create(prepared)
        .await
        .map_err(store_error)?;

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
    if body.alias.is_some_and(|given| given != existing.alias) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the alias of an identity provider does not change",
        ));
    }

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
            settings: body.settings.unwrap_or(existing.settings),
            discover: body.discover,
        },
        Some(&before),
    )
    .await?;

    let updated = state
        .storage
        .identity_providers
        .update(user.org_id, &before.alias, prepared.into())
        .await
        .map_err(store_error)?;
    let links_dropped = updated.links_dropped;
    let updated = updated.provider;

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
                "linksDropped": links_dropped,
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
