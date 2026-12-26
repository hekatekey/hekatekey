//! Organization admin CRUD endpoints for SAML 2.0:
//! - Upstream Identity Providers (`/organizations/current/saml/providers`)
//! - Downstream Service Provider clients (`/organizations/current/saml/clients`)

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::role::Role;
use hekatekey_identity::saml::metadata::parse_idp_metadata;
use hekatekey_identity::saml::models::{
    validate_alias, validate_entity_id, validate_http_url, validate_signing_certs,
    validate_x509_cert_pem, NewSamlIdentityProvider, NewSamlServiceProvider, SamlClientSettings,
    SamlIdentityProvider, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::{name_id, NAMEID_FORMAT_EMAIL};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::audit_saml;
use crate::auth::login_hardening::ClientContext;
use crate::auth::CurrentUser;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

fn require_saml_manager(user: &CurrentUser) -> Result<(), ApiError> {
    if matches!(user.role, Role::SuperAdmin | Role::Owner | Role::Admin) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins may manage SAML 2.0 configurations",
        ))
    }
}

fn bad_request(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, msg)
}

fn default_true() -> bool {
    true
}

// ── Wire types: SAML Identity Providers (SP Broker) ──────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlProviderView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub alias: String,
    pub display_name: String,
    pub entity_id: String,
    pub sso_url: String,
    /// The certificates it may sign with. A signature by any is accepted.
    pub x509_certs_pem: Vec<String>,
    pub name_id_format: String,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<SamlIdentityProvider> for SamlProviderView {
    fn from(p: SamlIdentityProvider) -> Self {
        Self {
            id: p.id,
            organization_id: p.org_id,
            alias: p.alias,
            display_name: p.display_name,
            entity_id: p.entity_id,
            sso_url: p.sso_url,
            x509_certs_pem: p.x509_certs_pem,
            name_id_format: p.name_id_format,
            want_assertions_signed: p.want_assertions_signed,
            enabled: p.enabled,
            jit_provisioning: p.jit_provisioning,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Request to register an upstream SAML 2.0 Identity Provider.
/// Supply either `metadataXml` (auto-populating `entityId`, `ssoUrl`, `x509CertsPem`
/// with every signing certificate, `nameIdFormat`) or explicit manual fields.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSamlProviderRequest {
    pub alias: String,
    pub display_name: String,
    pub metadata_xml: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    /// The certificates it may sign with, one PEM per entry: several while it
    /// changes keys. At most 10.
    pub x509_certs_pem: Option<Vec<String>>,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub want_assertions_signed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub jit_provisioning: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSamlProviderRequest {
    pub display_name: String,
    pub metadata_xml: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    /// The certificates it may sign with, one PEM per entry: several while it
    /// changes keys. At most 10.
    pub x509_certs_pem: Option<Vec<String>>,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub want_assertions_signed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub jit_provisioning: bool,
}

// ── Wire types: SAML Service Providers (IdP Clients) ─────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlClientView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub name_id_format: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<SamlServiceProvider> for SamlClientView {
    fn from(sp: SamlServiceProvider) -> Self {
        Self {
            id: sp.id,
            organization_id: sp.org_id,
            entity_id: sp.entity_id,
            acs_url: sp.acs_url,
            slo_url: sp.slo_url,
            sp_x509_cert_pem: sp.sp_x509_cert_pem,
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            name_id_format: sp.name_id_format,
            enabled: sp.enabled,
            created_at: sp.created_at,
            updated_at: sp.updated_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSamlClientRequest {
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    #[serde(default = "default_true")]
    pub sign_response: bool,
    #[serde(default = "default_true")]
    pub sign_assertion: bool,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSamlClientRequest {
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    #[serde(default = "default_true")]
    pub sign_response: bool,
    #[serde(default = "default_true")]
    pub sign_assertion: bool,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

// ── IdP provider resolution helper ───────────────────────────────────────

fn resolve_idp_fields(
    display_name: &str,
    metadata_xml: Option<&str>,
    entity_id: Option<&str>,
    sso_url: Option<&str>,
    x509_certs_pem: Option<&[String]>,
    name_id_format: Option<&str>,
) -> Result<(String, String, String, Vec<String>, String), ApiError> {
    let display = display_name.trim();
    if display.is_empty() || display.len() > 120 {
        return Err(bad_request("displayName must be 1 to 120 characters"));
    }

    let parsed = match metadata_xml.map(str::trim).filter(|s| !s.is_empty()) {
        Some(xml) => Some(parse_idp_metadata(xml).map_err(|e| bad_request(e.to_string()))?),
        None => None,
    };

    let raw_entity_id = entity_id
        .or_else(|| parsed.as_ref().map(|m| m.entity_id.as_str()))
        .ok_or_else(|| bad_request("entityId is required (or provide metadataXml)"))?;
    let entity_id = validate_entity_id(raw_entity_id).map_err(|e| bad_request(e.to_string()))?;

    let raw_sso_url = sso_url
        .or_else(|| parsed.as_ref().and_then(|m| m.preferred_sso_url()))
        .ok_or_else(|| bad_request("ssoUrl is required (or provide metadataXml)"))?;
    let sso_url =
        validate_http_url("ssoUrl", raw_sso_url).map_err(|e| bad_request(e.to_string()))?;

    let raw_certs = x509_certs_pem
        .or_else(|| parsed.as_ref().map(|m| m.x509_certs_pem.as_slice()))
        .ok_or_else(|| bad_request("x509CertsPem is required (or provide metadataXml)"))?;
    let certs_pem = validate_signing_certs(raw_certs).map_err(|e| bad_request(e.to_string()))?;

    let name_id_format = name_id_format
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.as_ref().map(|m| m.preferred_name_id_format()))
        .unwrap_or(NAMEID_FORMAT_EMAIL)
        .to_string();

    Ok((
        display.to_string(),
        entity_id,
        sso_url,
        certs_pem,
        name_id_format,
    ))
}

// ── Routes: SAML Identity Providers ──────────────────────────────────────

/// List upstream SAML 2.0 Identity Providers configured for the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/providers",
    tag = "saml",
    responses(
        (status = 200, description = "Configured SAML IdPs", body = [SamlProviderView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_saml_providers(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SamlProviderView>>, ApiError> {
    require_saml_manager(&user)?;
    let providers = state
        .saml
        .store
        .list_providers(user.org_id)
        .await
        .map_err(|e| internal_error("listing SAML providers", e))?;
    Ok(Json(providers.into_iter().map(Into::into).collect()))
}

/// Register a new upstream SAML 2.0 Identity Provider for the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/saml/providers",
    tag = "saml",
    request_body = CreateSamlProviderRequest,
    responses(
        (status = 201, description = "Created SAML IdP", body = SamlProviderView),
        (status = 400, description = "Invalid configuration or metadata XML", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Json(body): Json<CreateSamlProviderRequest>,
) -> Result<(StatusCode, Json<SamlProviderView>), ApiError> {
    require_saml_manager(&user)?;
    let alias = validate_alias(&body.alias).map_err(|e| bad_request(e.to_string()))?;
    let (display_name, entity_id, sso_url, x509_certs_pem, name_id_format) = resolve_idp_fields(
        &body.display_name,
        body.metadata_xml.as_deref(),
        body.entity_id.as_deref(),
        body.sso_url.as_deref(),
        body.x509_certs_pem.as_deref(),
        body.name_id_format.as_deref(),
    )?;

    let created = state
        .saml
        .store
        .create_provider(&NewSamlIdentityProvider {
            org_id: user.org_id,
            alias,
            display_name,
            entity_id,
            sso_url,
            x509_certs_pem,
            name_id_format,
            want_assertions_signed: body.want_assertions_signed,
            enabled: body.enabled,
            jit_provisioning: body.jit_provisioning,
        })
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("creating SAML provider", e)
            }
        })?;

    audit_saml(
        &state,
        AuditEventType::SamlProviderCreated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "providerId": created.id,
            "alias": created.alias,
            "entityId": created.entity_id,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into())))
}

/// Get one upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    responses(
        (status = 200, description = "SAML IdP", body = SamlProviderView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn get_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(provider_id): Path<Uuid>,
) -> Result<Json<SamlProviderView>, ApiError> {
    require_saml_manager(&user)?;
    let provider = state
        .saml
        .store
        .get_provider(user.org_id, provider_id)
        .await
        .map_err(|e| internal_error("loading SAML provider", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML provider not found"))?;
    Ok(Json(provider.into()))
}

/// Update an upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    put,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    request_body = UpdateSamlProviderRequest,
    responses(
        (status = 200, description = "Updated SAML IdP", body = SamlProviderView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn update_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(provider_id): Path<Uuid>,
    Json(body): Json<UpdateSamlProviderRequest>,
) -> Result<Json<SamlProviderView>, ApiError> {
    require_saml_manager(&user)?;
    let (display_name, entity_id, sso_url, x509_certs_pem, name_id_format) = resolve_idp_fields(
        &body.display_name,
        body.metadata_xml.as_deref(),
        body.entity_id.as_deref(),
        body.sso_url.as_deref(),
        body.x509_certs_pem.as_deref(),
        body.name_id_format.as_deref(),
    )?;

    let updated = state
        .saml
        .store
        .update_provider(
            user.org_id,
            provider_id,
            &UpdateSamlIdentityProvider {
                display_name,
                entity_id,
                sso_url,
                x509_certs_pem,
                name_id_format,
                want_assertions_signed: body.want_assertions_signed,
                enabled: body.enabled,
                jit_provisioning: body.jit_provisioning,
            },
        )
        .await
        .map_err(|e| internal_error("updating SAML provider", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML provider not found"))?;

    audit_saml(
        &state,
        AuditEventType::SamlProviderUpdated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "providerId": updated.id,
            "alias": updated.alias,
            "entityId": updated.entity_id,
        }),
    )
    .await;

    Ok(Json(updated.into()))
}

/// Delete an upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn delete_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(provider_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let deleted = state
        .saml
        .store
        .delete_provider(user.org_id, provider_id)
        .await
        .map_err(|e| internal_error("deleting SAML provider", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "SAML provider not found",
        ));
    }

    audit_saml(
        &state,
        AuditEventType::SamlProviderDeleted,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({ "providerId": provider_id }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ── Routes: SAML Service Provider Clients (IdP mode) ─────────────────────

struct ValidatedSpFields {
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    sp_x509_cert_pem: Option<String>,
    name_id_format: String,
}

fn validate_sp_fields(
    entity_id: &str,
    acs_url: &str,
    slo_url: Option<&str>,
    sp_x509_cert_pem: Option<&str>,
    name_id_format: Option<&str>,
    sign_response: bool,
    sign_assertion: bool,
) -> Result<ValidatedSpFields, ApiError> {
    if !sign_response && !sign_assertion {
        return Err(bad_request(
            "at least one of signResponse or signAssertion must be true",
        ));
    }
    let entity_id = validate_entity_id(entity_id).map_err(|e| bad_request(e.to_string()))?;
    let acs_url = validate_http_url("acsUrl", acs_url).map_err(|e| bad_request(e.to_string()))?;
    let slo_url = match slo_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => Some(validate_http_url("sloUrl", u).map_err(|e| bad_request(e.to_string()))?),
        None => None,
    };
    let sp_x509_cert_pem = match sp_x509_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => Some(validate_x509_cert_pem(c).map_err(|e| bad_request(e.to_string()))?),
        None => None,
    };
    let name_id_format = name_id_format
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(NAMEID_FORMAT_EMAIL)
        .to_string();
    if !name_id::FORMATS.contains(&name_id_format.as_str()) {
        return Err(bad_request(format!(
            "nameIdFormat must be one of {}",
            name_id::FORMATS.join(", ")
        )));
    }
    Ok(ValidatedSpFields {
        entity_id,
        acs_url,
        slo_url,
        sp_x509_cert_pem,
        name_id_format,
    })
}

/// List downstream SAML 2.0 Service Provider clients registered for the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/clients",
    tag = "saml",
    responses(
        (status = 200, description = "Registered SAML SP clients", body = [SamlClientView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_saml_clients(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SamlClientView>>, ApiError> {
    require_saml_manager(&user)?;
    let clients = state
        .saml
        .store
        .list_service_providers(user.org_id)
        .await
        .map_err(|e| internal_error("listing SAML clients", e))?;
    Ok(Json(clients.into_iter().map(Into::into).collect()))
}

/// Register a downstream SAML 2.0 Service Provider client for the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/saml/clients",
    tag = "saml",
    request_body = CreateSamlClientRequest,
    responses(
        (status = 201, description = "Created SAML SP client", body = SamlClientView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Json(body): Json<CreateSamlClientRequest>,
) -> Result<(StatusCode, Json<SamlClientView>), ApiError> {
    require_saml_manager(&user)?;
    let validated = validate_sp_fields(
        &body.entity_id,
        &body.acs_url,
        body.slo_url.as_deref(),
        body.sp_x509_cert_pem.as_deref(),
        body.name_id_format.as_deref(),
        body.sign_response,
        body.sign_assertion,
    )?;

    let created = state
        .saml
        .store
        .create_service_provider(&NewSamlServiceProvider {
            org_id: user.org_id,
            entity_id: validated.entity_id,
            acs_url: validated.acs_url,
            slo_url: validated.slo_url,
            sp_x509_cert_pem: validated.sp_x509_cert_pem,
            sign_response: body.sign_response,
            sign_assertion: body.sign_assertion,
            name_id_format: validated.name_id_format,
            enabled: body.enabled,
            settings: SamlClientSettings::default(),
        })
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("creating SAML client", e)
            }
        })?;

    audit_saml(
        &state,
        AuditEventType::SamlClientCreated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "clientId": super::sign_in::client_id(created.id),
            "entityId": created.entity_id,
            "acsUrl": created.acs_url,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into())))
}

/// Get one downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    responses(
        (status = 200, description = "SAML SP client", body = SamlClientView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn get_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(client_id): Path<Uuid>,
) -> Result<Json<SamlClientView>, ApiError> {
    require_saml_manager(&user)?;
    let client = state
        .saml
        .store
        .get_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("loading SAML client", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;
    Ok(Json(client.into()))
}

/// Update a downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    put,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    request_body = UpdateSamlClientRequest,
    responses(
        (status = 200, description = "Updated SAML SP client", body = SamlClientView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn update_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(client_id): Path<Uuid>,
    Json(body): Json<UpdateSamlClientRequest>,
) -> Result<Json<SamlClientView>, ApiError> {
    require_saml_manager(&user)?;
    let validated = validate_sp_fields(
        &body.entity_id,
        &body.acs_url,
        body.slo_url.as_deref(),
        body.sp_x509_cert_pem.as_deref(),
        body.name_id_format.as_deref(),
        body.sign_response,
        body.sign_assertion,
    )?;

    let current = state
        .saml
        .store
        .get_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("loading SAML client", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;
    // The URLs are now what was given, not Keycloak's fallbacks.
    let settings = SamlClientSettings {
        acs_is_fallback: false,
        slo_is_fallback: false,
        ..current.settings
    };
    let updated = state
        .saml
        .store
        .update_service_provider(
            user.org_id,
            client_id,
            &UpdateSamlServiceProvider {
                entity_id: validated.entity_id,
                acs_url: validated.acs_url,
                slo_url: validated.slo_url,
                sp_x509_cert_pem: validated.sp_x509_cert_pem,
                sign_response: body.sign_response,
                sign_assertion: body.sign_assertion,
                name_id_format: validated.name_id_format,
                enabled: body.enabled,
                settings,
            },
        )
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("updating SAML client", e)
            }
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;

    audit_saml(
        &state,
        AuditEventType::SamlClientUpdated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "clientId": super::sign_in::client_id(updated.id),
            "entityId": updated.entity_id,
        }),
    )
    .await;

    Ok(Json(updated.into()))
}

/// Delete a downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn delete_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(client_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let deleted = state
        .saml
        .store
        .delete_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("deleting SAML client", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "SAML client not found",
        ));
    }

    audit_saml(
        &state,
        AuditEventType::SamlClientDeleted,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({ "clientId": super::sign_in::client_id(client_id) }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ── Routes: the organization's own signing key ───────────────────────────

/// The key an organization signs SAML with instead of the deployment's.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnSamlSigningKeyView {
    pub kid: String,
    /// The certificate Service Providers trust.
    pub certificate_pem: String,
    pub created_at: DateTime<Utc>,
}

/// The signing key the organization brought from Keycloak, which its Service
/// Providers already trust. Never private material.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/signing-key",
    tag = "saml",
    responses(
        (status = 200, description = "The organization's own key", body = OwnSamlSigningKeyView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "The deployment's key signs", body = ErrorResponse),
    )
)]
pub async fn get_own_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<OwnSamlSigningKeyView>, ApiError> {
    require_saml_manager(&user)?;
    let (key, _) = state
        .saml
        .store
        .realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("loading the realm's SAML signing key", e))?
        .ok_or_else(no_own_key)?;
    Ok(Json(OwnSamlSigningKeyView {
        kid: key.kid,
        certificate_pem: key.certificate_pem,
        created_at: key.created_at,
    }))
}

/// Give up the organization's own key and destroy it: the deployment's signs
/// from now on. Its certificates are in the metadata beforehand, for Service
/// Providers to learn.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/signing-key",
    tag = "saml",
    responses(
        (status = 204, description = "The deployment's key signs"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "The deployment's key signs already", body = ErrorResponse),
    )
)]
pub async fn delete_own_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let (key, _) = state
        .saml
        .store
        .realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("loading the realm's SAML signing key", e))?
        .ok_or_else(no_own_key)?;
    state
        .saml
        .store
        .delete_realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("deleting the realm's SAML signing key", e))?;
    let event = AuditEventType::SamlSigningKeyRetired;
    let metadata = json!({ "kid": key.kid });
    audit_saml(
        &state,
        event,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        metadata,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn no_own_key() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "the organization has no SAML signing key of its own",
    )
}
