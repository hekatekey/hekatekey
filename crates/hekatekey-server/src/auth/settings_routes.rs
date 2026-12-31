//! Platform-operator routes: the deployment's settings, per-organization
//! overrides, and unsealing.
//!
//! Every route here needs a signed-in platform operator (a row in
//! `hekatekey_platform_admins`, created by `hekatekey init`). Anyone else
//! gets a 403 — including owners of organizations, since settings belong to
//! the whole deployment.
//!
//! Writes are validated in full before anything is stored (every problem
//! is reported, not just the first) and take effect in this process at
//! once; other instances pick them up within
//! [`crate::settings::SETTINGS_REFRESH`].

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::seal::{PassphraseKeyProvider, SealError};
use hekatekey_identity::storage::SettingsScope;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::login_hardening::{enforce_rate_limit, record_action, ClientContext};
use super::{CurrentUser, HekatekeyState};
use crate::settings::{
    load_stored, parse_global, parse_organization, GlobalSettings, OrganizationSettings,
};
use crate::state::UnsealError;
use crate::{internal_error, ApiError, ErrorResponse};

// ── wire types ───────────────────────────────────────────────────────────

/// The deployment's settings, with every default filled in.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSettingsView {
    pub settings: GlobalSettings,
    /// Increments on every write; 0 when nothing was ever stored.
    pub version: i64,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<Uuid>,
}

/// An organization's overrides. Absent fields follow the global settings.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationSettingsView {
    pub organization_id: Uuid,
    pub overrides: OrganizationSettings,
    /// 0 when the organization has no overrides.
    pub version: i64,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<Uuid>,
}

/// Whether this process can mint tokens.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SealStatus {
    pub sealed: bool,
    /// The provider the stored root key was sealed with (`passphrase`), or
    /// `null` before initialization.
    pub provider: Option<String>,
}

/// Deliberately not `Debug`: it carries the unseal passphrase.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnsealRequest {
    pub passphrase: String,
}

// ── helpers ──────────────────────────────────────────────────────────────

pub(crate) async fn require_operator(
    auth: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    let operator = crate::auth::federated::is_operator(auth, user.user_id, user.session_id).await?;
    if operator {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only platform operators can do this".to_string(),
        ))
    }
}

fn platform(context: &str, e: hekatekey_core::Error) -> ApiError {
    match e.status_code() {
        400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        404 => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        _ => internal_error(context, e),
    }
}

async fn reload(auth: &HekatekeyState) -> Result<(), ApiError> {
    auth.settings
        .reload()
        .await
        .map(|_| ())
        .map_err(|e| internal_error("reloading settings", e))
}

async fn global_view(auth: &HekatekeyState) -> Result<GlobalSettingsView, ApiError> {
    let row = auth
        .settings
        .store
        .get(SettingsScope::Global)
        .await
        .map_err(|e| internal_error("reading settings", e))?;
    Ok(match row {
        None => GlobalSettingsView {
            settings: GlobalSettings::default(),
            version: 0,
            updated_at: None,
            updated_by: None,
        },
        Some(row) => GlobalSettingsView {
            settings: load_stored(&row.document)
                .map_err(|e| internal_error("the stored settings do not parse", e))?
                .0,
            version: row.version,
            updated_at: Some(row.updated_at),
            updated_by: row.updated_by,
        },
    })
}

async fn organization_view(
    auth: &HekatekeyState,
    org_id: Uuid,
) -> Result<OrganizationSettingsView, ApiError> {
    auth.orgs
        .get_organization(org_id)
        .await
        .map_err(|e| platform("loading the organization", e))?;
    let row = auth
        .settings
        .store
        .get(SettingsScope::Organization(org_id))
        .await
        .map_err(|e| internal_error("reading settings", e))?;
    Ok(match row {
        None => OrganizationSettingsView {
            organization_id: org_id,
            overrides: OrganizationSettings::default(),
            version: 0,
            updated_at: None,
            updated_by: None,
        },
        Some(row) => OrganizationSettingsView {
            organization_id: org_id,
            overrides: load_stored(&row.document)
                .map_err(|e| internal_error("the stored settings do not parse", e))?
                .0,
            version: row.version,
            updated_at: Some(row.updated_at),
            updated_by: row.updated_by,
        },
    })
}

// ── deployment settings ──────────────────────────────────────────────────

/// The deployment's settings. Platform operators only.
#[utoipa::path(
    get,
    path = "/admin/settings",
    tag = "settings",
    responses(
        (status = 200, description = "The settings, defaults filled in", body = GlobalSettingsView),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
    )
)]
pub async fn get_settings(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<GlobalSettingsView>, ApiError> {
    require_operator(&state, &user).await?;
    Ok(Json(global_view(&state).await?))
}

/// Replace the deployment's settings. Omitted fields take their default;
/// unknown fields are refused. Platform operators only.
#[utoipa::path(
    put,
    path = "/admin/settings",
    tag = "settings",
    request_body = GlobalSettings,
    responses(
        (status = 200, description = "Saved", body = GlobalSettingsView),
        (status = 400, description = "Invalid settings; every problem is listed", body = ErrorResponse),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
    )
)]
pub async fn put_settings(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<GlobalSettingsView>, ApiError> {
    require_operator(&state, &user).await?;
    let parsed = parse_global(&body).map_err(|e| platform("validating settings", e))?;
    let document =
        serde_json::to_value(&parsed).map_err(|e| internal_error("serializing settings", e))?;
    state
        .settings
        .store
        .put(SettingsScope::Global, &document, Some(user.user_id))
        .await
        .map_err(|e| platform("saving settings", e))?;
    reload(&state).await?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SettingsUpdated,
        None,
        None,
        serde_json::json!({}),
    )
    .await;
    tracing::info!(actor = %format!("user:{}", user.user_id), "deployment settings changed");
    Ok(Json(global_view(&state).await?))
}

// ── organization overrides ───────────────────────────────────────────────

/// An organization's setting overrides. Platform operators only.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/settings",
    tag = "settings",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "The overrides", body = OrganizationSettingsView),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn get_organization_settings(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<OrganizationSettingsView>, ApiError> {
    require_operator(&state, &user).await?;
    Ok(Json(organization_view(&state, org_id).await?))
}

/// Replace an organization's overrides. Platform operators only.
#[utoipa::path(
    put,
    path = "/admin/organizations/{org_id}/settings",
    tag = "settings",
    params(("org_id" = Uuid, Path, description = "The organization")),
    request_body = OrganizationSettings,
    responses(
        (status = 200, description = "Saved", body = OrganizationSettingsView),
        (status = 400, description = "Invalid overrides, or the custom domain of another organization", body = ErrorResponse),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn put_organization_settings(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<OrganizationSettingsView>, ApiError> {
    require_operator(&state, &user).await?;
    let parsed = parse_organization(&body).map_err(|e| platform("validating settings", e))?;
    let global = state.global_settings().await?;
    parsed
        .validate_against_global(&global)
        .map_err(|e| platform("validating settings", e.into()))?;
    state
        .orgs
        .get_organization(org_id)
        .await
        .map_err(|e| platform("loading the organization", e))?;
    let document =
        serde_json::to_value(&parsed).map_err(|e| internal_error("serializing settings", e))?;
    state
        .settings
        .store
        .put(
            SettingsScope::Organization(org_id),
            &document,
            Some(user.user_id),
        )
        .await
        .map_err(|e| platform("saving settings", e))?;
    reload(&state).await?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SettingsUpdated,
        Some(org_id),
        None,
        serde_json::json!({}),
    )
    .await;
    tracing::info!(%org_id, actor = %format!("user:{}", user.user_id), "organization settings changed");
    Ok(Json(organization_view(&state, org_id).await?))
}

/// Remove an organization's overrides; it follows the global settings
/// again. Platform operators only.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/settings",
    tag = "settings",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 204, description = "Removed (or there were none)"),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
    )
)]
pub async fn delete_organization_settings(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_operator(&state, &user).await?;
    state
        .settings
        .store
        .delete_organization(org_id)
        .await
        .map_err(|e| internal_error("removing settings", e))?;
    reload(&state).await?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SettingsUpdated,
        Some(org_id),
        None,
        serde_json::json!({ "removed": true }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── seal ─────────────────────────────────────────────────────────────────

/// Whether this process is sealed. Platform operators only.
#[utoipa::path(
    get,
    path = "/admin/seal",
    tag = "settings",
    responses(
        (status = 200, description = "Seal status", body = SealStatus),
        (status = 403, description = "Not a platform operator", body = ErrorResponse),
    )
)]
pub async fn seal_status(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<SealStatus>, ApiError> {
    require_operator(&state, &user).await?;
    let provider = state
        .storage
        .seal
        .get()
        .await
        .map_err(|e| internal_error("reading the seal", e))?
        .map(|sealed| sealed.provider);
    Ok(Json(SealStatus {
        sealed: state.is_sealed(),
        provider,
    }))
}

/// Unseal this process with the passphrase chosen at `hekatekey init`.
/// Every instance of a deployment is unsealed separately; one that is
/// already needs no passphrase and answers 204. Platform operators only;
/// attempts are rate limited per client address, and made one at a time.
#[utoipa::path(
    post,
    path = "/admin/unseal",
    tag = "settings",
    request_body = UnsealRequest,
    responses(
        (status = 204, description = "Unsealed"),
        (status = 400, description = "The passphrase is too short or too long", body = ErrorResponse),
        (status = 403, description = "Not a platform operator, or a wrong passphrase", body = ErrorResponse),
        (status = 429, description = "Too many attempts from this address, or another one is under way", body = ErrorResponse),
    )
)]
pub async fn unseal(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(body): Json<UnsealRequest>,
) -> Result<Response, ApiError> {
    require_operator(&state, &user).await?;
    if let Some(refused) = enforce_rate_limit(&state, "unseal", &client).await {
        return Ok(refused);
    }
    let provider = PassphraseKeyProvider::new(&body.passphrase)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    if !state.is_sealed() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    // Trying a passphrase takes memory and time on purpose.
    let Ok(turn) = state.tokens.unsealing.clone().try_lock_owned() else {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "another attempt to unseal is under way".to_string(),
        ));
    };
    if !state.is_sealed() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    // In a task, which keeps its turn to the end when the client leaves.
    let attempt = {
        let state = state.clone();
        tokio::spawn(async move {
            let _turn = turn;
            state.unseal(&provider).await
        })
    };
    let outcome = attempt.await.map_err(|e| internal_error("unsealing", e))?;
    match outcome {
        Ok(()) => {
            tracing::warn!(actor = %format!("user:{}", user.user_id), "unsealed over HTTP");
            record_action(
                &state,
                &client,
                &user,
                AuditEventType::ServerUnsealed,
                None,
                None,
                serde_json::json!({}),
            )
            .await;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Err(UnsealError::Seal(SealError::WrongPassphrase)) => {
            tracing::warn!(actor = %format!("user:{}", user.user_id), "unseal refused: wrong passphrase");
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "wrong unseal passphrase".to_string(),
            ))
        }
        Err(e) => Err(internal_error("unsealing", e)),
    }
}
