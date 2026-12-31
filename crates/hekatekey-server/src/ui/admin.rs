//! Managing the hosted pages' look: the theme, the custom stylesheet,
//! template overrides and assets of a scope (`global`, or an organization
//! id), with versions and a way back to the defaults.
//!
//! Platform operators manage every scope; owners and admins of an
//! organization manage their organization's. Every write is validated
//! first (theme rules, the CSS validator, the template contract) and a
//! refused write changes nothing.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::role::Role;
use hekatekey_identity::storage::{SettingsScope, UiAsset, UiVersion};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

use super::css::validate_custom_css;
use super::render::{render_page, scope_key, theme_for};
use super::templates::{self, overridable_template, Overrides, Page};
use super::theme::ThemeSettings;
use crate::auth::login_hardening::{record_action, ClientContext};
use crate::auth::{CurrentUser, HekatekeyState};
use crate::settings::{
    load_stored, parse_global, parse_organization, GlobalSettings, OrganizationSettings,
};
use crate::{internal_error, ApiError, ErrorResponse};

/// Resolve the `{scope}` path segment and check the caller may manage it.
async fn scope_access(
    state: &HekatekeyState,
    user: &CurrentUser,
    raw: &str,
) -> Result<Option<Uuid>, ApiError> {
    let org = if raw == "global" {
        None
    } else {
        Some(Uuid::parse_str(raw).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "scope must be `global` or an organization id",
            )
        })?)
    };
    let own_org = org == Some(user.org_id)
        && matches!(user.role, Role::Owner | Role::Admin | Role::SuperAdmin);
    if !own_org {
        crate::auth::settings_routes::require_operator(state, user).await?;
    }
    if let Some(org) = org {
        crate::auth::routes::require_organization(state, org).await?;
    }
    Ok(org)
}

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

fn storage(e: hekatekey_core::Error) -> ApiError {
    match e.status_code() {
        404 => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        400 => bad_request(e.to_string()),
        _ => internal_error("UI customization", e),
    }
}

// ── overview ─────────────────────────────────────────────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VersionView {
    pub version: i32,
    pub active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub created_by: Option<Uuid>,
}

fn version_view(version: &UiVersion) -> VersionView {
    VersionView {
        version: version.version,
        active: version.active,
        created_at: version.created_at,
        created_by: version.created_by,
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssetView {
    pub asset_id: Uuid,
    pub kind: String,
    pub content_type: String,
    pub size: i64,
    /// Reference it from the theme (`logoAssetId`, …) or from CSS as
    /// `url(/ui/assets/<id>)`.
    pub url: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

fn asset_view(asset: UiAsset) -> AssetView {
    AssetView {
        url: format!("/ui/assets/{}", asset.asset_id),
        asset_id: asset.asset_id,
        kind: asset.kind,
        content_type: asset.content_type,
        size: asset.size,
        created_at: asset.created_at,
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateOverrideView {
    pub name: String,
    pub version: i32,
}

/// Everything customized in a scope.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UiOverview {
    pub scope: String,
    /// The theme in force (for an organization: over the global one).
    pub theme: ThemeSettings,
    /// The active custom stylesheet's version, if any.
    pub stylesheet_version: Option<i32>,
    pub templates: Vec<TemplateOverrideView>,
    pub assets: Vec<AssetView>,
    /// Template names that may be overridden.
    pub overridable_templates: Vec<String>,
}

/// What a scope has customized.
#[utoipa::path(get, path = "/admin/ui/{scope}", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "The customizations", body = UiOverview),
              (status = 403, description = "Not allowed to manage this scope", body = ErrorResponse)))]
pub async fn overview(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(scope): Path<String>,
) -> Result<Json<UiOverview>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let key = scope_key(org);
    let ui = &state.provider.ui;
    Ok(Json(UiOverview {
        theme: theme_for(&state, org).await,
        stylesheet_version: ui
            .active_stylesheet(&key)
            .await
            .map_err(storage)?
            .map(|v| v.version),
        templates: ui
            .active_templates(&key)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|(name, version, _)| TemplateOverrideView { name, version })
            .collect(),
        assets: ui
            .list_assets(&key)
            .await
            .map_err(storage)?
            .into_iter()
            .map(asset_view)
            .collect(),
        overridable_templates: std::iter::once("base.html")
            .chain(Page::OVERRIDABLE.iter().map(|page| page.template()))
            .map(str::to_string)
            .collect(),
        scope: key,
    }))
}

// ── theme ────────────────────────────────────────────────────────────────

/// Times a theme is written over settings that changed since they were read.
const THEME_ATTEMPTS: u32 = 5;

/// The settings document `stored` with `theme`, validated.
fn with_theme(
    org: Option<Uuid>,
    stored: &serde_json::Value,
    theme: &serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    // Only the theme was submitted: what else is stored is read as such.
    let mut document = match org {
        Some(_) => load_stored::<OrganizationSettings>(stored)
            .and_then(|(settings, _)| serde_json::to_value(settings)),
        None => load_stored::<GlobalSettings>(stored)
            .and_then(|(settings, _)| serde_json::to_value(settings)),
    }
    .map_err(|e| internal_error("the stored settings do not parse", e))?;
    document["theme"] = theme.clone();
    match org {
        Some(_) => parse_organization(&document).and_then(|parsed| {
            serde_json::to_value(parsed).map_err(|e| hekatekey_core::Error::Internal(e.to_string()))
        }),
        None => parse_global(&document).and_then(|parsed| {
            serde_json::to_value(parsed).map_err(|e| hekatekey_core::Error::Internal(e.to_string()))
        }),
    }
    .map_err(|e| bad_request(e.to_string()))
}

/// Replace a scope's theme (the `theme` object of its settings document).
#[utoipa::path(put, path = "/admin/ui/{scope}/theme", tag = "ui", request_body = ThemeSettings,
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "The theme now in force", body = ThemeSettings),
              (status = 400, description = "Invalid theme", body = ErrorResponse),
              (status = 409, description = "The settings kept changing meanwhile", body = ErrorResponse)))]
pub async fn put_theme(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(scope): Path<String>,
    Json(theme): Json<serde_json::Value>,
) -> Result<Json<ThemeSettings>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let store = &state.settings.store;
    let settings_scope = match org {
        Some(org) => SettingsScope::Organization(org),
        None => SettingsScope::Global,
    };
    // Written only over the document that was read, so a change made to the
    // other settings meanwhile stays: read again, with it, and retry.
    let mut saved = false;
    for _ in 0..THEME_ATTEMPTS {
        let row = store.get(settings_scope).await.map_err(storage)?;
        let version = row.as_ref().map(|row| row.version);
        let stored = row.map_or_else(|| serde_json::json!({}), |row| row.document);
        let document = with_theme(org, &stored, &theme)?;
        let written = store
            .replace(settings_scope, &document, version, Some(user.user_id))
            .await
            .map_err(storage)?;
        if written.is_some() {
            saved = true;
            break;
        }
    }
    if !saved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "the settings keep changing; try again",
        ));
    }
    state.reload_settings().await?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "theme", "action": "updated" }),
    )
    .await;
    Ok(Json(theme_for(&state, org).await))
}

// ── stylesheet ───────────────────────────────────────────────────────────

/// The active custom stylesheet of a scope (empty when none).
#[utoipa::path(get, path = "/admin/ui/{scope}/css", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "The stylesheet", content_type = "text/css", body = String)))]
pub async fn get_css(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(scope): Path<String>,
) -> Result<Response, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let css = state
        .provider
        .ui
        .active_stylesheet(&scope_key(org))
        .await
        .map_err(storage)?
        .map(|v| v.source)
        .unwrap_or_default();
    Ok((
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        css,
    )
        .into_response())
}

/// Store a new version of a scope's custom stylesheet and make it active.
/// Refused unless it passes the validator (no imports, no remote URLs, no
/// script hooks, no `[value]` selectors, at most 64 KiB).
#[utoipa::path(put, path = "/admin/ui/{scope}/css", tag = "ui",
    request_body(content = String, content_type = "text/css"),
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "Stored and active", body = VersionView),
              (status = 400, description = "Refused by the validator", body = ErrorResponse)))]
pub async fn put_css(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(scope): Path<String>,
    css: String,
) -> Result<Json<VersionView>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    validate_custom_css(&css).map_err(|e| bad_request(format!("stylesheet refused: {e}")))?;
    let version = state
        .provider
        .ui
        .put_stylesheet(&scope_key(org), &css, Some(user.user_id))
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "stylesheet", "action": "updated", "version": version.version }),
    )
    .await;
    Ok(Json(version_view(&version)))
}

/// Remove the custom stylesheet (older versions stay restorable).
#[utoipa::path(delete, path = "/admin/ui/{scope}/css", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 204, description = "Back to no custom stylesheet")))]
pub async fn reset_css(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(scope): Path<String>,
) -> Result<StatusCode, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    state
        .provider
        .ui
        .activate_stylesheet(&scope_key(org), None)
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "stylesheet", "action": "reset" }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Every stored version of the stylesheet, newest first.
#[utoipa::path(get, path = "/admin/ui/{scope}/css/versions", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "Versions", body = [VersionView])))]
pub async fn css_versions(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(scope): Path<String>,
) -> Result<Json<Vec<VersionView>>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let versions = state
        .provider
        .ui
        .stylesheet_versions(&scope_key(org))
        .await
        .map_err(storage)?;
    Ok(Json(versions.iter().map(version_view).collect()))
}

/// Make an older stylesheet version active again (re-validated first).
#[utoipa::path(post, path = "/admin/ui/{scope}/css/versions/{version}/restore", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("version" = i32, Path, description = "The version to restore")),
    responses((status = 204, description = "Restored"), (status = 404, description = "No such version", body = ErrorResponse)))]
pub async fn restore_css(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((scope, version)): Path<(String, i32)>,
) -> Result<StatusCode, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let key = scope_key(org);
    let stored = state
        .provider
        .ui
        .stylesheet_versions(&key)
        .await
        .map_err(storage)?
        .into_iter()
        .find(|v| v.version == version)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such version"))?;
    validate_custom_css(&stored.source)
        .map_err(|e| bad_request(format!("stylesheet refused: {e}")))?;
    state
        .provider
        .ui
        .activate_stylesheet(&key, Some(version))
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "stylesheet", "action": "restored", "version": version }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── templates ────────────────────────────────────────────────────────────

/// The override layers below-and-beside `name` in `org`'s scope: the
/// global overrides (for an organization) and the scope's other overrides.
async fn layers_without(
    state: &HekatekeyState,
    org: Option<Uuid>,
    name: &str,
) -> Result<(Overrides, Overrides), ApiError> {
    let load = |scope: String| async move {
        state
            .provider
            .ui
            .active_templates(&scope)
            .await
            .map_err(storage)
            .map(|rows| {
                rows.into_iter()
                    .map(|(page, _, source)| (page, source))
                    .collect::<Overrides>()
            })
    };
    let global = match org {
        Some(_) => load("global".into()).await?,
        None => Vec::new(),
    };
    let own: Overrides = load(scope_key(org))
        .await?
        .into_iter()
        .filter(|(page, _)| page != name)
        .collect();
    Ok((global, own))
}

fn check_name(name: &str) -> Result<(), ApiError> {
    if overridable_template(name) {
        Ok(())
    } else {
        Err(bad_request(
            "overridable templates: base.html, login.html, mfa.html, organization.html, consent.html, error.html, device.html, approve.html, result.html",
        ))
    }
}

/// Problems a refused template has.
#[derive(Serialize, ToSchema)]
pub struct TemplateRejection {
    pub error: String,
    pub problems: Vec<String>,
}

/// Store a new version of a template override and make it active. It is
/// rendered with fixture data first and refused unless every affected page
/// keeps the contract (docs/ui-contract.md) and the rules (a CSRF token in
/// every form, no script, no external resources).
#[utoipa::path(put, path = "/admin/ui/{scope}/templates/{name}", tag = "ui",
    request_body(content = String, content_type = "text/html"),
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("name" = String, Path, description = "`base.html`, `login.html`, …")),
    responses((status = 200, description = "Stored and active", body = VersionView),
              (status = 400, description = "Refused", body = TemplateRejection)))]
pub async fn put_template(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((scope, name)): Path<(String, String)>,
    source: String,
) -> Result<Response, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    check_name(&name)?;
    let (global, own) = layers_without(&state, org, &name).await?;
    if let Err(problems) = templates::validate_override(&[&global, &own], (&name, &source)) {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(TemplateRejection {
                error: "the template breaks the hosted-page contract".into(),
                problems,
            }),
        )
            .into_response());
    }
    let version = state
        .provider
        .ui
        .put_template(&scope_key(org), &name, &source, Some(user.user_id))
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": name, "action": "updated", "version": version.version }),
    )
    .await;
    Ok(Json(version_view(&version)).into_response())
}

/// The template in force for a scope: its active override, or the built-in
/// source (a starting point for an override).
#[utoipa::path(get, path = "/admin/ui/{scope}/templates/{name}", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("name" = String, Path, description = "`base.html`, `login.html`, …")),
    responses((status = 200, description = "The source", content_type = "text/html", body = String)))]
pub async fn get_template(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path((scope, name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    check_name(&name)?;
    let stored = state
        .provider
        .ui
        .active_templates(&scope_key(org))
        .await
        .map_err(storage)?
        .into_iter()
        .find(|(page, _, _)| *page == name)
        .map(|(_, _, source)| source);
    let source = stored.unwrap_or_else(|| {
        templates::BUILT_IN
            .iter()
            .find(|(builtin, _)| *builtin == name)
            .map(|(_, source)| source.to_string())
            .unwrap_or_default()
    });
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        source,
    )
        .into_response())
}

/// Drop a scope's override of a template (versions stay restorable).
#[utoipa::path(delete, path = "/admin/ui/{scope}/templates/{name}", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("name" = String, Path, description = "`base.html`, `login.html`, …")),
    responses((status = 204, description = "Back to the layer below")))]
pub async fn reset_template(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((scope, name)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    check_name(&name)?;
    state
        .provider
        .ui
        .activate_template(&scope_key(org), &name, None)
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": name, "action": "reset" }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Every stored version of a template override, newest first.
#[utoipa::path(get, path = "/admin/ui/{scope}/templates/{name}/versions", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("name" = String, Path, description = "`base.html`, `login.html`, …")),
    responses((status = 200, description = "Versions", body = [VersionView])))]
pub async fn template_versions(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path((scope, name)): Path<(String, String)>,
) -> Result<Json<Vec<VersionView>>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    check_name(&name)?;
    let versions = state
        .provider
        .ui
        .template_versions(&scope_key(org), &name)
        .await
        .map_err(storage)?;
    Ok(Json(versions.iter().map(version_view).collect()))
}

/// Make an older template version active again (re-validated against the
/// current layers first).
#[utoipa::path(post, path = "/admin/ui/{scope}/templates/{name}/versions/{version}/restore", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("name" = String, Path, description = "`base.html`, `login.html`, …"),
           ("version" = i32, Path, description = "The version to restore")),
    responses((status = 204, description = "Restored"), (status = 400, description = "No longer valid", body = TemplateRejection)))]
pub async fn restore_template(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((scope, name, version)): Path<(String, String, i32)>,
) -> Result<Response, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    check_name(&name)?;
    let key = scope_key(org);
    let stored = state
        .provider
        .ui
        .template_versions(&key, &name)
        .await
        .map_err(storage)?
        .into_iter()
        .find(|v| v.version == version)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such version"))?;
    let (global, own) = layers_without(&state, org, &name).await?;
    if let Err(problems) = templates::validate_override(&[&global, &own], (&name, &stored.source)) {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(TemplateRejection {
                error: "that version no longer satisfies the contract".into(),
                problems,
            }),
        )
            .into_response());
    }
    state
        .provider
        .ui
        .activate_template(&key, &name, Some(version))
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": name, "action": "restored", "version": version }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Render a page of a scope with fixture data — what the customization
/// looks like, without starting a sign-in.
#[utoipa::path(get, path = "/admin/ui/{scope}/preview/{page}", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("page" = String, Path, description = "login, mfa, organization, consent or error")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn preview(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path((scope, page)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let page = Page::OVERRIDABLE
        .into_iter()
        .find(|p| p.name() == page)
        .ok_or_else(|| bad_request("page must be login, mfa, organization, consent or error"))?;
    let mut fixture = templates::fixture_context(page);
    if let Some(object) = fixture.as_object_mut() {
        for shared in ["page", "locale", "locale_dir", "t", "theme", "urls"] {
            object.remove(shared);
        }
    }
    Ok(render_page(
        &state,
        org,
        super::i18n::Locale::En,
        page,
        fixture,
        StatusCode::OK,
    )
    .await)
}

// ── assets ───────────────────────────────────────────────────────────────

#[derive(Deserialize, utoipa::IntoParams)]
pub struct AssetQuery {
    /// `logo`, `logo_dark`, `favicon`, `background`, `font` or `image`.
    pub kind: String,
}

/// Upload an image or font (the raw bytes as the body). Its type is taken
/// from its content, not from any header.
#[utoipa::path(post, path = "/admin/ui/{scope}/assets", tag = "ui",
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    params(("scope" = String, Path, description = "`global` or an organization id"), AssetQuery),
    responses((status = 201, description = "Stored", body = AssetView),
              (status = 400, description = "Refused", body = ErrorResponse)))]
pub async fn upload_asset(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(scope): Path<String>,
    Query(query): Query<AssetQuery>,
    body: Bytes,
) -> Result<(StatusCode, Json<AssetView>), ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let content_type =
        super::assets::validate(&query.kind, &body).map_err(|e| bad_request(e.to_string()))?;
    let sha256: String = Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let asset = state
        .provider
        .ui
        .create_asset(
            &scope_key(org),
            &query.kind,
            content_type,
            &sha256,
            &body,
            Some(user.user_id),
        )
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "asset", "action": "created", "assetId": asset.asset_id }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(asset_view(asset))))
}

/// A scope's assets.
#[utoipa::path(get, path = "/admin/ui/{scope}/assets", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id")),
    responses((status = 200, description = "Assets", body = [AssetView])))]
pub async fn list_assets(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(scope): Path<String>,
) -> Result<Json<Vec<AssetView>>, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    let assets = state
        .provider
        .ui
        .list_assets(&scope_key(org))
        .await
        .map_err(storage)?;
    Ok(Json(assets.into_iter().map(asset_view).collect()))
}

/// Delete an asset. A theme still naming it simply shows nothing there.
#[utoipa::path(delete, path = "/admin/ui/{scope}/assets/{asset_id}", tag = "ui",
    params(("scope" = String, Path, description = "`global` or an organization id"),
           ("asset_id" = Uuid, Path, description = "The asset")),
    responses((status = 204, description = "Deleted"), (status = 404, description = "No such asset", body = ErrorResponse)))]
pub async fn delete_asset(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((scope, asset_id)): Path<(String, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let org = scope_access(&state, &user, &scope).await?;
    state
        .provider
        .ui
        .delete_asset(&scope_key(org), asset_id)
        .await
        .map_err(storage)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::AppearanceUpdated,
        org,
        None,
        serde_json::json!({ "part": "asset", "action": "deleted", "assetId": asset_id }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
