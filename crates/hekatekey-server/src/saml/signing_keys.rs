//! The SAML signing key's rollover, one operator's step at a time:
//! - `POST /auth/saml-signing-keys/prepare` publishes the next key's
//!   certificate beside the current one
//! - `POST /auth/saml-signing-keys/{kid}/activate` signs with it from now on
//! - `POST /auth/saml-signing-keys/{kid}/retire` takes the previous one out of
//!   the metadata
//!
//! Between two steps every Service Provider has to learn the certificate, on
//! its own schedule, so no step follows another by itself. The last two name
//! the key they mean: a request sent twice does nothing the second time.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::saml::keys::SamlSigningKey;
use hekatekey_identity::saml::store::KeyStepOutcome;
use serde::Serialize;
use serde_json::json;
use utoipa::ToSchema;

use super::audit_saml;
use crate::auth::login_hardening::ClientContext;
use crate::auth::token_routes::{configured, require_key_admin};
use crate::auth::CurrentUser;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlSigningKeyView {
    pub kid: String,
    /// `next` (published, signs nothing), `active` (signs), `retiring`
    /// (published, signs nothing any more) or `retired`.
    pub state: String,
    /// The certificate Service Providers trust.
    pub certificate_pem: String,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

impl From<SamlSigningKey> for SamlSigningKeyView {
    fn from(key: SamlSigningKey) -> Self {
        Self {
            kid: key.kid,
            state: key.state.as_str().to_string(),
            certificate_pem: key.certificate_pem,
            created_at: key.created_at,
            activated_at: key.activated_at,
            retired_at: key.retired_at,
        }
    }
}

async fn authorize(state: &HekatekeyState, user: &CurrentUser) -> Result<(), ApiError> {
    require_key_admin(state, &configured(state).await?, user).await
}

async fn audit(
    state: &HekatekeyState,
    event: AuditEventType,
    user: &CurrentUser,
    ctx: &ClientContext,
    key: &SamlSigningKey,
) {
    let metadata = json!({ "kid": key.kid });
    let actor = Some(user.user_id);
    audit_saml(state, event, user.org_id, actor, None, ctx, metadata).await;
}

/// Answer a step on key `kid`, recording it when it changed something.
async fn finish(
    state: &HekatekeyState,
    event: AuditEventType,
    user: &CurrentUser,
    ctx: &ClientContext,
    outcome: Result<KeyStepOutcome, Error>,
    refusal: &str,
) -> Result<Json<SamlSigningKeyView>, ApiError> {
    match outcome.map_err(|e| internal_error("changing a SAML signing key", e))? {
        KeyStepOutcome::Changed(key) => {
            audit(state, event, user, ctx, &key).await;
            Ok(Json(key.into()))
        }
        KeyStepOutcome::Unchanged(key) => Ok(Json(key.into())),
        KeyStepOutcome::Refused(key) => Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the key is {}: {refusal}", key.state.as_str()),
        )),
        KeyStepOutcome::Unknown => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no such SAML signing key",
        )),
    }
}

/// Every SAML signing key, its state and its certificate. Never private
/// material. Empty until SAML is first used.
#[utoipa::path(
    get,
    path = "/auth/saml-signing-keys",
    tag = "saml",
    responses(
        (status = 200, description = "Keys, newest first", body = [SamlSigningKeyView]),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
    )
)]
pub async fn list_saml_signing_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SamlSigningKeyView>>, ApiError> {
    authorize(&state, &user).await?;
    let keys = state
        .saml
        .store
        .list_saml_keys()
        .await
        .map_err(|e| internal_error("listing the SAML signing keys", e))?;
    Ok(Json(keys.into_iter().map(Into::into).collect()))
}

/// Publish the next SAML signing key: its certificate joins the identity
/// provider metadata, and it signs nothing until it is activated. With a next
/// key already there, returns that one.
#[utoipa::path(
    post,
    path = "/auth/saml-signing-keys/prepare",
    tag = "saml",
    responses(
        (status = 200, description = "The next key", body = SamlSigningKeyView),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn prepare_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
) -> Result<Json<SamlSigningKeyView>, ApiError> {
    authorize(&state, &user).await?;
    let (key, new) = state.saml.prepare_key(&state).await?;
    if new {
        let event = AuditEventType::SamlSigningKeyPrepared;
        audit(&state, event, &user, &ctx, &key).await;
    }
    Ok(Json(key.into()))
}

/// Sign with the prepared key `kid` from now on. The previous key signs nothing
/// more, its private half is destroyed, and its certificate stays in the
/// metadata until it is retired. A Service Provider that does not trust the new
/// certificate yet refuses sign-ins from this moment.
#[utoipa::path(
    post,
    path = "/auth/saml-signing-keys/{kid}/activate",
    tag = "saml",
    params(("kid" = String, Path, description = "The prepared key")),
    responses(
        (status = 200, description = "The key that signs; unchanged if it already did", body = SamlSigningKeyView),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "No such key, or access tokens are not configured", body = ErrorResponse),
        (status = 409, description = "The key is not a prepared one", body = ErrorResponse),
    )
)]
pub async fn activate_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(kid): Path<String>,
) -> Result<Json<SamlSigningKeyView>, ApiError> {
    authorize(&state, &user).await?;
    let outcome = state.saml.store.activate_saml_key(&kid, Utc::now()).await;
    let event = AuditEventType::SamlSigningKeyActivated;
    let refusal = "prepare a new key and activate that one";
    finish(&state, event, &user, &ctx, outcome, refusal).await
}

/// Take key `kid` out of the metadata for good: the previous key once every
/// Service Provider trusts the new one, or a prepared key that will not be
/// used. The key that signs cannot be retired.
#[utoipa::path(
    post,
    path = "/auth/saml-signing-keys/{kid}/retire",
    tag = "saml",
    params(("kid" = String, Path, description = "The key to retire")),
    responses(
        (status = 200, description = "The retired key; unchanged if it already was", body = SamlSigningKeyView),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "No such key, or access tokens are not configured", body = ErrorResponse),
        (status = 409, description = "The key is the one that signs", body = ErrorResponse),
    )
)]
pub async fn retire_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(kid): Path<String>,
) -> Result<Json<SamlSigningKeyView>, ApiError> {
    authorize(&state, &user).await?;
    let outcome = state.saml.store.retire_saml_key(&kid, Utc::now()).await;
    let event = AuditEventType::SamlSigningKeyRetired;
    let refusal = "activate another key before retiring it";
    finish(&state, event, &user, &ctx, outcome, refusal).await
}
