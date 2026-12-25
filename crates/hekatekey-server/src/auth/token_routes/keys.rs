use super::*;

// ── signing keys ─────────────────────────────────────────────────────────

pub(super) async fn require_key_admin(
    auth: &HekatekeyState,
    config: &TokenConfig,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    let operator = crate::auth::federated::is_operator(auth, user.user_id, user.session_id).await?;
    let allowed = operator
        || (user.role == Role::SuperAdmin
            && !crate::auth::federated::is_federated_session(auth, user.session_id).await?)
        || (user.role == Role::Owner && config.settings.key_admin_org == Some(user.org_id));
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "signing keys belong to the whole deployment: only platform operators and owners \
             of the organization designated as the signing-key administrator can manage them"
                .to_string(),
        ))
    }
}

/// Every signing key and its state. Never private material.
#[utoipa::path(
    get,
    path = "/auth/signing-keys",
    tag = "tokens",
    responses(
        (status = 200, description = "Keys, newest first", body = [SigningKeyView]),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
    )
)]
pub async fn list_signing_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SigningKeyView>>, ApiError> {
    let config = configured(&state).await?;
    require_key_admin(&state, &config, &user).await?;
    let keys = state
        .tokens
        .list_signing_keys()
        .await
        .map_err(|e| internal_error("listing signing keys", e))?;
    Ok(Json(keys.into_iter().map(signing_key_view).collect()))
}

/// Rotate the signing key: a new key starts signing now; the previous one
/// keeps verifying until every token it signed has expired, then leaves the
/// key set. Returns the key set after the rotation.
#[utoipa::path(
    post,
    path = "/auth/signing-keys/rotate",
    tag = "tokens",
    responses(
        (status = 200, description = "Rotated; keys, newest first", body = [SigningKeyView]),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn rotate_signing_keys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SigningKeyView>>, ApiError> {
    let config = configured(&state).await?;
    require_key_admin(&state, &config, &user).await?;
    if state.tokens.is_sealed() {
        return Err(sealed());
    }
    let service = &state.tokens;
    let rotated = service
        .rotate_signing_key(&config)
        .await
        .map_err(|e| internal_error("rotating the signing key", e))?;
    for key in &rotated {
        tracing::info!(kid = %key.kid, alg = key.alg.as_str(), actor = %format!("user:{}", user.user_id), "signing key rotated");
    }
    let keys = service
        .list_signing_keys()
        .await
        .map_err(|e| internal_error("listing signing keys", e))?;
    Ok(Json(keys.into_iter().map(signing_key_view).collect()))
}
