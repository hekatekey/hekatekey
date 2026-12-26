use super::*;

// ── signing keys ─────────────────────────────────────────────────────────

/// Who may manage the deployment's signing keys: a platform operator, or an
/// owner of the organization designated for it. Never in a federated session:
/// an organization's identity provider vouches for nobody beyond it.
pub(crate) async fn require_key_admin(
    auth: &HekatekeyState,
    config: &TokenConfig,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    let operator = crate::auth::federated::is_operator(auth, user.user_id, user.session_id).await?;
    let by_role = user.role == Role::SuperAdmin
        || (user.role == Role::Owner && config.settings.key_admin_org == Some(user.org_id));
    let allowed = operator
        || (by_role
            && !crate::auth::federated::is_federated_session(auth, user.session_id).await?);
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

#[derive(Deserialize)]
pub struct RotateKeysQuery {
    #[serde(default)]
    immediate: bool,
}

/// Rotate the signing keys. The new keys are published now and start to sign
/// at `activateAfter`, when no cached key set can lack them; until then
/// another rotation changes nothing. The previous keys keep verifying until
/// every token they signed has expired, then leave the key set. With
/// `immediate=true` the new keys sign at once, for keys that must not sign any
/// more: clients that cached the key set refuse new tokens until they fetch it
/// again. Returns the key set after the rotation.
#[utoipa::path(
    post,
    path = "/auth/signing-keys/rotate",
    tag = "tokens",
    params(("immediate" = Option<bool>, Query, description = "Sign with the new keys at once")),
    responses(
        (status = 200, description = "Rotated; keys, newest first", body = [SigningKeyView]),
        (status = 403, description = "Not a signing-key administrator", body = ErrorResponse),
        (status = 404, description = "Access tokens are not configured", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn rotate_signing_keys(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Query(query): Query<RotateKeysQuery>,
) -> Result<Json<Vec<SigningKeyView>>, ApiError> {
    let config = configured(&state).await?;
    require_key_admin(&state, &config, &user).await?;
    if state.tokens.is_sealed() {
        return Err(sealed());
    }
    let service = &state.tokens;
    let rotated = if query.immediate {
        service.replace_signing_keys(&config).await
    } else {
        service.rotate_signing_keys(&config).await
    }
    .map_err(|e| internal_error("rotating the signing keys", e))?;
    for key in &rotated {
        tracing::info!(kid = %key.kid, alg = key.alg.as_str(), state = key.state.as_str(), actor = %format!("user:{}", user.user_id), "signing key rotated");
    }
    let kids: Vec<&str> = rotated.iter().map(|key| key.kid.as_str()).collect();
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::SigningKeysRotated,
        None,
        None,
        serde_json::json!({
            "use": "tokens",
            "kids": kids,
            "immediate": query.immediate,
        }),
    )
    .await;
    let keys = service
        .list_signing_keys()
        .await
        .map_err(|e| internal_error("listing signing keys", e))?;
    Ok(Json(keys.into_iter().map(signing_key_view).collect()))
}
