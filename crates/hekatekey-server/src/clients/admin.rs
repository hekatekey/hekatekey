//! The administrators' client API, under `/admin/organizations/{org_id}`:
//! owners and admins of the organization (signed in to it) and platform
//! operators (any organization). Anyone else gets a 404 for an
//! organization outside their session, a 403 inside it — the same rule as
//! the member directory.
//!
//! - `GET|POST /clients` — list, create (the secret, if any, is shown once);
//! - `GET|PUT|DELETE /clients/{client_id}` — read, replace the metadata,
//!   delete;
//! - `POST /clients/{client_id}/rotate-secret` — a new secret, shown once;
//!   the old one stops working at once;
//! - `GET|POST /initial-access-tokens`, `DELETE /initial-access-tokens/{token_id}`
//!   — the tokens that authorize `POST /oauth/register` into this
//!   organization (shown once).
//!
//! Metadata is validated exactly like a dynamic registration. Creation,
//! update, deletion and secret rotation are audit events of the
//! organization.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::admin::{authorize_admin_read, effective_admin_role};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, BROKER, REALM_MANAGEMENT,
};
use hekatekey_identity::oauth_client::{
    generate_client_id, ClientSource, NewOAuthClient, OAuthClient, TokenEndpointAuthMethod,
};
use hekatekey_identity::storage::InitialAccessToken;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use super::administrator_policy;
use super::registration::{
    audit, check_resource_server, issue_secret, prepare_metadata, reconcile_secret, update_failed,
    Reply,
};
use crate::auth::login_hardening::{record_action, ClientContext};
use crate::auth::CurrentUser;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

/// A client as administrators see it — never its secret (except once, in
/// `clientSecret`, when one is issued).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OAuthClientView {
    pub client_id: String,
    pub organization_id: Option<Uuid>,
    /// `admin` or `dynamic`.
    pub source: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub has_secret: bool,
    pub secret_expires_at: Option<DateTime<Utc>>,
    /// Present once: at creation, rotation, or when a metadata change
    /// needed a new secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// The registered metadata (RFC 7591 names).
    #[schema(value_type = Object)]
    pub metadata: Map<String, Value>,
}

fn view(client: OAuthClient, secret: Option<String>) -> OAuthClientView {
    OAuthClientView {
        metadata: client.metadata.to_public_json(),
        client_id: client.client_id,
        organization_id: client.org_id,
        source: match client.source {
            ClientSource::Admin => "admin",
            ClientSource::Dynamic => "dynamic",
            ClientSource::MetadataDocument => "metadata_document",
        }
        .to_string(),
        created_at: client.created_at,
        updated_at: client.updated_at,
        last_used_at: client.last_used_at,
        has_secret: client.has_secret,
        secret_expires_at: client.secret_expires_at,
        client_secret: secret,
    }
}

/// An initial access token as listed (never the token).
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InitialAccessTokenView {
    pub token_id: Uuid,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<i32>,
    pub uses: i32,
    pub revoked_at: Option<DateTime<Utc>>,
    /// The token itself: only in the response that created it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

fn token_view(token: InitialAccessToken, plaintext: Option<String>) -> InitialAccessTokenView {
    InitialAccessTokenView {
        token_id: token.token_id,
        created_by: token.created_by,
        created_at: token.created_at,
        expires_at: token.expires_at,
        max_uses: token.max_uses,
        uses: token.uses,
        revoked_at: token.revoked_at,
        token: plaintext,
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewInitialAccessToken {
    /// Lifetime (60 to 31536000 seconds). Default: the
    /// `clients.registration.initialAccessTokenTtlSeconds` setting.
    pub expires_in_seconds: Option<i64>,
    /// How many registrations it authorizes. Default: unlimited until it
    /// expires.
    pub max_uses: Option<i32>,
}

// ── authorization ────────────────────────────────────────────────────────

async fn require_client_admin(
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
        Ok(_) => Ok(()),
        Err(hekatekey_identity::admin::AdminDenied::OutsideOrganization) => {
            Err(ApiError::new(StatusCode::NOT_FOUND, "no such organization"))
        }
        Err(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins manage the organization's clients",
        )),
    }
}

fn client_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "no such client")
}

async fn load(
    state: &HekatekeyState,
    org_id: Uuid,
    client_id: &str,
) -> Result<OAuthClient, ApiError> {
    state
        .oauth
        .store
        .get_in_org(org_id, client_id)
        .await
        .map_err(|e| {
            if e.is_not_found() {
                client_not_found()
            } else {
                internal_error("loading a client", e)
            }
        })
}

/// [`load`] to change it: not one of the realm's built-in clients, which
/// only hold roles.
async fn load_to_change(
    state: &HekatekeyState,
    org_id: Uuid,
    client_id: &str,
) -> Result<OAuthClient, ApiError> {
    let built_in = [
        (REALM_MANAGEMENT, realm_management_client_id(org_id)),
        (BROKER, broker_client_id(org_id)),
    ];
    if let Some((name, _)) = built_in.iter().find(|(_, id)| id == client_id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("{name} is built in and cannot be changed"),
        ));
    }
    load(state, org_id, client_id).await
}

/// Either an `ApiError` or a registration-style error response.
pub enum AdminError {
    Api(ApiError),
    Response(Reply),
}

impl From<ApiError> for AdminError {
    fn from(e: ApiError) -> Self {
        AdminError::Api(e)
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        match self {
            AdminError::Api(e) => e.into_response(),
            AdminError::Response(r) => r.into_response(),
        }
    }
}

fn body_object(body: Value) -> Result<Map<String, Value>, AdminError> {
    match body {
        Value::Object(map) => Ok(map),
        _ => Err(AdminError::Api(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the body must be a JSON object of client metadata",
        ))),
    }
}

// ── clients ──────────────────────────────────────────────────────────────

/// The organization's OAuth clients.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/clients",
    tag = "clients",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "Clients, oldest first", body = [OAuthClientView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn list_clients(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<OAuthClientView>>, ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    let clients = state
        .oauth
        .store
        .list(org_id)
        .await
        .map_err(|e| internal_error("listing clients", e))?;
    Ok(Json(clients.into_iter().map(|c| view(c, None)).collect()))
}

/// Create a client from its metadata (RFC 7591 names). A secret, when the
/// authentication method needs one, is in the response and never again.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/clients",
    tag = "clients",
    params(("org_id" = Uuid, Path, description = "The organization")),
    request_body(content = Object, description = "Client metadata (RFC 7591 §2, OpenID Connect Registration §2)"),
    responses(
        (status = 201, description = "Created", body = OAuthClientView),
        (status = 400, description = "Invalid metadata (RFC 7591 error codes)", body = super::registration::RegistrationErrorBody),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
        (status = 503, description = "Sealed: a client_secret_jwt secret cannot be sealed", body = ErrorResponse),
    )
)]
pub async fn create_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path(org_id): Path<Uuid>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<OAuthClientView>), AdminError> {
    require_client_admin(&state, &user, org_id).await?;
    let body = body_object(body)?;
    if body.contains_key("secret_rotated_hash") {
        return Err(AdminError::Api(ApiError::new(
            StatusCode::BAD_REQUEST,
            "secret_rotated_hash is managed by the server and must not be sent",
        )));
    }
    let settings = state.org_settings(org_id).await?;
    let metadata = prepare_metadata(&state, &settings, &administrator_policy(&settings), &body)
        .await
        .map_err(AdminError::Response)?;
    let client_id = generate_client_id();
    let secret = if metadata.auth_method().uses_secret() {
        let seal = metadata.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt;
        Some(
            issue_secret(&state, &client_id, seal, settings.clients.secret_ttl)
                .await
                .map_err(AdminError::Response)?,
        )
    } else {
        None
    };
    let client = state
        .oauth
        .store
        .create(NewOAuthClient {
            client_id,
            org_id,
            metadata,
            source: ClientSource::Admin,
            secret_hash: secret.as_ref().map(|s| s.hash.clone()),
            sealed_secret: secret.as_ref().and_then(|s| s.sealed.clone()),
            secret_expires_at: secret.as_ref().and_then(|s| s.expires_at),
            registration_token_hash: None,
            created_by: Some(user.user_id),
        })
        .await
        .map_err(|e| internal_error("creating a client", e))?;
    audit(
        &state,
        AuditEventType::ClientCreated,
        Some(org_id),
        Some(user.user_id),
        &context,
        &client.client_id,
        "admin",
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(view(client, secret.map(|s| s.plaintext))),
    ))
}

/// One client.
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/clients/{client_id}",
    tag = "clients",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("client_id" = String, Path, description = "The client"),
    ),
    responses(
        (status = 200, description = "The client", body = OAuthClientView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or client", body = ErrorResponse),
    )
)]
pub async fn get_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path((org_id, client_id)): Path<(Uuid, String)>,
) -> Result<Json<OAuthClientView>, ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    Ok(Json(view(load(&state, org_id, &client_id).await?, None)))
}

/// Replace a client's metadata (validated like a registration; omitted
/// fields take their defaults). A change of authentication method issues
/// or removes the secret; a new secret is in the response.
#[utoipa::path(
    put,
    path = "/admin/organizations/{org_id}/clients/{client_id}",
    tag = "clients",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("client_id" = String, Path, description = "The client"),
    ),
    request_body(content = Object, description = "The complete client metadata"),
    responses(
        (status = 200, description = "Updated", body = OAuthClientView),
        (status = 400, description = "Invalid metadata", body = super::registration::RegistrationErrorBody),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or client", body = ErrorResponse),
    )
)]
pub async fn update_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path((org_id, client_id)): Path<(Uuid, String)>,
    Json(body): Json<Value>,
) -> Result<Json<OAuthClientView>, AdminError> {
    require_client_admin(&state, &user, org_id).await?;
    let client = load_to_change(&state, org_id, &client_id).await?;
    if state
        .agents
        .find_by_client(&client.client_id)
        .await
        .map_err(|e| internal_error("looking up the client's agent", e))?
        .is_some()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this client belongs to an AI agent; manage it through the agent routes",
        )
        .into());
    }
    let body = body_object(body)?;
    if body.contains_key("secret_rotated_hash") {
        return Err(AdminError::Api(ApiError::new(
            StatusCode::BAD_REQUEST,
            "secret_rotated_hash is managed by the server and must not be sent",
        )));
    }
    let settings = state.org_settings(org_id).await?;
    let mut metadata = prepare_metadata(&state, &settings, &administrator_policy(&settings), &body)
        .await
        .map_err(AdminError::Response)?;
    metadata.secret_rotated_hash = client.metadata.secret_rotated_hash.clone();
    metadata.secret_rotated_creation_time = client.metadata.secret_rotated_creation_time;
    metadata.secret_rotated_expiration_time = client.metadata.secret_rotated_expiration_time;
    check_resource_server(&state, &client.client_id, &metadata)
        .await
        .map_err(AdminError::Response)?;
    let secret = reconcile_secret(&state, &client, &metadata, settings.clients.secret_ttl)
        .await
        .map_err(AdminError::Response)?;
    let updated = state
        .oauth
        .store
        .update_metadata(&client.client_id, &metadata)
        .await
        .map_err(|e| AdminError::Response(update_failed(e)))?;
    audit(
        &state,
        AuditEventType::ClientUpdated,
        Some(org_id),
        Some(user.user_id),
        &context,
        &updated.client_id,
        "admin",
    )
    .await;
    Ok(Json(view(updated, secret)))
}

/// Delete a client: its id, secret and registration access token stop
/// working, and so do its client-credentials access tokens.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/clients/{client_id}",
    tag = "clients",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("client_id" = String, Path, description = "The client"),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or client", body = ErrorResponse),
    )
)]
pub async fn delete_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path((org_id, client_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    let client = load_to_change(&state, org_id, &client_id).await?;
    // Deleting an agent's client deletes the agent: its receivers hear of it.
    let agent = {
        state
            .agents
            .find_by_client(&client.client_id)
            .await
            .map_err(|e| internal_error("looking up the client's agent", e))?
    };
    state
        .oauth
        .store
        .delete(&client.client_id)
        .await
        .map_err(|e| internal_error("deleting a client", e))?;
    state.oauth.verified_secrets.remove(&client.client_id);
    crate::oauth::resources::forget_client(&state, &client.client_id).await;
    if let Some(agent) = agent {
        crate::ssf::events::agent_stopped(
            &state,
            agent.agent_id,
            agent.org_id,
            true,
            hekatekey_identity::security_event::InitiatingEntity::Admin,
            "The agent's client was deleted",
        )
        .await;
    }
    audit(
        &state,
        AuditEventType::ClientDeleted,
        Some(org_id),
        Some(user.user_id),
        &context,
        &client.client_id,
        "admin",
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Replace a client's secret. The new one is in the response and never
/// again; the old one stops working at once.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/clients/{client_id}/rotate-secret",
    tag = "clients",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("client_id" = String, Path, description = "The client"),
    ),
    responses(
        (status = 200, description = "Rotated", body = OAuthClientView),
        (status = 400, description = "The client does not authenticate with a secret", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or client", body = ErrorResponse),
        (status = 503, description = "Sealed", body = ErrorResponse),
    )
)]
pub async fn rotate_client_secret(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    context: ClientContext,
    Path((org_id, client_id)): Path<(Uuid, String)>,
) -> Result<Json<OAuthClientView>, AdminError> {
    require_client_admin(&state, &user, org_id).await?;
    let client = load_to_change(&state, org_id, &client_id).await?;
    if state
        .agents
        .find_by_client(&client.client_id)
        .await
        .map_err(|e| internal_error("looking up the client's agent", e))?
        .is_some()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this client belongs to an AI agent; manage its keys through the agent routes",
        )
        .into());
    }
    if !client.auth_method().uses_secret() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this client does not authenticate with a secret",
        )
        .into());
    }
    let settings = state.org_settings(org_id).await?;
    let seal = client.source == ClientSource::Dynamic
        || client.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt;
    let secret = issue_secret(&state, &client.client_id, seal, settings.clients.secret_ttl)
        .await
        .map_err(AdminError::Response)?;
    state
        .oauth
        .store
        .set_secret(
            &client.client_id,
            Some((&secret.hash, secret.sealed.as_ref())),
            secret.expires_at,
        )
        .await
        .map_err(|e| internal_error("rotating a client secret", e))?;
    state.oauth.verified_secrets.remove(&client.client_id);
    audit(
        &state,
        AuditEventType::ClientSecretRotated,
        Some(org_id),
        Some(user.user_id),
        &context,
        &client.client_id,
        "admin",
    )
    .await;
    let rotated = load(&state, org_id, &client_id).await?;
    Ok(Json(view(rotated, Some(secret.plaintext))))
}

// ── initial access tokens ────────────────────────────────────────────────

/// The organization's initial access tokens (never the tokens).
#[utoipa::path(
    get,
    path = "/admin/organizations/{org_id}/initial-access-tokens",
    tag = "clients",
    params(("org_id" = Uuid, Path, description = "The organization")),
    responses(
        (status = 200, description = "Tokens, newest first", body = [InitialAccessTokenView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn list_initial_access_tokens(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<InitialAccessTokenView>>, ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    let tokens = state
        .oauth
        .initial_tokens
        .list(org_id)
        .await
        .map_err(|e| internal_error("listing initial access tokens", e))?;
    Ok(Json(
        tokens.into_iter().map(|t| token_view(t, None)).collect(),
    ))
}

/// Mint an initial access token authorizing `POST /oauth/register` into
/// this organization. The token is in the response and never again.
#[utoipa::path(
    post,
    path = "/admin/organizations/{org_id}/initial-access-tokens",
    tag = "clients",
    params(("org_id" = Uuid, Path, description = "The organization")),
    request_body = NewInitialAccessToken,
    responses(
        (status = 201, description = "Minted", body = InitialAccessTokenView),
        (status = 400, description = "Invalid lifetime or use count", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization", body = ErrorResponse),
    )
)]
pub async fn create_initial_access_token(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(org_id): Path<Uuid>,
    Json(body): Json<NewInitialAccessToken>,
) -> Result<(StatusCode, Json<InitialAccessTokenView>), ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    let settings = state.org_settings(org_id).await?;
    let ttl = match body.expires_in_seconds {
        Some(seconds) if (60..=31_536_000).contains(&seconds) => Duration::seconds(seconds),
        Some(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "expiresInSeconds must be between 60 and 31536000",
            ))
        }
        None => settings.clients.initial_access_token_ttl,
    };
    if body.max_uses.is_some_and(|uses| uses < 1) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "maxUses must be at least 1",
        ));
    }
    let token = format!(
        "wsi_{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            super::random_bytes(32)
        )
    );
    let stored = state
        .oauth
        .initial_tokens
        .create(
            org_id,
            &super::token_hash(&token),
            Utc::now() + ttl,
            body.max_uses,
            Some(user.user_id),
        )
        .await
        .map_err(|e| internal_error("minting an initial access token", e))?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::InitialAccessTokenCreated,
        Some(org_id),
        None,
        serde_json::json!({ "credentialId": stored.token_id }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(token_view(stored, Some(token)))))
}

/// Revoke an initial access token.
#[utoipa::path(
    delete,
    path = "/admin/organizations/{org_id}/initial-access-tokens/{token_id}",
    tag = "clients",
    params(
        ("org_id" = Uuid, Path, description = "The organization"),
        ("token_id" = Uuid, Path, description = "The token"),
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No such organization or token", body = ErrorResponse),
    )
)]
pub async fn revoke_initial_access_token(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path((org_id, token_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    require_client_admin(&state, &user, org_id).await?;
    let revoked = state
        .oauth
        .initial_tokens
        .revoke(org_id, token_id)
        .await
        .map_err(|e| internal_error("revoking an initial access token", e))?;
    if revoked {
        record_action(
            &state,
            &client,
            &user,
            AuditEventType::InitialAccessTokenRevoked,
            Some(org_id),
            None,
            serde_json::json!({ "credentialId": token_id }),
        )
        .await;
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(StatusCode::NOT_FOUND, "no such token"))
    }
}
