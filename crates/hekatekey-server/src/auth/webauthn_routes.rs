//! WebAuthn / Passkeys (FIDO2) HTTP API: passkey management for signed-in
//! accounts and passwordless passkey sign-in.
//!
//! **Account management** (requires an authenticated user session or bearer
//! token):
//! - `POST /auth/passkeys/register/start` — create a single-use registration
//!   challenge and W3C `PublicKeyCredentialCreationOptions` JSON.
//! - `POST /auth/passkeys/register/finish` — consume the challenge, verify the
//!   attestation & COSE public key, and store the passkey.
//! - `GET /auth/passkeys` — list the signed-in account's registered passkeys.
//! - `DELETE /auth/passkeys/{id}` — remove one passkey belonging to the
//!   signed-in account.
//!
//! **Passwordless sign-in** (public, same-origin & rate-limited):
//! - `POST /auth/passkeys/login/start` — create a single-use authentication
//!   challenge and W3C `PublicKeyCredentialRequestOptions` JSON. It names
//!   no credential: the authenticator offers the discoverable ones.
//! - `POST /auth/passkeys/login/finish` — atomically consume the challenge,
//!   verify the assertion signature and monotonic `signCount`, enforce account
//!   lockout & disabled-account checks, record elevated `amr`/`acr` (`hwk`,
//!   `user`, `mfa` → `urn:hekatekey:acr:2fa` when UV succeeded), log audit &
//!   CAEP events, and set the standard `HttpOnly; SameSite=Lax` session cookie.

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::oidc::{acr_for, amr_for_passkey};
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::webauthn::{
    build_authentication_options, build_registration_options, generate_challenge, is_handle_of,
    normalize_label, parse_client_data_json, verify_authentication, verify_registration,
    AuthenticationResponse, NewWebAuthnCredential, RegistrationResponse, RelyingParty,
    WebAuthnChallenge, WebAuthnChallengeKind, WebAuthnCredential, WebAuthnError,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use hekatekey_identity::lockout::FailedFactor;

use super::evidence::{self, Evidence};
use super::login_hardening::{
    enforce_rate_limit, is_account_locked, is_locked_at, record, record_credential_failure,
    record_sign_in, turn, ClientContext,
};
use super::routes::{
    active_organizations, me_response, require_same_origin, start_session, MeResponse, SignedIn,
};
use super::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

// ── wire types ───────────────────────────────────────────────────────────

#[derive(Deserialize, Default, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct PasskeyRegisterStartRequest {
    /// Request a discoverable (resident) credential from the authenticator.
    /// Defaults to `true`, as Keycloak's passwordless policy: only such a
    /// passkey can sign in. `false` asks for `residentKey: "preferred"`.
    pub require_resident_key: Option<bool>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegisterStartResponse {
    /// Server-side challenge identifier to echo back to `/register/finish`.
    pub challenge_id: Uuid,
    pub expires_at: DateTime<Utc>,
    /// W3C `PublicKeyCredentialCreationOptions` JSON.
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegisterFinishRequest {
    /// Challenge identifier returned by `/auth/passkeys/register/start`.
    /// Optional: if omitted, matched by the challenge inside `clientDataJSON`.
    pub challenge_id: Option<Uuid>,
    /// Human-friendly passkey label (e.g. `"MacBook Touch ID"`).
    pub label: Option<String>,
    /// Optional base64url credential ID (if supplied, verified against `authData`).
    pub id: Option<String>,
    /// Base64url-encoded `response.clientDataJSON`.
    #[serde(alias = "clientDataJSON")]
    pub client_data_json: String,
    /// Base64url-encoded `response.attestationObject`.
    pub attestation_object: String,
    /// Optional authenticator transports (`internal`, `hybrid`, `usb`, `nfc`, `ble`, `smart-card`).
    #[serde(default)]
    pub transports: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyView {
    pub id: Uuid,
    /// Base64url-encoded authenticator credential ID.
    pub credential_id: String,
    /// COSE algorithm name (`ES256`, `EdDSA`, `RS256`).
    pub algorithm: String,
    pub label: String,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyListResponse {
    pub passkeys: Vec<PasskeyView>,
}

#[derive(Deserialize, Default, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct PasskeyLoginStartRequest {
    /// Sign in to this organization when the user belongs to it; otherwise
    /// the first active organization.
    pub organization_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyLoginStartResponse {
    /// Server-side challenge identifier to echo back to `/login/finish`.
    pub challenge_id: Uuid,
    pub expires_at: DateTime<Utc>,
    /// W3C `PublicKeyCredentialRequestOptions` JSON.
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyLoginFinishRequest {
    /// Challenge identifier returned by `/auth/passkeys/login/start`.
    /// Optional: if omitted, matched by the challenge inside `clientDataJSON`.
    pub challenge_id: Option<Uuid>,
    /// Base64url-encoded credential ID.
    pub id: String,
    /// Base64url-encoded `response.clientDataJSON`.
    #[serde(alias = "clientDataJSON")]
    pub client_data_json: String,
    /// Base64url-encoded `response.authenticatorData`.
    pub authenticator_data: String,
    /// Base64url-encoded assertion signature.
    pub signature: String,
    /// Optional base64url-encoded `response.userHandle`.
    pub user_handle: Option<String>,
    /// Optional target organization override.
    pub organization_id: Option<Uuid>,
}

// ── helpers ──────────────────────────────────────────────────────────────

fn passkey_view(cred: &WebAuthnCredential) -> PasskeyView {
    PasskeyView {
        id: cred.id,
        credential_id: URL_SAFE_NO_PAD.encode(&cred.credential_id),
        algorithm: cred.algorithm.as_str().to_string(),
        label: cred.label.clone(),
        transports: cred.transports.clone(),
        backup_eligible: cred.backup_eligible,
        backup_state: cred.backup_state,
        created_at: cred.created_at,
        last_used_at: cred.last_used_at,
    }
}

pub(crate) async fn resolve_relying_party(
    state: &HekatekeyState,
) -> Result<(RelyingParty, crate::settings::WebAuthnConfig), ApiError> {
    let settings = state.global_settings().await?;
    let rp = settings
        .relying_party()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok((rp, settings.webauthn.clone()))
}

pub(crate) async fn consume_ceremony_challenge(
    state: &HekatekeyState,
    challenge_id: Option<Uuid>,
    client_data_json: &str,
    kind: WebAuthnChallengeKind,
) -> Result<Option<WebAuthnChallenge>, ApiError> {
    let now = Utc::now();
    if let Some(id) = challenge_id {
        state
            .storage
            .webauthn
            .consume_challenge(id, kind, now)
            .await
            .map_err(|e| internal_error("consuming a WebAuthn challenge", e))
    } else {
        let Ok((_, client_data)) = parse_client_data_json(client_data_json) else {
            return Ok(None);
        };
        state
            .storage
            .webauthn
            .consume_challenge_by_value(&client_data.challenge, kind, now)
            .await
            .map_err(|e| internal_error("consuming a WebAuthn challenge", e))
    }
}

fn fido_credential_type(transports: &[String]) -> CredentialType {
    if transports.iter().any(|t| t == "internal") {
        CredentialType::Fido2Platform
    } else {
        CredentialType::Fido2Roaming
    }
}

fn unauthorized(msg: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, msg.to_string())
}

// ── authenticated management endpoints ───────────────────────────────────

/// How old a sign-in may be to change the account's passkeys: the age
/// Keycloak allows for `kc_action`.
const RECENT_SIGN_IN_SECONDS: i64 = crate::ui::required_action::KC_ACTION_MAX_AGE;

/// A passkey signs in on its own, so a session cookie is not enough to add or
/// remove one: the user must have signed in directly, a short while ago.
async fn require_recent_sign_in(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    super::federated::require_direct_sign_in(state, user).await?;
    let recent = state
        .provider
        .oidc
        .session_authentication(user.session_id)
        .await
        .map_err(|e| internal_error("reading the session's authentication", e))?
        .is_some_and(|authentication| {
            authentication.auth_time + chrono::Duration::seconds(RECENT_SIGN_IN_SECONDS)
                >= chrono::Utc::now()
        });
    if !recent {
        return Err(sign_in_again());
    }
    require_lasting_sign_in(state, user).await
}

/// And nothing may have ended the account's sign-ins since.
async fn require_lasting_sign_in(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    let evidence =
        Evidence::by_session(state, user.user_id, user.session_id, Some(user.org_id)).await?;
    evidence.map(|_| ()).ok_or_else(sign_in_again)
}

fn sign_in_again() -> ApiError {
    ApiError::sign_in_again("sign in again to change your passkeys")
}

/// Maximum passkeys allowed per account.
const MAX_PASSKEYS_PER_ACCOUNT: usize = 32;

/// Start registering a new passkey for the signed-in account.
#[utoipa::path(
    post,
    path = "/auth/passkeys/register/start",
    tag = "auth",
    request_body = PasskeyRegisterStartRequest,
    responses(
        (status = 200, description = "Registration challenge and PublicKeyCredentialCreationOptions", body = PasskeyRegisterStartResponse),
        (status = 400, description = "WebAuthn relying party is not configured", body = ErrorResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
        (status = 403, description = "Not a direct sign-in, or with the code `sign_in_again` not a recent one", body = ErrorResponse),
    )
)]
pub async fn register_passkey_start(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Json(body): Json<PasskeyRegisterStartRequest>,
) -> Result<Json<PasskeyRegisterStartResponse>, ApiError> {
    require_recent_sign_in(&state, &user).await?;
    let (rp, cfg) = resolve_relying_party(&state).await?;
    let account = state
        .orgs
        .get_user(user.user_id)
        .await
        .map_err(|e| internal_error("loading the user", e))?;
    let existing = state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
        .map_err(|e| internal_error("listing existing passkeys", e))?;
    if existing.len() >= MAX_PASSKEYS_PER_ACCOUNT {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("an account may register at most {MAX_PASSKEYS_PER_ACCOUNT} passkeys"),
        ));
    }

    let challenge_val = generate_challenge();
    let stored = state
        .storage
        .webauthn
        .create_challenge(
            &challenge_val,
            WebAuthnChallengeKind::Registration,
            Some(user.user_id),
            Some(user.org_id),
            cfg.require_user_verification,
            cfg.challenge_ttl,
        )
        .await
        .map_err(|e| internal_error("creating a WebAuthn registration challenge", e))?;

    let label = super::sign_in_name::label(&state, user.org_id, &account).await?;
    let options = build_registration_options(
        &rp,
        user.user_id,
        &label,
        account.display_name.as_deref(),
        &stored.challenge,
        &existing,
        cfg.require_user_verification,
        body.require_resident_key.unwrap_or(true),
        cfg.challenge_ttl,
    );
    let options_value = serde_json::to_value(&options)
        .map_err(|e| internal_error("serializing WebAuthn registration options", e))?;

    Ok(Json(PasskeyRegisterStartResponse {
        challenge_id: stored.id,
        expires_at: stored.expires_at,
        options: options_value,
    }))
}

/// Complete passkey registration by verifying the authenticator attestation.
#[utoipa::path(
    post,
    path = "/auth/passkeys/register/finish",
    tag = "auth",
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 201, description = "Passkey registered", body = PasskeyView),
        (status = 400, description = "Invalid attestation, duplicate credential, or expired challenge", body = ErrorResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
        (status = 403, description = "Not a direct sign-in, or with the code `sign_in_again` its sign-ins were ended", body = ErrorResponse),
    )
)]
pub async fn register_passkey_finish(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<PasskeyRegisterFinishRequest>,
) -> Result<(StatusCode, Json<PasskeyView>), ApiError> {
    super::federated::require_direct_sign_in(&state, &user).await?;
    require_lasting_sign_in(&state, &user).await?;
    let (rp, _cfg) = resolve_relying_party(&state).await?;
    let label = normalize_label(body.label.as_deref())
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let existing = state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
        .map_err(|e| internal_error("listing existing passkeys", e))?;
    if existing.len() >= MAX_PASSKEYS_PER_ACCOUNT {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("an account may register at most {MAX_PASSKEYS_PER_ACCOUNT} passkeys"),
        ));
    }

    let Some(challenge) = consume_ceremony_challenge(
        &state,
        body.challenge_id,
        &body.client_data_json,
        WebAuthnChallengeKind::Registration,
    )
    .await?
    else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "registration challenge is unknown, expired, or already used".to_string(),
        ));
    };

    if challenge.account_id != Some(user.user_id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "registration challenge does not belong to this account".to_string(),
        ));
    }

    let verified = verify_registration(
        &rp,
        &challenge.challenge,
        challenge.require_user_verification,
        &RegistrationResponse {
            id: body.id,
            client_data_json: body.client_data_json,
            attestation_object: body.attestation_object,
            transports: body.transports,
        },
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;

    let stored = state
        .storage
        .webauthn
        .create_credential(NewWebAuthnCredential {
            account_id: user.user_id,
            credential_id: verified.credential_id,
            public_key_cose: verified.public_key_cose,
            algorithm: verified.algorithm,
            sign_count: verified.sign_count,
            transports: verified.transports.clone(),
            label,
            passwordless: true,
            backup_eligible: verified.backup_eligible,
            backup_state: verified.backup_state,
        })
        .await
        .map_err(|e| match e.status_code() {
            400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
            _ => internal_error("storing a WebAuthn passkey", e),
        })?;

    record(
        &state,
        client
            .event(AuditEventType::PasskeyRegistered)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({
                "credentialId": stored.id,
                "algorithm": stored.algorithm.as_str(),
                "backupEligible": stored.backup_eligible,
                "backupState": stored.backup_state,
            })),
    )
    .await;

    crate::ssf::events::credential_changed(
        &state,
        user.user_id,
        fido_credential_type(&stored.transports),
        CredentialChangeType::Create,
        InitiatingEntity::User,
        "A WebAuthn passkey was registered",
    )
    .await;

    Ok((StatusCode::CREATED, Json(passkey_view(&stored))))
}

/// List all passkeys registered on the signed-in account.
#[utoipa::path(
    get,
    path = "/auth/passkeys",
    tag = "auth",
    responses(
        (status = 200, description = "Registered passkeys", body = PasskeyListResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
    )
)]
pub async fn list_passkeys(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<PasskeyListResponse>, ApiError> {
    let credentials = state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
        .map_err(|e| internal_error("listing passkeys", e))?;
    Ok(Json(PasskeyListResponse {
        passkeys: credentials.iter().map(passkey_view).collect(),
    }))
}

/// Delete a passkey belonging to the signed-in account.
#[utoipa::path(
    delete,
    path = "/auth/passkeys/{id}",
    tag = "auth",
    params(("id" = Uuid, Path, description = "Passkey identifier")),
    responses(
        (status = 204, description = "Passkey deleted"),
        (status = 401, description = "Not signed in", body = ErrorResponse),
        (status = 403, description = "Not a direct sign-in, or with the code `sign_in_again` not a recent one", body = ErrorResponse),
        (status = 404, description = "No such passkey on this account", body = ErrorResponse),
    )
)]
pub async fn delete_passkey(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_recent_sign_in(&state, &user).await?;
    let existing = state
        .storage
        .webauthn
        .get_credential_by_id(id)
        .await
        .map_err(|e| internal_error("reading a passkey", e))?;
    let deleted = state
        .storage
        .webauthn
        .delete_credential(user.user_id, id)
        .await
        .map_err(|e| internal_error("deleting a passkey", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no such passkey".to_string(),
        ));
    }

    record(
        &state,
        client
            .event(AuditEventType::PasskeyDeleted)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "credentialId": id })),
    )
    .await;

    let cred_type = existing
        .as_ref()
        .map(|c| fido_credential_type(&c.transports))
        .unwrap_or(CredentialType::Fido2Platform);
    crate::ssf::events::credential_changed(
        &state,
        user.user_id,
        cred_type,
        CredentialChangeType::Delete,
        InitiatingEntity::User,
        "A WebAuthn passkey was removed",
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ── passwordless / passkey sign-in ───────────────────────────────────────

/// Start a passwordless passkey sign-in ceremony. Nobody is identified yet, so
/// the answer is the same for everyone and lists no credential, as in Keycloak
/// (`WebAuthnAuthenticator.java:125`).
#[utoipa::path(
    post,
    path = "/auth/passkeys/login/start",
    security(()),
    tag = "auth",
    request_body = PasskeyLoginStartRequest,
    responses(
        (status = 200, description = "Authentication challenge and PublicKeyCredentialRequestOptions", body = PasskeyLoginStartResponse),
        (status = 400, description = "WebAuthn relying party is not configured", body = ErrorResponse),
        (status = 403, description = "Cross-site request refused", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
        (status = 503, description = "Rate limiter unavailable", body = ErrorResponse),
    )
)]
pub async fn login_passkey_start(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<PasskeyLoginStartRequest>,
) -> Result<Response, ApiError> {
    require_same_origin(&headers)?;
    if let Some(refused) = enforce_rate_limit(&state, "passkey_login", &client).await {
        return Ok(refused);
    }
    let (rp, cfg) = resolve_relying_party(&state).await?;

    let challenge_val = generate_challenge();
    let stored = state
        .storage
        .webauthn
        .create_challenge(
            &challenge_val,
            WebAuthnChallengeKind::Authentication,
            None,
            body.organization_id,
            cfg.require_user_verification,
            cfg.challenge_ttl,
        )
        .await
        .map_err(|e| internal_error("creating a WebAuthn login challenge", e))?;

    let options = build_authentication_options(
        &rp,
        &stored.challenge,
        &[],
        cfg.require_user_verification,
        cfg.challenge_ttl,
    );
    let options_value = serde_json::to_value(&options)
        .map_err(|e| internal_error("serializing WebAuthn login options", e))?;

    Ok(Json(PasskeyLoginStartResponse {
        challenge_id: stored.id,
        expires_at: stored.expires_at,
        options: options_value,
    })
    .into_response())
}

/// Complete a passwordless passkey sign-in and issue a session cookie.
#[utoipa::path(
    post,
    path = "/auth/passkeys/login/finish",
    security(()),
    tag = "auth",
    request_body = PasskeyLoginFinishRequest,
    responses(
        (status = 200, description = "Signed in with passkey", body = MeResponse),
        (status = 401, description = "Invalid assertion, unknown/replayed challenge, locked account, or clone detected", body = ErrorResponse),
        (status = 403, description = "Cross-site request, disabled account, or account has no active organization; with the code `sign_in_again` the sign-in was ended while it was made", body = ErrorResponse),
        (status = 429, description = "Too many requests from this address", body = ErrorResponse),
        (status = 503, description = "Rate limiter unavailable", body = ErrorResponse),
    )
)]
pub async fn login_passkey_finish(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<PasskeyLoginFinishRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_same_origin(&headers)?;
    if let Some(refused) = enforce_rate_limit(auth, "passkey_login", &client).await {
        return Ok(refused);
    }
    let (rp, _cfg) = resolve_relying_party(auth).await?;

    let Some(challenge) = consume_ceremony_challenge(
        auth,
        body.challenge_id,
        &body.client_data_json,
        WebAuthnChallengeKind::Authentication,
    )
    .await?
    else {
        return Err(unauthorized(
            "passkey sign-in challenge is invalid or expired",
        ));
    };

    let Ok(raw_cred_id) = URL_SAFE_NO_PAD.decode(body.id.trim()) else {
        return Err(unauthorized("invalid passkey assertion"));
    };
    // Before the passkey is looked up: it may be removed meanwhile.
    let began_at = evidence::begin(auth).await?;
    let Some(credential) = auth
        .storage
        .webauthn
        .get_credential_by_credential_id(&raw_cred_id)
        .await
        .map_err(|e| internal_error("looking up a passkey", e))?
    else {
        return Err(unauthorized("invalid passkey assertion"));
    };

    if !credential.passwordless {
        return Err(unauthorized("invalid passkey assertion"));
    }

    if let Some(expected_account) = challenge.account_id {
        if credential.account_id != expected_account {
            return Err(unauthorized("invalid passkey assertion"));
        }
    }
    if let Some(handle_b64) = body.user_handle.as_deref().filter(|s| !s.trim().is_empty()) {
        let Ok(handle_bytes) = URL_SAFE_NO_PAD.decode(handle_b64.trim()) else {
            return Err(unauthorized("invalid passkey assertion"));
        };
        if !is_handle_of(&handle_bytes, credential.account_id) {
            return Err(unauthorized("invalid passkey assertion"));
        }
    }

    let user_id = credential.account_id;
    let wanted_org = body.organization_id.or(challenge.org_id);
    let _turn = turn(auth, user_id).await;
    if is_account_locked(auth, user_id, wanted_org).await? {
        record(
            auth,
            client
                .event(AuditEventType::LoginFailed)
                .target_user(user_id)
                .metadata(serde_json::json!({
                    "reason": "locked",
                    "method": "passkey",
                })),
        )
        .await;
        return Err(unauthorized("invalid passkey assertion"));
    }

    let verified = match verify_authentication(
        &rp,
        &challenge.challenge,
        challenge.require_user_verification,
        &credential,
        &AuthenticationResponse {
            id: body.id,
            client_data_json: body.client_data_json,
            authenticator_data: body.authenticator_data,
            signature: body.signature,
            user_handle: body.user_handle,
        },
    ) {
        Ok(v) => v,
        Err(WebAuthnError::SignCountRollback { stored, received }) => {
            record(
                auth,
                client
                    .event(AuditEventType::PasskeyCloneDetected)
                    .target_user(user_id)
                    .metadata(serde_json::json!({
                        "credentialId": credential.id,
                        "storedSignCount": stored,
                        "receivedSignCount": received,
                    })),
            )
            .await;
            record_credential_failure(auth, user_id, wanted_org, FailedFactor::Password, &client)
                .await;
            record(
                auth,
                client
                    .event(AuditEventType::LoginFailed)
                    .target_user(user_id)
                    .metadata(serde_json::json!({
                        "reason": "sign_count_rollback",
                        "method": "passkey",
                    })),
            )
            .await;
            return Err(unauthorized("invalid passkey assertion"));
        }
        Err(err) => {
            // Only cryptographic verification failures count toward account
            // lockout; malformed payloads cannot lock out an account for free.
            if matches!(err, WebAuthnError::InvalidSignature) {
                record_credential_failure(
                    auth,
                    user_id,
                    wanted_org,
                    FailedFactor::Password,
                    &client,
                )
                .await;
            }
            record(
                auth,
                client
                    .event(AuditEventType::LoginFailed)
                    .target_user(user_id)
                    .metadata(serde_json::json!({
                        "reason": "invalid_passkey",
                        "method": "passkey",
                    })),
            )
            .await;
            return Err(unauthorized("invalid passkey assertion"));
        }
    };

    super::admin_routes::refuse_disabled_account(auth, user_id).await?;

    let organizations = active_organizations(auth, user_id).await?;
    let chosen = wanted_org
        .and_then(|wanted| {
            organizations
                .iter()
                .find(|organization| organization.organization_id == wanted)
        })
        .or_else(|| organizations.first())
        .map(|organization| organization.organization_id)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "this account does not belong to any organization".to_string(),
            )
        })?;

    if is_locked_at(auth, user_id, chosen, &client).await? {
        return Err(unauthorized("invalid passkey assertion"));
    }

    // Said only to whoever has the passkey, like the rest.
    let settled = evidence::settle(auth, &client, user_id, chosen, None, began_at);
    let Some((evidence, held)) = settled.await? else {
        return Err(unauthorized("invalid passkey assertion"));
    };

    let now = Utc::now();
    let updated = auth
        .storage
        .webauthn
        .update_credential_usage(
            credential.id,
            verified.new_sign_count,
            verified.backup_eligible,
            verified.backup_state,
            now,
        )
        .await
        .map_err(|e| internal_error("updating passkey usage", e))?;
    if !updated {
        record(
            auth,
            client
                .event(AuditEventType::PasskeyCloneDetected)
                .target_user(user_id)
                .metadata(serde_json::json!({
                    "credentialId": credential.id,
                    "storedSignCount": credential.sign_count,
                    "receivedSignCount": verified.new_sign_count,
                })),
        )
        .await;
        return Err(unauthorized("invalid passkey assertion"));
    }

    // Without user verification the passkey is one factor, like a password.
    if !verified.user_verified {
        if let Some(challenge) = super::mfa_routes::begin_mfa_challenge(
            auth,
            user_id,
            chosen,
            &client,
            &evidence,
            hekatekey_identity::mfa_challenge::FirstFactor::Passkey,
        )
        .await?
        {
            return Ok(challenge);
        }
    }

    let amr = amr_for_passkey(verified.user_verified);
    let acr = acr_for(&amr).to_string();
    let signed_in = SignedIn {
        auth_time: now,
        amr: amr.clone(),
        remember_me: false,
        proof: held,
    };
    let session = start_session(auth, user_id, chosen, &client, &signed_in).await?;
    record_sign_in(auth, user_id, chosen, &client, "passkey").await;
    crate::ssf::events::session_established_with_amr(
        auth,
        user_id,
        chosen,
        session.session_id,
        amr,
        Some(acr),
    )
    .await;

    let me = me_response(auth, user_id, chosen).await?;
    let mut response = (StatusCode::OK, Json(me)).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session.cookie);
    Ok(response)
}
