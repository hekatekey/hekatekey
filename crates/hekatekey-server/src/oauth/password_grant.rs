//! The resource owner password credentials grant (RFC 6749 §4.3) for a
//! realm's clients, as Keycloak's direct access grants
//! (`ResourceOwnerPasswordCredentialsGrantType`).
//!
//! Only on a realm's token endpoint and for a client an administrator
//! enabled it for (`directAccessGrantsEnabled`): OAuth 2.1 drops this grant,
//! so nothing else offers it. The password is checked as the sign-in page
//! checks it: the same names, lockout, rate limit and work whoever is named,
//! and one answer for whatever was wrong.

use axum::http::StatusCode;
use axum::response::Response;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::oauth_client::GRANT_PASSWORD;
use hekatekey_identity::org_store::User;
use hekatekey_resource::dpop::VerifiedProof;
use uuid::Uuid;

use super::code_grant::{issue_user_grant, UserGrant};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::token_routes::{OAuthError, TokenRequest};
use crate::auth::{mfa_routes, new_password, routes, sign_in_name};
use crate::clients::authenticator::AuthenticatedClient;
use crate::{ApiError, HekatekeyState};

fn wrong_credentials() -> OAuthError {
    OAuthError::invalid_grant("Invalid user credentials")
}

fn failed(e: ApiError) -> OAuthError {
    OAuthError::server("the password grant", e.message())
}

/// `grant_type=password`, for a client that authenticated.
pub(crate) async fn password_grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let client = &authenticated.client;
    let realm = crate::keycloak::current()
        .filter(|_| client.allows_grant(GRANT_PASSWORD) && !authenticated.profile.is_fapi())
        .ok_or_else(|| {
            OAuthError::unauthorized_client("Client not allowed for direct access grants")
        })?;
    let policy = super::resources::client_policy(state, client)
        .await
        .map_err(failed)?;
    if !policy.first_party {
        return Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Client requires user consent",
        ));
    }
    let scopes = super::device::requested_scopes(state, client, request.scope.as_deref()).await?;
    let name = request
        .username
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            // 401, as Keycloak answers (`ValidateUsername`).
            OAuthError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_request",
                "Missing parameter: username",
            )
        })?;
    if let Some(refused) = login_hardening::enforce_rate_limit(state, "login", client_ctx).await {
        return Ok(refused);
    }

    let org_id = realm.org_id;
    let known = sign_in_name::resolve(state, Some(org_id), name)
        .await
        .map_err(failed)?;
    let password = request.password.as_deref().unwrap_or_default();
    let user = login_hardening::check_password(state, known, password, client_ctx)
        .await
        .map_err(failed)?
        .ok_or_else(wrong_credentials)?;
    let method = second_factor(state, client_ctx, &user, org_id, request).await?;
    // Said only to someone with the right credentials, as Keycloak does.
    if crate::auth::admin_routes::user_disabled(state, user.user_id)
        .await
        .map_err(failed)?
    {
        return Err(OAuthError::invalid_grant("Account disabled"));
    }
    let member = super::authorize::eligible_organizations(state, user.user_id, Some(org_id))
        .await
        .map_err(failed)?;
    if member.is_empty() {
        return Err(wrong_credentials());
    }
    if new_password::expired(state, org_id, user.user_id)
        .await
        .map_err(failed)?
    {
        return Err(OAuthError::invalid_grant("Account is not fully set up"));
    }

    let authentication = routes::password_authentication(method);
    let session = routes::start_session(
        state,
        user.user_id,
        org_id,
        client_ctx,
        &authentication,
        false,
    )
    .await
    .map_err(failed)?;
    login_hardening::record_sign_in(
        state,
        user.user_id,
        org_id,
        client_ctx,
        method.unwrap_or("password"),
    )
    .await;
    let offline = scopes.iter().any(|scope| scope == "offline_access");
    let grant = UserGrant {
        label: GRANT_PASSWORD,
        user_id: user.user_id,
        org_id,
        session_id: session.session_id,
        openid: scopes.iter().any(|scope| scope == "openid"),
        offline_access: offline,
        scopes,
        resources: Vec::new(),
        auth_time: authentication.auth_time,
        acr: None,
        amr: authentication.amr,
        nonce: None,
        claims: None,
        authorization_details: None,
        agent_id: None,
        push_auth_req_id: None,
    };
    let issued = issue_user_grant(state, client_ctx, authenticated, grant, request, proof).await;
    // No browser holds this session: with nothing issued, or only what
    // outlives it, it has no use.
    if offline || issued.is_err() {
        if let Err(e) = state.sessions.revoke_session(session.session_id).await {
            tracing::warn!(error = %e, "could not end the session of a password grant");
        }
    }
    issued.map(|(response, _, _)| response)
}

/// Check the one-time code (`totp`, or `otp`) of a user who has a second
/// factor: its method, or `None` for a user who has none. A missing code is
/// answered as a wrong password (`ValidateOTP`).
async fn second_factor(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    user: &User,
    org_id: Uuid,
    request: &TokenRequest,
) -> Result<Option<&'static str>, OAuthError> {
    let user_id = user.user_id;
    let enrolled = state.hardening.mfa.is_totp_enabled(user_id).await;
    if !enrolled.map_err(|e| OAuthError::server("reading MFA status", e))? {
        return Ok(None);
    }
    let code = request.otp.as_deref().or(request.totp.as_deref());
    let code = code.ok_or_else(wrong_credentials)?;
    // Backup codes are for the page.
    if matches!(SecondFactorCode::classify(code), SecondFactorCode::Totp(_)) {
        let method = mfa_routes::check_second_factor(state, user_id, code)
            .await
            .map_err(failed)?;
        if method.is_some() {
            return Ok(method);
        }
    }
    let second = FailedFactor::Second;
    login_hardening::record_credential_failure(state, user_id, Some(org_id), second, client_ctx)
        .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::MfaFailed)
            .org(org_id)
            .target_user(user_id)
            .metadata(serde_json::json!({ "method": "totp" })),
    )
    .await;
    Err(wrong_credentials())
}
