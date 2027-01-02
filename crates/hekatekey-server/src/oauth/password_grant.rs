//! The resource owner password credentials grant (RFC 6749 §4.3) for a
//! realm's clients, as Keycloak's direct access grants
//! (`ResourceOwnerPasswordCredentialsGrantType`).
//!
//! Only on a realm's token endpoint and for a client an administrator
//! enabled it for (`directAccessGrantsEnabled`): OAuth 2.1 drops this grant,
//! so nothing else offers it. The password is checked as the sign-in page
//! checks it: the same names, lockout and work whoever is named, and one
//! answer for whatever was wrong. Its rate limits are its own: a backend sends
//! every user's request from one address, so a confidential client is limited
//! per user name and, higher, as a whole.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::oauth_client::{TokenEndpointAuthMethod, GRANT_PASSWORD};
use hekatekey_identity::org_store::User;
use hekatekey_identity::otp::OtpChoice;
use hekatekey_identity::role::MemberStatus;
use hekatekey_resource::dpop::VerifiedProof;
use uuid::Uuid;

use super::code_grant::{issue_user_grant, UserGrant};
use super::interaction::sha256_hex;
use crate::auth::federated::vouched_by_directory;
use crate::auth::login_hardening::{self, ClientContext, OverLimit};
use crate::auth::routes::SignedIn;
use crate::auth::token_routes::{OAuthError, TokenRequest};
use crate::auth::{mfa_routes, required_actions, routes, sign_in_name};
use crate::clients::authenticator::AuthenticatedClient;
use crate::ldap::sign_in::{self, Checked, Verified};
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
    let org_id = realm.org_id;
    let x509_flow =
        crate::keycloak::admin::authentication_flows::x509_direct_grant_config(state, org_id)
            .await
            .map_err(|e| {
                if e.status == StatusCode::BAD_REQUEST {
                    OAuthError::invalid_grant(e.message())
                } else {
                    failed(e)
                }
            })?;
    if let Some(x509) = x509_flow {
        let password_empty = request.password.as_deref().is_none_or(str::is_empty);
        if x509.required
            || !x509.password_allowed
            || (authenticated.certificate.is_some() && password_empty)
        {
            return x509_direct_grant(
                state,
                client_ctx,
                authenticated,
                request,
                proof,
                org_id,
                scopes,
                &x509.config,
            )
            .await;
        }
    }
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
    if let Err(refused) = limit(state, client_ctx, authenticated, name).await? {
        let status = refused.status;
        let error = OAuthError::new(status, "temporarily_unavailable", refused.message);
        let mut response = error.into_response();
        response.headers_mut().extend(refused.headers);
        return Ok(response);
    }

    let known = sign_in_name::resolve(state, Some(org_id), name)
        .await
        .map_err(failed)?;
    let password = request.password.as_deref().unwrap_or_default();
    let at = Some(org_id);
    let name = name.to_lowercase();
    let checked = Box::pin(sign_in::check(
        state, at, &name, known, password, client_ctx,
    ))
    .await;
    let Verified {
        user,
        federated_org,
        must_change,
        evidence,
    } = match checked.map_err(failed)? {
        Checked::Verified(verified) => *verified,
        Checked::Wrong => return Err(wrong_credentials()),
        Checked::Unavailable => {
            return Err(OAuthError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "The organization's directory cannot be reached",
            ))
        }
    };
    let refused = async |reason: &str, error: OAuthError| {
        let event = client_ctx
            .event(AuditEventType::LoginFailed)
            .target_user(user.user_id)
            .metadata(serde_json::json!({
                "reason": reason,
                "method": GRANT_PASSWORD,
                "clientId": client.client_id,
                "credentialsMatched": true,
            }));
        // Who is not a member is not the realm's to know.
        let event = event.maybe_org(at.filter(|_| reason != "not_a_member"));
        login_hardening::record(state, event).await;
        error
    };
    // Before anything about the account: to a realm it is not in, its password
    // is wrong.
    let member = match state.orgs.get_membership(org_id, user.user_id).await {
        Ok(membership) => membership.status == MemberStatus::Active,
        Err(Error::NotFound { .. }) => false,
        Err(e) => return Err(OAuthError::server("reading the membership", e)),
    };
    if !member {
        return Err(refused("not_a_member", wrong_credentials()).await);
    }
    let method = match second_factor(state, client_ctx, &user, org_id, request).await? {
        Second::None => None,
        Second::Right(method) => Some(method),
        Second::Missing => {
            return Err(refused("second_factor_missing", wrong_credentials()).await);
        }
        Second::Locked => return Err(refused("locked", wrong_credentials()).await),
        // Recorded as a wrong code.
        Second::Wrong => return Err(wrong_credentials()),
    };
    // Said only to someone with the right credentials, as Keycloak does.
    if crate::auth::admin_routes::user_disabled(state, user.user_id)
        .await
        .map_err(failed)?
    {
        let error = OAuthError::invalid_grant("Account disabled");
        return Err(refused("account_disabled", error).await);
    }
    let open = super::authorize::eligible_organizations(state, user.user_id, at)
        .await
        .map_err(failed)?;
    if open.is_empty() {
        return Err(refused("organization_suspended", wrong_credentials()).await);
    }
    // The password may have been replaced while it was being checked.
    let held = evidence.check(state, user.user_id, Some(org_id)).await;
    let Some(held) = held.map_err(failed)? else {
        return Err(refused("signed_out", wrong_credentials()).await);
    };
    let mut authentication = SignedIn::by_password(method, held);
    let demands = required_actions::demands(state, org_id, user.user_id, &authentication.amr).await;
    let demands = demands.map_err(failed)?;
    if must_change || demands.password_expired {
        let error = OAuthError::invalid_grant(required_actions::NOT_SET_UP);
        return Err(refused("password_expired", error).await);
    }
    if !demands.asked.is_empty() {
        let error = OAuthError::invalid_grant(required_actions::NOT_SET_UP);
        return Err(refused("required_actions", error).await);
    }

    if federated_org.is_some() {
        authentication.amr = vouched_by_directory(authentication.amr);
    }
    let session =
        routes::try_start_session(state, user.user_id, org_id, client_ctx, &authentication).await;
    // Refused and recorded there.
    let session = session.map_err(failed)?.ok_or_else(wrong_credentials)?;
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
        additional_params: Default::default(),
    };
    let issued = issue_user_grant(state, client_ctx, authenticated, grant, request, proof).await;
    // No browser holds this session: with nothing issued, or only what
    // outlives it, it has no use.
    if issued
        .as_ref()
        .map_or(true, |(_, _, issued)| issued.offline)
    {
        if let Err(e) = state.sessions.revoke_session(session.session_id).await {
            tracing::warn!(error = %e, "could not end the session of a password grant");
        }
    }
    issued.map(|(response, _, _)| response)
}

/// `direct-grant-auth-x509-username`: direct-grant token issuance authenticated
/// by an X.509 client certificate bound to a realm member.
#[allow(clippy::too_many_arguments)]
async fn x509_direct_grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
    org_id: Uuid,
    scopes: Vec<String>,
    config: &hekatekey_identity::mtls::X509UserAuthConfig,
) -> Result<Response, OAuthError> {
    let client = &authenticated.client;
    let rate_key = request
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| authenticated.certificate.as_deref().map(|c| c.thumbprint()))
        .unwrap_or("x509");
    if let Err(refused) = limit(state, client_ctx, authenticated, rate_key).await? {
        let status = refused.status;
        let error = OAuthError::new(status, "temporarily_unavailable", refused.message);
        let mut response = error.into_response();
        response.headers_mut().extend(refused.headers);
        return Ok(response);
    }

    let verified = match crate::mtls::x509_user::verify_user_certificate(
        state,
        client_ctx,
        org_id,
        authenticated.certificate.as_deref(),
        config,
        request.username.as_deref(),
        Some(&client.client_id),
    )
    .await
    .map_err(failed)?
    {
        Ok(verified) => verified,
        Err(_) => return Err(wrong_credentials()),
    };

    let user = &verified.user;
    let refused = async |reason: &str, error: OAuthError| {
        let event = client_ctx
            .event(AuditEventType::LoginFailed)
            .org(org_id)
            .target_user(user.user_id)
            .metadata(serde_json::json!({
                "reason": reason,
                "method": "x509",
                "clientId": client.client_id,
                "x5t#S256": verified.cert_thumbprint,
                "subject": verified.subject_dn,
            }));
        login_hardening::record(state, event).await;
        error
    };

    let method = match second_factor(state, client_ctx, user, org_id, request).await? {
        Second::None => None,
        Second::Right(method) => Some(method),
        Second::Missing => {
            return Err(refused("second_factor_missing", wrong_credentials()).await);
        }
        Second::Locked => return Err(refused("locked", wrong_credentials()).await),
        Second::Wrong => return Err(wrong_credentials()),
    };

    let held = verified
        .evidence
        .check(state, user.user_id, Some(org_id))
        .await;
    let Some(held) = held.map_err(failed)? else {
        return Err(refused("signed_out", wrong_credentials()).await);
    };

    let authentication = SignedIn::by_x509(method, held);
    let demands = required_actions::demands(state, org_id, user.user_id, &authentication.amr)
        .await
        .map_err(failed)?;
    if !demands.asked.is_empty() {
        let error = OAuthError::invalid_grant(required_actions::NOT_SET_UP);
        return Err(refused("required_actions", error).await);
    }

    let session =
        routes::try_start_session(state, user.user_id, org_id, client_ctx, &authentication).await;
    let session = session.map_err(failed)?.ok_or_else(wrong_credentials)?;
    crate::mtls::x509_user::record_success(
        state,
        client_ctx,
        org_id,
        &verified,
        Some(&client.client_id),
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
        additional_params: Default::default(),
    };
    let issued = issue_user_grant(state, client_ctx, authenticated, grant, request, proof).await;
    if issued
        .as_ref()
        .map_or(true, |(_, _, issued)| issued.offline)
    {
        if let Err(e) = state.sessions.revoke_session(session.session_id).await {
            tracing::warn!(error = %e, "could not end the session of an X.509 direct grant");
        }
    }
    issued.map(|(response, _, _)| response)
}

/// Count this request: a confidential client's per user name and as a whole, a
/// public client's by address, as anyone can be one.
async fn limit(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    name: &str,
) -> Result<Result<(), OverLimit>, OAuthError> {
    let settings = state.global_settings().await.map_err(failed)?;
    let per_source = settings.hardening.rate_limit;
    let client_id = &authenticated.client.client_id;
    let count = async |scope, bucket: &str, policy| {
        login_hardening::count_request(state, scope, bucket, client_ctx, policy).await
    };
    if authenticated.method == TokenEndpointAuthMethod::None {
        let address = login_hardening::rate_limit_bucket(client_ctx.ip);
        return Ok(count("password-grant", &address, per_source).await);
    }
    let name = sha256_hex(&name.to_lowercase());
    let user = format!("{client_id}:{name}");
    let counted = count("password-grant-user", &user, per_source).await;
    if counted.is_err() {
        return Ok(counted);
    }
    let whole = settings.password_grant_rate_limit;
    Ok(count("password-grant-client", client_id, whole).await)
}

/// What became of a user's second factor.
enum Second {
    /// They have none.
    None,
    Right(&'static str),
    Wrong,
    /// Answered as a wrong password (`ValidateOTP`), as the others are.
    Missing,
    /// Another request locked the account meanwhile.
    Locked,
}

/// Check the one-time code (`totp`, or `otp`) of a user who has a second
/// factor.
async fn second_factor(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    user: &User,
    org_id: Uuid,
    request: &TokenRequest,
) -> Result<Second, OAuthError> {
    let user_id = user.user_id;
    let enrolled = state.hardening.mfa.is_totp_enabled(user_id).await;
    if !enrolled.map_err(|e| OAuthError::server("reading MFA status", e))? {
        return Ok(Second::None);
    }
    let Some(code) = request.otp.as_deref().or(request.totp.as_deref()) else {
        return Ok(Second::Missing);
    };
    let _turn = login_hardening::turn(state, user_id).await;
    let locked = login_hardening::is_account_locked(state, user_id, Some(org_id)).await;
    if locked.map_err(failed)? {
        return Ok(Second::Locked);
    }
    // Backup codes are for the page.
    if matches!(SecondFactorCode::classify(code), SecondFactorCode::Totp(_)) {
        // Keycloak asks the first device alone (`ValidateOTP`).
        let account = (user_id, Some(org_id));
        let method = mfa_routes::check_second_factor(state, account, OtpChoice::First, code)
            .await
            .map_err(failed)?;
        if let Some(method) = method {
            return Ok(Second::Right(method));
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
    Ok(Second::Wrong)
}
