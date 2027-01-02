//! TOTP multi-factor authentication over HTTP: turning it on and off,
//! backup codes, and the second step of signing in.
//!
//! **Signing in with MFA.** `POST /auth/login` checks the password; for an
//! account with confirmed TOTP or WebAuthn it answers 202 with a challenge token
//! instead of a session (see [`begin_mfa_challenge`]). `POST /auth/mfa/verify`
//! takes that token and a TOTP code, backup code or WebAuthn assertion and, only then, starts
//! the session. The token is single use, lives five minutes, and survives
//! at most five wrong codes; every wrong code also counts toward the
//! account's lockout, so knowing the password buys a handful of guesses at
//! the second factor, not an unlimited stream. A TOTP code is accepted once
//! per time step (the replay rule `hekatekey_identity::mfa` documents).
//!
//! **Managing MFA** needs a signed-in user, and every change that could
//! lock the real owner out or hand an attacker a lasting second factor
//! needs proof beyond the session cookie: enrolling asks for the current
//! password; disabling and regenerating backup codes ask for the current
//! password or a current code. A wrong answer counts toward the lockout,
//! like a wrong password at sign-in. A session an identity provider vouched
//! for changes none of it, except that of an account which is its
//! directory's alone (see `super::federated`). Confirming enrollment returns the
//! first set of backup codes — the only time they are shown, as with every
//! regeneration.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa::{SecondFactorCode, DEFAULT_BACKUP_CODE_COUNT};
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, FirstFactor,
};
use hekatekey_identity::oidc::{
    acr_for, amr_for, amr_for_otp_with_second_factor, amr_for_passkey_with_second_factor,
    ACR_TWO_FACTOR,
};
use hekatekey_identity::otp::{OtpChoice, OtpDevice, OtpEnrollment};
use hekatekey_identity::otp_policy::OtpPolicy;
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::session::Proof;
use hekatekey_identity::webauthn::{
    build_authentication_options, generate_challenge, verify_authentication,
    AuthenticationResponse, WebAuthnChallengeKind,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use hekatekey_identity::lockout::FailedFactor;

use super::evidence::{self, Evidence, Held};
use super::login_hardening::{
    count_request, enforce_rate_limit, is_account_locked, record, record_credential_failure,
    record_sign_in, turn, ClientContext,
};
use super::routes::{me_response, require_same_origin, start_session, with_session, SignedIn};
use super::{CurrentUser, HekatekeyState};
use crate::ldap::password::{self, Turn};
use crate::ui::email_code::an_hour;
use crate::{internal_error, ApiError, ErrorResponse};

// ── wire types ───────────────────────────────────────────────────────────

/// `POST /auth/login`'s answer for an account with MFA: no session yet.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaChallengeResponse {
    /// Always `true`: the password was right, a second factor is needed.
    pub mfa_required: bool,
    /// Send back to `POST /auth/mfa/verify`. Single use; treat it like a
    /// password until it expires.
    pub challenge_token: String,
    pub expires_at: DateTime<Utc>,
    /// What `POST /auth/mfa/verify` accepts: `totp`, `backup_code`, `webauthn`.
    pub methods: Vec<String>,
}

/// Deliberately not `Debug`: it carries a live credential.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaVerifyRequest {
    pub challenge_token: String,
    /// A code from any of the account's authenticator apps, or an unused
    /// backup code.
    #[serde(default)]
    pub code: String,
    /// A WebAuthn assertion instead of a code.
    pub webauthn: Option<WebAuthnMfaAssertion>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthnMfaAssertion {
    pub challenge_id: Option<Uuid>,
    pub id: String,
    #[serde(alias = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaChallengeToken {
    pub challenge_token: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaStatus {
    /// Whether sign-in asks for a second factor.
    pub enabled: bool,
    /// Unused backup codes left. With MFA off, those imported beside a passkey.
    pub backup_codes_remaining: u32,
}

/// Deliberately not `Debug`: it carries a plaintext password.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaEnrollRequest {
    /// The account's current password.
    pub password: String,
    /// With MFA on, for another device: a current code, or an unused backup
    /// code.
    pub code: Option<String>,
}

/// Shown once: the secret is also what the QR code encodes.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaEnrollment {
    /// Base32, for typing into an app that cannot scan.
    pub secret: String,
    /// `otpauth://totp/...` or `otpauth://hotp/...` — render as a QR code.
    pub otpauth_url: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MfaCodeRequest {
    /// The first code of the authenticator app.
    pub code: String,
    /// What to call the device. Another of the account's has a name of its
    /// own.
    #[serde(default)]
    pub label: String,
}

/// Proof beyond the session cookie. Give one of the two. Deliberately not
/// `Debug`.
#[derive(Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct MfaStepUpRequest {
    /// The account's current password.
    pub password: Option<String>,
    /// A current TOTP code or an unused backup code.
    pub code: Option<String>,
}

/// Backup codes, shown only in this response. Each works once.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupCodes {
    pub backup_codes: Vec<String>,
}

// ── helpers ──────────────────────────────────────────────────────────────

fn unauthorized(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, message.to_string())
}

fn too_many_attempts() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed attempts; try again later".to_string(),
    )
}

/// A failure of the MFA store. TOTP seeds need the root key, so a sealed
/// server answers 503.
fn mfa_error(auth: &HekatekeyState, context: &'static str, e: hekatekey_core::Error) -> ApiError {
    if auth.is_sealed() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; TOTP works once an operator unseals it".to_string(),
        );
    }
    internal_error(context, e)
}

/// The policy for the one-time codes of `user_id`: that of `org_id`, or while
/// it is not known where they sign in, the strictest of where they can.
pub(crate) async fn otp_policy(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
) -> Result<OtpPolicy, ApiError> {
    if let Some(org_id) = org_id {
        return Ok(auth.org_settings(org_id).await?.otp);
    }
    let organizations = auth.orgs.list_organizations_for_user(user_id).await;
    let mut policies = Vec::new();
    for organization in organizations.map_err(|e| internal_error("listing organizations", e))? {
        policies.push(auth.org_settings(organization.org_id).await?.otp);
    }
    Ok(OtpPolicy::strictest(policies))
}

/// Check a second-factor code for `user_id`, who signs in to `org_id` if that
/// is known: one of the authenticator app `device`, whose reuse the store
/// prevents, or a backup code (consumed on success). Returns the method used
/// on success.
pub(crate) async fn check_second_factor(
    auth: &HekatekeyState,
    (user_id, org_id): (Uuid, Option<Uuid>),
    device: OtpChoice,
    raw_code: &str,
) -> Result<Option<&'static str>, ApiError> {
    let code = SecondFactorCode::classify(raw_code);
    let mfa = &auth.hardening.mfa;
    let ok = match &code {
        SecondFactorCode::Totp(totp) => {
            let check = otp_policy(auth, user_id, org_id).await?.check(device);
            mfa.verify_totp_code(user_id, totp, &check).await
        }
        SecondFactorCode::Backup(backup) => mfa.consume_backup_code(user_id, backup).await,
    }
    .map_err(|e| mfa_error(auth, "checking a second factor", e))?;
    Ok(ok.then(|| code.method()))
}

/// Whether `org_id` requires a second factor and the authenticator app is the
/// only one `user_id` has: then it is replaced, not removed.
pub(crate) async fn must_keep_app(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    if !crate::keycloak::admin::authentication_flows::mfa_required(auth, org_id).await? {
        return Ok(false);
    }
    let passkeys = auth.storage.webauthn.list_credentials_for_account(user_id);
    let passkeys = passkeys.await;
    let passkeys = passkeys.map_err(|e| internal_error("listing passkeys", e))?;
    Ok(passkeys.is_empty())
}

/// Whether the second step of a sign-in takes a code: with TOTP on, or from a
/// user who `has_passkeys` and recovery codes left (which an import brought).
/// Codes alone are not a second factor: nobody is asked for one then.
pub(crate) async fn accepts_code(
    auth: &HekatekeyState,
    user_id: Uuid,
    has_passkeys: bool,
) -> Result<bool, ApiError> {
    let mfa = &auth.hardening.mfa;
    let totp = mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    if totp || !has_passkeys {
        return Ok(totp);
    }
    let unused = mfa
        .count_unused_backup_codes(user_id)
        .await
        .map_err(|e| internal_error("counting backup codes", e))?;
    Ok(unused > 0)
}

/// Proof beyond the session cookie for a sensitive MFA change — see the
/// module doc comment. A wrong answer counts toward the lockout.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StepUpFactor {
    PasswordOnly,
    SecondFactorOnly,
}

async fn require_step_up(
    auth: &HekatekeyState,
    user: &CurrentUser,
    body: &MfaStepUpRequest,
    client: &ClientContext,
    required: StepUpFactor,
) -> Result<(), ApiError> {
    let password = match required {
        StepUpFactor::PasswordOnly => body.password.as_deref().filter(|p| !p.is_empty()),
        StepUpFactor::SecondFactorOnly => None,
    };
    let _turn = match password {
        Some(_) => password::turn(auth, user.user_id).await?,
        None => Turn::Here(turn(auth, user.user_id).await),
    };
    if is_account_locked(auth, user.user_id, Some(user.org_id)).await? {
        return Err(too_many_attempts());
    }
    let code = match required {
        StepUpFactor::SecondFactorOnly => body.code.as_deref().filter(|c| !c.trim().is_empty()),
        StepUpFactor::PasswordOnly => None,
    };
    let passed = match (password, code) {
        (Some(typed), _) => {
            let account = auth
                .orgs
                .get_user(user.user_id)
                .await
                .map_err(|e| internal_error("loading the user", e))?;
            password::verify(auth, account, typed).await?
        }
        (None, Some(code)) => {
            let account = (user.user_id, Some(user.org_id));
            let passed = check_second_factor(auth, account, OtpChoice::Any, code)
                .await?
                .is_some();
            if !passed {
                record(
                    auth,
                    client
                        .event(AuditEventType::MfaFailed)
                        .org(user.org_id)
                        .actor_user(user.user_id)
                        .metadata(serde_json::json!({ "reason": "step_up" })),
                )
                .await;
            }
            passed
        }
        (None, None) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                match required {
                    StepUpFactor::SecondFactorOnly => {
                        "enter a current TOTP code or unused backup code"
                    }
                    StepUpFactor::PasswordOnly => "enter your password",
                }
                .to_string(),
            ))
        }
    };
    if passed {
        return Ok(());
    }
    let factor = match password {
        Some(_) => FailedFactor::Password,
        None => FailedFactor::Second,
    };
    record_credential_failure(auth, user.user_id, Some(user.org_id), factor, client).await;
    Err(unauthorized(if password.is_some() {
        "wrong password"
    } else {
        "wrong code"
    }))
}

async fn fresh_backup_codes(
    auth: &HekatekeyState,
    user: &CurrentUser,
) -> Result<Vec<String>, ApiError> {
    auth.hardening
        .mfa
        .generate_backup_codes(user.user_id, DEFAULT_BACKUP_CODE_COUNT)
        .await
        .map_err(|e| internal_error("generating backup codes", e))
}

/// The second half of `POST /auth/login` for an account with confirmed
/// TOTP: persist a challenge and answer 202 with its token. `None` when the
/// account has no MFA and the caller should start the session itself.
pub(crate) async fn begin_mfa_challenge(
    auth: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    client: &ClientContext,
    evidence: &Evidence,
    first: FirstFactor,
) -> Result<Option<Response>, ApiError> {
    let totp = auth
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    let passkeys = auth
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(|e| internal_error("reading WebAuthn credentials", e))?;
    let allow_webauthn = first.allows_passkey_next();
    if !totp && (!allow_webauthn || passkeys.is_empty()) {
        return Ok(None);
    }
    let token = generate_challenge_token();
    let challenge = auth
        .hardening
        .challenges
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&token),
            auth.org_settings(org_id).await?.hardening.mfa_challenge_ttl,
            evidence.first_step(first),
        )
        .await
        .map_err(|e| internal_error("starting an MFA challenge", e))?;
    record(
        auth,
        client
            .event(AuditEventType::MfaChallengeIssued)
            .org(org_id)
            .target_user(user_id),
    )
    .await;
    let mut methods = Vec::new();
    if totp {
        methods.extend(["totp".to_string(), "backup_code".to_string()]);
    } else if accepts_code(auth, user_id, !passkeys.is_empty()).await? {
        methods.push("backup_code".to_string());
    }
    if allow_webauthn && !passkeys.is_empty() {
        methods.push("webauthn".to_string());
    }
    let body = MfaChallengeResponse {
        mfa_required: true,
        challenge_token: token,
        expires_at: challenge.expires_at,
        methods,
    };
    Ok(Some((StatusCode::ACCEPTED, Json(body)).into_response()))
}

/// What signed a user in, told by the `amr` of that.
pub(crate) fn first_factor_of(amr: &[String]) -> FirstFactor {
    let has = |method: &str| amr.iter().any(|m| m == method);
    if super::federated::is_by_directory(amr) {
        FirstFactor::Directory
    } else if super::federated::is_federated(amr) {
        FirstFactor::IdentityProvider
    } else if has("pwd") {
        FirstFactor::Password
    } else if has("x509") {
        FirstFactor::Certificate
    } else if has("hwk") {
        FirstFactor::Passkey
    } else {
        FirstFactor::SentCode
    }
}

/// The `amr` of a sign-in that `first` began and `second` completed.
pub(crate) fn amr_after(first: FirstFactor, second: &str) -> Vec<String> {
    use super::federated::{vouched_by_directory, AMR_FEDERATED};
    match first {
        FirstFactor::Password => amr_for(Some(second)),
        FirstFactor::Directory => vouched_by_directory(amr_for(Some(second))),
        FirstFactor::IdentityProvider => {
            let second = amr_for(Some(second)).into_iter().skip(1);
            std::iter::once(AMR_FEDERATED.to_string())
                .chain(second)
                .collect()
        }
        FirstFactor::Passkey => amr_for_passkey_with_second_factor(second),
        FirstFactor::SentCode => amr_for_otp_with_second_factor(second),
        FirstFactor::Certificate => crate::mtls::x509_user::amr_for_x509(Some(second)),
    }
}

// ── sign-in, second step ─────────────────────────────────────────────────

/// Start a WebAuthn assertion against the account named by an MFA challenge.
#[utoipa::path(
    post,
    path = "/auth/mfa/webauthn/start",
    security(()),
    tag = "auth",
    request_body = MfaChallengeToken,
    responses((status = 200, description = "WebAuthn request options", body = super::webauthn_routes::PasskeyLoginStartResponse))
)]
pub async fn start_webauthn_mfa(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<MfaChallengeToken>,
) -> Result<Response, ApiError> {
    require_same_origin(&headers)?;
    if let Some(refused) = enforce_rate_limit(&state, "mfa", &client).await {
        return Ok(refused);
    }
    let token_hash = hash_challenge_token(&body.challenge_token);
    let invalid = || unauthorized("this sign-in has expired; sign in again");
    let challenge = state
        .hardening
        .challenges
        .find_open_challenge(&token_hash, Utc::now())
        .await
        .map_err(|e| internal_error("reading an MFA challenge", e))?
        .ok_or_else(invalid)?;
    let user_id = challenge.user_id;
    let _turn = turn(&state, user_id).await;
    let challenge = state
        .hardening
        .challenges
        .find_open_challenge(&token_hash, Utc::now())
        .await
        .map_err(|e| internal_error("reading an MFA challenge", e))?
        .filter(|open| open.user_id == user_id)
        .ok_or_else(invalid)?;
    if !challenge.first_factor.allows_passkey_next() {
        return Err(unauthorized("a passkey was the first factor; use another"));
    }
    if Held::by_challenge(&state, &challenge).await?.is_none() {
        evidence::record_ended(&state, &client, user_id, Some(challenge.org_id)).await;
        return Err(invalid());
    }
    if is_account_locked(&state, user_id, Some(challenge.org_id)).await? {
        let _ = state
            .hardening
            .challenges
            .consume_challenge(challenge.challenge_id, Utc::now())
            .await;
        return Err(too_many_attempts());
    }
    let window = state
        .org_settings(challenge.org_id)
        .await?
        .hardening
        .mfa_challenge_ttl;
    let per_challenge = hekatekey_identity::rate_limit::RateLimitPolicy {
        max_requests: hekatekey_identity::mfa_challenge::MAX_MFA_CHALLENGE_ATTEMPTS,
        window,
    };
    if let Err(over) = super::login_hardening::count_request(
        &state,
        "mfa_webauthn_start",
        &challenge.challenge_id.to_string(),
        &client,
        per_challenge,
    )
    .await
    {
        return Ok(over.into_response());
    }
    let credentials = state
        .storage
        .webauthn
        .list_credentials_for_account(challenge.user_id)
        .await
        .map_err(|e| internal_error("listing WebAuthn credentials", e))?;
    if credentials.is_empty() {
        return Err(unauthorized("WebAuthn is not enrolled for this account"));
    }
    let (rp, cfg) = super::webauthn_routes::resolve_relying_party(&state).await?;
    let ceremony = state
        .storage
        .webauthn
        .create_challenge(
            &generate_challenge(),
            WebAuthnChallengeKind::Authentication,
            Some(challenge.user_id),
            Some(challenge.org_id),
            cfg.require_user_verification,
            cfg.challenge_ttl,
        )
        .await
        .map_err(|e| internal_error("starting WebAuthn authentication", e))?;
    let options = build_authentication_options(
        &rp,
        &ceremony.challenge,
        &credentials,
        cfg.require_user_verification,
        cfg.challenge_ttl,
    );
    let options = serde_json::to_value(options)
        .map_err(|e| internal_error("serializing WebAuthn options", e))?;
    Ok(Json(super::webauthn_routes::PasskeyLoginStartResponse {
        challenge_id: ceremony.id,
        expires_at: ceremony.expires_at,
        options,
    })
    .into_response())
}

async fn check_webauthn_second_factor(
    auth: &HekatekeyState,
    challenge: &hekatekey_identity::mfa_challenge::MfaChallenge,
    assertion: &WebAuthnMfaAssertion,
) -> Result<Option<&'static str>, ApiError> {
    let ceremony = super::webauthn_routes::consume_ceremony_challenge(
        auth,
        assertion.challenge_id,
        &assertion.client_data_json,
        WebAuthnChallengeKind::Authentication,
    )
    .await?;
    let Some(ceremony) = ceremony.filter(|ceremony| {
        ceremony.account_id == Some(challenge.user_id) && ceremony.org_id == Some(challenge.org_id)
    }) else {
        return Ok(None);
    };
    let credential = match URL_SAFE_NO_PAD.decode(assertion.id.trim()) {
        Ok(raw) => auth
            .storage
            .webauthn
            .get_credential_by_credential_id(&raw)
            .await
            .map_err(|e| internal_error("reading a WebAuthn credential", e))?,
        Err(_) => None,
    };
    let Some(credential) =
        credential.filter(|credential| credential.account_id == challenge.user_id)
    else {
        return Ok(None);
    };
    let (rp, _) = super::webauthn_routes::resolve_relying_party(auth).await?;
    let verified = verify_authentication(
        &rp,
        &ceremony.challenge,
        ceremony.require_user_verification,
        &credential,
        &AuthenticationResponse {
            id: assertion.id.clone(),
            client_data_json: assertion.client_data_json.clone(),
            authenticator_data: assertion.authenticator_data.clone(),
            signature: assertion.signature.clone(),
            user_handle: assertion.user_handle.clone(),
        },
    );
    let Ok(verified) = verified else {
        return Ok(None);
    };
    let updated = auth
        .storage
        .webauthn
        .update_credential_usage(
            credential.id,
            verified.new_sign_count,
            verified.backup_eligible,
            verified.backup_state,
            Utc::now(),
        )
        .await
        .map_err(|e| internal_error("updating WebAuthn usage", e))?;
    Ok(updated.then_some("webauthn"))
}

/// What is given as the second step of a sign-in.
pub(crate) enum SecondStep<'a> {
    Code(&'a str),
    Passkey(&'a WebAuthnMfaAssertion),
}

/// How the second step of a sign-in ended.
pub(crate) enum Completed<'a> {
    /// With the account's turn, until its session has started.
    Done(tokio::sync::MutexGuard<'a, ()>, Box<SecondStepDone>),
    Wrong,
    /// Unknown, used or expired, or the sign-in has ended.
    Expired,
    TooManyTries,
    /// Right, but the account cannot sign in there.
    Refused(ApiError),
}

pub(crate) struct SecondStepDone {
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub method: &'static str,
    pub signed_in: SignedIn,
}

/// Redeem the challenge `token` names, in the organization `only` if that is
/// given, for a sign-in both steps of which were right. The caller limits the
/// requests per address, starts the session and then calls [`record_sign_in`].
pub(crate) async fn complete_challenge<'a>(
    auth: &'a HekatekeyState,
    client: &ClientContext,
    token: &str,
    only: Option<Uuid>,
    given: SecondStep<'_>,
) -> Result<Completed<'a>, ApiError> {
    let challenges = &auth.hardening.challenges;
    let token_hash = hash_challenge_token(token);
    let Some(challenge) = challenges
        .find_open_challenge(&token_hash, Utc::now())
        .await
        .map_err(|e| internal_error("reading an MFA challenge", e))?
        .filter(|open| only.is_none_or(|org_id| open.org_id == org_id))
    else {
        return Ok(Completed::Expired);
    };
    let user_id = challenge.user_id;

    let held_turn = turn(auth, user_id).await;
    // Re-read under the per-user lock so concurrent requests cannot race past
    // MAX_MFA_CHALLENGE_ATTEMPTS or a completed challenge.
    let Some(challenge) = challenges
        .find_open_challenge(&token_hash, Utc::now())
        .await
        .map_err(|e| internal_error("reading an MFA challenge", e))?
        .filter(|open| open.user_id == user_id)
    else {
        return Ok(Completed::Expired);
    };
    let Some(held) = Held::by_challenge(auth, &challenge).await? else {
        evidence::record_ended(auth, client, user_id, Some(challenge.org_id)).await;
        return Ok(Completed::Expired);
    };
    if is_account_locked(auth, user_id, Some(challenge.org_id)).await? {
        // Burn it: a locked account's pending sign-in must not survive
        // until the lock lifts.
        let _ = challenges
            .consume_challenge(challenge.challenge_id, Utc::now())
            .await;
        return Ok(Completed::TooManyTries);
    }

    let checked = match &given {
        SecondStep::Passkey(_) if !challenge.first_factor.allows_passkey_next() => None,
        SecondStep::Passkey(assertion) => {
            check_webauthn_second_factor(auth, &challenge, assertion).await?
        }
        SecondStep::Code(code) => {
            let account = (user_id, Some(challenge.org_id));
            check_second_factor(auth, account, OtpChoice::Any, code).await?
        }
    };
    let Some(method) = checked else {
        if let Err(e) = challenges
            .record_failed_attempt(challenge.challenge_id)
            .await
        {
            tracing::warn!(error = %e, "could not count a wrong MFA code");
        }
        record_credential_failure(
            auth,
            user_id,
            Some(challenge.org_id),
            FailedFactor::Second,
            client,
        )
        .await;
        let failed_method = match &given {
            SecondStep::Passkey(_) => "webauthn",
            SecondStep::Code(code) => SecondFactorCode::classify(code).method(),
        };
        record(
            auth,
            client
                .event(AuditEventType::MfaFailed)
                .org(challenge.org_id)
                .target_user(user_id)
                .metadata(serde_json::json!({ "method": failed_method })),
        )
        .await;
        return Ok(Completed::Wrong);
    };

    // Where the password was accepted, and nowhere else: whoever is no longer
    // a member there, disabled, suspended, or past password expiry is refused
    // before any session is created, and the challenge is burned.
    let org_id = challenge.org_id;
    let refusal = match super::admin_routes::refuse_disabled_account(auth, user_id).await {
        Err(err) => Some(err),
        Ok(()) if super::admin_routes::access_blocked(auth, Some(user_id), org_id).await? => Some(
            ApiError::new(StatusCode::FORBIDDEN, "organization access is suspended"),
        ),
        Ok(())
            if challenge.first_factor == FirstFactor::Password
                && super::new_password::expired(auth, org_id, user_id).await? =>
        {
            Some(ApiError::new(
                StatusCode::FORBIDDEN,
                "your password has expired; reset it to sign in",
            ))
        }
        Ok(()) => None,
    };
    if let Some(err) = refusal {
        let _ = challenges
            .consume_challenge(challenge.challenge_id, Utc::now())
            .await;
        return Ok(Completed::Refused(err));
    }

    // The code was right; the challenge still has to be ours to use. The
    // atomic consume is what makes two racing completions yield one session.
    if !challenges
        .consume_challenge(challenge.challenge_id, Utc::now())
        .await
        .map_err(|e| internal_error("completing an MFA challenge", e))?
    {
        return Ok(Completed::Expired);
    }

    let mut verified_meta = serde_json::json!({ "method": method });
    if method == "backup_code" {
        if let Ok(settings) = auth.org_settings(org_id).await {
            if let Some(threshold) = settings.password_rules.recovery_codes_warning_threshold() {
                if let Ok(remaining) = auth.hardening.mfa.count_unused_backup_codes(user_id).await {
                    if remaining <= threshold {
                        tracing::warn!(
                            user_id = %user_id,
                            org_id = %org_id,
                            remaining,
                            threshold,
                            "remaining recovery codes at or below realm recoveryCodesWarningThreshold"
                        );
                        verified_meta["lowRecoveryCodes"] = serde_json::json!(true);
                        verified_meta["recoveryCodesRemaining"] = serde_json::json!(remaining);
                        verified_meta["warningThreshold"] = serde_json::json!(threshold);
                    }
                }
            }
        }
    }
    record(
        auth,
        client
            .event(AuditEventType::MfaVerified)
            .org(org_id)
            .actor_user(user_id)
            .metadata(verified_meta),
    )
    .await;
    let signed_in = SignedIn {
        auth_time: Utc::now(),
        amr: amr_after(challenge.first_factor, method),
        remember_me: false,
        proof: held,
    };
    let done = SecondStepDone {
        user_id,
        org_id,
        method,
        signed_in,
    };
    Ok(Completed::Done(held_turn, Box::new(done)))
}

/// Complete a sign-in with a second factor and start the session.
#[utoipa::path(
    post,
    path = "/auth/mfa/verify",
    security(()),
    tag = "auth",
    request_body = MfaVerifyRequest,
    responses(
        (status = 200, description = "Signed in", body = super::routes::MeResponse),
        (status = 401, description = "Wrong code, or the challenge is unknown, used or expired", body = ErrorResponse),
        (status = 403, description = "Cross-site, or the account no longer belongs to any organization; with the code `sign_in_again` the sign-in has ended", body = ErrorResponse),
        (status = 429, description = "Too many attempts from this address or against this account", body = ErrorResponse),
        (status = 503, description = "The rate limiter is unavailable, or the server is sealed; nothing was checked", body = ErrorResponse),
    )
)]
pub async fn verify_mfa(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Json(body): Json<MfaVerifyRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    require_same_origin(&headers)?;
    if let Some(refused) = enforce_rate_limit(auth, "mfa", &client).await {
        return Ok(refused);
    }
    let given = match &body.webauthn {
        Some(assertion) => SecondStep::Passkey(assertion),
        None => SecondStep::Code(&body.code),
    };
    let (_turn, completed) =
        match complete_challenge(auth, &client, &body.challenge_token, None, given).await? {
            Completed::Done(turn, completed) => (turn, completed),
            Completed::Expired => {
                return Err(unauthorized("this sign-in has expired; sign in again"))
            }
            Completed::TooManyTries => return Err(too_many_attempts()),
            Completed::Wrong => return Err(unauthorized("wrong second factor")),
            Completed::Refused(refused) => return Err(refused),
        };
    let SecondStepDone {
        user_id,
        org_id,
        method,
        signed_in,
    } = *completed;
    let amr = signed_in.amr.clone();
    let acr = acr_for(&amr).to_string();
    let session = start_session(auth, user_id, org_id, &client, &signed_in).await?;
    record_sign_in(auth, user_id, org_id, &client, method).await;
    crate::ssf::events::session_established_with_amr(
        auth,
        user_id,
        org_id,
        session.session_id,
        amr,
        Some(acr),
    )
    .await;
    let me = me_response(auth, user_id, org_id).await?;
    Ok(with_session(session, StatusCode::OK, me))
}

// ── management ───────────────────────────────────────────────────────────

/// Whether the signed-in user has MFA, and how many backup codes are left.
#[utoipa::path(
    get,
    path = "/auth/mfa",
    tag = "auth",
    responses(
        (status = 200, description = "MFA status", body = MfaStatus),
        (status = 401, description = "Not signed in", body = ErrorResponse),
    )
)]
pub async fn mfa_status(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<MfaStatus>, ApiError> {
    let mfa = &state.hardening.mfa;
    let enabled = mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    let backup_codes_remaining = mfa
        .count_unused_backup_codes(user.user_id)
        .await
        .map_err(|e| internal_error("counting backup codes", e))?;
    Ok(Json(MfaStatus {
        enabled,
        backup_codes_remaining,
    }))
}

/// Start adding an authenticator app: a new secret, shown once. It counts when
/// `POST /auth/mfa/confirm` proves an app holds it. Starting again before
/// confirming replaces the pending secret. With MFA on, a current code is
/// needed besides the password.
#[utoipa::path(
    post,
    path = "/auth/mfa/enroll",
    tag = "auth",
    request_body = MfaEnrollRequest,
    responses(
        (status = 200, description = "The new secret and its otpauth URL", body = MfaEnrollment),
        (status = 400, description = "MFA is on and no current code was given, or the account has as many devices as it may", body = ErrorResponse),
        (status = 401, description = "Wrong password or code", body = ErrorResponse),
        (status = 403, description = "Signed in through an identity provider, which does not decide the account's second factor", body = ErrorResponse),
        (status = 429, description = "Too many attempts from this address or against this account", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn enroll_mfa(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<MfaEnrollRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    if let Some(refusal) = enforce_rate_limit(auth, "mfa", &client).await {
        return Ok(refusal);
    }
    super::federated::require_own_second_factor(auth, &user).await?;
    let enabled = auth
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    let step_up = MfaStepUpRequest {
        password: Some(body.password),
        code: body.code,
    };
    require_step_up(auth, &user, &step_up, &client, StepUpFactor::PasswordOnly).await?;
    if enabled {
        let second = StepUpFactor::SecondFactorOnly;
        require_step_up(auth, &user, &step_up, &client, second).await?;
    }
    let account = (user.user_id, user.org_id);
    let started = start_enrollment(auth, account, enabled).await?;
    let started = started.ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "another authenticator app cannot be added now".to_string(),
        )
    })?;
    Ok(Json(MfaEnrollment {
        secret: started.enrollment.secret_base32.clone(),
        otpauth_url: started.otpauth_url,
    })
    .into_response())
}

/// A device being added, and what its QR code says.
pub(crate) struct Enrolling {
    pub enrollment: OtpEnrollment,
    pub otpauth_url: String,
}

impl Enrolling {
    /// What a page tells who types the secret in by hand.
    pub(crate) fn parameters(&self) -> serde_json::Value {
        let of = self.enrollment.parameters;
        serde_json::json!({
            "type": of.kind.as_str(),
            "algorithm": of.algorithm.uri_name(),
            "digits": of.digits,
            "period": of.period,
            "counter": of.initial_counter,
        })
    }
}

/// Start adding an authenticator app to `user_id`'s, by the policy of
/// `org_id`: `additional` if the caller had the proof that needs. `None`:
/// there is one and the caller had not, or there are as many as there may be.
pub(crate) async fn start_enrollment(
    auth: &HekatekeyState,
    (user_id, org_id): (Uuid, Uuid),
    additional: bool,
) -> Result<Option<Enrolling>, ApiError> {
    let policy = otp_policy(auth, user_id, Some(org_id)).await?;
    let started = auth
        .hardening
        .mfa
        .enroll_totp(org_id, user_id, policy.enrollment(additional))
        .await;
    let enrollment = match started {
        Ok(enrollment) => enrollment,
        Err(e) if e.status_code() == 400 => return Ok(None),
        Err(e) => return Err(mfa_error(auth, "starting MFA enrollment", e)),
    };
    let account = auth
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| internal_error("loading the user", e))?;
    let label = super::sign_in_name::label(auth, org_id, &account).await?;
    let issuer = auth.global_settings().await?.hardening.totp_issuer.clone();
    let otpauth_url = enrollment.otpauth_url(&issuer, &label);
    Ok(Some(Enrolling {
        enrollment,
        otpauth_url,
    }))
}

/// Whether a sign-in with this `amr`, if it is recent, may add another
/// authenticator app: one that proved a second factor.
pub(crate) fn may_add_another(amr: &[String]) -> bool {
    acr_for(amr) == ACR_TWO_FACTOR
}

/// Confirm enrollment with the first code the app shows. The first device turns
/// MFA on and returns the first set of backup codes, shown only here; with
/// another, those there are stay and none are returned.
#[utoipa::path(
    post,
    path = "/auth/mfa/confirm",
    tag = "auth",
    request_body = MfaCodeRequest,
    responses(
        (status = 200, description = "MFA is on; the backup codes", body = BackupCodes),
        (status = 400, description = "Wrong code, or a second device without a label", body = ErrorResponse),
        (status = 409, description = "Another device has this label", body = ErrorResponse),
        (status = 403, description = "Signed in through an identity provider, which does not decide the account's second factor, or with the code `sign_in_again` the sign-in has ended", body = ErrorResponse),
        (status = 404, description = "No enrollment in progress", body = ErrorResponse),
        (status = 429, description = "Too many tries", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn confirm_mfa(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<MfaCodeRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    if let Some(refusal) = enforce_rate_limit(auth, "mfa", &client).await {
        return Ok(refusal);
    }
    super::federated::require_own_second_factor(auth, &user).await?;
    let classified = SecondFactorCode::classify(&body.code);
    let code = match &classified {
        SecondFactorCode::Totp(code) => code.as_str(),
        SecondFactorCode::Backup(_) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "enter the code your app shows".to_string(),
            ))
        }
    };
    let evidence = Evidence::by_session(auth, user.user_id, user.session_id, Some(user.org_id));
    let Some(evidence) = evidence.await? else {
        return Err(evidence::ended());
    };
    let account = (user.user_id, user.org_id);
    match Box::pin(confirm_enrollment(
        auth,
        &client,
        account,
        (code, &body.label),
        evidence.proof(),
    ))
    .await?
    {
        Confirmed::First => {}
        Confirmed::Another => {
            enrolled(auth, &client, account, None).await;
            let backup_codes = Vec::new();
            return Ok(Json(BackupCodes { backup_codes }).into_response());
        }
        Confirmed::LabelMissing => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "give this device a name".to_string(),
            ))
        }
        Confirmed::LabelTaken => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "another device has this name".to_string(),
            ))
        }
        Confirmed::Wrong => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "that code is not valid".to_string(),
            ))
        }
        Confirmed::NotStarted => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no MFA enrollment in progress; start one first".to_string(),
            ))
        }
        Confirmed::SignInEnded => return Err(evidence::ended()),
        Confirmed::TooManyTries => return Err(too_many_attempts()),
    }
    let backup_codes = fresh_backup_codes(auth, &user).await?;
    enrolled(auth, &client, account, Some(backup_codes.len())).await;
    Ok(Json(BackupCodes { backup_codes }).into_response())
}

/// Tries an account has in an hour at the first code of a new authenticator,
/// wherever it is typed.
const ENROLLMENT_TRIES: u32 = 10;

/// How a first code ended.
pub(crate) enum Confirmed {
    /// The account's first device: it had no second factor by app before.
    First,
    /// One beside others.
    Another,
    /// Another device needs a name.
    LabelMissing,
    /// Another device has the name.
    LabelTaken,
    Wrong,
    /// There is nothing to confirm.
    NotStarted,
    /// What the sign-in proved holds no more.
    SignInEnded,
    TooManyTries,
}

/// Turn on the authenticator app `user_id` is setting up in `org_id`, called
/// `label`, if `code` is its first one and `proof` still holds. The tries are counted for
/// the account: another sign-in or another address does not give more.
pub(crate) async fn confirm_enrollment(
    auth: &HekatekeyState,
    client: &ClientContext,
    (user_id, org_id): (Uuid, Uuid),
    (code, label): (&str, &str),
    proof: Proof,
) -> Result<Confirmed, ApiError> {
    let _turn = turn(auth, user_id).await;
    if is_account_locked(auth, user_id, Some(org_id)).await? {
        return Ok(Confirmed::TooManyTries);
    }
    let account = user_id.to_string();
    let limit = an_hour(ENROLLMENT_TRIES);
    if count_request(auth, "totp_enroll", &account, client, limit)
        .await
        .is_err()
    {
        return Ok(Confirmed::TooManyTries);
    }
    let mfa = &auth.hardening.mfa;
    let confirmed = mfa
        .confirm_totp_enrollment_with_proof(org_id, user_id, (code, label), proof)
        .await;
    match confirmed {
        Ok(Some(device)) => {
            let devices = mfa.otp_devices(user_id).await;
            let devices = devices.map_err(|e| internal_error("listing devices", e))?;
            let others = devices.iter().any(|other| other.id != device);
            Ok(if others {
                Confirmed::Another
            } else {
                Confirmed::First
            })
        }
        Ok(None) => Ok(Confirmed::SignInEnded),
        Err(e) if e.status_code() == 400 => Ok(Confirmed::LabelMissing),
        Err(e) if e.status_code() == 409 => Ok(Confirmed::LabelTaken),
        Err(e) if e.status_code() == 403 => Ok(Confirmed::Wrong),
        Err(e) if e.status_code() == 404 => Ok(Confirmed::NotStarted),
        Err(e) => Err(mfa_error(auth, "confirming MFA enrollment", e)),
    }
}

/// Tell the audit log and the event streams that `user_id` turned on an
/// authenticator app, with so many `first_codes` if it is their first.
pub(crate) async fn enrolled(
    auth: &HekatekeyState,
    client: &ClientContext,
    (user_id, org_id): (Uuid, Uuid),
    first_codes: Option<usize>,
) {
    let backup_codes = first_codes.unwrap_or_default();
    record(
        auth,
        client
            .event(AuditEventType::MfaEnrolled)
            .org(org_id)
            .actor_user(user_id)
            .metadata(serde_json::json!({ "method": "totp", "backupCount": backup_codes })),
    )
    .await;
    crate::ssf::events::credential_changed(
        auth,
        user_id,
        CredentialType::App,
        CredentialChangeType::Create,
        InitiatingEntity::User,
        "An authenticator app was enrolled",
    )
    .await;
    if first_codes.is_some() {
        crate::ssf::events::assurance_changed(auth, user_id, 1, 2).await;
    }
}

/// Remove `device` of the signed-in `user_id`, who proved what that needs.
/// Whether it was still there.
pub(crate) async fn remove_device(
    auth: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    device: &OtpDevice,
) -> Result<bool, ApiError> {
    let mfa = &auth.hardening.mfa;
    let removed = mfa.remove_otp_device(user_id, device.id).await;
    if !removed.map_err(|e| internal_error("removing an authenticator app", e))? {
        return Ok(false);
    }
    let left = mfa.is_totp_enabled(user_id).await;
    let left = left.map_err(|e| internal_error("reading MFA status", e))?;
    record(
        auth,
        client
            .event(AuditEventType::MfaDisabled)
            .org(org_id)
            .actor_user(user_id)
            .metadata(serde_json::json!({ "device": device.id, "others": left })),
    )
    .await;
    crate::ssf::events::credential_changed(
        auth,
        user_id,
        CredentialType::App,
        CredentialChangeType::Delete,
        InitiatingEntity::User,
        "An authenticator app was removed",
    )
    .await;
    if !left {
        crate::ssf::events::assurance_changed(auth, user_id, 2, 1).await;
    }
    Ok(true)
}

/// Turn MFA off. When MFA is active, requires a current TOTP code or unused
/// backup code (not a password alone).
#[utoipa::path(
    post,
    path = "/auth/mfa/disable",
    tag = "auth",
    request_body = MfaStepUpRequest,
    responses(
        (status = 204, description = "MFA is off; the secret and backup codes are deleted"),
        (status = 400, description = "A current TOTP or backup code is required when MFA is active, or the organization requires MFA and this is the only second factor", body = ErrorResponse),
        (status = 401, description = "Wrong password or code", body = ErrorResponse),
        (status = 403, description = "Signed in through an identity provider, which does not decide the account's second factor", body = ErrorResponse),
        (status = 429, description = "Too many attempts from this address or against this account", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn disable_mfa(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<MfaStepUpRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    if let Some(refusal) = enforce_rate_limit(auth, "mfa", &client).await {
        return Ok(refusal);
    }
    super::federated::require_own_second_factor(auth, &user).await?;
    let enabled = auth
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    let required = if enabled {
        StepUpFactor::SecondFactorOnly
    } else {
        StepUpFactor::PasswordOnly
    };
    if enabled && must_keep_app(auth, user.user_id, user.org_id).await? {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the organization requires two-factor authentication".to_string(),
        ));
    }
    require_step_up(auth, &user, &body, &client, required).await?;
    auth.hardening
        .mfa
        .disable_totp(user.user_id)
        .await
        .map_err(|e| internal_error("disabling MFA", e))?;
    record(
        auth,
        client
            .event(AuditEventType::MfaDisabled)
            .org(user.org_id)
            .actor_user(user.user_id),
    )
    .await;
    crate::ssf::events::credential_changed(
        auth,
        user.user_id,
        CredentialType::App,
        CredentialChangeType::Delete,
        InitiatingEntity::User,
        "The authenticator app was removed",
    )
    .await;
    crate::ssf::events::assurance_changed(auth, user.user_id, 2, 1).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Replace every backup code with a new set, shown only here. Requires a
/// current TOTP code or unused backup code (not a password alone).
#[utoipa::path(
    post,
    path = "/auth/mfa/backup-codes",
    tag = "auth",
    request_body = MfaStepUpRequest,
    responses(
        (status = 200, description = "The new backup codes; the old ones no longer work", body = BackupCodes),
        (status = 400, description = "MFA is off, or a current TOTP or backup code was not given", body = ErrorResponse),
        (status = 401, description = "Wrong code", body = ErrorResponse),
        (status = 403, description = "Signed in through an identity provider, which does not decide the account's second factor", body = ErrorResponse),
        (status = 429, description = "Too many attempts from this address or against this account", body = ErrorResponse),
        (status = 503, description = "The server is sealed", body = ErrorResponse),
    )
)]
pub async fn regenerate_backup_codes(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<MfaStepUpRequest>,
) -> Result<Response, ApiError> {
    let auth = &state;
    if let Some(refusal) = enforce_rate_limit(auth, "mfa", &client).await {
        return Ok(refusal);
    }
    super::federated::require_own_second_factor(auth, &user).await?;
    let enabled = auth
        .hardening
        .mfa
        .is_totp_enabled(user.user_id)
        .await
        .map_err(|e| internal_error("reading MFA status", e))?;
    if !enabled {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "turn MFA on before generating backup codes".to_string(),
        ));
    }
    require_step_up(auth, &user, &body, &client, StepUpFactor::SecondFactorOnly).await?;
    let backup_codes = fresh_backup_codes(auth, &user).await?;
    record(
        auth,
        client
            .event(AuditEventType::BackupCodesRegenerated)
            .org(user.org_id)
            .actor_user(user.user_id)
            .metadata(serde_json::json!({ "backupCount": backup_codes.len() })),
    )
    .await;
    Ok(Json(BackupCodes { backup_codes }).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_in_two_steps_says_what_both_were() {
        for (first, amr) in [
            (FirstFactor::Password, &["pwd", "otp", "mfa"][..]),
            (FirstFactor::Directory, &["pwd", "otp", "mfa", "fed"]),
            (FirstFactor::IdentityProvider, &["fed", "otp", "mfa"]),
            (FirstFactor::Passkey, &["hwk", "otp", "mfa"]),
            (FirstFactor::SentCode, &["otp", "mfa"]),
            (FirstFactor::Certificate, &["x509", "hwk", "otp", "mfa"]),
        ] {
            let completed = amr_after(first, "totp");
            assert_eq!(completed, amr);
            // A later step-up of that session starts from the same factor.
            assert_eq!(first_factor_of(&completed), first);
        }
    }
}
