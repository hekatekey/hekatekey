//! The OpenID Connect standard claims of a user (OpenID Connect Core §5.1):
//! read and edited by the user (`/auth/profile`) or by a platform operator
//! (`/admin/users/{id}/profile`). Only an operator can mark a phone number
//! verified; the email address is managed by sign-up and invitations and its
//! verification by password resets, never here.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::config::EditMode;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mailer::EmailMessage;
use hekatekey_identity::oidc::{is_e164, Address, UserProfile};
use hekatekey_identity::otp_channel::{
    generate_otp_code, normalize_e164, redact_phone, OtpChannel, OtpDelivery, OtpPurpose,
    DEFAULT_OTP_TTL_SECS, MAX_OTP_ATTEMPTS,
};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use hekatekey_identity::token::{looks_like_jwt, typ_matches, verify_jws_with_pqc};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::login_hardening::{self, record_action, ClientContext};
use crate::auth::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

const PHONE_VERIFY_TYPE: &str = "phone-verify";
const PHONE_VERIFY_HEADER_TYPE: &str = "phone-verify+jwt";
const PHONE_VERIFY_REPLAY_NAMESPACE: &str = "phone-verify";
const PHONE_VERIFY_HMAC_DOMAIN: &[u8] = b"hekatekey-phone-verify-v1:";
const PHONE_VERIFY_SEND_POLICY: RateLimitPolicy = RateLimitPolicy {
    max_requests: 5,
    window: Duration::seconds(900),
};
const PHONE_VERIFY_ATTEMPTS_POLICY: RateLimitPolicy = RateLimitPolicy {
    max_requests: MAX_OTP_ATTEMPTS,
    window: Duration::seconds(DEFAULT_OTP_TTL_SECS as i64),
};

/// Request body for `POST /auth/profile/phone/send-code`.
///
/// Deliberately implements a redacted `Debug` because it may carry
/// `current_password`.
#[derive(Serialize, Deserialize, ToSchema, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhoneVerifySendRequest {
    /// Delivery channel: `"sms"`, `"whatsapp"`, or `"telegram"`.
    pub channel: String,
    /// Phone number in E.164 format (e.g. `"+5511999991234"`).
    pub phone_number: String,
    /// Account's current password (required when the account has a local
    /// password; passwordless accounts instead require a fresh direct session
    /// authenticated within the last 5 minutes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_password: Option<String>,
}

impl std::fmt::Debug for PhoneVerifySendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneVerifySendRequest")
            .field("channel", &self.channel)
            .field("phone_number", &redact_phone(&self.phone_number))
            .field(
                "current_password",
                &self.current_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Maximum age of a direct session for passwordless accounts initiating
/// self-service phone verification.
const PHONE_VERIFY_REAUTH_WINDOW: Duration = Duration::minutes(5);

async fn require_direct_non_impersonated_session(
    state: &HekatekeyState,
    user: &CurrentUser,
) -> Result<(), ApiError> {
    crate::auth::federated::require_direct_sign_in(state, user).await?;
    if let Some(auth) = state
        .provider
        .oidc
        .session_authentication(user.session_id)
        .await
        .map_err(|e| internal_error("reading session authentication", e))?
    {
        if auth.amr.iter().any(|m| m == "imp") {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "impersonated sessions cannot verify a phone number",
            ));
        }
    }
    Ok(())
}

async fn require_phone_verify_reauth(
    state: &HekatekeyState,
    client: &ClientContext,
    user: &CurrentUser,
    current_password: Option<&str>,
) -> Result<(), ApiError> {
    let has_local_password = match state.credentials.get_password_hash(user.user_id).await {
        Ok(_) => true,
        Err(e) if e.is_not_found() => false,
        Err(e) => return Err(internal_error("checking account credentials", e)),
    };
    if has_local_password {
        let Some(typed) = current_password.filter(|p| !p.is_empty()) else {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "currentPassword is required to verify a phone number",
            ));
        };
        let _turn = crate::ldap::password::turn(state, user.user_id).await?;
        if login_hardening::is_account_locked(state, user.user_id, Some(user.org_id)).await? {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed attempts; try again later",
            ));
        }
        let account = state
            .orgs
            .get_user(user.user_id)
            .await
            .map_err(|e| internal_error("loading the user", e))?;
        let passed = crate::ldap::password::verify(state, account, typed).await?;
        if !passed {
            login_hardening::record_credential_failure(
                state,
                user.user_id,
                Some(user.org_id),
                FailedFactor::Password,
                client,
            )
            .await;
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "current password is incorrect",
            ));
        }
        return Ok(());
    }

    // Passwordless account: require a fresh direct session (auth_time within 5 minutes).
    let fresh = state
        .provider
        .oidc
        .session_authentication(user.session_id)
        .await
        .map_err(|e| internal_error("reading session authentication", e))?
        .is_some_and(|auth| Utc::now() - auth.auth_time <= PHONE_VERIFY_REAUTH_WINDOW);
    if !fresh {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "reauthentication_required: sign in again before verifying a phone number",
        ));
    }
    Ok(())
}

/// Response body for `POST /auth/profile/phone/send-code`.
#[derive(Serialize, Deserialize, ToSchema, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PhoneVerifySendResponse {
    /// Signed single-use verification token to submit alongside the 6-digit code.
    pub verification_token: String,
    /// Channel used to deliver the verification code.
    pub channel: String,
    /// Redacted recipient phone number.
    pub phone_number: String,
    /// Token lifetime in seconds.
    pub expires_in: u64,
}

/// Request body for `POST /auth/profile/phone/verify-code`.
#[derive(Serialize, Deserialize, ToSchema, Clone, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhoneVerifyConfirmRequest {
    /// Token returned by `POST /auth/profile/phone/send-code`.
    pub verification_token: String,
    /// The 6-digit one-time passcode delivered over SMS, WhatsApp, or Telegram.
    pub code: String,
}

type HmacSha256 = Hmac<Sha256>;

fn update_len_prefixed(mac: &mut HmacSha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
}

fn phone_verify_mac(
    hmac_key: &[u8; 32],
    jti: &str,
    salt_hex: &str,
    channel: OtpChannel,
    phone: &str,
    code: &str,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(hmac_key).expect("HMAC accepts 32-byte keys");
    update_len_prefixed(&mut mac, PHONE_VERIFY_HMAC_DOMAIN);
    update_len_prefixed(&mut mac, jti.as_bytes());
    update_len_prefixed(&mut mac, salt_hex.as_bytes());
    update_len_prefixed(&mut mac, channel.as_str().as_bytes());
    update_len_prefixed(&mut mac, phone.as_bytes());
    update_len_prefixed(&mut mac, code.as_bytes());
    mac.finalize().into_bytes().into()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = [0u8; 32];
    for (idx, pair) in pairs.iter().enumerate() {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        out[idx] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// A user's standard claims. camelCase JSON; every field optional.
#[derive(Serialize, Deserialize, ToSchema, Default, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ProfileDocument {
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub middle_name: Option<String>,
    pub nickname: Option<String>,
    /// Clients of an organization where the user has a user name of their own
    /// read that one instead.
    pub preferred_username: Option<String>,
    /// https URL of a profile page.
    pub profile: Option<String>,
    /// https URL of an image.
    pub picture: Option<String>,
    pub website: Option<String>,
    pub gender: Option<String>,
    /// `YYYY-MM-DD`, `0000-MM-DD` or `YYYY`.
    pub birthdate: Option<String>,
    /// IANA time zone (`America/Sao_Paulo`).
    pub zoneinfo: Option<String>,
    /// BCP 47 (`pt-BR`).
    pub locale: Option<String>,
    /// E.164 (`+5511999990000`).
    pub phone_number: Option<String>,
    /// Operators only.
    pub phone_number_verified: Option<bool>,
    #[schema(value_type = Option<Object>)]
    pub address: Option<Address>,
    /// Read-only.
    pub email: Option<String>,
    /// Read-only.
    pub email_verified: Option<bool>,
}

fn document(profile: UserProfile) -> ProfileDocument {
    ProfileDocument {
        name: profile.name,
        given_name: profile.given_name,
        family_name: profile.family_name,
        middle_name: profile.middle_name,
        nickname: profile.nickname,
        preferred_username: profile.preferred_username,
        profile: profile.profile,
        picture: profile.picture,
        website: profile.website,
        gender: profile.gender,
        birthdate: profile.birthdate,
        zoneinfo: profile.zoneinfo,
        locale: profile.locale,
        phone_number: profile.phone_number,
        phone_number_verified: profile.phone_number_verified,
        address: profile.address,
        email: profile.email,
        email_verified: profile.email_verified,
    }
}

/// The profile the organization's clients read: a member's own user name
/// there is their `preferred_username`, whatever the profile offers.
pub(super) async fn member_profile(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<UserProfile>, ApiError> {
    let profile = state.provider.oidc.user_profile(user_id).await;
    let Some(mut profile) = profile.map_err(|e| internal_error("loading the profile", e))? else {
        return Ok(None);
    };
    crate::auth::sign_in_name::fill_email(&state.storage, org_id, user_id, &mut profile)
        .await
        .map_err(|e| internal_error("reading a directory's email", e))?;
    if let Some(realm) = crate::keycloak::current() {
        // As in the realm's access tokens, also for a member without a name
        // of their own.
        let name = crate::keycloak::claims::username(&realm, user_id).await;
        profile.preferred_username = name.map_err(|e| internal_error("reading a user name", e))?;
    } else if let Some(name) = crate::auth::sign_in_name::user_name(state, org_id, user_id).await? {
        profile.preferred_username = Some(name);
    }
    Ok(Some(profile))
}

fn valid_birthdate(raw: &str) -> bool {
    let digits = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_digit());
    match raw.split('-').collect::<Vec<_>>().as_slice() {
        [year] => digits(year, 4),
        [year, month, day] => {
            digits(year, 4)
                && digits(month, 2)
                && digits(day, 2)
                && (1..=12).contains(&month.parse::<u32>().unwrap_or(0))
                && (1..=31).contains(&day.parse::<u32>().unwrap_or(0))
        }
        _ => false,
    }
}

/// Validate `input` into a profile. `operator` may set verification flags.
pub fn validate(input: &ProfileDocument, operator: bool) -> Result<UserProfile, String> {
    let mut problems = Vec::new();
    let text = |value: &Option<String>, field: &str, problems: &mut Vec<String>| {
        if let Some(value) = value {
            if value.trim().is_empty() || value.chars().count() > 200 {
                problems.push(format!("{field}: 1 to 200 characters"));
            }
        }
    };
    text(&input.name, "name", &mut problems);
    text(&input.given_name, "givenName", &mut problems);
    text(&input.family_name, "familyName", &mut problems);
    text(&input.middle_name, "middleName", &mut problems);
    text(&input.nickname, "nickname", &mut problems);
    text(
        &input.preferred_username,
        "preferredUsername",
        &mut problems,
    );
    text(&input.gender, "gender", &mut problems);
    for (field, value) in [
        ("profile", &input.profile),
        ("picture", &input.picture),
        ("website", &input.website),
    ] {
        if let Some(value) = value {
            let ok = url::Url::parse(value)
                .is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some());
            if !ok {
                problems.push(format!("{field}: an absolute https URL"));
            }
        }
    }
    if let Some(birthdate) = &input.birthdate {
        if !valid_birthdate(birthdate) {
            problems.push("birthdate: YYYY-MM-DD, 0000-MM-DD or YYYY".into());
        }
    }
    if let Some(zone) = &input.zoneinfo {
        if hekatekey_identity::org_store::validate_timezone(zone).is_err() {
            problems.push("zoneinfo: an IANA time zone".into());
        }
    }
    if let Some(locale) = &input.locale {
        let ok = !locale.is_empty()
            && locale.len() <= 35
            && locale.split('-').all(|part| {
                !part.is_empty()
                    && part.len() <= 8
                    && part.chars().all(|c| c.is_ascii_alphanumeric())
            });
        if !ok {
            problems.push("locale: a BCP 47 language tag".into());
        }
    }
    let mut canonical_phone = input.phone_number.clone();
    if let Some(phone) = &input.phone_number {
        if input.phone_number_verified == Some(true) {
            match normalize_e164(phone) {
                Ok(canon) => canonical_phone = Some(canon),
                Err(_) => problems.push(
                    "phoneNumber: verified phone must be canonical E.164 without extension, like +5511999990000"
                        .into(),
                ),
            }
        } else if !is_e164(phone) {
            problems.push("phoneNumber: E.164, like +5511999990000".into());
        }
    }
    if input.phone_number_verified.is_some() && !operator {
        problems.push("phoneNumberVerified: only operators can set it".into());
    }
    if input.phone_number_verified == Some(true) && input.phone_number.is_none() {
        problems.push("phoneNumberVerified: needs a phone number".into());
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    Ok(UserProfile {
        name: input.name.clone(),
        given_name: input.given_name.clone(),
        family_name: input.family_name.clone(),
        middle_name: input.middle_name.clone(),
        nickname: input.nickname.clone(),
        preferred_username: input.preferred_username.clone(),
        profile: input.profile.clone(),
        picture: input.picture.clone(),
        website: input.website.clone(),
        email: None,
        email_verified: None,
        gender: input.gender.clone(),
        birthdate: input.birthdate.clone(),
        zoneinfo: input.zoneinfo.clone(),
        locale: input.locale.clone(),
        phone_number: canonical_phone,
        phone_number_verified: input.phone_number_verified,
        address: input.address.clone(),
        updated_at: None,
    })
}

async fn load(state: &HekatekeyState, user_id: Uuid) -> Result<ProfileDocument, ApiError> {
    state
        .provider
        .oidc
        .user_profile(user_id)
        .await
        .map_err(|e| internal_error("loading the profile", e))?
        .map(document)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such user"))
}

async fn store(
    state: &HekatekeyState,
    user_id: Uuid,
    input: ProfileDocument,
    operator: bool,
) -> Result<ProfileDocument, ApiError> {
    let mut profile =
        validate(&input, operator).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    if !operator {
        // Keep the verification flag an operator set, unless the number changed.
        let current = load(state, user_id).await?;
        let names =
            |of: &ProfileDocument| [&of.name, &of.given_name, &of.family_name].map(Clone::clone);
        if names(&input) != names(&current) {
            let mode = crate::ldap::password::edit_mode(state, user_id).await;
            let mode = mode.map_err(|e| internal_error("reading a member's directory", e))?;
            if matches!(mode, Some(EditMode::ReadOnly | EditMode::Writable)) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "your name is kept in the organization's directory: change it there",
                ));
            }
        }
        profile.phone_number_verified = current
            .phone_number_verified
            .filter(|_| current.phone_number == profile.phone_number);
    }
    if profile.phone_number_verified == Some(true) {
        if let Some(phone) = profile.phone_number.as_deref() {
            if let Some(existing_uid) = state
                .provider
                .oidc
                .user_by_verified_phone(phone)
                .await
                .map_err(|e| internal_error("checking verified phone uniqueness", e))?
            {
                if existing_uid != user_id {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "this phone number is already verified on another account",
                    ));
                }
            }
        }
    }
    state
        .provider
        .oidc
        .set_user_profile(user_id, &profile)
        .await
        .map_err(|e| match e {
            hekatekey_core::Error::Conflict(msg) => ApiError::new(StatusCode::CONFLICT, msg),
            other => internal_error("saving the profile", other),
        })?;
    load(state, user_id).await
}

/// The signed-in user's standard claims.
#[utoipa::path(get, path = "/auth/profile", tag = "auth",
    responses((status = 200, description = "The profile", body = ProfileDocument),
              (status = 401, description = "Not signed in", body = ErrorResponse)))]
pub async fn get_profile(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<ProfileDocument>, ApiError> {
    Ok(Json(load(&state, user.user_id).await?))
}

/// Replace the signed-in user's standard claims (not the email address).
#[utoipa::path(put, path = "/auth/profile", tag = "auth", request_body = ProfileDocument,
    responses((status = 200, description = "Saved", body = ProfileDocument),
              (status = 400, description = "Invalid", body = ErrorResponse),
              (status = 403, description = "The name is kept in the organization's directory", body = ErrorResponse)))]
pub async fn put_profile(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Json(input): Json<ProfileDocument>,
) -> Result<Json<ProfileDocument>, ApiError> {
    if crate::auth::federated::is_impersonated_session(&state, user.session_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "an impersonated session cannot modify the profile",
        ));
    }
    Ok(Json(store(&state, user.user_id, input, false).await?))
}

/// Send a one-time verification code via SMS, WhatsApp, or Telegram to prove
/// ownership of a phone number before marking `phoneNumberVerified = true` on
/// the caller's OIDC profile. Requires a direct (non-federated,
/// non-impersonated) session and re-authentication (`currentPassword` for
/// password accounts, or authentication within 5 minutes for passwordless
/// accounts).
#[utoipa::path(post, path = "/auth/profile/phone/send-code", tag = "auth",
    request_body = PhoneVerifySendRequest,
    responses(
        (status = 200, description = "Verification code sent (or non-enumerating dummy response if number is already claimed)", body = PhoneVerifySendResponse),
        (status = 400, description = "Unsupported channel or invalid E.164 phone number", body = ErrorResponse),
        (status = 401, description = "Not signed in or invalid currentPassword", body = ErrorResponse),
        (status = 403, description = "Federated/impersonated session, disabled account, or stale passwordless session", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    ))]
pub async fn send_phone_verification_code(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(input): Json<PhoneVerifySendRequest>,
) -> Result<Json<PhoneVerifySendResponse>, ApiError> {
    if crate::auth::admin_routes::user_disabled(&state, user.user_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this account is disabled",
        ));
    }
    require_direct_non_impersonated_session(&state, &user).await?;
    let channel: OtpChannel = input.channel.parse().map_err(|e: hekatekey_core::Error| {
        ApiError::new(StatusCode::BAD_REQUEST, e.to_string())
    })?;
    if !matches!(
        channel,
        OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "phone verification requires the `sms`, `whatsapp`, or `telegram` channel",
        ));
    }
    if !state.otp_sender.supports(channel) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "OTP channel `{}` is not enabled on this server",
                channel.as_str()
            ),
        ));
    }
    let phone = normalize_e164(&input.phone_number)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;

    if let Some(over) =
        login_hardening::enforce_rate_limit(&state, "phone_verify_send", &client).await
    {
        return Err(ApiError::new(
            over.status(),
            "rate limit exceeded; try again shortly",
        ));
    }
    require_phone_verify_reauth(&state, &client, &user, input.current_password.as_deref()).await?;
    if let Err(over) = login_hardening::count_request(
        &state,
        "phone_verify_user",
        &user.user_id.to_string(),
        &client,
        PHONE_VERIFY_SEND_POLICY,
    )
    .await
    {
        return Err(ApiError::new(over.status, over.message));
    }
    let phone_bucket = super::interaction::sha256_hex(&phone);
    if let Err(over) = login_hardening::count_request(
        &state,
        "phone_verify_target",
        &phone_bucket,
        &client,
        PHONE_VERIFY_SEND_POLICY,
    )
    .await
    {
        return Err(ApiError::new(over.status, over.message));
    }

    let claimed_by_other = state
        .provider
        .oidc
        .user_by_verified_phone(&phone)
        .await
        .map_err(|e| internal_error("checking verified phone uniqueness", e))?
        .is_some_and(|existing_uid| existing_uid != user.user_id);

    let hmac_key = state.otp_hmac_key()?;
    let settings = state.global_settings().await?;
    let now = Utc::now();
    let ttl_i64 = i64::try_from(DEFAULT_OTP_TTL_SECS).unwrap_or(300);
    let expires = now + Duration::seconds(ttl_i64);
    let jti = Uuid::new_v4().to_string();
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let salt_hex = encode_hex(&salt);

    // Anti-enumeration: if another account already owns this verified phone
    // number, mint an unusable dummy verification token and send NO OTP code
    // while returning the exact same `200 OK` response shape. Uniqueness is
    // still strictly enforced on `verify-code` (409 Conflict).
    let (code, mac_hex) = if claimed_by_other {
        let mut dummy_mac = [0u8; 32];
        OsRng.fill_bytes(&mut dummy_mac);
        (None, encode_hex(&dummy_mac))
    } else {
        let code = generate_otp_code();
        let mac = phone_verify_mac(&hmac_key, &jti, &salt_hex, channel, &phone, &code);
        (Some(code), encode_hex(&mac))
    };

    let claims = json!({
        "sub": user.user_id,
        "phone": phone,
        "channel": channel.as_str(),
        "jti": jti,
        "salt": salt_hex,
        "mac": mac_hex,
        "iat": now.timestamp(),
        "exp": expires.timestamp(),
        "typ": PHONE_VERIFY_TYPE,
    });
    let verification_token = state
        .tokens
        .sign(
            settings.tokens.signing_algorithm,
            Some(PHONE_VERIFY_HEADER_TYPE),
            &claims,
        )
        .await
        .map_err(|e| internal_error("signing phone verification token", e))?;

    let redacted = redact_phone(&phone);
    if let Some(code) = code {
        let realm_name = crate::keycloak::current()
            .map(|r| r.name)
            .unwrap_or_else(|| crate::ui::render::DEFAULT_NAME.to_string());
        let delivery = OtpDelivery {
            channel,
            recipient: phone,
            code,
            ttl_seconds: DEFAULT_OTP_TTL_SECS,
            purpose: OtpPurpose::VerifyPhone,
            locale: None,
            realm_name,
        };
        // Dispatch outbound delivery asynchronously so upstream gateway
        // failures or latency cannot distinguish unclaimed vs already-claimed
        // phone numbers.
        let async_state = state.clone();
        let async_client = client.clone();
        let async_user = user;
        let async_redacted = redacted.clone();
        tokio::spawn(async move {
            match async_state.otp_sender.send(&delivery).await {
                Ok(()) => {
                    record_action(
                        &async_state,
                        &async_client,
                        &async_user,
                        AuditEventType::MfaChallengeIssued,
                        None,
                        Some(async_user.user_id),
                        json!({
                            "purpose": "verify_phone",
                            "channel": channel.as_str(),
                            "recipient": async_redacted,
                        }),
                    )
                    .await;
                }
                Err(err) => {
                    tracing::warn!(
                        user_id = %async_user.user_id,
                        channel = channel.as_str(),
                        recipient = %async_redacted,
                        error = %err,
                        "asynchronous phone verification OTP delivery failed"
                    );
                }
            }
        });
    }

    Ok(Json(PhoneVerifySendResponse {
        verification_token,
        channel: channel.as_str().to_string(),
        phone_number: redacted,
        expires_in: DEFAULT_OTP_TTL_SECS,
    }))
}

/// Confirm a phone verification code sent by `POST /auth/profile/phone/send-code`.
/// Consumes the verification token atomically (`jwt_replay`) and sets
/// `phoneNumber` + `phoneNumberVerified = true` on the signed-in user's profile.
#[utoipa::path(post, path = "/auth/profile/phone/verify-code", tag = "auth",
    request_body = PhoneVerifyConfirmRequest,
    responses(
        (status = 200, description = "Phone number verified and saved", body = ProfileDocument),
        (status = 400, description = "Invalid, expired, or already-used token or wrong code", body = ErrorResponse),
        (status = 401, description = "Not signed in", body = ErrorResponse),
        (status = 409, description = "Phone number is already verified on another account", body = ErrorResponse),
        (status = 429, description = "Too many verification attempts", body = ErrorResponse)
    ))]
pub async fn verify_phone_verification_code(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(input): Json<PhoneVerifyConfirmRequest>,
) -> Result<Json<ProfileDocument>, ApiError> {
    if crate::auth::admin_routes::user_disabled(&state, user.user_id).await? {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this account is disabled",
        ));
    }
    require_direct_non_impersonated_session(&state, &user).await?;
    if let Some(over) =
        login_hardening::enforce_rate_limit(&state, "phone_verify_confirm", &client).await
    {
        return Err(ApiError::new(
            over.status(),
            "rate limit exceeded; try again shortly",
        ));
    }
    if !looks_like_jwt(&input.verification_token) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or expired phone verification token",
        ));
    }
    let settings = state.global_settings().await?;
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| internal_error("reading token signing keys", e))?;
    let verified = verify_jws_with_pqc(&input.verification_token, &jwks, settings.tokens.pqc_only)
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid or expired phone verification token",
            )
        })?;
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| typ_matches(typ, PHONE_VERIFY_HEADER_TYPE))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or expired phone verification token",
        ));
    }
    let claims: Map<String, Value> = serde_json::from_slice(&verified.payload).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or expired phone verification token",
        )
    })?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let now = Utc::now();
    let exp = claims.get("exp").and_then(Value::as_i64);
    let sub = text("sub").and_then(|s| Uuid::parse_str(s).ok());
    let channel: Option<OtpChannel> = text("channel").and_then(|c| c.parse().ok()).filter(|c| {
        matches!(
            c,
            OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram
        )
    });
    let phone = text("phone").filter(|p| is_e164(p)).map(str::to_string);
    let jti = text("jti").map(str::to_string);
    let salt_hex = text("salt").map(str::to_string);
    let expected_mac = text("mac").and_then(decode_hex_32);
    let expires = exp.and_then(|secs| DateTime::from_timestamp(secs, 0));

    let (Some(channel), Some(phone), Some(jti), Some(salt_hex), Some(expected_mac), Some(expires)) =
        (channel, phone, jti, salt_hex, expected_mac, expires)
    else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or expired phone verification token",
        ));
    };
    if text("typ") != Some(PHONE_VERIFY_TYPE) || sub != Some(user.user_id) || now >= expires {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or expired phone verification token",
        ));
    }

    // Per-token attempt cap (5 attempts max) enforced before MAC comparison.
    if let Err(over) = login_hardening::count_request(
        &state,
        "phone_verify_attempts",
        &jti,
        &client,
        PHONE_VERIFY_ATTEMPTS_POLICY,
    )
    .await
    {
        return Err(ApiError::new(
            over.status,
            "too many verification attempts; request a new code",
        ));
    }

    let hmac_key = state.otp_hmac_key()?;
    let normalized_code: String = input.code.chars().filter(|c| !c.is_whitespace()).collect();
    let candidate_mac = phone_verify_mac(
        &hmac_key,
        &jti,
        &salt_hex,
        channel,
        &phone,
        &normalized_code,
    );
    if !bool::from(candidate_mac.ct_eq(&expected_mac)) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid verification code",
        ));
    }

    // Atomic single-use consumption across every storage backend.
    let first = state
        .storage
        .jwt_replay
        .record(PHONE_VERIFY_REPLAY_NAMESPACE, &jti, expires)
        .await
        .map_err(|e| internal_error("recording phone verification token consumption", e))?;
    if !first {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "verification token has already been used",
        ));
    }

    if let Some(existing_uid) = state
        .provider
        .oidc
        .user_by_verified_phone(&phone)
        .await
        .map_err(|e| internal_error("checking verified phone uniqueness", e))?
    {
        if existing_uid != user.user_id {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "this phone number is already verified on another account",
            ));
        }
    }

    let mut profile = state
        .provider
        .oidc
        .user_profile(user.user_id)
        .await
        .map_err(|e| internal_error("loading the profile", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such user"))?;
    let notify_email = profile
        .email
        .clone()
        .filter(|e| !e.is_empty() && profile.email_verified == Some(true));
    let previous_phone = profile.phone_number.clone();
    profile.phone_number = Some(phone.clone());
    profile.phone_number_verified = Some(true);
    state
        .provider
        .oidc
        .set_user_profile(user.user_id, &profile)
        .await
        .map_err(|e| match e {
            hekatekey_core::Error::Conflict(msg) => ApiError::new(StatusCode::CONFLICT, msg),
            other => internal_error("saving verified phone number", other),
        })?;

    let redacted = redact_phone(&phone);
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::UserUpdated,
        None,
        Some(user.user_id),
        json!({
            "action": "phone_verified",
            "channel": channel.as_str(),
            "phone": redacted,
        }),
    )
    .await;

    // Best-effort security alert to the user's verified email when a new
    // verified phone number is attached.
    if previous_phone.as_deref() != Some(phone.as_str()) {
        if let Some(to) = notify_email {
            let mailer = state.mailer(&settings);
            if mailer.delivers() {
                let message = EmailMessage {
                    to,
                    subject: "A verified phone number was added to your account".to_string(),
                    text_body: format!(
                        "The phone number {redacted} was verified on your account via {}. \
                         If you did not make this change, sign in immediately and secure your account.",
                        channel.as_str()
                    ),
                    html_body: None,
                };
                tokio::spawn(async move {
                    if let Err(err) = mailer.send(&message).await {
                        tracing::warn!(error = %err, "sending phone verification security alert failed");
                    }
                });
            }
        }
    }

    Ok(Json(load(&state, user.user_id).await?))
}

/// Replace any user's standard claims (platform operators).
#[utoipa::path(put, path = "/admin/users/{user_id}/profile", tag = "admin", request_body = ProfileDocument,
    params(("user_id" = Uuid, Path, description = "The user")),
    responses((status = 200, description = "Saved", body = ProfileDocument),
              (status = 403, description = "Not a platform operator", body = ErrorResponse)))]
pub async fn admin_put_profile(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(user_id): Path<Uuid>,
    Json(input): Json<ProfileDocument>,
) -> Result<Json<ProfileDocument>, ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let stored = store(&state, user_id, input, true).await?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::UserUpdated,
        None,
        Some(user_id),
        serde_json::json!({}),
    )
    .await;
    Ok(Json(stored))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_validated_and_only_operators_verify_phones() {
        let good = ProfileDocument {
            given_name: Some("Ada".into()),
            birthdate: Some("1815-12-10".into()),
            zoneinfo: Some("Europe/London".into()),
            locale: Some("en-GB".into()),
            phone_number: Some("+442071234567".into()),
            picture: Some("https://example.com/ada.png".into()),
            ..ProfileDocument::default()
        };
        assert!(validate(&good, false).is_ok());
        let mut verified = good.clone();
        verified.phone_number_verified = Some(true);
        assert!(validate(&verified, false).is_err());
        assert!(validate(&verified, true).is_ok());
        let bad = ProfileDocument {
            birthdate: Some("10/12/1815".into()),
            zoneinfo: Some("Mars/Olympus".into()),
            phone_number: Some("555-1234".into()),
            picture: Some("http://example.com/a.png".into()),
            ..ProfileDocument::default()
        };
        let problems = validate(&bad, true).unwrap_err();
        for field in ["birthdate", "zoneinfo", "phoneNumber", "picture"] {
            assert!(problems.contains(field), "{field}: {problems}");
        }
    }

    #[test]
    fn phone_verify_mac_is_keyed_and_domain_bound() {
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let m1 = phone_verify_mac(
            &key_a,
            "jti-1",
            "salt-1",
            OtpChannel::Sms,
            "+5511999991234",
            "123456",
        );
        let m2 = phone_verify_mac(
            &key_a,
            "jti-1",
            "salt-1",
            OtpChannel::Sms,
            "+5511999991234",
            "123456",
        );
        assert_eq!(m1, m2);
        // Different key, channel, jti, phone, or code produces a distinct MAC.
        assert_ne!(
            m1,
            phone_verify_mac(
                &key_b,
                "jti-1",
                "salt-1",
                OtpChannel::Sms,
                "+5511999991234",
                "123456"
            )
        );
        assert_ne!(
            m1,
            phone_verify_mac(
                &key_a,
                "jti-1",
                "salt-1",
                OtpChannel::WhatsApp,
                "+5511999991234",
                "123456"
            )
        );
        assert_ne!(
            m1,
            phone_verify_mac(
                &key_a,
                "jti-2",
                "salt-1",
                OtpChannel::Sms,
                "+5511999991234",
                "123456"
            )
        );
        assert_ne!(
            m1,
            phone_verify_mac(
                &key_a,
                "jti-1",
                "salt-1",
                OtpChannel::Sms,
                "+5511999991235",
                "123456"
            )
        );
        assert_ne!(
            m1,
            phone_verify_mac(
                &key_a,
                "jti-1",
                "salt-1",
                OtpChannel::Sms,
                "+5511999991234",
                "123457"
            )
        );
        assert_eq!(decode_hex_32(&encode_hex(&m1)), Some(m1));
    }
}
