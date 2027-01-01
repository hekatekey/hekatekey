//! The OpenID Connect standard claims of a user (OpenID Connect Core §5.1):
//! read and edited by the user (`/auth/profile`) or by a platform operator
//! (`/admin/users/{id}/profile`). Only an operator can mark a phone number
//! verified; the email address is managed by sign-up and invitations and its
//! verification by password resets, never here.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::config::EditMode;
use hekatekey_identity::oidc::{is_e164, Address, UserProfile};
use hekatekey_identity::otp_channel::normalize_e164;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::login_hardening::{record_action, ClientContext};
use crate::auth::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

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
}
