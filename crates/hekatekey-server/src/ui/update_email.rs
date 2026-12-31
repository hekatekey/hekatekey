//! Signed, single-use confirmation links for `UPDATE_EMAIL`.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use hekatekey_identity::mailer::public_link;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::Role;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::auth::login_hardening::ClientContext;
use crate::auth::{required_actions, HekatekeyState};
use crate::keycloak::{account, mail};
use crate::scim::service;
use crate::ui::{letters::Letters, render};
use crate::ApiError;

const TYPE: &str = "update-email";

pub(crate) enum RequestOutcome {
    Sent,
    Unchanged,
    Invalid,
}

fn issuer(org_id: Uuid, settings: &crate::settings::EffectiveSettings) -> Result<String, ApiError> {
    let base = settings.issuer.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "UPDATE_EMAIL requires an issuer".to_string(),
        )
    })?;
    Ok(match crate::keycloak::current() {
        Some(realm) if realm.org_id == org_id => realm.issuer_under(base),
        _ => base.to_string(),
    })
}

pub(crate) async fn request(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    new_email: &str,
) -> Result<RequestOutcome, ApiError> {
    let Ok(email) = crate::auth::routes::normalize_email(new_email) else {
        return Ok(RequestOutcome::Invalid);
    };
    let record = account::member(state, org_id, user_id).await?;
    if account::email(&record).is_some_and(|current| current.eq_ignore_ascii_case(&email)) {
        return Ok(RequestOutcome::Unchanged);
    }
    if state.orgs.get_user_by_email(&email).await.is_ok() {
        return Ok(RequestOutcome::Invalid);
    }
    let settings = state.org_settings(org_id).await?;
    let issuer = issuer(org_id, &settings)?;
    let now = Utc::now();
    let expires = now + settings.user_link_ttl;
    let jti = Uuid::new_v4().to_string();
    let claims = json!({
        "iss": issuer,
        "sub": user_id,
        "org": org_id,
        "email": email,
        "jti": jti,
        "iat": now.timestamp(),
        "exp": expires.timestamp(),
        "typ": TYPE,
    });
    let token = state
        .tokens
        .sign(settings.tokens.signing_algorithm, Some("JWT"), &claims)
        .await
        .map_err(|e| crate::internal_error("signing an email confirmation", e))?;
    let link = public_link(&issuer, &format!("/login/update-email?token={token}"));
    let letters = Letters::of(state, Some(org_id), crate::ui::i18n::Locale::En).await;
    let message = letters.update_email(&email, &link, settings.user_link_ttl.num_minutes());
    let mailer = mail::mailer_of(state, org_id, &settings)
        .await
        .map_err(|e| crate::internal_error("loading the realm mailer", e))?;
    mailer
        .send(&message)
        .await
        .map_err(|e| crate::internal_error("sending an email confirmation", e))?;
    Ok(RequestOutcome::Sent)
}

#[derive(Deserialize)]
pub(crate) struct TokenQuery {
    token: String,
}

async fn verified_claims(
    state: &HekatekeyState,
    token: &str,
    issuer: &str,
    org_id: Uuid,
) -> Result<Option<(Uuid, String, String, DateTime<Utc>)>, ApiError> {
    if !hekatekey_identity::token::looks_like_jwt(token) {
        return Ok(None);
    }
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| crate::internal_error("reading token signing keys", e))?;
    let Ok(verified) = hekatekey_identity::token::verify_jws(token, &jwks) else {
        return Ok(None);
    };
    let Ok(claims) = serde_json::from_slice::<Map<String, Value>>(&verified.payload) else {
        return Ok(None);
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let exp = claims.get("exp").and_then(Value::as_i64);
    let valid = text("typ") == Some(TYPE)
        && text("iss") == Some(issuer)
        && text("org") == Some(org_id.to_string().as_str())
        && exp.is_some_and(|exp| exp > Utc::now().timestamp());
    if !valid {
        return Ok(None);
    }
    let user_id = text("sub").and_then(|raw| Uuid::parse_str(raw).ok());
    let email = text("email").map(str::to_string);
    let jti = text("jti").map(str::to_string);
    let expires = exp.and_then(|seconds| DateTime::from_timestamp(seconds, 0));
    Ok(match (user_id, email, jti, expires) {
        (Some(user_id), Some(email), Some(jti), Some(expires)) => {
            Some((user_id, email, jti, expires))
        }
        _ => None,
    })
}

#[utoipa::path(get, path = "/login/update-email", security(()), tag = "oauth",
    params(("token" = String, Query, description = "The single-use confirmation token")),
    responses((status = 200, description = "Email updated", content_type = "text/html", body = String),
              (status = 400, description = "Invalid, expired or used token", content_type = "text/html", body = String)))]
pub async fn confirm(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let locale = render::locale_for(&headers, &[], None);
    let org_id = match crate::keycloak::current() {
        Some(realm) => realm.org_id,
        None => {
            return render::error_page(
                &state,
                &headers,
                None,
                locale,
                "invalid_request",
                "error.invalid_request",
            )
            .await
        }
    };
    let result = confirm_in(&state, &client, org_id, &query.token).await;
    match result {
        Ok(true) => {
            render::render_page(
                &state,
                Some(org_id),
                locale,
                crate::ui::templates::Page::Result,
                json!({
                    "client": {},
                    "result": { "kind": "updateEmail", "outcome": "approved" },
                }),
                StatusCode::OK,
            )
            .await
        }
        Ok(false) => {
            render::error_page(
                &state,
                &headers,
                Some(org_id),
                locale,
                "invalid_request",
                "error.update_email_token",
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

async fn confirm_in(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    token: &str,
) -> Result<bool, ApiError> {
    let settings = state.org_settings(org_id).await?;
    let issuer = issuer(org_id, &settings)?;
    let Some((user_id, email, jti, expires)) =
        verified_claims(state, token, &issuer, org_id).await?
    else {
        return Ok(false);
    };
    let Ok(email) = crate::auth::routes::normalize_email(&email) else {
        return Ok(false);
    };
    let namespace = format!("update-email:{org_id}");
    let first = state
        .storage
        .jwt_replay
        .record(&namespace, &jti, expires)
        .await
        .map_err(|e| crate::internal_error("consuming an email confirmation", e))?;
    if !first {
        return Ok(false);
    }
    let ctx = account::self_service(state, org_id, user_id, Role::Owner, client.clone()).await?;
    let mut operations = vec![json!({
        "op": "replace",
        "path": "emails",
        "value": [{ "value": email, "primary": true, "type": "work" }],
    })];
    if settings.registration_email_as_username {
        operations.push(json!({
            "op": "replace", "path": "userName", "value": email,
        }));
    }
    let patch = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    });
    service::patch_user_and_email(&ctx, &user_id.to_string(), &patch, Some(&email))
        .await
        .map_err(account::scim_error)?;
    state
        .storage
        .oidc
        .set_email_verified(user_id, true)
        .await
        .map_err(|e| crate::internal_error("marking the new email verified", e))?;
    if let Some(store) = &state.storage.required_actions {
        store
            .set_verified_email(org_id, user_id, Some(&email))
            .await
            .map_err(|e| crate::internal_error("marking the realm email verified", e))?;
    }
    required_actions::completed(
        state,
        client,
        org_id,
        user_id,
        hekatekey_identity::required_actions::RequiredAction::UpdateEmail,
    )
    .await?;
    state
        .sessions
        .end_sign_ins(user_id, None)
        .await
        .map_err(|e| crate::internal_error("ending sign-ins", e))?;
    crate::auth::admin_routes::sign_out_in_org(
        state,
        org_id,
        user_id,
        FamilyRevocationReason::Revoked,
    )
    .await
    .map_err(|e| crate::internal_error("signing the account out", e))?;
    Ok(true)
}
