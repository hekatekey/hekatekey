//! Signed, single-use confirmation links for `UPDATE_EMAIL`.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use hekatekey_identity::mailer::public_link;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::SigningAlgorithm;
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
const HEADER_TYPE: &str = "update-email+jwt";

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
    federated: bool,
    new_email: &str,
) -> Result<RequestOutcome, ApiError> {
    if federated {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you signed in through your organization's identity provider; sign in directly to \
             update your email",
        ));
    }
    let Ok(email) = crate::auth::routes::normalize_email(new_email) else {
        return Ok(RequestOutcome::Invalid);
    };
    let record = account::member(state, org_id, user_id).await?;
    let old_email = account::email(&record);
    if old_email
        .as_ref()
        .is_some_and(|current| current.eq_ignore_ascii_case(&email))
    {
        return Ok(RequestOutcome::Unchanged);
    }
    if state.orgs.get_user_by_email(&email).await.is_ok() {
        return Ok(RequestOutcome::Invalid);
    }
    let membership = state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .map_err(|e| crate::internal_error("reading membership", e))?;
    if membership.status != MemberStatus::Active {
        return Ok(RequestOutcome::Invalid);
    }
    let acting_as = if membership.role == Role::Owner {
        Role::Owner
    } else {
        Role::Admin
    };
    let settings = state.org_settings(org_id).await?;
    let issuer = issuer(org_id, &settings)?;
    let pending = required_actions::outstanding(state, org_id, user_id, &[])
        .await?
        .contains(&RequiredAction::UpdateEmail);
    let now = Utc::now();
    let expires = now + settings.user_link_ttl;
    let jti = Uuid::new_v4().to_string();
    let claims = json!({
        "iss": issuer,
        "sub": user_id,
        "org": org_id,
        "email": email,
        "old_email": old_email,
        "pending": pending,
        "direct": true,
        "acting_as": acting_as.as_str(),
        "jti": jti,
        "iat": now.timestamp(),
        "exp": expires.timestamp(),
        "typ": TYPE,
    });
    let alg = if settings.tokens.pqc_only && !settings.tokens.signing_algorithm.is_post_quantum() {
        SigningAlgorithm::MlDsa65
    } else {
        settings.tokens.signing_algorithm
    };
    let token = state
        .tokens
        .sign(alg, Some(HEADER_TYPE), &claims)
        .await
        .map_err(|e| crate::internal_error("signing an email confirmation", e))?;
    let link = public_link(&issuer, &format!("/login/update-email?token={token}"));
    let locale = crate::ui::letters::language_of(state, &settings, Some(user_id)).await;
    let letters = Letters::of(state, Some(org_id), locale).await;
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

struct Claims {
    user_id: Uuid,
    email: String,
    old_email: Option<String>,
    pending: bool,
    acting_as: Role,
    jti: String,
    expires: DateTime<Utc>,
}

fn parse_acting_as(raw: &str) -> Option<Role> {
    match raw {
        "owner" => Some(Role::Owner),
        "admin" => Some(Role::Admin),
        "member" => Some(Role::Member),
        "viewer" => Some(Role::Viewer),
        _ => None,
    }
}

/// The claims of `token`, if this server signed it for a confirmation.
async fn signed_claims(
    state: &HekatekeyState,
    token: &str,
    pqc_only: bool,
) -> Result<Option<Map<String, Value>>, ApiError> {
    if !hekatekey_identity::token::looks_like_jwt(token) {
        return Ok(None);
    }
    let jwks = state
        .tokens
        .jwks()
        .await
        .map_err(|e| crate::internal_error("reading token signing keys", e))?;
    let Ok(verified) = hekatekey_identity::token::verify_jws_with_pqc(token, &jwks, pqc_only)
    else {
        return Ok(None);
    };
    if !verified
        .typ
        .as_deref()
        .is_some_and(|typ| hekatekey_identity::token::typ_matches(typ, HEADER_TYPE))
    {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&verified.payload).ok())
}

async fn verified_claims(
    state: &HekatekeyState,
    token: &str,
    issuer: &str,
    org_id: Uuid,
    pqc_only: bool,
) -> Result<Option<Claims>, ApiError> {
    let Some(claims) = signed_claims(state, token, pqc_only).await? else {
        return Ok(None);
    };
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let exp = claims.get("exp").and_then(Value::as_i64);
    let org = org_id.to_string();
    let direct = claims.get("direct") == Some(&Value::Bool(true));
    let valid = direct
        && text("typ") == Some(TYPE)
        && text("iss") == Some(issuer)
        && text("org") == Some(org.as_str())
        && exp.is_some_and(|exp| exp > Utc::now().timestamp());
    if !valid {
        return Ok(None);
    }
    let user_id = text("sub").and_then(|raw| Uuid::parse_str(raw).ok());
    let email = text("email").map(str::to_string);
    let jti = text("jti").map(str::to_string);
    let expires = exp.and_then(|seconds| DateTime::from_timestamp(seconds, 0));
    let old_email = text("old_email").map(str::to_string);
    let pending = claims.get("pending") == Some(&Value::Bool(true));
    let acting_as = text("acting_as").and_then(parse_acting_as);
    Ok(match (user_id, email, jti, expires, acting_as) {
        (Some(user_id), Some(email), Some(jti), Some(expires), Some(acting_as)) => Some(Claims {
            user_id,
            email,
            old_email,
            pending,
            acting_as,
            jti,
            expires,
        }),
        _ => None,
    })
}

async fn currently_valid(
    state: &HekatekeyState,
    org_id: Uuid,
    claims: &Claims,
) -> Result<bool, ApiError> {
    if crate::auth::admin_routes::user_disabled(state, claims.user_id).await? {
        return Ok(false);
    }
    let record = match account::member(state, org_id, claims.user_id).await {
        Ok(record) => record,
        Err(e) if e.status() == StatusCode::NOT_FOUND => return Ok(false),
        Err(e) => return Err(e),
    };
    let unchanged = account::email(&record) == claims.old_email;
    if !unchanged {
        return Ok(false);
    }
    if state.orgs.get_user_by_email(&claims.email).await.is_ok() {
        return Ok(false);
    }
    if claims.pending {
        return Ok(
            required_actions::outstanding(state, org_id, claims.user_id, &[])
                .await?
                .contains(&RequiredAction::UpdateEmail),
        );
    }
    Ok(true)
}

fn token_body(body: &Bytes) -> Option<String> {
    form_urlencoded::parse(body)
        .find(|(name, _)| name == "token")
        .map(|(_, token)| token.into_owned())
}

async fn load_valid(
    state: &HekatekeyState,
    org_id: Uuid,
    token: &str,
) -> Result<Option<(Claims, String)>, ApiError> {
    let settings = state.org_settings(org_id).await?;
    let issuer = issuer(org_id, &settings)?;
    let Some(claims) =
        verified_claims(state, token, &issuer, org_id, settings.tokens.pqc_only).await?
    else {
        return Ok(None);
    };
    if !currently_valid(state, org_id, &claims).await? {
        return Ok(None);
    }
    Ok(Some((claims, issuer)))
}

async fn invalid(state: &HekatekeyState, headers: &HeaderMap, org_id: Uuid) -> Response {
    let locale = render::locale_for(headers, &[], None);
    render::error_page(
        state,
        headers,
        Some(org_id),
        locale,
        "invalid_request",
        "error.update_email_token",
    )
    .await
}

/// The organization a confirmation is for: the realm's or the host's. At the
/// root issuer neither says it, and the signed link does.
async fn realm(
    state: &HekatekeyState,
    headers: &HeaderMap,
    token: Option<&str>,
) -> Result<Option<Uuid>, ApiError> {
    if let Some(org_id) = crate::keycloak::current().map(|realm| realm.org_id) {
        return Ok(Some(org_id));
    }
    if let Some(org_id) = crate::oauth::authorize::host_org(state, headers).await? {
        return Ok(Some(org_id));
    }
    let Some(token) = token else {
        return Ok(None);
    };
    let claims = signed_claims(state, token, false).await?;
    let org = claims.as_ref().and_then(|claims| claims.get("org"));
    Ok(org
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok()))
}

#[utoipa::path(get, path = "/login/update-email", security(()), tag = "oauth",
    params(("token" = String, Query, description = "The single-use confirmation token")),
    responses((status = 200, description = "Confirmation page", content_type = "text/html", body = String),
              (status = 400, description = "Invalid, expired or used token", content_type = "text/html", body = String)))]
pub async fn page(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    let org_id = match realm(&state, &headers, Some(&query.token)).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return e.into_response(),
    };
    match load_valid(&state, org_id, &query.token).await {
        Ok(Some(_)) => {
            let locale = render::locale_for(&headers, &[], None);
            let action = format!("{}/login/update-email", render::base_path(&state).await);
            render::render_page(
                &state,
                Some(org_id),
                locale,
                crate::ui::templates::Page::UpdateEmail,
                json!({
                    "update_email": { "token": query.token },
                    "urls": { "action": action },
                }),
                StatusCode::OK,
            )
            .await
        }
        Ok(None) => invalid(&state, &headers, org_id).await,
        Err(e) => e.into_response(),
    }
}

#[utoipa::path(post, path = "/login/update-email", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded"),
    responses((status = 200, description = "Email updated", content_type = "text/html", body = String),
              (status = 400, description = "Invalid, expired or used token", content_type = "text/html", body = String)))]
pub async fn confirm(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let token = token_body(&body);
    let org_id = match realm(&state, &headers, token.as_deref()).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return e.into_response(),
    };
    if let Err(e) = crate::auth::routes::require_same_origin(&headers) {
        return e.into_response();
    }
    let Some(token) = token else {
        return invalid(&state, &headers, org_id).await;
    };
    match confirm_in(&state, &client, org_id, &token).await {
        Ok(true) => {
            let locale = render::locale_for(&headers, &[], None);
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
        Ok(false) => invalid(&state, &headers, org_id).await,
        Err(e) => e.into_response(),
    }
}

async fn confirm_in(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    token: &str,
) -> Result<bool, ApiError> {
    let Some((claims, _)) = load_valid(state, org_id, token).await? else {
        return Ok(false);
    };
    let namespace = format!("update-email:{org_id}");
    let first = state
        .storage
        .jwt_replay
        .record(&namespace, &claims.jti, claims.expires)
        .await
        .map_err(|e| crate::internal_error("consuming an email confirmation", e))?;
    if !first {
        return Ok(false);
    }
    let membership = match state.orgs.get_membership(org_id, claims.user_id).await {
        Ok(membership) if membership.status == MemberStatus::Active => membership,
        Ok(_) => return Ok(false),
        Err(e) if e.is_not_found() => return Ok(false),
        Err(e) => return Err(crate::internal_error("reading membership", e)),
    };
    // Never elevate beyond the initiating direct-session role carried in the
    // signed confirmation token, nor beyond the member's current role.
    let acting_as = match (claims.acting_as, membership.role) {
        (Role::Owner, Role::Owner) => Role::Owner,
        (Role::Owner | Role::Admin, _) => Role::Admin,
        (role, _) => role,
    };
    let ctx =
        account::self_service(state, org_id, claims.user_id, acting_as, client.clone()).await?;
    let mut operations = vec![json!({
        "op": "replace",
        "path": "emails",
        "value": [{ "value": claims.email, "primary": true, "type": "work" }],
    })];
    let settings = state.org_settings(org_id).await?;
    if settings.registration_email_as_username {
        operations.push(json!({
            "op": "replace", "path": "userName", "value": claims.email,
        }));
    }
    let patch = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    });
    match service::patch_user_and_email(
        &ctx,
        &claims.user_id.to_string(),
        &patch,
        Some(&claims.email),
    )
    .await
    {
        Ok(_) => {}
        Err(e)
            if e.status == 409
                || matches!(
                    e.scim_type,
                    Some(
                        hekatekey_identity::scim::ScimType::Uniqueness
                            | hekatekey_identity::scim::ScimType::Mutability
                    )
                ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(account::scim_error(e)),
    }
    state
        .storage
        .oidc
        .set_email_verified(claims.user_id, true)
        .await
        .map_err(|e| crate::internal_error("marking the new email verified", e))?;
    if let Some(store) = &state.storage.required_actions {
        store
            .set_verified_email(org_id, claims.user_id, Some(&claims.email))
            .await
            .map_err(|e| crate::internal_error("marking the realm email verified", e))?;
    }
    required_actions::completed(
        state,
        client,
        org_id,
        claims.user_id,
        RequiredAction::UpdateEmail,
    )
    .await?;
    state
        .sessions
        .end_sign_ins(claims.user_id, None)
        .await
        .map_err(|e| crate::internal_error("ending sign-ins", e))?;
    crate::auth::admin_routes::sign_out_in_org(
        state,
        org_id,
        claims.user_id,
        FamilyRevocationReason::Revoked,
    )
    .await
    .map_err(|e| crate::internal_error("signing the account out", e))?;
    Ok(true)
}
