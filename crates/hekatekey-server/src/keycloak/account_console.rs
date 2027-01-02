//! Hosted Keycloak-compatible Account Console under `/realms/{realm}/account`:
//!
//! - **Personal info** (`GET|POST /`, `GET|POST /personal-info`)
//! - **Signing in** (`GET /signing-in`, `POST /signing-in/password`,
//!   `POST /signing-in/totp/disable`, `POST /signing-in/passkeys/delete`)
//! - **Device activity** (`GET /device-activity`,
//!   `POST /device-activity/sign-out`, `POST /device-activity/sign-out-all`)
//! - **Linked accounts** (`GET /linked-accounts`,
//!   `POST /linked-accounts/unlink`)
//! - **Direct Account Console sign-in / sign-out** (`GET|POST /login`,
//!   `POST /logout`) and navigation manifest (`GET /content.json`).
//!
//! Every HTML page renders through [`crate::ui::render::render_page`] with the
//! non-overridable built-in layout (`base_builtin.html`), strict CSP
//! (`script-src 'none'`, `frame-ancestors 'none'`), and `Cache-Control:
//! no-store`. Every state-changing `POST` checks same-origin headers, form
//! content-type, and a constant-time session-bound CSRF token.

use std::collections::{HashMap, HashSet};

use axum::body::{to_bytes, Body};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, FirstFactor,
};
use hekatekey_identity::oidc::amr_for;
use hekatekey_identity::otp::OtpChoice;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::account::{self, FieldError, UnlinkResult};
use super::Realm;
use crate::auth::argon2_pool;
use crate::auth::evidence::Evidence;
use crate::auth::federated::{is_impersonated_session, is_restricted_session};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::mfa_routes::{self, confirm_enrollment, Completed, Confirmed, SecondStep};
use crate::auth::new_password::{self, Holder};
use crate::auth::routes::{require_same_origin, try_start_session, SignedIn};
use crate::auth::sign_in_name;
use crate::ldap::password as ldap_password;
use crate::ldap::sign_in::{self, Checked, Verified};
use crate::oauth::interaction::{self, BrowserSession};
use crate::oauth::params::Params;
use crate::ui::i18n::{self, Locale};
use crate::ui::render;
use crate::ui::templates::Page;
use crate::{ApiError, HekatekeyState};

/// Largest form body accepted by Account Console handlers.
const MAX_FORM_BODY: usize = 32 * 1024;
/// Maximum age of a passwordless session to allow deleting a passkey without
/// re-authenticating (matches Keycloak's recent sign-in window).
const RECENT_SIGN_IN_SECONDS: i64 = 300;

/// How long after a recent sign-in a new authenticator may be confirmed.
const ENROLLMENT_SECONDS: i64 = 900;
/// Maximum length of a local `return_to` path.
const MAX_RETURN_TO_LEN: usize = 512;

/// Validated `referrer` and `referrer_uri` pair for the "Back to {client}"
/// link (strictly checked against registered client redirect URIs).
#[derive(Clone, Debug)]
struct ValidReferrer {
    client_id: String,
    name: String,
    uri: String,
}

/// Dispatch `/realms/{realm}/account{tail}` for browser HTML and console routes.
pub(super) async fn handle(
    state: &HekatekeyState,
    realm: &Realm,
    tail: &str,
    mut parts: Parts,
    body: Body,
) -> Response {
    let path = tail.trim_end_matches('/');
    if path == "/content.json" {
        return match parts.method {
            Method::GET | Method::HEAD => content_manifest(realm),
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        };
    }

    let client_ctx = match ClientContext::from_request_parts(&mut parts, state).await {
        Ok(ctx) => ctx,
        Err(e) => return e.into_response(),
    };
    let locale = render::locale_for(&parts.headers, &[], None);
    let query = parts.uri.query().unwrap_or_default().to_string();

    if path == "/login" {
        return match parts.method {
            Method::GET | Method::HEAD => {
                login_page(state, realm, &parts.headers, locale, &query, None, None).await
            }
            Method::POST => {
                login_submit(state, realm, &parts.headers, &client_ctx, locale, body).await
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        };
    }

    // Require an active browser session belonging to this exact realm.
    let session = match active_realm_session(state, realm, &parts.headers).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            if matches!(parts.method, Method::GET | Method::HEAD) {
                return redirect_to_login(realm, path, &query);
            }
            return StatusCode::UNAUTHORIZED.into_response();
        }
        Err(e) => return e.into_response(),
    };

    let referrer = resolve_referrer(state, realm, &query, locale).await;
    let csrf = session_csrf(session.session_id, realm.org_id);

    if matches!(parts.method, Method::GET | Method::HEAD) {
        let tab = match path {
            "" | "/personal-info" => "personal-info",
            "/signing-in" => "signing-in",
            "/device-activity" => "device-activity",
            "/linked-accounts" => "linked-accounts",
            _ => return StatusCode::NOT_FOUND.into_response(),
        };
        return render_console(
            state,
            realm,
            &session,
            locale,
            tab,
            referrer.as_ref(),
            &csrf,
            None,
            None,
            StatusCode::OK,
        )
        .await;
    }

    if parts.method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    // Every state-changing POST enforces same-origin, form content-type, and
    // constant-time session-bound CSRF validation.
    if require_same_origin(&parts.headers).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !is_form(&parts.headers) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(bytes) = to_bytes(body, MAX_FORM_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let params = Params::parse(&bytes);
    let presented_csrf = params.get("csrf").ok().flatten().unwrap_or_default();
    if !constant_time_eq(csrf.as_bytes(), presented_csrf.as_bytes()) {
        let tab = tab_for_post(path);
        return render_console(
            state,
            realm,
            &session,
            locale,
            tab,
            referrer.as_ref(),
            &csrf,
            Some("account.error.csrf"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    if path != "/logout" {
        match is_impersonated_session(state, session.session_id).await {
            Ok(true) => {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "an impersonated session cannot modify account settings",
                )
                .into_response();
            }
            Err(e) => return e.into_response(),
            Ok(false) => {}
        }
    }

    match path {
        "" | "/personal-info" => {
            post_personal_info(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/signing-in/password" => {
            post_change_password(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/signing-in/totp/setup" => {
            post_setup_totp(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
            )
            .await
        }
        "/signing-in/totp/confirm" => {
            post_confirm_totp(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/signing-in/totp/rename" => {
            post_rename_totp(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/signing-in/totp/disable" => {
            post_disable_totp(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/signing-in/passkeys/delete" => {
            post_delete_passkey(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/device-activity/sign-out" => {
            post_sign_out_one(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/device-activity/sign-out-all" => {
            post_sign_out_all(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/linked-accounts/unlink" => {
            post_unlink_account(
                state,
                realm,
                &session,
                &client_ctx,
                locale,
                referrer.as_ref(),
                &csrf,
                &params,
            )
            .await
        }
        "/logout" => post_logout(state, realm, &session, &client_ctx).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn account_base(realm_name: &str) -> String {
    format!(
        "/realms/{}/account",
        crate::keycloak::realm_path_segment(realm_name)
    )
}

fn content_manifest(realm: &Realm) -> Response {
    let base = account_base(&realm.name);
    let mut response = Json(json!([
        { "id": "personal-info", "label": "personalInfo", "path": format!("{base}/personal-info") },
        { "id": "signing-in", "label": "signingIn", "path": format!("{base}/signing-in") },
        { "id": "device-activity", "label": "deviceActivity", "path": format!("{base}/device-activity") },
        { "id": "linked-accounts", "label": "linkedAccounts", "path": format!("{base}/linked-accounts") },
    ]))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

fn tab_for_post(path: &str) -> &'static str {
    if path.starts_with("/signing-in") {
        "signing-in"
    } else if path.starts_with("/device-activity") {
        "device-activity"
    } else if path.starts_with("/linked-accounts") {
        "linked-accounts"
    } else {
        "personal-info"
    }
}

/// Deterministic, unforgeable CSRF token derived from the secret HttpOnly
/// session id and realm organization id (never exposes `session_id` in HTML).
fn session_csrf(session_id: Uuid, org_id: Uuid) -> String {
    let digest = Sha256::digest(format!("hekatekey:account-csrf:v1:{session_id}:{org_id}"));
    hex_encode(&digest)
}

/// Browser-bound CSRF token for the unauthenticated Account Console login form.
fn login_csrf(browser_secret: &str, org_id: Uuid) -> String {
    let digest = Sha256::digest(format!(
        "hekatekey:account-login-csrf:v1:{browser_secret}:{org_id}"
    ));
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load the browser session when it is active, belongs to `realm.org_id`, the
/// user is an active member of `realm.org_id`, and no required actions block
/// access to the Account Console.
async fn active_realm_session(
    state: &HekatekeyState,
    realm: &Realm,
    headers: &HeaderMap,
) -> Result<Option<BrowserSession>, ApiError> {
    let Some(session) = interaction::browser_session(state, headers).await? else {
        return Ok(None);
    };
    if session.org_id != realm.org_id {
        return Ok(None);
    }
    if crate::auth::admin_routes::user_disabled(state, session.user_id).await? {
        return Ok(None);
    }
    let member = match account::member(state, realm.org_id, session.user_id).await {
        Ok(record) if record.status == MemberStatus::Active => Some(record),
        Ok(_) => None,
        Err(e) if e.status() == StatusCode::NOT_FOUND => None,
        Err(e) => return Err(e),
    };
    let Some(_) = member else {
        return Ok(None);
    };
    if has_blocking_account_demands(state, realm.org_id, session.user_id, &session.amr).await? {
        return Ok(None);
    }
    Ok(Some(session))
}

/// Fail-closed check for pending required actions or unsatisfied mandatory MFA
/// on `realm.org_id`.
async fn has_blocking_account_demands(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    amr: &[String],
) -> Result<bool, ApiError> {
    let demands = crate::auth::required_actions::demands(state, org_id, user_id, amr).await?;
    if !demands.asked.is_empty() {
        return Ok(true);
    }
    if super::admin::authentication_flows::mfa_required(state, org_id).await? {
        let totp = state
            .hardening
            .mfa
            .is_totp_enabled(user_id)
            .await
            .map_err(|e| crate::internal_error("reading MFA status", e))?;
        let passkeys = state
            .storage
            .webauthn
            .list_credentials_for_account(user_id)
            .await
            .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;
        if !totp && passkeys.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validate a local `return_to` path against a strict allowlist of canonical
/// Account Console routes (rejecting query strings, fragments, percent
/// encoding in the tail, path traversal segments, backslashes, and control
/// characters).
fn safe_return_to(realm_name: &str, raw: Option<&str>) -> String {
    let default = account_base(realm_name);
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return default;
    };
    if candidate.len() > MAX_RETURN_TO_LEN
        || candidate.contains('?')
        || candidate.contains('#')
        || candidate.contains('\\')
        || candidate.chars().any(char::is_control)
    {
        return default;
    }
    let Some(rest) = candidate.strip_prefix(&default) else {
        return default;
    };
    if rest.contains('%') {
        return default;
    }
    match rest {
        "" | "/" => default,
        "/personal-info" | "/signing-in" | "/device-activity" | "/linked-accounts" => {
            format!("{default}{rest}")
        }
        _ => default,
    }
}

/// Whether the user of `session` signed in at most `seconds` ago: a session
/// alone does not change how its account signs in.
fn signed_in_within(session: &BrowserSession, seconds: i64) -> bool {
    Utc::now() - session.auth_time <= Duration::seconds(seconds)
}

fn redirect_to_login(realm: &Realm, path: &str, query: &str) -> Response {
    let base = account_base(&realm.name);
    let raw_return = if query.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{query}")
    };
    let return_to = safe_return_to(&realm.name, Some(&raw_return));
    let target = crate::oauth::append_query(
        &format!("{base}/login"),
        &[("return_to", return_to.as_str())],
    );
    crate::oauth::see_other(&target)
}

/// Validate `referrer` (clientId in this realm) and `referrer_uri` (registered
/// redirect or post-logout redirect URI of that exact client).
async fn resolve_referrer(
    state: &HekatekeyState,
    realm: &Realm,
    query: &str,
    locale: Locale,
) -> Option<ValidReferrer> {
    let mut referrer: Option<String> = None;
    let mut referrer_uri: Option<String> = None;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "referrer" if !v.trim().is_empty() => referrer = Some(v.trim().to_string()),
            "referrer_uri" if !v.trim().is_empty() => referrer_uri = Some(v.trim().to_string()),
            _ => {}
        }
    }
    let (client_id, uri) = (referrer?, referrer_uri?);
    let parsed = url::Url::parse(&uri).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let client = crate::clients::lookup_client(state, &client_id, Some(realm.org_id))
        .await
        .ok()?;
    if client.org_id.is_some_and(|owner| owner != realm.org_id) {
        return None;
    }
    if !(client.redirect_uri_matches(&uri) || client.post_logout_redirect_uri_matches(&uri)) {
        return None;
    }
    Some(ValidReferrer {
        client_id,
        name: client.display_name(Some(locale.tag())).to_string(),
        uri,
    })
}

fn with_referrer(path: String, referrer: Option<&ValidReferrer>) -> String {
    match referrer {
        Some(r) => crate::oauth::append_query(
            &path,
            &[
                ("referrer", r.client_id.as_str()),
                ("referrer_uri", r.uri.as_str()),
            ],
        ),
        None => path,
    }
}

async fn ui_text(
    state: &HekatekeyState,
    org_id: Uuid,
    locale: Locale,
    key: Option<&str>,
) -> Option<String> {
    let key = key?;
    let global = render::theme_for(state, None).await;
    let own = render::theme_for(state, Some(org_id)).await;
    i18n::strings(locale, &[&global.text, &own.text])
        .get(key)
        .cloned()
}

// ── Account Console Login ────────────────────────────────────────────────

async fn login_page(
    state: &HekatekeyState,
    realm: &Realm,
    headers: &HeaderMap,
    locale: Locale,
    query: &str,
    error_key: Option<&str>,
    mfa_challenge_id: Option<String>,
) -> Response {
    let settings = match state.global_settings().await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    let (secret, binding_cookie) =
        interaction::browser_binding(headers, settings.auth.secure_cookies);
    let return_param = form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "return_to")
        .map(|(_, v)| v.into_owned());
    let return_to = safe_return_to(&realm.name, return_param.as_deref());
    let sign_in_with = sign_in_name::asked_for(state, Some(realm.org_id))
        .await
        .unwrap_or("username_or_email");
    let error = ui_text(state, realm.org_id, locale, error_key).await;
    let csrf = login_csrf(&secret, realm.org_id);
    let response = render::render_page(
        state,
        Some(realm.org_id),
        locale,
        Page::AccountLogin,
        json!({
            "csrf": csrf,
            "urls": { "action": format!("{}/login", account_base(&realm.name)) },
            "form": { "error": error, "email": null },
            "account_login": {
                "return_to": return_to,
                "sign_in_with": sign_in_with,
                "mfa_challenge_id": mfa_challenge_id,
            },
        }),
        if error_key.is_some() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        },
    )
    .await;
    interaction::with_cookies(response, binding_cookie.into_iter().collect())
}

async fn login_submit(
    state: &HekatekeyState,
    realm: &Realm,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    locale: Locale,
    body: Body,
) -> Response {
    if require_same_origin(headers).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !is_form(headers) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(bytes) = to_bytes(body, MAX_FORM_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let params = Params::parse(&bytes);
    let return_to = safe_return_to(&realm.name, params.get("return_to").ok().flatten());
    let return_query = format!(
        "return_to={}",
        form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>()
    );
    let Some(secret) = crate::auth::cookie_value(headers, interaction::BROWSER_COOKIE) else {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("account.error.csrf"),
            None,
        )
        .await;
    };
    let expected = login_csrf(secret, realm.org_id);
    let presented = params.get("csrf").ok().flatten().unwrap_or_default();
    if !constant_time_eq(expected.as_bytes(), presented.as_bytes()) {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("account.error.csrf"),
            None,
        )
        .await;
    }

    // Step 2: TOTP second-factor verification if a challenge was issued.
    if let Some(challenge_token) = params
        .get("mfa_challenge")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
    {
        if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
            .await
            .is_some()
        {
            return login_page(
                state,
                realm,
                headers,
                locale,
                &return_query,
                Some("login.error.rate_limited"),
                Some(challenge_token.to_string()),
            )
            .await;
        }
        let code = params.get("code").ok().flatten().unwrap_or_default();
        let completed = mfa_routes::complete_challenge(
            state,
            client_ctx,
            challenge_token,
            Some(realm.org_id),
            SecondStep::Code(code),
        );
        let (error, again) = match Box::pin(completed).await {
            Ok(Completed::Done(_turn, done)) => {
                return finish_account_login(
                    state,
                    realm,
                    done.user_id,
                    client_ctx,
                    &done.signed_in,
                    done.method,
                    &return_to,
                    headers,
                    locale,
                    &return_query,
                )
                .await;
            }
            Ok(Completed::Wrong) => ("mfa.error.code", Some(challenge_token.to_string())),
            Ok(Completed::Expired) => ("mfa.error.expired", None),
            Ok(Completed::TooManyTries) => ("login.error.rate_limited", None),
            Ok(Completed::Refused(e)) if e.status() == StatusCode::FORBIDDEN => {
                ("login.error.account", None)
            }
            Ok(Completed::Refused(e)) | Err(e) => return e.into_response(),
        };
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some(error),
            again,
        )
        .await;
    }

    // Step 1: Username/email + password.
    let methods = match super::admin::authentication_flows::browser_login_methods(
        state,
        realm.org_id,
    )
    .await
    {
        Ok(methods) => methods,
        Err(e) => return e.into_response(),
    };
    if !methods.password_enabled {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("login.error.credentials"),
            None,
        )
        .await;
    }
    if login_hardening::enforce_rate_limit(state, "login", client_ctx)
        .await
        .is_some()
    {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("login.error.rate_limited"),
            None,
        )
        .await;
    }
    let name = params
        .get("email")
        .ok()
        .flatten()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let password = params.get("password").ok().flatten().unwrap_or_default();
    let known = match sign_in_name::resolve(state, Some(realm.org_id), &name).await {
        Ok(known) => known,
        Err(e) => return e.into_response(),
    };
    let checked = match sign_in::check(
        state,
        Some(realm.org_id),
        &name,
        known,
        password,
        client_ctx,
    )
    .await
    {
        Ok(checked) => checked,
        Err(e) => return e.into_response(),
    };
    let Verified {
        user,
        must_change,
        evidence,
        federated_org,
        ..
    } = match checked {
        Checked::Verified(v) => *v,
        Checked::Wrong => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                &return_query,
                Some("login.error.credentials"),
                None,
            )
            .await;
        }
        Checked::Unavailable => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                &return_query,
                Some("login.error.unavailable"),
                None,
            )
            .await;
        }
    };
    let disabled = match crate::auth::admin_routes::user_disabled(state, user.user_id).await {
        Ok(disabled) => disabled,
        Err(e) => return e.into_response(),
    };
    if must_change || disabled {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("login.error.account"),
            None,
        )
        .await;
    }
    let is_member = match account::member(state, realm.org_id, user.user_id).await {
        Ok(record) => record.status == MemberStatus::Active,
        Err(e) if e.status() == StatusCode::NOT_FOUND => false,
        Err(e) => return e.into_response(),
    };
    if !is_member {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("login.error.account"),
            None,
        )
        .await;
    }

    // If TOTP is enabled, require second-factor verification before starting a
    // session. If WebAuthn passkeys are enrolled without TOTP, or if the realm
    // requires MFA and the user has no enrolled second factor, refuse
    // password-only sign-in here so a second factor can never be bypassed.
    let totp = match state.hardening.mfa.is_totp_enabled(user.user_id).await {
        Ok(enabled) => enabled,
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    };
    let has_passkeys = match state
        .storage
        .webauthn
        .list_credentials_for_account(user.user_id)
        .await
    {
        Ok(creds) => !creds.is_empty(),
        Err(e) => return crate::internal_error("reading WebAuthn credentials", e).into_response(),
    };
    let mandatory_mfa =
        match super::admin::authentication_flows::mfa_required(state, realm.org_id).await {
            Ok(required) => required,
            Err(e) => return e.into_response(),
        };
    if (has_passkeys && !totp) || (mandatory_mfa && !totp && !has_passkeys) {
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            Some("login.error.account"),
            None,
        )
        .await;
    }
    if totp {
        let token = generate_challenge_token();
        let hash = hash_challenge_token(&token);
        let ttl = match state.org_settings(realm.org_id).await {
            Ok(s) => s.hardening.mfa_challenge_ttl,
            Err(e) => return e.into_response(),
        };
        if let Err(e) = state
            .hardening
            .challenges
            .create_challenge(
                user.user_id,
                realm.org_id,
                &hash,
                ttl,
                evidence.first_step(match federated_org {
                    Some(_) => FirstFactor::Directory,
                    None => FirstFactor::Password,
                }),
            )
            .await
        {
            return crate::internal_error("starting MFA challenge", e).into_response();
        }
        return login_page(
            state,
            realm,
            headers,
            locale,
            &return_query,
            None,
            Some(token),
        )
        .await;
    }

    let held = match evidence
        .check(state, user.user_id, Some(realm.org_id))
        .await
    {
        Ok(Some(held)) => held,
        Ok(None) => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                &return_query,
                Some("login.error.credentials"),
                None,
            )
            .await;
        }
        Err(e) => return e.into_response(),
    };
    let amr = match federated_org {
        Some(_) => crate::auth::federated::vouched_by_directory(amr_for(None)),
        None => amr_for(None),
    };
    let signed_in = SignedIn {
        auth_time: Utc::now(),
        amr,
        remember_me: false,
        proof: held,
    };
    finish_account_login(
        state,
        realm,
        user.user_id,
        client_ctx,
        &signed_in,
        "password",
        &return_to,
        headers,
        locale,
        &return_query,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_account_login(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
    client_ctx: &ClientContext,
    signed_in: &SignedIn,
    method: &'static str,
    return_to: &str,
    headers: &HeaderMap,
    locale: Locale,
    return_query: &str,
) -> Response {
    match has_blocking_account_demands(state, realm.org_id, user_id, &signed_in.amr).await {
        Ok(true) => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                return_query,
                Some("login.error.account"),
                None,
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => return e.into_response(),
    }
    let started = match try_start_session(state, user_id, realm.org_id, client_ctx, signed_in).await
    {
        Ok(Some(session)) => session,
        Ok(None) => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                return_query,
                Some("login.error.account"),
                None,
            )
            .await;
        }
        Err(e) if e.status() == StatusCode::FORBIDDEN => {
            return login_page(
                state,
                realm,
                headers,
                locale,
                return_query,
                Some("login.error.account"),
                None,
            )
            .await;
        }
        Err(e) => return e.into_response(),
    };
    login_hardening::record_sign_in(state, user_id, realm.org_id, client_ctx, method).await;
    crate::ssf::events::session_established_with_amr(
        state,
        user_id,
        realm.org_id,
        started.session_id,
        signed_in.amr.clone(),
        Some(hekatekey_identity::oidc::acr_for(&signed_in.amr).to_string()),
    )
    .await;
    let settings = match state.org_settings(realm.org_id).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let mut cookies = vec![started.cookie];
    let lasting = settings.tokens.sessions.cookie(false);
    cookies.extend(crate::keycloak::login_status::session_cookie(
        &settings.auth,
        started.session_id,
        lasting,
    ));
    interaction::with_cookies(crate::oauth::see_other(return_to), cookies)
}

// ── Rendering the 4 Account Console Screens ──────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn render_console(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    locale: Locale,
    tab: &str,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    error_key: Option<&str>,
    notice_key: Option<&str>,
    status: StatusCode,
) -> Response {
    render_console_with_extra(
        state, realm, session, locale, tab, referrer, csrf, error_key, None, notice_key, None,
        status,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn render_console_with_extra(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    locale: Locale,
    tab: &str,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    error_key: Option<&str>,
    error_text: Option<String>,
    notice_key: Option<&str>,
    totp_setup: Option<Value>,
    status: StatusCode,
) -> Response {
    let record = match account::member(state, realm.org_id, session.user_id).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let settings = match state.org_settings(realm.org_id).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let fields = account::profile_fields(&record);
    let user_label = fields["email"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| record.user_name());
    let username_editable =
        settings.edit_username_allowed && !settings.registration_email_as_username;

    let base = account_base(&realm.name);
    let urls = json!({
        "personal_info": with_referrer(format!("{base}/personal-info"), referrer),
        "signing_in": with_referrer(format!("{base}/signing-in"), referrer),
        "device_activity": with_referrer(format!("{base}/device-activity"), referrer),
        "linked_accounts": with_referrer(format!("{base}/linked-accounts"), referrer),
        "change_password": with_referrer(format!("{base}/signing-in/password"), referrer),
        "setup_totp": with_referrer(format!("{base}/signing-in/totp/setup"), referrer),
        "confirm_totp": with_referrer(format!("{base}/signing-in/totp/confirm"), referrer),
        "disable_totp": with_referrer(format!("{base}/signing-in/totp/disable"), referrer),
        "rename_totp": with_referrer(format!("{base}/signing-in/totp/rename"), referrer),
        "delete_passkey": with_referrer(format!("{base}/signing-in/passkeys/delete"), referrer),
        "sign_out_one": with_referrer(format!("{base}/device-activity/sign-out"), referrer),
        "sign_out_all": with_referrer(format!("{base}/device-activity/sign-out-all"), referrer),
        "unlink": with_referrer(format!("{base}/linked-accounts/unlink"), referrer),
        "logout": format!("{base}/logout"),
    });

    let credentials = if tab == "signing-in" {
        let has_password = state
            .credentials
            .get_password_hash(session.user_id)
            .await
            .is_ok();
        let devices: Vec<Value> = state
            .hardening
            .mfa
            .otp_devices(session.user_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|device| {
                json!({
                    "id": device.id,
                    "label": device.label,
                    "created_at": device.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                })
            })
            .collect();
        let passkeys: Vec<Value> = state
            .storage
            .webauthn
            .list_credentials_for_account(session.user_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|cred| {
                json!({
                    "id": cred.id.to_string(),
                    "label": cred.label,
                    "algorithm": cred.algorithm.as_str(),
                    "created_at": cred.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                })
            })
            .collect();
        json!({
            "has_password": has_password,
            "totp_enabled": !devices.is_empty(),
            "otp_devices": devices,
            "passkeys": passkeys,
        })
    } else {
        json!({
            "has_password": false, "totp_enabled": false, "otp_devices": [], "passkeys": [],
        })
    };

    let sessions = if tab == "device-activity" {
        match account::realm_sessions_for(state, realm, session.user_id).await {
            Ok(list) => list
                .iter()
                .map(|s| {
                    let (browser, os, _) = account::device_of(s.user_agent.as_deref());
                    json!({
                        "id": session_ref(s.session_id).to_string(),
                        "browser": browser,
                        "os": os,
                        "ip_address": s.ip_address,
                        "started": s.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                        "last_access": s.last_seen_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                        "current": s.session_id == session.session_id,
                    })
                })
                .collect::<Vec<_>>(),
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let linked_accounts = if tab == "linked-accounts" {
        let providers = account::all_realm_providers(state, realm.org_id)
            .await
            .unwrap_or_default();
        let links = account::user_federated_links(state, realm.org_id, session.user_id)
            .await
            .unwrap_or_default();
        let by_provider: HashMap<Uuid, _> = links.iter().map(|l| (l.provider_id, l)).collect();
        let mut rows: Vec<(String, Value)> = providers
            .into_iter()
            .filter(|p| p.enabled)
            .map(|p| {
                let link = by_provider.get(&p.id).copied();
                let linked_username = link.map(|l| {
                    l.external_email
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&l.external_subject)
                        .to_string()
                });
                (
                    p.alias.to_lowercase(),
                    json!({
                        "alias": p.alias,
                        "display_name": p.display_name,
                        "connected": link.is_some(),
                        "linked_username": linked_username,
                    }),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(_, v)| v).collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let error = match error_text {
        Some(text) => Some(text),
        None => ui_text(state, realm.org_id, locale, error_key).await,
    };
    let notice = ui_text(state, realm.org_id, locale, notice_key).await;
    render::render_page(
        state,
        Some(realm.org_id),
        locale,
        Page::Account,
        json!({
            "csrf": csrf,
            "account": {
                "tab": tab,
                "user_label": user_label,
                "referrer": referrer.map(|r| json!({ "name": r.name, "uri": r.uri })),
                "error": error,
                "notice": notice,
                "urls": urls,
                "profile": {
                    "username": record.user_name(),
                    "username_editable": username_editable,
                    "email": fields["email"],
                    "first_name": fields["firstName"],
                    "last_name": fields["lastName"],
                },
                "credentials": credentials,
                "totp_setup": totp_setup,
                "sessions": sessions,
                "linked_accounts": linked_accounts,
            },
        }),
        status,
    )
    .await
}

// ── Screen 1: Personal info POST ─────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn post_personal_info(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "account_profile", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "personal-info",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    let acting_as = if federated { Role::Member } else { Role::Owner };
    let mut body = Map::new();
    for field in ["username", "email", "firstName", "lastName"] {
        if let Ok(Some(value)) = params.get(field) {
            body.insert(field.to_string(), Value::String(value.to_string()));
        }
    }
    match account::update_profile(
        state,
        realm.org_id,
        session.user_id,
        Some(session.session_id),
        acting_as,
        client_ctx.clone(),
        &body,
    )
    .await
    {
        Ok(Ok(())) => {
            render_console(
                state,
                realm,
                session,
                locale,
                "personal-info",
                referrer,
                csrf,
                None,
                Some("account.notice.profile_saved"),
                StatusCode::OK,
            )
            .await
        }
        Ok(Err(errors)) => {
            let key = profile_error_key(&errors);
            render_console(
                state,
                realm,
                session,
                locale,
                "personal-info",
                referrer,
                csrf,
                Some(key),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await
        }
        Err(e) if e.status() == StatusCode::CONFLICT => {
            render_console(
                state,
                realm,
                session,
                locale,
                "personal-info",
                referrer,
                csrf,
                Some("action.error.username_taken"),
                None,
                StatusCode::CONFLICT,
            )
            .await
        }
        Err(e) if e.status().is_client_error() => {
            render_console(
                state,
                realm,
                session,
                locale,
                "personal-info",
                referrer,
                csrf,
                Some("action.error.profile"),
                None,
                e.status(),
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

fn profile_error_key(errors: &[FieldError]) -> &'static str {
    if errors
        .iter()
        .any(|e| e.field == "username" && e.message == "error-user-attribute-read-only")
    {
        return "account.error.profile_readonly_username";
    }
    if errors.iter().any(|e| e.field == "username") {
        return "action.error.username";
    }
    if errors.iter().any(|e| e.field == "email") {
        return "action.error.email";
    }
    "action.error.profile"
}

// ── Screen 2: Signing in POSTs ───────────────────────────────────────────

/// Verify `current_password` for `user_id` with lockout + credential-failure
/// accounting.
async fn verify_current_password(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
    client_ctx: &ClientContext,
    current_password: &str,
) -> Result<bool, ApiError> {
    let _turn = login_hardening::turn(state, user_id).await;
    if login_hardening::is_account_locked(state, user_id, Some(realm.org_id)).await? {
        return Ok(false);
    }
    let stored = match state.credentials.get_password_hash(user_id).await {
        Ok(hash) => hash,
        Err(e) if e.is_not_found() => return Ok(false),
        Err(e) => return Err(crate::internal_error("reading password hash", e)),
    };
    let ok = argon2_pool::verify_password(current_password.to_string(), stored)
        .await
        .map_err(|e| crate::internal_error("verifying password", e))?;
    if !ok {
        login_hardening::record_credential_failure(
            state,
            user_id,
            Some(realm.org_id),
            FailedFactor::Password,
            client_ctx,
        )
        .await;
    }
    Ok(ok)
}

#[allow(clippy::too_many_arguments)]
async fn post_change_password(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "password", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    if federated {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.federated"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let current = params
        .get("currentPassword")
        .ok()
        .flatten()
        .unwrap_or_default();
    let new = params.get("newPassword").ok().flatten().unwrap_or_default();
    let confirm = params
        .get("confirmPassword")
        .ok()
        .flatten()
        .unwrap_or_default();
    if new != confirm {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("action.error.password_mismatch"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    match verify_current_password(state, realm, session.user_id, client_ctx, current).await {
        Ok(true) => {}
        Ok(false) => {
            return render_console(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                Some("account.error.current_password"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return e.into_response(),
    }
    match new_password::check_violations(state, Holder::Account(session.user_id), new).await {
        Ok(Ok(())) => {}
        Ok(Err(violations)) => {
            let reason = crate::ui::password_errors::format_violations(locale, &violations);
            return render_console_with_extra(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                None,
                Some(reason),
                None,
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return e.into_response(),
    }
    let evidence = match Evidence::by_session(
        state,
        session.user_id,
        session.session_id,
        Some(realm.org_id),
    )
    .await
    {
        Ok(Some(evidence)) => evidence,
        Ok(None) => return redirect_to_login(realm, "/signing-in", ""),
        Err(e) => return e.into_response(),
    };
    let renewed = match ldap_password::set(state, session.user_id, new.to_string(), evidence).await
    {
        Ok(renewed) => renewed,
        Err(e) if e.error.status() == StatusCode::BAD_REQUEST => {
            return render_console(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                Some("action.error.password_refused"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return e.error.into_response(),
    };
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::PasswordChanged)
            .org(realm.org_id)
            .actor_user(session.user_id)
            .target_user(session.user_id)
            .metadata(json!({ "method": "account_console" })),
    )
    .await;
    crate::ssf::events::credential_changed(
        state,
        session.user_id,
        CredentialType::Password,
        CredentialChangeType::Update,
        InitiatingEntity::User,
        "The password was updated in the Account Console",
    )
    .await;

    // Revoke every other active session and refresh token family of the user.
    let _ = state
        .tokens
        .refresh
        .revoke_families_for_user(session.user_id, Some(session.session_id))
        .await;
    if let Ok(others) = state
        .sessions
        .list_active_sessions_for_user(session.user_id)
        .await
    {
        for other in others
            .into_iter()
            .filter(|s| s.session_id != session.session_id)
        {
            if state
                .sessions
                .revoke_session(other.session_id)
                .await
                .is_ok()
            {
                crate::ssf::events::session_revoked(
                    state,
                    session.user_id,
                    other.org_id,
                    other.session_id,
                    InitiatingEntity::User,
                    "Signed out after password change in the Account Console",
                )
                .await;
            }
        }
    }

    // Rotate the current browser session: it proves the new password. When and
    // how its user signed in stays what it was.
    let mut cookies = Vec::new();
    let mut active_session = session.clone();
    let mut active_csrf = csrf.to_string();
    if let Some(renewed_evidence) = renewed {
        if let Ok(Some(held)) = renewed_evidence
            .check(state, session.user_id, Some(realm.org_id))
            .await
        {
            let signed_in = SignedIn {
                auth_time: session.auth_time,
                amr: session.amr.clone(),
                remember_me: session.remember_me,
                proof: held,
            };
            if let Ok(Some(rotated)) =
                try_start_session(state, session.user_id, realm.org_id, client_ctx, &signed_in)
                    .await
            {
                let _ = state.sessions.revoke_session(session.session_id).await;
                let _ = state
                    .tokens
                    .refresh
                    .revoke_families_for_session(
                        session.session_id,
                        FamilyRevocationReason::SessionEnded,
                    )
                    .await;
                cookies.push(rotated.cookie);
                if let Ok(settings) = state.org_settings(realm.org_id).await {
                    cookies.extend(crate::keycloak::login_status::session_cookie(
                        &settings.auth,
                        rotated.session_id,
                        settings.tokens.sessions.cookie(session.remember_me),
                    ));
                }
                if let Ok(Some(loaded)) =
                    interaction::session_by_id(state, rotated.session_id).await
                {
                    active_session = loaded;
                    active_csrf = session_csrf(rotated.session_id, realm.org_id);
                }
            }
        }
    }
    let response = render_console(
        state,
        realm,
        &active_session,
        locale,
        "signing-in",
        referrer,
        &active_csrf,
        None,
        Some("account.notice.password_updated"),
        StatusCode::OK,
    )
    .await;
    interaction::with_cookies(response, cookies)
}

#[allow(clippy::too_many_arguments)]
async fn post_setup_totp(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    if federated {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.federated"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let another = match state.hardening.mfa.is_totp_enabled(session.user_id).await {
        Ok(enabled) => enabled,
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    };
    // Beside a device there is, one is only added by who proved a second
    // factor too.
    if !signed_in_within(session, RECENT_SIGN_IN_SECONDS)
        || (another && !mfa_routes::may_add_another(&session.amr))
    {
        return redirect_to_login(realm, "/signing-in", "");
    }
    match Evidence::by_session(
        state,
        session.user_id,
        session.session_id,
        Some(realm.org_id),
    )
    .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return redirect_to_login(realm, "/signing-in", ""),
        Err(e) => return e.into_response(),
    }
    let account = (session.user_id, realm.org_id);
    let started = match mfa_routes::start_enrollment(state, account, another).await {
        Ok(Some(started)) => started,
        // As many as there may be, or one was added meanwhile.
        Ok(None) => {
            return render_console(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                None,
                None,
                StatusCode::OK,
            )
            .await
        }
        Err(e) => return e.into_response(),
    };
    let qr = crate::ui::qr::encode_svg(&started.otpauth_url);
    render_console_with_extra(
        state,
        realm,
        session,
        locale,
        "signing-in",
        referrer,
        csrf,
        None,
        None,
        None,
        Some(json!({
            "secret": started.enrollment.secret_base32,
            "url": started.otpauth_url,
            "qr": qr,
            "another": another,
            "parameters": started.parameters(),
        })),
        StatusCode::OK,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_confirm_totp(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    if federated {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.federated"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    // The sign-in that set it up was recent, and had this long to finish.
    if !signed_in_within(session, RECENT_SIGN_IN_SECONDS + ENROLLMENT_SECONDS) {
        return redirect_to_login(realm, "/signing-in", "");
    }
    let typed = params.get("code").ok().flatten().unwrap_or_default();
    let classified = SecondFactorCode::classify(typed);
    let SecondFactorCode::Totp(code) = &classified else {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("mfa.error.code"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };
    let evidence = match Evidence::by_session(
        state,
        session.user_id,
        session.session_id,
        Some(realm.org_id),
    )
    .await
    {
        Ok(Some(evidence)) => evidence,
        Ok(None) => return redirect_to_login(realm, "/signing-in", ""),
        Err(e) => return e.into_response(),
    };
    let account = (session.user_id, realm.org_id);
    let label = params.get("userLabel").ok().flatten().unwrap_or_default();
    let (error, status) = match Box::pin(confirm_enrollment(
        state,
        client_ctx,
        account,
        (code, label),
        evidence.proof(),
    ))
    .await
    {
        Ok(Confirmed::First) => {
            mfa_routes::enrolled(state, client_ctx, account, Some(0)).await;
            (None, StatusCode::OK)
        }
        Ok(Confirmed::Another) => {
            mfa_routes::enrolled(state, client_ctx, account, None).await;
            (None, StatusCode::OK)
        }
        Ok(Confirmed::LabelMissing | Confirmed::LabelTaken) => {
            (Some("action.error.totp_label"), StatusCode::BAD_REQUEST)
        }
        Ok(Confirmed::SignInEnded) => return redirect_to_login(realm, "/signing-in", ""),
        Ok(Confirmed::Wrong | Confirmed::NotStarted) => {
            (Some("mfa.error.code"), StatusCode::BAD_REQUEST)
        }
        Ok(Confirmed::TooManyTries) => (
            Some("login.error.rate_limited"),
            StatusCode::TOO_MANY_REQUESTS,
        ),
        Err(e) => return e.into_response(),
    };
    if error.is_some() {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            error,
            None,
            status,
        )
        .await;
    }
    render_console(
        state,
        realm,
        session,
        locale,
        "signing-in",
        referrer,
        csrf,
        None,
        Some("account.notice.totp_enabled"),
        StatusCode::OK,
    )
    .await
}

/// Give a device another name. That changes nothing of how the account signs
/// in, so the session is enough.
#[allow(clippy::too_many_arguments)]
async fn post_rename_totp(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    let limited = login_hardening::enforce_rate_limit(state, "mfa", client_ctx).await;
    let restricted = match is_restricted_session(state, session.session_id).await {
        Ok(restricted) => restricted,
        Err(e) => return e.into_response(),
    };
    let field = |name| params.get(name).ok().flatten().unwrap_or_default();
    let (error, notice, status) = if limited.is_some() {
        let status = StatusCode::TOO_MANY_REQUESTS;
        (Some("login.error.rate_limited"), None, status)
    } else if restricted {
        (Some("account.error.federated"), None, StatusCode::FORBIDDEN)
    } else {
        let device = Uuid::parse_str(field("credentialId")).unwrap_or_default();
        let mfa = &state.hardening.mfa;
        match mfa
            .rename_otp_device(session.user_id, device, field("userLabel"))
            .await
        {
            Ok(true) => {
                login_hardening::record(
                    state,
                    client_ctx
                        .event(AuditEventType::CredentialUpdated)
                        .org(realm.org_id)
                        .actor_user(session.user_id)
                        .metadata(json!({
                            "kind": "otp", "credentialId": device, "changed": "userLabel",
                        })),
                )
                .await;
                (None, Some("account.notice.totp_renamed"), StatusCode::OK)
            }
            Ok(false) => (None, None, StatusCode::NOT_FOUND),
            Err(e) if matches!(e.status_code(), 400 | 409) => {
                let status = StatusCode::BAD_REQUEST;
                (Some("action.error.totp_label"), None, status)
            }
            Err(e) => return crate::internal_error("renaming a device", e).into_response(),
        }
    };
    render_console(
        state,
        realm,
        session,
        locale,
        "signing-in",
        referrer,
        csrf,
        error,
        notice,
        status,
    )
    .await
}

/// Remove the device `credentialId` names.
#[allow(clippy::too_many_arguments)]
async fn post_disable_totp(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    if federated {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.federated"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let devices = match state.hardening.mfa.otp_devices(session.user_id).await {
        Ok(devices) => devices,
        Err(e) => return crate::internal_error("listing devices", e).into_response(),
    };
    let wanted = params.get("credentialId").ok().flatten();
    let wanted = wanted.and_then(|id| Uuid::parse_str(id).ok());
    let Some(device) = devices.iter().find(|device| Some(device.id) == wanted) else {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            None,
            None,
            StatusCode::NOT_FOUND,
        )
        .await;
    };
    let last = devices.len() == 1;
    let must_keep = match last {
        true => mfa_routes::must_keep_app(state, session.user_id, realm.org_id).await,
        false => Ok(false),
    };
    let must_keep = match must_keep {
        Ok(must_keep) => must_keep,
        Err(e) => return e.into_response(),
    };
    if must_keep {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.mfa_required"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    let current = params
        .get("currentPassword")
        .ok()
        .flatten()
        .unwrap_or_default();
    match verify_current_password(state, realm, session.user_id, client_ctx, current).await {
        Ok(true) => {}
        Ok(false) => {
            return render_console(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                Some("account.error.current_password"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return e.into_response(),
    }
    let code = params.get("code").ok().flatten().unwrap_or_default();
    let account = (session.user_id, Some(realm.org_id));
    let verified = match mfa_routes::check_second_factor(state, account, OtpChoice::Any, code).await
    {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(e) => return e.into_response(),
    };
    if !verified {
        login_hardening::record_credential_failure(
            state,
            session.user_id,
            Some(realm.org_id),
            FailedFactor::Second,
            client_ctx,
        )
        .await;
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("mfa.error.code"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    if let Err(e) =
        mfa_routes::remove_device(state, client_ctx, realm.org_id, session.user_id, device).await
    {
        return e.into_response();
    }
    render_console(
        state,
        realm,
        session,
        locale,
        "signing-in",
        referrer,
        csrf,
        None,
        Some("account.notice.totp_disabled"),
        StatusCode::OK,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_delete_passkey(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("login.error.rate_limited"),
            None,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let federated = match is_restricted_session(state, session.session_id).await {
        Ok(f) => f,
        Err(e) => return e.into_response(),
    };
    if federated {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.federated"),
            None,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let Some(cred_id) = params
        .get("credentialId")
        .ok()
        .flatten()
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
    else {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.passkey_not_found"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    };

    let has_password = match state.credentials.get_password_hash(session.user_id).await {
        Ok(_) => true,
        Err(e) if e.is_not_found() => false,
        Err(e) => return crate::internal_error("reading password status", e).into_response(),
    };
    if has_password {
        let current = params
            .get("currentPassword")
            .ok()
            .flatten()
            .unwrap_or_default();
        match verify_current_password(state, realm, session.user_id, client_ctx, current).await {
            Ok(true) => {}
            Ok(false) => {
                return render_console(
                    state,
                    realm,
                    session,
                    locale,
                    "signing-in",
                    referrer,
                    csrf,
                    Some("account.error.current_password"),
                    None,
                    StatusCode::BAD_REQUEST,
                )
                .await;
            }
            Err(e) => return e.into_response(),
        }
    } else if !signed_in_within(session, RECENT_SIGN_IN_SECONDS) {
        return redirect_to_login(realm, "/signing-in", "");
    }

    let passkeys = match state
        .storage
        .webauthn
        .list_credentials_for_account(session.user_id)
        .await
    {
        Ok(list) => list,
        Err(e) => return crate::internal_error("listing passkeys", e).into_response(),
    };
    if !passkeys.iter().any(|c| c.id == cred_id) {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.passkey_not_found"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await;
    }

    let other_passkeys = passkeys.len() > 1;
    let mandatory =
        match super::admin::authentication_flows::mfa_required(state, realm.org_id).await {
            Ok(required) => required,
            Err(e) => return e.into_response(),
        };
    let totp = match state.hardening.mfa.is_totp_enabled(session.user_id).await {
        Ok(enabled) => enabled,
        Err(e) => return crate::internal_error("reading MFA status", e).into_response(),
    };
    if mandatory && !totp && !other_passkeys {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.mfa_required"),
            None,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    if !has_password && !other_passkeys {
        let providers = match account::all_realm_providers(state, realm.org_id).await {
            Ok(list) => list,
            Err(e) => return e.into_response(),
        };
        let enabled_ids: HashSet<Uuid> = providers
            .into_iter()
            .filter(|p| p.enabled)
            .map(|p| p.id)
            .collect();
        let links = match account::user_federated_links(state, realm.org_id, session.user_id).await
        {
            Ok(list) => list,
            Err(e) => return e.into_response(),
        };
        let has_enabled_idp = links
            .into_iter()
            .any(|l| enabled_ids.contains(&l.provider_id));
        if !has_enabled_idp {
            return render_console(
                state,
                realm,
                session,
                locale,
                "signing-in",
                referrer,
                csrf,
                Some("account.error.sole_credential"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    }

    let deleted = match state
        .storage
        .webauthn
        .delete_credential(session.user_id, cred_id)
        .await
    {
        Ok(deleted) => deleted,
        Err(e) => return crate::internal_error("deleting passkey", e).into_response(),
    };
    if !deleted {
        return render_console(
            state,
            realm,
            session,
            locale,
            "signing-in",
            referrer,
            csrf,
            Some("account.error.passkey_not_found"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::PasskeyDeleted)
            .org(realm.org_id)
            .actor_user(session.user_id)
            .metadata(json!({ "credentialId": cred_id, "source": "account_console" })),
    )
    .await;
    crate::ssf::events::credential_changed(
        state,
        session.user_id,
        CredentialType::Fido2Platform,
        CredentialChangeType::Delete,
        InitiatingEntity::User,
        "A WebAuthn passkey was removed in the Account Console",
    )
    .await;
    render_console(
        state,
        realm,
        session,
        locale,
        "signing-in",
        referrer,
        csrf,
        None,
        Some("account.notice.passkey_removed"),
        StatusCode::OK,
    )
    .await
}

// ── Screen 3: Device activity POSTs ──────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn post_sign_out_one(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    let target_ref = params
        .get("sessionRef")
        .ok()
        .flatten()
        .map(str::trim)
        .unwrap_or_default();
    let list = match account::realm_sessions_for(state, realm, session.user_id).await {
        Ok(list) => list,
        Err(e) => return e.into_response(),
    };
    let Some(target) = list
        .into_iter()
        .find(|s| session_ref(s.session_id).to_string() == target_ref)
    else {
        return render_console(
            state,
            realm,
            session,
            locale,
            "device-activity",
            referrer,
            csrf,
            Some("account.error.session_not_found"),
            None,
            StatusCode::NOT_FOUND,
        )
        .await;
    };
    if let Err(e) = state.sessions.revoke_session(target.session_id).await {
        return crate::internal_error("revoking session", e).into_response();
    }
    let _ = state
        .tokens
        .refresh
        .revoke_families_for_session(target.session_id, FamilyRevocationReason::SessionEnded)
        .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::SessionRevoked)
            .org(realm.org_id)
            .actor_user(session.user_id)
            .target_user(session.user_id)
            .metadata(json!({
                "sid": session_ref(target.session_id).to_string(),
                "source": "account_console",
            })),
    )
    .await;
    crate::ssf::events::session_revoked(
        state,
        session.user_id,
        realm.org_id,
        target.session_id,
        InitiatingEntity::User,
        "Signed out from the Account Console",
    )
    .await;
    if target.session_id == session.session_id {
        let auth = state
            .global_settings()
            .await
            .map(|s| s.auth.clone())
            .unwrap_or_default();
        let cookies =
            crate::logout::endpoint::cleared_cookies_for_org(state, &auth, Some(realm.org_id))
                .await;
        return interaction::with_cookies(
            crate::oauth::see_other(&format!("{}/login", account_base(&realm.name))),
            cookies,
        );
    }
    render_console(
        state,
        realm,
        session,
        locale,
        "device-activity",
        referrer,
        csrf,
        None,
        Some("account.notice.session_revoked"),
        StatusCode::OK,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_sign_out_all(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    let include_current = params
        .get("includeCurrent")
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty() && v != "false" && v != "off");
    if let Err(e) = state
        .sessions
        .end_sign_ins(session.user_id, Some(realm.org_id))
        .await
    {
        return crate::internal_error("ending sign-ins", e).into_response();
    }
    let list = match account::realm_sessions_for(state, realm, session.user_id).await {
        Ok(list) => list,
        Err(e) => return e.into_response(),
    };
    for s in list {
        if !include_current && s.session_id == session.session_id {
            continue;
        }
        if let Err(e) = state.sessions.revoke_session(s.session_id).await {
            return crate::internal_error("revoking session", e).into_response();
        }
        let _ = state
            .tokens
            .refresh
            .revoke_families_for_session(s.session_id, FamilyRevocationReason::SessionEnded)
            .await;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::SessionRevoked)
                .org(realm.org_id)
                .actor_user(session.user_id)
                .target_user(session.user_id)
                .metadata(json!({
                    "sid": session_ref(s.session_id).to_string(),
                    "source": "account_console",
                })),
        )
        .await;
        crate::ssf::events::session_revoked(
            state,
            session.user_id,
            realm.org_id,
            s.session_id,
            InitiatingEntity::User,
            "Signed out all sessions from the Account Console",
        )
        .await;
    }
    if include_current {
        let auth = state
            .global_settings()
            .await
            .map(|s| s.auth.clone())
            .unwrap_or_default();
        let cookies =
            crate::logout::endpoint::cleared_cookies_for_org(state, &auth, Some(realm.org_id))
                .await;
        return interaction::with_cookies(
            crate::oauth::see_other(&format!("{}/login", account_base(&realm.name))),
            cookies,
        );
    }
    render_console(
        state,
        realm,
        session,
        locale,
        "device-activity",
        referrer,
        csrf,
        None,
        Some("account.notice.sessions_revoked"),
        StatusCode::OK,
    )
    .await
}

// ── Screen 4: Linked accounts POST ───────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn post_unlink_account(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
    locale: Locale,
    referrer: Option<&ValidReferrer>,
    csrf: &str,
    params: &Params,
) -> Response {
    let alias = params
        .get("providerAlias")
        .ok()
        .flatten()
        .map(str::trim)
        .unwrap_or_default();
    match account::unlink_provider(state, realm, session.user_id, client_ctx.clone(), alias).await {
        Ok(UnlinkResult::Removed) => {
            render_console(
                state,
                realm,
                session,
                locale,
                "linked-accounts",
                referrer,
                csrf,
                None,
                Some("account.notice.unlinked"),
                StatusCode::OK,
            )
            .await
        }
        Ok(UnlinkResult::Refused("federatedIdentityRemovingLastProviderMessage")) => {
            render_console(
                state,
                realm,
                session,
                locale,
                "linked-accounts",
                referrer,
                csrf,
                Some("account.error.sole_credential"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await
        }
        Ok(UnlinkResult::Refused(_)) => {
            render_console(
                state,
                realm,
                session,
                locale,
                "linked-accounts",
                referrer,
                csrf,
                Some("account.error.unlink_failed"),
                None,
                StatusCode::BAD_REQUEST,
            )
            .await
        }
        Err(e) => e.into_response(),
    }
}

// ── Account Console Logout ───────────────────────────────────────────────

async fn post_logout(
    state: &HekatekeyState,
    realm: &Realm,
    session: &BrowserSession,
    client_ctx: &ClientContext,
) -> Response {
    let _ = state.sessions.revoke_session(session.session_id).await;
    let _ = state
        .tokens
        .refresh
        .revoke_families_for_session(session.session_id, FamilyRevocationReason::SessionEnded)
        .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::Logout)
            .org(realm.org_id)
            .actor_user(session.user_id)
            .metadata(json!({
                "via": "account_console",
                "sid": session_ref(session.session_id).to_string(),
            })),
    )
    .await;
    crate::ssf::events::session_revoked(
        state,
        session.user_id,
        realm.org_id,
        session.session_id,
        InitiatingEntity::User,
        "Signed out from the Account Console",
    )
    .await;
    let auth = state
        .global_settings()
        .await
        .map(|s| s.auth.clone())
        .unwrap_or_default();
    let cookies =
        crate::logout::endpoint::cleared_cookies_for_org(state, &auth, Some(realm.org_id)).await;
    interaction::with_cookies(
        crate::oauth::see_other(&format!("{}/login", account_base(&realm.name))),
        cookies,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_return_to_allows_only_canonical_console_routes() {
        assert_eq!(safe_return_to("acme", None), "/realms/acme/account");
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account")),
            "/realms/acme/account"
        );
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account/")),
            "/realms/acme/account"
        );
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account/personal-info")),
            "/realms/acme/account/personal-info"
        );
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account/signing-in")),
            "/realms/acme/account/signing-in"
        );
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account/device-activity")),
            "/realms/acme/account/device-activity"
        );
        assert_eq!(
            safe_return_to("acme", Some("/realms/acme/account/linked-accounts")),
            "/realms/acme/account/linked-accounts"
        );
    }

    #[test]
    fn safe_return_to_rejects_traversal_encoding_and_query_strings() {
        for bad in [
            "https://evil.example/phish",
            "//evil.example/phish",
            "/realms/acme/account/../protocol/openid-connect/auth?client_id=x",
            "/realms/acme/account/../protocol/openid-connect/auth",
            "/realms/acme/account/%2e%2e/protocol/openid-connect/auth",
            "/realms/acme/account/personal-info%2f..%2f..%2fprotocol/openid-connect/auth",
            "/realms/acme/account/personal-info?evil=1",
            "/realms/acme/account/personal-info#frag",
            "/realms/acme/account/login",
            "/realms/acme/account/unknown",
            "/realms/other/account/personal-info",
            "/realms/acme/account\\..\\protocol",
        ] {
            assert_eq!(
                safe_return_to("acme", Some(bad)),
                "/realms/acme/account",
                "rejected candidate must fall back to /realms/acme/account: {bad}"
            );
        }
    }

    #[test]
    fn safe_return_to_encodes_spaces_and_keeps_canonical_routes() {
        assert_eq!(
            safe_return_to("My Realm", None),
            "/realms/My%20Realm/account"
        );
        assert_eq!(
            safe_return_to("My Realm", Some("/realms/My%20Realm/account/signing-in")),
            "/realms/My%20Realm/account/signing-in"
        );
        for bad in [
            "/realms/My Realm/account/signing-in",
            "/realms/My%20Realm/account/%2e%2e/protocol/openid-connect/auth",
            "/realms/My%20Realm/account/signing-in?evil=1",
        ] {
            assert_eq!(
                safe_return_to("My Realm", Some(bad)),
                "/realms/My%20Realm/account",
                "rejected candidate must fall back to /realms/My%20Realm/account: {bad}"
            );
        }
    }
}
