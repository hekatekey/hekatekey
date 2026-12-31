//! The Device Authorization Grant (RFC 8628): a device without a usable
//! browser (a TV, a CLI, an agent's terminal) shows a short code, the user
//! enters it on another screen, and the device polls the token endpoint
//! until the user has decided.
//!
//! # Endpoints
//!
//! - `POST /oauth/device_authorization` (§3.1–3.2, [`device_authorization`])
//!   — client-authenticated like the token endpoint (a public client names
//!   itself with `client_id`); `scope`, `resource` (RFC 8707) and
//!   `authorization_details` (RFC 9396) are validated as at the
//!   authorization endpoint. Answers `device_code`, `user_code`,
//!   `verification_uri` (`{issuer}/device`, or the realm's
//!   `shortVerificationUri` when that is https or http on a loopback host),
//!   `verification_uri_complete`,
//!   `expires_in` and `interval`.
//! - `GET|POST /device` (§3.3, [`device_page`], [`device_submit`]) — the
//!   hosted page where the user types the code (or confirms the one the
//!   `verification_uri_complete` link carried, §3.3.1). A known code starts
//!   an ordinary hosted interaction — sign-in, second factor, organization
//!   picker — ending on the consent page, which for a device always asks
//!   (§5.4: remote phishing), shows the client, its domain, the code and a
//!   warning, and never reuses an earlier consent. Approving or declining
//!   ends on an outcome page. A realm redirects to
//!   `GET /realms/{realm}/device/status` ([`device_status`]); an organization
//!   with no slug keeps the page inline. The device learns the decision by
//!   polling.
//! - `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:
//!   device_code` (§3.4–3.5, [`device_code_grant`]) — `authorization_pending`
//!   until the user decides, `slow_down` (and five more seconds of
//!   interval) when polled too fast, `access_denied`, `expired_token`, and
//!   once approved the tokens (DPoP- or certificate-bound when the client
//!   requires it), exactly once. An S256 `code_challenge` from the device
//!   authorization is checked then: a missing or wrong `code_verifier`
//!   is `invalid_grant` and leaves the code. `plain` is refused.
//!
//! # Brute force (§5.1)
//!
//! User codes have 34.5 bits (see `hekatekey_identity::device`), and code
//! submissions on `/device` are limited per client address
//! (`deviceAuthorization.userCodeRateLimit`, failing closed like every
//! limiter here). A code is single use: once decided it no longer matches.
//!
//! # The grant's session
//!
//! Approving starts a server-side session of its own for the user (with
//! the sign-in's `auth_time` and `amr`), announced to Shared Signals
//! receivers as `session-established`: the device's tokens live and die
//! with it — the user sees it among their sessions and can end it — and not
//! with the browser session used to approve.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::{
    is_valid_pkce_value, validate_resource_indicator, verify_pkce, PKCE_METHOD_S256,
};
use hekatekey_identity::client::is_valid_scope_name;
use hekatekey_identity::device::{
    format_user_code, generate_device_code, generate_user_code, hash_device_code,
    normalize_user_code, ApprovedGrant, DevicePoll, DeviceRequest, DeviceStatus,
    NewDeviceAuthorization, PollDecision, GRANT_DEVICE_CODE,
};
use hekatekey_identity::oauth_client::{OAuthClient, GRANT_REFRESH_TOKEN};
use hekatekey_identity::oidc::OPENID_SCOPES;
use hekatekey_resource::dpop::VerifiedProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::authorize::{self, AuthorizationRequest, Flow, Prompt, Rejection, ResponseMode};
use super::interaction::{self, sha256_hex};
use super::params::Params;
use super::resources::settings_of;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::required_actions;
use crate::auth::routes::{try_start_session, SignedIn};
use crate::auth::token_routes::{parse_token_form, token_config, OAuthError, TokenRequest};
use crate::auth::{cookie_value, HekatekeyState};
use crate::clients::authenticator::{
    self, AuthEndpoint, AuthenticatedClient, PresentedCredentials,
};
use crate::mtls::PresentedCertificate;
use crate::ui::i18n::Locale;
use crate::ui::render::{self, render_page};
use crate::ui::templates::Page;
use crate::ApiError;

/// What ties an interaction to the device authorization it decides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBinding {
    pub device_code_hash: String,
    /// Normalized.
    pub user_code: String,
}

/// Who approved, and how they authenticated.
pub(crate) struct Approver {
    pub user_id: Uuid,
    pub acr: String,
    pub signed_in: SignedIn,
}

/// `POST /oauth/device_authorization` success (RFC 8628 §3.2).
#[derive(Serialize, utoipa::ToSchema)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    /// `XXXX-XXXX`.
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: i64,
}

/// The device's S256 challenge, or nothing when it sent none.
/// `plain` and a malformed challenge are `invalid_request`.
fn device_pkce(body: &[u8]) -> Result<(Option<String>, Option<String>), OAuthError> {
    let params = Params::parse(body);
    let challenge = params
        .get("code_challenge")
        .map_err(|_| OAuthError::invalid_request("`code_challenge` appears more than once"))?
        .map(str::to_string);
    let method = params
        .get("code_challenge_method")
        .map_err(|_| OAuthError::invalid_request("`code_challenge_method` appears more than once"))?
        .map(str::to_string);
    match (challenge.as_deref(), method.as_deref()) {
        (None, Some(_)) => Err(OAuthError::invalid_request(
            "code_challenge_method without code_challenge",
        )),
        (Some(_), Some(method)) if method != PKCE_METHOD_S256 => Err(OAuthError::invalid_request(
            "code_challenge_method must be S256 (plain is not supported)",
        )),
        (Some(_), None) => Err(OAuthError::invalid_request(
            "code_challenge_method is required (S256)",
        )),
        (Some(value), _) if !is_valid_pkce_value(value) => Err(OAuthError::invalid_request(
            "code_challenge must be 43 to 128 unreserved characters",
        )),
        _ => Ok((challenge, method)),
    }
}

/// A stored challenge needs its verifier. A verifier with no challenge is
/// refused. Either failure leaves the device code for a later poll.
fn check_device_pkce(stored: &DeviceRequest, verifier: Option<&str>) -> Result<(), OAuthError> {
    match (&stored.code_challenge, verifier) {
        (Some(challenge), Some(verifier)) => {
            let method = stored.code_challenge_method.as_deref().unwrap_or_default();
            if !verify_pkce(method, challenge, verifier) {
                return Err(OAuthError::invalid_grant("code_verifier does not match"));
            }
        }
        (Some(_), None) => {
            return Err(OAuthError::invalid_grant(
                "code_verifier is required (the authorization used PKCE)",
            ))
        }
        (None, Some(_)) => {
            return Err(OAuthError::invalid_grant(
                "code_verifier was sent but the authorization used no PKCE",
            ))
        }
        (None, None) => {}
    }
    Ok(())
}

fn not_enabled() -> OAuthError {
    OAuthError::new(
        StatusCode::NOT_FOUND,
        "invalid_request",
        "the device authorization grant is not enabled on this server",
    )
}

/// Validate a requested `scope` for `client` the way the authorization
/// endpoint does: OpenID Connect scopes (in a realm, the client's client
/// scopes, the default ones added), and the API scopes the client
/// registered (as far as the catalog still has them). Outside a realm,
/// `offline_access` is dropped unless `openid` was asked. It is also
/// dropped when it cannot yield a refresh token. A realm keeps it.
pub(crate) async fn requested_scopes(
    state: &HekatekeyState,
    client: &OAuthClient,
    raw: Option<&str>,
) -> Result<Vec<String>, OAuthError> {
    let catalog = state
        .global_settings()
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .scope_catalog
        .scopes()
        .clone();
    let registered = crate::clients::jwt_bearer::registered_scopes(client).intersect(&catalog);
    let api = |name: &str| is_valid_scope_name(name) && registered.allows(name);
    let unavailable = |name: &str| {
        OAuthError::invalid_scope(format!(
            "the scope `{}` is not available to this client",
            authorize::sanitize_description(name)
        ))
    };
    let in_realm = crate::keycloak::current().is_some();
    let mut scopes: Vec<String> = Vec::new();
    for token in raw.unwrap_or_default().split(' ').filter(|t| !t.is_empty()) {
        if !in_realm && !OPENID_SCOPES.contains(&token) && !api(token) {
            return Err(unavailable(token));
        }
        scopes.push(token.to_string());
    }
    let mut from_realm = false;
    if let Some(found) = crate::keycloak::claims::requested_scopes(&client.client_id, &scopes, api)
        .await
        .map_err(|e| OAuthError::server("the client's scopes", e))?
    {
        scopes = found.map_err(|name| unavailable(&name))?;
        from_realm = true;
    }
    scopes.sort();
    scopes.dedup();
    // Same rule as the authorization endpoint.
    let openid = scopes.iter().any(|scope| scope == "openid");
    if (!from_realm && !openid) || !client.allows_grant(GRANT_REFRESH_TOKEN) {
        scopes.retain(|s| s != "offline_access");
    }
    Ok(scopes)
}

/// Validate requested resources (RFC 8707) for a client of `org`: the
/// default audience or in the resource registry available to `org` (a
/// global registration or the organization's own) — the one registry
/// every grant asks.
pub(crate) async fn requested_resources(
    state: &HekatekeyState,
    org: Option<Uuid>,
    resources: &[String],
) -> Result<Vec<String>, OAuthError> {
    let config = token_config(state, org)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .ok_or_else(not_enabled)?;
    let mut out: Vec<String> = Vec::new();
    for resource in resources {
        if validate_resource_indicator(resource).is_err() {
            return Err(OAuthError::invalid_target(
                "resource must be an absolute URI without a fragment",
            ));
        }
        if org.is_some()
            && !authorize::resource_available(state, &config, resource, org)
                .await
                .map_err(|_| OAuthError::server("resource lookup", "lookup failed"))?
        {
            return Err(OAuthError::invalid_target("the resource is not registered"));
        }
        if !out.contains(resource) {
            out.push(resource.clone());
        }
    }
    Ok(out)
}

/// An `invalid_authorization_details` token-endpoint-style error (RFC 9396
/// §5).
pub(crate) fn invalid_details(description: &str) -> OAuthError {
    OAuthError::new(
        StatusCode::BAD_REQUEST,
        hekatekey_identity::authorization_details::INVALID_AUTHORIZATION_DETAILS,
        description.to_string(),
    )
}

/// The device authorization endpoint (RFC 8628 §3.1). See the module doc
/// comment.
#[utoipa::path(
    post,
    path = "/oauth/device_authorization",
    security(()),
    tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "client authentication, scope, resource, authorization_details"),
    responses(
        (status = 200, description = "Device and user codes", body = DeviceAuthorizationResponse),
        (status = 400, description = "invalid_request, invalid_scope, invalid_target, invalid_authorization_details or unauthorized_client", body = crate::auth::token_routes::OAuthErrorBody),
        (status = 401, description = "invalid_client", body = crate::auth::token_routes::OAuthErrorBody),
        (status = 404, description = "The grant is not enabled"),
        (status = 429, description = "Too many requests from this address"),
    )
)]
pub async fn device_authorization(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) =
        login_hardening::enforce_oauth_rate_limit(&state, "oauth-device", &client_ctx).await
    {
        return refused;
    }
    match authorize_device(&state, &client_ctx, &headers, certificate, &body).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

/// The client's device lifespan and polling interval, when each is an
/// integer inside the realm's bounds (60 to 3600 seconds, every 1 to 60).
/// A longer code, or a poll every 0 seconds, is ignored: the realm's stays.
async fn client_device_seconds(
    client: &OAuthClient,
) -> Result<(Option<i64>, Option<i64>), OAuthError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok((None, None));
    };
    let extras = realm
        .keycloak()
        .client_extras(&client.client_id)
        .await
        .map_err(|e| OAuthError::server("the client's device lifetimes", e))?;
    let attr = |name: &str| {
        extras
            .as_ref()
            .and_then(|extras| extras.pointer(&format!("/attributes/{name}")))
            .and_then(Value::as_str)
    };
    Ok((
        bounded_seconds(attr("oauth2.device.code.lifespan"), 60, 3600),
        bounded_seconds(attr("oauth2.device.polling.interval"), 1, 60),
    ))
}

/// The verification URI a device is shown. A realm attribute
/// `shortVerificationUri` replaces `{issuer}/device` when it is https, or
/// http on a loopback host, with no userinfo and no fragment. Blank is the
/// issuer's page. A stored value that is not such a URL is not used.
async fn realm_verification_uri(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
    default: String,
) -> Result<String, OAuthError> {
    let Some(org_id) = org_id else {
        return Ok(default);
    };
    let Some(realm) = crate::keycloak::current() else {
        return Ok(default);
    };
    if realm.org_id != org_id {
        return Ok(default);
    }
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| OAuthError::server("the realm verification URI", e))?;
    let attributes = document.get("attributes").and_then(Value::as_object);
    Ok(
        hekatekey_identity::keycloak_realm::short_verification_uri(attributes)
            .ok()
            .flatten()
            .unwrap_or(default),
    )
}

/// `raw` as a whole integer from `min` to `max`, after trimming.
/// Blank or anything else is none.
fn bounded_seconds(raw: Option<&str>, min: i64, max: i64) -> Option<i64> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    text.parse::<i64>()
        .ok()
        .filter(|seconds| (min..=max).contains(seconds))
}

async fn authorize_device(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    headers: &HeaderMap,
    certificate: PresentedCertificate,
    body: &[u8],
) -> Result<Response, OAuthError> {
    let settings = state
        .global_settings()
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    if !settings.grants.device_enabled {
        return Err(not_enabled());
    }
    let config = token_config(state, None)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .ok_or_else(not_enabled)?;
    let request = parse_token_form(headers, body)?;
    let credentials = PresentedCredentials::from_request(
        headers,
        request.client_id.as_deref(),
        request.client_secret.as_deref(),
        request.client_assertion_type.as_deref(),
        request.client_assertion.as_deref(),
    )
    .map_err(crate::clients::jwt_bearer::client_auth_error)?
    .with_certificate(certificate.0.clone())
    .with_client_context(client_ctx.clone());
    if credentials.is_empty() {
        return Err(OAuthError::invalid_request(
            "client_id is required (or client authentication)",
        ));
    }
    if !credentials.is_for_oauth_client() {
        return Err(OAuthError::invalid_client(credentials.basic.is_some()));
    }
    let authenticated =
        authenticator::authenticate(state, &credentials, AuthEndpoint::DeviceAuthorization)
            .await
            .map_err(crate::clients::jwt_bearer::client_auth_error)?;
    let client = &authenticated.client;
    if !client.allows_grant(GRANT_DEVICE_CODE) {
        return Err(OAuthError::unauthorized_client(
            "this client is not registered for the device_code grant",
        ));
    }
    let (code_challenge, code_challenge_method) = device_pkce(body)?;
    if code_challenge.is_none() {
        let explicit_pkce = state
            .keycloak()
            .client_extras(&client.client_id)
            .await
            .map_err(|e| OAuthError::server("loading client attributes", e))?
            .and_then(|extras| {
                extras
                    .pointer("/attributes/pkce.code.challenge.method")
                    .and_then(Value::as_str)
                    .map(|m| m == PKCE_METHOD_S256)
            })
            .unwrap_or(false);
        if explicit_pkce {
            return Err(OAuthError::invalid_request(
                "code_challenge is required for this client (pkce.code.challenge.method=S256)",
            ));
        }
    }
    let scopes = requested_scopes(state, client, request.scope.as_deref()).await?;
    let resources = requested_resources(state, client.org_id, &request.resource).await?;
    let authorization_details = match request.authorization_details.as_deref() {
        None => None,
        Some(raw) => {
            let registry = super::rar::registry_for(state, client.org_id)
                .await
                .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
            let entries = super::rar::check(raw, &registry, client)
                .map_err(|e| invalid_details(e.description()))?;
            Some(Value::Array(entries))
        }
    };
    // How long, and how often it may ask: the realm's, unless the client
    // names an integer inside the same bounds.
    let grants = &settings_of(state, client.org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .grants;
    let (lifespan, polling) = client_device_seconds(client).await?;
    let device_code = generate_device_code();
    let expires_at =
        Utc::now() + lifespan.map_or(grants.device_code_ttl, chrono::Duration::seconds);
    let interval = polling.unwrap_or(grants.device_interval);
    let mut user_code = String::new();
    let mut stored = false;
    for _ in 0..5 {
        user_code = generate_user_code();
        let created = state
            .provider
            .device
            .create(NewDeviceAuthorization {
                device_code_hash: hash_device_code(&device_code),
                user_code: user_code.clone(),
                client_id: client.client_id.clone(),
                org_id: client.org_id,
                request: DeviceRequest {
                    scopes: scopes.clone(),
                    resources: resources.clone(),
                    authorization_details: authorization_details.clone(),
                    code_challenge: code_challenge.clone(),
                    code_challenge_method: code_challenge_method.clone(),
                },
                interval_seconds: interval,
                expires_at,
            })
            .await;
        match created {
            Ok(()) => {
                stored = true;
                break;
            }
            Err(hekatekey_core::Error::Validation { field, .. }) if field == "user_code" => {
                continue
            }
            Err(e) => return Err(OAuthError::server("storing a device authorization", e)),
        }
    }
    if !stored {
        return Err(OAuthError::server(
            "storing a device authorization",
            "no free user code",
        ));
    }
    let verification_uri =
        realm_verification_uri(state, client.org_id, config.endpoint_url("/device")).await?;
    let shown = format_user_code(&user_code);
    let complete = super::append_query(&verification_uri, &[("user_code", &shown)]);
    let mut response = (
        StatusCode::OK,
        axum::Json(DeviceAuthorizationResponse {
            device_code,
            user_code: shown,
            verification_uri,
            verification_uri_complete: complete,
            expires_in: (expires_at - Utc::now()).num_seconds().max(1),
            interval,
        }),
    )
        .into_response();
    super::no_store(&mut response);
    Ok(response)
}

// ── the /device page ─────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct DeviceQuery {
    /// From `verification_uri_complete`.
    #[serde(default)]
    pub user_code: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

/// The `/device` form's CSRF token: derived from the browser-binding
/// cookie, so only a page this browser loaded can post it (and the cookie
/// is `SameSite=Lax`, never sent on a cross-site POST).
fn device_csrf(binding_secret: &str) -> String {
    sha256_hex(&format!("hekatekey-device-form:{binding_secret}"))[..32].to_string()
}

struct DevicePage<'a> {
    locale: Locale,
    csrf: &'a str,
    typed: Option<&'a str>,
    confirm: bool,
    error_key: Option<&'a str>,
    status: StatusCode,
}

async fn render_device(state: &HekatekeyState, page: DevicePage<'_>) -> Response {
    let base = render::base_path(state).await;
    let global = render::theme_for(state, None).await;
    let strings = crate::ui::i18n::strings(page.locale, &[&global.text]);
    let error = page.error_key.and_then(|key| strings.get(key).cloned());
    render_page(
        state,
        None,
        page.locale,
        Page::Device,
        json!({
            "interaction": "",
            "csrf": page.csrf,
            "user_code": page.typed,
            "confirm": page.confirm,
            "form": { "error": error },
            "urls": {
                "action": format!("{base}/device"),
                "languages": render::language_links(page.locale, |option| {
                    let mut query = vec![("lang", option.tag())];
                    query.extend(page.typed.map(|code| ("user_code", code)));
                    super::append_query(&format!("{base}/device"), &query)
                }),
            },
        }),
        page.status,
    )
    .await
}

/// The verification page (RFC 8628 §3.3): enter the code the device shows.
#[utoipa::path(get, path = "/device", security(()), tag = "oauth",
    params(("user_code" = Option<String>, Query, description = "Prefilled from verification_uri_complete"),
           ("lang" = Option<String>, Query, description = "`en` or `pt-BR`")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn device_page(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<DeviceQuery>,
) -> Response {
    let locale = render::locale_for(&headers, &[], query.lang.as_deref());
    match state.global_settings().await {
        Ok(settings) if settings.grants.device_enabled => {}
        Ok(_) => {
            return render::error_page(
                &state,
                &headers,
                None,
                locale,
                "invalid_request",
                "device.error.disabled",
            )
            .await
        }
        Err(e) => return e.into_response(),
    }
    let secure = match state.global_settings().await {
        Ok(settings) => settings.auth.secure_cookies,
        Err(e) => return e.into_response(),
    };
    let (secret, cookie) = interaction::browser_binding(&headers, secure);
    // §3.3.1: a code from the link is shown for the user to compare with
    // the device, never submitted on their behalf.
    let prefilled = query
        .user_code
        .as_deref()
        .and_then(normalize_user_code)
        .map(|code| format_user_code(&code));
    let confirm = prefilled.is_some();
    let csrf = device_csrf(&secret);
    let response = render_device(
        &state,
        DevicePage {
            locale,
            csrf: &csrf,
            typed: prefilled.as_deref(),
            confirm,
            error_key: None,
            status: StatusCode::OK,
        },
    )
    .await;
    interaction::with_cookies(response, cookie.into_iter().collect())
}

/// Submit a user code: a known one starts the sign-in and consent for
/// that device.
#[utoipa::path(post, path = "/device", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "csrf, user_code"),
    responses((status = 303, description = "To sign-in or consent"),
              (status = 400, description = "The form again, with an error", content_type = "text/html", body = String),
              (status = 429, description = "Too many codes tried from this address", content_type = "text/html", body = String)))]
pub async fn device_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = Params::parse(&body);
    let locale = render::locale_for(&headers, &[], None);
    let settings = match state.global_settings().await {
        Ok(settings) => settings,
        Err(e) => return e.into_response(),
    };
    if !settings.grants.device_enabled {
        return render::error_page(
            &state,
            &headers,
            None,
            locale,
            "invalid_request",
            "device.error.disabled",
        )
        .await;
    }
    let Some(secret) = cookie_value(&headers, interaction::BROWSER_COOKIE)
        .filter(|v| v.len() == 43)
        .map(str::to_string)
    else {
        return render::error_page(
            &state,
            &headers,
            None,
            locale,
            "invalid_request",
            "error.invalid_request",
        )
        .await;
    };
    let csrf = device_csrf(&secret);
    let presented = params.get("csrf").ok().flatten().unwrap_or_default();
    if !hekatekey_identity::authorization::constant_time_eq(presented.as_bytes(), csrf.as_bytes()) {
        return render::error_page(
            &state,
            &headers,
            None,
            locale,
            "invalid_request",
            "error.invalid_request",
        )
        .await;
    }
    let typed = params
        .get("user_code")
        .ok()
        .flatten()
        .unwrap_or_default()
        .to_string();
    let shown = typed.chars().take(20).collect::<String>();
    // §5.1: every attempt counts against the address, found or not.
    if login_hardening::enforce_rate_limit_policy(
        &state,
        "device-user-code",
        &client_ctx,
        settings.grants.user_code_rate_limit,
    )
    .await
    .is_some()
    {
        return render_device(
            &state,
            DevicePage {
                locale,
                csrf: &csrf,
                typed: Some(&shown),
                confirm: false,
                error_key: Some("device.error.rate_limited"),
                status: StatusCode::TOO_MANY_REQUESTS,
            },
        )
        .await;
    }
    let found = match normalize_user_code(&typed) {
        None => None,
        Some(code) => match state
            .provider
            .device
            .find_pending_by_user_code(&code, Utc::now())
            .await
        {
            Ok(found) => found,
            Err(e) => return crate::internal_error("looking up a user code", e).into_response(),
        },
    };
    let Some(authorization) = found else {
        return render_device(
            &state,
            DevicePage {
                locale,
                csrf: &csrf,
                typed: Some(&shown),
                confirm: false,
                error_key: Some("device.error.code"),
                status: StatusCode::BAD_REQUEST,
            },
        )
        .await;
    };
    let request = AuthorizationRequest {
        client_id: authorization.client_id.clone(),
        redirect_uri: None,
        effective_redirect_uri: String::new(),
        response_mode: ResponseMode::Query,
        state: None,
        openid: authorization.request.scopes.iter().any(|s| s == "openid"),
        scopes: authorization.request.scopes.clone(),
        nonce: None,
        // PKCE stays on the stored device authorization. This interaction
        // only approves it; the token endpoint checks the verifier.
        code_challenge: None,
        code_challenge_method: None,
        prompt: Prompt {
            consent: true,
            ..Prompt::default()
        },
        max_age: None,
        id_token_hint_sub: None,
        login_hint: None,
        ui_locales: Vec::new(),
        claims_locales: Vec::new(),
        acr_values: Vec::new(),
        display: None,
        claims: None,
        resources: authorization.request.resources.clone(),
        organization: None,
        dpop_jkt: None,
        authorization_details: authorization.request.authorization_details.clone(),
        device: Some(DeviceBinding {
            device_code_hash: authorization.device_code_hash.clone(),
            user_code: authorization.user_code.clone(),
        }),
        approval: None,
        saml: None,
        // A sign-in only: no code comes of it, nothing pushed.
        pushed_request: None,
        signed_request: false,
        kc_action: None,
        idp_hint: None,
        fapi_profile: crate::fapi::FapiProfile::None,
        response_type_none: false,
        additional_params: Default::default(),
    };
    let client =
        crate::clients::lookup_client_even_disabled(&state, &authorization.client_id).await;
    let org_id = client.ok().and_then(|client| client.org_id);
    let ttl = match settings_of(&state, org_id).await {
        Ok(settings) => settings.oauth.interaction_ttl,
        Err(e) => return e.into_response(),
    };
    let created = match interaction::create(&state, &secret, request, ttl).await {
        Ok(created) => created,
        Err(e) => return e.into_response(),
    };
    authorize::run_interaction(&state, &headers, &client_ctx, created).await
}

// ── the outcome ──────────────────────────────────────────────────────────

/// The outcome page of a device or backchannel decision.
pub(crate) async fn outcome_page(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    kind: &str,
    outcome: &str,
    client_name: Option<String>,
) -> Response {
    render_page(
        state,
        org,
        locale,
        Page::Result,
        json!({
            "interaction": "",
            "csrf": "",
            "result": { "kind": kind, "outcome": outcome },
            "client": { "name": client_name },
        }),
        StatusCode::OK,
    )
    .await
}

/// The user approved the device on the consent page (called by the flow
/// in place of issuing a code). `None` if the sign-in ended meanwhile.
pub(crate) async fn approve(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    flow: &mut Flow,
    approver: Approver,
    org_id: Uuid,
) -> Result<Option<Response>, Rejection> {
    let Some(device) = flow.request.device.clone() else {
        return Err(Rejection::Server(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "not a device interaction",
        )));
    };
    let locale = render::locale_for(headers, &flow.request.ui_locales, None);
    let settings = state.org_settings(org_id).await?;
    let details = flow
        .request
        .authorization_details
        .as_ref()
        .and_then(Value::as_array)
        .map(|entries| Value::Array(settings.grants.details.enrich(entries)));
    // Before the interaction is spent: without a session it can go on.
    let Some(session) = try_start_session(
        state,
        approver.user_id,
        org_id,
        client_ctx,
        &approver.signed_in,
    )
    .await?
    else {
        return Ok(None);
    };
    if let Some(interaction) = &flow.interaction {
        let completed = state
            .provider
            .oidc
            .complete_interaction(interaction.id, Utc::now())
            .await
            .map_err(|e| crate::internal_error("completing the interaction", e))?;
        if !completed {
            let _ = state.sessions.revoke_session(session.session_id).await;
            return Err(Rejection::Page {
                code: "invalid_request",
                description_key: "error.interaction_expired",
            });
        }
    }
    let grant = ApprovedGrant {
        user_id: approver.user_id,
        org_id,
        session_id: session.session_id,
        scopes: flow.request.scopes.clone(),
        resources: flow.request.resources.clone(),
        auth_time: approver.signed_in.auth_time,
        acr: Some(approver.acr.clone()),
        amr: approver.signed_in.amr.clone(),
        authorization_details: details,
        agent_id: None,
    };
    let approved = state
        .provider
        .device
        .approve(&device.device_code_hash, &grant, Utc::now())
        .await
        .map_err(|e| crate::internal_error("approving a device", e))?;
    if !approved {
        let _ = state.sessions.revoke_session(session.session_id).await;
        let response = device_result(
            state,
            org_id,
            locale,
            "expired",
            Some("expired_token"),
            None,
        )
        .await;
        return Ok(Some(interaction::with_cookies(
            response,
            std::mem::take(&mut flow.cookies),
        )));
    }
    grant_session_established(
        state,
        approver.user_id,
        org_id,
        session.session_id,
        &approver.signed_in.amr,
    )
    .await;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationGranted)
            .org(org_id)
            .actor_user(approver.user_id)
            .metadata(json!({
                "grant": GRANT_DEVICE_CODE,
                "clientId": flow.client.client_id,
                "scope": flow.request.scopes.join(" "),
                "authorizationDetails": flow.request.authorization_details,
            })),
    )
    .await;
    let response = device_result(
        state,
        org_id,
        locale,
        "approved",
        None,
        Some(flow.client.display_name(Some(locale.tag())).to_string()),
    )
    .await;
    Ok(Some(interaction::with_cookies(
        response,
        std::mem::take(&mut flow.cookies),
    )))
}

/// CAEP `session-established` for a session a decoupled grant started.
pub(crate) async fn grant_session_established(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Uuid,
    amr: &[String],
) {
    let second_factor = if amr.iter().any(|m| m == "otp") {
        Some("totp")
    } else if amr.iter().any(|m| m == "mfa") {
        Some("backup_code")
    } else {
        None
    };
    crate::ssf::events::session_established(state, user_id, org_id, session_id, second_factor)
        .await;
}

/// The device authorization ended without approval (declined, or the
/// flow could not continue): record it for the device and show the
/// outcome.
pub(crate) async fn ended_without_approval(
    state: &HekatekeyState,
    _headers: &HeaderMap,
    client_ctx: &ClientContext,
    device_code_hash: &str,
    error: &'static str,
    locale: Locale,
) -> Response {
    let authorization = match state.provider.device.get(device_code_hash).await {
        Ok(found) => found,
        Err(e) => {
            return crate::internal_error("reading a device authorization", e).into_response()
        }
    };
    let recorded = match state
        .provider
        .device
        .deny(device_code_hash, Utc::now())
        .await
    {
        Ok(recorded) => recorded,
        Err(e) => return crate::internal_error("recording a declined device", e).into_response(),
    };
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::AuthorizationDenied)
            .metadata(json!({
                "grant": GRANT_DEVICE_CODE,
                "clientId": authorization.as_ref().map(|a| a.client_id.clone()),
                "error": error,
            })),
    )
    .await;
    // Keycloak maps a denial of a code that is already gone to expired_token.
    // Any other ending of this flow stays the denial page.
    let (outcome, query) = if error == "access_denied" && !recorded {
        ("expired", Some("expired_token"))
    } else {
        ("denied", Some("access_denied"))
    };
    let org_id = match authorization.as_ref() {
        Some(found) => organization_of(state, &found.client_id).await,
        None => None,
    };
    match org_id {
        Some(org_id) => device_result(state, org_id, locale, outcome, query, None).await,
        None => outcome_page(state, None, locale, "device", outcome, None).await,
    }
}

/// The realm of `client_id`, when that client still belongs to one.
async fn organization_of(state: &HekatekeyState, client_id: &str) -> Option<Uuid> {
    crate::clients::lookup_client_even_disabled(state, client_id)
        .await
        .ok()
        .and_then(|client| client.org_id)
}

/// A realm shows the decision at `/realms/{realm}/device/status`. An
/// organization with no slug keeps the outcome on this response. The
/// consent form is posted to the global issuer, so the realm name is the
/// organization's slug when the request itself is not under `/realms`.
async fn device_result(
    state: &HekatekeyState,
    org_id: Uuid,
    locale: Locale,
    outcome: &str,
    error: Option<&str>,
    client_name: Option<String>,
) -> Response {
    if let Some(redirect) = realm_status(state, org_id, error).await {
        return redirect;
    }
    outcome_page(state, Some(org_id), locale, "device", outcome, client_name).await
}

/// `303` to the realm status page, or `None` when `org_id` has no slug.
async fn realm_status(
    state: &HekatekeyState,
    org_id: Uuid,
    error: Option<&str>,
) -> Option<Response> {
    let name = if let Some(realm) = crate::keycloak::current() {
        realm.name
    } else {
        match state.storage.oidc.organization_slug(org_id).await {
            Ok(Some(name)) if !name.is_empty() => name,
            _ => return None,
        }
    };
    if name.is_empty() {
        return None;
    }
    let path = format!("/realms/{name}/device/status");
    let location = match error {
        Some(error) => super::append_query(&path, &[("error", error)]),
        None => path,
    };
    Some(super::see_other(&location))
}

/// Keycloak's `DeviceEndpoint.status`. An empty error is success.
fn status_outcome(error: Option<&str>) -> &'static str {
    match error.map(str::trim).filter(|error| !error.is_empty()) {
        None => "approved",
        Some("access_denied") => "denied",
        Some("expired_token") => "expired",
        Some(_) => "failed",
    }
}

#[derive(Deserialize)]
pub(crate) struct DeviceStatusQuery {
    #[serde(default)]
    error: Option<String>,
}

/// The page after a realm device verification. No session is required.
pub(crate) async fn device_status(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<DeviceStatusQuery>,
) -> Response {
    let locale = render::locale_for(&headers, &[], None);
    let org = crate::keycloak::current().map(|realm| realm.org_id);
    outcome_page(
        &state,
        org,
        locale,
        "device",
        status_outcome(query.error.as_deref()),
        None,
    )
    .await
}

// ── the token endpoint ───────────────────────────────────────────────────

/// A token-endpoint error with one of the polling codes (RFC 8628 §3.5,
/// CIBA §11).
pub(crate) fn polling_error(code: &'static str, description: &str) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, code, description.to_string())
}

/// `grant_type=urn:ietf:params:oauth:grant-type:device_code` (§3.4).
pub(crate) async fn device_code_grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    authenticated: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let code = request
        .device_code
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("device_code is required"))?;
    let hash = hash_device_code(code);
    let now = Utc::now();
    // Another client's poll must not touch this code's timing.
    let owned = state
        .provider
        .device
        .get(&hash)
        .await
        .map_err(|e| OAuthError::server("reading a device authorization", e))?
        .is_some_and(|a| a.client_id == authenticated.client.client_id);
    if !owned {
        return Err(OAuthError::invalid_grant("the device_code is invalid"));
    }
    let (authorization, decision) = match state
        .provider
        .device
        .poll(&hash, now)
        .await
        .map_err(|e| OAuthError::server("reading a device authorization", e))?
    {
        DevicePoll::Unknown => return Err(OAuthError::invalid_grant("the device_code is invalid")),
        DevicePoll::Found {
            authorization,
            decision,
        } => (authorization, decision),
    };
    if authorization.client_id != authenticated.client.client_id {
        return Err(OAuthError::invalid_grant("the device_code is invalid"));
    }
    match authorization.status {
        DeviceStatus::Consumed => {
            return Err(OAuthError::invalid_grant(
                "the device_code was already used",
            ))
        }
        DeviceStatus::Denied => {
            return Err(polling_error(
                "access_denied",
                "the user declined the authorization",
            ))
        }
        _ if authorization.is_expired(now) => {
            return Err(polling_error(
                "expired_token",
                "the device_code has expired; start again",
            ))
        }
        DeviceStatus::Pending => {
            return Err(match decision {
                PollDecision::SlowDown { interval } => polling_error(
                    "slow_down",
                    &format!("polling too fast: wait {interval} seconds between requests"),
                ),
                PollDecision::OnTime => {
                    polling_error("authorization_pending", "the user has not finished yet")
                }
            })
        }
        DeviceStatus::Approved => {}
    }
    // Only an approved code is checked, and a mismatch does not spend it.
    check_device_pkce(&authorization.request, request.code_verifier.as_deref())?;
    let grant = state
        .provider
        .device
        .consume(&hash, now)
        .await
        .map_err(|e| OAuthError::server("consuming a device authorization", e))?
        .ok_or_else(|| OAuthError::invalid_grant("the device_code was already used"))?;
    // The organization may have demanded something since the approval.
    let asked = required_actions::outstanding(state, grant.org_id, grant.user_id, &grant.amr)
        .await
        .map_err(|_| OAuthError::server("reading required actions", "lookup failed"))?;
    if !asked.is_empty() {
        return Err(OAuthError::invalid_grant(required_actions::NOT_SET_UP));
    }
    let openid = grant.scopes.iter().any(|s| s == "openid");
    let offline = grant.scopes.iter().any(|s| s == "offline_access");
    let (response, _, _) = super::code_grant::issue_user_grant(
        state,
        client_ctx,
        authenticated,
        super::code_grant::UserGrant {
            label: GRANT_DEVICE_CODE,
            user_id: grant.user_id,
            org_id: grant.org_id,
            session_id: grant.session_id,
            scopes: grant.scopes,
            resources: grant.resources,
            auth_time: grant.auth_time,
            acr: grant.acr,
            amr: grant.amr,
            nonce: None,
            claims: None,
            openid,
            offline_access: offline,
            authorization_details: grant.authorization_details,
            additional_params: Default::default(),
            agent_id: None,
            push_auth_req_id: None,
        },
        request,
        proof,
    )
    .await?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_form_token_is_bound_to_the_browser() {
        let a = device_csrf("a".repeat(43).as_str());
        assert_eq!(a.len(), 32);
        assert_eq!(a, device_csrf("a".repeat(43).as_str()));
        assert_ne!(a, device_csrf("b".repeat(43).as_str()));
    }
}
