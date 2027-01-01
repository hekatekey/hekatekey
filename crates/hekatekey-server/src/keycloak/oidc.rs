//! Serving `/realms/{realm}/…`: the realm is resolved, the path mapped to
//! a Hekatekey route (see the table in [`super`]), and the request handled
//! by the API itself in the realm's scope. What Keycloak's clients read
//! beyond the standard is added on the way out:
//!
//! - token responses: the refresh token as a signed JWT (`typ: Refresh`,
//!   or `Offline` with `offline_access`) that wraps Hekatekey's opaque one —
//!   keycloak-js and the Keycloak adapters decode the refresh token — with
//!   `refresh_expires_in`, `not-before-policy` and `session_state`; a wrapped
//!   token presented back (refresh, revocation, introspection, logout) is
//!   unwrapped after its signature, issuer and `typ` are checked;
//! - UserInfo: `preferred_username`;
//! - introspection of an access or refresh token: its claims, `username` and
//!   `token_type`, as Keycloak answers;
//! - `POST …/logout` with a `refresh_token` and no `id_token_hint`
//!   (Keycloak's back-channel logout, as python-keycloak and the adapters
//!   send it): the refresh token is revoked, `204`.
//!
//! And `GET /realms/{realm}` answers Keycloak's realm public information;
//! keycloak-js's third-party-cookie check and login status iframe are
//! Keycloak's (see [`super::login_status`]), its `register()` starts the
//! realm's hosted self-registration flow with `prompt=create`, and
//! `forgot-credentials` redirects to the password reset page.

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::signing_key::SigningAlgorithm;
use serde_json::{json, Map, Value};
use tower_service::Service as _;
use uuid::Uuid;

use super::claims::{refresh_token_typ, OFFLINE_TYP, REFRESH_TYP};
use super::{client_ids, route_for, scoped, Realm};
use crate::auth::token_routes::Introspected;
use crate::HekatekeyState;

/// Largest request body read here (the API's own limit).
const MAX_BODY: usize = 1024 * 1024;

#[derive(Clone)]
struct Realms {
    state: HekatekeyState,
    api: Router,
}

/// `api` (the whole Hekatekey router) with the realm routes in front.
pub fn wrap(state: HekatekeyState, api: Router) -> Router {
    let realms = Realms {
        state,
        api: api.clone(),
    };
    // A middleware, not a `/realms/{*rest}` route: a route's path
    // parameters would stay in the request the API then serves, and its
    // own `Path` extractors would see them.
    Router::new()
        .fallback_service(api)
        .layer(axum::middleware::from_fn_with_state(realms, dispatch))
}

fn error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

fn no_realm() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "Realm does not exist",
        "Realm does not exist",
    )
}

/// Decode one path segment without treating a literal plus as a space.
fn decode_realm_name(raw: &str) -> Option<String> {
    let encoded = format!("realm={}", raw.replace('+', "%2B"));
    let mut fields = form_urlencoded::parse(encoded.as_bytes());
    let (_, name) = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    Some(name.into_owned())
}

/// The realm `name` and its issuer, when an organization has that slug, to
/// the letter, and tokens are configured. In another case it would be a
/// second issuer for the same realm.
pub(crate) async fn realm_named(
    state: &HekatekeyState,
    name: &str,
) -> Result<Option<(Realm, String)>, crate::ApiError> {
    let found = state
        .provider
        .oidc
        .organization_by_slug(name)
        .await
        .map_err(|e| crate::internal_error("realm lookup", e))?;
    let Some((org_id, _)) = found.filter(|(_, slug)| slug == name) else {
        return Ok(None);
    };
    Realm::load(state, name, org_id).await
}

/// Whether `path` is the Keycloak Admin API's.
pub(crate) fn is_admin_api(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    if path == "/admin/serverinfo" || path == "/admin/realms" || path.starts_with("/admin/realms/")
    {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/admin/") {
        if let Some(realm) = rest.strip_suffix("/console/whoami") {
            return !realm.is_empty() && !realm.contains('/');
        }
    }
    false
}

/// The realm that says it issued `token`, when `path` is the Keycloak Admin
/// API's: the one place outside a realm that takes a realm's token
/// (Keycloak `AdminRoot.authenticateRealmAdminRequest`). Nothing is
/// verified here; the caller does, in that realm.
pub(crate) async fn issuing_realm(
    state: &HekatekeyState,
    path: &str,
    token: &str,
) -> Result<Option<Realm>, crate::ApiError> {
    if !is_admin_api(path) || state.storage.keycloak.is_none() {
        return Ok(None);
    }
    let Some(claims) = hekatekey_identity::token::looks_like_jwt(token)
        .then(|| payload(token))
        .flatten()
    else {
        return Ok(None);
    };
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some((_, raw_name)) = issuer.rsplit_once("/realms/") else {
        return Ok(None);
    };
    let Some(name) = decode_realm_name(raw_name) else {
        return Ok(None);
    };
    if !hekatekey_identity::slug::is_valid_slug(&name) {
        return Ok(None);
    }
    Ok(realm_named(state, &name)
        .await?
        .filter(|(_, realm_issuer)| realm_issuer == issuer)
        .map(|(realm, _)| realm))
}

async fn dispatch(State(realms): State<Realms>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let rest = match path.strip_prefix("/realms/") {
        Some(rest) if !rest.is_empty() => rest,
        _ => return Box::pin(next.run(request)).await,
    };
    let (name, tail) = match rest.split_once('/') {
        Some((name, tail)) => (name, format!("/{tail}")),
        None => (rest, String::new()),
    };
    // `master` is the platform, not an organization: its routes (the
    // `admin-cli` token endpoint of the Admin REST API) live in `api`.
    if name == "master" {
        let mut api = realms.api.clone();
        return match api.call(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        };
    }
    let account = is_account_api(&tail);
    // Before the realm is looked up: the same answer whether it exists.
    if account && crate::cors::is_preflight(&request) {
        return crate::cors::account_preflight(request.headers());
    }
    let refused = |mut response: Response| {
        if account {
            crate::cors::vary_origin(response.headers_mut());
        }
        response
    };
    let Some(name) = decode_realm_name(name) else {
        return refused(no_realm());
    };
    if !hekatekey_identity::slug::is_valid_slug(&name) {
        return refused(no_realm());
    }
    let (realm, issuer) = match realm_named(&realms.state, &name).await {
        Ok(Some(found)) => found,
        Ok(None) => return refused(no_realm()),
        Err(e) => return refused(e.into_response()),
    };
    let headers = realm.security_headers.everywhere();
    let mut response = Box::pin(serve(&realms, realm, issuer, tail, request)).await;
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::from_str(&value) {
            let name = HeaderName::from_static(name);
            response.headers_mut().entry(name).or_insert(value);
        }
    }
    response
}

/// Whether `tail`, under a realm, is its Account API's.
fn is_account_api(tail: &str) -> bool {
    tail == "/account" || tail.starts_with("/account/")
}

/// Answer `request`, for `tail` under `realm`.
async fn serve(
    realms: &Realms,
    realm: Realm,
    issuer: String,
    tail: String,
    request: Request,
) -> Response {
    let state = realms.state.clone();
    let api = realms.api.clone();
    scoped(realm.clone(), async move {
        if tail.is_empty() || tail == "/" {
            return match *request.method() {
                Method::GET | Method::HEAD => realm_info(&state, &realm, &issuer).await,
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            };
        }
        if is_account_api(&tail) {
            let rest = tail.trim_start_matches("/account");
            let sent = request.headers().clone();
            let mut response = super::account::handle(&state, &realm, rest, request).await;
            crate::cors::allow_account(&state, &sent, &mut response).await;
            return response;
        }
        if tail == "/protocol/saml/descriptor" {
            return match *request.method() {
                Method::GET | Method::HEAD => {
                    crate::saml::idp_routes::serve_realm_idp_metadata(&state, &realm, &issuer).await
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            };
        }
        if tail == "/protocol/saml" {
            return crate::saml::idp_routes::serve_realm_idp(&state, &realm, &issuer, request)
                .await;
        }
        if let Some(name) = tail.strip_prefix("/protocol/saml/clients/") {
            return crate::saml::idp_routes::serve_realm_idp_initiated(
                &state, &realm, &issuer, name, request,
            )
            .await;
        }
        if let Some(page) = tail.strip_prefix("/protocol/openid-connect/3p-cookies/") {
            if !matches!(*request.method(), Method::GET | Method::HEAD) {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            return super::login_status::third_party_cookies(page, request.uri().query())
                .unwrap_or_else(|| error(StatusCode::NOT_FOUND, "not_found", "no such endpoint"));
        }
        if tail == REGISTRATIONS {
            if !matches!(*request.method(), Method::GET | Method::HEAD) {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let (mut parts, body) = request.into_parts();
            let query = {
                let query = parts.uri.query().unwrap_or_default();
                let mut serializer = form_urlencoded::Serializer::new(String::new());
                for (name, value) in form_urlencoded::parse(query.as_bytes()) {
                    if name != "prompt" {
                        serializer.append_pair(&name, &value);
                    }
                }
                serializer.append_pair("prompt", "create");
                serializer.finish()
            };
            let path = format!("/oauth/authorize?{query}");
            parts.uri = path
                .parse()
                .unwrap_or_else(|_| Uri::from_static("/oauth/authorize"));
            return handle(
                &state,
                api,
                &realm,
                &issuer,
                "/oauth/authorize",
                Request::from_parts(parts, body),
            )
            .await;
        }
        if matches!(
            tail.as_str(),
            LOGIN_STATUS_IFRAME | LOGIN_STATUS_INIT | LOGIN_STATUS_SESSION | FORGOT_CREDENTIALS
        ) {
            if !matches!(*request.method(), Method::GET | Method::HEAD) {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let (parts, _) = request.into_parts();
            let query = parts.uri.query();
            return match tail.as_str() {
                LOGIN_STATUS_IFRAME => super::login_status::iframe(query),
                LOGIN_STATUS_INIT => login_status_init(&state, &realm, &issuer, query).await,
                LOGIN_STATUS_SESSION => {
                    let sid = query_param(query, "sid");
                    super::login_status::session_of(&state, realm.org_id, sid.as_deref()).await
                }
                FORGOT_CREDENTIALS => {
                    forgot_credentials(&state, &realm, &issuer, &parts.headers).await
                }
                _ => unreachable!("the path was one of the constants above"),
            };
        }
        if let Some(rest) = tail.strip_prefix("/broker/") {
            let mut segments = rest.split('/');
            if let (Some(alias), Some(action), None) =
                (segments.next(), segments.next(), segments.next())
            {
                if !alias.is_empty() && matches!(action, "login" | "endpoint") {
                    let mapped_action = if action == "endpoint" {
                        "callback"
                    } else {
                        "login"
                    };
                    let route = format!(
                        "/auth/broker/{}/{alias}/{mapped_action}",
                        super::realm_path_segment(&realm.name)
                    );
                    return handle(&state, api, &realm, &issuer, &route, request).await;
                }
                if !alias.is_empty() && action == "token" {
                    let (parts, _) = request.into_parts();
                    return super::broker_token::serve(&state, &realm, alias, &parts).await;
                }
            }
            return error(StatusCode::NOT_FOUND, "not_found", "no such endpoint");
        }
        let uma = tail.trim_end_matches('/');
        if uma == "/.well-known/uma2-configuration"
            || uma == "/authz/protection"
            || uma.starts_with("/authz/protection/")
        {
            return super::uma::serve(&state, &realm, &issuer, &tail, request).await;
        }
        let Some(route) = route_for(&tail) else {
            return error(StatusCode::NOT_FOUND, "not_found", "no such endpoint");
        };
        handle(&state, api, &realm, &issuer, &route, request).await
    })
    .await
}

const LOGIN_STATUS_IFRAME: &str = "/protocol/openid-connect/login-status-iframe.html";
const LOGIN_STATUS_INIT: &str = "/protocol/openid-connect/login-status-iframe.html/init";
const LOGIN_STATUS_SESSION: &str = "/protocol/openid-connect/login-status-iframe.html/session";
const REGISTRATIONS: &str = "/protocol/openid-connect/registrations";
const FORGOT_CREDENTIALS: &str = "/protocol/openid-connect/forgot-credentials";

/// The value of query parameter `name` in `query`.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// The iframe's origin check, with Keycloak's `clientId` resolved in `realm`.
async fn login_status_init(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    query: Option<&str>,
) -> Response {
    let client_id = match query_param(query, "client_id") {
        Some(raw) => match resolve_client_id(&raw).await {
            Some(id) => Some(id),
            None if hekatekey_identity::oauth_client::looks_like_client_id(&raw) => Some(raw),
            None => None,
        },
        None => None,
    };
    let origin = query_param(query, "origin");
    super::login_status::init(
        state,
        realm.org_id,
        issuer,
        client_id.as_deref(),
        origin.as_deref(),
    )
    .await
}

// keycloak-js's `register()` starts the same validated authorization flow
// with `prompt=create`; the flow checks `registrationAllowed` before serving
// the registration form.

/// Keycloak's forgot-credentials (`OIDCLoginProtocolService.java:168`,
/// `AuthorizationEndpoint.forgotCredentials`). Reset off is a 400 before
/// the query is read. Reset on redirects to the native reset page.
async fn forgot_credentials(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    headers: &HeaderMap,
) -> Response {
    let allowed = match state.org_settings(realm.org_id).await {
        Ok(settings) => settings.reset_password_allowed,
        Err(error) => return error.into_response(),
    };
    if !allowed {
        let locale = crate::ui::render::locale_for(headers, &[], None);
        return crate::ui::render::error_page(
            state,
            headers,
            Some(realm.org_id),
            locale,
            "invalid_request",
            "error.reset_not_allowed",
        )
        .await;
    }
    let prefix = issuer_path(issuer);
    let location = if prefix.is_empty() {
        format!("/realms/{}/login/reset-password", realm.name)
    } else {
        format!("{prefix}/login/reset-password")
    };
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// The path of `issuer` (`/realms/acme` for `https://id.example/realms/acme`).
fn issuer_path(issuer: &str) -> &str {
    let rest = issuer.split_once("://").map_or(issuer, |(_, rest)| rest);
    match rest.find('/') {
        Some(start) => rest[start..].trim_end_matches('/'),
        None => "",
    }
}

/// Serve `request` with Hekatekey's `route`.
async fn handle(
    state: &HekatekeyState,
    mut api: Router,
    realm: &Realm,
    issuer: &str,
    route: &str,
    request: Request,
) -> Response {
    // A page of another origin signs out with its refresh token, which is a
    // revocation (below).
    let route = match route {
        "/oauth/logout" if crate::cors::is_preflight(&request) => "/oauth/revoke",
        route => route,
    };
    let (mut parts, body) = request.into_parts();
    resolve_basic_client_id(&mut parts).await;
    // The endpoints a client calls itself read no browser session, as
    // Keycloak's do not: keycloak-js calls them with `credentials:
    // 'include'`, and the session cookie that comes along would make the
    // request a cross-site write with a session, which Hekatekey refuses.
    if matches!(
        route,
        "/oauth/token"
            | "/oauth/revoke"
            | "/oauth/introspect"
            | "/oauth/par"
            | "/oauth/device_authorization"
            | "/oauth/bc-authorize"
    ) {
        parts.headers.remove(header::COOKIE);
    }
    let mut route = route.to_string();
    // Only a form is read and written again; any other body reaches the
    // route as sent, for it to refuse.
    let form_route = parts.method == Method::POST
        && is_form(&parts.headers)
        && matches!(
            route.as_str(),
            "/oauth/authorize"
                | "/oauth/token"
                | "/oauth/revoke"
                | "/oauth/introspect"
                | "/oauth/logout"
                | "/oauth/par"
                | "/oauth/device_authorization"
                | "/oauth/bc-authorize"
        );
    // Only unwrap the exact parameter each route accepts, and refuse duplicate
    // occurrences so callers cannot cause token-parameter confusion.
    let unwrap_param = match route.as_str() {
        "/oauth/introspect" | "/oauth/revoke" => Some("token"),
        "/oauth/token" | "/oauth/logout" => Some("refresh_token"),
        _ => None,
    };
    let mut back_channel_logout = false;
    let mut presented = None;
    let body = if form_route {
        let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_request",
                "body too large",
            );
        };
        let mut fields: Vec<(String, String)> =
            form_urlencoded::parse(&bytes).into_owned().collect();
        if let Some(param) = unwrap_param {
            if fields.iter().filter(|(name, _)| name == param).count() > 1 {
                return error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "duplicate token parameter",
                );
            }
        }
        for (name, value) in fields.iter_mut() {
            if name == "client_id" {
                if let Some(id) = resolve_client_id(value).await {
                    *value = id;
                }
            }
            if unwrap_param.is_some_and(|param| name == param) {
                if let Some((inner, claims)) = unwrap_refresh_token(state, issuer, value).await {
                    *value = inner;
                    presented = Some(claims);
                }
            }
        }
        if route == "/oauth/logout"
            && fields.iter().any(|(name, _)| name == "refresh_token")
            && !fields.iter().any(|(name, _)| name == "id_token_hint")
        {
            back_channel_logout = true;
            route = "/oauth/revoke".to_string();
            // A client's own call too, as above.
            parts.headers.remove(header::COOKIE);
            fields = fields
                .into_iter()
                .filter_map(|(name, value)| match name.as_str() {
                    "refresh_token" => Some(("token".to_string(), value)),
                    "client_id"
                    | "client_secret"
                    | "client_assertion"
                    | "client_assertion_type" => Some((name, value)),
                    _ => None,
                })
                .collect();
            fields.push(("token_type_hint".into(), "refresh_token".into()));
        }
        let encoded = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&fields)
            .finish();
        parts.headers.remove(header::CONTENT_LENGTH);
        Body::from(encoded)
    } else {
        body
    };
    let mut query = parts
        .uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    if let Some(raw) = parts.uri.query() {
        let mut pairs: Vec<(String, String)> = form_urlencoded::parse(raw.as_bytes())
            .into_owned()
            .collect();
        let mut changed = false;
        for (name, value) in pairs.iter_mut() {
            if name == "client_id" {
                if let Some(id) = resolve_client_id(value).await {
                    *value = id;
                    changed = true;
                }
            }
        }
        if changed {
            query = format!(
                "?{}",
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(&pairs)
                    .finish()
            );
        }
    }
    parts.uri = match format!("{route}{query}").parse::<Uri>() {
        Ok(uri) => uri,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request", "bad path"),
    };
    let response = match api.call(Request::from_parts(parts, body)).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    if back_channel_logout {
        if !response.status().is_success() {
            return response;
        }
        let (mut parts, _) = response.into_parts();
        parts.status = StatusCode::NO_CONTENT;
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::CONTENT_TYPE);
        return Response::from_parts(parts, Body::empty());
    }
    if !response.status().is_success() {
        return response;
    }
    match route.as_str() {
        "/oauth/token" => {
            edit_json(response, |body| async move {
                token_response(state, realm, issuer, body).await
            })
            .await
        }
        "/oauth/introspect" => {
            let introspected = response.extensions().get::<Introspected>().cloned();
            edit_json(response, |body| async move {
                introspection_response(realm, introspected, presented, body).await
            })
            .await
        }
        _ => response,
    }
}

/// Rewrite a JSON response body with `edit`; anything else passes as is.
async fn edit_json<F, Fut>(response: Response, edit: F) -> Response
where
    F: FnOnce(Map<String, Value>) -> Fut,
    Fut: std::future::Future<Output = Map<String, Value>>,
{
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    if !is_json {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_BODY * 4).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(Value::Object(object)) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    let edited = Value::Object(edit(object).await).to_string();
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(edited))
}

/// [`client_ids::resolve`] for `client_id` parameters and the HTTP Basic user
/// name; `None` keeps the value as sent.
async fn resolve_client_id(raw: &str) -> Option<String> {
    match client_ids::resolve(raw).await {
        Ok(found) => found,
        Err(err) => {
            tracing::warn!(error = %err, "keycloak clientId lookup failed");
            None
        }
    }
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// `Authorization: Basic` with its user name (RFC 6749 §2.3.1: form-encoded
/// client id) resolved through [`resolve_client_id`].
async fn resolve_basic_client_id(parts: &mut axum::http::request::Parts) {
    let Some(value) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return;
    };
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return;
    };
    let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
        return;
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return;
    };
    let Some((user, secret)) = decoded.split_once(':') else {
        return;
    };
    let user: String = form_urlencoded::parse(format!("u={user}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let Some(id) = resolve_client_id(&user).await else {
        return;
    };
    let rebuilt = format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}:{secret}",
            form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()
        ))
    );
    if let Ok(header_value) = HeaderValue::from_str(&rebuilt) {
        parts.headers.insert(header::AUTHORIZATION, header_value);
    }
}

/// The payload of a JWT, unverified (for a token this server just signed
/// or already verified).
fn payload(token: &str) -> Option<Map<String, Value>> {
    let part = token.split('.').nth(1)?;
    match serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

async fn token_response(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    mut body: Map<String, Value>,
) -> Map<String, Value> {
    let access = body
        .get("access_token")
        .and_then(Value::as_str)
        .and_then(payload)
        .unwrap_or_default();
    // The sign-in session. The access token and the ID token carry the same
    // `sid`.
    let session = body
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(payload)
        .and_then(|claims| claims.get("sid").cloned())
        .or_else(|| access.get("sid").cloned());
    if let Some(Value::String(opaque)) = body.get("refresh_token").cloned() {
        match wrap_refresh_token(state, realm, issuer, &opaque, &access).await {
            Ok((wrapped, expires_in)) => {
                body.insert("refresh_token".into(), json!(wrapped));
                body.insert("refresh_expires_in".into(), json!(expires_in));
            }
            Err(e) => tracing::error!(error = %e, "wrapping a refresh token"),
        }
    } else {
        body.insert("refresh_expires_in".into(), json!(0));
    }
    body.insert(
        "not-before-policy".into(),
        json!(not_before_policy(state, realm, &access).await),
    );
    if let Some(session) = session {
        body.insert("session_state".into(), session);
    }
    // After the fields the server assigns, so a mapper cannot replace them.
    if let Some(raw) = body.get("access_token").and_then(Value::as_str) {
        let raw = raw.to_string();
        if let Some(map) = payload(&raw) {
            match serde_json::from_value::<hekatekey_identity::token::AccessTokenClaims>(
                Value::Object(map),
            ) {
                Ok(claims) => match super::claims::token_response_claims(realm, &claims).await {
                    Ok(extra) => {
                        for (name, value) in extra {
                            body.entry(name).or_insert(value);
                        }
                    }
                    Err(e) => tracing::error!(error = %e, "claims on the token response"),
                },
                Err(e) => {
                    tracing::error!(error = %e, "access token claims for the token response")
                }
            }
        }
    }
    body
}

/// The refresh token's `scope`. Names in `client_scopes` are granted
/// scopes the access token left out. A bare name is skipped when the
/// access scope already has that name or a `name:value` form, so a
/// parameterized scope is not listed twice. With nothing to add, the
/// access token's scope string is kept, including its order.
fn refresh_scope(access: &Map<String, Value>) -> Option<String> {
    let said = access.get("scope").and_then(Value::as_str);
    let mut names: Vec<String> = said
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let mut added = false;
    let hidden = access
        .get(hekatekey_identity::protocol_mapper::APPLIED_SCOPES)
        .and_then(Value::as_array);
    if let Some(hidden) = hidden {
        for value in hidden {
            let Some(name) = value.as_str().filter(|name| !name.is_empty()) else {
                continue;
            };
            let present = names.iter().any(|have| {
                have == name
                    || have
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.starts_with(':'))
            });
            if !present {
                names.push(name.to_string());
                added = true;
            }
        }
    }
    if !added {
        return said.map(str::to_string);
    }
    names.sort();
    names.dedup();
    Some(names.join(" "))
}

/// The refresh token as Keycloak shapes it: a JWT of the realm, wrapping
/// Hekatekey's opaque token in `rt`; and its lifetime in seconds.
async fn wrap_refresh_token(
    state: &HekatekeyState,
    realm: &Realm,
    issuer: &str,
    opaque: &str,
    access: &Map<String, Value>,
) -> Result<(String, i64), hekatekey_core::Error> {
    let config = crate::auth::token_routes::token_config(state, Some(realm.org_id))
        .await
        .map_err(|e| hekatekey_core::Error::Internal(e.message().to_string()))?
        .ok_or_else(|| hekatekey_core::Error::Internal("tokens are not configured".into()))?;
    let now = Utc::now().timestamp();
    let stored = state
        .tokens
        .refresh_store()
        .inspect_bound(&hekatekey_identity::refresh::hash_refresh_token(opaque))
        .await?;
    let sessions = &config.settings.sessions;
    // Until its idle limit, or its session's end.
    let ends_at = stored.as_ref().map(|found| {
        let session = found.status.session.as_ref();
        let idle = found.token.idle_expires_at;
        session
            .filter(|_| !found.status.family.offline)
            .map_or(idle, |session| idle.min(session.ends_at(&sessions.rule())))
    });
    let lifetime = ends_at.map_or(0, |at| at.timestamp() - now);
    let mut claims = Map::new();
    claims.insert("exp".into(), json!(now + lifetime));
    claims.insert("iat".into(), json!(now));
    claims.insert("jti".into(), json!(Uuid::new_v4().to_string()));
    claims.insert("iss".into(), json!(issuer));
    claims.insert("aud".into(), json!(issuer));
    for name in ["sub", "azp", "sid"] {
        if let Some(value) = access.get(name) {
            claims.insert(name.into(), value.clone());
        }
    }
    // Keycloak's first refresh token uses `getScopeString(true)`, so a
    // granted client scope stays even when `include.in.token.scope` is
    // false. Those names are already on the access token as
    // `client_scopes`. A later refresh copies that scope while the grant
    // is unchanged. The access token and the token response keep the
    // filtered scope.
    if let Some(scope) = refresh_scope(access) {
        claims.insert("scope".into(), json!(scope));
    }
    // A realm access token's `sid` is the user session. Its refresh family
    // is `grant_id`. Outside a realm, `sid` is still the family. The scope
    // does not tell: a refresh may ask for less than `offline_access`. The
    // pairwise mapper does not apply to a refresh token, so its `sub` stays
    // the local user id even when the access token's was rewritten.
    let family_id = access
        .get("grant_id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .or_else(|| {
            access
                .get("sid")
                .and_then(Value::as_str)
                .and_then(|sid| Uuid::parse_str(sid).ok())
        });
    let status = match family_id {
        Some(family) => state.tokens.refresh.family_status(family).await?,
        None => None,
    };
    if let Some(user_id) = status.as_ref().map(|status| status.family.user_id) {
        claims.insert("sub".into(), json!(user_id.to_string()));
    }
    let offline = status.is_some_and(|status| status.family.offline);
    claims.insert("typ".into(), json!(refresh_token_typ(offline)));
    claims.insert("rt".into(), json!(opaque));
    let token = state
        .tokens
        .sign(config.access_token_alg(), Some("JWT"), &claims)
        .await?;
    Ok((token, lifetime))
}

/// The opaque refresh token a wrapped one carries, and the other claims of
/// the wrapping — when `token` is a refresh token of this realm with a valid
/// signature; else `None`.
async fn unwrap_refresh_token(
    state: &HekatekeyState,
    issuer: &str,
    token: &str,
) -> Option<(String, Map<String, Value>)> {
    if !hekatekey_identity::token::looks_like_jwt(token) {
        return None;
    }
    let pqc_only = state.global_settings().await.ok()?.tokens.pqc_only;
    let jwks = state.tokens.jwks().await.ok()?;
    let verified = hekatekey_identity::token::verify_jws_with_pqc(token, &jwks, pqc_only).ok()?;
    let mut claims: Map<String, Value> = serde_json::from_slice(&verified.payload).ok()?;
    let typ = claims.get("typ").and_then(Value::as_str);
    let ours = matches!(typ, Some(REFRESH_TYP | OFFLINE_TYP))
        && claims.get("iss").and_then(Value::as_str) == Some(issuer);
    match claims.remove("rt") {
        Some(Value::String(opaque)) if ours => Some((opaque, claims)),
        _ => None,
    }
}

/// What Keycloak adds to an active answer: for an access token, what the
/// mappers say for introspection (the token's own custom claims are not
/// repeated: a mapper may leave them out here, `introspection.token.claim`);
/// for a refresh token, the claims of the one presented and the user's
/// `username` (`AccessTokenIntrospectionProvider.java`).
async fn introspection_response(
    realm: &Realm,
    token: Option<Introspected>,
    refresh: Option<Map<String, Value>>,
    mut body: Map<String, Value>,
) -> Map<String, Value> {
    if body.get("active") != Some(&Value::Bool(true)) {
        return body;
    }
    if let Some(token) = token {
        match super::claims::introspection_claims(realm, &token.claims, token.user_id).await {
            Ok((claims, audiences)) => {
                for name in ["auth_time", "acr", "amr"] {
                    body.remove(name);
                }
                for (name, value) in claims {
                    body.entry(name).or_insert(value);
                }
                super::claims::merge_mapped_audiences(realm, &mut body, audiences);
            }
            Err(e) => tracing::error!(error = %e, "the claims of an introspected token"),
        }
        return body;
    }
    let Some(claims) = refresh else {
        return body;
    };
    let user_id = (body.get("kind") == Some(&json!("user")))
        .then(|| Uuid::parse_str(body.get("sub")?.as_str()?).ok())
        .flatten();
    let username = match user_id {
        Some(user_id) => match super::claims::username(realm, user_id).await {
            Ok(username) => username.map(Value::from),
            Err(err) => {
                tracing::warn!(error = %err, "looking up a username");
                None
            }
        },
        None => claims.get("preferred_username").cloned(),
    };
    if let Some(username) = username {
        body.insert("username".into(), username);
    }
    if let Some(typ) = claims.get("typ") {
        if body.get("token_type").is_none_or(|t| t == "refresh_token") {
            body.insert("token_type".into(), typ.clone());
        }
    }
    for (name, value) in claims {
        body.entry(name).or_insert(value);
    }
    body
}

/// The later of the realm's `notBefore`, the client's and the user's. The
/// access token names the client by its Keycloak `clientId` and the user by
/// the refresh family (`grant_id`, or `sid` outside a realm). Failing to
/// read a clock does not fail the response: tokens are checked where they
/// are read.
async fn not_before_policy(
    state: &HekatekeyState,
    realm: &Realm,
    access: &Map<String, Value>,
) -> i64 {
    let realm_clock = not_before(state, realm.org_id).await;
    let claimed = access
        .get("client_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let user_clock = user_clock(state, realm.org_id, access).await;
    realm_clock
        .max(client_clock(state, realm, claimed).await)
        .max(user_clock)
}

/// The user's `notBefore` for the refresh family the access token names, or
/// 0 when there is none (a client-credentials token has no user).
async fn user_clock(state: &HekatekeyState, org_id: Uuid, access: &Map<String, Value>) -> i64 {
    let family_id = access
        .get("grant_id")
        .and_then(Value::as_str)
        .and_then(|id| Uuid::parse_str(id).ok())
        .or_else(|| {
            access
                .get("sid")
                .and_then(Value::as_str)
                .and_then(|sid| Uuid::parse_str(sid).ok())
        });
    let Some(family_id) = family_id else {
        return 0;
    };
    let status = match state.tokens.refresh.family_status(family_id).await {
        Ok(status) => status,
        Err(e) => {
            tracing::error!(error = %e, "reading a user's notBefore");
            return 0;
        }
    };
    let Some(status) = status else {
        return 0;
    };
    if status.family.org_id != org_id {
        return 0;
    }
    match crate::auth::token_routes::user_not_before(state, org_id, status.family.user_id).await {
        Ok(seconds) => seconds,
        Err(e) => {
            tracing::error!(error = e.message(), "reading a user's notBefore");
            0
        }
    }
}

/// The client's `notBefore` for the `client_id` claim, or 0.
async fn client_clock(state: &HekatekeyState, realm: &Realm, claimed: &str) -> i64 {
    use hekatekey_identity::oauth_client::looks_like_client_id;
    use hekatekey_identity::token::FIRST_PARTY_CLIENT_ID;
    if claimed.is_empty() || claimed == FIRST_PARTY_CLIENT_ID {
        return 0;
    }
    let internal = if looks_like_client_id(claimed) {
        Some(claimed.to_string())
    } else {
        match realm
            .keycloak()
            .hekatekey_client_id(realm.org_id, claimed)
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "reading a client's notBefore");
                return 0;
            }
        }
    };
    let Some(internal) = internal else {
        return 0;
    };
    match crate::auth::token_routes::client_not_before(state, &internal).await {
        Ok(seconds) => seconds,
        Err(e) => {
            tracing::error!(error = e.message(), "reading a client's notBefore");
            0
        }
    }
}

/// The realm's `notBefore`, in epoch seconds; 0 when it has none.
async fn not_before(state: &HekatekeyState, org_id: Uuid) -> i64 {
    match state.storage.admin.access_state(None, org_id).await {
        Ok(access) => access.tokens_not_before.map_or(0, |at| at.timestamp()),
        Err(e) => {
            tracing::error!(error = %e, "reading a realm's notBefore");
            0
        }
    }
}

/// Keycloak's `GET /realms/{realm}`.
///
/// Matches Keycloak's `PublicRealmResource.realmRep`: `public_key` always
/// carries the active `RS256` RSA SubjectPublicKeyInfo DER (legacy clients
/// assume RSA here; realms signing with `ES256`, `PS256` or `ML-DSA-*` are
/// verified through the realm's JWKS at `/protocol/openid-connect/certs`).
async fn realm_info(state: &HekatekeyState, realm: &Realm, issuer: &str) -> Response {
    let mut public_key = Value::Null;
    if !state.tokens.is_sealed() {
        // The RS256 key, bootstrapped like the JWKS route does.
        let _ = state.tokens.signer(SigningAlgorithm::Rs256).await;
    }
    if let Ok((jwks, active_count)) = state.tokens.jwks_with_active_count().await {
        let active = &jwks.keys[..active_count.min(jwks.keys.len())];
        let rsa = active
            .iter()
            .find(|key| key.alg == SigningAlgorithm::Rs256.as_str());
        if let Some(der) = rsa.and_then(|key| key.spki_der()) {
            public_key = json!(STANDARD.encode(der));
        }
    }
    let mut response = Json(json!({
        "realm": realm.name,
        "public_key": public_key,
        "token-service": format!("{issuer}/protocol/openid-connect"),
        "account-service": format!("{issuer}/account"),
        "tokens-not-before": not_before(state, realm.org_id).await,
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_names_have_one_canonical_path_segment() {
        assert_eq!(super::super::realm_path_segment("My Realm"), "My%20Realm");
        assert_eq!(
            super::super::realm_path_segment("Two  Spaces"),
            "Two%20%20Spaces"
        );
        for (encoded, expected) in [
            ("My%20Realm", Some("My Realm")),
            ("My+Realm", Some("My+Realm")),
            ("My%2520Realm", Some("My%20Realm")),
            ("%2e%2e", Some("..")),
            ("My%2FRealm", Some("My/Realm")),
            ("My%20Realm&other=x", None),
        ] {
            assert_eq!(decode_realm_name(encoded).as_deref(), expected, "{encoded}");
        }
    }

    #[tokio::test]
    async fn introspection_adds_a_refresh_tokens_claims_only_when_active() {
        let realm = Realm {
            name: "acme".into(),
            org_id: Uuid::nil(),
            default_audience: "https://id.example.test/realms/acme".into(),
            issuer: "https://id.example.test/realms/acme".into(),
            api_scopes: Default::default(),
            security_headers: Default::default(),
            languages: Default::default(),
            amr_references: Vec::new(),
            login_with_email_allowed: true,
            storage: std::sync::Arc::new(hekatekey_postgres::storage(
                sqlx::PgPool::connect_lazy("postgres://localhost/unused").unwrap(),
            )),
        };
        let object = |value: Value| value.as_object().unwrap().clone();
        let claims =
            || object(json!({"preferred_username": "service-account-acme-web", "typ": "Bearer"}));
        // A client's own token: no user to look up.
        let active = introspection_response(
            &realm,
            None,
            Some(claims()),
            object(json!({"active": true, "kind": "client", "token_type": "DPoP"})),
        )
        .await;
        assert_eq!(active["username"], "service-account-acme-web");
        assert_eq!(active["typ"], "Bearer");
        assert_eq!(active["token_type"], "DPoP", "the answer's own value stays");
        let inactive = introspection_response(
            &realm,
            None,
            Some(claims()),
            object(json!({"active": false})),
        )
        .await;
        assert_eq!(inactive, object(json!({"active": false})));
    }
}
