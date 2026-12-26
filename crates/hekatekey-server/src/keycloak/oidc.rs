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
//! Keycloak's (see [`super::login_status`]), and its `register()` lands on
//! Keycloak's "registration not allowed" page.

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

/// The realm `name` and its issuer, when an organization has that slug, to
/// the letter, and tokens are configured. In another case it would be a
/// second issuer for the same realm.
async fn realm_named(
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

/// The realm that says it issued `token`, when `path` is the Keycloak Admin
/// API's: the one place outside a realm that takes a realm's token
/// (Keycloak `AdminRoot.authenticateRealmAdminRequest`). Nothing is
/// verified here; the caller does, in that realm.
pub(crate) async fn issuing_realm(
    state: &HekatekeyState,
    path: &str,
    token: &str,
) -> Result<Option<Realm>, crate::ApiError> {
    let path = path.trim_end_matches('/');
    let admin = path == "/admin/serverinfo"
        || path == "/admin/realms"
        || path.starts_with("/admin/realms/");
    if !admin || state.storage.keycloak.is_none() {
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
    let Some((_, name)) = issuer.rsplit_once("/realms/") else {
        return Ok(None);
    };
    if !hekatekey_identity::slug::is_valid_slug(name) {
        return Ok(None);
    }
    Ok(realm_named(state, name)
        .await?
        .filter(|(_, realm_issuer)| realm_issuer == issuer)
        .map(|(realm, _)| realm))
}

async fn dispatch(State(realms): State<Realms>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let rest = match path.strip_prefix("/realms/") {
        Some(rest) if !rest.is_empty() => rest,
        _ => return next.run(request).await,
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
    if !hekatekey_identity::slug::is_valid_slug(name) {
        return no_realm();
    }
    let (realm, issuer) = match realm_named(&realms.state, name).await {
        Ok(Some(found)) => found,
        Ok(None) => return no_realm(),
        Err(e) => return e.into_response(),
    };
    let headers = realm.security_headers.everywhere();
    let mut response = serve(&realms, realm, issuer, tail, request).await;
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::from_str(&value) {
            let name = HeaderName::from_static(name);
            response.headers_mut().entry(name).or_insert(value);
        }
    }
    response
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
        if tail == "/account" || tail.starts_with("/account/") {
            let rest = tail.trim_start_matches("/account");
            return super::account::handle(&state, &realm, rest, request).await;
        }
        if let Some(rest) = tail.strip_prefix("/authz/protection/") {
            let rest = format!("/{rest}");
            return super::admin::authz::uma::protection::handle(&state, &realm, &rest, request)
                .await;
        }
        if tail == "/.well-known/uma2-configuration" {
            return match *request.method() {
                Method::GET | Method::HEAD => uma_configuration(&state, &issuer).await,
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            };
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
        if matches!(
            tail.as_str(),
            LOGIN_STATUS_IFRAME | LOGIN_STATUS_INIT | LOGIN_STATUS_SESSION | REGISTRATIONS
        ) {
            if !matches!(*request.method(), Method::GET | Method::HEAD) {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let (parts, _) = request.into_parts();
            let query = parts.uri.query();
            return match tail.as_str() {
                LOGIN_STATUS_IFRAME => super::login_status::iframe(query),
                LOGIN_STATUS_INIT => login_status_init(&state, &issuer, query).await,
                LOGIN_STATUS_SESSION => {
                    let sid = query_param(query, "sid");
                    super::login_status::session_of(&state, realm.org_id, sid.as_deref()).await
                }
                _ => registrations(&state, &realm, &parts.headers).await,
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
                    let route = format!("/auth/broker/{}/{alias}/{mapped_action}", realm.name);
                    return handle(&state, api, &realm, &issuer, &route, request).await;
                }
            }
            return error(StatusCode::NOT_FOUND, "not_found", "no such endpoint");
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

/// The value of query parameter `name` in `query`.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// The iframe's origin check, with Keycloak's `clientId` resolved.
async fn login_status_init(state: &HekatekeyState, issuer: &str, query: Option<&str>) -> Response {
    let client_id = match query_param(query, "client_id") {
        Some(raw) => Some(resolve_client_id(&raw).await.unwrap_or(raw)),
        None => None,
    };
    let origin = query_param(query, "origin");
    super::login_status::init(state, issuer, client_id.as_deref(), origin.as_deref()).await
}

/// keycloak-js's `register()` (`OIDCLoginProtocolService.java:159`):
/// Keycloak refuses before reading the request when the realm does not
/// allow registration (`AuthorizationEndpoint.register`, `:280`), and a
/// Hekatekey organization gains members by invitation only.
async fn registrations(state: &HekatekeyState, realm: &Realm, headers: &HeaderMap) -> Response {
    let locale = crate::ui::render::locale_for(headers, &[], None);
    crate::ui::render::error_page(
        state,
        headers,
        Some(realm.org_id),
        locale,
        "invalid_request",
        "error.registration_not_allowed",
    )
    .await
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
    let takes_refresh_token = matches!(
        route.as_str(),
        "/oauth/token" | "/oauth/revoke" | "/oauth/introspect" | "/oauth/logout"
    );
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
        for (name, value) in fields.iter_mut() {
            if name == "client_id" {
                if let Some(id) = resolve_client_id(value).await {
                    *value = id;
                }
            }
            if takes_refresh_token && matches!(name.as_str(), "refresh_token" | "token") {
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
        if route == "/oauth/introspect" && presented.is_none() {
            presented = fields
                .iter()
                .find(|(name, _)| name == "token")
                .and_then(|(_, value)| payload(value));
        }
        let encoded = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&fields)
            .finish();
        parts.headers.remove(header::CONTENT_LENGTH);
        Body::from(encoded)
    } else {
        body
    };
    let bearer = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split_once(' ')
                .map(|(_, token)| token.trim().to_string())
        });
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
        return if response.status().is_success() {
            StatusCode::NO_CONTENT.into_response()
        } else {
            response
        };
    }
    if !response.status().is_success() {
        return response;
    }
    match route.as_str() {
        "/oauth/token" => {
            edit_json(response, |body| async move {
                // The uma-ticket grant can answer with a decision instead.
                if !body.contains_key("access_token") {
                    return body;
                }
                token_response(state, realm, issuer, body).await
            })
            .await
        }
        "/oauth/userinfo" => {
            edit_json(response, |body| async move {
                userinfo_response(bearer.as_deref(), body)
            })
            .await
        }
        "/oauth/introspect" => {
            edit_json(response, |body| async move {
                introspection_response(realm, presented, body).await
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
    // The sign-in session: the ID token's `sid` (Hekatekey's access tokens
    // carry their refresh family as `sid`, which is a different id).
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
        json!(not_before(state, realm.org_id).await),
    );
    if let Some(session) = session {
        body.insert("session_state".into(), session);
    }
    body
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
    for name in ["sub", "azp", "sid", "scope"] {
        if let Some(value) = access.get(name) {
            claims.insert(name.into(), value.clone());
        }
    }
    // The access token's `sid` is the refresh family. Its scope does not
    // tell: a refresh may ask for less than `offline_access`.
    let family = access.get("sid").and_then(Value::as_str);
    let offline = match family.and_then(|sid| Uuid::parse_str(sid).ok()) {
        Some(family) => {
            let status = state.tokens.refresh.family_status(family).await?;
            status.is_some_and(|status| status.family.offline)
        }
        None => false,
    };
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
    let jwks = state.tokens.jwks().await.ok()?;
    let verified = hekatekey_identity::token::verify_jws(token, &jwks).ok()?;
    let mut claims: Map<String, Value> = serde_json::from_slice(&verified.payload).ok()?;
    let typ = claims.get("typ").and_then(Value::as_str);
    let ours = matches!(typ, Some(REFRESH_TYP | OFFLINE_TYP))
        && claims.get("iss").and_then(Value::as_str) == Some(issuer);
    match claims.remove("rt") {
        Some(Value::String(opaque)) if ours => Some((opaque, claims)),
        _ => None,
    }
}

fn userinfo_response(bearer: Option<&str>, mut body: Map<String, Value>) -> Map<String, Value> {
    if let Some(username) = bearer
        .and_then(payload)
        .and_then(|claims| claims.get("preferred_username").cloned())
    {
        body.insert("preferred_username".into(), username);
    }
    body
}

/// `UmaConfiguration.java`: the OpenID Provider metadata a UMA client needs,
/// and where the Protection API is.
async fn uma_configuration(state: &HekatekeyState, issuer: &str) -> Response {
    if state.storage.authorization_services.is_none() {
        return error(StatusCode::NOT_FOUND, "not_found", "no such endpoint");
    }
    let metadata = match crate::oauth::discovery::metadata_response(state).await {
        Ok(response) => response,
        Err(e) => return e.into_response(),
    };
    let protection = format!("{issuer}/authz/protection");
    edit_json(metadata, |mut body| async move {
        body.retain(|name, _| {
            matches!(
                name.as_str(),
                "issuer"
                    | "authorization_endpoint"
                    | "token_endpoint"
                    | "introspection_endpoint"
                    | "end_session_endpoint"
                    | "jwks_uri"
                    | "registration_endpoint"
                    | "grant_types_supported"
                    | "response_types_supported"
                    | "response_modes_supported"
                    | "scopes_supported"
                    | "token_endpoint_auth_methods_supported"
                    | "token_endpoint_auth_signing_alg_values_supported"
            )
        });
        for (name, path) in [
            ("resource_registration_endpoint", "resource_set"),
            ("permission_endpoint", "permission"),
            ("policy_endpoint", "uma-policy"),
        ] {
            body.insert(name.into(), json!(format!("{protection}/{path}")));
        }
        body
    })
    .await
}

/// What Keycloak adds to an active answer: the claims of the token presented
/// (`claims`), its `typ` as the `token_type` when the answer has none, and
/// the user's `username` (`AccessTokenIntrospectionProvider.java`).
async fn introspection_response(
    realm: &Realm,
    claims: Option<Map<String, Value>>,
    mut body: Map<String, Value>,
) -> Map<String, Value> {
    if body.get("active") != Some(&Value::Bool(true)) {
        return body;
    }
    let Some(claims) = claims else {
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
        body.entry("token_type").or_insert(typ.clone());
    }
    // UMA's names for the permissions of a requesting party token.
    if let Some(permissions) = claims
        .get("authorization")
        .and_then(|authorization| authorization.get("permissions"))
        .and_then(Value::as_array)
    {
        let permissions: Vec<Value> = permissions
            .iter()
            .map(|permission| {
                let mut permission = permission.clone();
                permission["resource_id"] = permission["rsid"].clone();
                permission["resource_scopes"] = match &permission["scopes"] {
                    Value::Null => json!([]),
                    scopes => scopes.clone(),
                };
                permission
            })
            .collect();
        body.insert("permissions".into(), Value::Array(permissions));
    }
    for (name, value) in claims {
        body.entry(name).or_insert(value);
    }
    body
}

/// The realm's `notBefore`, in epoch seconds; 0 when it has none. It is only
/// told here: tokens are checked where they are read, so failing to read it
/// does not fail the response.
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
        if let Some((n, e)) = active.iter().find_map(|key| {
            (key.alg == SigningAlgorithm::Rs256.as_str() && key.kty == "RSA")
                .then(|| key.n.as_deref().zip(key.e.as_deref()))
                .flatten()
        }) {
            if let Some(der) = rsa_spki(n, e) {
                public_key = json!(STANDARD.encode(der));
            }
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

// ── DER of an RSA public key (SubjectPublicKeyInfo) ──────────────────────

fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_unsigned(bytes: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend(trimmed);
    der(0x02, &content)
}

/// The SubjectPublicKeyInfo DER of the RSA key with base64url `n` and `e`
/// — what Keycloak's `public_key` holds (base64, no PEM armor).
fn rsa_spki(n: &str, e: &str) -> Option<Vec<u8>> {
    let n = URL_SAFE_NO_PAD.decode(n).ok()?;
    let e = URL_SAFE_NO_PAD.decode(e).ok()?;
    let rsa_public_key = der(0x30, &[der_unsigned(&n), der_unsigned(&e)].concat());
    // rsaEncryption (1.2.840.113549.1.1.1), NULL parameters.
    let algorithm = der(
        0x30,
        &[
            der(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let mut bit_string = vec![0];
    bit_string.extend(rsa_public_key);
    Some(der(0x30, &[algorithm, der(0x03, &bit_string)].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_rsa_key_encodes_as_subject_public_key_info() {
        // n = 0xC5 (high bit set: a leading zero is added), e = 65537.
        let der = rsa_spki("xQ", "AQAB").unwrap();
        assert_eq!(
            der,
            [
                0x30, 0x1d, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
                0x01, 0x05, 0x00, 0x03, 0x0c, 0x00, 0x30, 0x09, 0x02, 0x02, 0x00, 0xc5, 0x02, 0x03,
                0x01, 0x00, 0x01
            ]
        );
        let mut long = Vec::new();
        der_length(300, &mut long);
        assert_eq!(long, [0x82, 0x01, 0x2c]);
    }

    #[tokio::test]
    async fn introspection_adds_the_tokens_claims_only_when_active() {
        let realm = Realm {
            name: "acme".into(),
            org_id: Uuid::nil(),
            default_audience: "https://id.example.test/realms/acme".into(),
            security_headers: Default::default(),
            languages: Default::default(),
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
            Some(claims()),
            object(json!({"active": true, "kind": "client", "token_type": "DPoP"})),
        )
        .await;
        assert_eq!(active["username"], "service-account-acme-web");
        assert_eq!(active["typ"], "Bearer");
        assert_eq!(active["token_type"], "DPoP", "the answer's own value stays");
        let inactive =
            introspection_response(&realm, Some(claims()), object(json!({"active": false}))).await;
        assert_eq!(inactive, object(json!({"active": false})));
    }
}
