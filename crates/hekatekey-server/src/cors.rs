//! CORS for the endpoints a browser-based client calls directly (OpenID
//! Connect Discovery §3, OpenID Connect Core §5.3, RFC 9700 §2.6, RFC 7009
//! §2.3) — and never for the authorization endpoint, which a browser is
//! redirected to, not called at (FAPI 2.0 §5.2.3, OAuth 2.1 §3.1).
//!
//! # Public documents
//!
//! The metadata documents (every form of `/.well-known/openid-configuration`
//! and `/.well-known/oauth-authorization-server`) and the JWKS answer any
//! origin: `Access-Control-Allow-Origin: *`, and preflights to match. They
//! hold nothing a page could not fetch anyway.
//!
//! # Client endpoints
//!
//! The token, pushed authorization request, UserInfo, introspection and
//! revocation endpoints answer an origin **allowed for the client the
//! request is from**: the origins of its registered `http(s)` redirect
//! URIs, and the `webOrigins` of its provider policy. The client is the
//! one the request names — `client_id`, HTTP Basic, a client assertion's
//! `sub`, or for UserInfo the access token's `client_id` — and the
//! endpoint itself authenticates it as always; the CORS decision only
//! decides whether the page may read the answer. The allowed origin is
//! echoed (`Vary: Origin`) with `Access-Control-Expose-Headers` for
//! `DPoP-Nonce` and `WWW-Authenticate`. No cookies are involved, so
//! `Access-Control-Allow-Credentials` is never sent.
//!
//! A preflight carries no client, so it is approved for an origin that is
//! some client's (a redirect URI's origin or a policy's `webOrigins`),
//! allowing `Authorization`, `Content-Type` and `DPoP`; the actual request
//! is then held to its own client's origins.
//!
//! # Keycloak's Account and Admin APIs
//!
//! Both answer the origins of the client their access token was issued to.
//! The preflight carries no token, so it is approved for any origin, as in
//! Keycloak (`DefaultCors.java:163`), and says nothing of what exists: the
//! answer to the request itself decides. A refused token (401) gets no CORS
//! headers.
//!
//! The Admin API also takes the console's session cookie. It therefore never
//! sends `Access-Control-Allow-Credentials`, which Keycloak does: a browser
//! sends no cookie there for a page of another origin. The Account API takes
//! no cookie, and sends it.

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;

use crate::keycloak::oidc::{is_admin_api, issuing_realm};
use crate::oauth::params::Params;
use crate::state::HekatekeyState;

/// The headers a page may send.
const ALLOW_HEADERS: &str = "authorization, content-type, dpop";

/// The methods of Keycloak's Account and Admin APIs.
const API_METHODS: &str = "GET, POST, PUT, DELETE, OPTIONS";

/// How long a browser may cache a preflight.
const PREFLIGHT_MAX_AGE: &str = "600";

/// Largest body read to find the client (the router's own limit).
const MAX_BODY: usize = 1024 * 1024;

/// Which CORS a path gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Anyone: metadata and the JWKS.
    Public,
    /// The origins of the client the request is from.
    Client { methods: &'static str },
}

fn kind(path: &str) -> Option<Kind> {
    let path = path.trim_end_matches('/');
    match path {
        "/.well-known/jwks.json" => return Some(Kind::Public),
        "/oauth/token" | "/oauth/par" | "/oauth/introspect" | "/oauth/revoke" => {
            return Some(Kind::Client {
                methods: "POST, OPTIONS",
            })
        }
        "/oauth/userinfo" => {
            return Some(Kind::Client {
                methods: "GET, POST, OPTIONS",
            })
        }
        _ => {}
    }
    let metadata = ["openid-configuration", "oauth-authorization-server"];
    let well_known = metadata.iter().any(|doc| {
        path.starts_with(&format!("/.well-known/{doc}"))
            || path.ends_with(&format!("/.well-known/{doc}"))
    });
    well_known.then_some(Kind::Public)
}

/// `origin` in canonical form when it is one a client could be allowed
/// from: `https://host[:port]`, or `http` on a loopback host.
fn canonical_origin(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_ascii_lowercase();
    hekatekey_identity::web_origin::is_origin(&lowered).then_some(lowered)
}

/// The origin of a redirect URI (`http(s)` only).
fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    canonical_origin(&origin)
}

/// Whether `origin` may read answers to `client_id`'s requests.
pub(crate) async fn origin_allowed_for(
    state: &HekatekeyState,
    client_id: &str,
    origin: &str,
) -> bool {
    let Ok(client) = crate::clients::lookup_client(state, client_id, None).await else {
        return false;
    };
    if client
        .metadata
        .redirect_uris
        .iter()
        .filter_map(|uri| origin_of(uri))
        .any(|allowed| allowed == origin)
    {
        return true;
    }
    crate::oauth::resources::client_policy(state, &client)
        .await
        .is_ok_and(|policy| {
            policy
                .web_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(origin))
        })
}

/// Under a Keycloak realm, `Access-Control-Allow-Credentials: true` with
/// the allowed origin, as Keycloak answers (`DefaultCors.java:184`):
/// keycloak-js sends its token, UserInfo and logout requests with
/// `credentials: 'include'`, which the browser refuses without it. The
/// origin is always the client's own, never `*`.
fn keycloak_credentials(headers: &mut HeaderMap) {
    if crate::keycloak::current().is_some() {
        insert(headers, header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }
}

/// The `client_id` a JWT names in its (unverified) payload.
fn jwt_claim(token: &str, claim: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get(claim)?.as_str().map(str::to_string)
}

/// The client a client-endpoint request is from, as it names itself.
fn named_client(path: &str, headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let form = Params::parse(body);
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '));
    if path.trim_end_matches('/') == "/oauth/userinfo" {
        let token = match authorization {
            Some((scheme, token))
                if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop") =>
            {
                Some(token.trim().to_string())
            }
            _ => form.get("access_token").ok().flatten().map(str::to_string),
        }?;
        return jwt_claim(&token, "client_id");
    }
    if let Some((scheme, encoded)) = authorization {
        if scheme.eq_ignore_ascii_case("basic") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .ok()?;
            let decoded = String::from_utf8(decoded).ok()?;
            let (id, _) = decoded.split_once(':')?;
            return crate::auth::token_routes::form_decode(id);
        }
    }
    if let Ok(Some(id)) = form.get("client_id") {
        return Some(id.to_string());
    }
    let assertion = form.get("client_assertion").ok().flatten()?;
    jwt_claim(assertion, "sub")
}

fn insert(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

fn vary_origin(headers: &mut HeaderMap) {
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
}

/// The answer to a preflight for a client endpoint.
async fn client_preflight(state: &HekatekeyState, origin: &str, methods: &'static str) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    vary_origin(headers);
    let Some(origin) = canonical_origin(origin) else {
        return response;
    };
    let registered = state.provider.oidc.origin_is_registered(&origin).await;
    if registered.unwrap_or(false) {
        insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, &origin);
        insert(headers, header::ACCESS_CONTROL_ALLOW_METHODS, methods);
        insert(headers, header::ACCESS_CONTROL_ALLOW_HEADERS, ALLOW_HEADERS);
        insert(headers, header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_MAX_AGE);
        keycloak_credentials(headers);
    }
    response
}

/// Let a page of `origin` read `response` if `client`, whose request it was,
/// allows it.
async fn allow_client(
    state: &HekatekeyState,
    response: &mut Response,
    origin: &str,
    client: Option<String>,
) {
    let headers = response.headers_mut();
    vary_origin(headers);
    let (Some(origin), Some(client)) = (canonical_origin(origin), client) else {
        return;
    };
    if origin_allowed_for(state, &client, &origin).await {
        insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, &origin);
        insert(
            headers,
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "DPoP-Nonce, WWW-Authenticate",
        );
        keycloak_credentials(headers);
    }
}

fn header_text(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// The preflight of a `GET` that a page makes with its client's access token,
/// at an address this middleware does not know (a realm's own).
pub(crate) async fn bearer_preflight(state: &HekatekeyState, headers: &HeaderMap) -> Response {
    let origin = header_text(headers, header::ORIGIN).unwrap_or_default();
    client_preflight(state, origin, "GET, OPTIONS").await
}

/// Let the page that sent `request` read `response`, by the client its access
/// token is for.
pub(crate) async fn allow_bearer(
    state: &HekatekeyState,
    request: &HeaderMap,
    response: &mut Response,
) {
    let Some(origin) = header_text(request, header::ORIGIN) else {
        return;
    };
    let token = header_text(request, header::AUTHORIZATION).and_then(|v| v.split_once(' '));
    let client = token.and_then(|(_, token)| jwt_claim(token.trim(), "client_id"));
    allow_client(state, response, origin, client).await;
}

/// The answer to a preflight for Keycloak's Account or Admin API, the same for
/// every origin and address.
fn api_preflight(request: &HeaderMap) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    vary_origin(headers);
    if let Some(origin) = header_text(request, header::ORIGIN).and_then(canonical_origin) {
        insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, &origin);
        insert(headers, header::ACCESS_CONTROL_ALLOW_METHODS, API_METHODS);
        insert(headers, header::ACCESS_CONTROL_ALLOW_HEADERS, ALLOW_HEADERS);
        insert(headers, header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_MAX_AGE);
    }
    response
}

/// The access token `request` presents.
fn presented_token(request: &HeaderMap) -> Option<&str> {
    let (scheme, token) = header_text(request, header::AUTHORIZATION)?.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop"))
        .then(|| token.trim())
}

/// Let the page that sent `request` read `response`, unless its token was
/// refused or is for a client that does not allow the page's origin. Whether
/// it may.
async fn allow_api(state: &HekatekeyState, request: &HeaderMap, response: &mut Response) -> bool {
    vary_origin(response.headers_mut());
    if response.status() == StatusCode::UNAUTHORIZED {
        return false;
    }
    let origin = header_text(request, header::ORIGIN).and_then(canonical_origin);
    let client = presented_token(request).and_then(|token| jwt_claim(token, "client_id"));
    let (Some(origin), Some(client)) = (origin, client) else {
        return false;
    };
    let allowed = origin_allowed_for(state, &client, &origin).await;
    if allowed {
        let headers = response.headers_mut();
        insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, &origin);
        insert(
            headers,
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "Location, DPoP-Nonce, WWW-Authenticate",
        );
    }
    allowed
}

/// The preflight of the Account API of any realm.
pub(crate) fn account_preflight(request: &HeaderMap) -> Response {
    let mut response = api_preflight(request);
    let headers = response.headers_mut();
    if headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
        insert(headers, header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }
    response
}

/// CORS for `response`, the current realm's Account API's to `request`.
pub(crate) async fn allow_account(
    state: &HekatekeyState,
    request: &HeaderMap,
    response: &mut Response,
) {
    if allow_api(state, request, response).await {
        keycloak_credentials(response.headers_mut());
    }
}

/// Keycloak's Admin API. A token of a realm names its client as that realm
/// does.
async fn admin(state: &HekatekeyState, path: &str, request: Request, next: Next) -> Response {
    if is_preflight(&request) {
        return api_preflight(request.headers());
    }
    let sent = request.headers().clone();
    let mut response = next.run(request).await;
    let realm = match presented_token(&sent) {
        Some(token) if sent.contains_key(header::ORIGIN) => issuing_realm(state, path, token).await,
        _ => Ok(None),
    };
    match realm {
        Ok(Some(realm)) => {
            crate::keycloak::scoped(realm, allow_api(state, &sent, &mut response)).await;
        }
        Ok(None) => {
            allow_api(state, &sent, &mut response).await;
        }
        Err(_) => vary_origin(response.headers_mut()),
    }
    response
}

fn is_preflight(request: &Request) -> bool {
    request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// The middleware (see the module doc comment); every other path passes
/// through untouched.
pub async fn middleware(
    State(state): State<HekatekeyState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    if is_admin_api(&path) {
        return admin(&state, &path, request, next).await;
    }
    let Some(kind) = kind(&path) else {
        return next.run(request).await;
    };
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let Some(origin) = origin else {
        return next.run(request).await;
    };
    let preflight = is_preflight(&request);
    match (kind, preflight) {
        (Kind::Public, true) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            let headers = response.headers_mut();
            insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
            insert(
                headers,
                header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, OPTIONS",
            );
            insert(headers, header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_MAX_AGE);
            response
        }
        (Kind::Public, false) => {
            let mut response = next.run(request).await;
            insert(
                response.headers_mut(),
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                "*",
            );
            response
        }
        (Kind::Client { methods }, true) => client_preflight(&state, &origin, methods).await,
        (Kind::Client { .. }, false) => {
            let (parts, body) = request.into_parts();
            let bytes: Bytes = match axum::body::to_bytes(body, MAX_BODY).await {
                Ok(bytes) => bytes,
                Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            };
            let client = named_client(&path, &parts.headers, &bytes);
            let request = Request::from_parts(parts, Body::from(bytes));
            let mut response = next.run(request).await;
            allow_client(&state, &mut response, &origin, client).await;
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_get_their_kind_and_the_authorization_endpoint_none() {
        assert_eq!(
            kind("/.well-known/openid-configuration"),
            Some(Kind::Public)
        );
        assert_eq!(
            kind("/.well-known/oauth-authorization-server/tenant"),
            Some(Kind::Public)
        );
        assert_eq!(
            kind("/tenant/.well-known/openid-configuration"),
            Some(Kind::Public)
        );
        assert_eq!(kind("/.well-known/jwks.json"), Some(Kind::Public));
        for path in [
            "/oauth/token",
            "/oauth/par",
            "/oauth/introspect",
            "/oauth/revoke",
        ] {
            assert!(matches!(kind(path), Some(Kind::Client { .. })), "{path}");
        }
        assert!(matches!(kind("/oauth/userinfo"), Some(Kind::Client { .. })));
        for path in [
            "/admin/serverinfo",
            "/admin/realms",
            "/admin/realms/a/users/",
        ] {
            assert!(is_admin_api(path), "{path}");
        }
        for path in [
            "/admin/organizations",
            "/admin/realms-of-another-kind",
            "/oauth/authorize",
            "/login",
            "/consent",
            "/auth/token",
            "/oauth/register",
        ] {
            assert_eq!(kind(path), None, "{path}");
            assert!(!is_admin_api(path), "{path}");
        }
    }

    #[test]
    fn origins_are_canonical_https_or_loopback() {
        assert_eq!(
            canonical_origin("https://App.Example.test").as_deref(),
            Some("https://app.example.test")
        );
        assert_eq!(
            origin_of("https://app.example.test:8443/cb?x=1").as_deref(),
            Some("https://app.example.test:8443")
        );
        assert_eq!(
            origin_of("http://127.0.0.1:9000/cb").as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(origin_of("com.example.app:/cb"), None);
        assert_eq!(canonical_origin("null"), None);
        assert_eq!(canonical_origin("http://evil.example"), None);
    }
}
