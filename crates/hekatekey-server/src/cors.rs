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
//! The token, pushed authorization request, device authorization, UserInfo,
//! introspection and revocation endpoints answer an origin **allowed for the client the
//! request authenticated as**. On a native `/oauth` request that is every
//! `http(s)` redirect origin plus `webOrigins`. Under a realm, an admin
//! client follows Keycloak: redirect origins count only when `webOrigins`
//! contains `+`. Rejected or rate-limited
//! requests that did not authenticate a client never trigger a client lookup
//! or metadata document fetch. The allowed origin is
//! echoed (`Vary: Origin`) with `Access-Control-Expose-Headers` for
//! `DPoP-Nonce` and `WWW-Authenticate`. No cookies are involved, so
//! `Access-Control-Allow-Credentials` is never sent.
//!
//! A preflight carries no client, so it is approved for an origin that is
//! some client's (a redirect URI's origin or a policy's `webOrigins`),
//! allowing `Authorization`, `Content-Type` and `DPoP`; the actual request
//! is then held to its own client's origins.
//!
//! # UserInfo
//!
//! It answers the origins of the client the access token was issued to, which
//! whoever verified the token puts on the answer ([`VerifiedClient`]). Before
//! that there is only an error, the same for every page, which any origin may
//! read, as in Keycloak (`UserInfoEndpoint.java:178`): a page learns there
//! that its token has ended.
//!
//! # Keycloak's Account and Admin APIs
//!
//! Both answer the origins of the client their access token was issued to.
//! The preflight carries no token, so it is approved for any origin, as in
//! Keycloak (`DefaultCors.java:163`), and says nothing of what exists: the
//! answer to the request itself decides, by the client whoever verified the
//! token puts on it ([`VerifiedClient`]). Without one, as when the token was
//! refused or nobody looked at it, there are no CORS headers.
//!
//! The Admin API also takes the console's session cookie. It therefore never
//! sends `Access-Control-Allow-Credentials`, which Keycloak does: a browser
//! sends no cookie there for a page of another origin. The Account API takes
//! no cookie, and sends it.

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hekatekey_identity::oauth_client::{ClientSource, OAuthClient};

use crate::keycloak::oidc::is_admin_api;
use crate::keycloak::Realm;
use crate::state::HekatekeyState;

tokio::task_local! {
    /// OAuth client authenticated by the current request's endpoint handler.
    static AUTHENTICATED_CLIENT: Arc<Mutex<Option<OAuthClient>>>;
}

/// Record the authenticated OAuth client for the in-flight request so the
/// CORS middleware can check its allowed origins without repeating lookups
/// or performing lookups on rejected requests.
pub(crate) fn record_authenticated_client(client: &OAuthClient) {
    let _ = AUTHENTICATED_CLIENT.try_with(|slot| {
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(client.clone());
        }
    });
}

/// The headers a page may send.
const ALLOW_HEADERS: &str = "authorization, content-type, dpop";

/// The methods of Keycloak's Account and Admin APIs.
const API_METHODS: &str = "GET, POST, PUT, DELETE, OPTIONS";

/// How long a browser may cache a preflight.
const PREFLIGHT_MAX_AGE: &str = "600";

/// Which CORS a path gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Anyone: metadata and the JWKS.
    Public,
    /// The origins of the client the request is from.
    Client { methods: &'static str },
    /// The origins of the client the access token was issued to.
    Token { methods: &'static str },
}

fn kind(path: &str) -> Option<Kind> {
    let path = path.trim_end_matches('/');
    match path {
        "/.well-known/jwks.json" => return Some(Kind::Public),
        "/oauth/token"
        | "/oauth/par"
        | "/oauth/introspect"
        | "/oauth/revoke"
        | "/oauth/device_authorization" => {
            return Some(Kind::Client {
                methods: "POST, OPTIONS",
            })
        }
        "/oauth/userinfo" => {
            return Some(Kind::Token {
                methods: "GET, POST, OPTIONS",
            })
        }
        _ => {}
    }
    let metadata = [
        "openid-configuration",
        "oauth-authorization-server",
        "uma2-configuration",
    ];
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

/// Whether `origin` may read answers to `client`'s requests.
///
/// A Keycloak admin client reached under its realm follows
/// `WebOriginsUtils.resolveValidWebOrigins`: redirect origins count only
/// when `webOrigins` contains `+`. Native `/oauth` requests, and a dynamic
/// client, keep every redirect origin so a browser at that origin can call
/// the token endpoint without the sentinel.
async fn origin_allowed_for_client(
    state: &HekatekeyState,
    client: &OAuthClient,
    origin: &str,
) -> bool {
    let Ok(policy) = crate::oauth::resources::client_policy(state, client).await else {
        return false;
    };
    if crate::keycloak::current().is_some() && client.source == ClientSource::Admin {
        return hekatekey_identity::web_origin::resolve_web_origins(
            &client.metadata.redirect_uris,
            &policy.web_origins,
        )
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(origin));
    }
    if client
        .metadata
        .redirect_uris
        .iter()
        .filter_map(|uri| origin_of(uri))
        .any(|allowed| allowed == origin)
    {
        return true;
    }
    policy
        .web_origins
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(origin))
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
    origin_allowed_for_client(state, &client, origin).await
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

fn insert(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

pub(crate) fn vary_origin(headers: &mut HeaderMap) {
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
/// allows it. Skips client lookups on rate-limited responses.
async fn allow_client(
    state: &HekatekeyState,
    response: &mut Response,
    origin: &str,
    client: Option<String>,
) {
    let headers = response.headers_mut();
    vary_origin(headers);
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        return;
    }
    let (Some(origin), Some(client)) = (canonical_origin(origin), client) else {
        return;
    };
    if origin_allowed_for(state, &client, &origin).await {
        readable_by(response.headers_mut(), &origin);
    }
}

/// Let a page of `origin` read a client-endpoint `response` using only the
/// client already authenticated by the handler (never triggering DB/CIMD
/// lookups on rate-limited or unauthenticated rejected responses).
async fn allow_authenticated_client(
    state: &HekatekeyState,
    response: &mut Response,
    origin: &str,
    client: Option<&OAuthClient>,
    had_dpop: bool,
) {
    vary_origin(response.headers_mut());
    let status = response.status();
    if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::UNAUTHORIZED
        || status.is_server_error()
    {
        return;
    }
    let Some(origin) = canonical_origin(origin) else {
        return;
    };
    if let Some(client) = client {
        if origin_allowed_for_client(state, client, &origin).await {
            readable_by(response.headers_mut(), &origin);
        }
        return;
    }
    // A DPoP nonce challenge (`400 use_dpop_nonce`) happens before client
    // authentication; allow registered browser origins to read `DPoP-Nonce`
    // without resolving or fetching unverified client identifiers.
    if status == StatusCode::BAD_REQUEST
        && had_dpop
        && response.headers().contains_key("dpop-nonce")
        && state
            .provider
            .oidc
            .origin_is_registered(&origin)
            .await
            .unwrap_or(false)
    {
        readable_by(response.headers_mut(), &origin);
    }
}

fn readable_by(headers: &mut HeaderMap, origin: &str) {
    insert(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    insert(
        headers,
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        "DPoP-Nonce, WWW-Authenticate",
    );
    keycloak_credentials(headers);
}

/// Let a page of `origin` read UserInfo's `response`.
async fn allow_userinfo(state: &HekatekeyState, response: &mut Response, origin: &str) {
    match response.extensions_mut().remove::<VerifiedClient>() {
        Some(client) => allow_client(state, response, origin, Some(client.client_id)).await,
        None => {
            let headers = response.headers_mut();
            vary_origin(headers);
            if let Some(origin) = canonical_origin(origin) {
                readable_by(headers, &origin);
            }
        }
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
/// token was issued to ([`VerifiedClient`]).
pub(crate) async fn allow_bearer(
    state: &HekatekeyState,
    request: &HeaderMap,
    response: &mut Response,
) {
    let Some(origin) = header_text(request, header::ORIGIN) else {
        return;
    };
    let client = response.extensions_mut().remove::<VerifiedClient>();
    let client = client.map(|client| client.client_id);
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

/// On the answer to a request whose access token was verified: the client it
/// was issued to. Nothing else names the client of a token here.
#[derive(Clone)]
pub(crate) struct VerifiedClient {
    /// The realm whose name for the client this is, when it is not the
    /// current one ([`crate::keycloak::current`]).
    pub realm: Option<Realm>,
    pub client_id: String,
}

/// Let the page that sent `request` read `response` when the token it sent
/// was verified and is for a client that allows the page's origin. Whether it
/// may.
async fn allow_api(state: &HekatekeyState, request: &HeaderMap, response: &mut Response) -> bool {
    vary_origin(response.headers_mut());
    let client = response.extensions_mut().remove::<VerifiedClient>();
    let origin = header_text(request, header::ORIGIN).and_then(canonical_origin);
    let (Some(client), Some(origin)) = (client, origin) else {
        return false;
    };
    if response.status() == StatusCode::UNAUTHORIZED
        || response.status() == StatusCode::TOO_MANY_REQUESTS
    {
        return false;
    }
    let decision = origin_allowed_for(state, &client.client_id, &origin);
    let allowed = match client.realm {
        Some(realm) => crate::keycloak::scoped(realm, decision).await,
        None => decision.await,
    };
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

/// Keycloak's Admin API.
async fn admin(state: &HekatekeyState, request: Request, next: Next) -> Response {
    if is_preflight(&request) {
        return api_preflight(request.headers());
    }
    let sent = request.headers().clone();
    let mut response = next.run(request).await;
    allow_api(state, &sent, &mut response).await;
    response
}

pub(crate) fn is_preflight(request: &Request) -> bool {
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
        return admin(&state, request, next).await;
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
        (Kind::Client { methods } | Kind::Token { methods }, true) => {
            client_preflight(&state, &origin, methods).await
        }
        (Kind::Token { .. }, false) => {
            let mut response = next.run(request).await;
            allow_userinfo(&state, &mut response, &origin).await;
            response
        }
        (Kind::Client { .. }, false) => {
            let had_dpop = request.headers().contains_key("dpop");
            let slot = Arc::new(Mutex::new(None));
            let mut response = AUTHENTICATED_CLIENT
                .scope(slot.clone(), next.run(request))
                .await;
            let authenticated = slot.lock().ok().and_then(|mut guard| guard.take());
            allow_authenticated_client(
                &state,
                &mut response,
                &origin,
                authenticated.as_ref(),
                had_dpop,
            )
            .await;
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
        assert_eq!(
            kind("/realms/acme/.well-known/uma2-configuration"),
            Some(Kind::Public)
        );
        assert_eq!(kind("/.well-known/jwks.json"), Some(Kind::Public));
        for path in [
            "/oauth/token",
            "/oauth/par",
            "/oauth/introspect",
            "/oauth/revoke",
            "/oauth/device_authorization",
        ] {
            assert!(matches!(kind(path), Some(Kind::Client { .. })), "{path}");
        }
        assert!(matches!(kind("/oauth/userinfo"), Some(Kind::Token { .. })));
        for path in [
            "/admin/serverinfo",
            "/admin/master/console/whoami",
            "/admin/acme/console/whoami",
            "/admin/realms",
            "/admin/realms/a/users/",
        ] {
            assert!(is_admin_api(path), "{path}");
        }
        for path in [
            "/admin/organizations",
            "/admin/a/b/console/whoami",
            "/admin/realms-of-another-kind",
            "/oauth/authorize",
            "/oauth/logout",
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
