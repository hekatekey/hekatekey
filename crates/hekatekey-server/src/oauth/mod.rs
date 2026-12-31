//! The OAuth 2.0 authorization server and OpenID Provider on top of the
//! token layer in `auth::token_routes`: the authorization endpoint and its
//! hosted pages, the authorization-code grant, ID tokens, UserInfo and
//! OpenID Connect discovery.
//!
//! # The flow
//!
//! 1. `GET|POST /oauth/authorize` ([`authorize`]) validates the request in
//!    RFC 6749 / OpenID Connect Core order: the client and redirect URI
//!    first (a request failing those gets an error PAGE — never a redirect
//!    to an unverified URI), then everything else (a request failing those
//!    is answered at the redirect URI, with `state` and `iss`).
//! 2. If the browser's session satisfies the request (no `prompt=login`,
//!    `max_age` not exceeded, the right user, an organization settled,
//!    consent on record) the code is issued at once. `prompt=none` never
//!    shows a page: it answers `login_required`, `consent_required`,
//!    `account_selection_required` or `interaction_required` instead.
//! 3. Otherwise an [`interaction::Interaction`] is stored, bound to the
//!    browser by a cookie, and the browser is sent to the first page it
//!    needs ([`pages`]: login, second factor, organization picker, consent).
//!    Every page posts back with the interaction's CSRF token; when the last
//!    step is done the code is issued. A first-party client may drive the
//!    same interaction through JSON instead ([`headless`]).
//! 4. `POST /oauth/token` with `grant_type=authorization_code`
//!    ([`code_grant`]) redeems the code once, checks the client,
//!    `redirect_uri` and PKCE, and issues an access token (RFC 9068), a
//!    refresh token and, for an OpenID Connect request, an ID token.
//! 5. `GET|POST /oauth/userinfo` ([`userinfo`]) releases the claims the
//!    grant covers.
//!
//! # Clients
//!
//! Everything about the client itself comes from [`crate::clients`]:
//! lookup (`clients::lookup_client`, registered `wsc_...` clients and
//! client ID metadata documents), authentication at the token endpoint
//! (`clients::authenticator`), request objects
//! (`clients::request_object`, RFC 9101) and the `sub` a client sees
//! (`OAuthClients::subject_resolver`, public or pairwise). What only the
//! provider needs to know about a client — first party, the PKCE
//! relaxation, serving every organization, headless sign-in — is its
//! [`resources::ClientPolicy`], set by platform operators only.

// Handlers here answer with a finished `Response` as their error value:
// that is the value axum needs, and boxing it would buy nothing.
#![allow(clippy::result_large_err)]

pub mod authorize;
pub mod ciba;
pub mod code_grant;
pub mod device;
pub mod discovery;
pub mod grant_settings;
pub mod headless;
pub mod interaction;
pub mod otp;
pub mod pages;
pub mod par;
pub mod params;
pub(crate) mod password_grant;
pub mod profile;
pub mod rar;
pub mod resources;
pub mod userinfo;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Duration;
use hekatekey_identity::backchannel::BackchannelStore;
use hekatekey_identity::device::DeviceAuthorizationStore;
use hekatekey_identity::par::PushedRequestStore;
use hekatekey_identity::storage::{AuthorizationStorage, OidcStore, Storage, UiStore};
use std::sync::Arc;

/// Keycloak `Constants.DEFAULT_ACCESS_CODE_LIFESPAN_USER_ACTION`.
pub const DEFAULT_USER_ACTION_TTL_SECONDS: i64 = 300;

/// The OAuth provider's tunables, from the `oauth` settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthConfig {
    /// Lifetime of an authorization code. Default 60 seconds.
    pub code_ttl: Duration,
    /// How long a sign-in started at the authorization endpoint may take.
    /// Default 15 minutes.
    pub interaction_ttl: Duration,
    /// How long a required action stays open after the sign-in started.
    /// Keycloak's `accessCodeLifespanUserAction`. Default 5 minutes.
    pub user_action_ttl: Duration,
    /// Lifetime of an ID token. Default one hour.
    pub id_token_ttl: Duration,
    /// Lifetime of a pushed authorization request. Default 60 seconds.
    pub pushed_request_ttl: Duration,
    /// Only pushed authorization requests are accepted. Default off.
    pub require_pushed_authorization_requests: bool,
    /// Web clients may receive authorization responses at `http` loopback
    /// redirect URIs (development). Default off.
    pub allow_loopback_http_redirects: bool,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        OAuthConfig {
            code_ttl: Duration::seconds(
                hekatekey_identity::authorization::DEFAULT_CODE_TTL_SECONDS,
            ),
            interaction_ttl: Duration::minutes(15),
            user_action_ttl: Duration::seconds(DEFAULT_USER_ACTION_TTL_SECONDS),
            id_token_ttl: Duration::hours(1),
            pushed_request_ttl: Duration::seconds(
                hekatekey_identity::par::DEFAULT_REQUEST_URI_TTL_SECONDS,
            ),
            require_pushed_authorization_requests: false,
            allow_loopback_http_redirects: false,
        }
    }
}

/// The provider's stores, shared through `HekatekeyState` (as `provider`).
/// Clients themselves — lookup, authentication, request objects, subject
/// identifiers — belong to [`crate::clients`].
pub struct OAuthService {
    pub(crate) authorization: Arc<dyn AuthorizationStorage>,
    pub(crate) oidc: Arc<dyn OidcStore>,
    pub(crate) pushed: Arc<dyn PushedRequestStore>,
    pub(crate) ui: Arc<dyn UiStore>,
    pub(crate) templates: crate::ui::templates::TemplateCache,
    /// Device authorizations (RFC 8628, see [`device`]).
    pub(crate) device: Arc<dyn DeviceAuthorizationStore>,
    /// Backchannel authentication requests (CIBA, see [`ciba`]).
    pub(crate) backchannel: Arc<dyn BackchannelStore>,
    /// How users learn of backchannel requests, and how clients are
    /// called back (see [`ciba::Notifiers`]).
    pub(crate) notifiers: ciba::Notifiers,
}

impl OAuthService {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        OAuthService {
            authorization: storage.authorization.clone(),
            oidc: storage.oidc.clone(),
            pushed: storage.pushed_requests.clone(),
            ui: storage.ui.clone(),
            templates: crate::ui::templates::TemplateCache::default(),
            device: storage.device.clone(),
            backchannel: storage.backchannel.clone(),
            notifiers: ciba::Notifiers::default(),
        }
    }
}

/// Paths whose handlers authenticate the caller themselves: the general
/// authentication middleware leaves them alone (a cross-site POST to the
/// authorization endpoint carrying the session cookie is legitimate, and
/// UserInfo takes access tokens issued to other clients).
pub fn authenticates_itself(path: &str) -> bool {
    matches!(
        path,
        "/oauth/authorize"
            | "/oauth/authorize/resume"
            | "/oauth/userinfo"
            | "/login"
            | "/login/mfa"
            | "/login/x509"
            | "/login/otp"
            | "/login/otp/verify"
            | "/login/mfa/otp/send"
            | "/oauth/login/otp"
            | "/oauth/login/otp/verify"
            | "/oauth/mfa/otp/send"
            | "/login/broker-review"
            | "/login/broker-confirm-link"
            | "/login/broker-verify-link"
            | "/login/organization"
            | "/login/action"
            | "/login/reset-password"
            | "/consent"
            | "/device"
            | "/device/status"
            | "/oauth/logout"
            | "/oauth/logout/confirm"
            | "/oauth/check_session"
            | "/oauth/check_session/origins"
    ) || path.starts_with("/interaction/")
        || path.starts_with("/oauth/interactions/")
        || path.starts_with("/approve/")
        || path.starts_with("/ui/")
        || path.starts_with("/auth/broker/")
        || path.starts_with("/saml/")
}

/// `Cache-Control: no-store` + `Pragma: no-cache`, for every response that
/// carries a code, token, credential or a page with a CSRF token.
pub(crate) fn no_store(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// A `303 See Other` to `location` — never 307, which would replay a POST
/// (with the user's credentials) to the client (OAuth 2.1 §7.5.4).
pub(crate) fn see_other(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    no_store(&mut response);
    response
}

/// Append `params` to `uri`'s query, keeping any query it already has
/// (RFC 6749 §3.1.2). The URI is not re-serialized, so it stays exactly the
/// registered string.
pub(crate) fn append_query(uri: &str, params: &[(&str, &str)]) -> String {
    let mut encoded = form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        encoded.append_pair(name, value);
    }
    let encoded = encoded.finish();
    if encoded.is_empty() {
        return uri.to_string();
    }
    let separator = match uri.find('?') {
        None => "?",
        Some(at) if at + 1 == uri.len() || uri.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{uri}{separator}{encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc6749-3.1.2-b, oauth-2.1-2.3-b
    #[test]
    fn response_parameters_keep_the_registered_query() {
        assert_eq!(
            append_query(
                "https://app.example/cb",
                &[("code", "a b"), ("state", "x&y")]
            ),
            "https://app.example/cb?code=a+b&state=x%26y"
        );
        assert_eq!(
            append_query("https://app.example/cb?tenant=1", &[("code", "c")]),
            "https://app.example/cb?tenant=1&code=c"
        );
        assert_eq!(
            append_query("https://app.example/cb?", &[("code", "c")]),
            "https://app.example/cb?code=c"
        );
        assert_eq!(
            append_query("https://app.example/cb", &[]),
            "https://app.example/cb"
        );
    }

    // req: fapi2-sp-5.3.2.2-j, fapi2-sp-5.3.2.2-k
    // req: oauth-2.1-7.5.4-a, oidc-core-16.22-a, oauth-2.1-3.1-i
    #[test]
    fn redirects_are_303_and_not_cacheable() {
        let response = see_other("https://app.example/cb?code=x");
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    }

    #[test]
    fn protocol_pages_authenticate_themselves() {
        assert!(authenticates_itself("/oauth/authorize"));
        assert!(authenticates_itself("/interaction/abc/login"));
        assert!(!authenticates_itself("/oauth/token"));
        assert!(!authenticates_itself("/auth/me"));
    }
}
