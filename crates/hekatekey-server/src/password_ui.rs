//! Hosted self-service password recovery (`/forgot-password`, `/reset-password`)
//! and organization invitation acceptance (`/invite/{token}`) pages,
//! styled with the official Hekatekey editorial design language (`docs/brand.html`).
//!
//! Security invariants:
//! - Strict Content Security Policy (`script-src 'self'; style-src 'self'; frame-ancestors 'none'`).
//! - `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on every HTML response.
//! - `/forgot-password` delegates to `POST /auth/password/forgot`, returning the same
//!   non-enumerating message and timing whether or not the account exists.
//! - `/reset-password` and `/invite/{token}` strip the single-use token from the browser
//!   URL via `history.replaceState` immediately on load and hold it only in script closure
//!   memory (never in `localStorage`, `sessionStorage`, or persistent DOM state).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

const FORGOT_HTML: &str = include_str!("../static/password/forgot.html");
const RESET_HTML: &str = include_str!("../static/password/reset.html");
const INVITE_HTML: &str = include_str!("../static/password/invite.html");
const PASSWORD_CSS: &str = include_str!("../static/password/password.css");
const PASSWORD_JS: &str = include_str!("../static/password/password.js");

/// Strict Content Security Policy for password recovery pages.
///
/// No inline scripts, no inline styles, no third-party origins, no framing.
const PASSWORD_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; \
    object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Routes for hosted password recovery (`/forgot-password`, `/reset-password`)
/// and organization invitation acceptance (`/invite/{token}`).
pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/forgot-password", get(forgot_page))
        .route("/forgot-password/", get(forgot_page))
        .route("/reset-password", get(reset_page))
        .route("/reset-password/", get(reset_page))
        .route("/invite", get(invite_page))
        .route("/invite/", get(invite_page))
        .route("/invite/{token}", get(invite_page))
        .route("/password/password.css", get(stylesheet))
        .route("/password/password.js", get(script))
}

async fn forgot_page() -> Response {
    html_response(FORGOT_HTML)
}

async fn reset_page() -> Response {
    html_response(RESET_HTML)
}

async fn invite_page() -> Response {
    html_response(INVITE_HTML)
}

fn html_response(body: &'static str) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PASSWORD_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    res
}

async fn stylesheet() -> Response {
    asset_response(PASSWORD_CSS, "text/css; charset=utf-8")
}

async fn script() -> Response {
    asset_response(PASSWORD_JS, "text/javascript; charset=utf-8")
}

fn asset_response(body: &'static str, content_type: &'static str) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn password_pages_serve_with_strict_csp_no_referrer_and_no_store() {
        let app: Router = router();

        for path in [
            "/forgot-password",
            "/reset-password",
            "/invite",
            "/invite/sample-token",
        ] {
            let res = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(csp.contains("script-src 'self'"), "{csp}");
            assert!(csp.contains("style-src 'self'"), "{csp}");
            assert!(csp.contains("img-src 'self';"), "{csp}");
            assert!(csp.contains("form-action 'self'"), "{csp}");
            assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
            assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
            assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(res.headers()[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    #[test]
    fn password_html_contains_no_inline_scripts_or_styles() {
        for html in [FORGOT_HTML, RESET_HTML, INVITE_HTML] {
            assert!(!html.contains("<style"));
            assert!(!html.contains("style="));
            assert!(!html.contains("onclick="));
            assert!(html.contains("/password/password.css"));
            assert!(html.contains("/password/password.js"));
        }
    }
}
