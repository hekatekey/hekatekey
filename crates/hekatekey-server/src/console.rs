//! Built-in Admin Console UI (`/console`), styled with the Hekatekey
//! editorial design language.
//!
//! Serves static, self-contained HTML, CSS, and JavaScript assets embedded into
//! the binary (no Node.js runtime or external CDN required). The console talks
//! exclusively to Hekatekey's own same-origin HTTP API using the standard
//! `HttpOnly` session cookie; every mutating call is protected by Hekatekey's
//! same-origin CSRF checks.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

const INDEX_HTML: &str = include_str!("../static/console/index.html");
const CONSOLE_CSS: &str = include_str!("../static/console/console.css");
const CONSOLE_JS: &str = include_str!("../static/console/console.js");
const ICON_SVG: &str = include_str!("../static/console/icon.svg");

/// Strict Content Security Policy for the Admin Console.
///
/// No inline scripts, no inline styles, no third-party origins, no framing.
const CONSOLE_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; \
    object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Routes for the built-in Admin Console (`/console`).
pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/console", get(index))
        .route("/console/", get(index))
        .route("/console/console.css", get(stylesheet))
        .route("/console/console.js", get(script))
        .route("/console/icon.svg", get(icon))
}

async fn index() -> Response {
    let mut res = (StatusCode::OK, INDEX_HTML).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONSOLE_CSP),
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
    res
}

async fn stylesheet() -> Response {
    asset_response(CONSOLE_CSS, "text/css; charset=utf-8")
}

async fn script() -> Response {
    asset_response(CONSOLE_JS, "text/javascript; charset=utf-8")
}

async fn icon() -> Response {
    asset_response(ICON_SVG, "image/svg+xml")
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
    async fn console_serves_html_css_and_js_with_strict_csp() {
        let app: Router = router();

        let res = app
            .clone()
            .oneshot(Request::get("/console").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

        let css = app
            .clone()
            .oneshot(
                Request::get("/console/console.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(css.status(), StatusCode::OK);
        assert!(css.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/css"));

        let js = app
            .clone()
            .oneshot(
                Request::get("/console/console.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js.status(), StatusCode::OK);
        assert!(js.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/javascript"));

        let svg = app
            .oneshot(
                Request::get("/console/icon.svg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(svg.status(), StatusCode::OK);
        assert_eq!(svg.headers()[header::CONTENT_TYPE], "image/svg+xml");
    }

    #[test]
    fn console_html_contains_no_inline_scripts_or_styles() {
        assert!(!INDEX_HTML.contains("<style"));
        assert!(!INDEX_HTML.contains("style="));
        assert!(!INDEX_HTML.contains("onclick="));
        assert!(!CONSOLE_JS.contains(".style."));
        assert!(INDEX_HTML.contains("/console/console.css"));
        assert!(INDEX_HTML.contains("/console/console.js"));
    }

    #[test]
    fn console_covers_all_provider_presets_and_desktop_panels() {
        for preset in hekatekey_identity::broker::ProviderPreset::ALL {
            let marker = format!("id: \"{}\"", preset.as_str());
            assert!(
                CONSOLE_JS.contains(&marker),
                "console.js preset gallery is missing ProviderPreset::{}",
                preset.as_str()
            );
        }
        for section in [
            "id=\"tab-overview\"",
            "id=\"tab-tenants\"",
            "id=\"tab-clients\"",
            "id=\"tab-connections\"",
            "id=\"tab-security\"",
            "id=\"inspector-drawer\"",
            "id=\"cmd-dialog\"",
        ] {
            assert!(
                INDEX_HTML.contains(section),
                "console index.html missing {section}"
            );
        }
    }
}
