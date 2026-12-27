//! Built-in Self-Service Account Console (`/account` and `/realms/{realm}/account`),
//! styled with the official Hekatekey editorial design language (`docs/brand.html`).
//!
//! Serves static, self-contained HTML, CSS, and JavaScript assets embedded into
//! the binary with a strict Content Security Policy (no inline scripts, no inline
//! styles, no framing). Authenticated same-origin self-service endpoints cover
//! realm resolution for the signed-in user, connected applications (consents),
//! and vector TOTP QR rendering, all carrying `Cache-Control: no-store`,
//! `Pragma: no-cache`, and `X-Content-Type-Options: nosniff`.

use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hekatekey_identity::audit::AuditEventType;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::login_hardening::ClientContext;
use crate::auth::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError};

const INDEX_HTML: &str = include_str!("../static/account/index.html");
const ACCOUNT_CSS: &str = include_str!("../static/account/account.css");
const ACCOUNT_JS: &str = include_str!("../static/account/account.js");

/// Strict Content Security Policy for the Account Console.
///
/// No inline scripts, no inline styles, no data-URI images, no third-party
/// origins, no cross-origin form actions, and no framing.
const ACCOUNT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; \
    object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Public static asset routes for the built-in Account Console (`/account`).
pub fn static_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/account", get(index))
        .route("/account/", get(index))
        .route("/account/account.css", get(stylesheet))
        .route("/account/account.js", get(script))
}

/// Authenticated same-origin self-service API routes used by the Account Console
/// (mounted behind [`crate::auth::middleware`]).
pub fn api_router() -> Router<HekatekeyState> {
    Router::new()
        .route("/account/api/realm", get(resolve_my_realm))
        .route("/account/api/applications", get(list_applications))
        .route(
            "/account/api/applications/revoke",
            post(revoke_application),
        )
        .route("/account/api/totp-qr", post(render_totp_qr))
        .layer(middleware::from_fn(no_store_api_headers))
}

/// Ensure every `/account/api/*` response (including TOTP QR paths and private
/// consent lists) is never cached by browsers or intermediaries.
async fn no_store_api_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// HTML shell for `/account` and browser HTML requests to `/realms/{realm}/account`.
pub async fn index() -> Response {
    let mut res = (StatusCode::OK, INDEX_HTML).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(ACCOUNT_CSP),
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
    asset_response(ACCOUNT_CSS, "text/css; charset=utf-8")
}

async fn script() -> Response {
    asset_response(ACCOUNT_JS, "text/javascript; charset=utf-8")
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

#[derive(Deserialize)]
struct RealmQuery {
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolvedRealm {
    organization_id: Uuid,
    name: String,
    slug: Option<String>,
}

/// Resolve a `/realms/{realm}/account` name (slug or organization UUID) strictly
/// within the active, unblocked organizations the signed-in session may access.
/// Federated sessions are restricted to their authenticating organization only,
/// mirroring `GET /auth/me`. Never reveals foreign, pending, or suspended realms.
async fn resolve_my_realm(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Query(query): Query<RealmQuery>,
) -> Result<Json<ResolvedRealm>, ApiError> {
    let wanted = query.name.trim();
    if wanted.is_empty() || wanted.len() > 128 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "realm not found"));
    }
    let mut organizations =
        crate::auth::routes::active_organizations(&state, user.user_id).await?;
    if crate::auth::federated::is_federated_session(&state, user.session_id).await? {
        organizations.retain(|org| org.organization_id == user.org_id);
    }

    // Check by exact UUID first, then by organization slug.
    let by_uuid = Uuid::parse_str(wanted).ok();
    let by_slug = if by_uuid.is_none() {
        state
            .storage
            .oidc
            .organization_by_slug(wanted)
            .await
            .map_err(|e| internal_error("resolving realm slug", e))?
    } else {
        None
    };
    let target_org_id = by_uuid.or(by_slug);
    let Some(org_id) = target_org_id else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "realm not found"));
    };
    let Some(org) = organizations
        .into_iter()
        .find(|org| org.organization_id == org_id)
    else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "realm not found"));
    };
    let slug = state
        .storage
        .oidc
        .organization_slug(org.organization_id)
        .await
        .map_err(|e| internal_error("reading organization slug", e))?;
    Ok(Json(ResolvedRealm {
        organization_id: org.organization_id,
        name: org.name,
        slug,
    }))
}

/// Connected applications (OAuth consents) of the signed-in user in their
/// current organization.
async fn list_applications(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Value>, ApiError> {
    let consents = state
        .provider
        .authorization
        .list_consents(user.user_id)
        .await
        .map_err(|e| internal_error("listing user consents", e))?;
    let mut apps = Vec::new();
    for consent in consents.into_iter().filter(|c| c.org_id == user.org_id) {
        let client = crate::clients::lookup_client(&state, &consent.client_id, None)
            .await
            .ok();
        apps.push(json!({
            "clientId": consent.client_id,
            "clientName": client.as_ref().map(|c| c.display_name(None)).unwrap_or_else(|| consent.client_id.clone()),
            "clientUri": client.as_ref().and_then(|c| c.metadata.client_uri.clone()),
            "scopes": consent.scopes,
            "grantedAt": consent.granted_at,
            "updatedAt": consent.updated_at,
        }));
    }
    Ok(Json(Value::Array(apps)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeApplicationRequest {
    /// OAuth `client_id` (passed in JSON body rather than path segment so URL-shaped
    /// CIMD client identifiers containing `/` work cleanly behind reverse proxies).
    client_id: String,
}

/// Revoke the signed-in user's OAuth consent grant for `client_id`.
async fn revoke_application(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    client: ClientContext,
    Json(body): Json<RevokeApplicationRequest>,
) -> Result<StatusCode, ApiError> {
    let client_id = body.client_id.trim();
    if client_id.is_empty() || client_id.len() > 2048 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "clientId is required",
        ));
    }
    state
        .provider
        .authorization
        .revoke_consent(user.user_id, client_id, user.org_id)
        .await
        .map_err(|e| internal_error("revoking user consent", e))?;
    let event = client
        .event(AuditEventType::TokenRevoked)
        .org(user.org_id)
        .actor_user(user.user_id)
        .metadata(json!({ "kind": "consent_revoked", "clientId": client_id }));
    let _ = state.hardening.audit.record(event).await;
    tracing::info!(
        org_id = %user.org_id,
        user_id = %user.user_id,
        client_id = %client_id,
        "account console: user revoked application consent"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TotpQrRequest {
    otpauth_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpQrResponse {
    width: usize,
    path: String,
}

fn validate_totp_uri(raw: &str) -> Result<&str, &'static str> {
    let uri = raw.trim();
    if uri.is_empty() || uri.len() > 512 {
        return Err("otpauthUrl must be between 1 and 512 characters");
    }
    let parsed = url::Url::parse(uri).map_err(|_| "otpauthUrl must be a valid otpauth://totp/ URI")?;
    if parsed.scheme() != "otpauth" || parsed.host_str() != Some("totp") {
        return Err("otpauthUrl must start with otpauth://totp/");
    }
    let has_secret = parsed
        .query_pairs()
        .any(|(k, v)| k == "secret" && !v.trim().is_empty());
    if !has_secret {
        return Err("otpauthUrl must include a non-empty secret parameter");
    }
    Ok(uri)
}

/// Render an ISO/IEC 18004 QR SVG path for an `otpauth://totp/` URI.
async fn render_totp_qr(
    _user: CurrentUser,
    Json(body): Json<TotpQrRequest>,
) -> Result<Json<TotpQrResponse>, ApiError> {
    let uri = validate_totp_uri(&body.otpauth_url)
        .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, msg))?;
    let qr = crate::ui::qr::encode_svg(uri).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "otpauthUrl is too long to encode as a QR code",
        )
    })?;
    Ok(Json(TotpQrResponse {
        width: qr.size,
        path: qr.path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn account_console_serves_html_css_and_js_with_strict_csp() {
        let app: Router = static_router();

        let res = app
            .clone()
            .oneshot(Request::get("/account").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("style-src 'self'"));
        assert!(csp.contains("img-src 'self';"));
        assert!(csp.contains("form-action 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(res.headers()[header::PRAGMA], "no-cache");

        let css = app
            .clone()
            .oneshot(
                Request::get("/account/account.css")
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
            .oneshot(
                Request::get("/account/account.js")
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
    }

    #[tokio::test]
    async fn no_store_api_middleware_sets_security_headers() {
        let app: Router = Router::new()
            .route("/probe", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(no_store_api_headers));
        let res = app
            .oneshot(Request::get("/probe").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(res.headers()[header::PRAGMA], "no-cache");
        assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[test]
    fn totp_uri_validator_requires_valid_otpauth_totp_with_secret() {
        assert!(validate_totp_uri(
            "otpauth://totp/Hekatekey:ada@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Hekatekey"
        )
        .is_ok());
        assert!(validate_totp_uri("https://example.com").is_err());
        assert!(validate_totp_uri("otpauth://hotp/test?secret=ABC").is_err());
        assert!(validate_totp_uri("otpauth://totp/test?issuer=Hekatekey").is_err());
        assert!(validate_totp_uri(&format!("otpauth://totp/x?secret={}", "A".repeat(600))).is_err());
    }

    #[test]
    fn account_html_contains_no_inline_scripts_or_styles() {
        assert!(!INDEX_HTML.contains("<style"));
        assert!(!INDEX_HTML.contains("style="));
        assert!(!INDEX_HTML.contains("onclick="));
        assert!(INDEX_HTML.contains("/account/account.css"));
        assert!(INDEX_HTML.contains("/account/account.js"));
    }
}
