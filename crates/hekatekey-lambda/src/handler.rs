//! AWS Lambda HTTP adapter wrapping Hekatekey's [`axum::Router`].
//!
//! Responsibilities:
//! - Extract the AWS-verified `source_ip` from Lambda [`RequestContext`]
//!   (Function URL / API Gateway HTTP API v2 / REST API v1) and inject it as
//!   `ConnectInfo<SocketAddr>` so Hekatekey's rate limiting, account lockout,
//!   and audit logs ignore spoofed `X-Forwarded-For` headers.
//! - Convert [`lambda_http::Request`] to [`axum::http::Request<axum::body::Body>`]
//!   and convert the Axum response back to [`lambda_http::Response<lambda_http::Body>`]
//!   while preserving EVERY multi-value header (including multiple `Set-Cookie`
//!   headers required for OIDC / Keycloak browser login flows).
//! - Encode binary responses (`image/*`, `font/*`, `application/octet-stream`,
//!   non-UTF-8 payloads) as [`lambda_http::Body::Binary`] and UTF-8 responses
//!   as [`lambda_http::Body::Text`].

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body as AxumBody;
use axum::extract::ConnectInfo;
use axum::Router;
use hekatekey_server::HekatekeyState;
use http::header::{HeaderValue, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY};
use http::Request as HttpRequest;
use lambda_http::request::RequestContext;
use lambda_http::{Body as LambdaBody, Error as LambdaError, Request, RequestExt, Response};
use tower::ServiceExt;
use tower_service::Service;

/// Fallback peer address used only when a Lambda event carries no `source_ip`
/// (e.g. synthetic unit tests or ALB without `X-Forwarded-For`).
const FALLBACK_PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

const DEFAULT_HSTS: &str = "max-age=31536000; includeSubDomains";

fn parse_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    trimmed
        .parse::<IpAddr>()
        .ok()
        .or_else(|| trimmed.parse::<SocketAddr>().ok().map(|s| s.ip()))
        .map(|ip| ip.to_canonical())
}

/// Extract the rightmost valid IP address from `X-Forwarded-For`.
/// AWS Application Load Balancer always appends the verified TCP peer IP
/// as the rightmost entry, regardless of any client-supplied prefix.
fn rightmost_forwarded_ip(req: &Request) -> Option<IpAddr> {
    req.headers()
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.rsplit(','))
        .find_map(parse_ip)
}

/// Extract the AWS-verified client peer address from a Lambda HTTP request
/// context (Function URL / API Gateway v2 / API Gateway v1 / ALB).
pub fn extract_source_peer(req: &Request) -> SocketAddr {
    let ip = req.request_context_ref().and_then(|ctx| match ctx {
        RequestContext::ApiGatewayV2(v2) => v2.http.source_ip.as_deref().and_then(parse_ip),
        RequestContext::ApiGatewayV1(v1) => v1.identity.source_ip.as_deref().and_then(parse_ip),
        RequestContext::Alb(_) => rightmost_forwarded_ip(req),
        _ => None,
    });
    ip.map(|addr| SocketAddr::new(addr, 0))
        .unwrap_or(FALLBACK_PEER)
}

/// Whether the incoming Lambda HTTP request was served over HTTPS (Lambda
/// Function URLs, API Gateway, or HTTPS ALB with `x-forwarded-proto: https`).
pub fn is_https_request(req: &Request) -> bool {
    if req
        .uri()
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        return true;
    }
    if req.headers().get("x-forwarded-proto").is_some_and(|v| {
        v.to_str()
            .ok()
            .and_then(|s| s.split(',').next())
            .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
    }) {
        return true;
    }
    matches!(
        req.request_context_ref(),
        Some(RequestContext::ApiGatewayV2(v2))
            if v2
                .domain_name
                .as_deref()
                .is_some_and(|d| d.to_ascii_lowercase().ends_with(".on.aws"))
    )
}

/// Whether `content_type` represents a binary payload that Lambda should
/// base64-encode (`isBase64Encoded: true`).
fn is_binary_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("image/")
        || mime.starts_with("font/")
        || mime.starts_with("audio/")
        || mime.starts_with("video/")
        || matches!(
            mime.as_str(),
            "application/octet-stream"
                | "application/pdf"
                | "application/wasm"
                | "application/zip"
                | "application/gzip"
                | "application/x-pkcs12"
                | "application/pkix-cert"
        )
}

/// Convert a [`lambda_http::Request`] into an Axum request with
/// `ConnectInfo<SocketAddr>` populated from the AWS-verified `source_ip`.
pub fn to_axum_request(req: Request) -> Result<HttpRequest<AxumBody>, LambdaError> {
    let peer = extract_source_peer(&req);
    let (parts, body) = req.into_parts();
    let axum_body = match body {
        LambdaBody::Empty => AxumBody::empty(),
        LambdaBody::Text(text) => AxumBody::from(text),
        LambdaBody::Binary(bytes) => AxumBody::from(bytes),
        _ => AxumBody::empty(),
    };
    let mut builder = HttpRequest::builder()
        .method(parts.method)
        .uri(parts.uri)
        .version(parts.version);
    for (name, value) in &parts.headers {
        builder = builder.header(name, value);
    }
    let mut axum_req = builder.body(axum_body)?;
    axum_req.extensions_mut().insert(ConnectInfo(peer));
    Ok(axum_req)
}

/// Convert an Axum response into a [`lambda_http::Response<lambda_http::Body>`],
/// preserving every multi-value header (such as multiple `Set-Cookie` headers).
pub async fn from_axum_response(
    resp: axum::response::Response,
) -> Result<Response<LambdaBody>, LambdaError> {
    let (parts, body) = resp.into_parts();
    let collected = axum::body::to_bytes(body, 16 * 1024 * 1024).await?;
    let content_type = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());

    let lambda_body = if collected.is_empty() {
        LambdaBody::Empty
    } else if is_binary_content_type(content_type) {
        LambdaBody::Binary(collected.to_vec())
    } else {
        match String::from_utf8(collected.to_vec()) {
            Ok(text) => LambdaBody::Text(text),
            Err(err) => LambdaBody::Binary(err.into_bytes()),
        }
    };

    let mut response = Response::new(lambda_body);
    *response.status_mut() = parts.status;
    let out_headers = response.headers_mut();
    for (name, value) in &parts.headers {
        // Use `append` (never `insert`) so multiple `Set-Cookie` headers are
        // all preserved and serialized into Function URL `cookies` array.
        out_headers.append(name, value.clone());
    }
    Ok(response)
}

/// Serverless Lambda HTTP service wrapping Hekatekey's [`Router`].
#[derive(Clone)]
pub struct LambdaApp {
    router: Router,
    state: HekatekeyState,
}

impl LambdaApp {
    pub fn new(router: Router, state: HekatekeyState) -> Self {
        Self { router, state }
    }

    pub fn state(&self) -> &HekatekeyState {
        &self.state
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    /// Invoke Hekatekey for one Lambda HTTP event.
    pub async fn handle(&self, req: Request) -> Result<Response<LambdaBody>, LambdaError> {
        let https = is_https_request(&req);
        let axum_req = to_axum_request(req)?;
        let router = self.router.clone();
        // Box the router future so deep Axum middleware stacks never overflow
        // default worker thread stacks in debug or Lambda runtimes.
        let axum_resp = Box::pin(router.oneshot(axum_req))
            .await
            .unwrap_or_else(|e: Infallible| match e {});
        let mut resp = from_axum_response(axum_resp).await?;
        if https {
            resp.headers_mut()
                .entry(STRICT_TRANSPORT_SECURITY)
                .or_insert(HeaderValue::from_static(DEFAULT_HSTS));
        }
        Ok(resp)
    }
}

impl Service<Request> for LambdaApp {
    type Response = Response<LambdaBody>;
    type Error = LambdaError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let app = self.clone();
        Box::pin(async move { app.handle(req).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{HeaderValue, SET_COOKIE};
    use axum::routing::get;
    use lambda_http::aws_lambda_events::alb::AlbTargetGroupRequestContext;
    use lambda_http::aws_lambda_events::apigw::{
        ApiGatewayProxyRequestContext, ApiGatewayRequestIdentity, ApiGatewayV2httpRequestContext,
        ApiGatewayV2httpRequestContextHttpDescription,
    };

    #[test]
    fn extracts_aws_verified_source_ip_from_function_url_apigw_and_alb_contexts() {
        let mut v2_ctx = ApiGatewayV2httpRequestContext::default();
        v2_ctx.http = ApiGatewayV2httpRequestContextHttpDescription::default();
        v2_ctx.http.source_ip = Some("203.0.113.42".to_string());

        let mut req = Request::default();
        req.extensions_mut()
            .insert(RequestContext::ApiGatewayV2(v2_ctx));
        // Client tries to spoof X-Forwarded-For; extraction must ignore it.
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.77"));

        let peer = extract_source_peer(&req);
        assert_eq!(peer.ip(), "203.0.113.42".parse::<IpAddr>().unwrap());

        // API Gateway REST v1 context.
        let mut v1_ctx = ApiGatewayProxyRequestContext::default();
        v1_ctx.identity = ApiGatewayRequestIdentity::default();
        v1_ctx.identity.source_ip = Some("2001:db8::9".to_string());
        let mut req_v1 = Request::default();
        req_v1
            .extensions_mut()
            .insert(RequestContext::ApiGatewayV1(v1_ctx));
        assert_eq!(
            extract_source_peer(&req_v1).ip(),
            "2001:db8::9".parse::<IpAddr>().unwrap()
        );

        // ALB context: rightmost X-Forwarded-For entry is the ALB-appended peer IP,
        // so spoofed left-side entries must be ignored.
        let mut req_alb = Request::default();
        req_alb
            .extensions_mut()
            .insert(RequestContext::Alb(AlbTargetGroupRequestContext::default()));
        req_alb.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 203.0.113.9"),
        );
        assert_eq!(
            extract_source_peer(&req_alb).ip(),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );

        // Multiple X-Forwarded-For headers on ALB: rightmost valid IP wins.
        let mut req_alb_multi = Request::default();
        req_alb_multi
            .extensions_mut()
            .insert(RequestContext::Alb(AlbTargetGroupRequestContext::default()));
        req_alb_multi
            .headers_mut()
            .append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        req_alb_multi.headers_mut().append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.5, 2001:db8::42"),
        );
        assert_eq!(
            extract_source_peer(&req_alb_multi).ip(),
            "2001:db8::42".parse::<IpAddr>().unwrap()
        );

        // ALB without X-Forwarded-For falls back to loopback.
        let mut req_alb_empty = Request::default();
        req_alb_empty
            .extensions_mut()
            .insert(RequestContext::Alb(AlbTargetGroupRequestContext::default()));
        assert_eq!(extract_source_peer(&req_alb_empty), FALLBACK_PEER);
    }

    #[test]
    fn detects_https_requests_for_hsts_without_affecting_plain_http() {
        let mut req_http = Request::default();
        req_http
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert!(!is_https_request(&req_http));

        let mut req_https_hdr = Request::default();
        req_https_hdr
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(is_https_request(&req_https_hdr));

        let mut v2_fn_url = ApiGatewayV2httpRequestContext::default();
        v2_fn_url.domain_name = Some("example123.lambda-url.us-east-1.on.aws".to_string());
        let mut req_fn_url = Request::default();
        req_fn_url
            .extensions_mut()
            .insert(RequestContext::ApiGatewayV2(v2_fn_url));
        assert!(is_https_request(&req_fn_url));

        let req_https_uri = HttpRequest::builder()
            .uri("https://auth.example.com/healthz")
            .body(LambdaBody::Empty)
            .unwrap();
        assert!(is_https_request(&req_https_uri));
    }

    #[tokio::test]
    async fn preserves_multiple_set_cookie_headers_and_binary_bodies() {
        let router = Router::new()
            .route(
                "/cookies",
                get(|| async {
                    let mut resp = axum::response::Response::new(AxumBody::from("ok"));
                    resp.headers_mut().append(
                        SET_COOKIE,
                        HeaderValue::from_static("hekatekey_session=sess1; HttpOnly; SameSite=Lax"),
                    );
                    resp.headers_mut().append(
                        SET_COOKIE,
                        HeaderValue::from_static("hekatekey_oidc=state2; HttpOnly; Path=/"),
                    );
                    resp
                }),
            )
            .route(
                "/icon.png",
                get(|| async {
                    let mut resp =
                        axum::response::Response::new(AxumBody::from(vec![0x89, 0x50, 0x4E, 0x47]));
                    resp.headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("image/png"));
                    resp
                }),
            );

        let req = HttpRequest::builder()
            .uri("/cookies")
            .body(LambdaBody::Empty)
            .unwrap();
        let axum_req = to_axum_request(req).unwrap();
        let axum_resp = router.clone().oneshot(axum_req).await.unwrap();
        let lambda_resp = from_axum_response(axum_resp).await.unwrap();

        let cookies: Vec<&str> = lambda_resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(cookies.len(), 2, "both Set-Cookie headers must survive");
        assert!(cookies[0].starts_with("hekatekey_session="));
        assert!(cookies[1].starts_with("hekatekey_oidc="));

        // Verify binary content-type maps to Body::Binary.
        let req_bin = HttpRequest::builder()
            .uri("/icon.png")
            .body(LambdaBody::Empty)
            .unwrap();
        let axum_resp_bin = router
            .oneshot(to_axum_request(req_bin).unwrap())
            .await
            .unwrap();
        let lambda_resp_bin = from_axum_response(axum_resp_bin).await.unwrap();
        assert_eq!(
            lambda_resp_bin.body(),
            &LambdaBody::Binary(vec![0x89, 0x50, 0x4E, 0x47])
        );
    }
}
