//! Enterprise observability: W3C `traceparent`/`tracestate` context propagation,
//! `X-Request-Id` correlation, structured HTTP request spans, outbound trace
//! injection, and Prometheus/OpenMetrics exposition via [`crate::metrics_router`].
//!
//! # Security & Cardinality Invariants
//!
//! - **Zero secrets / PII / tenant identifiers**: no tokens, passwords,
//!   cookies, `Authorization` headers, query strings, request bodies,
//!   organization UUIDs, or directory IDs are ever attached to spans or metric
//!   labels.
//! - **Bounded label cardinality**: HTTP metrics always use Axum's normalized
//!   [`MatchedPath`] (e.g. `/organizations/current/agents/{agent_id}/disable`),
//!   never raw URI paths containing IDs. Unmatched requests collapse to
//!   `"unmatched"`. Grant types, auth failure kinds, DB pool states, and
//!   directory freshness statuses are normalized through closed allowlists.
//! - **Zero environment variables**: nothing here reads `OTEL_*` or any other
//!   environment variable.

use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{
    HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hekatekey_identity::storage::PoolStats;
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::TraceContextExt;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use uuid::Uuid;

use crate::HekatekeyState;

/// Header name for per-request correlation IDs.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// OpenMetrics 1.0 text exposition content type.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Maximum length of a client-supplied `X-Request-Id` accepted as-is.
const MAX_REQUEST_ID_LEN: usize = 128;

/// Standard HTTP latency histogram buckets in seconds.
const HTTP_DURATION_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// The request correlation ID stored in request extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId(pub String);

/// Return a validated client-supplied `X-Request-Id` or generate a fresh UUIDv7.
///
/// Only non-empty visible ASCII (`0x21..=0x7E`, no whitespace or control
/// characters) up to 128 bytes is preserved, preventing log forging and
/// response-header injection.
pub fn parse_or_generate_request_id(headers: &HeaderMap) -> String {
    if let Some(raw) = headers
        .get(&REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        if !raw.is_empty()
            && raw.len() <= MAX_REQUEST_ID_LEN
            && raw.bytes().all(|b| (0x21..=0x7E).contains(&b))
        {
            return raw.to_string();
        }
    }
    Uuid::now_v7().to_string()
}

// ── W3C Trace Context extraction & injection ─────────────────────────────

struct HeaderMapExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

struct ReqwestHeaderInjector<'a>(&'a mut reqwest::header::HeaderMap);

impl Injector for ReqwestHeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(key.as_bytes()),
            reqwest::header::HeaderValue::from_str(&value),
        ) {
            self.0.insert(name, val);
        }
    }
}

/// Extract an OpenTelemetry [`opentelemetry::Context`] from incoming HTTP
/// request headers using the globally installed W3C propagator
/// (`traceparent` / `tracestate`).
pub fn extract_trace_context(headers: &HeaderMap) -> opentelemetry::Context {
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&HeaderMapExtractor(headers))
    })
}

/// Inject the current tracing span's OpenTelemetry context into an outbound
/// `reqwest` [`reqwest::header::HeaderMap`] as W3C `traceparent`/`tracestate`.
pub fn inject_trace_context(headers: &mut reqwest::header::HeaderMap) {
    let cx = tracing::Span::current().context();
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(&cx, &mut ReqwestHeaderInjector(headers));
    });
}

/// Attach W3C `traceparent`/`tracestate` headers from the current span to an
/// outbound [`reqwest::RequestBuilder`].
pub fn inject_trace_headers(builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    let mut headers = reqwest::header::HeaderMap::new();
    inject_trace_context(&mut headers);
    if headers.is_empty() {
        builder
    } else {
        builder.headers(headers)
    }
}

// ── Prometheus / OpenMetrics registry ────────────────────────────────────

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct HttpRequestLabels {
    method: &'static str,
    route: String,
    status: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct HttpDurationLabels {
    method: &'static str,
    route: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TokenIssuedLabels {
    grant_type: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AuthFailureLabels {
    kind: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DbPoolLabels {
    state: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DirectoryStatusLabels {
    status: &'static str,
}

/// Process-instance Prometheus metrics registry attached to [`HekatekeyState`].
pub struct TelemetryMetrics {
    registry: Registry,
    http_requests: Family<HttpRequestLabels, Counter>,
    http_request_duration_seconds: Family<HttpDurationLabels, Histogram>,
    oauth_tokens_issued: Family<TokenIssuedLabels, Counter>,
    auth_failures: Family<AuthFailureLabels, Counter>,
    agent_kill_switch: Counter,
    pruned_rows: Counter,
    db_pool_connections: Family<DbPoolLabels, Gauge>,
    directories: Family<DirectoryStatusLabels, Gauge>,
    directory_last_check: Gauge,
}

impl Default for TelemetryMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryMetrics {
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let http_requests = Family::<HttpRequestLabels, Counter>::default();
        registry.register(
            "hekatekey_http_requests",
            "Total HTTP requests handled by Hekatekey",
            http_requests.clone(),
        );

        let http_request_duration_seconds =
            Family::<HttpDurationLabels, Histogram>::new_with_constructor(|| {
                Histogram::new(HTTP_DURATION_BUCKETS)
            });
        registry.register(
            "hekatekey_http_request_duration_seconds",
            "HTTP request latency distribution in seconds",
            http_request_duration_seconds.clone(),
        );

        let oauth_tokens_issued = Family::<TokenIssuedLabels, Counter>::default();
        registry.register(
            "hekatekey_oauth_tokens_issued",
            "Total OAuth 2.0 / session access tokens issued",
            oauth_tokens_issued.clone(),
        );

        let auth_failures = Family::<AuthFailureLabels, Counter>::default();
        registry.register(
            "hekatekey_auth_failures",
            "Total authentication, authorization, and token endpoint failures",
            auth_failures.clone(),
        );

        let agent_kill_switch = Counter::default();
        registry.register(
            "hekatekey_agent_kill_switch",
            "Total agent kill-switch activations",
            agent_kill_switch.clone(),
        );

        let pruned_rows = Counter::default();
        registry.register(
            "hekatekey_pruned_rows",
            "Total expired rows deleted by background TTL garbage collection",
            pruned_rows.clone(),
        );

        let db_pool_connections = Family::<DbPoolLabels, Gauge>::default();
        registry.register(
            "hekatekey_db_pool_connections",
            "Current storage connection pool counts by state",
            db_pool_connections.clone(),
        );

        let directories = Family::<DirectoryStatusLabels, Gauge>::default();
        registry.register(
            "hekatekey_directories",
            "Enabled LDAP directories monitored by the sync worker, by check freshness",
            directories.clone(),
        );

        let directory_last_check = Gauge::default();
        registry.register(
            "hekatekey_directory_last_check_timestamp_seconds",
            "Oldest successful member check timestamp across enabled LDAP directories (0 when none)",
            directory_last_check.clone(),
        );

        Self {
            registry,
            http_requests,
            http_request_duration_seconds,
            oauth_tokens_issued,
            auth_failures,
            agent_kill_switch,
            pruned_rows,
            db_pool_connections,
            directories,
            directory_last_check,
        }
    }

    /// Record a completed HTTP request with a normalized route template; the
    /// method is normalized here.
    pub fn record_http_request(&self, method: &str, route: &str, status: u16, duration_secs: f64) {
        let method = normalize_method(method);
        self.http_requests
            .get_or_create(&HttpRequestLabels {
                method,
                route: route.to_string(),
                status: status.to_string(),
            })
            .inc();
        self.http_request_duration_seconds
            .get_or_create(&HttpDurationLabels {
                method,
                route: route.to_string(),
            })
            .observe(duration_secs);
    }

    /// Record an issued access token for a normalized `grant_type`.
    pub fn record_token_issued(&self, grant_type: &str) {
        self.oauth_tokens_issued
            .get_or_create(&TokenIssuedLabels {
                grant_type: normalize_grant_type(grant_type),
            })
            .inc();
    }

    /// Record an authentication or token-endpoint failure for a normalized `kind`.
    pub fn record_auth_failure(&self, kind: &str) {
        self.auth_failures
            .get_or_create(&AuthFailureLabels {
                kind: normalize_auth_failure_kind(kind),
            })
            .inc();
    }

    /// Record an agent kill-switch activation (`disable_agent`).
    pub fn record_agent_kill_switch(&self) {
        self.agent_kill_switch.inc();
    }

    /// Record expired rows deleted by background TTL garbage collection.
    pub fn record_pruned_rows(&self, count: u64) {
        if count > 0 {
            self.pruned_rows.inc_by(count);
        }
    }

    /// Update aggregated LDAP directory check health gauges without exposing
    /// organization UUIDs or directory component identifiers.
    ///
    /// Each entry is `(last_successful_check, is_stale)`.
    pub fn set_directory_checks(&self, checks: &[(chrono::DateTime<chrono::Utc>, bool)]) {
        let mut ok: i64 = 0;
        let mut stale: i64 = 0;
        let mut oldest: Option<i64> = None;
        for (at, is_stale) in checks {
            if *is_stale {
                stale = stale.saturating_add(1);
            } else {
                ok = ok.saturating_add(1);
            }
            let ts = at.timestamp();
            oldest = Some(oldest.map_or(ts, |current| current.min(ts)));
        }
        self.directories
            .get_or_create(&DirectoryStatusLabels { status: "ok" })
            .set(ok);
        self.directories
            .get_or_create(&DirectoryStatusLabels { status: "stale" })
            .set(stale);
        self.directory_last_check.set(oldest.unwrap_or(0));
    }

    /// Refresh storage connection pool active/idle gauges right before scrape.
    pub fn update_db_pool(&self, stats: PoolStats) {
        self.db_pool_connections
            .get_or_create(&DbPoolLabels { state: "active" })
            .set(i64::from(stats.active));
        self.db_pool_connections
            .get_or_create(&DbPoolLabels { state: "idle" })
            .set(i64::from(stats.idle));
    }

    /// Render the registry in OpenMetrics / Prometheus text exposition format.
    pub fn render(&self) -> String {
        let mut buf = String::with_capacity(2048);
        let _ = encode(&mut buf, &self.registry);
        buf
    }
}

/// The method as a label: a request line can carry any token as its method,
/// and each distinct one would be a series of its own.
fn normalize_method(raw: &str) -> &'static str {
    match raw {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "CONNECT" => "CONNECT",
        "TRACE" => "TRACE",
        _ => "OTHER",
    }
}

fn normalize_grant_type(raw: &str) -> &'static str {
    match raw {
        "session" => "session",
        "client_credentials" => "client_credentials",
        "authorization_code" => "authorization_code",
        "refresh_token" => "refresh_token",
        "token_exchange" | "urn:ietf:params:oauth:grant-type:token-exchange" => {
            "urn:ietf:params:oauth:grant-type:token-exchange"
        }
        "jwt_bearer" | "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        }
        "device_code" | "urn:ietf:params:oauth:grant-type:device_code" => {
            "urn:ietf:params:oauth:grant-type:device_code"
        }
        "ciba" | "urn:openid:params:grant-type:ciba" => "urn:openid:params:grant-type:ciba",
        "password" => "password",
        "urn:ietf:params:oauth:grant-type:uma-ticket" => {
            "urn:ietf:params:oauth:grant-type:uma-ticket"
        }
        _ => "other",
    }
}

fn normalize_auth_failure_kind(raw: &str) -> &'static str {
    match raw {
        "login_failed" => "login_failed",
        "invalid_token" => "invalid_token",
        "unauthorized" => "unauthorized",
        "invalid_client" => "invalid_client",
        "invalid_grant" => "invalid_grant",
        "invalid_request" => "invalid_request",
        "invalid_scope" => "invalid_scope",
        "invalid_target" => "invalid_target",
        "unauthorized_client" => "unauthorized_client",
        "unsupported_grant_type" => "unsupported_grant_type",
        "invalid_dpop_proof" => "invalid_dpop_proof",
        "use_dpop_nonce" => "use_dpop_nonce",
        "access_denied" => "access_denied",
        "mfa_failed" => "mfa_failed",
        "scim_unauthorized" => "scim_unauthorized",
        "rate_limited" => "rate_limited",
        _ => "other",
    }
}

// ── Axum middleware & /metrics handler ───────────────────────────────────

/// Matched route template passed back from the inner router to the outer
/// [`middleware`] so normalized `MatchedPath` labels survive `keycloak::wrap`.
#[derive(Clone, Debug)]
pub(crate) struct TelemetryRoute(pub String);

/// Inner Axum middleware that captures [`MatchedPath`] and attaches it to the
/// response extensions for [`middleware`] to record.
pub async fn capture_matched_path(req: Request, next: Next) -> Response {
    let matched = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string());
    let mut response = Box::pin(next.run(req)).await;
    if let Some(route) = matched {
        response.extensions_mut().insert(TelemetryRoute(route));
    }
    response
}

/// Bounded-cardinality fallback route label for requests answered before
/// reaching an inner Axum route (for example direct `/realms/{realm}/...`
/// endpoints handled by `keycloak::oidc`). Never echoes tenant slugs or IDs.
fn fallback_route_label(path: &str) -> &'static str {
    let Some(rest) = path.strip_prefix("/realms/") else {
        return "unmatched";
    };
    let tail = match rest.split_once('/') {
        Some((_, tail)) => tail,
        None => "",
    };
    if tail.is_empty() {
        "/realms/{realm}"
    } else if tail == "account" || tail.starts_with("account/") {
        "/realms/{realm}/account"
    } else if tail == "protocol/saml/descriptor" {
        "/realms/{realm}/protocol/saml/descriptor"
    } else if tail == "protocol/saml" {
        "/realms/{realm}/protocol/saml"
    } else if tail.starts_with("protocol/saml/clients/") {
        "/realms/{realm}/protocol/saml/clients/{client}"
    } else if tail.starts_with("protocol/openid-connect/login-status-iframe.html") {
        "/realms/{realm}/protocol/openid-connect/login-status-iframe.html"
    } else if tail.starts_with("protocol/openid-connect/3p-cookies/") {
        "/realms/{realm}/protocol/openid-connect/3p-cookies/{page}"
    } else if tail == "protocol/openid-connect/registrations" {
        "/realms/{realm}/protocol/openid-connect/registrations"
    } else if tail.starts_with("broker/") {
        "/realms/{realm}/broker/{alias}"
    } else {
        "/realms/{realm}/*"
    }
}

/// Axum HTTP observability middleware:
/// 1. Generates or preserves `X-Request-Id` and echoes it on every response.
/// 2. Extracts incoming W3C `traceparent` / `tracestate` and parents the HTTP span.
/// 3. Records structured fields (`request_id`, `otel.trace_id`, `http.method`,
///    `http.route`, `http.status_code`, `latency_ms`) without any secrets/PII.
/// 4. Records Prometheus request count and latency histogram using Axum's
///    normalized [`MatchedPath`].
pub async fn middleware(
    State(state): State<HekatekeyState>,
    mut req: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let request_id = parse_or_generate_request_id(req.headers());
    req.extensions_mut().insert(RequestId(request_id.clone()));

    let parent_cx = extract_trace_context(req.headers());
    let method = normalize_method(req.method().as_str());
    let initial_matched = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_string());
    let raw_path = req.uri().path().to_string();

    let span = tracing::info_span!(
        "http.request",
        request_id = %request_id,
        otel.trace_id = tracing::field::Empty,
        http.method = %method,
        http.route = tracing::field::Empty,
        http.status_code = tracing::field::Empty,
        latency_ms = tracing::field::Empty,
    );
    let _ = span.set_parent(parent_cx.clone());

    let active_trace_id = {
        let span_cx = span.context();
        let span_ref = span_cx.span();
        let sc = span_ref.span_context();
        if sc.is_valid() {
            Some(sc.trace_id().to_string())
        } else {
            let parent_span_ref = parent_cx.span();
            let parent_sc = parent_span_ref.span_context();
            parent_sc
                .is_valid()
                .then(|| parent_sc.trace_id().to_string())
        }
    };
    if let Some(trace_id) = active_trace_id {
        span.record("otel.trace_id", trace_id.as_str());
    }

    let mut response = Box::pin(next.run(req)).instrument(span.clone()).await;

    let route = response
        .extensions_mut()
        .remove::<TelemetryRoute>()
        .map(|TelemetryRoute(route)| route)
        .or(initial_matched)
        .unwrap_or_else(|| fallback_route_label(&raw_path).to_string());

    let elapsed = start.elapsed();
    let status = response.status();
    let latency_ms = elapsed.as_secs_f64() * 1000.0;
    span.record("http.route", route.as_str());
    span.record("http.status_code", status.as_u16());
    span.record("latency_ms", latency_ms);

    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }

    state
        .metrics
        .record_http_request(method, &route, status.as_u16(), elapsed.as_secs_f64());

    let _entered = span.enter();
    tracing::info!(
        status = status.as_u16(),
        latency_ms = latency_ms,
        "http request completed"
    );

    response
}

/// `GET /metrics`: Prometheus / OpenMetrics exposition endpoint for the
/// dedicated [`crate::metrics_router`].
pub async fn metrics_handler(State(state): State<HekatekeyState>) -> Response {
    if let Some(stats) = state.diagnostics().pool_stats() {
        state.metrics.update_db_pool(stats);
    }
    let body = state.metrics.render();
    (
        StatusCode::OK,
        [
            (
                CONTENT_TYPE,
                HeaderValue::from_static(OPENMETRICS_CONTENT_TYPE),
            ),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry::trace::{
        SpanContext, SpanId, TraceFlags, TraceId, TraceState, TracerProvider as _,
    };
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn any_other_http_method_shares_one_label() {
        let metrics = TelemetryMetrics::new();
        for method in ["GET", "OPTIONS", "PROPFIND", "get", "X1", "X2"] {
            metrics.record_http_request(method, "/login", 405, 0.001);
        }
        let rendered = metrics.render();
        let count = |method: &str, n: u8| {
            let line = format!(
                "hekatekey_http_requests_total{{method=\"{method}\",route=\"/login\",status=\"405\"}} {n}"
            );
            assert!(rendered.contains(&line), "{rendered}");
        };
        count("GET", 1);
        count("OPTIONS", 1);
        count("OTHER", 4);
        assert_eq!(
            rendered.matches("hekatekey_http_requests_total{").count(),
            3
        );
    }

    #[test]
    fn request_id_preserves_valid_and_replaces_invalid() {
        let mut headers = HeaderMap::new();
        let generated = parse_or_generate_request_id(&headers);
        assert!(Uuid::parse_str(&generated).is_ok());

        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_static("req-abc-123"));
        assert_eq!(parse_or_generate_request_id(&headers), "req-abc-123");

        // Spaces / control chars / oversized values are rejected and replaced.
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_static("bad value"));
        let replaced = parse_or_generate_request_id(&headers);
        assert_ne!(replaced, "bad value");
        assert!(Uuid::parse_str(&replaced).is_ok());

        let too_long = "a".repeat(MAX_REQUEST_ID_LEN + 1);
        headers.insert(REQUEST_ID_HEADER, HeaderValue::from_str(&too_long).unwrap());
        let replaced = parse_or_generate_request_id(&headers);
        assert_ne!(replaced, too_long);
        assert!(Uuid::parse_str(&replaced).is_ok());
    }

    #[test]
    fn w3c_traceparent_extract_and_inject_round_trip() {
        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_span_id = "00f067aa0ba902b7";
        let traceparent = format!("00-{trace_id}-{parent_span_id}-01");

        let mut incoming = HeaderMap::new();
        incoming.insert("traceparent", HeaderValue::from_str(&traceparent).unwrap());
        incoming.insert("tracestate", HeaderValue::from_static("vendor=hekatekey"));

        let extracted = extract_trace_context(&incoming);
        let extracted_span = extracted.span();
        let sc = extracted_span.span_context();
        assert!(sc.is_valid());
        assert_eq!(sc.trace_id().to_string(), trace_id);
        assert_eq!(sc.span_id().to_string(), parent_span_id);
        assert!(sc.is_sampled());

        // Attach to an OpenTelemetry-backed tracing span and inject into outbound reqwest headers.
        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer("hekatekey-test");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));

        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("outbound.test");
            let _ = span.set_parent(extracted.clone());
            let _enter = span.enter();

            let mut outbound = reqwest::header::HeaderMap::new();
            inject_trace_context(&mut outbound);

            let injected_tp = outbound
                .get("traceparent")
                .expect("traceparent injected")
                .to_str()
                .unwrap();
            assert!(
                injected_tp.starts_with(&format!("00-{trace_id}-")),
                "unexpected injected traceparent: {injected_tp}"
            );
            assert_eq!(
                outbound.get("tracestate").and_then(|v| v.to_str().ok()),
                Some("vendor=hekatekey")
            );
        });
        let _ = provider.shutdown();
    }

    #[test]
    fn prometheus_metrics_render_valid_openmetrics() {
        let metrics = TelemetryMetrics::new();
        metrics.record_http_request("POST", "/oauth/token", 200, 0.042);
        metrics.record_http_request("POST", "/oauth/token", 200, 0.015);
        metrics.record_token_issued("client_credentials");
        metrics.record_auth_failure("invalid_client");
        metrics.record_agent_kill_switch();
        metrics.record_pruned_rows(42);
        metrics.update_db_pool(PoolStats { active: 2, idle: 3 });
        let ts = |secs| chrono::DateTime::from_timestamp(secs, 0).unwrap();
        metrics.set_directory_checks(&[(ts(100), false), (ts(50), true), (ts(200), false)]);
        let rendered = metrics.render();
        assert!(
            rendered.contains("hekatekey_directories{status=\"ok\"} 2\n"),
            "missing ok directory count in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_directories{status=\"stale\"} 1\n"),
            "missing stale directory count in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_directory_last_check_timestamp_seconds 50\n"),
            "missing oldest directory check gauge in:\n{rendered}"
        );
        assert!(
            !rendered.contains("organization=") && !rendered.contains("directory="),
            "tenant and directory identifiers must never appear as metric labels:\n{rendered}"
        );

        metrics.set_directory_checks(&[]);
        let cleared = metrics.render();
        assert!(
            cleared.contains("hekatekey_directories{status=\"ok\"} 0\n")
                && cleared.contains("hekatekey_directories{status=\"stale\"} 0\n")
                && cleared.contains("hekatekey_directory_last_check_timestamp_seconds 0\n"),
            "expected cleared directory gauges in:\n{cleared}"
        );
        assert!(
            rendered.contains(
                "hekatekey_http_requests_total{method=\"POST\",route=\"/oauth/token\",status=\"200\"} 2"
            ),
            "missing http counter in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_http_request_duration_seconds_count{method=\"POST\",route=\"/oauth/token\"} 2"),
            "missing duration histogram in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                "hekatekey_oauth_tokens_issued_total{grant_type=\"client_credentials\"} 1"
            ),
            "missing token counter in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_auth_failures_total{kind=\"invalid_client\"} 1"),
            "missing auth failure counter in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_agent_kill_switch_total 1"),
            "missing kill switch counter in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_pruned_rows_total 42"),
            "missing pruned rows counter in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_db_pool_connections{state=\"active\"} 2"),
            "missing active pool gauge in:\n{rendered}"
        );
        assert!(
            rendered.contains("hekatekey_db_pool_connections{state=\"idle\"} 3"),
            "missing idle pool gauge in:\n{rendered}"
        );
        assert!(rendered.ends_with("# EOF\n"));
    }

    #[test]
    fn trace_context_fallback_span_context_sanity() {
        let sc = SpanContext::new(
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
            SpanId::from_hex("00f067aa0ba902b7").unwrap(),
            TraceFlags::SAMPLED,
            true,
            TraceState::default(),
        );
        assert!(sc.is_valid());
    }
}
