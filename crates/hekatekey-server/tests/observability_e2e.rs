//! Enterprise observability end-to-end against PostgreSQL:
//! - `X-Request-Id` auto-generation, preservation, and response echoing
//! - Global `X-Content-Type-Options: nosniff` on public API and metrics responses
//! - W3C `traceparent` / `tracestate` header acceptance without error
//! - Strict listener isolation: `GET /metrics` is never served on the public
//!   application router (`404`), and [`hekatekey_server::metrics_router`] serves
//!   only `GET /metrics` with live counters, histograms, normalized Axum route
//!   templates, token issuance, auth failures, agent kill switch, DB pool
//!   gauges, and aggregated LDAP directory health gauges without leaking tenant
//!   or directory IDs
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::net::SocketAddr;

use chrono::DateTime;
use hekatekey_server::metrics_router;
use hekatekey_server::telemetry::{OPENMETRICS_CONTENT_TYPE, REQUEST_ID_HEADER};
use hekatekey_server::testing::oauth::*;
use hekatekey_server::testing::{database, spawn};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
async fn request_id_auto_generated_preserved_and_echoed() {
    let Some(db) = database("obs_req_id").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let http = reqwest::Client::new();

    // Absent X-Request-Id -> auto-generated UUIDv7 echoed in response.
    let resp = http
        .get(app.url("/.well-known/oauth-authorization-server"))
        .send()
        .await
        .expect("discovery request");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let generated = resp
        .headers()
        .get(REQUEST_ID_HEADER.as_str())
        .expect("x-request-id header echoed")
        .to_str()
        .unwrap()
        .to_string();
    let parsed = Uuid::parse_str(&generated).expect("generated x-request-id is a valid UUID");
    assert_eq!(
        parsed.get_version_num(),
        7,
        "generated request id is UUIDv7"
    );

    // Valid client X-Request-Id -> preserved verbatim.
    let custom = "client-corr-01J9XYZ";
    let resp = http
        .get(app.url("/.well-known/oauth-authorization-server"))
        .header("x-request-id", custom)
        .send()
        .await
        .expect("discovery request with custom id");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get(REQUEST_ID_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some(custom)
    );

    // Invalid X-Request-Id (whitespace) -> replaced with fresh UUIDv7.
    let resp = http
        .get(app.url("/.well-known/oauth-authorization-server"))
        .header("x-request-id", "bad id with spaces")
        .send()
        .await
        .expect("discovery request with invalid id");
    assert_eq!(resp.status(), 200);
    let replaced = resp
        .headers()
        .get(REQUEST_ID_HEADER.as_str())
        .expect("x-request-id present")
        .to_str()
        .unwrap();
    assert_ne!(replaced, "bad id with spaces");
    assert!(Uuid::parse_str(replaced).is_ok());

    db.cleanup().await;
}

#[tokio::test]
async fn w3c_traceparent_and_prometheus_metrics_live_e2e() {
    let Some(db) = database("obs_metrics").await else {
        return;
    };
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

    let app = spawn(&db, json!({})).await;
    let http = reqwest::Client::new();

    // Sign up an owner and mint an API key for client_credentials.
    let (owner, me) = signup(&app, "obs-owner@example.com", "Observability Org").await;
    let org_id = me["organization"]["organizationId"]
        .as_str()
        .expect("organization id")
        .to_string();
    let (client_id, api_key) = create_api_key(&app, &owner, json!(["reports:read"])).await;

    // Issue a real access token carrying W3C traceparent + tracestate headers.
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let token_resp = http
        .post(app.url("/oauth/token"))
        .header("traceparent", traceparent)
        .header("tracestate", "congo=t61rcWkgMzE")
        .header("x-request-id", "tok-req-1")
        .basic_auth(&client_id, Some(&api_key))
        .form(&[
            ("grant_type", "client_credentials"),
            ("scope", "reports:read"),
        ])
        .send()
        .await
        .expect("token request");
    assert_eq!(token_resp.status(), 200);
    assert_eq!(
        token_resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some("tok-req-1")
    );
    let token_json: serde_json::Value = token_resp.json().await.expect("token json");
    assert!(token_json["access_token"].is_string());

    // Trigger an auth failure at /oauth/token (bad client secret -> 401 invalid_client).
    let fail_resp = http
        .post(app.url("/oauth/token"))
        .header("traceparent", traceparent)
        .basic_auth(&client_id, Some("wrong-secret"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .expect("failed token request");
    assert_eq!(fail_resp.status(), 401);

    // Register an agent and activate the kill switch (also verifies normalized route template).
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({})).await;
    let agent_id = agent["agentId"].as_str().unwrap();
    let disable_resp = owner
        .post(app.url(&format!("/organizations/current/agents/{agent_id}/disable")))
        .json(&json!({ "reason": "observability e2e test" }))
        .send()
        .await
        .expect("disable agent");
    assert_eq!(disable_resp.status(), 200);

    // Public listener must never serve GET /metrics.
    let public_metrics = http
        .get(app.url("/metrics"))
        .send()
        .await
        .expect("public /metrics request");
    assert_eq!(public_metrics.status(), 404);
    assert_eq!(
        public_metrics
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(
        public_metrics.headers().get("x-request-id").is_some(),
        "x-request-id is echoed even on 404"
    );

    // Record aggregated LDAP directory check health (two healthy, one stale).
    let ts = |secs| DateTime::from_timestamp(secs, 0).expect("valid timestamp");
    app.state.metrics().set_directory_checks(&[
        (ts(1_700_000_200), false),
        (ts(1_700_000_050), true),
        (ts(1_700_000_300), false),
    ]);

    // Bind the dedicated metrics router on its own ephemeral listener.
    let metrics_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind metrics listener");
    let metrics_addr = metrics_listener.local_addr().expect("metrics local_addr");
    let metrics_app = metrics_router(app.state.clone());
    let metrics_server = tokio::spawn(async move {
        let _ = axum::serve(
            metrics_listener,
            metrics_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // Dedicated listener exposes only GET /metrics, never public API routes.
    let non_metrics = http
        .get(format!(
            "http://{metrics_addr}/.well-known/oauth-authorization-server"
        ))
        .send()
        .await
        .expect("non-metrics route on metrics listener");
    assert_eq!(non_metrics.status(), 404);
    assert_eq!(
        non_metrics
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // Scrape GET /metrics on the dedicated listener.
    let metrics_resp = http
        .get(format!("http://{metrics_addr}/metrics"))
        .send()
        .await
        .expect("metrics scrape");
    assert_eq!(metrics_resp.status(), 200);
    assert_eq!(
        metrics_resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(OPENMETRICS_CONTENT_TYPE)
    );
    assert_eq!(
        metrics_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        metrics_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let body = metrics_resp.text().await.expect("metrics text");
    metrics_server.abort();

    // Verify Prometheus/OpenMetrics counters, histograms, gauges, and normalized routes.
    assert!(
        body.contains(
            "hekatekey_http_requests_total{method=\"POST\",route=\"/oauth/token\",status=\"200\"} 1"
        ),
        "expected /oauth/token 200 counter in:\n{body}"
    );
    assert!(
        body.contains(
            "hekatekey_http_requests_total{method=\"POST\",route=\"/oauth/token\",status=\"401\"} 1"
        ),
        "expected /oauth/token 401 counter in:\n{body}"
    );
    assert!(
        body.contains("hekatekey_http_request_duration_seconds_count{method=\"POST\",route=\"/oauth/token\"} 2"),
        "expected /oauth/token duration histogram count in:\n{body}"
    );
    assert!(
        body.contains("hekatekey_oauth_tokens_issued_total{grant_type=\"client_credentials\"} 1"),
        "expected client_credentials token counter in:\n{body}"
    );
    assert!(
        body.contains("hekatekey_auth_failures_total{kind=\"invalid_client\"} 1"),
        "expected invalid_client auth failure counter in:\n{body}"
    );
    assert!(
        body.contains("hekatekey_agent_kill_switch_total 1"),
        "expected agent kill switch counter in:\n{body}"
    );
    assert!(
        body.contains("route=\"/organizations/current/agents/{agent_id}/disable\""),
        "expected normalized MatchedPath route template in:\n{body}"
    );
    assert!(
        body.contains("hekatekey_directories{status=\"ok\"} 2\n")
            && body.contains("hekatekey_directories{status=\"stale\"} 1\n")
            && body.contains("hekatekey_directory_last_check_timestamp_seconds 1700000050\n"),
        "expected aggregated directory health gauges in:\n{body}"
    );
    assert!(
        !body.contains(agent_id),
        "raw agent UUID must never appear in Prometheus metric labels:\n{body}"
    );
    assert!(
        !body.contains(&org_id) && !body.contains("organization=") && !body.contains("directory="),
        "organization UUIDs and directory IDs must never appear in Prometheus metric labels:\n{body}"
    );
    // Not every storage backend has a pool to count.
    let pooled = app.state.diagnostics().pool_stats().is_some();
    for state in ["active", "idle"] {
        let gauge = format!("hekatekey_db_pool_connections{{state=\"{state}\"}}");
        assert_eq!(body.contains(&gauge), pooled, "{gauge} in:\n{body}");
    }
    assert!(body.ends_with("# EOF\n"));

    db.cleanup().await;
}

#[tokio::test]
async fn public_router_never_exposes_metrics_endpoint() {
    let Some(db) = database("obs_metrics_off").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;

    let resp = reqwest::Client::new()
        .get(app.url("/metrics"))
        .send()
        .await
        .expect("metrics request on public listener");
    assert_eq!(resp.status(), 404);
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(
        resp.headers().get("x-request-id").is_some(),
        "x-request-id is echoed even on 404"
    );

    db.cleanup().await;
}
