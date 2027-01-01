//! Subprocess E2E tests for the `hekatekey mcp` CLI subcommand.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_hekatekey");

#[test]
fn mcp_cli_refuses_missing_url_and_non_loopback_http() {
    let missing = Command::new(BIN)
        .args(["mcp"])
        .env_clear()
        .output()
        .expect("run hekatekey mcp");
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("missing server URL"), "{stderr}");
    assert!(missing.stdout.is_empty(), "stdout must stay clean");

    let insecure = Command::new(BIN)
        .args(["mcp", "--url", "http://auth.example.com"])
        .env_clear()
        .output()
        .expect("run hekatekey mcp");
    assert!(!insecure.status.success());
    let stderr = String::from_utf8_lossy(&insecure.stderr);
    assert!(stderr.contains("non-loopback"), "{stderr}");
    assert!(insecure.stdout.is_empty(), "stdout must stay clean");

    // M2: fail closed on unrecognized HEKATEKEY_MCP_READ_ONLY values instead of
    // silently enabling write tools.
    for bad in ["enabled", "maybe"] {
        let invalid_ro = Command::new(BIN)
            .args(["mcp", "--url", "http://127.0.0.1:8080"])
            .env_clear()
            .env("HEKATEKEY_MCP_READ_ONLY", bad)
            .output()
            .expect("run hekatekey mcp");
        assert!(
            !invalid_ro.status.success(),
            "expected startup failure for HEKATEKEY_MCP_READ_ONLY={bad}"
        );
        let stderr = String::from_utf8_lossy(&invalid_ro.stderr);
        assert!(stderr.contains("HEKATEKEY_MCP_READ_ONLY"), "{stderr}");
        assert!(invalid_ro.stdout.is_empty(), "stdout must stay clean");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_cli_stdio_roundtrip_keeps_stdout_pure_jsonrpc() {
    let app = Router::new()
        .route("/healthz", get(|| async { axum::http::StatusCode::OK }))
        .route("/readyz", get(|| async { Json(json!({ "ready": true })) }))
        .route(
            "/admin/seal",
            get(|| async { Json(json!({ "sealed": false })) }),
        )
        .route(
            "/admin/realms",
            get(|| async { Json(json!([{ "realm": "master", "enabled": true }])) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut child = Command::new(BIN)
        .args(["--log-level", "debug", "mcp", "--read-only"])
        .env_clear()
        .env("HEKATEKEY_URL", format!("http://{addr}"))
        .env("HEKATEKEY_TOKEN", "wsk_cli_test_token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hekatekey mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let send_and_recv = |stdin: &mut std::process::ChildStdin,
                         reader: &mut BufReader<std::process::ChildStdout>,
                         req: Value|
     -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "expected JSON-RPC line on stdout");
        serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!("stdout polluted with non-JSON line `{line:?}`: {e}");
        })
    };

    let init = send_and_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "hekatekey-mcp");

    let health = send_and_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "hekatekey_health", "arguments": {} }
        }),
    );
    assert_eq!(health["result"]["isError"], false, "{health}");

    let thumb = send_and_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "hekatekey_compute_jwk_thumbprint",
                "arguments": { "jwk": { "kty": "AKP", "alg": "ML-DSA-65", "pub": "pqc-pub-key" } }
            }
        }),
    );
    assert_eq!(thumb["result"]["isError"], false, "{thumb}");
    assert!(thumb["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("\"post_quantum\":true"));

    let blocked = send_and_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "hekatekey_create_realm", "arguments": { "realm": "blocked" } }
        }),
    );
    assert_eq!(blocked["error"]["code"], -32602, "{blocked}");

    let blocked_kill = send_and_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "hekatekey_disable_agent", "arguments": { "agentId": "ag-1", "reason": "test" } }
        }),
    );
    assert_eq!(blocked_kill["error"]["code"], -32602, "{blocked_kill}");

    drop(stdin);
    let status = child.wait().expect("wait for hekatekey mcp");
    assert!(status.success(), "mcp server exited with {status}");
}
