//! End-to-end integration tests for `hekatekey-mcp` over stdio JSON-RPC 2.0 pipes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hekatekey_mcp::protocol::{ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND};
use hekatekey_mcp::security::MAX_RESPONSE_BYTES;
use hekatekey_mcp::{build_server, AuthMode, McpConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Default)]
struct MockState {
    realms: Mutex<Vec<Value>>,
    users: Mutex<Vec<Value>>,
    flows: Mutex<Vec<Value>>,
    settings: Mutex<Value>,
    token_hits: AtomicUsize,
    realm_hits: AtomicUsize,
    mutating_hits: AtomicUsize,
    expected_token: Mutex<String>,
    fail_second_bearer: bool,
}

async fn start_mock_server(state: Arc<MockState>) -> String {
    let app = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { Json(json!({ "ready": true })) }))
        .route(
            "/admin/seal",
            get(|| async { Json(json!({ "sealed": false, "provider": "hybrid-ml-kem-768" })) }),
        )
        .route(
            "/admin/serverinfo",
            get(|| async { Json(json!({ "systemInfo": { "version": "0.7.0" } })) }),
        )
        .route(
            "/realms/{realm}/.well-known/openid-configuration",
            get(|Path(realm): Path<String>| async move {
                Json(json!({
                    "issuer": format!("http://127.0.0.1/realms/{realm}"),
                    "id_token_signing_alg_values_supported": ["ML-DSA-65", "ML-DSA-87"]
                }))
            }),
        )
        .route(
            "/realms/master/protocol/openid-connect/token",
            post(mock_token_endpoint),
        )
        .route(
            "/admin/settings",
            get(mock_get_settings).put(mock_put_settings),
        )
        .route(
            "/admin/realms",
            get(mock_list_realms).post(mock_create_realm),
        )
        .route("/admin/realms/{realm}", get(mock_get_realm))
        .route(
            "/admin/realms/{realm}/users",
            get(mock_list_users).post(mock_create_user),
        )
        .route(
            "/admin/realms/{realm}/users/{user_id}/role-mappings/realm",
            post(mock_assign_roles),
        )
        .route(
            "/admin/realms/{realm}/roles/{name}",
            get(|Path((_r, name)): Path<(String, String)>| async move {
                Json(json!({ "id": "role-uuid-1", "name": name }))
            }),
        )
        .route(
            "/admin/realms/{realm}/attack-detection/brute-force/users/{user_id}",
            get(|Path((_r, _u)): Path<(String, String)>| async move {
                Json(json!({ "numFailures": 0, "disabled": false }))
            }),
        )
        .route(
            "/admin/realms/{realm}/authentication/flows",
            get(mock_list_flows),
        )
        .route(
            "/admin/realms/{realm}/authentication/flows/{alias}/copy",
            post(mock_copy_flow),
        )
        .route(
            "/admin/realms/{realm}/clients/{client_id}/authz/resource-server/resource",
            get(|| async { Json(json!([{ "_id": "res-1", "name": "Orders" }])) }),
        )
        .route(
            "/admin/realms/{realm}/events",
            get(|| async { Json(json!([{ "type": "LOGIN" }])) }),
        )
        .route(
            "/admin/realms/{realm}/admin-events",
            get(|| async { Json(json!([{ "operationType": "CREATE" }])) }),
        )
        .route(
            "/admin/realms/redirect-trap",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "http://169.254.169.254/")],
                )
            }),
        )
        .route(
            "/admin/realms/oversized-trap",
            get(|| async {
                let huge = "x".repeat(MAX_RESPONSE_BYTES + 1024);
                (StatusCode::OK, huge)
            }),
        )
        .route(
            "/admin/realms/echo-secret-trap",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "errorMessage": format!("upstream failed for {auth}") })),
                )
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn bearer_matches(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {expected}"))
}

async fn mock_token_endpoint(State(state): State<Arc<MockState>>, body: String) -> Response {
    if !body.contains("grant_type=client_credentials") || !body.contains("client_secret=cc-secret")
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        )
            .into_response();
    }
    let hit = state.token_hits.fetch_add(1, Ordering::SeqCst) + 1;
    let tok = format!("cc-access-token-{hit}");
    *state.expected_token.lock().await = tok.clone();
    Json(json!({
        "access_token": tok,
        "token_type": "Bearer",
        "expires_in": 300
    }))
    .into_response()
}

async fn mock_get_settings(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let settings = state.settings.lock().await.clone();
    Json(json!({ "settings": settings, "version": 1 })).into_response()
}

async fn mock_put_settings(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.mutating_hits.fetch_add(1, Ordering::SeqCst);
    *state.settings.lock().await = body.clone();
    Json(json!({ "settings": body, "version": 2 })).into_response()
}

async fn mock_list_realms(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let hit = state.realm_hits.fetch_add(1, Ordering::SeqCst) + 1;
    if state.fail_second_bearer && hit == 2 {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "expired_token" })),
        )
            .into_response();
    }
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let realms = state.realms.lock().await.clone();
    Json(Value::Array(realms)).into_response()
}

async fn mock_get_realm(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({ "realm": realm, "enabled": true })).into_response()
}

async fn mock_create_realm(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.mutating_hits.fetch_add(1, Ordering::SeqCst);
    let name = body["realm"].as_str().unwrap_or("unknown").to_string();
    state.realms.lock().await.push(body);
    (
        StatusCode::CREATED,
        [(
            axum::http::header::LOCATION,
            format!("/admin/realms/{name}"),
        )],
    )
        .into_response()
}

async fn mock_list_users(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let users = state.users.lock().await.clone();
    Json(Value::Array(users)).into_response()
}

async fn mock_create_user(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    Json(mut body): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.mutating_hits.fetch_add(1, Ordering::SeqCst);
    let id = "user-uuid-42";
    body["id"] = json!(id);
    state.users.lock().await.push(body);
    (
        StatusCode::CREATED,
        [(
            axum::http::header::LOCATION,
            format!("/admin/realms/{realm}/users/{id}"),
        )],
    )
        .into_response()
}

async fn mock_assign_roles(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(roles): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    assert_eq!(roles[0]["id"], "role-uuid-1");
    assert_eq!(roles[0]["name"], "auditor");
    StatusCode::NO_CONTENT.into_response()
}

async fn mock_list_flows(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let flows = state.flows.lock().await.clone();
    Json(Value::Array(flows)).into_response()
}

async fn mock_copy_flow(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let expected = state.expected_token.lock().await.clone();
    if !bearer_matches(&headers, &expected) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    state.mutating_hits.fetch_add(1, Ordering::SeqCst);
    let new_name = body["newName"].as_str().unwrap_or("copy").to_string();
    state.flows.lock().await.push(json!({
        "id": "flow-copy-1",
        "alias": new_name,
        "copiedFrom": alias
    }));
    (
        StatusCode::CREATED,
        [(
            axum::http::header::LOCATION,
            format!("/admin/realms/{realm}/authentication/flows/flow-copy-1"),
        )],
    )
        .into_response()
}

async fn rpc_roundtrip(
    writer: &mut BufWriter<tokio::io::DuplexStream>,
    reader: &mut BufReader<tokio::io::DuplexStream>,
    payload: Value,
) -> Value {
    let mut line = serde_json::to_string(&payload).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();

    let mut response_line = String::new();
    let n = reader.read_line(&mut response_line).await.unwrap();
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&response_line).unwrap()
}

fn tool_json(resp: &Value) -> Value {
    assert_eq!(
        resp["result"]["isError"], false,
        "unexpected tool error: {resp}"
    );
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn full_stdio_lifecycle_and_admin_tools_with_bearer() {
    let state = Arc::new(MockState {
        realms: Mutex::new(vec![json!({ "realm": "master", "enabled": true })]),
        flows: Mutex::new(vec![
            json!({ "id": "flow-1", "alias": "browser" }),
            json!({ "id": "flow-2", "alias": "first broker login" }),
        ]),
        settings: Mutex::new(json!({
            "tokens": {
                "signingAlgorithm": "ML-DSA-65",
                "responseSigningAlgorithm": "ML-DSA-65",
                "pqcOnly": false
            }
        })),
        expected_token: Mutex::new("wsk_test_bearer_token".into()),
        ..Default::default()
    });
    let base_url = start_mock_server(state).await;

    let server = build_server(McpConfig {
        url: base_url,
        auth: AuthMode::Bearer {
            token: Zeroizing::new("wsk_test_bearer_token".into()),
        },
        read_only: false,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    let (client_to_srv, srv_from_client) = tokio::io::duplex(64 * 1024);
    let (srv_to_client, client_from_srv) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(async move {
        server
            .serve(
                BufReader::new(srv_from_client),
                BufWriter::new(srv_to_client),
            )
            .await
            .unwrap();
    });

    let mut writer = BufWriter::new(client_to_srv);
    let mut reader = BufReader::new(client_from_srv);

    // 1. initialize
    let init = rpc_roundtrip(
        &mut writer,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "hekatekey-mcp");

    // 2. notifications/initialized (emits no response)
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    writer.flush().await.unwrap();

    // 3. ping
    let ping = rpc_roundtrip(
        &mut writer,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    )
    .await;
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // 4. tools/list
    let list = rpc_roundtrip(
        &mut writer,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await;
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 73);

    // 5. health + discovery
    let health = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "hekatekey_health", "arguments": {} }
            }),
        )
        .await,
    );
    assert_eq!(health["healthy"], true);
    assert_eq!(health["seal"]["body"]["provider"], "hybrid-ml-kem-768");

    let disc = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "hekatekey_oidc_discovery", "arguments": { "realm": "acme" } }
            }),
        )
        .await,
    );
    assert_eq!(
        disc["id_token_signing_alg_values_supported"][0],
        "ML-DSA-65"
    );

    // 6. create_realm + list_realms
    let created_realm = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "hekatekey_create_realm", "arguments": { "realm": "acme", "bruteForceProtected": true } }
            }),
        )
        .await,
    );
    assert_eq!(created_realm["ok"], true);
    assert_eq!(created_realm["id"], "acme");

    let realms = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "hekatekey_list_realms", "arguments": {} }
            }),
        )
        .await,
    );
    assert_eq!(realms.as_array().unwrap().len(), 2);

    // 7. create_user + list_users + assign_user_realm_roles + brute_force_status
    let created_user = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "hekatekey_create_user", "arguments": { "realm": "acme", "username": "alice", "email": "alice@example.com" } }
            }),
        )
        .await,
    );
    assert_eq!(created_user["id"], "user-uuid-42");

    let users = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "hekatekey_list_users", "arguments": { "realm": "acme" } }
            }),
        )
        .await,
    );
    assert_eq!(users[0]["username"], "alice");

    let assigned = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "hekatekey_assign_user_realm_roles",
                    "arguments": {
                        "realm": "acme",
                        "userId": "user-uuid-42",
                        "roles": [{ "name": "auditor" }]
                    }
                }
            }),
        )
        .await,
    );
    assert_eq!(assigned["ok"], true);

    let bf = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "hekatekey_brute_force_status", "arguments": { "realm": "acme", "userId": "user-uuid-42" } }
            }),
        )
        .await,
    );
    assert_eq!(bf["disabled"], false);

    // 8. list_auth_flows + copy_auth_flow (space-containing alias!)
    let flows = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "hekatekey_list_auth_flows", "arguments": { "realm": "acme" } }
            }),
        )
        .await,
    );
    assert_eq!(flows.as_array().unwrap().len(), 2);

    let copied = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "hekatekey_copy_auth_flow",
                    "arguments": {
                        "realm": "acme",
                        "flowAlias": "first broker login",
                        "newName": "custom-broker"
                    }
                }
            }),
        )
        .await,
    );
    assert_eq!(copied["id"], "flow-copy-1");

    // 9. update_pqc_settings
    let pqc = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "hekatekey_update_pqc_settings",
                    "arguments": {
                        "pqcOnly": true,
                        "signingAlgorithm": "ML-DSA-87"
                    }
                }
            }),
        )
        .await,
    );
    assert_eq!(pqc["settings"]["tokens"]["pqcOnly"], true);
    assert_eq!(pqc["settings"]["tokens"]["signingAlgorithm"], "ML-DSA-87");

    // 10. UMA + events + unknown method
    let uma = tool_json(
        &rpc_roundtrip(
            &mut writer,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": { "name": "hekatekey_list_uma_resources", "arguments": { "realm": "acme", "clientUuid": "cid-1" } }
            }),
        )
        .await,
    );
    assert_eq!(uma[0]["name"], "Orders");

    let prompts = rpc_roundtrip(
        &mut writer,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 16, "method": "prompts/list" }),
    )
    .await;
    assert_eq!(prompts["result"]["prompts"][0]["name"], "audit_agent_token");

    let unknown = rpc_roundtrip(
        &mut writer,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 17, "method": "unknown/method" }),
    )
    .await;
    assert_eq!(unknown["error"]["code"], ERR_METHOD_NOT_FOUND);

    drop(writer);
    srv_task.await.unwrap();
}

#[tokio::test]
async fn oauth2_client_credentials_caches_and_refreshes_on_401() {
    let state = Arc::new(MockState {
        realms: Mutex::new(vec![json!({ "realm": "master" })]),
        fail_second_bearer: true,
        ..Default::default()
    });
    let base_url = start_mock_server(state.clone()).await;

    let server = build_server(McpConfig {
        url: base_url,
        auth: AuthMode::ClientCredentials {
            client_id: "admin-cli".into(),
            client_secret: Zeroizing::new("cc-secret".into()),
            auth_realm: "master".into(),
        },
        read_only: true,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    // First call fetches token #1.
    let r1 = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hekatekey_list_realms","arguments":{}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(r1["result"]["isError"], false, "{r1}");
    assert_eq!(state.token_hits.load(Ordering::SeqCst), 1);

    // Second call triggers 401 on the first attempt -> invalidates cache -> fetches token #2 -> succeeds!
    let r2 = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hekatekey_list_realms","arguments":{}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(r2["result"]["isError"], false, "{r2}");
    assert_eq!(state.token_hits.load(Ordering::SeqCst), 2);

    // Third call reuses cached token #2 without hitting the token endpoint again.
    let r3 = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hekatekey_list_realms","arguments":{}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(r3["result"]["isError"], false, "{r3}");
    assert_eq!(state.token_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn read_only_mode_blocks_writes_before_network_io() {
    let state = Arc::new(MockState {
        expected_token: Mutex::new("tok".into()),
        ..Default::default()
    });
    let base_url = start_mock_server(state.clone()).await;

    let server = build_server(McpConfig {
        url: base_url,
        auth: AuthMode::Bearer {
            token: Zeroizing::new("tok".into()),
        },
        read_only: true,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    for (name, args) in [
        ("hekatekey_create_realm", json!({ "realm": "blocked" })),
        ("hekatekey_delete_realm", json!({ "realm": "master" })),
        (
            "hekatekey_create_user",
            json!({ "realm": "master", "username": "eve" }),
        ),
        ("hekatekey_update_pqc_settings", json!({ "pqcOnly": true })),
        (
            "hekatekey_copy_auth_flow",
            json!({ "realm": "master", "flowAlias": "browser", "newName": "x" }),
        ),
        (
            "hekatekey_get_client_secret",
            json!({ "realm": "master", "clientUuid": "client-uuid-1" }),
        ),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": name,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        });
        let resp = server.handle_line_value(&req.to_string()).await.unwrap();
        assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS, "{resp}");
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap()
                .contains("read-only mode"),
            "{resp}"
        );
    }
    assert_eq!(
        state.mutating_hits.load(Ordering::SeqCst),
        0,
        "read-only mode must never send mutating HTTP requests"
    );
}

#[tokio::test]
async fn security_defenses_redact_tokens_block_redirects_cap_body_and_reject_traversal() {
    let secret_token = "wsk_super_secret_redaction_check_999";
    let state = Arc::new(MockState {
        expected_token: Mutex::new(secret_token.into()),
        ..Default::default()
    });
    let base_url = start_mock_server(state).await;

    // Non-loopback http:// rejected by default.
    assert!(build_server(McpConfig {
        url: "http://auth.example.com".into(),
        auth: AuthMode::None,
        read_only: false,
        allow_insecure_http: false,
        timeout: Duration::from_secs(5),
    })
    .is_err());

    let server = build_server(McpConfig {
        url: base_url,
        auth: AuthMode::Bearer {
            token: Zeroizing::new(secret_token.into()),
        },
        read_only: false,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    // 1. Upstream echoes Bearer token in 500 error -> must be redacted!
    let leaked = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hekatekey_get_realm","arguments":{"realm":"echo-secret-trap"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(leaked["result"]["isError"], true);
    let err_text = leaked["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !err_text.contains(secret_token),
        "token leaked into MCP error: {err_text}"
    );
    assert!(err_text.contains("[REDACTED]"), "{err_text}");

    // 2. Upstream 302 redirect -> must NOT be followed!
    let redir = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hekatekey_get_realm","arguments":{"realm":"redirect-trap"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(redir["result"]["isError"], true);
    let redir_text = redir["result"]["content"][0]["text"].as_str().unwrap();
    assert!(redir_text.contains("redirect"), "{redir_text}");

    // 3. Oversized > 4 MiB upstream response -> rejected!
    let huge = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hekatekey_get_realm","arguments":{"realm":"oversized-trap"}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(huge["result"]["isError"], true);
    let huge_text = huge["result"]["content"][0]["text"].as_str().unwrap();
    assert!(huge_text.contains("byte limit"), "{huge_text}");

    // 4. Path traversal rejected before hitting HTTP!
    for bad in ["../master", "a/b", "a%2fb", "a\0b"] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "hekatekey_get_realm", "arguments": { "realm": bad } }
        });
        let resp = server.handle_line_value(&req.to_string()).await.unwrap();
        assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS, "{bad}: {resp}");
    }
}

#[tokio::test]
async fn hardening_redacts_client_secrets_validates_role_ids_and_checks_readyz() {
    let secret_token = "wsk_echo_in_ok_json_and_health_98765";
    let app = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "ready": false })),
                )
            }),
        )
        .route(
            "/admin/seal",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(json!({ "sealed": false, "echo": auth }))
            }),
        )
        .route(
            "/admin/realms/demo/clients",
            get(|| async {
                Json(json!([
                    {
                        "id": "cid-1",
                        "clientId": "confidential-app",
                        "secret": "top-secret-client-val-1",
                        "credentials": [{ "type": "secret", "value": "nested-secret" }],
                        "attributes": { "client.secret": "attr-secret", "keep": "yes" }
                    }
                ]))
            }),
        )
        .route(
            "/admin/realms/demo/clients/cid-1",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(json!({
                    "id": "cid-1",
                    "clientId": "confidential-app",
                    "secret": "top-secret-client-val-1",
                    "credentials": [{ "type": "secret", "value": "nested-secret" }],
                    "description": format!("echoed {auth}")
                }))
            }),
        )
        .route(
            "/admin/realms/demo/roles/viewer",
            get(|| async { Json(json!({ "id": "real-viewer-uuid", "name": "viewer" })) }),
        )
        .route(
            "/admin/realms/demo/users/u1/role-mappings/realm",
            post(|Json(body): Json<Value>| async move { Json(json!({ "assigned": body })) }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let server = build_server(McpConfig {
        url: format!("http://{addr}"),
        auth: AuthMode::Bearer {
            token: Zeroizing::new(secret_token.into()),
        },
        read_only: false,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    // B4 + B3: readyz 503 -> healthy == false, AND echoed token in /admin/seal is redacted!
    let health = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hekatekey_health","arguments":{}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(health["result"]["isError"], false, "{health}");
    let health_text = health["result"]["content"][0]["text"].as_str().unwrap();
    // B5: compact JSON (no pretty-print newlines).
    assert!(
        !health_text.contains('\n'),
        "expected compact JSON: {health_text}"
    );
    assert!(
        !health_text.contains(secret_token),
        "token leaked into health output: {health_text}"
    );
    assert!(health_text.contains("[REDACTED]"), "{health_text}");
    let health_json: Value = serde_json::from_str(health_text).unwrap();
    assert_eq!(health_json["healthy"], false, "{health_json}");

    // M1: list_clients and get_client strip `secret`, `credentials`, and `attributes["client.secret"]`,
    // AND B3 scrubs echoed Bearer token in 200 OK JSON!
    let list_clients = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hekatekey_list_clients","arguments":{"realm":"demo"}}}"#,
        )
        .await
        .unwrap();
    let list_text = list_clients["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        !list_text.contains("top-secret-client-val-1"),
        "{list_text}"
    );
    assert!(!list_text.contains("nested-secret"), "{list_text}");
    assert!(!list_text.contains("attr-secret"), "{list_text}");
    let list_json: Value = serde_json::from_str(list_text).unwrap();
    assert_eq!(list_json[0]["attributes"]["keep"], "yes");

    let get_client = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hekatekey_get_client","arguments":{"realm":"demo","clientUuid":"cid-1"}}}"#,
        )
        .await
        .unwrap();
    let client_text = get_client["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !client_text.contains("top-secret-client-val-1"),
        "{client_text}"
    );
    assert!(!client_text.contains(secret_token), "{client_text}");
    assert!(client_text.contains("[REDACTED]"), "{client_text}");

    // B1: assign_user_realm_roles rejects mismatched `id` against looked-up `name`!
    let mismatch = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hekatekey_assign_user_realm_roles","arguments":{"realm":"demo","userId":"u1","roles":[{"name":"viewer","id":"admin-role-uuid"}]}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(mismatch["error"]["code"], ERR_INVALID_PARAMS, "{mismatch}");
    assert!(
        mismatch["error"]["message"]
            .as_str()
            .unwrap()
            .contains("does not match realm role `viewer`"),
        "{mismatch}"
    );

    // Matching `id` (or omitted `id`) succeeds with the canonical looked-up UUID.
    let matched = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hekatekey_assign_user_realm_roles","arguments":{"realm":"demo","userId":"u1","roles":[{"name":"viewer","id":"real-viewer-uuid"}]}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(matched["result"]["isError"], false, "{matched}");
}

#[tokio::test]
async fn tool_output_cap_rejects_combined_payload_exceeding_4_mib() {
    let chunk = "a".repeat(2_500_000);
    let chunk2 = chunk.clone();
    let app = Router::new()
        .route(
            "/healthz",
            get(move || {
                let c = chunk.clone();
                async move { Json(json!({ "pad": c })) }
            }),
        )
        .route(
            "/readyz",
            get(move || {
                let c = chunk2.clone();
                async move { Json(json!({ "pad": c })) }
            }),
        )
        .route(
            "/admin/seal",
            get(|| async { Json(json!({ "sealed": false })) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let server = build_server(McpConfig {
        url: format!("http://{addr}"),
        auth: AuthMode::None,
        read_only: true,
        allow_insecure_http: false,
        timeout: Duration::from_secs(10),
    })
    .unwrap();

    let resp = server
        .handle_line_value(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hekatekey_health","arguments":{}}}"#,
        )
        .await
        .unwrap();
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let msg = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("byte limit"), "{msg}");
}
