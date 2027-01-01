//! Integration tests covering all unified AI Agent, offline PQC/OAuth,
//! discovery, and v0.9.0 Admin REST MCP tools against a local mock server.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use hekatekey_mcp::{AdminClient, AuthMode, ClientConfig, McpServer};

#[derive(Default)]
struct Captured {
    requests: Mutex<Vec<(String, String, Option<Value>)>>,
}

async fn start_mock_server() -> (String, Arc<Captured>) {
    let captured = Arc::new(Captured::default());
    let cap = captured.clone();

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|| async {
                Json(json!({
                    "issuer": "http://127.0.0.1",
                    "id_token_signing_alg_values_supported": ["ML-DSA-65", "ML-DSA-87", "\u{20ac}", "a\u{00e9}", "a\u{00e9}bbbb", "ES256"],
                    "dpop_signing_alg_values_supported": ["ML-DSA-65", "ES256"],
                    "pushed_authorization_request_endpoint": "http://127.0.0.1/oauth/par",
                    "backchannel_authentication_endpoint": "http://127.0.0.1/oauth/bc-authorize"
                }))
            }),
        )
        .route(
            "/realms/{realm}/.well-known/oauth-protected-resource",
            get(|Path(realm): Path<String>| async move {
                Json(json!({
                    "resource": format!("http://127.0.0.1/realms/{realm}"),
                    "authorization_servers": [format!("http://127.0.0.1/realms/{realm}")]
                }))
            }),
        )
        .route(
            "/organizations/current/agents",
            get({
                let cap = cap.clone();
                move || {
                    let cap = cap.clone();
                    async move {
                        cap.requests
                            .lock()
                            .unwrap()
                            .push(("GET".into(), "/organizations/current/agents".into(), None));
                        Json(json!({ "agents": [{ "agentId": "ag-1", "name": "support-bot" }] }))
                    }
                }
            })
            .post({
                let cap = cap.clone();
                move |Json(body): Json<Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "POST".into(),
                            "/organizations/current/agents".into(),
                            Some(body.clone()),
                        ));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "agentId": "ag-new", "name": body["name"] })),
                        )
                    }
                }
            }),
        )
        .route(
            "/organizations/current/agents/{id}/disable",
            post({
                let cap = cap.clone();
                move |Path(id): Path<String>, Json(body): Json<Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "POST".into(),
                            format!("/organizations/current/agents/{id}/disable"),
                            Some(body),
                        ));
                        Json(json!({ "agentId": id, "disabled": true }))
                    }
                }
            }),
        )
        .route(
            "/admin/{realm}/console/whoami",
            get(
                |Path(realm): Path<String>,
                 Query(params): Query<std::collections::HashMap<String, String>>| async move {
                    Json(json!({
                        "realm": realm,
                        "currentRealm": params.get("currentRealm"),
                        "userId": "u-1",
                        "displayName": "ops@example.com",
                        "createRealm": realm == "master"
                    }))
                },
            ),
        )
        .route(
            "/admin/realms/{realm}/default-groups",
            get(|| async { Json(json!([{ "id": "grp-1", "name": "default-members" }])) }),
        )
        .route(
            "/admin/realms/{realm}/default-groups/{gid}",
            put({
                let cap = cap.clone();
                move |Path((realm, gid)): Path<(String, String)>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "PUT".into(),
                            format!("/admin/realms/{realm}/default-groups/{gid}"),
                            None,
                        ));
                        StatusCode::NO_CONTENT
                    }
                }
            })
            .delete({
                let cap = cap.clone();
                move |Path((realm, gid)): Path<(String, String)>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "DELETE".into(),
                            format!("/admin/realms/{realm}/default-groups/{gid}"),
                            None,
                        ));
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/admin/realms/{realm}/testSMTPConnection",
            post(|Json(body): Json<Value>| async move {
                match body.get("host").and_then(Value::as_str) {
                    Some("fail.smtp.test") => {
                        let pwd = body
                            .get("password")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": format!("auth failed with password {pwd}") })),
                        )
                    }
                    Some("fail-stored.smtp.test") => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "upstream reflected stored-secret-731" })),
                    ),
                    _ => (StatusCode::NO_CONTENT, Json(Value::Null)),
                }
            }),
        )
        .route(
            "/admin/realms/{realm}/partialImport",
            post({
                let cap = cap.clone();
                move |Path(realm): Path<String>, Json(body): Json<Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "POST".into(),
                            format!("/admin/realms/{realm}/partialImport"),
                            Some(body.clone()),
                        ));
                        Json(json!({
                            "added": 1,
                            "overwritten": 0,
                            "skipped": 0,
                            "ifResourceExists": body["ifResourceExists"]
                        }))
                    }
                }
            }),
        )
        .route(
            "/admin/realms/{realm}/client-scopes",
            post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({ "id": "scope-1", "name": body["name"], "protocol": body["protocol"] })),
                )
            }),
        )
        .route(
            "/admin/realms/{realm}/client-scopes/{sid}",
            delete({
                let cap = cap.clone();
                move |Path((realm, sid)): Path<(String, String)>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "DELETE".into(),
                            format!("/admin/realms/{realm}/client-scopes/{sid}"),
                            None,
                        ));
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/admin/realms/{realm}/identity-provider/instances/{alias}",
            delete({
                let cap = cap.clone();
                move |Path((realm, alias)): Path<(String, String)>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "DELETE".into(),
                            format!("/admin/realms/{realm}/identity-provider/instances/{alias}"),
                            None,
                        ));
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/admin/realms/{realm}/clients/{cid}/client-secret",
            post(|| async { Json(json!({ "type": "secret", "value": "rotated-secret-1" })) }),
        )
        .route(
            "/admin/realms/{realm}/clients/{cid}/client-secret/rotated",
            delete({
                let cap = cap.clone();
                move |Path((realm, cid)): Path<(String, String)>| {
                    let cap = cap.clone();
                    async move {
                        cap.requests.lock().unwrap().push((
                            "DELETE".into(),
                            format!("/admin/realms/{realm}/clients/{cid}/client-secret/rotated"),
                            None,
                        ));
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), captured)
}

fn build_server(base_url: &str, read_only: bool) -> McpServer {
    let client = AdminClient::new(ClientConfig {
        base_url: base_url.into(),
        auth: AuthMode::Bearer {
            token: Zeroizing::new("wsk_test_admin_token".into()),
        },
        allow_insecure_http: false,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    McpServer::new(client, read_only)
}

async fn call_tool(server: &McpServer, name: &str, arguments: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    });
    server.handle_line_value(&req.to_string()).await.unwrap()
}

fn parsed_result(resp: &Value) -> Value {
    assert_eq!(resp["result"]["isError"], false, "tool failed: {resp}");
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn offline_tools_work_without_network_and_reject_private_jwks() {
    // Unreachable port proves zero network I/O occurs.
    let server = build_server("http://127.0.0.1:1", true);

    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-65","typ":"at+jwt"}"#);
    let p = URL_SAFE_NO_PAD.encode(
        r#"{"sub":"user-1","iss":"https://auth.example.com","scope":"mcp:read","exp":2500000000,"cnf":{"jkt":"abc"},"act":{"sub":"agent-1"}}"#,
    );
    let s = URL_SAFE_NO_PAD.encode(b"sig-bytes");
    let token = format!("DPoP {h}.{p}.{s}");

    let inspected = parsed_result(
        &call_tool(
            &server,
            "hekatekey_inspect_token",
            json!({ "token": token }),
        )
        .await,
    );
    assert_eq!(inspected["post_quantum"], true);
    assert_eq!(inspected["sender_constraint"]["type"], "dpop");
    assert_eq!(inspected["current_actor"]["sub"], "agent-1");

    let thumb = parsed_result(
        &call_tool(
            &server,
            "hekatekey_compute_jwk_thumbprint",
            json!({ "jwk": { "kty": "AKP", "alg": "ML-DSA-65", "pub": "pub-material" } }),
        )
        .await,
    );
    assert_eq!(thumb["post_quantum"], true);
    assert_eq!(thumb["kid"].as_str().unwrap().len(), 43);

    // Every forbidden private member must be rejected as -32602 without leaking value.
    for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed"] {
        let secret = format!("PRIVATE_SECRET_{member}");
        let mut jwk = serde_json::Map::new();
        jwk.insert("kty".into(), json!("EC"));
        jwk.insert("crv".into(), json!("P-256"));
        jwk.insert("x".into(), json!("xval"));
        jwk.insert("y".into(), json!("yval"));
        jwk.insert(member.into(), json!(secret));

        let resp = call_tool(
            &server,
            "hekatekey_compute_jwk_thumbprint",
            json!({ "jwk": jwk }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"], -32602,
            "member `{member}` must fail: {resp}"
        );
        assert!(
            !resp.to_string().contains(&secret),
            "private member value leaked: {resp}"
        );
    }
}

#[tokio::test]
async fn unified_agent_discovery_and_v090_admin_tools_end_to_end() {
    let (base_url, captured) = start_mock_server().await;
    let server = build_server(&base_url, false);

    // 1. Discovery audit (root OIDC + realm RFC 9728 protected-resource)
    let disc = parsed_result(&call_tool(&server, "hekatekey_check_discovery", json!({})).await);
    assert_eq!(disc["post_quantum_algs"], json!(["ML-DSA-65", "ML-DSA-87"]));
    assert_eq!(disc["par_endpoint"], "http://127.0.0.1/oauth/par");

    let prm = parsed_result(
        &call_tool(
            &server,
            "hekatekey_check_discovery",
            json!({ "realm": "acme", "kind": "protected-resource" }),
        )
        .await,
    );
    assert_eq!(
        prm["authorization_servers"],
        json!(["http://127.0.0.1/realms/acme"])
    );

    // 2. Agents: list, register (reject private JWKS before network), disable
    let agents = parsed_result(&call_tool(&server, "hekatekey_list_agents", json!({})).await);
    assert_eq!(agents["agents"][0]["agentId"], "ag-1");

    let before_count = captured.requests.lock().unwrap().len();
    let bad_reg = call_tool(
        &server,
        "hekatekey_register_agent",
        json!({
            "name": "bad-agent",
            "jwks": { "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "abc", "d": "LEAKED_PRIV" }] }
        }),
    )
    .await;
    assert_eq!(bad_reg["error"]["code"], -32602);
    assert!(!bad_reg.to_string().contains("LEAKED_PRIV"));

    // Nested private key inside an unknown object or array must also be rejected before network I/O.
    for (nested_jwks, sentinel) in [
        (
            json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "abc",
                    "nested": { "priv": "NESTED_OBJ_SECRET" }
                }]
            }),
            "NESTED_OBJ_SECRET",
        ),
        (
            json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "abc",
                    "items": [[{ "seed": "NESTED_ARR_SECRET" }]]
                }]
            }),
            "NESTED_ARR_SECRET",
        ),
    ] {
        let resp = call_tool(
            &server,
            "hekatekey_register_agent",
            json!({ "name": "nested-bad", "jwks": nested_jwks }),
        )
        .await;
        assert_eq!(resp["error"]["code"], -32602, "{resp}");
        assert!(!resp.to_string().contains(sentinel), "{resp}");
    }

    assert_eq!(
        captured.requests.lock().unwrap().len(),
        before_count,
        "private JWK must be rejected before making any HTTP call"
    );

    let good_reg = parsed_result(
        &call_tool(
            &server,
            "hekatekey_register_agent",
            json!({
                "name": "billing-agent",
                "scopes": ["orders:read"],
                "resources": ["https://mcp.example.com"],
                "mayActFor": "sponsor",
                "jwks": { "keys": [{ "kty": "AKP", "alg": "ML-DSA-65", "pub": "pub-123" }] }
            }),
        )
        .await,
    );
    assert_eq!(good_reg["agentId"], "ag-new");

    let disabled = parsed_result(
        &call_tool(
            &server,
            "hekatekey_disable_agent",
            json!({ "agentId": "ag-new", "reason": "incident containment" }),
        )
        .await,
    );
    assert_eq!(disabled["disabled"], true);

    // 3. whoAmI
    let who = parsed_result(
        &call_tool(
            &server,
            "hekatekey_whoami",
            json!({ "realm": "master", "currentRealm": "acme" }),
        )
        .await,
    );
    assert_eq!(who["realm"], "master");
    assert_eq!(who["currentRealm"], "acme");
    assert_eq!(who["createRealm"], true);

    // 4. Default groups
    let def_groups = parsed_result(
        &call_tool(
            &server,
            "hekatekey_list_default_groups",
            json!({ "realm": "acme" }),
        )
        .await,
    );
    assert_eq!(def_groups[0]["id"], "grp-1");

    let _ = parsed_result(
        &call_tool(
            &server,
            "hekatekey_add_default_group",
            json!({ "realm": "acme", "groupId": "grp-1" }),
        )
        .await,
    );
    let _ = parsed_result(
        &call_tool(
            &server,
            "hekatekey_remove_default_group",
            json!({ "realm": "acme", "groupId": "grp-1" }),
        )
        .await,
    );

    // 5. SMTP test connection (success does not echo password; error scrubs password!)
    let smtp_secret = "smtp-super-secret-999";
    let smtp_ok = parsed_result(
        &call_tool(
            &server,
            "hekatekey_test_smtp_connection",
            json!({
                "realm": "acme",
                "host": "smtp.example.test",
                "port": "587",
                "from": "noreply@example.test",
                "auth": true,
                "user": "mailer",
                "password": smtp_secret
            }),
        )
        .await,
    );
    assert_eq!(smtp_ok["ok"], true);
    assert!(!smtp_ok.to_string().contains(smtp_secret));

    let smtp_err = call_tool(
        &server,
        "hekatekey_test_smtp_connection",
        json!({
            "realm": "acme",
            "host": "fail.smtp.test",
            "from": "noreply@example.test",
            "auth": true,
            "user": "mailer",
            "password": smtp_secret
        }),
    )
    .await;
    assert_eq!(smtp_err["result"]["isError"], true);
    assert!(
        !smtp_err.to_string().contains(smtp_secret),
        "SMTP password must never appear in error: {smtp_err}"
    );
    assert!(smtp_err.to_string().contains("HTTP 500"), "{smtp_err}");

    // Even when `password` is omitted (testing a realm's stored SMTP password),
    // raw upstream error bodies must never be reflected back.
    let smtp_stored_err = call_tool(
        &server,
        "hekatekey_test_smtp_connection",
        json!({
            "realm": "acme",
            "host": "fail-stored.smtp.test",
            "from": "noreply@example.test"
        }),
    )
    .await;
    assert_eq!(smtp_stored_err["result"]["isError"], true);
    assert!(
        !smtp_stored_err.to_string().contains("stored-secret-731"),
        "stored SMTP password must never be reflected: {smtp_stored_err}"
    );
    assert!(
        smtp_stored_err.to_string().contains("HTTP 500"),
        "{smtp_stored_err}"
    );

    // 6. Partial import
    let pi = parsed_result(
        &call_tool(
            &server,
            "hekatekey_partial_import",
            json!({
                "realm": "acme",
                "ifResourceExists": "SKIP",
                "representation": { "roles": { "realm": [{ "name": "reader" }] } }
            }),
        )
        .await,
    );
    assert_eq!(pi["ifResourceExists"], "SKIP");

    // 7. Client scopes create & delete
    let scope = parsed_result(
        &call_tool(
            &server,
            "hekatekey_create_client_scope",
            json!({ "realm": "acme", "name": "saml-attrs", "protocol": "saml" }),
        )
        .await,
    );
    assert_eq!(scope["protocol"], "saml");
    let _ = parsed_result(
        &call_tool(
            &server,
            "hekatekey_delete_client_scope",
            json!({ "realm": "acme", "scopeId": "scope-1" }),
        )
        .await,
    );

    // 8. Delete IdP
    let _ = parsed_result(
        &call_tool(
            &server,
            "hekatekey_delete_identity_provider",
            json!({ "realm": "acme", "alias": "okta-idp" }),
        )
        .await,
    );

    // 9. Rotate client secret + drop rotated grace secret
    let rotated = parsed_result(
        &call_tool(
            &server,
            "hekatekey_rotate_client_secret",
            json!({ "realm": "acme", "clientUuid": "cid-1" }),
        )
        .await,
    );
    assert_eq!(rotated["value"], "rotated-secret-1");

    let _ = parsed_result(
        &call_tool(
            &server,
            "hekatekey_rotate_client_secret",
            json!({ "realm": "acme", "clientUuid": "cid-1", "invalidateRotatedOnly": true }),
        )
        .await,
    );
}

#[tokio::test]
async fn read_only_and_path_traversal_guards_cover_all_new_tools() {
    let ro = build_server("http://127.0.0.1:1", true);

    for (name, args) in [
        (
            "hekatekey_register_agent",
            json!({ "name": "a", "jwks": { "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "abc" }] } }),
        ),
        (
            "hekatekey_disable_agent",
            json!({ "agentId": "ag-1", "reason": "test" }),
        ),
        (
            "hekatekey_add_default_group",
            json!({ "realm": "acme", "groupId": "g1" }),
        ),
        (
            "hekatekey_remove_default_group",
            json!({ "realm": "acme", "groupId": "g1" }),
        ),
        (
            "hekatekey_test_smtp_connection",
            json!({ "realm": "acme", "host": "smtp.test", "from": "a@b.test" }),
        ),
        (
            "hekatekey_partial_import",
            json!({ "realm": "acme", "representation": {} }),
        ),
        (
            "hekatekey_create_client_scope",
            json!({ "realm": "acme", "name": "s1" }),
        ),
        (
            "hekatekey_delete_client_scope",
            json!({ "realm": "acme", "scopeId": "s1" }),
        ),
        (
            "hekatekey_delete_identity_provider",
            json!({ "realm": "acme", "alias": "okta" }),
        ),
        (
            "hekatekey_rotate_client_secret",
            json!({ "realm": "acme", "clientUuid": "c1" }),
        ),
    ] {
        let resp = call_tool(&ro, name, args).await;
        assert_eq!(
            resp["error"]["code"], -32602,
            "{name} must be blocked in read-only: {resp}"
        );
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap()
                .contains("read-only mode"),
            "{name} error should mention read-only mode: {resp}"
        );
    }

    // Path traversal on every new parameterized route.
    let rw = build_server("http://127.0.0.1:1", false);
    for (name, args) in [
        ("hekatekey_check_discovery", json!({ "realm": "../master" })),
        ("hekatekey_whoami", json!({ "realm": "a/b" })),
        (
            "hekatekey_disable_agent",
            json!({ "agentId": "../other", "reason": "r" }),
        ),
        (
            "hekatekey_list_default_groups",
            json!({ "realm": "acme%2fmaster" }),
        ),
        (
            "hekatekey_add_default_group",
            json!({ "realm": "acme", "groupId": "../x" }),
        ),
        (
            "hekatekey_remove_default_group",
            json!({ "realm": "acme", "groupId": "g?x=1" }),
        ),
        (
            "hekatekey_delete_client_scope",
            json!({ "realm": "acme", "scopeId": "s#frag" }),
        ),
        (
            "hekatekey_delete_identity_provider",
            json!({ "realm": "acme", "alias": "a/b" }),
        ),
        (
            "hekatekey_rotate_client_secret",
            json!({ "realm": "acme", "clientUuid": "c\0d" }),
        ),
    ] {
        let resp = call_tool(&rw, name, args).await;
        assert_eq!(
            resp["error"]["code"], -32602,
            "{name} must reject traversal: {resp}"
        );
    }
}
