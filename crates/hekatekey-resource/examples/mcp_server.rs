//! A minimal MCP-style server protected by hekatekey tokens.
//!
//! ```sh
//! cargo run -p hekatekey-resource --example mcp_server -- \
//!     --issuer https://id.example.com \
//!     --resource https://mcp.example.com/mcp \
//!     --bind 127.0.0.1:9000
//! ```
//!
//! Register the resource with hekatekey first (`POST /admin/resources`),
//! then get a token for it, e.g. as an agent with DPoP:
//! `grant_type=client_credentials&resource=https://mcp.example.com/mcp`.
//!
//! - `GET /.well-known/oauth-protected-resource/mcp` — RFC 9728 metadata,
//!   what an MCP client reads (from the `resource_metadata` of a 401) to
//!   find the authorization server.
//! - `POST /mcp` — a JSON-RPC-shaped endpoint: `tools/list` needs
//!   `reports:read`, `tools/call` needs `reports:write`. A 401 names the
//!   metadata URL and the scopes; a 403 `insufficient_scope` names every
//!   scope the call needs (the MCP scope step-up).
//!
//! Configuration comes from the command line only.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use hekatekey_resource::axum::metadata_router;
use hekatekey_resource::{DpopMode, ResourceServer, ResourceServerConfig};
use serde_json::{json, Value};

/// The scopes each method needs.
fn scopes_for(method: &str) -> &'static [&'static str] {
    match method {
        "tools/call" => &["reports:write"],
        _ => &["reports:read"],
    }
}

/// `POST /mcp`: authorize per JSON-RPC method, then answer.
async fn mcp(
    State(server): State<Arc<ResourceServer>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    let rpc_method = request["method"].as_str().unwrap_or("").to_string();
    let authenticated = match server
        .authorize(&method, &uri, &headers, scopes_for(&rpc_method))
        .await
    {
        Ok(authenticated) => authenticated,
        Err(rejection) => return rejection.into_response(),
    };
    let token = &authenticated.token;
    let result = match rpc_method.as_str() {
        "tools/list" => json!({ "tools": [{ "name": "summarize_reports" }] }),
        "tools/call" => json!({ "content": [{ "type": "text", "text": "done" }] }),
        _ => json!({ "error": "unknown method" }),
    };
    Json(json!({
        "jsonrpc": "2.0",
        "id": request["id"],
        "result": result,
        // Who is calling: the subject, and — for a delegated token — the
        // agent acting for it right now.
        "caller": {
            "sub": token.sub,
            "actor": token.current_actor().map(|actor| actor.sub.clone()),
            "dpop": authenticated.dpop.is_some(),
        },
    }))
    .into_response()
}

/// The router: metadata plus the protected endpoint.
pub fn app(server: Arc<ResourceServer>) -> Router {
    Router::new()
        .route("/mcp", post(mcp))
        .with_state(server.clone())
        .merge(metadata_router(server))
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(issuer), Some(resource)) = (arg(&args, "--issuer"), arg(&args, "--resource")) else {
        eprintln!(
            "usage: mcp_server --issuer <url> --resource <url> [--bind <addr>] [--require-dpop]"
        );
        std::process::exit(2);
    };
    let bind = arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:9000".to_string());
    let mut config = ResourceServerConfig::new(resource, issuer);
    config.scopes_supported = vec!["reports:read".into(), "reports:write".into()];
    config.resource_name = Some("Example MCP server".into());
    if args.iter().any(|a| a == "--require-dpop") {
        config.dpop = DpopMode::Required;
    }
    let server = Arc::new(ResourceServer::new(config).expect("valid configuration"));
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    println!("listening on {bind}; metadata at {}", server.metadata_url());
    axum::serve(listener, app(server)).await.expect("serve");
}
