//! Official Model Context Protocol (MCP) server for Hekatekey.
//!
//! Speaks line-delimited JSON-RPC 2.0 over stdio and proxies validated,
//! authenticated administrative, identity, federation, PQC, authentication-flow,
//! UMA 2.0, and audit operations to a running Hekatekey server over pure-Rust
//! TLS (`rustls`).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod client;
pub mod error;
pub mod protocol;
pub mod security;
pub mod tools;

use std::fmt;
use std::time::Duration;

use tokio::io::{BufReader, BufWriter};

pub use client::{AdminClient, AuthMode, ClientConfig};
pub use error::McpError;
pub use protocol::McpServer;
pub use tools::{ToolAnnotations, ToolDefinition, ToolRegistry};

/// Top-level configuration for starting the Hekatekey MCP server.
#[derive(Clone)]
pub struct McpConfig {
    pub url: String,
    pub auth: AuthMode,
    pub read_only: bool,
    pub allow_insecure_http: bool,
    pub timeout: Duration,
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConfig")
            .field("url", &self.url)
            .field("auth", &self.auth)
            .field("read_only", &self.read_only)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Build an [`McpServer`] from [`McpConfig`].
pub fn build_server(config: McpConfig) -> Result<McpServer, McpError> {
    let client = AdminClient::new(ClientConfig {
        base_url: config.url,
        auth: config.auth,
        allow_insecure_http: config.allow_insecure_http,
        timeout: config.timeout,
    })?;
    Ok(McpServer::new(client, config.read_only))
}

/// Run the MCP server over process `stdin`/`stdout` until EOF.
///
/// All diagnostic logging must be directed strictly to `stderr`; `stdout` is
/// reserved exclusively for JSON-RPC 2.0 responses.
pub async fn run_stdio(config: McpConfig) -> Result<(), McpError> {
    let server = build_server(config)?;
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = BufWriter::new(tokio::io::stdout());
    server.serve(stdin, stdout).await
}
