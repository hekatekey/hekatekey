//! Error types for the Hekatekey MCP server.

use thiserror::Error;

/// Errors returned by the MCP client, validator, and protocol layers.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid argument `{field}`: {reason}")]
    InvalidArgument { field: String, reason: String },

    #[error("tool `{0}` is disabled in read-only mode")]
    ReadOnlyViolation(String),

    #[error("unknown tool `{0}`")]
    UnknownTool(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("http request failed: {0}")]
    Transport(String),

    #[error("upstream response exceeded the {max_bytes} byte limit")]
    ResponseTooLarge { max_bytes: usize },

    #[error("upstream API returned HTTP {status}: {message}")]
    Api { status: u16, message: String },

    #[error("protocol I/O error: {0}")]
    Io(#[from] std::io::Error),
}
