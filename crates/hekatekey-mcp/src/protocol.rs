//! Model Context Protocol (MCP) JSON-RPC 2.0 server and stdio transport.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::client::AdminClient;
use crate::error::McpError;
use crate::security::{MAX_RPC_LINE_BYTES, MAX_TOOL_OUTPUT_BYTES};
use crate::tools::ToolRegistry;

/// Latest MCP protocol version supported by this server.
pub const PROTOCOL_VERSION_LATEST: &str = "2025-03-26";
/// Previous MCP protocol version also accepted for broad client compatibility.
pub const PROTOCOL_VERSION_COMPAT: &str = "2024-11-05";

/// JSON-RPC 2.0 standard error codes.
pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Stateful MCP JSON-RPC 2.0 server driving a [`ToolRegistry`] and [`AdminClient`].
pub struct McpServer {
    client: AdminClient,
    registry: ToolRegistry,
}

impl McpServer {
    /// Create a new MCP server bound to an [`AdminClient`].
    pub fn new(client: AdminClient, read_only: bool) -> Self {
        Self {
            client,
            registry: ToolRegistry::new(read_only),
        }
    }

    /// Access the underlying tool registry.
    pub fn registry(&self) -> &ToolRegistry {
        &self.registry
    }

    /// Run the line-delimited JSON-RPC 2.0 loop over arbitrary async streams.
    ///
    /// Reads UTF-8 JSON lines up to [`MAX_RPC_LINE_BYTES`] and writes one JSON
    /// line per request that carries an `id`. Notifications produce no output.
    pub async fn serve<R, W>(&self, mut reader: R, mut writer: W) -> Result<(), McpError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut raw_buf = Vec::new();
        loop {
            raw_buf.clear();
            match read_bounded_line(&mut reader, &mut raw_buf, MAX_RPC_LINE_BYTES).await? {
                LineRead::Eof => break,
                LineRead::TooLong => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        format!("JSON-RPC frame exceeds {MAX_RPC_LINE_BYTES} byte limit"),
                    );
                    write_response(&mut writer, &resp).await?;
                    continue;
                }
                LineRead::Line => {}
            }

            let line = match std::str::from_utf8(&raw_buf) {
                Ok(s) => s.trim(),
                Err(_) => {
                    let resp = JsonRpcResponse::err(
                        Value::Null,
                        ERR_PARSE_ERROR,
                        "request line is not valid UTF-8",
                    );
                    write_response(&mut writer, &resp).await?;
                    continue;
                }
            };
            if line.is_empty() {
                continue;
            }

            if let Some(resp) = self.handle_line(line).await {
                write_response(&mut writer, &resp).await?;
            }
        }
        Ok(())
    }

    /// Process a single JSON-RPC line and return `Some(response)` for requests
    /// or `None` for notifications.
    pub async fn handle_line_value(&self, line: &str) -> Option<Value> {
        self.handle_line(line)
            .await
            .and_then(|resp| serde_json::to_value(resp).ok())
    }

    async fn handle_line(&self, line: &str) -> Option<JsonRpcResponse> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(req) => req,
            Err(e) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!("invalid JSON: {e}"),
                ));
            }
        };

        let is_notification = req.id.is_none();
        let id = req.id.unwrap_or(Value::Null);

        if req.jsonrpc.as_deref() != Some("2.0") {
            if is_notification {
                return None;
            }
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                "`jsonrpc` must be `\"2.0\"`",
            ));
        }

        let Some(method) = req.method.as_deref() else {
            if is_notification {
                return None;
            }
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                "missing `method`",
            ));
        };

        match method {
            "notifications/initialized" | "notifications/cancelled" => None,
            "initialize" => {
                if is_notification {
                    return None;
                }
                let requested_version = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(PROTOCOL_VERSION_LATEST);
                let negotiated = match requested_version {
                    PROTOCOL_VERSION_LATEST => PROTOCOL_VERSION_LATEST,
                    PROTOCOL_VERSION_COMPAT => PROTOCOL_VERSION_COMPAT,
                    _ => PROTOCOL_VERSION_LATEST,
                };
                Some(JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "hekatekey-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": if self.registry.is_read_only() {
                            "Connected to Hekatekey in read-only mode. Mutating and destructive tools are disabled."
                        } else {
                            "Connected to Hekatekey Admin & Identity API. All calls execute with the configured administrator credentials."
                        }
                    }),
                ))
            }
            "ping" => {
                if is_notification {
                    return None;
                }
                Some(JsonRpcResponse::ok(id, json!({})))
            }
            "tools/list" => {
                if is_notification {
                    return None;
                }
                let tools = self.registry.list();
                Some(JsonRpcResponse::ok(id, json!({ "tools": tools })))
            }
            "tools/call" => {
                if is_notification {
                    return None;
                }
                Some(self.handle_tool_call(id, req.params).await)
            }
            other => {
                if is_notification {
                    return None;
                }
                Some(JsonRpcResponse::err(
                    id,
                    ERR_METHOD_NOT_FOUND,
                    format!("method not found: `{other}`"),
                ))
            }
        }
    }

    async fn handle_tool_call(&self, id: Value, params: Value) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "missing required `params.name` string",
            );
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        tracing::debug!(tool = %name, "executing MCP tool");
        match self.registry.call(&self.client, name, arguments).await {
            Ok(data) => {
                let raw = serde_json::to_string(&data).unwrap_or_else(|_| data.to_string());
                let text = self.client.redact_text(&raw).await;
                if text.len() > MAX_TOOL_OUTPUT_BYTES {
                    return JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [
                                {
                                    "type": "text",
                                    "text": format!("tool output exceeded the {MAX_TOOL_OUTPUT_BYTES} byte limit")
                                }
                            ],
                            "isError": true
                        }),
                    );
                }
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": text
                            }
                        ],
                        "isError": false
                    }),
                )
            }
            Err(
                e @ (McpError::UnknownTool(_)
                | McpError::ReadOnlyViolation(_)
                | McpError::InvalidArgument { .. }),
            ) => {
                let msg = self.client.redact_text(&e.to_string()).await;
                JsonRpcResponse::err(id, ERR_INVALID_PARAMS, msg)
            }
            Err(e) => {
                let msg = self.client.redact_text(&e.to_string()).await;
                tracing::warn!(tool = %name, error = %msg, "MCP tool execution failed");
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [
                            {
                                "type": "text",
                                "text": msg
                            }
                        ],
                        "isError": true
                    }),
                )
            }
        }
    }
}

enum LineRead {
    Eof,
    Line,
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<LineRead, std::io::Error> {
    let mut overflowed = false;
    let mut saw_any = false;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(if !saw_any {
                LineRead::Eof
            } else if overflowed {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
        saw_any = true;
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !overflowed && out.len().saturating_add(take) <= max_bytes {
                out.extend_from_slice(&buf[..take]);
            } else {
                overflowed = true;
            }
            reader.consume(take);
            return Ok(if overflowed {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
        let len = buf.len();
        if !overflowed && out.len().saturating_add(len) <= max_bytes {
            out.extend_from_slice(buf);
        } else {
            overflowed = true;
        }
        reader.consume(len);
    }
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> Result<(), McpError> {
    let mut line = serde_json::to_vec(resp).map_err(|e| {
        McpError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("serializing JSON-RPC response: {e}"),
        ))
    })?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::client::{AuthMode, ClientConfig};

    use super::*;

    fn test_server(read_only: bool) -> McpServer {
        let client = AdminClient::new(ClientConfig {
            base_url: "http://127.0.0.1:1".into(),
            auth: AuthMode::None,
            allow_insecure_http: false,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        McpServer::new(client, read_only)
    }

    #[tokio::test]
    async fn initialize_ping_notifications_and_error_codes() {
        let server = test_server(false);

        let init = server
            .handle_line_value(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init["result"]["serverInfo"]["name"], "hekatekey-mcp");
        assert!(init["result"]["capabilities"]["tools"].is_object());

        let init_compat = server
            .handle_line_value(
                r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            )
            .await
            .unwrap();
        assert_eq!(init_compat["result"]["protocolVersion"], "2024-11-05");

        // Notifications emit no response.
        assert!(server
            .handle_line_value(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await
            .is_none());

        let ping = server
            .handle_line_value(r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(ping["id"], "p1");
        assert_eq!(ping["result"], json!({}));

        let parse_err = server.handle_line_value("{not valid json").await.unwrap();
        assert_eq!(parse_err["error"]["code"], ERR_PARSE_ERROR);

        let invalid_req = server
            .handle_line_value(r#"{"jsonrpc":"1.0","id":3,"method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(invalid_req["error"]["code"], ERR_INVALID_REQUEST);

        let unknown_method = server
            .handle_line_value(r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#)
            .await
            .unwrap();
        assert_eq!(unknown_method["error"]["code"], ERR_METHOD_NOT_FOUND);

        let unknown_tool = server
            .handle_line_value(
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hekatekey_does_not_exist","arguments":{}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(unknown_tool["error"]["code"], ERR_INVALID_PARAMS);

        let traversal = server
            .handle_line_value(
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"hekatekey_get_realm","arguments":{"realm":"../master"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(traversal["error"]["code"], ERR_INVALID_PARAMS);
    }

    #[tokio::test]
    async fn read_only_blocks_mutating_tool_call() {
        let server = test_server(true);
        let list = server
            .handle_line_value(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert!(tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == true));

        let call = server
            .handle_line_value(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hekatekey_create_realm","arguments":{"realm":"evil"}}}"#,
            )
            .await
            .unwrap();
        assert_eq!(call["error"]["code"], ERR_INVALID_PARAMS);
        assert!(call["error"]["message"]
            .as_str()
            .unwrap()
            .contains("read-only mode"));
    }
}
