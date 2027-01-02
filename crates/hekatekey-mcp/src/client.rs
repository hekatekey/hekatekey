//! Hexagonal HTTP client adapter for the Hekatekey Admin and OIDC APIs.

use std::fmt;
use std::time::{Duration, Instant};

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{Method, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::McpError;
use crate::security::{
    redact_secrets, validate_base_url, validate_path_segment, MAX_RESPONSE_BYTES,
};

const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(30);
const TOKEN_MIN_TTL: Duration = Duration::from_secs(10);
const TOKEN_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_ERROR_BODY_CHARS: usize = 2_048;

/// Authentication strategy for calls from the MCP server to Hekatekey.
#[derive(Clone)]
pub enum AuthMode {
    /// No credentials attached (suitable only for public discovery/health probes).
    None,
    /// Static Bearer token (`HEKATEKEY_TOKEN` — API key `wsk_...` or admin JWT).
    Bearer { token: Zeroizing<String> },
    /// OAuth 2.0 `client_credentials` grant with automatic caching and refresh.
    ClientCredentials {
        client_id: String,
        client_secret: Zeroizing<String>,
        auth_realm: String,
    },
}

impl fmt::Debug for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("AuthMode::None"),
            Self::Bearer { .. } => f
                .debug_struct("AuthMode::Bearer")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::ClientCredentials {
                client_id,
                auth_realm,
                ..
            } => f
                .debug_struct("AuthMode::ClientCredentials")
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .field("auth_realm", auth_realm)
                .finish(),
        }
    }
}

/// Configuration for [`AdminClient`].
#[derive(Clone)]
pub struct ClientConfig {
    pub base_url: String,
    pub auth: AuthMode,
    pub allow_insecure_http: bool,
    pub timeout: Duration,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("timeout", &self.timeout)
            .finish()
    }
}

struct CachedToken {
    access_token: Zeroizing<String>,
    refresh_at: Instant,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

/// Result of a single non-fatal probe request (used by `hekatekey_health`).
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub status: u16,
    pub body: Option<Value>,
}

/// Hardened HTTP client speaking to a Hekatekey instance.
pub struct AdminClient {
    base_url: String,
    auth: AuthMode,
    http: reqwest::Client,
    token_cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminClient")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl AdminClient {
    /// Build a validated, redirect-disabled, pure-rustls HTTP client.
    pub fn new(config: ClientConfig) -> Result<Self, McpError> {
        let base_url = validate_base_url(&config.base_url, config.allow_insecure_http)?;
        if let AuthMode::ClientCredentials {
            client_id,
            client_secret,
            auth_realm,
        } = &config.auth
        {
            if client_id.trim().is_empty() {
                return Err(McpError::Config("client_id must not be empty".into()));
            }
            if client_secret.is_empty() {
                return Err(McpError::Config("client_secret must not be empty".into()));
            }
            let _ = validate_path_segment("auth_realm", auth_realm)?;
        }
        if let AuthMode::Bearer { token } = &config.auth {
            if token.trim().is_empty() {
                return Err(McpError::Config("bearer token must not be empty".into()));
            }
        }

        // Ensure the AWS-LC rustls provider (TLS 1.3 + X25519MLKEM768) is
        // installed even when `hekatekey-mcp` is embedded as a library.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let timeout = config
            .timeout
            .clamp(Duration::from_secs(1), Duration::from_secs(300));
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .user_agent(concat!("hekatekey-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| McpError::Config(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            base_url,
            auth: config.auth,
            http,
            token_cache: Mutex::new(None),
        })
    }

    /// Return the normalized server base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Perform an authenticated `GET` returning parsed JSON.
    pub async fn get_json(&self, path: &str, query: &[(&str, String)]) -> Result<Value, McpError> {
        self.request_json(Method::GET, path, query, None, true)
            .await
    }

    /// Perform an unauthenticated `GET` returning parsed JSON (for public
    /// discovery endpoints).
    pub async fn get_public_json(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, McpError> {
        self.request_json(Method::GET, path, query, None, false)
            .await
    }

    /// Perform an authenticated `POST` returning parsed JSON or creation metadata.
    pub async fn post_json(
        &self,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value, McpError> {
        self.request_json(Method::POST, path, query, body, true)
            .await
    }

    /// Perform an authenticated `PUT` returning parsed JSON or status metadata.
    pub async fn put_json(
        &self,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Value, McpError> {
        self.request_json(Method::PUT, path, query, body, true)
            .await
    }

    /// Perform an authenticated `DELETE` returning parsed JSON or status metadata.
    pub async fn delete_json(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, McpError> {
        self.request_json(Method::DELETE, path, query, None, true)
            .await
    }

    /// Perform an authenticated `DELETE` with a JSON request body (used by
    /// Keycloak role-mapping removal endpoints).
    pub async fn delete_json_with_body(
        &self,
        path: &str,
        query: &[(&str, String)],
        body: Value,
    ) -> Result<Value, McpError> {
        self.request_json(Method::DELETE, path, query, Some(body), true)
            .await
    }

    /// Execute a lightweight `GET` probe (e.g., `/healthz`, `/readyz`, `/admin/seal`),
    /// returning status and optional JSON body even on non-2xx responses.
    pub async fn probe(&self, path: &str, authenticated: bool) -> Result<ProbeOutcome, McpError> {
        let url = self.join_url(path);
        let mut req = self.http.get(&url);
        if authenticated {
            if let Some(token) = self.resolve_bearer_token().await? {
                req = req.header(AUTHORIZATION, format!("Bearer {}", token.as_str()));
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| McpError::Transport(self.redact_sync(&e.to_string())))?;
        let status = resp.status().as_u16();
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;
        let body = if bytes.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(&bytes).ok()
        };
        Ok(ProbeOutcome { status, body })
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<Value, McpError> {
        let url = self.join_url(path);
        let can_refresh = authenticated && matches!(self.auth, AuthMode::ClientCredentials { .. });

        let mut attempt = 0u8;
        loop {
            attempt += 1;
            let mut req = self.http.request(method.clone(), &url);
            if !query.is_empty() {
                req = req.query(query);
            }
            let active_token = if authenticated {
                self.resolve_bearer_token().await?
            } else {
                None
            };
            if let Some(ref token) = active_token {
                req = req.header(AUTHORIZATION, format!("Bearer {}", token.as_str()));
            }
            if let Some(ref payload) = body {
                req = req.header(CONTENT_TYPE, "application/json").json(payload);
            }

            let resp = req.send().await.map_err(|e| {
                McpError::Transport(
                    self.redact_with(&e.to_string(), active_token.as_deref().map(String::as_str)),
                )
            })?;

            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && can_refresh && attempt == 1 {
                self.invalidate_cached_token().await;
                continue;
            }

            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;

            if status.is_redirection() {
                return Err(McpError::Transport(format!(
                    "refused unexpected HTTP {status} redirect from server"
                )));
            }

            if !status.is_success() {
                let raw_msg = extract_error_message(&bytes);
                let scrubbed =
                    self.redact_with(&raw_msg, active_token.as_deref().map(String::as_str));
                return Err(McpError::Api {
                    status: status.as_u16(),
                    message: scrubbed,
                });
            }

            if bytes.is_empty() {
                let created_id = location
                    .as_deref()
                    .and_then(|loc| loc.trim_end_matches('/').rsplit('/').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let mut map = serde_json::Map::new();
                map.insert("ok".into(), Value::Bool(true));
                map.insert("status".into(), json!(status.as_u16()));
                if let Some(loc) = location {
                    map.insert("location".into(), Value::String(loc));
                }
                if let Some(id) = created_id {
                    map.insert("id".into(), Value::String(id));
                }
                return Ok(Value::Object(map));
            }

            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => return Ok(value),
                Err(_) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let scrubbed =
                        self.redact_with(text.trim(), active_token.as_deref().map(String::as_str));
                    return Ok(json!({
                        "status": status.as_u16(),
                        "text": scrubbed
                    }));
                }
            }
        }
    }

    async fn resolve_bearer_token(&self) -> Result<Option<Zeroizing<String>>, McpError> {
        match &self.auth {
            AuthMode::None => Ok(None),
            AuthMode::Bearer { token } => Ok(Some(token.clone())),
            AuthMode::ClientCredentials {
                client_id,
                client_secret,
                auth_realm,
            } => {
                let mut guard = self.token_cache.lock().await;
                if let Some(cached) = guard.as_ref() {
                    if Instant::now() < cached.refresh_at {
                        return Ok(Some(cached.access_token.clone()));
                    }
                }
                let encoded_realm = validate_path_segment("auth_realm", auth_realm)?;
                let token_url = format!(
                    "{}/realms/{encoded_realm}/protocol/openid-connect/token",
                    self.base_url
                );
                let resp = self
                    .http
                    .post(&token_url)
                    .form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", client_id.as_str()),
                        ("client_secret", client_secret.as_str()),
                    ])
                    .send()
                    .await
                    .map_err(|e| McpError::Auth(self.redact_sync(&e.to_string())))?;

                let status = resp.status();
                if status.is_redirection() {
                    return Err(McpError::Auth(format!(
                        "token endpoint returned unexpected HTTP {status} redirect"
                    )));
                }
                let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;
                if !status.is_success() {
                    let msg = self.redact_sync(&extract_error_message(&bytes));
                    return Err(McpError::Auth(format!(
                        "token endpoint returned HTTP {}: {msg}",
                        status.as_u16()
                    )));
                }

                let parsed: TokenEndpointResponse = serde_json::from_slice(&bytes)
                    .map_err(|_| McpError::Auth("token endpoint returned invalid JSON".into()))?;
                if parsed.access_token.is_empty() {
                    return Err(McpError::Auth(
                        "token endpoint returned an empty access_token".into(),
                    ));
                }

                let ttl = Duration::from_secs(parsed.expires_in)
                    .saturating_sub(TOKEN_REFRESH_MARGIN)
                    .clamp(TOKEN_MIN_TTL, TOKEN_MAX_TTL);
                let token = Zeroizing::new(parsed.access_token);
                *guard = Some(CachedToken {
                    access_token: token.clone(),
                    refresh_at: Instant::now() + ttl,
                });
                Ok(Some(token))
            }
        }
    }

    async fn invalidate_cached_token(&self) {
        let mut guard = self.token_cache.lock().await;
        *guard = None;
    }

    fn join_url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }

    /// Scrub all known credentials (configured Bearer token, OAuth2 client
    /// secret, and any currently cached access token) from `input`.
    pub async fn redact_text(&self, input: &str) -> String {
        let cached = self
            .token_cache
            .lock()
            .await
            .as_ref()
            .map(|entry| entry.access_token.clone());
        self.redact_with(input, cached.as_deref().map(String::as_str))
    }

    fn redact_sync(&self, message: &str) -> String {
        self.redact_with(message, None)
    }

    fn redact_with(&self, message: &str, active_token: Option<&str>) -> String {
        let mut secrets: Vec<&str> = Vec::new();
        match &self.auth {
            AuthMode::None => {}
            AuthMode::Bearer { token } => secrets.push(token.as_str()),
            AuthMode::ClientCredentials { client_secret, .. } => {
                secrets.push(client_secret.as_str())
            }
        }
        if let Some(tok) = active_token {
            secrets.push(tok);
        }
        redact_secrets(message, &secrets)
    }
}

async fn read_bounded_bytes(mut resp: Response, max_bytes: usize) -> Result<Vec<u8>, McpError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(McpError::ResponseTooLarge { max_bytes });
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| McpError::Transport(format!("reading response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpError::ResponseTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn extract_error_message(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "empty error response".into();
    }
    if let Ok(json) = serde_json::from_slice::<Value>(bytes) {
        if let Some(msg) = json
            .get("errorMessage")
            .or_else(|| json.get("error_description"))
            .or_else(|| json.get("error"))
            .or_else(|| json.get("message"))
            .and_then(Value::as_str)
        {
            return truncate_chars(msg, MAX_ERROR_BODY_CHARS);
        }
        return truncate_chars(&json.to_string(), MAX_ERROR_BODY_CHARS);
    }
    let text = String::from_utf8_lossy(bytes);
    truncate_chars(text.trim(), MAX_ERROR_BODY_CHARS)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets() {
        let cfg = ClientConfig {
            base_url: "https://auth.example.com".into(),
            auth: AuthMode::Bearer {
                token: Zeroizing::new("wsk_super_secret_token".into()),
            },
            allow_insecure_http: false,
            timeout: Duration::from_secs(10),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("wsk_super_secret_token"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");

        let cc_cfg = ClientConfig {
            base_url: "https://auth.example.com".into(),
            auth: AuthMode::ClientCredentials {
                client_id: "admin-cli".into(),
                client_secret: Zeroizing::new("top-secret-client-pw".into()),
                auth_realm: "master".into(),
            },
            allow_insecure_http: false,
            timeout: Duration::from_secs(10),
        };
        let cc_dbg = format!("{cc_cfg:?}");
        assert!(!cc_dbg.contains("top-secret-client-pw"), "{cc_dbg}");
        assert!(cc_dbg.contains("[REDACTED]"), "{cc_dbg}");
    }
}
