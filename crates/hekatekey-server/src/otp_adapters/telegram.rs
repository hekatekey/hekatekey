//! Official Telegram OTP adapter for [`OtpSender`].
//!
//! Supports both first-party Telegram APIs over pure `rustls` via
//! [`crate::outbound::Outbound`] with SSRF protection and
//! `redirect::Policy::none()`:
//!
//! - [`TelegramMode::Gateway`] (default): official **Telegram Gateway API**
//!   (`POST https://gatewayapi.telegram.org/sendVerificationMessage`), delivering
//!   verification codes directly by E.164 phone number without requiring a
//!   `chat_id` or prior `/start`.
//! - [`TelegramMode::Bot`] (optional): official **Telegram Bot API**
//!   (`POST https://api.telegram.org/bot<token>/sendMessage`), delivering to a
//!   numeric `chat_id`.
//!
//! Both modes enforce HTTP 2xx **and** `{"ok": true}` in the JSON response body,
//! and strictly redact tokens, URLs, OTP codes, and API response bodies from
//! all errors and logs.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::{
    format_otp_message, normalize_e164, redact_recipient, OtpChannel, OtpDelivery, OtpSender,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::outbound::Outbound;

/// Default Telegram Gateway API base URL.
pub const DEFAULT_TELEGRAM_GATEWAY_API_BASE: &str = "https://gatewayapi.telegram.org";

/// Default Telegram Bot API base URL.
pub const DEFAULT_TELEGRAM_BOT_API_BASE: &str = "https://api.telegram.org";

/// Default HTTP request timeout for Telegram API calls.
pub const DEFAULT_TELEGRAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum TTL accepted by the Telegram Gateway API (`30` seconds).
pub const TELEGRAM_GATEWAY_MIN_TTL: u64 = 30;

/// Maximum TTL accepted by the Telegram Gateway API (`3600` seconds).
pub const TELEGRAM_GATEWAY_MAX_TTL: u64 = 3600;

/// Maximum response body bytes read when checking Telegram's `{"ok": true}` envelope.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Which official Telegram API to use for OTP delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TelegramMode {
    /// Official Telegram Gateway API (`sendVerificationMessage` by E.164 phone number).
    #[default]
    Gateway,
    /// Official Telegram Bot API (`sendMessage` by numeric `chat_id`).
    Bot,
}

impl TelegramMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TelegramMode::Gateway => "gateway",
            TelegramMode::Bot => "bot",
        }
    }
}

impl fmt::Display for TelegramMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TelegramMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gateway" => Ok(TelegramMode::Gateway),
            "bot" => Ok(TelegramMode::Bot),
            other => Err(format!(
                "invalid Telegram mode `{other}`: expected `gateway` or `bot`"
            )),
        }
    }
}

/// Configuration for [`TelegramOtpAdapter`].
#[derive(Clone)]
pub struct TelegramConfig {
    /// Official Telegram API mode (`Gateway` default, or `Bot`).
    pub mode: TelegramMode,
    /// Telegram Gateway API access token or Bot API token.
    pub token: Zeroizing<String>,
    /// Optional API base URL override (defaults to
    /// `https://gatewayapi.telegram.org` for `Gateway` or
    /// `https://api.telegram.org` for `Bot`).
    pub api_base_url: Option<String>,
    /// Per-request HTTP timeout (defaults to 10 seconds).
    pub timeout: Duration,
}

impl fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramConfig")
            .field("mode", &self.mode)
            .field("token", &"[REDACTED]")
            .field("api_base_url", &self.api_base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Outbound [`OtpSender`] delivering [`OtpChannel::Telegram`] codes via the
/// official Telegram Gateway API or Telegram Bot API.
pub struct TelegramOtpAdapter {
    mode: TelegramMode,
    token: Zeroizing<String>,
    /// Sanitized base URL without any embedded token (safe for `Debug`).
    api_base_url: String,
    allow_loopback_http: bool,
    timeout: Duration,
    outbound: Arc<Outbound>,
}

impl fmt::Debug for TelegramOtpAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramOtpAdapter")
            .field("mode", &self.mode)
            .field("token", &"[REDACTED]")
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

#[derive(Serialize)]
struct GatewayVerificationRequest<'a> {
    phone_number: &'a str,
    code: &'a str,
    ttl: u64,
}

#[derive(Serialize)]
struct BotSendMessageRequest<'a> {
    chat_id: i64,
    text: &'a str,
}

#[derive(Deserialize)]
struct TelegramApiEnvelope {
    ok: bool,
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn validate_token(raw: &str, mode: TelegramMode) -> Result<Zeroizing<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Telegram token must not be empty".to_string());
    }
    if mode == TelegramMode::Bot
        && trimmed.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'@')
        })
    {
        return Err("Telegram Bot token contains invalid URL characters".to_string());
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

impl TelegramOtpAdapter {
    /// Validate configuration and build a new [`TelegramOtpAdapter`].
    pub fn new(config: TelegramConfig, outbound: Arc<Outbound>) -> Result<Self, String> {
        let token = validate_token(&config.token, config.mode)?;
        let default_base = match config.mode {
            TelegramMode::Gateway => DEFAULT_TELEGRAM_GATEWAY_API_BASE,
            TelegramMode::Bot => DEFAULT_TELEGRAM_BOT_API_BASE,
        };
        let base_raw = config
            .api_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_base);

        let parsed_base =
            url::Url::parse(base_raw).map_err(|e| format!("invalid Telegram api_base_url: {e}"))?;
        if !parsed_base.username().is_empty()
            || parsed_base.password().is_some()
            || parsed_base.query().is_some()
            || parsed_base.fragment().is_some()
        {
            return Err(
                "Telegram api_base_url must not contain credentials, query, or fragment"
                    .to_string(),
            );
        }
        let allow_loopback_http = match parsed_base.scheme() {
            "https" => {
                outbound
                    .check_registration_url(base_raw)
                    .map_err(|e| format!("Telegram api_base_url rejected: {e}"))?;
                false
            }
            "http" if is_loopback_host(&parsed_base) => true,
            _ => {
                return Err(
                    "Telegram api_base_url must use https:// (http:// is allowed only for loopback)"
                        .to_string(),
                );
            }
        };

        let api_base_url = parsed_base.as_str().trim_end_matches('/').to_string();
        // Verify the endpoint URL shape eagerly without exposing the token.
        let endpoint_check = match config.mode {
            TelegramMode::Gateway => format!("{api_base_url}/sendVerificationMessage"),
            TelegramMode::Bot => format!("{api_base_url}/botREDACTED/sendMessage"),
        };
        url::Url::parse(&endpoint_check)
            .map_err(|_| "invalid Telegram endpoint URL".to_string())?;

        let timeout = if config.timeout.is_zero() {
            DEFAULT_TELEGRAM_TIMEOUT
        } else {
            config.timeout
        };

        Ok(Self {
            mode: config.mode,
            token,
            api_base_url,
            allow_loopback_http,
            timeout,
            outbound,
        })
    }

    fn build_request_url(&self) -> Result<Zeroizing<String>, Error> {
        let raw = match self.mode {
            TelegramMode::Gateway => format!("{}/sendVerificationMessage", self.api_base_url),
            TelegramMode::Bot => {
                format!(
                    "{}/bot{}/sendMessage",
                    self.api_base_url,
                    self.token.as_str()
                )
            }
        };
        Ok(Zeroizing::new(raw))
    }
}

async fn read_bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    if let Some(len) = response.content_length() {
        if len as usize > MAX_RESPONSE_BYTES {
            return Err(Error::Internal(
                "Telegram OTP API response exceeded size limit".to_string(),
            ));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Error::Internal("reading Telegram OTP API response failed".to_string()))?
    {
        if out.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(Error::Internal(
                "Telegram OTP API response exceeded size limit".to_string(),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[async_trait]
impl OtpSender for TelegramOtpAdapter {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        if delivery.channel != OtpChannel::Telegram {
            return Err(Error::bad_request(format!(
                "Telegram OTP adapter does not support channel `{}`",
                delivery.channel
            )));
        }

        let (redacted_to, body, use_bearer) = match self.mode {
            TelegramMode::Gateway => {
                let phone = normalize_e164(&delivery.recipient)?;
                let ttl = delivery
                    .ttl_seconds
                    .clamp(TELEGRAM_GATEWAY_MIN_TTL, TELEGRAM_GATEWAY_MAX_TTL);
                let payload = GatewayVerificationRequest {
                    phone_number: &phone,
                    code: &delivery.code,
                    ttl,
                };
                let bytes = serde_json::to_vec(&payload).map_err(|_| {
                    Error::Internal("serializing Telegram Gateway OTP payload".to_string())
                })?;
                (redact_recipient(OtpChannel::Telegram, &phone), bytes, true)
            }
            TelegramMode::Bot => {
                let chat_id: i64 = delivery.recipient.trim().parse().map_err(|_| {
                    Error::bad_request("Telegram Bot mode requires a numeric chat_id recipient")
                })?;
                let text = format_otp_message(delivery);
                let payload = BotSendMessageRequest {
                    chat_id,
                    text: &text,
                };
                let bytes = serde_json::to_vec(&payload).map_err(|_| {
                    Error::Internal("serializing Telegram Bot OTP payload".to_string())
                })?;
                (
                    redact_recipient(OtpChannel::Telegram, &delivery.recipient),
                    bytes,
                    false,
                )
            }
        };

        let request_url = self.build_request_url()?;
        let response = if self.allow_loopback_http {
            let parsed = url::Url::parse(request_url.as_str())
                .map_err(|_| Error::Internal("building Telegram OTP request URL".to_string()))?;
            let mut req = self
                .outbound
                .operator_request(Method::POST, parsed)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .timeout(self.timeout)
                .body(body);
            if use_bearer {
                req = req.bearer_auth(self.token.as_str());
            }
            req.send().await.map_err(|_| {
                // Never log the underlying reqwest error: in Bot mode its URL
                // contains the bot token.
                tracing::warn!(
                    mode = %self.mode,
                    to = %redacted_to,
                    "Telegram OTP transport error"
                );
                Error::Internal("Telegram OTP delivery request failed".to_string())
            })?
        } else {
            let token = self.token.as_str();
            let timeout = self.timeout;
            self.outbound
                .send(Method::POST, request_url.as_str(), |req| {
                    let req = req
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .timeout(timeout)
                        .body(body);
                    if use_bearer {
                        req.bearer_auth(token)
                    } else {
                        req
                    }
                })
                .await
                .map_err(|_| {
                    // Never log the underlying error: in Bot mode the URL
                    // carries the bot token.
                    tracing::warn!(
                        mode = %self.mode,
                        to = %redacted_to,
                        "Telegram OTP outbound check or transport error"
                    );
                    Error::Internal("Telegram OTP delivery request failed".to_string())
                })?
        };

        let status = response.status();
        if !status.is_success() {
            tracing::warn!(
                mode = %self.mode,
                to = %redacted_to,
                status = status.as_u16(),
                "Telegram OTP API rejected request"
            );
            return Err(Error::Internal(format!(
                "Telegram OTP delivery failed with HTTP {}",
                status.as_u16()
            )));
        }

        // Telegram APIs can return HTTP 200 with `{"ok": false, ...}`; fail
        // closed unless the JSON envelope explicitly confirms `"ok": true`.
        let raw_body = read_bounded_body(response).await?;
        let envelope: TelegramApiEnvelope = serde_json::from_slice(&raw_body).map_err(|_| {
            tracing::warn!(
                mode = %self.mode,
                to = %redacted_to,
                "Telegram OTP API returned non-JSON envelope"
            );
            Error::Internal("Telegram OTP API returned an invalid response".to_string())
        })?;
        if !envelope.ok {
            tracing::warn!(
                mode = %self.mode,
                to = %redacted_to,
                "Telegram OTP API returned ok=false"
            );
            return Err(Error::Internal(
                "Telegram OTP delivery was rejected by Telegram API".to_string(),
            ));
        }

        tracing::info!(
            mode = %self.mode,
            purpose = %delivery.purpose,
            to = %redacted_to,
            "Telegram OTP delivery accepted"
        );
        Ok(())
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        channel == OtpChannel::Telegram
    }

    fn delivers(&self, channel: OtpChannel) -> bool {
        self.supports(channel)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use hekatekey_identity::otp_channel::OtpPurpose;
    use serde_json::Value;

    use super::*;
    use crate::outbound::OutboundConfig;

    type CapturedRequest = (String, Option<String>, Value);

    #[derive(Clone)]
    struct MockTelegramState {
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        status: StatusCode,
        response_body: String,
    }

    impl Default for MockTelegramState {
        fn default() -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                status: StatusCode::OK,
                response_body: r#"{"ok":true,"result":{"request_id":"req_1"}}"#.to_string(),
            }
        }
    }

    async fn mock_gateway(
        State(state): State<MockTelegramState>,
        headers: HeaderMap,
        body: String,
    ) -> (StatusCode, String) {
        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        state
            .requests
            .lock()
            .unwrap()
            .push(("/sendVerificationMessage".to_string(), auth, parsed));
        (state.status, state.response_body.clone())
    }

    async fn mock_bot(
        State(state): State<MockTelegramState>,
        headers: HeaderMap,
        axum::extract::Path(bot_segment): axum::extract::Path<String>,
        body: String,
    ) -> (StatusCode, String) {
        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        state
            .requests
            .lock()
            .unwrap()
            .push((format!("/{bot_segment}/sendMessage"), auth, parsed));
        (state.status, state.response_body.clone())
    }

    async fn spawn_mock_telegram(state: MockTelegramState) -> String {
        let app = Router::new()
            .route("/sendVerificationMessage", post(mock_gateway))
            .route("/{bot_segment}/sendMessage", post(mock_bot))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn test_outbound() -> Arc<Outbound> {
        Arc::new(Outbound::new(OutboundConfig::default()).unwrap())
    }

    #[tokio::test]
    async fn gateway_mode_sends_verification_message_clamps_ttl_and_checks_ok() {
        let state = MockTelegramState::default();
        let base = spawn_mock_telegram(state.clone()).await;

        let adapter = TelegramOtpAdapter::new(
            TelegramConfig {
                mode: TelegramMode::Gateway,
                token: Zeroizing::new("tg_gateway_secret_token".to_string()),
                api_base_url: Some(base),
                timeout: DEFAULT_TELEGRAM_TIMEOUT,
            },
            test_outbound(),
        )
        .unwrap();

        assert!(adapter.supports(OtpChannel::Telegram));
        assert!(adapter.delivers(OtpChannel::Telegram));
        assert!(!adapter.supports(OtpChannel::WhatsApp));
        assert!(!adapter.supports(OtpChannel::Sms));

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "+55 (11) 99999-1234".to_string(),
                code: "246810".to_string(),
                ttl_seconds: 10, // clamped up to 30
                purpose: OtpPurpose::Login,
                locale: Some("pt-BR".to_string()),
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "+15551234567".to_string(),
                code: "135790".to_string(),
                ttl_seconds: 9999, // clamped down to 3600
                purpose: OtpPurpose::SecondFactor,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        let captured = state.requests.lock().unwrap();
        assert_eq!(captured.len(), 2);

        let (path0, auth0, json0) = &captured[0];
        assert_eq!(path0, "/sendVerificationMessage");
        assert_eq!(auth0.as_deref(), Some("Bearer tg_gateway_secret_token"));
        assert_eq!(json0["phone_number"], "+5511999991234");
        assert_eq!(json0["code"], "246810");
        assert_eq!(json0["ttl"], 30);

        let (_, _, json1) = &captured[1];
        assert_eq!(json1["phone_number"], "+15551234567");
        assert_eq!(json1["code"], "135790");
        assert_eq!(json1["ttl"], 3600);
    }

    #[tokio::test]
    async fn rejects_http_200_when_telegram_returns_ok_false_without_leaking_secrets() {
        let secret = "tg_secret_never_leak_42";
        let otp_code = "808080";
        let state = MockTelegramState {
            requests: Arc::new(Mutex::new(Vec::new())),
            status: StatusCode::OK,
            response_body: format!(r#"{{"ok":false,"error":"echo {secret} {otp_code}"}}"#),
        };
        let base = spawn_mock_telegram(state).await;

        let adapter = TelegramOtpAdapter::new(
            TelegramConfig {
                mode: TelegramMode::Gateway,
                token: Zeroizing::new(secret.to_string()),
                api_base_url: Some(base),
                timeout: DEFAULT_TELEGRAM_TIMEOUT,
            },
            test_outbound(),
        )
        .unwrap();

        let err = adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "+5511999991234".to_string(),
                code: otp_code.to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(secret), "Telegram token leaked: {msg}");
        assert!(!msg.contains(otp_code), "OTP code leaked: {msg}");
    }

    #[tokio::test]
    async fn bot_mode_sends_message_and_never_leaks_bot_token_on_failure() {
        let bot_token = "123456:ABC-DEF_secret_bot_token";
        let state = MockTelegramState::default();
        let base = spawn_mock_telegram(state.clone()).await;

        let adapter = TelegramOtpAdapter::new(
            TelegramConfig {
                mode: TelegramMode::Bot,
                token: Zeroizing::new(bot_token.to_string()),
                api_base_url: Some(base),
                timeout: DEFAULT_TELEGRAM_TIMEOUT,
            },
            test_outbound(),
        )
        .unwrap();

        // Debug must never reveal the bot token.
        let dbg = format!("{adapter:?}");
        assert!(!dbg.contains(bot_token));
        assert!(dbg.contains("[REDACTED]"));

        // Non-numeric chat_id is rejected before hitting the network.
        assert!(adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "@not_numeric".to_string(),
                code: "111222".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .is_err());

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "987654321".to_string(),
                code: "554433".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: Some("pt-BR".to_string()),
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        {
            let captured = state.requests.lock().unwrap();
            assert_eq!(captured.len(), 1);
            assert_eq!(captured[0].0, format!("/bot{bot_token}/sendMessage"));
            assert_eq!(captured[0].1, None);
            assert_eq!(captured[0].2["chat_id"], 987_654_321_i64);
            let text = captured[0].2["text"].as_str().unwrap();
            assert!(text.contains("554433"));
            assert!(text.contains("codigo de acesso"));
        }

        // Transport failure (unreachable local port) must never leak bot token
        // even though the request URL contains `/bot<token>/sendMessage`.
        let unreachable_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = unreachable_listener.local_addr().unwrap();
        drop(unreachable_listener);

        let failing = TelegramOtpAdapter::new(
            TelegramConfig {
                mode: TelegramMode::Bot,
                token: Zeroizing::new(bot_token.to_string()),
                api_base_url: Some(format!("http://{closed_addr}")),
                timeout: Duration::from_secs(2),
            },
            test_outbound(),
        )
        .unwrap();

        let err = failing
            .send(&OtpDelivery {
                channel: OtpChannel::Telegram,
                recipient: "987654321".to_string(),
                code: "777888".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(bot_token), "bot token leaked in error: {msg}");
        assert!(!msg.contains("777888"), "OTP code leaked in error: {msg}");
    }

    #[test]
    fn validates_mode_token_and_ssrf_targets() {
        assert_eq!(
            "gateway".parse::<TelegramMode>().unwrap(),
            TelegramMode::Gateway
        );
        assert_eq!("BOT".parse::<TelegramMode>().unwrap(), TelegramMode::Bot);
        assert!("unknown".parse::<TelegramMode>().is_err());

        let make = |mode: TelegramMode, token: &str, base: Option<&str>| {
            TelegramOtpAdapter::new(
                TelegramConfig {
                    mode,
                    token: Zeroizing::new(token.to_string()),
                    api_base_url: base.map(str::to_string),
                    timeout: DEFAULT_TELEGRAM_TIMEOUT,
                },
                test_outbound(),
            )
        };

        assert!(make(TelegramMode::Gateway, "", None).is_err());
        assert!(make(TelegramMode::Bot, "123:abc/../../x", None).is_err());
        assert!(make(TelegramMode::Bot, "123:abc?evil=1", None).is_err());
        assert!(make(
            TelegramMode::Gateway,
            "tok",
            Some("http://gatewayapi.telegram.org")
        )
        .is_err());
        assert!(make(TelegramMode::Gateway, "tok", Some("https://127.0.0.1")).is_err());
        assert!(make(
            TelegramMode::Gateway,
            "tok",
            Some("https://169.254.169.254")
        )
        .is_err());
        assert!(make(TelegramMode::Bot, "123:abc", Some("https://10.0.0.1")).is_err());
        assert!(make(TelegramMode::Gateway, "tok", None).is_ok());
        assert!(make(TelegramMode::Bot, "123:abc", None).is_ok());
    }
}
