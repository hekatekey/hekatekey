//! Signed HTTP webhook adapter for [`OtpSender`].
//!
//! Delivers JSON OTP payloads signed with HMAC-SHA256
//! (`X-Hekatekey-Timestamp` + `X-Hekatekey-Signature: sha256=<hex>`), over
//! pure `rustls` via [`crate::outbound::Outbound`] with SSRF protection,
//! `redirect::Policy::none()`, and strict error/log redaction.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::{
    normalize_e164, redact_recipient, OtpChannel, OtpDelivery, OtpSender,
};
use hmac::{Hmac, Mac};
use reqwest::Method;
use serde::Serialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::outbound::Outbound;

type HmacSha256 = Hmac<Sha256>;

/// Default HTTP request timeout for OTP webhook delivery.
pub const DEFAULT_WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Header carrying the Unix timestamp (seconds) bound into the HMAC signature.
pub const HEADER_TIMESTAMP: &str = "X-Hekatekey-Timestamp";

/// Header carrying `sha256=<hex(HMAC-SHA256(secret, "{timestamp}.{body}"))>`.
pub const HEADER_SIGNATURE: &str = "X-Hekatekey-Signature";

/// Configuration for [`WebhookOtpAdapter`].
#[derive(Clone)]
pub struct WebhookOtpConfig {
    pub url: String,
    pub signing_secret: Zeroizing<String>,
    pub channels: Vec<OtpChannel>,
    pub timeout: Duration,
    /// Allow private/loopback/HTTP targets (for local testing only; always
    /// `false` in production configuration).
    pub allow_private: bool,
}

impl fmt::Debug for WebhookOtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookOtpConfig")
            .field("url", &self.url)
            .field("signing_secret", &"[REDACTED]")
            .field("channels", &self.channels)
            .field("timeout", &self.timeout)
            .field("allow_private", &self.allow_private)
            .finish()
    }
}

/// Outbound [`OtpSender`] posting HMAC-SHA256 signed JSON payloads to a
/// configured webhook endpoint.
pub struct WebhookOtpAdapter {
    url: String,
    parsed_url: url::Url,
    signing_secret: Zeroizing<String>,
    channels: Vec<OtpChannel>,
    timeout: Duration,
    allow_private: bool,
    outbound: Arc<Outbound>,
}

impl fmt::Debug for WebhookOtpAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookOtpAdapter")
            .field("url", &self.url)
            .field("signing_secret", &"[REDACTED]")
            .field("channels", &self.channels)
            .field("allow_private", &self.allow_private)
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebhookPayload<'a> {
    channel: OtpChannel,
    recipient: &'a str,
    code: &'a str,
    ttl_seconds: u64,
    purpose: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<&'a str>,
    realm: &'a str,
}

/// Compute `sha256=<hex(HMAC-SHA256(secret, "{timestamp}.{body}"))>`.
pub fn sign_webhook_payload(secret: &[u8], timestamp: i64, body: &[u8]) -> Result<String, Error> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| Error::Internal("initializing webhook HMAC".to_string()))?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", encode_hex(&tag)))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

impl WebhookOtpAdapter {
    /// Validate configuration and build a [`WebhookOtpAdapter`].
    pub fn new(config: WebhookOtpConfig, outbound: Arc<Outbound>) -> Result<Self, String> {
        let trimmed_url = config.url.trim().to_string();
        if trimmed_url.is_empty() {
            return Err("OTP webhook url must not be empty".to_string());
        }
        if config.signing_secret.trim().is_empty() {
            return Err("OTP webhook signing_secret must not be empty".to_string());
        }
        let signing_secret = Zeroizing::new(config.signing_secret.trim().to_string());

        let mut channels = Vec::new();
        for ch in config.channels {
            if !channels.contains(&ch) {
                channels.push(ch);
            }
        }
        if channels.is_empty() {
            return Err("OTP webhook requires at least one channel".to_string());
        }

        let parsed_url =
            url::Url::parse(&trimmed_url).map_err(|e| format!("invalid OTP webhook url: {e}"))?;
        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            return Err("OTP webhook url must not contain embedded credentials".to_string());
        }
        if !config.allow_private {
            outbound
                .check_registration_url(&trimmed_url)
                .map_err(|e| format!("OTP webhook url rejected: {e}"))?;
        } else if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host().is_none() {
            return Err("OTP webhook url must be http:// or https:// with a host".to_string());
        }

        let timeout = if config.timeout.is_zero() {
            DEFAULT_WEBHOOK_TIMEOUT
        } else {
            config.timeout
        };

        Ok(Self {
            url: trimmed_url,
            parsed_url,
            signing_secret,
            channels,
            timeout,
            allow_private: config.allow_private,
            outbound,
        })
    }
}

#[async_trait]
impl OtpSender for WebhookOtpAdapter {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        if !self.supports(delivery.channel) {
            return Err(Error::bad_request(format!(
                "OTP webhook is not enabled for channel `{}`",
                delivery.channel
            )));
        }
        let recipient = match delivery.channel {
            OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => {
                normalize_e164(&delivery.recipient)?
            }
            OtpChannel::Email => delivery.recipient.trim().to_string(),
        };
        let payload = WebhookPayload {
            channel: delivery.channel,
            recipient: &recipient,
            code: &delivery.code,
            ttl_seconds: delivery.ttl_seconds,
            purpose: delivery.purpose.as_str(),
            locale: delivery.locale.as_deref(),
            realm: &delivery.realm_name,
        };
        let body = serde_json::to_vec(&payload)
            .map_err(|_| Error::Internal("serializing OTP webhook payload".to_string()))?;
        let ts = Utc::now().timestamp();
        let sig = sign_webhook_payload(self.signing_secret.as_bytes(), ts, &body)?;
        let ts_str = ts.to_string();

        let response = if self.allow_private {
            self.outbound
                .operator_request(Method::POST, self.parsed_url.clone())
                .timeout(self.timeout)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(HEADER_TIMESTAMP, &ts_str)
                .header(HEADER_SIGNATURE, &sig)
                .body(body)
                .send()
                .await
                .map_err(|_| Error::Internal("OTP webhook delivery request failed".to_string()))?
        } else {
            self.outbound
                .send(Method::POST, &self.url, |req| {
                    req.timeout(self.timeout)
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .header(HEADER_TIMESTAMP, &ts_str)
                        .header(HEADER_SIGNATURE, &sig)
                        .body(body)
                })
                .await
                .map_err(|e| {
                    tracing::warn!(
                        channel = %delivery.channel,
                        to = %redact_recipient(delivery.channel, &delivery.recipient),
                        reason = %e,
                        "OTP webhook outbound check or transport failed"
                    );
                    Error::Internal("OTP webhook delivery request failed".to_string())
                })?
        };

        let status = response.status();
        if !status.is_success() {
            tracing::warn!(
                channel = %delivery.channel,
                to = %redact_recipient(delivery.channel, &delivery.recipient),
                status = status.as_u16(),
                "OTP webhook delivery rejected by endpoint"
            );
            return Err(Error::Internal(format!(
                "OTP webhook delivery failed with HTTP {}",
                status.as_u16()
            )));
        }

        tracing::info!(
            channel = %delivery.channel,
            purpose = %delivery.purpose,
            to = %redact_recipient(delivery.channel, &delivery.recipient),
            "OTP webhook delivery accepted"
        );
        Ok(())
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        self.channels.contains(&channel)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use hekatekey_identity::otp_channel::OtpPurpose;
    use tokio::net::TcpListener;

    use super::*;

    type CapturedWebhook = (String, String, Vec<u8>);

    #[derive(Clone)]
    struct HookState {
        captured: Arc<Mutex<Vec<CapturedWebhook>>>,
        response_status: StatusCode,
        redirect_to: Option<String>,
    }

    async fn mock_hook(
        State(st): State<HookState>,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, HeaderMap, &'static str) {
        let ts = headers
            .get(HEADER_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let sig = headers
            .get(HEADER_SIGNATURE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        st.captured.lock().unwrap().push((ts, sig, body.to_vec()));
        let mut resp_headers = HeaderMap::new();
        if let Some(loc) = &st.redirect_to {
            resp_headers.insert(axum::http::header::LOCATION, loc.parse().unwrap());
        }
        (st.response_status, resp_headers, "sensitive-upstream-body")
    }

    async fn start_hook(status: StatusCode, redirect_to: Option<&str>) -> (String, HookState) {
        let st = HookState {
            captured: Arc::new(Mutex::new(Vec::new())),
            response_status: status,
            redirect_to: redirect_to.map(str::to_string),
        };
        let app = Router::new()
            .route("/otp-hook", post(mock_hook))
            .with_state(st.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/otp-hook"), st)
    }

    #[test]
    fn blocks_ssrf_private_and_plaintext_urls_by_default() {
        let outbound = Arc::new(Outbound::default());
        for bad_url in [
            "http://example.com/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/hook",
            "https://localhost/hook",
            "https://user:pass@example.com/hook",
        ] {
            let res = WebhookOtpAdapter::new(
                WebhookOtpConfig {
                    url: bad_url.into(),
                    signing_secret: Zeroizing::new("whsec-123".into()),
                    channels: vec![OtpChannel::Sms],
                    timeout: DEFAULT_WEBHOOK_TIMEOUT,
                    allow_private: false,
                },
                outbound.clone(),
            );
            assert!(res.is_err(), "expected SSRF refusal for {bad_url}");
        }
    }

    #[tokio::test]
    async fn signs_payload_with_hmac_sha256_and_never_follows_redirects() {
        let (url, st) = start_hook(StatusCode::OK, None).await;
        let secret = "whsec-super-secret-key";
        let outbound = Arc::new(Outbound::default());
        let adapter = WebhookOtpAdapter::new(
            WebhookOtpConfig {
                url,
                signing_secret: Zeroizing::new(secret.into()),
                channels: vec![OtpChannel::Sms, OtpChannel::WhatsApp],
                timeout: DEFAULT_WEBHOOK_TIMEOUT,
                allow_private: true,
            },
            outbound.clone(),
        )
        .unwrap();

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::WhatsApp,
                recipient: "+55 (11) 99999-1234".into(),
                code: "314159".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: Some("pt-BR".into()),
                realm_name: "acme".into(),
            })
            .await
            .unwrap();

        // Non-E.164 SMS/WhatsApp recipient is rejected before any HTTP call.
        assert!(adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Sms,
                recipient: "5511999991234".into(),
                code: "314159".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "acme".into(),
            })
            .await
            .is_err());

        {
            let captured = st.captured.lock().unwrap();
            assert_eq!(captured.len(), 1);
            let (ts_str, sig, body) = &captured[0];
            let ts: i64 = ts_str.parse().unwrap();
            let expected_sig = sign_webhook_payload(secret.as_bytes(), ts, body).unwrap();
            assert_eq!(sig, &expected_sig);
            let json: serde_json::Value = serde_json::from_slice(body).unwrap();
            assert_eq!(json["channel"], "whatsapp");
            assert_eq!(json["recipient"], "+5511999991234");
            assert_eq!(json["code"], "314159");
            assert_eq!(json["ttlSeconds"], 300);
            assert_eq!(json["purpose"], "login");
            assert_eq!(json["locale"], "pt-BR");
            assert_eq!(json["realm"], "acme");
        }

        // Redirects (302) are NEVER followed and fail cleanly without leaking secrets.
        let (redir_url, _) = start_hook(StatusCode::FOUND, Some("http://169.254.169.254/")).await;
        let redir_adapter = WebhookOtpAdapter::new(
            WebhookOtpConfig {
                url: redir_url,
                signing_secret: Zeroizing::new(secret.into()),
                channels: vec![OtpChannel::Sms],
                timeout: DEFAULT_WEBHOOK_TIMEOUT,
                allow_private: true,
            },
            outbound,
        )
        .unwrap();
        let err = redir_adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Sms,
                recipient: "+5511999991234".into(),
                code: "314159".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "acme".into(),
            })
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("302"), "{msg}");
        assert!(!msg.contains("314159"), "{msg}");
        assert!(!msg.contains(secret), "{msg}");
        assert!(!msg.contains("sensitive-upstream-body"), "{msg}");
    }
}
