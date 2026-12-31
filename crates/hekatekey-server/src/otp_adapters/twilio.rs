//! Twilio Messaging API adapter for [`OtpSender`] (SMS and WhatsApp).
//!
//! Uses pure `rustls` via [`crate::outbound::Outbound`] with no open redirects,
//! HTTP Basic Auth (`account_sid:auth_token`), and strict error/log redaction
//! so neither OTP codes nor Twilio credentials ever appear in logs or errors.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::{
    format_otp_message, normalize_e164, redact_phone, OtpChannel, OtpDelivery, OtpSender,
};
use reqwest::Method;
use zeroize::Zeroizing;

use crate::outbound::Outbound;

/// Default Twilio REST API base URL.
pub const DEFAULT_TWILIO_API_BASE: &str = "https://api.twilio.com";

/// Default HTTP request timeout for Twilio API calls.
pub const DEFAULT_TWILIO_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`TwilioOtpAdapter`].
#[derive(Clone)]
pub struct TwilioConfig {
    pub account_sid: String,
    pub auth_token: Zeroizing<String>,
    /// E.164 sender number (`+15551234567`) or Messaging Service SID (`MG...`).
    pub sms_from: Option<String>,
    /// E.164 WhatsApp sender (`+15551234567` or `whatsapp:+15551234567`).
    pub whatsapp_from: Option<String>,
    /// Optional Twilio Content Template SID (`HX...`) for WhatsApp OTP delivery.
    pub whatsapp_content_sid: Option<String>,
    /// Base URL for the Twilio API (defaults to `https://api.twilio.com`).
    pub api_base_url: String,
    /// Per-request timeout (defaults to 10 seconds).
    pub timeout: Duration,
}

impl fmt::Debug for TwilioConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwilioConfig")
            .field("account_sid", &self.account_sid)
            .field("auth_token", &"[REDACTED]")
            .field("sms_from", &self.sms_from)
            .field("whatsapp_from", &self.whatsapp_from)
            .field("whatsapp_content_sid", &self.whatsapp_content_sid)
            .field("api_base_url", &self.api_base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Outbound [`OtpSender`] delivering SMS and/or WhatsApp codes via Twilio.
pub struct TwilioOtpAdapter {
    account_sid: String,
    auth_token: Zeroizing<String>,
    sms_from: Option<String>,
    whatsapp_from: Option<String>,
    whatsapp_content_sid: Option<String>,
    messages_url: url::Url,
    allow_loopback_http: bool,
    timeout: Duration,
    outbound: Arc<Outbound>,
}

impl fmt::Debug for TwilioOtpAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwilioOtpAdapter")
            .field("account_sid", &self.account_sid)
            .field("auth_token", &"[REDACTED]")
            .field("sms_enabled", &self.sms_from.is_some())
            .field("whatsapp_enabled", &self.whatsapp_from.is_some())
            .field("messages_url", &self.messages_url.as_str())
            .finish()
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn is_messaging_service_sid(raw: &str) -> bool {
    raw.len() == 34 && raw.starts_with("MG") && raw[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_twilio_sid(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid Twilio {label}"));
    }
    Ok(trimmed.to_string())
}

impl TwilioOtpAdapter {
    /// Validate configuration and build a new [`TwilioOtpAdapter`].
    pub fn new(config: TwilioConfig, outbound: Arc<Outbound>) -> Result<Self, String> {
        let account_sid = validate_twilio_sid(&config.account_sid, "account_sid")?;
        if config.auth_token.trim().is_empty() {
            return Err("Twilio auth_token must not be empty".to_string());
        }
        let auth_token = Zeroizing::new(config.auth_token.trim().to_string());

        let sms_from = match config
            .sms_from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) if is_messaging_service_sid(raw) => Some(raw.to_string()),
            Some(raw) => Some(normalize_e164(raw).map_err(|_| {
                "Twilio sms_from must be E.164 (+...) or a Messaging Service SID (MG...)"
                    .to_string()
            })?),
            None => None,
        };

        let whatsapp_from = match config
            .whatsapp_from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let number = raw
                    .strip_prefix("whatsapp:")
                    .or_else(|| raw.strip_prefix("WHATSAPP:"))
                    .unwrap_or(raw);
                let normalized = normalize_e164(number)
                    .map_err(|_| "Twilio whatsapp_from must be a valid E.164 number".to_string())?;
                Some(format!("whatsapp:{normalized}"))
            }
            None => None,
        };

        if sms_from.is_none() && whatsapp_from.is_none() {
            return Err(
                "Twilio OTP requires at least one of sms_from or whatsapp_from".to_string(),
            );
        }

        let whatsapp_content_sid = match config
            .whatsapp_content_sid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sid) => Some(validate_twilio_sid(sid, "whatsapp_content_sid")?),
            None => None,
        };

        let base_raw = if config.api_base_url.trim().is_empty() {
            DEFAULT_TWILIO_API_BASE
        } else {
            config.api_base_url.trim()
        };
        let parsed_base =
            url::Url::parse(base_raw).map_err(|e| format!("invalid Twilio api_base_url: {e}"))?;
        if !parsed_base.username().is_empty()
            || parsed_base.password().is_some()
            || parsed_base.query().is_some()
            || parsed_base.fragment().is_some()
        {
            return Err(
                "Twilio api_base_url must not contain credentials, query, or fragment".to_string(),
            );
        }
        let allow_loopback_http = match parsed_base.scheme() {
            "https" => {
                outbound
                    .check_registration_url(base_raw)
                    .map_err(|e| format!("Twilio api_base_url rejected: {e}"))?;
                false
            }
            "http" if is_loopback_host(&parsed_base) => true,
            _ => {
                return Err(
                    "Twilio api_base_url must use https:// (http:// is allowed only for loopback)"
                        .to_string(),
                );
            }
        };
        let messages_str = format!(
            "{}/2010-04-01/Accounts/{}/Messages.json",
            parsed_base.as_str().trim_end_matches('/'),
            account_sid
        );
        let messages_url = url::Url::parse(&messages_str)
            .map_err(|e| format!("building Twilio Messages URL: {e}"))?;

        let timeout = if config.timeout.is_zero() {
            DEFAULT_TWILIO_TIMEOUT
        } else {
            config.timeout
        };

        Ok(Self {
            account_sid,
            auth_token,
            sms_from,
            whatsapp_from,
            whatsapp_content_sid,
            messages_url,
            allow_loopback_http,
            timeout,
            outbound,
        })
    }
}

#[async_trait]
impl OtpSender for TwilioOtpAdapter {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        let recipient = normalize_e164(&delivery.recipient)?;
        let mut form: Vec<(&str, String)> = Vec::with_capacity(4);
        match delivery.channel {
            OtpChannel::Sms => {
                let Some(from) = &self.sms_from else {
                    return Err(Error::bad_request("Twilio SMS sender is not configured"));
                };
                form.push(("To", recipient.clone()));
                if is_messaging_service_sid(from) {
                    form.push(("MessagingServiceSid", from.clone()));
                } else {
                    form.push(("From", from.clone()));
                }
                form.push(("Body", format_otp_message(delivery)));
            }
            OtpChannel::WhatsApp => {
                let Some(from) = &self.whatsapp_from else {
                    return Err(Error::bad_request(
                        "Twilio WhatsApp sender is not configured",
                    ));
                };
                form.push(("To", format!("whatsapp:{recipient}")));
                form.push(("From", from.clone()));
                if let Some(content_sid) = &self.whatsapp_content_sid {
                    form.push(("ContentSid", content_sid.clone()));
                    let vars = serde_json::json!({ "1": delivery.code }).to_string();
                    form.push(("ContentVariables", vars));
                } else {
                    form.push(("Body", format_otp_message(delivery)));
                }
            }
            OtpChannel::Email => {
                return Err(Error::bad_request(
                    "Twilio OTP adapter does not support email",
                ));
            }
        }

        let response = if self.allow_loopback_http {
            self.outbound
                .operator_request(Method::POST, self.messages_url.clone())
                .basic_auth(&self.account_sid, Some(self.auth_token.as_str()))
                .timeout(self.timeout)
                .form(&form)
                .send()
                .await
                .map_err(|_| {
                    tracing::warn!(
                        channel = %delivery.channel,
                        to = %redact_phone(&recipient),
                        "Twilio OTP transport error"
                    );
                    Error::Internal("Twilio OTP delivery request failed".to_string())
                })?
        } else {
            let sid = &self.account_sid;
            let token = self.auth_token.as_str();
            let timeout = self.timeout;
            self.outbound
                .send(Method::POST, self.messages_url.as_str(), |req| {
                    req.basic_auth(sid, Some(token))
                        .timeout(timeout)
                        .form(&form)
                })
                .await
                .map_err(|e| {
                    tracing::warn!(
                        channel = %delivery.channel,
                        to = %redact_phone(&recipient),
                        reason = %e,
                        "Twilio OTP outbound check or transport error"
                    );
                    Error::Internal("Twilio OTP delivery request failed".to_string())
                })?
        };

        let status = response.status();
        if !status.is_success() {
            tracing::warn!(
                channel = %delivery.channel,
                to = %redact_phone(&recipient),
                status = status.as_u16(),
                "Twilio OTP delivery rejected by upstream"
            );
            return Err(Error::Internal(format!(
                "Twilio OTP delivery failed with HTTP {}",
                status.as_u16()
            )));
        }

        tracing::info!(
            channel = %delivery.channel,
            purpose = %delivery.purpose,
            to = %redact_phone(&recipient),
            "Twilio OTP message accepted"
        );
        Ok(())
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        match channel {
            OtpChannel::Sms => self.sms_from.is_some(),
            OtpChannel::WhatsApp => self.whatsapp_from.is_some(),
            OtpChannel::Email => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use base64::Engine as _;
    use hekatekey_identity::otp_channel::OtpPurpose;
    use tokio::net::TcpListener;

    use super::*;

    type CapturedTwilioRequest = (String, HashMap<String, String>);

    #[derive(Clone, Default)]
    struct Capture {
        requests: Arc<Mutex<Vec<CapturedTwilioRequest>>>,
        status: StatusCode,
    }

    async fn mock_twilio(
        State(cap): State<Capture>,
        headers: HeaderMap,
        body: String,
    ) -> (StatusCode, &'static str) {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        cap.requests.lock().unwrap().push((auth, form));
        (cap.status, r#"{"sid":"SM123456","body":"secret-echo"}"#)
    }

    async fn start_mock(status: StatusCode) -> (String, Capture) {
        let cap = Capture {
            requests: Arc::new(Mutex::new(Vec::new())),
            status,
        };
        let app = Router::new()
            .route(
                "/2010-04-01/Accounts/AC1234567890abcdef/Messages.json",
                post(mock_twilio),
            )
            .with_state(cap.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), cap)
    }

    #[test]
    fn rejects_non_loopback_http_private_https_and_redacts_debug() {
        let outbound = Arc::new(Outbound::default());
        for bad_url in [
            "http://api.twilio.com",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://localhost",
            "https://user:pass@api.twilio.com",
        ] {
            let cfg = TwilioConfig {
                account_sid: "AC1234".into(),
                auth_token: Zeroizing::new("super-secret-token".into()),
                sms_from: Some("+15551234567".into()),
                whatsapp_from: None,
                whatsapp_content_sid: None,
                api_base_url: bad_url.into(),
                timeout: DEFAULT_TWILIO_TIMEOUT,
            };
            assert!(!format!("{cfg:?}").contains("super-secret-token"));
            assert!(
                TwilioOtpAdapter::new(cfg, outbound.clone()).is_err(),
                "expected refusal for {bad_url}"
            );
        }
    }

    #[tokio::test]
    async fn sends_sms_and_whatsapp_with_basic_auth_and_content_sid() {
        let (base_url, cap) = start_mock(StatusCode::CREATED).await;
        let outbound = Arc::new(Outbound::default());
        let adapter = TwilioOtpAdapter::new(
            TwilioConfig {
                account_sid: "AC1234567890abcdef".into(),
                auth_token: Zeroizing::new("tok-secret-99".into()),
                sms_from: Some("+15550001111".into()),
                whatsapp_from: Some("+15550002222".into()),
                whatsapp_content_sid: Some("HXabcdef123456".into()),
                api_base_url: base_url,
                timeout: DEFAULT_TWILIO_TIMEOUT,
            },
            outbound,
        )
        .unwrap();

        assert!(adapter.supports(OtpChannel::Sms));
        assert!(adapter.supports(OtpChannel::WhatsApp));
        assert!(!adapter.supports(OtpChannel::Email));

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Sms,
                recipient: "+5511999991234".into(),
                code: "654321".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: Some("en".into()),
                realm_name: "Acme".into(),
            })
            .await
            .unwrap();

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::WhatsApp,
                recipient: "+5511999991234".into(),
                code: "778899".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::SecondFactor,
                locale: Some("pt-BR".into()),
                realm_name: "Acme".into(),
            })
            .await
            .unwrap();

        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("AC1234567890abcdef:tok-secret-99")
        );
        let reqs = cap.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);

        // SMS request
        assert_eq!(reqs[0].0, expected_auth);
        assert_eq!(
            reqs[0].1.get("To").map(String::as_str),
            Some("+5511999991234")
        );
        assert_eq!(
            reqs[0].1.get("From").map(String::as_str),
            Some("+15550001111")
        );
        assert!(reqs[0].1["Body"].contains("654321"));

        // WhatsApp request with ContentSid
        assert_eq!(reqs[1].0, expected_auth);
        assert_eq!(
            reqs[1].1.get("To").map(String::as_str),
            Some("whatsapp:+5511999991234")
        );
        assert_eq!(
            reqs[1].1.get("From").map(String::as_str),
            Some("whatsapp:+15550002222")
        );
        assert_eq!(
            reqs[1].1.get("ContentSid").map(String::as_str),
            Some("HXabcdef123456")
        );
        assert_eq!(
            reqs[1].1.get("ContentVariables").map(String::as_str),
            Some(r#"{"1":"778899"}"#)
        );
    }

    #[tokio::test]
    async fn error_messages_never_leak_otp_code_or_credentials() {
        let (base_url, _) = start_mock(StatusCode::UNAUTHORIZED).await;
        let outbound = Arc::new(Outbound::default());
        let adapter = TwilioOtpAdapter::new(
            TwilioConfig {
                account_sid: "AC1234567890abcdef".into(),
                auth_token: Zeroizing::new("super-secret-token".into()),
                sms_from: Some("+15550001111".into()),
                whatsapp_from: None,
                whatsapp_content_sid: None,
                api_base_url: base_url,
                timeout: DEFAULT_TWILIO_TIMEOUT,
            },
            outbound,
        )
        .unwrap();

        let err = adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Sms,
                recipient: "+5511999991234".into(),
                code: "987654".into(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".into(),
            })
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("401"), "{msg}");
        assert!(!msg.contains("987654"), "{msg}");
        assert!(!msg.contains("super-secret-token"), "{msg}");
        assert!(!msg.contains("secret-echo"), "{msg}");
    }
}
