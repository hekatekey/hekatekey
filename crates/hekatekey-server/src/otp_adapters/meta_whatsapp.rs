//! Official Meta WhatsApp Cloud API adapter for [`OtpSender`].
//!
//! Delivers one-time passcodes using the first-party Meta Graph API
//! (`POST https://graph.facebook.com/{api_version}/{phone_number_id}/messages`)
//! with WhatsApp **Authentication Templates**, over pure `rustls` via
//! [`crate::outbound::Outbound`] with SSRF protection, `redirect::Policy::none()`,
//! and strict error/log redaction so neither OTP codes nor Meta access tokens
//! ever appear in logs or errors.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::{
    normalize_e164, redact_phone, OtpChannel, OtpDelivery, OtpSender,
};
use reqwest::Method;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::outbound::Outbound;

/// Default Meta Graph API base URL.
pub const DEFAULT_META_GRAPH_API_BASE: &str = "https://graph.facebook.com";

/// Default Meta Graph API version.
pub const DEFAULT_META_GRAPH_API_VERSION: &str = "v22.0";

/// Default WhatsApp template language code.
pub const DEFAULT_META_TEMPLATE_LANGUAGE: &str = "en_US";

/// Default HTTP request timeout for Meta Cloud API calls.
pub const DEFAULT_META_WHATSAPP_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`MetaWhatsAppOtpAdapter`].
#[derive(Clone)]
pub struct MetaWhatsAppConfig {
    /// WhatsApp Business Phone Number ID (ASCII digits only).
    pub phone_number_id: String,
    /// Permanent or system-user Meta Graph API Bearer token.
    pub access_token: Zeroizing<String>,
    /// Approved WhatsApp Authentication Template name.
    pub template_name: String,
    /// Template language code (e.g. `en_US`, `pt_BR`; defaults to `en_US`).
    pub template_language: String,
    /// Include the `button` (`sub_type = "url"`, `index = "0"`) copy-code
    /// component parameter alongside the `body` parameter (defaults to `true`).
    pub include_button_param: bool,
    /// Meta Graph API version (defaults to `v22.0`).
    pub api_version: String,
    /// Meta Graph API base URL (defaults to `https://graph.facebook.com`).
    pub api_base_url: String,
    /// Per-request HTTP timeout (defaults to 10 seconds).
    pub timeout: Duration,
}

impl fmt::Debug for MetaWhatsAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetaWhatsAppConfig")
            .field("phone_number_id", &self.phone_number_id)
            .field("access_token", &"[REDACTED]")
            .field("template_name", &self.template_name)
            .field("template_language", &self.template_language)
            .field("include_button_param", &self.include_button_param)
            .field("api_version", &self.api_version)
            .field("api_base_url", &self.api_base_url)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Outbound [`OtpSender`] delivering [`OtpChannel::WhatsApp`] codes via the
/// official Meta WhatsApp Cloud API.
pub struct MetaWhatsAppOtpAdapter {
    phone_number_id: String,
    access_token: Zeroizing<String>,
    template_name: String,
    template_language: String,
    include_button_param: bool,
    messages_url: url::Url,
    allow_loopback_http: bool,
    timeout: Duration,
    outbound: Arc<Outbound>,
}

impl fmt::Debug for MetaWhatsAppOtpAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetaWhatsAppOtpAdapter")
            .field("phone_number_id", &self.phone_number_id)
            .field("access_token", &"[REDACTED]")
            .field("template_name", &self.template_name)
            .field("template_language", &self.template_language)
            .field("include_button_param", &self.include_button_param)
            .field("messages_url", &self.messages_url.as_str())
            .finish()
    }
}

#[derive(Serialize)]
struct MetaTemplateMessage<'a> {
    messaging_product: &'static str,
    recipient_type: &'static str,
    to: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    template: MetaTemplate<'a>,
}

#[derive(Serialize)]
struct MetaTemplate<'a> {
    name: &'a str,
    language: MetaLanguage<'a>,
    components: Vec<MetaComponent<'a>>,
}

#[derive(Serialize)]
struct MetaLanguage<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct MetaComponent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<&'static str>,
    parameters: Vec<MetaParameter<'a>>,
}

#[derive(Serialize)]
struct MetaParameter<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn validate_phone_number_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            "Meta WhatsApp phone_number_id must be a non-empty string of ASCII digits".to_string(),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_api_version(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix('v') else {
        return Err("Meta WhatsApp api_version must look like `v22.0`".to_string());
    };
    let mut parts = rest.split('.');
    let major = parts.next().unwrap_or("");
    let minor = parts.next().unwrap_or("");
    if parts.next().is_some()
        || trimmed.len() > 16
        || major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("Meta WhatsApp api_version must look like `v22.0`".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_identifier(raw: &str, label: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid Meta WhatsApp {label}"));
    }
    Ok(trimmed.to_string())
}

impl MetaWhatsAppOtpAdapter {
    /// Validate configuration and build a new [`MetaWhatsAppOtpAdapter`].
    pub fn new(config: MetaWhatsAppConfig, outbound: Arc<Outbound>) -> Result<Self, String> {
        let phone_number_id = validate_phone_number_id(&config.phone_number_id)?;
        if config.access_token.trim().is_empty() {
            return Err("Meta WhatsApp access_token must not be empty".to_string());
        }
        let access_token = Zeroizing::new(config.access_token.trim().to_string());
        let template_name = validate_identifier(&config.template_name, "template_name", 128)?;
        let raw_lang = if config.template_language.trim().is_empty() {
            DEFAULT_META_TEMPLATE_LANGUAGE
        } else {
            config.template_language.as_str()
        };
        let template_language = validate_identifier(raw_lang, "template_language", 32)?;
        let raw_version = if config.api_version.trim().is_empty() {
            DEFAULT_META_GRAPH_API_VERSION
        } else {
            config.api_version.as_str()
        };
        let api_version = validate_api_version(raw_version)?;

        let base_raw = if config.api_base_url.trim().is_empty() {
            DEFAULT_META_GRAPH_API_BASE
        } else {
            config.api_base_url.trim()
        };
        let parsed_base = url::Url::parse(base_raw)
            .map_err(|e| format!("invalid Meta WhatsApp api_base_url: {e}"))?;
        if !parsed_base.username().is_empty()
            || parsed_base.password().is_some()
            || parsed_base.query().is_some()
            || parsed_base.fragment().is_some()
        {
            return Err(
                "Meta WhatsApp api_base_url must not contain credentials, query, or fragment"
                    .to_string(),
            );
        }
        let allow_loopback_http = match parsed_base.scheme() {
            "https" => {
                outbound
                    .check_registration_url(base_raw)
                    .map_err(|e| format!("Meta WhatsApp api_base_url rejected: {e}"))?;
                false
            }
            "http" if is_loopback_host(&parsed_base) => true,
            _ => {
                return Err(
                    "Meta WhatsApp api_base_url must use https:// (http:// is allowed only for loopback)"
                        .to_string(),
                );
            }
        };

        let messages_str = format!(
            "{}/{}/{}/messages",
            parsed_base.as_str().trim_end_matches('/'),
            api_version,
            phone_number_id
        );
        let messages_url = url::Url::parse(&messages_str)
            .map_err(|e| format!("building Meta WhatsApp messages URL: {e}"))?;

        let timeout = if config.timeout.is_zero() {
            DEFAULT_META_WHATSAPP_TIMEOUT
        } else {
            config.timeout
        };

        Ok(Self {
            phone_number_id,
            access_token,
            template_name,
            template_language,
            include_button_param: config.include_button_param,
            messages_url,
            allow_loopback_http,
            timeout,
            outbound,
        })
    }
}

#[async_trait]
impl OtpSender for MetaWhatsAppOtpAdapter {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        if delivery.channel != OtpChannel::WhatsApp {
            return Err(Error::bad_request(format!(
                "Meta WhatsApp OTP adapter does not support channel `{}`",
                delivery.channel
            )));
        }
        let e164 = normalize_e164(&delivery.recipient)?;
        // Meta Cloud API expects international digits without the leading `+`.
        let meta_to = e164.strip_prefix('+').unwrap_or(&e164);

        let mut components = Vec::with_capacity(if self.include_button_param { 2 } else { 1 });
        components.push(MetaComponent {
            kind: "body",
            sub_type: None,
            index: None,
            parameters: vec![MetaParameter {
                kind: "text",
                text: &delivery.code,
            }],
        });
        if self.include_button_param {
            components.push(MetaComponent {
                kind: "button",
                sub_type: Some("url"),
                index: Some("0"),
                parameters: vec![MetaParameter {
                    kind: "text",
                    text: &delivery.code,
                }],
            });
        }

        let payload = MetaTemplateMessage {
            messaging_product: "whatsapp",
            recipient_type: "individual",
            to: meta_to,
            kind: "template",
            template: MetaTemplate {
                name: &self.template_name,
                language: MetaLanguage {
                    code: &self.template_language,
                },
                components,
            },
        };
        let body = serde_json::to_vec(&payload)
            .map_err(|_| Error::Internal("serializing Meta WhatsApp OTP payload".to_string()))?;

        let response = if self.allow_loopback_http {
            self.outbound
                .operator_request(Method::POST, self.messages_url.clone())
                .bearer_auth(self.access_token.as_str())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .timeout(self.timeout)
                .body(body)
                .send()
                .await
                .map_err(|_| {
                    tracing::warn!(
                        to = %redact_phone(&e164),
                        "Meta WhatsApp OTP transport error"
                    );
                    Error::Internal("Meta WhatsApp OTP delivery request failed".to_string())
                })?
        } else {
            let token = self.access_token.as_str();
            let timeout = self.timeout;
            self.outbound
                .send(Method::POST, self.messages_url.as_str(), |req| {
                    req.bearer_auth(token)
                        .header(reqwest::header::CONTENT_TYPE, "application/json")
                        .timeout(timeout)
                        .body(body)
                })
                .await
                .map_err(|e| {
                    tracing::warn!(
                        to = %redact_phone(&e164),
                        reason = %e,
                        "Meta WhatsApp OTP outbound check or transport error"
                    );
                    Error::Internal("Meta WhatsApp OTP delivery request failed".to_string())
                })?
        };

        let status = response.status();
        if !status.is_success() {
            // Never log or propagate Meta's response body: it could echo the
            // OTP code or template parameters.
            tracing::warn!(
                to = %redact_phone(&e164),
                status = status.as_u16(),
                "Meta WhatsApp OTP API rejected request"
            );
            return Err(Error::Internal(format!(
                "Meta WhatsApp OTP delivery failed with HTTP {}",
                status.as_u16()
            )));
        }

        tracing::info!(
            purpose = %delivery.purpose,
            to = %redact_phone(&e164),
            "Meta WhatsApp OTP delivery accepted"
        );
        Ok(())
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        channel == OtpChannel::WhatsApp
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

    #[derive(Clone, Default)]
    struct MockMetaState {
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        fail_status: Option<StatusCode>,
        fail_body: Option<String>,
    }

    async fn mock_messages(
        State(state): State<MockMetaState>,
        headers: HeaderMap,
        axum::extract::Path((version, phone_id)): axum::extract::Path<(String, String)>,
        body: String,
    ) -> (StatusCode, String) {
        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        state.requests.lock().unwrap().push((
            format!("/{version}/{phone_id}/messages"),
            auth,
            parsed,
        ));
        if let Some(status) = state.fail_status {
            return (
                status,
                state
                    .fail_body
                    .clone()
                    .unwrap_or_else(|| r#"{"error":{"message":"rejected"}}"#.to_string()),
            );
        }
        (
            StatusCode::OK,
            r#"{"messaging_product":"whatsapp","messages":[{"id":"wamid.test"}]}"#.to_string(),
        )
    }

    async fn spawn_mock_meta(state: MockMetaState) -> String {
        let app = Router::new()
            .route("/{version}/{phone_id}/messages", post(mock_messages))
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
    async fn sends_authentication_template_with_and_without_button_param() {
        let state = MockMetaState::default();
        let base = spawn_mock_meta(state.clone()).await;

        let adapter = MetaWhatsAppOtpAdapter::new(
            MetaWhatsAppConfig {
                phone_number_id: "123456789012345".to_string(),
                access_token: Zeroizing::new("EAA_super_secret_meta_token".to_string()),
                template_name: "auth_otp_code".to_string(),
                template_language: "pt_BR".to_string(),
                include_button_param: true,
                api_version: DEFAULT_META_GRAPH_API_VERSION.to_string(),
                api_base_url: base.clone(),
                timeout: DEFAULT_META_WHATSAPP_TIMEOUT,
            },
            test_outbound(),
        )
        .unwrap();

        assert!(adapter.supports(OtpChannel::WhatsApp));
        assert!(adapter.delivers(OtpChannel::WhatsApp));
        assert!(!adapter.supports(OtpChannel::Sms));
        assert!(!adapter.supports(OtpChannel::Email));
        assert!(!adapter.supports(OtpChannel::Telegram));

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::WhatsApp,
                recipient: "+55 (11) 99999-1234".to_string(),
                code: "654321".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: Some("pt-BR".to_string()),
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        // Body-only template variant.
        let body_only = MetaWhatsAppOtpAdapter::new(
            MetaWhatsAppConfig {
                phone_number_id: "123456789012345".to_string(),
                access_token: Zeroizing::new("EAA_super_secret_meta_token".to_string()),
                template_name: "auth_otp_body_only".to_string(),
                template_language: String::new(),
                include_button_param: false,
                api_version: String::new(),
                api_base_url: base,
                timeout: Duration::ZERO,
            },
            test_outbound(),
        )
        .unwrap();

        body_only
            .send(&OtpDelivery {
                channel: OtpChannel::WhatsApp,
                recipient: "+15551234567".to_string(),
                code: "987654".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::SecondFactor,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        let captured = state.requests.lock().unwrap();
        assert_eq!(captured.len(), 2);

        let (path0, auth0, json0) = &captured[0];
        assert_eq!(path0, "/v22.0/123456789012345/messages");
        assert_eq!(auth0.as_deref(), Some("Bearer EAA_super_secret_meta_token"));
        assert_eq!(json0["messaging_product"], "whatsapp");
        assert_eq!(json0["recipient_type"], "individual");
        assert_eq!(json0["to"], "5511999991234");
        assert_eq!(json0["type"], "template");
        assert_eq!(json0["template"]["name"], "auth_otp_code");
        assert_eq!(json0["template"]["language"]["code"], "pt_BR");
        let comps0 = json0["template"]["components"].as_array().unwrap();
        assert_eq!(comps0.len(), 2);
        assert_eq!(comps0[0]["type"], "body");
        assert_eq!(comps0[0]["parameters"][0]["text"], "654321");
        assert_eq!(comps0[1]["type"], "button");
        assert_eq!(comps0[1]["sub_type"], "url");
        assert_eq!(comps0[1]["index"], "0");
        assert_eq!(comps0[1]["parameters"][0]["text"], "654321");

        let (path1, _, json1) = &captured[1];
        assert_eq!(path1, "/v22.0/123456789012345/messages");
        assert_eq!(json1["to"], "15551234567");
        assert_eq!(json1["template"]["language"]["code"], "en_US");
        let comps1 = json1["template"]["components"].as_array().unwrap();
        assert_eq!(comps1.len(), 1);
        assert_eq!(comps1[0]["type"], "body");
        assert_eq!(comps1[0]["parameters"][0]["text"], "987654");
    }

    #[tokio::test]
    async fn error_messages_never_leak_otp_code_or_access_token() {
        let secret_token = "EAA_never_leak_this_token_999";
        let otp_code = "314159";
        let state = MockMetaState {
            requests: Arc::new(Mutex::new(Vec::new())),
            fail_status: Some(StatusCode::BAD_REQUEST),
            fail_body: Some(format!("echoed token {secret_token} and code {otp_code}")),
        };
        let base = spawn_mock_meta(state).await;

        let adapter = MetaWhatsAppOtpAdapter::new(
            MetaWhatsAppConfig {
                phone_number_id: "123456789012345".to_string(),
                access_token: Zeroizing::new(secret_token.to_string()),
                template_name: "auth_otp_code".to_string(),
                template_language: "en_US".to_string(),
                include_button_param: true,
                api_version: "v22.0".to_string(),
                api_base_url: base,
                timeout: DEFAULT_META_WHATSAPP_TIMEOUT,
            },
            test_outbound(),
        )
        .unwrap();

        let err = adapter
            .send(&OtpDelivery {
                channel: OtpChannel::WhatsApp,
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
        assert!(msg.contains("400"), "unexpected error: {msg}");
        assert!(!msg.contains(otp_code), "OTP code leaked: {msg}");
        assert!(!msg.contains(secret_token), "Meta token leaked: {msg}");
    }

    #[test]
    fn validates_phone_id_version_ssrf_and_redacts_debug() {
        let make = |phone_id: &str, version: &str, base: &str| {
            MetaWhatsAppOtpAdapter::new(
                MetaWhatsAppConfig {
                    phone_number_id: phone_id.to_string(),
                    access_token: Zeroizing::new("EAA_super_secret".to_string()),
                    template_name: "auth_otp".to_string(),
                    template_language: "en_US".to_string(),
                    include_button_param: true,
                    api_version: version.to_string(),
                    api_base_url: base.to_string(),
                    timeout: DEFAULT_META_WHATSAPP_TIMEOUT,
                },
                test_outbound(),
            )
        };

        // Path traversal / non-digits in phone_number_id rejected.
        assert!(make("../12345", "v22.0", DEFAULT_META_GRAPH_API_BASE).is_err());
        assert!(make("12345abc", "v22.0", DEFAULT_META_GRAPH_API_BASE).is_err());
        assert!(make("", "v22.0", DEFAULT_META_GRAPH_API_BASE).is_err());

        // Bad API version rejected.
        assert!(make("12345", "22.0", DEFAULT_META_GRAPH_API_BASE).is_err());
        assert!(make("12345", "v22/../../etc", DEFAULT_META_GRAPH_API_BASE).is_err());

        // Plaintext remote HTTP and private/loopback HTTPS rejected fail-fast.
        assert!(make("12345", "v22.0", "http://graph.facebook.com").is_err());
        assert!(make("12345", "v22.0", "https://127.0.0.1").is_err());
        assert!(make("12345", "v22.0", "https://169.254.169.254").is_err());
        assert!(make("12345", "v22.0", "https://10.0.0.1").is_err());

        // Valid config redacts access_token in Debug.
        let ok = make("1234567890", "v22.0", DEFAULT_META_GRAPH_API_BASE).unwrap();
        let dbg = format!("{ok:?}");
        assert!(!dbg.contains("EAA_super_secret"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
