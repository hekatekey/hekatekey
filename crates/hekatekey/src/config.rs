//! `hekatekey.toml`: process-level connection configuration.
//!
//! Every identity setting lives in the database. The file holds only what
//! cannot live in the database:
//!
//! ```toml
//! database_url = "postgres://..."
//! # Or: database_url = "firestore://<project_id>/<database_id>"
//!
//! [smtp]                              # optional outbound email relay
//! host = "smtp.example.com"
//! port = 587
//! from = "Hekatekey <no-reply@example.com>"
//! username = "smtp-user"
//! password_file = "smtp-password.txt"
//! tls = "starttls"                    # starttls | tls | none
//!
//! [outbound]                          # optional: connections to other servers
//! trusted_ca_paths = ["corporate-ca.pem", "ca.d"]
//! allowed_private_hosts = ["idp.corp.example", "10.20.0.0/16"]
//! proxy_mappings = [".*\\.corp\\.example;NO_PROXY", ".*;http://proxy.corp.example:3128"]
//!
//! [telemetry]                         # optional OpenTelemetry & Prometheus
//! otlp_endpoint = "http://127.0.0.1:4318/v1/traces"
//! otlp_auth = "gcp_metadata"          # optional: gcp_metadata (requires https://)
//! service_name = "hekatekey"
//! sample_ratio = 1.0
//! metrics_bind = "127.0.0.1:9090"     # optional dedicated GET /metrics listener
//!
//! [telemetry.otlp_headers]            # optional static headers for the OTLP collector
//! x-goog-user-project = "my-project"
//!
//! [telemetry.resource_attributes]     # optional OpenTelemetry resource attributes
//! "gcp.project_id" = "my-project"
//! ```

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use hekatekey_identity::otp_channel::OtpChannel;
use hekatekey_identity::seal::{
    HybridMlKem768KeyProvider, KeyProvider, MlKem768Keypair, PassphraseKeyProvider,
};
use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{load_trusted_cas, Outbound, OutboundConfig, ProxyMappings};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use zeroize::Zeroizing;

/// The default local configuration file.
pub const CONFIG_FILE: &str = "hekatekey.toml";

/// Default OpenTelemetry `service.name` resource attribute.
pub const DEFAULT_SERVICE_NAME: &str = "hekatekey";

/// Default trace head-sampling ratio.
pub const DEFAULT_SAMPLE_RATIO: f64 = 1.0;

/// `hekatekey.toml`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(default)]
    pub database_url: Option<String>,
    #[serde(default)]
    pub smtp: Option<SmtpSection>,
    #[serde(default)]
    pub otp: Option<OtpSection>,
    #[serde(default)]
    pub telemetry: Option<TelemetrySection>,
    #[serde(default)]
    pub outbound: OutboundSection,
}

impl std::fmt::Debug for ConfigFile {
    // The database URL may carry a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigFile")
            .field("database_url", &self.database_url.as_ref().map(|_| ".."))
            .field("smtp", &self.smtp)
            .field("otp", &self.otp)
            .field("telemetry", &self.telemetry)
            .field("outbound", &self.outbound)
            .finish()
    }
}

/// `[outbound]`: connections to other servers (see
/// `hekatekey_server::outbound`). Here and not in the database because the
/// connection to the database needs it too, and because no administrator of
/// a running server may widen it.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct OutboundSection {
    /// PEM files, or directories of them, with certificate authorities
    /// trusted besides the public roots (relative to `hekatekey.toml`).
    pub trusted_ca_paths: Vec<PathBuf>,
    /// Host names, addresses and networks (CIDR) that URLs chosen by other
    /// parties may reach although they are not public. Empty: none.
    pub allowed_private_hosts: Vec<String>,
    /// `<host pattern>;<proxy URL>` or `<host pattern>;NO_PROXY`; the first
    /// match wins. Empty: every connection is direct.
    pub proxy_mappings: Vec<String>,
    /// Let LDAP directories be used without TLS. Passwords of the people
    /// who sign in then cross the network in the clear.
    pub allow_plaintext_ldap: bool,
}

impl std::fmt::Debug for OutboundSection {
    // A proxy URL may carry a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundSection")
            .field("trusted_ca_paths", &self.trusted_ca_paths)
            .field("allowed_private_hosts", &self.allowed_private_hosts)
            .field("proxy_mappings", &self.proxy_mappings.len())
            .field("allow_plaintext_ldap", &self.allow_plaintext_ldap)
            .finish()
    }
}

impl OutboundSection {
    /// The outbound connections of this process. `base` is the
    /// configuration file.
    pub fn build(&self, base: Option<&Path>) -> Result<Outbound, String> {
        let paths: Vec<PathBuf> = self
            .trusted_ca_paths
            .iter()
            .map(|path| relative_to_config(base, path))
            .collect();
        Outbound::new(OutboundConfig {
            trusted_cas: load_trusted_cas(&paths)
                .map_err(|e| format!("`outbound.trusted_ca_paths`: {e}"))?,
            private_hosts: PrivateHosts::parse(&self.allowed_private_hosts)
                .map_err(|e| format!("`outbound.allowed_private_hosts`: {e}"))?,
            proxies: ProxyMappings::parse(&self.proxy_mappings)
                .map_err(|e| format!("`outbound.proxy_mappings`: {e}"))?,
            allow_plaintext_ldap: self.allow_plaintext_ldap,
        })
        .map_err(|e| format!("`[outbound]`: {e}"))
    }
}

/// Optional authentication strategy for the OTLP/HTTP trace exporter.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OtlpAuth {
    /// Fetch short-lived OAuth 2.0 Bearer tokens from the Google Cloud
    /// Compute / Cloud Run instance metadata server.
    GcpMetadata,
}

const MAX_OTLP_HEADERS: usize = 32;
const MAX_RESOURCE_ATTRIBUTES: usize = 64;
const MAX_RESOURCE_KEY_BYTES: usize = 128;
const MAX_RESOURCE_VALUE_BYTES: usize = 1024;

/// `[telemetry]`: OpenTelemetry OTLP distributed tracing and Prometheus
/// `/metrics` configuration. Never read from `OTEL_*` environment variables.
#[derive(Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySection {
    /// Optional OTLP/HTTP trace endpoint (e.g. `http://127.0.0.1:4318/v1/traces`
    /// or `https://telemetry.googleapis.com/v1/traces`). When omitted, tracing
    /// runs in-process with W3C `traceparent` propagation and structured log
    /// correlation.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Optional authentication strategy for `otlp_endpoint` (currently
    /// `"gcp_metadata"`, which requires an `https://` endpoint).
    #[serde(default)]
    pub otlp_auth: Option<OtlpAuth>,
    /// Optional static HTTP headers attached to every OTLP export request
    /// (for example `x-goog-user-project`). Values are redacted in `Debug`.
    #[serde(default)]
    pub otlp_headers: BTreeMap<String, String>,
    /// Optional OpenTelemetry resource attributes attached alongside
    /// `service.name` (for example `"gcp.project_id"`).
    #[serde(default)]
    pub resource_attributes: BTreeMap<String, String>,
    /// OpenTelemetry `service.name` resource attribute (default `"hekatekey"`).
    #[serde(default)]
    pub service_name: Option<String>,
    /// Trace head-sampling ratio in `[0.0, 1.0]` (default `1.0`).
    #[serde(default)]
    pub sample_ratio: Option<f64>,
    /// Optional dedicated listen address (`ip:port`) for Prometheus/OpenMetrics
    /// scraping at `GET /metrics` (for example `"127.0.0.1:9090"`). Off by
    /// default; never served on the public `--bind` listener.
    #[serde(default)]
    pub metrics_bind: Option<String>,
}

impl std::fmt::Debug for TelemetrySection {
    // `otlp_headers` may carry credentials such as API keys or bearer tokens.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self.otlp_headers.keys().map(String::as_str).collect();
        f.debug_struct("TelemetrySection")
            .field("otlp_endpoint", &self.otlp_endpoint)
            .field("otlp_auth", &self.otlp_auth)
            .field("otlp_headers", &header_names)
            .field("resource_attributes", &self.resource_attributes)
            .field("service_name", &self.service_name)
            .field("sample_ratio", &self.sample_ratio)
            .field("metrics_bind", &self.metrics_bind)
            .finish()
    }
}

impl TelemetrySection {
    pub fn service_name(&self) -> &str {
        self.service_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_SERVICE_NAME)
    }

    pub fn sample_ratio(&self) -> f64 {
        self.sample_ratio.unwrap_or(DEFAULT_SAMPLE_RATIO)
    }

    pub fn metrics_bind(&self) -> Option<SocketAddr> {
        self.metrics_bind
            .as_deref()
            .and_then(|raw| raw.parse::<SocketAddr>().ok())
    }

    fn validate(&self) -> Result<(), String> {
        if let Some(ratio) = self.sample_ratio {
            if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
                return Err(format!(
                    "`telemetry.sample_ratio` must be between 0.0 and 1.0 (got {ratio})"
                ));
            }
        }
        let parsed_endpoint = match &self.otlp_endpoint {
            Some(endpoint) => {
                let parsed = url::Url::parse(endpoint)
                    .map_err(|e| format!("invalid `telemetry.otlp_endpoint`: {e}"))?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(
                        "`telemetry.otlp_endpoint` must use an `http://` or `https://` URL".into(),
                    );
                }
                Some(parsed)
            }
            None => None,
        };
        if self.otlp_auth.is_some() {
            match parsed_endpoint.as_ref().map(url::Url::scheme) {
                Some("https") => {}
                Some(_) => {
                    return Err(
                        "`telemetry.otlp_auth` requires an `https://` `telemetry.otlp_endpoint`"
                            .into(),
                    );
                }
                None => {
                    return Err(
                        "`telemetry.otlp_auth` requires `telemetry.otlp_endpoint` to be set".into(),
                    );
                }
            }
        }
        if self.otlp_headers.len() > MAX_OTLP_HEADERS {
            return Err(format!(
                "`telemetry.otlp_headers` accepts at most {MAX_OTLP_HEADERS} headers"
            ));
        }
        let mut seen_headers = std::collections::HashSet::new();
        for (name, value) in &self.otlp_headers {
            let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| format!("invalid header name in `telemetry.otlp_headers`: {e}"))?;
            if !seen_headers.insert(header_name.clone()) {
                return Err(format!(
                    "duplicate header `{header_name}` in `telemetry.otlp_headers`"
                ));
            }
            if matches!(
                header_name.as_str(),
                "host" | "content-length" | "transfer-encoding" | "content-type" | "connection"
            ) {
                return Err(format!(
                    "`telemetry.otlp_headers` cannot override `{header_name}`"
                ));
            }
            if self.otlp_auth.is_some() && header_name == http::header::AUTHORIZATION {
                return Err(
                    "`telemetry.otlp_headers` cannot set `authorization` when `telemetry.otlp_auth` is enabled"
                        .into(),
                );
            }
            http::header::HeaderValue::from_str(value).map_err(|_| {
                format!("invalid header value for `{header_name}` in `telemetry.otlp_headers`")
            })?;
        }
        if self.resource_attributes.len() > MAX_RESOURCE_ATTRIBUTES {
            return Err(format!(
                "`telemetry.resource_attributes` accepts at most {MAX_RESOURCE_ATTRIBUTES} entries"
            ));
        }
        for (key, value) in &self.resource_attributes {
            if key.is_empty() || key.trim() != key || key.len() > MAX_RESOURCE_KEY_BYTES {
                return Err(
                    "`telemetry.resource_attributes` keys must be non-empty, trimmed, and at most 128 bytes"
                        .into(),
                );
            }
            if key == "service.name" {
                return Err(
                    "use `telemetry.service_name` instead of `service.name` in `telemetry.resource_attributes`"
                        .into(),
                );
            }
            if value.len() > MAX_RESOURCE_VALUE_BYTES {
                return Err(format!(
                    "`telemetry.resource_attributes` value for `{key}` exceeds {MAX_RESOURCE_VALUE_BYTES} bytes"
                ));
            }
        }
        if let Some(addr) = &self.metrics_bind {
            addr.parse::<SocketAddr>()
                .map_err(|e| format!("invalid `telemetry.metrics_bind`: {e}"))?;
        }
        Ok(())
    }
}

/// `[smtp]`: outbound email delivery for invitations, password resets and
/// CIBA approval notices.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct SmtpSection {
    /// SMTP server hostname (e.g. `smtp.example.com` or `127.0.0.1`).
    pub host: String,
    /// SMTP port; defaults to 587 (`starttls`), 465 (`tls`), or 25 (`none`).
    #[serde(default)]
    pub port: Option<u16>,
    /// Sender address (`no-reply@example.com` or `Hekatekey <no-reply@example.com>`).
    pub from: String,
    /// Optional SMTP authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Path to a file holding the SMTP password (relative to `hekatekey.toml`).
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Transport security: `starttls` (default), `tls`, or `none`.
    #[serde(default)]
    pub tls: Option<String>,
    /// How long a whole send may take, in seconds (default 30).
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

/// `[otp]`: multi-channel one-time passcode delivery (Email, WhatsApp,
/// Telegram, SMS).
#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields, default)]
pub struct OtpSection {
    /// Enable Email OTP over the configured `[smtp]` mailer (defaults to `true`
    /// when `[smtp]` is configured).
    pub email_enabled: Option<bool>,
    /// Official Meta WhatsApp Cloud API adapter (`[otp.whatsapp]`).
    pub whatsapp: Option<MetaWhatsAppOtpSection>,
    /// Official Telegram Gateway API or Bot API adapter (`[otp.telegram]`).
    pub telegram: Option<TelegramOtpSection>,
    /// Optional HMAC-SHA256 signed HTTP webhook adapter (`[otp.webhook]`).
    pub webhook: Option<WebhookOtpSection>,
}

impl OtpSection {
    fn validate(&self) -> Result<(), String> {
        if let Some(wa) = &self.whatsapp {
            wa.validate()?;
        }
        if let Some(tg) = &self.telegram {
            tg.validate()?;
        }
        if let Some(wh) = &self.webhook {
            wh.validate()?;
            let wh_channels = wh.parsed_channels()?;
            if self.whatsapp.is_some() && wh_channels.contains(&OtpChannel::WhatsApp) {
                return Err(
                    "`[otp]`: `whatsapp` channel cannot be configured in both `[otp.whatsapp]` and `[otp.webhook]`"
                        .to_string(),
                );
            }
            if self.telegram.is_some() && wh_channels.contains(&OtpChannel::Telegram) {
                return Err(
                    "`[otp]`: `telegram` channel cannot be configured in both `[otp.telegram]` and `[otp.webhook]`"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

/// `[otp.whatsapp]`: official Meta WhatsApp Cloud API settings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaWhatsAppOtpSection {
    pub phone_number_id: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub access_token_env: Option<String>,
    #[serde(default)]
    pub access_token_file: Option<PathBuf>,
    pub template_name: String,
    #[serde(default)]
    pub template_language: Option<String>,
    #[serde(default)]
    pub include_button_param: Option<bool>,
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

impl std::fmt::Debug for MetaWhatsAppOtpSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetaWhatsAppOtpSection")
            .field("phone_number_id", &self.phone_number_id)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token_env", &self.access_token_env)
            .field("access_token_file", &self.access_token_file)
            .field("template_name", &self.template_name)
            .field("template_language", &self.template_language)
            .field("include_button_param", &self.include_button_param)
            .field("api_version", &self.api_version)
            .field("api_base_url", &self.api_base_url)
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

impl MetaWhatsAppOtpSection {
    fn validate(&self) -> Result<(), String> {
        let phone_id = self.phone_number_id.trim();
        if phone_id.is_empty() || !phone_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(
                "`otp.whatsapp.phone_number_id` must be a non-empty string of ASCII digits"
                    .to_string(),
            );
        }
        if self.template_name.trim().is_empty() {
            return Err("`otp.whatsapp.template_name` must not be empty".to_string());
        }
        let secret_sources = usize::from(self.access_token.is_some())
            + usize::from(self.access_token_env.is_some())
            + usize::from(self.access_token_file.is_some());
        if secret_sources == 0 {
            return Err(
                "`otp.whatsapp` requires one of `access_token_env`, `access_token_file`, or `access_token`"
                    .to_string(),
            );
        }
        if secret_sources > 1 {
            return Err(
                "`otp.whatsapp` accepts only one of `access_token_env`, `access_token_file`, or `access_token`"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// `[otp.telegram]`: official Telegram Gateway API or Bot API settings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramOtpSection {
    /// `"gateway"` (default, Telegram Gateway API by E.164 phone) or `"bot"`
    /// (Telegram Bot API by numeric `chat_id`).
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

impl std::fmt::Debug for TelegramOtpSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramOtpSection")
            .field("mode", &self.mode)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("token_env", &self.token_env)
            .field("token_file", &self.token_file)
            .field("api_base_url", &self.api_base_url)
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

impl TelegramOtpSection {
    pub fn parsed_mode(
        &self,
    ) -> Result<hekatekey_server::otp_adapters::telegram::TelegramMode, String> {
        match self
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => raw.parse().map_err(|e| format!("`otp.telegram.mode`: {e}")),
            None => Ok(hekatekey_server::otp_adapters::telegram::TelegramMode::Gateway),
        }
    }

    fn validate(&self) -> Result<(), String> {
        let _ = self.parsed_mode()?;
        let secret_sources = usize::from(self.token.is_some())
            + usize::from(self.token_env.is_some())
            + usize::from(self.token_file.is_some());
        if secret_sources == 0 {
            return Err(
                "`otp.telegram` requires one of `token_env`, `token_file`, or `token`".to_string(),
            );
        }
        if secret_sources > 1 {
            return Err(
                "`otp.telegram` accepts only one of `token_env`, `token_file`, or `token`"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// `[otp.webhook]`: signed HTTP webhook delivery for OTP codes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookOtpSection {
    pub url: String,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub signing_secret_env: Option<String>,
    #[serde(default)]
    pub signing_secret_file: Option<PathBuf>,
    pub channels: Vec<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

impl std::fmt::Debug for WebhookOtpSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookOtpSection")
            .field("url", &self.url)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("signing_secret_env", &self.signing_secret_env)
            .field("signing_secret_file", &self.signing_secret_file)
            .field("channels", &self.channels)
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

impl WebhookOtpSection {
    pub fn parsed_channels(&self) -> Result<Vec<OtpChannel>, String> {
        let mut out = Vec::with_capacity(self.channels.len());
        for raw in &self.channels {
            let ch: OtpChannel = raw
                .parse()
                .map_err(|e: hekatekey_core::Error| format!("`otp.webhook.channels`: {e}"))?;
            if !out.contains(&ch) {
                out.push(ch);
            }
        }
        if out.is_empty() {
            return Err("`otp.webhook.channels` must contain at least one channel".to_string());
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), String> {
        if self.url.trim().is_empty() {
            return Err("`otp.webhook.url` must not be empty".to_string());
        }
        let secret_sources = usize::from(self.signing_secret.is_some())
            + usize::from(self.signing_secret_env.is_some())
            + usize::from(self.signing_secret_file.is_some());
        if secret_sources == 0 {
            return Err(
                "`otp.webhook` requires one of `signing_secret_env`, `signing_secret_file`, or `signing_secret`"
                    .to_string(),
            );
        }
        if secret_sources > 1 {
            return Err(
                "`otp.webhook` accepts only one of `signing_secret_env`, `signing_secret_file`, or `signing_secret`"
                    .to_string(),
            );
        }
        let _ = self.parsed_channels()?;
        Ok(())
    }
}

/// Parse TOML that may hold secrets: an error says where the problem is and
/// what was expected, never the line or the value found there.
pub fn parse_toml<T: DeserializeOwned>(raw: &str) -> Result<T, String> {
    serde_path_to_error::deserialize(toml::Deserializer::new(raw)).map_err(|error| {
        let path = error.path().to_string();
        let error = error.into_inner();
        let place = error.span().map_or(String::new(), |span| {
            let before = raw.get(..span.start).unwrap_or(raw);
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
            format!("line {line}, column {column}: ")
        });
        format!("{place}{}", describe(&path, error.message()))
    })
}

/// The same for JSON.
pub fn parse_json<T: DeserializeOwned>(raw: &str) -> Result<T, String> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let place =
        |error: &serde_json::Error| format!("line {}, column {}: ", error.line(), error.column());
    let parsed = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        let path = error.path().to_string();
        let error = error.into_inner();
        let problem = if error.is_data() {
            describe(&path, &error.to_string())
        } else {
            "not valid JSON".to_string()
        };
        place(&error) + &problem
    })?;
    // Nothing may follow the document.
    deserializer
        .end()
        .map_err(|error| place(&error) + "not valid JSON")?;
    Ok(parsed)
}

/// What a deserializer's `message` says about the key at `path`, without
/// the value it repeats ("invalid type: string \"...\", expected ...").
/// Only the messages known to be safe are kept.
fn describe(path: &str, message: &str) -> String {
    let message = message.lines().next().unwrap_or("");
    let expected = message
        .rsplit_once(", expected ")
        .map_or(String::new(), |(_, expected)| {
            let expected = expected.split(" at line ").next().unwrap_or(expected);
            format!(", expected {expected}")
        });
    if message.starts_with("unknown field ") {
        format!("unknown key `{path}`{expected}")
    } else if let Some(rest) = message.strip_prefix("missing field `") {
        let field = rest.split('`').next().unwrap_or("");
        match path {
            "." => format!("`{field}` is missing"),
            section => format!("`{field}` is missing in `{section}`"),
        }
    } else if message.starts_with("invalid ") && !expected.is_empty() && path != "." {
        format!("`{path}` has the wrong type or value{expected}")
    } else if path != "." {
        format!("`{path}` is not valid")
    } else {
        "not valid".to_string()
    }
}

pub fn parse_config_file(raw: &str) -> Result<ConfigFile, String> {
    let config: ConfigFile = parse_toml(raw).map_err(|e| {
        format!(
            "{e} (the configuration file may only contain `database_url`, `[smtp]`, `[otp]`, \
             `[outbound]` and `[telemetry]`; every other setting lives in the database)"
        )
    })?;
    if let Some(telemetry) = &config.telemetry {
        telemetry.validate()?;
    }
    if let Some(otp) = &config.otp {
        otp.validate()?;
    }
    Ok(config)
}

/// The configuration file: `path` when given, else `./hekatekey.toml`
/// when it exists, else an empty one. Relative paths in it are resolved
/// against its directory.
pub fn load(path: Option<&Path>) -> Result<(Option<PathBuf>, ConfigFile), String> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => {
            let default = PathBuf::from(CONFIG_FILE);
            if !default.exists() {
                return Ok((None, ConfigFile::default()));
            }
            default
        }
    };
    let raw =
        std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let config = parse_config_file(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((Some(path), config))
}

/// The database URL: the flag wins over the file.
pub fn database_url(flag: Option<&str>, config: &ConfigFile) -> Result<String, String> {
    if let Some(url) = flag {
        return Ok(url.to_string());
    }
    config.database_url.clone().ok_or_else(|| {
        format!(
            "no database: pass --database-url, or put a `database_url = \"postgres://...\"` \
             line in {CONFIG_FILE}"
        )
    })
}

/// `path` relative to the directory of the configuration file `base`.
pub fn relative_to_config(base: Option<&Path>, path: &Path) -> PathBuf {
    match base.and_then(Path::parent) {
        Some(dir) if !path.is_absolute() => dir.join(path),
        _ => path.to_path_buf(),
    }
}

pub fn read_secret_file(path: &Path, what: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("reading the {what} file {}: {e}", path.display()))?;
    Ok(raw.trim_end_matches(['\n', '\r']).to_string())
}

/// Read a secret file into a zeroizing buffer (stripping trailing line endings).
pub fn read_secret_file_zeroizing(path: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("reading the {what} file {}: {e}", path.display()))?,
    );
    Ok(Zeroizing::new(
        raw.trim_end_matches(['\n', '\r']).to_string(),
    ))
}

/// Construct a root-key [`KeyProvider`] from a passphrase file and optional
/// ML-KEM-768 seed file. When `ml_kem_seed_file` is supplied, uses the
/// post-quantum [`HybridMlKem768KeyProvider`]; otherwise uses
/// [`PassphraseKeyProvider`].
pub fn unseal_provider_from_files(
    passphrase_file: &Path,
    ml_kem_seed_file: Option<&Path>,
) -> Result<Box<dyn KeyProvider>, String> {
    let passphrase = read_secret_file_zeroizing(passphrase_file, "unseal passphrase")?;
    match ml_kem_seed_file {
        Some(seed_path) => {
            let seed_raw = read_secret_file_zeroizing(seed_path, "ML-KEM-768 seed")?;
            let keypair = MlKem768Keypair::from_seed_str(&seed_raw).map_err(|e| e.to_string())?;
            let provider = HybridMlKem768KeyProvider::new(passphrase.as_str(), keypair)
                .map_err(|e| e.to_string())?;
            Ok(Box::new(provider))
        }
        None => {
            let provider = PassphraseKeyProvider::new(&passphrase).map_err(|e| e.to_string())?;
            Ok(Box::new(provider))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_database_and_smtp_only() {
        let ok = parse_config_file(
            r#"
database_url = "postgres://localhost/hekatekey"

[smtp]
host = "127.0.0.1"
port = 1025
from = "no-reply@example.com"
tls = "none"
"#,
        )
        .unwrap();
        assert!(ok.database_url.is_some());
        assert_eq!(ok.smtp.unwrap().host, "127.0.0.1");

        let bad = parse_config_file("issuer = \"https://id.example.com\"\n");
        assert!(bad.is_err());
    }

    #[test]
    fn the_outbound_section_is_validated_and_closed_by_default() {
        let build = |raw: &str| parse_config_file(raw).unwrap().outbound.build(None);
        assert!(build("").unwrap().trusted_cas().is_empty());
        assert!(build(
            "[outbound]\nallowed_private_hosts = [\"idp.corp\", \"10.0.0.0/8\"]\n\
             proxy_mappings = ['.*\\.corp;NO_PROXY', '.*;http://proxy.corp:3128']\n"
        )
        .is_ok());
        for (bad, field) in [
            ("trusted_ca_paths = [\"/nowhere.pem\"]", "trusted_ca_paths"),
            (
                "allowed_private_hosts = [\"*.corp\"]",
                "allowed_private_hosts",
            ),
            ("proxy_mappings = [\"http://proxy:3128\"]", "proxy_mappings"),
        ] {
            let error = build(&format!("[outbound]\n{bad}\n")).unwrap_err();
            assert!(error.contains(field), "{error}");
        }
        assert!(parse_config_file("[outbound]\nproxy = \"x\"\n").is_err());
        let config = parse_config_file(
            "[outbound]\nproxy_mappings = [\".*;http://u:hunter2@proxy:3128\"]\n",
        )
        .unwrap();
        assert!(!format!("{config:?}").contains("hunter2"));
    }

    #[test]
    fn parse_errors_say_where_and_what_but_never_the_value() {
        let error = |raw: &str| parse_config_file(raw).expect_err("refused");
        let proxy = ".*;http://u:hunter2@proxy:3128";
        for (raw, parts) in [
            (
                format!("[outbound]\nproxy_mapping = [\"{proxy}\"]\n"),
                vec![
                    "line 2, column 1: ",
                    "`outbound.proxy_mapping`",
                    "`proxy_mappings`",
                ],
            ),
            (
                format!("[outbound]\nproxy_mappings = \"{proxy}\"\n"),
                vec![
                    "line 2, column 18: ",
                    "`outbound.proxy_mappings`",
                    "expected a sequence",
                ],
            ),
            (
                format!("[outbound]\nproxy_mappings = \"{proxy}, expected x\"\n"),
                vec!["line 2, column 18: ", "expected a sequence"],
            ),
            (
                "database_url = [\"postgres://u:hunter2@db/x\"]\n".to_string(),
                vec!["line 1, column 16: ", "`database_url`", "expected a string"],
            ),
            (
                "\ndatabase_urll = \"postgres://u:hunter2@db/x\"\n".to_string(),
                vec!["line 2, column 1: ", "`database_urll`", "`database_url`"],
            ),
            (
                "database_url = postgres://u:hunter2@db/x\n".to_string(),
                vec!["line 1, ", "not valid"],
            ),
            (
                "database_url = \"postgres://u:hunter2@db/x\n".to_string(),
                vec!["line 1, ", "not valid"],
            ),
            (
                "[smtp]\nfrom = \"hunter2\"\n".to_string(),
                vec!["`host` is missing in `smtp`"],
            ),
        ] {
            let error = error(&raw);
            assert!(!error.contains("hunter2"), "{error}");
            assert!(!error.contains('\n'), "{error}");
            for part in parts {
                assert!(error.contains(part), "{part}: {error}");
            }
        }
        let error = parse_json::<ConfigFile>("{\"database_url\": [\"hunter2\"]}")
            .err()
            .unwrap();
        assert!(error.starts_with("line 1, column "), "{error}");
        assert!(
            error.contains("`database_url` has the wrong type"),
            "{error}"
        );
        assert!(!error.contains("hunter2"), "{error}");
        assert!(parse_json::<ConfigFile>("{}").is_ok());
        assert!(parse_json::<ConfigFile>("{} x").is_err());
    }

    #[test]
    fn parses_telemetry_section_and_defaults() {
        let cfg = parse_config_file(
            r#"
database_url = "postgres://localhost/hekatekey"

[telemetry]
otlp_endpoint = "https://otel.example.com/v1/traces"
service_name = "hekatekey-prod"
sample_ratio = 0.25
metrics_bind = "127.0.0.1:9090"
"#,
        )
        .unwrap();
        let t = cfg.telemetry.expect("telemetry section parsed");
        assert_eq!(
            t.otlp_endpoint.as_deref(),
            Some("https://otel.example.com/v1/traces")
        );
        assert_eq!(t.service_name(), "hekatekey-prod");
        assert!((t.sample_ratio() - 0.25).abs() < f64::EPSILON);
        assert_eq!(
            t.metrics_bind(),
            Some("127.0.0.1:9090".parse::<SocketAddr>().unwrap())
        );

        let defaults = parse_config_file("[telemetry]\n").unwrap();
        let t = defaults.telemetry.expect("empty telemetry section");
        assert!(t.otlp_endpoint.is_none());
        assert_eq!(t.service_name(), "hekatekey");
        assert!((t.sample_ratio() - 1.0).abs() < f64::EPSILON);
        assert!(t.metrics_bind().is_none());

        assert!(parse_config_file("[telemetry]\nsample_ratio = 1.5\n").is_err());
        assert!(parse_config_file("[telemetry]\nsample_ratio = -0.1\n").is_err());
        assert!(parse_config_file("[telemetry]\notlp_endpoint = \"ftp://otel.local\"\n").is_err());
        assert!(parse_config_file("[telemetry]\nmetrics_bind = \"not-an-addr\"\n").is_err());
        assert!(parse_config_file("[telemetry]\nmetrics_enabled = true\n").is_err());
        assert!(parse_config_file("[telemetry]\nunknown_key = true\n").is_err());

        let direct = parse_config_file(
            r#"
[telemetry]
otlp_endpoint = "https://telemetry.googleapis.com/v1/traces"
otlp_auth = "gcp_metadata"
service_name = "hekatekey-auth"

[telemetry.otlp_headers]
x-goog-user-project = "example-project"
x-api-key = "super-secret-value"

[telemetry.resource_attributes]
"gcp.project_id" = "example-project"
"deployment.environment.name" = "prod"
"#,
        )
        .unwrap();
        let t = direct.telemetry.expect("direct telemetry section");
        assert_eq!(t.otlp_auth, Some(OtlpAuth::GcpMetadata));
        assert_eq!(
            t.resource_attributes
                .get("gcp.project_id")
                .map(String::as_str),
            Some("example-project")
        );
        assert_eq!(
            t.otlp_headers
                .get("x-goog-user-project")
                .map(String::as_str),
            Some("example-project")
        );
        let debug = format!("{t:?}");
        assert!(debug.contains("x-api-key"));
        assert!(!debug.contains("super-secret-value"));

        assert!(parse_config_file("[telemetry]\notlp_auth = \"gcp_metadata\"\n").is_err());
        assert!(parse_config_file(
            "[telemetry]\notlp_endpoint = \"http://127.0.0.1:4318/v1/traces\"\notlp_auth = \"gcp_metadata\"\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[telemetry]\notlp_endpoint = \"https://otel.example.com/v1/traces\"\notlp_auth = \"gcp_metadata\"\n[telemetry.otlp_headers]\nauthorization = \"Bearer x\"\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[telemetry]\n[telemetry.otlp_headers]\ncontent-type = \"text/plain\"\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[telemetry]\n[telemetry.otlp_headers]\nX-Custom = \"a\"\nx-custom = \"b\"\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[telemetry]\n[telemetry.resource_attributes]\n\"service.name\" = \"other\"\n"
        )
        .is_err());
    }

    #[test]
    fn parses_otp_section_and_redacts_secrets() {
        let cfg = parse_config_file(
            r#"
[otp]
email_enabled = true

[otp.whatsapp]
phone_number_id = "123456789012345"
access_token = "super-secret-meta-token"
template_name = "auth_otp_code"
template_language = "pt_BR"
include_button_param = true
api_version = "v22.0"

[otp.telegram]
mode = "gateway"
token = "super-secret-telegram-token"

[otp.webhook]
url = "https://otp.example.com/deliver"
signing_secret = "super-secret-webhook-key"
channels = ["sms"]
"#,
        )
        .unwrap();
        let otp = cfg.otp.expect("otp section parsed");
        assert_eq!(otp.email_enabled, Some(true));
        let wa = otp.whatsapp.as_ref().unwrap();
        assert_eq!(wa.phone_number_id, "123456789012345");
        assert_eq!(wa.template_name, "auth_otp_code");
        let tg = otp.telegram.as_ref().unwrap();
        assert_eq!(
            tg.parsed_mode().unwrap(),
            hekatekey_server::otp_adapters::telegram::TelegramMode::Gateway
        );
        let wh = otp.webhook.as_ref().unwrap();
        assert_eq!(wh.parsed_channels().unwrap(), vec![OtpChannel::Sms]);

        let dbg = format!("{otp:?}");
        assert!(!dbg.contains("super-secret-meta-token"), "{dbg}");
        assert!(!dbg.contains("super-secret-telegram-token"), "{dbg}");
        assert!(!dbg.contains("super-secret-webhook-key"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");

        // Overlapping channels between first-party adapters and Webhook are rejected fail-fast.
        assert!(parse_config_file(
            r#"
[otp.whatsapp]
phone_number_id = "123456789012345"
access_token_env = "META_WA_TOKEN"
template_name = "auth_otp"

[otp.webhook]
url = "https://otp.example.com/deliver"
signing_secret_env = "WH_SECRET"
channels = ["whatsapp"]
"#,
        )
        .is_err());

        assert!(parse_config_file(
            r#"
[otp.telegram]
token_env = "TG_TOKEN"

[otp.webhook]
url = "https://otp.example.com/deliver"
signing_secret_env = "WH_SECRET"
channels = ["telegram"]
"#,
        )
        .is_err());

        // Validation errors.
        assert!(parse_config_file(
            "[otp.whatsapp]\nphone_number_id = \"abc\"\naccess_token_env = \"T\"\ntemplate_name = \"otp\"\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[otp.whatsapp]\nphone_number_id = \"12345\"\ntemplate_name = \"otp\"\n"
        )
        .is_err());
        assert!(
            parse_config_file("[otp.telegram]\nmode = \"invalid\"\ntoken_env = \"T\"\n").is_err()
        );
        assert!(parse_config_file("[otp.telegram]\nmode = \"gateway\"\n").is_err());
        assert!(parse_config_file(
            "[otp.webhook]\nurl = \"https://otp.example.com\"\nsigning_secret_env = \"S\"\nchannels = []\n"
        )
        .is_err());
        assert!(parse_config_file(
            "[otp.webhook]\nurl = \"https://otp.example.com\"\nsigning_secret_env = \"S\"\nchannels = [\"fax\"]\n"
        )
        .is_err());
    }
}
