//! `hekatekey.toml`: process-level connection configuration.
//!
//! Every identity setting lives in PostgreSQL. The file holds only what
//! cannot live in the database:
//!
//! ```toml
//! database_url = "postgres://..."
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
//! service_name = "hekatekey"
//! sample_ratio = 1.0
//! metrics_enabled = true
//! ```

use std::path::{Path, PathBuf};
use std::str::FromStr;

use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{
    load_trusted_cas, to_pem, Outbound, OutboundConfig, ProxyMappings,
};
use serde::Deserialize;
use sqlx::postgres::PgConnectOptions;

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
}

impl std::fmt::Debug for OutboundSection {
    // A proxy URL may carry a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundSection")
            .field("trusted_ca_paths", &self.trusted_ca_paths)
            .field("allowed_private_hosts", &self.allowed_private_hosts)
            .field("proxy_mappings", &self.proxy_mappings.len())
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
        })
        .map_err(|e| format!("`[outbound]`: {e}"))
    }
}

/// `[telemetry]`: OpenTelemetry OTLP distributed tracing and Prometheus
/// `/metrics` configuration. Never read from `OTEL_*` environment variables.
#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySection {
    /// Optional OTLP/HTTP trace endpoint (e.g. `http://127.0.0.1:4318/v1/traces`
    /// or `https://otel.example.com/v1/traces`). When omitted, tracing runs
    /// in-process with W3C `traceparent` propagation and structured log
    /// correlation.
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// OpenTelemetry `service.name` resource attribute (default `"hekatekey"`).
    #[serde(default)]
    pub service_name: Option<String>,
    /// Trace head-sampling ratio in `[0.0, 1.0]` (default `1.0`).
    #[serde(default)]
    pub sample_ratio: Option<f64>,
    /// Whether to expose Prometheus/OpenMetrics at `GET /metrics` (default `true`).
    #[serde(default)]
    pub metrics_enabled: Option<bool>,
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

    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled.unwrap_or(true)
    }

    fn validate(&self) -> Result<(), String> {
        if let Some(ratio) = self.sample_ratio {
            if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
                return Err(format!(
                    "`telemetry.sample_ratio` must be between 0.0 and 1.0 (got {ratio})"
                ));
            }
        }
        if let Some(endpoint) = &self.otlp_endpoint {
            let parsed = url::Url::parse(endpoint)
                .map_err(|e| format!("invalid `telemetry.otlp_endpoint`: {e}"))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(
                    "`telemetry.otlp_endpoint` must use an `http://` or `https://` URL".into(),
                );
            }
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
    /// Per-send timeout in seconds (default 10).
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

pub fn parse_config_file(raw: &str) -> Result<ConfigFile, String> {
    let config: ConfigFile = toml::from_str(raw).map_err(|e| {
        format!(
            "{e}(the configuration file may only contain `database_url`, `[smtp]`, \
             `[outbound]` and `[telemetry]`; every other setting lives in the database)"
        )
    })?;
    if let Some(telemetry) = &config.telemetry {
        telemetry.validate()?;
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

/// The driver's options for `url`, trusting the certificate authorities of
/// `outbound` besides the public roots and the URL's own `sslrootcert`.
/// Whether the certificate is checked at all stays the URL's `sslmode`.
fn connect_options(url: &str, outbound: &Outbound) -> Result<PgConnectOptions, String> {
    // The error would repeat the URL, and with it the password.
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| "the database URL is not a valid postgres:// URL".to_string())?;
    if outbound.trusted_cas().is_empty() {
        return Ok(options);
    }
    let mut pem = to_pem(outbound.trusted_cas());
    // The driver holds one source of authorities: merge the URL's into it.
    let own = url::Url::parse(url).ok().and_then(|url| {
        url.query_pairs()
            .filter(|(key, _)| matches!(&**key, "sslrootcert" | "ssl-root-cert" | "ssl-ca"))
            .last()
            .map(|(_, value)| value.into_owned())
    });
    if let Some(own) = own {
        if own.trim_start().starts_with("-----BEGIN") {
            pem.push_str(&own);
        } else {
            pem.push_str(
                &std::fs::read_to_string(&own)
                    .map_err(|e| format!("reading the database URL's sslrootcert {own}: {e}"))?,
            );
        }
    }
    Ok(options.ssl_root_cert_from_pem(pem.into_bytes()))
}

pub async fn connect(
    url: &str,
    max_connections: u32,
    outbound: &Outbound,
) -> Result<sqlx::PgPool, String> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(connect_options(url, outbound)?)
        .await
        .map_err(|e| format!("connecting to the database: {e}"))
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
    fn parses_telemetry_section_and_defaults() {
        let cfg = parse_config_file(
            r#"
database_url = "postgres://localhost/hekatekey"

[telemetry]
otlp_endpoint = "https://otel.example.com/v1/traces"
service_name = "hekatekey-prod"
sample_ratio = 0.25
metrics_enabled = false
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
        assert!(!t.metrics_enabled());

        let defaults = parse_config_file("[telemetry]\n").unwrap();
        let t = defaults.telemetry.expect("empty telemetry section");
        assert!(t.otlp_endpoint.is_none());
        assert_eq!(t.service_name(), "hekatekey");
        assert!((t.sample_ratio() - 1.0).abs() < f64::EPSILON);
        assert!(t.metrics_enabled());

        assert!(parse_config_file("[telemetry]\nsample_ratio = 1.5\n").is_err());
        assert!(parse_config_file("[telemetry]\nsample_ratio = -0.1\n").is_err());
        assert!(parse_config_file("[telemetry]\notlp_endpoint = \"ftp://otel.local\"\n").is_err());
        assert!(parse_config_file("[telemetry]\nunknown_key = true\n").is_err());
    }
}
