//! Argument parsing and the subcommands.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::{Args, Parser, Subcommand, ValueEnum};
use hekatekey_server::outbound::Outbound;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_http::{
    Bytes, HttpClient, HttpError, Request as OtelRequest, Response as OtelResponse,
};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use opentelemetry_sdk::Resource;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{self, TelemetrySection, DEFAULT_SAMPLE_RATIO, DEFAULT_SERVICE_NAME};

#[derive(Parser, Debug)]
#[command(
    name = "hekatekey",
    version,
    about = "Hekatekey open-source identity and authentication server",
    long_about = "Hekatekey open-source identity and authentication server in Rust. Run \
                  `hekatekey init` once against an empty PostgreSQL or MongoDB database, then \
                  `hekatekey serve`. Every runtime setting lives in the database; nothing \
                  is read from environment variables."
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Log level: error, warn, info, debug or trace.
    #[arg(long, global = true, default_value = "info")]
    log_level: String,
    /// Log format.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Initialize an empty database: migrate, create the first platform
    /// operator and organization, store the initial settings and seal the
    /// root key. Refuses (exit status 2) if the database was initialized.
    Init(InitArgs),
    /// Serve the identity server. Refuses to start on an uninitialized
    /// database, and starts sealed unless --unseal-passphrase-file is given.
    Serve(ServeArgs),
    /// Write the OpenAPI document (`openapi.json`), or check the committed
    /// one is current.
    Openapi(OpenapiArgs),
    /// Import a Keycloak realm export (what `kc.sh export` writes to a file or
    /// a directory, or the admin console's partial export) into an
    /// organization whose slug is the realm name, in one transaction for
    /// each realm.
    /// Passwords keep working (rehashed to Argon2id at first sign-in).
    /// Re-running updates in place. Exits 3, writing nothing, when the
    /// report of a realm has errors.
    ImportKeycloak(ImportKeycloakArgs),
}

#[derive(Args, Debug)]
pub struct DatabaseArgs {
    /// Storage URL; its scheme chooses the backend (`postgres://...`, `mongodb://...`, or `mongodb+srv://...`). Overrides the configuration file.
    #[arg(long)]
    pub database_url: Option<String>,
    /// The configuration file (`database_url` and optional `[smtp]`,
    /// `[outbound]` and `[telemetry]`).
    /// Default: ./hekatekey.toml when it exists.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// A TOML or JSON file with the operator, organization and settings,
    /// for unattended initialization. Without it, `init` asks.
    #[arg(long)]
    pub seed: Option<PathBuf>,
    /// A file holding the unseal passphrase to seal the root key with.
    #[arg(long)]
    pub unseal_passphrase_file: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// Dedicated address to serve Prometheus/OpenMetrics (`GET /metrics`) on.
    /// Off by default; never served on `--bind`. Overrides
    /// `[telemetry].metrics_bind` in `hekatekey.toml`.
    #[arg(long)]
    pub metrics_bind: Option<SocketAddr>,
    /// Unseal at start with the passphrase in this file. Without it the
    /// server starts sealed until an operator calls POST /admin/unseal.
    #[arg(long)]
    pub unseal_passphrase_file: Option<PathBuf>,
    /// Database connections to keep open.
    #[arg(long, default_value_t = 20)]
    pub max_connections: u32,
    /// Terminate TLS here (TLS 1.3 with post-quantum hybrid X25519MLKEM768):
    /// this server's certificate chain (PEM). Needs --tls-key. Clients may
    /// then present certificates (mutual TLS, RFC 8705); without this flag,
    /// a proxy terminates TLS.
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// The private key of --tls-cert (PEM: PKCS #8, PKCS #1 or SEC1).
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Certificate authorities (PEM) client certificates may chain to for
    /// `tls_client_auth`; also sent to clients as hints. Needs --tls-cert.
    /// Client certificates stay optional either way.
    #[arg(long, requires = "tls_cert")]
    pub tls_client_ca: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ImportKeycloakArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// The realm export (JSON): one realm, or an array of them.
    #[arg(long, required_unless_present = "dir", conflicts_with = "dir")]
    pub realm_file: Option<PathBuf>,
    /// The directory `kc.sh export --dir` wrote: every `<realm>-realm.json`
    /// in it, with the users of its `<realm>-users-<n>.json`.
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Replace `${NAME}` and `${NAME:default}` in the files with the
    /// environment variable of that name, before they are read as JSON.
    #[arg(long)]
    pub replace_placeholders: bool,
    /// Do everything in a transaction, report, and roll back.
    #[arg(long)]
    pub dry_run: bool,
    /// Drop redirect URIs with a `*` wildcard (reported) instead of
    /// refusing the import. Never turned into a prefix match.
    #[arg(long)]
    pub drop_wildcard_redirects: bool,
    /// Give users with a Keycloak realm role a Hekatekey organization role:
    /// `<keycloak-role>=<owner|admin|member|viewer>`. Repeatable. Without
    /// it every user is a member.
    #[arg(long, value_name = "KEYCLOAK_ROLE=ROLE")]
    pub map_role: Vec<String>,
    /// The organization slug, when the realm name is not a valid one. For
    /// one realm only.
    #[arg(long)]
    pub slug: Option<String>,
    /// Also write the realm's deployment-wide settings (registration as
    /// signup, secure cookies). They apply to every organization. For one
    /// realm only.
    #[arg(long)]
    pub apply_global_settings: bool,
    /// The unseal passphrase, to seal what is imported like the server's own
    /// secrets: the key the realm signs SAML with, and the TOTP secrets.
    /// Without it the key is reported and left out, and the TOTP secrets are
    /// sealed at the next unseal or when the user's next code is accepted.
    #[arg(long)]
    pub unseal_passphrase_file: Option<PathBuf>,
    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    pub format: ReportFormat,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
}

#[derive(Args, Debug)]
pub struct OpenapiArgs {
    /// Fail if the file differs from the current API instead of writing it.
    #[arg(long)]
    pub check: bool,
    /// Where the document lives. Default: openapi.json.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

pub async fn run(cli: Cli) -> ExitCode {
    let result = match cli.command {
        Command::Serve(args) => serve(args, &cli.log_level, cli.log_format).await,
        Command::Init(args) => {
            let _guard = init_logging(&cli.log_level, cli.log_format, None);
            crate::init::init(args).await
        }
        Command::Openapi(args) => {
            let _guard = init_logging(&cli.log_level, cli.log_format, None);
            crate::openapi::openapi(args)
        }
        Command::ImportKeycloak(args) => {
            let _guard = init_logging(&cli.log_level, cli.log_format, None);
            crate::import_keycloak::import_keycloak(args).await
        }
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("hekatekey: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(args: ServeArgs, level: &str, format: LogFormat) -> Result<ExitCode, String> {
    let (config_path, config) = config::load(args.database.config.as_deref())?;
    let outbound = Arc::new(config.outbound.build(config_path.as_deref())?);
    let guard = init_logging(
        level,
        format,
        config
            .telemetry
            .as_ref()
            .map(|telemetry| (telemetry, &outbound)),
    )?;
    let result = crate::serve::serve_loaded(args, config_path, config, outbound).await;
    guard.shutdown();
    result
}

/// Flushes and shuts down the OpenTelemetry tracer provider on graceful exit.
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    pub fn shutdown(mut self) {
        if let Some(provider) = self.provider.take() {
            if let Err(e) = provider.shutdown() {
                eprintln!("hekatekey: flushing OpenTelemetry spans: {e}");
            }
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

/// OTLP/HTTP transport over the process's outbound connections: the
/// operator's certificate authorities and proxies apply to the collector.
/// Runs requests on a captured Tokio runtime handle so it works cleanly from
/// `BatchSpanProcessor`'s dedicated background thread.
#[derive(Debug)]
struct OtlpClient {
    outbound: Arc<Outbound>,
    handle: tokio::runtime::Handle,
}

#[async_trait]
impl HttpClient for OtlpClient {
    async fn send_bytes(
        &self,
        request: OtelRequest<Bytes>,
    ) -> Result<OtelResponse<Bytes>, HttpError> {
        let outbound = self.outbound.clone();
        let (parts, body) = request.into_parts();
        let handle = self.handle.clone();
        handle
            .spawn(async move {
                let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())?;
                let url = url::Url::parse(&parts.uri.to_string())?;
                let mut builder = outbound
                    .operator_request(method, url)
                    .timeout(Duration::from_secs(10))
                    .body(body);
                for (name, value) in &parts.headers {
                    builder = builder.header(name.as_str(), value.as_bytes());
                }
                let resp = builder.send().await?;
                let status = http::StatusCode::from_u16(resp.status().as_u16())?;
                let mut out = OtelResponse::builder().status(status);
                for (name, value) in resp.headers() {
                    if let (Ok(n), Ok(v)) = (
                        http::header::HeaderName::from_bytes(name.as_str().as_bytes()),
                        http::header::HeaderValue::from_bytes(value.as_bytes()),
                    ) {
                        out = out.header(n, v);
                    }
                }
                let resp_bytes = resp.bytes().await?;
                Ok::<_, HttpError>(out.body(resp_bytes)?)
            })
            .await
            .map_err(|e| Box::new(e) as HttpError)?
    }
}

/// The `[telemetry]` section, and the connections its collector is reached
/// through.
type Telemetry<'a> = Option<(&'a TelemetrySection, &'a Arc<Outbound>)>;

fn build_tracer_provider(telemetry: Telemetry<'_>) -> Result<SdkTracerProvider, String> {
    let outbound = telemetry.map(|(_, outbound)| outbound);
    let telemetry = telemetry.map(|(section, _)| section);
    let service_name = telemetry
        .map(TelemetrySection::service_name)
        .unwrap_or(DEFAULT_SERVICE_NAME)
        .to_string();
    let sample_ratio = telemetry
        .map(TelemetrySection::sample_ratio)
        .unwrap_or(DEFAULT_SAMPLE_RATIO);

    // `builder_empty()` never reads `OTEL_RESOURCE_ATTRIBUTES` / `OTEL_SERVICE_NAME`.
    let resource = Resource::builder_empty()
        .with_service_name(service_name)
        .build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(sample_ratio)));

    let mut builder = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler);

    let endpoint = telemetry.and_then(|t| t.otlp_endpoint.as_deref());
    if let (Some(endpoint), Some(outbound)) = (endpoint, outbound) {
        let http_client = OtlpClient {
            outbound: outbound.clone(),
            handle: tokio::runtime::Handle::current(),
        };
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_http_client(http_client)
            .with_endpoint(endpoint.to_string())
            .with_protocol(Protocol::HttpBinary)
            .build()
            .map_err(|e| format!("configuring OTLP trace exporter: {e}"))?;
        builder = builder.with_batch_exporter(exporter);
    }

    Ok(builder.build())
}

fn init_logging(
    level: &str,
    format: LogFormat,
    telemetry: Telemetry<'_>,
) -> Result<TelemetryGuard, String> {
    // Always install the W3C TraceContext propagator so `traceparent` /
    // `tracestate` extraction & injection work with or without an OTLP collector.
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());

    let provider = build_tracer_provider(telemetry)?;
    opentelemetry::global::set_tracer_provider(provider.clone());
    let tracer = provider.tracer("hekatekey");
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

    // An explicit filter, never `EnvFilter::from_default_env`: logging is
    // configured by flags like everything else.
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    let ansi = std::io::stderr().is_terminal();
    match format {
        LogFormat::Text => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .with_ansi(ansi)
                .with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(otel_layer)
                .with(fmt_layer)
                .try_init();
        }
        LogFormat::Json => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(std::io::stderr);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(otel_layer)
                .with(fmt_layer)
                .try_init();
        }
    }

    Ok(TelemetryGuard {
        provider: Some(provider),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_parses_optional_metrics_bind_flag() {
        let default_cli = Cli::try_parse_from(["hekatekey", "serve"]).expect("parse default serve");
        let Command::Serve(args) = default_cli.command else {
            panic!("expected serve command");
        };
        assert_eq!(args.metrics_bind, None);

        let with_metrics = Cli::try_parse_from([
            "hekatekey",
            "serve",
            "--bind",
            "0.0.0.0:8080",
            "--metrics-bind",
            "127.0.0.1:9090",
        ])
        .expect("parse serve with --metrics-bind");
        let Command::Serve(args) = with_metrics.command else {
            panic!("expected serve command");
        };
        assert_eq!(
            args.metrics_bind,
            Some("127.0.0.1:9090".parse::<SocketAddr>().unwrap())
        );
    }
}
