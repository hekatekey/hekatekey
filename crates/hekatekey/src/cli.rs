//! Argument parsing and the subcommands.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use async_trait::async_trait;
use clap::{Args, Parser, Subcommand, ValueEnum};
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
                  `hekatekey init` once against an empty PostgreSQL database, then \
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
    /// Import a Keycloak realm export (`kc.sh export --realm <realm> --users
    /// realm_file`, or the admin console's partial export) into an
    /// organization whose slug is the realm name, in one transaction.
    /// Passwords keep working (rehashed to Argon2id at first sign-in).
    /// Re-running updates in place. Exits 3, writing nothing, when the
    /// report has errors.
    ImportKeycloak(ImportKeycloakArgs),
}

#[derive(Args, Debug)]
pub struct DatabaseArgs {
    /// Postgres connection URL. Overrides the configuration file.
    #[arg(long)]
    pub database_url: Option<String>,
    /// The configuration file (`database_url` and optional `[smtp]` and
    /// `[telemetry]`).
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
    /// The realm export (JSON).
    #[arg(long)]
    pub realm_file: PathBuf,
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
    /// The organization slug, when the realm name is not a valid one.
    #[arg(long)]
    pub slug: Option<String>,
    /// Also write the realm's deployment-wide settings (brute-force
    /// detection as lockout, registration as signup, secure cookies). They
    /// apply to every organization.
    #[arg(long)]
    pub apply_global_settings: bool,
    /// The unseal passphrase, to keep the key the realm signs SAML with:
    /// it is sealed like the server's own keys. Without it the key is
    /// reported and left out.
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
        Command::Serve(args) => match config::load(args.database.config.as_deref()) {
            Ok((config_path, cfg)) => {
                match init_logging(&cli.log_level, cli.log_format, cfg.telemetry.as_ref()) {
                    Ok(guard) => {
                        let res = crate::serve::serve_loaded(args, config_path, cfg).await;
                        guard.shutdown();
                        res
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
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

/// OTLP/HTTP transport backed by the workspace `reqwest::Client` (rustls over
/// AWS-LC with post-quantum hybrid TLS 1.3; zero `ring` or `native-tls`).
/// Runs requests on a captured Tokio runtime handle so it works cleanly from
/// `BatchSpanProcessor`'s dedicated background thread.
#[derive(Debug)]
struct ReqwestOtlpClient {
    client: reqwest::Client,
    handle: tokio::runtime::Handle,
}

impl ReqwestOtlpClient {
    fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("hekatekey/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("building OTLP HTTP client: {e}"))?;
        Ok(Self {
            client,
            handle: tokio::runtime::Handle::current(),
        })
    }
}

#[async_trait]
impl HttpClient for ReqwestOtlpClient {
    async fn send_bytes(
        &self,
        request: OtelRequest<Bytes>,
    ) -> Result<OtelResponse<Bytes>, HttpError> {
        let client = self.client.clone();
        let (parts, body) = request.into_parts();
        let handle = self.handle.clone();
        handle
            .spawn(async move {
                let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())?;
                let mut builder = client.request(method, parts.uri.to_string()).body(body);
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

fn build_tracer_provider(
    telemetry: Option<&TelemetrySection>,
) -> Result<SdkTracerProvider, String> {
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

    if let Some(endpoint) = telemetry.and_then(|t| t.otlp_endpoint.as_deref()) {
        let http_client = ReqwestOtlpClient::new()?;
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
    telemetry: Option<&TelemetrySection>,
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
