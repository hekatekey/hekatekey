//! Argument parsing and the subcommands.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use clap::{Args, Parser, Subcommand, ValueEnum};
use hekatekey_server::outbound::Outbound;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_http::{
    Bytes, HttpClient, HttpError, Request as OtelRequest, Response as OtelResponse,
};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use opentelemetry_sdk::Resource;
use serde::Deserialize;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{self, OtlpAuth, TelemetrySection, DEFAULT_SAMPLE_RATIO, DEFAULT_SERVICE_NAME};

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
    /// Import a Keycloak realm export (what `kc.sh export` writes to a file or
    /// a directory, or the admin console's partial export) into an
    /// organization whose slug is the realm name, in one transaction for
    /// each realm.
    /// Passwords keep working (rehashed to Argon2id at first sign-in).
    /// Re-running updates in place. Exits 3, writing nothing, when the
    /// report of a realm has errors.
    ImportKeycloak(ImportKeycloakArgs),
    /// Run the Model Context Protocol (MCP) JSON-RPC 2.0 stdio server,
    /// exposing Hekatekey identity, Keycloak Admin API, PQC, federation,
    /// authentication flow, UMA 2.0, and audit operations as MCP tools.
    Mcp(McpArgs),
}

#[derive(Args, Debug)]
pub struct DatabaseArgs {
    /// Storage URL; its scheme chooses the backend (`postgres://...`, `mongodb://...`,
    /// native Firestore `firestore://<project>/<database>`, or `dynamodb://...`).
    /// Overrides the configuration file.
    #[arg(long)]
    pub database_url: Option<String>,
    /// The configuration file (`database_url` and optional `[smtp]`,
    /// `[outbound]` and `[telemetry]`).
    /// Default: ./hekatekey.toml when it exists.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RootKeyProviderArg {
    /// Classical Argon2id + AES-256-GCM passphrase sealing.
    Passphrase,
    /// Post-quantum hybrid FIPS 203 ML-KEM-768 + Argon2id + AES-256-GCM sealing.
    #[value(name = "hybrid-ml-kem-768")]
    HybridMlKem768,
}

#[derive(Args, Debug)]
pub struct InitArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,
    /// A TOML or JSON file with the operator, organization and settings,
    /// for unattended initialization. Without it, `init` asks.
    #[arg(long)]
    pub seed: Option<PathBuf>,
    /// Root-key sealing provider (`passphrase` or `hybrid-ml-kem-768`).
    /// Defaults to `hybrid-ml-kem-768` when `--unseal-ml-kem-seed-file` (or
    /// `unseal_ml_kem_seed_file` in the seed) is provided, else `passphrase`.
    #[arg(long, value_enum)]
    pub root_key_provider: Option<RootKeyProviderArg>,
    /// A file holding the unseal passphrase to seal the root key with.
    #[arg(long)]
    pub unseal_passphrase_file: Option<PathBuf>,
    /// A file holding the 64-byte ML-KEM-768 private seed (128 hex chars or
    /// base64) for post-quantum hybrid root-key sealing (`hybrid-ml-kem-768`).
    #[arg(long)]
    pub unseal_ml_kem_seed_file: Option<PathBuf>,
    /// For `dynamodb://` targets, create the single-table schema (with GSIs
    /// and TTL) if it does not exist yet.
    #[arg(long)]
    pub create_table: bool,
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
    /// Unseal a `hybrid-ml-kem-768` sealed root key together with
    /// `--unseal-passphrase-file`, using the 64-byte ML-KEM-768 seed (hex or
    /// base64) stored in this file.
    #[arg(long, requires = "unseal_passphrase_file")]
    pub unseal_ml_kem_seed_file: Option<PathBuf>,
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
    /// Restrict native TLS to TLS 1.3 with post-quantum hybrid
    /// `X25519MLKEM768` key exchange only, rejecting TLS 1.2 and
    /// classical-only key exchange groups. Can also be enabled via the
    /// `HEKATEKEY_TLS_PQC_ONLY` environment variable (`1`/`true`). Needs
    /// `--tls-cert`.
    #[arg(long, requires = "tls_cert")]
    pub tls_pqc_only: bool,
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
    /// The 64-byte ML-KEM-768 seed file when the deployment root key was
    /// sealed with `hybrid-ml-kem-768`.
    #[arg(long, requires = "unseal_passphrase_file")]
    pub unseal_ml_kem_seed_file: Option<PathBuf>,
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

#[derive(Args, Debug)]
pub struct McpArgs {
    /// Base URL of the Hekatekey server (`https://...` or loopback `http://...`).
    /// Falls back to `HEKATEKEY_URL`.
    #[arg(long)]
    pub url: Option<String>,
    /// Static Bearer token (API key `wsk_...` or admin JWT).
    /// Prefer setting `HEKATEKEY_TOKEN` in the environment instead of CLI flags.
    #[arg(long)]
    pub token: Option<String>,
    /// OAuth 2.0 `client_credentials` client ID. Falls back to `HEKATEKEY_CLIENT_ID`.
    #[arg(long)]
    pub client_id: Option<String>,
    /// OAuth 2.0 `client_credentials` client secret.
    /// Prefer setting `HEKATEKEY_CLIENT_SECRET` in the environment instead of CLI flags.
    #[arg(long)]
    pub client_secret: Option<String>,
    /// Realm used for OAuth 2.0 `client_credentials` token requests (default `master`).
    /// Falls back to `HEKATEKEY_AUTH_REALM`.
    #[arg(long)]
    pub auth_realm: Option<String>,
    /// Restrict the MCP server to read-only tools, hiding and blocking all
    /// mutating and destructive operations. Also enabled by `HEKATEKEY_MCP_READ_ONLY=true`.
    #[arg(long)]
    pub read_only: bool,
    /// Permit plain `http://` connections to non-loopback hosts (local development only).
    /// Also enabled by `HEKATEKEY_MCP_ALLOW_INSECURE_HTTP=true`.
    #[arg(long)]
    pub allow_insecure_http: bool,
    /// HTTP request timeout in seconds (1..=300, default 30).
    /// Falls back to `HEKATEKEY_MCP_TIMEOUT_SECS`.
    #[arg(long)]
    pub timeout_secs: Option<u64>,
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
        Command::Mcp(args) => {
            let _guard = init_logging(&cli.log_level, cli.log_format, None);
            crate::mcp::run_mcp(args).await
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

const GCP_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const GCP_METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const GCP_METADATA_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const GCP_METADATA_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const GCP_METADATA_MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_OTLP_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

struct CachedBearerToken {
    header_value: http::header::HeaderValue,
    refresh_at: Instant,
}

/// Fetches and caches short-lived OAuth 2.0 Bearer tokens from the GCP
/// instance metadata server without going through outbound proxies or
/// following HTTP redirects.
struct GcpMetadataTokenCache {
    client: reqwest::Client,
    url: String,
    cached: tokio::sync::Mutex<Option<CachedBearerToken>>,
}

impl std::fmt::Debug for GcpMetadataTokenCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpMetadataTokenCache")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl GcpMetadataTokenCache {
    fn new(url: impl Into<String>) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(GCP_METADATA_TIMEOUT)
            .build()
            .map_err(|e| format!("building GCP metadata HTTP client: {e}"))?;
        Ok(Self {
            client,
            url: url.into(),
            cached: tokio::sync::Mutex::new(None),
        })
    }

    async fn bearer_header(&self) -> Result<http::header::HeaderValue, HttpError> {
        let mut guard = self.cached.lock().await;
        let now = Instant::now();
        if let Some(entry) = guard.as_ref() {
            if now < entry.refresh_at {
                return Ok(entry.header_value.clone());
            }
        }
        let mut resp = self
            .client
            .get(&self.url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("GCP metadata server returned HTTP {status}").into());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if body.len().saturating_add(chunk.len()) > GCP_METADATA_MAX_BODY_BYTES {
                return Err("GCP metadata token response exceeded size limit".into());
            }
            body.extend_from_slice(&chunk);
        }
        let parsed: MetadataTokenResponse = serde_json::from_slice(&body)
            .map_err(|_| "invalid JSON from GCP metadata token endpoint")?;
        if parsed.access_token.is_empty() {
            return Err("GCP metadata token endpoint returned an empty access_token".into());
        }
        let mut header_value =
            http::header::HeaderValue::from_str(&format!("Bearer {}", parsed.access_token))
                .map_err(|_| "GCP metadata access_token is not a valid HTTP header value")?;
        header_value.set_sensitive(true);
        let ttl = Duration::from_secs(parsed.expires_in).min(GCP_METADATA_MAX_TTL);
        let refresh_after = ttl.saturating_sub(GCP_METADATA_REFRESH_MARGIN);
        let refresh_at = Instant::now() + refresh_after;
        *guard = Some(CachedBearerToken {
            header_value: header_value.clone(),
            refresh_at,
        });
        Ok(header_value)
    }

    async fn invalidate(&self, failed: &http::header::HeaderValue) {
        let mut guard = self.cached.lock().await;
        if guard.as_ref().is_some_and(|e| e.header_value == failed) {
            *guard = None;
        }
    }
}

/// OTLP/HTTP transport over the process's outbound connections: the
/// operator's certificate authorities and proxies apply to the collector.
/// Runs requests on a captured Tokio runtime handle so it works cleanly from
/// `BatchSpanProcessor`'s dedicated background thread.
struct OtlpClient {
    outbound: Arc<Outbound>,
    handle: tokio::runtime::Handle,
    extra_headers: Arc<Vec<(http::header::HeaderName, http::header::HeaderValue)>>,
    auth: Option<Arc<GcpMetadataTokenCache>>,
}

impl std::fmt::Debug for OtlpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self
            .extra_headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        f.debug_struct("OtlpClient")
            .field("outbound", &self.outbound)
            .field("extra_headers", &header_names)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl HttpClient for OtlpClient {
    async fn send_bytes(
        &self,
        request: OtelRequest<Bytes>,
    ) -> Result<OtelResponse<Bytes>, HttpError> {
        let outbound = self.outbound.clone();
        let extra_headers = self.extra_headers.clone();
        let auth = self.auth.clone();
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
                for (name, value) in extra_headers.iter() {
                    builder = builder.header(name.as_str(), value.as_bytes());
                }
                let bearer = match &auth {
                    Some(cache) => {
                        let header = cache.bearer_header().await?;
                        builder =
                            builder.header(http::header::AUTHORIZATION.as_str(), header.as_bytes());
                        Some(header)
                    }
                    None => None,
                };
                let mut resp = builder.send().await?;
                let status = http::StatusCode::from_u16(resp.status().as_u16())?;
                if status == http::StatusCode::UNAUTHORIZED {
                    if let (Some(cache), Some(token)) = (&auth, &bearer) {
                        cache.invalidate(token).await;
                    }
                }
                let mut out = OtelResponse::builder().status(status);
                for (name, value) in resp.headers() {
                    if let (Ok(n), Ok(v)) = (
                        http::header::HeaderName::from_bytes(name.as_str().as_bytes()),
                        http::header::HeaderValue::from_bytes(value.as_bytes()),
                    ) {
                        out = out.header(n, v);
                    }
                }
                let mut resp_bytes = Vec::new();
                while let Some(chunk) = resp.chunk().await? {
                    if resp_bytes.len().saturating_add(chunk.len()) > MAX_OTLP_RESPONSE_BYTES {
                        return Err("OTLP collector response exceeded 1 MiB limit".into());
                    }
                    resp_bytes.extend_from_slice(&chunk);
                }
                Ok::<_, HttpError>(out.body(Bytes::from(resp_bytes))?)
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
    let mut resource_builder = Resource::builder_empty().with_service_name(service_name);
    if let Some(section) = telemetry {
        if !section.resource_attributes.is_empty() {
            let attributes: Vec<KeyValue> = section
                .resource_attributes
                .iter()
                .map(|(k, v)| KeyValue::new(k.clone(), v.clone()))
                .collect();
            resource_builder = resource_builder.with_attributes(attributes);
        }
    }
    let resource = resource_builder.build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(sample_ratio)));

    let mut builder = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler);

    let endpoint = telemetry.and_then(|t| t.otlp_endpoint.as_deref());
    if let (Some(endpoint), Some(outbound)) = (endpoint, outbound) {
        let mut extra_headers = Vec::new();
        let mut auth = None;
        if let Some(section) = telemetry {
            for (name, value) in &section.otlp_headers {
                let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| format!("invalid `telemetry.otlp_headers` name: {e}"))?;
                let mut header_value = http::header::HeaderValue::from_str(value)
                    .map_err(|_| format!("invalid `telemetry.otlp_headers` value for `{name}`"))?;
                header_value.set_sensitive(true);
                extra_headers.push((header_name, header_value));
            }
            if let Some(OtlpAuth::GcpMetadata) = section.otlp_auth {
                auth = Some(Arc::new(GcpMetadataTokenCache::new(
                    GCP_METADATA_TOKEN_URL,
                )?));
            }
        }
        let http_client = OtlpClient {
            outbound: outbound.clone(),
            handle: tokio::runtime::Handle::current(),
            extra_headers: Arc::new(extra_headers),
            auth,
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

    #[tokio::test]
    async fn otlp_client_caches_gcp_metadata_token_revalidates_on_401_and_sends_headers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let metadata_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metadata_addr = metadata_listener.local_addr().unwrap();
        let metadata_hits = Arc::new(AtomicUsize::new(0));
        let metadata_hits_server = metadata_hits.clone();
        let metadata_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = metadata_listener.accept().await else {
                    break;
                };
                let hit = metadata_hits_server.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.to_ascii_lowercase()
                        .contains("metadata-flavor: google\r\n"),
                    "missing Metadata-Flavor header: {req}"
                );
                let body = format!(r#"{{"access_token":"tok-{hit}","expires_in":3600}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector_listener.local_addr().unwrap();
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_server = seen.clone();
        let collector_hits = Arc::new(AtomicUsize::new(0));
        let collector_hits_server = collector_hits.clone();
        let collector_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = collector_listener.accept().await else {
                    break;
                };
                let hit = collector_hits_server.fetch_add(1, Ordering::SeqCst) + 1;
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                seen_server.lock().await.push(req);
                let status = if hit == 2 {
                    "401 Unauthorized"
                } else {
                    "200 OK"
                };
                let resp =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let cache =
            Arc::new(GcpMetadataTokenCache::new(format!("http://{metadata_addr}/token")).unwrap());
        let client = OtlpClient {
            outbound: Arc::new(Outbound::default()),
            handle: tokio::runtime::Handle::current(),
            extra_headers: Arc::new(vec![(
                http::header::HeaderName::from_static("x-goog-user-project"),
                http::header::HeaderValue::from_static("example-project"),
            )]),
            auth: Some(cache),
        };
        assert!(!format!("{client:?}").contains("example-project"));

        let send_once = || {
            let req = OtelRequest::builder()
                .method("POST")
                .uri(format!("http://{collector_addr}/v1/traces"))
                .body(Bytes::from_static(b"proto"))
                .unwrap();
            client.send_bytes(req)
        };

        // First call fetches tok-1; second reuses cached tok-1 and gets 401 -> invalidates cache.
        assert_eq!(send_once().await.unwrap().status(), http::StatusCode::OK);
        assert_eq!(
            send_once().await.unwrap().status(),
            http::StatusCode::UNAUTHORIZED
        );
        assert_eq!(metadata_hits.load(Ordering::SeqCst), 1);

        // Third call fetches fresh tok-2 after 401 invalidation.
        assert_eq!(send_once().await.unwrap().status(), http::StatusCode::OK);
        assert_eq!(metadata_hits.load(Ordering::SeqCst), 2);

        let recorded = seen.lock().await;
        assert_eq!(recorded.len(), 3);
        assert!(recorded[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-1\r\n"));
        assert!(recorded[0]
            .to_ascii_lowercase()
            .contains("x-goog-user-project: example-project\r\n"));
        assert!(recorded[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-1\r\n"));
        assert!(recorded[2]
            .to_ascii_lowercase()
            .contains("authorization: bearer tok-2\r\n"));

        metadata_task.abort();
        collector_task.abort();
    }

    #[tokio::test]
    async fn build_tracer_provider_accepts_resource_attributes_and_gcp_metadata_auth() {
        let mut section = TelemetrySection {
            otlp_endpoint: Some("https://telemetry.googleapis.com/v1/traces".into()),
            otlp_auth: Some(OtlpAuth::GcpMetadata),
            service_name: Some("hekatekey-auth".into()),
            sample_ratio: Some(0.5),
            ..TelemetrySection::default()
        };
        section
            .resource_attributes
            .insert("gcp.project_id".into(), "example-project".into());
        section
            .otlp_headers
            .insert("x-goog-user-project".into(), "example-project".into());
        let outbound = Arc::new(Outbound::default());
        let provider = build_tracer_provider(Some((&section, &outbound)))
            .expect("builds provider with resource attributes and gcp_metadata auth");
        let _ = provider.shutdown();
    }
}
