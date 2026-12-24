//! Argument parsing and the subcommands.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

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
    /// The configuration file (`database_url` and optional `[smtp]`).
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
    init_logging(&cli.log_level, cli.log_format);
    let result = match cli.command {
        Command::Init(args) => crate::init::init(args).await,
        Command::Serve(args) => crate::serve::serve(args).await,
        Command::Openapi(args) => crate::openapi::openapi(args),
        Command::ImportKeycloak(args) => crate::import_keycloak::import_keycloak(args).await,
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("hekatekey: {message}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging(level: &str, format: LogFormat) {
    // An explicit filter, never `EnvFilter::from_default_env`: logging is
    // configured by flags like everything else.
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr);
    let _ = match format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    };
}
