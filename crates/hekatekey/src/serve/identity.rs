//! The identity server runtime.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use hekatekey_identity::seal::PassphraseKeyProvider;
use hekatekey_server::setup::{self, NotReady};
use hekatekey_server::HekatekeyState;
use sqlx::PgPool;

use super::{bind, serve_http, Shutdown};
use crate::cli::ServeArgs;
use crate::config::{connect, database_url, read_secret_file, relative_to_config, ConfigFile};

pub async fn serve(
    args: ServeArgs,
    config_path: Option<PathBuf>,
    config: ConfigFile,
) -> Result<ExitCode, String> {
    let url = database_url(args.database.database_url.as_deref(), &config)?;
    let pool = connect(&url, args.max_connections).await?;
    match setup::ensure_initialized(&pool).await {
        Ok(()) => {}
        Err(NotReady::NotInitialized) => {
            return Err(NotReady::NotInitialized.to_string());
        }
        Err(e) => return Err(e.to_string()),
    }
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            let read = |path: &Path, what: &str| {
                std::fs::read_to_string(path)
                    .map_err(|e| format!("reading the {what} {}: {e}", path.display()))
            };
            let client_cas = match &args.tls_client_ca {
                Some(path) => Some(read(path, "client CA file")?),
                None => None,
            };
            Some(
                hekatekey_server::mtls::tls::NativeTls::from_pem(
                    &read(cert, "TLS certificate")?,
                    &read(key, "TLS private key")?,
                    client_cas.as_deref(),
                )
                .map_err(|e| format!("TLS: {e}"))?,
            )
        }
        _ => None,
    };
    let metrics_enabled = config
        .telemetry
        .as_ref()
        .is_none_or(|t| t.metrics_enabled());
    let mut state = HekatekeyState::new(pool.clone()).with_metrics_enabled(metrics_enabled);
    if let Some(tls) = &tls {
        state = state.with_client_cas(tls.client_cas().clone());
    }
    if let Some(smtp) = &config.smtp {
        let tls_mode = match smtp.tls.as_deref() {
            Some(raw) => hekatekey_server::smtp::SmtpTls::parse(raw)?,
            None => hekatekey_server::smtp::SmtpTls::StartTls,
        };
        let password = match &smtp.password_file {
            Some(path) => {
                let resolved = relative_to_config(config_path.as_deref(), path);
                Some(read_secret_file(&resolved, "SMTP password")?)
            }
            None => None,
        };
        let mailer = hekatekey_server::smtp::SmtpMailer::new(hekatekey_server::smtp::SmtpConfig {
            host: smtp.host.clone(),
            port: smtp.port.unwrap_or_else(|| tls_mode.default_port()),
            from: smtp.from.clone(),
            username: smtp.username.clone(),
            password,
            tls: tls_mode,
            timeout: Duration::from_secs(smtp.timeout_seconds.unwrap_or(10)),
        })?;
        tracing::info!(host = %smtp.host, from = %smtp.from, "SMTP mailer configured");
        state = state.with_mailer(Arc::new(mailer));
    }

    // Fail at start, not at the first request, when the stored settings
    // cannot be read.
    state
        .settings()
        .await
        .map_err(|e| format!("loading settings: {}", e.message()))?;
    match &args.unseal_passphrase_file {
        Some(path) => {
            let passphrase = read_secret_file(path, "unseal passphrase")?;
            let provider = PassphraseKeyProvider::new(&passphrase).map_err(|e| e.to_string())?;
            state
                .unseal(&provider)
                .await
                .map_err(|e| format!("unsealing: {e}"))?;
        }
        None => tracing::warn!(
            "starting sealed: tokens cannot be issued until a platform operator calls \
             POST /admin/unseal"
        ),
    }

    // Delivers Shared Signals events (a no-op pass while the transmitter is off).
    let _ssf_worker = state.spawn_ssf_worker();
    // Sends back-channel logouts for sessions that ended, however they ended.
    let _logout_worker = state.spawn_logout_worker();

    let health = health_router(pool).layer(axum::middleware::from_fn_with_state(
        state.clone(),
        hekatekey_server::telemetry::middleware,
    ));
    let app = hekatekey_server::router(state).merge(health);

    let shutdown = Shutdown::on_signal();
    let listener = bind(args.bind).await?;
    tracing::info!(
        address = %args.bind,
        tls = tls.is_some(),
        metrics_enabled,
        otlp_configured = config
            .telemetry
            .as_ref()
            .and_then(|t| t.otlp_endpoint.as_ref())
            .is_some(),
        "hekatekey listening"
    );
    listen(listener, app, tls, shutdown).await?;
    Ok(ExitCode::SUCCESS)
}

async fn listen(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: Option<hekatekey_server::mtls::tls::NativeTls>,
    mut shutdown: Shutdown,
) -> Result<(), String> {
    match tls {
        Some(tls) => hekatekey_server::mtls::tls::serve(listener, app, tls, async move {
            shutdown.wait().await;
        })
        .await
        .map_err(|e| format!("serving TLS: {e}")),
        None => serve_http(listener, app, shutdown).await,
    }
}

fn health_router(pool: PgPool) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readyz))
        .with_state(pool)
}

async fn readyz(State(pool): State<PgPool>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&pool).await {
        Ok(_) => StatusCode::OK,
        Err(e) => {
            tracing::warn!(error = %e, "readiness check failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}
