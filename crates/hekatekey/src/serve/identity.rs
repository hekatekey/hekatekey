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
use hekatekey_identity::smtp_server::DEFAULT_TIMEOUT;
use hekatekey_server::outbound::Outbound;
use hekatekey_server::setup::{self, NotReady};
use hekatekey_server::HekatekeyState;

use super::{bind, serve_http, Shutdown};
use crate::backend;
use crate::cli::ServeArgs;
use crate::config::{database_url, read_secret_file, relative_to_config, ConfigFile};

/// Interval between background TTL garbage-collection passes.
const PRUNE_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub async fn serve(
    args: ServeArgs,
    config_path: Option<PathBuf>,
    config: ConfigFile,
    outbound: Arc<Outbound>,
) -> Result<ExitCode, String> {
    let url = database_url(args.database.database_url.as_deref(), &config)?;
    let storage = backend::open(&url, args.max_connections, &outbound).await?;
    match setup::ensure_initialized(&storage).await {
        Ok(()) => {}
        Err(NotReady::NotInitialized) => {
            return Err(NotReady::NotInitialized.to_string());
        }
        Err(e) => return Err(e.to_string()),
    }
    tracing::info!(?outbound, "outbound connections");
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
    let mut state = HekatekeyState::with_storage(storage)
        .with_metrics_enabled(metrics_enabled)
        .with_outbound(outbound.clone());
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
            addresses: None,
            from: hekatekey_server::smtp::parse_sender(&smtp.from)?,
            reply_to: None,
            envelope_from: None,
            username: smtp.username.clone(),
            password,
            tls: tls_mode,
            timeout: smtp
                .timeout_seconds
                .map_or(DEFAULT_TIMEOUT, Duration::from_secs),
            trusted_cas: outbound.trusted_cas().to_vec(),
        })?;
        tracing::info!(host = %smtp.host, from = %smtp.from, "SMTP mailer configured");
        state = state.with_mailer(Arc::new(mailer));
    } else {
        tracing::warn!(
            "no [smtp] section in the configuration: password resets, invitations and \
             approval requests are not delivered by email"
        );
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

    let shutdown = Shutdown::on_signal();

    // Delivers Shared Signals events (a no-op pass while the transmitter is off).
    let _ssf_worker = state.spawn_ssf_worker();
    // Sends back-channel logouts for sessions that ended, however they ended.
    let _logout_worker = state.spawn_logout_worker();
    // Switches to the next signing keys once they have been published long enough.
    let _signing_key_worker = state.spawn_signing_key_worker();
    // Keeps the members who come from LDAP directories up to date.
    let _directory_worker = state.spawn_directory_worker();
    // Delivers queued CIBA ping/push callbacks with durable retries.
    let mut ciba_shutdown = shutdown.clone();
    let ciba_worker = state.spawn_ciba_worker_with_shutdown(async move {
        ciba_shutdown.wait().await;
    });
    // Periodically prunes expired ephemeral rows; exits cleanly on shutdown.
    let prune_worker = spawn_prune_worker(state.clone(), shutdown.clone());

    let health = health_router(state.clone()).layer(axum::middleware::from_fn_with_state(
        state.clone(),
        hekatekey_server::telemetry::middleware,
    ));
    let app = hekatekey_server::router(state).merge(health);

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
    let serve_result = listen(listener, app, tls, shutdown).await;
    if serve_result.is_err() {
        prune_worker.abort();
        ciba_worker.abort();
    }
    let _ = prune_worker.await;
    let _ = ciba_worker.await;
    serve_result?;
    Ok(ExitCode::SUCCESS)
}

fn spawn_prune_worker(
    state: HekatekeyState,
    mut shutdown: Shutdown,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(PRUNE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate startup tick so boot does not contend with
        // initial readiness probes.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = shutdown.wait() => {
                    tracing::info!("storage prune worker shutting down");
                    break;
                }
                _ = interval.tick() => {
                    match state.prune_expired_once().await {
                        Ok(report) => {
                            tracing::info!(
                                total_deleted = report.total_deleted,
                                "storage ttl prune pass completed"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "storage ttl prune pass failed");
                        }
                    }
                }
            }
        }
    })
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

fn health_router(state: HekatekeyState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readyz))
        .with_state(state)
}

/// Ready to take traffic: the database answers and the instance is unsealed.
/// A sealed one can sign nothing, so a load balancer should pass it by until
/// an operator unseals it (`POST /admin/unseal`, sent to that instance).
async fn readyz(State(state): State<HekatekeyState>) -> StatusCode {
    if state.is_sealed() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    match state.diagnostics().ping().await {
        Ok(()) => StatusCode::OK,
        Err(e) => {
            tracing::warn!(error = %e, "readiness check failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}
