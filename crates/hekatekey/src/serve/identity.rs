//! The identity server runtime.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use hekatekey_identity::mailer::Mailer;
use hekatekey_identity::otp_channel::{EmailOtpAdapter, OtpSender};
use hekatekey_identity::smtp_server::DEFAULT_TIMEOUT;
use hekatekey_server::otp_adapters::meta_whatsapp::{
    MetaWhatsAppConfig, MetaWhatsAppOtpAdapter, DEFAULT_META_GRAPH_API_BASE,
    DEFAULT_META_GRAPH_API_VERSION, DEFAULT_META_TEMPLATE_LANGUAGE, DEFAULT_META_WHATSAPP_TIMEOUT,
};
use hekatekey_server::otp_adapters::telegram::{
    TelegramConfig, TelegramOtpAdapter, DEFAULT_TELEGRAM_TIMEOUT,
};
use hekatekey_server::otp_adapters::webhook::{
    WebhookOtpAdapter, WebhookOtpConfig, DEFAULT_WEBHOOK_TIMEOUT,
};
use hekatekey_server::otp_adapters::CompositeOtpSender;
use hekatekey_server::outbound::Outbound;
use hekatekey_server::setup::{self, NotReady};
use hekatekey_server::HekatekeyState;
use zeroize::Zeroizing;

use super::{bind, serve_http, Shutdown};
use crate::backend;
use crate::cli::ServeArgs;
use crate::config::{
    database_url, read_secret_file, relative_to_config, unseal_provider_from_files, ConfigFile,
};

/// Interval between background TTL garbage-collection passes.
const PRUNE_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Upper bound on startup jitter added before the periodic prune schedule so
/// replicas booted together do not contend on the same prune window.
const PRUNE_JITTER_MAX: Duration = Duration::from_secs(60);

/// Total time allowed from SIGINT/SIGTERM for listener drain plus all
/// background workers to exit cleanly before remaining workers are aborted.
/// Leaves headroom below the Helm chart's 45s `terminationGracePeriodSeconds`
/// (including its 5s `preStop` sleep).
const SHUTDOWN_DRAIN_DEADLINE: Duration = Duration::from_secs(30);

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
    let tls_pqc_only = args.tls_pqc_only || parse_env_bool("HEKATEKEY_TLS_PQC_ONLY")?;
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
            if tls_pqc_only {
                tracing::info!(
                    "native TLS restricted to TLS 1.3 with X25519MLKEM768 key exchange only"
                );
            }
            Some(
                hekatekey_server::mtls::tls::NativeTls::from_pem_with_options(
                    &read(cert, "TLS certificate")?,
                    &read(key, "TLS private key")?,
                    client_cas.as_deref(),
                    tls_pqc_only,
                )
                .map_err(|e| format!("TLS: {e}"))?,
            )
        }
        _ => {
            if tls_pqc_only {
                return Err(
                    "HEKATEKEY_TLS_PQC_ONLY / --tls-pqc-only requires --tls-cert and --tls-key"
                        .to_string(),
                );
            }
            None
        }
    };
    let metrics_bind = resolve_metrics_bind(args.bind, args.metrics_bind, &config)?;
    let mut state = HekatekeyState::with_storage(storage).with_outbound(outbound.clone());
    if let Some(tls) = &tls {
        state = state.with_client_cas(tls.client_cas().clone());
    }
    let configured_mailer: Option<Arc<dyn Mailer>> = if let Some(smtp) = &config.smtp {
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
        let mailer = Arc::new(hekatekey_server::smtp::SmtpMailer::new(
            hekatekey_server::smtp::SmtpConfig {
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
            },
        )?);
        tracing::info!(host = %smtp.host, from = %smtp.from, "SMTP mailer configured");
        state = state.with_mailer(mailer.clone());
        Some(mailer)
    } else {
        tracing::warn!(
            "no [smtp] section in the configuration: password resets, invitations and \
             approval requests are not delivered by email"
        );
        None
    };

    if let Some(otp_cfg) = &config.otp {
        let mut composite = CompositeOtpSender::new();
        let email_enabled = otp_cfg.email_enabled.unwrap_or(configured_mailer.is_some());
        if email_enabled {
            if let Some(mailer) = &configured_mailer {
                composite = composite.with_email(Arc::new(EmailOtpAdapter::new(mailer.clone())));
            } else {
                tracing::warn!(
                    "otp.email_enabled = true but no [smtp] mailer is configured; email OTP will not deliver externally"
                );
            }
        }
        if let Some(wa) = &otp_cfg.whatsapp {
            let token = resolve_otp_secret(
                wa.access_token.as_deref(),
                wa.access_token_env.as_deref(),
                wa.access_token_file.as_deref(),
                config_path.as_deref(),
                "Meta WhatsApp access token",
            )?;
            let adapter = MetaWhatsAppOtpAdapter::new(
                MetaWhatsAppConfig {
                    phone_number_id: wa.phone_number_id.clone(),
                    access_token: token,
                    template_name: wa.template_name.clone(),
                    template_language: wa
                        .template_language
                        .clone()
                        .unwrap_or_else(|| DEFAULT_META_TEMPLATE_LANGUAGE.to_string()),
                    include_button_param: wa.include_button_param.unwrap_or(true),
                    api_version: wa
                        .api_version
                        .clone()
                        .unwrap_or_else(|| DEFAULT_META_GRAPH_API_VERSION.to_string()),
                    api_base_url: wa
                        .api_base_url
                        .clone()
                        .unwrap_or_else(|| DEFAULT_META_GRAPH_API_BASE.to_string()),
                    timeout: wa
                        .timeout_seconds
                        .map_or(DEFAULT_META_WHATSAPP_TIMEOUT, Duration::from_secs),
                },
                outbound.clone(),
            )
            .map_err(|e| format!("`[otp.whatsapp]`: {e}"))?;
            composite = composite.with_adapter(Arc::new(adapter));
        }
        if let Some(tg) = &otp_cfg.telegram {
            let token = resolve_otp_secret(
                tg.token.as_deref(),
                tg.token_env.as_deref(),
                tg.token_file.as_deref(),
                config_path.as_deref(),
                "Telegram OTP token",
            )?;
            let mode = tg.parsed_mode()?;
            let adapter = TelegramOtpAdapter::new(
                TelegramConfig {
                    mode,
                    token,
                    api_base_url: tg.api_base_url.clone(),
                    timeout: tg
                        .timeout_seconds
                        .map_or(DEFAULT_TELEGRAM_TIMEOUT, Duration::from_secs),
                },
                outbound.clone(),
            )
            .map_err(|e| format!("`[otp.telegram]`: {e}"))?;
            composite = composite.with_adapter(Arc::new(adapter));
        }
        if let Some(wh) = &otp_cfg.webhook {
            let secret = resolve_otp_secret(
                wh.signing_secret.as_deref(),
                wh.signing_secret_env.as_deref(),
                wh.signing_secret_file.as_deref(),
                config_path.as_deref(),
                "OTP webhook signing secret",
            )?;
            let channels = wh.parsed_channels()?;
            let adapter = WebhookOtpAdapter::new(
                WebhookOtpConfig {
                    url: wh.url.clone(),
                    signing_secret: secret,
                    channels,
                    timeout: wh
                        .timeout_seconds
                        .map_or(DEFAULT_WEBHOOK_TIMEOUT, Duration::from_secs),
                    allow_private: false,
                },
                outbound.clone(),
            )
            .map_err(|e| format!("`[otp.webhook]`: {e}"))?;
            composite = composite.with_adapter(Arc::new(adapter));
        }
        let channels: Vec<&'static str> = composite
            .enabled_channels()
            .into_iter()
            .map(|c| c.as_str())
            .collect();
        tracing::info!(?channels, "OTP sender configured");
        state = state.with_otp_sender(Arc::new(composite));
    }

    // Fail at start, not at the first request, when the stored settings
    // cannot be read.
    state
        .settings()
        .await
        .map_err(|e| format!("loading settings: {}", e.message()))?;
    match &args.unseal_passphrase_file {
        Some(path) => {
            let provider =
                unseal_provider_from_files(path, args.unseal_ml_kem_seed_file.as_deref())?;
            state
                .unseal(provider.as_ref())
                .await
                .map_err(|e| format!("unsealing: {e}"))?;
        }
        None => tracing::warn!(
            "starting sealed: tokens cannot be issued until a platform operator calls \
             POST /admin/unseal"
        ),
    }

    let listener = bind(args.bind).await?;
    let metrics_listener = match metrics_bind {
        Some(addr) => Some(bind(addr).await?),
        None => None,
    };
    let shutdown = Shutdown::on_signal();
    let shutdown_signal = || {
        let mut s = shutdown.clone();
        async move {
            s.wait().await;
        }
    };

    // Delivers Shared Signals events (a no-op pass while the transmitter is off).
    let ssf_worker = state.spawn_ssf_worker_with_shutdown(shutdown_signal());
    // Sends back-channel logouts for sessions that ended, however they ended.
    let logout_worker = state.spawn_logout_worker_with_shutdown(shutdown_signal());
    // Switches to the next signing keys once they have been published long enough.
    let signing_key_worker = state.spawn_signing_key_worker_with_shutdown(shutdown_signal());
    // Keeps the members who come from LDAP directories up to date.
    let directory_worker = state.spawn_directory_worker_with_shutdown(shutdown_signal());
    // Delivers queued CIBA ping/push callbacks with durable retries.
    let ciba_worker = state.spawn_ciba_worker_with_shutdown(shutdown_signal());
    // Periodically prunes expired ephemeral rows; exits cleanly on shutdown.
    let prune_worker = spawn_prune_worker(state.clone(), shutdown.clone());

    let health = health_router(state.clone()).layer(axum::middleware::from_fn_with_state(
        state.clone(),
        hekatekey_server::telemetry::middleware,
    ));
    let metrics_app = metrics_listener
        .as_ref()
        .map(|_| hekatekey_server::metrics_router(state.clone()));
    let app = hekatekey_server::router(state).merge(health);

    tracing::info!(
        address = %args.bind,
        tls = tls.is_some(),
        metrics_bind = metrics_bind.map(|addr| addr.to_string()),
        otlp_configured = config
            .telemetry
            .as_ref()
            .and_then(|t| t.otlp_endpoint.as_ref())
            .is_some(),
        "hekatekey listening"
    );
    let main_shutdown = shutdown.clone();
    let main_fut = async move {
        let res = listen(listener, app, tls, main_shutdown.clone()).await;
        main_shutdown.trigger();
        res
    };
    let metrics_shutdown = shutdown.clone();
    let metrics_fut = async move {
        match (metrics_listener, metrics_app) {
            (Some(metrics_listener), Some(metrics_app)) => {
                let res = serve_http(metrics_listener, metrics_app, metrics_shutdown.clone()).await;
                metrics_shutdown.trigger();
                res
            }
            _ => Ok(()),
        }
    };
    let (main_res, metrics_res) = tokio::join!(main_fut, metrics_fut);
    let serve_result = main_res.and(metrics_res);
    let workers = vec![
        ("ssf", ssf_worker),
        ("logout", logout_worker),
        ("signing_key", signing_key_worker),
        ("directory_sync", directory_worker),
        ("ciba", ciba_worker),
        ("storage_prune", prune_worker),
    ];
    if serve_result.is_err() {
        for (_, worker) in &workers {
            worker.abort();
        }
        for (_, worker) in workers {
            let _ = worker.await;
        }
    } else {
        let remaining = shutdown
            .triggered_at()
            .map(|started| SHUTDOWN_DRAIN_DEADLINE.saturating_sub(started.elapsed()))
            .unwrap_or(SHUTDOWN_DRAIN_DEADLINE);
        drain_workers(workers, remaining).await;
    }
    serve_result?;
    Ok(ExitCode::SUCCESS)
}

/// Wait for all background workers to exit within one shared `budget`. Any
/// worker still running when the budget expires is aborted and logged by name.
async fn drain_workers(
    workers: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
    budget: Duration,
) {
    let abort_handles: Vec<(&'static str, tokio::task::AbortHandle)> = workers
        .iter()
        .map(|(name, handle)| (*name, handle.abort_handle()))
        .collect();
    let mut join_all = tokio::task::JoinSet::new();
    for (idx, (_, handle)) in workers.into_iter().enumerate() {
        join_all.spawn(async move {
            let _ = handle.await;
            idx
        });
    }
    let mut finished = vec![false; abort_handles.len()];
    let deadline = tokio::time::sleep(budget);
    tokio::pin!(deadline);
    loop {
        if finished.iter().all(|done| *done) {
            return;
        }
        tokio::select! {
            biased;
            Some(res) = join_all.join_next() => {
                if let Ok(idx) = res {
                    finished[idx] = true;
                }
            }
            _ = &mut deadline => {
                for (idx, (name, abort_handle)) in abort_handles.iter().enumerate() {
                    if !finished[idx] {
                        tracing::warn!(
                            worker = *name,
                            "background worker did not exit before shutdown deadline; aborting"
                        );
                        abort_handle.abort();
                    }
                }
                while join_all.join_next().await.is_some() {}
                return;
            }
        }
    }
}

fn prune_startup_jitter() -> Duration {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    let sample = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    Duration::from_millis(sample % PRUNE_JITTER_MAX.as_millis() as u64)
}

fn spawn_prune_worker(
    state: HekatekeyState,
    mut shutdown: Shutdown,
) -> tokio::task::JoinHandle<()> {
    let jitter = prune_startup_jitter();
    tokio::spawn(async move {
        tokio::select! {
            _ = shutdown.wait() => {
                tracing::info!("storage prune worker shutting down");
                return;
            }
            _ = tokio::time::sleep(jitter) => {}
        }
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

/// Resolve the dedicated metrics listener address: `--metrics-bind` wins over
/// `[telemetry].metrics_bind`, and it must never share `--bind`.
fn resolve_metrics_bind(
    public_bind: SocketAddr,
    flag: Option<SocketAddr>,
    config: &ConfigFile,
) -> Result<Option<SocketAddr>, String> {
    let resolved = flag.or_else(|| config.telemetry.as_ref().and_then(|t| t.metrics_bind()));
    if let Some(addr) = resolved {
        let same_family_wildcard_port_collision = addr.port() != 0
            && addr.port() == public_bind.port()
            && addr.is_ipv4() == public_bind.is_ipv4()
            && (addr.ip().is_unspecified() || public_bind.ip().is_unspecified());
        if addr == public_bind || same_family_wildcard_port_collision {
            return Err(format!(
                "`metrics_bind` ({addr}) must be a different address from `--bind` ({public_bind})"
            ));
        }
    }
    Ok(resolved)
}

/// Parse an optional boolean environment variable (`1`/`true`/`yes`/`on` vs
/// `0`/`false`/`no`/`off`, case-insensitive). Absent or empty returns `false`.
fn parse_env_bool(name: &str) -> Result<bool, String> {
    match std::env::var(name) {
        Ok(raw) => parse_bool_flag(name, &raw),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} must be valid UTF-8 (`true` or `false`)"))
        }
    }
}

fn parse_bool_flag(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "off" => Ok(false),
        "1" | "true" | "yes" | "on" => Ok(true),
        _ => Err(format!(
            "{name} must be a boolean (`true`/`false`/`1`/`0`), got {raw:?}"
        )),
    }
}

fn resolve_otp_secret(
    inline: Option<&str>,
    env_var: Option<&str>,
    file_path: Option<&Path>,
    config_path: Option<&Path>,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    if let Some(var) = env_var.map(str::trim).filter(|s| !s.is_empty()) {
        let val = std::env::var(var)
            .map_err(|_| format!("environment variable `{var}` for {label} is not set"))?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(format!("environment variable `{var}` for {label} is empty"));
        }
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    if let Some(path) = file_path {
        let resolved = relative_to_config(config_path, path);
        return read_secret_file(&resolved, label).map(Zeroizing::new);
    }
    if let Some(raw) = inline.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Zeroizing::new(raw.to_string()));
    }
    Err(format!("{label} is not configured"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config_file;

    #[test]
    fn resolve_metrics_bind_defaults_off_and_rejects_public_bind() {
        let public: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let wildcard_public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let metrics_file: SocketAddr = "127.0.0.1:9090".parse().unwrap();
        let metrics_flag: SocketAddr = "127.0.0.1:9091".parse().unwrap();

        let empty = ConfigFile::default();
        assert_eq!(resolve_metrics_bind(public, None, &empty).unwrap(), None);
        assert_eq!(
            resolve_metrics_bind(public, Some(metrics_flag), &empty).unwrap(),
            Some(metrics_flag)
        );

        let with_file = parse_config_file("[telemetry]\nmetrics_bind = \"127.0.0.1:9090\"\n")
            .expect("valid config");
        assert_eq!(
            resolve_metrics_bind(public, None, &with_file).unwrap(),
            Some(metrics_file)
        );
        assert_eq!(
            resolve_metrics_bind(public, Some(metrics_flag), &with_file).unwrap(),
            Some(metrics_flag)
        );

        let collision = resolve_metrics_bind(public, Some(public), &empty).unwrap_err();
        assert!(collision.contains("--bind"), "{collision}");

        let wildcard_collision =
            resolve_metrics_bind(wildcard_public, Some(public), &empty).unwrap_err();
        assert!(
            wildcard_collision.contains("--bind"),
            "{wildcard_collision}"
        );

        let file_collision = parse_config_file("[telemetry]\nmetrics_bind = \"127.0.0.1:8080\"\n")
            .expect("valid config");
        assert!(resolve_metrics_bind(public, None, &file_collision).is_err());
    }

    #[test]
    fn prune_startup_jitter_stays_within_bounds() {
        let mut saw_nonzero = false;
        for _ in 0..64 {
            let jitter = prune_startup_jitter();
            assert!(jitter < PRUNE_JITTER_MAX, "{jitter:?}");
            if !jitter.is_zero() {
                saw_nonzero = true;
            }
        }
        assert!(saw_nonzero);
    }

    #[tokio::test]
    async fn drain_workers_aborts_stuck_worker_at_deadline() {
        let fast = tokio::spawn(async {});
        let stuck = tokio::spawn(std::future::pending::<()>());
        let stuck_abort = stuck.abort_handle();

        let started = tokio::time::Instant::now();
        drain_workers(
            vec![("fast", fast), ("stuck", stuck)],
            Duration::from_millis(50),
        )
        .await;

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown should not hang on stuck worker"
        );
        assert!(
            stuck_abort.is_finished(),
            "stuck worker must be aborted when the shutdown deadline expires"
        );
    }

    #[test]
    fn parse_bool_flag_accepts_standard_values_and_rejects_garbage() {
        for truthy in ["1", "true", "TRUE", "yes", "On", " true "] {
            assert!(parse_bool_flag("HEKATEKEY_TLS_PQC_ONLY", truthy).unwrap());
        }
        for falsy in ["", "0", "false", "FALSE", "no", "off"] {
            assert!(!parse_bool_flag("HEKATEKEY_TLS_PQC_ONLY", falsy).unwrap());
        }
        assert!(parse_bool_flag("HEKATEKEY_TLS_PQC_ONLY", "maybe").is_err());
    }
}
