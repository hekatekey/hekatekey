//! `hekatekey serve`: run the identity server.

mod identity;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use axum::Router;
use hekatekey_server::outbound::Outbound;
use tokio::sync::watch;

use crate::cli::ServeArgs;
use crate::config::ConfigFile;

pub async fn serve_loaded(
    args: ServeArgs,
    config_path: Option<PathBuf>,
    config: ConfigFile,
    outbound: Arc<Outbound>,
) -> Result<ExitCode, String> {
    identity::serve(args, config_path, config, outbound).await
}

async fn bind(address: SocketAddr) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| format!("binding {address}: {e}"))
}

/// Serve plain HTTP until `shutdown` fires.
async fn serve_http(
    listener: tokio::net::TcpListener,
    app: Router,
    mut shutdown: Shutdown,
) -> Result<(), String> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown.wait().await })
    .await
    .map_err(|e| format!("serving: {e}"))
}

/// Broadcast shutdown signal triggered by SIGINT / SIGTERM.
#[derive(Clone)]
struct Shutdown(watch::Receiver<bool>);

impl Shutdown {
    fn on_signal() -> Self {
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = tx.send(true);
        });
        Self(rx)
    }

    async fn wait(&mut self) {
        if *self.0.borrow() {
            return;
        }
        let _ = self.0.changed().await;
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutting down");
}
