//! `hekatekey serve`: run the identity server.

mod identity;

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hekatekey_server::outbound::Outbound;
use tokio::sync::watch;

use crate::cli::ServeArgs;
use crate::config::ConfigFile;

/// How long open plain-HTTP connections get to finish after shutdown starts
/// (matching the TLS listener's `SHUTDOWN_GRACE`).
const HTTP_SHUTDOWN_GRACE: Duration = Duration::from_secs(20);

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

/// Serve plain HTTP until `shutdown` fires, then let open connections finish
/// (up to [`HTTP_SHUTDOWN_GRACE`]).
async fn serve_http(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: Shutdown,
) -> Result<(), String> {
    serve_http_with_grace(listener, app, shutdown, HTTP_SHUTDOWN_GRACE).await
}

async fn serve_http_with_grace(
    listener: tokio::net::TcpListener,
    app: Router,
    mut shutdown: Shutdown,
    grace: Duration,
) -> Result<(), String> {
    let mut axum_shutdown = shutdown.clone();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { axum_shutdown.wait().await })
    .into_future();
    tokio::pin!(server);

    tokio::select! {
        res = &mut server => res.map_err(|e| format!("serving: {e}")),
        () = shutdown.wait() => {
            match tokio::time::timeout(grace, &mut server).await {
                Ok(res) => res.map_err(|e| format!("serving: {e}")),
                Err(_) => {
                    tracing::warn!(
                        grace_secs = grace.as_secs_f64(),
                        "HTTP listener shutdown grace elapsed with open connections; dropping remaining connections"
                    );
                    Ok(())
                }
            }
        }
    }
}

/// Broadcast shutdown signal triggered by SIGINT / SIGTERM, recording when the
/// signal fired so the post-listener worker drain stays within one shared budget.
#[derive(Clone)]
struct Shutdown(watch::Receiver<Option<tokio::time::Instant>>);

impl Shutdown {
    fn on_signal() -> Self {
        let (tx, rx) = watch::channel(None);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = tx.send(Some(tokio::time::Instant::now()));
        });
        Self(rx)
    }

    async fn wait(&mut self) {
        if self.0.borrow().is_some() {
            return;
        }
        let _ = self.0.changed().await;
    }

    fn triggered_at(&self) -> Option<tokio::time::Instant> {
        *self.0.borrow()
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    fn test_shutdown() -> (watch::Sender<Option<tokio::time::Instant>>, Shutdown) {
        let (tx, rx) = watch::channel(None);
        (tx, Shutdown(rx))
    }

    #[tokio::test]
    async fn serve_http_stops_at_grace_deadline_when_connection_stays_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let entered = Arc::new(Notify::new());
        let entered_handler = entered.clone();
        let app = Router::new().route(
            "/hang",
            get(move || {
                let entered = entered_handler.clone();
                async move {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                }
            }),
        );

        let (tx, shutdown) = test_shutdown();
        let grace = Duration::from_millis(120);
        let server = tokio::spawn(serve_http_with_grace(listener, app, shutdown, grace));

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write request");
        entered.notified().await;

        let started = tokio::time::Instant::now();
        let _ = tx.send(Some(started));

        let result = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server must exit within the grace window instead of hanging forever")
            .expect("server task should not panic");
        assert_eq!(result, Ok(()));
        assert!(
            started.elapsed() >= grace,
            "server should wait out the grace window before dropping open connections"
        );

        drop(client);
    }

    #[tokio::test]
    async fn serve_http_drains_in_flight_request_before_grace_expires() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_handler = entered.clone();
        let release_handler = release.clone();
        let app = Router::new().route(
            "/slow",
            get(move || {
                let entered = entered_handler.clone();
                let release = release_handler.clone();
                async move {
                    entered.notify_one();
                    release.notified().await;
                    "done"
                }
            }),
        );

        let (tx, shutdown) = test_shutdown();
        let server = tokio::spawn(serve_http_with_grace(
            listener,
            app,
            shutdown,
            Duration::from_secs(5),
        ));

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        entered.notified().await;

        let started = tokio::time::Instant::now();
        let _ = tx.send(Some(started));

        tokio::time::sleep(Duration::from_millis(40)).await;
        release.notify_one();

        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("200 OK"), "unexpected response: {text}");
        assert!(text.ends_with("done"), "unexpected body: {text}");

        let result = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server should exit promptly once the request finishes")
            .expect("server task should not panic");
        assert_eq!(result, Ok(()));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "server should not wait for the full grace timeout after all connections finish"
        );
    }
}
