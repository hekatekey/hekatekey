//! `hekatekey-lambda` entry point for AWS Lambda Web Functions (`provided.al2023`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::sync::OnceLock;

use hekatekey_lambda::{bootstrap_app, LambdaApp, LambdaConfig};
use lambda_http::{run, service_fn, Error, Request, Response};
use tokio::sync::OnceCell;
use tracing_subscriber::EnvFilter;

static APP: OnceCell<LambdaApp> = OnceCell::const_new();
static LOG_INIT: OnceLock<()> = OnceLock::new();

fn init_tracing(level: &str) {
    LOG_INIT.get_or_init(|| {
        let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
        let _ = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_env_filter(filter)
            .with_target(true)
            .with_current_span(false)
            .try_init();
    });
}

async fn get_or_init_app() -> Result<&'static LambdaApp, Error> {
    APP.get_or_try_init(|| async {
        let config = LambdaConfig::from_env().map_err(Error::from)?;
        init_tracing(&config.log_level);
        tracing::info!(?config, "initializing hekatekey-lambda cold start");
        bootstrap_app(&config).await.map_err(Error::from)
    })
    .await
}

async fn function_handler(req: Request) -> Result<Response<lambda_http::Body>, Error> {
    let app = get_or_init_app().await?;
    app.handle(req).await
}

fn main() -> Result<(), Error> {
    // Install AWS-LC crypto provider so TLS 1.3 post-quantum hybrid key exchange
    // (X25519MLKEM768) is active on every outbound TLS connection.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Initialize tracing early with configured level if present.
    let level = std::env::var("HEKATEKEY_LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    init_tracing(&level);

    // Use an 8 MiB worker stack (virtual memory, only paged as used) so deep
    // Axum + Keycloak + AWS SDK async stacks always have generous headroom.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .map_err(Error::from)?;

    runtime.block_on(async {
        // Eagerly bootstrap during Lambda Init phase (higher CPU allocation) so
        // the first invocation is already warm and unsealed.
        let _ = get_or_init_app().await?;

        run(service_fn(function_handler)).await
    })
}
