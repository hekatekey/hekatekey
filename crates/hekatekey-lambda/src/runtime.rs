//! Cold-start bootstrap for AWS Lambda: SSRF-hardened outbound client,
//! DynamoDB storage connection, idempotent first-boot initialization, root-key
//! unsealing, and Axum router construction.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use hekatekey_dynamodb::schema::TableOptions;
use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{Outbound, OutboundConfig};
use hekatekey_server::setup::{self, InitRequest, InitResult, Provisioning};
use hekatekey_server::HekatekeyState;

use crate::config::LambdaConfig;
use crate::handler::LambdaApp;

/// Build an SSRF-hardened [`Outbound`] client for AWS Lambda.
///
/// Always hard-blocks AWS IMDS (`169.254.169.254`, `fd00:ec2::254`), ECS task
/// metadata (`169.254.170.2`), loopback (`127.0.0.1`, `::1`, `localhost`), and
/// the AWS Lambda Runtime API endpoint (`AWS_LAMBDA_RUNTIME_API`, even if set
/// to a custom host:port), regardless of `allowed_private_hosts`.
pub fn build_outbound(
    allowed_private_hosts: &[String],
    lambda_runtime_api: Option<&str>,
) -> Result<Arc<Outbound>, String> {
    let mut private_hosts = PrivateHosts::parse(allowed_private_hosts)
        .map_err(|e| format!("HEKATEKEY_ALLOWED_PRIVATE_HOSTS: {e}"))?;
    private_hosts.block_lambda_metadata_and_runtime(lambda_runtime_api);
    let outbound = Outbound::new(OutboundConfig {
        private_hosts,
        ..OutboundConfig::default()
    })
    .map_err(|e| format!("configuring outbound HTTP client: {e}"))?;
    Ok(Arc::new(outbound))
}

/// Initialize the DynamoDB connection, optionally auto-initialize an empty
/// deployment (idempotently), unseal the root key, and build a [`LambdaApp`].
pub async fn bootstrap_app(config: &LambdaConfig) -> Result<LambdaApp, String> {
    let runtime_api = std::env::var("AWS_LAMBDA_RUNTIME_API").ok();
    let outbound = build_outbound(&config.allowed_private_hosts, runtime_api.as_deref())?;

    let target = hekatekey_dynamodb::connect::parse_url(&config.database_url)
        .map_err(|e| format!("parsing database URL: {e}"))?;
    let table = hekatekey_dynamodb::connect::open_target(&target)
        .await
        .map_err(|e| format!("connecting to DynamoDB: {e}"))?;

    if config.create_table {
        let opts = if target.endpoint_url.is_some() {
            TableOptions {
                deletion_protection: false,
                point_in_time_recovery: false,
            }
        } else {
            TableOptions::default()
        };
        hekatekey_dynamodb::connect::ensure_table(&table, opts)
            .await
            .map_err(|e| format!("ensuring DynamoDB table: {e}"))?;
    }

    let storage = hekatekey_dynamodb::storage(table);
    let provider = config.build_key_provider()?;

    if config.auto_init {
        let already = storage
            .installer
            .is_initialized()
            .await
            .map_err(|e| format!("checking initialization state: {e}"))?;
        if !already {
            let email = config
                .bootstrap_admin_email
                .clone()
                .ok_or_else(|| "HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL is required".to_string())?;
            let password = config
                .bootstrap_admin_password
                .as_ref()
                .ok_or_else(|| "HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD is required".to_string())?
                .to_string();
            let request = InitRequest {
                operator_email: email,
                operator_password: password,
                operator_display_name: Some("Platform Operator".to_string()),
                organization_name: config.bootstrap_org_name.clone(),
                organization_id: None,
                settings: config.initial_settings_document(),
                unseal_passphrase: config.root_key_passphrase.to_string(),
                kdf: config.kdf_params,
                provisioning: Provisioning::default(),
            };
            match setup::initialize_with_provider(&storage, request, provider.as_ref()).await {
                Ok(InitResult::Initialized {
                    operator_id,
                    org_id,
                    ..
                }) => {
                    tracing::info!(
                        %operator_id,
                        %org_id,
                        provider = provider.kind(),
                        signing_algorithm = %config.signing_algorithm,
                        "auto-initialized Hekatekey deployment on DynamoDB"
                    );
                }
                Ok(InitResult::AlreadyInitialized) => {
                    tracing::info!("deployment already initialized by concurrent cold start");
                }
                Err(e) => return Err(format!("auto-initializing deployment: {e}")),
            }
        }
    }

    setup::ensure_initialized(&storage)
        .await
        .map_err(|e| e.to_string())?;

    let state = HekatekeyState::with_storage(storage).with_outbound(outbound);
    state
        .settings()
        .await
        .map_err(|e| format!("loading settings: {}", e.message()))?;
    state
        .unseal(provider.as_ref())
        .await
        .map_err(|e| format!("unsealing root key: {e}"))?;

    let router = build_router(state.clone());
    Ok(LambdaApp::new(router, state))
}

/// Build the complete Hekatekey Axum router plus `/healthz` and `/readyz`.
pub fn build_router(state: HekatekeyState) -> Router {
    let health = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readyz))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            hekatekey_server::telemetry::middleware,
        ));
    hekatekey_server::router(state).merge(health)
}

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
