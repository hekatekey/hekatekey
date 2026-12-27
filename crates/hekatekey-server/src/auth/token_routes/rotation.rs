//! The second half of a signing-key rotation.
//!
//! `POST /auth/signing-keys/rotate` publishes the next keys. They must not
//! sign before every cached key set has expired
//! ([`TokenConfig::activation_delay`]), so something has to make the switch
//! later: every process runs this task, and the store lets only one of them
//! activate a key. If none runs, the current keys keep signing.

use std::time::Duration;

use hekatekey_core::Error;
use hekatekey_identity::signing_key::SigningKey;

use super::service::token_config;
use crate::HekatekeyState;

/// How often a process looks for keys whose time has come.
const TICK: Duration = Duration::from_secs(30);

/// Activate the published keys that are due, and retire those that no longer
/// verify anything. Works while sealed.
pub async fn run_once(state: &HekatekeyState) -> Result<Vec<SigningKey>, Error> {
    let config = token_config(state, None)
        .await
        .map_err(|e| Error::Internal(format!("loading settings: {}", e.message())))?;
    // Without an issuer there are no tokens, and nobody could rotate.
    let Some(config) = config else {
        return Ok(Vec::new());
    };
    let activated = state.tokens.activate_due_keys(&config).await?;
    for key in &activated {
        tracing::info!(kid = %key.kid, alg = key.alg.as_str(), "signing key activated");
    }
    state.tokens.retire_expired_keys().await?;
    Ok(activated)
}

/// Run passes forever. Returns the task.
pub fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    spawn_with_shutdown(state, std::future::pending())
}

/// Activate pending signing keys on schedule until `shutdown` resolves.
pub fn spawn_with_shutdown<F>(state: HekatekeyState, shutdown: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            if let Err(e) = run_once(&state).await {
                tracing::error!(error = %e, "activating the next signing keys failed");
            }
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("signing key rotation worker shutting down");
                    break;
                }
                _ = tokio::time::sleep(TICK) => {}
            }
        }
    })
}
