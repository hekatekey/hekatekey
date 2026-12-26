//! The tokens an upstream provider issued, kept sealed for the applications
//! a user lets use them (`storeTokens`).

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use hekatekey_identity::broker::{
    broker_token_label, refresh_due, refreshed_token, token_to_keep, IdentityProvider,
    StoredBrokerToken,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::client::{bad_gateway, request_token};
use crate::{internal_error, ApiError, HekatekeyState};

/// An access token that ends sooner than this is refreshed before it is
/// given.
const MIN_VALIDITY: Duration = Duration::seconds(5);

/// How long one request has a refresh to itself: longer than the provider has
/// to answer.
const REFRESH_LEASE: Duration = Duration::seconds(30);

/// How long the failure of one refresh is that of whoever asks: a provider may
/// take a refresh token sent again for a stolen one.
const REFRESH_FAILURE: Duration = Duration::seconds(10);

/// How often the others look whether it is done.
const REFRESH_POLL: std::time::Duration = std::time::Duration::from_millis(100);

fn sealed() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "this server is sealed; unseal it to use the identity provider's tokens",
    )
}

fn seal(
    state: &HekatekeyState,
    label: &str,
    token: &Map<String, Value>,
) -> Result<SealedPrivateKey, ApiError> {
    if state.is_sealed() {
        return Err(sealed());
    }
    let text = serde_json::to_vec(token).map_err(|e| internal_error("writing a token", e))?;
    state
        .tokens
        .seal_secret(label, &text)
        .map_err(|e| internal_error("sealing an upstream token", e))
}

fn open(
    state: &HekatekeyState,
    label: &str,
    stored: &StoredBrokerToken,
) -> Result<Map<String, Value>, ApiError> {
    let text = state
        .tokens
        .open_secret(label, &stored.sealed)
        .map_err(|e| internal_error("opening an upstream token", e))?;
    serde_json::from_slice(&text).map_err(|e| internal_error("reading an upstream token", e))
}

/// Keep `answer`, of the provider's token endpoint, for the linked account.
/// `false` when it was unlinked meanwhile, or the provider changed: none is
/// kept.
pub(super) async fn keep(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    account_id: Uuid,
    link_id: Uuid,
    answer: Map<String, Value>,
) -> Result<bool, ApiError> {
    let label = broker_token_label(provider.org_id, provider.id, account_id, link_id);
    let sealed = seal(state, &label, &token_to_keep(answer, Utc::now()))?;
    let tokens = &state.storage.broker_tokens;
    let kept = tokens.put(provider.version(), link_id, &sealed).await;
    kept.map_err(|e| internal_error("keeping an upstream token", e))
}

/// What is kept for `account_id`, refreshed when it is about to end. A
/// refresh token may be good for one use, so one request alone refreshes it
/// and the others wait for what it gets.
pub(crate) async fn current(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    account_id: Uuid,
) -> Result<Option<Map<String, Value>>, ApiError> {
    if state.is_sealed() {
        return Err(sealed());
    }
    let store = &state.storage.broker_tokens;
    let give_up = Utc::now() + REFRESH_LEASE;
    loop {
        let stored = store.get(provider.org_id, account_id, provider.id).await;
        let stored = stored.map_err(|e| internal_error("reading an upstream token", e))?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let (org_id, link_id) = (provider.org_id, stored.link_id);
        let label = broker_token_label(org_id, provider.id, account_id, link_id);
        let kept = open(state, &label, &stored)?;
        let now = Utc::now();
        let Some(refresh_token) = refresh_due(&kept, now, MIN_VALIDITY) else {
            return Ok(Some(kept));
        };
        if stored.refresh_failed_until.is_some_and(|until| now < until) {
            return Err(not_renewed());
        }
        let claimed = store
            .claim_refresh(stored.link_id, stored.revision, now, now + REFRESH_LEASE)
            .await
            .map_err(|e| internal_error("claiming a token refresh", e))?;
        if claimed {
            let refresh_token = refresh_token.to_string();
            let (state, provider) = (state.clone(), provider.clone());
            // To its end, even if whoever asked goes away: the provider may
            // have changed the refresh token already.
            let refreshed = tokio::spawn(async move {
                let refreshed =
                    refresh(&state, &provider, &label, &stored, &kept, &refresh_token).await;
                if refreshed.is_err() {
                    // Free for the next one, but not to ask at once again.
                    let (tokens, until) =
                        (&state.storage.broker_tokens, Utc::now() + REFRESH_FAILURE);
                    let told = tokens.fail_refresh(stored.link_id, stored.revision, until);
                    if let Err(e) = told.await {
                        tracing::warn!(error = %e, "recording a failed token refresh");
                    }
                }
                refreshed
            });
            let refreshed = refreshed.await;
            let refreshed =
                refreshed.map_err(|e| internal_error("refreshing an upstream token", e))??;
            if refreshed.is_some() {
                return Ok(refreshed);
            }
        } else if now >= give_up {
            return Err(not_renewed());
        } else {
            tokio::time::sleep(REFRESH_POLL).await;
        }
    }
}

fn not_renewed() -> ApiError {
    bad_gateway("the identity provider's token was not renewed")
}

/// Refresh `stored`, which the caller has claimed, and keep the answer.
/// `None` when what is kept changed or went meanwhile: that has the last word.
async fn refresh(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    label: &str,
    stored: &StoredBrokerToken,
    kept: &Map<String, Value>,
    refresh_token: &str,
) -> Result<Option<Map<String, Value>>, ApiError> {
    let store = &state.storage.broker_tokens;
    let grant = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    let answer = request_token(state, provider, &grant).await;
    let Some(answer) = answer.ok().filter(|t| t.contains_key("access_token")) else {
        return Err(not_renewed());
    };
    let next = refreshed_token(kept, answer, Utc::now());
    let sealed = seal(state, label, &next)?;
    let replaced = store.replace(stored.link_id, stored.revision, &sealed);
    let replaced = replaced.await;
    replaced
        .map(|replaced| replaced.then_some(next))
        .map_err(|e| internal_error("keeping an upstream token", e))
}
