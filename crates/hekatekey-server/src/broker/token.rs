//! The tokens an upstream provider issued, kept sealed for the applications
//! a user lets use them (`storeTokens`).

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

fn seal(
    state: &HekatekeyState,
    org_id: Uuid,
    link_id: Uuid,
    token: &Map<String, Value>,
) -> Result<SealedPrivateKey, ApiError> {
    let text = serde_json::to_vec(token).map_err(|e| internal_error("writing a token", e))?;
    state
        .tokens
        .seal_secret(&broker_token_label(org_id, link_id), &text)
        .map_err(|e| internal_error("sealing an upstream token", e))
}

fn open(
    state: &HekatekeyState,
    org_id: Uuid,
    stored: &StoredBrokerToken,
) -> Result<Map<String, Value>, ApiError> {
    let label = broker_token_label(org_id, stored.link_id);
    let text = state
        .tokens
        .open_secret(&label, &stored.sealed)
        .map_err(|e| internal_error("opening an upstream token", e))?;
    serde_json::from_slice(&text).map_err(|e| internal_error("reading an upstream token", e))
}

/// Keep `answer`, of the provider's token endpoint, for the linked account.
pub(super) async fn keep(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    link_id: Uuid,
    answer: Map<String, Value>,
) -> Result<(), ApiError> {
    let sealed = seal(
        state,
        provider.org_id,
        link_id,
        &token_to_keep(answer, Utc::now()),
    )?;
    let kept = state.storage.broker_tokens.put(link_id, &sealed).await;
    // Unlinked meanwhile: there is nobody to keep it for.
    kept.map(|_| ())
        .map_err(|e| internal_error("keeping an upstream token", e))
}

/// What is kept for `account_id`, refreshed when it is about to end.
pub(crate) async fn current(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    account_id: Uuid,
) -> Result<Option<Map<String, Value>>, ApiError> {
    let store = &state.storage.broker_tokens;
    let org_id = provider.org_id;
    let read = || async {
        let stored = store.get(org_id, account_id, provider.id).await;
        stored.map_err(|e| internal_error("reading an upstream token", e))
    };
    let Some(stored) = read().await? else {
        return Ok(None);
    };
    let kept = open(state, org_id, &stored)?;
    let Some(refresh_token) = refresh_due(&kept, Utc::now(), MIN_VALIDITY) else {
        return Ok(Some(kept));
    };
    let grant = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    let refreshed = request_token(state, provider, &grant).await;
    let refreshed = refreshed.ok().filter(|t| t.contains_key("access_token"));
    if let Some(answer) = refreshed {
        let next = refreshed_token(&kept, answer, Utc::now());
        let sealed = seal(state, org_id, stored.link_id, &next)?;
        let replaced = store.replace(stored.link_id, stored.revision, &sealed);
        let replaced = replaced.await;
        if replaced.map_err(|e| internal_error("keeping an upstream token", e))? {
            return Ok(Some(next));
        }
    }
    // Another request may have refreshed it first.
    match read().await? {
        Some(newer) if newer.revision != stored.revision => open(state, org_id, &newer).map(Some),
        Some(_) => Err(bad_gateway("the identity provider's token was not renewed")),
        None => Ok(None),
    }
}
