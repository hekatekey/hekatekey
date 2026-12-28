//! Cache-clearing endpoints:
//! - `POST /admin/realms/{realm}/clear-realm-cache`
//! - `POST /admin/realms/{realm}/clear-user-cache`
//! - `POST /admin/realms/{realm}/clear-keys-cache`
//! - `POST /admin/realms/{realm}/clear-crl-cache`
//!
//! Hekatekey reads user, key, and CRL state directly from storage; clearing the
//! realm cache is rate-limited per realm and debounced globally so tenant calls
//! cannot thrash the shared settings cache.

use std::sync::atomic::{AtomicI64, Ordering};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::rate_limit::RateLimitPolicy;
use serde_json::json;

use super::{Admin, KcError, KcResult};
use crate::auth::login_hardening::count_request;
use crate::HekatekeyState;

/// Per-realm rate limit for `POST /clear-realm-cache`.
const CLEAR_REALM_RATE_LIMIT: RateLimitPolicy = RateLimitPolicy {
    max_requests: 6,
    window: Duration::seconds(60),
};

/// Minimum interval (seconds) between global settings cache reloads triggered
/// by `POST /clear-realm-cache` across all realms.
const GLOBAL_RELOAD_COOLDOWN_SECS: i64 = 5;

static LAST_RELOAD_AT: AtomicI64 = AtomicI64::new(0);

fn claim_reload_slot(now_secs: i64) -> bool {
    let mut current = LAST_RELOAD_AT.load(Ordering::Relaxed);
    loop {
        if now_secs.saturating_sub(current) < GLOBAL_RELOAD_COOLDOWN_SECS {
            return false;
        }
        match LAST_RELOAD_AT.compare_exchange_weak(
            current,
            now_secs,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

/// `POST /admin/realms/{realm}/clear-realm-cache`.
pub(super) async fn clear_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let bucket = realm.org_id.to_string();
    count_request(
        &state,
        "kc_clear_realm_cache",
        &bucket,
        &admin.client,
        CLEAR_REALM_RATE_LIMIT,
    )
    .await
    .map_err(|over| KcError::raw(over.into_response()))?;

    if claim_reload_slot(Utc::now().timestamp()) {
        state
            .settings
            .reload()
            .await
            .map_err(|e| KcError::internal("reloading settings cache", e))?;
    }
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "action": "clearRealmCache" }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /admin/realms/{realm}/clear-user-cache`, `/clear-keys-cache`, `/clear-crl-cache`.
pub(super) async fn clear_noop(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "action": "clearCache" }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
