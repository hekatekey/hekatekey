//! Cache-clearing endpoints:
//! - `POST /admin/realms/{realm}/clear-realm-cache`
//! - `POST /admin/realms/{realm}/clear-user-cache`
//! - `POST /admin/realms/{realm}/clear-keys-cache`
//! - `POST /admin/realms/{realm}/clear-crl-cache`
//!
//! Hekatekey reads user, key, and CRL state directly from storage; clearing the
//! realm cache reloads in-memory settings and all four endpoints return `204`.

use axum::extract::{Path, State};
use axum::http::StatusCode;

use super::{Admin, KcError, KcResult};
use crate::HekatekeyState;

/// `POST /admin/realms/{realm}/clear-realm-cache`.
pub(super) async fn clear_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    admin.realm(&state, &realm).await?;
    state
        .settings
        .reload()
        .await
        .map_err(|e| KcError::internal("reloading settings cache", e))?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /admin/realms/{realm}/clear-user-cache`, `/clear-keys-cache`, `/clear-crl-cache`.
pub(super) async fn clear_noop(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    admin.realm(&state, &realm).await?;
    Ok(StatusCode::NO_CONTENT)
}
