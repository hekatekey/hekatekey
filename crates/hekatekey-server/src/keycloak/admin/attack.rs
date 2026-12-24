//! `/admin/realms/{realm}/attack-detection/brute-force/users[/{id}]`: the
//! account lockout of the realm's members (Keycloak
//! `AttackDetectionResource.java:83-185`).
//!
//! Hekatekey's lockout is always on and counts failures per account, so
//! `disabled` is a temporary lock (`failedLoginNotBefore` its end, in
//! seconds) and never a permanent one. `lastIPFailure` is the address of
//! the last failed sign-in in the audit log.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use hekatekey_identity::audit::{AuditEventType, AuditQuery, AuditStore};
use hekatekey_identity::lockout::{effective_failed_attempts, is_locked, LockoutStore};
use serde_json::{json, Value};

use super::users::{all_records, record};
use super::{millis, Admin, KcResult};
use crate::HekatekeyState;

/// `GET .../brute-force/users/{id}`.
pub(super) async fn user_status(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let user = record(&state, realm.org_id, &id).await?;
    let lockout = state
        .hardening
        .lockouts
        .get_lockout_state(user.user_id)
        .await?;
    let policy = state.global_settings().await?.hardening.lockout;
    let now = Utc::now();
    let failures = effective_failed_attempts(&lockout, &policy, now);
    let locked = is_locked(&lockout, now);
    let last_ip = state
        .hardening
        .audit
        .list(&AuditQuery {
            user_id: Some(user.user_id),
            event_type: Some(AuditEventType::LoginFailed),
            limit: Some(1),
            ..Default::default()
        })
        .await?
        .events
        .into_iter()
        .next()
        .and_then(|event| event.ip);
    Ok(Json(json!({
        "disabled": locked,
        "numFailures": failures,
        "numSecondaryAuthFailures": 0,
        "numTemporaryLockouts": u32::from(locked),
        "lastFailure": match (failures, lockout.last_failed_at) {
            (0, _) | (_, None) => 0,
            (_, Some(at)) => millis(at),
        },
        "lastIPFailure": match (failures, last_ip) {
            (0, _) | (_, None) => "n/a".to_string(),
            (_, Some(ip)) => ip,
        },
        "failedLoginNotBefore": match lockout.locked_until {
            Some(until) if locked => until.timestamp(),
            _ => 0,
        },
    })))
}

/// `DELETE .../brute-force/users/{id}`: unlock the member.
pub(super) async fn clear_user(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let user = record(&state, realm.org_id, &id).await?;
    state.hardening.lockouts.clear(user.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE .../brute-force/users`: unlock every member of the realm.
pub(super) async fn clear_all(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    for user in all_records(&state, realm.org_id).await? {
        state.hardening.lockouts.clear(user.user_id).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
