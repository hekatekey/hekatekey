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
use hekatekey_identity::audit::{AuditEventType, AuditQuery};
use hekatekey_identity::lockout::{effective_failed_attempts, is_locked};
use serde_json::{json, Value};
use uuid::Uuid;

use super::users::{all_records, record};
use super::{millis, Admin, KcError, KcResult};
use crate::HekatekeyState;

/// Whether `user_id` belongs to more than one organization. Lockout state
/// and global password-login audit records span the whole account, so a
/// single organization's admin must not read another organization's failure
/// context or clear the shared lockout.
async fn is_shared_account(state: &HekatekeyState, user_id: Uuid) -> KcResult<bool> {
    Ok(state.orgs.list_organizations_for_user(user_id).await?.len() > 1)
}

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
    let shared = is_shared_account(&state, user.user_id).await?;
    let last_ip = if shared && !admin.operator {
        state
            .hardening
            .audit
            .list(&AuditQuery {
                org_id: Some(realm.org_id),
                user_id: Some(user.user_id),
                event_type: Some(AuditEventType::LoginFailed),
                limit: Some(1),
                ..Default::default()
            })
            .await?
            .events
            .into_iter()
            .next()
            .and_then(|event| event.ip)
    } else {
        state
            .hardening
            .audit
            .list(&AuditQuery {
                user_id: Some(user.user_id),
                event_type: Some(AuditEventType::LoginFailed),
                limit: Some(10),
                ..Default::default()
            })
            .await?
            .events
            .into_iter()
            .find(|event| event.org_id.is_none() || event.org_id == Some(realm.org_id))
            .and_then(|event| event.ip)
    };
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
    if !admin.operator && is_shared_account(&state, user.user_id).await? {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "the account belongs to another organization as well: only a platform operator \
             may clear its lockout",
        ));
    }
    state.hardening.lockouts.clear(user.user_id).await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::LockoutCleared,
            Some(user.user_id),
            json!({}),
        )
        .await;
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
        if !admin.operator && is_shared_account(&state, user.user_id).await? {
            continue;
        }
        state.hardening.lockouts.clear(user.user_id).await?;
    }
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::LockoutCleared,
            None,
            json!({}),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
