//! `/admin/realms/{realm}/attack-detection/brute-force/users[/{id}]`: the
//! account lockout of the realm's members (Keycloak
//! `AttackDetectionResource.java:83-185`).
//!
//! A realm with brute-force settings of its own has a count of its own, which
//! is what these show and clear. Without them its members follow the
//! deployment's count, which spans the whole account: of one that belongs to
//! several realms, only an operator reads or clears it.
//! `disabled` is a lock, temporary (`failedLoginNotBefore` its end, in
//! seconds) or permanent (the largest number of seconds there is); clearing
//! ends either, where Keycloak disables the user on a permanent one and
//! leaves enabling them to the administrator. `lastIPFailure` is the address of
//! the last failed sign-in in the audit log.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use hekatekey_identity::audit::{AuditEventType, AuditQuery};
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::lockout::{
    effective_failed_attempts, is_locked, Cleared, LockoutKey, LockoutPolicy,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::service_accounts::{account, account_to_change};
use super::users::all_records;
use super::{millis, Admin, KcResult};
use crate::HekatekeyState;

/// Whether `user_id` belongs to more than one organization: the
/// deployment's count of it is then not one realm's to see or clear, nor is
/// the address of a sign-in elsewhere.
async fn is_shared_account(state: &HekatekeyState, user_id: Uuid) -> KcResult<bool> {
    Ok(state.orgs.list_organizations_for_user(user_id).await?.len() > 1)
}

/// The count `admin` sees of a member of `org_id`, and the policy it is
/// under, if any.
async fn count_of(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    user_id: Uuid,
    shared: bool,
) -> KcResult<Option<(LockoutKey, LockoutPolicy)>> {
    let settings = state.org_settings(org_id).await?;
    let (key, policy) = match &settings.brute_force {
        Some(own) => (LockoutKey::organization(user_id, org_id), own.policy()),
        None if shared && !admin.operator => return Ok(None),
        None => (LockoutKey::deployment(user_id), settings.hardening.lockout),
    };
    Ok(policy.map(|policy| (key, policy)))
}

/// End every count of a member of `org_id` that `admin` may end.
async fn clear(state: &HekatekeyState, admin: &Admin, org_id: Uuid, user_id: Uuid) -> KcResult<()> {
    let lockouts = &state.hardening.lockouts;
    let own = LockoutKey::organization(user_id, org_id);
    lockouts.clear(own, Cleared::Everything).await?;
    if admin.operator || !is_shared_account(state, user_id).await? {
        let deployment = LockoutKey::deployment(user_id);
        lockouts.clear(deployment, Cleared::Everything).await?;
    }
    Ok(())
}

/// Clear any active brute-force lockout or failure count for `user_id` in
/// `org_id` when re-enabled via `PUT /users/{id}` (`enabled: true`). Returns
/// `true` when any failure or lockout state existed and was cleared.
pub(super) async fn clear_on_enable(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    user_id: Uuid,
) -> KcResult<bool> {
    let has_state = |s: &hekatekey_identity::lockout::LockoutState| {
        s.failed_attempts > 0
            || s.second_factor_failures > 0
            || s.temporary_lockouts > 0
            || s.locked_until.is_some()
            || s.permanent
    };
    let lockouts = &state.hardening.lockouts;
    let own = LockoutKey::organization(user_id, org_id);
    let mut had_state = has_state(&lockouts.get_lockout_state(own).await?);
    lockouts.clear(own, Cleared::Everything).await?;
    if admin.operator || !is_shared_account(state, user_id).await? {
        let deployment = LockoutKey::deployment(user_id);
        had_state |= has_state(&lockouts.get_lockout_state(deployment).await?);
        lockouts.clear(deployment, Cleared::Everything).await?;
    }
    Ok(had_state)
}

/// `GET .../brute-force/users/{id}`.
pub(super) async fn user_status(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let user = account(&state, realm.org_id, &id).await?.user_id();
    let shared = is_shared_account(&state, user).await?;
    let Some((key, policy)) = count_of(&state, &admin, realm.org_id, user, shared).await? else {
        return Ok(Json(json!({
            "disabled": false,
            "numFailures": 0,
            "numSecondaryAuthFailures": 0,
            "numTemporaryLockouts": 0,
            "lastFailure": 0,
            "lastIPFailure": "n/a",
            "failedLoginNotBefore": 0,
        })));
    };
    let lockout = state.hardening.lockouts.get_lockout_state(key).await?;
    let now = Utc::now();
    let failures = effective_failed_attempts(&lockout, &policy, now);
    let locked = is_locked(&lockout, now);
    let last_ip = if shared && !admin.operator {
        state
            .hardening
            .audit
            .list(&AuditQuery {
                org_id: Some(realm.org_id),
                user_id: Some(user),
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
                user_id: Some(user),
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
        "numSecondaryAuthFailures": lockout.second_factor_failures,
        "numTemporaryLockouts": lockout.temporary_lockouts,
        "lastFailure": match (failures, lockout.last_failed_at) {
            (0, _) | (_, None) => 0,
            (_, Some(at)) => millis(at),
        },
        "lastIPFailure": match (failures, last_ip) {
            (0, _) | (_, None) => "n/a".to_string(),
            (_, Some(ip)) => ip,
        },
        "failedLoginNotBefore": match lockout.locked_until {
            _ if lockout.permanent => i64::MAX,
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
    let user = account_to_change(&state, &admin, &realm, &id)
        .await?
        .user_id();
    clear(&state, &admin, realm.org_id, user).await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::LockoutCleared,
            Some(user),
            json!({}),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE .../brute-force/users`: unlock every member of the realm whom the
/// caller may unlock one by one.
pub(super) async fn clear_all(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    for user in all_records(&state, realm.org_id).await? {
        let holder = RoleHolder::User(user.user_id);
        match admin.check_user(&state, &realm, holder).await {
            Ok(()) => clear(&state, &admin, realm.org_id, user.user_id).await?,
            Err(refused)
                if matches!(
                    refused.status,
                    StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ) => {}
            Err(failed) => return Err(failed),
        }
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
