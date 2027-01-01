//! `/admin/realms/{realm}/authentication/required-actions`: the actions of
//! the realm, and what the user endpoints demand of a member.
//!
//! The actions are the ones this server has: none is registered or removed,
//! and none takes a configuration. What cannot be demanded is refused, never
//! kept without effect: an unknown action, one the realm has disabled, and
//! what a user's directory does not let them change. A credential change of a
//! user who has no password or passkey waits until they do.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::required_actions::{
    RealmAction, RealmActions, RequiredAction, RequiredActionStore,
};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{object, Admin, KcError, KcResult, Realm};
use crate::auth::required_actions::{barriers, realm_actions, reasons, Barrier};
use crate::HekatekeyState;

pub(super) fn store(state: &HekatekeyState) -> KcResult<&dyn RequiredActionStore> {
    let store = state.storage.required_actions.as_deref();
    store.ok_or_else(|| {
        KcError::not_implemented("this server's storage does not keep required actions")
    })
}

/// A `RequiredActionProviderRepresentation`.
fn representation(own: &RealmAction) -> Value {
    json!({
        "alias": own.action.alias(),
        "name": own.name,
        "providerId": own.action.alias(),
        "enabled": own.enabled,
        "defaultAction": own.default_action,
        "priority": own.priority,
        "config": {},
    })
}

fn named(alias: &str) -> KcResult<RequiredAction> {
    RequiredAction::parse(alias).ok_or_else(|| KcError::not_found("Failed to find required action"))
}

/// Keycloak's `RealmAdminResource.getCredentialRegistrators`: the provider
/// id of each enabled required action that registers a credential. The order
/// is the realm's required-action order, priority and then the display name,
/// ignoring case. A disabled action is left out, and so is an enabled action
/// that does not register a credential.
pub(super) async fn credential_registrators(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Vec<&'static str>>> {
    let realm = admin.realm(&state, &realm).await?;
    let actions = realm_actions(&state, realm.org_id).await?;
    let mut registrators: Vec<&RealmAction> = actions
        .iter()
        .filter(|own| own.enabled && own.action.registers_credential())
        .collect();
    registrators.sort_by(|left, right| {
        left.priority.cmp(&right.priority).then_with(|| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
        })
    });
    let ids = registrators.iter().map(|own| own.action.alias()).collect();
    Ok(Json(ids))
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let actions = realm_actions(&state, realm.org_id).await?;
    Ok(Json(actions.iter().map(representation).collect()))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let action = named(&alias)?;
    let actions = realm_actions(&state, realm.org_id).await?;
    Ok(Json(representation(actions.get(action))))
}

/// `own` with what `body` says: the fields present change, the others stay.
fn changed(own: &RealmAction, body: &Map<String, Value>) -> KcResult<RealmAction> {
    let mut own = own.clone();
    let alias = own.action.alias();
    let wrong = |name: &str, wanted: &str| KcError::bad_request(format!("{name}: {wanted}"));
    for (name, value) in body.iter().filter(|(_, value)| !value.is_null()) {
        match name.as_str() {
            "alias" | "providerId" if value == alias => {}
            "alias" | "providerId" => {
                return Err(wrong(name, "it names the action and cannot change"))
            }
            "name" => {
                let given = value.as_str().map(str::trim);
                let given = given.filter(|name| !name.is_empty() && name.len() <= 255);
                own.name = given
                    .ok_or_else(|| wrong(name, "a text of 1 to 255 characters"))?
                    .to_string();
            }
            "enabled" => {
                own.enabled = value
                    .as_bool()
                    .ok_or_else(|| wrong(name, "true or false"))?
            }
            "defaultAction" => {
                own.default_action = value
                    .as_bool()
                    .ok_or_else(|| wrong(name, "true or false"))?
            }
            "priority" => {
                let given = value.as_i64().and_then(|given| i32::try_from(given).ok());
                own.priority = given.ok_or_else(|| wrong(name, "a 32-bit integer"))?;
            }
            "config" if value.as_object().is_some_and(Map::is_empty) => {}
            "config" => {
                return Err(wrong(
                    name,
                    "this action has no configuration on this server",
                ))
            }
            _ => {
                return Err(KcError::bad_request(format!(
                    "Unrecognized field {name:?} (class RequiredActionProviderRepresentation)"
                )))
            }
        }
    }
    if own.default_action && !own.action.can_be_demanded() {
        return Err(wrong(
            "defaultAction",
            "only its user starts this action, nobody demands it",
        ));
    }
    Ok(own)
}

/// How many times a change is tried again over another one made meanwhile.
const WRITE_ATTEMPTS: u32 = 5;

/// Write what `change` makes of the realm's actions, over what they are at
/// that time.
async fn write(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    action: RequiredAction,
    change: impl Fn(&RealmActions) -> KcResult<Vec<RealmAction>>,
) -> KcResult<StatusCode> {
    let store = store(state)?;
    for _ in 0..WRITE_ATTEMPTS {
        let seen = store.realm_actions(realm.org_id).await?;
        let changed = change(&RealmActions::new(seen.clone()))?;
        if changed.is_empty() {
            return Ok(StatusCode::NO_CONTENT);
        }
        let written = store.set_realm_actions(realm.org_id, &seen, &changed);
        if !written.await? {
            continue;
        }
        let written: Vec<Value> = changed.iter().map(representation).collect();
        let event = AuditEventType::RequiredActionConfigured;
        let what = json!({ "alias": action.alias(), "actions": written });
        admin.audit(state, realm.org_id, event, None, what).await;
        return Ok(StatusCode::NO_CONTENT);
    }
    Err(KcError::new(
        StatusCode::CONFLICT,
        "the realm's required actions keep changing; try again",
    ))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let action = named(&alias)?;
    let body = object(body)?;
    if body.get("defaultAction") == Some(&Value::Bool(true)) {
        check_offered(&state, &[action]).await?;
    }
    write(&state, &admin, &realm, action, |actions| {
        let own = actions.get(action);
        let wanted = changed(own, &body)?;
        Ok(if &wanted == own { vec![] } else { vec![wanted] })
    })
    .await
}

async fn reorder(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    alias: &str,
    earlier: bool,
) -> KcResult<StatusCode> {
    let realm = admin.realm(state, realm).await?;
    let action = named(alias)?;
    let moved = |actions: &RealmActions| Ok(actions.moved(action, earlier));
    write(state, admin, &realm, action, moved).await
}

pub(super) async fn raise(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    reorder(&state, &admin, &realm, &alias, true).await
}

pub(super) async fn lower(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    reorder(&state, &admin, &realm, &alias, false).await
}

// ── demanding them of a user ─────────────────────────────────────────────

/// Refuse to demand of any user what this server cannot do for them.
pub(super) async fn check_offered(
    state: &HekatekeyState,
    actions: &[RequiredAction],
) -> KcResult<()> {
    if actions.contains(&RequiredAction::WebAuthnRegister) {
        crate::auth::webauthn_routes::resolve_relying_party(state).await?;
    }
    if !actions.is_empty() {
        store(state)?;
    }
    Ok(())
}

/// Refuse `new` actions `user_id` cannot do, besides those of `kept`.
/// `email`: whether they have one after the request, if it says so. Who signs
/// in with an identity provider alone is asked once they have a password or a
/// passkey ([`report_waiting`]).
pub(super) async fn check_possible(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    new: &[RequiredAction],
    kept: &[RequiredAction],
    email: Option<bool>,
) -> KcResult<()> {
    check_offered(state, new).await?;
    let all = [new, kept].concat();
    let barriers = barriers(state, org_id, user_id, &all, email).await?;
    let never = barriers
        .iter()
        .find(|(action, barrier)| new.contains(action) && *barrier != Barrier::NoCredentials);
    match never {
        Some((action, barrier)) => Err(KcError::bad_request(format!(
            "{}: {}",
            action.alias(),
            barrier.why()
        ))),
        None => Ok(()),
    }
}

/// Say which of `added` wait, now that the request is done, until the user
/// can do them.
pub(super) async fn report_waiting(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    user_id: Uuid,
    added: &[RequiredAction],
) -> KcResult<()> {
    let waiting = barriers(state, org_id, user_id, added, None).await?;
    if waiting.is_empty() {
        return Ok(());
    }
    tracing::warn!(%org_id, %user_id, ?waiting, "required actions wait until the user can do them");
    let what = json!({ "actions": reasons(&waiting) });
    let event = AuditEventType::RequiredActionsNotAsked;
    admin.audit(state, org_id, event, Some(user_id), what).await;
    Ok(())
}

/// An operator of the deployment answers to operators only.
pub(super) async fn check_operator(
    state: &HekatekeyState,
    admin: &Admin,
    user_id: Uuid,
) -> KcResult<()> {
    if admin.operator || !state.storage.admin.is_platform_admin(user_id).await? {
        return Ok(());
    }
    Err(KcError::new(
        StatusCode::FORBIDDEN,
        "only an operator demands an action of an operator, or lifts one",
    ))
}

/// Demand `add` of a member and lift `lift`; those of `add` that are new.
pub(super) async fn demand(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    user_id: Uuid,
    add: &[RequiredAction],
    lift: &[RequiredAction],
) -> KcResult<Vec<RequiredAction>> {
    if add.is_empty() && lift.is_empty() {
        return Ok(Vec::new());
    }
    let changed = store(state)?.change_demanded(org_id, user_id, add, lift);
    let added = changed.await?;
    audit(state, admin, org_id, user_id, &added, lift).await;
    Ok(added)
}

/// Record that `added` were demanded of a member and `lifted` lifted.
pub(super) async fn audit(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    user_id: Uuid,
    added: &[RequiredAction],
    lifted: &[RequiredAction],
) {
    if added.is_empty() && lifted.is_empty() {
        return;
    }
    let aliases = |actions: &[RequiredAction]| -> Vec<&'static str> {
        actions.iter().map(|action| action.alias()).collect()
    };
    let what = json!({ "demanded": aliases(added), "lifted": aliases(lifted) });
    let event = AuditEventType::RequiredActionsDemanded;
    admin.audit(state, org_id, event, Some(user_id), what).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_action_changes_only_as_its_representation_says() {
        let own = RealmAction::initial(RequiredAction::UpdateProfile);
        let read = object(representation(&own)).unwrap();
        assert_eq!(changed(&own, &read).unwrap(), own);
        let given = object(json!({ "enabled": false, "priority": -1 })).unwrap();
        let now = changed(&own, &given).unwrap();
        assert!(!now.enabled && now.priority == -1 && now.name == own.name);
        for refused in [
            json!({ "alias": "VERIFY_EMAIL" }),
            json!({ "providerId": "custom" }),
            json!({ "config": { "maxAuthAge": ["1"] } }),
            json!({ "enabled": "true" }),
            json!({ "priority": 5_000_000_000_i64 }),
            json!({ "name": " " }),
            json!({ "id": "x" }),
        ] {
            let body = object(refused.clone()).unwrap();
            assert!(changed(&own, &body).is_err(), "{refused}");
        }
        let delete = RealmAction::initial(RequiredAction::DeleteAccount);
        let body = object(json!({ "defaultAction": true })).unwrap();
        assert!(changed(&delete, &body).is_err());
    }
}
