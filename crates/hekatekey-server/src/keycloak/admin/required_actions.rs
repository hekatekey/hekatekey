//! `/admin/realms/{realm}/authentication/required-actions`: the actions of
//! the realm, and what the user endpoints demand of a member.
//!
//! The actions are the ones this server has: none is registered or removed,
//! and none takes a configuration. What cannot be demanded is refused, never
//! kept without effect: an unknown action, one the realm has disabled, and a
//! credential change of a user whose sign-in may not do it.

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
use crate::auth::required_actions::{barriers, realm_actions, Barrier};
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

/// The aliases of a representation's `requiredActions`, if it has any.
pub(super) fn listed(body: &Map<String, Value>) -> KcResult<Option<Vec<String>>> {
    let wrong = || KcError::bad_request("requiredActions is a list of required action aliases");
    match body.get("requiredActions") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(wrong))
            .collect::<KcResult<Vec<String>>>()
            .map(Some),
        Some(_) => Err(wrong()),
    }
}

/// `aliases` as actions a realm with `actions` may demand of a new user.
/// Those of `kept`, demanded already, are not judged again: a tool sends back
/// what it read.
pub(super) fn demandable(
    actions: &RealmActions,
    aliases: &[String],
    kept: &[RequiredAction],
) -> KcResult<Vec<RequiredAction>> {
    let mut wanted = Vec::new();
    for alias in aliases {
        let action = RequiredAction::parse(alias)
            .ok_or_else(|| KcError::bad_request(format!("unknown required action {alias:?}")))?;
        if !kept.contains(&action) {
            if !action.can_be_demanded() {
                return Err(KcError::bad_request(format!(
                    "{alias}: only its user starts this action, nobody demands it"
                )));
            }
            if !actions.get(action).enabled {
                return Err(KcError::bad_request(format!(
                    "{alias}: this required action is disabled in the realm"
                )));
            }
        }
        if !wanted.contains(&action) {
            wanted.push(action);
        }
    }
    Ok(wanted)
}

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

/// Refuse `new` actions `user_id` could never do, besides those of `kept`.
/// One who has no password yet is asked once they have.
pub(super) async fn check_possible(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    new: &[RequiredAction],
    kept: &[RequiredAction],
) -> KcResult<()> {
    check_offered(state, new).await?;
    let all = [new, kept].concat();
    let barriers = barriers(state, org_id, user_id, &all).await?;
    for (action, barrier) in barriers.iter().filter(|(action, _)| new.contains(action)) {
        if *barrier == Barrier::NoCredentials {
            let links = &state.storage.broker_identities;
            if links.list_for_account(org_id, user_id).await?.is_empty() {
                continue;
            }
        }
        return Err(KcError::bad_request(format!(
            "{}: {}",
            action.alias(),
            barrier.why()
        )));
    }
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
    fn what_cannot_be_demanded_is_refused() {
        let realm = RealmActions::new(Vec::new());
        let ask = |aliases: &[&str], kept: &[RequiredAction]| {
            let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
            demandable(&realm, &aliases, kept)
        };
        let twice = ask(&["UPDATE_PASSWORD", "UPDATE_PASSWORD"], &[]).unwrap();
        assert_eq!(twice, [RequiredAction::UpdatePassword]);
        for refused in ["update_password", "delete_account", "TERMS_AND_CONDITIONS"] {
            assert!(ask(&[refused], &[]).is_err(), "{refused}");
        }
        let terms = RequiredAction::TermsAndConditions;
        assert_eq!(ask(&["TERMS_AND_CONDITIONS"], &[terms]).unwrap(), [terms]);
    }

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
