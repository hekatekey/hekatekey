//! `/admin/realms/{realm}/users/profile[/metadata]`: the realm's
//! declarative user profile (Keycloak `UserProfileResource.java`).
//!
//! A realm starts with Keycloak's default configuration
//! (`default-user-profile.json`, copied from Keycloak's
//! `keycloak-default-user-profile.json`, Apache-2.0). The configuration is
//! kept as written and read back; Hekatekey's own profile rules (username,
//! email, name) are what sign-up and the Admin API enforce.

use axum::extract::{Path, State};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use serde_json::{json, Value};

use super::{Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const DEFAULT: &str = include_str!("default-user-profile.json");

async fn current(state: &HekatekeyState, realm: &Realm) -> KcResult<Value> {
    match state.keycloak().user_profile_config(realm.org_id).await? {
        Some(config) => Ok(config),
        None => {
            serde_json::from_str(DEFAULT).map_err(|e| KcError::internal("default user profile", e))
        }
    }
}

/// `GET /users/profile`.
pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(current(&state, &realm).await?))
}

fn attributes(config: &Value) -> &[Value] {
    config
        .get("attributes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// What `DeclarativeUserProfileProvider` refuses: a configuration without
/// attributes, an attribute without a name or named twice, and one
/// without `username` or `email`.
fn validate(config: &Value) -> KcResult<()> {
    if !config.is_object() {
        return Err(KcError::bad_request("the body must be a JSON object"));
    }
    let mut names = Vec::new();
    for attribute in attributes(config) {
        let Some(name) = attribute.get("name").and_then(Value::as_str) else {
            return Err(KcError::bad_request("Attribute name is missing"));
        };
        if names.contains(&name) {
            return Err(KcError::bad_request(format!(
                "Duplicit attribute configuration with name '{name}'"
            )));
        }
        names.push(name);
    }
    for required in ["username", "email"] {
        if !names.contains(&required) {
            return Err(KcError::bad_request(format!(
                "The attribute '{required}' can not be removed"
            )));
        }
    }
    Ok(())
}

/// `PUT /users/profile`: answers the configuration now in force.
pub(super) async fn put(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(config): Json<Value>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    validate(&config)?;
    state
        .keycloak()
        .set_user_profile_config(realm.org_id, &config)
        .await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::UserProfileUpdated,
            None,
            json!({}),
        )
        .await;
    Ok(Json(config))
}

/// Whether `roles` (an attribute's `permissions.edit`, or its `required`
/// block's `roles`) includes the administrator.
fn has_admin(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|roles| roles.iter().any(|r| r == "admin"))
}

/// `GET /users/profile/metadata`: the `UserProfileMetadata` an
/// administrator's form is built from (`UserProfileUtil.createUserProfileMetadata`).
pub(super) async fn metadata(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let config = current(&state, &realm).await?;
    let attributes: Vec<Value> = attributes(&config)
        .iter()
        .map(|a| {
            let required = a.get("required").is_some_and(|r| {
                r.get("roles").is_none() || has_admin(r.get("roles"))
            });
            let mut out = json!({
                "name": a.get("name"),
                "displayName": a.get("displayName").cloned().unwrap_or(Value::String(String::new())),
                "required": required,
                "readOnly": !has_admin(a.pointer("/permissions/edit")),
                "validators": a.get("validations").cloned().unwrap_or_else(|| json!({})),
                "multivalued": a.get("multivalued").cloned().unwrap_or(Value::Bool(false)),
            });
            for key in ["annotations", "group"] {
                if let Some(value) = a.get(key) {
                    out[key] = value.clone();
                }
            }
            out
        })
        .collect();
    Ok(Json(json!({
        "attributes": attributes,
        "groups": config.get("groups").cloned().unwrap_or_else(|| json!([])),
    })))
}
