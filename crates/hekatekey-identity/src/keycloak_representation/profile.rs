//! The configuration of a realm's user profile (Keycloak's `UPConfig`).

use serde_json::Value;

use super::Refusal;

/// The attributes it declares.
pub fn attributes(config: &Value) -> &[Value] {
    config
        .get("attributes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// What `DeclarativeUserProfileProvider` refuses: a configuration without
/// attributes, an attribute without a name or named twice, and one
/// without `username` or `email`.
pub fn check(config: &Value) -> Result<(), Refusal> {
    if !config.is_object() {
        return Err(Refusal::invalid("the body must be a JSON object"));
    }
    let mut names = Vec::new();
    for attribute in attributes(config) {
        let Some(name) = attribute.get("name").and_then(Value::as_str) else {
            return Err(Refusal::invalid("Attribute name is missing"));
        };
        if names.contains(&name) {
            return Err(Refusal::invalid(format!(
                "Duplicit attribute configuration with name '{name}'"
            )));
        }
        names.push(name);
    }
    for required in ["username", "email"] {
        if !names.contains(&required) {
            return Err(Refusal::invalid(format!(
                "The attribute '{required}' can not be removed"
            )));
        }
    }
    Ok(())
}
