//! A GroupRepresentation.

use serde_json::{Map, Value};

use super::{user, Refusal};

/// Longest group description accepted.
const MAX_DESCRIPTION_LEN: usize = 2048;

pub fn name(body: &Map<String, Value>) -> Result<String, Refusal> {
    body.get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Refusal::invalid("Group name is missing"))
}

/// The attributes it sets, all of them; `None` where it says nothing.
pub fn attributes(body: &Map<String, Value>) -> Result<Option<Value>, Refusal> {
    let Some(given) = body.get("attributes").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let normalized = user::attributes(given)?;
    if let Some(map) = normalized.as_object() {
        for key in map.keys() {
            if user::persistent_name_id_target(key).is_some() {
                return Err(Refusal::invalid(format!(
                    "attribute '{key}' is reserved for user SAML persistent NameIDs"
                )));
            }
        }
    }
    Ok(Some(normalized))
}

/// The description it sets: `None` when absent, `Some(None)` when cleared
/// (`null` or empty string), `Some(Some(text))` when set.
pub fn description(body: &Map<String, Value>) -> Result<Option<Option<String>>, Refusal> {
    match body.get("description") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(text)) => {
            if text.len() > MAX_DESCRIPTION_LEN {
                return Err(Refusal::invalid(format!(
                    "description exceeds {MAX_DESCRIPTION_LEN} bytes"
                )));
            }
            Ok(Some((!text.is_empty()).then(|| text.clone())))
        }
        Some(_) => Err(Refusal::invalid("description must be a string")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn group_attributes_reject_reserved_saml_persistent_name_id_prefix() {
        let valid = json!({ "attributes": { "team": ["core"] } });
        assert!(attributes(valid.as_object().unwrap()).unwrap().is_some());

        let reserved = json!({
            "attributes": { "saml.persistent.name.id.for.https://sp.test": ["G-1"] }
        });
        assert!(attributes(reserved.as_object().unwrap()).is_err());
    }
}
