//! A ClientScopeRepresentation.

use serde_json::{Map, Value};

use super::Refusal;

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The stored part of a representation, and its name.
pub fn parse(mut body: Map<String, Value>) -> Result<(String, Value), Refusal> {
    let name = match body.remove("name") {
        Some(Value::String(name)) => name,
        _ => return Err(Refusal::invalid("name is required")),
    };
    if !valid_name(&name) {
        return Err(Refusal::invalid(format!(
            "Unexpected name \"{name}\" for ClientScope"
        )));
    }
    body.remove("id");
    Ok((name, Value::Object(body)))
}
