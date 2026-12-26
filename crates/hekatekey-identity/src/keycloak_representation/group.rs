//! A GroupRepresentation.

use serde_json::{Map, Value};

use super::Refusal;

pub fn name(body: &Map<String, Value>) -> Result<String, Refusal> {
    body.get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Refusal::invalid("Group name is missing"))
}
