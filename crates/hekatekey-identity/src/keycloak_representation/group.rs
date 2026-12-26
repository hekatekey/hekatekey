//! A GroupRepresentation.

use serde_json::{Map, Value};

use super::{user, Refusal};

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
    let given = body.get("attributes").filter(|value| !value.is_null());
    given.map(user::attributes).transpose()
}
