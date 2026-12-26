//! A RoleRepresentation.

use serde_json::{Map, Value};

use super::Refusal;
use crate::role::Role;

/// Hekatekey's membership roles, which are realm roles of every realm, most
/// privileged first.
pub const MEMBERSHIP: [Role; 4] = [Role::Owner, Role::Admin, Role::Member, Role::Viewer];

/// The membership role a realm role's name is taken by.
pub fn membership(name: &str) -> Option<Role> {
    MEMBERSHIP.into_iter().find(|role| role.as_str() == name)
}

/// What a representation says of a role; `None` where it says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub name: Option<String>,
    pub description: Option<String>,
    pub attributes: Option<Value>,
}

pub fn fields(body: &Map<String, Value>) -> Result<Fields, Refusal> {
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_string);
    let description = body
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string);
    let attributes = match body.get("attributes") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(Value::Object(map.clone())),
        Some(_) => {
            return Err(Refusal::invalid(
                "attributes is an object of names to lists of values",
            ))
        }
    };
    Ok(Fields {
        name,
        description,
        attributes,
    })
}
