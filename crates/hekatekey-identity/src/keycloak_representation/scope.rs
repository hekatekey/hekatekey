//! A ClientScopeRepresentation.

use serde_json::{json, Map, Value};

use super::{mapper, Refusal};
use crate::keycloak_storage::ClientScopeRow;
use crate::oidc::ORGANIZATIONS;
use crate::parameterized_scope;
use crate::protocol_mapper::{ProtocolMapper, OPENID_CONNECT};

/// A full ClientScopeRepresentation.
pub fn representation(scope: &ClientScopeRow, protocol_mappers: &[ProtocolMapper]) -> Value {
    let mut value = match &scope.representation {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    value.insert("id".into(), json!(scope.scope_id));
    value.insert("name".into(), json!(scope.name));
    let mut value = Value::Object(value);
    mapper::show(&mut value, protocol_mappers);
    value
}

/// The summary Keycloak lists among a realm's or client's scopes.
pub fn summary(scope: &ClientScopeRow, with_description: bool) -> Value {
    let mut value = json!({ "id": scope.scope_id, "name": scope.name });
    if let Some(protocol) = scope.representation.get("protocol") {
        value["protocol"] = protocol.clone();
    }
    if with_description {
        if let Some(description) = scope.representation.get("description") {
            value["description"] = description.clone();
        }
        let parameterized = scope
            .representation
            .pointer("/attributes/is.parameterized.scope")
            .and_then(Value::as_str)
            == Some("true");
        value["attributes"] = json!({ "is.parameterized.scope": parameterized.to_string() });
    }
    value
}

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The name of a representation, the part of it that is stored, without the
/// id and the name, and the mappers it gives.
pub fn parse(
    mut scope: Map<String, Value>,
) -> Result<(String, Value, Option<Vec<ProtocolMapper>>), Refusal> {
    let mappers = mapper::given(&scope)?;
    scope.remove("protocolMappers");
    let Some(Value::String(name)) = scope.remove("name") else {
        return Err(Refusal::invalid("name is required"));
    };
    if !valid_name(&name) {
        return Err(Refusal::invalid(format!(
            "Unexpected name \"{name}\" for ClientScope"
        )));
    }
    // The server answers for these itself.
    if name == "openid" || name == ORGANIZATIONS {
        return Err(Refusal::invalid(format!(
            "the scope {name:?} is the server's own"
        )));
    }
    match scope.get("protocol").and_then(Value::as_str) {
        None => {
            scope.insert("protocol".into(), OPENID_CONNECT.into());
        }
        Some(OPENID_CONNECT) => {}
        Some(other) => {
            return Err(Refusal::invalid(format!(
                "protocol {other:?} is not supported: only {OPENID_CONNECT} scopes have an effect"
            )))
        }
    }
    if let Some(attributes) = scope.get("attributes").and_then(Value::as_object) {
        if let Some(message) = parameterized_scope::refuse_definition(attributes) {
            return Err(Refusal::invalid(message));
        }
    }
    scope.remove("id");
    Ok((name, Value::Object(scope), mappers))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json(scope: Value) -> Result<(String, Value), Refusal> {
        parse(scope.as_object().unwrap().clone()).map(|(name, stored, _)| (name, stored))
    }

    #[test]
    fn a_scope_keeps_all_but_its_id_and_name() {
        let (name, stored) =
            parse_json(json!({"id": "x", "name": "Billing/v1", "description": "d"})).unwrap();
        assert_eq!(name, "Billing/v1");
        assert_eq!(
            stored,
            json!({"description": "d", "protocol": "openid-connect"})
        );
    }

    #[test]
    fn scopes_without_effect_or_of_the_server_are_refused() {
        for scope in [
            json!({}),
            json!({"name": "a b"}),
            json!({"name": "openid"}),
            json!({"name": "organizations"}),
            json!({"name": "a", "protocol": "saml"}),
            json!({"name": "a", "attributes": {"is.parameterized.scope": "true"}}),
            json!({"name": "a", "attributes": {"is.parameterized.scope": "true", "parameterized.scope.type": "user-delegation"}}),
        ] {
            assert!(parse_json(scope.clone()).is_err(), "{scope}");
        }
    }

    #[test]
    fn a_string_parameterized_scope_is_stored() {
        let (name, stored) = parse_json(json!({
            "name": "contract",
            "attributes": {
                "is.parameterized.scope": "true",
                "parameterized.scope.type": "string"
            }
        }))
        .unwrap();
        assert_eq!(name, "contract");
        assert_eq!(stored["attributes"]["parameterized.scope.type"], "string");
    }
}
