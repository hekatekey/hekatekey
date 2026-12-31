//! A ClientScopeRepresentation.

use regex::RegexBuilder;
use serde_json::{json, Map, Value};

use super::{mapper, Refusal};
use crate::keycloak_storage::ClientScopeRow;
use crate::oidc::ORGANIZATIONS;
use crate::parameterized_scope;
use crate::protocol_mapper::{ProtocolMapper, OPENID_CONNECT};
use crate::saml::keycloak as saml_rules;

const MAX_DYNAMIC_REGEXP_LEN: usize = 256;
const MAX_DYNAMIC_REGEXP_SIZE_LIMIT: usize = 16 * 1024;

/// Whether `scope` is configured as a parameterized / dynamic client scope.
pub fn is_parameterized(representation: &Value) -> bool {
    ["is.parameterized.scope", "is.dynamic.scope"]
        .iter()
        .any(|key| {
            representation
                .get("attributes")
                .and_then(|attrs| attrs.get(*key))
                .is_some_and(|v| v == "true" || v == true)
        })
}

/// The protocol of `scope` (`"openid-connect"` by default, or `"saml"`).
pub fn protocol_of(scope: &ClientScopeRow) -> &str {
    scope
        .representation
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or(OPENID_CONNECT)
}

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
        let parameterized = is_parameterized(&scope.representation);
        value["attributes"] = json!({ "is.parameterized.scope": parameterized.to_string() });
    }
    value
}

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn parse_bool_attr(key: &str, value: &Value) -> Result<Option<bool>, Refusal> {
    match value {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        Value::String(s) => match s.trim() {
            "" => Ok(None),
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => Err(Refusal::invalid(format!(
                "attributes.{key}: expected \"true\" or \"false\", got {other:?}"
            ))),
        },
        _ => Err(Refusal::invalid(format!(
            "attributes.{key}: expected a boolean string"
        ))),
    }
}

const MAX_DYNAMIC_PARAM_LEN: usize = 128;

fn is_wildcard_regexp(scope_name: &str, pattern: &str) -> bool {
    pattern == "*" || pattern == format!("{scope_name}:*")
}

fn validate_dynamic_regexp(scope_name: &str, raw: &str) -> Result<(), Refusal> {
    if raw.len() > MAX_DYNAMIC_REGEXP_LEN {
        return Err(Refusal::invalid(format!(
            "attributes.dynamic.scope.regexp: at most {MAX_DYNAMIC_REGEXP_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(Refusal::invalid(
            "attributes.dynamic.scope.regexp: control characters are not allowed",
        ));
    }
    if is_wildcard_regexp(scope_name, raw.trim()) {
        return Ok(());
    }
    let anchored = format!("^(?:{raw})$");
    RegexBuilder::new(&anchored)
        .size_limit(MAX_DYNAMIC_REGEXP_SIZE_LIMIT)
        .dfa_size_limit(MAX_DYNAMIC_REGEXP_SIZE_LIMIT)
        .build()
        .map(|_| ())
        .map_err(|e| Refusal::invalid(format!("attributes.dynamic.scope.regexp: {e}")))
}

/// Evaluate whether `requested` matches a parameterized/dynamic client scope
/// named `scope_name` with optional `dynamic.scope.regexp`.
///
/// Bare `scope_name` (without a non-empty `:<parameter>` suffix) never matches.
/// Supports both Keycloak's full `<scope>:<pattern>` form (including `<scope>:*`
/// and `^<scope>:...`) and parameter-only regexes (including `*`), always
/// anchored with bounded NFA/DFA sizes to prevent backtracking DoS.
pub fn dynamic_scope_matches(scope_name: &str, regexp: Option<&str>, requested: &str) -> bool {
    let Some(param) = requested
        .strip_prefix(scope_name)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return false;
    };
    if param.is_empty()
        || param.len() > MAX_DYNAMIC_PARAM_LEN
        || param
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || b == b'"' || b == b'\\')
    {
        return false;
    }
    let Some(pattern) = regexp.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if is_wildcard_regexp(scope_name, pattern) {
        return true;
    }
    if pattern.len() > MAX_DYNAMIC_REGEXP_LEN || pattern.chars().any(char::is_control) {
        return false;
    }
    let full_prefix = format!("{scope_name}:");
    let anchored_prefix = format!("^{scope_name}:");
    let target = if pattern.starts_with(&full_prefix) || pattern.starts_with(&anchored_prefix) {
        requested
    } else {
        param
    };
    let anchored = format!("^(?:{pattern})$");
    RegexBuilder::new(&anchored)
        .size_limit(MAX_DYNAMIC_REGEXP_SIZE_LIMIT)
        .dfa_size_limit(MAX_DYNAMIC_REGEXP_SIZE_LIMIT)
        .build()
        .is_ok_and(|re| re.is_match(target))
}

/// The name of a representation, the part of it that is stored, without the
/// id and the name, and the mappers it gives.
pub fn parse(
    mut scope: Map<String, Value>,
) -> Result<(String, Value, Option<Vec<ProtocolMapper>>), Refusal> {
    let protocol = match scope.get("protocol").and_then(Value::as_str) {
        None => {
            scope.insert("protocol".into(), OPENID_CONNECT.into());
            OPENID_CONNECT.to_string()
        }
        Some(OPENID_CONNECT) => OPENID_CONNECT.to_string(),
        Some(saml_rules::PROTOCOL) => saml_rules::PROTOCOL.to_string(),
        Some(other) => {
            return Err(Refusal::invalid(format!(
                "protocol {other:?} is not supported: expected {OPENID_CONNECT:?} or {:?}",
                saml_rules::PROTOCOL
            )))
        }
    };

    let mappers = match protocol.as_str() {
        OPENID_CONNECT => mapper::given(&scope)?,
        saml_rules::PROTOCOL => match scope.get("protocolMappers") {
            None | Some(Value::Null) => None,
            Some(raw) => {
                let parsed = saml_rules::parse_mappers(raw).map_err(Refusal::invalid)?;
                Some(
                    parsed
                        .into_iter()
                        .map(saml_rules::to_protocol_mapper)
                        .collect(),
                )
            }
        },
        _ => unreachable!(),
    };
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
    if protocol == OPENID_CONNECT && (name == "openid" || name == ORGANIZATIONS) {
        return Err(Refusal::invalid(format!(
            "the scope {name:?} is the server's own"
        )));
    }

    if let Some(attributes) = scope.get_mut("attributes") {
        if !attributes.is_null() {
            let Some(attrs) = attributes.as_object_mut() else {
                return Err(Refusal::invalid("attributes must be a JSON object"));
            };
            let mut parameterized = false;
            for key in ["is.parameterized.scope", "is.dynamic.scope"] {
                if let Some(val) = attrs.get(key).cloned() {
                    if let Some(flag) = parse_bool_attr(key, &val)? {
                        parameterized |= flag;
                        attrs.insert(key.to_string(), Value::String(flag.to_string()));
                    } else {
                        attrs.remove(key);
                    }
                }
            }
            if let Some(raw_regexp) = attrs.get("dynamic.scope.regexp").cloned() {
                match raw_regexp {
                    Value::Null => {
                        attrs.remove("dynamic.scope.regexp");
                    }
                    Value::String(pattern) if pattern.trim().is_empty() => {
                        attrs.remove("dynamic.scope.regexp");
                    }
                    Value::String(pattern) => {
                        validate_dynamic_regexp(&name, &pattern)?;
                    }
                    _ => {
                        return Err(Refusal::invalid(
                            "attributes.dynamic.scope.regexp must be a string",
                        ));
                    }
                }
            }
            if parameterized && protocol != OPENID_CONNECT {
                return Err(Refusal::invalid(
                    "parameterized scopes are only supported for openid-connect",
                ));
            }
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

    fn parse_json(scope: Value) -> Result<(String, Value, Option<Vec<ProtocolMapper>>), Refusal> {
        parse(scope.as_object().unwrap().clone())
    }

    #[test]
    fn a_scope_keeps_all_but_its_id_and_name() {
        let (name, stored, _) =
            parse_json(json!({"id": "x", "name": "Billing/v1", "description": "d"})).unwrap();
        assert_eq!(name, "Billing/v1");
        assert_eq!(
            stored,
            json!({"description": "d", "protocol": "openid-connect"})
        );
    }

    #[test]
    fn saml_scopes_and_mappers_and_parameterized_oidc_scopes_are_supported() {
        let (name, stored, mappers) = parse_json(json!({
            "name": "saml-dept",
            "description": "Department SAML scope",
            "protocol": "saml",
            "protocolMappers": [{
                "name": "department",
                "protocol": "saml",
                "protocolMapper": "saml-user-attribute-mapper",
                "config": {
                    "user.attribute": "department",
                    "attribute.name": "Department",
                    "attribute.nameformat": "Basic"
                }
            }]
        }))
        .unwrap();
        assert_eq!(name, "saml-dept");
        assert_eq!(stored["protocol"], "saml");
        let mappers = mappers.unwrap();
        assert_eq!(mappers.len(), 1);
        assert_eq!(mappers[0].protocol, "saml");
        assert_eq!(mappers[0].protocol_mapper, "saml-user-attribute-mapper");

        let (dyn_name, dyn_stored, _) = parse_json(json!({
            "name": "files",
            "protocol": "openid-connect",
            "attributes": {
                "is.parameterized.scope": true,
                "is.dynamic.scope": "true",
                "dynamic.scope.regexp": "^files:[a-z0-9_-]+$"
            }
        }))
        .unwrap();
        assert_eq!(dyn_name, "files");
        assert!(is_parameterized(&dyn_stored));
        assert_eq!(dyn_stored["attributes"]["is.parameterized.scope"], "true");
    }

    #[test]
    fn dynamic_scope_matches_parameterized_values_and_rejects_bare_or_mismatched() {
        // Full-form regex (`files:[a-z0-9-]+`)
        assert!(dynamic_scope_matches(
            "files",
            Some("^files:[a-z0-9-]+$"),
            "files:abc-1"
        ));
        assert!(!dynamic_scope_matches(
            "files",
            Some("^files:[a-z0-9-]+$"),
            "files:EVIL"
        ));
        assert!(!dynamic_scope_matches(
            "files",
            Some("^files:[a-z0-9-]+$"),
            "files"
        ));
        assert!(!dynamic_scope_matches(
            "files",
            Some("^files:[a-z0-9-]+$"),
            "files:"
        ));

        // Parameter-only regex (`[a-z0-9]+`)
        assert!(dynamic_scope_matches(
            "files",
            Some("[a-z0-9]+"),
            "files:abc"
        ));
        assert!(!dynamic_scope_matches(
            "files",
            Some("[a-z0-9]+"),
            "files:EVIL"
        ));
        assert!(!dynamic_scope_matches("files", Some("[a-z0-9]+"), "files"));

        // Wildcard forms (`*` and `files:*`)
        assert!(dynamic_scope_matches("files", Some("*"), "files:any-id"));
        assert!(dynamic_scope_matches(
            "files",
            Some("files:*"),
            "files:any-id"
        ));
        assert!(!dynamic_scope_matches("files", Some("*"), "files"));
    }

    #[test]
    fn unsupported_protocols_mismatched_mappers_and_invalid_dynamic_regexps_are_refused() {
        for scope in [
            json!({}),
            json!({"name": "a b"}),
            json!({"name": "openid"}),
            json!({"name": "organizations"}),
            json!({"name": "a", "protocol": "wsfed"}),
            json!({"name": "a", "protocol": "saml", "attributes": {"is.parameterized.scope": "true"}}),
            json!({"name": "a", "protocol": "openid-connect", "attributes": {"dynamic.scope.regexp": "[unclosed"}}),
            json!({
                "name": "bad-mix",
                "protocol": "saml",
                "protocolMappers": [{
                    "name": "oidc-in-saml",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-hardcoded-claim-mapper",
                    "config": { "claim.name": "x", "claim.value": "1" }
                }]
            }),
            json!({"name": "a", "attributes": {"is.parameterized.scope": "true"}}),
            json!({"name": "a", "attributes": {"is.parameterized.scope": "true", "parameterized.scope.type": "user-delegation"}}),
        ] {
            assert!(parse_json(scope.clone()).is_err(), "{scope}");
        }
    }

    #[test]
    fn a_string_parameterized_scope_is_stored() {
        let (name, stored, _) = parse_json(json!({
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
