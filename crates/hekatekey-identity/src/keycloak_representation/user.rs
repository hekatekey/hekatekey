//! A UserRepresentation.

use serde_json::{Map, Value};

use super::Refusal;
use crate::org_store::usable_email;

/// The password among a representation's `credentials`.
pub fn password(body: &Map<String, Value>) -> Result<Option<String>, Refusal> {
    let Some(credentials) = body.get("credentials").and_then(Value::as_array) else {
        return Ok(None);
    };
    for credential in credentials {
        let kind = credential
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("password");
        if kind != "password" {
            return Err(Refusal::unsupported(format!(
                "credentials of type {kind:?} are not supported: only password"
            )));
        }
        if let Some(value) = credential.get("value").and_then(Value::as_str) {
            return Ok(Some(value.to_string()));
        }
    }
    Ok(None)
}

/// `attributes` as they are kept: names to lists of strings.
pub fn attributes(attributes: &Value) -> Result<Value, Refusal> {
    let Value::Object(map) = attributes else {
        return Err(Refusal::invalid(
            "attributes is an object of attribute names to lists of values",
        ));
    };
    let mut normalized = Map::new();
    for (name, value) in map {
        let values = match value {
            Value::Array(items) => items
                .iter()
                .map(|v| match v {
                    Value::String(s) => Value::String(s.clone()),
                    other => Value::String(other.to_string()),
                })
                .collect(),
            Value::String(s) => vec![Value::String(s.clone())],
            Value::Null => continue,
            other => vec![Value::String(other.to_string())],
        };
        normalized.insert(name.clone(), Value::Array(values));
    }
    Ok(Value::Object(normalized))
}

/// An email the account can keep. Any other would be shown and never used.
pub fn email(raw: &str) -> Result<String, Refusal> {
    usable_email(raw).ok_or_else(|| Refusal::invalid("Invalid email address."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_password_and_attributes_are_read_as_keycloak_writes_them() {
        let of = |credentials: Value| {
            password(json!({ "credentials": credentials }).as_object().unwrap())
        };
        assert_eq!(
            of(json!([{ "value": "secret" }])).unwrap().unwrap(),
            "secret"
        );
        assert_eq!(of(json!([])).unwrap(), None);
        let otp = of(json!([{ "type": "otp", "value": "secret" }])).unwrap_err();
        assert!(matches!(&otp, Refusal::Unsupported(told) if !told.contains("secret")));

        let read = attributes(&json!({ "a": "1", "b": ["2", 3], "c": null, "d": true }));
        let expected = json!({ "a": ["1"], "b": ["2", "3"], "d": ["true"] });
        assert_eq!(read.unwrap(), expected);
        assert!(attributes(&json!([])).is_err());
        assert_eq!(email(" Ada@Example.test ").unwrap(), "ada@example.test");
        assert!(email("ada").is_err());
    }
}
