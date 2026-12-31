//! A UserRepresentation.

use serde_json::{Map, Value};

use super::Refusal;
use crate::keycloak_import::{password_hash_from_keycloak, CredentialExport};
use crate::org_store::usable_email;
use crate::required_actions::{RealmActions, RequiredAction};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Password {
    pub value: String,
    /// To be changed at the next sign-in.
    pub temporary: bool,
}

/// A password credential on user creation: either a plaintext value or a
/// ready-made Keycloak hash (`secretData` / `credentialData`) converted to PHC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordSecret {
    Plain(String),
    Hashed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordCredential {
    pub secret: PasswordSecret,
    /// To be changed at the next sign-in.
    pub temporary: bool,
}

/// The password among a representation's `credentials` (plaintext only).
pub fn password(body: &Map<String, Value>) -> Result<Option<Password>, Refusal> {
    match password_credential(body)? {
        None => Ok(None),
        Some(PasswordCredential {
            secret: PasswordSecret::Plain(value),
            temporary,
        }) => Ok(Some(Password { value, temporary })),
        Some(PasswordCredential {
            secret: PasswordSecret::Hashed(_),
            ..
        }) => Err(Refusal::unsupported(
            "pre-hashed passwords are only supported when creating a user",
        )),
    }
}

/// The password credential among a representation's `credentials`, accepting
/// either plaintext `value` or Keycloak's `secretData`/`credentialData` hashes.
pub fn password_credential(
    body: &Map<String, Value>,
) -> Result<Option<PasswordCredential>, Refusal> {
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
        let temporary = credential
            .get("temporary")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(value) = credential
            .get("value")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            return Ok(Some(PasswordCredential {
                secret: PasswordSecret::Plain(value.to_string()),
                temporary,
            }));
        }
        let secret_data = credential
            .get("secretData")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let credential_data = credential
            .get("credentialData")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if secret_data.is_some() || credential_data.is_some() {
            let export = CredentialExport {
                kind: "password".to_string(),
                secret_data,
                credential_data,
                priority: None,
                temporary: Some(temporary),
            };
            let hash = password_hash_from_keycloak(&export)
                .map_err(|_| Refusal::invalid("invalid or unsupported password hash credential"))?;
            return Ok(Some(PasswordCredential {
                secret: PasswordSecret::Hashed(hash),
                temporary,
            }));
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

/// The aliases of `requiredActions`, if it is there.
pub fn required_actions(body: &Map<String, Value>) -> Result<Option<Vec<String>>, Refusal> {
    let wrong = || Refusal::invalid("requiredActions is a list of required action aliases");
    match body.get("requiredActions") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(wrong))
            .collect::<Result<Vec<String>, Refusal>>()
            .map(Some),
        Some(_) => Err(wrong()),
    }
}

/// `aliases` as actions a realm with `actions` may demand of a user. Those of
/// `kept`, demanded already, are not judged again: a tool sends back what it
/// read.
pub fn demandable(
    actions: &RealmActions,
    aliases: &[String],
    kept: &[RequiredAction],
) -> Result<Vec<RequiredAction>, Refusal> {
    let mut wanted = Vec::new();
    for alias in aliases {
        let action = RequiredAction::parse(alias)
            .ok_or_else(|| Refusal::invalid(format!("unknown required action {alias:?}")))?;
        if !kept.contains(&action) {
            if !action.can_be_demanded() {
                return Err(Refusal::invalid(format!(
                    "{alias}: only its user starts this action, nobody demands it"
                )));
            }
            if !actions.get(action).enabled {
                return Err(Refusal::invalid(format!(
                    "{alias}: this required action is disabled in the realm"
                )));
            }
        }
        if !wanted.contains(&action) {
            wanted.push(action);
        }
    }
    Ok(wanted)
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
            Password {
                value: "secret".into(),
                temporary: false
            }
        );
        let for_now = of(json!([{ "value": "secret", "temporary": true }]));
        assert!(for_now.unwrap().unwrap().temporary);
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
    #[test]
    fn what_cannot_be_demanded_is_refused() {
        let listed =
            |list: Value| required_actions(json!({ "requiredActions": list }).as_object().unwrap());
        assert_eq!(listed(Value::Null).unwrap(), None);
        assert_eq!(listed(json!(["a"])).unwrap(), Some(vec!["a".to_string()]));
        assert!(listed(json!("a")).is_err() && listed(json!([1])).is_err());

        let realm = RealmActions::new(Vec::new());
        let ask = |aliases: &[&str], kept: &[RequiredAction]| {
            let aliases: Vec<String> = aliases.iter().map(|a| a.to_string()).collect();
            demandable(&realm, &aliases, kept)
        };
        let twice = ask(&["UPDATE_PASSWORD", "UPDATE_PASSWORD"], &[]).unwrap();
        assert_eq!(twice, [RequiredAction::UpdatePassword]);
        for refused in ["update_password", "delete_account", "TERMS_AND_CONDITIONS"] {
            assert!(ask(&[refused], &[]).is_err(), "{refused}");
        }
        let terms = RequiredAction::TermsAndConditions;
        assert_eq!(ask(&["TERMS_AND_CONDITIONS"], &[terms]).unwrap(), [terms]);
    }
}
