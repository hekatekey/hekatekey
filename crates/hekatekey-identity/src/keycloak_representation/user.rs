//! A UserRepresentation.

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::Refusal;
use crate::keycloak_import::{
    password_hash_from_keycloak, totp_secret_from_keycloak, CredentialExport,
};
use crate::keycloak_second_factors::{
    passkey_from_keycloak, recovery_codes_from_keycloak, ImportedPasskey, MAX_IMPORTED_PASSKEYS,
    RECOVERY_CODES, WEBAUTHN, WEBAUTHN_PASSWORDLESS,
};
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
    match password_among(body, &[])? {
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

/// The credentials a new user may have besides a password.
const SECOND_FACTORS: [&str; 4] = ["otp", WEBAUTHN, WEBAUTHN_PASSWORDLESS, RECOVERY_CODES];

/// The password credential among a new user's `credentials`, accepting
/// either plaintext `value` or Keycloak's `secretData`/`credentialData` hashes.
/// Its other credentials are [`second_factors`].
pub fn password_credential(
    body: &Map<String, Value>,
) -> Result<Option<PasswordCredential>, Refusal> {
    password_among(body, &SECOND_FACTORS)
}

fn credentials(body: &Map<String, Value>) -> impl Iterator<Item = (&str, &Value)> {
    let credentials = body.get("credentials").and_then(Value::as_array);
    credentials.into_iter().flatten().map(|credential| {
        let kind = credential.get("type").and_then(Value::as_str);
        (kind.unwrap_or("password"), credential)
    })
}

/// A credential as Keycloak stores it. Empty fields are absent.
fn stored(kind: &str, credential: &Value) -> CredentialExport {
    let text = |name: &str| {
        let value = credential.get(name).and_then(Value::as_str);
        value.filter(|s| !s.is_empty()).map(str::to_string)
    };
    CredentialExport {
        kind: kind.to_string(),
        secret_data: text("secretData"),
        credential_data: text("credentialData"),
        user_label: text("userLabel"),
        priority: None,
        temporary: credential.get("temporary").and_then(Value::as_bool),
    }
}

/// The password among the `credentials`, where those of the kinds `others`
/// are somebody else's to read.
fn password_among(
    body: &Map<String, Value>,
    others: &[&str],
) -> Result<Option<PasswordCredential>, Refusal> {
    for (kind, credential) in credentials(body) {
        if others.contains(&kind) {
            continue;
        }
        if kind != "password" {
            let supported = ["password"].iter().chain(others);
            let supported: Vec<&str> = supported.copied().collect();
            return Err(Refusal::unsupported(format!(
                "credentials of type {kind:?} are not supported: only {}",
                supported.join(", ")
            )));
        }
        let export = stored(kind, credential);
        let temporary = export.temporary.unwrap_or(false);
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
        if export.secret_data.is_some() || export.credential_data.is_some() {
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

/// What a new user has besides a password, as Keycloak stored it.
#[derive(Default)]
pub struct SecondFactors {
    pub totp_secret_base32: Option<Zeroizing<String>>,
    pub passkeys: Vec<ImportedPasskey>,
    /// As [`crate::mfa::verify_backup_code_hash`] checks them.
    pub recovery_code_hashes: Vec<String>,
}

impl SecondFactors {
    pub fn is_empty(&self) -> bool {
        self.totp_secret_base32.is_none()
            && self.passkeys.is_empty()
            && self.recovery_code_hashes.is_empty()
    }
}

/// The TOTP device, passkeys and recovery codes among a new user's
/// `credentials`. Errors never quote them.
pub fn second_factors(body: &Map<String, Value>) -> Result<SecondFactors, Refusal> {
    let mut own = SecondFactors::default();
    let mut recovery = None;
    for (kind, credential) in credentials(body) {
        let export = stored(kind, credential);
        let refused = |e: String| Refusal::invalid(format!("credential of type {kind}: {e}"));
        match kind {
            "otp" if own.totp_secret_base32.is_some() => {
                return Err(Refusal::unsupported("more than one otp credential"));
            }
            "otp" => {
                own.totp_secret_base32 = Some(totp_secret_from_keycloak(&export).map_err(refused)?);
            }
            WEBAUTHN | WEBAUTHN_PASSWORDLESS => {
                let passkey = passkey_from_keycloak(&export).map_err(refused)?;
                let mut known = own.passkeys.iter();
                if known.any(|other| other.credential_id == passkey.credential_id) {
                    return Err(refused("the same passkey twice".to_string()));
                }
                if own.passkeys.len() == MAX_IMPORTED_PASSKEYS {
                    return Err(refused(format!("more than {MAX_IMPORTED_PASSKEYS}")));
                }
                own.passkeys.push(passkey);
            }
            RECOVERY_CODES if recovery.is_some() => {
                return Err(refused("more than one set".to_string()));
            }
            RECOVERY_CODES => {
                recovery = Some(recovery_codes_from_keycloak(&export).map_err(refused)?);
            }
            _ => {}
        }
    }
    own.recovery_code_hashes = recovery.unwrap_or_default();
    let alone = own.totp_secret_base32.is_none() && own.passkeys.is_empty();
    if alone && !own.recovery_code_hashes.is_empty() {
        return Err(Refusal::unsupported(
            "recovery codes need an otp or a webauthn credential beside them",
        ));
    }
    Ok(own)
}

/// Maximum number of attribute keys on a user or group representation.
pub const MAX_ATTR_KEYS: usize = 100;
/// Maximum byte length of an attribute key name.
pub const MAX_ATTR_KEY_LEN: usize = 255;
/// Maximum number of values stored under a single attribute key.
pub const MAX_VALUES_PER_ATTR: usize = 100;
/// Maximum byte length of a single attribute value.
pub const MAX_ATTR_VALUE_LEN: usize = 4_096;
/// Maximum combined byte length of all attribute keys and values on a single
/// user or group representation (64 KiB, well below NoSQL item size limits).
pub const MAX_ATTR_TOTAL_BYTES: usize = 65_536;

/// Prefix of SAML persistent NameID user attributes (`saml.persistent.name.id.for.`).
pub const PERSISTENT_NAME_ID_PREFIX: &str = "saml.persistent.name.id.for.";

/// If `name` is a SAML persistent NameID attribute (`saml.persistent.name.id.for.<target>`),
/// returns `Some(<target>)`.
pub fn persistent_name_id_target(name: &str) -> Option<&str> {
    name.strip_prefix(PERSISTENT_NAME_ID_PREFIX)
}

/// Validate `incoming` attributes together with any server-preserved
/// `saml.persistent.name.id.for.*` entries from `existing` so repeated updates
/// cannot accumulate attributes past [`MAX_ATTR_KEYS`] or
/// [`MAX_ATTR_TOTAL_BYTES`]. Returns the normalized `incoming` object.
pub fn merged_attributes(
    incoming: &Value,
    existing: Option<&Map<String, Value>>,
) -> Result<Value, Refusal> {
    let normalized = attributes(incoming)?;
    let Some(existing_map) = existing else {
        return Ok(normalized);
    };
    let Some(incoming_map) = normalized.as_object() else {
        return Ok(normalized);
    };
    let mut merged = incoming_map.clone();
    for (name, value) in existing_map {
        if persistent_name_id_target(name).is_some() && !merged.contains_key(name) {
            merged.insert(name.clone(), value.clone());
        }
    }
    if merged.len() != incoming_map.len() {
        let _ = attributes(&Value::Object(merged))?;
    }
    Ok(normalized)
}

/// `attributes` as they are kept: names to lists of strings.
pub fn attributes(attributes: &Value) -> Result<Value, Refusal> {
    let Value::Object(map) = attributes else {
        return Err(Refusal::invalid(
            "attributes is an object of attribute names to lists of values",
        ));
    };
    if map.len() > MAX_ATTR_KEYS {
        return Err(Refusal::invalid(format!(
            "attributes exceeds maximum of {MAX_ATTR_KEYS} keys"
        )));
    }
    let mut normalized = Map::new();
    let mut total_bytes: usize = 0;
    for (name, value) in map {
        if name.len() > MAX_ATTR_KEY_LEN {
            return Err(Refusal::invalid(format!(
                "attribute name exceeds maximum length of {MAX_ATTR_KEY_LEN} bytes"
            )));
        }
        let raw_values: Vec<String> = match value {
            Value::Array(items) => {
                if items.len() > MAX_VALUES_PER_ATTR {
                    return Err(Refusal::invalid(format!(
                        "attribute '{name}' exceeds maximum of {MAX_VALUES_PER_ATTR} values"
                    )));
                }
                items
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect()
            }
            Value::String(s) => vec![s.clone()],
            Value::Null => continue,
            other => vec![other.to_string()],
        };
        total_bytes = total_bytes.saturating_add(name.len());
        let mut values = Vec::with_capacity(raw_values.len());
        for s in raw_values {
            if s.len() > MAX_ATTR_VALUE_LEN {
                return Err(Refusal::invalid(format!(
                    "attribute '{name}' value exceeds maximum length of {MAX_ATTR_VALUE_LEN} bytes"
                )));
            }
            total_bytes = total_bytes.saturating_add(s.len());
            if total_bytes > MAX_ATTR_TOTAL_BYTES {
                return Err(Refusal::invalid(format!(
                    "attributes exceed maximum total size of {MAX_ATTR_TOTAL_BYTES} bytes"
                )));
            }
            values.push(Value::String(s));
        }
        if total_bytes > MAX_ATTR_TOTAL_BYTES {
            return Err(Refusal::invalid(format!(
                "attributes exceed maximum total size of {MAX_ATTR_TOTAL_BYTES} bytes"
            )));
        }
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

    #[test]
    fn attributes_enforce_key_value_count_and_total_size_bounds() {
        // Valid attributes within all limits pass and normalize cleanly.
        let valid = json!({
            "dept": ["engineering", "security"],
            "tier": "gold",
            "cleared": null,
            "maxKey": "a".repeat(MAX_ATTR_VALUE_LEN),
        });
        let normalized = attributes(&valid).expect("valid attributes");
        assert_eq!(normalized["dept"], json!(["engineering", "security"]));
        assert_eq!(normalized["tier"], json!(["gold"]));
        assert!(normalized.get("cleared").is_none());

        // Key name exceeding MAX_ATTR_KEY_LEN is rejected.
        let long_key = "k".repeat(MAX_ATTR_KEY_LEN + 1);
        let mut map = Map::new();
        map.insert(long_key, json!(["ok"]));
        assert!(attributes(&Value::Object(map)).is_err());

        // Single value exceeding MAX_ATTR_VALUE_LEN is rejected.
        let long_val = json!({ "bio": ["x".repeat(MAX_ATTR_VALUE_LEN + 1)] });
        assert!(attributes(&long_val).is_err());

        // Key count exceeding MAX_ATTR_KEYS is rejected.
        let mut too_many_keys = Map::new();
        for i in 0..=MAX_ATTR_KEYS {
            too_many_keys.insert(format!("k{i}"), json!(["v"]));
        }
        assert!(attributes(&Value::Object(too_many_keys)).is_err());

        // Values per key exceeding MAX_VALUES_PER_ATTR is rejected.
        let too_many_vals = json!({ "tags": vec!["t"; MAX_VALUES_PER_ATTR + 1] });
        assert!(attributes(&too_many_vals).is_err());

        // Combined size exceeding MAX_ATTR_TOTAL_BYTES is rejected even when
        // every individual key and value is within its own bound.
        let chunk = "v".repeat(MAX_ATTR_VALUE_LEN);
        let chunks = (MAX_ATTR_TOTAL_BYTES / MAX_ATTR_VALUE_LEN) + 1;
        let mut too_large_total = Map::new();
        for i in 0..chunks {
            too_large_total.insert(format!("c{i}"), json!([chunk.clone()]));
        }
        assert!(attributes(&Value::Object(too_large_total)).is_err());

        // Preserved `saml.persistent.name.id.for.*` attributes count toward merged bounds.
        assert_eq!(
            persistent_name_id_target("saml.persistent.name.id.for.https://sp.test"),
            Some("https://sp.test")
        );
        assert_eq!(persistent_name_id_target("department"), None);

        let mut existing = Map::new();
        for i in 0..MAX_ATTR_KEYS {
            existing.insert(format!("{PERSISTENT_NAME_ID_PREFIX}sp-{i}"), json!(["G-1"]));
        }
        let incoming = json!({ "extra": ["v"] });
        assert!(merged_attributes(&incoming, Some(&existing)).is_err());

        // Merged total byte ceiling is enforced across preserved + incoming keys.
        let mut existing_big = Map::new();
        let kept_chunks = MAX_ATTR_TOTAL_BYTES / MAX_ATTR_VALUE_LEN;
        for i in 0..kept_chunks {
            existing_big.insert(
                format!("{PERSISTENT_NAME_ID_PREFIX}sp-{i}"),
                json!(["p".repeat(MAX_ATTR_VALUE_LEN - 64)]),
            );
        }
        let incoming_overflow = json!({ "extra": ["q".repeat(MAX_ATTR_VALUE_LEN)] });
        assert!(merged_attributes(&incoming_overflow, Some(&existing_big)).is_err());

        // When combined size and key count stay within bounds, merge succeeds.
        let mut existing_small = Map::new();
        existing_small.insert(
            format!("{PERSISTENT_NAME_ID_PREFIX}https://sp.test"),
            json!(["G-abc"]),
        );
        let merged_ok =
            merged_attributes(&json!({ "team": ["blue"] }), Some(&existing_small)).unwrap();
        assert_eq!(merged_ok["team"], json!(["blue"]));
    }
}
