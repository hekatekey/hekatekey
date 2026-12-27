//! Turning a client's resource body (POST, PUT, or the result of a PATCH)
//! into the canonical document the service provider stores, per the
//! schema:
//!
//! - attribute names are matched case-insensitively and rewritten to the
//!   schema's spelling; extension attributes live under their schema URN;
//! - read-only attributes (`id`, `meta`, `groups`, `members.display`, ...)
//!   are ignored (RFC 7643 §3.1, RFC 7644 §3.3 and §3.5.1), as are
//!   attributes no schema defines;
//! - values are type-checked (400 `invalidValue`), booleans given as the
//!   strings `"true"`/`"false"` are accepted, date-times are
//!   canonicalized, binaries must be base64;
//! - `null`, empty strings and empty arrays are all "unassigned" (RFC 7643
//!   §2.5) and dropped;
//! - at most one value of a multi-valued attribute may be `primary`
//!   (RFC 7643 §2.4), and repeated values are dropped;
//! - required attributes must be present;
//! - email domains are lowercased, `addresses.country` must be an ISO 3166-1
//!   alpha-2 code, and each `x509Certificates.value` must be exactly one
//!   DER certificate.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::HashMap;

use super::error::ScimError;
use super::filter::parse_datetime;
use super::precis::{fold, user_name_key};
use super::schema::{AttrDef, AttrType, Mutability, ResourceKind, COMMON_ATTRIBUTES};

fn get_ci<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// Check the `schemas` of a POST or PUT body: present, non-empty, naming
/// the resource type's core schema, and nothing but it and its extensions
/// (in any order, duplicates tolerated).
pub fn check_schemas(kind: ResourceKind, body: &Map<String, Value>) -> Result<(), ScimError> {
    let schemas = get_ci(body, "schemas")
        .and_then(Value::as_array)
        .filter(|schemas| !schemas.is_empty())
        .ok_or_else(|| {
            ScimError::invalid_value(format!("\"schemas\" must list {}", kind.schema().id))
        })?;
    let mut has_core = false;
    for schema in schemas {
        let schema = schema
            .as_str()
            .ok_or_else(|| ScimError::invalid_value("\"schemas\" holds URIs"))?;
        if !kind.allows_schema(schema) {
            return Err(ScimError::invalid_value(format!(
                "{schema} is not a schema of a {}",
                kind.name()
            )));
        }
        has_core |= kind.schema().id.eq_ignore_ascii_case(schema);
    }
    if !has_core {
        return Err(ScimError::invalid_value(format!(
            "\"schemas\" must list {}",
            kind.schema().id
        )));
    }
    Ok(())
}

/// The canonical, client-writable document of `body`: see the module doc
/// comment. `body` must be a JSON object; its `schemas` are not checked
/// here (see [`check_schemas`]).
pub fn normalize(kind: ResourceKind, body: &Value) -> Result<Map<String, Value>, ScimError> {
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a resource is a JSON object"))?;
    let mut out = Map::new();
    normalize_into(kind, object, &mut out)?;
    for def in kind.schema().attributes.iter().filter(|def| def.required) {
        if !out.contains_key(def.name) {
            return Err(ScimError::invalid_value(format!(
                "{} is required",
                def.name
            )));
        }
    }
    Ok(out)
}

fn normalize_into(
    kind: ResourceKind,
    object: &Map<String, Value>,
    out: &mut Map<String, Value>,
) -> Result<(), ScimError> {
    for (key, value) in object {
        if key.eq_ignore_ascii_case("schemas") {
            continue;
        }
        if key.eq_ignore_ascii_case(kind.schema().id) {
            // The core schema's attributes nested under its URN.
            let nested = value.as_object().ok_or_else(|| {
                ScimError::invalid_value(format!("{key} holds an object of attributes"))
            })?;
            normalize_into(kind, nested, out)?;
            continue;
        }
        if let Some(extension) = kind.extension(key) {
            if value.is_null() {
                continue;
            }
            let nested = value.as_object().ok_or_else(|| {
                ScimError::invalid_value(format!("{key} holds an object of attributes"))
            })?;
            let mut container = Map::new();
            for (name, item) in nested {
                let Some(def) = extension.attribute(name) else {
                    continue;
                };
                if def.mutability == Mutability::ReadOnly {
                    continue;
                }
                if let Some(v) = normalize_value(kind, def, item)? {
                    container.insert(def.name.to_string(), v);
                }
            }
            if !container.is_empty() {
                out.insert(extension.id.to_string(), Value::Object(container));
            }
            continue;
        }
        let def = kind.schema().attribute(key).or_else(|| {
            COMMON_ATTRIBUTES
                .iter()
                .find(|def| def.name.eq_ignore_ascii_case(key))
        });
        let Some(def) = def else {
            // Not defined by any schema of this type: ignored.
            continue;
        };
        if def.mutability == Mutability::ReadOnly {
            continue;
        }
        if let Some(v) = normalize_value(kind, def, value)? {
            out.insert(def.name.to_string(), v);
        }
    }
    Ok(())
}

fn is_unassigned(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn normalize_value(
    kind: ResourceKind,
    def: &'static AttrDef,
    value: &Value,
) -> Result<Option<Value>, ScimError> {
    if is_unassigned(value) {
        return Ok(None);
    }
    if !def.multi_valued {
        if value.is_array() {
            return Err(ScimError::invalid_value(format!(
                "{} is single-valued",
                def.name
            )));
        }
        return normalize_single(kind, def, None, value);
    }
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    check_value_count(kind, def, items.len())?;
    let mut out: Vec<Value> = Vec::new();
    let mut positions: HashMap<Identity, usize> = HashMap::new();
    for item in items {
        let Some(item) = normalize_single(kind, def, None, item)? else {
            continue;
        };
        if let Some(index) = positions.get(&identity(def, &item)) {
            // A repeat: keep one, and keep its primary flag.
            if item.get("primary") == Some(&Value::Bool(true)) {
                if let Some(existing) = out[*index].as_object_mut() {
                    existing.insert("primary".into(), Value::Bool(true));
                }
            }
            continue;
        }
        positions.insert(identity(def, &item), out.len());
        out.push(item);
    }
    let primaries = out
        .iter()
        .filter(|item| item.get("primary") == Some(&Value::Bool(true)))
        .count();
    if primaries > 1 {
        return Err(ScimError::invalid_value(format!(
            "at most one value of {} may be primary",
            def.name
        )));
    }
    Ok((!out.is_empty()).then_some(Value::Array(out)))
}

/// Most values of one attribute of a User. A Group has as many members as
/// it has.
const MAX_USER_VALUES: usize = 1000;

/// Refuse more values of `def` than a `kind` may have.
pub(super) fn check_value_count(
    kind: ResourceKind,
    def: &AttrDef,
    count: usize,
) -> Result<(), ScimError> {
    if kind == ResourceKind::User && count > MAX_USER_VALUES {
        return Err(ScimError::invalid_value(format!(
            "{} has at most {MAX_USER_VALUES} values",
            def.name
        )));
    }
    Ok(())
}

/// Two values of one multi-valued attribute are the same when their
/// `value` (compared per its case exactness) and `type` agree, or, for
/// attributes without a `value`, when they are the same JSON apart from
/// `primary`.
#[derive(PartialEq, Eq, Hash)]
enum Identity {
    Value(String, Option<String>),
    Whole(Value),
}

fn identity(def: &AttrDef, item: &Value) -> Identity {
    if !def.is_complex() {
        return Identity::Whole(item.clone());
    }
    if let (Some(value_def), Some(Value::String(value))) = (def.sub("value"), item.get("value")) {
        let kind = item.get("type").and_then(Value::as_str);
        return Identity::Value(
            fold(value, value_def.case_exact),
            kind.map(str::to_lowercase),
        );
    }
    let mut whole = item.clone();
    if let Some(object) = whole.as_object_mut() {
        object.remove("primary");
    }
    Identity::Whole(whole)
}

fn normalize_single(
    kind: ResourceKind,
    def: &'static AttrDef,
    parent: Option<&'static AttrDef>,
    value: &Value,
) -> Result<Option<Value>, ScimError> {
    if is_unassigned(value) {
        return Ok(None);
    }
    let name = match parent {
        Some(parent) => format!("{}.{}", parent.name, def.name),
        None => def.name.to_string(),
    };
    let wrong = |expected: &str| {
        Err(ScimError::invalid_value(format!(
            "{name} must be {expected}"
        )))
    };
    let out = match def.ty {
        AttrType::Complex => {
            let object = match value {
                Value::Object(object) => object.clone(),
                // Entra ID sends the enterprise manager as a bare id.
                Value::String(_) if def.sub("value").is_some() => {
                    let mut object = Map::new();
                    object.insert("value".into(), value.clone());
                    object
                }
                _ => return wrong("an object"),
            };
            let mut out = Map::new();
            for (key, item) in &object {
                let Some(sub) = def.sub(key) else {
                    continue;
                };
                if sub.mutability == Mutability::ReadOnly {
                    continue;
                }
                if item.is_array() || item.is_object() {
                    return Err(ScimError::invalid_value(format!(
                        "{name}.{} is a simple value",
                        sub.name
                    )));
                }
                if let Some(v) = normalize_single(kind, sub, Some(def), item)? {
                    out.insert(sub.name.to_string(), v);
                }
            }
            if out.is_empty() {
                return Ok(None);
            }
            Value::Object(out)
        }
        AttrType::String | AttrType::Reference => match value {
            Value::String(s) => Value::String(s.clone()),
            _ => return wrong("a string"),
        },
        AttrType::Boolean => match value {
            Value::Bool(b) => Value::Bool(*b),
            Value::String(s) if s.eq_ignore_ascii_case("true") => Value::Bool(true),
            Value::String(s) if s.eq_ignore_ascii_case("false") => Value::Bool(false),
            _ => return wrong("true or false"),
        },
        AttrType::Integer => match value {
            Value::Number(n) if n.is_i64() || n.is_u64() => value.clone(),
            _ => return wrong("an integer"),
        },
        AttrType::Decimal => match value {
            Value::Number(_) => value.clone(),
            _ => return wrong("a number"),
        },
        AttrType::DateTime => match value.as_str().and_then(parse_datetime) {
            Some(at) => Value::String(
                at.with_timezone(&chrono::Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            ),
            None => return wrong("an RFC 3339 date-time"),
        },
        AttrType::Binary => match value.as_str().and_then(decode_base64) {
            Some(_) => value.clone(),
            None => return wrong("base64"),
        },
    };
    canonicalize(kind, parent, def, out).map(Some)
}

fn decode_base64(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .ok()
}

/// The length of a DER element starting at `bytes[0]`, or `None`.
fn der_length(bytes: &[u8]) -> Option<usize> {
    let first = *bytes.get(1)?;
    if first < 0x80 {
        return Some(2 + first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return None;
    }
    let mut length = 0usize;
    for index in 0..count {
        length = (length << 8) | *bytes.get(2 + index)? as usize;
    }
    Some(2 + count + length)
}

fn canonicalize(
    kind: ResourceKind,
    parent: Option<&'static AttrDef>,
    def: &'static AttrDef,
    value: Value,
) -> Result<Value, ScimError> {
    if kind != ResourceKind::User {
        return Ok(value);
    }
    match (parent.map(|p| p.name), def.name) {
        (None, "userName") => {
            let name = value.as_str().unwrap_or_default();
            if user_name_key(name).is_none() {
                return Err(ScimError::invalid_value(
                    "userName must not be blank or contain control characters",
                ));
            }
            Ok(value)
        }
        (Some("emails"), "value") => {
            let email = value.as_str().unwrap_or_default().trim();
            Ok(Value::String(match email.rsplit_once('@') {
                Some((local, domain)) => format!("{local}@{}", domain.to_lowercase()),
                None => email.to_string(),
            }))
        }
        (Some("addresses"), "country") => {
            let country = value.as_str().unwrap_or_default().trim();
            if country.len() == 2 && country.chars().all(|c| c.is_ascii_alphabetic()) {
                Ok(Value::String(country.to_ascii_uppercase()))
            } else {
                Err(ScimError::invalid_value(format!(
                    "addresses.country must be an ISO 3166-1 alpha-2 code, not {country:?}"
                )))
            }
        }
        (Some("x509Certificates"), "value") => {
            let bytes = value.as_str().and_then(decode_base64).unwrap_or_default();
            // One DER SEQUENCE spanning the whole value: one certificate.
            if bytes.first() == Some(&0x30) && der_length(&bytes) == Some(bytes.len()) {
                Ok(value)
            } else {
                Err(ScimError::invalid_value(
                    "each x509Certificates value must be exactly one base64 DER certificate",
                ))
            }
        }
        _ => Ok(value),
    }
}

/// The `schemas` of a stored document: the core schema, then every
/// extension the document has attributes of.
pub fn schemas_of(kind: ResourceKind, doc: &Map<String, Value>) -> Vec<Value> {
    let mut schemas = vec![Value::String(kind.schema().id.to_string())];
    for (extension, _) in kind.extensions() {
        if doc.get(extension.id).is_some_and(|v| !is_unassigned(v)) {
            schemas.push(Value::String(extension.id.to_string()));
        }
    }
    schemas
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::error::ScimType;
    use crate::scim::{ENTERPRISE_USER_SCHEMA, GROUP_SCHEMA, USER_SCHEMA};
    use serde_json::json;

    // A self-signed certificate's DER, truncated to a well-formed
    // SEQUENCE (the checker only verifies the envelope).
    const CERT: &str = "MAMCAQE=";

    fn user(extra: Value) -> Value {
        let mut body = json!({ "schemas": [USER_SCHEMA], "userName": "bjensen" });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    }

    // req: rfc7643-3.1-g, rfc7643-3.1-k, rfc7644-3.3-a, rfc7644-3.5.1-e
    #[test]
    fn read_only_and_unknown_attributes_are_ignored() {
        let doc = normalize(
            ResourceKind::User,
            &user(json!({
                "id": "client-chosen",
                "meta": { "created": "2000-01-01T00:00:00Z" },
                "groups": [{ "value": "g" }],
                "favoriteColor": "blue",
                "USERNAME": "bjensen"
            })),
        )
        .unwrap();
        assert!(doc.get("id").is_none());
        assert!(doc.get("meta").is_none());
        assert!(doc.get("groups").is_none());
        assert!(doc.get("favoriteColor").is_none());
        assert_eq!(doc["userName"], "bjensen");
    }

    // req: rfc7643-4.1.1-a, rfc7643-4.2-a, rfc7644-3.5.1-f
    #[test]
    fn required_attributes_must_be_present() {
        for body in [
            json!({ "schemas": [USER_SCHEMA] }),
            json!({ "schemas": [USER_SCHEMA], "userName": "" }),
            json!({ "schemas": [USER_SCHEMA], "userName": null }),
            json!({ "schemas": [USER_SCHEMA], "userName": "  " }),
        ] {
            let err = normalize(ResourceKind::User, &body).unwrap_err();
            assert_eq!(err.scim_type, Some(ScimType::InvalidValue), "{body}");
        }
        let err =
            normalize(ResourceKind::Group, &json!({ "schemas": [GROUP_SCHEMA] })).unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::InvalidValue));
    }

    // req: rfc7643-2.4-b
    #[test]
    fn two_primary_values_are_refused() {
        let err = normalize(
            ResourceKind::User,
            &user(json!({ "emails": [
                { "value": "a@x.org", "primary": true },
                { "value": "b@x.org", "primary": "True" }
            ] })),
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::InvalidValue));
    }

    // req: rfc7643-2.5-a, rfc7643-2.4-f
    #[test]
    fn null_empty_and_repeated_values_are_unassigned_or_dropped() {
        let doc = normalize(
            ResourceKind::User,
            &user(json!({
                "nickName": null,
                "title": "",
                "phoneNumbers": [],
                "emails": [
                    { "value": "a@EXAMPLE.org", "type": "work" },
                    { "value": "A@example.org", "type": "Work", "primary": true }
                ],
                "name": {}
            })),
        )
        .unwrap();
        for absent in ["nickName", "title", "phoneNumbers", "name"] {
            assert!(doc.get(absent).is_none(), "{absent}");
        }
        assert_eq!(
            doc["emails"],
            json!([{ "value": "a@example.org", "type": "work", "primary": true }])
        );
    }

    #[test]
    fn types_are_checked_and_boolean_strings_accepted() {
        let doc = normalize(ResourceKind::User, &user(json!({ "active": "False" }))).unwrap();
        assert_eq!(doc["active"], false);
        for bad in [
            json!({ "active": "maybe" }),
            json!({ "title": 5 }),
            json!({ "name": "x" }),
            json!({ "emails": [{ "value": { "nested": 1 } }] }),
            json!({ "title": ["a"] }),
        ] {
            let err = normalize(ResourceKind::User, &user(bad.clone())).unwrap_err();
            assert_eq!(err.scim_type, Some(ScimType::InvalidValue), "{bad}");
        }
    }

    // req: rfc7643-4.1.2-d, rfc7643-4.1.2-a
    #[test]
    fn countries_are_alpha_2_and_email_domains_lowercase() {
        let doc = normalize(
            ResourceKind::User,
            &user(json!({
                "addresses": [{ "country": "us", "locality": "Hollywood" }],
                "emails": [{ "value": "Babs@Example.COM" }]
            })),
        )
        .unwrap();
        assert_eq!(doc["addresses"][0]["country"], "US");
        assert_eq!(doc["emails"][0]["value"], "Babs@example.com");
        let err = normalize(
            ResourceKind::User,
            &user(json!({ "addresses": [{ "country": "USA" }] })),
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::InvalidValue));
    }

    // req: rfc7643-4.1.2-g, rfc7643-4.1.2-h, rfc7643-2.3.6-a
    #[test]
    fn a_certificate_value_is_one_base64_der_certificate() {
        let doc = normalize(
            ResourceKind::User,
            &user(json!({ "x509Certificates": [{ "value": CERT }] })),
        )
        .unwrap();
        assert_eq!(doc["x509Certificates"][0]["value"], CERT);
        let two = STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x01]);
        for bad in ["not base64!", &STANDARD.encode(b"hello"), &two] {
            let err = normalize(
                ResourceKind::User,
                &user(json!({ "x509Certificates": [{ "value": bad }] })),
            )
            .unwrap_err();
            assert_eq!(err.scim_type, Some(ScimType::InvalidValue), "{bad}");
        }
    }

    // req: rfc7643-3-c, rfc7643-3-e
    #[test]
    fn schemas_must_name_the_core_schema_and_only_known_extensions() {
        let body = |schemas: Value| json!({ "schemas": schemas, "userName": "x" });
        let check =
            |schemas: Value| check_schemas(ResourceKind::User, body(schemas).as_object().unwrap());
        assert!(check(json!([USER_SCHEMA])).is_ok());
        assert!(check(json!([ENTERPRISE_USER_SCHEMA, USER_SCHEMA])).is_ok());
        assert!(check(json!([USER_SCHEMA, ENTERPRISE_USER_SCHEMA])).is_ok());
        for bad in [
            json!([]),
            json!([ENTERPRISE_USER_SCHEMA]),
            json!([USER_SCHEMA, "urn:example:unknown"]),
            json!([GROUP_SCHEMA]),
            json!("x"),
        ] {
            assert_eq!(
                check(bad.clone()).unwrap_err().scim_type,
                Some(ScimType::InvalidValue),
                "{bad}"
            );
        }
    }

    // req: rfc7643-3.3-b
    #[test]
    fn extension_attributes_live_under_their_urn() {
        let doc = normalize(
            ResourceKind::User,
            &user(json!({
                ENTERPRISE_USER_SCHEMA: { "Department": "Tours", "manager": "m1", "unknown": 1 }
            })),
        )
        .unwrap();
        assert_eq!(
            doc[ENTERPRISE_USER_SCHEMA],
            json!({ "department": "Tours", "manager": { "value": "m1" } })
        );
        assert_eq!(
            schemas_of(ResourceKind::User, &doc),
            vec![json!(USER_SCHEMA), json!(ENTERPRISE_USER_SCHEMA)]
        );
    }

    #[test]
    fn date_times_are_canonicalized_to_utc() {
        // No dateTime attribute is client-writable in these schemas; check
        // the helper through meta's definition directly.
        let meta = COMMON_ATTRIBUTES.iter().find(|d| d.name == "meta").unwrap();
        let created = meta.sub("created").unwrap();
        let out = normalize_single(
            ResourceKind::Group,
            created,
            Some(meta),
            &json!("2011-08-01T20:29:49+02:00"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(out, json!("2011-08-01T18:29:49Z"));
    }
}
