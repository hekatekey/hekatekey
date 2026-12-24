//! Bulk requests (RFC 7644 §3.7): parsing, and the `bulkId` reference
//! bookkeeping (§3.7.2) — finding `bulkId:<id>` references anywhere in an
//! operation's path and data (extension attributes included), replacing
//! them with the ids of the resources created, and stripping references
//! that cannot be resolved yet so a circular chain can be broken by
//! creating one resource first and completing it afterwards (§3.7.1).

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::error::ScimError;
use super::BULK_REQUEST_SCHEMA;

/// The prefix of a bulkId reference.
pub const BULK_ID_PREFIX: &str = "bulkId:";

/// An HTTP method a bulk operation may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BulkMethod {
    Post,
    Put,
    Patch,
    Delete,
}

impl BulkMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            BulkMethod::Post => "POST",
            BulkMethod::Put => "PUT",
            BulkMethod::Patch => "PATCH",
            BulkMethod::Delete => "DELETE",
        }
    }
}

/// One operation of a bulk request.
#[derive(Clone, Debug, PartialEq)]
pub struct BulkOperation {
    pub method: BulkMethod,
    pub bulk_id: Option<String>,
    pub version: Option<String>,
    pub path: String,
    pub data: Option<Value>,
}

/// A parsed bulk request.
#[derive(Clone, Debug, PartialEq)]
pub struct BulkRequest {
    /// Stop after this many errors (`None`: never stop).
    pub fail_on_errors: Option<usize>,
    pub operations: Vec<BulkOperation>,
}

fn get_ci<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// Structural problems of a BulkRequest are 400 `invalidSyntax`; an
/// operation-level problem (bad method, missing bulkId on POST) is reported
/// per operation by the caller, so it is kept as an `Err` in the list.
///
/// One operation as parsed: the operation, or the raw JSON and why it is
/// unusable.
pub type ParsedOperation = Result<BulkOperation, (Value, ScimError)>;

/// Parse a BulkRequest body into `failOnErrors` and its operations.
pub fn parse_request(body: &Value) -> Result<(Option<usize>, Vec<ParsedOperation>), ScimError> {
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a BulkRequest is a JSON object"))?;
    let listed = get_ci(object, "schemas")
        .and_then(Value::as_array)
        .is_some_and(|schemas| {
            schemas
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s.eq_ignore_ascii_case(BULK_REQUEST_SCHEMA))
        });
    if !listed {
        return Err(ScimError::invalid_syntax(format!(
            "a BulkRequest must list {BULK_REQUEST_SCHEMA} in schemas"
        )));
    }
    let fail_on_errors = match get_ci(object, "failOnErrors") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => None,
            Some(n) => Some(n as usize),
            None => {
                return Err(ScimError::invalid_value(
                    "failOnErrors must be a non-negative integer",
                ))
            }
        },
        Some(_) => {
            return Err(ScimError::invalid_value(
                "failOnErrors must be a non-negative integer",
            ))
        }
    };
    let operations = get_ci(object, "Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| ScimError::invalid_syntax("a BulkRequest needs an Operations array"))?;
    let parsed = operations.iter().map(parse_operation).collect();
    Ok((fail_on_errors, parsed))
}

fn parse_operation(raw: &Value) -> Result<BulkOperation, (Value, ScimError)> {
    let fail = |message: &str| Err((raw.clone(), ScimError::invalid_syntax(message.to_string())));
    let Some(object) = raw.as_object() else {
        return fail("each bulk operation is a JSON object");
    };
    let method = match get_ci(object, "method").and_then(Value::as_str) {
        Some(m) if m.eq_ignore_ascii_case("POST") => BulkMethod::Post,
        Some(m) if m.eq_ignore_ascii_case("PUT") => BulkMethod::Put,
        Some(m) if m.eq_ignore_ascii_case("PATCH") => BulkMethod::Patch,
        Some(m) if m.eq_ignore_ascii_case("DELETE") => BulkMethod::Delete,
        _ => return fail("method must be POST, PUT, PATCH or DELETE"),
    };
    let Some(path) = get_ci(object, "path").and_then(Value::as_str) else {
        return fail("each bulk operation needs a path");
    };
    let bulk_id = get_ci(object, "bulkId")
        .and_then(Value::as_str)
        .map(str::to_string);
    if method == BulkMethod::Post && bulk_id.as_deref().is_none_or(str::is_empty) {
        return fail("a POST bulk operation needs a bulkId");
    }
    let data = get_ci(object, "data").cloned().filter(|d| !d.is_null());
    if matches!(
        method,
        BulkMethod::Post | BulkMethod::Put | BulkMethod::Patch
    ) && data.is_none()
    {
        return fail("POST, PUT and PATCH bulk operations need data");
    }
    Ok(BulkOperation {
        method,
        bulk_id,
        version: get_ci(object, "version")
            .and_then(Value::as_str)
            .map(str::to_string),
        path: path.to_string(),
        data,
    })
}

/// The bulkId named by a string that is exactly a reference.
fn reference(text: &str) -> Option<&str> {
    text.strip_prefix(BULK_ID_PREFIX)
        .filter(|id| !id.is_empty())
}

fn collect(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) => {
            if let Some(id) = reference(s) {
                out.insert(id.to_string());
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect(item, out)),
        _ => {}
    }
}

/// Every bulkId an operation refers to (in its path segments and data).
pub fn references(operation: &BulkOperation) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for segment in operation.path.split('/') {
        if let Some(id) = reference(segment) {
            out.insert(id.to_string());
        }
    }
    if let Some(data) = &operation.data {
        collect(data, &mut out);
    }
    out
}

fn substitute_value(value: &mut Value, resolved: &HashMap<String, String>) {
    match value {
        Value::String(s) => {
            if let Some(id) = reference(s).and_then(|id| resolved.get(id)) {
                *s = id.clone();
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| substitute_value(item, resolved)),
        Value::Object(map) => map
            .values_mut()
            .for_each(|item| substitute_value(item, resolved)),
        _ => {}
    }
}

/// `operation` with every resolvable reference replaced by the permanent
/// id of the resource its bulkId created.
pub fn substitute(operation: &BulkOperation, resolved: &HashMap<String, String>) -> BulkOperation {
    let mut out = operation.clone();
    out.path = operation
        .path
        .split('/')
        .map(
            |segment| match reference(segment).and_then(|id| resolved.get(id)) {
                Some(id) => id.clone(),
                None => segment.to_string(),
            },
        )
        .collect::<Vec<_>>()
        .join("/");
    if let Some(data) = &mut out.data {
        substitute_value(data, resolved);
    }
    out
}

fn mentions(value: &Value, unresolved: &BTreeSet<String>) -> bool {
    let mut found = BTreeSet::new();
    collect(value, &mut found);
    found.iter().any(|id| unresolved.contains(id))
}

/// `data` without the values that still refer to `unresolved` bulkIds: an
/// array element or attribute that mentions one is dropped.
pub fn strip_unresolved(data: &Value, unresolved: &BTreeSet<String>) -> Value {
    match data {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(_, v)| match v {
                    Value::Object(_) => !is_reference_object(v, unresolved),
                    Value::Array(_) => true,
                    other => !mentions(other, unresolved),
                })
                .map(|(k, v)| (k.clone(), strip_unresolved(v, unresolved)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .filter(|item| !mentions(item, unresolved))
                .map(|item| strip_unresolved(item, unresolved))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// An object whose own simple values mention an unresolved bulkId (a
/// reference such as `{"value": "bulkId:x"}`).
fn is_reference_object(value: &Value, unresolved: &BTreeSet<String>) -> bool {
    value.as_object().is_some_and(|map| {
        map.values()
            .any(|v| !v.is_object() && !v.is_array() && mentions(v, unresolved))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn post(bulk_id: &str, data: Value) -> BulkOperation {
        BulkOperation {
            method: BulkMethod::Post,
            bulk_id: Some(bulk_id.into()),
            version: None,
            path: "/Groups".into(),
            data: Some(data),
        }
    }

    // req: rfc7644-3.7.2-a, rfc7644-3.7.2-b
    #[test]
    fn references_are_found_and_replaced_everywhere_including_extensions() {
        let op = BulkOperation {
            path: "/Users/bulkId:u1".into(),
            ..post(
                "g1",
                json!({
                    "members": [{ "type": "User", "value": "bulkId:u2" }],
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
                        "manager": { "value": "bulkId:u3" }
                    },
                    "note": "not bulkId:u9 because not whole"
                }),
            )
        };
        assert_eq!(
            references(&op).into_iter().collect::<Vec<_>>(),
            ["u1", "u2", "u3"]
        );
        let resolved: HashMap<String, String> = [("u1", "id1"), ("u2", "id2"), ("u3", "id3")]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let out = substitute(&op, &resolved);
        assert_eq!(out.path, "/Users/id1");
        let data = out.data.unwrap();
        assert_eq!(data["members"][0]["value"], "id2");
        assert_eq!(
            data["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["manager"]["value"],
            "id3"
        );
    }

    #[test]
    fn unresolved_references_are_stripped() {
        let data = json!({
            "displayName": "G",
            "members": [{ "value": "bulkId:a" }, { "value": "real" }],
            "urn:x": { "manager": { "value": "bulkId:a" }, "department": "d" }
        });
        let unresolved: BTreeSet<String> = ["a".to_string()].into();
        let out = strip_unresolved(&data, &unresolved);
        assert_eq!(out["members"], json!([{ "value": "real" }]));
        assert_eq!(out["urn:x"], json!({ "department": "d" }));
        assert_eq!(out["displayName"], "G");
    }

    #[test]
    fn requests_need_the_schema_and_operations_their_parts() {
        let err = parse_request(&json!({ "Operations": [] })).unwrap_err();
        assert_eq!(
            err.scim_type,
            Some(super::super::error::ScimType::InvalidSyntax)
        );
        let (fail, ops) = parse_request(&json!({
            "schemas": [BULK_REQUEST_SCHEMA],
            "failOnErrors": 1,
            "Operations": [
                { "method": "POST", "path": "/Users", "bulkId": "a", "data": {} },
                { "method": "POST", "path": "/Users", "data": {} },
                { "method": "GET", "path": "/Users" },
                { "method": "delete", "path": "/Users/x" }
            ]
        }))
        .unwrap();
        assert_eq!(fail, Some(1));
        assert!(ops[0].is_ok());
        assert!(ops[1].is_err());
        assert!(ops[2].is_err());
        assert_eq!(ops[3].as_ref().unwrap().method, BulkMethod::Delete);
    }
}
