//! PATCH (RFC 7644 §3.5.2): parse a `PatchOp` request and apply its
//! operations, in order and all-or-nothing, to the JSON representation of
//! a resource. The caller validates the result like a PUT body and only
//! stores it when every operation succeeded (atomicity, §3.5.2).
//!
//! Operations are schema-aware: `add` appends to multi-valued attributes
//! (ignoring values already present) and merges into complex ones;
//! `replace` of an absent attribute adds it, and with a value filter
//! replaces (merges into) every matching value, failing with `noTarget`
//! when none matches; `remove` needs a path, unassigns, and refuses
//! required and read-only attributes with `mutability`. Setting `primary`
//! on one value clears it on the others.
//!
//! # Tolerated client quirks
//!
//! Identity providers in the field send a few shapes the RFC does not
//! spell out; where it does not forbid them they are accepted:
//!
//! - `op` in any case (`"Replace"`, `"Add"`) — Entra ID.
//! - A path-less `value` object whose keys are attribute paths
//!   (`"name.givenName"`, `"urn:...:enterprise:2.0:User:department"`) or
//!   schema containers — Entra ID; and `id`/`schemas`/`meta` inside it,
//!   which are ignored when they do not change anything — Okta sends the
//!   group's own `id` when renaming it.
//! - Boolean values as strings (`"True"`, `"false"`) — Entra ID.
//! - A string `value` for a complex attribute with a `value` sub-attribute
//!   (the enterprise `manager`) — Entra ID.
//! - `remove` of a multi-valued attribute with a `value` array: removes
//!   only the listed values instead of all of them — Entra ID, for group
//!   members.
//! - `add` through a value filter that matches nothing
//!   (`emails[type eq "work"].value`) creates the value described by the
//!   filter's equality tests.

use serde_json::{Map, Value};

use super::error::ScimError;
use super::filter::{CompValue, CompareOp, Filter};
use super::path::{AttrPath, PatchPath};
use super::precis::fold;
use super::schema::{resolve, AttrDef, AttrType, Mutability, Resolved, ResourceKind};
use super::PATCH_OP_SCHEMA;

/// `add`, `remove` or `replace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    Add,
    Remove,
    Replace,
}

/// One PATCH operation.
#[derive(Clone, Debug, PartialEq)]
pub struct PatchOperation {
    pub op: OpKind,
    pub path: Option<PatchPath>,
    pub value: Option<Value>,
}

fn get_ci<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// Parse a PATCH request body: the PatchOp schema is required (400
/// `invalidSyntax` without it), `Operations` must be a non-empty array,
/// every operation needs a valid `op`, `add` and `replace` need a `value`,
/// and `remove` needs a `path` (400 `noTarget`).
pub fn parse_request(body: &Value) -> Result<Vec<PatchOperation>, ScimError> {
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a PATCH body is a JSON object"))?;
    let has_schema = get_ci(object, "schemas")
        .and_then(Value::as_array)
        .is_some_and(|schemas| {
            schemas
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s.eq_ignore_ascii_case(PATCH_OP_SCHEMA))
        });
    if !has_schema {
        return Err(ScimError::invalid_syntax(format!(
            "a PATCH body must list {PATCH_OP_SCHEMA} in schemas"
        )));
    }
    let operations = get_ci(object, "Operations")
        .and_then(Value::as_array)
        .filter(|ops| !ops.is_empty())
        .ok_or_else(|| {
            ScimError::invalid_syntax("a PATCH body needs a non-empty Operations array")
        })?;
    operations.iter().map(parse_operation).collect()
}

fn parse_operation(raw: &Value) -> Result<PatchOperation, ScimError> {
    let object = raw
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("each operation is a JSON object"))?;
    let op = match get_ci(object, "op").and_then(Value::as_str) {
        Some(op) if op.eq_ignore_ascii_case("add") => OpKind::Add,
        Some(op) if op.eq_ignore_ascii_case("remove") => OpKind::Remove,
        Some(op) if op.eq_ignore_ascii_case("replace") => OpKind::Replace,
        _ => {
            return Err(ScimError::invalid_syntax(
                "each operation needs \"op\": add, remove or replace",
            ))
        }
    };
    let path = match get_ci(object, "path") {
        None | Some(Value::Null) => None,
        Some(Value::String(path)) if path.trim().is_empty() => None,
        Some(Value::String(path)) => Some(PatchPath::parse(path)?),
        Some(_) => return Err(ScimError::invalid_path("\"path\" must be a string")),
    };
    let value = get_ci(object, "value").cloned();
    match op {
        OpKind::Add | OpKind::Replace if value.is_none() => Err(ScimError::invalid_value(
            "add and replace operations need a \"value\"",
        )),
        OpKind::Remove if path.is_none() => {
            Err(ScimError::no_target("a remove operation needs a \"path\""))
        }
        _ => Ok(PatchOperation { op, path, value }),
    }
}

/// Apply `operations` in order to `resource` (the full JSON representation
/// of a `kind` resource, with canonical attribute names). On error the
/// resource may be partially modified: apply to a copy, and keep it only
/// on success.
pub fn apply(
    kind: ResourceKind,
    resource: &mut Value,
    operations: &[PatchOperation],
) -> Result<(), ScimError> {
    if !resource.is_object() {
        return Err(ScimError::internal());
    }
    for operation in operations {
        match &operation.path {
            Some(path) => apply_at(kind, resource, operation.op, path, operation.value.as_ref())?,
            None => {
                let value = operation.value.as_ref().ok_or_else(|| {
                    ScimError::invalid_value("add and replace operations need a \"value\"")
                })?;
                apply_without_path(kind, resource, operation.op, value)?;
            }
        }
    }
    Ok(())
}

/// A path-less add/replace: every key of `value` is a target.
fn apply_without_path(
    kind: ResourceKind,
    resource: &mut Value,
    op: OpKind,
    value: &Value,
) -> Result<(), ScimError> {
    let object = value.as_object().ok_or_else(|| {
        ScimError::invalid_value("without a path, \"value\" must be an object of attributes")
    })?;
    for (key, item) in object {
        if key.eq_ignore_ascii_case("schemas") || key.eq_ignore_ascii_case("meta") {
            continue;
        }
        if key.eq_ignore_ascii_case("id") {
            if resource.get("id") == Some(item) {
                continue;
            }
            return Err(ScimError::mutability("id is read-only"));
        }
        if key.eq_ignore_ascii_case(kind.schema().id) {
            apply_without_path(kind, resource, op, item)?;
            continue;
        }
        let attr = AttrPath::parse(key)
            .map_err(|e| ScimError::invalid_path(format!("value key {key:?}: {e}")))?;
        let path = PatchPath {
            attr,
            filter: None,
            sub: None,
        };
        apply_at(kind, resource, op, &path, Some(item))?;
    }
    Ok(())
}

fn resolve_path(kind: ResourceKind, path: &AttrPath) -> Result<Resolved, ScimError> {
    resolve(
        kind,
        path.schema.as_deref(),
        &path.attr,
        path.sub.as_deref(),
    )
    .ok_or_else(|| {
        ScimError::invalid_path(format!("{path} is not an attribute of a {}", kind.name()))
    })
}

/// The JSON object holding the attribute (the resource, or an extension's
/// container, created on demand when `create`).
fn container<'a>(
    resource: &'a mut Value,
    urn: Option<&'static str>,
    create: bool,
) -> Option<&'a mut Map<String, Value>> {
    let root = resource.as_object_mut()?;
    match urn {
        None => Some(root),
        Some(urn) => {
            if create && !root.get(urn).is_some_and(Value::is_object) {
                root.insert(urn.to_string(), Value::Object(Map::new()));
            }
            root.get_mut(urn).and_then(Value::as_object_mut)
        }
    }
}

fn check_writable(def: &AttrDef, what: &str) -> Result<(), ScimError> {
    if def.mutability == Mutability::ReadOnly {
        return Err(ScimError::mutability(format!("{what} is read-only")));
    }
    Ok(())
}

fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

fn is_primary(element: &Value) -> bool {
    element.get("primary").and_then(as_bool) == Some(true)
}

/// Canonicalize the keys of a complex value to the sub-attribute names
/// (unknown keys are kept as given; validation drops them later). A
/// string for an attribute with a `value` sub-attribute becomes
/// `{"value": string}`.
fn complex_value(def: &AttrDef, value: &Value) -> Result<Map<String, Value>, ScimError> {
    match value {
        Value::Object(object) => Ok(object
            .iter()
            .map(|(k, v)| {
                let name = def.sub(k).map(|s| s.name.to_string()).unwrap_or(k.clone());
                (name, v.clone())
            })
            .collect()),
        Value::String(_) | Value::Number(_) if def.sub("value").is_some() => {
            let mut object = Map::new();
            object.insert("value".into(), value.clone());
            Ok(object)
        }
        _ => Err(ScimError::invalid_value(format!(
            "{} takes an object of sub-attributes",
            def.name
        ))),
    }
}

/// Whether two values of a multi-valued complex attribute are the same
/// value: same `value` (per its case exactness) and same `type`; without a
/// `value` sub-attribute, the same JSON.
fn same_element(def: &AttrDef, a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    match (def.sub("value"), a.get("value"), b.get("value")) {
        (Some(value_def), Some(x), Some(y)) => {
            let text = |v: &Value| match v {
                Value::String(s) => fold(s, value_def.case_exact),
                other => other.to_string(),
            };
            let type_of = |m: &Map<String, Value>| {
                m.get("type")
                    .and_then(Value::as_str)
                    .map(|t| t.to_lowercase())
            };
            text(x) == text(y) && (type_of(a) == type_of(b) || type_of(b).is_none())
        }
        _ => {
            let strip = |m: &Map<String, Value>| {
                let mut m = m.clone();
                m.remove("primary");
                m
            };
            strip(a) == strip(b)
        }
    }
}

/// Clear `primary` on every value but `keep`.
fn clear_other_primaries(items: &mut [Value], keep: &[usize]) {
    for (index, item) in items.iter_mut().enumerate() {
        if keep.contains(&index) {
            continue;
        }
        if let Some(object) = item.as_object_mut() {
            if object.get("primary").and_then(as_bool) == Some(true) {
                object.insert("primary".into(), Value::Bool(false));
            }
        }
    }
}

fn values_of(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items.clone(),
        Value::Null => Vec::new(),
        other => vec![other.clone()],
    }
}

fn is_unassigned(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn apply_at(
    kind: ResourceKind,
    resource: &mut Value,
    op: OpKind,
    path: &PatchPath,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    // A bare extension URN: the whole extension object.
    if path.attr.is_schema_only() {
        let urn = path.attr.schema.as_deref().unwrap_or_default();
        let extension = kind.extension(urn).ok_or_else(|| {
            ScimError::invalid_path(format!("{urn} is not an extension of a {}", kind.name()))
        })?;
        return match op {
            OpKind::Remove => {
                if let Some(root) = resource.as_object_mut() {
                    root.remove(extension.id);
                }
                Ok(())
            }
            _ => {
                let object = value.and_then(Value::as_object).ok_or_else(|| {
                    ScimError::invalid_value(format!("{urn} takes an object of attributes"))
                })?;
                for (key, item) in object {
                    let attr = AttrPath::parse(key).map_err(|e| {
                        ScimError::invalid_path(format!("{urn} value key {key:?}: {e}"))
                    })?;
                    if attr.schema.is_some() {
                        return Err(ScimError::invalid_path(format!(
                            "{key:?} inside {urn} must be a plain attribute name"
                        )));
                    }
                    let inner = PatchPath {
                        attr: AttrPath {
                            schema: Some(extension.id.to_string()),
                            ..attr
                        },
                        filter: None,
                        sub: None,
                    };
                    apply_at(kind, resource, op, &inner, Some(item))?;
                }
                Ok(())
            }
        };
    }

    let resolved = resolve_path(kind, &path.attr)?;
    let attr = resolved.attr;
    check_writable(attr, attr.name)?;
    if resolved.container.is_none() && attr.name == "id" {
        return Err(ScimError::mutability("id is read-only"));
    }
    // The sub-attribute addressed, from `a.b` or `a[filter].b`.
    let sub_name = path.sub.as_deref().or(path.attr.sub.as_deref());
    let sub = match sub_name {
        Some(name) => {
            if !attr.is_complex() {
                return Err(ScimError::invalid_path(format!(
                    "{} has no sub-attributes",
                    attr.name
                )));
            }
            let sub = attr.sub(name).ok_or_else(|| {
                ScimError::invalid_path(format!("{} has no sub-attribute {name}", attr.name))
            })?;
            check_writable(sub, &format!("{}.{}", attr.name, sub.name))?;
            Some(sub)
        }
        None => None,
    };
    if let Some(filter) = &path.filter {
        if !(attr.is_complex() && attr.multi_valued) {
            return Err(ScimError::invalid_path(format!(
                "{} is not a multi-valued complex attribute",
                attr.name
            )));
        }
        filter
            .validate_element(attr)
            .map_err(|e| ScimError::invalid_path(e.detail))?;
    }

    if op == OpKind::Remove {
        let target = sub.unwrap_or(attr);
        if target.required && path.filter.is_none() {
            return Err(ScimError::mutability(format!(
                "{} is required and cannot be removed",
                target.name
            )));
        }
        if sub.is_none() && attr.required {
            return Err(ScimError::mutability(format!(
                "{} is required and cannot be removed",
                attr.name
            )));
        }
        return remove(
            resource,
            resolved.container,
            attr,
            sub,
            path.filter.as_ref(),
            value,
        );
    }

    let value = value.ok_or_else(|| ScimError::invalid_value("the operation needs a value"))?;
    let root = container(resource, resolved.container, true).ok_or_else(ScimError::internal)?;

    // Immutable, single-valued: only settable while unassigned or unchanged.
    let immutable_conflict = |current: Option<&Value>, def: &AttrDef| {
        def.mutability == Mutability::Immutable
            && current.is_some_and(|c| !is_unassigned(c) && c != value)
    };

    match (&path.filter, sub) {
        // attr[filter] or attr[filter].sub
        (Some(filter), sub) => {
            let items = root
                .entry(attr.name.to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if !items.is_array() {
                *items = Value::Array(values_of(items));
            }
            let items = items.as_array_mut().ok_or_else(ScimError::internal)?;
            let matching: Vec<usize> = items
                .iter()
                .enumerate()
                .filter(|(_, item)| item.is_object() && filter.matches_element(attr, item))
                .map(|(index, _)| index)
                .collect();
            if matching.is_empty() {
                if op == OpKind::Replace {
                    return Err(ScimError::no_target(format!(
                        "no value of {} matches the filter",
                        attr.name
                    )));
                }
                // add through a filter that matches nothing: create the
                // value the filter's equality tests describe.
                let mut created = equality_template(filter).ok_or_else(|| {
                    ScimError::no_target(format!(
                        "no value of {} matches the filter, and the filter does not describe a new one",
                        attr.name
                    ))
                })?;
                match sub {
                    Some(sub) => {
                        created.insert(sub.name.to_string(), value.clone());
                    }
                    None => created.extend(complex_value(attr, value)?),
                }
                let set_primary = created.get("primary").and_then(as_bool) == Some(true);
                items.push(Value::Object(created));
                if set_primary {
                    let keep = items.len() - 1;
                    clear_other_primaries(items, &[keep]);
                }
                return Ok(());
            }
            let mut primaries = Vec::new();
            for index in &matching {
                let element = items[*index]
                    .as_object_mut()
                    .ok_or_else(ScimError::internal)?;
                match sub {
                    Some(sub) => {
                        if immutable_conflict(element.get(sub.name), sub) {
                            return Err(ScimError::mutability(format!(
                                "{}.{} is immutable",
                                attr.name, sub.name
                            )));
                        }
                        element.insert(sub.name.to_string(), value.clone());
                    }
                    None => {
                        for (key, v) in complex_value(attr, value)? {
                            if let Some(sub) = attr.sub(&key) {
                                check_writable(sub, &format!("{}.{}", attr.name, sub.name))?;
                                if immutable_conflict(element.get(sub.name), sub) {
                                    return Err(ScimError::mutability(format!(
                                        "{}.{} is immutable",
                                        attr.name, sub.name
                                    )));
                                }
                            }
                            element.insert(key, v);
                        }
                    }
                }
                if is_primary(&items[*index]) {
                    primaries.push(*index);
                }
            }
            if !primaries.is_empty() {
                clear_other_primaries(items, &primaries);
            }
            Ok(())
        }

        // attr.sub (no filter)
        (None, Some(sub)) => {
            if attr.multi_valued {
                // Every existing value (or a new one when there is none).
                let items = root
                    .entry(attr.name.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !items.is_array() {
                    *items = Value::Array(values_of(items));
                }
                let items = items.as_array_mut().ok_or_else(ScimError::internal)?;
                if items.is_empty() {
                    let mut created = Map::new();
                    created.insert(sub.name.to_string(), value.clone());
                    items.push(Value::Object(created));
                } else {
                    for item in items.iter_mut() {
                        if let Some(element) = item.as_object_mut() {
                            element.insert(sub.name.to_string(), value.clone());
                        }
                    }
                }
                return Ok(());
            }
            let object = root
                .entry(attr.name.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !object.is_object() {
                *object = Value::Object(Map::new());
            }
            let object = object.as_object_mut().ok_or_else(ScimError::internal)?;
            if immutable_conflict(object.get(sub.name), sub) {
                return Err(ScimError::mutability(format!(
                    "{}.{} is immutable",
                    attr.name, sub.name
                )));
            }
            object.insert(sub.name.to_string(), value.clone());
            Ok(())
        }

        // attr (no filter, no sub)
        (None, None) => {
            if attr.multi_valued {
                let new_values = values_of(value);
                if op == OpKind::Replace {
                    let mut items = Vec::new();
                    for item in &new_values {
                        items.push(if attr.is_complex() {
                            Value::Object(complex_value(attr, item)?)
                        } else {
                            item.clone()
                        });
                    }
                    root.insert(attr.name.to_string(), Value::Array(items));
                    return Ok(());
                }
                let items = root
                    .entry(attr.name.to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !items.is_array() {
                    *items = Value::Array(values_of(items));
                }
                let items = items.as_array_mut().ok_or_else(ScimError::internal)?;
                for item in new_values {
                    if attr.is_complex() {
                        let element = complex_value(attr, &item)?;
                        let existing = items.iter().position(|current| {
                            current
                                .as_object()
                                .is_some_and(|current| same_element(attr, current, &element))
                        });
                        let primary = element.get("primary").and_then(as_bool) == Some(true);
                        let index = match existing {
                            // Already there: nothing to add (but a primary
                            // flag on the repeat still moves primary).
                            Some(index) => {
                                if primary {
                                    if let Some(current) = items[index].as_object_mut() {
                                        current.insert("primary".into(), Value::Bool(true));
                                    }
                                }
                                index
                            }
                            None => {
                                items.push(Value::Object(element));
                                items.len() - 1
                            }
                        };
                        if primary {
                            clear_other_primaries(items, &[index]);
                        }
                    } else if !items.contains(&item) {
                        items.push(item);
                    }
                }
                return Ok(());
            }
            if attr.is_complex() {
                let incoming = complex_value(attr, value)?;
                let object = root
                    .entry(attr.name.to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if !object.is_object() {
                    *object = Value::Object(Map::new());
                }
                let object = object.as_object_mut().ok_or_else(ScimError::internal)?;
                for (key, v) in incoming {
                    if let Some(sub) = attr.sub(&key) {
                        check_writable(sub, &format!("{}.{}", attr.name, sub.name))?;
                    }
                    object.insert(key, v);
                }
                return Ok(());
            }
            if immutable_conflict(root.get(attr.name), attr) {
                return Err(ScimError::mutability(format!("{} is immutable", attr.name)));
            }
            root.insert(attr.name.to_string(), value.clone());
            Ok(())
        }
    }
}

/// `{"type": "work"}` from `type eq "work"` (and conjunctions of such
/// equality tests); `None` for any other filter.
fn equality_template(filter: &Filter) -> Option<Map<String, Value>> {
    let mut template = Map::new();
    fn collect(filter: &Filter, out: &mut Map<String, Value>) -> bool {
        match filter {
            Filter::And(left, right) => collect(left, out) && collect(right, out),
            Filter::Compare(path, CompareOp::Eq, value)
                if path.schema.is_none() && path.sub.is_none() =>
            {
                let value = match value {
                    CompValue::String(s) => Value::String(s.clone()),
                    CompValue::Bool(b) => Value::Bool(*b),
                    CompValue::Number(n) => Value::Number(n.clone()),
                    CompValue::Null => return false,
                };
                out.insert(path.attr.clone(), value);
                true
            }
            _ => false,
        }
    }
    collect(filter, &mut template).then_some(template)
}

fn remove(
    resource: &mut Value,
    urn: Option<&'static str>,
    attr: &'static AttrDef,
    sub: Option<&'static AttrDef>,
    filter: Option<&Filter>,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    let Some(root) = container(resource, urn, false) else {
        return Ok(());
    };
    let Some(current) = root.get_mut(attr.name) else {
        return Ok(());
    };
    match (filter, sub) {
        (Some(filter), sub) => {
            let Some(items) = current.as_array_mut() else {
                return Ok(());
            };
            match sub {
                Some(sub) => {
                    for item in items.iter_mut() {
                        if item.is_object() && filter.matches_element(attr, item) {
                            if let Some(element) = item.as_object_mut() {
                                element.remove(sub.name);
                            }
                        }
                    }
                    items.retain(|item| !is_unassigned(item));
                }
                None => {
                    items.retain(|item| !(item.is_object() && filter.matches_element(attr, item)))
                }
            }
        }
        (None, Some(sub)) => match current {
            Value::Array(items) => {
                for item in items.iter_mut() {
                    if let Some(element) = item.as_object_mut() {
                        element.remove(sub.name);
                    }
                }
                items.retain(|item| !is_unassigned(item));
            }
            Value::Object(object) => {
                object.remove(sub.name);
            }
            _ => {}
        },
        (None, None) => {
            let listed = value.map(values_of).filter(|listed| !listed.is_empty());
            match (listed, current.as_array_mut()) {
                // Entra ID: remove only the listed values.
                (Some(listed), Some(items)) if attr.multi_valued => {
                    let mut targets = Vec::new();
                    for item in &listed {
                        targets.push(if attr.is_complex() {
                            complex_value(attr, item)?
                        } else {
                            let mut m = Map::new();
                            m.insert("value".into(), item.clone());
                            m
                        });
                    }
                    items.retain(|item| {
                        let element = match item {
                            Value::Object(object) => object.clone(),
                            other => {
                                let mut m = Map::new();
                                m.insert("value".into(), other.clone());
                                m
                            }
                        };
                        !targets
                            .iter()
                            .any(|target| same_element(attr, &element, target))
                    });
                }
                _ => {
                    root.remove(attr.name);
                    return Ok(());
                }
            }
        }
    }
    if root.get(attr.name).is_some_and(is_unassigned) {
        root.remove(attr.name);
    }
    if let (Some(urn), Some(resource)) = (urn, resource.as_object_mut()) {
        if resource.get(urn).is_some_and(is_unassigned) {
            resource.remove(urn);
        }
    }
    Ok(())
}

/// Whether a type is one a boolean string may stand for (used by callers
/// that coerce after a patch).
pub fn is_boolean(def: &AttrDef) -> bool {
    def.ty == AttrType::Boolean
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::error::ScimType;
    use crate::scim::{ENTERPRISE_USER_SCHEMA, USER_SCHEMA};
    use serde_json::json;

    fn user() -> Value {
        json!({
            "schemas": [USER_SCHEMA],
            "id": "u1",
            "userName": "bjensen",
            "name": { "givenName": "Barbara", "familyName": "Jensen" },
            "emails": [
                { "value": "bjensen@example.com", "type": "work", "primary": true },
                { "value": "babs@jensen.org", "type": "home" }
            ],
            "active": true,
            "meta": { "resourceType": "User" }
        })
    }

    fn patch(resource: &Value, operations: Value) -> Result<Value, ScimError> {
        let body = json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": operations });
        let ops = parse_request(&body)?;
        let mut copy = resource.clone();
        apply(ResourceKind::User, &mut copy, &ops)?;
        Ok(copy)
    }

    fn group_patch(resource: &Value, operations: Value) -> Result<Value, ScimError> {
        let body = json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": operations });
        let ops = parse_request(&body)?;
        let mut copy = resource.clone();
        apply(ResourceKind::Group, &mut copy, &ops)?;
        Ok(copy)
    }

    // req: rfc7644-3.5.2-b, rfc7644-3.5.2-c, rfc7644-3.5.2-d
    #[test]
    fn a_patch_body_needs_the_schema_operations_and_valid_ops() {
        let err =
            parse_request(&json!({ "Operations": [{ "op": "add", "value": {} }] })).unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::InvalidSyntax));
        for body in [
            json!({ "schemas": [PATCH_OP_SCHEMA] }),
            json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": [] }),
            json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": [{ "value": 1 }] }),
            json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": [{ "op": "move", "path": "x" }] }),
        ] {
            let err = parse_request(&body).unwrap_err();
            assert_eq!(err.status, 400, "{body}");
            assert_eq!(err.scim_type, Some(ScimType::InvalidSyntax), "{body}");
        }
    }

    // req: rfc7644-3.5.2-e
    #[test]
    fn remove_without_a_path_is_no_target() {
        let err = patch(&user(), json!([{ "op": "remove" }])).unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::NoTarget));
    }

    // req: rfc7644-3.5.2.1-a
    #[test]
    fn add_without_a_value_is_refused() {
        let err = patch(&user(), json!([{ "op": "add", "path": "title" }])).unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.scim_type, Some(ScimType::InvalidValue));
    }

    #[test]
    fn add_sets_single_values_merges_complex_ones_and_appends_multi_values() {
        let out = patch(
            &user(),
            json!([
                { "op": "add", "path": "title", "value": "Tour Guide" },
                { "op": "add", "path": "name", "value": { "middleName": "Jane" } },
                { "op": "add", "path": "emails", "value": [{ "value": "b@x.org", "type": "other" }] },
            ]),
        )
        .unwrap();
        assert_eq!(out["title"], "Tour Guide");
        assert_eq!(out["name"]["givenName"], "Barbara");
        assert_eq!(out["name"]["middleName"], "Jane");
        assert_eq!(out["emails"].as_array().unwrap().len(), 3);
    }

    // req: rfc7644-3.5.2.1-b
    #[test]
    fn adding_a_value_that_is_already_there_changes_nothing() {
        let out = patch(
            &user(),
            json!([{ "op": "add", "path": "emails", "value": [{ "value": "BJENSEN@example.com", "type": "work" }] }]),
        )
        .unwrap();
        assert_eq!(out, user());
    }

    // req: rfc7644-3.5.2-j
    #[test]
    fn setting_primary_clears_it_on_the_other_values() {
        let out = patch(
            &user(),
            json!([{ "op": "replace", "path": "emails[type eq \"home\"].primary", "value": true }]),
        )
        .unwrap();
        assert_eq!(out["emails"][1]["primary"], true);
        assert_eq!(out["emails"][0]["primary"], false);
        let out = patch(
            &user(),
            json!([{ "op": "add", "path": "emails", "value": [{ "value": "n@x.org", "primary": true }] }]),
        )
        .unwrap();
        assert_eq!(out["emails"][2]["primary"], true);
        assert_eq!(out["emails"][0]["primary"], false);
    }

    // req: rfc7644-3.5.2.3-a
    #[test]
    fn replacing_an_absent_attribute_adds_it() {
        let out = patch(
            &user(),
            json!([{ "op": "replace", "path": "nickName", "value": "Babs" }]),
        )
        .unwrap();
        assert_eq!(out["nickName"], "Babs");
        let out = patch(
            &user(),
            json!([{ "op": "replace", "path": "addresses", "value": [{ "locality": "Hollywood" }] }]),
        )
        .unwrap();
        assert_eq!(out["addresses"][0]["locality"], "Hollywood");
    }

    // req: rfc7644-3.5.2.3-b
    #[test]
    fn a_filtered_replace_changes_every_matching_value() {
        let mut base = user();
        base["emails"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "value": "c@example.com", "type": "work" }));
        let out = patch(
            &base,
            json!([{ "op": "replace", "path": "emails[type eq \"work\"].display", "value": "Work" }]),
        )
        .unwrap();
        assert_eq!(out["emails"][0]["display"], "Work");
        assert_eq!(out["emails"][2]["display"], "Work");
        assert!(out["emails"][1].get("display").is_none());
    }

    // req: rfc7644-3.5.2.3-c
    #[test]
    fn a_filtered_replace_that_matches_nothing_is_no_target() {
        let err = patch(
            &user(),
            json!([{ "op": "replace", "path": "emails[type eq \"other\"].value", "value": "x@y" }]),
        )
        .unwrap_err();
        assert_eq!(err.status, 400);
        assert_eq!(err.scim_type, Some(ScimType::NoTarget));
    }

    // req: rfc7644-3.5.2.2-a, rfc7644-3.5.2.2-b, rfc7644-3.5.2.2-c
    #[test]
    fn remove_unassigns_single_values_all_values_or_the_matching_ones() {
        let out = patch(
            &user(),
            json!([{ "op": "remove", "path": "name.givenName" }]),
        )
        .unwrap();
        assert!(out["name"].get("givenName").is_none());
        let out = patch(&user(), json!([{ "op": "remove", "path": "name" }])).unwrap();
        assert!(out.get("name").is_none());
        let out = patch(&user(), json!([{ "op": "remove", "path": "emails" }])).unwrap();
        assert!(out.get("emails").is_none());
        let out = patch(
            &user(),
            json!([{ "op": "remove", "path": "emails[type eq \"home\"]" }]),
        )
        .unwrap();
        assert_eq!(out["emails"].as_array().unwrap().len(), 1);
        let out = patch(
            &user(),
            json!([{ "op": "remove", "path": "emails[type eq \"home\" or type eq \"work\"]" }]),
        )
        .unwrap();
        assert!(
            out.get("emails").is_none(),
            "emptied multi-valued attributes are unassigned"
        );
    }

    // req: rfc7644-3.5.2.2-d, rfc7644-3.5.2-f, rfc7644-3.5.2-g
    #[test]
    fn required_and_read_only_attributes_cannot_be_removed_or_written() {
        for ops in [
            json!([{ "op": "remove", "path": "userName" }]),
            json!([{ "op": "remove", "path": "id" }]),
            json!([{ "op": "remove", "path": "meta" }]),
            json!([{ "op": "replace", "path": "groups", "value": [] }]),
            json!([{ "op": "add", "path": "meta.created", "value": "2020-01-01T00:00:00Z" }]),
            json!([{ "op": "replace", "value": { "id": "other" } }]),
        ] {
            let err = patch(&user(), ops.clone()).unwrap_err();
            assert_eq!(err.status, 400, "{ops}");
            assert_eq!(err.scim_type, Some(ScimType::Mutability), "{ops}");
        }
        // Group members' values are immutable once set.
        let group = json!({ "id": "g", "displayName": "G", "members": [{ "value": "a" }] });
        let err = group_patch(
            &group,
            json!([{ "op": "replace", "path": "members[value eq \"a\"].value", "value": "b" }]),
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::Mutability));
        let err =
            group_patch(&group, json!([{ "op": "remove", "path": "displayName" }])).unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::Mutability));
    }

    #[test]
    fn unknown_paths_are_invalid_paths() {
        for ops in [
            json!([{ "op": "add", "path": "nope", "value": 1 }]),
            json!([{ "op": "add", "path": "title.sub", "value": 1 }]),
            json!([{ "op": "add", "path": "name.nope", "value": 1 }]),
            json!([{ "op": "add", "path": "title[value eq \"x\"]", "value": 1 }]),
            json!([{ "op": "add", "value": { "nope": 1 } }]),
        ] {
            let err = patch(&user(), ops.clone()).unwrap_err();
            assert_eq!(err.scim_type, Some(ScimType::InvalidPath), "{ops}");
        }
    }

    // req: rfc7644-3.5.2-h, rfc7644-3.5.2-i
    #[test]
    fn extension_attributes_are_addressed_by_urn_and_later_operations_see_them() {
        let out = patch(
            &user(),
            json!([
                { "op": "add", "path": format!("{ENTERPRISE_USER_SCHEMA}:department"), "value": "Tour Operations" },
                { "op": "replace", "path": format!("{ENTERPRISE_USER_SCHEMA}:department"), "value": "Tours" },
                { "op": "add", "path": format!("{ENTERPRISE_USER_SCHEMA}:manager"), "value": "m-1" },
            ]),
        )
        .unwrap();
        assert_eq!(out[ENTERPRISE_USER_SCHEMA]["department"], "Tours");
        assert_eq!(out[ENTERPRISE_USER_SCHEMA]["manager"]["value"], "m-1");
        let out = patch(
            &out,
            json!([{ "op": "remove", "path": ENTERPRISE_USER_SCHEMA }]),
        )
        .unwrap();
        assert!(out.get(ENTERPRISE_USER_SCHEMA).is_none());
        let out = patch(
            &user(),
            json!([{ "op": "add", "path": ENTERPRISE_USER_SCHEMA, "value": { "employeeNumber": "7" } }]),
        )
        .unwrap();
        assert_eq!(out[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "7");
    }

    #[test]
    fn entra_style_path_less_values_with_dotted_and_urn_keys() {
        let out = patch(
            &user(),
            json!([{
                "op": "Replace",
                "value": {
                    "name.givenName": "Babs",
                    "active": "False",
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department": "Sales",
                    "emails[type eq \"work\"].value": null
                }
            }]),
        );
        // A filtered key inside a path-less value is not an attribute path.
        assert_eq!(out.unwrap_err().scim_type, Some(ScimType::InvalidPath));
        let out = patch(
            &user(),
            json!([{
                "op": "Replace",
                "value": {
                    "name.givenName": "Babs",
                    "active": "False",
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department": "Sales"
                }
            }]),
        )
        .unwrap();
        assert_eq!(out["name"]["givenName"], "Babs");
        assert_eq!(out["name"]["familyName"], "Jensen");
        assert_eq!(out["active"], "False", "coerced later by validation");
        assert_eq!(out[ENTERPRISE_USER_SCHEMA]["department"], "Sales");
    }

    #[test]
    fn okta_style_replace_with_the_resource_id_inside_the_value() {
        let group = json!({ "id": "g1", "displayName": "Old", "schemas": [] });
        let out = group_patch(
            &group,
            json!([{ "op": "replace", "value": { "id": "g1", "displayName": "New" } }]),
        )
        .unwrap();
        assert_eq!(out["displayName"], "New");
    }

    #[test]
    fn entra_style_member_removal_with_a_value_list() {
        let group = json!({
            "id": "g1",
            "displayName": "G",
            "members": [{ "value": "a" }, { "value": "b" }, { "value": "c" }]
        });
        let out = group_patch(
            &group,
            json!([{ "op": "Remove", "path": "members", "value": [{ "value": "a" }, { "value": "c" }] }]),
        )
        .unwrap();
        assert_eq!(out["members"], json!([{ "value": "b" }]));
        let out = group_patch(
            &group,
            json!([{ "op": "remove", "path": "members[value eq \"b\"]" }]),
        )
        .unwrap();
        assert_eq!(out["members"].as_array().unwrap().len(), 2);
        let out = group_patch(&group, json!([{ "op": "remove", "path": "members" }])).unwrap();
        assert!(out.get("members").is_none());
        let out = group_patch(
            &group,
            json!([{ "op": "add", "path": "members", "value": [{ "value": "d" }, { "value": "a" }] }]),
        )
        .unwrap();
        assert_eq!(out["members"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn add_through_an_unmatched_equality_filter_creates_the_value() {
        let out = patch(
            &user(),
            json!([{ "op": "add", "path": "phoneNumbers[type eq \"mobile\"].value", "value": "+1 555" }]),
        )
        .unwrap();
        assert_eq!(
            out["phoneNumbers"],
            json!([{ "type": "mobile", "value": "+1 555" }])
        );
        let err = patch(
            &user(),
            json!([{ "op": "add", "path": "phoneNumbers[type co \"mob\"].value", "value": "+1 555" }]),
        )
        .unwrap_err();
        assert_eq!(err.scim_type, Some(ScimType::NoTarget));
    }

    // req: rfc7644-3.5.2-k, rfc7644-3.5.2-l
    #[test]
    fn a_failing_operation_leaves_the_caller_with_the_original() {
        let original = user();
        let result = patch(
            &original,
            json!([
                { "op": "replace", "path": "title", "value": "Changed" },
                { "op": "remove", "path": "userName" },
            ]),
        );
        assert!(result.is_err());
        // `patch` applies to a copy; the original is what the caller keeps.
        assert_eq!(original, user());
    }
}
