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

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::error::ScimError;
use super::filter::{CompValue, CompareOp, Filter};
use super::path::{AttrPath, PatchPath};
use super::precis::fold;
use super::resource::check_value_count;
use super::schema::{resolve, AttrDef, AttrType, Mutability, Resolved, ResourceKind};
use super::PATCH_OP_SCHEMA;

/// Most attributes one request may name: a path, what its filter compares,
/// or a key of an object value, each. Adding or removing many values takes
/// one operation.
pub const MAX_PATCH_TARGETS: usize = 256;

/// Most memory one request may fill by giving a value to many elements.
const MAX_COPIED_BYTES: usize = 8 * 1024 * 1024;

/// What is left of [`MAX_COPIED_BYTES`].
struct Room(usize);

impl Room {
    /// Take what `count` copies of `value` fill.
    fn take(&mut self, count: usize, value: &Value) -> Result<(), ScimError> {
        let left = self.0.checked_sub(count.saturating_mul(size_of(value)));
        self.0 = left.ok_or_else(|| {
            ScimError::payload_too_large("a PATCH gives too large a value to too many elements")
        })?;
        Ok(())
    }
}

/// About how much memory `value` fills.
fn size_of(value: &Value) -> usize {
    let inner = match value {
        Value::String(text) => text.len(),
        Value::Array(items) => items.iter().map(size_of).sum(),
        Value::Object(object) => object
            .iter()
            .map(|(key, value)| std::mem::size_of::<String>() + key.len() + size_of(value))
            .sum(),
        _ => 0,
    };
    std::mem::size_of::<Value>() + inner
}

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
/// and `remove` needs a `path` (400 `noTarget`). Naming more than
/// [`MAX_PATCH_TARGETS`] attributes is a 413.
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
    let mut targets = 0;
    let mut parsed = Vec::new();
    for raw in operations {
        let operation = parse_operation(raw)?;
        let compared = operation.path.as_ref().map_or(0, compared_in);
        targets += operation.value.as_ref().map_or(1, named_by).max(1) + compared;
        if targets > MAX_PATCH_TARGETS {
            return Err(ScimError::payload_too_large(format!(
                "a PATCH names at most {MAX_PATCH_TARGETS} attributes"
            )));
        }
        parsed.push(operation);
    }
    Ok(parsed)
}

/// How many comparisons the filter of `path` makes after its first.
fn compared_in(path: &PatchPath) -> usize {
    let comparisons = Cell::new(0_usize);
    if let Some(filter) = &path.filter {
        filter.mentions(&|_| {
            comparisons.set(comparisons.get() + 1);
            false
        });
    }
    comparisons.get().saturating_sub(1)
}

/// How many attributes an object names, those of a schema's container
/// included.
fn named_by(value: &Value) -> usize {
    value.as_object().map_or(0, |object| {
        object.values().map(|value| 1 + named_by(value)).sum()
    })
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
    let mut room = Room(MAX_COPIED_BYTES);
    for operation in operations {
        match &operation.path {
            Some(path) => {
                let value = operation.value.as_ref();
                apply_at(kind, resource, operation.op, path, value, &mut room)?;
            }
            None => {
                let value = operation.value.as_ref().ok_or_else(|| {
                    ScimError::invalid_value("add and replace operations need a \"value\"")
                })?;
                apply_without_path(kind, resource, operation.op, value, &mut room)?;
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
    room: &mut Room,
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
            apply_without_path(kind, resource, op, item, room)?;
            continue;
        }
        let attr = AttrPath::parse(key)
            .map_err(|e| ScimError::invalid_path(format!("value key {key:?}: {e}")))?;
        let path = PatchPath {
            attr,
            filter: None,
            sub: None,
        };
        apply_at(kind, resource, op, &path, Some(item), room)?;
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

/// What one value of a multi-valued attribute is known by: two values are
/// the same when their identities are equal, and so are their types.
#[derive(PartialEq, Eq, Hash)]
enum Identity {
    /// Its `value`, folded per its case exactness.
    Value(String),
    /// Without a `value`, all of it but `primary`.
    Whole(Map<String, Value>),
}

fn identity(attr: &AttrDef, element: &Map<String, Value>) -> Identity {
    match (attr.sub("value"), element.get("value")) {
        (Some(def), Some(Value::String(s))) => Identity::Value(fold(s, def.case_exact)),
        (Some(_), Some(other)) => Identity::Value(other.to_string()),
        _ => {
            let mut whole = element.clone();
            whole.remove("primary");
            Identity::Whole(whole)
        }
    }
}

fn type_of(element: &Map<String, Value>) -> Option<String> {
    element
        .get("type")
        .and_then(Value::as_str)
        .map(str::to_lowercase)
}

/// Where the values of a multi-valued attribute are: for each identity, the
/// first of them, and the first of each type.
#[derive(Default)]
struct Positions(HashMap<Identity, (usize, HashMap<Option<String>, usize>)>);

impl Positions {
    fn insert(&mut self, attr: &AttrDef, element: &Map<String, Value>, index: usize) {
        let (_, kinds) = self
            .0
            .entry(identity(attr, element))
            .or_insert_with(|| (index, HashMap::new()));
        kinds.entry(type_of(element)).or_insert(index);
    }

    /// The first value that `element` is the same as. One without a type is
    /// the same as one of any type.
    fn find(&self, attr: &AttrDef, element: &Map<String, Value>) -> Option<usize> {
        let (first, kinds) = self.0.get(&identity(attr, element))?;
        match type_of(element) {
            None => Some(*first),
            kind => kinds.get(&kind).copied(),
        }
    }
}

/// Clear `primary` on every value but those of `keep`, in order.
fn clear_other_primaries(items: &mut [Value], keep: &[usize]) {
    for (index, item) in items.iter_mut().enumerate() {
        if keep.binary_search(&index).is_ok() {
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

struct ResolvedTarget {
    container: Option<&'static str>,
    attr: &'static AttrDef,
    sub: Option<&'static AttrDef>,
}

fn check_immutable(
    current: Option<&Value>,
    def: &AttrDef,
    new_value: &Value,
    label: &str,
) -> Result<(), ScimError> {
    if def.mutability == Mutability::Immutable
        && current.is_some_and(|c| !is_unassigned(c) && c != new_value)
    {
        return Err(ScimError::mutability(format!("{label} is immutable")));
    }
    Ok(())
}

fn ensure_array_mut<'a>(
    root: &'a mut Map<String, Value>,
    name: &str,
) -> Result<&'a mut Vec<Value>, ScimError> {
    let items = root
        .entry(name.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !items.is_array() {
        *items = Value::Array(values_of(items));
    }
    items.as_array_mut().ok_or_else(ScimError::internal)
}

fn ensure_object_mut<'a>(
    root: &'a mut Map<String, Value>,
    name: &str,
) -> Result<&'a mut Map<String, Value>, ScimError> {
    let object = root
        .entry(name.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !object.is_object() {
        *object = Value::Object(Map::new());
    }
    object.as_object_mut().ok_or_else(ScimError::internal)
}

fn apply_at(
    kind: ResourceKind,
    resource: &mut Value,
    op: OpKind,
    path: &PatchPath,
    value: Option<&Value>,
    room: &mut Room,
) -> Result<(), ScimError> {
    if path.attr.is_schema_only() {
        return apply_extension_object(kind, resource, op, path, value, room);
    }

    let target = resolve_target(kind, path)?;
    if op == OpKind::Remove {
        return apply_remove(resource, &target, path.filter.as_ref(), value);
    }

    let value = value.ok_or_else(|| ScimError::invalid_value("the operation needs a value"))?;
    let root = container(resource, target.container, true).ok_or_else(ScimError::internal)?;

    let changed = match op {
        OpKind::Add => apply_add(root, &target, path.filter.as_ref(), value, room),
        OpKind::Replace => apply_replace(root, &target, path.filter.as_ref(), value, room),
        OpKind::Remove => Ok(()),
    };
    if let Some(Value::Array(items)) = root.get(target.attr.name) {
        check_value_count(kind, target.attr, items.len())?;
    }
    changed
}

/// Apply an operation targeting a bare extension URN (the whole extension object).
fn apply_extension_object(
    kind: ResourceKind,
    resource: &mut Value,
    op: OpKind,
    path: &PatchPath,
    value: Option<&Value>,
    room: &mut Room,
) -> Result<(), ScimError> {
    let urn = path.attr.schema.as_deref().unwrap_or_default();
    let extension = kind.extension(urn).ok_or_else(|| {
        ScimError::invalid_path(format!("{urn} is not an extension of a {}", kind.name()))
    })?;
    if op == OpKind::Remove {
        if let Some(root) = resource.as_object_mut() {
            root.remove(extension.id);
        }
        return Ok(());
    }
    let object = value
        .and_then(Value::as_object)
        .ok_or_else(|| ScimError::invalid_value(format!("{urn} takes an object of attributes")))?;
    for (key, item) in object {
        let attr = AttrPath::parse(key)
            .map_err(|e| ScimError::invalid_path(format!("{urn} value key {key:?}: {e}")))?;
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
        apply_at(kind, resource, op, &inner, Some(item), room)?;
    }
    Ok(())
}

fn resolve_target(kind: ResourceKind, path: &PatchPath) -> Result<ResolvedTarget, ScimError> {
    let resolved = resolve_path(kind, &path.attr)?;
    let attr = resolved.attr;
    check_writable(attr, attr.name)?;
    if resolved.container.is_none() && attr.name == "id" {
        return Err(ScimError::mutability("id is read-only"));
    }
    // The sub-attribute addressed, from `a.b` or `a[filter].b`.
    let sub_name = path.sub.as_deref().or(path.attr.sub.as_deref());
    let sub = match sub_name {
        Some(name) => Some(resolve_writable_sub(attr, name)?),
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
    Ok(ResolvedTarget {
        container: resolved.container,
        attr,
        sub,
    })
}

fn resolve_writable_sub(attr: &'static AttrDef, name: &str) -> Result<&'static AttrDef, ScimError> {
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
    Ok(sub)
}

fn apply_add(
    root: &mut Map<String, Value>,
    target: &ResolvedTarget,
    filter: Option<&Filter>,
    value: &Value,
    room: &mut Room,
) -> Result<(), ScimError> {
    if let Some(filter) = filter {
        return apply_filtered(root, OpKind::Add, target, filter, value, room);
    }
    if let Some(sub) = target.sub {
        return apply_sub_attribute(root, target.attr, sub, value, room);
    }
    if target.attr.multi_valued {
        return add_multi_valued(root, target.attr, value);
    }
    if target.attr.is_complex() {
        return merge_complex_attribute(root, target.attr, value);
    }
    set_scalar_attribute(root, target.attr, value)
}

fn apply_replace(
    root: &mut Map<String, Value>,
    target: &ResolvedTarget,
    filter: Option<&Filter>,
    value: &Value,
    room: &mut Room,
) -> Result<(), ScimError> {
    if let Some(filter) = filter {
        return apply_filtered(root, OpKind::Replace, target, filter, value, room);
    }
    if let Some(sub) = target.sub {
        return apply_sub_attribute(root, target.attr, sub, value, room);
    }
    if target.attr.multi_valued {
        return replace_multi_valued(root, target.attr, value);
    }
    if target.attr.is_complex() {
        return merge_complex_attribute(root, target.attr, value);
    }
    set_scalar_attribute(root, target.attr, value)
}

/// Apply `add` or `replace` to `attr[filter]` or `attr[filter].sub`.
fn apply_filtered(
    root: &mut Map<String, Value>,
    op: OpKind,
    target: &ResolvedTarget,
    filter: &Filter,
    value: &Value,
    room: &mut Room,
) -> Result<(), ScimError> {
    let items = ensure_array_mut(root, target.attr.name)?;
    let matching: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.is_object() && filter.matches_element(target.attr, item))
        .map(|(index, _)| index)
        .collect();
    if matching.is_empty() {
        if op == OpKind::Replace {
            return Err(ScimError::no_target(format!(
                "no value of {} matches the filter",
                target.attr.name
            )));
        }
        return create_filtered_element(items, target.attr, target.sub, filter, value);
    }

    room.take(matching.len(), value)?;
    let mut primaries = Vec::new();
    for index in matching {
        let element = items[index]
            .as_object_mut()
            .ok_or_else(ScimError::internal)?;
        update_filtered_element(element, target.attr, target.sub, value)?;
        if is_primary(&items[index]) {
            primaries.push(index);
        }
    }
    if !primaries.is_empty() {
        clear_other_primaries(items, &primaries);
    }
    Ok(())
}

/// `add` through a filter that matches nothing: create the value described by
/// the filter's equality tests.
fn create_filtered_element(
    items: &mut Vec<Value>,
    attr: &AttrDef,
    sub: Option<&AttrDef>,
    filter: &Filter,
    value: &Value,
) -> Result<(), ScimError> {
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
    Ok(())
}

fn update_filtered_element(
    element: &mut Map<String, Value>,
    attr: &AttrDef,
    sub: Option<&AttrDef>,
    value: &Value,
) -> Result<(), ScimError> {
    if let Some(sub) = sub {
        let label = format!("{}.{}", attr.name, sub.name);
        check_immutable(element.get(sub.name), sub, value, &label)?;
        element.insert(sub.name.to_string(), value.clone());
        return Ok(());
    }
    for (key, v) in complex_value(attr, value)? {
        if let Some(sub) = attr.sub(&key) {
            let label = format!("{}.{}", attr.name, sub.name);
            check_writable(sub, &label)?;
            check_immutable(element.get(sub.name), sub, &v, &label)?;
        }
        element.insert(key, v);
    }
    Ok(())
}

/// Apply `add` or `replace` to `attr.sub` (without a filter).
fn apply_sub_attribute(
    root: &mut Map<String, Value>,
    attr: &AttrDef,
    sub: &AttrDef,
    value: &Value,
    room: &mut Room,
) -> Result<(), ScimError> {
    let label = format!("{}.{}", attr.name, sub.name);
    if attr.multi_valued {
        // Every existing value (or a new one when there is none).
        let items = ensure_array_mut(root, attr.name)?;
        if items.is_empty() {
            let mut created = Map::new();
            created.insert(sub.name.to_string(), value.clone());
            items.push(Value::Object(created));
            return Ok(());
        }
        room.take(items.len(), value)?;
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            check_immutable(item.get(sub.name), sub, value, &label)?;
            item.insert(sub.name.to_string(), value.clone());
        }
        return Ok(());
    }
    let object = ensure_object_mut(root, attr.name)?;
    check_immutable(object.get(sub.name), sub, value, &label)?;
    object.insert(sub.name.to_string(), value.clone());
    Ok(())
}

fn replace_multi_valued(
    root: &mut Map<String, Value>,
    attr: &AttrDef,
    value: &Value,
) -> Result<(), ScimError> {
    let mut items = Vec::new();
    for item in values_of(value) {
        items.push(if attr.is_complex() {
            Value::Object(complex_value(attr, &item)?)
        } else {
            item
        });
    }
    root.insert(attr.name.to_string(), Value::Array(items));
    Ok(())
}

fn add_multi_valued(
    root: &mut Map<String, Value>,
    attr: &AttrDef,
    value: &Value,
) -> Result<(), ScimError> {
    let items = ensure_array_mut(root, attr.name)?;
    if attr.is_complex() {
        return add_complex_elements(items, attr, &values_of(value));
    }
    let mut present: HashSet<Value> = items.iter().cloned().collect();
    for item in values_of(value) {
        if present.insert(item.clone()) {
            items.push(item);
        }
    }
    Ok(())
}

fn add_complex_elements(
    items: &mut Vec<Value>,
    attr: &AttrDef,
    added: &[Value],
) -> Result<(), ScimError> {
    let mut positions = Positions::default();
    for (index, item) in items.iter().enumerate() {
        if let Some(element) = item.as_object() {
            positions.insert(attr, element, index);
        }
    }
    // The last value added as primary is the one that is.
    let mut primary = None;
    for item in added {
        let element = complex_value(attr, item)?;
        let is_primary = element.get("primary").and_then(as_bool) == Some(true);
        let index = if let Some(index) = positions.find(attr, &element) {
            // Already there: nothing to add (but a primary flag on the repeat
            // still moves primary).
            if is_primary {
                if let Some(current) = items[index].as_object_mut() {
                    current.insert("primary".into(), Value::Bool(true));
                }
            }
            index
        } else {
            positions.insert(attr, &element, items.len());
            items.push(Value::Object(element));
            items.len() - 1
        };
        if is_primary {
            primary = Some(index);
        }
    }
    if let Some(index) = primary {
        clear_other_primaries(items, &[index]);
    }
    Ok(())
}

fn merge_complex_attribute(
    root: &mut Map<String, Value>,
    attr: &AttrDef,
    value: &Value,
) -> Result<(), ScimError> {
    let incoming = complex_value(attr, value)?;
    let object = ensure_object_mut(root, attr.name)?;
    for (key, v) in incoming {
        if let Some(sub) = attr.sub(&key) {
            check_writable(sub, &format!("{}.{}", attr.name, sub.name))?;
        }
        object.insert(key, v);
    }
    Ok(())
}

fn set_scalar_attribute(
    root: &mut Map<String, Value>,
    attr: &AttrDef,
    value: &Value,
) -> Result<(), ScimError> {
    check_immutable(root.get(attr.name), attr, value, attr.name)?;
    root.insert(attr.name.to_string(), value.clone());
    Ok(())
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

fn apply_remove(
    resource: &mut Value,
    target: &ResolvedTarget,
    filter: Option<&Filter>,
    value: Option<&Value>,
) -> Result<(), ScimError> {
    let checked = target.sub.unwrap_or(target.attr);
    if checked.required && filter.is_none() {
        return Err(ScimError::mutability(format!(
            "{} is required and cannot be removed",
            checked.name
        )));
    }
    if target.sub.is_none() && target.attr.required {
        return Err(ScimError::mutability(format!(
            "{} is required and cannot be removed",
            target.attr.name
        )));
    }
    let Some(root) = container(resource, target.container, false) else {
        return Ok(());
    };
    let Some(current) = root.get_mut(target.attr.name) else {
        return Ok(());
    };

    match (filter, target.sub) {
        (Some(filter), sub) => remove_filtered(current, target.attr, sub, filter),
        (None, Some(sub)) => remove_sub_attribute(current, sub),
        (None, None) => {
            let listed = value.map(values_of).filter(|listed| !listed.is_empty());
            match (listed, current.as_array_mut()) {
                // Entra ID: remove only the listed values.
                (Some(listed), Some(items)) if target.attr.multi_valued => {
                    remove_listed_values(items, target.attr, &listed)?;
                }
                _ => {
                    root.remove(target.attr.name);
                    return Ok(());
                }
            }
        }
    }

    if root.get(target.attr.name).is_some_and(is_unassigned) {
        root.remove(target.attr.name);
    }
    if let (Some(urn), Some(resource)) = (target.container, resource.as_object_mut()) {
        if resource.get(urn).is_some_and(is_unassigned) {
            resource.remove(urn);
        }
    }
    Ok(())
}

fn remove_filtered(
    current: &mut Value,
    attr: &'static AttrDef,
    sub: Option<&'static AttrDef>,
    filter: &Filter,
) {
    let Some(items) = current.as_array_mut() else {
        return;
    };
    let Some(sub) = sub else {
        items.retain(|item| !(item.is_object() && filter.matches_element(attr, item)));
        return;
    };
    for item in items.iter_mut() {
        if item.is_object() && filter.matches_element(attr, item) {
            if let Some(element) = item.as_object_mut() {
                element.remove(sub.name);
            }
        }
    }
    items.retain(|item| !is_unassigned(item));
}

fn remove_sub_attribute(current: &mut Value, sub: &AttrDef) {
    match current {
        Value::Array(items) => {
            for element in items.iter_mut().filter_map(Value::as_object_mut) {
                element.remove(sub.name);
            }
            items.retain(|item| !is_unassigned(item));
        }
        Value::Object(object) => {
            object.remove(sub.name);
        }
        _ => {}
    }
}

fn remove_listed_values(
    items: &mut Vec<Value>,
    attr: &AttrDef,
    listed: &[Value],
) -> Result<(), ScimError> {
    // A target without a type takes the values of every type.
    let mut targets: HashMap<Identity, HashSet<Option<String>>> = HashMap::new();
    for item in listed {
        let target = if attr.is_complex() {
            complex_value(attr, item)?
        } else {
            simple_element(item)
        };
        let kinds = targets.entry(identity(attr, &target)).or_default();
        kinds.insert(type_of(&target));
    }
    items.retain(|item| {
        let simple;
        let element = match item {
            Value::Object(object) => object,
            other => {
                simple = simple_element(other);
                &simple
            }
        };
        !targets
            .get(&identity(attr, element))
            .is_some_and(|kinds| kinds.contains(&None) || kinds.contains(&type_of(element)))
    });
    Ok(())
}

fn simple_element(value: &Value) -> Map<String, Value> {
    Map::from_iter([("value".to_string(), value.clone())])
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

    #[test]
    fn a_value_is_not_copied_without_end() {
        let member = |n: usize| json!({ "value": n.to_string() });
        let members: Vec<Value> = (0..20_000).map(member).collect();
        let group = json!({ "displayName": "g", "members": members });
        let patched = |operations: Value| {
            let body = json!({ "schemas": [PATCH_OP_SCHEMA], "Operations": operations });
            let mut copy = group.clone();
            apply(ResourceKind::Group, &mut copy, &parse_request(&body)?)?;
            Ok::<_, ScimError>(copy)
        };
        let long = "x".repeat(10_000);
        for (path, value) in [
            ("members.type", json!(long)),
            ("members[value pr].type", json!(long)),
            ("members[value pr]", json!({ "other": long })),
        ] {
            let operation = json!({ "op": "replace", "path": path, "value": value });
            let refused = patched(json!([operation])).unwrap_err();
            assert_eq!(refused.status, 413, "{path}");
        }
        // Many operations have no more room than one.
        let some = |n: usize| {
            let value = json!({ format!("other{n}"): "x".repeat(100) });
            json!({ "op": "replace", "path": "members[value pr]", "value": value })
        };
        assert!(patched(json!([some(0)])).is_ok());
        let many: Vec<Value> = (0..50).map(some).collect();
        assert_eq!(patched(json!(many)).unwrap_err().status, 413);

        let typed = json!([{ "op": "replace", "path": "members.type", "value": "User" }]);
        let typed = patched(typed).unwrap();
        assert_eq!(typed["members"][19_999]["type"], "User");
        let renamed = json!([{ "op": "replace", "path": "members.value", "value": "1" }]);
        let refused = patched(renamed).unwrap_err();
        assert_eq!(refused.scim_type, Some(ScimType::Mutability));
    }

    #[test]
    fn a_user_never_has_more_values_than_it_may_keep() {
        let emails: Vec<Value> = (0..1001)
            .map(|n| json!({ "value": n.to_string() }))
            .collect();
        for op in ["add", "replace"] {
            let refused = patch(
                &user(),
                json!([
                    { "op": op, "path": "emails", "value": emails },
                    { "op": "remove", "path": "emails" }
                ]),
            );
            assert_eq!(refused.unwrap_err().scim_type, Some(ScimType::InvalidValue));
        }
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

    #[test]
    fn a_request_names_a_bounded_number_of_attributes() {
        let remove = |i: usize| json!({ "op": "remove", "path": format!("emails[value eq \"{i}@example.com\"]") });
        let some: Vec<Value> = (0..MAX_PATCH_TARGETS).map(remove).collect();
        assert!(patch(&user(), json!(some)).is_ok());
        let too_many: Vec<Value> = (0..=MAX_PATCH_TARGETS).map(remove).collect();
        // So does all that a filter compares.
        let any = vec!["value eq \"x\""; MAX_PATCH_TARGETS / 2 + 1].join(" or ");
        let long = json!({ "op": "remove", "path": format!("emails[{any}]") });
        assert!(patch(&user(), json!([long])).is_ok());
        // Keys of a path-less value count, wherever they are.
        let keys: Map<String, Value> = (0..=MAX_PATCH_TARGETS)
            .map(|i| (format!("x{i}"), json!("y")))
            .collect();
        for operations in [
            json!(too_many),
            json!([long, long]),
            json!([{ "op": "add", "value": keys }]),
            json!([{ "op": "add", "value": { ENTERPRISE_USER_SCHEMA: keys } }]),
        ] {
            let err = patch(&user(), operations).unwrap_err();
            assert_eq!(err.status, 413);
        }
    }

    #[test]
    fn many_values_are_added_and_removed_in_one_operation() {
        let members = |from: usize, to: usize| {
            let member = |i: usize| json!({ "value": format!("m{i}"), "primary": true });
            (from..to).map(member).collect::<Vec<Value>>()
        };
        let group = json!({ "displayName": "Staff", "members": members(0, 20_000) });
        let started = std::time::Instant::now();
        let next = group_patch(
            &group,
            json!([
                { "op": "add", "path": "members", "value": members(10_000, 30_000) },
                { "op": "remove", "path": "members", "value": members(5, 29_999) }
            ]),
        )
        .unwrap();
        let left: Vec<&str> = next["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["value"].as_str().unwrap())
            .collect();
        assert_eq!(left, ["m0", "m1", "m2", "m3", "m4", "m29999"]);
        assert_eq!(next["members"][0]["primary"], false);
        assert_eq!(next["members"][5]["primary"], true);
        // Comparing every pair would take minutes.
        assert!(started.elapsed().as_secs() < 20);
    }

    #[test]
    fn values_are_the_same_by_value_and_type() {
        let add = |value: Value| {
            let patched = patch(
                &user(),
                json!([{ "op": "add", "path": "emails", "value": value }]),
            );
            patched.unwrap()["emails"].as_array().unwrap().len()
        };
        assert_eq!(add(json!([{ "value": "BABS@jensen.org" }])), 2);
        assert_eq!(
            add(json!([{ "value": "babs@jensen.org", "type": "Home" }])),
            2
        );
        assert_eq!(
            add(json!([{ "value": "babs@jensen.org", "type": "work" }])),
            3
        );
        assert_eq!(
            add(json!([{ "display": "x" }, { "display": "x", "primary": true }])),
            3
        );
        let remove = |value: Value| {
            let patched = patch(
                &user(),
                json!([{ "op": "remove", "path": "emails", "value": value }]),
            );
            patched.unwrap()["emails"].as_array().unwrap().len()
        };
        assert_eq!(remove(json!([{ "value": "BABS@jensen.org" }])), 1);
        assert_eq!(
            remove(json!([{ "value": "babs@jensen.org", "type": "home" }])),
            1
        );
        assert_eq!(
            remove(json!([{ "value": "babs@jensen.org", "type": "work" }])),
            2
        );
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
