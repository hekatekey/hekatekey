//! Rich Authorization Requests (RFC 9396): the `authorization_details`
//! parameter, a registry of the types a deployment accepts, and the rules
//! that decide what a client may ask for and what a token may carry.
//!
//! # The parameter (§2)
//!
//! A JSON array of objects, each with a string `type` naming what kind of
//! authorization it describes ("pay R$500 to supplier Y", "read the
//! invoices of account 42"). The common fields of §2.2 (`locations`,
//! `actions`, `datatypes`, `privileges` — arrays of strings — and
//! `identifier`, a string) have fixed types everywhere; every other field
//! belongs to the type. [`parse`] checks the shape; [`Registry::validate`]
//! checks each entry against its type.
//!
//! # The registry (§5)
//!
//! Only registered types are accepted. Each [`DetailsType`] carries a JSON
//! Schema its entries must satisfy, written in the subset of JSON Schema
//! (2020-12 keywords) that [`SchemaValidator`] implements: `type`,
//! `properties`, `required`, `additionalProperties`, `items`, `minItems`,
//! `maxItems`, `uniqueItems`, `enum`, `const`, `minLength`, `maxLength`,
//! `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, and the
//! annotations `title`, `description`, `$comment`, `examples`, `default`.
//! A schema using any other keyword is refused when it is registered
//! ([`check_schema`]) — a constraint the validator would silently ignore
//! is worse than none. At the top level of an entry, fields the schema does
//! not declare are refused unless it says `"additionalProperties": true`
//! (§5: "unknown fields" are an error), except the common fields and
//! `type`.
//!
//! Any failure is `invalid_authorization_details` (§5) with a description
//! that names the entry and the field.
//!
//! # Narrowing (§6.2) and enrichment (§7.1)
//!
//! A token request may name fewer entries than were granted, and in an
//! entry fewer `actions`/`locations`/`datatypes`/`privileges`; every other
//! field must be exactly as granted ([`covers`]): dropping a field such as
//! an amount would widen what the token allows, not narrow it. When a
//! registered type declares `locations` (the resource servers its entries
//! are for) and an entry names none, the granted entry is enriched with
//! them ([`Registry::enrich`]), so a resource server can tell which
//! entries are its own (§9.1 audience filtering, [`for_audience`]).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The error code of every refusal (RFC 9396 §5).
pub const INVALID_AUTHORIZATION_DETAILS: &str = "invalid_authorization_details";

/// Most entries one request may carry.
pub const MAX_ENTRIES: usize = 20;
/// Largest `authorization_details` value accepted, in bytes.
pub const MAX_PARAMETER_BYTES: usize = 16 * 1024;
/// Deepest nesting a schema or an entry may have.
const MAX_DEPTH: usize = 16;

/// The common data fields of §2.2 that are arrays of strings.
pub const COMMON_ARRAY_FIELDS: [&str; 4] = ["locations", "actions", "datatypes", "privileges"];

/// A refusal, with a description safe to return (printable ASCII).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid_authorization_details: {0}")]
pub struct DetailsError(pub String);

impl DetailsError {
    fn new(description: impl Into<String>) -> Self {
        let text: String = description
            .into()
            .chars()
            .map(|c| {
                if (' '..='~').contains(&c) && c != '"' && c != '\\' {
                    c
                } else {
                    '?'
                }
            })
            .take(300)
            .collect();
        DetailsError(text)
    }

    pub fn description(&self) -> &str {
        &self.0
    }
}

/// §2: parse the parameter into its entries, checking the shape every
/// entry must have whatever its type: an object with a non-empty string
/// `type`, the common fields well typed.
pub fn parse(raw: &str) -> Result<Vec<Value>, DetailsError> {
    if raw.len() > MAX_PARAMETER_BYTES {
        return Err(DetailsError::new(format!(
            "authorization_details is larger than {MAX_PARAMETER_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_str(raw)
        .map_err(|_| DetailsError::new("authorization_details must be a JSON array"))?;
    parse_value(&value)
}

/// [`parse`] for an already decoded value (a request object's claim).
pub fn parse_value(value: &Value) -> Result<Vec<Value>, DetailsError> {
    let entries = value
        .as_array()
        .ok_or_else(|| DetailsError::new("authorization_details must be a JSON array"))?;
    if entries.is_empty() {
        return Err(DetailsError::new("authorization_details must not be empty"));
    }
    if entries.len() > MAX_ENTRIES {
        return Err(DetailsError::new(format!(
            "authorization_details carries more than {MAX_ENTRIES} entries"
        )));
    }
    for (index, entry) in entries.iter().enumerate() {
        check_entry_shape(index, entry)?;
    }
    Ok(entries.clone())
}

fn check_entry_shape(index: usize, entry: &Value) -> Result<(), DetailsError> {
    let object = entry.as_object().ok_or_else(|| {
        DetailsError::new(format!("authorization_details[{index}] must be an object"))
    })?;
    match object.get("type") {
        Some(Value::String(kind)) if !kind.trim().is_empty() && kind.len() <= 256 => {}
        Some(_) => {
            return Err(DetailsError::new(format!(
                "authorization_details[{index}].type must be a non-empty string"
            )))
        }
        None => {
            return Err(DetailsError::new(format!(
                "authorization_details[{index}] has no type"
            )))
        }
    }
    for field in COMMON_ARRAY_FIELDS {
        if let Some(value) = object.get(field) {
            let ok = value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string));
            if !ok {
                return Err(DetailsError::new(format!(
                    "authorization_details[{index}].{field} must be an array of strings"
                )));
            }
        }
    }
    if let Some(value) = object.get("identifier") {
        if !value.is_string() {
            return Err(DetailsError::new(format!(
                "authorization_details[{index}].identifier must be a string"
            )));
        }
    }
    if depth(entry) > MAX_DEPTH {
        return Err(DetailsError::new(format!(
            "authorization_details[{index}] is nested too deeply"
        )));
    }
    Ok(())
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// The `type` of an entry (entries passed [`parse`]).
pub fn entry_type(entry: &Value) -> &str {
    entry
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

// ── the registry ─────────────────────────────────────────────────────────

/// How the hosted pages show an entry of a type.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DetailsDisplay {
    /// A one-line summary, as a template over the entry
    /// (`Pay {{ instructedAmount.amount }} {{ instructedAmount.currency }}
    /// to {{ creditorName }}`). Rendered as plain text; the page escapes it.
    pub title: Option<String>,
    /// Fields listed under the summary, in order.
    pub fields: Vec<DisplayField>,
}

/// One labelled value of an entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisplayField {
    pub label: String,
    /// A JSON Pointer (RFC 6901) into the entry: `/creditorAccount/iban`.
    pub pointer: String,
}

/// A registered authorization details type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetailsType {
    /// The `type` value (a URI is recommended for types used across
    /// deployments, §2.1).
    #[serde(rename = "type")]
    pub type_name: String,
    /// What people see as the kind of request ("Payment").
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// The JSON Schema entries must satisfy (see the module doc comment
    /// for the supported keywords).
    pub schema: Value,
    /// Resource servers entries of this type are for: added as `locations`
    /// to a granted entry that names none (§7.1 enrichment).
    #[serde(default)]
    pub locations: Vec<String>,
    #[serde(default)]
    pub display: DetailsDisplay,
}

impl DetailsType {
    /// Every problem with this registration.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.type_name.trim().is_empty() || self.type_name.len() > 256 {
            problems.push("type must be 1 to 256 characters".to_string());
        }
        if self.type_name.chars().any(|c| c.is_control()) {
            problems.push("type must not contain control characters".to_string());
        }
        if let Err(e) = check_schema(&self.schema) {
            problems.push(format!("schema: {e}"));
        }
        if !self.schema.is_object() {
            problems.push("schema must be a JSON object".to_string());
        } else if self
            .schema
            .get("type")
            .is_some_and(|kind| kind != &Value::String("object".into()))
        {
            problems.push("schema.type must be \"object\" (an entry is an object)".to_string());
        }
        for location in &self.locations {
            if location.is_empty() || location.chars().any(char::is_whitespace) {
                problems.push(format!("locations: {location:?} is not a URI"));
            }
        }
        for field in &self.display.fields {
            if !field.pointer.is_empty() && !field.pointer.starts_with('/') {
                problems.push(format!(
                    "display.fields: {:?} is not a JSON Pointer",
                    field.pointer
                ));
            }
        }
        problems
    }
}

/// The types one organization accepts (the deployment's, with the
/// organization's own laid over them by `type`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry {
    types: Vec<DetailsType>,
}

impl Registry {
    pub fn new(types: Vec<DetailsType>) -> Self {
        Registry { types }
    }

    /// `base` with `overlay`'s types added, replacing those of the same
    /// `type`.
    pub fn layered(base: &[DetailsType], overlay: &[DetailsType]) -> Self {
        let mut types: Vec<DetailsType> = base
            .iter()
            .filter(|t| !overlay.iter().any(|o| o.type_name == t.type_name))
            .cloned()
            .collect();
        types.extend(overlay.iter().cloned());
        Registry { types }
    }

    pub fn types(&self) -> &[DetailsType] {
        &self.types
    }

    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    pub fn get(&self, type_name: &str) -> Option<&DetailsType> {
        self.types.iter().find(|t| t.type_name == type_name)
    }

    /// §5: check `entries` (from [`parse`]) against their registered types,
    /// and — when the client registered `authorization_details_types` —
    /// against that list too.
    pub fn validate(
        &self,
        entries: &[Value],
        client_types: Option<&[String]>,
    ) -> Result<(), DetailsError> {
        for (index, entry) in entries.iter().enumerate() {
            let kind = entry_type(entry);
            let registered = self.get(kind).ok_or_else(|| {
                DetailsError::new(format!(
                    "authorization_details[{index}]: the type {kind:?} is not supported"
                ))
            })?;
            if client_types.is_some_and(|allowed| !allowed.iter().any(|t| t == kind)) {
                return Err(DetailsError::new(format!(
                    "authorization_details[{index}]: this client did not register the type {kind:?}"
                )));
            }
            validate_entry(&registered.schema, entry)
                .map_err(|e| DetailsError::new(format!("authorization_details[{index}]{e}")))?;
        }
        Ok(())
    }

    /// §7.1: the entries as granted — each entry of a type that declares
    /// `locations` and names none gets them.
    pub fn enrich(&self, entries: &[Value]) -> Vec<Value> {
        entries
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                if let (Some(kind), Some(object)) =
                    (self.get(entry_type(&entry)).cloned(), entry.as_object_mut())
                {
                    if !kind.locations.is_empty() && !object.contains_key("locations") {
                        object.insert("locations".into(), Value::from(kind.locations.clone()));
                    }
                }
                entry
            })
            .collect()
    }
}

/// Validate one entry against its type's schema, with the top-level rule
/// on undeclared fields (see the module doc comment). The error names the
/// path (`.instructedAmount.amount: ...`).
pub fn validate_entry(schema: &Value, entry: &Value) -> Result<(), String> {
    let object = entry.as_object().ok_or(": must be an object")?;
    let declared = schema.get("properties").and_then(Value::as_object);
    let open = schema.get("additionalProperties") == Some(&Value::Bool(true));
    if !open {
        for name in object.keys() {
            let common = name == "type"
                || name == "identifier"
                || COMMON_ARRAY_FIELDS.contains(&name.as_str());
            if !common && !declared.is_some_and(|d| d.contains_key(name)) {
                return Err(format!(".{name}: unknown field"));
            }
        }
    }
    SchemaValidator.check(schema, entry, "", 0)
}

// ── the JSON Schema subset ───────────────────────────────────────────────

/// Keywords [`SchemaValidator`] enforces.
const ASSERTION_KEYWORDS: [&str; 16] = [
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "enum",
    "const",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
];

/// Keywords that only annotate.
const ANNOTATION_KEYWORDS: [&str; 6] = [
    "title",
    "description",
    "$comment",
    "examples",
    "default",
    "$schema",
];

const TYPE_NAMES: [&str; 7] = [
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// Whether `schema` uses only supported keywords, well formed. Refusing
/// unknown keywords keeps an operator from believing a constraint
/// (`pattern`, `format`, `$ref`, ...) is enforced when it is not.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    check_schema_at(schema, "", 0)
}

fn check_schema_at(schema: &Value, path: &str, level: usize) -> Result<(), String> {
    if level > MAX_DEPTH {
        return Err(format!("{path}: nested too deeply"));
    }
    let object = match schema {
        Value::Bool(_) => return Ok(()),
        Value::Object(object) => object,
        _ => return Err(format!("{path}: a schema must be an object or a boolean")),
    };
    for (keyword, value) in object {
        let at = format!("{path}/{keyword}");
        if ANNOTATION_KEYWORDS.contains(&keyword.as_str()) {
            continue;
        }
        if !ASSERTION_KEYWORDS.contains(&keyword.as_str()) {
            return Err(format!(
                "{at}: the keyword is not supported (supported: {})",
                ASSERTION_KEYWORDS.join(", ")
            ));
        }
        match keyword.as_str() {
            "type" => {
                let names: Vec<&Value> = match value {
                    Value::Array(items) => items.iter().collect(),
                    other => vec![other],
                };
                if names.is_empty()
                    || !names
                        .iter()
                        .all(|n| n.as_str().is_some_and(|n| TYPE_NAMES.contains(&n)))
                {
                    return Err(format!("{at}: must name JSON types"));
                }
            }
            "properties" => {
                let members = value
                    .as_object()
                    .ok_or_else(|| format!("{at}: must be an object"))?;
                for (name, sub) in members {
                    check_schema_at(sub, &format!("{at}/{name}"), level + 1)?;
                }
            }
            "additionalProperties" | "items" => check_schema_at(value, &at, level + 1)?,
            "required" => {
                let ok = value
                    .as_array()
                    .is_some_and(|names| names.iter().all(Value::is_string));
                if !ok {
                    return Err(format!("{at}: must be an array of strings"));
                }
            }
            "enum" => {
                if !value.as_array().is_some_and(|items| !items.is_empty()) {
                    return Err(format!("{at}: must be a non-empty array"));
                }
            }
            "const" => {}
            "uniqueItems" => {
                if !value.is_boolean() {
                    return Err(format!("{at}: must be a boolean"));
                }
            }
            "minItems" | "maxItems" | "minLength" | "maxLength" => {
                if !value.as_u64().is_some() {
                    return Err(format!("{at}: must be a non-negative integer"));
                }
            }
            _ => {
                if !value.is_number() {
                    return Err(format!("{at}: must be a number"));
                }
            }
        }
    }
    Ok(())
}

/// Validates instances against schemas of the supported subset.
#[derive(Clone, Copy, Debug, Default)]
pub struct SchemaValidator;

fn is_type(value: &Value, name: &str) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value
                    .as_f64()
                    .is_some_and(|f| f.fract() == 0.0 && f.is_finite())
        }
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn describe(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

impl SchemaValidator {
    /// Check `value` (at `path`) against `schema`.
    pub fn check(
        &self,
        schema: &Value,
        value: &Value,
        path: &str,
        level: usize,
    ) -> Result<(), String> {
        if level > MAX_DEPTH {
            return Err(format!("{path}: nested too deeply"));
        }
        let rules = match schema {
            Value::Bool(true) => return Ok(()),
            Value::Bool(false) => return Err(format!("{path}: is not allowed")),
            Value::Object(rules) => rules,
            _ => return Err(format!("{path}: the schema is invalid")),
        };
        let at = |path: &str| {
            if path.is_empty() {
                ":".to_string()
            } else {
                format!("{path}:")
            }
        };
        if let Some(kind) = rules.get("type") {
            let names: Vec<&str> = match kind {
                Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                Value::String(name) => vec![name.as_str()],
                _ => Vec::new(),
            };
            if !names.iter().any(|name| is_type(value, name)) {
                return Err(format!(
                    "{} must be {} (got {})",
                    at(path),
                    names.join(" or "),
                    describe(value)
                ));
            }
        }
        if let Some(Value::Array(allowed)) = rules.get("enum") {
            if !allowed.contains(value) {
                return Err(format!("{} is not one of the allowed values", at(path)));
            }
        }
        if let Some(expected) = rules.get("const") {
            if expected != value {
                return Err(format!("{} must be {expected}", at(path)));
            }
        }
        if let Value::String(text) = value {
            let length = text.chars().count() as u64;
            if let Some(min) = rules.get("minLength").and_then(Value::as_u64) {
                if length < min {
                    return Err(format!("{} is shorter than {min} characters", at(path)));
                }
            }
            if let Some(max) = rules.get("maxLength").and_then(Value::as_u64) {
                if length > max {
                    return Err(format!("{} is longer than {max} characters", at(path)));
                }
            }
        }
        if let Some(number) = value.as_f64() {
            let bound = |name: &str| rules.get(name).and_then(Value::as_f64);
            if bound("minimum").is_some_and(|min| number < min)
                || bound("exclusiveMinimum").is_some_and(|min| number <= min)
            {
                return Err(format!("{} is below the minimum", at(path)));
            }
            if bound("maximum").is_some_and(|max| number > max)
                || bound("exclusiveMaximum").is_some_and(|max| number >= max)
            {
                return Err(format!("{} is above the maximum", at(path)));
            }
        }
        if let Value::Array(items) = value {
            let count = items.len() as u64;
            if let Some(min) = rules.get("minItems").and_then(Value::as_u64) {
                if count < min {
                    return Err(format!("{} needs at least {min} items", at(path)));
                }
            }
            if let Some(max) = rules.get("maxItems").and_then(Value::as_u64) {
                if count > max {
                    return Err(format!("{} allows at most {max} items", at(path)));
                }
            }
            if rules.get("uniqueItems") == Some(&Value::Bool(true)) {
                for (i, item) in items.iter().enumerate() {
                    if items[..i].contains(item) {
                        return Err(format!("{} items must be unique", at(path)));
                    }
                }
            }
            if let Some(item_schema) = rules.get("items") {
                for (i, item) in items.iter().enumerate() {
                    self.check(item_schema, item, &format!("{path}[{i}]"), level + 1)?;
                }
            }
        }
        if let Value::Object(members) = value {
            if let Some(Value::Array(required)) = rules.get("required") {
                for name in required.iter().filter_map(Value::as_str) {
                    if !members.contains_key(name) {
                        return Err(format!("{path}.{name}: is required"));
                    }
                }
            }
            let properties = rules.get("properties").and_then(Value::as_object);
            for (name, member) in members {
                let child = format!("{path}.{name}");
                match properties.and_then(|p| p.get(name)) {
                    Some(sub) => self.check(sub, member, &child, level + 1)?,
                    None => {
                        if let Some(additional) = rules.get("additionalProperties") {
                            self.check(additional, member, &child, level + 1)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ── narrowing and audiences ──────────────────────────────────────────────

fn string_set(value: &Value) -> Option<Vec<&str>> {
    value
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).collect())
}

/// Whether `granted` covers `requested` (one entry each): the same type
/// and the same fields with the same values, except that the common array
/// fields may name a non-empty subset of what was granted.
pub fn entry_covers(granted: &Value, requested: &Value) -> bool {
    let (Some(granted), Some(requested)) = (granted.as_object(), requested.as_object()) else {
        return false;
    };
    if granted.len() != requested.len() || granted.keys().any(|k| !requested.contains_key(k)) {
        return false;
    }
    granted.iter().all(|(name, value)| {
        let asked = &requested[name];
        if COMMON_ARRAY_FIELDS.contains(&name.as_str()) {
            match (string_set(value), string_set(asked)) {
                (Some(have), Some(want)) => {
                    !want.is_empty() && want.iter().all(|item| have.contains(item))
                }
                _ => false,
            }
        } else {
            value == asked
        }
    })
}

/// §6.2: whether every requested entry is covered by some granted one.
pub fn covers(granted: &[Value], requested: &[Value]) -> bool {
    requested
        .iter()
        .all(|asked| granted.iter().any(|have| entry_covers(have, asked)))
}

/// §9.1: the entries a token for `audiences` should carry — those without
/// `locations`, and those whose `locations` name one of `audiences`.
pub fn for_audience(entries: &[Value], audiences: &[String]) -> Vec<Value> {
    entries
        .iter()
        .filter(|entry| match entry.get("locations").and_then(string_set) {
            None => true,
            Some(locations) => locations
                .iter()
                .any(|location| audiences.iter().any(|aud| aud == location)),
        })
        .cloned()
        .collect()
}

/// The value at JSON Pointer `pointer` (RFC 6901) in `entry`, as text for
/// a page: strings as is, other scalars as JSON, containers as compact
/// JSON.
pub fn display_value(entry: &Value, pointer: &str) -> Option<String> {
    match entry.pointer(pointer)? {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// Every scalar of `entry` except `type`, flattened to `(path, text)` —
/// what a page shows for a type without a display definition.
pub fn flatten(entry: &Value) -> Vec<(String, String)> {
    fn walk(prefix: &str, value: &Value, out: &mut Vec<(String, String)>) {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    walk(&path, member, out);
                }
            }
            Value::Array(items) if items.iter().all(|i| !i.is_object() && !i.is_array()) => {
                let text: Vec<String> = items
                    .iter()
                    .map(|item| match item {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect();
                out.push((prefix.to_string(), text.join(", ")));
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(&format!("{prefix}[{i}]"), item, out);
                }
            }
            Value::String(text) => out.push((prefix.to_string(), text.clone())),
            Value::Null => {}
            other => out.push((prefix.to_string(), other.to_string())),
        }
    }
    let mut out = Vec::new();
    if let Some(members) = entry.as_object() {
        let rest: Map<String, Value> = members
            .iter()
            .filter(|(name, _)| name.as_str() != "type")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        walk("", &Value::Object(rest), &mut out);
    }
    out
}

/// The agent-approval example type the documentation uses
/// (`docs/human-approval.md`): a payment an agent asks a person to
/// approve.
pub fn example_payment_type() -> DetailsType {
    DetailsType {
        type_name: "https://hekatekey.dev/rar/payment-initiation".into(),
        name: Some("Payment".into()),
        description: Some("A single payment an agent may make on your behalf".into()),
        schema: serde_json::json!({
            "type": "object",
            "required": ["instructedAmount", "creditorName"],
            "properties": {
                "instructedAmount": {
                    "type": "object",
                    "required": ["currency", "amount"],
                    "additionalProperties": false,
                    "properties": {
                        "currency": {"type": "string", "minLength": 3, "maxLength": 3},
                        "amount": {"type": "string", "minLength": 1, "maxLength": 20}
                    }
                },
                "creditorName": {"type": "string", "minLength": 1, "maxLength": 140},
                "creditorAccount": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {"iban": {"type": "string", "maxLength": 34}}
                },
                "remittanceInformation": {"type": "string", "maxLength": 140}
            }
        }),
        locations: Vec::new(),
        display: DetailsDisplay {
            title: Some(
                "Pay {{ instructedAmount.currency }} {{ instructedAmount.amount }} to {{ creditorName }}"
                    .into(),
            ),
            fields: vec![
                DisplayField {
                    label: "Account".into(),
                    pointer: "/creditorAccount/iban".into(),
                },
                DisplayField {
                    label: "Reference".into(),
                    pointer: "/remittanceInformation".into(),
                },
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn registry() -> Registry {
        Registry::new(vec![example_payment_type()])
    }

    fn payment() -> Value {
        json!({
            "type": "https://hekatekey.dev/rar/payment-initiation",
            "actions": ["initiate", "status"],
            "instructedAmount": {"currency": "BRL", "amount": "500.00"},
            "creditorName": "Supplier Y",
        })
    }

    // req: rfc9396-2-a
    #[test]
    fn entries_without_a_type_or_with_ill_typed_common_fields_are_refused() {
        assert!(parse("{}").is_err(), "not an array");
        assert!(parse("[]").is_err(), "empty");
        assert!(parse("[1]").is_err(), "not an object");
        let missing = parse(r#"[{"actions": ["read"]}]"#).unwrap_err();
        assert!(missing.description().contains("has no type"), "{missing}");
        assert!(parse(r#"[{"type": ""}]"#).is_err());
        assert!(parse(r#"[{"type": 7}]"#).is_err());
        assert!(parse(r#"[{"type": "x", "actions": "read"}]"#).is_err());
        assert!(parse(r#"[{"type": "x", "locations": [1]}]"#).is_err());
        assert!(parse(r#"[{"type": "x", "identifier": 1}]"#).is_err());
        assert!(parse(&"[".repeat(20_000)).is_err(), "size bound");
        let many = Value::from(vec![json!({"type": "x"}); MAX_ENTRIES + 1]);
        assert!(parse_value(&many).is_err());
    }

    // req: rfc9396-2-b
    #[test]
    fn several_entries_of_one_type_are_accepted() {
        let mut second = payment();
        second["creditorName"] = json!("Supplier Z");
        let entries = parse_value(&json!([payment(), second])).unwrap();
        registry().validate(&entries, None).unwrap();
    }

    // req: rfc9396-5-a, rfc9396-5-b, rfc9396-12-a
    #[test]
    fn unknown_types_unknown_fields_and_bad_values_are_invalid() {
        let registry = registry();
        let check = |entry: Value| {
            let entries = parse_value(&json!([entry])).unwrap();
            registry.validate(&entries, None)
        };
        let unknown = check(json!({"type": "https://other.example/x"})).unwrap_err();
        assert!(unknown.description().contains("not supported"));
        let mut extra = payment();
        extra["surprise"] = json!(true);
        assert!(check(extra)
            .unwrap_err()
            .description()
            .contains(".surprise: unknown field"));
        let mut wrong = payment();
        wrong["instructedAmount"]["amount"] = json!(500);
        assert!(check(wrong).unwrap_err().description().contains("amount"));
        let mut missing = payment();
        missing.as_object_mut().unwrap().remove("creditorName");
        assert!(check(missing)
            .unwrap_err()
            .description()
            .contains("required"));
        let mut long = payment();
        long["creditorName"] = json!("x".repeat(141));
        assert!(check(long).is_err());
        let mut nested = payment();
        nested["instructedAmount"]["fee"] = json!("1");
        assert!(check(nested).is_err(), "additionalProperties: false");
        // Injection-looking content is data, never markup: it validates as
        // a string and descriptions are ASCII-only.
        let mut markup = payment();
        markup["creditorName"] = json!("<script>alert(1)</script>\u{202e}");
        check(markup).unwrap();
        let described = DetailsError::new("bad \"quote\" \u{202e}");
        assert!(!described.description().contains('"'));
        assert!(described.description().is_ascii());
        // Only the client's registered types.
        let entries = parse_value(&json!([payment()])).unwrap();
        assert!(registry
            .validate(&entries, Some(&["urn:other".to_string()]))
            .is_err());
        registry
            .validate(
                &entries,
                Some(&["https://hekatekey.dev/rar/payment-initiation".to_string()]),
            )
            .unwrap();
    }

    #[test]
    fn schemas_with_unsupported_keywords_are_refused() {
        check_schema(&example_payment_type().schema).unwrap();
        assert!(check_schema(&json!({"type": "object", "pattern": "x"})).is_err());
        assert!(check_schema(&json!({"$ref": "#/defs/x"})).is_err());
        assert!(check_schema(&json!({"type": "thing"})).is_err());
        assert!(check_schema(&json!({"properties": {"a": {"format": "email"}}})).is_err());
        assert!(check_schema(&json!({"minLength": -1})).is_err());
        let mut bad = example_payment_type();
        bad.schema = json!({"type": "string"});
        assert!(!bad.problems().is_empty());
        assert!(example_payment_type().problems().is_empty());
    }

    #[test]
    fn the_schema_subset_behaves_like_json_schema() {
        let v = SchemaValidator;
        let schema = json!({
            "type": "object",
            "properties": {
                "n": {"type": "integer", "minimum": 1, "exclusiveMaximum": 10},
                "tags": {"type": "array", "items": {"enum": ["a", "b"]}, "uniqueItems": true, "maxItems": 2},
                "k": {"const": "fixed"},
                "maybe": {"type": ["string", "null"]}
            }
        });
        v.check(
            &schema,
            &json!({"n": 3, "tags": ["a"], "k": "fixed", "maybe": null}),
            "",
            0,
        )
        .unwrap();
        assert!(v.check(&schema, &json!({"n": 10}), "", 0).is_err());
        assert!(v.check(&schema, &json!({"n": 0}), "", 0).is_err());
        assert!(v.check(&schema, &json!({"n": 1.5}), "", 0).is_err());
        assert!(v
            .check(&schema, &json!({"tags": ["a", "a"]}), "", 0)
            .is_err());
        assert!(v.check(&schema, &json!({"tags": ["c"]}), "", 0).is_err());
        assert!(v.check(&schema, &json!({"k": "other"}), "", 0).is_err());
        assert!(v.check(&schema, &json!({"maybe": 1}), "", 0).is_err());
    }

    // req: rfc9396-7.1-a
    #[test]
    fn narrowing_keeps_every_constraint_and_enrichment_adds_locations() {
        let granted = vec![payment()];
        assert!(covers(&granted, &granted));
        let mut fewer_actions = payment();
        fewer_actions["actions"] = json!(["status"]);
        assert!(covers(&granted, &[fewer_actions]));
        let mut more_actions = payment();
        more_actions["actions"] = json!(["initiate", "status", "cancel"]);
        assert!(!covers(&granted, &[more_actions]));
        let mut no_amount = payment();
        no_amount
            .as_object_mut()
            .unwrap()
            .remove("instructedAmount");
        assert!(!covers(&granted, &[no_amount]), "dropping a field widens");
        let mut bigger = payment();
        bigger["instructedAmount"]["amount"] = json!("5000.00");
        assert!(!covers(&granted, &[bigger]));
        let mut none = payment();
        none["actions"] = json!([]);
        assert!(!covers(&granted, &[none]));

        let mut kind = example_payment_type();
        kind.locations = vec!["https://pay.example.com".into()];
        let registry = Registry::new(vec![kind]);
        let enriched = registry.enrich(&granted);
        assert_eq!(enriched[0]["locations"], json!(["https://pay.example.com"]));
        let mut own = payment();
        own["locations"] = json!(["https://mine.example"]);
        assert_eq!(
            registry.enrich(&[own.clone()])[0]["locations"],
            json!(["https://mine.example"])
        );
        assert_eq!(
            for_audience(&enriched, &["https://other.example".into()]),
            Vec::<Value>::new()
        );
        assert_eq!(
            for_audience(&enriched, &["https://pay.example.com".into()]).len(),
            1
        );
        assert_eq!(for_audience(&granted, &["x".into()]).len(), 1);
    }

    #[test]
    fn layered_registries_replace_by_type_and_entries_display() {
        let mut replaced = example_payment_type();
        replaced.name = Some("Pagamento".into());
        let other = DetailsType {
            type_name: "urn:x".into(),
            name: None,
            description: None,
            schema: json!({"type": "object"}),
            locations: Vec::new(),
            display: DetailsDisplay::default(),
        };
        let layered = Registry::layered(&[example_payment_type(), other], &[replaced]);
        assert_eq!(layered.types().len(), 2);
        assert_eq!(
            layered
                .get("https://hekatekey.dev/rar/payment-initiation")
                .unwrap()
                .name
                .as_deref(),
            Some("Pagamento")
        );
        let entry = payment();
        assert_eq!(
            display_value(&entry, "/instructedAmount/amount").as_deref(),
            Some("500.00")
        );
        assert_eq!(display_value(&entry, "/nope"), None);
        let flat = flatten(&entry);
        assert!(flat.contains(&("creditorName".into(), "Supplier Y".into())));
        assert!(flat.contains(&("actions".into(), "initiate, status".into())));
        assert!(flat.contains(&("instructedAmount.currency".into(), "BRL".into())));
        assert!(!flat.iter().any(|(k, _)| k == "type"));
    }
}
