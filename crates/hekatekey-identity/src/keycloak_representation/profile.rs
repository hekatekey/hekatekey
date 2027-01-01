//! The configuration of a realm's user profile (Keycloak's `UPConfig`) and
//! attribute validator evaluation for Admin API user updates.

use std::collections::BTreeMap;

use regex::RegexBuilder;
use serde_json::{Map, Value};

use super::Refusal;

/// Maximum raw byte length of a declarative `pattern` validator regex.
const MAX_PATTERN_LEN: usize = 2048;

/// Maximum compiled NFA size for a declarative `pattern` validator (ReDoS guard).
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// Maximum lazy DFA cache size for a declarative `pattern` validator (ReDoS guard).
const PATTERN_DFA_SIZE_LIMIT: usize = 64 * 1024;

/// Root user fields mirrored into User Profile evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootUserFields {
    pub username: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
}

/// A Keycloak-compatible User Profile validation failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileValidationError {
    pub field: String,
    pub message_key: String,
    pub description: String,
    pub params: Vec<String>,
}

impl ProfileValidationError {
    fn new(
        field: &str,
        message_key: impl Into<String>,
        description: impl Into<String>,
        params: Vec<String>,
    ) -> Self {
        Self {
            field: field.to_string(),
            message_key: message_key.into(),
            description: description.into(),
            params,
        }
    }
}

/// The attributes it declares.
pub fn attributes(config: &Value) -> &[Value] {
    config
        .get("attributes")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// What `DeclarativeUserProfileProvider` refuses: a configuration without
/// attributes, an attribute without a name or named twice, and one
/// without `username` or `email`.
pub fn check(config: &Value) -> Result<(), Refusal> {
    if !config.is_object() {
        return Err(Refusal::invalid("the body must be a JSON object"));
    }
    let mut names = Vec::new();
    for attribute in attributes(config) {
        let Some(name) = attribute.get("name").and_then(Value::as_str) else {
            return Err(Refusal::invalid("Attribute name is missing"));
        };
        if names.contains(&name) {
            return Err(Refusal::invalid(format!(
                "Duplicit attribute configuration with name '{name}'"
            )));
        }
        if let Some(validations) = attribute.get("validations").and_then(Value::as_object) {
            if let Some(pat_cfg) = validations.get("pattern").and_then(Value::as_object) {
                if let Some(raw) = pat_cfg.get("pattern").and_then(Value::as_str) {
                    compile_pattern(raw).map_err(|why| {
                        Refusal::invalid(format!(
                            "Invalid pattern validator for attribute '{name}': {why}"
                        ))
                    })?;
                }
            }
        }
        names.push(name);
    }
    for required in ["username", "email"] {
        if !names.contains(&required) {
            return Err(Refusal::invalid(format!(
                "The attribute '{required}' can not be removed"
            )));
        }
    }
    Ok(())
}

fn compile_pattern(raw: &str) -> Result<regex::Regex, String> {
    if raw.len() > MAX_PATTERN_LEN {
        return Err(format!(
            "pattern exceeds maximum length of {MAX_PATTERN_LEN} bytes"
        ));
    }
    RegexBuilder::new(&format!(r"\A(?:{raw})\z"))
        .size_limit(PATTERN_SIZE_LIMIT)
        .dfa_size_limit(PATTERN_DFA_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid regex: {e}"))
}

fn parse_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

fn parse_usize(value: &Value) -> Option<usize> {
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

fn parse_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
        .filter(|n| n.is_finite())
}

fn parse_bool(value: &Value) -> bool {
    value
        .as_bool()
        .or_else(|| value.as_str().map(|s| s.eq_ignore_ascii_case("true")))
        .unwrap_or(false)
}

fn admin_can_edit(attribute: &Value) -> bool {
    let Some(edit) = attribute
        .pointer("/permissions/edit")
        .and_then(Value::as_array)
    else {
        // Omitted edit permissions default to admin-editable.
        return true;
    };
    edit.iter().any(|role| role.as_str() == Some("admin"))
}

fn admin_required(attribute: &Value) -> bool {
    let Some(req) = attribute.get("required") else {
        return false;
    };
    if req.is_null() {
        return false;
    }
    let Some(obj) = req.as_object() else {
        return req.as_bool().unwrap_or(false);
    };
    match obj.get("roles").and_then(Value::as_array) {
        None => true,
        Some(roles) if roles.is_empty() => true,
        Some(roles) => roles.iter().any(|r| r.as_str() == Some("admin")),
    }
}

fn extract_values(
    name: &str,
    root: &RootUserFields,
    custom: Option<&Map<String, Value>>,
) -> Vec<String> {
    match name {
        "username" => root.username.iter().cloned().collect(),
        "email" => root.email.iter().cloned().collect(),
        "firstName" => root.first_name.iter().cloned().collect(),
        "lastName" => root.last_name.iter().cloned().collect(),
        other => match custom.and_then(|map| map.get(other)) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        },
    }
}

/// Validate a `PUT /admin/realms/{realm}/users/{id}` update against a realm's
/// stored declarative User Profile configuration (`UPConfig`).
pub fn validate_admin_update(
    config: &Value,
    before_root: &RootUserFields,
    after_root: &RootUserFields,
    before_custom: Option<&Map<String, Value>>,
    after_custom: Option<&Map<String, Value>>,
) -> Result<(), ProfileValidationError> {
    for attr in attributes(config) {
        let Some(name) = attr.get("name").and_then(Value::as_str) else {
            continue;
        };
        let before_vals = extract_values(name, before_root, before_custom);
        let after_vals = extract_values(name, after_root, after_custom);
        let editable = admin_can_edit(attr);

        // 1. Admin editability: refuse modifying read-only attributes.
        if !editable && before_vals != after_vals {
            return Err(ProfileValidationError::new(
                name,
                "error-user-attribute-read-only",
                format!("attribute '{name}' is read-only for administrators"),
                vec![name.to_string()],
            ));
        }

        // Non-empty values for presence/validator checks.
        let non_empty: Vec<&str> = after_vals
            .iter()
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .collect();

        // 2. Required for admin (only enforced when admin can edit it).
        if editable && admin_required(attr) && non_empty.is_empty() {
            return Err(ProfileValidationError::new(
                name,
                "error-user-attribute-required",
                format!("attribute '{name}' is required"),
                vec![name.to_string()],
            ));
        }

        // 3. Multivalued constraint on custom attributes.
        let multivalued = attr.get("multivalued").is_some_and(parse_bool);
        if !multivalued && non_empty.len() > 1 {
            return Err(ProfileValidationError::new(
                name,
                "error-invalid-multivalued-size",
                format!("attribute '{name}' accepts at most one value"),
                vec![name.to_string(), "1".to_string()],
            ));
        }

        // 4. Configured validators on every non-empty value (skip read-only unchanged values).
        if !editable && before_vals == after_vals {
            continue;
        }
        let Some(validations) = attr.get("validations").and_then(Value::as_object) else {
            continue;
        };
        // Sort validator names deterministically for consistent error reporting,
        // compiling any regex validator once per attribute rather than per value.
        let sorted: BTreeMap<&str, &Value> =
            validations.iter().map(|(k, v)| (k.as_str(), v)).collect();
        for (validator, cfg) in &sorted {
            if *validator == "pattern" {
                let map = cfg.as_object();
                let Some(raw_pattern) = map.and_then(|m| m.get("pattern")).and_then(Value::as_str)
                else {
                    continue;
                };
                let regex = compile_pattern(raw_pattern).map_err(|why| {
                    ProfileValidationError::new(
                        name,
                        "error-pattern-no-match",
                        format!("attribute '{name}' validator pattern is invalid: {why}"),
                        vec![name.to_string()],
                    )
                })?;
                let key = map
                    .and_then(|m| m.get("error-message"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("error-pattern-no-match");
                for value in &non_empty {
                    if !regex.is_match(value) {
                        return Err(ProfileValidationError::new(
                            name,
                            key,
                            format!("attribute '{name}' does not match required pattern"),
                            vec![name.to_string()],
                        ));
                    }
                }
                continue;
            }
            for value in &non_empty {
                run_validator(name, value, validator, cfg)?;
            }
        }
    }
    Ok(())
}

fn run_validator(
    field: &str,
    value: &str,
    validator: &str,
    cfg: &Value,
) -> Result<(), ProfileValidationError> {
    let map = cfg.as_object();
    match validator {
        "length" => {
            let trim_disabled = map
                .and_then(|m| m.get("trim-disabled"))
                .is_some_and(parse_bool);
            let measured = if trim_disabled { value } else { value.trim() };
            let len = measured.chars().count();
            let min = map.and_then(|m| m.get("min")).and_then(parse_usize);
            let max = map.and_then(|m| m.get("max")).and_then(parse_usize);
            if let Some(min) = min {
                if len < min {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-invalid-length-too-short",
                        format!("attribute '{field}' must be at least {min} characters"),
                        vec![field.to_string(), min.to_string()],
                    ));
                }
            }
            if let Some(max) = max {
                if len > max {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-invalid-length-too-long",
                        format!("attribute '{field}' must be at most {max} characters"),
                        vec![field.to_string(), max.to_string()],
                    ));
                }
            }
        }
        "options" => {
            let Some(allowed) = map.and_then(|m| m.get("options")).and_then(Value::as_array) else {
                return Ok(());
            };
            let ok = allowed.iter().any(|opt| opt.as_str() == Some(value));
            if !ok {
                return Err(ProfileValidationError::new(
                    field,
                    "error-invalid-options",
                    format!("attribute '{field}' is not one of the allowed options"),
                    vec![field.to_string()],
                ));
            }
        }
        "integer" => {
            let parsed = value.trim().parse::<i64>().map_err(|_| {
                ProfileValidationError::new(
                    field,
                    "error-invalid-number",
                    format!("attribute '{field}' must be an integer"),
                    vec![field.to_string()],
                )
            })?;
            if let Some(min) = map.and_then(|m| m.get("min")).and_then(parse_i64) {
                if parsed < min {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-number-out-of-range-too-small",
                        format!("attribute '{field}' must be at least {min}"),
                        vec![field.to_string(), min.to_string()],
                    ));
                }
            }
            if let Some(max) = map.and_then(|m| m.get("max")).and_then(parse_i64) {
                if parsed > max {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-number-out-of-range-too-big",
                        format!("attribute '{field}' must be at most {max}"),
                        vec![field.to_string(), max.to_string()],
                    ));
                }
            }
        }
        "double" => {
            let parsed = value
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or_else(|| {
                    ProfileValidationError::new(
                        field,
                        "error-invalid-number",
                        format!("attribute '{field}' must be a valid number"),
                        vec![field.to_string()],
                    )
                })?;
            if let Some(min) = map.and_then(|m| m.get("min")).and_then(parse_f64) {
                if parsed < min {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-number-out-of-range-too-small",
                        format!("attribute '{field}' must be at least {min}"),
                        vec![field.to_string(), min.to_string()],
                    ));
                }
            }
            if let Some(max) = map.and_then(|m| m.get("max")).and_then(parse_f64) {
                if parsed > max {
                    return Err(ProfileValidationError::new(
                        field,
                        "error-number-out-of-range-too-big",
                        format!("attribute '{field}' must be at most {max}"),
                        vec![field.to_string(), max.to_string()],
                    ));
                }
            }
        }
        "email" => {
            let trimmed = value.trim();
            let max_local = map
                .and_then(|m| m.get("max-local-length"))
                .and_then(parse_usize)
                .unwrap_or(64);
            let local_ok = trimmed.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && local.chars().count() <= max_local
                    && !domain.is_empty()
                    && domain.contains('.')
            });
            if !local_ok || super::user::email(trimmed).is_err() {
                return Err(ProfileValidationError::new(
                    field,
                    "error-invalid-email",
                    format!("attribute '{field}' must be a valid email address"),
                    vec![field.to_string()],
                ));
            }
        }
        "uri" => {
            let trimmed = value.trim();
            let parsed = url::Url::parse(trimmed).map_err(|_| {
                ProfileValidationError::new(
                    field,
                    "error-invalid-uri",
                    format!("attribute '{field}' must be a valid URI"),
                    vec![field.to_string()],
                )
            })?;
            let scheme = parsed.scheme();
            let allowed_scheme = match map.and_then(|m| m.get("schemes")).and_then(Value::as_array)
            {
                Some(list) if !list.is_empty() => list
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|s| s.eq_ignore_ascii_case(scheme)),
                _ => matches!(scheme, "http" | "https"),
            };
            if !allowed_scheme || parsed.host_str().is_none() {
                return Err(ProfileValidationError::new(
                    field,
                    "error-invalid-uri",
                    format!("attribute '{field}' must be a valid http(s) URI"),
                    vec![field.to_string()],
                ));
            }
        }
        "username-prohibited-characters"
            if value
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '\\' | '"' | '\'')) =>
        {
            return Err(ProfileValidationError::new(
                field,
                "error-username-invalid-character",
                format!("attribute '{field}' contains prohibited characters"),
                vec![field.to_string()],
            ));
        }
        "person-name-prohibited-characters"
            if value.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '<' | '>' | '{' | '}' | '[' | ']' | '^' | '|' | '~' | '`' | '\\'
                    )
            }) =>
        {
            return Err(ProfileValidationError::new(
                field,
                "error-person-name-invalid-character",
                format!("attribute '{field}' contains prohibited characters"),
                vec![field.to_string()],
            ));
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_config() -> Value {
        json!({
            "attributes": [
                { "name": "username", "permissions": { "edit": ["admin", "user"] } },
                { "name": "email", "permissions": { "edit": ["admin", "user"] }, "validations": { "email": {} } },
                {
                    "name": "department",
                    "required": { "roles": ["admin"] },
                    "permissions": { "edit": ["admin"] },
                    "validations": {
                        "options": { "options": ["eng", "ops", "sec"] }
                    }
                },
                {
                    "name": "badge",
                    "permissions": { "edit": ["admin"] },
                    "validations": {
                        "length": { "min": 4, "max": 8 },
                        "pattern": { "pattern": "^[A-Z]{2}-[0-9]{2,5}$", "error-message": "invalid-badge" }
                    }
                },
                {
                    "name": "level",
                    "permissions": { "edit": ["admin"] },
                    "validations": { "integer": { "min": 1, "max": 10 } }
                },
                {
                    "name": "score",
                    "permissions": { "edit": ["admin"] },
                    "validations": { "double": { "min": 0.0, "max": 100.0 } }
                },
                {
                    "name": "homepage",
                    "permissions": { "edit": ["admin"] },
                    "validations": { "uri": {} }
                },
                {
                    "name": "contactEmail",
                    "permissions": { "edit": ["admin"] },
                    "validations": { "email": {} }
                },
                {
                    "name": "lockedId",
                    "permissions": { "view": ["admin"], "edit": ["user"] }
                }
            ]
        })
    }

    #[test]
    fn validates_all_supported_user_profile_validators_and_permissions() {
        let cfg = sample_config();
        assert!(check(&cfg).is_ok());
        let root = RootUserFields {
            username: Some("alice".into()),
            email: Some("alice@example.com".into()),
            first_name: Some("Alice".into()),
            last_name: Some("Smith".into()),
        };
        let before = json!({ "department": ["eng"], "lockedId": ["L1"] });
        let ok = json!({
            "department": ["sec"],
            "badge": ["AB-123"],
            "level": ["5"],
            "score": ["98.5"],
            "homepage": ["https://alice.example.com/profile"],
            "contactEmail": ["alt@example.com"],
            "lockedId": ["L1"]
        });
        assert!(
            validate_admin_update(&cfg, &root, &root, before.as_object(), ok.as_object()).is_ok()
        );

        // Missing required admin attribute.
        let missing_req = json!({ "lockedId": ["L1"] });
        let err = validate_admin_update(
            &cfg,
            &root,
            &root,
            before.as_object(),
            missing_req.as_object(),
        )
        .unwrap_err();
        assert_eq!(err.field, "department");
        assert_eq!(err.message_key, "error-user-attribute-required");

        // Invalid option.
        let bad_opt = json!({ "department": ["finance"], "lockedId": ["L1"] });
        let err =
            validate_admin_update(&cfg, &root, &root, before.as_object(), bad_opt.as_object())
                .unwrap_err();
        assert_eq!(err.message_key, "error-invalid-options");

        // Length & pattern.
        let short_badge = json!({ "department": ["eng"], "badge": ["A1"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(
                &cfg,
                &root,
                &root,
                before.as_object(),
                short_badge.as_object()
            )
            .unwrap_err()
            .message_key,
            "error-invalid-length-too-short"
        );
        let bad_pattern = json!({ "department": ["eng"], "badge": ["ab-123"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(
                &cfg,
                &root,
                &root,
                before.as_object(),
                bad_pattern.as_object()
            )
            .unwrap_err()
            .message_key,
            "invalid-badge"
        );

        // Integer & double bounds.
        let bad_int = json!({ "department": ["eng"], "level": ["99"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(&cfg, &root, &root, before.as_object(), bad_int.as_object())
                .unwrap_err()
                .message_key,
            "error-number-out-of-range-too-big"
        );
        let bad_double = json!({ "department": ["eng"], "score": ["NaN"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(
                &cfg,
                &root,
                &root,
                before.as_object(),
                bad_double.as_object()
            )
            .unwrap_err()
            .message_key,
            "error-invalid-number"
        );

        // URI & email.
        let bad_uri = json!({ "department": ["eng"], "homepage": ["javascript:alert(1)"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(&cfg, &root, &root, before.as_object(), bad_uri.as_object())
                .unwrap_err()
                .message_key,
            "error-invalid-uri"
        );
        let bad_email =
            json!({ "department": ["eng"], "contactEmail": ["not-an-email"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(
                &cfg,
                &root,
                &root,
                before.as_object(),
                bad_email.as_object()
            )
            .unwrap_err()
            .message_key,
            "error-invalid-email"
        );

        // Read-only attribute modified by admin.
        let edited_ro = json!({ "department": ["eng"], "lockedId": ["L2"] });
        assert_eq!(
            validate_admin_update(
                &cfg,
                &root,
                &root,
                before.as_object(),
                edited_ro.as_object()
            )
            .unwrap_err()
            .message_key,
            "error-user-attribute-read-only"
        );

        // Multivalued refused when multivalued != true.
        let multi = json!({ "department": ["eng", "ops"], "lockedId": ["L1"] });
        assert_eq!(
            validate_admin_update(&cfg, &root, &root, before.as_object(), multi.as_object())
                .unwrap_err()
                .message_key,
            "error-invalid-multivalued-size"
        );
    }

    #[test]
    fn oversized_pattern_validator_is_rejected() {
        let huge = "a".repeat(MAX_PATTERN_LEN + 1);
        let cfg = json!({
            "attributes": [
                { "name": "username" },
                { "name": "email" },
                {
                    "name": "badge",
                    "permissions": { "edit": ["admin"] },
                    "validations": { "pattern": { "pattern": huge } }
                }
            ]
        });
        assert!(check(&cfg).is_err());
        let root = RootUserFields {
            username: Some("alice".into()),
            email: Some("alice@example.com".into()),
            ..Default::default()
        };
        let after = json!({ "badge": ["aaa"] });
        assert_eq!(
            validate_admin_update(&cfg, &root, &root, None, after.as_object())
                .unwrap_err()
                .message_key,
            "error-pattern-no-match"
        );
    }
}
