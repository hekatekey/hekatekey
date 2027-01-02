//! MCP tool definitions, registry, read-only enforcement, and dispatch.

mod catalog;
mod dispatch;
pub mod offline;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::client::AdminClient;
use crate::error::McpError;
use crate::security::{validate_path_segment, MAX_PAGE_SIZE};

/// MCP tool annotations (MCP 2025-03-26 specification).
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub const fn read_only() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    /// Credential-reading tool blocked in `--read-only` mode so read-only
    /// sessions cannot exfiltrate writable secrets.
    pub const fn sensitive_read() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    pub const fn mutating(idempotent: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }

    pub const fn destructive(idempotent: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }
}

/// Complete MCP tool descriptor returned by `tools/list`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

/// Registry of all Hekatekey MCP tools with optional `--read-only` enforcement.
#[derive(Debug, Clone)]
pub struct ToolRegistry {
    tools: Vec<ToolDefinition>,
    read_only: bool,
}

impl ToolRegistry {
    /// Create a registry with the full Hekatekey tool catalog.
    pub fn new(read_only: bool) -> Self {
        Self {
            tools: catalog::build_catalog(),
            read_only,
        }
    }

    /// Whether the server is running in strict read-only mode.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// List visible tools (hides mutating and destructive tools in read-only mode).
    pub fn list(&self) -> Vec<&ToolDefinition> {
        self.tools
            .iter()
            .filter(|tool| !self.read_only || tool.annotations.read_only_hint)
            .collect()
    }

    /// Find a tool by name (regardless of read-only visibility).
    pub fn find(&self, name: &str) -> Option<&ToolDefinition> {
        self.tools.iter().find(|tool| tool.name == name)
    }

    /// Validate access and execute a tool against the configured [`AdminClient`].
    pub async fn call(
        &self,
        client: &AdminClient,
        name: &str,
        arguments: Value,
    ) -> Result<Value, McpError> {
        let Some(tool) = self.find(name) else {
            return Err(McpError::UnknownTool(name.to_string()));
        };
        if self.read_only && !tool.annotations.read_only_hint {
            return Err(McpError::ReadOnlyViolation(name.to_string()));
        }
        let args = match arguments {
            Value::Null => Map::new(),
            Value::Object(map) => map,
            _ => {
                return Err(McpError::InvalidArgument {
                    field: "arguments".into(),
                    reason: "must be a JSON object".into(),
                });
            }
        };
        dispatch::execute(client, name, &args).await
    }
}

pub(crate) fn req_str<'a>(args: &'a Map<String, Value>, field: &str) -> Result<&'a str, McpError> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpError::InvalidArgument {
            field: field.into(),
            reason: "required non-empty string".into(),
        })
}

pub(crate) fn opt_str<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must be a string".into(),
        }),
    }
}

pub(crate) fn req_segment(args: &Map<String, Value>, field: &str) -> Result<String, McpError> {
    let raw = req_str(args, field)?;
    validate_path_segment(field, raw)
}

pub(crate) fn opt_segment(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Option<String>, McpError> {
    match opt_str(args, field)? {
        None => Ok(None),
        Some(raw) => Ok(Some(validate_path_segment(field, raw)?)),
    }
}

pub(crate) fn opt_bool(args: &Map<String, Value>, field: &str) -> Result<Option<bool>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must be a boolean".into(),
        }),
    }
}

pub(crate) fn opt_i64(args: &Map<String, Value>, field: &str) -> Result<Option<i64>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| McpError::InvalidArgument {
                field: field.into(),
                reason: "must be an integer".into(),
            }),
        Some(_) => Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must be an integer".into(),
        }),
    }
}

pub(crate) fn push_pagination(
    args: &Map<String, Value>,
    query: &mut Vec<(&'static str, String)>,
) -> Result<(), McpError> {
    if let Some(first) = opt_i64(args, "first")? {
        if first < 0 {
            return Err(McpError::InvalidArgument {
                field: "first".into(),
                reason: "must be 0 or greater".into(),
            });
        }
        query.push(("first", first.to_string()));
    }
    if let Some(max) = opt_i64(args, "max")? {
        if !(1..=MAX_PAGE_SIZE).contains(&max) {
            return Err(McpError::InvalidArgument {
                field: "max".into(),
                reason: format!("must be between 1 and {MAX_PAGE_SIZE}"),
            });
        }
        query.push(("max", max.to_string()));
    }
    Ok(())
}

pub(crate) fn opt_object<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(obj)) => Ok(Some(obj)),
        Some(_) => Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must be a JSON object".into(),
        }),
    }
}

pub(crate) fn opt_str_array(
    args: &Map<String, Value>,
    field: &str,
) -> Result<Vec<String>, McpError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().filter(|v| !v.is_empty()).ok_or_else(|| {
                    McpError::InvalidArgument {
                        field: field.into(),
                        reason: "must be an array of non-empty strings".into(),
                    }
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must be an array of non-empty strings".into(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn catalog_has_unique_names_and_strict_schemas() {
        let registry = ToolRegistry::new(false);
        let tools = registry.list();
        assert_eq!(tools.len(), 73, "expected 73 registered MCP tools");

        let mut names = HashSet::new();
        for tool in &tools {
            assert!(
                tool.name.starts_with("hekatekey_"),
                "tool `{}` should start with `hekatekey_`",
                tool.name
            );
            assert!(names.insert(tool.name), "duplicate tool `{}`", tool.name);
            assert!(
                !tool.description.trim().is_empty(),
                "empty description for `{}`",
                tool.name
            );
            assert_eq!(
                tool.input_schema.get("type").and_then(Value::as_str),
                Some("object"),
                "schema for `{}` must have type=object",
                tool.name
            );
            assert_eq!(
                tool.input_schema
                    .get("additionalProperties")
                    .and_then(Value::as_bool),
                Some(false),
                "schema for `{}` must set additionalProperties=false",
                tool.name
            );
            assert!(
                tool.input_schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some(),
                "schema for `{}` must declare properties",
                tool.name
            );
        }
    }

    #[test]
    fn read_only_mode_hides_all_mutating_and_destructive_tools() {
        let full = ToolRegistry::new(false);
        let ro = ToolRegistry::new(true);

        assert!(ro.list().len() < full.list().len());
        assert!(!ro.list().is_empty());
        for tool in ro.list() {
            assert!(
                tool.annotations.read_only_hint,
                "read-only catalog exposed mutating tool `{}`",
                tool.name
            );
            assert!(
                !tool.annotations.destructive_hint,
                "read-only catalog exposed destructive tool `{}`",
                tool.name
            );
        }
        assert!(ro.list().iter().any(|t| t.name == "hekatekey_health"));
        assert!(ro.list().iter().any(|t| t.name == "hekatekey_list_realms"));
        assert!(
            !ro.list()
                .iter()
                .any(|t| t.name == "hekatekey_get_client_secret"),
            "read-only catalog must hide hekatekey_get_client_secret"
        );
        for name in [
            "hekatekey_update_user",
            "hekatekey_update_realm",
            "hekatekey_update_client",
            "hekatekey_assign_user_realm_roles",
            "hekatekey_update_pqc_settings",
            "hekatekey_update_identity_provider",
        ] {
            let tool = full.find(name).expect("tool exists");
            assert!(
                tool.annotations.destructive_hint,
                "{name} must advertise destructiveHint=true"
            );
        }
        assert!(!ro.list().iter().any(|t| t.name == "hekatekey_create_realm"));
        assert!(!ro.list().iter().any(|t| t.name == "hekatekey_delete_user"));
        assert!(!ro
            .list()
            .iter()
            .any(|t| t.name == "hekatekey_update_pqc_settings"));

        // Verify read-only visibility for all newly unified tools.
        for ro_tool in [
            "hekatekey_inspect_token",
            "hekatekey_compute_jwk_thumbprint",
            "hekatekey_check_discovery",
            "hekatekey_list_agents",
            "hekatekey_whoami",
            "hekatekey_list_default_groups",
            "hekatekey_list_user_credentials",
        ] {
            assert!(
                ro.list().iter().any(|t| t.name == ro_tool),
                "read-only catalog must expose {ro_tool}"
            );
        }
        for mutating_tool in [
            "hekatekey_register_agent",
            "hekatekey_disable_agent",
            "hekatekey_add_default_group",
            "hekatekey_remove_default_group",
            "hekatekey_test_smtp_connection",
            "hekatekey_partial_import",
            "hekatekey_create_client_scope",
            "hekatekey_delete_client_scope",
            "hekatekey_delete_identity_provider",
            "hekatekey_rotate_client_secret",
            "hekatekey_remove_user_realm_roles",
            "hekatekey_remove_user_from_group",
            "hekatekey_delete_group",
            "hekatekey_delete_realm_role",
            "hekatekey_update_identity_provider",
            "hekatekey_create_idp_mapper",
            "hekatekey_delete_idp_mapper",
            "hekatekey_send_execute_actions_email",
            "hekatekey_delete_user_credential",
        ] {
            assert!(
                !ro.list().iter().any(|t| t.name == mutating_tool),
                "read-only catalog must hide {mutating_tool}"
            );
        }
    }
}
