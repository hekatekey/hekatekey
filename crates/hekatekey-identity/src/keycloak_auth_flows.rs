//! Pure validation and normalization of imported Keycloak `authenticationFlows`,
//! `authenticatorConfig`, and realm flow bindings (`browserFlow`,
//! `registrationFlow`, `directGrantFlow`, `resetCredentialsFlow`,
//! `clientAuthenticationFlow`, `dockerAuthenticationFlow`,
//! `firstBrokerLoginFlow`).
//!
//! Shared between `POST /admin/realms` (`keycloak_contents`) and CLI
//! `hekatekey import-keycloak` (`keycloak_import`) so both paths enforce the
//! exact same structural and security invariants as the Admin REST API.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::mtls::X509UserAuthConfig;

pub const FIELD: &str = "authenticationFlows";
pub const CONFIG_FIELD: &str = "authenticatorConfig";

const REQUIREMENTS: [&str; 4] = ["REQUIRED", "ALTERNATIVE", "CONDITIONAL", "DISABLED"];
const FLOW_TYPES: [&str; 4] = ["basic-flow", "form-flow", "client-flow", "generic"];

pub const FLOW_BINDING_DEFAULTS: [(&str, &str); 7] = [
    ("browserFlow", "browser"),
    ("registrationFlow", "registration"),
    ("directGrantFlow", "direct grant"),
    ("resetCredentialsFlow", "reset credentials"),
    ("clientAuthenticationFlow", "clients"),
    ("dockerAuthenticationFlow", "docker auth"),
    ("firstBrokerLoginFlow", "first broker login"),
];

const BUILT_IN_TOP_LEVEL: [&str; 7] = [
    "browser",
    "registration",
    "direct grant",
    "reset credentials",
    "clients",
    "docker auth",
    "first broker login",
];

const MAX_FLOWS: usize = 64;
const MAX_EXECUTIONS_PER_FLOW: usize = 64;
const MAX_CONFIGS: usize = 256;
const MAX_CONFIG_ENTRIES: usize = 64;
const MAX_CONFIG_KEY_LEN: usize = 256;
const MAX_CONFIG_VAL_LEN: usize = 4096;
const MAX_ALIAS_LEN: usize = 255;
const MAX_DESC_LEN: usize = 1024;
const MAX_FLOW_DEPTH: usize = 8;

pub const COMBINED_X509_PASSWORD_ERR: &str =
    "Combining REQUIRED X.509 authentication with REQUIRED password or passkey authentication, or placing X.509/password/passkey in a CONDITIONAL subflow with X.509, is not supported";
pub const INVALID_FLOW_GRAPH_ERR: &str =
    "Authentication flow contains a missing, cyclic, or excessively nested active subflow";

/// Normalized custom flows, referenced authenticator configs, and flow bindings
/// ready to persist on the realm document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportedFlows {
    pub flows: Vec<Value>,
    pub configs: Vec<Value>,
    pub bindings: BTreeMap<String, String>,
}

impl ImportedFlows {
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty() && self.configs.is_empty() && self.bindings.is_empty()
    }

    /// Merge these normalized flows, configs, and flow bindings into a realm
    /// document object.
    pub fn apply_to_document(&self, document: &mut Value) {
        let Some(obj) = document.as_object_mut() else {
            return;
        };
        if !self.flows.is_empty() {
            obj.insert(FIELD.into(), Value::Array(self.flows.clone()));
        }
        if !self.configs.is_empty() {
            obj.insert(CONFIG_FIELD.into(), Value::Array(self.configs.clone()));
        }
        for (binding, alias) in &self.bindings {
            obj.insert(binding.clone(), Value::String(alias.clone()));
        }
    }
}

fn flow_uuid(realm: &str, alias: &str) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("hekatekey:imported-flow:{realm}:{alias}").as_bytes(),
    )
}

fn exec_uuid(realm: &str, alias: &str, provider: &str, index: usize) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("hekatekey:imported-execution:{realm}:{alias}:{provider}:{index}").as_bytes(),
    )
}

fn config_uuid(realm: &str, alias: &str) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("hekatekey:imported-auth-config:{realm}:{alias}").as_bytes(),
    )
}

fn check_text(
    body: &Map<String, Value>,
    name: &str,
    required: bool,
    max_len: usize,
) -> Result<String, String> {
    match body.get(name) {
        Some(Value::String(value)) if !required || !value.trim().is_empty() => {
            let trimmed = value.trim();
            if trimmed.len() > max_len {
                return Err(format!("{name}: at most {max_len} characters"));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(format!("{name}: control characters are not allowed"));
            }
            Ok(trimmed.to_string())
        }
        None | Some(Value::Null) if !required => Ok(String::new()),
        _ => Err(format!("{name}: a non-empty string")),
    }
}

fn validate_config_entry(
    body: &Map<String, Value>,
) -> Result<(String, Map<String, Value>), String> {
    let alias = check_text(body, "alias", true, MAX_ALIAS_LEN)?;
    let mut cleaned = Map::new();
    if let Some(raw_config) = body.get("config").filter(|v| !v.is_null()) {
        let Some(map) = raw_config.as_object() else {
            return Err("config: an object of string key/values".to_string());
        };
        if map.len() > MAX_CONFIG_ENTRIES {
            return Err(format!("config: at most {MAX_CONFIG_ENTRIES} entries"));
        }
        for (k, v) in map {
            let key = k.trim();
            if key.is_empty() || key.len() > MAX_CONFIG_KEY_LEN {
                return Err(format!("config key must be 1..={MAX_CONFIG_KEY_LEN} bytes"));
            }
            if key.chars().any(char::is_control) {
                return Err("config key must not contain control characters".to_string());
            }
            let val = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                _ => return Err(format!("config.{key}: must be a string value")),
            };
            if val.len() > MAX_CONFIG_VAL_LEN {
                return Err(format!("config.{key}: at most {MAX_CONFIG_VAL_LEN} bytes"));
            }
            cleaned.insert(key.to_string(), Value::String(val));
        }
    }
    Ok((alias, cleaned))
}

pub fn sort_executions_by_priority(executions: &mut Vec<Value>) {
    let mut indexed: Vec<(i64, usize, Value)> = executions
        .drain(..)
        .enumerate()
        .map(|(i, exec)| {
            let prio = exec
                .get("priority")
                .and_then(Value::as_i64)
                .unwrap_or((i as i64 + 1) * 10);
            (prio, i, exec)
        })
        .collect();
    indexed.sort_by_key(|(prio, i, _)| (*prio, *i));
    *executions = indexed.into_iter().map(|(_, _, exec)| exec).collect();
}

pub fn config_id_of(execution: &Value) -> Option<&str> {
    execution
        .get("authenticatorConfig")
        .or_else(|| execution.get("authenticationConfig"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowAuthSummary {
    pub has_active_x509: bool,
    pub has_active_password: bool,
    pub has_active_passkey: bool,
    pub has_active_direct_grant_otp: bool,
    pub requires_x509: bool,
    pub requires_password: bool,
    pub requires_passkey: bool,
    pub allows_x509_alone: bool,
    pub allows_password_without_x509: bool,
    pub allows_passkey_without_x509: bool,
    pub has_conditional_password_or_passkey: bool,
    pub has_combined_required: bool,
    pub has_invalid_subflow: bool,
    /// `Some(config_id)` for the first reachable X.509 execution along an
    /// `allows_x509_alone` branch (`Some(None)` if it uses default config).
    pub x509_config_id: Option<Option<String>>,
}

impl FlowAuthSummary {
    /// Whether this flow or subflow contains any active primary or direct-grant
    /// authentication factor (X.509, password, passwordless passkey, or
    /// direct-grant OTP). Browser second-factor MFA (`auth-otp-form`,
    /// `webauthn-authenticator`) is intentionally excluded so browser X.509 +
    /// TOTP/WebAuthn 2FA remains supported.
    pub fn has_active_primary_factor(&self) -> bool {
        self.has_active_x509
            || self.has_active_password
            || self.has_active_passkey
            || self.has_active_direct_grant_otp
    }
}

fn is_password_provider_for_x509(provider: &str, x509_provider: &str) -> bool {
    if x509_provider == "direct-grant-auth-x509-username" {
        provider == "direct-grant-validate-password"
    } else {
        matches!(
            provider,
            "auth-username-password-form" | "auth-password-form"
        )
    }
}

fn is_passkey_provider_for_x509(provider: &str, x509_provider: &str) -> bool {
    x509_provider != "direct-grant-auth-x509-username"
        && provider == "webauthn-authenticator-passwordless"
}

fn is_direct_grant_otp_provider_for_x509(provider: &str, x509_provider: &str) -> bool {
    x509_provider == "direct-grant-auth-x509-username" && provider == "direct-grant-validate-otp"
}

pub fn summarize_x509_flow_rec(
    flows: &[Value],
    current_flow: &Value,
    x509_provider: &str,
    depth: usize,
    visiting: &mut HashSet<String>,
) -> FlowAuthSummary {
    if depth > MAX_FLOW_DEPTH {
        return FlowAuthSummary {
            has_invalid_subflow: true,
            ..FlowAuthSummary::default()
        };
    }
    let Some(flow_id) = current_flow.get("id").and_then(Value::as_str) else {
        return FlowAuthSummary {
            has_invalid_subflow: true,
            ..FlowAuthSummary::default()
        };
    };
    if !visiting.insert(flow_id.to_string()) {
        return FlowAuthSummary {
            has_invalid_subflow: true,
            ..FlowAuthSummary::default()
        };
    }

    let mut execs = current_flow
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    sort_executions_by_priority(&mut execs);

    let mut required_children = Vec::new();
    let mut alternative_children = Vec::new();
    let mut conditional_children = Vec::new();

    for exec in execs {
        let req = exec
            .get("requirement")
            .and_then(Value::as_str)
            .unwrap_or("DISABLED");
        if req == "DISABLED" {
            continue;
        }
        let is_subflow = exec
            .get("authenticatorFlow")
            .or_else(|| exec.get("authenticationFlow"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || exec.get("flowId").and_then(Value::as_str).is_some();

        let child = if is_subflow {
            let sub = exec
                .get("flowId")
                .and_then(Value::as_str)
                .and_then(|sub_id| {
                    flows
                        .iter()
                        .find(|f| f.get("id").and_then(Value::as_str) == Some(sub_id))
                });
            match sub {
                Some(sub) => {
                    summarize_x509_flow_rec(flows, sub, x509_provider, depth + 1, visiting)
                }
                None => FlowAuthSummary {
                    has_invalid_subflow: true,
                    ..FlowAuthSummary::default()
                },
            }
        } else {
            let Some(provider) = exec
                .get("providerId")
                .or_else(|| exec.get("authenticator"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let is_x509 = provider == x509_provider;
            let is_pwd = is_password_provider_for_x509(provider, x509_provider);
            let is_passkey = is_passkey_provider_for_x509(provider, x509_provider);
            let is_dg_otp = is_direct_grant_otp_provider_for_x509(provider, x509_provider);
            FlowAuthSummary {
                has_active_x509: is_x509,
                has_active_password: is_pwd,
                has_active_passkey: is_passkey,
                has_active_direct_grant_otp: is_dg_otp,
                requires_x509: is_x509,
                requires_password: is_pwd,
                requires_passkey: is_passkey,
                allows_x509_alone: is_x509,
                allows_password_without_x509: is_pwd,
                allows_passkey_without_x509: is_passkey,
                has_conditional_password_or_passkey: false,
                has_combined_required: false,
                has_invalid_subflow: false,
                x509_config_id: is_x509.then(|| config_id_of(&exec).map(str::to_string)),
            }
        };

        match req {
            "REQUIRED" => required_children.push(child),
            "ALTERNATIVE" => alternative_children.push(child),
            "CONDITIONAL" => conditional_children.push(child),
            _ => {}
        }
    }

    visiting.remove(flow_id);

    let all_children = required_children
        .iter()
        .chain(alternative_children.iter())
        .chain(conditional_children.iter());
    let child_combined = all_children.clone().any(|c| c.has_combined_required);
    let has_invalid_subflow = all_children.clone().any(|c| c.has_invalid_subflow);

    // Follow Keycloak's DefaultAuthenticationFlow semantics: when a flow or
    // subflow contains any REQUIRED execution/subflow, ALTERNATIVE siblings at
    // that exact level are ignored and cannot satisfy the flow on their own.
    let has_required = !required_children.is_empty();
    let effective_primary = if has_required {
        &required_children
    } else {
        &alternative_children
    };

    let cond_has_x509 = conditional_children.iter().any(|c| c.has_active_x509);
    let cond_has_pwd_or_pk = conditional_children.iter().any(|c| {
        c.has_active_password
            || c.has_active_passkey
            || c.has_active_direct_grant_otp
            || c.has_conditional_password_or_passkey
    });
    let has_conditional_password_or_passkey = cond_has_pwd_or_pk
        || effective_primary
            .iter()
            .any(|c| c.has_conditional_password_or_passkey);

    let has_active_x509 = effective_primary.iter().any(|c| c.has_active_x509) || cond_has_x509;
    let has_active_password = effective_primary.iter().any(|c| c.has_active_password)
        || conditional_children.iter().any(|c| c.has_active_password);
    let has_active_passkey = effective_primary.iter().any(|c| c.has_active_passkey)
        || conditional_children.iter().any(|c| c.has_active_passkey);
    let has_active_direct_grant_otp = effective_primary
        .iter()
        .any(|c| c.has_active_direct_grant_otp)
        || conditional_children
            .iter()
            .any(|c| c.has_active_direct_grant_otp);

    let (req_x509, req_pwd, req_passkey) = if has_required {
        (
            required_children.iter().any(|c| c.requires_x509),
            required_children.iter().any(|c| c.requires_password),
            required_children.iter().any(|c| c.requires_passkey),
        )
    } else if !alternative_children.is_empty() {
        (
            alternative_children.iter().all(|c| c.requires_x509),
            alternative_children.iter().all(|c| c.requires_password),
            alternative_children.iter().all(|c| c.requires_passkey),
        )
    } else {
        (false, false, false)
    };

    // Any REQUIRED level that combines an X.509 branch with a second primary or
    // direct-grant factor branch (even if that branch offers ALTERNATIVEs like
    // [password, passkey] or [password, direct-grant-validate-otp]) cannot be
    // enforced safely by single-factor X.509 handlers and must fail closed.
    let required_factor_children = effective_primary
        .iter()
        .filter(|c| c.has_active_primary_factor())
        .count();
    let any_required_has_x509 = effective_primary.iter().any(|c| c.has_active_x509);
    let required_multi_factor_with_x509 =
        has_required && required_factor_children >= 2 && any_required_has_x509;

    let has_combined_required = child_combined
        || (req_x509 && (req_pwd || req_passkey))
        || required_multi_factor_with_x509
        || cond_has_x509
        || (has_active_x509 && has_conditional_password_or_passkey);

    let (allows_x509_alone, allows_password_without_x509, allows_passkey_without_x509) =
        if has_combined_required || has_invalid_subflow {
            (false, false, false)
        } else if has_required {
            (
                !req_pwd && !req_passkey && required_children.iter().any(|c| c.allows_x509_alone),
                !req_x509
                    && !req_passkey
                    && required_children
                        .iter()
                        .any(|c| c.allows_password_without_x509),
                !req_x509
                    && !req_pwd
                    && required_children
                        .iter()
                        .any(|c| c.allows_passkey_without_x509),
            )
        } else {
            (
                alternative_children.iter().any(|c| c.allows_x509_alone),
                alternative_children
                    .iter()
                    .any(|c| c.allows_password_without_x509),
                alternative_children
                    .iter()
                    .any(|c| c.allows_passkey_without_x509),
            )
        };

    let x509_config_id = if allows_x509_alone {
        effective_primary
            .iter()
            .filter(|c| c.allows_x509_alone)
            .find_map(|c| c.x509_config_id.clone())
    } else {
        None
    };

    FlowAuthSummary {
        has_active_x509,
        has_active_password,
        has_active_passkey,
        has_active_direct_grant_otp,
        requires_x509: req_x509,
        requires_password: req_pwd,
        requires_passkey: req_passkey,
        allows_x509_alone,
        allows_password_without_x509,
        allows_passkey_without_x509,
        has_conditional_password_or_passkey,
        has_combined_required,
        has_invalid_subflow,
        x509_config_id,
    }
}

pub fn summarize_x509_flow(
    flows: &[Value],
    root_alias: &str,
    x509_provider: &str,
) -> Option<FlowAuthSummary> {
    let root = flows
        .iter()
        .find(|f| f.get("alias").and_then(Value::as_str) == Some(root_alias))?;
    let mut visiting = HashSet::new();
    Some(summarize_x509_flow_rec(
        flows,
        root,
        x509_provider,
        0,
        &mut visiting,
    ))
}

pub fn validate_x509_flow_combination(
    flows: &[Value],
    root_alias: &str,
    x509_provider: &str,
) -> Result<(), String> {
    if let Some(summary) = summarize_x509_flow(flows, root_alias, x509_provider) {
        if summary.has_invalid_subflow {
            return Err(INVALID_FLOW_GRAPH_ERR.to_string());
        }
        if summary.has_combined_required {
            return Err(COMBINED_X509_PASSWORD_ERR.to_string());
        }
    }
    Ok(())
}

pub fn validate_all_x509_flow_combinations(flows: &[Value]) -> Result<(), String> {
    for flow in flows {
        for x509_provider in [
            "auth-x509-client-username-form",
            "direct-grant-auth-x509-username",
        ] {
            let mut visiting = HashSet::new();
            let summary = summarize_x509_flow_rec(flows, flow, x509_provider, 0, &mut visiting);
            if summary.has_invalid_subflow {
                return Err(INVALID_FLOW_GRAPH_ERR.to_string());
            }
            if summary.has_combined_required {
                return Err(COMBINED_X509_PASSWORD_ERR.to_string());
            }
        }
    }
    Ok(())
}

fn validate_flow_graph_rec(
    flows: &[Value],
    current_flow: &Value,
    depth: usize,
    visited: &mut HashSet<String>,
) -> Result<(), &'static str> {
    if depth > MAX_FLOW_DEPTH {
        return Err(INVALID_FLOW_GRAPH_ERR);
    }
    let Some(flow_id) = current_flow.get("id").and_then(Value::as_str) else {
        return Err(INVALID_FLOW_GRAPH_ERR);
    };
    if !visited.insert(flow_id.to_string()) {
        return Err(INVALID_FLOW_GRAPH_ERR);
    }
    if let Some(execs) = current_flow
        .get("authenticationExecutions")
        .and_then(Value::as_array)
    {
        for exec in execs {
            let is_subflow = exec
                .get("authenticatorFlow")
                .or_else(|| exec.get("authenticationFlow"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || exec.get("flowId").and_then(Value::as_str).is_some();
            if !is_subflow {
                continue;
            }
            let Some(sub_id) = exec.get("flowId").and_then(Value::as_str) else {
                return Err(INVALID_FLOW_GRAPH_ERR);
            };
            let Some(sub_flow) = flows
                .iter()
                .find(|f| f.get("id").and_then(Value::as_str) == Some(sub_id))
            else {
                return Err(INVALID_FLOW_GRAPH_ERR);
            };
            validate_flow_graph_rec(flows, sub_flow, depth + 1, visited)?;
        }
    }
    visited.remove(flow_id);
    Ok(())
}

fn validate_x509_flow(
    flows: &[Value],
    root_flow: &Value,
    x509_provider: &str,
) -> Result<(), &'static str> {
    let mut visited = HashSet::new();
    let summary = summarize_x509_flow_rec(flows, root_flow, x509_provider, 0, &mut visited);
    if summary.has_invalid_subflow {
        return Err(INVALID_FLOW_GRAPH_ERR);
    }
    if summary.has_combined_required {
        return Err(COMBINED_X509_PASSWORD_ERR);
    }
    Ok(())
}

/// Validate and normalize `authenticationFlows`, `authenticatorConfig`, and
/// the 7 realm flow bindings from `body`.
///
/// `is_stock_flow(alias, flow)` returns `true` when `flow` is identical to
/// Keycloak's stock built-in flow of that alias (in which case it is omitted
/// from custom overrides and left to the server's built-in definition).
/// `is_stock_config(alias, config)` does the same for stock authenticator
/// configs.
pub fn plan_imported_flows(
    realm: &str,
    body: &Map<String, Value>,
    is_stock_flow: impl Fn(&str, &Value) -> bool,
    is_stock_config: impl Fn(&str, &Value) -> bool,
) -> Result<ImportedFlows, Vec<String>> {
    let mut errors = Vec::new();

    // 1. Parse authenticatorConfig entries.
    let mut config_by_alias: HashMap<String, (String, Map<String, Value>)> = HashMap::new();
    let mut config_by_orig_id: HashMap<String, String> = HashMap::new();
    let mut all_configs: Vec<(String, String, Map<String, Value>)> = Vec::new();

    if let Some(raw_configs) = body.get(CONFIG_FIELD).filter(|v| !v.is_null()) {
        let Some(arr) = raw_configs.as_array() else {
            return Err(vec![format!("{CONFIG_FIELD}: must be a list of objects")]);
        };
        if arr.len() > MAX_CONFIGS {
            return Err(vec![format!(
                "{CONFIG_FIELD}: at most {MAX_CONFIGS} authenticator configs per realm"
            )]);
        }
        for item in arr {
            let Some(obj) = item.as_object() else {
                errors.push(format!("{CONFIG_FIELD}: every entry must be an object"));
                continue;
            };
            let (alias, cleaned_map) = match validate_config_entry(obj) {
                Ok(parsed) => parsed,
                Err(why) => {
                    errors.push(format!("{CONFIG_FIELD}: {why}"));
                    continue;
                }
            };
            if is_stock_config(&alias, item) {
                continue;
            }
            if config_by_alias.contains_key(&alias) {
                errors.push(format!(
                    "{CONFIG_FIELD} {alias}: duplicate authenticator config alias"
                ));
                continue;
            }
            let assigned_id = config_uuid(realm, &alias).to_string();
            if let Some(orig_id) = obj
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                config_by_orig_id.insert(orig_id.to_string(), assigned_id.clone());
            }
            config_by_alias.insert(alias.clone(), (assigned_id.clone(), cleaned_map.clone()));
            all_configs.push((assigned_id, alias, cleaned_map));
        }
    }

    // 2. Parse custom authenticationFlows.
    let mut raw_custom_flows: Vec<(String, String, bool, Map<String, Value>)> = Vec::new();
    let mut custom_flow_id_by_alias: HashMap<String, String> = HashMap::new();
    let mut custom_flow_id_by_orig_id: HashMap<String, String> = HashMap::new();
    let mut custom_top_level_aliases: HashSet<String> = HashSet::new();
    let mut stock_flow_aliases: HashSet<String> = HashSet::new();

    if let Some(raw_flows) = body.get(FIELD).filter(|v| !v.is_null()) {
        let Some(arr) = raw_flows.as_array() else {
            return Err(vec![format!("{FIELD}: must be a list of objects")]);
        };
        if arr.len() > MAX_FLOWS {
            return Err(vec![format!(
                "{FIELD}: at most {MAX_FLOWS} authentication flows per realm"
            )]);
        }
        for item in arr {
            let Some(obj) = item.as_object() else {
                errors.push(format!("{FIELD}: every entry must be an object"));
                continue;
            };
            let alias = match check_text(obj, "alias", true, MAX_ALIAS_LEN) {
                Ok(a) => a,
                Err(why) => {
                    errors.push(format!("{FIELD}: {why}"));
                    continue;
                }
            };
            if is_stock_flow(&alias, item) {
                stock_flow_aliases.insert(alias);
                continue;
            }
            let top_level = obj.get("topLevel").and_then(Value::as_bool).unwrap_or(true);
            let built_in = obj.get("builtIn").and_then(Value::as_bool).unwrap_or(false);
            if built_in || (top_level && BUILT_IN_TOP_LEVEL.contains(&alias.as_str())) {
                errors.push(format!(
                    "{FIELD} {alias}: built-in authentication flow cannot be modified directly"
                ));
                continue;
            }
            if let Err(why) = check_text(obj, "description", false, MAX_DESC_LEN) {
                errors.push(format!("{FIELD} {alias}: {why}"));
                continue;
            }
            let provider_id = match check_text(obj, "providerId", false, MAX_ALIAS_LEN) {
                Ok(p) => p,
                Err(why) => {
                    errors.push(format!("{FIELD} {alias}: {why}"));
                    continue;
                }
            };
            if !provider_id.is_empty() && !FLOW_TYPES.contains(&provider_id.as_str()) {
                errors.push(format!(
                    "{FIELD} {alias}: providerId must be basic-flow, form-flow, client-flow or generic"
                ));
                continue;
            }
            if custom_flow_id_by_alias.contains_key(&alias) {
                errors.push(format!("{FIELD} {alias}: duplicate flow alias"));
                continue;
            }
            let assigned_id = flow_uuid(realm, &alias).to_string();
            if let Some(orig_id) = obj
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                custom_flow_id_by_orig_id.insert(orig_id.to_string(), assigned_id.clone());
            }
            custom_flow_id_by_alias.insert(alias.clone(), assigned_id.clone());
            if top_level {
                custom_top_level_aliases.insert(alias.clone());
            }
            raw_custom_flows.push((assigned_id, alias, top_level, obj.clone()));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    // 3. Normalize executions, resolve `flowAlias -> flowId`, and resolve
    //    `authenticatorConfig` alias -> config UUID (validating X.509 configs).
    let mut normalized_flows: Vec<Value> = Vec::with_capacity(raw_custom_flows.len());
    let mut referenced_config_ids: HashSet<String> = HashSet::new();

    for (assigned_id, alias, top_level, obj) in raw_custom_flows {
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let provider_id = obj
            .get("providerId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("basic-flow");

        let raw_execs = match obj.get("authenticationExecutions") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(list)) => {
                if list.len() > MAX_EXECUTIONS_PER_FLOW {
                    errors.push(format!(
                        "{FIELD} {alias}: at most {MAX_EXECUTIONS_PER_FLOW} executions per flow"
                    ));
                    continue;
                }
                list.clone()
            }
            Some(_) => {
                errors.push(format!(
                    "{FIELD} {alias}: authenticationExecutions must be an array"
                ));
                continue;
            }
        };

        let mut normalized_execs = Vec::with_capacity(raw_execs.len());
        for (idx, exec_val) in raw_execs.iter().enumerate() {
            let Some(exec_obj) = exec_val.as_object() else {
                errors.push(format!(
                    "{FIELD} {alias}: authenticationExecutions must be objects"
                ));
                continue;
            };
            let Some(requirement) = exec_obj
                .get("requirement")
                .and_then(Value::as_str)
                .filter(|r| REQUIREMENTS.contains(r))
            else {
                errors.push(format!(
                    "{FIELD} {alias}: execution requirement must be REQUIRED, ALTERNATIVE, CONDITIONAL or DISABLED"
                ));
                continue;
            };
            let is_subflow = exec_obj
                .get("authenticatorFlow")
                .or_else(|| exec_obj.get("authenticationFlow"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || exec_obj.get("flowAlias").and_then(Value::as_str).is_some()
                || exec_obj.get("flowId").and_then(Value::as_str).is_some();

            let priority = exec_obj
                .get("priority")
                .and_then(Value::as_i64)
                .unwrap_or((idx as i64 + 1) * 10);

            if is_subflow {
                let target_alias = exec_obj
                    .get("flowAlias")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let target_id = exec_obj
                    .get("flowId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let resolved_flow_id = if let Some(fa) = target_alias {
                    if custom_top_level_aliases.contains(fa) || BUILT_IN_TOP_LEVEL.contains(&fa) {
                        errors.push(format!(
                            "{FIELD} {alias}: subflow `{fa}` cannot reference a top-level flow"
                        ));
                        continue;
                    }
                    custom_flow_id_by_alias.get(fa).cloned()
                } else if let Some(fid) = target_id {
                    custom_flow_id_by_orig_id.get(fid).cloned().or_else(|| {
                        custom_flow_id_by_alias
                            .values()
                            .find(|v| v.as_str() == fid)
                            .cloned()
                    })
                } else {
                    None
                };
                let Some(resolved_flow_id) = resolved_flow_id else {
                    errors.push(format!(
                        "{FIELD} {alias}: subflow execution references an unknown flow"
                    ));
                    continue;
                };
                let eid = exec_uuid(realm, &alias, &resolved_flow_id, idx).to_string();
                let mut out = json!({
                    "id": eid,
                    "authenticatorFlow": true,
                    "authenticationFlow": true,
                    "flowId": resolved_flow_id,
                    "requirement": requirement,
                    "priority": priority,
                });
                if let Some(fa) = target_alias {
                    out["flowAlias"] = json!(fa);
                }
                normalized_execs.push(out);
            } else {
                let Some(provider) = exec_obj
                    .get("providerId")
                    .or_else(|| exec_obj.get("authenticator"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|p| {
                        !p.is_empty()
                            && p.len() <= MAX_ALIAS_LEN
                            && !p.chars().any(char::is_control)
                    })
                else {
                    errors.push(format!(
                        "{FIELD} {alias}: providerId or authenticator is required for every execution"
                    ));
                    continue;
                };
                let eid = exec_uuid(realm, &alias, provider, idx).to_string();
                let mut out = json!({
                    "id": eid,
                    "authenticator": provider,
                    "providerId": provider,
                    "authenticatorFlow": false,
                    "requirement": requirement,
                    "priority": priority,
                });
                let cfg_ref = exec_obj
                    .get("authenticatorConfig")
                    .or_else(|| exec_obj.get("authenticationConfig"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(cfg_ref) = cfg_ref {
                    let resolved = config_by_alias
                        .get(cfg_ref)
                        .map(|(cid, map)| (cid.clone(), map))
                        .or_else(|| {
                            config_by_orig_id.get(cfg_ref).and_then(|cid| {
                                all_configs
                                    .iter()
                                    .find(|(id, _, _)| id == cid)
                                    .map(|(id, _, map)| (id.clone(), map))
                            })
                        });
                    let Some((cid, cfg_map)) = resolved else {
                        errors.push(format!(
                            "{FIELD} {alias}: execution references unknown authenticatorConfig `{cfg_ref}`"
                        ));
                        continue;
                    };
                    if matches!(
                        provider,
                        "auth-x509-client-username-form" | "direct-grant-auth-x509-username"
                    ) {
                        if let Err(why) = X509UserAuthConfig::from_map(cfg_map) {
                            errors.push(format!(
                                "{FIELD} {alias}: invalid X.509 authenticator config: {why}"
                            ));
                            continue;
                        }
                    }
                    referenced_config_ids.insert(cid.clone());
                    out["authenticatorConfig"] = json!(cid);
                    out["authenticationConfig"] = json!(cid);
                }
                normalized_execs.push(out);
            }
        }

        normalized_flows.push(json!({
            "id": assigned_id,
            "alias": alias,
            "description": description,
            "providerId": provider_id,
            "topLevel": top_level,
            "builtIn": false,
            "authenticationExecutions": normalized_execs,
        }));
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    // 4. Validate graph acyclicity/depth AND X.509 combinations for every
    //    imported custom flow.
    for flow in &normalized_flows {
        let alias = flow
            .get("alias")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut visited = HashSet::new();
        if let Err(why) = validate_flow_graph_rec(&normalized_flows, flow, 0, &mut visited) {
            errors.push(format!("{FIELD} {alias}: {why}"));
            continue;
        }
        for x509_provider in [
            "auth-x509-client-username-form",
            "direct-grant-auth-x509-username",
        ] {
            if let Err(why) = validate_x509_flow(&normalized_flows, flow, x509_provider) {
                errors.push(format!("{FIELD} {alias}: {why}"));
            }
        }
    }

    // 5. Validate realm flow bindings.
    let mut bindings = BTreeMap::new();
    for (binding, default_alias) in FLOW_BINDING_DEFAULTS {
        let Some(raw) = body.get(binding).filter(|v| !v.is_null()) else {
            continue;
        };
        let Some(wanted) = raw.as_str().map(str::trim).filter(|s| {
            !s.is_empty() && s.len() <= MAX_ALIAS_LEN && !s.chars().any(char::is_control)
        }) else {
            errors.push(format!("{binding}: a non-empty string"));
            continue;
        };
        let exists = wanted == default_alias
            || BUILT_IN_TOP_LEVEL.contains(&wanted)
            || custom_top_level_aliases.contains(wanted)
            || stock_flow_aliases.contains(wanted);
        if !exists {
            errors.push(format!(
                "{binding}: referenced authentication flow does not exist"
            ));
            continue;
        }
        if wanted != default_alias {
            bindings.insert(binding.to_string(), wanted.to_string());
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let configs = all_configs
        .into_iter()
        .filter(|(cid, _, _)| referenced_config_ids.contains(cid))
        .map(|(cid, alias, map)| {
            json!({
                "id": cid,
                "alias": alias,
                "config": Value::Object(map),
            })
        })
        .collect();

    Ok(ImportedFlows {
        flows: normalized_flows,
        configs,
        bindings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_custom_flow_with_subflow_and_x509_config_and_binding() {
        let body: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "my-browser",
            "authenticatorConfig": [
                {
                    "alias": "x509-cfg",
                    "config": {
                        "x509-cert-auth.mapping-source-selection": "Match SubjectDN",
                        "x509-cert-auth.regular-expression": "CN=([^,]+)",
                        "x509-cert-auth.mapper-selection": "Username or Email"
                    }
                }
            ],
            "authenticationFlows": [
                {
                    "alias": "my-browser",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        {
                            "authenticator": "auth-x509-client-username-form",
                            "authenticatorConfig": "x509-cfg",
                            "requirement": "ALTERNATIVE",
                            "priority": 10
                        },
                        {
                            "authenticatorFlow": true,
                            "flowAlias": "my-forms",
                            "requirement": "ALTERNATIVE",
                            "priority": 20
                        }
                    ]
                },
                {
                    "alias": "my-forms",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        {
                            "authenticator": "auth-username-password-form",
                            "requirement": "REQUIRED",
                            "priority": 10
                        }
                    ]
                }
            ]
        }))
        .unwrap();

        let imported = plan_imported_flows("acme", &body, |_, _| false, |_, _| false).unwrap();
        assert_eq!(imported.flows.len(), 2);
        assert_eq!(imported.configs.len(), 1);
        assert_eq!(
            imported.bindings.get("browserFlow").map(String::as_str),
            Some("my-browser")
        );
        let sub_id = imported.flows[1]["id"].as_str().unwrap();
        assert_eq!(
            imported.flows[0]["authenticationExecutions"][1]["flowId"].as_str(),
            Some(sub_id)
        );
        let cfg_id = imported.configs[0]["id"].as_str().unwrap();
        assert_eq!(
            imported.flows[0]["authenticationExecutions"][0]["authenticationConfig"].as_str(),
            Some(cfg_id)
        );
    }

    #[test]
    fn refuses_combined_required_x509_and_password() {
        let body: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "bad-x509",
            "authenticationFlows": [
                {
                    "alias": "bad-x509",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        {
                            "authenticator": "auth-x509-client-username-form",
                            "requirement": "REQUIRED",
                            "priority": 10
                        },
                        {
                            "authenticator": "auth-username-password-form",
                            "requirement": "REQUIRED",
                            "priority": 20
                        }
                    ]
                }
            ]
        }))
        .unwrap();

        let errs = plan_imported_flows("acme", &body, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("Combining REQUIRED X.509")),
            "{errs:?}"
        );
    }

    #[test]
    fn refuses_required_x509_with_required_passkey_and_conditional_x509() {
        let passkey_body: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "x509-plus-passkey",
            "authenticationFlows": [{
                "alias": "x509-plus-passkey",
                "providerId": "basic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                    { "authenticator": "webauthn-authenticator-passwordless", "requirement": "REQUIRED", "priority": 20 }
                ]
            }]
        }))
        .unwrap();
        let errs =
            plan_imported_flows("acme", &passkey_body, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("Combining REQUIRED X.509")),
            "{errs:?}"
        );

        let cond_body: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "cond-x509",
            "authenticationFlows": [{
                "alias": "cond-x509",
                "providerId": "basic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "authenticator": "auth-x509-client-username-form", "requirement": "CONDITIONAL", "priority": 10 }
                ]
            }]
        }))
        .unwrap();
        let cond_errs =
            plan_imported_flows("acme", &cond_body, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            cond_errs
                .iter()
                .any(|e| e.contains("Combining REQUIRED X.509")),
            "{cond_errs:?}"
        );
    }

    #[test]
    fn refuses_required_multi_factor_subflow_combinations_with_x509_and_allows_browser_2fa() {
        // Case 1: X.509 REQUIRED + subflow REQUIRED [password ALTERNATIVE, passkey ALTERNATIVE]
        let case1: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "x509-and-alt-factors",
            "authenticationFlows": [
                {
                    "alias": "x509-and-alt-factors",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "authenticatorFlow": true, "flowAlias": "pwd-or-passkey", "requirement": "REQUIRED", "priority": 20 }
                    ]
                },
                {
                    "alias": "pwd-or-passkey",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        { "authenticator": "auth-username-password-form", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "authenticator": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                    ]
                }
            ]
        }))
        .unwrap();
        let errs1 = plan_imported_flows("acme", &case1, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            errs1.iter().any(|e| e.contains("Combining REQUIRED X.509")),
            "case1 should be rejected: {errs1:?}"
        );

        // Case 2: Direct grant X.509 REQUIRED + subflow REQUIRED [password ALTERNATIVE, direct-grant-validate-otp ALTERNATIVE]
        let case2: Map<String, Value> = serde_json::from_value(json!({
            "directGrantFlow": "dg-x509-and-alt",
            "authenticationFlows": [
                {
                    "alias": "dg-x509-and-alt",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "direct-grant-auth-x509-username", "requirement": "REQUIRED", "priority": 10 },
                        { "authenticatorFlow": true, "flowAlias": "dg-pwd-or-otp", "requirement": "REQUIRED", "priority": 20 }
                    ]
                },
                {
                    "alias": "dg-pwd-or-otp",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        { "authenticator": "direct-grant-validate-password", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "authenticator": "direct-grant-validate-otp", "requirement": "ALTERNATIVE", "priority": 20 }
                    ]
                }
            ]
        }))
        .unwrap();
        let errs2 = plan_imported_flows("acme", &case2, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            errs2.iter().any(|e| e.contains("Combining REQUIRED X.509")),
            "case2 should be rejected: {errs2:?}"
        );

        // Case 3: password REQUIRED + subflow REQUIRED [X.509 ALTERNATIVE, passkey ALTERNATIVE]
        let case3: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "pwd-and-x509-alt",
            "authenticationFlows": [
                {
                    "alias": "pwd-and-x509-alt",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 },
                        { "authenticatorFlow": true, "flowAlias": "x509-or-passkey", "requirement": "REQUIRED", "priority": 20 }
                    ]
                },
                {
                    "alias": "x509-or-passkey",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        { "authenticator": "auth-x509-client-username-form", "requirement": "ALTERNATIVE", "priority": 10 },
                        { "authenticator": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                    ]
                }
            ]
        }))
        .unwrap();
        let errs3 = plan_imported_flows("acme", &case3, |_, _| false, |_, _| false).unwrap_err();
        assert!(
            errs3.iter().any(|e| e.contains("Combining REQUIRED X.509")),
            "case3 should be rejected: {errs3:?}"
        );

        // Valid browser 2FA: X.509 REQUIRED + auth-otp-form REQUIRED + webauthn-authenticator REQUIRED MUST still succeed.
        let valid_2fa: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "x509-browser-2fa",
            "authenticationFlows": [{
                "alias": "x509-browser-2fa",
                "providerId": "basic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                    { "authenticator": "auth-otp-form", "requirement": "REQUIRED", "priority": 20 },
                    { "authenticator": "webauthn-authenticator", "requirement": "REQUIRED", "priority": 30 }
                ]
            }]
        }))
        .unwrap();
        plan_imported_flows("acme", &valid_2fa, |_, _| false, |_, _| false)
            .expect("browser X.509 + TOTP/WebAuthn 2FA must remain allowed");
    }

    #[test]
    fn refuses_cyclic_subflow_and_unknown_binding() {
        let body: Map<String, Value> = serde_json::from_value(json!({
            "browserFlow": "missing-flow",
            "authenticationFlows": [
                {
                    "alias": "cycle-a",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        {
                            "authenticatorFlow": true,
                            "flowAlias": "cycle-b",
                            "requirement": "REQUIRED"
                        }
                    ]
                },
                {
                    "alias": "cycle-b",
                    "providerId": "basic-flow",
                    "topLevel": false,
                    "authenticationExecutions": [
                        {
                            "authenticatorFlow": true,
                            "flowAlias": "cycle-a",
                            "requirement": "REQUIRED"
                        }
                    ]
                }
            ]
        }))
        .unwrap();

        let errs = plan_imported_flows("acme", &body, |_, _| false, |_, _| false).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("cyclic")), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("browserFlow")), "{errs:?}");
    }
}
