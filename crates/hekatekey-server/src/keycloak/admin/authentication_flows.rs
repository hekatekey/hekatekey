//! Authentication flows, subflows, executions, priority ordering, and
//! authenticator configurations, persisted in the realm document.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{created, db, object, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const FIELD: &str = "authenticationFlows";
const CONFIG_FIELD: &str = "authenticatorConfig";
const REQUIREMENTS: [&str; 4] = ["REQUIRED", "ALTERNATIVE", "CONDITIONAL", "DISABLED"];
const FLOW_TYPES: [&str; 4] = ["basic-flow", "form-flow", "client-flow", "generic"];
const FLOW_BINDINGS: [&str; 7] = [
    "browserFlow",
    "registrationFlow",
    "directGrantFlow",
    "resetCredentialsFlow",
    "clientAuthenticationFlow",
    "dockerAuthenticationFlow",
    "firstBrokerLoginFlow",
];
const FLOW_BINDING_DEFAULTS: [(&str, &str); 7] = [
    ("browserFlow", "browser"),
    ("registrationFlow", "registration"),
    ("directGrantFlow", "direct grant"),
    ("resetCredentialsFlow", "reset credentials"),
    ("clientAuthenticationFlow", "clients"),
    ("dockerAuthenticationFlow", "docker auth"),
    ("firstBrokerLoginFlow", "first broker login"),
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

fn id(org_id: Uuid, alias: &str) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("hekatekey:flow:{org_id}:{alias}").as_bytes(),
    )
}

fn execution(org_id: Uuid, flow: &str, provider: &str, requirement: &str, priority: i64) -> Value {
    json!({
        "id": Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("hekatekey:execution:{org_id}:{flow}:{provider}").as_bytes(),
        ),
        "providerId": provider,
        "authenticator": provider,
        "requirement": requirement,
        "priority": priority,
        "authenticatorFlow": false,
        "authenticationFlow": false,
    })
}

fn built_in(org_id: Uuid, alias: &str, description: &str, executions: Vec<Value>) -> Value {
    json!({
        "id": id(org_id, alias),
        "alias": alias,
        "description": description,
        "providerId": "basic-flow",
        "topLevel": true,
        "builtIn": true,
        "authenticationExecutions": executions,
    })
}

fn built_ins(org_id: Uuid) -> Vec<Value> {
    vec![
        built_in(
            org_id,
            "browser",
            "browser based authentication",
            vec![
                execution(org_id, "browser", "auth-cookie", "ALTERNATIVE", 10),
                execution(
                    org_id,
                    "browser",
                    "auth-username-password-form",
                    "REQUIRED",
                    20,
                ),
                execution(org_id, "browser", "auth-otp-form", "ALTERNATIVE", 30),
                execution(
                    org_id,
                    "browser",
                    "webauthn-authenticator",
                    "ALTERNATIVE",
                    40,
                ),
                execution(
                    org_id,
                    "browser",
                    "webauthn-authenticator-passwordless",
                    "DISABLED",
                    50,
                ),
            ],
        ),
        built_in(
            org_id,
            "registration",
            "registration flow",
            vec![
                execution(
                    org_id,
                    "registration",
                    "registration-page-form",
                    "REQUIRED",
                    10,
                ),
                execution(
                    org_id,
                    "registration",
                    "registration-user-creation",
                    "REQUIRED",
                    20,
                ),
                execution(
                    org_id,
                    "registration",
                    "registration-password-action",
                    "REQUIRED",
                    30,
                ),
            ],
        ),
        built_in(
            org_id,
            "direct grant",
            "direct grant authentication",
            vec![
                execution(
                    org_id,
                    "direct grant",
                    "direct-grant-validate-username",
                    "REQUIRED",
                    10,
                ),
                execution(
                    org_id,
                    "direct grant",
                    "direct-grant-validate-password",
                    "REQUIRED",
                    20,
                ),
                execution(
                    org_id,
                    "direct grant",
                    "direct-grant-validate-otp",
                    "ALTERNATIVE",
                    30,
                ),
            ],
        ),
        built_in(
            org_id,
            "reset credentials",
            "reset credentials flow",
            vec![
                execution(
                    org_id,
                    "reset credentials",
                    "reset-credentials-choose-user",
                    "REQUIRED",
                    10,
                ),
                execution(
                    org_id,
                    "reset credentials",
                    "reset-credential-email",
                    "REQUIRED",
                    20,
                ),
                execution(
                    org_id,
                    "reset credentials",
                    "reset-password",
                    "REQUIRED",
                    30,
                ),
            ],
        ),
        built_in(
            org_id,
            "clients",
            "client authentication",
            vec![
                execution(org_id, "clients", "client-secret", "ALTERNATIVE", 10),
                execution(org_id, "clients", "client-jwt", "ALTERNATIVE", 20),
                execution(org_id, "clients", "client-secret-jwt", "ALTERNATIVE", 30),
                execution(org_id, "clients", "client-x509", "ALTERNATIVE", 40),
            ],
        ),
    ]
}

fn merged_flows(org_id: Uuid, document: &Value) -> Vec<Value> {
    let mut all = built_ins(org_id);
    if let Some(stored) = document.get(FIELD).and_then(Value::as_array) {
        for flow in stored {
            let alias = flow
                .get("alias")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let flow_id = flow.get("id").and_then(Value::as_str).unwrap_or_default();
            let is_top = flow
                .get("topLevel")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            match all.iter_mut().find(|known| {
                (is_top && known.get("alias").and_then(Value::as_str) == Some(alias))
                    || (!flow_id.is_empty()
                        && known.get("id").and_then(Value::as_str) == Some(flow_id))
            }) {
                Some(known) => *known = flow.clone(),
                None => all.push(flow.clone()),
            }
        }
    }
    all
}

fn stored_configs(document: &Value) -> Vec<Value> {
    document
        .get(CONFIG_FIELD)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

async fn load_state(state: &HekatekeyState, org_id: Uuid) -> KcResult<(Vec<Value>, Vec<Value>)> {
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(db("loading authentication flows"))?;
    Ok((merged_flows(org_id, &document), stored_configs(&document)))
}

fn flow<'a>(flows: &'a [Value], wanted: &str, by_alias: bool) -> KcResult<&'a Value> {
    flows
        .iter()
        .find(|flow| {
            if by_alias {
                flow.get("alias").and_then(Value::as_str) == Some(wanted)
            } else {
                flow.get("id").and_then(Value::as_str) == Some(wanted)
            }
        })
        .ok_or_else(|| KcError::not_found("Authentication flow not found"))
}

fn text(body: &Map<String, Value>, name: &str, required: bool, max_len: usize) -> KcResult<String> {
    match body.get(name) {
        Some(Value::String(value)) if !required || !value.trim().is_empty() => {
            let trimmed = value.trim();
            if trimmed.len() > max_len {
                return Err(KcError::bad_request(format!(
                    "{name}: at most {max_len} characters"
                )));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(KcError::bad_request(format!(
                    "{name}: control characters are not allowed"
                )));
            }
            Ok(trimmed.to_string())
        }
        None | Some(Value::Null) if !required => Ok(String::new()),
        _ => Err(KcError::bad_request(format!("{name}: a non-empty string"))),
    }
}

fn validate_requirement(raw: &str) -> KcResult<&'static str> {
    REQUIREMENTS
        .iter()
        .copied()
        .find(|&known| known == raw)
        .ok_or_else(|| {
            KcError::bad_request("requirement: REQUIRED, ALTERNATIVE, CONDITIONAL or DISABLED")
        })
}

fn validate_executions(executions: &[Value]) -> KcResult<()> {
    if executions.len() > MAX_EXECUTIONS_PER_FLOW {
        return Err(KcError::bad_request(format!(
            "authenticationExecutions: at most {MAX_EXECUTIONS_PER_FLOW} executions per flow"
        )));
    }
    for execution in executions {
        let object = execution
            .as_object()
            .ok_or_else(|| KcError::bad_request("authenticationExecutions: an array of objects"))?;
        let requirement = object
            .get("requirement")
            .and_then(Value::as_str)
            .ok_or_else(|| KcError::bad_request("requirement is required"))?;
        validate_requirement(requirement)?;
        let is_flow = object
            .get("authenticatorFlow")
            .or_else(|| object.get("authenticationFlow"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let provider = object
            .get("providerId")
            .or_else(|| object.get("authenticator"))
            .and_then(Value::as_str)
            .is_some_and(|provider| !provider.trim().is_empty() && provider.trim().len() <= 255);
        if !is_flow && !provider {
            return Err(KcError::bad_request(
                "providerId or authenticator is required for every execution",
            ));
        }
    }
    Ok(())
}

fn ensure_execution_ids(org_id: Uuid, alias: &str, flow: &mut Map<String, Value>) {
    let Some(executions) = flow
        .get_mut("authenticationExecutions")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for (index, execution) in executions.iter_mut().enumerate() {
        let Some(object) = execution.as_object_mut() else {
            continue;
        };
        let has_id = object
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.trim().is_empty());
        if !has_id {
            let provider = object
                .get("providerId")
                .or_else(|| object.get("authenticator"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let generated = Uuid::new_v5(
                &Uuid::NAMESPACE_URL,
                format!("hekatekey:execution:{org_id}:{alias}:{provider}:{index}").as_bytes(),
            );
            object.insert("id".into(), json!(generated));
        }
        if !object.contains_key("priority") {
            object.insert("priority".into(), json!((index as i64 + 1) * 10));
        }
    }
}

fn validate_flow(body: &Map<String, Value>) -> KcResult<String> {
    let alias = text(body, "alias", true, MAX_ALIAS_LEN)?;
    text(body, "description", false, MAX_DESC_LEN)?;
    let provider_id = text(body, "providerId", false, MAX_ALIAS_LEN)?;
    if !provider_id.is_empty() && !FLOW_TYPES.contains(&provider_id.as_str()) {
        return Err(KcError::bad_request(
            "providerId: basic-flow, form-flow, client-flow or generic",
        ));
    }
    if let Some(executions) = body.get("authenticationExecutions") {
        let executions = executions
            .as_array()
            .ok_or_else(|| KcError::bad_request("authenticationExecutions: an array"))?;
        validate_executions(executions)?;
    }
    Ok(alias)
}

fn validate_config_body(body: &Map<String, Value>) -> KcResult<(String, Map<String, Value>)> {
    let alias = text(body, "alias", true, MAX_ALIAS_LEN)?;
    let mut cleaned = Map::new();
    if let Some(raw_config) = body.get("config") {
        if !raw_config.is_null() {
            let map = raw_config
                .as_object()
                .ok_or_else(|| KcError::bad_request("config: an object of string key/values"))?;
            if map.len() > MAX_CONFIG_ENTRIES {
                return Err(KcError::bad_request(format!(
                    "config: at most {MAX_CONFIG_ENTRIES} entries"
                )));
            }
            for (k, v) in map {
                let key = k.trim();
                if key.is_empty() || key.len() > MAX_CONFIG_KEY_LEN {
                    return Err(KcError::bad_request(format!(
                        "config key must be 1..={MAX_CONFIG_KEY_LEN} bytes"
                    )));
                }
                if key.chars().any(char::is_control) {
                    return Err(KcError::bad_request(
                        "config key must not contain control characters",
                    ));
                }
                let val = match v {
                    Value::String(s) => s.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    Value::Null => String::new(),
                    _ => {
                        return Err(KcError::bad_request(format!(
                            "config.{key}: must be a string value"
                        )));
                    }
                };
                if val.len() > MAX_CONFIG_VAL_LEN {
                    return Err(KcError::bad_request(format!(
                        "config.{key}: at most {MAX_CONFIG_VAL_LEN} bytes"
                    )));
                }
                cleaned.insert(key.to_string(), Value::String(val));
            }
        }
    }
    Ok((alias, cleaned))
}

fn is_built_in(flow: &Value) -> bool {
    flow.get("builtIn").and_then(Value::as_bool) == Some(true)
}

fn next_priority(executions: &[Value]) -> i64 {
    executions
        .iter()
        .filter_map(|e| e.get("priority").and_then(Value::as_i64))
        .max()
        .map_or(10, |max| max.saturating_add(10))
}

fn sort_executions_by_priority(executions: &mut Vec<Value>) {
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

fn normalize_priorities(executions: &mut [Value]) {
    for (idx, exec) in executions.iter_mut().enumerate() {
        if let Some(obj) = exec.as_object_mut() {
            obj.insert("priority".into(), json!((idx as i64 + 1) * 10));
        }
    }
}

fn config_id_of(execution: &Value) -> Option<&str> {
    execution
        .get("authenticatorConfig")
        .or_else(|| execution.get("authenticationConfig"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn collect_referenced_config_ids(flows: &[Value]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for flow in flows {
        if let Some(execs) = flow
            .get("authenticationExecutions")
            .and_then(Value::as_array)
        {
            for exec in execs {
                if let Some(cid) = config_id_of(exec) {
                    ids.insert(cid.to_string());
                }
            }
        }
    }
    ids
}

fn prune_orphaned_configs(flows: &[Value], configs: &mut Vec<Value>) {
    let used = collect_referenced_config_ids(flows);
    configs.retain(|cfg| {
        cfg.get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| used.contains(id))
    });
}

fn collect_subflow_ids(
    flows: &[Value],
    root_flow_id: &str,
    out: &mut HashSet<String>,
    depth: usize,
) {
    if depth >= MAX_FLOW_DEPTH {
        return;
    }
    let Some(f) = flows
        .iter()
        .find(|f| f.get("id").and_then(Value::as_str) == Some(root_flow_id))
    else {
        return;
    };
    let Some(execs) = f.get("authenticationExecutions").and_then(Value::as_array) else {
        return;
    };
    for exec in execs {
        if let Some(sub_id) = exec.get("flowId").and_then(Value::as_str) {
            if out.insert(sub_id.to_string()) {
                collect_subflow_ids(flows, sub_id, out, depth + 1);
            }
        }
    }
}

fn flow_depth_of(flows: &[Value], target_flow_id: &str) -> usize {
    let mut depth = 0usize;
    let mut current = target_flow_id.to_string();
    let mut seen = HashSet::new();
    seen.insert(current.clone());
    while depth < MAX_FLOW_DEPTH + 1 {
        let parent = flows.iter().find(|f| {
            f.get("authenticationExecutions")
                .and_then(Value::as_array)
                .is_some_and(|execs| {
                    execs
                        .iter()
                        .any(|e| e.get("flowId").and_then(Value::as_str) == Some(current.as_str()))
                })
        });
        let Some(parent_id) = parent.and_then(|p| p.get("id").and_then(Value::as_str)) else {
            break;
        };
        if !seen.insert(parent_id.to_string()) {
            break;
        }
        current = parent_id.to_string();
        depth += 1;
    }
    depth
}

fn flow_is_bound(document: &Value, alias: &str) -> bool {
    FLOW_BINDINGS
        .iter()
        .any(|binding| document.get(*binding).and_then(Value::as_str) == Some(alias))
}

fn flow_representation(all_flows: &[Value], flow: &Value, configs: &[Value]) -> Value {
    let mut out = Map::new();
    if let Some(v) = flow.get("id") {
        out.insert("id".into(), v.clone());
    }
    if let Some(v) = flow.get("alias") {
        out.insert("alias".into(), v.clone());
    }
    if let Some(v) = flow.get("description") {
        out.insert("description".into(), v.clone());
    }
    if let Some(v) = flow.get("providerId") {
        out.insert("providerId".into(), v.clone());
    }
    out.insert(
        "topLevel".into(),
        json!(flow
            .get("topLevel")
            .and_then(Value::as_bool)
            .unwrap_or(true)),
    );
    out.insert(
        "builtIn".into(),
        json!(flow
            .get("builtIn")
            .and_then(Value::as_bool)
            .unwrap_or(false)),
    );
    let mut execs = flow
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    sort_executions_by_priority(&mut execs);
    let projected: Vec<Value> = execs
        .into_iter()
        .enumerate()
        .map(|(idx, exec)| {
            let mut item = Map::new();
            let is_flow = exec
                .get("authenticatorFlow")
                .or_else(|| exec.get("authenticationFlow"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || exec.get("flowId").and_then(Value::as_str).is_some();
            if let Some(auth) = exec
                .get("authenticator")
                .or_else(|| exec.get("providerId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                item.insert("authenticator".into(), json!(auth));
            }
            item.insert("authenticatorFlow".into(), json!(is_flow));
            if let Some(flow_alias) = exec
                .get("flowAlias")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    exec.get("flowId").and_then(Value::as_str).and_then(|fid| {
                        all_flows
                            .iter()
                            .find(|f| f.get("id").and_then(Value::as_str) == Some(fid))
                            .and_then(|f| f.get("alias").and_then(Value::as_str))
                            .map(str::to_string)
                    })
                })
                .or_else(|| {
                    is_flow
                        .then(|| {
                            exec.get("alias")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .flatten()
                })
            {
                item.insert("flowAlias".into(), json!(flow_alias));
            }
            if let Some(req) = exec.get("requirement").and_then(Value::as_str) {
                item.insert("requirement".into(), json!(req));
            }
            let prio = exec
                .get("priority")
                .and_then(Value::as_i64)
                .unwrap_or((idx as i64 + 1) * 10);
            item.insert("priority".into(), json!(prio));
            if let Some(cid) = config_id_of(&exec) {
                let alias = configs
                    .iter()
                    .find(|c| c.get("id").and_then(Value::as_str) == Some(cid))
                    .and_then(|c| c.get("alias").and_then(Value::as_str))
                    .unwrap_or(cid);
                item.insert("authenticatorConfig".into(), json!(alias));
            }
            item.insert(
                "userSetupAllowed".into(),
                json!(exec
                    .get("userSetupAllowed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)),
            );
            Value::Object(item)
        })
        .collect();
    out.insert("authenticationExecutions".into(), Value::Array(projected));
    Value::Object(out)
}

/// Project the stored `authenticationFlows` array into Keycloak's strict
/// `AuthenticationFlowRepresentation` / `AuthenticationExecutionExportRepresentation`
/// shape so `GET /admin/realms/{realm}` matches Keycloak's Jackson schema.
pub(super) fn project_realm_flows(stored: &Map<String, Value>) -> Option<Value> {
    let flows = stored.get(FIELD).and_then(Value::as_array)?;
    let configs = stored
        .get(CONFIG_FIELD)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Some(Value::Array(
        flows
            .iter()
            .map(|flow| flow_representation(flows, flow, configs))
            .collect(),
    ))
}

fn execution_info_list(
    flows: &[Value],
    configs: &[Value],
    root_flow: &Value,
    level: usize,
    out: &mut Vec<Value>,
    visited: &mut HashSet<String>,
) {
    if level > MAX_FLOW_DEPTH {
        return;
    }
    let Some(flow_id) = root_flow.get("id").and_then(Value::as_str) else {
        return;
    };
    if !visited.insert(flow_id.to_string()) {
        return;
    }
    let mut execs = root_flow
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    sort_executions_by_priority(&mut execs);
    for (index, exec) in execs.into_iter().enumerate() {
        let is_subflow = exec
            .get("authenticatorFlow")
            .or_else(|| exec.get("authenticationFlow"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || exec.get("flowId").and_then(Value::as_str).is_some();
        let sub_id = exec
            .get("flowId")
            .and_then(Value::as_str)
            .map(str::to_string);
        let sub_flow = sub_id.as_deref().and_then(|sid| {
            flows
                .iter()
                .find(|f| f.get("id").and_then(Value::as_str) == Some(sid))
        });

        let mut info = Map::new();
        if let Some(id_val) = exec.get("id").and_then(Value::as_str) {
            info.insert("id".into(), json!(id_val));
        }
        if let Some(req) = exec.get("requirement").and_then(Value::as_str) {
            info.insert("requirement".into(), json!(req));
        }
        let provider_id = exec
            .get("providerId")
            .or_else(|| exec.get("authenticator"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(pid) = provider_id {
            info.insert("providerId".into(), json!(pid));
        }
        if let Some(display) = exec
            .get("displayName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| sub_flow.and_then(|f| f.get("alias").and_then(Value::as_str)))
            .or(provider_id)
        {
            info.insert("displayName".into(), json!(display));
        }
        if let Some(cid) = config_id_of(&exec) {
            info.insert("authenticationConfig".into(), json!(cid));
            if let Some(cfg_alias) = configs
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(cid))
                .and_then(|c| c.get("alias").and_then(Value::as_str))
            {
                info.insert("alias".into(), json!(cfg_alias));
            }
        } else if let Some(alias) = exec
            .get("alias")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| sub_flow.and_then(|f| f.get("alias").and_then(Value::as_str)))
        {
            info.insert("alias".into(), json!(alias));
        }
        if let Some(desc) = exec
            .get("description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                sub_flow.and_then(|f| {
                    f.get("description")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
            })
        {
            info.insert("description".into(), json!(desc));
        }
        info.insert("requirementChoices".into(), json!(REQUIREMENTS));
        info.insert("configurable".into(), json!(!is_subflow));
        info.insert("authenticationFlow".into(), json!(is_subflow));
        if let Some(ref sid) = sub_id {
            info.insert("flowId".into(), json!(sid));
        }
        info.insert("level".into(), json!(level));
        info.insert("index".into(), json!(index));
        let prio = exec
            .get("priority")
            .and_then(Value::as_i64)
            .unwrap_or((index as i64 + 1) * 10);
        info.insert("priority".into(), json!(prio));

        out.push(Value::Object(info));
        if let Some(sub) = sub_flow {
            execution_info_list(flows, configs, sub, level + 1, out, visited);
        }
    }
}

fn execution_representation(parent_id: &str, exec: &Value) -> Value {
    let mut out = Map::new();
    if let Some(id_val) = exec.get("id").and_then(Value::as_str) {
        out.insert("id".into(), json!(id_val));
    }
    if let Some(auth) = exec
        .get("authenticator")
        .or_else(|| exec.get("providerId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out.insert("authenticator".into(), json!(auth));
    }
    let is_flow = exec
        .get("authenticatorFlow")
        .or_else(|| exec.get("authenticationFlow"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || exec.get("flowId").and_then(Value::as_str).is_some();
    out.insert("authenticatorFlow".into(), json!(is_flow));
    if let Some(cid) = config_id_of(exec) {
        out.insert("authenticatorConfig".into(), json!(cid));
    }
    if let Some(req) = exec.get("requirement").and_then(Value::as_str) {
        out.insert("requirement".into(), json!(req));
    }
    if let Some(prio) = exec.get("priority").and_then(Value::as_i64) {
        out.insert("priority".into(), json!(prio));
    }
    out.insert("parentFlow".into(), json!(parent_id));
    if let Some(fid) = exec
        .get("flowId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out.insert("flowId".into(), json!(fid));
    }
    Value::Object(out)
}

async fn store_document<F>(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    change: F,
    what: Value,
) -> KcResult<()>
where
    F: Fn(&mut Value, &mut Vec<Value>, &mut Vec<Value>) -> Result<(), Error> + Send + Sync,
{
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|document| {
            let mut flows = merged_flows(realm.org_id, document);
            let mut configs = stored_configs(document);
            change(document, &mut flows, &mut configs)?;
            document[FIELD] = Value::Array(flows);
            document[CONFIG_FIELD] = Value::Array(configs);
            Ok(())
        })
        .await
        .map_err(KcError::from)?;
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            what,
        )
        .await;
    Ok(())
}

// ── Flows CRUD + Copy ────────────────────────────────────────────────────

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (flows, configs) = load_state(&state, realm.org_id).await?;
    let top_level: Vec<Value> = flows
        .iter()
        .filter(|f| f.get("topLevel").and_then(Value::as_bool).unwrap_or(true))
        .map(|f| flow_representation(&flows, f, &configs))
        .collect();
    Ok(Json(Value::Array(top_level)))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let alias = validate_flow(&body)?;
    let flow_id = id(realm.org_id, &alias);
    let mut created_flow = body;
    created_flow.insert("id".into(), json!(flow_id));
    created_flow.insert("builtIn".into(), json!(false));
    created_flow.insert("topLevel".into(), json!(true));
    created_flow
        .entry("providerId")
        .or_insert_with(|| json!("basic-flow"));
    created_flow
        .entry("authenticationExecutions")
        .or_insert_with(|| json!([]));
    ensure_execution_ids(realm.org_id, &alias, &mut created_flow);
    let what = json!({ "changes": [FIELD], "alias": alias });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, _| {
            if flows.len() >= MAX_FLOWS {
                return Err(Error::bad_request(format!(
                    "At most {MAX_FLOWS} authentication flows per realm"
                )));
            }
            if flows.iter().any(|flow| flow["alias"] == json!(alias)) {
                return Err(Error::Conflict("Authentication flow already exists".into()));
            }
            flows.push(Value::Object(created_flow.clone()));
            validate_all_x509_flow_combinations(flows)?;
            Ok(())
        },
        what,
    )
    .await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/flows/{flow_id}",
            realm.name
        ),
    )
    .await)
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, flow_id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (flows, configs) = load_state(&state, realm.org_id).await?;
    let found = flow(&flows, &flow_id, false)?;
    Ok(Json(flow_representation(&flows, found, &configs)))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, flow_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let alias = validate_flow(&body)?;
    let mut body = body;
    ensure_execution_ids(realm.org_id, &alias, &mut body);
    let what = json!({ "changes": [FIELD], "id": flow_id });
    store_document(
        &state,
        &admin,
        &realm,
        move |document, flows, configs| {
            let at = flows
                .iter()
                .position(|flow| flow["id"] == json!(flow_id))
                .ok_or_else(|| Error::not_found("authentication flow", flow_id.clone()))?;
            let current = flows[at].clone();
            if is_built_in(&current) {
                return Err(Error::bad_request("A built-in flow cannot be modified"));
            }
            let current_alias = current
                .get("alias")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if current_alias != alias {
                if flow_is_bound(document, current_alias) {
                    return Err(Error::bad_request(
                        "Authentication flow is currently bound to the realm and cannot be renamed",
                    ));
                }
                if flows.iter().any(|flow| flow["alias"] == json!(alias)) {
                    return Err(Error::Conflict("Authentication flow already exists".into()));
                }
            }
            let mut replacement = body.clone();
            replacement.insert("id".into(), json!(flow_id));
            replacement.insert("builtIn".into(), current["builtIn"].clone());
            replacement.insert("topLevel".into(), current["topLevel"].clone());
            replacement
                .entry("authenticationExecutions")
                .or_insert_with(|| current["authenticationExecutions"].clone());
            flows[at] = Value::Object(replacement);
            validate_all_x509_flow_combinations(flows)?;
            prune_orphaned_configs(flows, configs);
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, flow_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let what = json!({ "changes": [FIELD], "id": flow_id });
    store_document(
        &state,
        &admin,
        &realm,
        move |document, flows, configs| {
            let at = flows
                .iter()
                .position(|flow| flow["id"] == json!(flow_id))
                .ok_or_else(|| Error::not_found("authentication flow", flow_id.clone()))?;
            if is_built_in(&flows[at]) {
                return Err(Error::bad_request("A built-in flow cannot be deleted"));
            }
            let alias = flows[at]
                .get("alias")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if flow_is_bound(document, &alias) {
                return Err(Error::bad_request(
                    "Authentication flow is currently bound to the realm",
                ));
            }
            let mut to_remove = HashSet::new();
            to_remove.insert(flow_id.clone());
            collect_subflow_ids(flows, &flow_id, &mut to_remove, 0);
            flows.retain(|f| {
                !f.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| to_remove.contains(id))
            });
            // Remove any parent execution referencing this subflow.
            for parent in flows.iter_mut() {
                if let Some(execs) = parent
                    .get_mut("authenticationExecutions")
                    .and_then(Value::as_array_mut)
                {
                    execs.retain(|e| {
                        !e.get("flowId")
                            .and_then(Value::as_str)
                            .is_some_and(|fid| to_remove.contains(fid))
                    });
                }
            }
            prune_orphaned_configs(flows, configs);
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn bounded_copy_alias(src_alias: &str, short_id: &str) -> String {
    let suffix = format!(" copy {short_id}");
    let max_prefix = MAX_ALIAS_LEN.saturating_sub(suffix.len());
    let mut end = src_alias.len().min(max_prefix);
    while end > 0 && !src_alias.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &src_alias[..end])
}

#[allow(clippy::too_many_arguments)]
fn clone_flow_tree(
    source_id: &str,
    new_alias: Option<String>,
    top_level: bool,
    all_flows: &[Value],
    all_configs: &[Value],
    new_flows: &mut Vec<Value>,
    new_configs: &mut Vec<Value>,
    config_map: &mut HashMap<String, String>,
    depth: usize,
) -> Result<Uuid, Error> {
    if depth > MAX_FLOW_DEPTH {
        return Err(Error::bad_request("Authentication flow nesting too deep"));
    }
    let src = all_flows
        .iter()
        .find(|f| f.get("id").and_then(Value::as_str) == Some(source_id))
        .ok_or_else(|| Error::not_found("authentication flow", source_id.to_string()))?;
    let mut cloned = src.as_object().cloned().unwrap_or_default();
    let new_id = Uuid::new_v4();
    let src_alias = cloned
        .get("alias")
        .and_then(Value::as_str)
        .unwrap_or("flow")
        .to_string();
    let alias =
        new_alias.unwrap_or_else(|| bounded_copy_alias(&src_alias, &new_id.to_string()[..8]));
    cloned.insert("id".into(), json!(new_id));
    cloned.insert("alias".into(), json!(alias));
    cloned.insert("builtIn".into(), json!(false));
    cloned.insert("topLevel".into(), json!(top_level));

    let src_execs = src
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut copied_execs = Vec::with_capacity(src_execs.len());
    for exec in src_execs {
        let mut e = exec.as_object().cloned().unwrap_or_default();
        e.insert("id".into(), json!(Uuid::new_v4()));
        if let Some(sub_id) = e.get("flowId").and_then(Value::as_str).map(str::to_string) {
            let copied_sub_id = clone_flow_tree(
                &sub_id,
                None,
                false,
                all_flows,
                all_configs,
                new_flows,
                new_configs,
                config_map,
                depth + 1,
            )?;
            let copied_sub_alias = new_flows
                .iter()
                .find(|f| f.get("id").and_then(Value::as_str) == Some(&copied_sub_id.to_string()))
                .and_then(|f| f.get("alias").and_then(Value::as_str))
                .unwrap_or_default()
                .to_string();
            e.insert("flowId".into(), json!(copied_sub_id));
            if !copied_sub_alias.is_empty() {
                e.insert("alias".into(), json!(copied_sub_alias));
                e.insert("displayName".into(), json!(copied_sub_alias));
            }
        }
        if let Some(old_cid) = e
            .get("authenticatorConfig")
            .or_else(|| e.get("authenticationConfig"))
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            let new_cid = if let Some(existing) = config_map.get(&old_cid) {
                existing.clone()
            } else if let Some(src_cfg) = all_configs
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(old_cid.as_str()))
            {
                let fresh_id = Uuid::new_v4().to_string();
                let mut copied_cfg = src_cfg.as_object().cloned().unwrap_or_default();
                copied_cfg.insert("id".into(), json!(fresh_id));
                new_configs.push(Value::Object(copied_cfg));
                config_map.insert(old_cid, fresh_id.clone());
                fresh_id
            } else {
                String::new()
            };
            if new_cid.is_empty() {
                e.remove("authenticatorConfig");
                e.remove("authenticationConfig");
            } else {
                e.insert("authenticatorConfig".into(), json!(new_cid));
                e.insert("authenticationConfig".into(), json!(new_cid));
            }
        }
        copied_execs.push(Value::Object(e));
    }
    cloned.insert(
        "authenticationExecutions".into(),
        Value::Array(copied_execs),
    );
    new_flows.push(Value::Object(cloned));
    Ok(new_id)
}

pub(super) async fn copy_flow(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let new_name = text(&body, "newName", true, MAX_ALIAS_LEN)?;
    let new_id_cell = std::sync::Arc::new(std::sync::Mutex::new(None::<Uuid>));
    let cell_clone = new_id_cell.clone();
    let what = json!({ "changes": [FIELD], "source": alias, "newName": new_name });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, configs| {
            let source_id = flows
                .iter()
                .find(|f| f.get("alias").and_then(Value::as_str) == Some(alias.as_str()))
                .and_then(|f| f.get("id").and_then(Value::as_str))
                .map(str::to_string)
                .ok_or_else(|| Error::not_found("authentication flow", alias.clone()))?;
            if flows
                .iter()
                .any(|f| f.get("alias").and_then(Value::as_str) == Some(new_name.as_str()))
            {
                return Err(Error::Conflict("Authentication flow already exists".into()));
            }
            let mut added_flows = Vec::new();
            let mut added_configs = Vec::new();
            let mut config_map = HashMap::new();
            let root_id = clone_flow_tree(
                &source_id,
                Some(new_name.clone()),
                true,
                flows,
                configs,
                &mut added_flows,
                &mut added_configs,
                &mut config_map,
                0,
            )?;
            if flows.len() + added_flows.len() > MAX_FLOWS {
                return Err(Error::bad_request(format!(
                    "At most {MAX_FLOWS} authentication flows per realm"
                )));
            }
            if configs.len() + added_configs.len() > MAX_CONFIGS {
                return Err(Error::bad_request(format!(
                    "At most {MAX_CONFIGS} authenticator configs per realm"
                )));
            }
            flows.extend(added_flows);
            configs.extend(added_configs);
            if let Ok(mut slot) = cell_clone.lock() {
                *slot = Some(root_id);
            }
            Ok(())
        },
        what,
    )
    .await?;
    let new_id = new_id_cell
        .lock()
        .ok()
        .and_then(|guard| *guard)
        .unwrap_or_else(Uuid::new_v4);
    Ok(created(
        &state,
        &format!("/admin/realms/{}/authentication/flows/{new_id}", realm.name),
    )
    .await)
}

// ── Executions & Subflows ────────────────────────────────────────────────

pub(super) async fn executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (flows, configs) = load_state(&state, realm.org_id).await?;
    let root = flow(&flows, &alias, true)?;
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    execution_info_list(&flows, &configs, root, 0, &mut out, &mut visited);
    Ok(Json(Value::Array(out)))
}

pub(super) async fn update_executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let requirement = body
        .get("requirement")
        .and_then(Value::as_str)
        .ok_or_else(|| KcError::bad_request("requirement is required"))?;
    let requirement = validate_requirement(requirement)?;
    let new_priority = body.get("priority").and_then(Value::as_i64);
    let wanted_id = body
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    let wanted_provider = body
        .get("providerId")
        .or_else(|| body.get("authenticator"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|provider| !provider.is_empty())
        .map(str::to_string);
    if wanted_id.is_none() && wanted_provider.is_none() {
        return Err(KcError::bad_request(
            "id, providerId or authenticator is required",
        ));
    }
    let requirement = Value::String(requirement.to_string());
    let what = json!({ "changes": [FIELD], "alias": alias });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, _| {
            let root_id = flows
                .iter()
                .find(|flow| flow["alias"] == json!(alias))
                .and_then(|f| f.get("id").and_then(Value::as_str))
                .map(str::to_string)
                .ok_or_else(|| Error::not_found("authentication flow", alias.clone()))?;
            let mut scope_ids = HashSet::new();
            scope_ids.insert(root_id.clone());
            collect_subflow_ids(flows, &root_id, &mut scope_ids, 0);

            for flow in flows.iter_mut() {
                let in_scope = flow
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|fid| scope_ids.contains(fid));
                if !in_scope {
                    continue;
                }
                let Some(executions) = flow["authenticationExecutions"].as_array_mut() else {
                    continue;
                };
                if let Some(execution) = executions.iter_mut().find(|execution| {
                    wanted_id
                        .as_ref()
                        .is_some_and(|id| execution["id"] == json!(id))
                        || (wanted_id.is_none()
                            && wanted_provider.as_ref().is_some_and(|provider| {
                                execution["providerId"] == json!(provider)
                                    || execution["authenticator"] == json!(provider)
                            }))
                }) {
                    execution["requirement"] = requirement.clone();
                    if let Some(prio) = new_priority {
                        execution["priority"] = json!(prio);
                    }
                    validate_all_x509_flow_combinations(flows)?;
                    return Ok(());
                }
            }
            Err(Error::not_found(
                "authentication execution",
                wanted_id
                    .clone()
                    .or_else(|| wanted_provider.clone())
                    .unwrap_or_default(),
            ))
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_execution_flow(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let sub_alias = text(&body, "alias", true, MAX_ALIAS_LEN)?;
    let flow_type = text(&body, "type", false, MAX_ALIAS_LEN)?;
    let flow_type = if flow_type.is_empty() {
        "basic-flow".to_string()
    } else if FLOW_TYPES.contains(&flow_type.as_str()) {
        flow_type
    } else {
        return Err(KcError::bad_request(
            "type: basic-flow, form-flow, client-flow or generic",
        ));
    };
    let provider = text(&body, "provider", false, MAX_ALIAS_LEN)?;
    let description = text(&body, "description", false, MAX_DESC_LEN)?;

    let subflow_id = Uuid::new_v4();
    let exec_id = Uuid::new_v4();
    let what = json!({ "changes": [FIELD], "parent": alias, "subflow": sub_alias });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, _| {
            if flows.len() >= MAX_FLOWS {
                return Err(Error::bad_request(format!(
                    "At most {MAX_FLOWS} authentication flows per realm"
                )));
            }
            if flows
                .iter()
                .any(|f| f.get("alias").and_then(Value::as_str) == Some(sub_alias.as_str()))
            {
                return Err(Error::Conflict("Authentication flow already exists".into()));
            }
            let parent_idx = flows
                .iter()
                .position(|f| f.get("alias").and_then(Value::as_str) == Some(alias.as_str()))
                .ok_or_else(|| Error::not_found("authentication flow", alias.clone()))?;
            if is_built_in(&flows[parent_idx]) {
                return Err(Error::bad_request("A built-in flow cannot be modified"));
            }
            let parent_id = flows[parent_idx]
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if flow_depth_of(flows, &parent_id) + 1 >= MAX_FLOW_DEPTH {
                return Err(Error::bad_request("Authentication flow nesting too deep"));
            }
            let execs = flows[parent_idx]["authenticationExecutions"]
                .as_array_mut()
                .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?;
            if execs.len() >= MAX_EXECUTIONS_PER_FLOW {
                return Err(Error::bad_request(format!(
                    "At most {MAX_EXECUTIONS_PER_FLOW} executions per flow"
                )));
            }
            let prio = next_priority(execs);
            let mut exec = json!({
                "id": exec_id,
                "flowId": subflow_id,
                "alias": sub_alias,
                "displayName": sub_alias,
                "requirement": "DISABLED",
                "priority": prio,
                "authenticatorFlow": true,
                "authenticationFlow": true,
                "parentFlow": parent_id,
            });
            if !provider.is_empty() {
                exec["providerId"] = json!(provider);
                exec["authenticator"] = json!(provider);
            }
            execs.push(exec);
            flows.push(json!({
                "id": subflow_id,
                "alias": sub_alias,
                "description": description,
                "providerId": flow_type,
                "topLevel": false,
                "builtIn": false,
                "authenticationExecutions": [],
            }));
            Ok(())
        },
        what,
    )
    .await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/flows/{subflow_id}",
            realm.name
        ),
    )
    .await)
}

pub(super) async fn add_execution(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let provider = match text(&body, "provider", false, MAX_ALIAS_LEN)? {
        s if !s.is_empty() => s,
        _ => text(&body, "authenticator", true, MAX_ALIAS_LEN)?,
    };
    let exec_id = Uuid::new_v4();
    let what = json!({ "changes": [FIELD], "parent": alias, "provider": provider });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, _| {
            let parent = flows
                .iter_mut()
                .find(|f| f.get("alias").and_then(Value::as_str) == Some(alias.as_str()))
                .ok_or_else(|| Error::not_found("authentication flow", alias.clone()))?;
            if is_built_in(parent) {
                return Err(Error::bad_request("A built-in flow cannot be modified"));
            }
            let parent_id = parent
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let execs = parent["authenticationExecutions"]
                .as_array_mut()
                .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?;
            if execs.len() >= MAX_EXECUTIONS_PER_FLOW {
                return Err(Error::bad_request(format!(
                    "At most {MAX_EXECUTIONS_PER_FLOW} executions per flow"
                )));
            }
            let prio = next_priority(execs);
            execs.push(json!({
                "id": exec_id,
                "providerId": provider,
                "authenticator": provider,
                "requirement": "DISABLED",
                "priority": prio,
                "authenticatorFlow": false,
                "authenticationFlow": false,
                "parentFlow": parent_id,
            }));
            Ok(())
        },
        what,
    )
    .await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/executions/{exec_id}",
            realm.name
        ),
    )
    .await)
}

pub(super) async fn create_execution(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let parent_ref = text(&body, "parentFlow", true, MAX_ALIAS_LEN)?;
    let authenticator = match text(&body, "authenticator", false, MAX_ALIAS_LEN)? {
        s if !s.is_empty() => s,
        _ => text(&body, "providerId", true, MAX_ALIAS_LEN)?,
    };
    let requirement = match body.get("requirement").and_then(Value::as_str) {
        Some(raw) => validate_requirement(raw)?,
        None => "DISABLED",
    };
    let explicit_priority = body.get("priority").and_then(Value::as_i64);
    let exec_id = Uuid::new_v4();
    let what = json!({
        "changes": [FIELD],
        "parentFlow": parent_ref,
        "authenticator": authenticator,
    });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, _| {
            let parent = flows
                .iter_mut()
                .find(|f| {
                    f.get("id").and_then(Value::as_str) == Some(parent_ref.as_str())
                        || f.get("alias").and_then(Value::as_str) == Some(parent_ref.as_str())
                })
                .ok_or_else(|| Error::not_found("authentication flow", parent_ref.clone()))?;
            if is_built_in(parent) {
                return Err(Error::bad_request("A built-in flow cannot be modified"));
            }
            let parent_id = parent
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let execs = parent["authenticationExecutions"]
                .as_array_mut()
                .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?;
            if execs.len() >= MAX_EXECUTIONS_PER_FLOW {
                return Err(Error::bad_request(format!(
                    "At most {MAX_EXECUTIONS_PER_FLOW} executions per flow"
                )));
            }
            let prio = explicit_priority.unwrap_or_else(|| next_priority(execs));
            execs.push(json!({
                "id": exec_id,
                "providerId": authenticator,
                "authenticator": authenticator,
                "requirement": requirement,
                "priority": prio,
                "authenticatorFlow": false,
                "authenticationFlow": false,
                "parentFlow": parent_id,
            }));
            Ok(())
        },
        what,
    )
    .await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/executions/{exec_id}",
            realm.name
        ),
    )
    .await)
}

fn find_execution(flows: &[Value], exec_id: &str) -> Option<(String, Value)> {
    for flow in flows {
        let parent_id = flow
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if let Some(execs) = flow
            .get("authenticationExecutions")
            .and_then(Value::as_array)
        {
            if let Some(exec) = execs
                .iter()
                .find(|e| e.get("id").and_then(Value::as_str) == Some(exec_id))
            {
                let mut obj = exec.as_object().cloned().unwrap_or_default();
                obj.insert("parentFlow".into(), json!(parent_id));
                return Some((parent_id, Value::Object(obj)));
            }
        }
    }
    None
}

pub(super) async fn get_execution(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (flows, _) = load_state(&state, realm.org_id).await?;
    let (parent_id, exec) = find_execution(&flows, &exec_id)
        .ok_or_else(|| KcError::not_found("Authentication execution not found"))?;
    Ok(Json(execution_representation(&parent_id, &exec)))
}

pub(super) async fn delete_execution(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let what = json!({ "changes": [FIELD], "deletedExecution": exec_id });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, configs| {
            let mut target_flow_idx = None;
            let mut target_exec_idx = None;
            for (fi, f) in flows.iter().enumerate() {
                if let Some(execs) = f.get("authenticationExecutions").and_then(Value::as_array) {
                    if let Some(ei) = execs
                        .iter()
                        .position(|e| e.get("id").and_then(Value::as_str) == Some(exec_id.as_str()))
                    {
                        target_flow_idx = Some(fi);
                        target_exec_idx = Some(ei);
                        break;
                    }
                }
            }
            let (fi, ei) = match (target_flow_idx, target_exec_idx) {
                (Some(fi), Some(ei)) => (fi, ei),
                _ => {
                    return Err(Error::not_found(
                        "authentication execution",
                        exec_id.clone(),
                    ));
                }
            };
            if is_built_in(&flows[fi]) {
                return Err(Error::bad_request(
                    "An execution in a built-in flow cannot be deleted",
                ));
            }
            let removed = flows[fi]["authenticationExecutions"]
                .as_array_mut()
                .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?
                .remove(ei);
            if let Some(sub_id) = removed.get("flowId").and_then(Value::as_str) {
                let mut to_remove = HashSet::new();
                to_remove.insert(sub_id.to_string());
                collect_subflow_ids(flows, sub_id, &mut to_remove, 0);
                flows.retain(|f| {
                    !f.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| to_remove.contains(id))
                });
            }
            prune_orphaned_configs(flows, configs);
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn move_priority(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    exec_id: String,
    raise: bool,
) -> KcResult<StatusCode> {
    admin.check_vouching()?;
    let what = json!({
        "changes": [FIELD],
        "execution": exec_id,
        "action": if raise { "raise-priority" } else { "lower-priority" },
    });
    store_document(
        state,
        admin,
        realm,
        move |_, flows, _| {
            for f in flows.iter_mut() {
                let has_exec = f
                    .get("authenticationExecutions")
                    .and_then(Value::as_array)
                    .is_some_and(|execs| {
                        execs
                            .iter()
                            .any(|e| e.get("id").and_then(Value::as_str) == Some(exec_id.as_str()))
                    });
                if !has_exec {
                    continue;
                }
                if is_built_in(f) {
                    return Err(Error::bad_request(
                        "Executions in a built-in flow cannot be reordered",
                    ));
                }
                let execs = f["authenticationExecutions"]
                    .as_array_mut()
                    .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?;
                sort_executions_by_priority(execs);
                let pos = execs
                    .iter()
                    .position(|e| e.get("id").and_then(Value::as_str) == Some(exec_id.as_str()))
                    .ok_or_else(|| Error::not_found("authentication execution", exec_id.clone()))?;
                if raise && pos > 0 {
                    execs.swap(pos, pos - 1);
                } else if !raise && pos + 1 < execs.len() {
                    execs.swap(pos, pos + 1);
                }
                normalize_priorities(execs);
                return Ok(());
            }
            Err(Error::not_found(
                "authentication execution",
                exec_id.clone(),
            ))
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn raise_priority(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    move_priority(&state, &admin, &realm, exec_id, true).await
}

pub(super) async fn lower_priority(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    move_priority(&state, &admin, &realm, exec_id, false).await
}

// ── Authenticator Config CRUD ────────────────────────────────────────────

pub(super) async fn get_execution_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (flows, configs) = load_state(&state, realm.org_id).await?;
    let (_, exec) = find_execution(&flows, &exec_id)
        .ok_or_else(|| KcError::not_found("Authentication execution not found"))?;
    let cid =
        config_id_of(&exec).ok_or_else(|| KcError::not_found("Authenticator config not found"))?;
    let cfg = configs
        .into_iter()
        .find(|c| c.get("id").and_then(Value::as_str) == Some(cid))
        .ok_or_else(|| KcError::not_found("Authenticator config not found"))?;
    Ok(Json(cfg))
}

pub(super) async fn create_execution_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, exec_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let (alias, config_map) = validate_config_body(&body)?;
    let config_id = Uuid::new_v4();
    let what = json!({
        "changes": [CONFIG_FIELD],
        "execution": exec_id,
        "alias": alias,
    });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, configs| {
            let mut found = false;
            for f in flows.iter_mut() {
                let built_in = is_built_in(f);
                let Some(execs) = f
                    .get_mut("authenticationExecutions")
                    .and_then(Value::as_array_mut)
                else {
                    continue;
                };
                if let Some(exec) = execs
                    .iter_mut()
                    .find(|e| e.get("id").and_then(Value::as_str) == Some(exec_id.as_str()))
                {
                    if built_in {
                        return Err(Error::bad_request(
                            "An execution in a built-in flow cannot be configured",
                        ));
                    }
                    let provider = exec
                        .get("providerId")
                        .or_else(|| exec.get("authenticator"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if matches!(
                        provider,
                        "auth-x509-client-username-form" | "direct-grant-auth-x509-username"
                    ) {
                        hekatekey_identity::mtls::X509UserAuthConfig::from_map(&config_map)
                            .map_err(Error::bad_request)?;
                    }
                    exec["authenticatorConfig"] = json!(config_id);
                    exec["authenticationConfig"] = json!(config_id);
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(Error::not_found(
                    "authentication execution",
                    exec_id.clone(),
                ));
            }
            prune_orphaned_configs(flows, configs);
            if configs.len() >= MAX_CONFIGS {
                return Err(Error::bad_request(format!(
                    "At most {MAX_CONFIGS} authenticator configs per realm"
                )));
            }
            configs.push(json!({
                "id": config_id,
                "alias": alias,
                "config": Value::Object(config_map.clone()),
            }));
            Ok(())
        },
        what,
    )
    .await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/config/{config_id}",
            realm.name
        ),
    )
    .await)
}

pub(super) async fn get_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, config_id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, configs) = load_state(&state, realm.org_id).await?;
    let cfg = configs
        .into_iter()
        .find(|c| c.get("id").and_then(Value::as_str) == Some(config_id.as_str()))
        .ok_or_else(|| KcError::not_found("Authenticator config not found"))?;
    Ok(Json(cfg))
}

fn config_used_by_built_in(flows: &[Value], config_id: &str) -> bool {
    flows.iter().any(|f| {
        is_built_in(f)
            && f.get("authenticationExecutions")
                .and_then(Value::as_array)
                .is_some_and(|execs| execs.iter().any(|e| config_id_of(e) == Some(config_id)))
    })
}

fn config_used_by_x509(flows: &[Value], config_id: &str) -> bool {
    flows.iter().any(|f| {
        f.get("authenticationExecutions")
            .and_then(Value::as_array)
            .is_some_and(|execs| {
                execs.iter().any(|e| {
                    let provider = e
                        .get("authenticator")
                        .or_else(|| e.get("providerId"))
                        .and_then(Value::as_str);
                    config_id_of(e) == Some(config_id)
                        && matches!(
                            provider,
                            Some(
                                "auth-x509-client-username-form"
                                    | "direct-grant-auth-x509-username"
                            )
                        )
                })
            })
    })
}

pub(super) async fn update_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, config_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let body = object(body)?;
    let (alias, config_map) = validate_config_body(&body)?;
    let what = json!({ "changes": [CONFIG_FIELD], "id": config_id, "alias": alias });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, configs| {
            if config_used_by_built_in(flows, &config_id) {
                return Err(Error::bad_request(
                    "A built-in flow authenticator config cannot be modified",
                ));
            }
            if config_used_by_x509(flows, &config_id) {
                hekatekey_identity::mtls::X509UserAuthConfig::from_map(&config_map)
                    .map_err(|e| Error::bad_request(format!("Invalid X.509 config: {e}")))?;
            }
            let slot = configs
                .iter_mut()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(config_id.as_str()))
                .ok_or_else(|| Error::not_found("authenticator config", config_id.clone()))?;
            *slot = json!({
                "id": config_id,
                "alias": alias,
                "config": Value::Object(config_map.clone()),
            });
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_config(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, config_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    let what = json!({ "changes": [CONFIG_FIELD], "deletedConfig": config_id });
    store_document(
        &state,
        &admin,
        &realm,
        move |_, flows, configs| {
            if config_used_by_built_in(flows, &config_id) {
                return Err(Error::bad_request(
                    "A built-in flow authenticator config cannot be deleted",
                ));
            }
            let pos = configs
                .iter()
                .position(|c| c.get("id").and_then(Value::as_str) == Some(config_id.as_str()))
                .ok_or_else(|| Error::not_found("authenticator config", config_id.clone()))?;
            configs.remove(pos);
            for f in flows.iter_mut() {
                if let Some(execs) = f
                    .get_mut("authenticationExecutions")
                    .and_then(Value::as_array_mut)
                {
                    for exec in execs.iter_mut() {
                        if config_id_of(exec) == Some(config_id.as_str()) {
                            if let Some(obj) = exec.as_object_mut() {
                                obj.remove("authenticatorConfig");
                                obj.remove("authenticationConfig");
                            }
                        }
                    }
                }
            }
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Runtime Flow Evaluation Helpers ──────────────────────────────────────

struct RuntimeExecution {
    provider: String,
    requirement: String,
    /// `true` only when this execution AND every ancestor subflow up to the
    /// bound root flow have `requirement == "REQUIRED"`.
    mandatory_chain: bool,
    config_id: Option<String>,
}

fn collect_runtime_executions_rec(
    flows: &[Value],
    current_flow: &Value,
    parent_mandatory: bool,
    depth: usize,
    out: &mut Vec<RuntimeExecution>,
    visited: &mut HashSet<String>,
) {
    if depth > MAX_FLOW_DEPTH {
        return;
    }
    let Some(flow_id) = current_flow.get("id").and_then(Value::as_str) else {
        return;
    };
    if !visited.insert(flow_id.to_string()) {
        return;
    }
    let mut execs = current_flow
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    sort_executions_by_priority(&mut execs);
    for exec in execs {
        let req = exec
            .get("requirement")
            .and_then(Value::as_str)
            .unwrap_or("DISABLED");
        let is_subflow = exec
            .get("authenticatorFlow")
            .or_else(|| exec.get("authenticationFlow"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || exec.get("flowId").and_then(Value::as_str).is_some();
        if is_subflow {
            if req == "DISABLED" {
                continue;
            }
            if let Some(sub_id) = exec.get("flowId").and_then(Value::as_str) {
                if let Some(sub) = flows
                    .iter()
                    .find(|f| f.get("id").and_then(Value::as_str) == Some(sub_id))
                {
                    let child_mandatory = parent_mandatory && req == "REQUIRED";
                    collect_runtime_executions_rec(
                        flows,
                        sub,
                        child_mandatory,
                        depth + 1,
                        out,
                        visited,
                    );
                }
            }
            continue;
        }
        let Some(provider) = exec
            .get("providerId")
            .or_else(|| exec.get("authenticator"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        out.push(RuntimeExecution {
            provider: provider.to_string(),
            requirement: req.to_string(),
            mandatory_chain: parent_mandatory && req == "REQUIRED",
            config_id: config_id_of(&exec).map(str::to_string),
        });
    }
}

/// Validate any authentication flow binding fields present in a realm update.
///
/// Changing any flow binding requires the same vouching privilege as modifying
/// authentication flows directly, and any referenced flow alias must exist in
/// the realm (or be the built-in default for that binding).
pub(super) async fn check_flow_bindings(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<()> {
    let any_present = FLOW_BINDING_DEFAULTS
        .iter()
        .any(|(binding, _)| body.get(*binding).is_some_and(|v| !v.is_null()));
    if !any_present {
        return Ok(());
    }
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(db("loading authentication flows"))?;
    let all = merged_flows(org_id, &document);
    for (binding, default_alias) in FLOW_BINDING_DEFAULTS {
        let Some(raw) = body.get(binding).filter(|v| !v.is_null()) else {
            continue;
        };
        let wanted = raw
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| KcError::bad_request(format!("{binding}: a non-empty string")))?;
        let current = document
            .get(binding)
            .and_then(Value::as_str)
            .unwrap_or(default_alias);
        if wanted != current {
            admin.check_vouching()?;
        }
        let exists = wanted == default_alias
            || all.iter().any(|flow| {
                flow.get("topLevel")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
                    && flow.get("alias").and_then(Value::as_str) == Some(wanted)
            });
        if !exists {
            return Err(KcError::bad_request(format!(
                "{binding}: authentication flow `{wanted}` does not exist"
            )));
        }
        if binding == "browserFlow" {
            validate_x509_flow_combination(&all, wanted, "auth-x509-client-username-form")
                .map_err(KcError::bad_request)?;
        } else if binding == "directGrantFlow" {
            validate_x509_flow_combination(&all, wanted, "direct-grant-auth-x509-username")
                .map_err(KcError::bad_request)?;
        }
    }
    Ok(())
}

const COMBINED_X509_PASSWORD_ERR: &str =
    "Combining REQUIRED X.509 authentication with REQUIRED password or passkey authentication, or placing X.509/password/passkey in a CONDITIONAL subflow with X.509, is not supported";

const INVALID_FLOW_GRAPH_ERR: &str =
    "Authentication flow contains a missing, cyclic, or excessively nested active subflow";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FlowAuthSummary {
    has_active_x509: bool,
    has_active_password: bool,
    has_active_passkey: bool,
    requires_x509: bool,
    requires_password: bool,
    requires_passkey: bool,
    allows_x509_alone: bool,
    allows_password_without_x509: bool,
    allows_passkey_without_x509: bool,
    has_conditional_password_or_passkey: bool,
    has_combined_required: bool,
    has_invalid_subflow: bool,
    /// `Some(config_id)` for the first reachable X.509 execution along an
    /// `allows_x509_alone` branch (`Some(None)` if it uses default config).
    x509_config_id: Option<Option<String>>,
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

fn summarize_x509_flow_rec(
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
            FlowAuthSummary {
                has_active_x509: is_x509,
                has_active_password: is_pwd,
                has_active_passkey: is_passkey,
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
        c.has_active_password || c.has_active_passkey || c.has_conditional_password_or_passkey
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

    let has_combined_required = child_combined
        || (req_x509 && (req_pwd || req_passkey))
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

fn summarize_x509_flow(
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

fn validate_x509_flow_combination(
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

fn validate_all_x509_flow_combinations(flows: &[Value]) -> Result<(), Error> {
    for flow in flows {
        let Some(alias) = flow.get("alias").and_then(Value::as_str) else {
            continue;
        };
        for provider in [
            "auth-x509-client-username-form",
            "direct-grant-auth-x509-username",
        ] {
            validate_x509_flow_combination(flows, alias, provider).map_err(Error::bad_request)?;
        }
    }
    Ok(())
}

fn collect_runtime_executions(flows: &[Value], root_alias: &str) -> Option<Vec<RuntimeExecution>> {
    let root = flows
        .iter()
        .find(|f| f.get("alias").and_then(Value::as_str) == Some(root_alias))?;
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    collect_runtime_executions_rec(flows, root, true, 0, &mut out, &mut visited);
    Some(out)
}

pub(crate) async fn mfa_required(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<bool, crate::ApiError> {
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading authentication flows", e))?;
    let binding = document
        .get("browserFlow")
        .and_then(Value::as_str)
        .unwrap_or("browser");
    let all = merged_flows(org_id, &document);
    let Some(executions) = collect_runtime_executions(&all, binding) else {
        // Fail closed: an unresolvable bound browserFlow must never silently
        // downgrade mandatory MFA enforcement.
        return Ok(true);
    };
    let required = executions.iter().any(|execution| {
        matches!(
            execution.provider.as_str(),
            "auth-otp-form" | "webauthn-authenticator"
        ) && execution.mandatory_chain
    });
    Ok(required)
}

/// Whether `webauthn-authenticator-passwordless` is enabled in the realm's
/// bound browser flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PasskeyPasswordlessMode {
    Disabled,
    Alternative,
    Required,
}

/// Browser sign-in methods enabled by the realm's bound `browserFlow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BrowserLoginMethods {
    pub password_enabled: bool,
    pub passkey_passwordless: PasskeyPasswordlessMode,
    /// Two-step identifier-first login (`auth-username-form` enabled in the
    /// bound browser flow).
    pub identifier_first: bool,
    /// Whether `auth-x509-client-username-form` is enabled in the bound browser flow.
    pub x509_enabled: bool,
    /// Whether `auth-x509-client-username-form` is strictly REQUIRED in the bound browser flow.
    pub x509_required: bool,
}

impl Default for BrowserLoginMethods {
    fn default() -> Self {
        Self {
            password_enabled: true,
            passkey_passwordless: PasskeyPasswordlessMode::Disabled,
            identifier_first: false,
            x509_enabled: false,
            x509_required: false,
        }
    }
}

/// Active X.509 user certificate authenticator in a realm's bound flow.
#[derive(Clone, Debug)]
pub(crate) struct ResolvedX509Flow {
    pub required: bool,
    /// Whether the same flow also contains an active password authenticator
    /// (`auth-username-password-form` / `auth-password-form` for browser, or
    /// `direct-grant-validate-password` for direct grant) that may serve as an
    /// alternative when `required` is `false`.
    pub password_allowed: bool,
    pub config: hekatekey_identity::mtls::X509UserAuthConfig,
}

fn resolve_x509_config_by_ref(
    configs: &[Value],
    cfg_ref: Option<&str>,
) -> Result<hekatekey_identity::mtls::X509UserAuthConfig, crate::ApiError> {
    let Some(cfg_ref) = cfg_ref else {
        return Ok(hekatekey_identity::mtls::X509UserAuthConfig::default());
    };
    let Some(found) = configs.iter().find(|c| {
        c.get("id").and_then(Value::as_str) == Some(cfg_ref)
            || c.get("alias").and_then(Value::as_str) == Some(cfg_ref)
    }) else {
        // Fail closed if an execution references a missing config id.
        return Err(crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            "X.509 authenticator references a missing configuration",
        ));
    };
    let Some(map) = found.get("config").and_then(Value::as_object) else {
        return Ok(hekatekey_identity::mtls::X509UserAuthConfig::default());
    };
    hekatekey_identity::mtls::X509UserAuthConfig::from_map(map)
        .map_err(|e| crate::ApiError::new(StatusCode::BAD_REQUEST, e))
}

/// Resolve `auth-x509-client-username-form` from `org_id`'s bound `browserFlow`.
pub(crate) async fn x509_browser_config(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Option<ResolvedX509Flow>, crate::ApiError> {
    resolve_x509_flow(
        state,
        org_id,
        "browserFlow",
        "browser",
        "auth-x509-client-username-form",
    )
    .await
}

/// Resolve `direct-grant-auth-x509-username` from `org_id`'s bound `directGrantFlow`.
pub(crate) async fn x509_direct_grant_config(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<Option<ResolvedX509Flow>, crate::ApiError> {
    resolve_x509_flow(
        state,
        org_id,
        "directGrantFlow",
        "direct grant",
        "direct-grant-auth-x509-username",
    )
    .await
}

async fn resolve_x509_flow(
    state: &HekatekeyState,
    org_id: Uuid,
    binding_field: &str,
    default_alias: &str,
    provider_id: &str,
) -> Result<Option<ResolvedX509Flow>, crate::ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(None);
    };
    let document = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading authentication flows", e))?;
    let binding = document
        .get(binding_field)
        .and_then(Value::as_str)
        .unwrap_or(default_alias);
    let all = merged_flows(org_id, &document);
    let Some(summary) = summarize_x509_flow(&all, binding, provider_id) else {
        return Ok(None);
    };
    if summary.has_invalid_subflow {
        return Err(crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            INVALID_FLOW_GRAPH_ERR,
        ));
    }
    if summary.has_combined_required {
        return Err(crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            COMBINED_X509_PASSWORD_ERR,
        ));
    }
    if !summary.allows_x509_alone {
        return Ok(None);
    }
    let configs = stored_configs(&document);
    let cfg_ref = summary.x509_config_id.as_ref().and_then(|c| c.as_deref());
    let config = resolve_x509_config_by_ref(&configs, cfg_ref)?;
    Ok(Some(ResolvedX509Flow {
        required: summary.requires_x509,
        password_allowed: summary.allows_password_without_x509,
        config,
    }))
}

pub(crate) async fn browser_login_methods(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<BrowserLoginMethods, crate::ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(BrowserLoginMethods::default());
    };
    let document = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading authentication flows", e))?;
    let binding = document
        .get("browserFlow")
        .and_then(Value::as_str)
        .unwrap_or("browser");
    let all = merged_flows(org_id, &document);
    let x509_summary =
        summarize_x509_flow(&all, binding, "auth-x509-client-username-form").unwrap_or_default();
    if x509_summary.has_invalid_subflow {
        return Err(crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            INVALID_FLOW_GRAPH_ERR,
        ));
    }
    if x509_summary.has_combined_required {
        return Err(crate::ApiError::new(
            StatusCode::BAD_REQUEST,
            COMBINED_X509_PASSWORD_ERR,
        ));
    }
    let Some(executions) = collect_runtime_executions(&all, binding) else {
        return Ok(BrowserLoginMethods {
            password_enabled: false,
            passkey_passwordless: PasskeyPasswordlessMode::Required,
            identifier_first: false,
            x509_enabled: false,
            x509_required: false,
        });
    };
    if executions.is_empty() {
        return Ok(BrowserLoginMethods::default());
    }
    let find_exec = |name: &str| executions.iter().find(|e| e.provider == name);
    let x509_required = x509_summary.requires_x509;
    let x509_enabled = x509_summary.allows_x509_alone;
    // Gate passwordless passkey login on tree-scoped `allows_passkey_without_x509`
    // whenever X.509 is active in the bound flow (not merely on top-level
    // `x509_required`), so an ALTERNATIVE subflow requiring X.509 alongside
    // `auth-cookie` never offers or accepts passkey sign-in without a certificate.
    let passkey_passwordless =
        if x509_required || (x509_enabled && !x509_summary.allows_passkey_without_x509) {
            PasskeyPasswordlessMode::Disabled
        } else if x509_enabled {
            PasskeyPasswordlessMode::Alternative
        } else {
            match find_exec("webauthn-authenticator-passwordless") {
                Some(exec) if exec.mandatory_chain => PasskeyPasswordlessMode::Required,
                Some(exec) if matches!(exec.requirement.as_str(), "REQUIRED" | "ALTERNATIVE") => {
                    PasskeyPasswordlessMode::Alternative
                }
                _ => PasskeyPasswordlessMode::Disabled,
            }
        };
    let password_disabled =
        find_exec("auth-username-password-form").is_some_and(|exec| exec.requirement == "DISABLED");
    // When X.509 is REQUIRED or passkey-passwordless is REQUIRED, password-only
    // sign-in is never accepted. When X.509 is enabled, password sign-in is only
    // enabled if a password-only branch without X.509 exists in the bound flow tree.
    let password_enabled = if x509_required {
        false
    } else if x509_enabled {
        x509_summary.allows_password_without_x509
            && passkey_passwordless != PasskeyPasswordlessMode::Required
    } else {
        match passkey_passwordless {
            PasskeyPasswordlessMode::Required => false,
            PasskeyPasswordlessMode::Alternative => !password_disabled,
            PasskeyPasswordlessMode::Disabled => true,
        }
    };
    let identifier_first = password_enabled
        && find_exec("auth-username-form")
            .is_some_and(|exec| matches!(exec.requirement.as_str(), "REQUIRED" | "ALTERNATIVE"));
    Ok(BrowserLoginMethods {
        password_enabled,
        passkey_passwordless,
        identifier_first,
        x509_enabled,
        x509_required,
    })
}

/// Whether `registration-password-action` requires a password during initial
/// self-registration in `org_id`'s bound `registrationFlow`.
///
/// Defaults to `true`. Returns `false` when the bound `registrationFlow`
/// disables (or omits) `registration-password-action`, enabling passwordless
/// registration ("set password after email verification").
pub(crate) async fn registration_password_required(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<bool, crate::ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(true);
    };
    let document = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading authentication flows", e))?;
    let binding = document
        .get("registrationFlow")
        .and_then(Value::as_str)
        .unwrap_or("registration");
    let all = merged_flows(org_id, &document);
    let Some(executions) = collect_runtime_executions(&all, binding) else {
        // Fail closed: require a password if the bound registrationFlow cannot
        // be resolved.
        return Ok(true);
    };
    if executions.is_empty() {
        return Ok(true);
    }
    Ok(executions.iter().any(|exec| {
        exec.provider == "registration-password-action" && exec.requirement != "DISABLED"
    }))
}

/// Effective configuration of a realm's bound `resetCredentialsFlow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResetCredentialsFlow {
    /// Whether `reset-credentials-choose-user` is active (`REQUIRED` or `ALTERNATIVE`).
    pub choose_user_enabled: bool,
    /// Whether `reset-credential-email` is active (`REQUIRED` or `ALTERNATIVE`).
    pub email_enabled: bool,
    /// Whether `reset-password` is active (`REQUIRED` or `ALTERNATIVE`).
    pub reset_password_enabled: bool,
    /// Whether the active executions follow the required verification order:
    /// `reset-credentials-choose-user` -> `reset-credential-email` -> `reset-password`.
    pub ordered: bool,
    /// `true` when any active `REQUIRED` execution (at top level or inside a
    /// non-`DISABLED` subflow) uses a provider outside the three built-in
    /// reset-credentials authenticators (e.g. `deny-access-authenticator`,
    /// `auth-otp-form`, `reset-otp`, or an unknown provider), causing
    /// evaluation to fail closed.
    pub has_unsupported_required: bool,
    /// Optional reset link lifespan (seconds, strictly within `60..=86_400`)
    /// configured on the `reset-credential-email` execution's authenticator
    /// config (`linkLifespan` or `tokenLifespan`).
    pub email_link_ttl_seconds: Option<i64>,
}

impl Default for ResetCredentialsFlow {
    fn default() -> Self {
        Self {
            choose_user_enabled: true,
            email_enabled: true,
            reset_password_enabled: true,
            ordered: true,
            has_unsupported_required: false,
            email_link_ttl_seconds: None,
        }
    }
}

impl ResetCredentialsFlow {
    /// Fail-closed state used when the bound `resetCredentialsFlow` cannot be
    /// resolved.
    pub(crate) const fn disabled() -> Self {
        Self {
            choose_user_enabled: false,
            email_enabled: false,
            reset_password_enabled: false,
            ordered: false,
            has_unsupported_required: false,
            email_link_ttl_seconds: None,
        }
    }

    /// Whether self-service email-verified password reset is permitted by the
    /// bound flow. All three steps must be active in order and no unsupported
    /// `REQUIRED` authenticator may be active in the flow.
    pub(crate) const fn self_service_allowed(&self) -> bool {
        self.choose_user_enabled
            && self.email_enabled
            && self.reset_password_enabled
            && self.ordered
            && !self.has_unsupported_required
    }
}

fn evaluate_reset_credentials_flow(org_id: Uuid, document: &Value) -> ResetCredentialsFlow {
    let binding = document
        .get("resetCredentialsFlow")
        .and_then(Value::as_str)
        .unwrap_or("reset credentials");
    let all = merged_flows(org_id, document);
    let Some(executions) = collect_runtime_executions(&all, binding) else {
        // Fail closed: an unresolvable bound resetCredentialsFlow must never
        // silently permit password resets.
        return ResetCredentialsFlow::disabled();
    };
    let is_active =
        |exec: &RuntimeExecution| matches!(exec.requirement.as_str(), "REQUIRED" | "ALTERNATIVE");
    let choose_idx = executions
        .iter()
        .position(|e| e.provider == "reset-credentials-choose-user" && is_active(e));
    let email_idx = executions
        .iter()
        .position(|e| e.provider == "reset-credential-email" && is_active(e));
    let reset_idx = executions
        .iter()
        .position(|e| e.provider == "reset-password" && is_active(e));

    let ordered = match (choose_idx, email_idx, reset_idx) {
        (Some(c), Some(e), Some(r)) => c < e && e < r,
        _ => false,
    };
    let has_unsupported_required = executions.iter().any(|e| {
        e.requirement == "REQUIRED"
            && !matches!(
                e.provider.as_str(),
                "reset-credentials-choose-user" | "reset-credential-email" | "reset-password"
            )
    });

    let configs = stored_configs(document);
    let email_link_ttl_seconds = email_idx
        .and_then(|idx| executions[idx].config_id.as_deref())
        .and_then(|cid| {
            configs
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(cid))
        })
        .and_then(|cfg| cfg.get("config").and_then(Value::as_object))
        .and_then(|map| {
            map.get("linkLifespan")
                .or_else(|| map.get("tokenLifespan"))
                .and_then(Value::as_str)
        })
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|secs| (60..=86_400).contains(secs));

    ResetCredentialsFlow {
        choose_user_enabled: choose_idx.is_some(),
        email_enabled: email_idx.is_some(),
        reset_password_enabled: reset_idx.is_some(),
        ordered,
        has_unsupported_required,
        email_link_ttl_seconds,
    }
}

/// Evaluate `org_id`'s bound `resetCredentialsFlow` (`reset-credentials-choose-user`,
/// `reset-credential-email`, `reset-password`).
pub(crate) async fn reset_credentials_flow(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<ResetCredentialsFlow, crate::ApiError> {
    let Some(keycloak) = state.storage.keycloak.as_deref() else {
        return Ok(ResetCredentialsFlow::default());
    };
    let document = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("reading authentication flows", e))?;
    Ok(evaluate_reset_credentials_flow(org_id, &document))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_copy_alias_respects_max_len_and_utf8_boundaries() {
        let long_utf8 = "é".repeat(200); // 400 bytes
        let copied = bounded_copy_alias(&long_utf8, "deadbeef");
        assert!(copied.len() <= MAX_ALIAS_LEN);
        assert!(copied.ends_with(" copy deadbeef"));
    }

    #[test]
    fn missing_flow_alias_returns_none_for_fail_closed_evaluation() {
        let flows = built_ins(Uuid::nil());
        assert!(collect_runtime_executions(&flows, "browser").is_some());
        assert!(collect_runtime_executions(&flows, "no-such-flow").is_none());
    }

    #[test]
    fn reset_credentials_flow_honors_executions_order_config_and_fail_closed() {
        let org_id = Uuid::nil();
        let default_eval = evaluate_reset_credentials_flow(org_id, &json!({}));
        assert_eq!(default_eval, ResetCredentialsFlow::default());
        assert!(default_eval.self_service_allowed());

        // Missing bound flow fails closed.
        let missing = evaluate_reset_credentials_flow(
            org_id,
            &json!({ "resetCredentialsFlow": "does-not-exist" }),
        );
        assert_eq!(missing, ResetCredentialsFlow::disabled());
        assert!(!missing.self_service_allowed());

        // Disabling reset-credential-email disables self-service reset.
        let no_email = evaluate_reset_credentials_flow(
            org_id,
            &json!({
                "resetCredentialsFlow": "custom-reset",
                "authenticationFlows": [{
                    "id": "f1",
                    "alias": "custom-reset",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "e2", "providerId": "reset-credential-email", "requirement": "DISABLED", "priority": 20 },
                        { "id": "e3", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                    ]
                }]
            }),
        );
        assert!(no_email.choose_user_enabled);
        assert!(!no_email.email_enabled);
        assert!(no_email.reset_password_enabled);
        assert!(!no_email.self_service_allowed());

        // Misordered reset-password before reset-credential-email is refused.
        let wrong_order = evaluate_reset_credentials_flow(
            org_id,
            &json!({
                "resetCredentialsFlow": "bad-order",
                "authenticationFlows": [{
                    "id": "f2",
                    "alias": "bad-order",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "e3", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 20 },
                        { "id": "e2", "providerId": "reset-credential-email", "requirement": "REQUIRED", "priority": 30 }
                    ]
                }]
            }),
        );
        assert!(!wrong_order.ordered);
        assert!(!wrong_order.self_service_allowed());

        // Valid config on reset-credential-email sets email_link_ttl_seconds; out-of-bounds ignored.
        let with_cfg = evaluate_reset_credentials_flow(
            org_id,
            &json!({
                "resetCredentialsFlow": "custom-ttl",
                "authenticationFlows": [{
                    "id": "f3",
                    "alias": "custom-ttl",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "e2", "providerId": "reset-credential-email", "requirement": "REQUIRED", "priority": 20, "authenticatorConfig": "cfg-1" },
                        { "id": "e3", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                    ]
                }],
                "authenticatorConfig": [{
                    "id": "cfg-1",
                    "alias": "short-reset",
                    "config": { "linkLifespan": "180" }
                }]
            }),
        );
        assert!(with_cfg.self_service_allowed());
        assert_eq!(with_cfg.email_link_ttl_seconds, Some(180));

        let bad_ttl = evaluate_reset_credentials_flow(
            org_id,
            &json!({
                "resetCredentialsFlow": "bad-ttl",
                "authenticationFlows": [{
                    "id": "f4",
                    "alias": "bad-ttl",
                    "topLevel": true,
                    "builtIn": false,
                    "authenticationExecutions": [
                        { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                        { "id": "e2", "providerId": "reset-credential-email", "requirement": "REQUIRED", "priority": 20, "authenticatorConfig": "cfg-2" },
                        { "id": "e3", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                    ]
                }],
                "authenticatorConfig": [{
                    "id": "cfg-2",
                    "alias": "too-short",
                    "config": { "linkLifespan": "5" }
                }]
            }),
        );
        assert!(bad_ttl.self_service_allowed());
        assert_eq!(bad_ttl.email_link_ttl_seconds, None);

        // Unsupported REQUIRED execution (top-level or in non-disabled subflow) fails closed.
        for extra_provider in ["deny-access-authenticator", "auth-otp-form", "reset-otp"] {
            let blocked = evaluate_reset_credentials_flow(
                org_id,
                &json!({
                    "resetCredentialsFlow": "with-extra-required",
                    "authenticationFlows": [{
                        "id": "f5",
                        "alias": "with-extra-required",
                        "topLevel": true,
                        "builtIn": false,
                        "authenticationExecutions": [
                            { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                            { "id": "e2", "providerId": "reset-credential-email", "requirement": "REQUIRED", "priority": 20 },
                            { "id": "e3", "providerId": extra_provider, "requirement": "REQUIRED", "priority": 25 },
                            { "id": "e4", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                        ]
                    }]
                }),
            );
            assert!(blocked.has_unsupported_required, "{extra_provider}");
            assert!(!blocked.self_service_allowed(), "{extra_provider}");
        }

        // Unsupported REQUIRED inside a DISABLED subflow is ignored, whereas inside an
        // active subflow it fails closed.
        for (sub_req, expect_allowed) in [
            ("DISABLED", true),
            ("ALTERNATIVE", false),
            ("REQUIRED", false),
        ] {
            let subflow_eval = evaluate_reset_credentials_flow(
                org_id,
                &json!({
                    "resetCredentialsFlow": "with-subflow",
                    "authenticationFlows": [
                        {
                            "id": "f6",
                            "alias": "with-subflow",
                            "topLevel": true,
                            "builtIn": false,
                            "authenticationExecutions": [
                                { "id": "e1", "providerId": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                                { "id": "e2", "providerId": "reset-credential-email", "requirement": "REQUIRED", "priority": 20 },
                                { "id": "esub", "authenticatorFlow": true, "flowId": "sub1", "requirement": sub_req, "priority": 25 },
                                { "id": "e4", "providerId": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                            ]
                        },
                        {
                            "id": "sub1",
                            "alias": "extra-sub",
                            "topLevel": false,
                            "builtIn": false,
                            "authenticationExecutions": [
                                { "id": "es1", "providerId": "auth-otp-form", "requirement": "REQUIRED", "priority": 10 }
                            ]
                        }
                    ]
                }),
            );
            assert_eq!(
                subflow_eval.self_service_allowed(),
                expect_allowed,
                "subflow requirement {sub_req}"
            );
        }
    }

    #[test]
    fn summarize_x509_flow_enforces_scope_and_combined_required_rules() {
        let browser_provider = "auth-x509-client-username-form";
        let dg_provider = "direct-grant-auth-x509-username";

        // 1. Top-level REQUIRED X.509 + REQUIRED password -> combined_required = true.
        let top = vec![json!({
            "id": "root",
            "alias": "top-combined",
            "topLevel": true,
            "authenticationExecutions": [
                { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                { "id": "e2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
            ]
        })];
        let s = summarize_x509_flow(&top, "top-combined", browser_provider).unwrap();
        assert!(s.has_combined_required);
        assert!(!s.allows_password_without_x509);
        assert!(!s.allows_x509_alone);

        // 2. REQUIRED subflow combining REQUIRED X.509 + REQUIRED password -> combined_required = true.
        let req_sub = vec![
            json!({
                "id": "root",
                "alias": "req-sub-combined",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "esub", "authenticatorFlow": true, "flowId": "sub", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
            json!({
                "id": "sub",
                "alias": "sub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": dg_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 20 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&req_sub, "req-sub-combined", dg_provider).unwrap();
        assert!(s.has_combined_required);

        // 3. ALTERNATIVE `forms` subflow combining REQUIRED X.509 + REQUIRED password -> combined_required = true.
        let alt_forms = vec![
            json!({
                "id": "root",
                "alias": "alt-forms-combined",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ecookie", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                    { "id": "eforms", "authenticatorFlow": true, "flowId": "forms", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            }),
            json!({
                "id": "forms",
                "alias": "forms",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&alt_forms, "alt-forms-combined", browser_provider).unwrap();
        assert!(s.has_combined_required);
        assert!(!s.allows_password_without_x509);

        // 4. Rule B: ALTERNATIVE subflow with REQUIRED X.509 + ALTERNATIVE password sibling
        //    (and another alternative) -> password inside that subflow CANNOT run without X.509.
        let rule_b = vec![
            json!({
                "id": "root",
                "alias": "rule-b",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "esub", "authenticatorFlow": true, "flowId": "sub", "requirement": "ALTERNATIVE", "priority": 10 }
                ]
            }),
            json!({
                "id": "sub",
                "alias": "sub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "auth-username-password-form", "requirement": "ALTERNATIVE", "priority": 20 },
                    { "id": "e3", "providerId": "auth-otp-form", "requirement": "ALTERNATIVE", "priority": 30 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&rule_b, "rule-b", browser_provider).unwrap();
        assert!(!s.allows_password_without_x509);

        // 5. Valid alternative branches: ALTERNATIVE X.509 subflow (REQUIRED X.509) alongside
        //    separate ALTERNATIVE password subflow -> both branches cleanly allowed!
        let split_alts = vec![
            json!({
                "id": "root",
                "alias": "split-alts",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ex509", "authenticatorFlow": true, "flowId": "x509sub", "requirement": "ALTERNATIVE", "priority": 10 },
                    { "id": "epwd", "authenticatorFlow": true, "flowId": "pwdsub", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            }),
            json!({
                "id": "x509sub",
                "alias": "x509sub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
            json!({
                "id": "pwdsub",
                "alias": "pwdsub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&split_alts, "split-alts", browser_provider).unwrap();
        assert!(!s.has_combined_required);
        assert!(!s.has_invalid_subflow);
        assert!(!s.requires_x509);
        assert!(s.allows_x509_alone);
        assert!(s.allows_password_without_x509);

        // 6. Missing active subflow -> fails closed (has_invalid_subflow = true).
        let missing_sub = vec![json!({
            "id": "root",
            "alias": "missing-sub",
            "topLevel": true,
            "authenticationExecutions": [
                { "id": "e1", "authenticatorFlow": true, "flowId": "does-not-exist", "requirement": "REQUIRED", "priority": 10 }
            ]
        })];
        let s = summarize_x509_flow(&missing_sub, "missing-sub", browser_provider).unwrap();
        assert!(s.has_invalid_subflow);
        assert!(!s.allows_password_without_x509);
        assert!(!s.allows_x509_alone);
        assert!(
            validate_x509_flow_combination(&missing_sub, "missing-sub", browser_provider).is_err()
        );

        // 7. DISABLED missing subflow is ignored cleanly.
        let disabled_missing = vec![json!({
            "id": "root",
            "alias": "disabled-missing",
            "topLevel": true,
            "authenticationExecutions": [
                { "id": "e1", "authenticatorFlow": true, "flowId": "does-not-exist", "requirement": "DISABLED", "priority": 10 },
                { "id": "e2", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
            ]
        })];
        let s =
            summarize_x509_flow(&disabled_missing, "disabled-missing", browser_provider).unwrap();
        assert!(!s.has_invalid_subflow);
        assert!(validate_x509_flow_combination(
            &disabled_missing,
            "disabled-missing",
            browser_provider
        )
        .is_ok());

        // 8. Cyclic subflow reference -> fails closed (has_invalid_subflow = true).
        let cyclic = vec![
            json!({
                "id": "root",
                "alias": "cyclic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "e1", "authenticatorFlow": true, "flowId": "sub-a", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
            json!({
                "id": "sub-a",
                "alias": "sub-a",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e2", "authenticatorFlow": true, "flowId": "root", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&cyclic, "cyclic-flow", dg_provider).unwrap();
        assert!(s.has_invalid_subflow);
        assert!(!s.allows_password_without_x509);
        assert!(validate_x509_flow_combination(&cyclic, "cyclic-flow", dg_provider).is_err());

        // 9. Depth overflow (> MAX_FLOW_DEPTH = 8) -> fails closed (has_invalid_subflow = true).
        let mut deep_flows = Vec::new();
        for i in 0..=(MAX_FLOW_DEPTH + 1) {
            let id = format!("lvl-{i}");
            let next_id = format!("lvl-{}", i + 1);
            let execs = if i <= MAX_FLOW_DEPTH {
                vec![json!({
                    "id": format!("e-{i}"),
                    "authenticatorFlow": true,
                    "flowId": next_id,
                    "requirement": "REQUIRED",
                    "priority": 10
                })]
            } else {
                vec![json!({
                    "id": format!("e-{i}"),
                    "providerId": dg_provider,
                    "requirement": "REQUIRED",
                    "priority": 10
                })]
            };
            deep_flows.push(json!({
                "id": id,
                "alias": if i == 0 { "deep-flow".to_string() } else { format!("deep-{i}") },
                "topLevel": i == 0,
                "authenticationExecutions": execs,
            }));
        }
        let s = summarize_x509_flow(&deep_flows, "deep-flow", dg_provider).unwrap();
        assert!(s.has_invalid_subflow);
        assert!(!s.allows_password_without_x509);
        assert!(validate_x509_flow_combination(&deep_flows, "deep-flow", dg_provider).is_err());

        // 10. Passkey inside ALTERNATIVE subflow alongside REQUIRED X.509 (with
        //     top-level auth-cookie ALTERNATIVE):
        //     (a) ALTERNATIVE passkey -> passkey MUST NOT be allowed without X.509.
        let sub_x509_alt_pk = vec![
            json!({
                "id": "root",
                "alias": "sub-x509-alt-pk",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ec", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                    { "id": "esub", "authenticatorFlow": true, "flowId": "forms", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            }),
            json!({
                "id": "forms",
                "alias": "forms",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "webauthn-authenticator-passwordless", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&sub_x509_alt_pk, "sub-x509-alt-pk", browser_provider).unwrap();
        assert!(!s.has_combined_required);
        assert!(s.allows_x509_alone);
        assert!(!s.allows_passkey_without_x509);
        assert!(!s.allows_password_without_x509);

        //     (b) REQUIRED passkey alongside REQUIRED X.509 inside ALTERNATIVE subflow -> combined_required!
        let sub_x509_req_pk = vec![
            json!({
                "id": "root",
                "alias": "sub-x509-req-pk",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ec", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                    { "id": "esub", "authenticatorFlow": true, "flowId": "forms", "requirement": "ALTERNATIVE", "priority": 20 }
                ]
            }),
            json!({
                "id": "forms",
                "alias": "forms",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "e1", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "e2", "providerId": "webauthn-authenticator-passwordless", "requirement": "REQUIRED", "priority": 20 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&sub_x509_req_pk, "sub-x509-req-pk", browser_provider).unwrap();
        assert!(s.has_combined_required);
        assert!(!s.allows_x509_alone);
        assert!(!s.allows_passkey_without_x509);
        assert!(validate_x509_flow_combination(
            &sub_x509_req_pk,
            "sub-x509-req-pk",
            browser_provider
        )
        .is_err());

        // 11. ALTERNATIVE X.509 alongside REQUIRED password at the same level
        //     (browser and direct grant): ALTERNATIVE X.509 is ignored per Keycloak
        //     DefaultAuthenticationFlow semantics, so X.509 MUST NOT be allowed alone.
        let alt_x509_req_pwd = vec![json!({
            "id": "root",
            "alias": "alt-x509-req-pwd",
            "topLevel": true,
            "authenticationExecutions": [
                { "id": "ec", "providerId": "auth-cookie", "requirement": "ALTERNATIVE", "priority": 10 },
                { "id": "ex", "providerId": browser_provider, "requirement": "ALTERNATIVE", "priority": 20 },
                { "id": "ep", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 30 }
            ]
        })];
        let s =
            summarize_x509_flow(&alt_x509_req_pwd, "alt-x509-req-pwd", browser_provider).unwrap();
        assert!(!s.has_combined_required);
        assert!(!s.allows_x509_alone);
        assert!(s.allows_password_without_x509);

        let dg_alt_x509_req_pwd = vec![json!({
            "id": "root",
            "alias": "dg-alt-x509-req-pwd",
            "topLevel": true,
            "authenticationExecutions": [
                { "id": "eu", "providerId": "direct-grant-validate-username", "requirement": "ALTERNATIVE", "priority": 10 },
                { "id": "ex", "providerId": dg_provider, "requirement": "ALTERNATIVE", "priority": 20 },
                { "id": "ep", "providerId": "direct-grant-validate-password", "requirement": "REQUIRED", "priority": 30 }
            ]
        })];
        let s =
            summarize_x509_flow(&dg_alt_x509_req_pwd, "dg-alt-x509-req-pwd", dg_provider).unwrap();
        assert!(!s.has_combined_required);
        assert!(!s.allows_x509_alone);
        assert!(s.allows_password_without_x509);

        // 12. CONDITIONAL subflow containing X.509, or CONDITIONAL subflow with
        //     password/passkey combined with X.509 -> fails closed (400).
        let cond_x509 = vec![
            json!({
                "id": "root",
                "alias": "cond-x509",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ep", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 },
                    { "id": "ec", "authenticatorFlow": true, "flowId": "csub", "requirement": "CONDITIONAL", "priority": 20 }
                ]
            }),
            json!({
                "id": "csub",
                "alias": "csub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "ex", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
        ];
        let s = summarize_x509_flow(&cond_x509, "cond-x509", browser_provider).unwrap();
        assert!(s.has_combined_required);
        assert!(validate_x509_flow_combination(&cond_x509, "cond-x509", browser_provider).is_err());

        let x509_with_cond_pwd = vec![
            json!({
                "id": "root",
                "alias": "x509-cond-pwd",
                "topLevel": true,
                "authenticationExecutions": [
                    { "id": "ex", "providerId": browser_provider, "requirement": "REQUIRED", "priority": 10 },
                    { "id": "ec", "authenticatorFlow": true, "flowId": "csub", "requirement": "CONDITIONAL", "priority": 20 }
                ]
            }),
            json!({
                "id": "csub",
                "alias": "csub",
                "topLevel": false,
                "authenticationExecutions": [
                    { "id": "ep", "providerId": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 }
                ]
            }),
        ];
        let s =
            summarize_x509_flow(&x509_with_cond_pwd, "x509-cond-pwd", browser_provider).unwrap();
        assert!(s.has_combined_required);
        assert!(validate_x509_flow_combination(
            &x509_with_cond_pwd,
            "x509-cond-pwd",
            browser_provider
        )
        .is_err());
    }
}
