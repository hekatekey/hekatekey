//! Authentication flows and their executions, persisted in the realm document.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{created, db, object, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const FIELD: &str = "authenticationFlows";
const REQUIREMENTS: [&str; 3] = ["REQUIRED", "ALTERNATIVE", "DISABLED"];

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
            ],
        ),
    ]
}

async fn flows(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<Value>> {
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(db("loading authentication flows"))?;
    let mut all = built_ins(org_id);
    if let Some(stored) = document.get(FIELD).and_then(Value::as_array) {
        for flow in stored {
            let alias = flow
                .get("alias")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match all
                .iter_mut()
                .find(|known| known.get("alias").and_then(Value::as_str) == Some(alias))
            {
                Some(known) => *known = flow.clone(),
                None => all.push(flow.clone()),
            }
        }
    }
    Ok(all)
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

fn text(body: &Map<String, Value>, name: &str, required: bool) -> KcResult<String> {
    match body.get(name) {
        Some(Value::String(value)) if !required || !value.trim().is_empty() => {
            Ok(value.trim().to_string())
        }
        _ if !required => Ok(String::new()),
        _ => Err(KcError::bad_request(format!("{name}: a non-empty string"))),
    }
}

fn validate_flow(body: &Map<String, Value>) -> KcResult<String> {
    let alias = text(body, "alias", true)?;
    if alias.len() > 255 {
        return Err(KcError::bad_request("alias: at most 255 characters"));
    }
    for name in ["description", "providerId"] {
        text(body, name, false)?;
    }
    if body
        .get("authenticationExecutions")
        .is_some_and(|value| !value.is_array())
    {
        return Err(KcError::bad_request("authenticationExecutions: an array"));
    }
    Ok(alias)
}

async fn store_flows(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    flows: Vec<Value>,
    what: Value,
) -> KcResult<()> {
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|document| {
            document[FIELD] = Value::Array(flows.clone());
            Ok(())
        })
        .await
        .map_err(db("storing authentication flows"))?;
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

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(Value::Array(flows(&state, realm.org_id).await?)))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let alias = validate_flow(&body)?;
    let mut flows = flows(&state, realm.org_id).await?;
    if flow(&flows, &alias, true).is_ok() {
        return Err(KcError::conflict("Authentication flow already exists"));
    }
    let mut created_flow = body.clone();
    created_flow.insert("id".into(), json!(id(realm.org_id, &alias)));
    created_flow.insert("builtIn".into(), json!(false));
    created_flow.insert("topLevel".into(), json!(true));
    created_flow
        .entry("providerId")
        .or_insert_with(|| json!("basic-flow"));
    created_flow
        .entry("authenticationExecutions")
        .or_insert_with(|| json!([]));
    flows.push(Value::Object(created_flow));
    let what = json!({ "changes": ["authenticationFlows"], "alias": alias });
    store_flows(&state, &admin, &realm, flows, what).await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/authentication/flows/{}",
            realm.name,
            id(realm.org_id, &alias)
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
    let flows = flows(&state, realm.org_id).await?;
    Ok(Json(flow(&flows, &flow_id, false)?.clone()))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, flow_id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let alias = validate_flow(&body)?;
    let mut flows = flows(&state, realm.org_id).await?;
    let current = flow(&flows, &flow_id, false)?.clone();
    if current["builtIn"] == json!(true) && current["alias"] != json!(alias) {
        return Err(KcError::bad_request("A built-in flow cannot be renamed"));
    }
    if current["alias"] != json!(alias) && flow(&flows, &alias, true).is_ok() {
        return Err(KcError::conflict("Authentication flow already exists"));
    }
    let mut replacement = body;
    replacement.insert("id".into(), json!(flow_id));
    replacement.insert("builtIn".into(), current["builtIn"].clone());
    replacement.insert("topLevel".into(), current["topLevel"].clone());
    replacement
        .entry("authenticationExecutions")
        .or_insert_with(|| current["authenticationExecutions"].clone());
    let at = flows
        .iter()
        .position(|item| item["id"] == json!(flow_id))
        .ok_or_else(|| KcError::not_found("Authentication flow not found"))?;
    flows[at] = Value::Object(replacement);
    let what = json!({ "changes": ["authenticationFlows"], "id": flow_id });
    store_flows(&state, &admin, &realm, flows, what).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, flow_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let mut flows = flows(&state, realm.org_id).await?;
    if flow(&flows, &flow_id, false)?["builtIn"] == json!(true) {
        return Err(KcError::bad_request("A built-in flow cannot be deleted"));
    }
    flows.retain(|flow| flow["id"] != json!(flow_id));
    let what = json!({ "changes": ["authenticationFlows"], "id": flow_id });
    store_flows(&state, &admin, &realm, flows, what).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let flows = flows(&state, realm.org_id).await?;
    Ok(Json(flow(&flows, &alias, true)?.clone()))
}

pub(super) async fn update_executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let executions = body
        .get("authenticationExecutions")
        .and_then(Value::as_array)
        .ok_or_else(|| KcError::bad_request("authenticationExecutions: an array"))?;
    for execution in executions {
        let requirement = execution
            .get("requirement")
            .and_then(Value::as_str)
            .ok_or_else(|| KcError::bad_request("requirement is required"))?;
        if !REQUIREMENTS.contains(&requirement) {
            return Err(KcError::bad_request(
                "requirement: REQUIRED, ALTERNATIVE or DISABLED",
            ));
        }
    }
    let mut flows = flows(&state, realm.org_id).await?;
    let at = flows
        .iter()
        .position(|item| item["alias"] == json!(alias))
        .ok_or_else(|| KcError::not_found("Authentication flow not found"))?;
    flows[at]["authenticationExecutions"] = Value::Array(executions.clone());
    let what = json!({ "changes": ["authenticationFlows"], "alias": alias });
    store_flows(&state, &admin, &realm, flows, what).await?;
    Ok(StatusCode::NO_CONTENT)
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
    let required = document
        .get(FIELD)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|flow| flow["alias"] == json!(binding))
        .and_then(|flow| flow["authenticationExecutions"].as_array())
        .into_iter()
        .flatten()
        .any(|execution| {
            matches!(
                execution["providerId"].as_str(),
                Some("auth-otp-form" | "webauthn-authenticator")
            ) && execution["requirement"] == json!("REQUIRED")
        });
    Ok(required)
}
