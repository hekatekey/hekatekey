//! Authentication flows and their executions, persisted in the realm document.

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
            match all
                .iter_mut()
                .find(|known| known.get("alias").and_then(Value::as_str) == Some(alias))
            {
                Some(known) => *known = flow.clone(),
                None => all.push(flow.clone()),
            }
        }
    }
    all
}

async fn flows(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<Value>> {
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(db("loading authentication flows"))?;
    Ok(merged_flows(org_id, &document))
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

fn validate_executions(executions: &[Value]) -> KcResult<()> {
    for execution in executions {
        let object = execution
            .as_object()
            .ok_or_else(|| KcError::bad_request("authenticationExecutions: an array of objects"))?;
        let requirement = object
            .get("requirement")
            .and_then(Value::as_str)
            .ok_or_else(|| KcError::bad_request("requirement is required"))?;
        if !REQUIREMENTS.contains(&requirement) {
            return Err(KcError::bad_request(
                "requirement: REQUIRED, ALTERNATIVE or DISABLED",
            ));
        }
        let provider = object
            .get("providerId")
            .or_else(|| object.get("authenticator"))
            .and_then(Value::as_str)
            .is_some_and(|provider| !provider.trim().is_empty());
        if !provider {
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
    if let Some(executions) = body.get("authenticationExecutions") {
        let executions = executions
            .as_array()
            .ok_or_else(|| KcError::bad_request("authenticationExecutions: an array"))?;
        validate_executions(executions)?;
    }
    Ok(alias)
}

async fn store_flows(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    change: &(dyn for<'v> Fn(&'v mut Vec<Value>) -> Result<(), Error> + Send + Sync),
    what: Value,
) -> KcResult<()> {
    state
        .keycloak()
        .update_realm_document(realm.org_id, &|document| {
            let mut flows = merged_flows(realm.org_id, document);
            change(&mut flows)?;
            document[FIELD] = Value::Array(flows);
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
    store_flows(
        &state,
        &admin,
        &realm,
        &move |flows| {
            if flows.iter().any(|flow| flow["alias"] == json!(alias)) {
                return Err(Error::Conflict("Authentication flow already exists".into()));
            }
            flows.push(Value::Object(created_flow.clone()));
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
    let mut body = body;
    ensure_execution_ids(realm.org_id, &alias, &mut body);
    let what = json!({ "changes": [FIELD], "id": flow_id });
    store_flows(
        &state,
        &admin,
        &realm,
        &move |flows| {
            let at = flows
                .iter()
                .position(|flow| flow["id"] == json!(flow_id))
                .ok_or_else(|| Error::not_found("authentication flow", flow_id.clone()))?;
            let current = flows[at].clone();
            if current["builtIn"] == json!(true) && current["alias"] != json!(alias) {
                return Err(Error::bad_request("A built-in flow cannot be renamed"));
            }
            if current["alias"] != json!(alias)
                && flows.iter().any(|flow| flow["alias"] == json!(alias))
            {
                return Err(Error::Conflict("Authentication flow already exists".into()));
            }
            let mut replacement = body.clone();
            replacement.insert("id".into(), json!(flow_id));
            replacement.insert("builtIn".into(), current["builtIn"].clone());
            replacement.insert("topLevel".into(), current["topLevel"].clone());
            replacement
                .entry("authenticationExecutions")
                .or_insert_with(|| current["authenticationExecutions"].clone());
            flows[at] = Value::Object(replacement);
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
    let what = json!({ "changes": [FIELD], "id": flow_id });
    store_flows(
        &state,
        &admin,
        &realm,
        &move |flows| {
            let at = flows
                .iter()
                .position(|flow| flow["id"] == json!(flow_id))
                .ok_or_else(|| Error::not_found("authentication flow", flow_id.clone()))?;
            if flows[at]["builtIn"] == json!(true) {
                return Err(Error::bad_request("A built-in flow cannot be deleted"));
            }
            flows.remove(at);
            Ok(())
        },
        what,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let flows = flows(&state, realm.org_id).await?;
    let executions = flow(&flows, &alias, true)?["authenticationExecutions"].clone();
    Ok(Json(executions))
}

pub(super) async fn update_executions(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    let requirement = body
        .get("requirement")
        .and_then(Value::as_str)
        .ok_or_else(|| KcError::bad_request("requirement is required"))?;
    if !REQUIREMENTS.contains(&requirement) {
        return Err(KcError::bad_request(
            "requirement: REQUIRED, ALTERNATIVE or DISABLED",
        ));
    }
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
    store_flows(
        &state,
        &admin,
        &realm,
        &move |flows| {
            let flow = flows
                .iter_mut()
                .find(|flow| flow["alias"] == json!(alias))
                .ok_or_else(|| Error::not_found("authentication flow", alias.clone()))?;
            let executions = flow["authenticationExecutions"]
                .as_array_mut()
                .ok_or_else(|| Error::bad_request("authenticationExecutions: an array"))?;
            let execution = executions
                .iter_mut()
                .find(|execution| {
                    wanted_id
                        .as_ref()
                        .is_some_and(|id| execution["id"] == json!(id))
                        || (wanted_id.is_none()
                            && wanted_provider.as_ref().is_some_and(|provider| {
                                execution["providerId"] == json!(provider)
                                    || execution["authenticator"] == json!(provider)
                            }))
                })
                .ok_or_else(|| {
                    Error::not_found(
                        "authentication execution",
                        wanted_id
                            .clone()
                            .or_else(|| wanted_provider.clone())
                            .unwrap_or_default(),
                    )
                })?;
            execution["requirement"] = requirement.clone();
            Ok(())
        },
        what,
    )
    .await?;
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
            let provider = execution["providerId"]
                .as_str()
                .or_else(|| execution["authenticator"].as_str());
            matches!(provider, Some("auth-otp-form" | "webauthn-authenticator"))
                && execution["requirement"] == json!("REQUIRED")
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
}

impl Default for BrowserLoginMethods {
    fn default() -> Self {
        Self {
            password_enabled: true,
            passkey_passwordless: PasskeyPasswordlessMode::Disabled,
            identifier_first: false,
        }
    }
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
    let Some(executions) = all
        .iter()
        .find(|flow| flow["alias"] == json!(binding))
        .and_then(|flow| flow["authenticationExecutions"].as_array())
    else {
        return Ok(BrowserLoginMethods::default());
    };
    let requirement_of = |name: &str| {
        executions.iter().find_map(|execution| {
            let provider = execution["providerId"]
                .as_str()
                .or_else(|| execution["authenticator"].as_str());
            (provider == Some(name))
                .then(|| execution["requirement"].as_str())
                .flatten()
        })
    };
    let passkey_passwordless = match requirement_of("webauthn-authenticator-passwordless") {
        Some("REQUIRED") => PasskeyPasswordlessMode::Required,
        Some("ALTERNATIVE") => PasskeyPasswordlessMode::Alternative,
        _ => PasskeyPasswordlessMode::Disabled,
    };
    let password_disabled = requirement_of("auth-username-password-form") == Some("DISABLED");
    // When passwordless WebAuthn is REQUIRED, password-only sign-in must not
    // be accepted; when DISABLED, keep password sign-in available so a realm
    // cannot end up with zero local sign-in methods.
    let password_enabled = match passkey_passwordless {
        PasskeyPasswordlessMode::Required => false,
        PasskeyPasswordlessMode::Alternative => !password_disabled,
        PasskeyPasswordlessMode::Disabled => true,
    };
    let identifier_first = password_enabled
        && matches!(
            requirement_of("auth-username-form"),
            Some("REQUIRED" | "ALTERNATIVE")
        );
    Ok(BrowserLoginMethods {
        password_enabled,
        passkey_passwordless,
        identifier_first,
    })
}
