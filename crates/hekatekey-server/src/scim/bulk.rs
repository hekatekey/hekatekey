//! `/Bulk` (RFC 7644 §3.7).
//!
//! - Limits (`scim.bulk.maxOperations`, `scim.bulk.maxPayloadBytes`) are
//!   published in `/ServiceProviderConfig`; a request over either is
//!   refused whole with 413 and the limit in the error detail.
//! - Operations run one at a time through the same code as the individual
//!   endpoints (so each is audited, conditional on its `version`, and
//!   answers the status it would have alone), and a failure does not stop
//!   the others until `failOnErrors` failures have occurred.
//! - `bulkId:<id>` references in paths and data (extensions included) are
//!   replaced with the ids of the resources created. An operation that
//!   refers to a bulkId not created yet waits for it, so operations may run
//!   out of order, but each still sees exactly the state it would in order.
//!   Circular references are broken by creating the first waiting resource
//!   without its unresolved references and completing it with a PUT once
//!   they resolve; a reference that never resolves (unknown or failed
//!   bulkId) fails its operation with 409.
//! - The response lists every processed operation, in request order: its
//!   `method`, `bulkId`, `location` (except failed POSTs), `version`, the
//!   single-request `status` code, and for failures a `response` holding
//!   the SCIM error (whose `detail` explains it).

use std::collections::{BTreeSet, HashMap};

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use hekatekey_identity::scim::bulk::{
    parse_request, references, strip_unresolved, substitute, BulkMethod, BulkOperation,
};
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::{ScimError, BULK_RESPONSE_SCHEMA};
use serde_json::{json, Value};

use super::http::{read_json, Failure, Reply, ScimResult};
use super::service::{self, Ctx, Outcome};

/// The result of one operation.
#[derive(Debug)]
struct OpResult {
    status: u16,
    location: Option<String>,
    version: Option<String>,
    response: Option<Value>,
    /// The id a successful POST created.
    created: Option<String>,
}

impl OpResult {
    fn failed(error: ScimError, location: Option<String>) -> Self {
        OpResult {
            status: error.status,
            location,
            version: None,
            response: Some(error.to_json()),
            created: None,
        }
    }

    fn succeeded(outcome: Outcome) -> Self {
        let created = (outcome.status == StatusCode::CREATED)
            .then(|| {
                outcome
                    .resource
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .flatten();
        OpResult {
            status: outcome.status.as_u16(),
            location: Some(outcome.location),
            version: Some(outcome.etag),
            response: None,
            created,
        }
    }

    fn is_error(&self) -> bool {
        self.status >= 400
    }
}

/// `(kind, id)` of an operation path: `/Users`, `/Groups/{id}`.
fn target(path: &str) -> Result<(ResourceKind, Option<String>), ScimError> {
    let trimmed = path.trim().trim_start_matches('/');
    let mut segments = trimmed.splitn(2, '/');
    let endpoint = segments.next().unwrap_or_default();
    let kind = ResourceKind::ALL
        .into_iter()
        .find(|kind| {
            kind.endpoint()
                .trim_start_matches('/')
                .eq_ignore_ascii_case(endpoint)
        })
        .ok_or_else(|| ScimError::not_found(format!("no endpoint {path:?}")))?;
    let id = segments
        .next()
        .map(|id| id.trim_end_matches('/').to_string())
        .filter(|id| !id.is_empty());
    if id.as_deref().is_some_and(|id| id.contains('/')) {
        return Err(ScimError::not_found(format!("no endpoint {path:?}")));
    }
    Ok((kind, id))
}

async fn execute(ctx: &Ctx, operation: &BulkOperation) -> OpResult {
    let (kind, id) = match target(&operation.path) {
        Ok(target) => target,
        Err(e) => return OpResult::failed(e, None),
    };
    let location = id.as_ref().map(|id| ctx.base.resource(kind, id));
    let empty = Value::Null;
    let data = operation.data.as_ref().unwrap_or(&empty);
    let version = operation.version.as_deref();
    let result = match (operation.method, kind, id.as_deref()) {
        (BulkMethod::Post, ResourceKind::User, None) => service::create_user(ctx, data).await,
        (BulkMethod::Post, ResourceKind::Group, None) => service::create_group(ctx, data).await,
        (BulkMethod::Put, ResourceKind::User, Some(id)) => {
            service::replace_user(ctx, id, data, version).await
        }
        (BulkMethod::Put, ResourceKind::Group, Some(id)) => {
            service::replace_group(ctx, id, data, version).await
        }
        (BulkMethod::Patch, ResourceKind::User, Some(id)) => {
            service::patch_user(ctx, id, data, version).await
        }
        (BulkMethod::Patch, ResourceKind::Group, Some(id)) => {
            service::patch_group(ctx, id, data, version).await
        }
        (BulkMethod::Delete, ResourceKind::User, Some(id)) => {
            return match service::delete_user(ctx, id, version).await {
                Ok(()) => OpResult {
                    status: 204,
                    location,
                    version: None,
                    response: None,
                    created: None,
                },
                Err(e) => OpResult::failed(e, location),
            };
        }
        (BulkMethod::Delete, ResourceKind::Group, Some(id)) => {
            return match service::delete_group(ctx, id, version).await {
                Ok(()) => OpResult {
                    status: 204,
                    location,
                    version: None,
                    response: None,
                    created: None,
                },
                Err(e) => OpResult::failed(e, location),
            };
        }
        (BulkMethod::Post, _, Some(_)) => Err(ScimError::new(
            405,
            None,
            "POST creates at a resource endpoint (/Users, /Groups), not at a resource",
        )),
        (_, _, None) => Err(ScimError::new(
            405,
            None,
            "PUT, PATCH and DELETE need a resource path (/Users/{id})",
        )),
    };
    match result {
        Ok(outcome) => OpResult::succeeded(outcome),
        Err(e) => OpResult::failed(e, location.filter(|_| operation.method != BulkMethod::Post)),
    }
}

fn describe(operation: Option<&BulkOperation>, raw: Option<&Value>, result: &OpResult) -> Value {
    let mut out = json!({ "status": result.status.to_string() });
    let method = operation
        .map(|op| op.method.as_str().to_string())
        .or_else(|| {
            raw.and_then(|r| r.get("method"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    if let Some(method) = method {
        out["method"] = Value::String(method);
    }
    let bulk_id = operation.and_then(|op| op.bulk_id.clone()).or_else(|| {
        raw.and_then(|r| r.get("bulkId"))
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    if let Some(bulk_id) = bulk_id {
        out["bulkId"] = Value::String(bulk_id);
    }
    if let Some(location) = &result.location {
        out["location"] = Value::String(location.clone());
    }
    if let Some(version) = &result.version {
        out["version"] = Value::String(version.clone());
    }
    if let Some(response) = &result.response {
        out["response"] = response.clone();
    }
    out
}

/// Maximum password-setting operations allowed in a single `/Bulk` request so
/// one request cannot saturate Argon2id worker permits.
const MAX_BULK_PASSWORD_OPS: usize = 16;

const USER_CORE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const QUALIFIED_PASSWORD_ATTR: &str = "urn:ietf:params:scim:schemas:core:2.0:User:password";

fn get_ci<'a>(obj: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn is_password_attr(key: &str) -> bool {
    let trimmed = key.trim();
    trimmed.eq_ignore_ascii_case("password")
        || trimmed.eq_ignore_ascii_case(QUALIFIED_PASSWORD_ATTR)
}

fn object_sets_password(obj: &serde_json::Map<String, Value>) -> bool {
    if obj.iter().any(|(k, v)| is_password_attr(k) && !v.is_null()) {
        return true;
    }
    if let Some(nested) = get_ci(obj, USER_CORE_SCHEMA).and_then(Value::as_object) {
        if nested
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("password") && !v.is_null())
        {
            return true;
        }
    }
    false
}

fn operation_sets_password(op: &BulkOperation) -> bool {
    let Some(obj) = op.data.as_ref().and_then(Value::as_object) else {
        return false;
    };
    if object_sets_password(obj) {
        return true;
    }
    if let Some(ops) = get_ci(obj, "operations").and_then(Value::as_array) {
        for patch_op in ops.iter().filter_map(Value::as_object) {
            let path_is_password = get_ci(patch_op, "path")
                .and_then(Value::as_str)
                .is_some_and(is_password_attr);
            let value_has_password = get_ci(patch_op, "value")
                .and_then(Value::as_object)
                .is_some_and(object_sets_password);
            if path_is_password || value_has_password {
                return true;
            }
        }
    }
    false
}

/// POST /Bulk.
pub(crate) async fn handle(ctx: &Ctx, headers: &HeaderMap, body: Body) -> ScimResult {
    let limits = ctx.settings.scim.clone();
    if limits.bulk_max_operations == 0 {
        return Err(
            ScimError::not_implemented("bulk operations are turned off on this server").into(),
        );
    }
    ctx.caller.require_write()?;
    if crate::auth::login_hardening::enforce_oauth_rate_limit(&ctx.state, "scim-bulk", &ctx.client)
        .await
        .is_some()
    {
        return Err(ScimError::new(429, None, "too many bulk requests; try again later").into());
    }
    let max_payload = limits.bulk_max_payload_bytes;
    let body = read_json(headers, body, max_payload, || {
        ScimError::payload_too_large(format!(
            "The size of the bulk operation exceeds the maxPayloadSize ({max_payload} bytes)."
        ))
    })
    .await?;
    let (fail_on_errors, parsed) = parse_request(&body)?;
    if parsed.len() > limits.bulk_max_operations {
        return Err(Failure::from(ScimError::payload_too_large(format!(
            "The number of operations ({}) exceeds the maxOperations ({}).",
            parsed.len(),
            limits.bulk_max_operations
        ))));
    }
    let password_ops = parsed
        .iter()
        .filter_map(|op| op.as_ref().ok())
        .filter(|op| operation_sets_password(op))
        .count();
    if password_ops > MAX_BULK_PASSWORD_OPS {
        return Err(Failure::from(ScimError::payload_too_large(format!(
            "A bulk request may set at most {MAX_BULK_PASSWORD_OPS} passwords."
        ))));
    }
    let raws: Vec<Value> = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // bulkIds created so far, and those whose POST failed.
    let mut resolved: HashMap<String, String> = HashMap::new();
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let posted: BTreeSet<String> = parsed
        .iter()
        .filter_map(|op| op.as_ref().ok())
        .filter(|op| op.method == BulkMethod::Post)
        .filter_map(|op| op.bulk_id.clone())
        .collect();
    let mut results: Vec<Option<OpResult>> = (0..parsed.len()).map(|_| None).collect();
    // Operations created without some of their references, to complete.
    let mut deferred: Vec<usize> = Vec::new();
    let mut pending: Vec<usize> = (0..parsed.len()).collect();
    let mut errors = 0usize;
    let over = |errors: usize| fail_on_errors.is_some_and(|limit| errors >= limit);

    'outer: while !pending.is_empty() {
        let mut progressed = false;
        let mut index = 0;
        while index < pending.len() {
            let i = pending[index];
            let operation = match &parsed[i] {
                Ok(operation) => operation,
                Err((_, error)) => {
                    results[i] = Some(OpResult::failed(error.clone(), None));
                    pending.remove(index);
                    errors += 1;
                    progressed = true;
                    if over(errors) {
                        break 'outer;
                    }
                    continue;
                }
            };
            let unresolved: BTreeSet<String> = references(operation)
                .into_iter()
                .filter(|id| !resolved.contains_key(id))
                .collect();
            let dead: Vec<&String> = unresolved
                .iter()
                .filter(|id| failed.contains(*id) || !posted.contains(*id))
                .collect();
            let result = if !dead.is_empty() {
                Some(OpResult::failed(
                    ScimError::conflict(format!(
                        "bulkId {} does not name a resource created in this request",
                        dead[0]
                    )),
                    None,
                ))
            } else if unresolved.is_empty() {
                Some(execute(ctx, &substitute(operation, &resolved)).await)
            } else {
                None
            };
            match result {
                Some(result) => {
                    if let Some(bulk_id) = operation
                        .bulk_id
                        .clone()
                        .filter(|_| operation.method == BulkMethod::Post)
                    {
                        match &result.created {
                            Some(id) => {
                                resolved.insert(bulk_id, id.clone());
                            }
                            None => {
                                failed.insert(bulk_id);
                            }
                        }
                    }
                    if result.is_error() {
                        errors += 1;
                    }
                    results[i] = Some(result);
                    pending.remove(index);
                    progressed = true;
                    if over(errors) {
                        break 'outer;
                    }
                }
                None => index += 1,
            }
        }
        if progressed {
            continue;
        }
        // Every waiting operation waits on another: a cycle. Create the
        // first waiting POST without its unresolved references.
        let Some(position) = pending.iter().position(|i| {
            parsed[*i]
                .as_ref()
                .is_ok_and(|op| op.method == BulkMethod::Post)
        }) else {
            for i in pending.drain(..) {
                results[i] = Some(OpResult::failed(
                    ScimError::conflict("circular bulkId references could not be resolved"),
                    None,
                ));
            }
            break;
        };
        let i = pending.remove(position);
        let Ok(operation) = &parsed[i] else {
            continue;
        };
        let unresolved: BTreeSet<String> = references(operation)
            .into_iter()
            .filter(|id| !resolved.contains_key(id))
            .collect();
        let mut partial = substitute(operation, &resolved);
        partial.data = partial
            .data
            .map(|data| strip_unresolved(&data, &unresolved));
        let result = execute(ctx, &partial).await;
        if let Some(bulk_id) = operation.bulk_id.clone() {
            match &result.created {
                Some(id) => {
                    resolved.insert(bulk_id, id.clone());
                    deferred.push(i);
                }
                None => {
                    failed.insert(bulk_id);
                }
            }
        }
        if result.is_error() {
            errors += 1;
        }
        results[i] = Some(result);
        if over(errors) {
            break;
        }
    }

    // Complete the resources created without some of their references.
    for i in deferred {
        let Ok(operation) = &parsed[i] else {
            continue;
        };
        let Some(Some(created)) = results[i].as_ref().map(|r| r.created.clone()) else {
            continue;
        };
        let still: Vec<String> = references(operation)
            .into_iter()
            .filter(|id| !resolved.contains_key(id))
            .collect();
        if !still.is_empty() {
            results[i] = Some(OpResult::failed(
                ScimError::conflict("circular bulkId references could not be resolved"),
                None,
            ));
            continue;
        }
        let completion = BulkOperation {
            method: BulkMethod::Put,
            bulk_id: None,
            version: None,
            path: format!(
                "{}/{created}",
                target(&operation.path)
                    .map(|(k, _)| k.endpoint())
                    .unwrap_or("/Users")
            ),
            data: operation.data.clone(),
        };
        let completed = execute(ctx, &substitute(&completion, &resolved)).await;
        let slot = results[i].as_mut();
        if let Some(slot) = slot {
            if completed.is_error() {
                slot.status = completed.status;
                slot.response = completed.response;
            } else {
                slot.version = completed.version;
            }
        }
    }

    let operations: Vec<Value> = results
        .iter()
        .enumerate()
        .filter_map(|(i, result)| {
            let result = result.as_ref()?;
            Some(describe(parsed[i].as_ref().ok(), raws.get(i), result))
        })
        .collect();
    Ok(Reply::json(json!({
        "schemas": [BULK_RESPONSE_SCHEMA],
        "Operations": operations,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_paths_name_an_endpoint_and_maybe_an_id() {
        assert_eq!(target("/Users").unwrap(), (ResourceKind::User, None));
        assert_eq!(
            target("/Groups/abc").unwrap(),
            (ResourceKind::Group, Some("abc".into()))
        );
        assert_eq!(target("Users/abc/").unwrap().1.as_deref(), Some("abc"));
        assert!(target("/Nope").is_err());
        assert!(target("/Users/a/b").is_err());
    }

    #[test]
    fn detects_password_operations_across_post_put_and_patch() {
        let post_pw = BulkOperation {
            method: BulkMethod::Post,
            bulk_id: None,
            version: None,
            path: "/Users".into(),
            data: Some(json!({ "userName": "a", "password": "secret" })),
        };
        assert!(operation_sets_password(&post_pw));

        let patch_pw_path = BulkOperation {
            method: BulkMethod::Patch,
            bulk_id: None,
            version: None,
            path: "/Users/1".into(),
            data: Some(json!({
                "Operations": [{ "op": "replace", "path": "Password", "value": "secret" }]
            })),
        };
        assert!(operation_sets_password(&patch_pw_path));

        let patch_pw_value = BulkOperation {
            method: BulkMethod::Patch,
            bulk_id: None,
            version: None,
            path: "/Users/1".into(),
            data: Some(json!({
                "Operations": [{ "op": "replace", "value": { "password": "secret" } }]
            })),
        };
        assert!(operation_sets_password(&patch_pw_value));

        let patch_ci_keys = BulkOperation {
            method: BulkMethod::Patch,
            bulk_id: None,
            version: None,
            path: "/Users/1".into(),
            data: Some(json!({
                "Operations": [{ "op": "replace", "Path": "password", "Value": "secret" }]
            })),
        };
        assert!(operation_sets_password(&patch_ci_keys));

        let patch_qualified_path = BulkOperation {
            method: BulkMethod::Patch,
            bulk_id: None,
            version: None,
            path: "/Users/1".into(),
            data: Some(json!({
                "Operations": [{
                    "op": "replace",
                    "Path": "urn:ietf:params:scim:schemas:core:2.0:User:password",
                    "Value": "secret"
                }]
            })),
        };
        assert!(operation_sets_password(&patch_qualified_path));

        let post_qualified_attr = BulkOperation {
            method: BulkMethod::Post,
            bulk_id: None,
            version: None,
            path: "/Users".into(),
            data: Some(json!({
                "userName": "a",
                "urn:ietf:params:scim:schemas:core:2.0:User:password": "secret"
            })),
        };
        assert!(operation_sets_password(&post_qualified_attr));

        let post_nested_schema = BulkOperation {
            method: BulkMethod::Post,
            bulk_id: None,
            version: None,
            path: "/Users".into(),
            data: Some(json!({
                "userName": "a",
                "urn:ietf:params:scim:schemas:core:2.0:User": { "password": "secret" }
            })),
        };
        assert!(operation_sets_password(&post_nested_schema));

        let patch_nested_value = BulkOperation {
            method: BulkMethod::Patch,
            bulk_id: None,
            version: None,
            path: "/Users/1".into(),
            data: Some(json!({
                "Operations": [{
                    "op": "replace",
                    "Value": { "urn:ietf:params:scim:schemas:core:2.0:User": { "Password": "secret" } }
                }]
            })),
        };
        assert!(operation_sets_password(&patch_nested_value));

        let no_pw = BulkOperation {
            method: BulkMethod::Post,
            bulk_id: None,
            version: None,
            path: "/Users".into(),
            data: Some(json!({ "userName": "a" })),
        };
        assert!(!operation_sets_password(&no_pw));
    }
}
