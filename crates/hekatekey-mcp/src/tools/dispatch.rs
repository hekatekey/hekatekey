//! Execution dispatcher for all Hekatekey MCP tools.

use serde_json::{json, Map, Value};

use crate::client::AdminClient;
use crate::error::McpError;
use crate::security::validate_path_segment;

use super::{opt_bool, opt_object, opt_segment, opt_str, push_pagination, req_segment, req_str};

pub(super) async fn execute(
    client: &AdminClient,
    name: &str,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    match name {
        // ── 1. Health, Discovery, PQC & Global Config ────────────────────────
        "hekatekey_health" => health(client).await,
        "hekatekey_server_info" => client.get_json("/admin/serverinfo", &[]).await,
        "hekatekey_oidc_discovery" => {
            let path = match opt_segment(args, "realm")? {
                Some(realm) => format!("/realms/{realm}/.well-known/openid-configuration"),
                None => "/.well-known/openid-configuration".to_string(),
            };
            client.get_public_json(&path, &[]).await
        }
        "hekatekey_realm_keys" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(&format!("/admin/realms/{realm}/keys"), &[])
                .await
        }
        "hekatekey_get_global_settings" => client.get_json("/admin/settings", &[]).await,
        "hekatekey_update_pqc_settings" => update_pqc_settings(client, args).await,

        // ── 2. Realms ────────────────────────────────────────────────────────
        "hekatekey_list_realms" => {
            let mut query = Vec::new();
            if let Some(brief) = opt_bool(args, "briefRepresentation")? {
                query.push(("briefRepresentation", brief.to_string()));
            }
            client.get_json("/admin/realms", &query).await
        }
        "hekatekey_get_realm" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(&format!("/admin/realms/{realm}"), &[])
                .await
        }
        "hekatekey_create_realm" => {
            let realm_name = req_str(args, "realm")?;
            let _ = validate_path_segment("realm", realm_name)?;
            let mut body = merged_extra(args)?;
            body.insert("realm".into(), Value::String(realm_name.into()));
            if !body.contains_key("enabled") {
                body.insert("enabled".into(), Value::Bool(true));
            }
            copy_opt_str(args, &mut body, "displayName")?;
            copy_opt_bool(args, &mut body, "enabled")?;
            copy_opt_bool(args, &mut body, "registrationAllowed")?;
            copy_opt_bool(args, &mut body, "resetPasswordAllowed")?;
            copy_opt_bool(args, &mut body, "editUsernameAllowed")?;
            copy_opt_bool(args, &mut body, "bruteForceProtected")?;
            copy_opt_bool(args, &mut body, "organizationsEnabled")?;
            client
                .post_json("/admin/realms", &[], Some(Value::Object(body)))
                .await
        }
        "hekatekey_update_realm" => {
            let realm = req_segment(args, "realm")?;
            let rep = req_object(args, "representation")?;
            client
                .put_json(
                    &format!("/admin/realms/{realm}"),
                    &[],
                    Some(Value::Object(rep.clone())),
                )
                .await
        }
        "hekatekey_delete_realm" => {
            let realm = req_segment(args, "realm")?;
            client
                .delete_json(&format!("/admin/realms/{realm}"), &[])
                .await
        }
        "hekatekey_partial_export" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            if let Some(v) = opt_bool(args, "exportClients")? {
                query.push(("exportClients", v.to_string()));
            }
            if let Some(v) = opt_bool(args, "exportGroupsAndRoles")? {
                query.push(("exportGroupsAndRoles", v.to_string()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/partial-export"),
                    &query,
                    None,
                )
                .await
        }

        // ── 3. Users, Sessions & Brute-Force ─────────────────────────────────
        "hekatekey_list_users" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "search", "search", &mut query)?;
            push_opt_str(args, "username", "username", &mut query)?;
            push_opt_str(args, "email", "email", &mut query)?;
            if let Some(exact) = opt_bool(args, "exact")? {
                query.push(("exact", exact.to_string()));
            }
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/users"), &query)
                .await
        }
        "hekatekey_get_user" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            client
                .get_json(&format!("/admin/realms/{realm}/users/{user_id}"), &[])
                .await
        }
        "hekatekey_create_user" => {
            let realm = req_segment(args, "realm")?;
            let username = req_str(args, "username")?;
            let mut body = merged_extra(args)?;
            body.insert("username".into(), Value::String(username.into()));
            if !body.contains_key("enabled") {
                body.insert("enabled".into(), Value::Bool(true));
            }
            copy_opt_str(args, &mut body, "email")?;
            copy_opt_str(args, &mut body, "firstName")?;
            copy_opt_str(args, &mut body, "lastName")?;
            copy_opt_bool(args, &mut body, "enabled")?;
            copy_opt_bool(args, &mut body, "emailVerified")?;
            if let Some(attrs) = opt_object(args, "attributes")? {
                body.insert("attributes".into(), Value::Object(attrs.clone()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/users"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_update_user" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let rep = req_object(args, "representation")?;
            client
                .put_json(
                    &format!("/admin/realms/{realm}/users/{user_id}"),
                    &[],
                    Some(Value::Object(rep.clone())),
                )
                .await
        }
        "hekatekey_delete_user" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            client
                .delete_json(&format!("/admin/realms/{realm}/users/{user_id}"), &[])
                .await
        }
        "hekatekey_reset_user_password" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let value = req_str(args, "value")?;
            let temporary = opt_bool(args, "temporary")?.unwrap_or(false);
            client
                .put_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/reset-password"),
                    &[],
                    Some(json!({
                        "type": "password",
                        "value": value,
                        "temporary": temporary
                    })),
                )
                .await
        }
        "hekatekey_list_user_sessions" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/sessions"),
                    &[],
                )
                .await
        }
        "hekatekey_logout_user" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            client
                .post_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/logout"),
                    &[],
                    None,
                )
                .await
        }
        "hekatekey_brute_force_status" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/attack-detection/brute-force/users/{user_id}"),
                    &[],
                )
                .await
        }
        "hekatekey_clear_brute_force" => {
            let realm = req_segment(args, "realm")?;
            let path = match opt_segment(args, "userId")? {
                Some(user_id) => {
                    format!("/admin/realms/{realm}/attack-detection/brute-force/users/{user_id}")
                }
                None => format!("/admin/realms/{realm}/attack-detection/brute-force/users"),
            };
            client.delete_json(&path, &[]).await
        }

        // ── 4. Clients & Scopes ──────────────────────────────────────────────
        "hekatekey_list_clients" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "clientId", "clientId", &mut query)?;
            push_pagination(args, &mut query)?;
            let mut value = client
                .get_json(&format!("/admin/realms/{realm}/clients"), &query)
                .await?;
            scrub_client_credentials(&mut value);
            Ok(value)
        }
        "hekatekey_get_client" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            let mut value = client
                .get_json(&format!("/admin/realms/{realm}/clients/{client_uuid}"), &[])
                .await?;
            scrub_client_credentials(&mut value);
            Ok(value)
        }
        "hekatekey_create_client" => {
            let realm = req_segment(args, "realm")?;
            let client_id = req_str(args, "clientId")?;
            let mut body = merged_extra(args)?;
            body.insert("clientId".into(), Value::String(client_id.into()));
            copy_opt_str(args, &mut body, "name")?;
            copy_opt_str(args, &mut body, "protocol")?;
            copy_opt_bool(args, &mut body, "publicClient")?;
            copy_opt_bool(args, &mut body, "standardFlowEnabled")?;
            copy_opt_bool(args, &mut body, "serviceAccountsEnabled")?;
            copy_opt_bool(args, &mut body, "authorizationServicesEnabled")?;
            if let Some(uris) = args.get("redirectUris") {
                if !uris.is_null() {
                    if !uris.is_array() {
                        return Err(McpError::InvalidArgument {
                            field: "redirectUris".into(),
                            reason: "must be an array of strings".into(),
                        });
                    }
                    body.insert("redirectUris".into(), uris.clone());
                }
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/clients"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_update_client" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            let rep = req_object(args, "representation")?;
            client
                .put_json(
                    &format!("/admin/realms/{realm}/clients/{client_uuid}"),
                    &[],
                    Some(Value::Object(rep.clone())),
                )
                .await
        }
        "hekatekey_delete_client" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            client
                .delete_json(&format!("/admin/realms/{realm}/clients/{client_uuid}"), &[])
                .await
        }
        "hekatekey_get_client_secret" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/clients/{client_uuid}/client-secret"),
                    &[],
                )
                .await
        }
        "hekatekey_list_client_scopes" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(&format!("/admin/realms/{realm}/client-scopes"), &[])
                .await
        }

        // ── 5. Roles & Groups ────────────────────────────────────────────────
        "hekatekey_list_realm_roles" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "search", "search", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/roles"), &query)
                .await
        }
        "hekatekey_create_realm_role" => {
            let realm = req_segment(args, "realm")?;
            let role_name = req_str(args, "name")?;
            let mut body = Map::new();
            body.insert("name".into(), Value::String(role_name.into()));
            copy_opt_str(args, &mut body, "description")?;
            if let Some(attrs) = opt_object(args, "attributes")? {
                body.insert("attributes".into(), Value::Object(attrs.clone()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/roles"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_assign_user_realm_roles" => assign_user_realm_roles(client, args).await,
        "hekatekey_list_groups" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "search", "search", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/groups"), &query)
                .await
        }
        "hekatekey_create_group" => {
            let realm = req_segment(args, "realm")?;
            let group_name = req_str(args, "name")?;
            let mut body = Map::new();
            body.insert("name".into(), Value::String(group_name.into()));
            if let Some(attrs) = opt_object(args, "attributes")? {
                body.insert("attributes".into(), Value::Object(attrs.clone()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/groups"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_add_user_to_group" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let group_id = req_segment(args, "groupId")?;
            client
                .put_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/groups/{group_id}"),
                    &[],
                    None,
                )
                .await
        }

        // ── 6. Organizations & Federation ────────────────────────────────────
        "hekatekey_list_organizations" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "search", "search", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/organizations"), &query)
                .await
        }
        "hekatekey_create_organization" => {
            let realm = req_segment(args, "realm")?;
            let org_name = req_str(args, "name")?;
            let mut body = merged_extra(args)?;
            body.insert("name".into(), Value::String(org_name.into()));
            if !body.contains_key("enabled") {
                body.insert("enabled".into(), Value::Bool(true));
            }
            copy_opt_str(args, &mut body, "alias")?;
            copy_opt_str(args, &mut body, "description")?;
            copy_opt_bool(args, &mut body, "enabled")?;
            if let Some(domains) = args.get("domains") {
                if !domains.is_null() {
                    if !domains.is_array() {
                        return Err(McpError::InvalidArgument {
                            field: "domains".into(),
                            reason: "must be an array of domain objects".into(),
                        });
                    }
                    body.insert("domains".into(), domains.clone());
                }
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/organizations"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_list_identity_providers" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances"),
                    &[],
                )
                .await
        }
        "hekatekey_create_identity_provider" => {
            let realm = req_segment(args, "realm")?;
            let alias = req_str(args, "alias")?;
            let _ = validate_path_segment("alias", alias)?;
            let provider_id = req_str(args, "providerId")?;
            let mut body = merged_extra(args)?;
            body.insert("alias".into(), Value::String(alias.into()));
            body.insert("providerId".into(), Value::String(provider_id.into()));
            if !body.contains_key("enabled") {
                body.insert("enabled".into(), Value::Bool(true));
            }
            copy_opt_str(args, &mut body, "displayName")?;
            copy_opt_bool(args, &mut body, "enabled")?;
            if let Some(config) = opt_object(args, "config")? {
                body.insert("config".into(), Value::Object(config.clone()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_list_idp_mappers" => {
            let realm = req_segment(args, "realm")?;
            let alias = req_segment(args, "alias")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances/{alias}/mappers"),
                    &[],
                )
                .await
        }

        // ── 7. Authentication Flows & UMA 2.0 ────────────────────────────────
        "hekatekey_list_auth_flows" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(&format!("/admin/realms/{realm}/authentication/flows"), &[])
                .await
        }
        "hekatekey_copy_auth_flow" => {
            let realm = req_segment(args, "realm")?;
            let flow_alias = req_segment(args, "flowAlias")?;
            let new_name = req_str(args, "newName")?;
            client
                .post_json(
                    &format!("/admin/realms/{realm}/authentication/flows/{flow_alias}/copy"),
                    &[],
                    Some(json!({ "newName": new_name })),
                )
                .await
        }
        "hekatekey_list_flow_executions" => {
            let realm = req_segment(args, "realm")?;
            let flow_alias = req_segment(args, "flowAlias")?;
            client
                .get_json(
                    &format!("/admin/realms/{realm}/authentication/flows/{flow_alias}/executions"),
                    &[],
                )
                .await
        }
        "hekatekey_list_uma_resources" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            let mut query = Vec::new();
            push_opt_str(args, "name", "name", &mut query)?;
            push_opt_str(args, "uri", "uri", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(
                    &format!(
                        "/admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/resource"
                    ),
                    &query,
                )
                .await
        }
        "hekatekey_list_uma_policies" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            let mut query = Vec::new();
            push_opt_str(args, "name", "name", &mut query)?;
            push_opt_str(args, "type", "type", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(
                    &format!(
                        "/admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/policy"
                    ),
                    &query,
                )
                .await
        }

        // ── 8. Audit & Events ────────────────────────────────────────────────
        "hekatekey_list_events" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "type", "type", &mut query)?;
            push_opt_str(args, "client", "client", &mut query)?;
            push_opt_str(args, "user", "user", &mut query)?;
            push_opt_str(args, "dateFrom", "dateFrom", &mut query)?;
            push_opt_str(args, "dateTo", "dateTo", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/events"), &query)
                .await
        }
        "hekatekey_list_admin_events" => {
            let realm = req_segment(args, "realm")?;
            let mut query = Vec::new();
            push_opt_str(args, "operationTypes", "operationTypes", &mut query)?;
            push_opt_str(args, "authRealm", "authRealm", &mut query)?;
            push_opt_str(args, "authClient", "authClient", &mut query)?;
            push_opt_str(args, "authUser", "authUser", &mut query)?;
            push_opt_str(args, "resourcePath", "resourcePath", &mut query)?;
            push_opt_str(args, "dateFrom", "dateFrom", &mut query)?;
            push_opt_str(args, "dateTo", "dateTo", &mut query)?;
            push_pagination(args, &mut query)?;
            client
                .get_json(&format!("/admin/realms/{realm}/admin-events"), &query)
                .await
        }

        other => Err(McpError::UnknownTool(other.to_string())),
    }
}

async fn health(client: &AdminClient) -> Result<Value, McpError> {
    let livez = client.probe("/healthz", false).await?;
    let readyz = client.probe("/readyz", false).await?;
    let seal = client.probe("/admin/seal", true).await.ok();
    let healthy = (200..300).contains(&livez.status) && (200..300).contains(&readyz.status);
    Ok(json!({
        "baseUrl": client.base_url(),
        "healthy": healthy,
        "healthz": { "status": livez.status, "body": livez.body },
        "readyz": { "status": readyz.status, "body": readyz.body },
        "seal": seal.map(|s| json!({ "status": s.status, "body": s.body })),
    }))
}

/// Remove embedded client secret / credential fields from client representations
/// returned by `hekatekey_list_clients` and `hekatekey_get_client`.
fn scrub_client_credentials(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                scrub_client_credentials(item);
            }
        }
        Value::Object(map) => {
            map.remove("secret");
            map.remove("credentials");
            if let Some(Value::Object(attrs)) = map.get_mut("attributes") {
                attrs.remove("client.secret");
                attrs.remove("clientSecret");
            }
        }
        _ => {}
    }
}

async fn update_pqc_settings(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let pqc_only = opt_bool(args, "pqcOnly")?;
    let signing_alg = opt_str(args, "signingAlgorithm")?;
    let response_alg = opt_str(args, "responseSigningAlgorithm")?;
    if pqc_only.is_none() && signing_alg.is_none() && response_alg.is_none() {
        return Err(McpError::InvalidArgument {
            field: "arguments".into(),
            reason: "at least one of `pqcOnly`, `signingAlgorithm`, or `responseSigningAlgorithm` must be provided".into(),
        });
    }

    let current = client.get_json("/admin/settings", &[]).await?;
    let mut settings = current
        .get("settings")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| {
            McpError::Transport(
                "unexpected `/admin/settings` payload: missing `settings` object".into(),
            )
        })?;

    let tokens_entry = settings
        .entry("tokens")
        .or_insert_with(|| Value::Object(Map::new()));
    let tokens = tokens_entry.as_object_mut().ok_or_else(|| {
        McpError::Transport(
            "unexpected `/admin/settings` payload: `settings.tokens` is not an object".into(),
        )
    })?;

    if let Some(flag) = pqc_only {
        tokens.insert("pqcOnly".into(), Value::Bool(flag));
    }
    if let Some(alg) = signing_alg {
        tokens.insert("signingAlgorithm".into(), Value::String(alg.to_string()));
    }
    if let Some(alg) = response_alg {
        tokens.insert(
            "responseSigningAlgorithm".into(),
            Value::String(alg.to_string()),
        );
    }

    client
        .put_json("/admin/settings", &[], Some(Value::Object(settings)))
        .await
}

async fn assign_user_realm_roles(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let user_id = req_segment(args, "userId")?;
    let raw_roles = args
        .get("roles")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| McpError::InvalidArgument {
            field: "roles".into(),
            reason: "required non-empty array of role objects".into(),
        })?;

    let mut resolved = Vec::with_capacity(raw_roles.len());
    for entry in raw_roles {
        let obj = entry.as_object().ok_or_else(|| McpError::InvalidArgument {
            field: "roles".into(),
            reason: "every item must be an object with `name`".into(),
        })?;
        let name = req_str(obj, "name")?;
        let encoded_name = validate_path_segment("role_name", name)?;
        let role = client
            .get_json(&format!("/admin/realms/{realm}/roles/{encoded_name}"), &[])
            .await?;
        let looked_up_id = role
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::Transport(format!("role `{name}` response missing `id`")))?;
        if let Some(supplied_id) = opt_str(obj, "id")? {
            if supplied_id != looked_up_id {
                return Err(McpError::InvalidArgument {
                    field: "roles".into(),
                    reason: format!(
                        "supplied `id` `{supplied_id}` does not match realm role `{name}` (expected `{looked_up_id}`)"
                    ),
                });
            }
        }
        resolved.push(json!({ "id": looked_up_id, "name": name }));
    }

    client
        .post_json(
            &format!("/admin/realms/{realm}/users/{user_id}/role-mappings/realm"),
            &[],
            Some(Value::Array(resolved)),
        )
        .await
}

fn req_object<'a>(
    args: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a Map<String, Value>, McpError> {
    args.get(field)
        .and_then(Value::as_object)
        .ok_or_else(|| McpError::InvalidArgument {
            field: field.into(),
            reason: "required JSON object".into(),
        })
}

fn merged_extra(args: &Map<String, Value>) -> Result<Map<String, Value>, McpError> {
    Ok(opt_object(args, "extra")?.cloned().unwrap_or_default())
}

fn copy_opt_str(
    args: &Map<String, Value>,
    dest: &mut Map<String, Value>,
    field: &str,
) -> Result<(), McpError> {
    if let Some(val) = opt_str(args, field)? {
        dest.insert(field.into(), Value::String(val.into()));
    }
    Ok(())
}

fn copy_opt_bool(
    args: &Map<String, Value>,
    dest: &mut Map<String, Value>,
    field: &str,
) -> Result<(), McpError> {
    if let Some(val) = opt_bool(args, field)? {
        dest.insert(field.into(), Value::Bool(val));
    }
    Ok(())
}

fn push_opt_str(
    args: &Map<String, Value>,
    arg_field: &str,
    query_key: &'static str,
    query: &mut Vec<(&'static str, String)>,
) -> Result<(), McpError> {
    if let Some(val) = opt_str(args, arg_field)? {
        query.push((query_key, val.to_string()));
    }
    Ok(())
}
