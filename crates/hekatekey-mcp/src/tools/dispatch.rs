//! Execution dispatcher for all Hekatekey MCP tools.

use chrono::Utc;
use serde_json::{json, Map, Value};

use crate::client::AdminClient;
use crate::error::McpError;
use crate::security::validate_path_segment;

use super::offline;
use super::{
    opt_bool, opt_i64, opt_object, opt_segment, opt_str, opt_str_array, push_pagination,
    req_segment, req_str,
};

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
            let mut value = client
                .get_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances"),
                    &[],
                )
                .await?;
            redact_idp_secrets(&mut value, 0);
            Ok(value)
        }
        "hekatekey_create_identity_provider" => create_identity_provider(client, args).await,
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

        // ── 9. Offline PQC / OAuth Inspection & AI Agent Lifecycle ──────────
        "hekatekey_inspect_token" => {
            let token = req_str(args, "token")?;
            offline::inspect_token(token, Utc::now().timestamp())
        }
        "hekatekey_compute_jwk_thumbprint" => {
            let jwk = args.get("jwk").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "required JSON object".into(),
            })?;
            offline::compute_jwk_thumbprint(jwk)
        }
        "hekatekey_check_discovery" => check_discovery(client, args).await,
        "hekatekey_list_agents" => client.get_json("/organizations/current/agents", &[]).await,
        "hekatekey_register_agent" => register_agent(client, args).await,
        "hekatekey_disable_agent" => {
            let agent_id = req_segment(args, "agentId")?;
            let reason = req_str(args, "reason")?.trim();
            if reason.is_empty() {
                return Err(McpError::InvalidArgument {
                    field: "reason".into(),
                    reason: "required non-empty string".into(),
                });
            }
            if reason.len() > 500 {
                return Err(McpError::InvalidArgument {
                    field: "reason".into(),
                    reason: "must be at most 500 bytes".into(),
                });
            }
            client
                .post_json(
                    &format!("/organizations/current/agents/{agent_id}/disable"),
                    &[],
                    Some(json!({ "reason": reason })),
                )
                .await
        }

        // ── 10. Additional Admin REST Operations ────────────────────────────
        "hekatekey_whoami" => {
            let realm = match opt_segment(args, "realm")? {
                Some(r) => r,
                None => "master".to_string(),
            };
            let mut query = Vec::new();
            push_opt_str(args, "currentRealm", "currentRealm", &mut query)?;
            client
                .get_json(&format!("/admin/{realm}/console/whoami"), &query)
                .await
        }
        "hekatekey_list_default_groups" => {
            let realm = req_segment(args, "realm")?;
            client
                .get_json(&format!("/admin/realms/{realm}/default-groups"), &[])
                .await
        }
        "hekatekey_add_default_group" => {
            let realm = req_segment(args, "realm")?;
            let group_id = req_segment(args, "groupId")?;
            client
                .put_json(
                    &format!("/admin/realms/{realm}/default-groups/{group_id}"),
                    &[],
                    None,
                )
                .await
        }
        "hekatekey_remove_default_group" => {
            let realm = req_segment(args, "realm")?;
            let group_id = req_segment(args, "groupId")?;
            client
                .delete_json(
                    &format!("/admin/realms/{realm}/default-groups/{group_id}"),
                    &[],
                )
                .await
        }
        "hekatekey_test_smtp_connection" => test_smtp_connection(client, args).await,
        "hekatekey_partial_import" => {
            let realm = req_segment(args, "realm")?;
            let policy = opt_str(args, "ifResourceExists")?.unwrap_or("FAIL");
            if !matches!(policy, "FAIL" | "SKIP" | "OVERWRITE") {
                return Err(McpError::InvalidArgument {
                    field: "ifResourceExists".into(),
                    reason: "must be `FAIL`, `SKIP`, or `OVERWRITE`".into(),
                });
            }
            let mut payload = req_object(args, "representation")?.clone();
            payload.insert("ifResourceExists".into(), Value::String(policy.into()));
            client
                .post_json(
                    &format!("/admin/realms/{realm}/partialImport"),
                    &[],
                    Some(Value::Object(payload)),
                )
                .await
        }
        "hekatekey_create_client_scope" => {
            let realm = req_segment(args, "realm")?;
            let name = req_str(args, "name")?;
            let protocol = opt_str(args, "protocol")?.unwrap_or("openid-connect");
            if !matches!(protocol, "openid-connect" | "saml") {
                return Err(McpError::InvalidArgument {
                    field: "protocol".into(),
                    reason: "must be `openid-connect` or `saml`".into(),
                });
            }
            let mut body = Map::new();
            body.insert("name".into(), Value::String(name.into()));
            body.insert("protocol".into(), Value::String(protocol.into()));
            copy_opt_str(args, &mut body, "description")?;
            if let Some(attrs) = opt_object(args, "attributes")? {
                body.insert("attributes".into(), Value::Object(attrs.clone()));
            }
            client
                .post_json(
                    &format!("/admin/realms/{realm}/client-scopes"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_delete_client_scope" => {
            let realm = req_segment(args, "realm")?;
            let scope_id = req_segment(args, "scopeId")?;
            client
                .delete_json(
                    &format!("/admin/realms/{realm}/client-scopes/{scope_id}"),
                    &[],
                )
                .await
        }
        "hekatekey_delete_identity_provider" => {
            let realm = req_segment(args, "realm")?;
            let alias = req_segment(args, "alias")?;
            client
                .delete_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances/{alias}"),
                    &[],
                )
                .await
        }
        "hekatekey_rotate_client_secret" => {
            let realm = req_segment(args, "realm")?;
            let client_uuid = req_segment(args, "clientUuid")?;
            let invalidate_rotated_only = opt_bool(args, "invalidateRotatedOnly")?.unwrap_or(false);
            if invalidate_rotated_only {
                client
                    .delete_json(
                        &format!(
                            "/admin/realms/{realm}/clients/{client_uuid}/client-secret/rotated"
                        ),
                        &[],
                    )
                    .await
            } else {
                client
                    .post_json(
                        &format!("/admin/realms/{realm}/clients/{client_uuid}/client-secret"),
                        &[],
                        None,
                    )
                    .await
            }
        }

        // ── 11. Complementary Admin REST Lifecycle Operations ───────────────
        "hekatekey_remove_user_realm_roles" => remove_user_realm_roles(client, args).await,
        "hekatekey_remove_user_from_group" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let group_id = req_segment(args, "groupId")?;
            client
                .delete_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/groups/{group_id}"),
                    &[],
                )
                .await
        }
        "hekatekey_delete_group" => {
            let realm = req_segment(args, "realm")?;
            let group_id = req_segment(args, "groupId")?;
            client
                .delete_json(&format!("/admin/realms/{realm}/groups/{group_id}"), &[])
                .await
        }
        "hekatekey_delete_realm_role" => {
            let realm = req_segment(args, "realm")?;
            let role_name = req_segment(args, "roleName")?;
            client
                .delete_json(&format!("/admin/realms/{realm}/roles/{role_name}"), &[])
                .await
        }
        "hekatekey_update_identity_provider" => update_identity_provider(client, args).await,
        "hekatekey_create_idp_mapper" => {
            let realm = req_segment(args, "realm")?;
            let raw_alias = req_str(args, "alias")?;
            let alias = validate_path_segment("alias", raw_alias)?;
            let name = req_str(args, "name")?;
            let mapper_type = req_str(args, "identityProviderMapper")?;
            let mut body = Map::new();
            body.insert("name".into(), Value::String(name.into()));
            body.insert(
                "identityProviderAlias".into(),
                Value::String(raw_alias.into()),
            );
            body.insert(
                "identityProviderMapper".into(),
                Value::String(mapper_type.into()),
            );
            let config = opt_object(args, "config")?.cloned().unwrap_or_default();
            body.insert("config".into(), Value::Object(config));
            client
                .post_json(
                    &format!("/admin/realms/{realm}/identity-provider/instances/{alias}/mappers"),
                    &[],
                    Some(Value::Object(body)),
                )
                .await
        }
        "hekatekey_delete_idp_mapper" => {
            let realm = req_segment(args, "realm")?;
            let alias = req_segment(args, "alias")?;
            let mapper_id = req_segment(args, "mapperId")?;
            client
                .delete_json(
                    &format!(
                        "/admin/realms/{realm}/identity-provider/instances/{alias}/mappers/{mapper_id}"
                    ),
                    &[],
                )
                .await
        }
        "hekatekey_send_execute_actions_email" => send_execute_actions_email(client, args).await,
        "hekatekey_list_user_credentials" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let mut value = client
                .get_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/credentials"),
                    &[],
                )
                .await?;
            redact_credential_secrets(&mut value, 0);
            Ok(value)
        }
        "hekatekey_delete_user_credential" => {
            let realm = req_segment(args, "realm")?;
            let user_id = req_segment(args, "userId")?;
            let credential_id = req_segment(args, "credentialId")?;
            client
                .delete_json(
                    &format!("/admin/realms/{realm}/users/{user_id}/credentials/{credential_id}"),
                    &[],
                )
                .await
        }

        other => Err(McpError::UnknownTool(other.to_string())),
    }
}

async fn check_discovery(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let kind = opt_str(args, "kind")?.unwrap_or("oidc");
    let suffix = match kind {
        "oidc" => "/.well-known/openid-configuration",
        "oauth" => "/.well-known/oauth-authorization-server",
        "protected-resource" => "/.well-known/oauth-protected-resource",
        _ => {
            return Err(McpError::InvalidArgument {
                field: "kind".into(),
                reason: "must be `oidc`, `oauth`, or `protected-resource`".into(),
            });
        }
    };
    let path = match opt_segment(args, "realm")? {
        Some(realm) => format!("/realms/{realm}{suffix}"),
        None => suffix.to_string(),
    };
    let doc = client.get_public_json(&path, &[]).await?;
    let obj = doc.as_object();
    let pqc_algs: Vec<String> = obj
        .and_then(|m| m.get("id_token_signing_alg_values_supported"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|alg| {
                    alg.get(..6)
                        .is_some_and(|p| p.eq_ignore_ascii_case("ML-DSA"))
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let dpop_algs = obj
        .and_then(|m| m.get("dpop_signing_alg_values_supported"))
        .cloned()
        .unwrap_or_else(|| json!([]));

    Ok(json!({
        "url": format!("{}{}", client.base_url(), path),
        "kind": kind,
        "issuer": obj.and_then(|m| m.get("issuer")).cloned().unwrap_or(Value::Null),
        "post_quantum_algs": pqc_algs,
        "dpop_algs": dpop_algs,
        "par_endpoint": obj
            .and_then(|m| m.get("pushed_authorization_request_endpoint"))
            .cloned()
            .unwrap_or(Value::Null),
        "ciba_endpoint": obj
            .and_then(|m| m.get("backchannel_authentication_endpoint"))
            .cloned()
            .unwrap_or(Value::Null),
        "authorization_servers": obj
            .and_then(|m| m.get("authorization_servers"))
            .cloned()
            .unwrap_or(Value::Null),
        "raw": doc,
    }))
}

async fn register_agent(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let name = req_str(args, "name")?.trim();
    if name.is_empty() {
        return Err(McpError::InvalidArgument {
            field: "name".into(),
            reason: "required non-empty string".into(),
        });
    }
    let jwks = args.get("jwks").ok_or_else(|| McpError::InvalidArgument {
        field: "jwks".into(),
        reason: "required public JWK Set object".into(),
    })?;
    // Strictly validate public JWKS (and reject any private key material) before sending.
    offline::validate_public_jwks(jwks)?;

    let scopes = opt_str_array(args, "scopes")?;
    let resources = opt_str_array(args, "resources")?;
    let may_act_for = opt_str(args, "mayActFor")?.unwrap_or("sponsor");
    if !matches!(may_act_for, "none" | "sponsor" | "members") {
        return Err(McpError::InvalidArgument {
            field: "mayActFor".into(),
            reason: "must be `none`, `sponsor`, or `members`".into(),
        });
    }
    let dpop = opt_bool(args, "dpopBoundAccessTokens")?.unwrap_or(true);

    let mut payload = Map::new();
    payload.insert("name".into(), Value::String(name.into()));
    payload.insert("scopes".into(), json!(scopes));
    payload.insert("resources".into(), json!(resources));
    payload.insert("mayActFor".into(), Value::String(may_act_for.into()));
    payload.insert("dpopBoundAccessTokens".into(), Value::Bool(dpop));
    payload.insert("jwks".into(), jwks.clone());
    copy_opt_str(args, &mut payload, "description")?;
    copy_opt_str(args, &mut payload, "sponsorUserId")?;
    copy_opt_str(args, &mut payload, "expiresAt")?;

    client
        .post_json(
            "/organizations/current/agents",
            &[],
            Some(Value::Object(payload)),
        )
        .await
}

async fn test_smtp_connection(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let host = req_str(args, "host")?;
    let from = req_str(args, "from")?;

    let mut payload = Map::new();
    payload.insert("host".into(), Value::String(host.into()));
    payload.insert("from".into(), Value::String(from.into()));
    for key in [
        "port",
        "fromDisplayName",
        "replyTo",
        "replyToDisplayName",
        "envelopeFrom",
        "user",
        "password",
    ] {
        copy_opt_str(args, &mut payload, key)?;
    }
    for key in ["ssl", "starttls", "auth"] {
        if let Some(flag) = opt_bool(args, key)? {
            payload.insert(key.into(), Value::String(flag.to_string()));
        }
    }

    let result = client
        .post_json(
            &format!("/admin/realms/{realm}/testSMTPConnection"),
            &[],
            Some(Value::Object(payload)),
        )
        .await;

    match result {
        Ok(_) => Ok(json!({ "ok": true, "host": host, "from": from })),
        Err(err) => Err(match err {
            McpError::Api { status, .. } => McpError::Api {
                status,
                message: format!("SMTP connection test failed (HTTP {status})"),
            },
            McpError::Transport(_) => {
                McpError::Transport("SMTP connection test transport error".into())
            }
            other => other,
        }),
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

async fn resolve_realm_roles(
    client: &AdminClient,
    realm: &str,
    args: &Map<String, Value>,
) -> Result<Vec<Value>, McpError> {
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
    Ok(resolved)
}

async fn assign_user_realm_roles(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let user_id = req_segment(args, "userId")?;
    let resolved = resolve_realm_roles(client, &realm, args).await?;

    client
        .post_json(
            &format!("/admin/realms/{realm}/users/{user_id}/role-mappings/realm"),
            &[],
            Some(Value::Array(resolved)),
        )
        .await
}

async fn remove_user_realm_roles(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let user_id = req_segment(args, "userId")?;
    let resolved = resolve_realm_roles(client, &realm, args).await?;

    client
        .delete_json_with_body(
            &format!("/admin/realms/{realm}/users/{user_id}/role-mappings/realm"),
            &[],
            Value::Array(resolved),
        )
        .await
}

async fn create_identity_provider(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let raw_alias = req_str(args, "alias")?;
    let _ = validate_path_segment("alias", raw_alias)?;
    let provider_id = req_str(args, "providerId")?;

    let mut body = merged_extra(args)?;
    body.insert("alias".into(), Value::String(raw_alias.into()));
    body.insert("providerId".into(), Value::String(provider_id.into()));
    if !body.contains_key("enabled") {
        body.insert("enabled".into(), Value::Bool(true));
    }
    copy_opt_str(args, &mut body, "displayName")?;
    copy_opt_bool(args, &mut body, "enabled")?;
    if let Some(config) = opt_object(args, "config")? {
        body.insert("config".into(), Value::Object(config.clone()));
    }

    match client
        .post_json(
            &format!("/admin/realms/{realm}/identity-provider/instances"),
            &[],
            Some(Value::Object(body)),
        )
        .await
    {
        Ok(mut val) => {
            redact_idp_secrets(&mut val, 0);
            Ok(val)
        }
        Err(err) => Err(match err {
            McpError::Api { status, .. } => McpError::Api {
                status,
                message: format!("Identity provider creation failed (HTTP {status})"),
            },
            McpError::Transport(_) => {
                McpError::Transport("Identity provider creation transport error".into())
            }
            other => other,
        }),
    }
}

async fn update_identity_provider(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let raw_alias = req_str(args, "alias")?;
    let alias = validate_path_segment("alias", raw_alias)?;

    let mut body = merged_extra(args)?;
    body.insert("alias".into(), Value::String(raw_alias.into()));
    copy_opt_str(args, &mut body, "providerId")?;
    copy_opt_str(args, &mut body, "displayName")?;
    copy_opt_bool(args, &mut body, "enabled")?;
    if let Some(config) = opt_object(args, "config")? {
        body.insert("config".into(), Value::Object(config.clone()));
    }

    match client
        .put_json(
            &format!("/admin/realms/{realm}/identity-provider/instances/{alias}"),
            &[],
            Some(Value::Object(body)),
        )
        .await
    {
        Ok(mut val) => {
            redact_idp_secrets(&mut val, 0);
            Ok(val)
        }
        Err(err) => Err(match err {
            McpError::Api { status, .. } => McpError::Api {
                status,
                message: format!("Identity provider update failed (HTTP {status})"),
            },
            McpError::Transport(_) => {
                McpError::Transport("Identity provider update transport error".into())
            }
            other => other,
        }),
    }
}

const MAX_EXECUTE_ACTIONS_LIFESPAN_SECS: i64 = 2_592_000;
const MAX_REDACT_DEPTH: usize = 32;

async fn send_execute_actions_email(
    client: &AdminClient,
    args: &Map<String, Value>,
) -> Result<Value, McpError> {
    let realm = req_segment(args, "realm")?;
    let user_id = req_segment(args, "userId")?;
    let actions = opt_str_array(args, "actions")?;
    if actions.is_empty() {
        return Err(McpError::InvalidArgument {
            field: "actions".into(),
            reason: "required non-empty array of required action aliases".into(),
        });
    }

    let mut query: Vec<(&'static str, String)> = Vec::new();
    if let Some(lifespan) = opt_i64(args, "lifespan")? {
        if !(1..=MAX_EXECUTE_ACTIONS_LIFESPAN_SECS).contains(&lifespan) {
            return Err(McpError::InvalidArgument {
                field: "lifespan".into(),
                reason: format!(
                    "must be between 1 and {MAX_EXECUTE_ACTIONS_LIFESPAN_SECS} seconds"
                ),
            });
        }
        query.push(("lifespan", lifespan.to_string()));
    }
    push_opt_str(args, "clientId", "client_id", &mut query)?;
    push_opt_str(args, "redirectUri", "redirect_uri", &mut query)?;

    client
        .put_json(
            &format!("/admin/realms/{realm}/users/{user_id}/execute-actions-email"),
            &query,
            Some(json!(actions)),
        )
        .await
}

fn is_sensitive_idp_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "clientsecret"
            | "client_secret"
            | "signingkey"
            | "signing_key"
            | "privatekey"
            | "private_key"
            | "decryptionkey"
            | "decryption_key"
            | "encryptionkey"
            | "encryption_key"
            | "passphrase"
            | "secret"
            | "password"
    ) || lower.ends_with("secret")
        || lower.ends_with("password")
        || lower.ends_with("passphrase")
        || lower.ends_with("privatekey")
        || lower.ends_with("private_key")
        || lower.ends_with("signingkey")
        || lower.ends_with("signing_key")
        || lower.ends_with("decryptionkey")
        || lower.ends_with("decryption_key")
        || lower.ends_with("encryptionkey")
        || lower.ends_with("encryption_key")
}

fn is_sensitive_credential_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "secretdata"
            | "secret_data"
            | "value"
            | "hashedsaltedvalue"
            | "hashed_salted_value"
            | "salt"
    ) || is_sensitive_idp_key(key)
}

/// Recursively strip secret-bearing fields from identity provider responses,
/// failing closed by replacing subtrees deeper than [`MAX_REDACT_DEPTH`] with `null`.
fn redact_idp_secrets(value: &mut Value, depth: usize) {
    if depth > MAX_REDACT_DEPTH {
        *value = Value::Null;
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                redact_idp_secrets(item, depth + 1);
            }
        }
        Value::Object(map) => {
            map.retain(|k, _| !is_sensitive_idp_key(k));
            for v in map.values_mut() {
                redact_idp_secrets(v, depth + 1);
            }
        }
        _ => {}
    }
}

/// Recursively strip secret-bearing fields from user credential responses,
/// failing closed by replacing subtrees deeper than [`MAX_REDACT_DEPTH`] with `null`.
fn redact_credential_secrets(value: &mut Value, depth: usize) {
    if depth > MAX_REDACT_DEPTH {
        *value = Value::Null;
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                redact_credential_secrets(item, depth + 1);
            }
        }
        Value::Object(map) => {
            map.retain(|k, _| !is_sensitive_credential_key(k));
            for v in map.values_mut() {
                redact_credential_secrets(v, depth + 1);
            }
        }
        _ => {}
    }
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
