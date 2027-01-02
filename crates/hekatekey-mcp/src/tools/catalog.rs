//! Complete catalog of Hekatekey MCP tool definitions and strict JSON Schemas.

use serde_json::{json, Value};

use super::{ToolAnnotations, ToolDefinition};

fn schema(properties: Value, required: &[&str]) -> Value {
    let mut obj = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false
    });
    if !required.is_empty() {
        obj["required"] = json!(required);
    }
    obj
}

pub(super) fn build_catalog() -> Vec<ToolDefinition> {
    vec![
        // ── 1. Health, Discovery, PQC & Global Config (6) ────────────────────
        ToolDefinition {
            name: "hekatekey_health",
            description: "Check liveness (`/healthz`), readiness (`/readyz`), and root-key seal status (`/admin/seal`) of the Hekatekey server.",
            input_schema: schema(json!({}), &[]),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_server_info",
            description: "Retrieve Keycloak-compatible server info (`GET /admin/serverinfo`), including version, supported providers, and runtime capabilities.",
            input_schema: schema(json!({}), &[]),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_oidc_discovery",
            description: "Fetch the OpenID Connect Discovery document (`/.well-known/openid-configuration`) for a realm or the root issuer, including advertised PQC and classical signing algorithms.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Optional realm name. When omitted, fetches the root `/.well-known/openid-configuration`." }
                }),
                &[],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_realm_keys",
            description: "List active and passive signing keys (ML-DSA-65, ML-DSA-87, ES256, RS256, PS256, etc.) for a realm (`GET /admin/realms/{realm}/keys`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_get_global_settings",
            description: "Read deployment-wide Hekatekey settings (`GET /admin/settings`), including token TTLs, signing algorithms, `tokens.pqcOnly`, DPoP, and FAPI profile. Requires a platform operator credential.",
            input_schema: schema(json!({}), &[]),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_update_pqc_settings",
            description: "Update deployment-wide post-quantum cryptography token settings (`tokens.pqcOnly`, `tokens.signingAlgorithm`, `tokens.responseSigningAlgorithm`) via read-modify-write on `/admin/settings`. Requires a platform operator credential (not a realm client_credentials token or org API key); serialize concurrent global settings updates externally.",
            input_schema: schema(
                json!({
                    "pqcOnly": { "type": "boolean", "description": "When true, enforce strict PQC-only mode (rejects classical JWS algorithms in issuance, verification, and registration)." },
                    "signingAlgorithm": { "type": "string", "enum": ["ML-DSA-65", "ML-DSA-87", "ES256", "RS256", "PS256"], "description": "Primary access-token signing algorithm." },
                    "responseSigningAlgorithm": { "type": "string", "enum": ["ML-DSA-65", "ML-DSA-87", "ES256", "RS256", "PS256"], "description": "ID token, JARM, UserInfo, and logout-token signing algorithm." }
                }),
                &[],
            ),
            annotations: ToolAnnotations::destructive(true),
        },

        // ── 2. Realms (6) ────────────────────────────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_realms",
            description: "List all realms accessible to the authenticated administrator (`GET /admin/realms`).",
            input_schema: schema(
                json!({
                    "briefRepresentation": { "type": "boolean", "description": "Return brief realm summaries when true." }
                }),
                &[],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_get_realm",
            description: "Fetch the full representation of a realm (`GET /admin/realms/{realm}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_realm",
            description: "Create a new realm (`POST /admin/realms`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Unique realm slug/name." },
                    "displayName": { "type": "string", "description": "Optional human-readable display name." },
                    "enabled": { "type": "boolean", "description": "Whether the realm is enabled (defaults to true)." },
                    "registrationAllowed": { "type": "boolean", "description": "Allow self-registration." },
                    "resetPasswordAllowed": { "type": "boolean", "description": "Allow self-service password reset." },
                    "editUsernameAllowed": { "type": "boolean", "description": "Allow users to edit their username." },
                    "bruteForceProtected": { "type": "boolean", "description": "Enable brute-force protection." },
                    "organizationsEnabled": { "type": "boolean", "description": "Enable Keycloak-style realm Organizations." },
                    "extra": { "type": "object", "description": "Additional Keycloak RealmRepresentation fields merged into the request body." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_update_realm",
            description: "Update settings on an existing realm (`PUT /admin/realms/{realm}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "representation": { "type": "object", "description": "Partial or full Keycloak RealmRepresentation fields to apply." }
                }),
                &["realm", "representation"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_realm",
            description: "Permanently delete a realm and its resources (`DELETE /admin/realms/{realm}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name to delete." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_partial_export",
            description: "Export realm configuration, optionally including clients, groups, and roles (`POST /admin/realms/{realm}/partial-export`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "exportClients": { "type": "boolean", "description": "Include clients in export (default false)." },
                    "exportGroupsAndRoles": { "type": "boolean", "description": "Include groups and roles in export (default false)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },

        // ── 3. Users, Sessions & Brute-Force (10) ────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_users",
            description: "Search or list users in a realm (`GET /admin/realms/{realm}/users`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "search": { "type": "string", "description": "Free-text search against username, email, first or last name." },
                    "username": { "type": "string", "description": "Filter by username." },
                    "email": { "type": "string", "description": "Filter by email." },
                    "exact": { "type": "boolean", "description": "Require exact match for username/email." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_get_user",
            description: "Fetch a single user by UUID (`GET /admin/realms/{realm}/users/{user_id}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_user",
            description: "Create a user in a realm (`POST /admin/realms/{realm}/users`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "username": { "type": "string", "description": "Unique username." },
                    "email": { "type": "string", "description": "Email address." },
                    "firstName": { "type": "string", "description": "First name." },
                    "lastName": { "type": "string", "description": "Last name." },
                    "enabled": { "type": "boolean", "description": "Whether the user account is enabled (defaults to true)." },
                    "emailVerified": { "type": "boolean", "description": "Whether the email is verified." },
                    "attributes": { "type": "object", "description": "Optional multi-valued user attributes map." },
                    "extra": { "type": "object", "description": "Additional Keycloak UserRepresentation fields (e.g., credentials, requiredActions)." }
                }),
                &["realm", "username"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_update_user",
            description: "Update an existing user (`PUT /admin/realms/{realm}/users/{user_id}`). Setting `enabled: true` also clears temporary brute-force lockouts.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "representation": { "type": "object", "description": "Keycloak UserRepresentation fields to update." }
                }),
                &["realm", "userId", "representation"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_user",
            description: "Permanently delete a user from a realm (`DELETE /admin/realms/{realm}/users/{user_id}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_reset_user_password",
            description: "Set or reset a user's password (`PUT /admin/realms/{realm}/users/{user_id}/reset-password`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "value": { "type": "string", "description": "New password value." },
                    "temporary": { "type": "boolean", "description": "Require password change on next sign-in (default false)." }
                }),
                &["realm", "userId", "value"],
            ),
            annotations: ToolAnnotations::destructive(false),
        },
        ToolDefinition {
            name: "hekatekey_list_user_sessions",
            description: "List active sign-in sessions for a user (`GET /admin/realms/{realm}/users/{user_id}/sessions`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_logout_user",
            description: "Revoke all active sessions for a user (`POST /admin/realms/{realm}/users/{user_id}/logout`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_brute_force_status",
            description: "Check brute-force lockout status and failure count for a user (`GET /admin/realms/{realm}/attack-detection/brute-force/users/{user_id}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_clear_brute_force",
            description: "Clear brute-force failure counters and lockouts for a specific user or for all users in a realm (`DELETE /admin/realms/{realm}/attack-detection/brute-force/users[/{user_id}]`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "Optional user UUID. When omitted, clears lockouts for all users in the realm." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::mutating(true),
        },

        // ── 4. Clients & Scopes (7) ──────────────────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_clients",
            description: "List OAuth2/OIDC/SAML clients in a realm (`GET /admin/realms/{realm}/clients`). Client secrets and credential fields are stripped from returned objects.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientId": { "type": "string", "description": "Optional exact `clientId` filter." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_get_client",
            description: "Fetch a client by its internal UUID (`GET /admin/realms/{realm}/clients/{client_uuid}`). Client secrets and credential fields are stripped from the returned object.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Internal client UUID (`id` field from `hekatekey_list_clients`)." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_client",
            description: "Create a new OAuth2/OIDC or SAML client in a realm (`POST /admin/realms/{realm}/clients`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientId": { "type": "string", "description": "Public OAuth2/SAML client identifier." },
                    "name": { "type": "string", "description": "Optional display name." },
                    "protocol": { "type": "string", "enum": ["openid-connect", "saml"], "description": "Client protocol (default `openid-connect`)." },
                    "publicClient": { "type": "boolean", "description": "True for public clients (no secret); false for confidential clients." },
                    "standardFlowEnabled": { "type": "boolean", "description": "Enable Authorization Code flow." },
                    "serviceAccountsEnabled": { "type": "boolean", "description": "Enable `client_credentials` / service account." },
                    "authorizationServicesEnabled": { "type": "boolean", "description": "Enable UMA 2.0 Authorization Services (requires confidential client with service account)." },
                    "redirectUris": { "type": "array", "items": { "type": "string" }, "description": "Allowed redirect URIs." },
                    "extra": { "type": "object", "description": "Additional Keycloak ClientRepresentation fields." }
                }),
                &["realm", "clientId"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_update_client",
            description: "Update an existing client (`PUT /admin/realms/{realm}/clients/{client_uuid}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Internal client UUID." },
                    "representation": { "type": "object", "description": "Keycloak ClientRepresentation fields to apply." }
                }),
                &["realm", "clientUuid", "representation"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_client",
            description: "Permanently delete a client from a realm (`DELETE /admin/realms/{realm}/clients/{client_uuid}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Internal client UUID." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_get_client_secret",
            description: "Read the current client secret for a confidential client (`GET /admin/realms/{realm}/clients/{client_uuid}/client-secret`). Disabled in `--read-only` mode.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Internal client UUID." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::sensitive_read(),
        },
        ToolDefinition {
            name: "hekatekey_list_client_scopes",
            description: "List client scopes defined in a realm (`GET /admin/realms/{realm}/client-scopes`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },

        // ── 5. Roles & Groups (6) ────────────────────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_realm_roles",
            description: "List realm-level roles (`GET /admin/realms/{realm}/roles`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "search": { "type": "string", "description": "Optional role name substring filter." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_realm_role",
            description: "Create a realm-level role (`POST /admin/realms/{realm}/roles`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "name": { "type": "string", "description": "Role name." },
                    "description": { "type": "string", "description": "Optional role description." },
                    "attributes": { "type": "object", "description": "Optional role attributes." }
                }),
                &["realm", "name"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_assign_user_realm_roles",
            description: "Assign one or more realm roles to a user (`POST /admin/realms/{realm}/users/{user_id}/role-mappings/realm`). Resolves role IDs automatically if only role names are provided.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "roles": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string", "description": "Optional role UUID (resolved from `name` if omitted)." },
                                "name": { "type": "string", "description": "Realm role name." }
                            },
                            "required": ["name"],
                            "additionalProperties": false
                        },
                        "description": "Realm roles to assign to the user."
                    }
                }),
                &["realm", "userId", "roles"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_list_groups",
            description: "List groups in a realm (`GET /admin/realms/{realm}/groups`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "search": { "type": "string", "description": "Optional group name filter." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_group",
            description: "Create a top-level group in a realm (`POST /admin/realms/{realm}/groups`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "name": { "type": "string", "description": "Group name." },
                    "attributes": { "type": "object", "description": "Optional group attributes." }
                }),
                &["realm", "name"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_add_user_to_group",
            description: "Add a user to a group (`PUT /admin/realms/{realm}/users/{user_id}/groups/{group_id}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "groupId": { "type": "string", "description": "Group UUID." }
                }),
                &["realm", "userId", "groupId"],
            ),
            annotations: ToolAnnotations::mutating(true),
        },

        // ── 6. Organizations & Federation (5) ────────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_organizations",
            description: "List Keycloak-compatible Organizations in a realm (`GET /admin/realms/{realm}/organizations`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "search": { "type": "string", "description": "Optional organization name or domain filter." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_organization",
            description: "Create an Organization in a realm (`POST /admin/realms/{realm}/organizations`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "name": { "type": "string", "description": "Organization name." },
                    "alias": { "type": "string", "description": "Optional organization alias." },
                    "description": { "type": "string", "description": "Optional description." },
                    "enabled": { "type": "boolean", "description": "Whether the organization is enabled (default true)." },
                    "domains": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "verified": { "type": "boolean" }
                            },
                            "required": ["name"],
                            "additionalProperties": false
                        },
                        "description": "Email domains bound to this organization."
                    },
                    "extra": { "type": "object", "description": "Additional Keycloak OrganizationRepresentation fields." }
                }),
                &["realm", "name"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_list_identity_providers",
            description: "List configured external OIDC, SAML, and social identity providers in a realm (`GET /admin/realms/{realm}/identity-provider/instances`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_create_identity_provider",
            description: "Create an external OIDC, SAML, or social identity provider (including presets such as `google`, `github`, `microsoft`, `apple`, `amazon`, `tiktok`, `discord`, `govbr`, `slack`, `mercadolivre`) via `POST /admin/realms/{realm}/identity-provider/instances`.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Unique provider alias within the realm." },
                    "providerId": { "type": "string", "description": "Provider type or preset ID (e.g., `oidc`, `saml`, `google`, `github`, `govbr`, `discord`, `slack`)." },
                    "displayName": { "type": "string", "description": "Optional display label on login pages." },
                    "enabled": { "type": "boolean", "description": "Whether the provider is enabled (default true)." },
                    "config": { "type": "object", "description": "Provider-specific configuration key-value map (`clientId`, `clientSecret`, `authorizationUrl`, etc.)." },
                    "extra": { "type": "object", "description": "Additional Keycloak IdentityProviderRepresentation fields." }
                }),
                &["realm", "alias", "providerId"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_list_idp_mappers",
            description: "List identity provider claim/attribute/role mappers (`GET /admin/realms/{realm}/identity-provider/instances/{alias}/mappers`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Identity provider alias." }
                }),
                &["realm", "alias"],
            ),
            annotations: ToolAnnotations::read_only(),
        },

        // ── 7. Authentication Flows & UMA 2.0 (5) ────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_auth_flows",
            description: "List top-level authentication flows in a realm (`GET /admin/realms/{realm}/authentication/flows`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_copy_auth_flow",
            description: "Clone an existing authentication flow under a new alias (`POST /admin/realms/{realm}/authentication/flows/{flow_alias}/copy`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "flowAlias": { "type": "string", "description": "Source flow alias (e.g., `browser`, `direct grant`, `first broker login`)." },
                    "newName": { "type": "string", "description": "Alias for the newly created flow copy." }
                }),
                &["realm", "flowAlias", "newName"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_list_flow_executions",
            description: "List executions and subflows of an authentication flow (`GET /admin/realms/{realm}/authentication/flows/{flow_alias}/executions`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "flowAlias": { "type": "string", "description": "Authentication flow alias." }
                }),
                &["realm", "flowAlias"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_list_uma_resources",
            description: "List UMA 2.0 Authorization Services resources for a resource-server client (`GET /admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/resource`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Resource server client UUID." },
                    "name": { "type": "string", "description": "Optional resource name filter." },
                    "uri": { "type": "string", "description": "Optional resource URI filter." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_list_uma_policies",
            description: "List UMA 2.0 Authorization Services policies for a resource-server client (`GET /admin/realms/{realm}/clients/{client_uuid}/authz/resource-server/policy`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Resource server client UUID." },
                    "name": { "type": "string", "description": "Optional policy name filter." },
                    "type": { "type": "string", "description": "Optional policy type filter (e.g., `role`, `user`, `group`, `time`, `regex`, `aggregate`)." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::read_only(),
        },

        // ── 8. Audit & Events (2) ────────────────────────────────────────────
        ToolDefinition {
            name: "hekatekey_list_events",
            description: "Query user login and token audit events in a realm (`GET /admin/realms/{realm}/events`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "type": { "type": "string", "description": "Optional event type filter (e.g., `LOGIN`, `LOGIN_ERROR`, `LOGOUT`)." },
                    "client": { "type": "string", "description": "Optional client ID filter." },
                    "user": { "type": "string", "description": "Optional user UUID filter." },
                    "dateFrom": { "type": "string", "description": "Optional start date (`YYYY-MM-DD`)." },
                    "dateTo": { "type": "string", "description": "Optional end date (`YYYY-MM-DD`)." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_list_admin_events",
            description: "Query administrative audit events in a realm (`GET /admin/realms/{realm}/admin-events`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "operationTypes": { "type": "string", "description": "Optional operation type (`CREATE`, `UPDATE`, `DELETE`, `ACTION`)." },
                    "authRealm": { "type": "string", "description": "Optional authenticating realm filter." },
                    "authClient": { "type": "string", "description": "Optional authenticating client filter." },
                    "authUser": { "type": "string", "description": "Optional authenticating user UUID filter." },
                    "resourcePath": { "type": "string", "description": "Optional resource path filter." },
                    "dateFrom": { "type": "string", "description": "Optional start date (`YYYY-MM-DD`)." },
                    "dateTo": { "type": "string", "description": "Optional end date (`YYYY-MM-DD`)." },
                    "first": { "type": "integer", "minimum": 0, "description": "Pagination offset." },
                    "max": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of results (1..=1000)." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },

        // ── 9. Offline PQC / OAuth Inspection & AI Agent Lifecycle (6) ──────
        ToolDefinition {
            name: "hekatekey_inspect_token",
            description: "Offline decode and security audit of a HekateKey / OAuth 2.1 JWT access token or DPoP proof. Extracts `sub`, nested RFC 8693 `act` delegation chain, DPoP/mTLS sender constraints (`cnf.jkt`/`cnf.x5t#S256`), `ML-DSA-65`/`ML-DSA-87` post-quantum status, scopes, expiration, and least-privilege warnings without making network calls.",
            input_schema: schema(
                json!({
                    "token": { "type": "string", "description": "Compact JWS token (optionally prefixed with `Bearer ` or `DPoP `)." }
                }),
                &["token"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_compute_jwk_thumbprint",
            description: "Offline RFC 7638 SHA-256 JWK thumbprint (`kid`) calculator for public `EC`, `RSA`, `OKP`, and post-quantum `AKP` (`ML-DSA-65`/`ML-DSA-87`) JWKs. Strictly rejects any private key member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`, `seed`).",
            input_schema: schema(
                json!({
                    "jwk": { "type": "object", "description": "Public JWK object (`kty`: `EC`, `RSA`, `OKP`, or `AKP`)." }
                }),
                &["jwk"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_check_discovery",
            description: "Fetch and audit OIDC Discovery (`/.well-known/openid-configuration`), OAuth 2.0 Authorization Server Metadata (`/.well-known/oauth-authorization-server`), or RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`) on the configured server URL, summarizing `ML-DSA-65`/`ML-DSA-87` PQC support, DPoP, PAR, and CIBA endpoints. Note: `protected-resource` (RFC 9728) targets an OAuth Resource Server (such as a service using `hekatekey-resource`), not the HekateKey Authorization Server itself.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Optional realm name. When omitted, audits the root metadata endpoint." },
                    "kind": { "type": "string", "enum": ["oidc", "oauth", "protected-resource"], "description": "Well-known metadata document kind (default: `oidc`). Use `protected-resource` only when `HEKATEKEY_URL` points to an RFC 9728 OAuth Resource Server." }
                }),
                &[],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_list_agents",
            description: "List sponsor-bound AI agent principals registered in the current organization (`GET /organizations/current/agents`). Requires a signed-in user/admin OAuth access token (`CurrentUser`; `wsk_` API keys return `403`).",
            input_schema: schema(json!({}), &[]),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_register_agent",
            description: "Register a new sponsor-bound AI agent principal with public keys only (`private_key_jwt` + DPoP by default), hard allowed scopes, and RFC 8707 allowed resources (`POST /organizations/current/agents`). Rejects any JWK containing private key members before sending. Requires a signed-in user/admin OAuth access token (`CurrentUser`; `wsk_` API keys return `403`).",
            input_schema: schema(
                json!({
                    "name": { "type": "string", "description": "Human-readable agent name." },
                    "jwks": { "type": "object", "description": "Public JWK Set (`{\"keys\": [...]}`) with 1 to 10 public keys." },
                    "description": { "type": "string", "description": "Optional description (up to 1000 characters)." },
                    "sponsorUserId": { "type": "string", "description": "Optional UUID of the active human sponsor in the organization (defaults to the signed-in caller)." },
                    "scopes": { "type": "array", "items": { "type": "string" }, "description": "Hard maximum allowed scopes." },
                    "resources": { "type": "array", "items": { "type": "string" }, "description": "Hard maximum allowed RFC 8707 target resource URLs." },
                    "mayActFor": { "type": "string", "enum": ["none", "sponsor", "members"], "description": "Delegation policy (default: `sponsor`)." },
                    "dpopBoundAccessTokens": { "type": "boolean", "description": "Require DPoP sender-constrained access tokens (default: true)." },
                    "expiresAt": { "type": "string", "description": "Optional RFC 3339 expiry timestamp (at most 1 year ahead; default 90 days)." }
                }),
                &["name", "jwks"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_disable_agent",
            description: "Trigger the irreversible one-way HekateKey kill switch for an AI agent (`POST /organizations/current/agents/{agentId}/disable`). Immediately revokes delegated chains and emits CAEP/RISC SSF events. Requires a signed-in user/admin OAuth access token (`CurrentUser`; `wsk_` API keys return `403`).",
            input_schema: schema(
                json!({
                    "agentId": { "type": "string", "description": "UUID of the AI agent to permanently disable." },
                    "reason": { "type": "string", "description": "Audit reason recorded to the security log and SSF event (up to 500 characters)." }
                }),
                &["agentId", "reason"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },

        // ── 10. Additional Admin REST Operations (10) ───────────────────────
        ToolDefinition {
            name: "hekatekey_whoami",
            description: "Return the authenticated administrator's console identity, realm access roles, and `createRealm` permission (`GET /admin/{realm}/console/whoami`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Console realm segment (default: `master`)." },
                    "currentRealm": { "type": "string", "description": "Optional target realm query parameter (`?currentRealm=...`)." }
                }),
                &[],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_list_default_groups",
            description: "List default groups automatically assigned to new users in a realm (`GET /admin/realms/{realm}/default-groups`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." }
                }),
                &["realm"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_add_default_group",
            description: "Add an existing group to a realm's default groups (`PUT /admin/realms/{realm}/default-groups/{groupId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "groupId": { "type": "string", "description": "Group UUID." }
                }),
                &["realm", "groupId"],
            ),
            annotations: ToolAnnotations::mutating(true),
        },
        ToolDefinition {
            name: "hekatekey_remove_default_group",
            description: "Remove a group from a realm's default groups (`DELETE /admin/realms/{realm}/default-groups/{groupId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "groupId": { "type": "string", "description": "Group UUID." }
                }),
                &["realm", "groupId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_test_smtp_connection",
            description: "Test an SMTP server configuration by sending a probe email to the signed-in administrator (`POST /admin/realms/{realm}/testSMTPConnection`). Passwords are never echoed back. Requires a signed-in user/admin OAuth access token with an email address (`CurrentUser`; `wsk_` API keys return `403`/`500`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "host": { "type": "string", "description": "SMTP server hostname." },
                    "port": { "type": "string", "description": "Optional SMTP port (e.g., `587` or `465`)." },
                    "from": { "type": "string", "description": "Sender email address." },
                    "fromDisplayName": { "type": "string", "description": "Optional sender display name." },
                    "replyTo": { "type": "string", "description": "Optional reply-to email address." },
                    "replyToDisplayName": { "type": "string", "description": "Optional reply-to display name." },
                    "envelopeFrom": { "type": "string", "description": "Optional SMTP envelope return path." },
                    "ssl": { "type": "boolean", "description": "Use implicit TLS (SMTPS)." },
                    "starttls": { "type": "boolean", "description": "Require STARTTLS upgrade." },
                    "auth": { "type": "boolean", "description": "Authenticate with username and password." },
                    "user": { "type": "string", "description": "Optional SMTP username." },
                    "password": { "type": "string", "description": "Optional SMTP password (use `**********` to test the stored realm password)." }
                }),
                &["realm", "host", "from"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_partial_import",
            description: "Import roles, groups, clients, users, or identity providers into an existing realm (`POST /admin/realms/{realm}/partialImport`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Target realm name." },
                    "ifResourceExists": { "type": "string", "enum": ["FAIL", "SKIP", "OVERWRITE"], "description": "Conflict policy when a resource already exists (default: `FAIL`)." },
                    "representation": { "type": "object", "description": "Keycloak PartialImportRepresentation JSON object." }
                }),
                &["realm", "representation"],
            ),
            annotations: ToolAnnotations::destructive(false),
        },
        ToolDefinition {
            name: "hekatekey_create_client_scope",
            description: "Create an OIDC, SAML, or dynamic/parameterized client scope in a realm (`POST /admin/realms/{realm}/client-scopes`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "name": { "type": "string", "description": "Unique client scope name." },
                    "description": { "type": "string", "description": "Optional description." },
                    "protocol": { "type": "string", "enum": ["openid-connect", "saml"], "description": "Scope protocol (default: `openid-connect`)." },
                    "attributes": { "type": "object", "description": "Optional string-valued scope attributes (e.g., `is.dynamic.scope`, `dynamic.scope.regexp`, `include.in.token.scope`)." }
                }),
                &["realm", "name"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_delete_client_scope",
            description: "Permanently delete a client scope from a realm (`DELETE /admin/realms/{realm}/client-scopes/{scopeId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "scopeId": { "type": "string", "description": "Client scope UUID." }
                }),
                &["realm", "scopeId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_identity_provider",
            description: "Permanently delete an OIDC or SAML identity provider and its mappers from a realm (`DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Identity provider alias." }
                }),
                &["realm", "alias"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_rotate_client_secret",
            description: "Rotate a confidential OAuth client's secret (`POST /admin/realms/{realm}/clients/{clientUuid}/client-secret`) or drop a previously rotated grace secret immediately (`DELETE .../client-secret/rotated` when `invalidateRotatedOnly` is true).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "clientUuid": { "type": "string", "description": "Client UUID." },
                    "invalidateRotatedOnly": { "type": "boolean", "description": "When true, immediately revoke the old rotated secret grace hash instead of generating a new secret (default: false)." }
                }),
                &["realm", "clientUuid"],
            ),
            annotations: ToolAnnotations::destructive(false),
        },

        // ── 11. Complementary Admin REST Lifecycle Operations (10) ──────────
        ToolDefinition {
            name: "hekatekey_remove_user_realm_roles",
            description: "Remove one or more realm-level roles from a user (`DELETE /admin/realms/{realm}/users/{userId}/role-mappings/realm`). Resolves role UUIDs by name and rejects mismatched IDs.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "roles": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string" },
                                "id": { "type": "string" }
                            },
                            "required": ["name"],
                            "additionalProperties": false
                        },
                        "description": "List of realm roles to remove (must include `name`; `id` is resolved automatically if omitted)."
                    }
                }),
                &["realm", "userId", "roles"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_remove_user_from_group",
            description: "Remove a user from a group (`DELETE /admin/realms/{realm}/users/{userId}/groups/{groupId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "groupId": { "type": "string", "description": "Group UUID." }
                }),
                &["realm", "userId", "groupId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_group",
            description: "Permanently delete a group from a realm (`DELETE /admin/realms/{realm}/groups/{groupId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "groupId": { "type": "string", "description": "Group UUID." }
                }),
                &["realm", "groupId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_delete_realm_role",
            description: "Permanently delete a realm-level role by name (`DELETE /admin/realms/{realm}/roles/{roleName}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "roleName": { "type": "string", "description": "Realm role name." }
                }),
                &["realm", "roleName"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_update_identity_provider",
            description: "Update an existing OIDC, SAML, or social identity provider in a realm (`PUT /admin/realms/{realm}/identity-provider/instances/{alias}`). Secrets passed in `config.clientSecret` are never echoed in errors or outputs.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Existing identity provider alias." },
                    "providerId": { "type": "string", "description": "Provider type or preset ID (e.g., `oidc`, `saml`, `google`, `github`)." },
                    "displayName": { "type": "string", "description": "Optional display label on login pages." },
                    "enabled": { "type": "boolean", "description": "Whether the provider is enabled." },
                    "config": { "type": "object", "description": "Provider-specific configuration key-value map (`clientId`, `clientSecret`, `authorizationUrl`, etc.)." },
                    "extra": { "type": "object", "description": "Additional Keycloak IdentityProviderRepresentation fields." }
                }),
                &["realm", "alias"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_create_idp_mapper",
            description: "Create an attribute, claim, or role mapper on an identity provider (`POST /admin/realms/{realm}/identity-provider/instances/{alias}/mappers`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Identity provider alias." },
                    "name": { "type": "string", "description": "Unique mapper name." },
                    "identityProviderMapper": { "type": "string", "description": "Mapper provider ID (e.g., `oidc-hardcoded-role-idp-mapper`, `oidc-role-idp-mapper`, `oidc-user-attribute-idp-mapper`, `saml-role-idp-mapper`)." },
                    "config": { "type": "object", "description": "Mapper configuration key-value map (e.g., `syncMode`, `claim`, `claim.value`, `role`)." }
                }),
                &["realm", "alias", "name", "identityProviderMapper"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_delete_idp_mapper",
            description: "Permanently delete a mapper from an identity provider (`DELETE /admin/realms/{realm}/identity-provider/instances/{alias}/mappers/{mapperId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "alias": { "type": "string", "description": "Identity provider alias." },
                    "mapperId": { "type": "string", "description": "Mapper UUID." }
                }),
                &["realm", "alias", "mapperId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
        ToolDefinition {
            name: "hekatekey_send_execute_actions_email",
            description: "Send an email asking a user to complete one or more required actions such as `UPDATE_PASSWORD` or `VERIFY_EMAIL` (`PUT /admin/realms/{realm}/users/{userId}/execute-actions-email`). Works with operator/realm-admin tokens or `wsk_` API keys with `realm-admin` scope; the target user must have an email address.",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "actions": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string" },
                        "description": "Required action aliases to demand (e.g., `[\"UPDATE_PASSWORD\"]`, `[\"VERIFY_EMAIL\"]`)."
                    },
                    "lifespan": { "type": "integer", "minimum": 1, "maximum": 2592000, "description": "Optional link lifetime in seconds (1..=2592000)." },
                    "clientId": { "type": "string", "description": "Optional OAuth client_id query parameter." },
                    "redirectUri": { "type": "string", "description": "Optional post-action redirect_uri query parameter." }
                }),
                &["realm", "userId", "actions"],
            ),
            annotations: ToolAnnotations::mutating(false),
        },
        ToolDefinition {
            name: "hekatekey_list_user_credentials",
            description: "List credential metadata (password, TOTP, passkeys, recovery codes — never secrets or hashes) for a user (`GET /admin/realms/{realm}/users/{userId}/credentials`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." }
                }),
                &["realm", "userId"],
            ),
            annotations: ToolAnnotations::read_only(),
        },
        ToolDefinition {
            name: "hekatekey_delete_user_credential",
            description: "Permanently remove a single credential (password, TOTP, passkey, or recovery codes) from a user (`DELETE /admin/realms/{realm}/users/{userId}/credentials/{credentialId}`).",
            input_schema: schema(
                json!({
                    "realm": { "type": "string", "description": "Realm name." },
                    "userId": { "type": "string", "description": "User UUID." },
                    "credentialId": { "type": "string", "description": "Credential UUID (from `hekatekey_list_user_credentials`)." }
                }),
                &["realm", "userId", "credentialId"],
            ),
            annotations: ToolAnnotations::destructive(true),
        },
    ]
}
