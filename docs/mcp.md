# Hekatekey MCP Server (`hekatekey mcp`)

Hekatekey ships an official **Model Context Protocol (MCP)** server built directly into the `hekatekey` binary (`hekatekey mcp`) and library crate (`hekatekey-mcp`). It speaks line-delimited **JSON-RPC 2.0 over `stdio`** (MCP `2025-11-25`, `2025-06-18`, and `2024-11-05`) and exposes **73 administrative, AI agent lifecycle, offline PQC/JWT inspection, federation, authentication flow, UMA 2.0, and audit tools (`v0.9.1+`)**, plus MCP resources and prompts.

All diagnostic logs are written exclusively to `stderr`, keeping `stdout` strictly reserved for JSON-RPC 2.0 frames.

---

## Security Model

The MCP server is an authenticated API client, never a bypass around Hekatekey access controls:

- **Authenticated Admin Calls Only:** Connects to your Hekatekey server using either a static Bearer token (`HEKATEKEY_TOKEN`, such as an API key `wsk_...` or admin JWT) or OAuth 2.0 `client_credentials` (`HEKATEKEY_CLIENT_ID` + `HEKATEKEY_CLIENT_SECRET` + `HEKATEKEY_AUTH_REALM`). Every permission check is still enforced by Hekatekey itself.
- **Least-Privilege `--read-only` Mode:** Pass `--read-only` (or set `HEKATEKEY_MCP_READ_ONLY=true`) to hide and reject all mutating, destructive, and secret-retrieval (`hekatekey_get_client_secret`) tools at the MCP protocol layer before any HTTP request is issued. Unknown non-empty values for `HEKATEKEY_MCP_READ_ONLY` fail closed at startup rather than silently enabling writes.
- **Client Secret Redaction:** `hekatekey_list_clients` and `hekatekey_get_client` strip `secret` and `credentials` fields by default; `hekatekey_partial_export` masks secrets on the server side.
- **Pure-Rust TLS (`rustls`):** Uses the workspace `rustls` stack backed by `aws-lc-rs` (TLS 1.3 with post-quantum hybrid `X25519MLKEM768` key exchange; zero `openssl-sys`).
- **HTTPS Enforcement:** Refuses plain `http://` for any non-loopback host by default. Loopback addresses (`localhost`, `127.0.0.1`, `::1`) are allowed over `http://` for local development; non-loopback `http://` requires explicitly opting in with `--allow-insecure-http`.
- **No Automatic Redirects:** HTTP redirects are disabled (`redirect::Policy::none()`) to prevent redirect-based SSRF and `Authorization` header leakage.
- **Strict Path-Segment Validation:** Every identifier interpolated into a URL path (`realm`, `userId`, `clientUuid`, `agentId`, `scopeId`, `alias`, `mapperId`, `credentialId`, `flowAlias`, `groupId`, `roleName`) is validated against path traversal (`..`, `.`), separators (`/`, `\`), query/fragment delimiters (`?`, `#`), raw `%` double-encoding attempts, NUL bytes, and ASCII control characters before RFC 3986 percent-encoding.
- **No Private Key Material in JWKs:** `hekatekey_compute_jwk_thumbprint` and `hekatekey_register_agent` strictly reject any JWK carrying private or symmetric key members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`, `seed`) before computing or transmitting anything, and never echo private member values in errors.
- **No Arbitrary SSRF:** `hekatekey_check_discovery` always targets the configured `HEKATEKEY_URL` base URL (plus optional validated `realm` path segment) rather than arbitrary caller-supplied hosts.
- **Bounded Memory:** Incoming JSON-RPC frames, upstream HTTP responses, and compact JSON tool outputs are each capped at **4 MiB**.
- **Secret Hygiene:** Tokens, client secrets, and cached OAuth 2.0 access tokens are held in `Zeroizing<String>`, redacted in `Debug` output, and scrubbed from all tool outputs and error strings before being written to `stdout`.

---

## Configuration & Flags

Prefer environment variables for credentials rather than CLI flags so secrets do not appear in process listings.

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--url <URL>` | `HEKATEKEY_URL` | *(required)* | Hekatekey server base URL (`https://...` or loopback `http://...`). |
| `--token <TOKEN>` | `HEKATEKEY_TOKEN` | — | Static Bearer token (`wsk_...` API key or admin JWT). Mutually exclusive with `client_credentials`. |
| `--client-id <ID>` | `HEKATEKEY_CLIENT_ID` | — | OAuth 2.0 `client_credentials` client ID. |
| `--client-secret <SECRET>` | `HEKATEKEY_CLIENT_SECRET` | — | OAuth 2.0 `client_credentials` client secret. |
| `--auth-realm <REALM>` | `HEKATEKEY_AUTH_REALM` | `master` | Realm hosting the OAuth 2.0 token endpoint for `client_credentials`. |
| `--read-only` | `HEKATEKEY_MCP_READ_ONLY` | `false` | Hide and block all mutating, destructive, and secret-retrieval (`hekatekey_get_client_secret`) tools. |
| `--allow-insecure-http` | `HEKATEKEY_MCP_ALLOW_INSECURE_HTTP` | `false` | Allow plain `http://` to non-loopback hosts (development only). |
| `--timeout-secs <SECS>` | `HEKATEKEY_MCP_TIMEOUT_SECS` | `30` | HTTP request timeout in seconds (`1..=300`). |

---

## Connecting MCP Clients

### Desktop MCP Client (`mcp_config.json`)

```json
{
  "mcpServers": {
    "hekatekey": {
      "command": "hekatekey",
      "args": ["mcp", "--read-only"],
      "env": {
        "HEKATEKEY_URL": "https://auth.example.com",
        "HEKATEKEY_CLIENT_ID": "mcp-admin",
        "HEKATEKEY_CLIENT_SECRET": "replace-with-client-secret",
        "HEKATEKEY_AUTH_REALM": "master"
      }
    }
  }
}
```

### IDE MCP Client (`mcp.json`)

```json
{
  "mcpServers": {
    "hekatekey": {
      "command": "hekatekey",
      "args": ["mcp"],
      "env": {
        "HEKATEKEY_URL": "https://auth.example.com",
        "HEKATEKEY_TOKEN": "wsk_replace_with_api_key"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "hekatekey": {
      "type": "stdio",
      "command": "hekatekey",
      "args": ["mcp", "--read-only"],
      "env": {
        "HEKATEKEY_URL": "https://auth.example.com",
        "HEKATEKEY_CLIENT_ID": "mcp-auditor",
        "HEKATEKEY_CLIENT_SECRET": "${input:hekatekeyClientSecret}",
        "HEKATEKEY_AUTH_REALM": "master"
      }
    }
  },
  "inputs": [
    {
      "id": "hekatekeyClientSecret",
      "type": "promptString",
      "description": "Hekatekey OAuth2 client secret",
      "password": true
    }
  ]
}
```

### Generic MCP stdio Clients

Any MCP-compliant host can spawn `hekatekey mcp` directly with `HEKATEKEY_URL` and either `HEKATEKEY_TOKEN` or `HEKATEKEY_CLIENT_ID` + `HEKATEKEY_CLIENT_SECRET` set in its environment. Add `--read-only` for audit, inspection, and incident-response workflows.

> **Security & Credential Notes:**
> - `hekatekey_list_clients` and `hekatekey_get_client` redact embedded client secrets by default, `hekatekey_get_client_secret` is blocked in `--read-only` mode, and `hekatekey_partial_export` masks secrets on the server side.
> - Deployment-level endpoints (`/admin/settings` used by `hekatekey_get_global_settings` / `hekatekey_update_pqc_settings`, and `/admin/seal` probed by `hekatekey_health`) require a **platform operator token** (a user in `hekatekey_platform_admins`), not a realm `client_credentials` token or organization-scoped `wsk_` API key.
> - AI agent lifecycle tools (`hekatekey_list_agents`, `hekatekey_register_agent`, `hekatekey_disable_agent`) and `hekatekey_test_smtp_connection` require a **signed-in user/admin OAuth access token** (`CurrentUser`; organization `wsk_` API keys are rejected with `403`, and `testSMTPConnection` requires an admin user with an email address).
> - Always bind the MCP server to a least-privilege identity.

---

## Tool Catalog (73 Tools, `v0.9.1+`)

### 1. Health, Discovery, PQC & Global Settings

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_health` | `read-only` | Check `/healthz`, `/readyz`, and `/admin/seal` status. |
| `hekatekey_server_info` | `read-only` | Retrieve Keycloak-compatible server info (`GET /admin/serverinfo`). |
| `hekatekey_whoami` | `read-only` | Return the authenticated administrator's console identity, `realm_access`, and `createRealm` permission (`GET /admin/{realm}/console/whoami`). |
| `hekatekey_oidc_discovery` | `read-only` | Fetch `/.well-known/openid-configuration` for a realm or root issuer. |
| `hekatekey_check_discovery` | `read-only` | Audit OIDC Discovery, OAuth 2.0 Authorization Server Metadata, or RFC 9728 Protected Resource Metadata on the configured server, summarizing PQC (`ML-DSA-65`/`ML-DSA-87`), DPoP, PAR, and CIBA support (`protected-resource` targets an OAuth Resource Server such as a `hekatekey-resource` service, not the Authorization Server itself). |
| `hekatekey_realm_keys` | `read-only` | List active and passive signing keys (`ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256`, `PS256`) for a realm. |
| `hekatekey_get_global_settings` | `read-only` | Read deployment-wide settings (`GET /admin/settings`, platform operator token required). |
| `hekatekey_update_pqc_settings` | `destructive` | Update `tokens.pqcOnly`, `tokens.signingAlgorithm`, and `tokens.responseSigningAlgorithm` via read-modify-write on `/admin/settings` (platform operator token required). |

### 2. Offline PQC / OAuth Inspection & AI Agent Lifecycle

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_inspect_token` | `read-only` | Offline decode and security audit of a JWT access token or DPoP proof (`sub`, nested RFC 8693 `act` chain, DPoP/mTLS `cnf`, `ML-DSA-65`/`ML-DSA-87` status, scopes, expiration, and least-privilege warnings). |
| `hekatekey_compute_jwk_thumbprint` | `read-only` | Offline RFC 7638 SHA-256 JWK thumbprint (`kid`) for public `EC`, `RSA`, `OKP`, and post-quantum `AKP` JWKs; rejects all private key members. |
| `hekatekey_list_agents` | `read-only` | List sponsor-bound AI agent principals in the current organization (`GET /organizations/current/agents`; requires signed-in user/admin OAuth token, not `wsk_` API key). |
| `hekatekey_register_agent` | `mutating` | Register a sponsor-bound AI agent with public keys only (`private_key_jwt` + DPoP), allowed scopes, and allowed RFC 8707 resources (`POST /organizations/current/agents`; requires signed-in user/admin OAuth token). |
| `hekatekey_disable_agent` | `destructive` | Trigger the irreversible one-way AI agent kill switch (`POST /organizations/current/agents/{agentId}/disable`) with CAEP/RISC SSF emission (requires signed-in user/admin OAuth token). |

### 3. Realms

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_realms` | `read-only` | List realms accessible to the authenticated administrator. |
| `hekatekey_get_realm` | `read-only` | Get full configuration of a realm. |
| `hekatekey_create_realm` | `mutating` | Create a new realm. |
| `hekatekey_update_realm` | `destructive` | Update realm configuration. |
| `hekatekey_delete_realm` | `destructive` | Permanently delete a realm. |
| `hekatekey_partial_export` | `read-only` | Export realm configuration (optionally with clients, groups, and roles). |
| `hekatekey_partial_import` | `destructive` | Import roles, groups, clients, users, or identity providers into an existing realm (`FAIL`, `SKIP`, or `OVERWRITE`). |
| `hekatekey_test_smtp_connection` | `mutating` | Test an SMTP configuration by sending a probe email to the signed-in admin (passwords are scrubbed and never echoed; requires signed-in user/admin OAuth token with email). |

### 4. Users, Sessions & Brute-Force Protection

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_users` | `read-only` | Search and paginate users in a realm. |
| `hekatekey_get_user` | `read-only` | Fetch a single user by UUID. |
| `hekatekey_create_user` | `mutating` | Create a user in a realm. |
| `hekatekey_update_user` | `destructive` | Update a user (`enabled: true` also clears temporary brute-force lockouts). |
| `hekatekey_delete_user` | `destructive` | Permanently delete a user. |
| `hekatekey_reset_user_password` | `destructive` | Set or reset a user's password (permanent or temporary). |
| `hekatekey_send_execute_actions_email` | `mutating` | Send an execute-actions email (`UPDATE_PASSWORD`, `VERIFY_EMAIL`, etc.) with optional `lifespan`, `clientId`, and `redirectUri`. |
| `hekatekey_list_user_credentials` | `read-only` | List a user's credential metadata (password, TOTP, passkeys, recovery codes — never secrets or hashes). |
| `hekatekey_delete_user_credential` | `destructive` | Permanently remove a single credential from a user by credential UUID. |
| `hekatekey_list_user_sessions` | `read-only` | List active sessions for a user. |
| `hekatekey_logout_user` | `destructive` | Revoke all active sessions for a user. |
| `hekatekey_brute_force_status` | `read-only` | Inspect brute-force failure counts and lockout status for a user. |
| `hekatekey_clear_brute_force` | `mutating` | Clear brute-force lockout state for one user or an entire realm. |

### 5. Clients & Client Scopes

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_clients` | `read-only` | List OAuth2/OIDC and SAML clients in a realm (client secrets redacted). |
| `hekatekey_get_client` | `read-only` | Get client configuration by internal UUID (client secrets redacted). |
| `hekatekey_create_client` | `mutating` | Create an OAuth2/OIDC or SAML client. |
| `hekatekey_update_client` | `destructive` | Update an existing client. |
| `hekatekey_delete_client` | `destructive` | Permanently delete a client. |
| `hekatekey_get_client_secret` | `sensitive` | Read the current secret of a confidential client (blocked in `--read-only` mode). |
| `hekatekey_rotate_client_secret` | `destructive` | Rotate a confidential client's secret (`POST .../client-secret`) or drop a rotated grace secret immediately (`DELETE .../client-secret/rotated`). |
| `hekatekey_list_client_scopes` | `read-only` | List client scopes defined in a realm. |
| `hekatekey_create_client_scope` | `mutating` | Create an OIDC, SAML, or dynamic/parameterized client scope in a realm. |
| `hekatekey_delete_client_scope` | `destructive` | Permanently delete a client scope from a realm. |

### 6. Roles & Groups

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_realm_roles` | `read-only` | List realm-level roles. |
| `hekatekey_create_realm_role` | `mutating` | Create a realm-level role. |
| `hekatekey_delete_realm_role` | `destructive` | Permanently delete a realm-level role by name. |
| `hekatekey_assign_user_realm_roles` | `destructive` | Assign realm roles to a user (resolves role UUIDs by name and rejects mismatched IDs). |
| `hekatekey_remove_user_realm_roles` | `destructive` | Remove realm roles from a user (resolves role UUIDs by name and rejects mismatched IDs). |
| `hekatekey_list_groups` | `read-only` | List groups in a realm. |
| `hekatekey_create_group` | `mutating` | Create a top-level group in a realm. |
| `hekatekey_delete_group` | `destructive` | Permanently delete a group from a realm. |
| `hekatekey_add_user_to_group` | `mutating` | Add a user to a group. |
| `hekatekey_remove_user_from_group` | `destructive` | Remove a user from a group. |
| `hekatekey_list_default_groups` | `read-only` | List default groups automatically assigned to new users in a realm. |
| `hekatekey_add_default_group` | `mutating` | Add a group to a realm's default groups. |
| `hekatekey_remove_default_group` | `destructive` | Remove a group from a realm's default groups. |

### 7. Organizations & Federation (OIDC / SAML / Social)

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_organizations` | `read-only` | List Organizations in a realm. |
| `hekatekey_create_organization` | `mutating` | Create an Organization with optional verified email domains. |
| `hekatekey_list_identity_providers` | `read-only` | List configured external OIDC, SAML, and social identity providers. |
| `hekatekey_create_identity_provider` | `mutating` | Create an OIDC, SAML, or social identity provider preset. |
| `hekatekey_update_identity_provider` | `destructive` | Update an existing OIDC, SAML, or social identity provider (client secrets are scrubbed from errors and outputs). |
| `hekatekey_delete_identity_provider` | `destructive` | Permanently delete an OIDC or SAML identity provider and its mappers. |
| `hekatekey_list_idp_mappers` | `read-only` | List attribute/claim/role mappers attached to an identity provider. |
| `hekatekey_create_idp_mapper` | `mutating` | Create an attribute, claim, or role mapper on an identity provider. |
| `hekatekey_delete_idp_mapper` | `destructive` | Permanently delete an identity provider mapper by UUID. |

### 8. Authentication Flows & UMA 2.0 Authorization Services

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_auth_flows` | `read-only` | List top-level authentication flows in a realm. |
| `hekatekey_copy_auth_flow` | `mutating` | Clone an existing authentication flow under a new alias. |
| `hekatekey_list_flow_executions` | `read-only` | List executions and subflows in an authentication flow. |
| `hekatekey_list_uma_resources` | `read-only` | List UMA 2.0 protected resources of a resource-server client. |
| `hekatekey_list_uma_policies` | `read-only` | List UMA 2.0 authorization policies of a resource-server client. |

### 9. Audit & Events

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_events` | `read-only` | Query user login and token audit events in a realm. |
| `hekatekey_list_admin_events` | `read-only` | Query administrative audit events in a realm. |

---

## MCP Resources & Prompts

- **Resource `hekatekey://docs/agent-auth-quickstart`**: Markdown reference covering sponsor-bound AI agent registration, RFC 8693 monotonic delegation, RFC 9728 verification, CIBA/RAR approvals, kill switch, and post-quantum defaults.
- **Prompt `audit_agent_token`**: Guided security audit prompt invoking `hekatekey_inspect_token` to evaluate delegation chains, sender constraints, PQC algorithms, and least-privilege scopes.
