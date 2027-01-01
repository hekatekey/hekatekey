# Hekatekey MCP Server (`hekatekey mcp`)

Hekatekey ships an official **Model Context Protocol (MCP)** server built directly into the `hekatekey` binary (`hekatekey mcp`) and library crate (`hekatekey-mcp`). It speaks line-delimited **JSON-RPC 2.0 over `stdio`** (MCP `2025-03-26` and `2024-11-05`) and exposes **47 administrative, identity, post-quantum cryptography (PQC), federation, authentication flow, UMA 2.0, and audit tools** to MCP-compatible clients.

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
- **Strict Path-Segment Validation:** Every identifier interpolated into a URL path (`realm`, `userId`, `clientUuid`, `alias`, `flowAlias`, `groupId`, `role_name`) is validated against path traversal (`..`, `.`), separators (`/`, `\`), query/fragment delimiters (`?`, `#`), raw `%` double-encoding attempts, NUL bytes, and ASCII control characters before RFC 3986 percent-encoding.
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
> - Deployment-level endpoints (`/admin/settings` used by `hekatekey_get_global_settings` / `hekatekey_update_pqc_settings`, and `/admin/seal` probed by `hekatekey_health`) require a **platform operator token** (a user in `hekatekey_platform_admins`), not a realm `client_credentials` token or organization-scoped `wsk_` API key. Always bind the MCP server to a least-privilege identity.

---

## Tool Catalog (47 Tools)

### 1. Health, Discovery, PQC & Global Settings

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_health` | `read-only` | Check `/healthz`, `/readyz`, and `/admin/seal` status. |
| `hekatekey_server_info` | `read-only` | Retrieve Keycloak-compatible server info (`GET /admin/serverinfo`). |
| `hekatekey_oidc_discovery` | `read-only` | Fetch `/.well-known/openid-configuration` for a realm or root issuer. |
| `hekatekey_realm_keys` | `read-only` | List active and passive signing keys (`ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256`, `PS256`) for a realm. |
| `hekatekey_get_global_settings` | `read-only` | Read deployment-wide settings (`GET /admin/settings`, platform operator token required). |
| `hekatekey_update_pqc_settings` | `destructive` | Update `tokens.pqcOnly`, `tokens.signingAlgorithm`, and `tokens.responseSigningAlgorithm` via read-modify-write on `/admin/settings` (platform operator token required). |

### 2. Realms

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_realms` | `read-only` | List realms accessible to the authenticated administrator. |
| `hekatekey_get_realm` | `read-only` | Get full configuration of a realm. |
| `hekatekey_create_realm` | `mutating` | Create a new realm. |
| `hekatekey_update_realm` | `destructive` | Update realm configuration. |
| `hekatekey_delete_realm` | `destructive` | Permanently delete a realm. |
| `hekatekey_partial_export` | `read-only` | Export realm configuration (optionally with clients, groups, and roles). |

### 3. Users, Sessions & Brute-Force Protection

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_users` | `read-only` | Search and paginate users in a realm. |
| `hekatekey_get_user` | `read-only` | Fetch a single user by UUID. |
| `hekatekey_create_user` | `mutating` | Create a user in a realm. |
| `hekatekey_update_user` | `destructive` | Update a user (`enabled: true` also clears temporary brute-force lockouts). |
| `hekatekey_delete_user` | `destructive` | Permanently delete a user. |
| `hekatekey_reset_user_password` | `destructive` | Set or reset a user's password (permanent or temporary). |
| `hekatekey_list_user_sessions` | `read-only` | List active sessions for a user. |
| `hekatekey_logout_user` | `destructive` | Revoke all active sessions for a user. |
| `hekatekey_brute_force_status` | `read-only` | Inspect brute-force failure counts and lockout status for a user. |
| `hekatekey_clear_brute_force` | `mutating` | Clear brute-force lockout state for one user or an entire realm. |

### 4. Clients & Client Scopes

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_clients` | `read-only` | List OAuth2/OIDC and SAML clients in a realm (client secrets redacted). |
| `hekatekey_get_client` | `read-only` | Get client configuration by internal UUID (client secrets redacted). |
| `hekatekey_create_client` | `mutating` | Create an OAuth2/OIDC or SAML client. |
| `hekatekey_update_client` | `destructive` | Update an existing client. |
| `hekatekey_delete_client` | `destructive` | Permanently delete a client. |
| `hekatekey_get_client_secret` | `sensitive` | Read the current secret of a confidential client (blocked in `--read-only` mode). |
| `hekatekey_list_client_scopes` | `read-only` | List client scopes defined in a realm. |

### 5. Roles & Groups

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_realm_roles` | `read-only` | List realm-level roles. |
| `hekatekey_create_realm_role` | `mutating` | Create a realm-level role. |
| `hekatekey_assign_user_realm_roles` | `destructive` | Assign realm roles to a user (resolves role UUIDs by name and rejects mismatched IDs). |
| `hekatekey_list_groups` | `read-only` | List groups in a realm. |
| `hekatekey_create_group` | `mutating` | Create a top-level group in a realm. |
| `hekatekey_add_user_to_group` | `mutating` | Add a user to a group. |

### 6. Organizations & Federation (OIDC / SAML / Social)

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_organizations` | `read-only` | List Organizations in a realm. |
| `hekatekey_create_organization` | `mutating` | Create an Organization with optional verified email domains. |
| `hekatekey_list_identity_providers` | `read-only` | List configured external OIDC, SAML, and social identity providers. |
| `hekatekey_create_identity_provider` | `mutating` | Create an OIDC, SAML, or social identity provider preset. |
| `hekatekey_list_idp_mappers` | `read-only` | List attribute/claim/role mappers attached to an identity provider. |

### 7. Authentication Flows & UMA 2.0 Authorization Services

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_auth_flows` | `read-only` | List top-level authentication flows in a realm. |
| `hekatekey_copy_auth_flow` | `mutating` | Clone an existing authentication flow under a new alias. |
| `hekatekey_list_flow_executions` | `read-only` | List executions and subflows in an authentication flow. |
| `hekatekey_list_uma_resources` | `read-only` | List UMA 2.0 protected resources of a resource-server client. |
| `hekatekey_list_uma_policies` | `read-only` | List UMA 2.0 authorization policies of a resource-server client. |

### 8. Audit & Events

| Tool | Mode | Description |
| --- | --- | --- |
| `hekatekey_list_events` | `read-only` | Query user login and token audit events in a realm. |
| `hekatekey_list_admin_events` | `read-only` | Query administrative audit events in a realm. |
