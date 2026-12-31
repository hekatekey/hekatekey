# Official Java `keycloak-authz-client` & `keycloak-policy-enforcer` Interop Suite

Exercises the official Maven Central libraries against a live HekateKey server:

- **`org.keycloak:keycloak-authz-client:26.0.13`** (`AuthzClient`)
- **`org.keycloak:keycloak-policy-enforcer:26.0.13`** (`PolicyEnforcer`)

## Coverage (9 checks)

- **Setup & Teardown (2 checks)**:
  - Creates an RS256 realm, confidential resource-server client
    (`authorizationServicesEnabled=true`, `serviceAccountsEnabled=true`),
    user + role + user token, resources (`Album`, `Documents`), scopes
    (`view`, `delete`, `GET`, `DELETE`), role policy, and scope permissions;
    deletes the realm in `finally`.
- **Official `AuthzClient` (4 checks)**:
  - `AuthzClient.create(Configuration)` UMA2 discovery & `obtainAccessToken()`
    PAT carrying the `uma_protection` client role.
  - `protection().resource()` full CRUD + `findById`, `findByName`, `findByUri`,
    and `findByMatchingUri`.
  - `protection().permission().create(PermissionRequest)` ->
    `authorization(userToken).authorize(ticket)` -> RS256 RPT cryptographically
    verified against `/.well-known/jwks.json`.
  - `authorization(userToken).authorize()` entitlement allow (`Album#view` ->
    verified RS256 RPT) and deny (`Album#delete` -> `AuthorizationDeniedException`).
- **Official `PolicyEnforcer` (3 checks)**:
  - `EnforcementMode.ENFORCING` + `lazyLoadPaths=true` + `httpMethodAsScope=true`
    + `UserManagedAccessConfig`: real `PolicyEnforcer` emits `401` with
    `WWW-Authenticate: UMA realm=..., as_uri=..., ticket=...` -> client exchanges
    ticket via `AuthzClient` for RS256 RPT -> retry `GET /documents/42` granted
    (`AuthorizationContext.isGranted() && hasResourcePermission("Documents")`);
    `DELETE /documents/42` challenge ticket denied (`403`); unmatched path
    `/unprotected-secret` denied (`403`).
  - `EnforcementMode.ENFORCING` (online entitlement mode, `httpMethodAsScope=true`):
    transparently grants `GET /documents/42` and denies `DELETE /documents/42` (`403`).
  - `EnforcementMode.PERMISSIVE` (eager path loading `lazyLoadPaths=false`: allows
    authenticated caller on unmatched `/public/ping`, enforces matched
    `DELETE /documents/42` -> `403`) & `EnforcementMode.DISABLED` (bypasses
    enforcement).

## Run

Requires Java 21+ and Gradle (Maven Central access on first run). Credentials
are passed to the Java process via environment variables (`HEKATEKEY_BASE_URL`,
`HEKATEKEY_ADMIN_USERNAME`, `HEKATEKEY_ADMIN_PASSWORD`, `HEKATEKEY_REALM`,
`HEKATEKEY_REPORT_PATH`).

Against an ephemeral local HekateKey instance (PostgreSQL or DynamoDB Local):

```bash
python3 interop/keycloak-authz/java-authz-client/run.py \
  --database-url 'postgres://postgres:postgres@127.0.0.1:5432/postgres' \
  --binary target/debug/hekatekey
```

Against an already-running server:

```bash
python3 interop/keycloak-authz/java-authz-client/run.py \
  --base-url http://127.0.0.1:8080 \
  --username ops@example.com \
  --password '<password>'
```
