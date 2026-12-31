# Keycloak Authorization Services & UMA 2.0 Client Interop

This suite exercises HekateKey's Keycloak-compatible UMA 2.0 and Authorization Services endpoints (`/.well-known/uma2-configuration`, Protection API `/authz/protection/*`, and the `urn:ietf:params:oauth:grant-type:uma-ticket` token grant) through the three official client integration patterns:

| Suite | Target Pattern | What It Verifies |
| --- | --- | --- |
| **L64** (`L64-keycloak-js-and-connect`) | `keycloak-js` / `authz` & official `keycloak-connect` (`enforcer()`) | UMA 2.0 discovery (`/.well-known/uma2-configuration`), a live Express server protected by `keycloak-connect` `kc.enforcer("Album:view", { response_mode: "token" })` (200), `{ response_mode: "permissions" }` (200), and `kc.enforcer("Album:delete")` (403); entitlement RPT (`authorization.permissions[]`), permission ticket exchange + one-time replay rejection (`400 invalid_grant`), `response_mode=decision` (`{"result":true}` / `403 access_denied`), `response_mode=permissions`, and post-quantum `ML-DSA-65` RPT issuance |
| **L65** (`L65-java-authz-client`) | `org.keycloak.authorization.client.AuthzClient` wire protocol | `AuthzClient.create()` discovery, `obtainAccessToken()` PAT carrying the `uma_protection` client role, `protection().resource()` full CRUD + filters (`_id`, `name`, `uri`, `matchingUri`, `exactName`, `deep=true`), `protection().permission().create()` signed ticket -> `authorization(token).authorize(ticket)` -> RPT, and error contracts (`invalid_resource`, `invalid_scope`, `allowRemoteResourceManagement: false`) |
| **L66** (`L66-policy-enforcer`) | Policy Enforcer (`PolicyEnforcerConfig`) | Eager and `lazy-load-paths` resource resolution via the Protection API, `http-method-as-scope` (`GET`, `POST`, `DELETE`), UMA ticket challenge (`401` + `WWW-Authenticate: UMA realm="...", as_uri="...", ticket="..."`) -> client ticket exchange -> RPT retry (`GET` 200, `DELETE` 403), and `enforcement-mode` (`ENFORCING`, `PERMISSIVE`, `DISABLED`) |

## Run

Build `hekatekey` and run `run.py` against a local PostgreSQL or DynamoDB Local instance:

```sh
cargo build -p hekatekey

# Against PostgreSQL
interop/keycloak-authz/run.py \
  --database-url postgres://postgres:postgres@127.0.0.1:5432/postgres

# Against DynamoDB Local (also optionally running official kcadm.sh)
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1
interop/keycloak-authz/run.py \
  --database-url 'dynamodb://kca_seed?region=us-east-1&endpoint_url=http%3A%2F%2F127.0.0.1%3A58000' \
  --also-kcadm
```

`run.py` creates a scratch database or table (`kca_*`), installs the npm packages (`express`, `express-session`, `keycloak-connect`, `keycloak-js`) into a temporary directory so the repository stays clean, boots a local `hekatekey` server, runs `authz_clients_check.mjs`, and tears down the server and scratch storage on exit.

You can also run `authz_clients_check.mjs` directly against any already-running HekateKey instance (after `npm install` in a scratch directory):

```sh
node authz_clients_check.mjs http://127.0.0.1:8080 ops@example.com 'operator-pass' authz-test report.json
```

## Notes

- `keycloak-connect` verifies JWT signatures using Node's classical crypto algorithms (`RS256` / `ES256` / `PS256`), so the `keycloak-connect` realm sets `defaultSignatureAlgorithm: "RS256"`, while a separate check verifies post-quantum `ML-DSA-65` RPT issuance on a default realm.
- HekateKey's `uma-ticket` grant authenticates the confidential resource server (`client_id` / `client_secret`) matching `audience` and evaluates permissions for `subject_token`.
- Protection API `matchingUri` matches registered resource URIs case-insensitively.

## Verified Results

- `authz_clients_check.mjs`: **19/19 passed** (`setup` 5/5, `L64-keycloak-js-and-connect` 7/7, `L65-java-authz-client` 4/4, `L66-policy-enforcer` 2/2, `teardown` 1/1).
- `interop/keycloak-admin/kcadm_check.sh` (official Keycloak 26.8.4 `/opt/keycloak/bin/kcadm.sh`): **38/38 passed**.
