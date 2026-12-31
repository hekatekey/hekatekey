# Keycloak Authorization Services & UMA 2.0 Interop Suite

Exercises Keycloak's UMA 2.0 and Authorization Services surface against a live
HekateKey server using the official `keycloak-connect` Express middleware and
direct UMA 2.0 Protection API / `uma-ticket` token-endpoint checks with
cryptographic RS256 JWKS verification.

## Coverage (17 checks in `authz_clients_check.mjs`)

1. **Setup & Teardown (6 checks)**:
   - Admin login (`master`/`admin-cli`), RS256 realm creation, confidential
     resource-server client (`authorizationServicesEnabled=true`,
     `serviceAccountsEnabled=true`), user creation + role mapping + user token,
     resource/scope/role-policy/scope-permission setup, and clean realm deletion.
2. **`keycloak-js/authz` & real `keycloak-connect` Express `enforcer()` (7 checks)**:
   - `GET /realms/{realm}/.well-known/uma2-configuration` discovery metadata.
   - Real npm `keycloak-connect@26.1.1` Express server protecting routes with:
     - `kc.enforcer("Album:view", { response_mode: "token" })` -> `200`.
     - `kc.enforcer("Album:view", { response_mode: "permissions" })` -> `200`,
       verifying `req.permissions` populated by `keycloak-connect` contains
       `Album`/`view`.
     - `kc.enforcer("Album:delete")` -> `403`.
   - Entitlement request (`urn:ietf:params:oauth:grant-type:uma-ticket` +
     `audience` + `subject_token`) returning an RPT whose RS256 signature is
     cryptographically verified against `/.well-known/jwks.json`.
   - Permission ticket exchange (`uma-ticket` + `ticket`) with RS256 JWKS
     verification and one-time replay rejection (`400 invalid_grant`).
   - `response_mode=decision` (`{"result": true}` on allow, `403 access_denied`
     on deny) and `response_mode=permissions`.
   - Post-quantum `ML-DSA-65` RPT issuance on a default PQC realm.
3. **UMA 2.0 Protection API & Token Endpoint wire checks (4 checks)**:
   - PAT (`client_credentials`) carrying the `uma_protection` client role.
   - Protection API resource CRUD + query filters (`_id`, `name`, `uri`,
     `matchingUri`, `exactName`, `deep=true`).
   - Permission ticket issuance (`POST /authz/protection/permission`) -> RPT
     exchange with RS256 JWKS verification.
   - Negative error contracts: `invalid_resource`, `invalid_scope`, and `403`
     on resource writes when `allowRemoteResourceManagement=false` (while reads
     remain `200`).

## Run

Against a local HekateKey binary (PostgreSQL or DynamoDB Local):

```bash
python3 interop/keycloak-authz/run.py \
  --database-url 'postgres://postgres:postgres@127.0.0.1:5432/postgres' \
  --binary target/debug/hekatekey
```

Also run the official Keycloak 26.8.4 `kcadm.sh` CLI suite (`42/42` checks)
against the same ephemeral server:

```bash
python3 interop/keycloak-authz/run.py \
  --database-url 'postgres://postgres:postgres@127.0.0.1:5432/postgres' \
  --binary target/debug/hekatekey \
  --also-kcadm
```

Dependencies from `package.json` (`express`, `express-session`,
`keycloak-connect`, `keycloak-js`) are installed in a temporary scratch
directory by `run.py` so the repository working tree stays clean.

To run the official Java `org.keycloak:keycloak-authz-client:26.0.13` and
`org.keycloak:keycloak-policy-enforcer:26.0.13` suite (see
`java-authz-client/README.md`):

```bash
python3 interop/keycloak-authz/java-authz-client/run.py \
  --database-url 'postgres://postgres:postgres@127.0.0.1:5432/postgres' \
  --binary target/debug/hekatekey
```

## Results against HekateKey

| Suite | Result |
|---|---|
| `authz_clients_check.mjs` (`keycloak-connect@26.1.1` + UMA 2.0 Protection API + RS256 JWKS + `ML-DSA-65` RPT) | **17/17 passed** |
| Official Java `org.keycloak:keycloak-authz-client:26.0.13` + `org.keycloak:keycloak-policy-enforcer:26.0.13` (`java-authz-client/run.py`) | **9/9 passed** |
| Official Keycloak 26.8.4 `kcadm.sh` (`interop/keycloak-admin/kcadm_check.sh`) | **42/42 passed** |
