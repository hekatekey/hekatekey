# Keycloak storage-backend parity

Scope: the storage adapters behind the same server-side Keycloak use cases.
This matrix is independent of web, Desktop and mobile UI coverage. It does not
add rows to the Core feature total.

| Backend | KeycloakStore | Authorization Services | Realm importer | Current evidence and next gap |
|---|---|---|---|---|
| Postgres | implemented | implemented | implemented | Reference adapter; shared storage contracts and server E2E suites |
| MongoDB | implemented | implemented | implemented | Import, scopes, mappers, roles, tokens and complete online/offline session contracts validated locally and in CI; #311 integrated |
| Firestore MongoDB compatibility | same MongoDB adapter | same MongoDB adapter | same MongoDB adapter | All 20 storage-contract macros validated via `tests/firestore_contract.rs` (`docs/testing.md`); run and record the full server E2E suite on the real managed service |
| DynamoDB | partial | in progress | missing | Incremental `KeycloakStore` modules (`accounts`, `scopes`, `subjects`, `defaults`, `builtins`) are on `main`; sessions, realm utilities, Authorization Services, and full port wiring are in progress |

## Completion gate

A backend is Keycloak-compatible only when the same shared contracts pass on
it and the server E2E suites exercise its real transaction, uniqueness,
revocation, import and query behavior. Local emulators are useful for fast
iteration. Firestore and DynamoDB also require validation on their real managed
services before this matrix can call them complete.

The ports are defined by `hekatekey-identity`; adapters live in
`hekatekey-postgres`, `hekatekey-mongodb` and `hekatekey-dynamodb`. Firestore
uses the common-subset MongoDB adapter described in
[docs/mongodb-design.md](../mongodb-design.md).
