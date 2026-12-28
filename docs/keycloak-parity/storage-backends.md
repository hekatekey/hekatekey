# Keycloak storage-backend parity

Scope: the storage adapters behind the same server-side Keycloak use cases.
This matrix is independent of web, Desktop and mobile UI coverage. It does not
add rows to the Core feature total.

| Backend | KeycloakStore | Authorization Services | Realm importer | Current evidence and next gap |
|---|---|---|---|---|
| Postgres | implemented | implemented | implemented | Reference adapter; shared storage contracts and server E2E suites |
| MongoDB | implemented | implemented | implemented | Import, scopes, mappers, roles and token contracts validated locally; complete online/offline session coverage lands with PR #311 |
| Firestore MongoDB compatibility | same MongoDB adapter | same MongoDB adapter | same MongoDB adapter | The foundation ran against Firestore Enterprise; run and record the complete Keycloak contract and E2E suites on the real service |
| DynamoDB | missing | missing | missing | 102 general identity contracts passed on DynamoDB Local; `keycloak` remains `None` in the test harness, and the Keycloak adapter still needs implementation |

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
