# Keycloak storage-backend parity

Scope: the storage adapters behind the same server-side Keycloak use cases.
This matrix is independent of web, Desktop and mobile UI coverage. It does not
add rows to the Core feature total.

| Backend | KeycloakStore | Authorization Services | Realm importer | Current evidence and next gap |
|---|---|---|---|---|
| Postgres | implemented | implemented | implemented | Reference adapter; shared storage contracts and server E2E suites |
| MongoDB | implemented | implemented | implemented | Import, scopes, mappers, roles, tokens and complete online/offline session contracts validated locally and in CI |
| Google Cloud Firestore Native (`hekatekey-firestore`) | implemented | implemented | implemented | All 63 storage traits implemented with pure `rustls` (no OpenSSL/native-tls), schema v25 native `ttl` timestamps, single-field `StructuredQuery` pushdown, bounded `<= 350`-write chunked bulk mutations, and atomic import unique-claim grouping; live-verified on GCP Cloud Run + Firestore Native |
| Firestore MongoDB compatibility (`hekatekey-mongodb`) | same MongoDB adapter | same MongoDB adapter | same MongoDB adapter | All 20 storage-contract macros validated via `tests/firestore_contract.rs` (`docs/testing.md`) |
| DynamoDB (`hekatekey-dynamodb`) | implemented | implemented | implemented | Complete `KeycloakStore` (accounts, scopes, subjects, defaults, builtins, sessions, realms, port), Authorization Services, and realm importer; live-verified on AWS Lambda Web Functions + DynamoDB |

## Completion gate

A backend is Keycloak-compatible only when the same shared contracts pass on
it and the server E2E suites exercise its real transaction, uniqueness,
revocation, import and query behavior. Local emulators are useful for fast
iteration. Managed cloud services (Firestore and DynamoDB) are validated
against their real services as well.

The ports are defined by `hekatekey-identity`; adapters live in
`hekatekey-postgres`, `hekatekey-mongodb`, `hekatekey-firestore`, and
`hekatekey-dynamodb`. Firestore Native uses `hekatekey-firestore` directly over
gRPC (`firestore://<project_id>/<database_id>`), while Firestore Enterprise
MongoDB compatibility uses the common-subset MongoDB adapter described in
[docs/mongodb-design.md](../mongodb-design.md).
