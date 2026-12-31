# Official Java `keycloak-admin-client` Interop Suite

Exercises the official Maven Central artifact `org.keycloak:keycloak-admin-client:26.0.13`
(RESTEasy + Jackson) against HekateKey, verifying real-world Java/Spring/Quarkus
backend workflows, `Location` header parsing (`CreatedResponseUtil.getCreatedId`),
and strict Jackson deserialization (`DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES=true`).

## Coverage (32 checks)

- **Authentication**: `KeycloakBuilder` password grant on `master`/`admin-cli`,
  plus `OAuth2Constants.CLIENT_CREDENTIALS` on a non-`master` realm (verified
  denied `403` before `realm-management`/`realm-admin` is granted, and allowed
  after).
- **Server Info & Realms**: `serverInfo().getInfo()`, `realms().findAll()`, `create`,
  `toRepresentation`, `update`, `keys().getKeyMetadata()`, `getEvents()`, `getAdminEvents()`.
- **Clients & Mappers**: `clients().create`, `findByClientId`, `get`, `getSecret`,
  client roles CRUD, `getServiceAccountUser`, `getProtocolMappers().createMapper/getMappers`.
- **Client Scopes, Realm Roles & Groups**: CRUD, `group(id).members()`.
- **Users & Brute Force**: `create`, `search`, `count`, `get`, `update` (including
  `attributes.department` persistence), `resetPassword`, `credentials`,
  `roles().realmLevel()` (`add`/`listAll`/`remove`), `joinGroup`/`groups`/`leaveGroup`,
  `attackDetection().bruteForceUserStatus`, `getUserSessions`, `logout`, `remove`.
- **Identity Providers, Organizations & Auth Flows**: OIDC IdP CRUD, Organizations CRUD,
  `flows().getFlows()`, `flows().getExecutions("browser")`.
- **Strict Jackson Verification**: Deserializes raw Admin API JSON payloads for 9 core
  representations (`ServerInfoRepresentation`, `RealmRepresentation`, `KeysMetadataRepresentation`,
  `ClientRepresentation`, `UserRepresentation`, `GroupRepresentation`, `RoleRepresentation`,
  `IdentityProviderRepresentation`, `OrganizationRepresentation`) with
  `DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES=true` and
  `DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES=true`. Set `STRICT_FLOWS=1` to
  also enforce strict Jackson on `/authentication/flows` and `/authentication/flows/browser/executions`.

## Run

Requires Java 21+ and Gradle (Maven Central access on first run).

Against an ephemeral local HekateKey instance (PostgreSQL or DynamoDB Local):

```bash
python3 interop/keycloak-admin/java-admin-client/run.py \
  --database-url 'postgres://postgres:postgres@127.0.0.1:5432/postgres' \
  --binary target/debug/hekatekey
```

Against an already-running server:

```bash
python3 interop/keycloak-admin/java-admin-client/run.py \
  --base-url http://127.0.0.1:8080 \
  --username ops@example.com \
  --password '<password>'
```
