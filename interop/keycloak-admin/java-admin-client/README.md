# Official Java `keycloak-admin-client` Interop Suite

Exercises the official Maven Central artifact `org.keycloak:keycloak-admin-client:26.0.13`
(RESTEasy + Jackson) against HekateKey, verifying real-world Java/Spring/Quarkus
backend workflows, `Location` header parsing (`CreatedResponseUtil.getCreatedId`),
and strict Jackson deserialization (`DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES=true`).

## Coverage (91 checks)

- **Authentication & Authorization**: `KeycloakBuilder` password grant on `master`/`admin-cli`,
  plus `OAuth2Constants.CLIENT_CREDENTIALS` on a non-`master` realm (verified
  denied `403` before `realm-management`/`realm-admin` is granted, allowed
  after, and isolated on `whoAmI` so own realm returns `200` and `master` returns `403`).
- **Server Info, WhoAmI & Realms**: `serverInfo().getInfo()`, `/admin/{realm}/console/whoami`
  (`401` unauthenticated + operator `realm_access`), `realms().findAll()`, `create`,
  duplicate `409`, `toRepresentation`, `update` (`displayName`, `passwordPolicy`,
  `registrationAllowed`), `keys().getKeyMetadata()`, events config, all four cache-clear
  endpoints (`clearRealmCache`, `clearUserCache`, `clearKeysCache`, `clear-crl-cache`),
  realm names with spaces (`%20` issuer & admin URL), `logoutAll`, `pushRevocation`,
  whole-realm import, `getEvents()`, `getAdminEvents()`.
- **Client Scopes, Realm Roles & Groups**: Built-in/custom OIDC scopes, SAML scopes +
  SAML protocol mappers, dynamic/parameterized scopes, realm default-default and
  default-optional scopes, scope mappings, realm roles + composites + `default-roles-{realm}`,
  nested groups + attributes + group role mappings + `group(id).members()`.
- **Clients, Mappers, SAML & UMA**: All six built-in stock clients (`account` roles, `400`
  delete refusal, `409` duplicate/rename refusal), confidential OIDC clients (`webOrigins`,
  `consentRequired`, default/optional scopes, secret rotation, client roles, service accounts,
  protocol mappers), URL `clientId` creation and atomic rename, SAML clients + signing
  certificate generation, `client-x509` policy validation, and Authorization Services (UMA)
  resource CRUD.
- **Users, Profile Validators & Brute Force**: `userProfile().getConfiguration()`/`update()`/`getMetadata()`
  with validators (`400` invalid / `204` valid), `create`, `search`, `searchByAttributes(q)`,
  `count`, `get`, `update`, `resetPassword` (policy rejection `400` + compliant + temporary
  `UPDATE_PASSWORD`), `credentials`, realm & client role mappings, group membership,
  `getUserSessions`, `getConsents`, `impersonate`, federated identity links, and
  `attackDetection` (`bruteForceUserStatus`, clear user, clear all).
- **Identity Providers, Organizations, Auth Flows, Components & PartialImport**:
  OIDC IdP + mappers CRUD, SAML IdP CRUD, Organizations CRUD + members + IdP link/unlink,
  `flows()` (`browser`, `clients` with `client-x509`, copy/bind `resetCredentialsFlow`,
  X.509 execution + authenticator config CRUD, required actions, invalid `browserFlow` `400`),
  LDAP `UserStorageProvider` component CRUD, and `partialImport` (`SKIP`/`FAIL`/`OVERWRITE`).
- **Strict Jackson Verification (15 representations)**: Deserializes raw Admin API JSON payloads
  for 13 core representations (`ServerInfoRepresentation`, `RealmRepresentation`,
  `KeysMetadataRepresentation`, `RealmEventsConfigRepresentation`, `ClientRepresentation`,
  `ClientScopeRepresentation`, `UserRepresentation`, `UPConfig`, `GroupRepresentation`,
  `RoleRepresentation`, `IdentityProviderRepresentation`, `OrganizationRepresentation`,
  `ComponentRepresentation`) plus 2 authentication flow representations when `STRICT_FLOWS=1`
  (`AuthenticationFlowRepresentation[]`, `AuthenticationExecutionInfoRepresentation[]`) with
  `DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES=true` and
  `DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES=true`.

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
