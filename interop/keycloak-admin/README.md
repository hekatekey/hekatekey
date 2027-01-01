# Keycloak Admin REST API interop

Hekatekey serves the subset of Keycloak's Admin REST API
(`/admin/realms/...`) that the usual admin tools call. A realm is an
organization (its slug, or its id). `master` is the platform, and only
platform operators can use it. This directory runs those tools against a
Hekatekey binary, and against a real Keycloak to compare:

| Tool | Driver | What it does |
|---|---|---|
| `@keycloak/keycloak-admin-client` (npm) | `admin-client.mjs` | 118 steps: admin-cli sign-in, `whoAmI.find`, `cache` (`clearRealmCache`/`clearUserCache`/`clearKeysCache`), realm (unmapped fields kept, events config, `passwordPolicy`, `registrationAllowed`), clients and secrets, all six built-in clients and their stock roles, URL `clientId` create and atomic rename, `client-x509`, service account, realm and client roles with a composite, a group tree, users (CRUD, search, count, paging, reset password, credentials, user profile validators), group and role mappings, client scopes (OIDC, SAML, dynamic/parameterized, realm and client default/optional), attack detection, keys, events, admin events, sessions, logout, logout-all, push-revocation, authentication flow listing/copy/deletion (`resetCredentialsFlow`, X.509 execution/config), organization CRUD and membership, deletes |
| Official Java `org.keycloak:keycloak-admin-client:26.0.13` | `java-admin-client/` | 91 black-box steps (RESTEasy + strict Jackson `FAIL_ON_UNKNOWN_PROPERTIES=true` across 15 core representations with `STRICT_FLOWS=1`): `master`/`admin-cli` password grant, non-`master` service-account `client_credentials` (`403` -> `200` + `whoAmI` isolation), `serverInfo`, `whoAmI`, realms (CRUD, spaces `%20`, `passwordPolicy`, `registrationAllowed`, keys, events, all four cache-clear routes, `logoutAll`, `pushRevocation`, whole-realm import), client scopes (OIDC/SAML/dynamic/defaults/mappers), clients (stock, OIDC, SAML + cert generation, URL rename, `client-x509`, UMA Authz resources), roles/composites, nested groups, users (UPConfig validators, `searchByAttributes`, password policy, required actions, impersonate, federated links), attack detection, OIDC/SAML IdPs & mappers, organizations (members & IdP links), authentication flows & X.509 config, LDAP components, and `partialImport` (`SKIP`/`FAIL`/`OVERWRITE`) |
| `python-keycloak` `KeycloakAdmin` (PyPI) | `python_keycloak_check.py` | 88 steps over the same ground, through python-keycloak's own calls |
| `keycloak/keycloak` Terraform provider | `terraform/main.tf` | `apply` of a realm (with attributes), its events config, a client scope with a user attribute mapper and a role mapped to it, the realm's and a client's scope assignments, a confidential client without the full scope, with a role in its scope and audience, group, role and hardcoded claim mappers, realm, client and composite roles, a group tree, group roles, a user with a password, groups and roles; then a `plan` that must be empty; then `destroy` |
| Official Keycloak `kcadm.sh` CLI (26.8.4) | `kcadm_check.sh` | 42 steps through the official `/opt/keycloak/bin/kcadm.sh` (via `quay.io/keycloak/keycloak:26.8.4` Docker image or `$KCADM_BIN`): `--help`, `config credentials` (password grant on `master`/`admin-cli`, and `client_credentials` on a non-`master` realm verified denied `403` before `realm-management`/`realm-admin` and allowed after), `create`/`get`/`update`/`delete` realms, clients, roles and users, `set-password` (verified via real password-grant login), `get-roles`, `add-roles`, and `remove-roles` |

## Run

```sh
cargo build -p hekatekey
# Optional: a real Keycloak to compare with.
docker run -d --name kc-admin-interop -p 18083:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:latest start-dev
interop/keycloak-admin/run.py --database-url postgres://postgres:postgres@127.0.0.1:5432/postgres
docker rm -f kc-admin-interop
```

The script creates a scratch database or table (prefix `kc3_`), runs
`hekatekey init` with an operator and `keycloakAdmin.passwordGrant = true`,
serves on a free port, runs each tool, runs them again against Keycloak when
one answers on `--keycloak-url`, and prints the fields where the
representations the tools read back differ. It needs `node`/`npm`, `python3`
and (for the provider) `terraform`; PostgreSQL runs also need `psql`, and
DynamoDB cleanup uses the AWS CLI. The tools are installed into a temporary
directory.

For DynamoDB, use a binary with the `dynamodb://` backend and `--create-table`
support. The runner passes the standard `AWS_*` environment to the server,
adds `--create-table` to initialization and deletes only the unique scratch
table:

```sh
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1
interop/keycloak-admin/run.py \
  --database-url 'dynamodb://kc3_seed?region=us-east-1&endpoint_url=http%3A%2F%2F127.0.0.1%3A58000' \
  --keycloak-url http://127.0.0.1:18084 --no-terraform
```

## Signing in: the admin-cli password grant

The tools sign in with `POST /realms/master/protocol/openid-connect/token`,
`grant_type=password`, `client_id=admin-cli`. OAuth 2.1 removes the resource
owner password grant, so Hekatekey refuses it unless the
`keycloakAdmin.passwordGrant` setting is on. Even then it accepts only
`admin-cli`, only for platform operators, and not for an account with
TOTP enrolled. In every other case it answers `unsupported_grant_type` or
`unauthorized_client`. A refresh token from that grant refreshes as
`admin-cli`. Tools that use `client_credentials`, and Hekatekey API keys
with the `realm-admin` scope, need no setting.

## Who may call what

- A platform operator manages every realm and can create realms.
- An organization's owner or admin manages its own realm. Only an owner
  may delete it. A member or viewer gets 403.
- An API key needs the `realm-admin` scope and reaches only its own
  organization.
- A client's service account, or a member, with roles of the realm's
  `realm-management` client does what those roles allow and no more:
  `view-users` reads users, `manage-clients` writes clients, `realm-admin`
  manages the whole realm but cannot delete it. Get the token from the realm with
  `client_credentials`; a member uses their own session. They cannot grant a
  role they do not hold, directly or through a group or a composite, nor
  change a user or client that holds more than they do.
- Another organization's realm, and `master`, answer 404 to anyone who is
  not an operator. Agents get 403.

## Results

[The 2026-12-31 Keycloak 26.8.4 result](results-keycloak-26.8.4.md) records
95/95 Node and 88/88 Python checks passing on Hekatekey, Terraform passing on
both targets, every Keycloak-side driver failure and every representation
difference. The official Keycloak 26.8.4 `kcadm.sh` CLI suite
(`interop/keycloak-admin/kcadm_check.sh`) records **42/42** passing against
Hekatekey, covering both `master`/`admin-cli` password authentication,
`set-password` login verification, and non-`master` service-account
`client_credentials` authentication (with negative `403` verification before
granting `realm-admin`). Keycloak's realm has many settings Hekatekey does not have
(flows, WebAuthn, OTP and brute-force policies, SMTP). The lifetimes are
Hekatekey's real ones: 600 s access tokens, refresh families that rotate
(`revokeRefreshToken: true`), and an absolute refresh lifetime.

## Gaps

- A client created here gets a Hekatekey id (`wsc_…`); its clientId is
  unique per realm and is what the realm routes
  (`/realms/{realm}/protocol/openid-connect/*`) accept as `client_id`, in
  the body or HTTP Basic. Hekatekey's own `/oauth/token` takes only the
  `wsc_` id.
- Realm names preserve ASCII letters of both cases, digits, `-`, `_`, `.` and internal spaces (including repeated spaces); spaces are `%20` in realm URLs. Leading or trailing spaces, controls, non-ASCII characters and path separators are refused.
- `duplicateEmailsAllowed: true` is refused (400): an email names one account
  of the deployment, whatever realms it belongs to. An email that belongs to
  an account outside the realm is refused for a new user (409) until that
  person accepts an invitation. `email: ""` removes the email only from an
  account the realm created and does not share.
- Custom roles held directly, through a group (or a parent group) and
  through composites appear in tokens issued under the realm
  (`realm_access`, `resource_access` by clientId). Built-in roles (`owner`, `admin`, `member`, `viewer`) are the
  membership role: mapping one changes it. They cannot go in a composite
  or be mapped to a group (501).
- `webOrigins` are stored and returned, not enforced.
- Not supported: implicit flow and direct access grants on clients (400,
  as OAuth 2.1 removes them), `bearerOnly` and disabled clients (501),
  required actions other than `UPDATE_PASSWORD` in
  `execute-actions-email`, `send-verify-email` and temporary passwords
  (501), and moving a group by id (501).
- Keycloak 26 drops user attributes the user profile does not declare.
  Hekatekey keeps them.
- `loginWithEmailAllowed` and `registrationEmailAsUsername` take effect; like
  the organization's other settings, only a platform operator changes them.
  Realm fields Hekatekey has no model for (themes, SMTP, other registration
  flags, policies, ...) are kept as written and read back, not enforced.
  Of the lifetimes, `accessTokenLifespan` and `ssoSessionMaxLifespan`
  (whole hours) are the organization's settings; the others follow the
  deployment, and another value is refused (400).
- Events are Hekatekey's audit log: always recorded, never deleted
  (`DELETE /events` is 501). A protocol mapper that would
  have no effect (scripts, pairwise subject) or that writes a claim the
  server relies on (`sub`, `scope`, `client_id`, ...) is refused (400). The user
  profile is stored, not enforced. Keys have no `publicKey` or
  `certificate` (the JWKS has the keys).
- `defaultSignatureAlgorithm` accepts `ML-DSA-65`, `ML-DSA-87`, `ES256`,
  `RS256` and `PS256` per realm (platform operators only) and switches that
  realm's signing algorithm without affecting other realms. It is omitted from
  the realm representation while unset so Terraform sees no drift when
  `default_signature_algorithm` is omitted.
