# Migrating from Keycloak

`hekatekey import-keycloak` moves Keycloak realms into Hekatekey, each into an
organization: realm settings, clients, users with their **existing password
hashes** (nobody resets a password), TOTP devices, passkeys and recovery codes,
realm and client roles, and groups. It runs in one database transaction for each realm, can be rehearsed with
`--dry-run`, and can be re-run as often as needed while both systems run side
by side.

```sh
# 1. Export the realm from Keycloak (with its users).
#    Keycloak must not be using the database (stop it, or run the export from
#    a copy); see "Exporting" below.
kc.sh export --realm acme --dir /tmp/export

# 2. Rehearse: the full import inside a transaction that is rolled back.
hekatekey import-keycloak --dir /tmp/export --dry-run

# 3. Import.
hekatekey import-keycloak --dir /tmp/export \
    --map-role app-admin=admin
```

The database must already be initialized (`hekatekey init`). The organization's
slug is the realm name, so Keycloak's `/realms/acme/...` URLs map to it; pass
`--slug` when the realm name is not a valid slug (1 to 255 of `A-Z`, `a-z`,
`0-9`, `-`, `_` and `.`, starting with a letter, a digit or `_`; so not a name
with a space or an accent). The case is kept, and is part of the URL.

## Verified Official Keycloak Clients (`v0.7.0`)

Before migrating, you can run the reproducible interoperability suites under
`interop/` against HekateKey (tested locally and live on AWS Lambda Function
URLs + DynamoDB):

| Official Client / Tool | Suite | Result |
| --- | --- | --- |
| Official Keycloak 26.8.4 `kcadm.sh` CLI | `interop/keycloak-admin/kcadm_check.sh` | **42/42 passed** (password grant, `set-password` login verification, `client_credentials` + pre-grant `403`) |
| Official Java `org.keycloak:keycloak-admin-client:26.0.13` | `interop/keycloak-admin/java-admin-client/` | **32/32 passed** (**11/11** strict Jackson `FAIL_ON_UNKNOWN_PROPERTIES=true`, incl. `/authentication/flows` & `/executions`) |
| Official Java `org.keycloak:keycloak-authz-client:26.0.13` & `org.keycloak:keycloak-policy-enforcer:26.0.13` | `interop/keycloak-authz/java-authz-client/` | **9/9 passed** (`AuthzClient` PAT/Resource/Permission/RPT + `PolicyEnforcer` `ENFORCING`/`PERMISSIVE`/`DISABLED` & UMA `401` challenge) |
| Official `keycloak-connect@26.1.1` Express `enforcer()` | `interop/keycloak-authz/authz_clients_check.mjs` | **17/17 passed** (RS256 JWKS verification + `ML-DSA-65` RPT) |
| Official `keycloak/keycloak` Terraform Provider | `interop/keycloak-admin/terraform/` | **22/22** `apply` → **0** drift `plan` → **22/22** `destroy` |
| `python-keycloak` (`KeycloakAdmin`) | `interop/keycloak-admin/python_keycloak_check.py` | **88/88 passed** |
| `@keycloak/keycloak-admin-client` (npm) | `interop/keycloak-admin/admin-client.mjs` | **78/78 passed** |

See [keycloak-parity.md](keycloak-parity.md) for the live feature-by-feature
matrix (currently **33 Open P0** rows remaining across 1,119 tracked items).

## Options

| Option | Effect |
| --- | --- |
| `--dir <path>` | The directory `kc.sh export --dir` wrote: every `<realm>-realm.json` in it, with the users in `<realm>-users-<n>.json`. If one realm is refused, none is written; otherwise each is written in a transaction of its own, `master` first. |
| `--realm-file <path>` | The realm export (JSON), or an array of several. The admin console's *Partial export* works too (no users; masked secrets are replaced by fresh ones, printed once). |
| `--replace-placeholders` | Replaces `${NAME}` and `${NAME:default}` in the files with environment variables, as Keycloak does. The report names the variables that are not set, which stay as they are. One difference: a value with a quote, a backslash or a line break stays inside its string, where Keycloak breaks the file; outside quotes (`"enabled": ${FLAG}`) a variable must give one number, `true`, `false`, `null` or quoted string. |
| `--dry-run` | Does every write in a transaction, prints the real counts and the report, then rolls back. |
| `--drop-wildcard-redirects` | Drops redirect URIs containing `*` (reported) instead of refusing the import. |
| `--map-role <keycloak>=<owner\|admin\|member\|viewer>` | Repeatable. Without it every user is a `member`. |
| `--apply-global-settings` | Also writes the realm settings that are deployment-wide in Hekatekey (signup, secure cookies). They then apply to **every** organization. For one realm only. |
| `--unseal-passphrase-file <path>` | Keeps the key and certificate the realm signs SAML with, sealed like the server's own keys. Without it they are reported and left out, and every service provider needs a new certificate. Seals the TOTP secrets too: without it they are stored as they came until the server is next unsealed or the user's next code is accepted. |
| `--slug <slug>` | The organization slug when the realm name is not a valid one. For one realm only. |
| `--format json` | Machine-readable report, one line for each realm. |
| `--database-url`, `--config` | As for `hekatekey serve`. |

Exit status: `0` imported (or dry run done), `3` refused (the report has
errors, nothing was written), `1` any other failure.

## What maps to what

| Keycloak | Hekatekey |
| --- | --- |
| Realm (`realm`, `displayName`) | Organization: slug = realm name, name = display name (or realm name). |
| `accessTokenLifespan` | Organization `accessTokenTtlSeconds` (clamped to 60 to 3600 s, reported; never longer than the deployment's). |
| `ssoSession*`, `clientSession*`, `offlineSession*`, `clientOfflineSession*`, `rememberMe` | Organization [`sessions`](configuration.md#session-lifetimes-of-an-organization), the same seconds. One equal to the deployment's follows the deployment. |
| `accessCodeLifespan`, `accessCodeLifespanLogin`, `accessCodeLifespanUserAction`, `oauth2DeviceCodeLifespan`, `oauth2DevicePollingInterval`, `actionTokenGeneratedBy*Lifespan` | The organization settings of the same purpose, brought into their range (reported). |
| Client `access.token.lifespan`, `client.session.*`, `client.offline.session.*` | The client's own lifetimes; one that is out of range is reported and left out, the others are kept. |
| `bruteForceProtected` and its settings, `permanentLockout` | The organization's `bruteForce`, the same rule. Not protected in Keycloak: the deployment's `lockout` stays on, and the report says so. |
| `passwordPolicy` | The organization's `passwordPolicy`, for the next password set. Rules without effect are reported. |
| `browserSecurityHeaders` | The organization's [`securityHeaders`](configuration.md#pages-of-an-organization). |
| `internationalizationEnabled`, `supportedLocales`, `defaultLocale` | The organization's [`languages`](configuration.md#pages-of-an-organization). Hosted sign-in pages ship in **41 languages** (with automatic `dir="rtl"` for `ar` and `fa`), plus localized multi-violation `passwordPolicy` feedback. |
| `directAccessGrantsEnabled` | The client's `password` grant, on the realm's token endpoint. |
| `registrationAllowed` | `signup`: `open` / `invite-only` — deployment-wide, with `--apply-global-settings`. |
| `sslRequired` (`external`, `all`) | `secureCookies: true` — deployment-wide, with `--apply-global-settings`. |
| Client `clientId` | A Hekatekey client id `wsc_…` derived from realm and `clientId` (stable across runs). The application keeps using its `clientId` under `/realms/{realm}`, see [Client ids](#client-ids). Clients created through the Admin REST API get the same treatment. |
| Confidential client, `client-secret` | `client_secret_basic`, **same secret** (stored as an Argon2id hash). |
| Confidential client, `client-jwt` | `private_key_jwt` with the client's `jwks.url` or `jwks.string`. |
| `publicClient: true` | `token_endpoint_auth_method: none`; PKCE S256 required. |
| `standardFlowEnabled` | `authorization_code` (+ `refresh_token` unless `use.refresh.tokens` is `false`), `response_types: [code]`. |
| `serviceAccountsEnabled` | `client_credentials`, and a service account: a user of the realm that is no account of a person (it cannot sign in and is in no member list). |
| Service-account user (`serviceAccountClientId`) | The client's service account, with the same id (its tokens' `sub`), its attributes, groups, realm and client roles, and `enabled`. |
| `realm-management` roles of users, groups, roles and service accounts | The same roles in Hekatekey's `realm-management` client. The ones Hekatekey does not have (`create-client`, `impersonation`, `*-organizations`) are reported and left out. Manage-identity-providers edits and deletes a provider, but adding one takes realm-admin, and changing its endpoints, keys or client id, or linking by email, an owner or admin. |
| `authorizationServicesEnabled`, `authorizationSettings` | Full UMA 2.0 resource server with resources, scopes, policies, permissions, Protection API (`/authz/protection/resource_set`, `/permission`, `/uma-policy`), discovery (`/.well-known/uma2-configuration`), and `urn:ietf:params:oauth:grant-type:uma-ticket` (`claim_token`, `pct`, re-evaluated `rpt` upgrade, `submit_request`, Bearer grant, `response_mode=decision|permissions`). Verified against official `keycloak-connect@26.1.1`, `org.keycloak:keycloak-authz-client:26.0.13`, and `org.keycloak:keycloak-policy-enforcer:26.0.13`. |
| Account Console (`/realms/{realm}/account`) | Built-in zero-JS Hosted Account Console Web UI under strict `script-src 'none'` CSP: Personal Info, Signing In (password, pure-Rust ISO/IEC 18004 SVG TOTP QR codes, Passkeys), Device Activity, Linked Accounts, and JSON content endpoint. |
| Authentication Flows (`/authentication/flows/*`) | Full Admin REST API CRUD for built-in and custom flows (`copy`, executions, priorities, requirements, subflows, configs), matching Keycloak's strict Jackson DTO shapes (`AuthenticationFlowRepresentation`, `AuthenticationExecutionExportRepresentation`, `AuthenticationExecutionInfoRepresentation`). |
| Identity Providers, Mappers & First Broker Login | OIDC and SAML 2.0 providers with 15 IdP mappers, SAML session-note & attribute mappers, multi-certificate SAML rollover, First Broker Login (`idp-review-profile`/`idp-confirm-link`), and all built-in Keycloak social presets plus Gov.br, Mercado Livre, TikTok, Amazon, Discord, Slack, and Instagram. |
| Organizations & Email-Domain Routing | Keycloak 26 Organizations API (`/admin/realms/{realm}/organizations`) with verified domain matching, identity-first `autoRedirect`, and post-IdP `requiresUserMembership` enforcement. |
| SAML client (`protocol: saml`) | A service provider of the organization, with the client's attributes: signatures, certificate, NameID format, assertion consumer and logout URLs, IdP-initiated sign-in. Its `clientId` is the entity id it sends. An attribute without effect is in the report. |
| User attributes `saml.persistent.name.id.for.*` | The persistent NameID the user already has at a service provider. |
| Active RS256 key of a realm with SAML clients | The key that realm signs SAML with, with its certificate, given `--unseal-passphrase-file`. Every other realm keeps the deployment's key. |
| `redirectUris` | Exact `redirect_uris`; relative ones are resolved against an absolute `rootUrl`. |
| `webOrigins` | The client's CORS `web_origins` policy (`+` is implicit: Hekatekey always allows the redirect URIs' origins). |
| `pkce.code.challenge.method: S256` | PKCE required (`require_pkce`); public clients always require it. |
| `consentRequired: false` | First-party client (no consent screen), as in Keycloak. |
| `frontchannelLogout` + `frontchannel.logout.url` | `frontchannel_logout_uri`. |
| `backchannel.logout.url`, `backchannel.logout.session.required` | `backchannel_logout_uri`, `backchannel_logout_session_required`. |
| `post.logout.redirect.uris` (`##`-separated, `+`) | `post_logout_redirect_uris`. |
| `clientScopes` and their `protocolMappers` | The realm's client scopes with the same names, attributes and mappers. The built-in ones the export does not have are added with Keycloak's mappers. |
| `defaultDefaultClientScopes`, `defaultOptionalClientScopes` | The scopes new clients of the realm get. |
| A client's `defaultClientScopes`, `optionalClientScopes` and `protocolMappers` | The same assignment and mappers. They decide the client's tokens, UserInfo and introspection as in Keycloak. |
| A client's `fullScopeAllowed` | The same. Without it the client's tokens carry only the roles in its scope, and it administers the realm only with those. |
| `scopeMappings`, `clientScopeMappings` | The roles in the scope of clients and client scopes. A role that is not imported is left out and reported. |
| User `email`, `firstName`, `lastName`, `enabled` | Account email, display name (`first last`), and a disabled member (`"enabled": true` at the Admin REST API brings the member back; a later import does not). |
| User `emailVerified` | The account's `email_verified`. |
| Realm `verifyEmail` | `verifyEmail` of the organization's settings. It needs a mail server that delivers: without one nobody with an unverified address signs in, operators included. |
| User `username`, `firstName`, `lastName` | The member's user name and names in the organization (`hekatekey_scim_users`): what people sign in with, `preferred_username` in tokens, the Admin API's `username` and SCIM's `userName`. |
| `loginWithEmailAllowed`, `registrationEmailAsUsername` | The organization's settings of the same names. |
| User `attributes` | `hekatekey_keycloak_user_attributes`, shown by the Admin REST API. |
| User realm and client role mappings | `hekatekey_keycloak_user_roles`: in `realm_access` / `resource_access` of tokens issued under the realm, and in the Admin REST API. |
| Realm membership | An active membership, role `member` unless `--map-role` says otherwise. |
| `password` credential: `pbkdf2` (SHA-1), `pbkdf2-sha256`, `pbkdf2-sha512`, `argon2` | The same hash as a PHC string (`$pbkdf2-sha256$i=27500$…`, `$argon2id$v=19$m=7168,t=5,p=1$…`), verified in constant time and **rehashed to Hekatekey's Argon2id at the first successful sign-in**. |
| `otp` credential (TOTP, SHA-1, 6 digits, 30 s) | Confirmed TOTP enrollment with the same secret: the user's authenticator app keeps working. Sealed as `--unseal-passphrase-file` says. |
| `webauthn` and `webauthn-passwordless` credentials (ES256, EdDSA, RS256) | Passkeys with the same id, public key, counter, transports and label; a `webauthn` one stays a second factor, and a `webauthn-passwordless` one also signs in without a password. **They work only if the RP id is the one of Keycloak**: see [Passkeys and recovery codes](#passkeys-and-recovery-codes). |
| `recovery-authn-codes` credential | The unused codes, as the SHA-512 hashes Keycloak has, for a user who also has a TOTP device or a passkey. Each works once, in any order. |
| Client `name`, `description`, `rootUrl`, `baseUrl`, `adminUrl`, other attributes | Kept as they are, shown by the Admin REST API. |
| Realm roles, client roles, composites | `hekatekey_keycloak_roles`, with their attributes, and `hekatekey_keycloak_role_composites`, the same model the Admin REST API manages; a holder of a composite holds what it contains. A realm role named `owner`, `admin`, `member` or `viewer` is skipped (map it with `--map-role`); The roles of Keycloak's built-in clients are left out, except `realm-management`'s. |
| Groups and sub-groups | Hekatekey groups with the same hierarchy; membership by path. Group attributes in `hekatekey_keycloak_group_attributes`, role mappings in `hekatekey_keycloak_group_roles` (members of sub-groups hold them too). |

## Creating a realm over HTTP

`POST /admin/realms` of the Admin REST API takes the same export, for a
platform operator and a realm that does not exist yet. It differs from
`hekatekey import-keycloak` in this:

- **All or nothing.** Every item is one its own endpoint would create, or the
  request is refused with the first 50 items that are not: `400` for what is
  wrong, `409` for what exists already (an account with the same email or id
  too), `501` for what is not supported. Nothing is left behind.
- Not supported yet in single-shot HTTP realm creation: provider settings that
  keep people out and have no equivalent (encrypted SAML assertions), required
  actions and temporary passwords, client policies, `sslRequired: all`, a
  one-time code or passkey policy stricter than the one in force, `notBefore` of
  a client, default groups, user federation, consents, and credentials other
  than a password, one TOTP device, passkeys and one set of recovery codes.
  (Identity provider mappers, SAML mappers,
  Authorization Services, organizations, and custom authentication flows can be
  managed directly through their dedicated Admin REST API endpoints.)
- A protocol mapper is one its own endpoint would take: a type without effect
  here, or one that writes a claim the server relies on, refuses the request.
- Identity providers of both protocols are created with their secret sealed. A
  provider whose secret is masked in the export has none: set it again. A SAML
  provider links nobody by email, whatever `trustEmail` says.
- What every realm of Keycloak has (built-in clients, scopes, flows, roles) is
  left out if it is the same as in Keycloak 26.8.4, and refused if it was
  changed.
- What was left out is in the audit event `organization_created` (`leftOut`)
  and in the log, by name and without the names of users: the answer has no
  place for it. The same event names who was given a role that administers the
  realm (`adminGrants`). `resetPasswordAllowed`, `registrationAllowed`, and
  `editUsernameAllowed` are enforced natively across hosted pages and APIs.
- The realm gets its own signing keys: keys in the export are not taken.
- Seeds of TOTP devices are stored sealed. A server that is sealed creates no
  realm and answers `503`.
- The limits are 8 MB, 2,000 items, 20,000 names that items give one another
  (role mappings, composites, groups of users, client scopes of clients) and
  credentials, 200 clients, identity providers and passwords in clear
  together, and 20 seconds to prepare those. Beyond them, use
  `hekatekey import-keycloak`.

## Parts of a realm over HTTP

`POST /admin/realms/{realm}/partialImport` adds users, groups, clients, roles
and identity providers to a realm that exists, under the same rules and limits
and all or nothing. `ifResourceExists` says what to do with one that is there:
`FAIL` (the default) answers `409`, `SKIP` leaves it as it is, `OVERWRITE`
deletes it and creates the one of the file. As in Keycloak, what others had of
the one deleted (its role mappings, its members, its sessions) is gone. The
answer is Keycloak's: what was added, skipped and overwritten, with ids.

- Both endpoints here are for an administrator of the whole realm
  (`realm-admin`, an owner or a platform operator). `manage-realm` alone is
  not enough, unlike in Keycloak.
- A user is replaced only when the account belongs to this realm alone and is a
  plain member: not an owner or administrator of the organization, not a member
  of another one, not a platform operator, not disabled by one, not from a
  directory and not the sponsor of an agent.
- A service account is imported with its client, and replaced with it.
- The ids of the file are kept for a platform operator, or when it is the id of
  the user replaced. Otherwise the user gets a new one.
- A client comes with its protocol mappers and `fullScopeAllowed`. The role
  scope mappings of the file (`scopeMappings`, `clientScopeMappings`) are left
  out: add them at `/scope-mappings`.
- Other fields of the file are left out, and named in the audit event
  `organization_updated` and in the log.

`POST /admin/realms/{realm}/partial-export` answers with the realm, its client
scopes, identity providers, directories and user profile; with
`exportClients=true` its clients, with their protocol mappers and role scope
mappings, and their service accounts, and with
`exportGroupsAndRoles=true` its groups and roles. Secrets are masked and there
are no users in it. `POST /admin/realms` takes it back, unless the realm has a
directory: add that at `/components`, with its password. A client whose secret
is masked gets a new one.

## Passkeys and recovery codes

An authenticator answers only to the RP id a passkey was made for. In Keycloak
that is the realm's `webAuthnPolicyRpId`, or the host name of the server when it
is empty. Set the same one in Hekatekey (`webauthn.rpId`) before the users move:
with another, the passkeys are there and no browser offers them.

- Hekatekey has no per-realm RP id. Realms of Keycloak with different ones
  cannot all keep their passkeys in one deployment.
- A user gets the second factors of the export only with the import that creates
  the account. A code that was used, a passkey that was removed and a TOTP
  device that was turned off do not come back when the export is imported again.
  One that was added in Keycloak after the first import does not come either:
  the import reports it, and the user registers it here.
- Signing in without a password needs the account to have the user id it had in
  Keycloak, which the authenticator keeps. An import gives it, unless another
  account has that id; `POST /users` gives a new id, as Keycloak does, and the
  passkey is then a second factor only.
- A user whose second factor is a passkey can type an imported recovery code
  instead of it. New codes are made with `POST /auth/mfa/backup-codes`, which
  needs an authenticator app, and replace the imported ones.

## Client ids

Under `/realms/{realm}` a client is known by its Keycloak `clientId`:

- it sends it in every form (`auth`, `token`, `token/introspect`, `revoke`,
  `logout`, `ext/par/request`, `auth/device`, `ext/ciba/auth`), in HTTP Basic, as
  `iss` and `sub` of its client assertions, and as `client_id` and `iss` of its
  request objects;
- it gets it in `aud` and `azp` of ID tokens, in `azp` and `client_id` of access
  tokens and introspection answers, and in `aud` of logout tokens, signed UserInfo
  and authorization response JWTs.

The `wsc_…` id works there as well. An access token of a client whose `clientId`
is itself a UUID, or has the form of one of Hekatekey's own ids, keeps the `wsc_…`
id in `client_id`; `azp` is what Keycloak's libraries read.

**The endpoints outside a realm (`/oauth/token` and the others) take the `wsc_…`
id only.** A `clientId` is unique in its realm, not in the deployment, and a
request there does not say which realm it means, so a `clientId` is answered
`invalid_client` even when one realm alone has it: that would change the day a
second realm gets a client of the same name. Point the application at
`https://<host>/realms/<realm>`, as it was with Keycloak.

## Refused, skipped and unmapped

Every item below appears in the report with its severity. The report does not
yet mention everything it leaves out, such as organizations and event settings: see the
import rows of the
[parity matrix](keycloak-parity/admin-api.md) before relying on it.

**Refused (blocks the import, nothing written)**

- Redirect URIs with wildcards (`https://app/*`, `/*`). URIs match
  exactly (RFC 9700 §2.1); a wildcard is never turned into
  a prefix match. Replace them with exact URIs in Keycloak, or pass
  `--drop-wildcard-redirects`.
- `--map-role` naming a role the realm does not have, or mapping to
  `super_admin` (a platform operator, never granted by an import).
- A realm name that is not a valid slug, without `--slug`.

**Skipped (the item is not imported)**

- Keycloak's built-in clients (`account`, `account-console`, `admin-cli`,
  `broker`, `realm-management`, `security-admin-console`). Every realm has its
  own `realm-management`, so roles mapped from it are kept.
- Bearer-only clients (register the API as a resource server) and
  `client-x509` clients (register them in Hekatekey: Keycloak's X.509 subject
  is a regular expression). A `client-secret-jwt` client is imported when the
  command has the unseal passphrase; without it the client is left out, because
  a hash alone cannot check the assertion. Clients left with no OAuth 2.1 grant
  or no exact redirect URI, and clients the registration policy refuses, are
  also skipped.
- A second user with an email already used in the realm, and a user whose
  username is the email of another account.
- A user whose username a member already has whom no import wrote, unless the
  email is the same too: they may be two people, so nothing of the member
  changes. Rename one of them, or give the member the email first.
- Passwords of users of a federation provider that is not imported
  (Kerberos, custom ones), password hashes with an
  unsupported algorithm or [beyond the limits](#passwords) (the user
  resets), HOTP and non-default TOTP devices (the user enrolls again), passkeys
  with another algorithm or that another account has, recovery codes of a user
  with neither a TOTP device nor a passkey, and other credential types.

A user without an email, or with one that cannot be used, is imported: the
account belongs to this organization only and signs in by username. A later
import never takes an email away.

**Unmapped (no Hekatekey equivalent; reported)**

- Implicit flow: OAuth 2.1 removed it.
- All the authorization settings of a client when any of them cannot be decided
  as Keycloak would: a JavaScript policy (the `Default Policy` older releases
  created is one: replace it before exporting), or a policy that names a role,
  group, client, client scope or user the import does not have, or a realm role
  called like a membership role, or a regular expression this server does not
  run, or more than 10000 scopes, 5000 policies, 200 regex policies, 100000
  links between them and what they name, or 32 levels; or a resource with more than 500 URIs,
  scopes or values of attributes. Without the policy, what the others grant
  would not be what Keycloak granted.
- Every other realm or client field and attribute that asks for something
  Hekatekey does not do, by name (`without effect in Hekatekey: …`). The Admin
  API keeps such a field and names it in the `Hekatekey-Without-Effect` header
  of its answer.
- Password policy rules without effect: `hashAlgorithm`, `hashIterations` (an
  imported hash is verified as it is) and `recoveryCodesWarningThreshold`; the
  file of `passwordBlacklist` is not read.
- `duplicateEmailsAllowed: true`. Accounts are shared by email across the
  deployment, so an email names one account; the Admin API answers it with 400.
- Protocol mappers with no effect in Hekatekey (scripts, pairwise subject,
  parameterized scopes, providers of your own), mappers that write a claim the
  server relies on (`sub`, `iss`, `exp`, `scope`, `client_id`, `org_id`,
  `role`, …), mappers past the limits (a claim path of 16 segments and 256
  bytes, 1024 bytes for a configuration value, 64 mappers for a scope or a
  client), those of SAML clients, and client scopes of other protocols.
- Identity providers, custom authentication flows, SMTP
  settings (an export masks the password: write the realm's `smtpServer` with
  the Admin API, see [Mail](configuration.md#mail-of-an-organization)) and
  linked identity-provider accounts.
  When you create the [identity providers](configuration.md#identity-providers)
  again: X needs OAuth 2.0 credentials, `private_key_jwt` is not offered, a
  GitHub Enterprise Server or a GitLab of your own needs `confirmsEmails` for
  its emails to link accounts, and applications that read stored tokens must be
  named in `tokenReaders`.
- Required actions this server does not have, in the realm or on a user, and
  the `config` of any; and on a user, one that user could never do, because
  their directory keeps what it changes or they have no email to verify. The
  others come with the realm: which are enabled, by
  default and in what order, and what each new member still has to do. An
  import again demands nothing of someone who is a member already.
- Deployment-wide settings, unless `--apply-global-settings`.
- Keycloak's `defaultSignatureAlgorithm` when set to an algorithm Hekatekey
  does not sign with (such as `RS512` or `ES384`); supported values (`RS256`,
  `ES256`, `PS256`, `ML-DSA-65`, `ML-DSA-87`) are imported as the
  organization's `signingAlgorithm` override.

**Changed (imported, not exactly as Keycloak had it)**

- A token or session lifetime outside Hekatekey's range, or not a whole hour.
- A masked secret (partial export) replaced by a fresh one, printed once.
- PKCE required for a public client that did not require it.
- The same email in two realms is one account with two memberships, not two
  users: one password and one second factor, and a user name in each.
- An account that already exists in Hekatekey with the same email: it joins the
  organization, its password, MFA and profile are left untouched.
- An attribute of a SAML client that this server does not apply, such as
  assertion encryption or SHA-512 signatures; the client is imported without it.
- The SAML signing key, when `--unseal-passphrase-file` is not given or the
  export does not have it.
- A client secret is registered for `client_secret_basic`; Keycloak also
  accepted `client_secret_post`.

## Realms made before protocol mappers

A realm that already had client scopes gets their built-in mappers the first
time a token is issued in it or its scopes are read, and its clients with a
service account get the `service_account` scope. Five things are for its
administrator:

- **`groups`** is no longer in every token. Add a group membership mapper
  (`oidc-group-membership-mapper`, `claim.name` `groups`, `full.path` `true`) to
  the clients that read it, or to a default client scope.
- **`amr`** is in a token when a mapper says so, as in Keycloak: add an
  Authentication Method Reference mapper (`oidc-amr-mapper`) to the clients
  that read it.
- **Roles for sign-ins consented to earlier.** The `roles` scope is on the
  consent page. A sign-in that began before, to a client that asks for consent,
  did not grant it: its tokens have no roles until the user signs in again.
- **`fullScopeAllowed: false`**, stored and without effect until now,
  restricts: the client's tokens, their `role` claim included, carry only its
  own roles and those mapped to its scope. Map the roles its applications read,
  or switch the full scope on.
- **A token issued before** does not say which client scopes it has beyond
  those in its `scope`: UserInfo and introspection answer with those alone until
  it is refreshed.

What a set of mappers says is cut to what fits in a token (64 KiB with its
signature): a claim that does not fit is left out and logged as a warning.

Changing what tokens say, through mappers, the client scopes of a client or
`fullScopeAllowed`, takes `manage-realm` besides `manage-clients`. Keycloak asks
for it on mappers only. Renaming or deleting a client scope that is in use, or
that has mappers or roles, takes the same.

Token exchange is stricter than in Keycloak: a token exchanged from another
never has a role that one did not say, while Keycloak gives it every role in the
scope of the client that asks. An application that counts on the wider token
needs the role in the scope of the client that signs the user in. Offline access granted to a user the
`offline_access` scope is not for (roles mapped to it that they do not hold)
ends with the session.

A user's token issued to an application administers nothing, unless it has the
`realm-admin` scope, and then that realm alone, also when the user operates the
platform. A token an agent acts with is refused. `realm-management` roles mapped
to the scope of the client do not change that; Keycloak accepts them.

## LDAP directories

A realm's LDAP directories are imported with their mappers, and their users
stay linked to their entries and keep their ids. A directory is imported
**disabled and without its bind password**, whatever the export has: the
importer runs beside a sealed server and cannot encrypt it. To let its users
sign in:

1. Allow the connection in `hekatekey.toml` if the server is on a private
   address or its certificate is from a private authority (see
   [ldap.md](ldap.md#the-connection)).
2. `GET` the component, set `bindCredential` to the password and `enabled` to
   `true`, and `PUT` it back.

Settings and mappers without behaviour in Hekatekey (Kerberos,
`syncRegistrations`, `LDAP_ONLY` memberships, certificate mappers) are
adjusted or left out, and reported. The groups and roles a `READ_ONLY` group
or role mapper decides about are taken as the directory's: one that was given
by hand in Keycloak, or that administers the realm, goes away when the user is
next read. A directory the organization already has is left as it is by a later
import.

Whoever answers for a directory can sign in as its users, so three things
differ for them, and are reported: `--role-map` gives them no role that manages
the organization; they are imported without the roles and groups that
administer the realm (a `realm-management` role, or one that contains it);
and `trustEmail` is off, which leaves their email in the
organization and not on the account (see [ldap.md](ldap.md#emails)).

## Re-running

The import is idempotent: everything is found again through the organization
slug and the `hekatekey_keycloak_*` tables and updated in place, with nothing
duplicated. A re-run never undoes a password changed (or rehashed at sign-in)
in Hekatekey since the last import: the import remembers a fingerprint of the
hash it wrote and replaces only a credential still equal to it. An existing
TOTP enrollment is kept, second factors come only with a new account, and an account a platform operator disabled stays so.
Masked secrets are not regenerated on a re-run.

Who signs in does not wait for an import, however long it takes: until it ends
they see the accounts as they were. Only as it ends do the accounts it disables
or gives another password wait, and sign-ins to them still in progress start
over. Changes to the members by other means wait for the whole import.

Who signs in does not wait for an import, however long it takes: until it ends
they see the accounts as they were. Only as it ends do the accounts it disables
or gives another password wait, and sign-ins to them still in progress start
over. Changes to the members by other means wait for the whole import.

Roles follow `--map-role` on each run. When no role
of the realm makes an owner, the owners the organization already has stay
owners, also when they are suspended or disabled, and the report says so. A run
that disables all of them is refused and changes nothing.

## Passwords

Keycloak stores a password credential as `secretData` `{value, salt}` and
`credentialData` `{hashIterations, algorithm, additionalParameters}`. The
import turns it into a PHC string without ever seeing the password:

- `pbkdf2-sha256` / `pbkdf2-sha512` / `pbkdf2` (SHA-1):
  `$pbkdf2-sha512$i=210000$<salt>$<hash>`, checked with
  `aws_lc_rs::pbkdf2::verify` (constant-time comparison).
- `argon2` (Keycloak's default since 24): `$argon2id$v=19$m=7168,t=5,p=1$…`,
  checked by the same Argon2 verifier as Hekatekey's own hashes.

A hash that would make every sign-in attempt expensive is refused: more than
1,000,000 PBKDF2 iterations (the default Keycloak has for `pbkdf2`, 1,300,000
with SHA-1, is one of these), a hash or salt longer than 64 bytes, or Argon2
with more than 64 MiB, 10 passes, 4 lanes, or 256 MiB in all its passes
together.

At the first successful sign-in the hash is replaced by Hekatekey's Argon2id
(current parameters). A failed sign-in changes nothing, and an unknown name
still pays for a dummy Argon2id verification, as before.

One property to know about: until a user signs in once, verifying their
imported hash costs what Keycloak's parameters cost (PBKDF2-SHA512 at 210,000
iterations is faster than Hekatekey's Argon2id; Keycloak's Argon2 is lighter
than Hekatekey's). Response time can therefore differ between an unknown email
and an imported account that has not signed in yet. Hekatekey's per-account
lockout and rate limits apply as usual; the difference disappears as users
sign in.

## Exporting

Keycloak's `export` command needs exclusive access to Keycloak's database. With
the development H2 database, export from a stopped server (or a copy of its
container); with an external database, stop Keycloak or point the export at a
replica:

```sh
kc.sh export --realm acme --dir /tmp/export
```

Without `--realm` it writes every realm. `--users realm_file` or `--file` puts
the users into the file of the realm, for `--realm-file`. The admin console's *Realm settings → Action → Partial
export* has no users and masks client secrets.

The test fixture `crates/hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json`
was produced this way by Keycloak 26.8.4 from a realm created through the admin
REST API (a confidential and a public client, Argon2, PBKDF2-SHA256 and
PBKDF2-SHA512 passwords set by changing the `hashAlgorithm` policy between
users, a TOTP user added through partial import, realm and client roles, nested
groups). Only the realm's own signing keys were replaced by placeholders; the
passwords and the client secret are test values.
