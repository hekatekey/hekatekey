# SCIM provisioning

Hekatekey is a SCIM 2.0 service provider (RFC 7643, RFC 7644). Each
organization has its own, so an enterprise identity provider — Microsoft
Entra ID, Okta, or anything that speaks SCIM — can create, update, disable
and remove the organization's members and groups.

## Setting it up

1. An owner or admin of the organization (or a platform operator) mints a
   SCIM token:

   ```http
   POST /admin/organizations/{org_id}/scim-tokens
   { "name": "Entra ID" }
   ```

   The response carries `token` (shown once — Hekatekey keeps only its
   SHA-256) and `scimBaseUrl`, `https://<issuer>/scim/v2/{org_id}`.
2. In the identity provider, configure SCIM 2.0 provisioning with that base
   URL and the token as a bearer token (Entra ID: "Tenant URL" and "Secret
   Token"; Okta: "SCIM connector base URL" and "HTTP Header" authentication).

| Route | Purpose |
|---|---|
| `GET /admin/organizations/{org_id}/scim-tokens` | List (never the tokens themselves). |
| `POST /admin/organizations/{org_id}/scim-tokens` | Mint: `name`, optional `provisioningDomain`, `readOnly`, `expiresInDays`. |
| `DELETE /admin/organizations/{org_id}/scim-tokens/{token_id}` | Revoke, effective at once. |

A token expires (at most `scim.tokenMaxLifetimeDays`, 366 days by default);
mint the next one before it does. Minting and revoking are audit events.

**Other credentials.** An access token (`/oauth/token`, `/auth/token`) or an
API key of the organization holding the `scim` scope is accepted too. A
user's token also needs the owner or admin role. Add `scim` to
`scopeCatalog` (and `roleScopes`) to use this.

## Endpoints

Relative to `/scim/v2/{org_id}`:

| Endpoint | Methods |
|---|---|
| `/ServiceProviderConfig`, `/ResourceTypes`, `/ResourceTypes/{name}`, `/Schemas`, `/Schemas/{id}` | `GET`, without authentication |
| `/Users`, `/Groups` | `GET` (list and filter), `POST` (create) |
| `/Users/{id}`, `/Groups/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |
| `/Users/.search`, `/Groups/.search`, `/.search` | `POST` (query in the body) |
| `/` (the base URL itself) | `GET`: query across Users and Groups |
| `/Bulk` | `POST` |
| `/Me` | `501 Not Implemented` |

What `/ServiceProviderConfig` advertises is what is served:

| Feature | |
|---|---|
| PATCH | Yes: `add`, `remove`, `replace`, the full path grammar including value filters (`emails[type eq "work"].value`), extension paths, path-less values. Atomic: one failing operation changes nothing. |
| Filter | Yes: `eq ne co sw ew gt ge lt le pr`, `and`/`or`/`not`, grouping, complex attribute filters, on every attribute. String comparisons follow the attribute's `caseExact` after Unicode normalization. `maxResults` = `scim.maxResults`. |
| Sort | Yes: `sortBy` on any attribute, `sortOrder`. |
| ETag | Yes: weak entity tags in `ETag` and `meta.version`; `If-Match` (412) on `PUT`/`PATCH`/`DELETE`, `If-None-Match` (304) on `GET`. |
| Change password | Yes, with limits (below). |
| Bulk | Yes, up to `scim.bulk.maxOperations` operations and `scim.bulk.maxPayloadBytes` bytes (413 beyond either); `bulkId` references anywhere in paths and data, circular references resolved, `failOnErrors`. |

Also: `attributes` / `excludedAttributes` on every response,
`startIndex`/`count` paging, `application/scim+json` (and `application/json`
for clients that ask only for it), RFC 7644 §3.12 errors with `scimType`.
Another version in the path (`/scim/v1/...`) is answered `400 invalidVers`.

## What a User is

A hekatekey **account** is global: at most one email, one password, possibly
many organizations. A SCIM **User** is one organization's view of one of its
**members**:

- **Every member is a User.** Members nobody provisioned yet (the owner who
  created the organization, people who accepted an invitation) show their
  account email as `userName` and in `emails`, so an identity provider that
  matches existing users by `userName` or email finds them.
- `id` is the account's id: stable, and the same in every organization.
- `userName` is unique within the organization, compared case-insensitively
  after Unicode preparation (width mapping, NFC): `Bob`, `bob` and `ｂｏｂ`
  are one name. It does not have to be an email. It is the name the member
  signs in with where the organization is known, the `preferred_username` of
  tokens and the `username` of the Keycloak Admin API; a `userName` equal to
  the email of any other account is refused (`409 uniqueness`), and so is an
  email equal to another member's `userName`. Only a value that changes is
  checked.
- `active` is the membership: `false` suspends it, which blocks the member
  from signing in to or acting in this organization and ends their sessions,
  refresh tokens and access tokens there, at once. `true` lifts the
  suspension. A PUT that omits `active` leaves it as it is.
- `roles` is the membership role, exactly one of `admin`, `member`,
  `viewer` (or `owner`, read-only — see below). Omitted on PUT: unchanged;
  removed with PATCH: `member`. When several values are sent, the one marked
  `primary` wins.
- `groups` lists the organization's groups the member is directly in;
  it is read-only, as RFC 7643 requires — membership changes go through the
  Group.
- `externalId` belongs to the **provisioning domain** of the credential
  (the SCIM token's `provisioningDomain`, `default` otherwise): two
  identity providers feeding one organization each see and set their own.
  Rotate a token by minting a new one in the same domain.
- Everything else (`name`, `displayName`, `emails`, `phoneNumbers`,
  `addresses`, `title`, the enterprise extension, ...) is stored as the
  organization's view and returned as written, canonicalized (lowercase
  email domains, ISO 3166 country codes). An entry of `emails` that is not a
  usable address is refused (`400 invalidValue`).

### Creating a User

- If no account has the User's email, one is created — the organization
  **owns** it. The email is the primary email, else the first `work` email,
  else the first email, else an email-shaped `userName`. With none of these
  the account has no email: it belongs to this organization only, cannot be
  linked or invited to another, gets no email of any kind, and is deleted with
  its membership.
- If an account already has that email, it is **linked**: the membership is
  added (or an existing, not yet provisioned member is taken over). The
  organization's view is its own, but the account's email, display name and
  password stay out of its reach: other organizations, and the person, rely
  on them.

### Accounts the organization owns

While an owned account belongs to no other organization, SCIM changes to
its primary email and display name also change the account, and SCIM may set
its password. Removing `emails` removes the account's email, unless the
`userName` is one; a new `userName` alone never does. Once the person joins another organization, that stops:
another organization now depends on the account, and SCIM on one of them
must not take it over.

### Passwords

`password` is write-only (never returned in any form). It must satisfy the
server's password rules (400 `invalidValue` otherwise), is prepared with the
PRECIS OpaqueString profile and stored as an Argon2id hash. Setting a new
password signs the account out everywhere, like a password reset; sending
the current password again changes nothing. Only owned, exclusive accounts
(above) accept a password (`400 mutability` otherwise). An account created
without a password has no password sign-in — the password-reset flow never
adds one — and signs in through federation (the organization's trusted
issuers, `jwtBearerIssuers`), or once SCIM sets a password.

### Deleting a User

`DELETE` removes the member from the organization and from its groups, and
ends their sessions and tokens there. The **account** is deleted only when
the organization owns it and it belongs to no other organization. An
account that is a member elsewhere is never deleted.

### Owners

SCIM acts with an administrator's authority. It cannot grant the owner role,
and it cannot demote, deactivate or delete an owner (403) — so it can never
leave an organization without one. Nor does it set an owner's password,
`userName` or `emails` (403): only an owner who signed in directly, or
a platform operator, does. An owner's other attributes are managed like
anyone's. Transfer ownership in the application first.

## Groups and roles

A SCIM Group is a hekatekey group of the organization; its members are the
organization's Users (another organization's user, or a Group, is refused:
nested groups are not supported). `displayName` is unique within the
organization, case-insensitively.

**Groups grant no role.** Hekatekey groups are membership only (see
`hekatekey_identity::group`), and the role an application sees in tokens is
the membership role, which SCIM sets through the User's `roles`. Map your
identity provider's app roles to `roles` (Entra ID: `roles[primary eq
"True"].value`), and use groups for what your applications read from group
membership.

Groups created outside SCIM (including sub-groups) are visible; SCIM
creates top-level groups, and refuses (409) to delete a group that has
sub-groups it cannot see.

## Identity provider notes

These request shapes are accepted, where the RFCs allow:

- **Entra ID**: capitalized `op` values; path-less `replace` values whose
  keys are attribute paths (`name.givenName`,
  `urn:...:enterprise:2.0:User:department`); booleans as the strings
  `"True"`/`"False"`; the manager as a bare id; `Remove` of `members` with a
  `value` list removes only those members; `add` through
  `emails[type eq "work"].value` creates the work email when there is none.
- **Okta**: full-resource `PUT` updates carrying `id`, `groups` and the
  (unchanged) `password`; path-less `replace` with `{"active": false}`;
  group renames with the group's own `id` inside the value.

## Limits and settings

| Setting | Default | |
|---|---|---|
| `scim.maxResults` | 200 | Longest page. |
| `scim.maxFilterResults` | 10000 | A filtered or server-root query matching more is refused with `400 tooMany`. |
| `scim.bulk.maxOperations` | 100 | 0 turns `/Bulk` off. |
| `scim.bulk.maxPayloadBytes` | 1048576 | |
| `scim.tokenMaxLifetimeDays` | 366 | |

Other request bodies are limited to 1 MiB. A PATCH names at most 256
attributes, those its filters compare included (`413` above that; one
operation adds or removes any number of values) and copies at most 8 MiB into
the elements it changes (`413`), and an attribute of a User has
at most 1000 values. A filter in a GET URL that tests
`password` is refused with `403 sensitive`; send it with `POST /.search`.

## Audit and events

Every change is an audit event of the organization (`scim_user_created`,
`scim_user_updated` with the list of changes, `scim_user_deleted`,
`scim_group_created`, `scim_group_updated`, `scim_group_deleted`,
`scim_token_created`, `scim_token_revoked`), attributed to the user or API
key that made it or, for a SCIM token, carrying the token's id in
`metadata.provisioner`.

Changes that matter to other parties are also emitted as security events
(`hekatekey_identity::security_event`, the one event seam): delivered as
CAEP/RISC Security Event Tokens to the organization's Shared Signals
receivers ([shared-signals.md](shared-signals.md)), or to the sink a host
plugs in with `HekatekeyState::with_event_sink`:

| SCIM change | Security events |
|---|---|
| `active: false` (ends the member's sessions and refresh tokens, offline ones included, in this organization) | RISC `account-disabled` and CAEP `session-revoked`, for this organization |
| `active: true` again | RISC `account-enabled` |
| role changed | CAEP `token-claims-change` (`{"role": ...}`) |
| password set | CAEP `credential-change` (`password`, `update`) and `session-revoked` (every session) |
| the account's email changed | RISC `identifier-changed` (subject: the old email, `new-value`: the new one), for every organization of the account |
| `DELETE` | CAEP `session-revoked` and RISC `account-purged`, for this organization |

Group membership changes are audited only: no CAEP or RISC event describes
them, and group memberships are not in tokens.

## Conformance notes

- Bulk operation results carry `status` as the HTTP status code string, as
  in the RFC 7644 examples; an error's human-readable explanation is the
  `detail` of the SCIM error in the operation's `response`.
- Query results are computed in memory over the organization's members and
  groups; `scim.maxFilterResults` bounds the work.
- Not supported: `/Me` (501), nested groups, unversioned base URLs
  (`/scim/{org_id}`), addressing an organization by anything but its id.
