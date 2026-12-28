# Desktop administration parity

Scope: the cross-platform Electron application in the separate
[`hekatekey/hekatekey-desktop`](https://github.com/hekatekey/hekatekey-desktop)
repository. These rows are **not included in the Core server totals**.

The Desktop project has its own
[live delegated-token audit matrix](https://github.com/hekatekey/hekatekey-desktop/blob/main/docs/live-audit-matrix.md),
which is the route-by-route source of truth. This page separates Desktop
progress from the embedded web console without treating test counts as a
compatibility percentage.

## Validated baseline

| Item | Current evidence |
|---|---|
| Source | Desktop `main` at `8cc9339` |
| Unit tests | 18 core + 13 Electron passed |
| Browser-driven E2E | 5/5 Playwright scenarios passed |
| Executable BDD | 51/51 scenarios and 283/283 steps passed; 13 features; 0 skipped |
| Build | Electron build passed |

## Capability view

| Surface | Status | Verified capability or remaining boundary |
|---|---|---|
| Sign-in and instances | implemented | Multiple instances, system-browser OAuth 2.1 + PKCE S256, nonce and issuer validation, sign-out and token revocation |
| Realms | partial | List, inspect and update; operator-only creation/deletion requires a first-party browser session |
| Users | partial | Search, create, profile, groups, realm/client/effective roles, credentials, unlock, reset email and session revocation; specialist Keycloak features still require route-by-route comparison |
| Groups and roles | partial | Group and subgroup management, members, role mappings, realm/client role CRUD, composites and role-user viewing |
| OIDC and SAML clients | partial | Client CRUD, secrets, service-account viewing, SAML SPs and certificate operations; Authorization Services and every Keycloak client tab are not covered by one broad status |
| Client scopes | partial | Realm and per-client default/optional scope management; mapper and scope parity is recorded in the live route audit |
| Events and keys | partial | Filtered login/admin events, events configuration, realm signing keys, push revocation and brute-force clear |
| Identity providers and LDAP | partial | Available against newer server builds; older servers return 404 and the application handles that boundary |
| Native operator administration | partial | Clear notices and browser handoff for operations that delegated application tokens cannot perform |
| CIBA, RAR, SSF and agent safety | implemented in covered flows | Human approvals, AI Agent Kill Switch, SSF and security mobile/desktop BDD scenarios |

## Compatibility rule

`implemented` here means the Desktop flow was exercised against its supported
server API. It does not mean that every field or tab of the equivalent Keycloak
Admin Console page exists. Full compatibility requires the live audit to cover
each Keycloak route and representation, including error behavior and delegated
access boundaries.
