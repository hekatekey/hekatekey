# Embedded web console parity

Scope: the administration console served by `hekatekey-server` at `/console`.
This is the console implemented in `crates/hekatekey-server/static/console/`.
Desktop and native mobile applications are tracked separately.

These 29 rows are a surface-specific view of the **Admin console** section in
[operations.md](operations.md#admin-console). They are already included in the
Core total and must not be added to it again.

| Status | Rows |
|---|---:|
| Implemented | 0 |
| Different | 0 |
| Partial | 12 |
| Missing | 17 |
| **Total** | **29** |

| Open priority | Rows |
|---|---:|
| P0 | 0 |
| P1 | 21 |
| P2 | 8 |

The detailed per-feature rows and their source references remain in
[operations.md](operations.md#admin-console). A row may be changed only after
checking the embedded web console itself. Desktop E2E or BDD results do not
change these statuses.

Current evidence identifies these broad gaps: detailed client and user pages,
client scopes, custom realm roles, groups, identity providers, user federation,
authentication-flow editing, realm settings forms, and partial import/export
screens. Existing list, theme, event, session, key, and settings surfaces are
partial rather than complete Keycloak Admin Console replacements.
