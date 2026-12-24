# Storage ports: implementation plan

> **For agentic workers:** use superpowers:executing-plans. Steps use
> checkboxes for tracking.

**Goal:** let `hekatekey-server` run on any storage backend, with PostgreSQL
behaving exactly as before.

**Architecture:** the storage methods that had no trait get one in
`hekatekey-identity::storage`. `hekatekey-postgres` implements each by
delegating to its existing inherent method. The server holds an
`Arc<Storage>` of trait objects.

**Spec:** [`docs/dynamodb-design.md`](../../dynamodb-design.md), section 1 and
step 1 of section 13.

## Global constraints

- Backward compatible throughout. No change to the HTTP API, `openapi.json`,
  the command line, the schema, or any SQL statement.
- Every public path keeps compiling: `Pg*` types and their inherent methods,
  `hekatekey_postgres::{SettingsScope, UiAsset, ...}` (re-exported from their
  new home), `HekatekeyState::new(pool)`, `pool()`, each service's
  `new(pool)`, `OAuthClients::store()`, `SettingsCache::store()`.
- Existing tests pass unmodified, compared with the run at `58afb59`.
- No SQL and no `PgPool` in request handlers, Keycloak included.
- No `unsafe`; clippy with `-D warnings`, `cargo fmt --check`.

## Review focus

- A delegating method that calls itself: the inherent method must be named by
  its type (`PgX::method(self, ..)`), or it recurses forever.
- A trait default that hides a missing atomic guarantee: ports have no default
  methods, so a backend that forgets one does not compile.
- Audit written apart from refresh rotation: `exchange_recording` stays one
  call.
- `with_fetcher` and `with_settings_refresh` rebuild services: they must keep
  the configured storage, not fall back to PostgreSQL.
- `pool()` on another backend: panics with a message that names the cause;
  `postgres_pool()` returns an `Option`.

## Tasks

### 1. Port traits and their data types

**Files:** create `crates/hekatekey-identity/src/storage.rs`; modify its
`lib.rs`.

- [ ] Move the plain data types from `hekatekey-postgres`, and re-export them
      from their old paths.
- [ ] Define the traits with the inherent methods' exact signatures and
      documentation: `OidcStore`, `LogoutStore`, `UiStore`,
      `TokenBindingStore`, `SettingsStore`, `SealStore`, `Provisioner`,
      `InitialAccessTokenStore`, `JwtReplayStore`, `FederatedIdentityStore`,
      `SubjectSaltStore`, and the extensions `OAuthClientStorage`,
      `RefreshTokenStorage`, `MfaChallengeStorage`, `AdminStorage`.
- [ ] `cargo check -p hekatekey-identity`; commit.

### 2. PostgreSQL implements the ports

**Files:** create `crates/hekatekey-postgres/src/ports.rs`; test in
`crates/hekatekey-postgres/tests/ports_e2e.rs`.

- [ ] Test first: through `&dyn` ports, a replayed `jti` is refused, settings
      round-trip and increase their version, and account creation with a taken
      email fails and writes nothing.
- [ ] Implement by delegation; run the test; commit.

### 3. The server takes a `Storage`

**Files:** create `crates/hekatekey-server/src/storage.rs`; modify `state.rs`,
`settings.rs`, and the services in `auth`, `oauth`, `clients`, `ssf`,
`logout`, `scim`.

- [ ] Test first: a state built by `HekatekeyState::with_storage` from a
      PostgreSQL `Storage` serves sign-up and sign-in, and
      `postgres_pool()` is `None`.
- [ ] Add `Storage::postgres(pool)` and `HekatekeyState::with_storage`; turn
      the concrete fields into trait objects.
- [ ] Replace the SQL in `auth/routes.rs` and `ui/required_action.rs` with
      port methods.
- [ ] Full suite against the baseline; clippy; fmt; `openapi --check`; commit.

### 4. The Keycloak port

**Files:** create `crates/hekatekey-identity/src/keycloak_storage.rs`; modify
`keycloak_store.rs` and `keycloak_admin_store.rs` in `hekatekey-postgres`, and
`crates/hekatekey-server/src/keycloak/`.

- [ ] Define `KeycloakStore` from the 24 existing functions, plus one method
      for each operation now written as SQL in the server (roles, composites,
      realms, attributes, client extras, credentials).
- [ ] Move that SQL, unchanged, into `PgKeycloakStore`. The existing public
      functions stay.
- [ ] `Storage::keycloak` is an `Option`; mount the Keycloak routes only when
      it is present. Test that without it they answer 404.
- [ ] `grep -rn sqlx crates/hekatekey-server/src` finds only constructors,
      `pool()`, setup, the public error conversion and test support.
- [ ] Full suite against the baseline; clippy; fmt; commit.
