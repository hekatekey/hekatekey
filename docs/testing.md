# Testing

```sh
createdb hekatekey_test
export HEKATEKEY_TEST_DATABASE_URL=postgres://localhost/hekatekey_test
cargo test --workspace
```

Database tests create and drop their own scratch databases next to
`hekatekey_test` and are skipped when the variable is unset. It is read by
the tests only; the server reads no environment. In CI (`CI` set), a missing
backend fails the run instead
(`crates/hekatekey-storage-contract/tests/ci_backends.rs`).

Scenarios that every storage backend must pass are in
`crates/hekatekey-storage-contract`, written against the storage traits. Each
backend runs them from its own `tests/contract_e2e.rs`, or `tests/e2e/contract.rs`
in `hekatekey-mongodb`; those of `saml_contract!` only on a backend that stores
SAML, `saml_keycloak_contract!` with Keycloak realms, and
`saml_session_contract!` only with its sessions. A test that needs SQL,
or is about how DynamoDB is used, stays with its backend.

### The server's tests on a backend

The end-to-end tests of `hekatekey-server` get their database from
`hekatekey_server::testing::database`. The scheme of
`HEKATEKEY_TEST_DATABASE_URL` chooses the backend (`postgres://`,
`mongodb://`/`mongodb+srv://`, or a Firestore URL such as
`mongodb://<uid>.us-central1.firestore.goog:443/<db-id>?firestoreAuth=adc` or
`firestore://...`), and an unknown one is an error. On Firestore the database
name is fixed by Firestore, so each test wipes non-schema documents under a
process-wide lock instead of dropping the database, keeping the schema version
and indexes; files in `STILL_SQL` (which call `.pool()`) skip on non-SQL
backends. Without the variable a test says on standard error that it is
skipped; in CI it fails.

To add a backend:

1. Implement `TestBackend` for it in a file of its own next to
   `src/testing/postgres.rs`: create an empty database for one test, give its
   `Storage`, remove it, and make or see what no port of `Storage` can, such
   as a code whose time has passed or a secret stored in the clear.
2. Add its scheme to `open` in `src/testing/database.rs`, and its crate as an
   optional dependency of the `test-support` feature. The server itself
   depends on no backend.
3. Run `cargo test -p hekatekey-server` with a URL of it. The files named in
   `STILL_SQL`, in `src/testing/database.rs`, say that they are skipped. Any
   other file that uses SQL fails there, so that a green run covered every
   file not on that list.

`hekatekey serve` accepts a backend when all these tests pass on it and
`STILL_SQL` is empty.

The tests of `hekatekey-dynamodb` need DynamoDB Local, and are skipped
without it:

```sh
docker run -d -p 8000:8000 amazon/dynamodb-local
export HEKATEKEY_TEST_DYNAMODB_ENDPOINT=http://127.0.0.1:8000
```

DynamoDB Local has no transaction conflicts, index delay, table creation time
or point-in-time recovery. To test against the real service, in an account
where that is acceptable (it creates and deletes tables named
`hekatekey_test_*`):

```sh
eval "$(aws configure export-credentials --format env)"
AWS_REGION=us-east-1 HEKATEKEY_TEST_DYNAMODB_ENDPOINT=aws \
  cargo test -p hekatekey-dynamodb
```

It takes about five minutes from another continent. A test that fails leaves
its table behind.

The tests of `hekatekey-mongodb` need a MongoDB replica set that allows test
commands, for the failures they inject, and are skipped without it. They
initiate the set themselves:

```sh
mongod --dbpath "$(mktemp -d)" --bind_ip 127.0.0.1 --replSet rs0 \
  --setParameter enableTestCommands=1
export HEKATEKEY_TEST_MONGODB_URL='mongodb://127.0.0.1:27017/?replicaSet=rs0'
```

On a real Firestore Enterprise database, `tests/firestore_contract.rs` runs
the complete contract (all twenty contract macros and the clock-order
scenarios) with no scenario skipped, sequentially:

```sh
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/adc.json
export HEKATEKEY_TEST_FIRESTORE_URL='mongodb://<uid>.us-central1.firestore.goog:443/hekatekey-dev-mongo?loadBalanced=true&tls=true&retryWrites=false&firestoreAuth=adc'
cargo test -p hekatekey-mongodb --test firestore_contract -- --test-threads=1
```

## CLI & binary tests

- `crates/hekatekey/tests/cli.rs` starts the `hekatekey` binary, verifying
  `init`, `serve`, and `openapi --check` against PostgreSQL.

## Compliance coverage

Every normative requirement of a claimed specification is covered by a test
tagged `// req: <id>` or waived with a reason in
`docs/compliance/claims.yaml`:

```sh
python3 scripts/rfc_coverage.py --root .
```

## The hosted pages in a browser

`crates/hekatekey-server/tests/browser_e2e.rs` drives a real headless Chrome
through the hosted pages over the DevTools protocol — the authorization
endpoint's sign-in (and a wrong password), consent and declining it, the second factor,
the organization picker, `prompt=none`, `prompt=login`, `max_age=0`, the
error page for an unregistered redirect URI, `response_mode=form_post` (its
script runs under the page's CSP nonce), and an organization's theme and
custom stylesheet, light and dark; and the device verification and
backchannel approval pages end to end. The client is a loopback callback
server inside the test.

It is behind the `browser-tests` feature (it pulls in `chromiumoxide`) and
needs Chrome or Chromium installed; chromiumoxide finds it in the usual
places, or set `CHROME` to its path:

```sh
cargo test -p hekatekey-server --features browser-tests --test browser_e2e
```

It also signs out through the end-session endpoint: the confirmation, the
front-channel page loading the RP's logout iframe before returning to it,
the signed-out page, an unverifiable request, and "stay signed in".
An RP page on another loopback port frames the `check_session_iframe` and
checks its answers (`unchanged`, `changed` after a tampered state or a
sign-out, `error` for a malformed message or another origin).

Each page the browser sees is saved to `target/ui-screenshots/` (in the
workspace, whatever `CARGO_TARGET_DIR` says): `01-login.png` to
`09-themed-login-dark.png` for the authorization endpoint's pages,
`10-logout-confirm.png` to `14-logout-cancelled.png` for sign-out,
`30-device-code.png` to `36-device-code-pt-br.png` for the device
verification page (RFC 8628: entering a code, a wrong one, the consent with
the device warning and authorization details, the outcome, a code from
`verification_uri_complete`, declining, Portuguese), and
`40-approve-sign-in.png` to `44-approve-declined-dark.png` for a
backchannel (CIBA) approval an agent asked for (sign-in, the approval page
with the binding message and the payment it asks for, approving, and
declining in dark mode). The `browser` job in CI runs these tests and
keycloak-js in Chrome (`keycloak_js_e2e`), and keeps the screenshots as an
artifact.

## OpenID conformance suite

See `conformance/README.md`.
