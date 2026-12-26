# Contributing to Hekatekey

Thank you for helping. Issues and pull requests are welcome.

## Developer Certificate of Origin

Every commit must be signed off, certifying the
[Developer Certificate of Origin](https://developercertificate.org/)
(DCO 1.1):

> By making a contribution to this project, I certify that:
>
> (a) The contribution was created in whole or in part by me and I have the
> right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my
> knowledge, is covered under an appropriate open source license and I have
> the right under that license to submit that work with modifications,
> whether created in whole or in part by me, under the same open source
> license (unless I am permitted to submit under a different license), as
> indicated in the file; or
>
> (c) The contribution was provided directly to me by some other person who
> certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are
> public and that a record of the contribution (including all personal
> information I submit with it, including my sign-off) is maintained
> indefinitely and may be redistributed consistent with this project or the
> open source license(s) involved.

Sign off with `git commit -s`, which adds a line like:

```
Signed-off-by: Your Name <you@example.com>
```

Contributions are accepted under the repository license (Apache-2.0).

## Before you open a pull request

```sh
createdb hekatekey_test
export HEKATEKEY_TEST_DATABASE_URL=postgres://localhost/hekatekey_test
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p hekatekey -- openapi --check   # regenerate with `openapi` if you changed the API
```

## Before a release

- `main` is green in CI.
- The OpenID conformance suite ran on a commit of the release's minor
  version, with no FAILED module: `conformance/README.md`. Run it again,
  before tagging, for every new minor or major version, and for a patch that
  changes the authorization, token, logout, CIBA or Shared Signals
  endpoints, client authentication, token signing or the published metadata
  and keys.
- `docs/compliance/oidf-results/` records the commit and the date of that
  run, and the README the version it applies to.

## Ground rules

- **No configuration from the environment.** Runtime settings belong in the
  settings documents (`crates/hekatekey-server/src/settings.rs`), with a safe
  default, validation, a test, and an entry in `docs/configuration.md`.
- **The domain crate stays pure.** `hekatekey-identity` does no I/O; storage
  goes behind a trait with its Postgres implementation in
  `hekatekey-postgres`.
- **Organization scoping everywhere.** Every query on organization data
  filters by organization, and "exists in another organization" must be
  indistinguishable from "does not exist".
- **Secrets are hashed or sealed.** Passwords and client secrets with
  Argon2id, tokens stored only as hashes, private keys only encrypted. Never
  log a secret, a token or a session id.
- **Tests with real Postgres.** Storage and HTTP behaviour are tested
  against a real database, not mocks.
- Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`…).

Security issues go through [SECURITY.md](SECURITY.md), not public issues.
