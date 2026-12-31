# Hekatekey vs Keycloak benchmark

A reproducible load test of Hekatekey against Keycloak on the same machine,
under the same limits. Results and methodology are in
[`docs/performance.md`](../docs/performance.md).

[`aws/`](aws/README.md) runs the same scenarios on two EC2 hosts.

## What runs

Everything runs in Docker, one target at a time:

| container | image | limits (defaults) |
|---|---|---|
| `wsbench-hekatekey` | this repository's `Dockerfile` (release build of `hekatekey`) | `--cpus 2 --memory 2g` |
| `wsbench-keycloak` | `quay.io/keycloak/keycloak:latest`, optimized production build (`kc.sh build`, `start --optimized`, PostgreSQL) | `--cpus 2 --memory 2g` |
| `wsbench-pg-<target>` | `postgres:17-alpine`, one per target | `--cpus 2 --memory 1g` |
| k6 | `grafana/k6:latest`, joined to the server's network namespace (`127.0.0.1:8080`) | `--cpus 4` |

Both servers are configured alike by `setup.py`: one confidential client
(`client_secret_basic`) allowed `authorization_code` with PKCE S256,
`refresh_token` and `client_credentials`; one user with a password; access
tokens signed with ES256 and valid for an hour. Hekatekey's rate limits are
raised so that one load generator address is not throttled (Keycloak has
none by default); everything else is each product's default, including
Hekatekey's per-request access log at `info`.

## Scenarios (`k6/`)

| scenario | request |
|---|---|
| `discovery` | `GET` OpenID Provider metadata |
| `jwks` | `GET` the JWK Set |
| `client_credentials` | `POST` token, `grant_type=client_credentials`, HTTP Basic |
| `introspection` | `POST` introspect a user access token, HTTP Basic |
| `refresh` | `POST` token, `grant_type=refresh_token` (each VU redeems its own latest refresh token) |
| `userinfo` | `GET` UserInfo with a user access token |
| `authcode` | the whole authorization-code + PKCE flow with a fresh cookie jar: authorize, the hosted login page, credentials, consent if shown, the code exchange; latency is per flow |

Each scenario runs at every concurrency level (`LEVELS`, default `1 16 64`
constant VUs) for `DURATION` (default 20 s) after a `WARMUP` run (default
10 s) at the same level. Sign-ins needed by a scenario happen in k6
`setup()` and are excluded from the numbers. CPU and memory come from
`docker stats` sampled throughout the measured run.

## Running

Needs Docker, `curl` and Python 3 (standard library only).

```sh
bench/run.sh all                      # everything, both targets, then the report
```

or step by step:

```sh
bench/run.sh build
bench/run.sh up hekatekey && bench/run.sh setup hekatekey
bench/run.sh coldstart hekatekey 5
RESULTS=results/run1 bench/run.sh load hekatekey
bench/run.sh down hekatekey
bench/run.sh up keycloak && bench/run.sh setup keycloak
bench/run.sh coldstart keycloak 5
RESULTS=results/run1 bench/run.sh load keycloak
bench/run.sh down
python3 bench/report.py bench/out/results/run1
```

Knobs (environment): `BENCH_CPUS`, `BENCH_MEMORY`, `PG_CPUS`, `PG_MEMORY`,
`LOADGEN_CPUS`, `LEVELS`, `DURATION`, `WARMUP`, `SCENARIOS`, `RESULTS`,
`HEKATEKEY_IMAGE`, `KEYCLOAK_IMAGE`, `HEKATEKEY_SIGNING_ALG` (e.g. `ML-DSA-65`
to measure post-quantum signatures), `HEKATEKEY_SERVE_ARGS` (e.g.
`--log-level warn`), `HEKATEKEY_PORT` (18085), `KEYCLOAK_PORT` (18084).

A server that dies during a run (for example killed for exceeding its memory
limit) is restarted, and the run is recorded as `<scenario>-<vus>.crashed`;
the report shows it.

Everything the harness creates is under `bench/out/` (ignored by git) and
in containers named `wsbench-*`; `bench/run.sh down` removes them.

## Native & Post-Quantum benchmark (`local_bench.py`)

`bench/local_bench.py` runs directly against a compiled release `hekatekey`
binary using Python 3's standard library only (no Docker or k6 required). It
measures binary size, cold starts, idle/peak RSS, core HTTP & Keycloak-realm
endpoints (`/healthz`, discovery, JWKS, `/oauth/introspect`,
`/realms/{realm}/protocol/openid-connect/userinfo`), and the full signing
algorithm matrix (`ES256`, `RS256`, `ML-DSA-65`, `ML-DSA-87`) on
`client_credentials`.

```sh
cargo build --release --bin hekatekey

# PostgreSQL (native or containerized)
python3 bench/local_bench.py \
  --binary target/release/hekatekey \
  --database-url postgres://postgres:bench@127.0.0.1:5432/bench \
  --algorithms ES256,RS256,ML-DSA-65,ML-DSA-87 \
  --concurrency 1,16,64 \
  --duration 10

# Cloud Firestore Native Emulator
FIRESTORE_EMULATOR_HOST=127.0.0.1:8085 python3 bench/local_bench.py \
  --binary target/release/hekatekey \
  --database-url 'firestore://bench-project/(default)' \
  --algorithms ES256,ML-DSA-65 \
  --concurrency 1,8 \
  --duration 8

# External HTTP/HTTPS deployment (e.g. AWS Lambda Function URL)
python3 bench/local_bench.py \
  --external-url https://auth.example.com \
  --concurrency 1,8 \
  --requests-per-worker 25
```
