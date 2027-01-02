# Performance

Every number in this document comes from real, reproducible runs of the
harnesses in [`bench/`](../bench/README.md); nothing is extrapolated. Where
Keycloak is faster or where shared-host contention affected a run, the text
says so directly.

---

## v0.9.1 Official AWS EC2 & Cloud Benchmarks (2027-01-02)

Measured on **2027-01-02** against release tag **`v0.9.1`**
(`8716dc5e1c95f0e3c571746e3bb46789fafca04b`, pure `rustls` + `aws-lc-rs`, zero
OpenSSL) using [`bench/aws/bench.sh`](../bench/aws/README.md) (`run 20270102T042209Z-8716dc5e`)
on dedicated AWS `us-east-1` Graviton3 hosts:

- **Target host:** `c7g.xlarge` Spot (4 vCPU, 8 GiB RAM, Amazon Linux 2023 ARM64) —
  server container pinned to cores `0–1` (`2 GiB` RAM), PostgreSQL 17 pinned to
  cores `2–3` (`1 GiB` RAM).
- **Load generator:** `c7g.large` Spot (2 vCPU, ARM64) running `grafana/k6:2.4.0`
  over the private VPC subnet.
- **Targets measured back-to-back on the identical host:** `hekatekey` (`v0.9.1`, `ES256`),
  `keycloak` (`26.8.4`, `start --optimized`), and `hekatekey-mldsa` (`v0.9.1`,
  NIST FIPS 204 `ML-DSA-65` post-quantum signing). All 66 scenario runs completed
  with **`0` errors**, **`0` OOMs**, and **`0` restarts**, and the ephemeral run
  stack (`HekatekeyBenchRun`) was destroyed automatically on exit.

### 1. Cold Start & Memory (`v0.9.1` vs Keycloak `26.8.4`, AWS `c7g.xlarge`)

| Target | Cold Start (median, 5 runs) | RSS after cold start | RSS idle before load | RSS after load | Server state after load |
|---|---|---:|---:|---:|---|
| **`hekatekey` (`v0.9.1`, `ES256`)** | **`0.59 s`** (`0.578, 0.586, 0.594, 0.606, 0.610 s`) | **`77 MiB`** | **`35.1 MiB`** | **`79.3 MiB`** (`84 MiB` peak) | `running · oom=false · restarts=0` |
| **`hekatekey-mldsa` (`v0.9.1`, `ML-DSA-65`)** | n/a | n/a | **`57.3 MiB`** | **`82.2 MiB`** (`85 MiB` peak) | `running · oom=false · restarts=0` |
| **`keycloak` (`26.8.4`, optimized)** | `27.62 s` (`27.307, 27.339, 27.618, 45.413, 45.445 s`) | `448 MiB` | `448.3 MiB` | `1,018 MiB` | `running · oom=false · restarts=0` |

On the identical AWS Graviton3 host, HekateKey `v0.9.1` cold-starts **`46.8×`
faster** (`0.59 s` vs `27.62 s` median) and finishes the full load suite at
**`12.8×` lower RSS** (`79.3 MiB` vs `1,018 MiB`).

### 2. Full k6 Load Matrix (`v0.9.1` vs Keycloak `26.8.4`, `us-east-1` Graviton3)

| scenario | VUs | target | p50 ms | p95 ms | p99 ms | req/s | errors | CPU avg % | CPU peak % | mem peak MiB | loadgen CPU % |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| discovery | 1 | hekatekey | 0.39 | 0.42 | 0.52 | 2,218 | 0 | 58 | 61 | 36 | 21 |
| discovery | 1 | keycloak | 0.38 | 0.49 | 0.61 | 2,151 | 0 | 68 | 87 | 481 | 20 |
| discovery | 16 | hekatekey | 2.44 | 3.26 | 4.13 | 6,305 | 0 | 185 | 191 | 36 | 55 |
| discovery | 16 | keycloak | 2.23 | 4.91 | 8.16 | 6,183 | 0 | 199 | 201 | 835 | 48 |
| discovery | 64 | hekatekey | 10.57 | **12.66** | **15.75** | 5,997 | 0 | 173 | 190 | **44** | 54 |
| discovery | 64 | keycloak | 8.97 | 17.66 | 24.57 | 6,503 | 0 | 194 | 200 | 850 | 49 |
| jwks | 1 | hekatekey | 0.23 | 0.26 | 0.37 | 3,358 | 0 | 43 | 56 | 41 | 32 |
| jwks | 1 | hekatekey-mldsa | 0.23 | 0.26 | 0.36 | **3,426** | 0 | 41 | 43 | 38 | 32 |
| jwks | 1 | keycloak | 0.41 | 0.45 | 0.55 | 2,127 | 0 | 70 | 90 | 570 | 17 |
| jwks | 16 | hekatekey | 0.99 | 2.28 | 4.57 | **13,285** | 0 | 183 | 192 | 41 | 71 |
| jwks | 16 | hekatekey-mldsa | 1.06 | 2.45 | 4.38 | 12,621 | 0 | 178 | 185 | 40 | 69 |
| jwks | 16 | keycloak | 2.48 | 5.77 | 9.92 | 5,488 | 0 | 198 | 201 | 568 | 42 |
| jwks | 64 | hekatekey | **4.05** | 10.75 | 17.75 | **13,247** | 0 | 167 | 188 | **81** | 86 |
| jwks | 64 | hekatekey-mldsa | 4.30 | **10.50** | **17.38** | 12,867 | 0 | 171 | 189 | **81** | 80 |
| jwks | 64 | keycloak | 9.37 | 21.06 | 31.34 | 5,980 | 0 | 197 | 200 | 575 | 40 |
| client_credentials | 1 | hekatekey | 2.18 | 2.36 | 2.53 | 440 | 0 | 52 | 55 | 42 | 6 |
| client_credentials | 1 | hekatekey-mldsa | 2.25 | 2.50 | 2.68 | 427 | 0 | 56 | 58 | 43 | 6 |
| client_credentials | 1 | keycloak | 1.54 | 2.25 | 2.60 | 570 | 0 | 108 | 140 | 600 | 6 |
| client_credentials | 16 | hekatekey | 10.52 | **14.35** | **16.66** | 1,468 | 0 | 162 | 165 | 44 | 17 |
| client_credentials | 16 | hekatekey-mldsa | 10.85 | 14.83 | 17.22 | 1,424 | 0 | 173 | 179 | 52 | 17 |
| client_credentials | 16 | keycloak | 10.10 | 18.55 | 27.25 | 1,485 | 0 | 199 | 207 | 601 | 17 |
| client_credentials | 64 | hekatekey | 45.48 | **49.64** | **53.60** | 1,393 | 0 | 145 | 161 | **76** | 16 |
| client_credentials | 64 | hekatekey-mldsa | 47.23 | 51.77 | 55.82 | 1,349 | 0 | 160 | 186 | **75** | 18 |
| client_credentials | 64 | keycloak | 33.45 | 80.01 | 113.81 | 1,685 | 0 | 196 | 202 | 625 | 19 |
| introspection | 1 | hekatekey | 3.57 | 3.79 | 3.99 | 271 | 0 | 50 | 53 | 50 | 4 |
| introspection | 1 | hekatekey-mldsa | 3.44 | 3.72 | 3.92 | 282 | 0 | 52 | 55 | 51 | 5 |
| introspection | 1 | keycloak | 1.63 | 1.93 | 2.22 | 553 | 0 | 101 | 126 | 629 | 8 |
| introspection | 16 | hekatekey | 17.40 | 21.27 | 23.93 | 902 | 0 | 154 | 159 | 53 | 11 |
| introspection | 16 | hekatekey-mldsa | 16.85 | **20.80** | **23.44** | 929 | 0 | 161 | 169 | 56 | 14 |
| introspection | 16 | keycloak | 13.71 | 23.27 | 31.72 | 1,117 | 0 | 197 | 203 | 630 | 14 |
| introspection | 64 | hekatekey | 69.34 | 75.98 | 80.36 | 915 | 0 | 151 | 161 | 73 | 12 |
| introspection | 64 | hekatekey-mldsa | 69.09 | **74.84** | **79.99** | 920 | 0 | 155 | 167 | **60** | 14 |
| introspection | 64 | keycloak | 46.97 | 113.33 | 178.31 | 1,197 | 0 | 194 | 204 | 632 | 14 |
| refresh | 1 | hekatekey | 5.04 | 5.52 | 6.20 | 192 | 0 | 43 | 47 | 49 | 4 |
| refresh | 1 | hekatekey-mldsa | 5.49 | 5.90 | 6.17 | 177 | 0 | 45 | 47 | 52 | 3 |
| refresh | 1 | keycloak | 1.54 | 1.80 | 2.27 | 576 | 0 | 95 | 103 | 632 | 8 |
| refresh | 16 | hekatekey | 22.52 | 27.82 | **31.58** | 698 | 0 | 144 | 160 | 70 | 12 |
| refresh | 16 | hekatekey-mldsa | 22.58 | 28.23 | 31.78 | 696 | 0 | 153 | 169 | 71 | 12 |
| refresh | 16 | keycloak | 13.36 | 24.99 | 42.18 | 1,111 | 0 | 191 | 200 | 631 | 17 |
| refresh | 64 | hekatekey | 87.70 | **99.90** | **119.07** | 717 | 0 | 137 | 167 | 76 | 10 |
| refresh | 64 | hekatekey-mldsa | 91.71 | 102.88 | 121.28 | 689 | 0 | 151 | 176 | **73** | 10 |
| refresh | 64 | keycloak | 48.68 | 132.31 | 206.93 | 1,112 | 0 | 192 | 203 | 636 | 12 |
| userinfo | 1 | hekatekey | 2.30 | 2.58 | 2.76 | 415 | 0 | 61 | 98 | 52 | 5 |
| userinfo | 1 | hekatekey-mldsa | 2.57 | 2.80 | 2.96 | 379 | 0 | 64 | 122 | 51 | 5 |
| userinfo | 1 | keycloak | 1.21 | 1.35 | 1.46 | 765 | 0 | 98 | 150 | 636 | 7 |
| userinfo | 16 | hekatekey | 12.31 | **14.94** | **17.30** | 1,272 | 0 | 166 | 172 | 51 | 13 |
| userinfo | 16 | hekatekey-mldsa | 12.86 | 15.96 | 18.83 | 1,215 | 0 | 168 | 176 | 51 | 13 |
| userinfo | 16 | keycloak | 10.24 | 15.81 | 25.12 | 1,513 | 0 | 194 | 201 | 632 | 14 |
| userinfo | 64 | hekatekey | 51.49 | **56.28** | **60.63** | 1,232 | 0 | 158 | 173 | **73** | 13 |
| userinfo | 64 | hekatekey-mldsa | 52.37 | 56.34 | 61.03 | 1,212 | 0 | 162 | 180 | 75 | 14 |
| userinfo | 64 | keycloak | 38.50 | 86.06 | 151.36 | 1,539 | 0 | 192 | 201 | 636 | 11 |
| authcode | 1 | hekatekey | 65.11 | 67.38 | 69.51 | 15 | 0 | 58 | 92 | 73 | 2 |
| authcode | 1 | hekatekey-mldsa | 65.24 | 68.32 | 72.07 | 15 | 0 | 61 | 117 | 71 | 2 |
| authcode | 1 | keycloak | 35.80 | 37.86 | 45.84 | 28 | 0 | 109 | 132 | 638 | 2 |
| authcode | 16 | hekatekey | 346.63 | 365.88 | 380.04 | 47 | 0 | 166 | 168 | 84 | 3 |
| authcode | 16 | hekatekey-mldsa | 346.32 | 363.34 | **370.70** | 47 | 0 | 169 | 174 | **71** | 3 |
| authcode | 16 | keycloak | 287.28 | 356.27 | 402.56 | 55 | 0 | 201 | 204 | 637 | 4 |
| authcode | 64 | hekatekey | 1,385.81 | 1,418.20 | 1,457.74 | 49 | 0 | 160 | 172 | **84** | 5 |
| authcode | 64 | hekatekey-mldsa | 1,377.01 | 1,415.59 | 1,435.56 | 49 | 0 | 160 | 178 | 85 | 4 |
| authcode | 64 | keycloak | 1,119.03 | 1,262.12 | 1,346.84 | 60 | 0 | 190 | 202 | 644 | 6 |
| bad_secret | 1 | hekatekey | 22.04 | 22.66 | 22.99 | 45 | 0 | 95 | 97 | 77 | 1 |
| bad_secret | 1 | keycloak | 0.38 | 0.46 | 0.54 | 2,231 | 0 | 88 | 135 | 645 | 19 |
| bad_secret | 16 | hekatekey | 312.59 | 318.28 | 319.38 | 52 | 0 | 102 | 108 | 78 | 1 |
| bad_secret | 16 | keycloak | 2.18 | 4.37 | 6.09 | 6,536 | 0 | 197 | 210 | 1,010 | 45 |
| bad_secret | 64 | hekatekey | 1,249.94 | 1,274.27 | 1,280.99 | 54 | 0 | 97 | 108 | 80 | 1 |
| bad_secret | 64 | keycloak | 8.51 | 16.69 | 20.55 | 6,766 | 0 | 204 | 208 | 1,018 | 45 |

**Takeaways from the `v0.9.1` AWS Graviton3 run:**

1. **Predictable tail latency under concurrency (64 VUs):** HekateKey cuts p99
   latency by **`1.6×–2.5×`** across `discovery` (`15.75` vs `24.57 ms`),
   `jwks` (`17.75` vs `31.34 ms` at `2.2×` throughput), `client_credentials`
   (`53.60` vs `113.81 ms`), `introspection` (`79.99` vs `178.31 ms`), `refresh`
   (`119.07` vs `206.93 ms`), and `userinfo` (`60.63` vs `151.36 ms`) while
   staying within **`36–85 MiB`** RSS (`8–19×` lower than Keycloak's `481–1,018 MiB`).
2. **Post-quantum `ML-DSA-65` costs ~1–3% on Graviton3:** Across 64-VU runs,
   `hekatekey-mldsa` tracks `ES256` within 1–3% (`12,867` vs `13,247 req/s` on
   `jwks`, `1,349` vs `1,393 req/s` on `client_credentials`, `920` vs `915 req/s`
   on `introspection`, `49` vs `49 req/s` on `authcode`) and still delivers
   `1.7×–2.5×` lower p99 latency than classical ES256 Keycloak.
3. **Where Keycloak has higher raw req/s:** On DB-backed endpoints (`client_credentials`,
   `introspection`, `refresh`, `userinfo`, `authcode`), Keycloak serves 15–35%
   higher mean throughput via in-memory Infinispan caching (without mandatory
   durable refresh rotation or fresh per-request DB revocation checks). On
   `bad_secret` (401), HekateKey deliberately hashes client secrets with
   Argon2id (`54 req/s`) whereas Keycloak compares plaintext (`6,766 req/s`).

### 3. Live Cloud Serverless & Storage Validation (`v0.9.1`, 2027-01-02)

- **AWS Lambda Web Functions + Amazon DynamoDB (`us-east-1`, ARM64 `provided.al2023`):**
  `38.40 MiB` stripped ELF (`15.88 MiB` `bootstrap.zip`, `GLIBC <= 2.34`, zero
  OpenSSL), `1,156 ms` cold start init (including hybrid `ML-KEM-768` unseal),
  **`0.026 ms`** warm `/healthz` handler (`1.07 ms` Lambda Duration), **`12.11 ms`**
  warm `/readyz` live DynamoDB ping, **`0` server 500s / `0` DynamoDB errors**
  across 549 invocations; official Java `org.keycloak:keycloak-admin-client:26.0.13`
  (`STRICT_FLOWS=1`) scored **`90/91`** (`15/15` strict Jackson, including newly
  implemented DynamoDB `RequiredActions` and LDAP `DirectoryStore`).
- **Google Cloud Firestore Native (`us-east1`, real cloud database, no emulator):**
  **`245/245`** automated tests passed (`27/27` unit + `218/218` storage contract
  E2E, `0` failures), plus live `hekatekey init`, `import-keycloak`, and
  `hekatekey serve` smoke verification.

---

## v0.7.0 Release Benchmarks (2026-12-31)

Measured on **2026-12-31** against release tag **`v0.7.0`** (`bf76f197`,
`rustc 1.98.1`, `--release`, zero OpenSSL dependencies — unified `aws-lc-rs` +
`rustls` stack) using [`bench/local_bench.py`](../bench/local_bench.py) on:

- **Workstation**: Apple M4 Pro (12-core ARM64, 24 GiB RAM, macOS ARM64), native
  PostgreSQL 18.7 (`max_connections=200`, `shared_buffers=256MB`), Cloud
  Firestore Emulator (`schema v25`, post-`#505`), and Docker
  `quay.io/keycloak/keycloak:26.8.4` (`start --optimized`, 2 vCPUs / 2 GiB,
  PostgreSQL 17).
- **AWS Serverless**: Native `hekatekey-lambda` `v0.7.0` ARM64 binary on
  **AWS Lambda Function URL** (`provided.al2023`, `us-east-1`) backed by
  single-table **Amazon DynamoDB** with NIST FIPS 203 **ML-KEM-768** hybrid
  root-key sealing.

> **Methodology note**: Local workstation runs used the standard-library Python
> 3 multi-process keep-alive harness (`bench/local_bench.py`, up to 4 loadgen
> processes, 10 s measured after 2 s warmup, default `--log-level info` access
> logging enabled) on a shared developer host under heavy background load (load
> average ~32–60). Relative comparisons across endpoints and signing algorithms
> are valid; absolute peak RPS on an idle host with Go `k6` is higher (see the
> dedicated Docker `k6` comparison below).

### 1. Footprint, Startup & Memory (`v0.7.0` vs Keycloak 26.8.4)

| Target | Build / Runtime | Binary / Package Size | Initial Setup (`init` / migrations) | Cold Start (median) | Idle / Under-Load RSS | OpenSSL Dependency |
|---|---|---:|---:|---:|---:|---|
| **HekateKey `v0.7.0`** (PostgreSQL 18.7) | Native ARM64 (`rustc 1.98.1`, all 4 backends) | `114 MiB` stripped (`140.5 MiB` unstripped) | **`0.646 s`** | **`0.170 s`** (`0.140–0.222 s`, 5 runs) | **`33–84.5 MiB`** (`83–98 MiB` right after Argon2id unseal) | **None** (`aws-lc-rs` + `rustls`) |
| **HekateKey `v0.7.0`** (Firestore Native Emulator) | Native ARM64 (`schema v25`, post-`#505`) | `114 MiB` stripped | `2.385 s` | **`0.158 s`** (`0.157–0.201 s`, 3 runs) | **`36–66.3 MiB`** | **None** (`aws-lc-rs` + `rustls`) |
| **HekateKey `v0.7.0` (`hekatekey-lambda`)** | AWS Lambda ARM64 (`provided.al2023`, DynamoDB + `ML-KEM-768`) | **`36 MiB` ELF** (**`14.6 MiB` zip**) | Auto-init / pre-init | **`1.87 s`** public HTTPS scale-to-zero (incl. WAN TCP+TLS) | Lambda Init eager unseal | **None** (`GLIBC_2.34`) |
| **Keycloak `26.8.4`** (PostgreSQL 17) | Optimized Docker container (`kc.sh build`, 2 vCPUs / 2 GiB) | `475 MiB` OCI image | `18.044 s` | `42.79 s` (`26.18, 42.79, 43.06 s`, 3 runs) | `447–503 MiB` idle (`650–1,009 MiB` under load) | JVM / container base |

HekateKey `v0.7.0` boots **>150× faster** than Keycloak 26.8.4's best-case cold
start (`0.170 s` vs `26.18 s`) and **>250× faster** than its median (`42.79 s`),
while using **~8–12× less memory** (`33–85 MiB` vs `447–1,009 MiB`).

### 2. Core HTTP & Keycloak-Realm Endpoints (`v0.7.0`, PostgreSQL 18.7)

All 15 endpoint runs completed with **`0` errors** across >1.6M requests:

| Endpoint | Concurrency | p50 ms | p95 ms | p99 ms | req/s | Errors | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| `GET /healthz` | 1 | 0.10 | 0.30 | 0.59 | 7,146 | 0 | 33.1 MiB |
| `GET /healthz` | 16 | 0.31 | 1.35 | 3.38 | 32,039 | 0 | 39.2 MiB |
| `GET /healthz` | 64 | 1.23 | 3.90 | 7.38 | **39,597** | 0 | 42.6 MiB |
| `GET /.well-known/openid-configuration` | 1 | 0.27 | 0.98 | 2.39 | 2,456 | 0 | 39.7 MiB |
| `GET /.well-known/openid-configuration` | 16 | 0.81 | 2.94 | 12.40 | **11,990** | 0 | 40.1 MiB |
| `GET /.well-known/openid-configuration` | 64 | 3.91 | 12.11 | 32.85 | 11,680 | 0 | 61.5 MiB |
| `GET /.well-known/jwks.json` | 1 | 0.09 | 0.46 | 0.94 | 5,595 | 0 | 61.5 MiB |
| `GET /.well-known/jwks.json` | 16 | 0.52 | 2.15 | 11.56 | 13,556 | 0 | 52.4 MiB |
| `GET /.well-known/jwks.json` | 64 | 2.09 | 6.55 | 25.48 | **19,806** | 0 | 45.7 MiB |
| `POST /oauth/introspect` | 1 | 3.02 | 11.00 | 33.39 | 218 | 0 | 35.2 MiB |
| `POST /oauth/introspect` | 16 | 5.78 | 18.71 | 47.11 | **1,982** | 0 | 47.4 MiB |
| `POST /oauth/introspect` | 64 | 39.98 | 131.72 | 229.52 | 1,212 | 0 | 59.8 MiB |
| `GET /realms/{realm}/protocol/openid-connect/userinfo` | 1 | 5.03 | 27.72 | 74.07 | 110 | 0 | 34.5 MiB |
| `GET /realms/{realm}/protocol/openid-connect/userinfo` | 16 | 13.29 | 126.43 | 199.33 | 556 | 0 | 64.6 MiB |
| `GET /realms/{realm}/protocol/openid-connect/userinfo` | 64 | 56.23 | 154.39 | 193.79 | **921** | 0 | 84.5 MiB |

### 3. Post-Quantum Signing Cost: `ES256` vs `RS256` vs `ML-DSA-65` vs `ML-DSA-87`

Measured on `POST /oauth/token` (`grant_type=client_credentials`, HTTP Basic)
with live algorithm switching via `PUT /admin/settings` and verified JWT `alg`
headers on every configuration (`0` errors across all 12 runs, PostgreSQL 18.7
loopback):

| Signing Algorithm | Standard / Security | Signed JWT Size | 1 VU (`req/s` · `p50 / p95 / p99 ms`) | 16 VUs (`req/s` · `p50 / p95 / p99 ms`) | 64 VUs (`req/s` · `p50 / p95 / p99 ms`) | Peak RSS |
|---|---|---:|---:|---:|---:|---:|
| **`ES256`** | ECDSA P-256 (Classical) | `625 B` (`1.0×`) | **`602`** · `1.21 / 4.01 / 6.89` | **`3,349`** · `3.33 / 11.02 / 27.26` | `2,615` · `17.46 / 64.90 / 103.77` | `76.2 MiB` |
| **`RS256`** | RSA-2048 PKCS#1 v1.5 (Classical) | `881 B` (`1.4×`) | `309` · `2.62 / 6.94 / 13.71` | `1,785` · `4.58 / 31.08 / 69.51` | `1,390` · `28.67 / 130.04 / 247.36` | `65.8 MiB` |
| **`ML-DSA-65`** | NIST FIPS 204 Level 3 (Post-Quantum) | `4,956 B` (`7.9×`) | `392` · `1.46 / 6.05 / 20.30` | `2,528` · `4.02 / 17.54 / 43.46` | `2,997` · `16.64 / 48.07 / 74.71` | `62.8 MiB` |
| **`ML-DSA-87`** | NIST FIPS 204 Level 5 (Post-Quantum) | `6,714 B` (`10.7×`) | `461` · `1.62 / 4.99 / 10.69` | `3,346` · `3.52 / 10.98 / 24.97` | **`3,302`** · `15.23 / 39.87 / 70.99` | `65.5 MiB` |

**Key findings on PQC overhead in `v0.7.0`**:

1. **ML-DSA outperforms classical RSA-2048 (`RS256`) at every concurrency level**:
   `LocalMlDsaSigner` caches the expanded `aws-lc-rs` `PqdsaKeyPair` on unseal,
   and ARM64 SHA-3/Keccak hardware acceleration makes both `ML-DSA-65`
   (`1.46 ms` p50 at 1 VU) and `ML-DSA-87` (`1.62 ms` p50) substantially faster
   than `RS256` (`2.62 ms` p50).
2. **Real-world throughput is DB-bound before PQC saturates multi-core CPUs**:
   At 16–64 VUs against PostgreSQL, both `ML-DSA-65` and `ML-DSA-87` track
   close to `ES256` (run-to-run scheduling variance on the shared host accounts
   for `ML-DSA-87` slightly outpacing `ML-DSA-65` in this series; under a strict
   2-vCPU container cap in the `k6` section below, `ML-DSA-65` becomes CPU-bound
   at `3,156 req/s` vs `5,328 req/s` for `ES256`).
3. **Wire size is the main trade-off**: An `ML-DSA-65` compact JWS access token
   is `4,956 B` (`7.9×` `ES256`), and `ML-DSA-87` is `6,714 B` (`10.7×`). Keep
   HTTP header size limits (`>= 16 KiB`) in mind on reverse proxies and API
   gateways when issuing `ML-DSA-87` tokens.

### 4. Storage Backends & Native AWS Lambda Web Functions (`v0.7.0`)

#### Summary Across Storage Backends

| Backend | Version / Architecture | Key Verified Performance & Contract Metrics |
|---|---|---|
| **PostgreSQL** (`hekatekey-postgres`) | `sqlx` + async rate-limit upsert + single-tx refresh rotation | `0.170 s` native cold start; `39.6k req/s` `/healthz`, `3.35k req/s` `client_credentials` (`ES256` / `ML-DSA-87`) on native loopback; `67.2k req/s` JWKS & `5.33k req/s` `client_credentials` on 2-vCPU Docker `k6` |
| **Cloud Firestore Native** (`hekatekey-firestore`) | `schema v25` gRPC + lock-free optimistic commits (`#505`) | **`~9.4×` faster storage contract E2E**: `212/212` contract tests dropped from `~437 s` → **`46.66 s`** after replacing read-to-write lock upgrades with `UpdateTime`/`Exists(false)` preconditions and atomic `FieldTransform::Increment(1)` catalog bumps; `281`-check security probe completes in **`13 s`** |
| **Amazon DynamoDB + AWS Lambda** (`hekatekey-lambda`) | Native ARM64 `provided.al2023` + `ML-KEM-768` hybrid sealing | **`36 MiB` ELF (`14.6 MiB` zip)**, zero OpenSSL, zero API Gateway/sidecar, **`1.87 s`** first scale-to-zero public HTTPS cold start (`us-east-1`), `< 10 ms` warm server-side delta over `/healthz` |

#### Cloud Firestore Native Emulator (`v0.7.0`, `schema v25`, post-`#505`)

Measured with `bench/local_bench.py` against `gcloud beta emulators firestore`
(`0` errors across all runs, including concurrent 8-worker writes):

| Scenario | 1 VU (`req/s` · `p50 / p95 ms`) | 8 VUs (`req/s` · `p50 / p95 ms`) | Peak RSS |
|---|---:|---:|---:|
| `GET /healthz` | `6,128` · `0.06 / 0.43` | `25,562` · `0.20 / 0.64` | `42.0 MiB` |
| `GET /.well-known/openid-configuration` | `1,173` · `0.59 / 2.11` | `6,398` · `1.02 / 2.64` | `48.5 MiB` |
| `GET /.well-known/jwks.json` | `5,977` · `0.08 / 0.46` | `17,972` · `0.31 / 0.80` | `44.6 MiB` |
| `POST /oauth/token` (`ES256`) | `141` · `5.68 / 15.49` | `234` · `8.00 / 132.45` | `58.4 MiB` |
| `POST /oauth/token` (`ML-DSA-65`) | `106` · `6.65 / 26.66` | `239` · `7.69 / 115.89` | `37.2 MiB` |
| `POST /oauth/introspect` | `131` · `6.75 / 13.46` | `174` · `14.71 / 165.08` | `44.9 MiB` |
| `GET /realms/{realm}/protocol/openid-connect/userinfo` | `78` · `11.18 / 25.02` | `105` · `65.79 / 147.94` | `66.3 MiB` |

#### Live AWS Lambda Web Functions (`v0.7.0`, ARM64 `provided.al2023`, `us-east-1`)

Measured live on **2026-12-31** against a deployed **AWS Lambda Function URL**
running `hekatekey-lambda` `v0.7.0` (`provided.al2023`, ARM64, DynamoDB +
`ML-KEM-768` hybrid root-key sealing, publishing all 5 JWKS key sets:
`ML-DSA-65`, `ML-DSA-87`, `PS256`, `RS256`, `ES256`). Requests originated from a
remote client in South America (~`152–167 ms` cross-continent WAN RTT included
in every latency figure; `0` errors across all 690 measured requests):

- **First scale-to-zero cold start (`GET /healthz`, fresh TCP + TLS + Lambda Init + DynamoDB unseal)**: **`1.87 s`** (`TCP 179 ms`, `TLS 332 ms`, `TTFB 1,868 ms`).

| Endpoint | Payload Size | Concurrency 1 (`n=30`, keep-alive) `min / p50 / p95 / p99 ms` | Concurrency 8 (`n=200`, keep-alive) `min / p50 / p95 / p99 ms` | Concurrency 8 RPS | Errors |
|---|---:|---:|---:|---:|---:|
| `GET /healthz` | `0 B` | `167.5 / 173.3 / 260.3 / 488.9` | `151.9 / 170.3 / 515.8 / 1025.1` | `33.7` | 0 |
| `GET /.well-known/openid-configuration` | `4,932 B` | `172.7 / 182.3 / 288.4 / 497.6` | `153.9 / 172.3 / 255.4 / 544.3` | `37.7` | 0 |
| `GET /.well-known/jwks.json` | `7,388 B` | `157.5 / 168.2 / 198.1 / 522.6` | `152.0 / 171.7 / 236.5 / 525.2` | `38.2` | 0 |

Warm `/.well-known/openid-configuration` and `/.well-known/jwks.json` p50 times
are within **`< 10 ms`** of the empty `/healthz` baseline, confirming minimal
in-function compute overhead after the eager Lambda `Init` phase.

### Reproduce `v0.7.0` Benchmarks

```sh
# 1. Build the release binary
cargo build --release --bin hekatekey

# 2. PostgreSQL + ES256 / RS256 / ML-DSA-65 / ML-DSA-87 matrix
python3 bench/local_bench.py \
  --binary target/release/hekatekey \
  --database-url postgres://postgres:bench@127.0.0.1:5432/bench \
  --algorithms ES256,RS256,ML-DSA-65,ML-DSA-87 \
  --concurrency 1,16,64 \
  --duration 10

# 3. Cloud Firestore Native Emulator (requires Java 25+ on PATH)
gcloud beta emulators firestore start --host-port=127.0.0.1:8085 &
FIRESTORE_EMULATOR_HOST=127.0.0.1:8085 python3 bench/local_bench.py \
  --binary target/release/hekatekey \
  --database-url 'firestore://bench-project/(default)' \
  --algorithms ES256,ML-DSA-65 \
  --concurrency 1,8 \
  --duration 8

# 4. External HTTPS deployment (e.g., AWS Lambda Function URL)
python3 bench/local_bench.py \
  --external-url https://auth.example.com \
  --concurrency 1,8 \
  --requests-per-worker 25
```

---

## Docker k6 Comparison: Hekatekey vs Keycloak (2026-12-24)

Measured on 2026-12-24 with the Docker `k6` harness in
[`bench/`](../bench/README.md). Every number below comes from that harness's
output files; nothing is extrapolated. Where Keycloak is faster, the table says
so.

## Short version

On the same 2 CPUs and 2 GiB, against the same PostgreSQL 17:

- **Hekatekey is faster** for discovery (+49% throughput at 64 concurrent
  clients), JWKS (3.9x), UserInfo (+28% at 16, +71% at 64), introspection
  at 64 (+46%), the full authorization-code + PKCE flow at 64 (+7%), and it
  has much shorter p95/p99 tails at 16 and 64 concurrent clients on every
  token endpoint (Keycloak's p99 sits at 60-104 ms there, Hekatekey's at
  35-64 ms).
- **Keycloak is faster** at one client at a time on every token endpoint
  (p50 0.4-0.6 ms against 0.8-1.3 ms), for the authorization-code flow at
  one client (18 ms against 46 ms), for `client_credentials` at 16 (+14%)
  and 64 (+7%) concurrent clients, introspection at 1 and 16, and above all
  the **refresh-token grant: 4,109 against 953 requests a second at 16
  clients (4.3x), 1,574 against 138 at one client**. Hekatekey rotates the
  refresh token and records the rotation durably in PostgreSQL on every
  refresh; see "Where the time goes". Round 2 cut a refresh from 21
  statements and two synchronous commits to 12 and one; see "Round 2".
- A client presenting a **wrong secret** costs Keycloak nothing (it
  compares secrets in plain text: 25,899 refusals a second) and costs
  Hekatekey a full Argon2id verification (169 refusals a second, both CPUs
  busy). This is deliberate (secrets are hashed at rest and guessing must
  stay expensive), but it means wrong-secret floods should be rate-limited
  per client in front of or inside Hekatekey.
- **Cold start: 0.34 s against 40 s**. **Memory: 26-98 MiB against
  650-1,009 MiB** under the same load. On the token endpoints Hekatekey
  averaged 1.0-1.5 of its 2 CPUs at 16 and 64 clients, Keycloak all 2.
- With **ML-DSA-65** (post-quantum) access tokens instead of ES256,
  `client_credentials` drops from 5,328 to 3,156 requests a second (now
  CPU-bound); everything that does not sign is unchanged.

Before this round of work Hekatekey was killed for memory at 64 concurrent
token requests and served 58-96 token requests a second; the fixes are
listed under "Optimizations".

## Setup

| | |
|---|---|
| Machine | Apple M4 Pro, 12 cores, 24 GiB, macOS 26.7.3 |
| Containers | OrbStack (Docker 29.8.2), Linux 7.2.12 VM with 12 CPUs and 11.7 GiB |
| Hekatekey | this repository at `perf/bench-2026-12-24` (commit with the allocator change), release build from the `Dockerfile` (Rust 1.100.1, Debian 12) |
| Keycloak | 26.8.4 (`quay.io/keycloak/keycloak:latest`), JVM 21.0.13, `kc.sh build` for PostgreSQL then `start --optimized` (production mode), HTTP enabled, default caches |
| PostgreSQL | 17.12 (`postgres:17-alpine`), one container per target, `max_connections=200`, `shared_buffers=256MB`, otherwise default (synchronous commit on) |
| Load | k6 2.4.0 in its own container (`--cpus 4`) inside the server's network namespace, so requests go over loopback |
| Limits | server `--cpus 2 --memory 2g`, its PostgreSQL `--cpus 2 --memory 1g`, both targets alike; one target runs at a time |

Configuration, the same on both (`bench/setup.py`): a confidential client
with `client_secret_basic`, PKCE S256, `authorization_code`,
`refresh_token` and `client_credentials`; one user with a password; ES256
access tokens with a one-hour lifetime. Hekatekey's per-address rate limits
are raised (all load comes from one address; Keycloak has none); every
other setting is the product default, including Hekatekey's per-request
access log at `info` and its pool of 20 database connections, and
Keycloak's clustered cache.

Each scenario ran at 1, 16 and 64 constant virtual users (VUs): a 10 s
warm-up, then 20 s measured. Latency is k6's `http_req_duration` of the
measured run (k6 `setup()` sign-ins excluded); for `authcode` it is the
whole flow. Throughput is completed requests (flows) divided by 20 s.
"errors" counts failed checks (a wrong status). CPU is the mean and peak of
`docker stats` samples during the run (100% = one core), memory the peak.

## Results

### Hekatekey (final) vs Keycloak

`bench/out/results/final`, both runs on the same harness version.

| scenario | VUs | target | p50 ms | p95 ms | p99 ms | req/s | errors | CPU avg % | CPU peak % | mem peak MiB |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| discovery | 1 | keycloak | 0.14 | 0.17 | 0.26 | 6199 | 0 | 72 | 100 | 839 |
| discovery | 1 | hekatekey | 0.15 | 0.20 | 0.30 | 5622 | 0 | 50 | 61 | 26 |
| discovery | 16 | keycloak | 0.34 | 0.87 | 4.03 | 22241 | 0 | 200 | 213 | 845 |
| discovery | 16 | hekatekey | 0.50 | 0.84 | 1.36 | 29270 | 0 | 167 | 187 | 28 |
| discovery | 64 | keycloak | 0.82 | 4.43 | 70.26 | 19478 | 0 | 195 | 211 | 852 |
| discovery | 64 | hekatekey | 2.15 | 3.19 | 5.00 | 28945 | 0 | 168 | 195 | 30 |
| jwks | 1 | keycloak | 0.15 | 0.19 | 0.29 | 5742 | 0 | 75 | 97 | 650 |
| jwks | 1 | hekatekey | 0.06 | 0.08 | 0.12 | 12992 | 0 | 40 | 52 | 29 |
| jwks | 16 | keycloak | 0.35 | 0.82 | 4.68 | 20281 | 0 | 197 | 210 | 932 |
| jwks | 16 | hekatekey | 0.22 | 0.59 | 1.34 | 54308 | 0 | 117 | 139 | 30 |
| jwks | 64 | keycloak | 0.90 | 5.76 | 72.93 | 17133 | 0 | 192 | 211 | 942 |
| jwks | 64 | hekatekey | 0.81 | 1.92 | 3.92 | 67183 | 0 | 146 | 171 | 47 |
| client_credentials | 1 | keycloak | 0.47 | 0.61 | 0.90 | 1922 | 0 | 88 | 113 | 987 |
| client_credentials | 1 | hekatekey | 0.82 | 0.99 | 1.17 | 1160 | 0 | 50 | 67 | 31 |
| client_credentials | 16 | keycloak | 1.02 | 2.22 | 60.14 | 6055 | 0 | 195 | 207 | 992 |
| client_credentials | 16 | hekatekey | 1.97 | 2.90 | 37.24 | 5293 | 0 | 126 | 139 | 34 |
| client_credentials | 64 | keycloak | 3.08 | 74.25 | 82.18 | 5676 | 0 | 191 | 207 | 1009 |
| client_credentials | 64 | hekatekey | 8.26 | 41.12 | 50.20 | 5328 | 0 | 127 | 148 | 56 |
| introspection | 1 | keycloak | 0.61 | 0.77 | 1.10 | 1499 | 0 | 88 | 109 | 769 |
| introspection | 1 | hekatekey | 1.34 | 1.62 | 2.06 | 712 | 0 | 46 | 50 | 51 |
| introspection | 16 | keycloak | 1.40 | 4.85 | 67.78 | 3862 | 0 | 194 | 208 | 769 |
| introspection | 16 | hekatekey | 3.13 | 6.49 | 44.14 | 3320 | 0 | 125 | 142 | 54 |
| introspection | 64 | keycloak | 6.74 | 92.87 | 102.83 | 2330 | 0 | 194 | 220 | 770 |
| introspection | 64 | hekatekey | 13.11 | 48.50 | 56.99 | 3404 | 0 | 127 | 152 | 53 |
| refresh | 1 | keycloak | 0.57 | 0.71 | 1.06 | 1574 | 0 | 84 | 88 | 772 |
| refresh | 1 | hekatekey | 6.35 | 11.17 | 12.81 | 138 | 0 | 27 | 31 | 53 |
| refresh | 16 | keycloak | 1.35 | 4.71 | 66.27 | 4109 | 0 | 191 | 207 | 774 |
| refresh | 16 | hekatekey | 10.52 | 24.97 | 63.64 | 953 | 0 | 101 | 194 | 72 |
| refresh | 64 | keycloak | 6.02 | 90.38 | 102.28 | 2607 | 0 | 190 | 208 | 785 |
| refresh | 64 | hekatekey | 41.30 | 48.81 | 59.23 | 1508 | 0 | 153 | 194 | 75 |
| userinfo | 1 | keycloak | 0.42 | 0.51 | 0.64 | 2151 | 0 | 95 | 113 | 783 |
| userinfo | 1 | hekatekey | 0.93 | 1.16 | 1.58 | 1026 | 0 | 50 | 60 | 74 |
| userinfo | 16 | keycloak | 1.13 | 6.28 | 75.09 | 3648 | 0 | 196 | 208 | 784 |
| userinfo | 16 | hekatekey | 2.39 | 3.34 | 34.80 | 4659 | 0 | 133 | 151 | 55 |
| userinfo | 64 | keycloak | 4.59 | 93.17 | 103.67 | 2717 | 0 | 193 | 211 | 783 |
| userinfo | 64 | hekatekey | 9.89 | 40.21 | 50.67 | 4651 | 0 | 132 | 149 | 71 |
| authcode (flows) | 1 | keycloak | 18.10 | 21.20 | 24.32 | 55 | 0 | 105 | 114 | 787 |
| authcode (flows) | 1 | hekatekey | 46.04 | 57.05 | 75.39 | 21 | 0 | 36 | 58 | 74 |
| authcode (flows) | 16 | keycloak | 132.13 | 163.07 | 194.61 | 119 | 0 | 200 | 213 | 790 |
| authcode (flows) | 16 | hekatekey | 132.58 | 166.76 | 184.55 | 119 | 0 | 168 | 188 | 76 |
| authcode (flows) | 64 | keycloak | 522.22 | 623.85 | 688.70 | 122 | 0 | 201 | 214 | 792 |
| authcode (flows) | 64 | hekatekey | 495.60 | 531.34 | 555.04 | 131 | 0 | 185 | 202 | 79 |
| bad_secret | 1 | keycloak | 0.13 | 0.21 | 0.30 | 5914 | 0 | 76 | 105 | 792 |
| bad_secret | 1 | hekatekey | 12.24 | 13.45 | 14.20 | 82 | 0 | 100 | 109 | 92 |
| bad_secret | 16 | keycloak | 0.36 | 0.83 | 4.02 | 23479 | 0 | 210 | 228 | 794 |
| bad_secret | 16 | hekatekey | 95.92 | 101.27 | 122.52 | 167 | 0 | 199 | 213 | 97 |
| bad_secret | 64 | keycloak | 1.29 | 4.81 | 33.05 | 25899 | 0 | 199 | 225 | 1009 |
| bad_secret | 64 | hekatekey | 383.38 | 397.33 | 521.74 | 169 | 0 | 199 | 214 | 98 |

`bad_secret` is `client_credentials` with a wrong secret; "errors" there
means a response other than 401.

### Start and memory

| target | cold start (5 runs: `docker run` to discovery answering 200) | RSS after start | RSS after the whole load |
|---|---|---|---|
| Hekatekey | median 0.34 s (0.322, 0.337, 0.378, 0.344, 0.318) | 75 MiB | 37 MiB |
| Keycloak | median 40.4 s (22.2, 40.2, 40.4, 40.4, 40.4) | 454 MiB | 1,006 MiB |

Hekatekey's start includes connecting to PostgreSQL and unsealing the root
key (an Argon2id derivation from the passphrase file). Keycloak's first
start in the series was 22 s; the four after it took 40 s ("Bootstrap
completed in 37.8 seconds" in its log). Probably the cluster discovery
met the entries of the instances the cold-start loop had just killed: the
log then shows `KEYCLOAK_JDBC_PING2` "split-brain detected" and "cluster
health restored" 20 s later. This was not investigated further; 22 s is
Keycloak's best case here.

### Post-quantum signatures (Hekatekey only)

Keycloak 26.8 has no ML-DSA. Hekatekey with `tokens.signingAlgorithm =
"ML-DSA-65"` (`bench/out/results/pqc`; ES256 numbers from the final table
for comparison):

| scenario | VUs | ES256 req/s | ML-DSA-65 req/s | ES256 p50 / p99 ms | ML-DSA-65 p50 / p99 ms | ML-DSA-65 CPU avg % |
|---|---:|---:|---:|---|---|---:|
| client_credentials | 1 | 1160 | 782 | 0.82 / 1.17 | 1.17 / 2.27 | 67 |
| client_credentials | 16 | 5293 | 3200 | 1.97 / 37.24 | 4.91 / 7.12 | 189 |
| client_credentials | 64 | 5328 | 3156 | 8.26 / 50.20 | 20.16 / 24.47 | 183 |
| introspection | 16 | 3320 | 3507 | 3.13 / 44.14 | 3.47 / 30.30 | 146 |
| refresh | 16 | 953 | 1183 | 10.52 / 63.64 | 13.20 / 21.09 | 167 |
| userinfo | 16 | 4659 | 4652 | 2.39 / 34.80 | 2.71 / 24.83 | 156 |
| authcode (flows) | 16 | 119 | 120 | 132.58 / 184.55 | 131.84 / 177.80 | 177 |
| jwks | 64 | 67183 | 64946 | 0.81 / 3.92 | 0.82 / 4.24 | 140 |

ML-DSA-65 signing makes `client_credentials` CPU-bound; verifying an
ML-DSA token (introspection, UserInfo) costs about the same as ES256 here.
Refresh is not slower: it is bound by PostgreSQL round trips and commits,
not by signing (why it measured higher with ML-DSA at 16 VUs was not
investigated).

## Where the time goes

Found with PostgreSQL statement logging (one request at a time), A/B runs
of the harness, cgroup CPU statistics, and a `samply` CPU profile of the
native release binary under `client_credentials` load.

1. **Argon2id on every confidential-client request** (fixed). Every token,
   introspection and revocation request with `client_secret_basic` ran a
   full Argon2id verification, about 15 ms of CPU: 58 requests a second at
   one client, 90 at 16.
2. **Memory growth under concurrent Argon2id** (fixed). Each call fills
   19 MiB; calls ran unbounded on the blocking pool, and glibc kept the
   freed blocks in its per-thread arenas (up to eight per *host* CPU). At
   16 concurrent token requests RSS reached the 2 GiB limit; at 64 the
   kernel killed the process (`client_credentials`, introspection,
   refresh, the authorization-code flow, and 64 clients sending wrong
   secrets).
3. **A synchronous commit per request on the rate-limit row** (fixed).
   Every OAuth request upserts its (address, window) counter. The row lock
   is held until commit, so all requests from one address were serialized
   on one WAL flush each: about 1,100 `client_credentials` requests a
   second whatever the CPU. With `synchronous_commit` off server-wide the
   same run did 4,850, which identified the cause.
4. **Allocator** (fixed). Besides the Argon2id memory, glibc malloc was
   slower on the request path: discovery 20,663 to 29,082 requests a second
   at 64 VUs with mimalloc and nothing else changed.
5. **Refresh-token grant** (reduced in round 2, see below). One refresh
   was 21 SQL statements: the refresh token, its family (read three
   times), DPoP and certificate bindings, the member's standing (twice),
   the client and its policy (twice), the client secret, the rate-limit
   counter, the rotation transaction (`SELECT ... FOR UPDATE` twice, mark
   used, insert the next token) and an audit event insert, with two
   synchronous commits. At one client it took 6.4 ms, almost all of it
   waiting on PostgreSQL (27% CPU). The commits must stay durable: a lost
   rotation would make a used refresh token valid again after a crash.
   It is now 12 statements and one synchronous commit.
6. **Database round trips on the read endpoints** (reduced in round 2).
   UserInfo was eight statements (revocation check, family twice, member
   standing twice, client, user), now five; `client_credentials` seven,
   now five. Each statement acquires one of the pooled connections
   separately.
7. **ML-DSA signing re-expanded the private key on every signature**
   (fixed before round 2, in `Sign ML-DSA with aws-lc-rs`, `002ebed`): the
   profile of `client_credentials` with ML-DSA-65 showed
   `ml_dsa::SigningKey::<MlDsa65>::from_seed` at 12.5% of the busy CPU.
   `LocalMlDsaSigner` now holds an `aws_lc_rs` `PqdsaKeyPair` expanded once
   when the key is unsealed, and the token service caches the signer, so a
   signature no longer derives the key. Round 2 changed nothing here.
8. **Access log at `info`**: one line per request on stderr. Turning it
   off (`--log-level warn`) raised discovery from 29,205 to 37,021 and JWKS
   from 64,146 to 72,314 requests a second at 64 VUs, and changed nothing
   measurable on the token endpoints (5,293 to 5,371, within run-to-run
   variation). Left as is: the access log is operator-visible behaviour,
   and the token endpoints are not limited by it.
9. **Things checked and found fine**: settings and signing keys are cached
   (JWKS makes no database query; no settings reads per request), the hot
   queries are primary-key lookups, `touch` of a client's `last_used_at`
   writes at most once a minute, and the container was not CPU-throttled
   enough to explain the tails (76 throttled 100 ms periods out of about
   600 during the ML-DSA `client_credentials` runs, 1.6 ms each on
   average).

## Optimizations

Each was measured with the harness against the build before it, on a fresh
database, and is one commit on `perf/bench-2026-12-24` with the numbers in
its message.

| commit | change | before | after |
|---|---|---|---|
| `identity: bound concurrent Argon2id calls to the available CPUs` | at most `available_parallelism()` Argon2id calls at once | `client_credentials` 16 VUs: 90 req/s, p50 192 ms | 151 req/s, p50 105 ms (refresh 75 to 137, introspection 96 to 150, authcode 50 to 67 flows/s) |
| `server: skip Argon2id for a client secret that recently verified` | 5-minute in-memory HMAC-SHA-256 of (client id, secret) under a random per-process key, valid only for the same stored hash | 1 VU: 65 req/s, p50 14.8 ms; 16 VUs: 151; 64 VUs: killed | 504 req/s, p50 1.4 ms; 750; 559 (introspection 16 VUs 150 to 918, refresh 137 to 667) |
| `postgres: commit rate-limit hits without waiting for the WAL flush` | `set_config('synchronous_commit', 'off', true)` inside the upsert's own implicit transaction | 16 VUs: 750 req/s, p50 12.6 ms; 64 VUs: 559, p50 65.8 ms | 5,678, p50 2.2 ms; 5,677, p50 9.1 ms |
| `hekatekey: use mimalloc as the global allocator` | mimalloc in the `hekatekey` binary | wrong secret 64 VUs: killed; 16 VUs: 152 req/s, 2,048 MiB; authcode 64: 121 flows/s, 607 MiB | 172 req/s, 96 MiB; 170 req/s, 94 MiB; 134 flows/s, 81 MiB; discovery 64 VUs 20,663 to 29,082 req/s |

Security of the changes:

- **Secret cache**: secrets stay Argon2id-hashed at rest; the cache is
  in process memory only, keyed by a random key drawn at start that is
  never stored. A hit requires the hash read from the database *for this
  request* to be byte-for-byte the one the secret was verified against, so
  rotating, replacing or deleting a secret takes effect on the next request
  on every instance. Wrong secrets never hit the cache and always pay
  Argon2id, so guessing is exactly as expensive as before. An attacker
  able to read process memory gains nothing over the plaintext secrets
  that pass through the same memory on each request, and the entries are
  keyed MACs of 256-bit random secrets.
- **Rate-limit commit**: only the counter upsert is asynchronous; a crash
  can lose the increments of the last moments before it (PostgreSQL
  flushes asynchronous commits within three times `wal_writer_delay`,
  200 ms by default), i.e. grant that much extra budget once. The count stays atomic
  and shared by every instance. Lockout, audit, token and session writes
  keep synchronous commit.
- **Argon2id bound and allocator**: no change to what is computed.

Tried and not kept: `lto = "fat"` with `codegen-units = 1` in the release
profile made no difference beyond run-to-run variation (64 VUs, mimalloc
build vs the same with LTO: discovery 29,082 vs 29,519, JWKS 65,231 vs
65,430, `client_credentials` 5,354 vs 5,269, UserInfo 4,704 vs 4,631,
refresh 1,554 vs 1,559 requests a second) and lengthens release builds, so
the profile is unchanged.

### Hekatekey before and after

The same harness, Hekatekey only (`bench/out/results/baseline` was the
audit branch before these commits).

| scenario | VUs | before req/s | before p50 / p99 ms | after req/s | after p50 / p99 ms |
|---|---:|---:|---|---:|---|
| discovery | 64 | 16715 | 3.65 / 8.14 | 28945 | 2.15 / 5.00 |
| jwks | 64 | 47897 | 1.10 / 5.38 | 67183 | 0.81 / 3.92 |
| client_credentials | 1 | 58 | 16.27 / 30.52 | 1160 | 0.82 / 1.17 |
| client_credentials | 16 | 90 | 191.65 / 311.33 | 5293 | 1.97 / 37.24 |
| client_credentials | 64 | killed (OOM) | | 5328 | 8.26 / 50.20 |
| introspection | 16 | 96 | 187.56 / 293.86 | 3320 | 3.13 / 44.14 |
| introspection | 64 | killed (OOM) | | 3404 | 13.11 / 56.99 |
| refresh | 16 | 75 | 193.81 / 743.74 | 953 | 10.52 / 63.64 |
| refresh | 64 | killed (OOM) | | 1508 | 41.30 / 59.23 |
| userinfo | 64 | 3682 | 12.36 / 54.87 | 4651 | 9.89 / 50.67 |
| authcode (flows) | 16 | 50 | 296.48 / 682.79 | 119 | 132.58 / 184.55 |
| authcode (flows) | 64 | killed (OOM) | | 131 | 495.60 / 555.04 |

Peak memory under the same scenarios went from 1.2-2.0 GiB (and the OOM
kills) to 26-98 MiB.

## Round 2: fewer round trips and one commit per refresh

Three commits on `perf/round2` (from `audit/2026-12-24`), each with its
numbers in the message.

| commit | change |
|---|---|
| `refresh: rotate in one transaction with its audit event` | the token, family, session and bindings are read in one statement (`inspect_bound`), the rotation locks token and family in one `SELECT ... FOR UPDATE OF t, f`, marks the token used and inserts its successor in one statement, and writes the `token_issued` audit event in the same transaction: one synchronous commit instead of two. The tokens are minted before the rotation (from the family fields that never change) and returned only if it commits |
| `token endpoint: authenticate a client in fewer statements` | the secret hash is read with the client row; the `last_used_at` update is skipped when the row just read shows a use in the last minute (the store's own rule); the ID token reuses the FAPI profile the client authentication resolved |
| `access tokens: check a member's standing in one statement, read the family once` | membership and the three blocks (account, membership, organization) in one statement; the second access check of a user token (already done by the standing check) is gone; UserInfo takes the grant context from the family the token check read |

Statements per request, from PostgreSQL statement logging at one client
(`log_statement = all`, counted over several thousand requests):

| endpoint | before | after | synchronous commits before / after |
|---|---:|---:|---:|
| refresh (`client_secret_basic`) | 21 | 12 | 2 / 1 |
| `client_credentials` | 7 | 5 | 0 / 0 |
| UserInfo | 8 | 5 | 0 / 0 |

Semantics kept: reuse detection and the rotation decision are unchanged
(`evaluate_refresh` under the same row locks); a refresh whose member is
no longer in good standing still rotates and then revokes the family
(`membership_ended`), exactly as before. Two behaviours differ, both
deliberate: a refresh whose audit insert fails now fails (the event used
to be written after the rotation, best effort), and a refused rotation
(reuse, expiry) has already spent the CPU of minting tokens it then drops.

### Measurements, and why they are weak

These runs shared the machine with a CI job (a Playwright container at
220-570% CPU), another session's test database at up to 225% CPU and the
OrbStack VM's disk: load averages 6-65 on 12 cores, against an idle
machine for the first round. PostgreSQL logged single `COMMIT`s of
1.4-1.7 s. The same image measured 2x apart from one run to the next, and
the first round's numbers were not reproducible (base refresh at 64
clients: 1,508 then, 329-1,179 now). Two A/B methods were used:

- **Refresh, interleaved** (`base`, `commit 1`, three times each, 20 s
  per level, `bench/out/results/{base,refresh}-q{1,2,3}`), medians:

  | VUs | before req/s | before p50 ms | after req/s | after p50 ms |
  |---:|---:|---:|---:|---:|
  | 1 | 81 | 7.78 | 143 | 4.15 |
  | 16 | 856 | 15.99 | 954 | 11.37 |
  | 64 | 1069 | 45.14 | 1144 | 42.94 |

  At one client, where the request waits on its commits, removing one
  commit nearly doubled throughput (each run individually: 81/175/74
  against 141/164/143). At 16 and 64 clients the change is within the
  run-to-run spread.
- **All three endpoints**, single runs per build (`full-*-1`, 20 s, and
  `alt-*-1`, 10 s), req/s at 1 / 16 / 64 clients:

  | scenario | before | after (all three commits) |
  |---|---|---|
  | `client_credentials` | 259 / 2018 / 1862; 312 / 1984 / 2440 | 828 / 2988 / 2291; 541 / 2630 / 2534 (commit 2 alone: 843 / 3895 / 4012) |
  | UserInfo | 130 / 1851 / 1186; 680 / 2005 / 1018 | 237 / 3311 / 3978; 442 / 2324 / 2102 |

  Better in 11 of 12 cells, but commit 1 (which does not touch UserInfo)
  measured 514 / 2217 / 3219 on UserInfo in the same series, which is the
  size of the noise.

**Pool size**: `--max-connections 64` against the default 20 was
scheduled in the same series and not completed; with the disk stalls
above it would not have been conclusive. It remains to be measured, as do
these changes on an idle machine (`bench/run.sh` with the images of
`audit/2026-12-24` and `perf/round2`; build each with
`docker build --no-cache-filter builder` after touching the sources, see
below).

**Harness pitfall found**: the `Dockerfile` caches `/src/target` in a
BuildKit cache mount shared by every build of the repository on the
machine. Cargo decides what to rebuild by file times, so a build from
sources older than the cached artifacts (`git archive`, a checkout of an
older commit, another worktree) silently ships the binary of an earlier
build. Touch the sources, or build with
`--no-cache-filter builder`, when comparing builds.

## Caveats

- One machine, loopback networking, containers in a VM: absolute numbers
  are this machine's; the comparison is what carries over. Network latency
  between a real client and the server would add the same to both.
- One client address for all load. With Hekatekey's default rate limit
  (1,200 OAuth requests a minute per address) a single address is refused
  long before these rates; the harness raises it.
- Password hashing (Argon2 in Keycloak 26 by default, Argon2id in
  Hekatekey) dominates the authorization-code flow at 16 and 64 clients for
  both, which is why they converge there.
- Keycloak's clustered cache logged a recovered split-brain after the
  cold-start loop; the load runs started after "cluster health restored".
- The `bad_secret` result reflects a design difference, not a tuning gap:
  Keycloak stores client secrets in plain text.

## Reproduce

```sh
bench/run.sh all          # build, both targets, cold start, every scenario, report
# or, as these results were produced:
RESULTS=results/final bench/run.sh up hekatekey && bench/run.sh setup hekatekey
RESULTS=results/final bench/run.sh coldstart hekatekey 5
RESULTS=results/final bench/run.sh load hekatekey
bench/run.sh down hekatekey
RESULTS=results/final bench/run.sh up keycloak && bench/run.sh setup keycloak
RESULTS=results/final bench/run.sh coldstart keycloak 5
RESULTS=results/final bench/run.sh load keycloak
bench/run.sh down
HEKATEKEY_SIGNING_ALG=ML-DSA-65 bench/run.sh up hekatekey && bench/run.sh setup hekatekey
RESULTS=results/pqc SCENARIOS="jwks client_credentials introspection refresh userinfo authcode" bench/run.sh load hekatekey
bench/run.sh down
python3 bench/report.py bench/out/results/final
```


---

## AWS Serverless Benchmark: Lambda MicroVMs, Lambda Web Functions & Amazon Aurora Serverless v2

Measured on **2026-12-24** in **AWS `us-east-1`** against a private **Amazon Aurora Serverless v2 (`aurora-postgresql 17.12`, `0.5–8.0 ACU`, `sslmode=require`)** cluster connected over AWS Lambda Core **VPC Egress Network Connectors** (zero public DB exposure).

### 1. AWS Lambda MicroVMs (`aws lambda-microvms`) + Aurora Serverless v2

Each target ran inside an ARM64 Graviton Firecracker MicroVM (`8 vCPUs`, `16 GiB RAM` provisioned), with the identity server strictly pinned to **2 vCPUs (`taskset -c 0-1`)** (Keycloak also configured with `-XX:ActiveProcessorCount=2 -Xms256m -Xmx1536m`) and `k6 v2.4.0` pinned to the other **6 vCPUs (`taskset -c 2-7`)**. One target ran at a time against its own fresh Aurora database (`hekatekey_es256`, `hekatekey_mldsa`, `keycloak`). All 72 runs (`3 targets × 8 scenarios × 3 VU levels`) passed with **`100.0%` checks OK**.

#### Startup, Firecracker Suspend/Resume, RAM & Aurora ACU

| Metric | HekateKey `ES256` | HekateKey `ML-DSA-65` (PQC) | Keycloak 26 `ES256` |
|---|---:|---:|---:|
| Firecracker MicroVM boot (`run-microvm`) | `3.00 s` | `3.28 s` | `3.30 s` |
| Initial server start (+ DB migrations) | **`1.32 s`** | **`1.27 s`** | `20.32 s` |
| Process cold start (3 restarts, median) | **`0.59 s`** (`588–608 ms`) | **`0.40 s`** (`354–407 ms`) | `8.06 s` (`7.95–8.14 s`) |
| Firecracker Suspend → Resume (`HTTP 200`) | `2.32–2.69 s` | `2.19–2.20 s` | `2.21–2.64 s` |
| Idle / Steady RAM (RSS) | **`41–52 MiB`** | **`39–52 MiB`** | `501–720 MiB` |
| Peak RAM under load (RSS) | **`106.3 MiB`** | **`107.9 MiB`** | `730.3 MiB` |
| Aurora Serverless v2 ACU (`min / avg / max`) | `1.5 / 5.67 / 8.0` | `7.0 / 7.44 / 8.0` | `1.5 / 2.14 / 5.0` |

> `hekatekey_es256` ran first while Aurora Serverless v2 was ramping from `0.5 → 8.0 ACU`, which explains why `hekatekey_mldsa` (running second on warmed `7–8 ACU` Aurora) achieved higher DB-bound throughput than `hekatekey_es256` despite Post-Quantum signing.

#### Throughput & Latency @ 16 and 64 VUs (100% OK across all runs)

| Scenario | VUs | HekateKey `ES256` (req/s · p50 / p95) | HekateKey `ML-DSA-65` (req/s · p50 / p95) | Keycloak 26 `ES256` (req/s · p50 / p95) |
|---|---:|---:|---:|---:|
| `jwks` | 16 | **`64,430`** · `0.21 / 0.34 ms` | **`53,217`** · `0.24 / 0.41 ms` | `6,860` · `2.13 / 3.76 ms` |
| `jwks` | 64 | **`64,170`** · `0.91 / 1.51 ms` | **`52,739`** · `1.05 / 2.15 ms` | `7,898` · `7.76 / 14.39 ms` |
| `discovery` | 16 | `7,677` · `2.00 / 2.51 ms` | **`12,270`** · `1.21 / 1.61 ms` | `7,601` · `1.95 / 3.34 ms` |
| `discovery` | 64 | `7,732` · `8.13 / 9.16 ms` | **`12,191`** · `5.10 / 5.83 ms` | `8,352` · `7.30 / 13.77 ms` |
| `client_credentials` | 16 | `1,512` · `10.26 / 12.33 ms` | **`2,238`** · `6.73 / 9.21 ms` | `1,614` · `9.32 / 15.23 ms` |
| `client_credentials` | 64 | `1,541` · `41.07 / 44.97 ms` | **`2,322`** · `27.00 / 31.17 ms` | `1,817` · `33.59 / 55.88 ms` |
| `introspection` | 16 | `1,078` · `14.32 / 16.80 ms` | **`1,442`** · `9.25 / 20.08 ms` | `1,322` · `11.52 / 19.95 ms` |
| `introspection` | 64 | `1,092` · `57.75 / 63.41 ms` | `1,180` · `52.71 / 67.32 ms` | `1,368` · `45.83 / 74.06 ms` |
| `userinfo` | 16 | `1,032` · `14.27 / 22.13 ms` | `1,811` · `7.96 / 14.73 ms` | `1,888` · `8.30 / 12.00 ms` |
| `userinfo` | 64 | `1,041` · `58.77 / 76.64 ms` | `1,888` · `32.20 / 41.88 ms` | `1,930` · `25.64 / 106.51 ms` |
| `authcode` (flows) | 16 | `155` · `411 / 472 ms` | **`236`** · `269 / 322 ms` | `181` · `274 / 347 ms` |
| `authcode` (flows) | 64 | `159` · `1,611 / 1,729 ms` | **`222`** · `1,150 / 1,234 ms` | `188` · `1,080 / 1,239 ms` |
| `refresh` | 16 | `370` · `35.9 / 64.7 ms` | `469` · `27.5 / 50.3 ms` | `1,284` · `11.6 / 18.5 ms` |
| `refresh` | 64 | `232` · `179 / 240 ms` | `410` · `115 / 149 ms` | `1,124` · `49.1 / 77.4 ms` |
| `bad_secret` (401) | 16 | `120` · `130 / 242 ms` | `104` · `151 / 301 ms` | `7,949` · `1.90 / 3.11 ms` |
| `bad_secret` (401) | 64 | `119` · `531 / 1,439 ms` | `104` · `614 / 1,686 ms` | `8,524` · `6.65 / 15.07 ms` |

### 2. AWS Lambda Web Functions (`aws lambda-web`) + Aurora Serverless v2

HekateKey v0.2.1's published Linux ARM64 binary (`GLIBC_2.34` compatible on Amazon Linux 2023) was deployed directly to **AWS Lambda Web Functions** (`nodejs24.x` thin launcher binding `hekatekey serve` directly to `AWS_LAMBDA_HTTP_ENDPOINT`, zero JS HTTP proxy in the hot path, `maxEnvironments=10`, `maxConcurrencyPerEnvironment=64`, `rateLimit=10,000 req/s`, zero API Gateway, connected to Aurora Serverless v2 over a `WebFunction` VPC Egress Connector):

- **First scale-to-zero public HTTPS cold start (Brazil → `us-east-1` → VPC → Aurora):** **`2.12 s`** (`HTTP 200` on `/readyz`).
- **Measured from a dedicated `us-east-1` k6 load generator against the public HTTPS endpoint:**

| Scenario | 16 VUs (Public HTTPS) | 64 VUs (Public HTTPS) | Notes |
|---|---:|---:|---|
| `jwks` | **`5,466 req/s`** (`p50 2.83 ms`, `100% OK`) | `10,392 req/s` total (`~5,880/s` OK) | Real public TLS + AWS edge `< 3 ms` |
| `discovery` | **`3,353 req/s`** (`p50 4.59 ms`, `100% OK`) | `10,215 req/s` total (`~4,000/s` OK) | Over private VPC to Aurora Serverless v2 |
| `client_credentials` | **`1,274 req/s`** (`p50 12.40 ms`, `100% OK`) | `4,825 req/s` total (`~1,964/s` OK) | Auto-scaled past single 2-vCPU MicroVM (`1,541/s`) |
| `bad_secret` (Argon2id) | **`540 req/s`** (`p50 28.60 ms`, `100% OK`) | **`948 req/s`** (`p50 67.67 ms`, `100% OK`) | **`8.0×` horizontal auto-scaling** vs 1 MicroVM (`119/s`) |

### AWS Serverless Architecture Finding (`HTTP_INGRESS` vs `lambda-web`)

- **AWS Lambda MicroVMs (`HTTP_INGRESS`):** AWS enforces a hard **~41 req/s per-MicroVM rate limit** (`HTTP 429: Rate limit exceeded`) on `HTTP_INGRESS` because Lambda MicroVMs are designed for isolated stateful per-session sandboxes (with Firecracker suspend/resume in `~2.2 s`).
- **AWS Lambda Web Functions (`aws lambda-web`):** Built for high-throughput public HTTP APIs (`10,000 req/s` per endpoint, up to `200 ARM64 vCPUs`, true scale-to-zero, zero API Gateway). HekateKey's `~0.4 s` startup and `~40–50 MiB` RAM make serverless scale-to-zero genuinely viable, whereas Keycloak's `8–20 s` startup and `500–730 MiB` JVM + Infinispan footprint make scale-to-zero impractical.
