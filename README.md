<p align="center">
  <a href="https://hekatekey.dev/">
    <img src="https://raw.githubusercontent.com/hekatekey/hekatekey/main/assets/banner.png" alt="HekateKey — Auth, delegation, and a kill switch for AI agents" width="100%" />
  </a>
</p>

<h1 align="center">HekateKey</h1>

<p align="center">
  <strong>Auth, delegation, and a kill switch for AI agents — and a Keycloak-compatible, post-quantum identity server in Rust.</strong><br/>
  Single Apache-2.0 binary over PostgreSQL or MongoDB / Firestore Enterprise: AI Agent Principals (RFC 8693, CIBA/RAR, Kill Switch), Keycloak parity, OAuth 2.1, OIDC, FAPI 2.0, SCIM 2.0, SSF/CAEP, DPoP, mTLS, ML-DSA-65/87 (FIPS 204), and TLS 1.3 PQC via AWS-LC.
</p>

<p align="center">
  <a href="https://hekatekey.dev/"><img src="https://img.shields.io/badge/site-hekatekey.dev-1f3f8f?style=flat-square" alt="Website" /></a>
  <a href="https://crates.io/crates/hekatekey"><img src="https://img.shields.io/crates/v/hekatekey?style=flat-square&color=d9a74e" alt="crates.io" /></a>
  <a href="https://github.com/hekatekey/hekatekey/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-111111?style=flat-square" alt="Apache-2.0" /></a>
  <a href="https://github.com/hekatekey/hekatekey/tree/main/docs/compliance/oidf-results"><img src="https://img.shields.io/badge/OIDF%20conformance-882%20runs%20%C2%B7%200%20failed-155e38?style=flat-square" alt="OIDF Conformance" /></a>
  <a href="https://github.com/hekatekey/hekatekey/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/hekatekey/hekatekey/ci.yml?branch=main&style=flat-square&color=111111&label=CI" alt="CI" /></a>
  <a href="https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md"><img src="https://img.shields.io/badge/brand-Trademark%20Policy-0d0d0f?style=flat-square" alt="Brand & Trademark Policy" /></a>
</p>

---

# HekateKey

**Auth, delegation, and a kill switch for AI agents — plus a Keycloak-compatible, post-quantum identity server written in Rust.**

- **First-class AI agent identity & kill switch.** Every agent belongs to an
  active human sponsor (`sponsor_user_id`), authenticates with public keys only
  (`private_key_jwt` + DPoP), narrows scopes and RFC 8707 MCP resources
  monotonically across nested RFC 8693 `act` chains, pauses high-risk actions
  for human CIBA/RAR approval, and terminates across delegated chains via
  `disable_agent` + CAEP/RISC SSF.
- **Keycloak-compatible.** Keycloak's realm URLs (`/realms/{realm}/protocol/openid-connect/*`),
  realm-export import (`hekatekey import-keycloak`), the Admin REST API surface
  exercised by the interop suites (`keycloak-js`, python-keycloak, Terraform)
  work against HekateKey. Much of Keycloak is still missing: read the
  [parity matrix](https://github.com/hekatekey/hekatekey/blob/main/docs/keycloak-parity.md)
  first, then
  [docs/migrating-from-keycloak.md](https://github.com/hekatekey/hekatekey/blob/main/docs/migrating-from-keycloak.md).
- **Post-quantum by default.** Tokens are signed with ML-DSA-65 (FIPS 204);
  TLS 1.3 offers `X25519MLKEM768`; the library has a hybrid ML-KEM-768
  (FIPS 203) provider for sealing the root key. Classical algorithms remain
  available per client.
- **Rust, one binary, PostgreSQL or MongoDB.** **0.34 s** cold start and **26–98 MiB** RAM
  under load vs Keycloak 26.8.4 (**40.4 s**, **650–1,009 MiB**), **67,183 req/s**
  JWKS (`3.9×`) — see full raw benchmarks in [docs/performance.md](https://github.com/hekatekey/hekatekey/blob/main/docs/performance.md).
- **Open code, protected brand.** Apache-2.0 source code, no proprietary
  runtime dependency; PostgreSQL or a MongoDB-wire backend (including Google Cloud Firestore Enterprise) is the only required service. The HekateKey
  name and logos are protected under [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md).

## Status

HekateKey **`v0.2.1`** is published on [crates.io](https://crates.io/crates/hekatekey)
(pre-1.0). Keycloak parity is tracked honestly, feature by feature, in
[docs/keycloak-parity.md](https://github.com/hekatekey/hekatekey/blob/main/docs/keycloak-parity.md): read it before planning a
migration. Report security issues privately (see [SECURITY.md](https://github.com/hekatekey/hekatekey/blob/main/SECURITY.md)).

Licensed under the [Apache License, Version 2.0](https://github.com/hekatekey/hekatekey/blob/main/LICENSE) (`Apache-2.0`).

- **Website:** [https://hekatekey.dev/](https://hekatekey.dev/)
- **Brand & Press Kit:** [https://hekatekey.dev/brand.html](https://hekatekey.dev/brand.html) ([TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md))
- **Benchmarks vs Keycloak 26.8.4:** [docs/performance.md](https://github.com/hekatekey/hekatekey/blob/main/docs/performance.md)
- **OIDF Conformance:** 0 failures across **882** OpenID Foundation conformance suite runs (OIDC OP, Logout, FAPI 2.0, FAPI-CIBA, and SSF/CAEP), run locally on 2026-12-25 against `main` at `cc4f3cd` (0.2.1 and what `main` gained since): 296 passed, 550 with warnings, 26 for manual review, 10 skipped. 532 of the warnings are only that the suite does not know the ML-DSA keys in the JWKS yet. This is not a certification
- **Cryptographic Stack:** `aws-lc-rs` for every JWS algorithm (ML-DSA-65/87, RSA, ECDSA, Ed25519, HMAC) and TLS 1.3 hybrid `X25519MLKEM768`; `ML-DSA-65` (FIPS 204, `kty: "AKP"`) is the default token signature; RustCrypto `ml-kem` for the library's hybrid `ML-KEM-768` key provider (FIPS 203); the binary seals the root key with Argon2id + AES-256-GCM.

## Post-Quantum Cryptography

What is post-quantum in Hekatekey, and what is not:

- **Tokens are signed with ML-DSA-65 by default (FIPS 204).** A fresh
  install signs access tokens, ID tokens, JARM responses, back-channel logout
  tokens and JWT introspection responses with `ML-DSA-65`
  (`draft-ietf-jose-pqc-algorithms`, `kty: "AKP"` JWKs in
  `/.well-known/jwks.json`). Discovery lists ML-DSA first in every
  `*_signing_alg_values_supported`. `ML-DSA-87`, `ES256`, `PS256` and
  `RS256` keys are published and rotated alongside.
- **Classical opt-out, per client or globally.** Many JOSE libraries cannot
  verify ML-DSA yet. A relying party that cannot registers
  `id_token_signed_response_alg` (and `authorization_`,
  `introspection_`, `userinfo_signed_response_alg`) as `ES256`, `PS256` or
  `RS256`; a deployment can change the defaults with `tokens.signingAlgorithm`
  (access tokens) and `tokens.responseSigningAlgorithm` (everything else).
  This deliberately departs from OpenID Connect Registration §2 and RFC 9701
  §6, which name RS256 as the default. Resource servers built on
  `hekatekey-resource` accept ML-DSA-65/87, ES256, PS256 and RS256 by default.
- **FAPI 2.0 clients stay classical.** FAPI 2.0 §5.4.1 allows only PS256,
  ES256 and EdDSA, so a client under a FAPI profile gets PS256 or ES256
  (what it registered, else PS256) for ID tokens, UserInfo, JARM, logout and
  introspection responses, whatever the deployment default.
- **`at_hash` / `c_hash` for ML-DSA** use SHAKE256 with 64 bytes of output,
  left half, as the OpenID Connect Token Hash Algorithm Implementer's Guide
  1.0 (draft 00) specifies. Libraries that hard-code SHA-256 will reject them.
- **TLS 1.3 hybrid key exchange (`X25519MLKEM768`).** rustls with the
  aws-lc-rs provider offers `X25519MLKEM768` first, with classical X25519 /
  P-256 / P-384 fallback, on native TLS termination and outbound HTTPS, SMTP
  and PostgreSQL connections. The peer decides: a peer without ML-KEM
  support negotiates a classical group. (PostgreSQL and MongoDB TLS connections use `rustls` + `aws-lc-rs`.)
- **Hybrid root-key sealing (`HybridMlKem768KeyProvider`, FIPS 203).**
  ML-KEM-768 shared secret and an Argon2id passphrase key combined with
  domain-separated SHA-256 before AES-256-GCM wraps the root key. Argon2
  costs read back from the stored row are bounded (1 GiB, 16 passes, 16 lanes).
  For programs that use the library: the `hekatekey` binary seals with the
  classical `passphrase` provider (Argon2id + AES-256-GCM).
- **Not post-quantum:** envelope encryption of private keys at rest
  (AES-256-GCM, which is not threatened the way public-key crypto is), password
  hashing (Argon2id), HMAC secrets, and any classical algorithm a client opts into.

**Library provenance.** ML-DSA signing and verification, and every classical
JWS algorithm, run on `aws-lc-rs` 1.20 (AWS-LC). ML-KEM-768 uses the RustCrypto
`ml-kem` 0.3 crate: Hekatekey stores ML-KEM keys as their 64-byte seed and
aws-lc-rs 1.20 cannot import a decapsulation key from a seed. The RustCrypto
`ml-dsa` crate is only a dev-dependency, as a second implementation for tests.
Both RustCrypto crates are pre-1.0 and have not been independently audited.

**Testing.** NIST ACVP known-answer vectors (ML-DSA-65/87 keyGen, sigGen,
sigVer; ML-KEM-768 keyGen, encapsulation, decapsulation) run against both
implementations, and ML-DSA tokens signed by aws-lc-rs verify under RustCrypto
and vice versa (`crates/hekatekey-identity/tests/pqc_vectors.rs`).

**FIPS status, precisely.** AWS-LC has FIPS 140-3 validated module versions,
but Hekatekey builds `aws-lc-rs` without its `fips` feature, so a Hekatekey binary
does not contain a FIPS-validated cryptographic module, and no Hekatekey build
has been FIPS validated or certified. "FIPS 203/204" above names the algorithm
standards, not a validation.

### Performance of token signing

Measured 2026-12-24 with `cargo bench -p hekatekey-identity --bench jws` (criterion, 1 s warm-up, 3 s measurement) on one core of an Apple M4 Pro, release profile. Median per operation; ops/s = 1 / median on one core. The aws-lc-rs rows time the production path (`JwsSigningKey::sign` including JSON and base64, and `CompactJws::parse` + `verify` against the JWK). The RustCrypto rows time the raw primitive only (deterministic signing with a pre-expanded key, verification with a pre-decoded key), so they are not a like-for-like comparison of the JWS path. Token = compact JWS of the same 8-claim access-token payload; the AKP JWK of an ML-DSA-65 key is 2,666 bytes (ML-DSA-87: 3,519) against 163 for ES256.

| Algorithm | Backend | Sign | Sign ops/s | Verify | Verify ops/s | Token bytes | Signature bytes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ES256 | aws-lc-rs | 13.2 µs | 75,600 | 29.6 µs | 33,700 | 503 | 64 |
| RS256 (2048) | aws-lc-rs | 295 µs | 3,390 | 14.5 µs | 69,200 | 759 | 256 |
| EdDSA (Ed25519) | aws-lc-rs | 6.3 µs | 158,500 | 31.4 µs | 31,800 | 503 | 64 |
| ML-DSA-65 | aws-lc-rs | 70.5 µs | 14,200 | 28.3 µs | 35,300 | 4834 | 3309 |
| ML-DSA-87 | aws-lc-rs | 81.2 µs | 12,300 | 43.9 µs | 22,800 | 6592 | 4627 |
| ML-DSA-65 | RustCrypto ml-dsa 0.1.3 | 87.0 µs | 11,500 | 24.1 µs | 41,400 | same | same |
| ML-DSA-87 | RustCrypto ml-dsa 0.1.3 | 115.8 µs | 8,600 | 34.0 µs | 29,400 | same | same |

ML-DSA verification is as fast as ECDSA; signing costs about 5x ES256 but stays
far below RS256. The real cost is size: an ML-DSA-65 token is about 10x an ES256
one (4.8 KB against 0.5 KB), which matters for cookies, headers
(`Authorization`, proxies with 8 KB header limits) and URL-borne tokens.

## Core Capabilities

**Accounts and organizations**
- Sign-up (invite-only by default; open or first-account-only), sign-in, sign-out,
  password change; Argon2id password hashing.
- Organizations with roles (`owner`, `admin`, `member`, `viewer`); users can belong
  to multiple organizations and switch between them. The last active owner can
  never be removed, demoted, or leave.
- Email invitations with single-use hashed tokens; self-service password reset
  (no account enumeration, per-account cap, single use, signs out everywhere).
- A sign-in waiting at a page is asked for again once the password changed, a
  factor or the identity provider behind it is gone, or the user was signed out,
  suspended or disabled, and the session it had started ends. Sessions from
  before go on when a factor or a provider is gone, as in Keycloak.
- Server-side sessions in an `HttpOnly`, `SameSite=Lax` cookie, re-checked
  against membership on every request; cross-site cookie writes refused.

**Hardening**
- TOTP multi-factor authentication (RFC 6238) with replay protection and
  single-use backup codes; two-step sign-in.
- Per-account lockout indistinguishable from a wrong password; fail-closed
  per-address rate limits; trusted-proxy `X-Forwarded-For` and client certificate
  parsing read right to left.
- Append-only security audit log per organization: sign-ins, tokens and every
  administrative change, with who made it and from where, never a secret.

**Machine access, tokens and sender constraints**
- Organization API keys (`wsk_…`), shown once, stored as Argon2id hashes, scoped
  from a deployment-wide scope catalog.
- `ML-DSA-65` (default), `ML-DSA-87`, `ES256`, `RS256` and `PS256` JWT access tokens
  (RFC 9068) carrying `sub`, `org_id`, `client_id`, `aud`, `scope`, and `role`.
- OAuth 2.1 token endpoint (`authorization_code`, `refresh_token`,
  `client_credentials`, JWT-bearer, device code, CIBA, token exchange) with
  rotating refresh tokens and reuse detection.
- Introspection (RFC 7662 + signed JWT responses per RFC 9701), client-bound
  revocation (RFC 7009), RFC 8414 metadata (including path insertion), JWKS,
  and RFC 6750/9449/9470 `WWW-Authenticate` challenges.
- Resource indicators (RFC 8707) and `hekatekey-resource` (an axum-ready
  resource-server verification crate with JWT/introspection, DPoP, mTLS, and
  RFC 9728 protected resource metadata).
- DPoP (RFC 9449) with cluster-wide `jti` replay detection and optional server
  nonces; Mutual TLS (RFC 8705) with `tls_client_auth`,
  `self_signed_tls_client_auth`, `cnf.x5t#S256`, and `mtls_endpoint_aliases`.
- First-class AI agent principals: sponsored by a human, scoped to specific
  resources and scopes, authenticated with `private_key_jwt` + DPoP by default,
  delegation chains via RFC 8693 (`act` / `may_act`), and an instant kill switch.

**OpenID Provider, FAPI 2.0, CIBA, RAR & hosted UI**
- OAuth 2.1 authorization code flow: PKCE `S256`, exact redirect-URI matching,
  `iss` in every response (RFC 9207), `form_post`, JARM (`jwt`, `query.jwt`,
  `form_post.jwt`), single-use codes with replay revocation.
- OpenID Connect: ID tokens, UserInfo (plain or signed), discovery, `prompt`,
  `max_age`, `id_token_hint`, `claims`, `acr_values`, signed request objects
  (RFC 9101), PAR (RFC 9126), dynamic registration (RFC 7591/7592), Client ID
  Metadata Documents (CIMD), pairwise subjects, incremental consent, and full
  Logout (RP-Initiated, Front-Channel, Back-Channel, Session Management).
- FAPI 2.0 Security Profile and Message Signing (`fapiProfile` at deployment,
  organization, or client level).
- Device Authorization Grant (RFC 8628), CIBA Core 1.0 (poll, ping, push), and
  Rich Authorization Requests (RFC 9396) with JSON Schema validation and
  human-in-the-loop approval pages (`/approve/{id}`).
- Zero-JS, strict-CSP hosted authentication pages in EN and PT-BR, styled with
  the **Hekatekey** editorial system and customizable per organization
  via tokens, assets, validated custom CSS, and templates.
- Built-in **Admin Console** at `/console` (strict CSP, zero Node build step,
  EN & PT-BR, light/dark): unseal, signing-key rotation (including PQC keys),
  organizations, members, sessions, OAuth/OIDC clients, API keys, AI agents,
  RFC 8707 resources, SCIM 2.0 tokens, audit log, deployment settings, and live
  **Hekatekey UI Studio**.
- Built-in **SMTP mailer** (`[smtp]` in `hekatekey.toml`, STARTTLS / implicit TLS
  via `aws-lc-rs`, or plain local relay).

**Provisioning & Shared Signals**
- **SCIM 2.0** (RFC 7643/7644) per organization at `/scim/v2/{org_id}`: Users,
  Groups, filter/PATCH grammar, sorting, paging, ETags, `/.search`, `/Bulk`.
- **Shared Signals (SSF 1.0, CAEP, RISC)** transmitter with Stream Management
  API, durable outbox, and signed Security Event Tokens (RFC 8417) over push
  (RFC 8935) or poll (RFC 8936).

## Quickstart

You need PostgreSQL (or MongoDB / Google Cloud Firestore Enterprise) and a recent stable Rust toolchain (or prebuilt release binaries from [GitHub Releases](https://github.com/hekatekey/hekatekey/releases); Linux `x86_64` and `aarch64` archives require **glibc 2.34 or newer**, compatible with Amazon Linux 2023, RHEL 9, Debian 12, and Ubuntu 22.04+).

```sh
# Install from crates.io (installs the `hekatekey` binary):
cargo install hekatekey

# Or build from source:
cargo build --release -p hekatekey

# Start local PostgreSQL + Mailpit (creates user/db `hekatekey`):
docker compose up -d

echo 'database_url = "postgres://hekatekey:hekatekey@127.0.0.1:5432/hekatekey"' > hekatekey.toml

# Once: creates the first platform operator and organization, stores initial
# settings, and seals a fresh root key under your passphrase.
hekatekey init

# Then, every time:
hekatekey serve --bind 127.0.0.1:8080
# Open the Admin Console at http://127.0.0.1:8080/console
```

For unattended initialization, pass `hekatekey init --seed seed.toml` (see
[docs/configuration.md](https://github.com/hekatekey/hekatekey/blob/main/docs/configuration.md)). Hekatekey reads **no environment
variables** at runtime; every deployment setting lives in the database and is
validated on write.

## Sealed Start

The key-encryption key that protects signing keys at rest is derived from a
random 256-bit root key generated at `init`. The database stores only the
wrapped root key (`PassphraseKeyProvider`), never
plaintext material or passphrases.

`hekatekey serve` starts **sealed**: sign-in, sessions, API keys, discovery,
JWKS, introspection, and revocation work immediately, while token issuance and
key rotation answer `503` until unsealed via `--unseal-passphrase-file <path>`
or `POST /admin/unseal`.

## Workspace Architecture (9 Crates)

| Crate (`crates.io`) | Responsibility |
|---|---|
| [`hekatekey-core`](https://crates.io/crates/hekatekey-core) | Shared core error types. |
| [`hekatekey-identity`](https://crates.io/crates/hekatekey-identity) | Pure identity domain: types, rules, OAuth/OIDC/FAPI/SCIM/SSF logic, `aws-lc-rs` (JWS incl. `ML-DSA-65/87`) + RustCrypto `ml-kem` (`ML-KEM-768`) cryptography, storage traits (zero I/O). |
| [`hekatekey-postgres`](https://crates.io/crates/hekatekey-postgres) | PostgreSQL storage implementations, schema migrations, settings, seal, and initialization. |
| [`hekatekey-dynamodb`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-dynamodb) | DynamoDB storage of the token path (optional). |
| [`hekatekey-mongodb`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-mongodb) | MongoDB / Google Cloud Firestore Enterprise storage backend (`mongodb://` and `mongodb+srv://`). |
| [`hekatekey-storage-contract`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-storage-contract) | The tests every storage implementation passes. |
| [`hekatekey-resource`](https://crates.io/crates/hekatekey-resource) | Resource-server SDK (axum layer, JWT/introspection verification, DPoP, mTLS binding, RFC 9728 metadata). |
| [`hekatekey-server`](https://crates.io/crates/hekatekey-server) | Embeddable HTTP server (`router`, `HekatekeyState`, Hekatekey hosted UI, Admin Console at `/console`, SMTP mailer). |
| [`hekatekey`](https://crates.io/crates/hekatekey) | Standalone `hekatekey` CLI binary (`init`, `serve`, `import-keycloak`, `openapi`). |

## Development

```sh
createdb hekatekey_test
export HEKATEKEY_TEST_DATABASE_URL=postgres://localhost/hekatekey_test
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p hekatekey -- openapi --check
```

Coming from Keycloak? See [docs/migrating-from-keycloak.md](https://github.com/hekatekey/hekatekey/blob/main/docs/migrating-from-keycloak.md) (`hekatekey import-keycloak`).

See [docs/testing.md](https://github.com/hekatekey/hekatekey/blob/main/docs/testing.md), [docs/configuration.md](https://github.com/hekatekey/hekatekey/blob/main/docs/configuration.md), [CONTRIBUTING.md](https://github.com/hekatekey/hekatekey/blob/main/CONTRIBUTING.md), [SECURITY.md](https://github.com/hekatekey/hekatekey/blob/main/SECURITY.md), and [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md).

## License & Brand

- **Source code:** [Apache License, Version 2.0](https://github.com/hekatekey/hekatekey/blob/main/LICENSE).
- **Brand & trademarks:** The **HekateKey** name, `hekatekey.dev`, and logos are proprietary trademarks — All Rights Reserved. See [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md) and the official [Brand & Press Kit](https://hekatekey.dev/brand.html). Contact: `admin@hekatekey.dev`.
