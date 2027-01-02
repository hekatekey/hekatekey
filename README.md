<p align="center">
  <a href="https://hekatekey.dev/">
    <img src="https://raw.githubusercontent.com/hekatekey/hekatekey/main/assets/banner.png" alt="HekateKey — Auth, delegation, and a kill switch for AI agents" width="100%" />
  </a>
</p>

<h1 align="center">HekateKey</h1>

<p align="center">
  <strong>Auth, delegation, and a kill switch for AI agents — and a Keycloak-compatible, post-quantum identity server in Rust.</strong><br/>
  Single Apache-2.0 binary (100% pure <code>rustls</code> + <code>aws-lc-rs</code>, zero OpenSSL) over PostgreSQL, MongoDB, Amazon DynamoDB (including native AWS Lambda Web Functions), or Google Cloud Firestore Native: AI Agent Principals (RFC 8693, CIBA/RAR, Kill Switch, MCP), Keycloak 26.8.4 parity, Hexagonal OTP (SMTP, official Meta WhatsApp Cloud API, official Telegram Gateway/Bot API, Signed Webhook), OAuth 2.1, OIDC, FAPI 2.0, SCIM 2.0, SSF/CAEP, DPoP, mTLS, ML-DSA-65/87 (FIPS 204), ML-KEM-768 (FIPS 203), and Strict PQC-Only mode.
</p>

<p align="center">
  <a href="https://hekatekey.dev/"><img src="https://img.shields.io/badge/site-hekatekey.dev-1f3f8f?style=flat-square" alt="Website" /></a>
  <a href="https://github.com/hekatekey/hekatekey/releases"><img src="https://img.shields.io/github/v/release/hekatekey/hekatekey?style=flat-square&color=1f3f8f" alt="GitHub Release" /></a>
  <a href="https://crates.io/crates/hekatekey"><img src="https://img.shields.io/crates/v/hekatekey?style=flat-square&color=d9a74e" alt="crates.io" /></a>
  <a href="https://github.com/hekatekey/hekatekey/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-111111?style=flat-square" alt="Apache-2.0" /></a>
  <a href="https://github.com/hekatekey/hekatekey/tree/main/docs/compliance/oidf-results"><img src="https://img.shields.io/badge/OIDF%20conformance-882%20runs%20%C2%B7%200%20failed-155e38?style=flat-square" alt="OIDF Conformance" /></a>
  <a href="https://github.com/hekatekey/hekatekey/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/hekatekey/hekatekey/ci.yml?branch=main&style=flat-square&color=111111&label=CI" alt="CI" /></a>
  <a href="https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md"><img src="https://img.shields.io/badge/brand-Trademark%20Policy-0d0d0f?style=flat-square" alt="Brand & Trademark Policy" /></a>
</p>

---

# HekateKey

**Auth, delegation, and a kill switch for AI agents — plus a Keycloak-compatible, post-quantum identity server written in Rust.**

- **First-class AI agent identity, MCP & kill switch.** Every agent belongs to an
  active human sponsor (`sponsor_user_id`), authenticates with public keys only
  (`private_key_jwt` + DPoP), narrows scopes and RFC 8707 MCP resources
  monotonically across nested RFC 8693 `act` chains, pauses high-risk actions
  for human CIBA/RAR approval, terminates across delegated chains via
  `disable_agent` + CAEP/RISC SSF, and ships an integrated MCP server
  (`hekatekey mcp`, see [docs/mcp.md](https://github.com/hekatekey/hekatekey/blob/main/docs/mcp.md)).
- **Keycloak 26.8.4 parity, verified against official clients.** Serves Keycloak
  realm URLs (`/realms/{realm}/protocol/openid-connect/*`), Hosted Account
  Console Web UI (`/realms/{realm}/account`), **41 login locales** with
  automatic `dir="rtl"` for Arabic (`ar`) and Persian (`fa`), pure-Rust ISO/IEC
  18004 SVG TOTP QR codes under `script-src 'none'`, complete **UMA 2.0**
  Authorization Services, complete `/authentication/flows/*` Admin API,
  realm-export import (`hekatekey import-keycloak`), and all Keycloak social
  presets plus **Gov.br, Mercado Livre, TikTok, Amazon, Discord, Slack, and
  Instagram**. Currently **0 Open P0** rows remaining across 1,119 tracked
  features — read the honest
  [interactive parity matrix](https://hekatekey.dev/keycloak-parity.html)
  ([Markdown](https://github.com/hekatekey/hekatekey/blob/main/docs/keycloak-parity.md))
  and
  [docs/migrating-from-keycloak.md](https://github.com/hekatekey/hekatekey/blob/main/docs/migrating-from-keycloak.md).
- **Post-quantum by default — with Strict PQC-Only mode.** Tokens are signed
  with `ML-DSA-65` (FIPS 204, `SHAKE256` `at_hash`/`c_hash`) by default; TLS 1.3
  negotiates `X25519MLKEM768`; both `hekatekey` CLI and `hekatekey-lambda`
  support hybrid `ML-KEM-768` (FIPS 203) + Argon2id root-key sealing; and
  deployments requiring quantum-only compliance can enforce **`tokens.pqcOnly`**
  together with **`--tls-pqc-only`**. Classical algorithms remain available per
  client when PQC-only mode is off.
- **Hexagonal OTP (`v0.8.0`).** Passwordless sign-in, secondary MFA, and
  self-service phone verification via **Email (SMTP)**, the **official Meta
  WhatsApp Cloud API** (direct Graph API `Authentication` templates — no
  third-party SMS/WhatsApp aggregators), the **official Telegram Gateway API &
  Bot API**, and **HMAC-SHA256 Signed Webhooks**.
- **Four storage backends + native AWS Lambda Web Functions.** Single Rust
  binary (zero OpenSSL, 100% `rustls` + `aws-lc-rs`) over **PostgreSQL**,
  **MongoDB**, **Amazon DynamoDB** (CLI & scale-to-zero ARM64 **AWS Lambda
  Function URLs** in `crates/hekatekey-lambda` + `deploy/aws-lambda/`), or
  **Google Cloud Firestore Native** (`firestore://`). Official AWS Graviton3
  `v0.9.1` benchmarks (`c7g.xlarge`, 2 vCPU / 2 GiB each, `0` errors across 66
  k6 runs): **0.59 s** cold start vs Keycloak 26.8.4 (**27.62 s**, `46.8×`
  faster), **79.3 MiB** post-load RSS (**84 MiB** peak) vs **1,018 MiB**
  (`12.8×` less), **13,247 req/s** (**12,867 req/s** `ML-DSA-65`) JWKS (`2.2×`),
  and **1.6×–2.5×** lower 64-VU p99 tail latency across `discovery`, `jwks`,
  `client_credentials`, `introspection`, `refresh`, and `userinfo` — see raw
  benchmarks and honest trade-offs in
  [docs/performance.md](https://github.com/hekatekey/hekatekey/blob/main/docs/performance.md).
- **Open code, protected brand.** Apache-2.0 source code, no proprietary
  runtime dependency. The HekateKey name and logos are protected under
  [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md).

## Status

HekateKey **`v0.9.1`** (pre-1.0) is distributed on
[GitHub Releases](https://github.com/hekatekey/hekatekey/releases/tag/v0.9.1),
as the container image `ghcr.io/hekatekey/hekatekey:0.9.1`, and on
[crates.io](https://crates.io/crates/hekatekey).
Version 0.9.1 ships **0 Open P0** across all 10 Keycloak 26.8.4 parity
domains, adding X.509 user and client authentication, `/default-groups` and
full 4-backend realm import parity, `whoAmI` and expanded Node/Java Admin REST
interop suites, SAML realm import and dynamic OIDC scopes, URL `clientId`
support with atomic rename, `passwordPolicy` error keys and configurable
`resetCredentialsFlow`, and workspace crate packaging for all 11 publishable
crates.
Keycloak parity is tracked honestly,
feature by feature, in
[docs/keycloak-parity.md](https://github.com/hekatekey/hekatekey/blob/main/docs/keycloak-parity.md):
read it before planning a migration. Report security issues privately (see
[SECURITY.md](https://github.com/hekatekey/hekatekey/blob/main/SECURITY.md)).

Licensed under the [Apache License, Version 2.0](https://github.com/hekatekey/hekatekey/blob/main/LICENSE) (`Apache-2.0`).

- **Website:** [https://hekatekey.dev/](https://hekatekey.dev/)
- **Brand & Press Kit:** [https://hekatekey.dev/brand.html](https://hekatekey.dev/brand.html) ([TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md))
- **Benchmarks vs Keycloak 26.8.4:** [docs/performance.md](https://github.com/hekatekey/hekatekey/blob/main/docs/performance.md)
- **OIDF Conformance:** 0 failures across **882** OpenID Foundation conformance suite runs (OIDC OP, Logout, FAPI 2.0, FAPI-CIBA, and SSF/CAEP), run locally on 2026-12-25: 296 passed, 550 with warnings (532 only because the suite does not know ML-DSA keys in JWKS yet), 26 for manual review, 10 skipped. This is not a certification.
- **Cryptographic Stack:** Pure `rustls` + `aws-lc-rs` (zero OpenSSL dynamic or static linkage) for every JWS algorithm (`ML-DSA-65`, `ML-DSA-87`, `ES256`, `PS256`, `RS256`, `EdDSA`, `HMAC`) and TLS 1.3 hybrid `X25519MLKEM768`; RustCrypto `ml-kem` for hybrid `ML-KEM-768` (FIPS 203) root-key sealing in both `hekatekey` and `hekatekey-lambda`.

## Storage Backends & Serverless Deployment

Every storage adapter implements the shared contract test suite in
`crates/hekatekey-storage-contract` with zero OpenSSL dependencies:

| Backend | URL Scheme | Runtime Modes | Notes |
|---|---|---|---|
| **PostgreSQL** | `postgres://` / `postgresql://` | `hekatekey serve`, containers, Kubernetes | Primary relational backend with numbered migrations and transactional `import-keycloak`. |
| **MongoDB** | `mongodb://` / `mongodb+srv://` | `hekatekey serve`, containers, Kubernetes | Full storage adapter (`docs/mongodb-design.md`) including Firestore Enterprise MongoDB-compatible endpoints. |
| **Amazon DynamoDB** | `dynamodb://<table>?region=<region>` | `hekatekey serve` & native **`hekatekey-lambda`** | Single-table design (`docs/dynamodb-design.md`), `--create-table`, scale-to-zero ARM64 **AWS Lambda Function URLs** (`deploy/aws-lambda/`). |
| **Google Cloud Firestore Native** | `firestore://<project>/<database>` | `hekatekey serve`, Cloud Run, GKE | Native Firestore REST/gRPC adapter over pure `rustls` + `aws-lc-rs` with ADC or GCE/Cloud Run metadata auth. |

## Official Keycloak Client Interop (Verified Live)

HekateKey is verified against official upstream Keycloak client libraries and
CLIs (including live deployments on AWS Lambda Function URLs + DynamoDB):

| Official Client / Tool | Suite | Verified Result |
|---|---|---|
| Official Keycloak 26.8.4 `kcadm.sh` CLI | `interop/keycloak-admin/kcadm_check.sh` | **42/42 passed** (password grant, `set-password` login check, `client_credentials` + pre-grant `403`) |
| Official Java `org.keycloak:keycloak-admin-client:26.0.13` | `interop/keycloak-admin/java-admin-client/` | **32/32 passed** (**11/11** strict Jackson `FAIL_ON_UNKNOWN_PROPERTIES=true` incl. `/authentication/flows`) |
| Official Java `org.keycloak:keycloak-authz-client:26.0.13` & `org.keycloak:keycloak-policy-enforcer:26.0.13` | `interop/keycloak-authz/java-authz-client/` | **9/9 passed** (`AuthzClient` PAT/Resource/Permission/RPT + `PolicyEnforcer` `ENFORCING`/`PERMISSIVE`/`DISABLED`, UMA `401` challenge) |
| Official `keycloak-connect@26.1.1` Express `enforcer()` | `interop/keycloak-authz/authz_clients_check.mjs` | **17/17 passed** (RS256 JWKS verification + `ML-DSA-65` RPT + Protection API) |
| Official `keycloak/keycloak` Terraform Provider | `interop/keycloak-admin/terraform/` | **22/22** `apply` → **0** drift `plan` → **22/22** `destroy` |
| `python-keycloak` (`KeycloakAdmin`) | `interop/keycloak-admin/python_keycloak_check.py` | **88/88 passed** |
| `@keycloak/keycloak-admin-client` (npm) | `interop/keycloak-admin/admin-client.mjs` | **78/78 passed** |
| Black-Box Security & FIPS 204 Red-Team Probe | `interop/security-probe/probe.py` | **274 passed / 0 failed** (9 informational warnings) on live AWS Lambda |

## Post-Quantum Cryptography

What is post-quantum in HekateKey, and what is not:

- **Tokens are signed with ML-DSA-65 by default (FIPS 204).** A fresh
  install signs access tokens, ID tokens, JARM responses, back-channel logout
  tokens and JWT introspection responses with `ML-DSA-65`
  (`draft-ietf-jose-pqc-algorithms`, `kty: "AKP"` JWKs in
  `/.well-known/jwks.json`). Discovery lists ML-DSA first in every
  `*_signing_alg_values_supported`. `ML-DSA-87`, `ES256`, `PS256` and
  `RS256` keys are published and rotated alongside.
- **Strict PQC-Only Mode (`tokens.pqcOnly` + `--tls-pqc-only`).** Deployments
  requiring quantum-only cryptography can set `tokens.pqcOnly = true` (restricts
  discovery and token/client registration to `ML-DSA-65` and `ML-DSA-87`,
  rejecting classical client signing algorithms with `400`) and pass
  `--tls-pqc-only` to `hekatekey serve` (restricts TLS 1.3 key exchange strictly
  to `X25519MLKEM768`, refusing classical-only TLS handshakes).
- **Classical opt-out, per client or globally (when `pqcOnly` is `false`).**
  Relying parties whose JOSE libraries do not verify ML-DSA yet can register
  `id_token_signed_response_alg` (and `authorization_`, `introspection_`,
  `userinfo_signed_response_alg`) as `ES256`, `PS256` or `RS256`; a realm or
  deployment can change defaults with `tokens.signingAlgorithm` and
  `tokens.responseSigningAlgorithm`. Resource servers built on
  `hekatekey-resource` accept `ML-DSA-65/87`, `ES256`, `PS256` and `RS256` by
  default.
- **FAPI 2.0 clients stay classical.** FAPI 2.0 §5.4.1 allows only PS256,
  ES256 and EdDSA, so a client under a FAPI profile gets PS256 or ES256
  (what it registered, else PS256) for ID tokens, UserInfo, JARM, logout and
  introspection responses, whatever the deployment default.
- **`at_hash` / `c_hash` for ML-DSA** use `SHAKE256` with 64 bytes of output,
  left half, as the OpenID Connect Token Hash Algorithm Implementer's Guide
  1.0 (draft 00) specifies. Libraries that hard-code SHA-256 will reject them.
- **TLS 1.3 hybrid key exchange (`X25519MLKEM768`).** `rustls` with the
  `aws-lc-rs` provider offers `X25519MLKEM768` first, with classical X25519 /
  P-256 / P-384 fallback (unless `--tls-pqc-only` is set), on native TLS
  termination and outbound HTTPS, SMTP, and database connections.
- **Hybrid root-key sealing (`HybridMlKem768KeyProvider`, FIPS 203).**
  `ML-KEM-768` shared secret and an Argon2id passphrase key combined with
  domain-separated SHA-256 before AES-256-GCM wraps the root key. Available
  directly in the `hekatekey` CLI (`--unseal-ml-kem-seed-file` or
  `unseal_ml_kem_seed_file` in `seed.toml`), in `hekatekey-lambda`
  (`HEKATEKEY_ROOT_KEY_PROVIDER` set to `hybrid-ml-kem-768` +
  `HEKATEKEY_ML_KEM_SEED_HEX`), and in the Rust library. Argon2 costs read back
  from storage are bounded (1 GiB, 16 passes, 16 lanes).
- **Not post-quantum:** symmetric envelope encryption of private keys at rest
  (AES-256-GCM), password hashing (Argon2id), HMAC secrets, and any classical
  algorithm a client opts into when `pqcOnly` is disabled.

**Library provenance.** ML-DSA signing and verification, and every classical
JWS algorithm, run on `aws-lc-rs` (AWS-LC). ML-KEM-768 uses the RustCrypto
`ml-kem` 0.3 crate: HekateKey stores ML-KEM keys as their 64-byte seed and
`aws-lc-rs` does not import a decapsulation key from a seed. The RustCrypto
`ml-dsa` crate is only a dev-dependency, as a second implementation for tests.
Both RustCrypto crates are pre-1.0 and have not been independently audited.

**Testing.** NIST ACVP known-answer vectors (ML-DSA-65/87 keyGen, sigGen,
sigVer; ML-KEM-768 keyGen, encapsulation, decapsulation) run against both
implementations, and ML-DSA tokens signed by `aws-lc-rs` verify under RustCrypto
and vice versa (`crates/hekatekey-identity/tests/pqc_vectors.rs`).

**FIPS status, precisely.** AWS-LC has FIPS 140-3 validated module versions,
but HekateKey builds `aws-lc-rs` without its `fips` feature, so a HekateKey
binary does not contain a FIPS-validated cryptographic module, and no HekateKey
build has been FIPS validated or certified. "FIPS 203/204" above names the
algorithm standards, not a validation.

### Performance of token signing

Measured 2026-12-24 with `cargo bench -p hekatekey-identity --bench jws` (criterion, 1 s warm-up, 3 s measurement) on one core of an Apple M4 Pro, release profile. Median per operation; ops/s = 1 / median on one core. The `aws-lc-rs` rows time the production path (`JwsSigningKey::sign` including JSON and base64, and `CompactJws::parse` + `verify` against the JWK). The RustCrypto rows time the raw primitive only (deterministic signing with a pre-expanded key, verification with a pre-decoded key), so they are not a like-for-like comparison of the JWS path. Token = compact JWS of the same 8-claim access-token payload; the AKP JWK of an ML-DSA-65 key is 2,666 bytes (ML-DSA-87: 3,519) against 163 for ES256.

| Algorithm | Backend | Sign | Sign ops/s | Verify | Verify ops/s | Token bytes | Signature bytes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ES256 | aws-lc-rs | 13.2 µs | 75,600 | 29.6 µs | 33,700 | 503 | 64 |
| RS256 (2048) | aws-lc-rs | 295 µs | 3,390 | 14.5 µs | 69,200 | 759 | 256 |
| EdDSA (Ed25519) | aws-lc-rs | 6.3 µs | 158,500 | 31.4 µs | 31,800 | 503 | 64 |
| ML-DSA-65 | aws-lc-rs | 70.5 µs | 14,200 | 28.3 µs | 35,300 | 4834 | 3309 |
| ML-DSA-87 | aws-lc-rs | 81.2 µs | 12,300 | 43.9 µs | 22,800 | 6592 | 4627 |
| ML-DSA-65 | RustCrypto ml-dsa 0.1.3 | 87.0 µs | 11,500 | 24.1 µs | 41,400 | same | same |
| ML-DSA-87 | RustCrypto ml-dsa 0.1.3 | 115.8 µs | 8,600 | 34.0 µs | 29,400 | same | same |

ML-DSA verification is as fast as ECDSA; signing costs about 5× ES256 but stays
far below RS256. The real cost is size: an ML-DSA-65 token is about 10× an ES256
one (4.8 KB against 0.5 KB), which matters for cookies, headers
(`Authorization`, proxies with 8 KB header limits) and URL-borne tokens.

## Core Capabilities

**Accounts, organizations & Hosted Account Console**
- Sign-up (invite-only by default; open or first-account-only), 2-step
  identifier-first sign-in, sign-out, password change with multi-violation
  localized `passwordPolicy` feedback; Argon2id password hashing.
- Organizations with roles (`owner`, `admin`, `member`, `viewer`), verified
  email-domain routing (`autoRedirect`, `requiresUserMembership`), and
  multi-organization switching. The last active owner can never be removed,
  demoted, or leave.
- Hosted **Account Console Web UI** (`/realms/{realm}/account`) under strict
  `script-src 'none'` CSP: Personal Info, Signing In (password, pure-Rust
  ISO/IEC 18004 SVG TOTP QR codes, Passkeys), Device Activity, Linked Accounts,
  and JSON content endpoint.
- Email invitations with single-use hashed tokens; self-service password reset
  (no account enumeration, per-account cap, single use, signs out everywhere).
- Server-side sessions in an `HttpOnly`, `SameSite=Lax` cookie, re-checked
  against membership on every request; cross-site cookie writes refused.

**Hardening & Hexagonal OTP (`v0.8.0`)**
- TOTP multi-factor authentication (RFC 6238) with pure-Rust SVG QR codes,
  replay protection, and single-use backup codes; WebAuthn Passkeys on
  `aws-lc-rs`.
- **Hexagonal OTP delivery** for passwordless sign-in, secondary MFA, and
  self-service phone verification (`/auth/profile/phone/send-code` &
  `/verify-code` + `scope=openid phone`):
  - **Email (SMTP)** via `[smtp]` (`aws-lc-rs` STARTTLS / implicit TLS)
  - **Official Meta WhatsApp Cloud API** (`[otp.whatsapp]`, direct HTTPS Graph
    API using `Authentication` templates — no third-party aggregators)
  - **Official Telegram Gateway API & Bot API** (`[otp.telegram]`)
  - **HMAC-SHA256 Signed Webhook** (`[otp.webhook]`)
- Per-account lockout indistinguishable from a wrong password; fail-closed
  per-address rate limits; trusted-proxy `X-Forwarded-For` and AWS Lambda
  `RequestContext` / ALB verified source-IP extraction; SSRF egress guard
  blocking private/loopback/IMDS/Lambda Runtime API destinations.
- Append-only security audit log per organization: sign-ins, tokens and every
  administrative change, with who made it and from where, never a secret.

**Machine access, tokens, UMA 2.0 & AI agents**
- Organization API keys (`wsk_…`), shown once, stored as Argon2id hashes, scoped
  from a deployment-wide scope catalog.
- `ML-DSA-65` (default), `ML-DSA-87`, `ES256`, `RS256` and `PS256` JWT access
  tokens (RFC 9068) carrying `sub`, `org_id`, `client_id`, `aud`, `scope`, and
  `role`.
- OAuth 2.1 token endpoint (`authorization_code`, `refresh_token`,
  `client_credentials`, JWT-bearer, device code, CIBA, token exchange, and full
  UMA 2.0 `urn:ietf:params:oauth:grant-type:uma-ticket` with `claim_token`,
  `pct`, re-evaluated `rpt` upgrade, `submit_request`, and Bearer grant) with
  rotating refresh tokens and reuse detection.
- Introspection (RFC 7662 + signed JWT responses per RFC 9701), client-bound
  revocation (RFC 7009), RFC 8414 metadata, JWKS, and RFC 6750/9449/9470
  `WWW-Authenticate` challenges.
- Resource indicators (RFC 8707) and `hekatekey-resource` (an axum-ready
  resource-server verification crate with offline `ML-DSA-65/87`/`ES256`/`RS256`/`PS256`,
  introspection, DPoP, mTLS, and RFC 9728 protected resource metadata).
- DPoP (RFC 9449) with cluster-wide `jti` replay detection and optional server
  nonces; Mutual TLS (RFC 8705) with `tls_client_auth`,
  `self_signed_tls_client_auth`, `cnf.x5t#S256`, and `mtls_endpoint_aliases`.
- First-class AI agent principals: sponsored by a human, scoped to specific
  resources and scopes, authenticated with `private_key_jwt` + DPoP by default,
  delegation chains via RFC 8693 (`act` / `may_act`), instant kill switch, and
  built-in MCP server (`hekatekey mcp`, see [docs/mcp.md](https://github.com/hekatekey/hekatekey/blob/main/docs/mcp.md)).

**OpenID Provider, FAPI 2.0, Brokering, SAML 2.0 & Hosted UI**
- OAuth 2.1 authorization code flow: PKCE `S256`, exact redirect-URI matching,
  `iss` in every response (RFC 9207), `form_post`, JARM (`jwt`, `query.jwt`,
  `form_post.jwt`), single-use codes with replay revocation.
- OpenID Connect: ID tokens, UserInfo (plain or signed), discovery, `prompt`,
  `max_age`, `id_token_hint`, `claims`, `acr_values` / `acr.loa.map` step-up,
  signed request objects (RFC 9101), PAR (RFC 9126), dynamic registration
  (RFC 7591/7592), Client ID Metadata Documents (CIMD), pairwise subjects,
  incremental consent, and full Logout (RP-Initiated GET & POST, Front-Channel,
  Back-Channel, Session Management).
- FAPI 2.0 Security Profile and Message Signing (`fapiProfile` at deployment,
  organization, or client level).
- Device Authorization Grant (RFC 8628), CIBA Core 1.0 (poll, ping, push), and
  Rich Authorization Requests (RFC 9396) with JSON Schema validation and
  human-in-the-loop approval pages (`/approve/{id}`).
- OIDC & SAML 2.0 Identity Brokering: 15 IdP mappers, First Broker Login
  (`idp-review-profile`/`idp-confirm-link`), SAML session-note & attribute
  mappers, multi-certificate SAML rollover, and 16+ built-in social/OIDC presets
  with inline SVG icons (Google, GitHub, Microsoft/Entra ID, Apple, Facebook,
  LinkedIn, X, GitLab, Bitbucket, PayPal, OpenShift, Amazon, Discord, Slack,
  TikTok, Instagram, Gov.br, Mercado Livre).
- Zero-JS, strict-CSP hosted authentication pages in **41 languages** (with
  automatic `dir="rtl"` for `ar` and `fa`), customizable per organization via
  design tokens, assets, validated custom CSS, and templates.
- Built-in **Admin Console** at `/console` (strict CSP, zero Node build step,
  light/dark): unseal, signing-key rotation (including PQC keys), organizations,
  members, sessions, OAuth/OIDC clients, API keys, AI agents, RFC 8707
  resources, SCIM 2.0 tokens, audit log, deployment settings, and live
  **HekateKey UI Studio**.

**Provisioning & Shared Signals**
- **SCIM 2.0** (RFC 7643/7644) per organization at `/scim/v2/{org_id}`: Users,
  Groups, filter/PATCH grammar, sorting, paging, ETags, `/.search`, `/Bulk`.
- **Shared Signals (SSF 1.0, CAEP, RISC)** transmitter with Stream Management
  API, durable outbox, and signed Security Event Tokens (RFC 8417) over push
  (RFC 8935) or poll (RFC 8936).

## Quickstart

You need PostgreSQL, MongoDB, DynamoDB, or Firestore Native and a recent stable
Rust toolchain (or prebuilt release binaries from
[GitHub Releases](https://github.com/hekatekey/hekatekey/releases); Linux
`x86_64` and `aarch64` archives require **glibc 2.34 or newer**, compatible
with Amazon Linux 2023, RHEL 9, Debian 12, and Ubuntu 22.04+).

```sh
# Install from crates.io:
cargo install --locked hekatekey

# Or install v0.9.1 from its Git tag:
cargo install --locked --git https://github.com/hekatekey/hekatekey --tag v0.9.1 hekatekey

# Or build from a checkout of this repository:
cargo build --release -p hekatekey

# Start local PostgreSQL + Mailpit (optional):
docker compose up -d

createdb hekatekey
echo 'database_url = "postgres://localhost/hekatekey"' > hekatekey.toml

# Once: creates the first platform operator and organization, stores initial
# settings, and seals a fresh root key under your passphrase (add
# --unseal-ml-kem-seed-file <path> for FIPS 203 hybrid ML-KEM-768 sealing).
hekatekey init

# Then, every time:
hekatekey serve --bind 127.0.0.1:8080
# Open the Admin Console at http://127.0.0.1:8080/console
```

For unattended initialization, pass `hekatekey init --seed seed.toml`; for
scale-to-zero **AWS Lambda Web Functions** over DynamoDB, see
[deploy/aws-lambda/README.md](https://github.com/hekatekey/hekatekey/blob/main/deploy/aws-lambda/README.md)
and [docs/configuration.md](https://github.com/hekatekey/hekatekey/blob/main/docs/configuration.md).
`hekatekey serve` reads **no implicit environment variables** at runtime (only
explicit TOML `*_env` secret references, clearing `PG*` libpq vars on start;
settings live in the database and `hekatekey.toml`); `hekatekey-lambda` and
`hekatekey mcp` read explicit `HEKATEKEY_*` environment variables with
`Zeroizing` secret handling.

## Sealed Start

The key-encryption key that protects signing keys, TOTP seeds, and broker
secrets at rest is derived from a random 256-bit root key generated at `init`.
The database stores only the wrapped root key (`PassphraseKeyProvider` or
`HybridMlKem768KeyProvider`), never plaintext material or passphrases.

`hekatekey serve` starts **sealed**: sign-in, sessions, API keys, discovery,
JWKS, introspection, and revocation work immediately, while token issuance and
key rotation answer `503` until unsealed via `--unseal-passphrase-file <path>`
(plus optional `--unseal-ml-kem-seed-file <path>`) or `POST /admin/unseal`.

## Workspace Architecture (12 Crates)

| Crate (`crates.io`) | Responsibility |
|---|---|
| [`hekatekey-core`](https://crates.io/crates/hekatekey-core) | Shared core error types. |
| [`hekatekey-identity`](https://crates.io/crates/hekatekey-identity) | Pure identity domain: types, rules, OAuth/OIDC/FAPI/UMA/SCIM/SSF logic, `aws-lc-rs` (JWS incl. `ML-DSA-65/87`) + RustCrypto `ml-kem` (`ML-KEM-768`) cryptography, storage traits (zero I/O). |
| [`hekatekey-postgres`](https://crates.io/crates/hekatekey-postgres) | PostgreSQL storage implementations, schema migrations, settings, seal, and initialization. |
| [`hekatekey-mongodb`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-mongodb) | MongoDB & Firestore Enterprise (MongoDB-compatible) storage implementations and migrations. |
| [`hekatekey-dynamodb`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-dynamodb) | Amazon DynamoDB single-table storage adapter and automatic table provisioning (`--create-table`). |
| [`hekatekey-firestore`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-firestore) | Google Cloud Firestore Native storage adapter over pure `rustls` + `aws-lc-rs` (zero OpenSSL). |
| [`hekatekey-storage-contract`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-storage-contract) | Shared contract test suite verified across all four storage adapters. |
| [`hekatekey-resource`](https://crates.io/crates/hekatekey-resource) | Resource-server SDK (axum layer, offline `ML-DSA-65/87`/`ES256`/`RS256`/`PS256` & introspection verification, DPoP, mTLS binding, RFC 9728 metadata). |
| [`hekatekey-server`](https://crates.io/crates/hekatekey-server) | Embeddable HTTP server (`router`, `HekatekeyState`, 41-locale hosted UI, Hosted Account Console, Admin Console at `/console`, SMTP mailer, Hexagonal OTP adapters). |
| [`hekatekey-mcp`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-mcp) | Official MCP stdio JSON-RPC 2.0 server (`47` tools, `--read-only`, Bearer & `client_credentials`, zero new dependencies). |
| [`hekatekey`](https://crates.io/crates/hekatekey) | Standalone `hekatekey` CLI binary (`init`, `serve`, `import-keycloak`, `openapi`, `mcp`). |
| [`hekatekey-lambda`](https://github.com/hekatekey/hekatekey/tree/main/crates/hekatekey-lambda) | Native ARM64 AWS Lambda Web Functions binary (`bootstrap`) wrapping `hekatekey-server` directly over Function URLs, API Gateway, and ALB. |

## Why Hekate

Hekate is a Greek goddess of keys, doorways and crossroads. The Orphic Hymn
calls her *kleidouchos*, the one who holds the key. Ovid gives her three faces,
to watch the place where three roads meet. Hesiod says she gives a great catch
easily, and as easily takes it away.

HekateKey is our reading of that story: it keeps the keys, stands where a person,
an AI agent and a service meet, and can take access back. Read the
[full story and its sources](https://hekatekey.dev/brand.html#hekate).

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

See [docs/testing.md](https://github.com/hekatekey/hekatekey/blob/main/docs/testing.md), [docs/configuration.md](https://github.com/hekatekey/hekatekey/blob/main/docs/configuration.md), [docs/integration.md](https://github.com/hekatekey/hekatekey/blob/main/docs/integration.md), [docs/mcp.md](https://github.com/hekatekey/hekatekey/blob/main/docs/mcp.md), [CONTRIBUTING.md](https://github.com/hekatekey/hekatekey/blob/main/CONTRIBUTING.md), [SECURITY.md](https://github.com/hekatekey/hekatekey/blob/main/SECURITY.md), and [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md).

## License & Brand

- **Source code:** [Apache License, Version 2.0](https://github.com/hekatekey/hekatekey/blob/main/LICENSE).
- **Brand & trademarks:** The **HekateKey** name, `hekatekey.dev`, and logos are proprietary trademarks — All Rights Reserved. See [TRADEMARK.md](https://github.com/hekatekey/hekatekey/blob/main/TRADEMARK.md) and the official [Brand & Press Kit](https://hekatekey.dev/brand.html). Contact: `admin@hekatekey.dev`.
- **Third-Party Trademarks:** *Keycloak® is a registered trademark of the Linux Foundation / CNCF. All other product names, logos, and trademarks are the property of their respective owners. HekateKey is an independent open-source project and is not affiliated with, endorsed by, or sponsored by the Keycloak project or the Linux Foundation.*
