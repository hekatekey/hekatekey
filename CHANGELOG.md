# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.1](https://github.com/hekatekey/hekatekey/compare/v0.8.0...v0.8.1) - 2027-01-01

### Added

- *(keycloak)* harden DynamoDB client import/seeding and close admin-api L18/L29/L33 ([#532](https://github.com/hekatekey/hekatekey/pull/532))

### Other

- *(readme)* correct the crates.io version and install command ([#540](https://github.com/hekatekey/hekatekey/pull/540))
- *(brand)* adopt HekateKey Display and tell the Hekate story ([#539](https://github.com/hekatekey/hekatekey/pull/539))

## [0.8.0](https://github.com/hekatekey/hekatekey/compare/v0.7.0...v0.8.0) - 2027-01-01

### Added
- **Hexagonal OTP Architecture & Multi-Channel Flows (Passwordless Login, Secondary MFA, Phone Verification)**: Introduced a storage-backed hexagonal OTP domain port (`OtpDeliveryChannel`) with direct, first-party delivery adapters — **Email (SMTP)**, **Official Meta WhatsApp Cloud API** (direct Graph API `Authentication` templates), **Official Telegram Gateway API & Bot API**, and **HMAC-SHA256 Signed Webhooks** — with zero third-party SMS/WhatsApp aggregator lock-in. Supports passwordless OTP sign-in, secondary MFA OTP alongside TOTP and WebAuthn passkeys, and self-service E.164 phone verification (`/auth/profile/phone/send-code`, `/auth/profile/phone/verify-code`, `scope=openid phone`) with unique verified-phone lookup across PostgreSQL (migration `0040_verified_phone_unique`), MongoDB, Amazon DynamoDB, and Google Cloud Firestore Native (schema `v26`) ([#514](https://github.com/hekatekey/hekatekey/pull/514), [#525](https://github.com/hekatekey/hekatekey/pull/525)).
- **Official HekateKey MCP Server (`hekatekey mcp` & `hekatekey-mcp`)**: Added an official stdio JSON-RPC 2.0 Model Context Protocol server embedded directly in the `hekatekey` binary (`hekatekey mcp`) exposing 47 administrative, identity, PQC, federation, authentication flow, UMA 2.0, and audit tools. Enforces authenticated Bearer or `client_credentials` calls, strict `--read-only` mode (hiding and blocking all mutating, destructive, and `hekatekey_get_client_secret` tools), client secret redaction, pure-Rust `rustls` TLS (`X25519MLKEM768`), redirect-free HTTPS enforcement, strict path-segment validation, and zeroized secret handling ([#516](https://github.com/hekatekey/hekatekey/pull/516)).
- **Complete `realm-management` Least-Privilege Role Set (22 Roles) & Hardened User Impersonation**: Completed the full Keycloak `realm-management` built-in role matrix by adding `create-client`, `view-organizations`, `manage-organizations`, `query-organizations`, `query-groups`, and `impersonation` alongside existing roles, enforcing strict least-privilege boundaries and anti-privilege-escalation checks (`create-client` cannot mutate/delete existing clients or grant elevated roles; `query-*` roles are strictly read/search-only). Added `POST /admin/realms/{realm}/users/{id}/impersonation` with non-elevating impersonated sessions (`amr=["imp"]`), operator and higher-privilege target refusal, organization pinning across OIDC and SAML, mandatory audit events, `offline_access` refusal, and full blocking of credential/profile/session mutations ([#524](https://github.com/hekatekey/hekatekey/pull/524)).
- **Import of Keycloak Passkeys, Security Keys, and Recovery Codes**: Imported `webauthn`, `webauthn-passwordless`, and `recovery-authn-codes` credentials alongside users via `hekatekey import-keycloak`, `POST /admin/realms`, `partialImport`, and `POST /admin/realms/{realm}/users` (which now also accepts `otp` credentials) across PostgreSQL (migration `0041_webauthn_passwordless`), MongoDB, Amazon DynamoDB, and Google Cloud Firestore Native. `GET` and `DELETE /users/{id}/credentials` list and remove imported credentials; users with a passkey second factor can authenticate using an imported recovery code; and `webauthn` credentials remain second factors while only `webauthn-passwordless` credentials allow passwordless sign-in ([#527](https://github.com/hekatekey/hekatekey/pull/527)).
- **Broker `IdpVerifyAccountLink`, Passwordless Registration, and Per-Realm Custom Email Templates**: Added Keycloak broker `idp-verify-account-link` email verification before linking federated identities, passwordless registration flows when `registration-password-action` is disabled, and per-realm customizable HTML and plain-text email templates ([#518](https://github.com/hekatekey/hekatekey/pull/518)).
- **Desktop Admin Console v2 (`/console`)**: Upgraded the embedded web admin console with unified brand tokens, strict-CSP contextual menus, and refreshed management workflows ([#520](https://github.com/hekatekey/hekatekey/pull/520), [#526](https://github.com/hekatekey/hekatekey/pull/526)).

### Changed
- **Backup Code Format**: Newly generated backup codes now match Keycloak's recovery-code format — 12 codes formatted as `XXXX-XXXX-XXXX` (~61 bits of entropy each, up from 10 codes of 40 bits). Previously issued backup codes continue to work, and hyphens are optional at entry ([#527](https://github.com/hekatekey/hekatekey/pull/527)).
- **Re-Import Safety for Existing Accounts (Operator Note)**: Re-importing a realm only attaches imported second factors (`otp`, `webauthn`, `webauthn-passwordless`, `recovery-authn-codes`) to newly created user accounts and reports skipped second factors on pre-existing accounts so user-disabled MFA devices are never silently re-enabled ([#527](https://github.com/hekatekey/hekatekey/pull/527)).
- **Storage Schema Upgrades (Operator Note)**: PostgreSQL automatically applies migrations `0040_verified_phone_unique` and `0041_webauthn_passwordless`; Google Cloud Firestore Native advances to schema `v26`; MongoDB and Amazon DynamoDB perform idempotent verified-phone backfills during `schema::check` ([#514](https://github.com/hekatekey/hekatekey/pull/514), [#527](https://github.com/hekatekey/hekatekey/pull/527)).

### Fixed
- **Keycloak TOTP BASE32 Import & DynamoDB TOTP Persistence**: Fixed decoding of Keycloak TOTP secrets encoded with `secretEncoding: BASE32` so authenticator-app codes validate as expected, and fixed DynamoDB realm imports so user TOTP credentials are persisted consistently with the other backends ([#527](https://github.com/hekatekey/hekatekey/pull/527)).

### Security
- **Server Authentication, UMA 2.0, Flow-Binding, and Strict PQC-Only Hardening**: Strengthened federated and impersonated session guards across OIDC `/authorize`, SAML sign-in, required actions (`UPDATE_EMAIL` included in credential-modifying checks with single-use `update-email+jwt` direct-session enforcement), and Account Console MFA/credential bindings; tightened authentication flow-binding validation and fail-closed `mfa_required` enforcement; normalized `POST /auth/login` unauthorized responses; and extended `tokens.pqcOnly` enforcement to `update_email` and `software_statement` JWT verifiers. **Operator note:** UMA 2.0 `subject_token` and Bearer grant policy evaluation reflects the roles present in the presented token unless `fetchRoles: true` is configured, while respecting immediate token/session revocation ([#522](https://github.com/hekatekey/hekatekey/pull/522), [#524](https://github.com/hekatekey/hekatekey/pull/524)).
- **DynamoDB Storage Invariant Hardening**: Hardened Amazon DynamoDB SCIM uniqueness and filtering, email-verification state transitions, identity-provider link-epoch checks, and paginated logout/session revocation invariants ([#519](https://github.com/hekatekey/hekatekey/pull/519)).

### Documentation & Benchmarks
- **Measured `v0.7.0` Benchmarks, PQC Matrix & Native Harness (`bench/`, `docs/performance.md`)**: Published reproducible local and live AWS Lambda Web Functions (`ARM64 provided.al2023` + DynamoDB + `ML-KEM-768`) benchmark measurements comparing `ES256`, `RS256`, `ML-DSA-65`, and `ML-DSA-87`, release binary footprint, startup time, RAM under load vs Keycloak 26.8.4, and Firestore Native ~10x commit speedup ([#517](https://github.com/hekatekey/hekatekey/pull/517)).
- **7-Language Public Documentation & Keycloak Parity Matrix Update**: Updated `docs/` (`en`, `pt-BR`, `es`, `fr`, `de`, `ja`, `zh-CN`), `README.md`, `docs/mcp.md`, `docs/llms.txt`, and `docs/keycloak-parity.md` (reducing Open P0 items from 29 to 26 across 1,119 tracked rows, with `authorization.md` reaching 0 Open P0) ([#515](https://github.com/hekatekey/hekatekey/pull/515), [#524](https://github.com/hekatekey/hekatekey/pull/524), [#527](https://github.com/hekatekey/hekatekey/pull/527)).

## [0.7.0](https://github.com/hekatekey/hekatekey/compare/v0.6.0...v0.7.0) - 2026-12-31

### Added
- **Complete Authentication Flows Admin API (Strict Jackson DTOs) and All 41 Keycloak Login Locales**: Full `/authentication/flows/*`, `/authentication/executions/*`, and `/authentication/config/*` Admin API (`flows/{alias}/copy` deep clone, `executions/flow`, `executions/execution`, `POST /executions`, `GET`/`DELETE /executions/{id}`, `raise-priority`/`lower-priority`, `GET`/`POST /executions/{id}/config`, `GET`/`PUT`/`DELETE /config/{id}`) with `check_vouching()`, built-in and bound-flow protection, runtime `DISABLED`/`REQUIRED` subflow evaluation, strict Keycloak Jackson DTO projection (`AuthenticationExecutionExportRepresentation` vs `AuthenticationExecutionInfoRepresentation` vs `AuthenticationExecutionRepresentation`), and complete 314-key translations for all 41 Keycloak 26.8.4 login languages including `dir="rtl"` for `ar` and `fa` ([#511](https://github.com/hekatekey/hekatekey/pull/511)).
- **Complete UMA 2.0 `uma-ticket` Grant, PCT, RPT Upgrade, URI Matching, `submit_request`, and Official Java Authz/Policy Enforcer Compatibility**: Added `claim_token` / `claim_token_format` (`jwt` & verified `IDToken` honoring `tokens.pqcOnly`), signed `pct` (`typ: uma-pct`), `rpt` upgrade with full policy/role re-evaluation and scoped-to-unscoped widening guards, `permission_resource_format=uri`, `permission_resource_matching_uri=true`, `response_include_resource_name`, `response_permissions_limit`, `submit_request=true` (`403 request_submitted` on `ownerManagedAccess` resources), `Authorization: Bearer <userAccessToken>` `uma-ticket` grant without client credentials, Protection API `?first=-1&max=-1` sentinel, and boolean `matchingUri=true|false` modifying `uri=...` ([#509](https://github.com/hekatekey/hekatekey/pull/509)).
- **Federation P0 Closure (SAML Session-Note & Client Mappers CRUD, Organization `autoRedirect`/`requiresUserMembership`, Instagram Preset & Allowlisted `extra_config`)**: Added `saml-user-session-note-mapper`, full SAML client `/clients/{id}/protocol-mappers/*` CRUD with duplicate UUID/name rejection and symmetric config bounds, preferred `identityProviderAlias` + fail-closed `autoRedirect` + post-IdP `requiresUserMembership` (eliminating pre-auth membership oracles and blocking non-interactive JIT provisioning), `ProviderPreset::Instagram` (completing 100% of Keycloak 26.8.4 social providers), and explicit `EXTRA_CONFIG_ALLOWLIST` with extended credential-key rejection ([#510](https://github.com/hekatekey/hekatekey/pull/510)).
- **Official Keycloak 26.x Client Interop Suites (`kcadm.sh`, Java Admin Client, `keycloak-connect`, Java `AuthzClient`, and Java `PolicyEnforcer`)**: Added automated interop harnesses verified against live HekateKey for official `quay.io/keycloak/keycloak:26.8.4` `kcadm.sh` (42/42 pass), `keycloak-connect@26.1.1` Express `enforcer()` with JWKS RS256 verification and `ML-DSA-65` RPT emission (17/17 pass), official `org.keycloak:keycloak-admin-client:26.0.13` (32/32 pass + 11/11 strict Jackson `FAIL_ON_UNKNOWN_PROPERTIES=true` pass), and official `org.keycloak:keycloak-authz-client:26.0.13` + `org.keycloak:keycloak-policy-enforcer:26.0.13` (9/9 pass across `ENFORCING`, `PERMISSIVE`, `DISABLED`, `lazyLoadPaths`, `httpMethodAsScope`, and UMA 401 challenges) ([#507](https://github.com/hekatekey/hekatekey/pull/507), [#508](https://github.com/hekatekey/hekatekey/pull/508), [#512](https://github.com/hekatekey/hekatekey/pull/512)).

## [0.6.0](https://github.com/hekatekey/hekatekey/compare/v0.5.0...v0.6.0) - 2026-12-31

### Added
- **Hosted Account Console Web UI (`/realms/{realm}/account`)**: Full server-rendered self-service console under strict `script-src 'none'` CSP with `en` and `pt-BR` localization covering Personal info, Signing in (password change, TOTP enrollment/disable, passkey management), Device activity (active session listing and revocation), Linked accounts (federated identity links), and `/content.json`, hardened with canonical `return_to` allowlisting, `referrer_uri` validation, mandatory MFA / required-action login gating, and fail-closed credential checks ([#501](https://github.com/hekatekey/hekatekey/pull/501)).
- **Pure-Rust Inline SVG TOTP QR Codes, Social Provider Icons, Detailed `passwordPolicy` Feedback, and Two-Step Identifier-First Login**: Zero-unsafe ISO/IEC 18004 QR SVG encoder rendered inline in `CONFIGURE_TOTP` and Account Console `/signing-in`, inline SVG icons for all 16 social/OIDC/SAML providers, conditional Register / Forgot password / Passkey links on `/login`, validated "Back to application" links on `error.html`, multi-violation localized (`en` / `pt-BR`) `passwordPolicy` feedback across all password flows, and two-step `auth-username-form` / `auth-password-form` identifier-first login with organization domain SSO routing ([#504](https://github.com/hekatekey/hekatekey/pull/504)).
- **Expanded Black-Box Security & PQC Probe (`interop/security-probe/probe.py`)**: Expanded from 232 to 281 automated black-box checks covering strict `PQC-Only` enforcement, Step-Up `acr.loa.map`, RP-initiated logout `POST`, social/OIDC broker presets, realm switches and attribute bounds, and SAML hardening ([#503](https://github.com/hekatekey/hekatekey/pull/503)).

### Fixed
- **Google Cloud Firestore Native Concurrency, Ordering, and ~10x Performance Improvement**: Fixed `Bson::Binary` UUID ordering in `plan::order`, added retriable handling for concurrent SAML/signing-key/installation state transitions, added exponential jittered backoff to write/backfill retry loops, eliminated transaction lock leaks and AB-BA lock-order deadlocks via canonical `BTreeMap` ordering and guaranteed rollback on error, added `scanned_catalog_rev` phantom-write detection, and implemented lock-free optimistic commits (`Precondition::UpdateTime` / `Exists(false)` + atomic `FieldTransform::Increment(1)`), cutting the 212-test Firestore Native contract suite from ~437s to 46.66s ([#505](https://github.com/hekatekey/hekatekey/pull/505)).
- **Bounded User & Group Attributes and SAML Persistent NameID Target Validation**: Enforced attribute count, key/value byte length, and 64 KiB total size ceilings across `POST/PUT /users`, `POST/PUT /groups`, service accounts, and merged user updates, while restricting `saml.persistent.name.id.for.*` keys on users to `*` or configured SAML Service Providers and rejecting them on groups and service accounts ([#503](https://github.com/hekatekey/hekatekey/pull/503)).

## [0.5.0](https://github.com/hekatekey/hekatekey/compare/v0.4.0...v0.5.0) - 2026-12-31

### Added
- **6 Native Social & OIDC Identity Provider Presets**: Built-in `amazon` (Login with Amazon), `tiktok` (Login Kit v2 with `client_key`, comma-separated scopes, strict `open_id`, `may_lack_email`, and API error rejection), `discord` (`verified` email), `govbr` (Gov.br Brazil production `https://sso.acesso.gov.br/` and staging `https://sso.staging.acesso.gov.br/` OIDC + PKCE + CPF `sub`), `slack` (Sign in with Slack OIDC + `ok: false` rejection), and `mercadolivre` (OAuth 2.0 + PKCE), all enforcing strict `email_verified` auto-link safety ([#500](https://github.com/hekatekey/hekatekey/pull/500)).
- **Step-Up Authentication (`acr_values` / `acr.loa.map`), WebAuthn Passwordless, and RP-Initiated Logout `POST`**: Client-over-realm `acr.loa.map` with intrinsic/realm LoA floor protection (preventing downgrade), LoA 1 -> LoA 2 MFA step-up, `webauthn-authenticator-passwordless` discoverable passkey browser login with nonce-gated CSP and `REQUIRED` password suppression, and same-site/cross-site RP-initiated logout `POST` with `tokens.pqcOnly` enforcement ([#499](https://github.com/hekatekey/hekatekey/pull/499)).
- **First Broker Login (`idp-review-profile` & `idp-confirm-link`) and Organization Domain Identity-First Sign-In**: Deterministic verified organization domain matching (`exact > longest wildcard suffix > ANY`) with identity-first IdP routing, hosted `idp-review-profile` (`off`/`missing`/`on`) with collision rejection, and `idp-confirm-link` requiring real password + TOTP/WebAuthn passkey verification, AEAD-sealed `storeTokens`, and IdP mapper execution ([#497](https://github.com/hekatekey/hekatekey/pull/497)).
- **OIDC/SAML IdP Mappers Execution & Realm Import (`identityProviderMappers`)**: 15 Keycloak 26.8.4 OIDC/SAML attribute, role, group, and hardcoded mappers with `syncMode` (`IMPORT`/`FORCE`/`LEGACY`), transitive realm-admin escalation protection, managing-role email overwrite protection, `check_vouching()` on CRUD, IdP delete mapper cleanup, and `POST /admin/realms` / `partialImport` / `partial-export` support ([#496](https://github.com/hekatekey/hekatekey/pull/496)).
- **SAML Attribute & Role Mappers, Multi-Certificate Rollover, Realm Login Switches, and Lockout Clear on Enable**: Full execution of all 6 SAML assertion mappers with XML escaping, `PUT /admin/realms/{realm}/identity-provider/instances/{alias}` for SAML zero-downtime certificate rollover with `check_vouching()`, real enforcement of `resetPasswordAllowed` and `editUsernameAllowed`, and brute-force lockout clearing when `PUT /users/{id}` sets `enabled: true` ([#495](https://github.com/hekatekey/hekatekey/pull/495), [#498](https://github.com/hekatekey/hekatekey/pull/498)).
- **Complete Realm & Partial Import of `authorizationSettings` (UMA), `organizations`, and `users[].federatedIdentities`**: Full validation, bounded `org_attributes`, `uma_protection` service-account role grants, `check_vouching()` enforcement across `partialImport`/`partial-export`, and updated `docs/keycloak-parity/storage-backends.md` ([#498](https://github.com/hekatekey/hekatekey/pull/498)).

### Fixed
- **Pure `rustls` + `aws-lc-rs` for Google Cloud Firestore (Zero OpenSSL)**: Switched `firestore` workspace dependency to `tls-webpki-roots` + `auth-default-crypto`, completely removing `openssl-sys` and `native-tls` from the workspace dependency tree and enabling clean AlmaLinux 9 Linux release binaries and slim Docker images ([#494](https://github.com/hekatekey/hekatekey/pull/494)).

## [0.4.0](https://github.com/hekatekey/hekatekey/compare/v0.3.0...v0.4.0) - 2026-12-31

### Added
- **Native Google Cloud Firestore Storage Backend (`hekatekey-firestore`)**: Full 63-trait native Firestore storage bundle (`firestore://<project>/<database>`) with native top-level `ttl` (`TimestampValue`) support, promoted scalar/origin-array fields with single-field `StructuredQuery` pushdown (zero composite-index requirements), chunked bulk writes (`<= 350` writes/tx staying safely below Firestore's 500-write transaction limit), idempotent schema v25 backfill migration, and atomic `unique` claim/owner grouping with orphan sentinel cleanup ([#331](https://github.com/hekatekey/hekatekey/pull/331), [#492](https://github.com/hekatekey/hekatekey/pull/492)).
- **Configurable Strict Post-Quantum (`PQC-Only`) Mode**:
  - `tokens.pqcOnly` (default `false`): enforces NIST FIPS 204 `ML-DSA-65`/`ML-DSA-87` across access/ID/JARM/UserInfo/introspection/logout token signing, OIDC discovery metadata, client registration/updates, and all inbound asymmetric JWS verifiers (JAR, `private_key_jwt`, RFC 7523 `jwt-bearer`, CIBA signed requests, DPoP, RFC 8693 token exchange, UMA tickets, realm refresh wrappers, and `id_token_hint`), rejecting classical overrides and incompatible FAPI profiles while retaining post-quantum-safe symmetric HMAC for `client_secret_jwt` ([#490](https://github.com/hekatekey/hekatekey/pull/490)).
  - `--tls-pqc-only` / `HEKATEKEY_TLS_PQC_ONLY` (default `false`): restricts native TLS termination to TLS 1.3 with `X25519MLKEM768` hybrid key exchange only ([#490](https://github.com/hekatekey/hekatekey/pull/490)).
- **Keycloak Self-Registration, Mandatory 2FA/WebAuthn, `UPDATE_EMAIL`, and Authentication Flows Admin API**: Cross-org-safe self-registration (`UserWrite.allow_existing_account` enforced across PostgreSQL, MongoDB, DynamoDB, and Firestore), browser-flow mandatory TOTP/WebAuthn enrollment and lockout bounds, same-origin POST `UPDATE_EMAIL` confirmation with dedicated `update-email+jwt` single-use tokens and session revocation, and `/admin/realms/{realm}/authentication/flows*` CRUD ([#481](https://github.com/hekatekey/hekatekey/pull/481)).
- **Keycloak 26.8.4 Differential Interop & Black-Box Security/PQC Verification Harness (`interop/`)**: Side-by-side Keycloak 26.8.4 differential suite and 232-check black-box security & PQC probe ([#489](https://github.com/hekatekey/hekatekey/pull/489)).

### Security & Hardening
- Automatic `Strict-Transport-Security: max-age=31536000; includeSubDomains` emission on HTTPS deployments and HTTPS AWS Lambda Function URL responses without clobbering realm-custom HSTS or emitting on plain `http://` ([#488](https://github.com/hekatekey/hekatekey/pull/488)).
- Verified client peer IP extraction from the rightmost valid `X-Forwarded-For` entry on AWS ALB Lambda events (`RequestContext::Alb`) ([#488](https://github.com/hekatekey/hekatekey/pull/488)).
- Clean RFC 9101 JAR cross-realm error mapping (`JarError::InvalidRequest`) and `sam validate --lint`-clean AWS SAM template ([#488](https://github.com/hekatekey/hekatekey/pull/488)).

## [0.3.0](https://github.com/hekatekey/hekatekey/compare/v0.2.2...v0.3.0) - 2026-12-31

### Added
- **Native AWS Lambda Web Functions (`hekatekey-lambda`)**: Direct `lambda_http` integration over the `axum::Router` supporting AWS Lambda Function URLs, API Gateway HTTP API v2, REST API v1, and ALB with cold-start `OnceCell` initialization, AWS-verified `source_ip` extraction, multi-value `Set-Cookie` preservation, and zeroized secret configuration.
- **AWS SAM / CloudFormation IaC (`deploy/aws-lambda/`)**: Ready-to-deploy ARM64 `provided.al2023` Lambda Function URL + single-table Amazon DynamoDB On-Demand template with GSIs, TTL, PITR, and least-privilege IAM.
- **Complete Amazon DynamoDB Storage Backend & CLI Wiring**: Full `Storage` bundle, Keycloak sessions/realm utilities/Authorization Services/storage port, `dynamodb://` URL scheme and `--create-table` in the `hekatekey` binary, boxed DynamoDB SDK and OAuth grant futures with 8 MiB worker stacks, and bounded paginated CIBA grant scans with minimum lease enforcement.
- **Post-Quantum ML-KEM-768 (FIPS 203) Hybrid Root-Key Sealing in CLI & Lambda**: `--root-key-provider hybrid-ml-kem-768` and `--unseal-ml-kem-seed-file` across `init`, `serve`, `import-keycloak`, and `hekatekey-lambda`, paired with default `ML-DSA-65` / `ML-DSA-87` (FIPS 204) token signing and `X25519MLKEM768` TLS 1.3 hybrid key exchange.
- **Keycloak UMA 2.0 Protection API, `uma-ticket` Grants, Organizations, and IdP Mappers**: Realm UMA 2.0 discovery, PAT-protected resource-set and permission-ticket endpoints backed by single-use replay storage, `urn:ietf:params:oauth:grant-type:uma-ticket` RPT/decision/permissions issuance, realm Organizations Admin API, and Identity Provider mappers CRUD.
- **Keycloak Master Realm Sub-Resources, Group Moves/Descriptions, and Realm Import Parity**: Operator-only `/admin/realms/master/*` sub-resources, cycle-safe group moves and descriptions across PostgreSQL/MongoDB/DynamoDB, SAML protocol mappers with assertion emission, and expanded realm import/export completeness.
- **PQC & Security Regression Test Suites**: Dedicated NIST FIPS 203/204 negative cryptographic test suite (`pqc_security_tests.rs`) and end-to-end security verification suite (`security_vulnerabilities_e2e.rs`).

### Security & Hardening
- Bounded Argon2id semaphore wait timeouts (`503 Service Unavailable` + `Retry-After`) and per-IP/per-client rate limiting ahead of uncached client-secret and API-key verification across token, introspection, revocation, PAR, device, CIBA, UMA protection, and middleware paths.
- Cache eviction protection on verified client secrets with explicit eviction on rotation/update/deletion, uniform client authentication failures, and duplicate `Authorization` header rejection.
- Second-factor requirement for disabling active MFA or regenerating backup codes, and organization-scoped session revocation on federated password changes.
- Process-wide outbound fetch concurrency bounds, per-URL singleflight coalescing, short JWKS negative caching, key-mismatch-only JAR JWKS retries, and registration/update-time validation blocking private, loopback, link-local, and cloud-metadata URLs (including AWS IMDS, ECS metadata, Azure Wireserver, and `AWS_LAMBDA_RUNTIME_API`).
- Preserved `RegistrationPolicy` in CIMD validation, confidential client enforcement on RFC 7523 `jwt-bearer` grant with org-scoped `jti` replay keys, protection of AI agent OAuth clients from generic client mutation/secret rotation, `check_vouching()` enforcement on `partialImport`, operator-only restriction on `all_organizations` service accounts, exact FIPS 204 AKP public key byte-length checks, and outer HTTP request timeout/observability wrapping across realm routes.
- Hardened MongoDB / Firestore Enterprise SCIM, Keycloak, and SSF durability and index definitions.

## [0.2.2](https://github.com/hekatekey/hekatekey/compare/v0.2.1...v0.2.2) - 2026-12-28

### Added

- Keycloak mappers, scope mappings, password and email links, and MongoDB import ([#308](https://github.com/hekatekey/hekatekey/pull/308))
- *(telemetry)* support OTLP resource attributes, custom headers, and GCP metadata auth ([#300](https://github.com/hekatekey/hekatekey/pull/300))
- *(mongodb)* complete Storage wiring, SSF/Logout/SAML session stores, and mongodb:// backend ([#243](https://github.com/hekatekey/hekatekey/pull/243))
- *(keycloak)* partial import and partial export over the Admin API ([#229](https://github.com/hekatekey/hekatekey/pull/229))
- *(keycloak)* create a realm with its contents over the Admin API ([#174](https://github.com/hekatekey/hekatekey/pull/174))
- *(cli)* import a directory or a file of several Keycloak realms ([#183](https://github.com/hekatekey/hekatekey/pull/183))
- *(mongodb)* organizations, accounts, groups, lockouts, rate limits and audit ([#173](https://github.com/hekatekey/hekatekey/pull/173))
- *(mongodb)* foundation of the MongoDB storage backend ([#169](https://github.com/hekatekey/hekatekey/pull/169))
- *(keycloak)* mail server, security headers, languages and names per realm ([#158](https://github.com/hekatekey/hekatekey/pull/158))
- *(keycloak)* LDAP and Active Directory user federation ([#155](https://github.com/hekatekey/hekatekey/pull/155))
- *(keycloak)* password policy, brute force and password grant per realm ([#153](https://github.com/hekatekey/hekatekey/pull/153))
- *(saml)* clients in the Admin API and import, single logout, NameID formats and IdP-initiated sign-in ([#152](https://github.com/hekatekey/hekatekey/pull/152))
- *(keycloak)* sign in by user name, and accounts without an email ([#147](https://github.com/hekatekey/hekatekey/pull/147))
- one place decides how the server connects to others ([#148](https://github.com/hekatekey/hekatekey/pull/148))
- *(keycloak)* service accounts are stored users with roles ([#146](https://github.com/hekatekey/hekatekey/pull/146))
- *(keycloak)* realm endpoints name clients by their Keycloak clientId ([#139](https://github.com/hekatekey/hekatekey/pull/139))
- store TOTP seeds encrypted under the root key ([#79](https://github.com/hekatekey/hekatekey/pull/79))

### Fixed

- *(cli,helm)* bound placeholder expansion and isolate metrics in a ClusterIP Service ([#283](https://github.com/hekatekey/hekatekey/pull/283))
- *(telemetry)* serve /metrics only on a dedicated optional listener ([#247](https://github.com/hekatekey/hekatekey/pull/247))
- *(auth)* finish a sign-in only while what it proved still holds ([#167](https://github.com/hekatekey/hekatekey/pull/167))
- *(storage)* keep links, seeds and locks consistent in PostgreSQL ([#204](https://github.com/hekatekey/hekatekey/pull/204))
- *(server)* plain HTTP connections have a limit at shutdown ([#190](https://github.com/hekatekey/hekatekey/pull/190))
- *(server)* background workers stop with the server ([#186](https://github.com/hekatekey/hekatekey/pull/186))
- administrative sign-out ends offline tokens, and administration is audited ([#145](https://github.com/hekatekey/hekatekey/pull/145))
- publish a new signing key before it signs ([#91](https://github.com/hekatekey/hekatekey/pull/91))
- hold the migration lock in a transaction and warn when no email is delivered ([#87](https://github.com/hekatekey/hekatekey/pull/87))
- tighten federated sign-in, token exchange and session handling ([#74](https://github.com/hekatekey/hekatekey/pull/74))
- regenerate openapi.json for v0.2.1 and use absolute GitHub URLs in README

### Other

- *(server)* state what tests need without SQL ([#218](https://github.com/hekatekey/hekatekey/pull/218))
- *(release)* Linux archives run on glibc 2.34 and later ([#181](https://github.com/hekatekey/hekatekey/pull/181))
- *(cli)* set the TLS provider in whichever test runs first ([#164](https://github.com/hekatekey/hekatekey/pull/164))
- the server no longer depends on PostgreSQL ([#143](https://github.com/hekatekey/hekatekey/pull/143))
- say only what the server does, and fix four small gaps ([#140](https://github.com/hekatekey/hekatekey/pull/140))
- *(conformance)* run the OpenID suite again on main ([#101](https://github.com/hekatekey/hekatekey/pull/101))
- Extend PostgreSQL pruner lifecycle coverage and persist CIBA delivery queue ([#94](https://github.com/hekatekey/hekatekey/pull/94))
- state the conformance results as the reports have them ([#81](https://github.com/hekatekey/hekatekey/pull/81))
- describe the root key sealing the binary has ([#77](https://github.com/hekatekey/hekatekey/pull/77))
- *(server,storage)* hexagonal HekatekeyState, global HTTP timeout & unified TTL GC ([#64](https://github.com/hekatekey/hekatekey/pull/64)) ([#66](https://github.com/hekatekey/hekatekey/pull/66))
- Add Enterprise Observability: OpenTelemetry OTLP, W3C traceparent, X-Request-Id & Prometheus /metrics ([#56](https://github.com/hekatekey/hekatekey/pull/56)) ([#61](https://github.com/hekatekey/hekatekey/pull/61))
- NIST SP 800-63B-4 password policy, workspace safety lints, zero prod unwrap() & parser fuzzing ([#57](https://github.com/hekatekey/hekatekey/pull/57)) ([#62](https://github.com/hekatekey/hekatekey/pull/62))
