# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1](https://github.com/hekatekey/hekatekey/compare/v0.3.0...v0.3.1) - 2026-12-31

### Added

- *(pqc)* add configurable strict PQC-only mode for JWS/OIDC and TLS 1.3 ([#490](https://github.com/hekatekey/hekatekey/pull/490))
- *(firestore)* add native Google Cloud Firestore storage backend ([#331](https://github.com/hekatekey/hekatekey/pull/331))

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
