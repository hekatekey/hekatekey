# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3](https://github.com/hekatekey/hekatekey/compare/v0.2.2...v0.2.3) - 2026-12-31

### Added

- *(lambda,dynamodb,pqc)* add native AWS Lambda Web Functions, full DynamoDB storage, and ML-KEM-768 sealing ([#483](https://github.com/hekatekey/hekatekey/pull/483))
- *(mongodb)* add Firestore Enterprise IAM and live contract harness ([#316](https://github.com/hekatekey/hekatekey/pull/316))

### Fixed

- *(server,dynamodb,cli)* box token grant and DynamoDB SDK futures with 8 MiB worker stacks ([#486](https://github.com/hekatekey/hekatekey/pull/486))
- propagate auth storage errors, complete DynamoDB token fields, and fix doc drift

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
