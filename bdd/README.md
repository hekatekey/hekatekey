# Hekatekey BDD Test Specification Catalog

This directory contains the Behavior-Driven Development (Gherkin `.feature`) specification catalog covering Hekatekey's full product surface across all 8 functional domains.

## Catalog Index

| Domain | Feature Files | Coverage |
|---|---|---|
| 1. Authentication, Accounts, Passwords, Organizations, RBAC & Lockout | `01-authentication-and-accounts.feature`, `02-organizations-invitations-and-rbac.feature`, `03-lockout-rate-limiting-and-reauthentication.feature` | Sign-up policies, login anti-enumeration, CSRF, org switching, password policies/history/expiration/reset, email verification, invitations, Owner/Admin/Member/Viewer/operator RBAC, API keys, sessions, rate limiting, trusted proxies, lockout, `sign_in_again` |
| 2. MFA & Passkeys / WebAuthn | `04-mfa-totp-and-backup-codes.feature`, `05-passkeys-and-webauthn.feature` | TOTP enrollment/confirm/verify/disable, replay prevention, single-use backup codes, TOTP preservation across org deletion, org MFA enforcement, FIDO2 passkey registration/login/UV/clone detection/deletion |
| 3. OAuth 2.1 & OpenID Connect | `06-oauth-authorization-code-pkce-and-par.feature`, `07-oauth-tokens-refresh-client-credentials-introspection-revocation.feature`, `08-oauth-device-flow-ciba-and-token-exchange.feature`, `09-oidc-discovery-jwks-userinfo-and-logout.feature`, `10-oauth-sender-constraints-rar-resources-dcr-and-cimd.feature`, `24-fapi-2-0-cryptography-pairwise-and-advanced-security.feature`, `25-oidf-certification-oidc-core-dynamic-and-logout.feature`, `26-oidf-certification-fapi2-and-ciba.feature`, `27-oidf-certification-ssf-caep-and-rfc-wire-invariants.feature` | Auth Code + PKCE S256, PAR, JAR, JARM, RFC 9207, refresh rotation + reuse detection, client credentials, JWT-Bearer, Device Flow, CIBA (poll/ping/push), Token Exchange RFC 8693, Introspection RFC 7662/9701, Revocation RFC 7009, Discovery, JWKS (classical + ML-DSA), UserInfo, RP-Initiated & Back-Channel Logout, DPoP, mTLS, RAR, Resource Indicators, DCR + software statements, per-org CIMD, FAPI 2.0 Security & Message Signing, JWS attack resistance, pairwise subjects, custom domains, deep SSRF, and full OpenID Foundation Conformance Suite certification & RFC wire-level invariants |
| 4. AI Agents | `11-ai-agents-lifecycle-delegation-and-kill-switch.feature` | Registration, role matrix, sponsor binding & live scope ceilings, Owner protection, `private_key_jwt` + DPoP auth, `may_act`/`act` delegation & CIBA, key rotation, irreversible kill switch |
| 5. Keycloak Compatibility | `12-keycloak-realms-oidc-and-account-api.feature`, `13-keycloak-admin-users-groups-roles-clients-and-components.feature`, `14-keycloak-required-actions-authz-services-and-import.feature`, `28-keycloak-parity-deep-admin-oidc-and-authz.feature` | Realms, master token, OIDC protocol paths, lifetimes, remember-me, split signing, realm SMTP, sessions/brute-force/events, Account REST API, Users/Groups/Roles/Clients/Service Accounts/Client Scopes/Components, fine-grained `realm-management` RBAC, Required Actions & AIA, Authorization Services & policy evaluation, Partial & Whole Realm Import |
| 6. Federation & Enterprise | `15-oidc-identity-broker.feature`, `16-saml-2-0-sso-slo-and-metadata.feature`, `17-ldap-federation-and-sync.feature`, `18-scim-2-0-provisioning.feature`, `19-shared-signals-framework-ssf-caep-risc.feature`, `29-keycloak-parity-saml-ldap-and-scim-edge-cases.feature` | OIDC Broker (14 presets, linking, JIT, stored tokens, SSRF), SAML 2.0 SP & IdP (SSO, SLO, IsPassive, AuthnContext, NameID, cross-protocol SLO, metadata, key rollover, XMLDSig/XXE/Exc-C14N bounds), LDAP bind/JIT/sync/injection/circuit-breaker/AD/eDirectory/BER bounds, SCIM 2.0 Users/Groups/Search/PUT/PATCH/ETag/Bulk/Entra & Okta idioms, SSF/CAEP/RISC transmitter (poll/push/SETs) |
| 7. Operations, Telemetry, Security Middleware, UI & Storage | `20-operations-lifecycle-seal-keys-and-health.feature`, `21-telemetry-metrics-audit-cors-headers-and-ui.feature`, `22-storage-backends-and-contract-invariants.feature` | Init/serve/CLI, seal/unseal & hybrid ML-KEM-768, sealed-state matrix, `/healthz` & `/readyz`, signing key rotation, settings, dedicated `/metrics` listener vs public 404, W3C tracing, audit redaction, CORS & security headers, sandboxed MiniJinja UI & i18n, PostgreSQL / MongoDB / Firestore / DynamoDB contract invariants |
| 8. Resource Server SDK | `23-resource-server-sdk-verification-and-bindings.feature` | `hekatekey-resource`: RFC 9728 metadata, credential extraction, offline JWKS & online introspection verification, DPoP & mTLS sender constraints, scopes, RFC 9470 step-up, RFC 8693 `act` chain |
| 9. Desktop & Mobile Clients (Electron, iOS/iPadOS, Android) | `30-desktop-instances-vault-tls-and-oauth-lifecycle.feature`, `31-desktop-admin-workflows-and-boundaries.feature`, `32-desktop-electron-ipc-daemon-and-ui-a11y.feature`, `33-mobile-ios-android-ciba-biometrics-and-account.feature` | Unified & expanded desktop/mobile suite: multi-instance profiles, fail-closed OS vaults (Keychain/Keystore/Linux safeStorage), TLS/CA isolation, OAuth 2.1 PKCE loopback & single-flight refresh, Keycloak/native admin workflows & partial parity, Electron IPC/sandbox/file-picker/daemon/Playwright UI & WCAG a11y, iOS & Android CIBA+RAR approvals, biometric lock, deep-link phishing guards, privacy shields, concealed clipboard, self-service MFA/passkeys/sessions |

## Tag Conventions

- Domain tags: `@domain-auth`, `@domain-rbac`, `@domain-security`, `@domain-mfa`, `@domain-webauthn`, `@domain-oauth`, `@domain-oidc`, `@domain-agents`, `@domain-keycloak`, `@domain-federation`, `@domain-broker`, `@domain-saml`, `@domain-ldap`, `@domain-scim`, `@domain-ssf`, `@domain-ops`, `@domain-telemetry`, `@domain-storage`, `@domain-resource-sdk`, `@domain-desktop`, `@domain-mobile`
- Scenario category tags: `@happy-path`, `@edge-case`, `@negative`, `@rbac`, `@cross-tenant`, `@security`, `@oidf-certification`, `@bdd-live`

## Running the Executable BDD Suite

The executable Rust BDD integration suite lives in `crates/hekatekey-server/tests/bdd_e2e.rs` and parses every `.feature` file in `bdd/features/` directly against a real Hekatekey HTTP server and an isolated PostgreSQL scratch database (no mocks).

```bash
# Validate Gherkin syntax and uniqueness across all 33 feature files (no DB required):
cargo test -p hekatekey-server --test bdd_e2e bdd_catalog_parses_cleanly

# Execute all @bdd-live scenarios against real PostgreSQL:
HEKATEKEY_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55433/postgres \
  cargo test -p hekatekey-server --test bdd_e2e -- --nocapture
```
