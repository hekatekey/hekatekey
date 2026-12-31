# Hekate Cloud Architecture & Auth0 Parity Plan

This document outlines the architectural roadmap for running **Hekate Cloud** (a managed, multi-tenant Identity-as-a-Service control plane on top of open-source Hekatekey) and tracks the concrete feature gaps between Hekatekey `v0.7.0` and Auth0.

## 1. Auth0 Parity Assessment (`v0.7.0`)

### Where Hekatekey Already Matches or Exceeds Auth0

- **Core protocols:** OpenID Connect 1.0, OAuth 2.1, PAR, JAR, JARM, FAPI 2.0, DPoP (RFC 9449), mTLS (RFC 8705), CIBA, Device Authorization, Token Exchange (RFC 8693), Rich Authorization Requests (RFC 9396), Protected Resources (RFC 8707).
- **Enterprise federation & provisioning:** SAML 2.0 (IdP and SP with multi-cert rollover), SCIM 2.0, LDAP / Active Directory, UMA 2.0, Shared Signals Framework (SSF / CAEP), and full Keycloak Admin API + Account Console compatibility.
- **Social & regional identity providers:** 21 built-in presets including Google, GitHub, Microsoft Entra, Apple, Amazon (LWA), TikTok (Login Kit v2), Discord, Gov.br (production and staging), Slack, Mercado Livre, Facebook, Instagram, LinkedIn, GitLab, X, Bitbucket, PayPal, OpenShift, Stack Overflow, Generic OIDC, and Generic OAuth 2.0.
- **Cryptography & deployment flexibility:** Post-Quantum signing (`ML-DSA-65`, `ML-DSA-87`) and key wrapping (`ML-KEM`), envelope-encrypted root key sealing, 4 storage backends (PostgreSQL, MongoDB, DynamoDB, Firestore), and native AWS Lambda Web Functions support.
- **AI Agents:** First-class delegated agent principals with human sponsors, resource/scope ceilings, DPoP binding, and instant kill switches.

### Concrete Gaps Compared to Auth0

| Capability | Auth0 Offering | Hekatekey `v0.7.0` Status | Target Phase |
|---|---|---|---|
| **Transactional Auth Hooks / Actions** | Sandboxed JS/TS Actions on `post-login`, `pre-user-registration`, `credentials-exchange`, `post-change-password` | Protocol and IdP mappers only; no outbound transactional hooks | Phase 3 |
| **Desktop Admin Console (`/console`)** | Full visual management for tenants, apps + quickstarts, social/enterprise connections, security/MFA, branding, logs | Upgraded in Phase 1 (multi-tenant apps directory, quickstarts, 21-preset gallery, SAML, visual security & auth policy editors, command palette) | Phase 1 |
| **Real-Time Event / Log Streams** | Per-tenant streaming to HTTP Webhooks, Datadog, EventBridge, Splunk with retries and signatures | DB audit log + OpenTelemetry/Prometheus; no per-tenant webhook sinks | Phase 3 |
| **Custom Domains + Automated TLS** | `auth.customer.com` with DNS verification and automatic edge TLS certificates | Custom domain routing supported in settings; no DNS TXT verification or ACME automation | Phase 2 |
| **B2B Self-Service SSO & SCIM Onboarding** | Expiring setup links for customer IT admins to configure Okta/Entra SAML/OIDC and SCIM | Admin API + org domain identity-first routing; no white-label self-service wizard | Phase 3 |
| **Developer Ecosystem (SDKs, Terraform, CLI)** | Official framework SDKs, Terraform provider, Deploy CLI, in-console quickstarts | In-console quickstarts (Phase 1) + OpenAPI + Keycloak client interop; native `@hekatekey/*` SDKs and Terraform provider planned | Phase 3 |
| **Attack Protection & Adaptive MFA** | Bot/CAPTCHA (Turnstile/hCaptcha), IP reputation, impossible travel risk scoring | Account lockout, HIBP breached-password check, step-up `acr.loa.map`; no CAPTCHA hook or risk engine | Phase 3 |
| **SMS / WhatsApp / Push MFA** | Passwordless SMS/WhatsApp OTP, Magic Links, Push MFA | Email OTP, TOTP (inline SVG QR), Passkeys/WebAuthn (including passwordless), Recovery Codes | Phase 3 |

## 2. Hekate Cloud Architecture

Hekate Cloud keeps **one open-source Rust data plane** (`hekatekey-server` / `hekatekey-lambda`) and layers a managed **Control Plane** on top, avoiding any fork of core protocol or security logic.

```
┌──────────────────────────────────────────────────────────────────────┐
│                   Hekate Cloud Control Plane                         │
│  cloud.hekatekey.com                                                 │
│  - Customer signup, workspaces, and environments (dev/staging/prod)  │
│  - Billing & usage metering (Stripe / Metronome: MAU, M2M, IdPs)     │
│  - Custom domain DNS TXT verification & edge TLS (Cloudflare/ACME)   │
│  - Regional KMS / HSM root-key sealing & backup orchestration        │
│  - Managed transactional email (SES / Resend + per-tenant DKIM)      │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ Provisioning, Quotas, Usage Events
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────┐       ┌───────────────┐       ┌───────────────┐
│ Data Plane    │       │ Data Plane    │       │ Enterprise    │
│ sa-east (BR)  │       │ us-east (US)  │       │ Dedicated/BYOC│
│ hekatekey     │       │ hekatekey     │       │ hekatekey     │
│ (stateless)   │       │ (stateless)   │       │ (isolated DB) │
└───────┬───────┘       └───────┬───────┘       └───────┬───────┘
        ▼                       ▼                       ▼
  Shared Multi-Tenant     Shared Multi-Tenant     Dedicated PG /
  PG / Firestore / DDB    PG / Firestore / DDB    Mongo / Dynamo
```

### Multi-Tenant Isolation Model

- **Tenant = Organization / Realm:** Every customer environment maps to an isolated Hekatekey organization (`org_id` + unique `slug`) with its own OAuth/OIDC clients, SAML SPs, upstream IdPs (envelope-encrypted secrets AAD-bound to `(org_id, provider_id)`), users, sessions, signing policies, and UI theme.
- **Tiered Deployment Topology:**
  - **Free / Developer / Pro:** Shared multi-tenant regional data plane with per-tenant quotas, rate-limit buckets, and logical isolation enforced in every storage contract.
  - **Enterprise / Regulated:** Dedicated database or Bring-Your-Own-Cloud (BYOC) deployment running the identical open-source container or AWS Lambda bundle.

## 3. Phased Implementation Roadmap

### Phase 1 — Desktop Admin Console v2 (Immediate)

- **Multi-Tenant Workspace & Apps Directory:** Unified Tenants & Apps tab listing every tenant/organization accessible to the operator alongside its OAuth/OIDC apps, SAML SPs, AI Agents, and connected IdPs, with instant tenant switching and organization slug/domain management.
- **Auth0-Style Applications & Quickstarts:** Application cards and a slide-over inspector drawer with copy-paste Quickstart snippets (Next.js, React SPA PKCE, Node/Express, Rust, cURL) pre-filled with the tenant's live endpoints and `clientId`, plus credential rotation and endpoint copy actions.
- **Connections Gallery (21 Presets + SAML 2.0):** Searchable, categorized gallery for all 21 built-in social/OIDC presets (including Amazon, TikTok, Discord, Gov.br prod/staging, Slack, Instagram, and Mercado Livre) with one-click setup, callback URL display, and `email_verified` auto-link safety indicators, alongside SAML 2.0 IdP management.
- **Visual Security & Auth Policy Editors:** Structured forms for organization overrides (`customDomain`, registration/email verification, FAPI profile, token TTLs, password policy) and global settings (MFA, WebAuthn/Passkeys, DPoP, lockout), plus SSF stream visibility and audit log search/CSV export.
- **Desktop Ergonomics:** Command palette (`Cmd+K` / `Ctrl+K`) jumping across tabs, tenants, apps, and presets while maintaining zero external dependencies and strict CSP (`script-src 'self'; style-src 'self'`).

### Phase 2 — Cloud Tenant Primitives (Core Engine)

1. **Per-Tenant Quotas & Plan Enforcement (`OrganizationQuotas`):**
   - Configurable limits per organization: `maxMau`, `maxClients`, `maxIdentityProviders`, `maxM2mTokensPerMonth`, `auditRetentionDays`, and `requestsPerMinute`.
   - Enforced at write/issuance boundaries with structured `429` / `402` error payloads and soft-limit warnings emitted as audit events.
2. **Asynchronous Usage Metering:**
   - Emit idempotent metering records (`org_id`, `metric`, `distinct_subject_hash`, `bucket_month`, `count`) for MAU, M2M token issuances, active enterprise IdP connections, and SCIM sync events.
   - Expose operator-only `/admin/usage` summary endpoints and push adapters for Stripe Billing Meters / Metronome.
3. **DNS TXT Domain Ownership Verification:**
   - Generate per-org verification challenges (`_hekatekey-verify.<domain> TXT "hekatekey-verify=<token>"`).
   - Require verified ownership before activating `customDomain` routing or domain-based home-realm discovery (`organizations` domain routing).
4. **Tenant Lifecycle & Compliance APIs:**
   - Environment metadata (`dev` / `staging` / `prod`), region tags, full realm export, and verifiable tenant deletion / cryptographic key shredding.
5. **Managed Email & Per-Tenant Sender Identities:**
   - Platform-level transactional email provider (SES / Resend / SMTP pool) with optional per-tenant verified sender domains (SPF/DKIM/DMARC).

### Phase 3 — Auth0 Parity Differentiators

1. **Transactional Auth Hooks (Actions):**
   - Outbound signed HTTP webhooks (and optional WASM sandboxes) for `pre-login`, `post-login` (claim enrichment / custom deny), `pre-register`, and `credentials-exchange`.
   - Strictly SSRF-guarded via `Outbound`, bounded by sub-second timeouts, circuit breakers, and configurable fail-open/fail-closed policies.
2. **Per-Tenant Real-Time Event Streams:**
   - Delivery of audit and authentication events to signed HTTP webhooks, Datadog, AWS EventBridge, and SIEM sinks with exponential backoff and dead-letter visibility in `/console`.
3. **B2B Self-Service SSO & SCIM Onboarding Portal:**
   - Time-limited, single-org magic links allowing an enterprise customer's IT administrator to configure SAML/OIDC, verify domains, and mint SCIM tokens without accessing the full console.
4. **Bot Protection, Adaptive MFA, & Developer Tooling:**
   - Pluggable CAPTCHA verification (Cloudflare Turnstile / hCaptcha) on signup/login/password-reset.
   - Risk-scored step-up MFA (new device, impossible travel, IP reputation).
   - Native TypeScript/React/Next.js SDKs, Terraform provider (`terraform-provider-hekatekey`), and `hekatekey deploy` declarative sync CLI.
