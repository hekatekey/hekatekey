# Keycloak parity

What Keycloak **26.8.4** has and Hekatekey does not, or not completely. First
compared on 2026-12-25 from the source of both: the tag `26.8.4` and Hekatekey
`main` at `c701752`. Every REST endpoint, provider, feature flag and
representation of Keycloak was listed by a script and looked up in the crates;
the behaviour was read, not run, unless a row names a test. A change that closes
a row updates it and the counts here.

## Scopes

The Core matrix below covers the server and its embedded web console. The
29 embedded-console rows are a subset of the Operations area. Desktop, native
mobile and per-backend storage parity are tracked independently so that a
working client flow cannot hide a missing server or embedded-console feature.

| Surface | Matrix | Included in Core total? |
|---|---|---|
| Core server and embedded web console | Six areas below | Yes |
| Embedded web console only | [Console web](keycloak-parity/console-web.md) | Yes, as 29 rows inside Operations |
| Electron Desktop | [Desktop](keycloak-parity/desktop.md) | No |
| Native iOS, iPadOS and Android | [Mobile](keycloak-parity/mobile.md) | No |
| Postgres, MongoDB, Firestore and DynamoDB adapters | [Storage backends](keycloak-parity/storage-backends.md) | No |

## Core feature matrix

| Area | Rows | Implemented | Different | Partial | Missing | Open P0 | Open P1 | Open P2 |
|---|---|---|---|---|---|---|---|---|
| [OAuth 2.0, OpenID Connect, tokens and client policies](keycloak-parity/oidc.md) | 222 | 104 | 38 | 43 | 37 | 0 | 18 | 62 |
| [Admin REST API, representations and realm import](keycloak-parity/admin-api.md) | 222 | 77 | 24 | 82 | 39 | 0 | 69 | 52 |
| [Sign-in, account, credentials, pages and languages](keycloak-parity/authentication.md) | 177 | 57 | 22 | 44 | 54 | 0 | 70 | 28 |
| [SAML, identity brokering, LDAP, organizations and SCIM](keycloak-parity/federation.md) | 184 | 49 | 25 | 56 | 54 | 0 | 43 | 67 |
| [Authorization Services, admin permissions, workflows, events and sessions](keycloak-parity/authorization.md) | 123 | 39 | 17 | 28 | 39 | 0 | 39 | 28 |
| [Configuration, CLI, clustering, Kubernetes, console and extensions](keycloak-parity/operations.md) | 191 | 17 | 39 | 68 | 67 | 0 | 81 | 54 |
| **Total** | 1119 | 343 | 165 | 321 | 290 | 0 | 320 | 291 |

A row is a feature or a tight group of them, so the counts measure work and not
a percentage of Keycloak. A feature that two areas touch (service accounts,
client scopes) has a row in each. Open means partial or missing. As of `v0.9.0`,
all **10** parity files (the six Core areas above plus Console web, Desktop,
Mobile, and Storage backends) have **0 Open P0** items remaining.

## Legend

| Column | Values |
|---|---|
| Status | `implemented`, `partial`, `missing`, `different` (on purpose, by design, OAuth 2.1, post-quantum cut, or deprecated in Keycloak — intentionally not planned) |
| Pri | **P0** breaks an application, library or automation written for Keycloak, or people notice it at sign-in after a migration; **P1** commonly used; **P2** active Keycloak features that are rare, preview, or experimental. Deprecated and intentionally refused items use status `different` and priority `—` |
| Effort | S (< 1 day), M (1 to 3 days), L (1 to 2 weeks), XL (more) |
| Keycloak | Path in the Keycloak repository; its support level when it is not on by default |

## Order of work

1. **An application keeps working.** Settings take effect and tokens carry what
   the application reads: [#103](https://github.com/hekatekey/hekatekey/issues/103) client settings, [#104](https://github.com/hekatekey/hekatekey/issues/104) service accounts,
   [#39](https://github.com/hekatekey/hekatekey/issues/39), [#40](https://github.com/hekatekey/hekatekey/issues/40) client scopes and mappers, [#120](https://github.com/hekatekey/hekatekey/issues/120)
   outbound trust, [#32](https://github.com/hekatekey/hekatekey/issues/32) signing algorithm per realm, [#34](https://github.com/hekatekey/hekatekey/issues/34) password grant.
2. **A person signs in and looks after the account.** [#106](https://github.com/hekatekey/hekatekey/issues/106) username,
   [#107](https://github.com/hekatekey/hekatekey/issues/107) registration, password reset and verification, [#42](https://github.com/hekatekey/hekatekey/issues/42) required
   actions, [#109](https://github.com/hekatekey/hekatekey/issues/109), [#47](https://github.com/hekatekey/hekatekey/issues/47) second factor and passkeys, [#108](https://github.com/hekatekey/hekatekey/issues/108), [#41](https://github.com/hekatekey/hekatekey/issues/41) account
   console, [#122](https://github.com/hekatekey/hekatekey/issues/122) languages.
3. **A realm moves whole and automation runs.** [#119](https://github.com/hekatekey/hekatekey/issues/119), [#13](https://github.com/hekatekey/hekatekey/issues/13), [#12](https://github.com/hekatekey/hekatekey/issues/12) import and
   export, [#111](https://github.com/hekatekey/hekatekey/issues/111) realm settings, [#112](https://github.com/hekatekey/hekatekey/issues/112) admin roles, [#110](https://github.com/hekatekey/hekatekey/issues/110)
   authentication flows, [#121](https://github.com/hekatekey/hekatekey/issues/121), [#4](https://github.com/hekatekey/hekatekey/issues/4) client tools and adapters.
4. **Corporate sign-in.** [#114](https://github.com/hekatekey/hekatekey/issues/114) LDAP, [#115](https://github.com/hekatekey/hekatekey/issues/115), [#116](https://github.com/hekatekey/hekatekey/issues/116) SAML, [#117](https://github.com/hekatekey/hekatekey/issues/117), [#46](https://github.com/hekatekey/hekatekey/issues/46)
   identity providers, [#118](https://github.com/hekatekey/hekatekey/issues/118) organizations.
5. **Authorization.** [#113](https://github.com/hekatekey/hekatekey/issues/113) Authorization Services and UMA, [#131](https://github.com/hekatekey/hekatekey/issues/131)
   fine-grained admin permissions.
6. **The rest of P1.** [#123](https://github.com/hekatekey/hekatekey/issues/123) protocol defaults, [#37](https://github.com/hekatekey/hekatekey/issues/37) offline tokens,
   [#124](https://github.com/hekatekey/hekatekey/issues/124) client policies, [#125](https://github.com/hekatekey/hekatekey/issues/125) events, [#126](https://github.com/hekatekey/hekatekey/issues/126), [#43](https://github.com/hekatekey/hekatekey/issues/43) sessions, [#45](https://github.com/hekatekey/hekatekey/issues/45)
   user profile, [#127](https://github.com/hekatekey/hekatekey/issues/127) admin console, [#128](https://github.com/hekatekey/hekatekey/issues/128) extensions, [#129](https://github.com/hekatekey/hekatekey/issues/129)
   operations, [#130](https://github.com/hekatekey/hekatekey/issues/130) Kubernetes, [#132](https://github.com/hekatekey/hekatekey/issues/132) workflows.

P2 rows have no issue of their own; [#26](https://github.com/hekatekey/hekatekey/issues/26) tracks them.

## Intentional differences worth stating up front

- Default signing is **ML-DSA-65** (`kty: AKP`). Keycloak client libraries that
  pick the first JWKS key or only understand RSA/EC (older keycloak-js
  `public_key` use, keycloak-connect, `python-jose`) fail to verify tokens
  unless the deployment or the realm switches to RS256, ES256 or PS256:
  `tokens.signingAlgorithm` switches the whole deployment, and per-organization
  `signingAlgorithm` / `responseSigningAlgorithm` (or the Keycloak realm's
  `defaultSignatureAlgorithm`) switches one realm while other realms keep
  ML-DSA-65.
- OAuth 2.1: no implicit, no `plain` PKCE, no wildcard redirect URIs, and the
  password grant only for a realm client an administrator enables it for.

## RFCs and specifications

| Spec | Requirement | Hekatekey status | Evidence | Gap level | Pri | Effort |
|---|---|---|---|---|---|---|
| RFC 6749 OAuth 2.0 | code, client credentials, refresh, errors | `implemented`; implicit removed (OAuth 2.1), password only for realm clients that enable it | `oidc_e2e`, `token_e2e` | MAY (6749 grants are optional) | P0 via Keycloak apps | S |
| OAuth 2.1 (draft-ietf-oauth-v2-1) | PKCE, exact redirect, no implicit/password, refresh rotation or binding | `implemented`; a realm client can opt in to the password grant | `parse.rs:339` | — | — | — |
| RFC 6750 Bearer | header, body; `WWW-Authenticate` | `implemented` | `crates/hekatekey-resource/src/challenge.rs` | — | — | — |
| RFC 7636 PKCE | S256 MUST be supported; plain MAY | `implemented` (S256) | `parse.rs:339` | — | — | — |
| RFC 9700 Security BCP | exact redirect, PKCE, sender-constrained, no implicit | `implemented` | — | — | — | — |
| RFC 7009 Revocation | | `implemented` | `oauth_endpoints_e2e` | — | — | — |
| RFC 7662 Introspection | | `implemented` | `oauth_endpoints_e2e` | — | — | — |
| RFC 9701 JWT introspection response | | `implemented` | `introspection_jwt_e2e` | — | — | — |
| RFC 7591 / 7592 Dynamic registration and management | | `implemented` (`/oauth/register`, `/oauth/register/{client_id}`; under a realm at `clients-registrations/openid-connect`) | `registration_e2e`; `keycloak_js_e2e` | — | — | — |
| RFC 8414 AS metadata | path insertion | `implemented` | `discovery.rs:9-17` | — | — | — |
| RFC 8628 Device grant | | `implemented` | `device_e2e` | — | — | — |
| RFC 8693 Token exchange | | `implemented` | `token_exchange_e2e` | — | — | — |
| RFC 8705 mTLS | client auth + bound tokens + aliases | `implemented` | `mtls_e2e` | — | — | — |
| RFC 8707 Resource indicators | | `implemented` | `resources.rs` | — | — | — |
| RFC 9068 JWT access token profile | `typ: at+jwt` MUST | `implemented` (differs from Keycloak's `JWT`) | `token.rs:757` | — | P2 | — |
| RFC 9101 JAR | | `implemented` | `discovery.rs:255` | — | — | — |
| RFC 9126 PAR | | `implemented` | `par_e2e` | — | — | — |
| RFC 9207 `iss` response parameter | | `implemented` | `discovery.rs:279` | — | — | — |
| RFC 9396 RAR | | `implemented` | `rar_e2e` | — | — | — |
| RFC 9449 DPoP | proof, nonce, `cnf.jkt`, `dpop_jkt` | `implemented` | `dpop_e2e` | — | — | — |
| RFC 9470 Step-up authentication challenge | RS returns `insufficient_user_authentication` with `acr_values`/`max_age`; AS honors them | `partial`: AS honors `acr_values`/`max_age`; resource crate challenge for step-up not verified | `crates/hekatekey-resource/src/challenge.rs` | SHOULD | P2 | S |
| RFC 9728 Protected resource metadata | | `implemented` | `discovery.rs:148-151`; `resource_e2e` | — | — | — |
| RFC 7515/7517/7518/7519 JOSE/JWT | JWS, JWK, JWA (RS256 MUST for OIDC) | `implemented`; JWE (RFC 7516) `missing` | `crates/hekatekey-identity/src/jose.rs` | MAY (JWE optional) | P2 | L |
| ML-DSA for JOSE (draft-ietf-cose-dilithium, `AKP` kty, `ML-DSA-44/65/87`) | | `implemented` for ML-DSA-65/87 (`kty: AKP`); ML-DSA-44 not offered | `jose.rs:116,145,415-449`; `crates/hekatekey-identity/tests/pqc_vectors.rs` | — | P2 | S |
| OIDC Core 1.0 | ID token, UserInfo, claims parameter, `prompt`, `max_age`, `acr`, pairwise, request objects | `implemented`; hybrid and implicit flows `missing`; signed/encrypted UserInfo encryption `missing` | `oidc_e2e` | MAY (hybrid optional for OPs other than "Dynamic" profile) | P2 | M |
| OIDC Discovery 1.0 | RS256 MUST be in `id_token_signing_alg_values_supported` | `implemented` (listed) | `discovery.rs:222-224` | — | — | — |
| OIDC Dynamic Registration 1.0 | | `implemented` | `registration_e2e` | — | — | — |
| OIDC Session Management 1.0 | `check_session_iframe` | `implemented` at `/oauth/check_session`; under a realm Keycloak's iframe protocol instead | `crates/hekatekey-identity/src/session_management.rs` | — | — | — |
| OIDC Front-Channel Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC Back-Channel Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC RP-Initiated Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC CIBA Core 1.0 | poll, ping, push | `implemented`; `user_code` unsupported (`backchannel_user_code_parameter_supported: false`) | `ciba_e2e`; `grant_settings.rs:232` | MAY | P2 | S |
| OIDC `prompt=create` (Initiating User Registration 1.0) | | `partial`: accepted and answered as Keycloak does without self-registration; no sign-up page | `parse.rs` | MAY | P2 | M |
| JARM | | `implemented` | `jarm_e2e` | — | — | — |
| FAPI 2.0 Security Profile and Message Signing | | `implemented` | `fapi_e2e` | — | — | — |
| FAPI-CIBA | | `implemented` | `discovery.rs:296-318` | — | — | — |
| SCIM 2.0 RFC 7643/7644 | Users, Groups, Bulk, filter, PATCH, discovery | `implemented`; `/Me` answers 501 | `scim_*_e2e` (6 suites) | — | — | — |
| SSF 1.0 / CAEP / RISC | transmitter, streams, verification, push/poll | `implemented` | `ssf_e2e` | — | — | — |
| UMA 2.0 Grant / Federated Authorization | | `partial` (Protection API `/resource_set` & `/permission`, `uma-ticket` RPT/PCT/claim_token/`submit_request`, Bearer grant, resource/scope/policy evaluation; missing `/authz/protection/uma-policy`, `/authz/protection/permission/ticket`, and `token_type_hint=requesting_party_token` introspection) | `keycloak_uma_e2e`; `keycloak_uma_full_e2e` | — | P1 | M |
| SAML 2.0 Web SSO | | `partial` (service provider and identity provider) | `saml2_e2e`, `saml_clients_e2e`, `saml_logout_e2e`, `saml_providers_e2e`, `saml_signing_key_e2e` | — | P1 | L |
| OpenID4VCI | | `missing` | — | — | P2 | XL |

## Third-Party Trademarks

*Keycloak® is a registered trademark of the Linux Foundation / CNCF. All other product names, logos, and trademarks are the property of their respective owners. HekateKey is an independent open-source project and is not affiliated with, endorsed by, or sponsored by the Keycloak project or the Linux Foundation.*
