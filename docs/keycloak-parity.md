# Keycloak and RFC parity matrix

Baseline: Keycloak **26.8.4** (tag `26.8.4`, source read at that tag; `KC:` paths
below are relative to the Keycloak repository root) and Hekatekey at branch
`audit/2026-12-24`; the token claim, account, required action, brokering, SAML
and passkey rows, and §13, at `main` `db1cbd4` (2026-12-25). Hekatekey paths
are relative to this repository.

Evidence was gathered by reading both code bases and by running, against a
scratch PostgreSQL server, the end-to-end suites `keycloak_oidc_e2e` (2),
`keycloak_admin_e2e` (5), `oidc_e2e` (38), `logout_e2e` (14),
`token_exchange_e2e` (9), `device_e2e` (7), `ciba_e2e` (14), `dpop_e2e` (8),
`par_e2e` (7), `registration_e2e` (14), `oauth_endpoints_e2e` (7) and
`introspection_jwt_e2e` (2): 127 tests, all passing on 2026-12-24.

## Legend

| Column | Values |
|---|---|
| Status | `implemented`, `partial`, `missing`, `different` (intentionally different, by design or by OAuth 2.1) |
| Priority | **P0** breaks an application written for Keycloak (keycloak-js, keycloak-connect, Spring Security / Quarkus OIDC, python-keycloak, Keycloak Admin Client, Terraform `keycloak` provider); **P1** commonly used; **P2** rare |
| Effort | S (< 1 day), M (1 to 3 days), L (1 to 2 weeks), XL (more) |
| RFC level | For spec rows: the normative keyword the gap falls under (MUST / SHOULD / MAY) |

Shorthand: `KC-OIDC` = `KC:services/src/main/java/org/keycloak/protocol/oidc`,
`KC-ADM` = `KC:services/src/main/java/org/keycloak/services/resources/admin`,
`WS-KC` = `crates/hekatekey-server/src/keycloak`.

## 1. Realm routing and OIDC endpoints (`/realms/{realm}/…`)

The realm is a Hekatekey organization addressed by slug; the path table lives
in `WS-KC/mod.rs:22-38` and `RENAMED` (`WS-KC/mod.rs:97-117`).

| Endpoint | Keycloak | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| `GET /realms/{realm}` (public info: `realm`, `public_key`, `token-service`, `account-service`) | `KC:services/src/main/java/org/keycloak/services/resources/PublicRealmResource.java` | `implemented` (`public_key` is the deployment's RS256 key, which verifies access tokens only when `tokens.signingAlgorithm` is `RS256`) | `WS-KC/oidc.rs:526`; test `keycloak_oidc_e2e::a_keycloak_client_signs_in_refreshes_introspects_and_logs_out` | P1 | — |
| `/.well-known/openid-configuration` | `KC-OIDC/OIDCWellKnownProvider.java:130-235` | `implemented` (content differs, see §2) | `WS-KC/mod.rs:27`; `crates/hekatekey-server/src/oauth/discovery.rs:193` | P0 | — |
| `/.well-known/oauth-authorization-server` | `KC:services/.../protocol/oidc/OIDCWellKnownProvider.java` (also served as RFC 8414) | `implemented` | `WS-KC/mod.rs:28` | P1 | — |
| `/.well-known/uma2-configuration` | `KC:services/src/main/java/org/keycloak/authorization/config/UmaWellKnownProviderFactory.java` | `missing` | no route | P2 | S (with UMA) |
| `protocol/openid-connect/auth` | `KC-OIDC/OIDCLoginProtocolService.java:151`, `KC-OIDC/endpoints/AuthorizationEndpoint.java` | `implemented` | `WS-KC/mod.rs:98` | P0 | — |
| `protocol/openid-connect/auth/device` | `KC-OIDC/grants/device` | `implemented` (when `grants.deviceEnabled`) | `WS-KC/mod.rs:108-111`; `device_e2e` | P1 | — |
| `protocol/openid-connect/token` | `KC-OIDC/OIDCLoginProtocolService.java:177`, `KC-OIDC/endpoints/TokenEndpoint.java:130` | `implemented` (grant set differs, §3) | `WS-KC/oidc.rs:132` | P0 | — |
| `protocol/openid-connect/token/introspect` | `KC-OIDC/endpoints/TokenEndpoint.java:192`, `TokenIntrospectionEndpoint.java:85` | `implemented` (adds Keycloak's claims and `username`) | `WS-KC/oidc.rs:494`; `keycloak_oidc_e2e` | P0 | — |
| `protocol/openid-connect/userinfo` (GET, POST) | `KC-OIDC/endpoints/UserInfoEndpoint.java:132-149` | `implemented` (adds `preferred_username`) | `WS-KC/mod.rs:104`; `keycloak_oidc_e2e` | P0 | — |
| `protocol/openid-connect/certs` | `KC-OIDC/OIDCLoginProtocolService.java:193-200` | `implemented` (JWKS contains `AKP` ML-DSA keys first; see §11) | `WS-KC/mod.rs:105` | P0 | — |
| `protocol/openid-connect/logout` (GET/POST RP-initiated) | `KC-OIDC/endpoints/LogoutEndpoint.java:172,388` | `implemented` | `crates/hekatekey-server/src/logout/endpoint.rs:250,290`; `logout_e2e` | P0 | — |
| `protocol/openid-connect/logout` with `refresh_token` (adapter back-channel style) | `KC-OIDC/endpoints/LogoutEndpoint.java:388` | `implemented` (rewritten to revocation, 204) | `WS-KC/oidc.rs:161-182` | P0 | — |
| `protocol/openid-connect/logout/logout-confirm` | `KC-OIDC/endpoints/LogoutEndpoint.java:405,442` | `implemented` under Hekatekey's own path `/oauth/logout/confirm` | `crates/hekatekey-server/src/logout/endpoint.rs:527` | P2 | — |
| `protocol/openid-connect/logout/backchannel-logout` (Keycloak as RP of a brokered IdP) | `KC-OIDC/endpoints/LogoutEndpoint.java:636` | `missing` | — | P2 | M |
| `protocol/openid-connect/revoke` | `KC-OIDC/OIDCLoginProtocolService.java:230`, `TokenRevocationEndpoint.java:90` | `implemented` | `WS-KC/mod.rs:107` | P1 | — |
| `protocol/openid-connect/login-status-iframe.html` (+ `/init`) | `KC-OIDC/OIDCLoginProtocolService.java:182`, `endpoints/LoginStatusIframeEndpoint.java:76` | `implemented`: Keycloak's page, `postMessage` protocol and `KEYCLOAK_SESSION` cookie (base64url SHA-384 of the session `sid`), `/init` origin check (204/403). Because a Hekatekey access token's `sid` is its refresh family, the iframe maps it once per `sid` through `…/login-status-iframe.html/session`; keycloak-js sees Keycloak's answers. Under a realm, `session_state` is the session `sid` | `crates/hekatekey-server/src/keycloak/login_status.rs`; `keycloak_js_e2e` (real keycloak-js 26.2.5 in headless Chrome with `--features browser-tests`) | **P0** | — |
| `protocol/openid-connect/3p-cookies/step1.html`, `step2.html` | `KC-OIDC/OIDCLoginProtocolService.java:187` | `implemented` (Keycloak's two pages: test cookies, then `supported`/`unsupported`) | `crates/hekatekey-server/src/keycloak/login_status.rs`; `keycloak_js_e2e` | P1 | — |
| `protocol/openid-connect/registrations` (keycloak-js `register()`) | `KC-OIDC/OIDCLoginProtocolService.java:159` | `implemented` as Keycloak answers a realm without self-registration (`AuthorizationEndpoint.java:280`): the 400 "registration not allowed" page; organizations gain members by invitation. A hosted sign-up page for realms is `missing` | `WS-KC/oidc.rs` (`registrations`); `keycloak_js_e2e` | P1 | M (sign-up page) |
| `protocol/openid-connect/forgot-credentials` | `KC-OIDC/OIDCLoginProtocolService.java:168` | `missing` under that path (Hekatekey has its own password reset pages) | `crates/hekatekey-server/src/auth/password_reset_routes.rs` | P2 | S |
| `protocol/openid-connect/oauth/oob` | `KC-OIDC/OIDCLoginProtocolService.java:235` | `different` (out-of-band redirect deprecated; not offered) | — | P2 | — |
| `protocol/openid-connect/ext/par/request` | `KC-OIDC/par` | `implemented` | `WS-KC/mod.rs:116`; `par_e2e` | P1 | — |
| `protocol/openid-connect/ext/ciba/auth` | `KC-OIDC/grants/ciba` | `implemented` | `WS-KC/mod.rs:112-115`; `ciba_e2e` | P2 | — |
| `protocol/openid-connect/ext/ciba/auth/callback` (decoupled authentication channel) | `KC-OIDC/grants/ciba/endpoints` | `different` (Hekatekey approves on its own `/approve/` pages; no HTTP authentication-channel SPI) | `crates/hekatekey-server/src/oauth/ciba/auth.rs` | P2 | M |
| `clients-registrations/openid-connect` (RFC 7591) and `clients-registrations/default` (Keycloak representation) | `KC:services/src/main/java/org/keycloak/services/resources/RealmsResource.java:170` | `partial`: RFC 7591/7592 served at Keycloak's `/realms/{r}/clients-registrations/openid-connect[/{client_id}]` (and `registration_client_uri` points there); the `default` (ClientRepresentation) provider is missing | `crates/hekatekey-server/src/clients/registration.rs`; `WS-KC/mod.rs` (`RENAMED_TREES`); `keycloak_js_e2e` | P1 | M (`default` provider) |
| `/realms/{realm}/account` (Account REST + console) | `KC:services/src/main/java/org/keycloak/services/resources/RealmsResource.java:197`; `…/resources/account/AccountRestService.java` | `partial`: the REST API for JSON requests (see §8); no account console under the realm (a browser request is `404`) | `WS-KC/account.rs`; test `keycloak_account_e2e::the_account_api_reads_and_updates_the_signed_in_user` | P1 | — |
| `/realms/{realm}/broker/{alias}/endpoint` | `RealmsResource.java:210` | `implemented` for OpenID Connect and social providers; SAML providers use `/saml/{org}/{alias}/acs` | `WS-KC/oidc.rs`; `crates/hekatekey-server/src/broker`; `oidc_broker_e2e` | P1 | S (SAML path) |
| `/realms/{realm}/login-actions/*` (required actions, reset, email links) | `RealmsResource.java:163` | `different` (Hekatekey's `/login`, `/interaction/{id}/{step}`) | `crates/hekatekey-server/src/lib.rs` (`/interaction/{id}`) | P2 | — |
| `/realms/{realm}/protocol/saml` | `KC:services/src/main/java/org/keycloak/protocol/saml` | `partial`: SP-initiated sign-on (Redirect, POST) and `/descriptor`; request signatures are checked against the service provider's certificate; a signed-out browser gets the hosted sign-in pages, and `ForceAuthn` and `IsPassive` are honored; single logout is only at `/saml/{org}/idp/slo` | `WS-KC/oidc.rs`; `crates/hekatekey-server/src/saml/idp_routes.rs`; `saml2_e2e` | P1 | L |
| `/realms/{realm}/authz/protection/*` (UMA Protection API) | `KC:services/src/main/java/org/keycloak/authorization/protection` | `missing` | — | P2 | XL |

## 2. Discovery document differences

`KC-OIDC/OIDCWellKnownProvider.java:79-96` vs `crates/hekatekey-server/src/oauth/discovery.rs:193-326`.

| Member | Keycloak | Hekatekey | Status | Pri | Effort |
|---|---|---|---|---|---|
| `response_types_supported` | `code`, `none`, `id_token`, `token`, `id_token token`, `code id_token`, `code token`, `code id_token token` (`:79`) | `code` only (`discovery.rs:237`) | `different` (OAuth 2.1 / RFC 9700 §2.1.2) | P1 | M if hybrid is wanted |
| `response_modes_supported` | `query`, `fragment`, `form_post`, `*.jwt`, `jwt` (`:83`) | Keycloak's list, in its order (`discovery.rs`) | `implemented` (`fragment`, `fragment.jwt` encoded in the redirect URI's fragment) | **P0** | — |
| `code_challenge_methods_supported` | `plain`, `S256` (`:93`) | `S256` (`discovery.rs:278`; `plain` refused in `crates/hekatekey-server/src/oauth/authorize/parse.rs:339`) | `different` (RFC 9700 §2.1.1) | P2 | — |
| `grant_types_supported` | includes `password`, `implicit`, UMA ticket, token exchange, device, CIBA, pre-authorized code | see §3 | `partial` | P0 | — |
| `prompt_values_supported` | `none`, `login`, `consent`, `create` when registration on (`:96,156`) | not published; `select_account` accepted; `create` answered with Keycloak's "registration not allowed" page | `partial` (not published) | P2 | S |
| `check_session_iframe` | `…/login-status-iframe.html` (`:138`) | not published (the iframe is served at Keycloak's path, §1) | `partial` | P1 | S |
| `frontchannel_logout_supported`, `backchannel_logout_supported`, `*_session_supported` | true (`:215-216`) | published by `crate::logout::discovery_metadata` | `implemented` | P1 | — |
| `id_token_encryption_*`, `userinfo_encryption_*`, `request_object_encryption_*`, `authorization_encryption_*` | JWE algs (`:142-173`) | absent (no JWE) | `missing` | P2 | L |
| `mtls_endpoint_aliases` | yes (`:228`) | yes when `mtlsBaseUrl` (`discovery.rs:322`) | `implemented` | P2 | — |
| `authorization_response_iss_parameter_supported` | true (`:230`) | true | `implemented` | P1 | — |
| `dpop_signing_alg_values_supported` | yes (`:203`) | yes | `implemented` | P2 | — |
| `claims_supported` | `iss sub aud exp iat auth_time name given_name family_name preferred_username email acr azp nonce` (`:88`) | superset (`discovery.rs:42-75`) | `implemented` | P2 | — |
| `id_token_signing_alg_values_supported` | realm keys (RS256 default) | ML-DSA-65 first, then ML-DSA-87, ES256, PS256, RS256 (`discovery.rs:168-180`) | `different` (PQC default) | P1 | — |

## 3. Token endpoint: grants, parameters, errors

| Item | Keycloak | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| `authorization_code` + PKCE | `KC-OIDC/grants/AuthorizationCodeGrantType.java` | `implemented` (PKCE S256; required for public clients) | `crates/hekatekey-server/src/oauth/code_grant.rs`; `oidc_e2e` | P0 | — |
| `refresh_token` (Keycloak JWT refresh token, `typ: Refresh`/`Offline`) | `KC-OIDC/grants/RefreshTokenGrantType.java` | `implemented`: opaque Hekatekey token wrapped in a signed JWT with `typ: Refresh` | `WS-KC/oidc.rs:430-480`; `keycloak_oidc_e2e` | P0 | — |
| Offline tokens (`scope=offline_access`, `typ: Offline`, offline sessions) | `KC-OIDC/TokenManager.java` | `partial`: `offline_access` scope accepted, but no `Offline` typ and no separate offline-session lifetime/admin listing | `crates/hekatekey-server/src/oauth/authorize/flow.rs` (offline_access) | P1 | M |
| `client_credentials` (service accounts) | `KC-OIDC/grants/ClientCredentialsGrantType.java` | `implemented`; `preferred_username: service-account-{client}` | `WS-KC/claims.rs:127-136` | P0 | — |
| `password` (direct access grants) | `KC-OIDC/grants/ResourceOwnerPasswordCredentialsGrantType.java` | `different` for realm clients (removed by OAuth 2.1); `implemented` only for `admin-cli` on `master` behind `keycloakAdmin.passwordGrant` | `WS-KC/admin/token.rs:1-12`; `keycloak_admin_e2e::the_admin_cli_password_grant_is_off_unless_enabled_and_only_for_operators`; `docs/migrating-from-keycloak.md` "Unmapped" | **P0** (python-keycloak, many backends and tests use it) | M (opt-in, per client, off by default) |
| `implicit` | `AuthorizationEndpoint` response types | `different` (OAuth 2.1) | §2 | P2 | — |
| `urn:ietf:params:oauth:grant-type:token-exchange` (standard v2, internal-internal; legacy v1 with `requested_issuer`) | `KC-OIDC/tokenexchange/StandardTokenExchangeProvider.java`, `V1TokenExchangeProvider.java` | `implemented` (RFC 8693; delegation and impersonation); `partial` for Keycloak v1 extras (`requested_issuer`, external-to-internal via IdP, `requested_subject` impersonation by admin) | `crates/hekatekey-server/src/auth/token_exchange.rs`; `token_exchange_e2e` | P1 | M |
| `urn:ietf:params:oauth:grant-type:device_code` | `KC-OIDC/grants/device` | `implemented` | `device_e2e` | P1 | — |
| `urn:openid:params:grant-type:ciba` | `KC-OIDC/grants/ciba` | `implemented` (poll, ping, push) | `crates/hekatekey-server/src/oauth/grant_settings.rs:211-235`; `ciba_e2e` | P2 | — |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` (JWT authorization grant, ID-JAG) | `KC-OIDC/grants/JWTAuthorizationGrantType.java` | `implemented` | `discovery.rs:221-226` | P2 | — |
| `urn:ietf:params:oauth:grant-type:uma-ticket` | `KC-OIDC/grants/PermissionGrantType.java` | `missing` | — | P1 (apps using Authorization Services) | XL |
| `urn:ietf:params:oauth:grant-type:pre-authorized_code` (OID4VCI) | `KC-OIDC/grants/PreAuthorizedCodeGrantType.java` | `missing` | — | P2 | L |
| Response members `refresh_expires_in`, `not-before-policy`, `session_state`, `scope` | `KC:core/src/main/java/org/keycloak/representations/AccessTokenResponse.java:37-76` | `implemented` (`not-before-policy` always 0) | `WS-KC/oidc.rs:414-423` | P0 | — |
| Client authentication: `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt`, `tls_client_auth` | `KC-OIDC/OIDCLoginProtocol.java:126-131` | `implemented` (+ `self_signed_tls_client_auth`); imported Keycloak secrets registered as `client_secret_basic` only | `discovery.rs:198-209`; `client_auth_e2e`; `docs/migrating-from-keycloak.md` "Changed" | P1 (post for imported clients) | S |
| `client_secret_basic_unencoded`, `attest_jwt_client_auth` | `KC-OIDC/OIDCLoginProtocol.java:131,137` | `missing` | — | P2 | S / M |
| Keycloak `clientId` accepted as `client_id` | n/a | `implemented` (resolved to the `wsc_…` id) | `WS-KC/oidc.rs:145-152` (`resolve_client_id`), `resolve_basic_client_id` | P0 | — |
| Error bodies `{error, error_description}` with RFC 6749 §5.2 codes | `TokenEndpoint` | `implemented` | `oauth_endpoints_e2e` | P0 | — |

## 4. Authorization request parameters

| Parameter | Keycloak (`KC-OIDC/OIDCLoginProtocol.java`) | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce` | `:89-98` | `implemented` (exact redirect URI match; wildcard redirects refused) | `crates/hekatekey-server/src/oauth/authorize/parse.rs` | P0 | — |
| Wildcard `redirect_uri` (`https://app/*`) | Keycloak allows | `different` (RFC 9700 §2.1, import refuses or drops) | `docs/migrating-from-keycloak.md` | P0 for apps relying on wildcards | — |
| `prompt=none\|login\|consent\|select_account` | `:119-123` | `implemented` | `parse.rs:376-390` | P0 | — |
| `prompt=create` | `:122`, `AuthorizationEndpoint.java:242-249` | `implemented` as for a realm without self-registration (400 error page, not a client redirect) | `parse.rs`; `keycloak_js_e2e` | P2 | M (sign-up page) |
| `max_age`, `login_hint`, `ui_locales`, `claims_locales`, `acr_values`, `claims`, `display`, `id_token_hint` | `:99-107` | `implemented` | `parse.rs:375`; `discovery.rs:271-274` | P1 | — |
| `request`, `request_uri` (JAR, RFC 9101) | `:102-103` | `implemented` (when enabled; `request_uri` must be registered or PAR) | `discovery.rs:255-262` | P1 | — |
| `response_mode` (`query`, `fragment`, `form_post`, JARM incl. `fragment.jwt`) | `:117` | `implemented` | §2; `keycloak_js_e2e` | P0 | — |
| `code_challenge`, `code_challenge_method` | `:140-153` | `implemented` (S256 only) | `parse.rs:339` | P0 | — |
| `dpop_jkt` | `:156` | `implemented` | `dpop_e2e` | P2 | — |
| `resource` (RFC 8707) | `:91` | `implemented` | `crates/hekatekey-server/src/oauth/resources.rs` | P2 | — |
| `authorization_details` (RFC 9396) | `KC-OIDC/rar` | `implemented` | `crates/hekatekey-identity/src/authorization_details.rs`; `rar_e2e` | P2 | — |
| `kc_idp_hint` | `KC:core/src/main/java/org/keycloak/constants/AdapterConstants.java:51` | `implemented` for OpenID Connect and social providers (`idp_hint` too) | `crates/hekatekey-server/src/oauth/authorize/handlers.rs`; `oidc_broker_e2e` | P1 | — |
| `kc_action` (application-initiated actions: `UPDATE_PASSWORD`, `CONFIGURE_TOTP`, `delete_account`, …) | `KC:server-spi-private/src/main/java/org/keycloak/models/Constants.java:119` | `implemented`: realm requests only; the action runs after sign-in and before consent, re-authenticating a session older than 300 s; the redirect carries `kc_action` + `kc_action_status` (`success`, `cancelled` on `cancel-aia`, `error` for an unknown alias) | `crates/hekatekey-server/src/ui/required_action.rs`; `oauth/authorize/flow.rs` (`advance`, `needs_fresh_login`, `issue_code`); test `keycloak_account_e2e::kc_action_runs_a_required_action_and_reports_its_status` | P1 | — |
| `kc_locale` | `KC:server-spi/src/main/java/org/keycloak/locale/LocaleSelectorProvider.java:28` | `missing` (`ui_locales` works) | — | P2 | S |
| `organization` scope / parameter (Keycloak organizations) | `KC:services/src/main/java/org/keycloak/organization` | `different`: Hekatekey has `organization=` (vendor) and realm = organization | `discovery.rs:144` | P2 | — |

## 5. Token claims (realm routes)

Hekatekey enriches tokens issued under `/realms/{realm}` in `WS-KC/claims.rs:96-176`.

| Claim | Keycloak default | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| header `typ` (access token) | `JWT` | `different`: `at+jwt` (RFC 9068) | `crates/hekatekey-identity/src/token.rs:757` | P2 (strict `typ` checks only) | S (per-realm switch) |
| `typ` claim | `Bearer` / `ID` / `Refresh` / `Offline` | `partial`: `Bearer`/`ID`/`Refresh` emitted; `claims::refresh_token_typ` gives `Offline` for `offline_access`, not yet wired into the refresh-token wrapper (`WS-KC/oidc.rs:454`, refresh owner) | `WS-KC/claims.rs` unit test | P0 | S |
| `azp` | Keycloak `clientId` | `implemented`: Keycloak `clientId` of an imported or Admin-API client (Hekatekey id for others) | `WS-KC/claims.rs`; `keycloak_claims_e2e` | **P0** | — |
| `aud` | `account` and clients reached through role scope / audience mappers | `implemented`: `[realm issuer, Keycloak clientId, account]` | `WS-KC/claims.rs`; `keycloak_claims_e2e`, `keycloak_oidc_e2e` | **P0** | — |
| `sid` | user session id | `implemented` (refresh family in access token, browser session in ID token) | `WS-KC/claims.rs:15`; `keycloak_oidc_e2e.rs:158,176` | P1 | — |
| `session_state` (claim) | removed from tokens in KC 26 by default (only in response) | `implemented` in response only | `WS-KC/oidc.rs:423` | P2 | — |
| `acr`, `amr`, `auth_time` | `AcrProtocolMapper`, `AmrProtocolMapper` | `implemented` (`acr` values are Hekatekey's, not Keycloak's LoA `0/1/2` map) | `crates/hekatekey-identity/src/oidc.rs:105-135` | P1 | S (LoA mapping) |
| `realm_access.roles` | `UserRealmRoleMappingMapper` | `implemented` (+ Hekatekey membership role) | `WS-KC/claims.rs:38-50`; `keycloak_admin_e2e::a_client_created_through_the_admin_api_gets_tokens_with_its_roles` | P0 | — |
| `resource_access.{clientId}.roles` | `UserClientRoleMappingMapper` | `implemented` (by Keycloak clientId) | `WS-KC/claims.rs:53-71` | P0 | — |
| `preferred_username` | Keycloak username | `implemented`: imported username (profile scope), else email; `service-account-{clientId}` lowercase for client tokens | `WS-KC/claims.rs`; `keycloak_claims_e2e` | **P0** | — |
| `email`, `email_verified`, `name`, `given_name`, `family_name` | profile/email scopes | `implemented` | `WS-KC/claims.rs:76-93` | P0 | — |
| `scope` | space-separated | `implemented` | Hekatekey core claim | P0 | — |
| `allowed-origins` | `AllowedWebOriginsProtocolMapper` | `implemented`: redirect URI origins (Keycloak `+`) and policy `webOrigins`; absent when none | `WS-KC/claims.rs`; `keycloak_claims_e2e` | P1 | — |
| `groups` | `GroupMembershipMapper` (opt-in) | `different`: always emitted (full paths) when the user is in a group, no mapper needed | `WS-KC/claims.rs`; `keycloak_claims_e2e` | P1 | — |
| `cnf` (`x5t#S256`, `jkt`) | `AccessToken.java:115-164` | `implemented` | `dpop_e2e`, `mtls_e2e` | P2 | — |
| `authorization` (RPT permissions) | `AccessToken.java:161` | `missing` (no UMA) | — | P2 | with UMA |
| `jti` | yes | `implemented` | `WS-KC/claims.rs:170-172` | P1 | — |
| Pairwise `sub` | `SHA256PairwiseSubMapper` | `implemented` | `crates/hekatekey-identity/src/subject.rs` | P2 | — |
| `sub` of imported users | Keycloak user UUID | `implemented` for accounts the import creates (Keycloak id kept as account id); an account linked by existing email keeps its Hekatekey id | `keycloak_import.rs` (`PlannedUser::account_id`); `keycloak_claims_e2e` | **P0** | — |

## 6. Protocol mappers and client scopes

Keycloak mapper classes: `KC-OIDC/mappers/*.java` (36 types). Hekatekey has no
configurable mapper model; claims are fixed (`WS-KC/claims.rs`) plus
Hekatekey's own custom-claim configuration.

| Feature | Keycloak | Hekatekey status | Pri | Effort |
|---|---|---|---|---|
| User attribute / property / session note / hardcoded claim / hardcoded role / role name mappers | `UserAttributeMapper`, `UserPropertyMapper`, `UserSessionNoteMapper`, `RoleNameMapper` | `missing` as Keycloak mappers; import reports them as unmapped (`docs/migrating-from-keycloak.md`) | P1 | L |
| Audience / audience-resolve mappers | `AudienceProtocolMapper`, `AudienceResolveProtocolMapper` | `partial` (fixed: client id appended) | P0 | M |
| Group membership mapper | `GroupMembershipMapper` | `missing` | P1 | S |
| Script mappers | `ScriptBasedOIDCProtocolMapper` | `different` (no scripting) | P2 | — |
| Lightweight access token, `introspection.token.claim`, `userinfo.token.claim` switches | `OIDCAccessTokenMapper` etc. | `missing` | P2 | M |
| Client scopes as entities (default/optional per client and realm, scope mappings, `include.in.token.scope`) | `KC-ADM/ClientScopesResource.java`, `ClientScopeResource.java` | `partial`: a deployment scope catalog; Keycloak's `roles`, `web-origins`, `acr`, `basic`, `microprofile-jwt` scopes unmapped | P1 | L |
| Full scope allowed / role scope mappings | `ScopeMappedResource.java` | `missing` (all held roles are emitted) | P1 | M |

## 7. Admin REST API (`/admin/realms/{realm}/…`)

Router: `WS-KC/admin/mod.rs:75-262`. Keycloak root: `KC-ADM/RealmAdminResource.java` (sub-resource `@Path` at the listed lines).

| Resource | Keycloak | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| `POST /realms/master/protocol/openid-connect/token` (admin-cli) | — | `implemented` (password opt-in, refresh, client_credentials) | `WS-KC/admin/token.rs`; `keycloak_admin_e2e` | P0 | — |
| `GET /admin/serverinfo` | `KC-ADM/info` | `partial` (minimal) | `WS-KC/admin/mod.rs:584` | P1 | S |
| `GET/POST /admin/realms`, `GET/PUT/DELETE /admin/realms/{realm}` | `KC-ADM/RealmsAdminResource.java` | `implemented` (round trip): `id`/`realm`/`displayName`/`enabled` are the organization's; `accessTokenLifespan` and `ssoSessionMaxLifespan` (whole hours) are its settings (operators); other lifetimes follow the deployment and a different value is 400; every other field is kept as written and read back (stored, not enforced: themes, SMTP, registration flags, ...); embedded collections are not kept | `WS-KC/admin/realms.rs`; `hekatekey-postgres/src/keycloak_admin_store.rs`; `keycloak_admin_breadth_e2e::a_realm_representation_round_trips`; interop node/python/Terraform | P0 | — |
| Users: list (`search`, `username`, `email`, `firstName`, `lastName`, `enabled`, `exact`, `first`, `max`, `emailVerified`), count, CRUD | `KC-ADM/UsersResource.java:234,411` | `implemented`; `q` (attribute query), `briefRepresentation`, `idpAlias`, `idpUserId` `missing` | `WS-KC/admin/users.rs:175-190` | P0 | S |
| `users/{id}/reset-password`, `execute-actions-email`, `send-verify-email`, `sessions`, `logout`, `groups`, `groups/count`, `groups/{gid}` | `KC-ADM/UserResource.java:905,1169,1235,460,814,1282-1376` | `implemented` | `WS-KC/admin/mod.rs:96-118` | P0 | — |
| `users/{id}/role-mappings[/realm[/composite\|/available]]`, `…/clients/{client}[/composite\|/available]` | `KC-ADM/RoleMapperResource.java:179-363` | `implemented` | `WS-KC/admin/mod.rs:119-148` | P0 | — |
| `users/{id}/credentials`, `credentials/{id}`, `userLabel`, `moveToFirst`, `moveAfter`, `disable-credential-types`, `configured-user-storage-credential-types` | `UserResource.java:876,958-1094` | `partial`: list (password, otp; metadata only) and DELETE (only the organization that created the account, or an operator); `userLabel`, `moveToFirst`, `moveAfter`, `disable-credential-types`, `configured-user-storage-credential-types` `missing` | `WS-KC/admin/credentials.rs`; `keycloak_admin_breadth_e2e::keys_events_credentials_and_the_user_profile` | P1 | S |
| `users/{id}/impersonation` | `UserResource.java:395` | `missing` | — | P2 | M |
| `users/{id}/consents[/{client}]` | `UserResource.java:703,778` | `missing` | — | P2 | S |
| `users/{id}/offline-sessions/{clientUuid}` | `UserResource.java:480` | `missing` | — | P2 | S |
| `users/{id}/federated-identity[/{provider}]` | `UserResource.java:507-680` | `missing` | — | P1 | S |
| `users/{id}/reset-password-email` (deprecated) | `UserResource.java:1132` | `missing` | — | P2 | S |
| `users/profile` (declarative user profile) | `UsersResource.java:535`, `UserProfileResource.java` | `partial`: GET (Keycloak's default config), PUT (validated: names, `username`/`email` kept), `metadata`; stored and read back, not enforced on user writes | `WS-KC/admin/profile.rs`; `keycloak_admin_breadth_e2e::keys_events_credentials_and_the_user_profile` | P1 | M (enforcement) |
| Groups: list, count, CRUD, `children`, `members`, `group-by-path` | `KC-ADM/GroupResource.java:183-343`, `RealmAdminResource.java:1298-1304` | `implemented` | `WS-KC/admin/mod.rs:150-166`; `groups.rs` | P0 | — |
| Group role mappings `realm`, `clients/{client}` | `GroupResource.java:321` | `implemented`; `composite`/`available` sub-paths `missing` | `WS-KC/admin/mod.rs:167-182` | P1 | S |
| `default-groups[/{gid}]` | `RealmAdminResource.java:1237-1277` | `missing` | — | P2 | S |
| Realm roles: CRUD, `composites`, `users`; `roles-by-id` | `RealmAdminResource.java:411,690`, `RoleByIdResource.java` | `implemented`; `composites/realm`, `composites/clients/{c}`, `groups`, `management/permissions` sub-paths `missing` | `WS-KC/admin/mod.rs:184-218` | P1 | S |
| Clients: list (`clientId`, `search`, `first`, `max`), CRUD | `KC-ADM/ClientsResource.java:295` | `implemented` (≈30 ClientRepresentation fields) | `WS-KC/admin/clients.rs` | P0 | — |
| `clients/{id}/client-secret` GET/POST, `client-secret/rotated` | `ClientResource.java:308,375,819-855` | `implemented`; `rotated` `missing` | `WS-KC/admin/mod.rs:229-232` | P1 | S |
| `clients/{id}/service-account-user` | `ClientResource.java:537` | `implemented` | `WS-KC/admin/mod.rs:233-236` | P0 | — |
| Client roles CRUD, composites, users | `ClientResource.java:401` | `implemented` | `WS-KC/admin/mod.rs:237-258` | P0 | — |
| `clients/{id}/protocol-mappers/*` | `ClientResource.java:143`, `ProtocolMappersResource.java:122-307` | `missing` | — | P1 | L (needs mapper model, §6) |
| `clients/{id}/default-client-scopes`, `optional-client-scopes`, `scope-mappings`, `evaluate-scopes` | `ClientResource.java:394-527` | `partial`: `default-client-scopes` and `optional-client-scopes` (GET, PUT/DELETE `{scopeId}`; a client gets the realm's defaults of the time it was created) `implemented` on the Admin side, not yet applied to tokens (package E); `scope-mappings`, `evaluate-scopes` `missing` | `WS-KC/admin/scopes.rs`; `keycloak_admin_breadth_e2e::client_scopes_and_their_defaults`; Terraform `keycloak_client_scope_assignments` | P1 | M (token side) |
| `clients/{id}/registration-access-token`, `installation/providers/{id}`, `certificates/{attr}` | `ClientResource.java:351,256,249` | `missing` | — | P2 | S each |
| `clients/{id}/user-sessions`, `session-count`, `offline-sessions`, `offline-session-count`, `push-revocation`, `nodes` | `ClientResource.java:557-736` | `missing` | — | P2 | M |
| `clients/{id}/authz/resource-server/*` (Authorization Services) | `ClientResource.java:751` | `missing` | — | P1 | XL |
| `client-scopes` CRUD + `protocol-mappers` + `scope-mappings` | `RealmAdminResource.java:230`, `ClientScopeResource.java:94,106` | `partial`: CRUD `implemented` (Keycloak's built-in OIDC scopes seeded per realm, name pattern, 409, in-use 400); `protocol-mappers`, `scope-mappings` `missing` (package E) | `WS-KC/admin/scopes.rs`; `keycloak_admin_breadth_e2e::client_scopes_and_their_defaults` | P1 | M |
| `default-default-client-scopes`, `default-optional-client-scopes` | `RealmAdminResource.java:251-369` | `implemented` (Admin side; Keycloak's defaults for a new realm) | `WS-KC/admin/scopes.rs`; `keycloak_admin_breadth_e2e::client_scopes_and_their_defaults` | P1 | — |
| `identity-provider/instances[/{alias}]`, `mappers`, `import-config`, `providers/{id}` | `KC-ADM/IdentityProvidersResource.java:111-320`, `IdentityProviderResource.java:309-588` | `partial`: `instances` CRUD for OpenID Connect and social providers (secrets masked); `mappers`, `import-config`, `providers/{id}` and SAML providers `missing` | `WS-KC/admin/identity_providers.rs` | P1 | M |
| `authentication/*` (flows, executions, required actions, authenticator providers, config) | `KC-ADM/AuthenticationManagementResource.java:128-1665` | `missing` (fixed login: password + TOTP) | — | P1 (Terraform, admin scripts register required actions) | L (read-only facade) / XL (real flows) |
| `attack-detection/brute-force/users[/{id}]` | `KC-ADM/AttackDetectionResource.java:84-173` | `implemented` over Hekatekey's lockout (temporary locks only; `numSecondaryAuthFailures` always 0) | `WS-KC/admin/attack.rs`; `keycloak_admin_breadth_e2e::realm_sessions_and_brute_force_detection` | P1 | — |
| `sessions/{session}` DELETE, `logout-all`, `client-session-stats`, `push-revocation` | `RealmAdminResource.java:699-777` | `partial`: `sessions/{session}` DELETE, `logout-all` (sessions + refresh tokens + SSF, realm `notBefore` set but not enforced on access tokens), `push-revocation` (no admin URLs: empty result) `implemented`; `client-session-stats` `missing` (sessions do not record their clients) | `WS-KC/admin/sessions.rs`; `keycloak_admin_breadth_e2e::realm_sessions_and_brute_force_detection` | P1 | S |
| `events`, `events/config`, `admin-events` | `RealmAdminResource.java:836-1126` | `implemented` over the audit log (types mapped to `EventType` / `OperationType`+`ResourceType`; filters `type`, `client`, `user`, `ipAddress`, `dateFrom`, `dateTo`, `operationTypes`, `resourceTypes`, `resourcePath`, `authUser`, `authIpAddress`, `first`, `max`, `direction`); `different`: always recorded whatever `eventsEnabled` says, `DELETE` refused (501, append-only), audit types with no Keycloak counterpart not listed | `WS-KC/admin/events.rs`; `keycloak_admin_breadth_e2e::*` | P1 | — |
| `keys` (realm key list/metadata) | `KC-ADM/KeyResource.java` | `partial`: `active` per algorithm and `keys` (kid, algorithm, type, status, use, validTo) of the deployment's keys; `publicKey`/`certificate` absent (use the JWKS) | `WS-KC/admin/keys.rs`; `keycloak_admin_breadth_e2e::keys_events_credentials_and_the_user_profile` | P1 | S (`publicKey`) |
| `components` (key providers, LDAP, user storage) | `KC-ADM/ComponentResource.java:169-266` | `missing` | — | P1 | L |
| `partialImport`, `partial-export` | `RealmAdminResource.java:1330,1390` | `partial`: CLI `hekatekey import-keycloak` only; no REST endpoint, no export | `crates/hekatekey-identity/src/keycloak_import.rs`; `crates/hekatekey/tests/import_keycloak.rs` | P1 | M (import) / M (export) |
| `localization` | `RealmAdminResource.java:238` | `missing` | — | P2 | S |
| `clients-initial-access`, `client-registration-policy` | `RealmAdminResource.java:386,391` | `partial`: Hekatekey initial access tokens and registration policy exist natively | `crates/hekatekey-server/src/clients/admin.rs:121` | P2 | S |
| `client-policies/policies`, `client-policies/profiles` (FAPI enforcers) | `RealmAdminResource.java:1458-1464` | `different` (deployment-wide FAPI profile) | `crates/hekatekey-server/src/fapi.rs` | P2 | — |
| `organizations` | `RealmAdminResource.java:656` | `missing` (realm is already an organization) | — | P2 | L |
| `users-management-permissions`, `*/management/permissions` (FGAP v1/v2) | `RealmAdminResource.java:604-627`, `KC-ADM/fgap` | `missing` (roles `owner/admin/member/viewer` only) | `WS-KC/admin/mod.rs:481-494` | P2 | XL |
| `testSMTPConnection` | `RealmAdminResource.java:1148` | `missing` | — | P2 | S |
| `client-description-converter`, `client-types`, `workflows`, `credential-registrators` | `RealmAdminResource.java:168,1470,661,1441` | `missing` | — | P2 | S–M |
| Error body `{"error": …, "errorMessage": …}` and 409 on duplicates | Keycloak `ErrorResponse` | `implemented` | `WS-KC/admin/mod.rs:365-383` | P0 | — |

## 8. Account, login UX, brokering, federation, other subsystems

| Feature | Keycloak | Hekatekey status | Evidence | Pri | Effort |
|---|---|---|---|---|---|
| Account REST API (`/account/`, `sessions`, `credentials`, `applications`, `linked-accounts`, `groups`, `organizations`, `supportedLocales`) | `KC:services/src/main/java/org/keycloak/services/resources/account/AccountRestService.java:134-571` | `partial`: `GET`/`POST /` (UserRepresentation with `userProfileMetadata`; Keycloak's default-profile validation and `ErrorRepresentation`), `GET /credentials` (`password`, `otp`, `webauthn` containers), `GET /sessions`, `GET /sessions/devices`, `DELETE /sessions[?current=true]`, `DELETE /sessions/{id}`, `GET /applications` (consented clients by Keycloak `clientId`), `GET /linked-accounts` (`[]`). Missing: `groups`, `organizations`, `supportedLocales`, `applications/{clientId}/consent`, `resources`, credential removal. The token must be for the `account` audience and carry `manage-account` (or, to read the profile, `view-profile`). Difference: sessions list no `clients` | `WS-KC/account.rs`; test `keycloak_account_e2e::the_account_api_reads_and_updates_the_signed_in_user` | P1 | M (rest) |
| Account console (UI) | `AccountConsole.java` | `different` (Hekatekey account pages) | `crates/hekatekey-server/src/ui` | P2 | — |
| Login themes (FreeMarker `login`, `account`, `email`, `admin`) | Server Developer Guide, Themes | `different`: Hekatekey UI contract + CSS theme (`docs/ui-customization.md`) | `crates/hekatekey-server/src/ui/render.rs` | P1 (branded Keycloak themes need porting) | — |
| Required actions (`VERIFY_EMAIL`, `UPDATE_PASSWORD`, `CONFIGURE_TOTP`, `UPDATE_PROFILE`, `TERMS_AND_CONDITIONS`, `webauthn-register`, `delete_account`) | Server Admin Guide, Required actions | `partial`: as application-initiated actions (`kc_action`), on `/login/action`: `UPDATE_PASSWORD` (`password-new`/`password-confirm`, sign out other sessions), `UPDATE_PROFILE`, `CONFIGURE_TOTP` (one authenticator per account: `error` when one exists), `TERMS_AND_CONDITIONS` (`terms_and_conditions` attribute; decline → `access_denied`), `delete_account` (leaves the realm; info page; an owner is refused); `webauthn-register` (adds a passkey); `VERIFY_EMAIL` succeeds for a verified address, `error` otherwise (no verification mail yet). Missing: required actions stored on the user (Admin `requiredActions`, enforced at login), per-realm enable/disable | `crates/hekatekey-server/src/ui/required_action.rs`, `templates/required_action.html`; `WS-KC/admin/users.rs` (`execute-actions-email`) | P1 | M (stored actions) |
| Identity brokering (OIDC, SAML, social: Google, GitHub, Microsoft, …), first-broker-login, account linking | `KC:services/src/main/java/org/keycloak/broker` | `partial`: OpenID Connect, Google, GitHub, Microsoft and SAML 2.0 sign-in, just-in-time provisioning and linking of members; first-broker-login flow, user-driven account linking, mappers and stored provider tokens `missing` | `crates/hekatekey-server/src/broker`, `src/saml/sp_routes.rs`; `oidc_broker_e2e`, `saml2_e2e` | P1 | L |
| User federation (LDAP/AD, Kerberos), user storage SPI | `KC:federation/ldap` | `missing`; SCIM 2.0 inbound provisioning is offered instead | `crates/hekatekey-server/src/scim`; `scim_*_e2e` | P1 | XL |
| SAML 2.0 IdP | `KC:services/src/main/java/org/keycloak/protocol/saml` | `partial`: signed responses and assertions, request signature checks, metadata, single logout, sign-in on the hosted pages (`ForceAuthn`, `IsPassive`); no encryption or IdP-initiated sign-on | `crates/hekatekey-server/src/saml/idp_routes.rs`; `saml2_e2e` | P1 | L |
| WebAuthn / passkeys | Server Admin Guide, WebAuthn | `partial`: registration, sign-in, listing and removal through Hekatekey's API and `webauthn-register`; no passkey button on the hosted sign-in page and no separate WebAuthn policies | `crates/hekatekey-server/src/auth/webauthn_routes.rs`; `webauthn_e2e` | P1 | M |
| TOTP / HOTP / recovery codes | OTP policy | `partial`: TOTP SHA-1/6/30 + backup codes; HOTP and other policies not | `docs/migrating-from-keycloak.md` | P2 | M |
| Password policy (length, digits, history, hash) | Realm `passwordPolicy` | `partial`: fixed 8-char minimum | `docs/migrating-from-keycloak.md` | P1 | M |
| Brute-force: Keycloak's growing wait, permanent lockout | Realm `bruteForceProtected` | `partial`: fixed lock window, deployment-wide | `crates/hekatekey-server/src/auth/login_hardening.rs` | P2 | S |
| Sessions: SSO idle / max, client session, offline session lifetimes per realm/client | Realm and client attributes | `partial`: `ssoSessionMaxLifespan` → `sessionTtlHours`; idle and client/offline lifetimes deployment-wide | `docs/migrating-from-keycloak.md` | P1 | M |
| Events (login events, admin events, event listeners SPI, email/JBoss logging) | Server Admin Guide, Auditing | `partial`: Hekatekey audit log + SSF/CAEP/RISC transmitter; Keycloak event API over the audit log (§7); no event listener SPI | `crates/hekatekey-identity/src/audit.rs`; `ssf_e2e` | P1 | M |
| Authorization Services (resources, scopes, policies, permissions, UMA 2.0, RPT, policy evaluation) | `KC:services/src/main/java/org/keycloak/authorization` | `missing` | — | P1 | XL |
| Fine-grained admin permissions (FGAP v2) | `KC-ADM/fgap` | `missing` | — | P2 | XL |
| Organizations (KC 26: members, domains, IdP per org, `organization` scope/claim) | `KC:services/src/main/java/org/keycloak/organization` | `different` (Hekatekey organizations are first-class; realm = organization; no orgs-inside-realm) | `crates/hekatekey-identity/src/org_store.rs` | P2 | L |
| Impersonation (admin) | `UserResource.java:395` | `partial`: RFC 8693 impersonation by token exchange, not admin-console impersonation | `crates/hekatekey-server/src/auth/token_exchange.rs` | P2 | M |
| Client policies / FAPI 2.0 profiles | Securing Apps, FAPI | `implemented` (FAPI 2.0 Security Profile and Message Signing, deployment-wide) | `crates/hekatekey-server/src/fapi.rs`; `fapi_e2e` | P2 | — |
| OID4VCI (verifiable credentials) | `UserResource.java:803`, Account `verifiable-credentials` | `missing` | — | P2 | XL |
| Keycloak adapters' `/k_push_not_before`, `/k_logout` (admin URL push) | Securing Apps (legacy) | `missing` (replaced by back-channel logout) | — | P2 | S |
| Multi-node clustering / Infinispan | Server guide | `different` (stateless nodes on PostgreSQL) | `docs/architecture.html` | P2 | — |

## 9. Import (realm export JSON)

`hekatekey import-keycloak` (`crates/hekatekey-identity/src/keycloak_import.rs`, tests
`crates/hekatekey/tests/import_keycloak.rs`, `crates/hekatekey-postgres/tests/keycloak_import_e2e.rs`).

| Item | Status | Pri | Effort |
|---|---|---|---|
| Realm settings, clients (confidential secret, `client-jwt`), public clients, users with PBKDF2/Argon2 hashes, TOTP, realm/client roles and composites, groups with attributes and role mappings | `implemented` | P0 | — |
| Keycloak user id kept as `sub` | `implemented` (created accounts; linked ones keep their id) | P0 | — |
| Keycloak `username` used for sign-in and `preferred_username` | `partial` (`preferred_username` done; sign-in by username missing) | P0 | S |
| Wildcard redirect URIs | `different` (refused or dropped) | P0 | — |
| Users without email | `missing` (skipped) | P1 | M |
| Client scopes, protocol mappers, IdPs, flows, user federation, required actions | `missing` (reported as unmapped) | P1 | follows §6–8 |
| `client-secret-jwt`, `client-x509`, bearer-only, SAML clients | `missing` (skipped) | P2 | S–M |
| Realm export (Hekatekey → Keycloak JSON) | `missing` | P2 | M |

## 10. RFCs and specifications

| Spec | Requirement | Hekatekey status | Evidence | Gap level | Pri | Effort |
|---|---|---|---|---|---|---|
| RFC 6749 OAuth 2.0 | code, client credentials, refresh, errors | `implemented`; password and implicit removed (OAuth 2.1) | `oidc_e2e`, `token_e2e` | MAY (6749 grants are optional) | P0 via Keycloak apps | see §3 |
| OAuth 2.1 (draft-ietf-oauth-v2-1) | PKCE, exact redirect, no implicit/password, refresh rotation or binding | `implemented` | `parse.rs:339` | — | — | — |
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
| RFC 9068 JWT access token profile | `typ: at+jwt` MUST | `implemented` (differs from Keycloak's `JWT`, §5) | `token.rs:757` | — | P2 | — |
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
| OIDC Session Management 1.0 | `check_session_iframe` | `implemented` at `/oauth/check_session`; under a realm Keycloak's iframe protocol instead (§1) | `crates/hekatekey-identity/src/session_management.rs` | — | — | — |
| OIDC Front-Channel Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC Back-Channel Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC RP-Initiated Logout 1.0 | | `implemented` | `logout_e2e` | — | — | — |
| OIDC CIBA Core 1.0 | poll, ping, push | `implemented`; `user_code` unsupported (`backchannel_user_code_parameter_supported: false`) | `ciba_e2e`; `grant_settings.rs:232` | MAY | P2 | S |
| OIDC `prompt=create` (Initiating User Registration 1.0) | | `partial`: accepted and answered as Keycloak does without self-registration; no sign-up page | `parse.rs` | MAY | P2 | M |
| JARM | | `implemented` | `jarm_e2e` | — | — | — |
| FAPI 2.0 Security Profile and Message Signing | | `implemented` | `fapi_e2e` | — | — | — |
| FAPI-CIBA | | `implemented` | `discovery.rs:296-318` | — | — | — |
| SCIM 2.0 RFC 7643/7644 | Users, Groups, Bulk, filter, PATCH, `/Me`, discovery | `implemented` | `scim_*_e2e` (6 suites) | — | — | — |
| SSF 1.0 / CAEP / RISC | transmitter, streams, verification, push/poll | `implemented` | `ssf_e2e` | — | — | — |
| UMA 2.0 Grant / Federated Authorization | | `missing` | — | — | P1 (Keycloak Authorization Services users) | XL |
| SAML 2.0 Web SSO | | `partial` (service provider and identity provider, §8) | `saml2_e2e` | — | P1 | L |
| OpenID4VCI | | `missing` | — | — | P2 | XL |

## 11. Intentional differences worth stating up front

- Default signing is **ML-DSA-65** (`kty: AKP`). Keycloak client libraries that
  pick the first JWKS key or only understand RSA/EC (older keycloak-js
  `public_key` use, keycloak-connect, `python-jose`) fail to verify tokens
  unless the deployment signs with RS256/ES256. Treat as **P0 for
  compatibility**: `tokens.signingAlgorithm` (`RS256`, `ES256`, `PS256`)
  switches the whole deployment; a per-realm switch is open.
- OAuth 2.1: no implicit, no password grant, no `plain` PKCE, no wildcard
  redirect URIs.
- Login is a fixed password + TOTP flow with Hekatekey's UI contract; no
  FreeMarker themes, no authentication flow SPI.

## 12. Counts

Counted over the table rows of sections 1–10 (one status per row; rows with
two statuses counted by the first).

| Status | Rows | of which P0 | P1 | P2 | no priority |
|---|---|---|---|---|---|
| implemented | 118 | 41 | 27 | 20 | 30 |
| partial | 35 | 4 | 24 | 7 | 0 |
| missing | 42 | 0 | 14 | 28 | 0 |
| different | 19 | 3 | 4 | 12 | 0 |
| **total** | **214** | | | | |

Open (partial + missing + different): P0 7, P1 42, P2 47.

## 13. Top P0/P1 gaps and work packages

Ranked by how many Keycloak-written applications break.

| # | Gap | Pri | Section |
|---|---|---|---|
| 1 | ~~`azp` and `aud` carry `wsc_…`, not the Keycloak `clientId`~~ closed by package A | P0 | §5 |
| 2 | ~~`preferred_username` is always the email, not the Keycloak username~~ closed by package A; signing in by username is open | P0 | §5, §9 |
| 3 | ~~`response_mode=fragment` missing (keycloak-js default)~~ closed by package B | P0 | §2 |
| 4 | ~~`login-status-iframe.html` (+`/init`) not routed (keycloak-js default `checkLoginIframe`)~~ closed by package B | P0 | §1 |
| 5 | ML-DSA default breaks RSA-only Keycloak libraries; `tokens.signingAlgorithm` switches the whole deployment, not one realm | P0 | §11 |
| 6 | ~~Imported users get a new `sub` (Keycloak user UUID not preserved)~~ closed by package A | P0 | §5, §9 |
| 7 | Password grant for realm clients (opt-in per client) | P0 | §3 |
| 8 | ~~Realm representation only partly mapped~~ closed: round trip (package D) | P0 | §7 |
| 9 | ~~`allowed-origins` and `groups` claims~~ closed by package A | P1 | §5 |
| 10 | Client scopes + default/optional scopes: Admin API done (package D); token side open (E) | P1 | §6, §7 |
| 11 | Protocol mappers (attribute, hardcoded, audience, group) + Admin API | P1 | §6, §7 |
| 12 | Account REST API under the realm: profile, credentials, sessions and applications done (package G); `groups`, `organizations`, consent and credential removal open | P1 | §8 |
| 13 | `kc_action` application-initiated actions done (package G); required actions stored on the user and enforced at sign-in, and verification mail, open | P1 | §4, §8 |
| 14 | ~~Realm sessions/logout-all/attack-detection/keys Admin endpoints~~ closed (package D); `client-session-stats`, key `publicKey` open | P1 | §7 |
| 15 | ~~Events / admin-events API over the audit log~~ closed (package D) | P1 | §7, §8 |
| 16 | User credentials Admin API (list, delete) and `users/profile` (stored, not enforced) done (package D); credential labels/order and profile enforcement open | P1 | §7 |
| 17 | ~~`clients-registrations/openid-connect` alias; `registrations` endpoint; `prompt=create`~~ closed by package B (a realm sign-up page and the `default` registration provider stay open) | P1 | §1, §4 |
| 18 | Offline tokens (`typ: Offline`, lifetimes, listing) | P1 | §3 |
| 19 | Identity brokering, `kc_idp_hint`, SAML 2.0 and SAML sign-in on the hosted pages done; mappers, first-broker-login flow, SAML providers in the Admin API, SAML encryption and IdP-initiated sign-on open | P1 | §1, §7, §8 |
| 20 | Passkeys done through the API and `webauthn-register`, open on the hosted sign-in page; partial import REST endpoint; LDAP federation; UMA | P1 | §7, §8 |

Packages B, D and G are merged, and A except `typ: Offline` (gap 18). Suggested parallel
packages (disjoint file ownership):

| Package | Gaps | Files owned |
|---|---|---|
| A. Claims fidelity | 1, 2, 6, 9, `typ: Offline` | `crates/hekatekey-server/src/keycloak/claims.rs`, `crates/hekatekey-postgres/src/keycloak_store.rs` (read helpers for clientId/username/subject), new test `tests/keycloak_claims_e2e.rs` |
| B. keycloak-js front channel | 3, 4, 17 (`registrations`, `prompt=create`) | `crates/hekatekey-server/src/keycloak/mod.rs` (`RENAMED`), `crates/hekatekey-server/src/keycloak/oidc.rs` (dispatch only), `crates/hekatekey-server/src/oauth/authorize/parse.rs` + response-mode encoder; test `tests/keycloak_js_e2e.rs` |
| C. Signing compatibility | 5 | `crates/hekatekey-server/src/keycloak/oidc.rs::realm_info`, per-organization signing setting in `crates/hekatekey-server/src/settings.rs`; coordinate with the agent optimizing signing |
| D. Admin API breadth | 8, 10 (Admin side), 14, 15, 16 | new files under `crates/hekatekey-server/src/keycloak/admin/` (`sessions.rs`, `attack.rs`, `keys.rs`, `events.rs`, `credentials.rs`, `scopes.rs`), `admin/mod.rs` router, `admin/realms.rs` |
| E. Mapper model | 11 (+10 token side) | new `crates/hekatekey-identity/src/mappers.rs`, migration in `crates/hekatekey-postgres/src/schema.rs`, `admin/clients.rs` protocol-mappers handlers (after D lands `scopes.rs`) |
| F. Grants | 7, 18 | `crates/hekatekey-server/src/auth/token_routes/grants.rs`, `crates/hekatekey-identity/src/refresh.rs` (coordinate with the refresh optimizer) |
| G. Account and actions | 12, 13 | new `crates/hekatekey-server/src/keycloak/account.rs`, `crates/hekatekey-server/src/ui/*` for required actions |
| H. Federation (long) | 19, 20 | `crates/hekatekey-identity/src/broker.rs`, `src/saml/`, `src/webauthn.rs`; separate milestones |
