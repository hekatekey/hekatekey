@domain-keycloak
Feature: Keycloak Realms, OIDC Protocol Compatibility, Sessions, Events, and Account API
  As a Keycloak-compatible application or administrator
  I want full realm lifecycle, Keycloak OIDC protocol paths, realm sessions/events, and Account REST API compatibility
  So that existing Keycloak clients, adapters, and admin tooling work seamlessly with strict realm isolation

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL with issuer "https://id.acme.test"
    And a platform operator "op@platform.test"
    And realms (organizations with slugs) "acme" and "globex"

  # ── Realms CRUD, ServerInfo, Master Token & Keys ────────────────────────

  @happy-path
  Scenario: Inspect serverinfo, list realms, read and update a realm, and inspect realm keys
    When "op@platform.test" requests GET "/admin/serverinfo"
    Then the response status should be 200 with "systemInfo.version": "26.0.0" and "cryptoInfo.cryptoProvider": "hekatekey"
    When "op@platform.test" requests GET "/admin/realms"
    Then the response status should be 200 listing "master", "acme", and "globex"
    When "op@platform.test" calls PUT "/admin/realms/acme" updating "displayName", "notBefore", and "passwordPolicy"
    Then the response status should be 204 with "Cache-Control: no-store"
    When "op@platform.test" calls GET "/admin/realms/acme/keys"
    Then the response status should be 200 with active signing keys and base64 SPKI public keys

  @edge-case @negative
  Scenario: Report inert fields in Hekatekey-Without-Effect and reject unknown fields, master mutation, or duplicateEmailsAllowed
    When "op@platform.test" calls PUT "/admin/realms/acme" with a recognized inert Keycloak field
    Then the response should include header "Hekatekey-Without-Effect" naming that field
    When "op@platform.test" calls PUT "/admin/realms/acme" with an unknown JSON field "totallyUnknownField"
    Then the response status should be 400
    When "op@platform.test" calls PUT "/admin/realms/acme" with "duplicateEmailsAllowed": true
    Then the response status should be 400
    When "op@platform.test" calls PUT "/admin/realms/master"
    Then the response status should be 501
    When "op@platform.test" calls DELETE "/admin/realms/master"
    Then the response status should be 400

  @security @rbac
  Scenario: Gate master admin-cli password grant on setting and restrict realm deletion to operators and owners
    Given global setting "keycloakAdmin.passwordGrant" is false
    When "op@platform.test" calls POST "/realms/master/protocol/openid-connect/token" with grant_type "password" and client_id "admin-cli"
    Then the response status should be 400 with error "unsupported_grant_type"
    Given global setting "keycloakAdmin.passwordGrant" is true
    When "op@platform.test" calls POST "/realms/master/protocol/openid-connect/token" with grant_type "password" and client_id "admin-cli"
    Then the response status should be 200 with an access token
    When an "Admin" (non-owner) of realm "acme" attempts DELETE "/admin/realms/acme"
    Then the response status should be 403

  # ── Keycloak OIDC Protocol Paths & Token Claims ─────────────────────────

  @happy-path
  Scenario: Serve realm metadata, Keycloak OIDC endpoints, JWT-wrapped refresh tokens, and Keycloak token claims
    When an unauthenticated client requests GET "/realms/acme"
    Then the response status should be 200 with "realm": "acme", "token-service", "account-service", and "tokens-not-before"
    When an unauthenticated client requests GET "/realms/acme/.well-known/openid-configuration"
    Then the response status should be 200 with "issuer": "https://id.acme.test/realms/acme" and "/realms/acme/protocol/openid-connect/" URLs
    When a user completes Authorization Code + PKCE at "/realms/acme/protocol/openid-connect/auth" and "/realms/acme/protocol/openid-connect/token"
    Then the access token should carry "typ": "Bearer", "azp", "allowed-origins", "preferred_username", "realm_access.roles", "resource_access", and "groups"
    And the returned "refresh_token" should be a signed JWT with "typ": "Refresh" and response fields "refresh_expires_in", "not-before-policy", and "session_state"
    When the client refreshes using that JWT refresh token at "/realms/acme/protocol/openid-connect/token"
    Then the response status should be 200 with a rotated JWT refresh token
    When the client calls POST "/realms/acme/protocol/openid-connect/logout" with form "refresh_token" and no "id_token_hint"
    Then the response status should be 204 and the refresh token should be revoked

  @negative @cross-tenant @security
  Scenario: Enforce realm isolation on Keycloak OIDC endpoints, strip cookies on client calls, and reject unregistered paths
    Given client "acme-app" exists only in realm "acme"
    When a request presents "acme-app" at "/realms/globex/protocol/openid-connect/auth"
    Then the server should refuse the cross-realm client
    When a client calls GET "/realms/acme/oauth/token" (non-Keycloak native path under a realm)
    Then the response status should be 404
    When a browser navigates to GET "/realms/acme/protocol/openid-connect/registrations"
    Then the server should render the registration-not-allowed error page
    When a browser sends a Cookie header alongside POST "/realms/acme/protocol/openid-connect/token"
    Then the server should strip the Cookie header so client token exchanges succeed without cross-site cookie errors

  @happy-path @negative @security
  Scenario: Support ROPC password grant strictly on Keycloak realm token endpoints for admin-registered clients and reject everywhere else
    Given admin-registered client "legacy-ropc" in realm "acme" with directAccessGrantsEnabled true
    When "legacy-ropc" calls POST "/realms/acme/protocol/openid-connect/token" with grant_type "password", username, and valid password
    Then the response status should be 200 returning access and refresh tokens
    When "legacy-ropc" calls native POST "/oauth/token" with grant_type "password"
    Then the response status should be 400 with error "unsupported_grant_type"
    When a dynamically registered client, CIMD client, or FAPI client attempts grant_type "password" on "/realms/acme/protocol/openid-connect/token"
    Then the response status should be 400 with error "unauthorized_client"
    When "legacy-ropc" attempts grant_type "password" for a user with TOTP MFA enabled, expired password, or pending required actions
    Then the token endpoint should refuse issuance without bypassing second-factor or account-setup gates

  @happy-path @negative
  Scenario: Serve Keycloak login-status-iframe and 3p-cookies endpoints and enforce allowed origins and session state checks
    When a browser loads GET "/realms/acme/protocol/openid-connect/login-status-iframe.html" and GET "/realms/acme/protocol/openid-connect/3p-cookies/step1.html" and "step2.html"
    Then all responses should return status 200 with CSP "frame-ancestors *"
    When a browser loads GET "/realms/acme/protocol/openid-connect/login-status-iframe.html?version=1"
    Then the response status should be 404
    When a client calls GET "/realms/acme/protocol/openid-connect/login-status-iframe.html/init" with a registered origin
    Then the response status should be 204
    When a client calls GET "/realms/acme/protocol/openid-connect/login-status-iframe.html/init" with an unregistered origin "https://evil.test"
    Then the response status should be 403
    When an RP frames "/oauth/check_session" and posts a valid session_state, a tampered session_state, a malformed message, or a message from an unregistered origin
    Then the iframe should reply "unchanged" while signed in, "changed" after sign-out or tampering, and "error" for malformed messages or wrong origins

  # ── Sessions, Brute Force & Events ──────────────────────────────────────

  @happy-path @negative
  Scenario: Manage realm sessions, execute logout-all, inspect brute-force status, and query append-only events
    Given an active user "alice@acme.test" with an online session in realm "acme"
    When "op@platform.test" calls GET "/admin/realms/acme/client-session-stats" and GET "/admin/realms/acme/users/{alice_id}/sessions"
    Then both should return status 200 listing Alice's active session
    When "op@platform.test" calls POST "/admin/realms/acme/logout-all"
    Then the response status should be 200 and all online and offline sessions in "acme" should be revoked
    When "op@platform.test" queries GET "/admin/realms/acme/events" and GET "/admin/realms/acme/admin-events" with type and pagination filters
    Then the response status should be 200 with matching audit entries
    When "op@platform.test" calls DELETE "/admin/realms/acme/events" or DELETE "/admin/realms/acme/admin-events"
    Then the response status should be 501 because audit events are append-only
    When "op@platform.test" checks GET "/admin/realms/acme/attack-detection/brute-force/users/{alice_id}" and clears via DELETE
    Then both operations should succeed

  # ── Keycloak Account REST API ───────────────────────────────────────────

  @happy-path
  Scenario: Read and update profile, inspect credentials, sessions, devices, applications, and linked accounts via Account API
    Given "alice@acme.test" holds a direct interactive user access token for realm "acme" with audience "account" and role "manage-account"
    When "alice@acme.test" calls GET "/realms/acme/account" with Accept "application/json"
    Then the response status should be 200 with "Cache-Control: no-cache" and profile fields
    When "alice@acme.test" calls POST "/realms/acme/account" updating firstName, lastName, and email
    Then the response status should be 204
    When "alice@acme.test" calls GET "/realms/acme/account/credentials", GET "/realms/acme/account/sessions", GET "/realms/acme/account/sessions/devices", GET "/realms/acme/account/applications", and GET "/realms/acme/account/linked-accounts"
    Then all responses should return status 200
    When "alice@acme.test" calls DELETE "/realms/acme/account/sessions"
    Then the response status should be 204 and all other sessions in "acme" should be revoked

  @negative @security
  Scenario: Enforce JSON negotiation, direct user token requirement, account audience, and federated email read-only guard on Account API
    When a browser requests GET "/realms/acme/account" with Accept "text/html"
    Then the response status should be 404
    When a service account token or AI agent token calls GET "/realms/acme/account" with Accept "application/json"
    Then the response status should be 401
    When a delegated user token carrying an "act" claim or missing audience "account" calls GET "/realms/acme/account"
    Then the response status should be 403
    When a user signed in via a federated identity provider calls POST "/realms/acme/account" attempting to change their email
    Then the response status should be 400 with "error-user-attribute-read-only"
