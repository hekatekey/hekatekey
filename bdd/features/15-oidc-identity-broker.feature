@domain-federation @domain-broker
Feature: OIDC Identity Brokering, Account Linking, JIT Provisioning, Token Storage, and SSRF Guards
  As an organization administrator and federated user
  I want upstream OIDC/OAuth2 identity brokering with strict CSRF/PKCE/nonce checks, safe account linking, and SSRF protection
  So that users can sign in with corporate or social IdPs without exposing other tenants, accounts, or internal networks

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organizations "Acme" and "Globex" with an upstream mock OIDC provider

  # ── Identity Provider CRUD & Secrets ────────────────────────────────────

  @happy-path @security
  Scenario: Configure, read, update, and delete an upstream OIDC identity provider with sealed client secret
    Given an "Owner" of "Acme"
    When the owner calls POST "/organizations/current/identity-providers" with alias "corp-oidc", preset "generic_oidc", issuer, and clientSecret
    Then the response status should be 201
    And GET "/organizations/current/identity-providers/corp-oidc" should return "hasClientSecret": true and never expose the raw secret
    When the owner updates "tokenEndpoint" or "clientId" without re-supplying clientSecret
    Then the server should require clientSecret to be re-entered so a secret cannot be redirected to a different endpoint
    When the owner calls DELETE "/organizations/current/identity-providers/corp-oidc"
    Then the response status should be 204

  @negative @edge-case
  Scenario: Enforce unique alias across OIDC and SAML providers, sealed refusal, and vouching authority
    Given "Acme" already has a SAML provider with alias "sso"
    When an admin of "Acme" attempts to create an OIDC identity provider with alias "sso"
    Then the response status should be 409
    Given the server is sealed
    When an admin attempts to create an OIDC identity provider with a clientSecret
    Then the response status should be 503
    When a limited Keycloak admin attempts to enable "linkByVerifiedEmail" on an identity provider
    Then the response status should be 403

  # ── Browser Login, Callback, PKCE/State/Nonce & Login CSRF ──────────────

  @happy-path
  Scenario: Complete OIDC broker browser login with PKCE S256, state, nonce, and JIT provisioning
    Given "Acme" has enabled OIDC provider "corp-oidc" with "jitProvisioning": true
    When a browser navigates to GET "/auth/broker/acme/corp-oidc/login"
    Then the server should redirect to the upstream authorization endpoint with "state", "nonce", and PKCE S256 "code_challenge" and set a browser binding cookie
    When the upstream IdP returns a valid authorization code to GET "/auth/broker/acme/corp-oidc/callback" with the matching browser cookie
    Then the server should verify the upstream ID token signature, iss, aud, exp, and nonce
    And a new member account should be provisioned in "Acme" with role "member" and a federated session tagged to "Acme"

  @security @negative
  Scenario: Block login CSRF, state replay, open return_to redirects, claimFilter mismatches, and sub mismatches
    Given a broker login initiated in browser B1 producing state S1
    When browser B2 without B1's binding cookie submits GET "/auth/broker/acme/corp-oidc/callback?state=S1&code=c1"
    Then the response status should be 400
    When browser B1 replays state S1 a second time after successful consumption
    Then the response status should be 400
    When a browser calls GET "/auth/broker/acme/corp-oidc/login?return_to=https://evil.test"
    Then the server should reject the external open redirect URL
    Given "corp-oidc" configures a claimFilter requiring "department" matching "^engineering$"
    When an upstream user signs in with "department": "sales"
    Then the callback should fail with status 403
    When the upstream UserInfo endpoint returns a "sub" different from the ID token's "sub"
    Then the server should reject the login
    When a client sends POST "/auth/broker/acme/corp-oidc/callback" to a provider not configured for form_post
    Then the response status should be 405
    When the upstream provider returns "?error=access_denied" to the callback during an interaction
    Then the browser should be returned to the login page with an error message and no session created
    When the upstream ID token carries a stale "auth_time" older than requested freshness
    Then the callback should reject the sign-in with status 400
    When a suspended or locked user attempts to complete broker callback in "Acme"
    Then the callback should fail with status 403
    When a browser attempts to use "Acme"'s broker alias under "/auth/broker/globex/corp-oidc/login"
    Then the response status should be 404

  # ── Account Linking & Cross-Tenant Isolation ────────────────────────────

  @security @negative @cross-tenant
  Scenario: Link existing accounts only on verified email, never auto-link unverified emails or platform operators, and isolate federated sessions
    Given "Acme" enables "linkByVerifiedEmail": true on "corp-oidc"
    And an existing user "alice@acme.test" and a platform operator "op@platform.test"
    When the upstream IdP asserts email "alice@acme.test" with "email_verified": false
    Then Hekatekey must NOT auto-link to "alice@acme.test"
    When the upstream IdP asserts email "op@platform.test" with "email_verified": true
    Then Hekatekey must refuse auto-linking a platform operator
    When the upstream IdP asserts email "alice@acme.test" with "email_verified": true
    Then Hekatekey should link the federated identity for "Acme" and tag the resulting session as federated to "Acme"
    And while using that federated session, "alice@acme.test" cannot switch to "Globex" or change account-wide credentials

  # ── Stored Broker Tokens & SSRF Guard ───────────────────────────────────

  @happy-path @security
  Scenario: Store and retrieve upstream broker tokens only for authorized tokenReaders holding broker:read-token
    Given "corp-oidc" in realm "acme" has "storeTokens": true, "shareRefreshToken": false, and "tokenReaders": ["allowed-client"]
    And "alice@acme.test" signed in via "corp-oidc" and holds client role "broker:read-token"
    When "allowed-client" calls GET "/realms/acme/broker/corp-oidc/token" with Alice's direct user token
    Then the response status should be 200 with "Cache-Control: no-store", returning the upstream access token while stripping "refresh_token"
    When "other-client" (not in tokenReaders) calls GET "/realms/acme/broker/corp-oidc/token"
    Then the response status should be 403
    When an AI agent token or delegated token calls GET "/realms/acme/broker/corp-oidc/token"
    Then the response status should be 403

  @security @negative
  Scenario: Block SSRF to private, loopback, and cloud metadata IP addresses during OIDC discovery and token exchange
    When an admin attempts to configure an OIDC provider with discovery or token endpoint pointing to "https://169.254.169.254/latest/meta-data" or "https://127.0.0.1:8443" or "http://idp.external.test"
    Then the server should block the outbound request via its post-DNS SSRF guard
