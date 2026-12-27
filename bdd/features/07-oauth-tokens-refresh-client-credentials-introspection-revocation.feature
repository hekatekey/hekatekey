@domain-oauth @domain-oidc
Feature: Token Endpoint Grants, Refresh Rotation, Client Credentials, Introspection, and Revocation
  As an OAuth 2.1 client and resource server
  I want secure token issuance, strict refresh rotation with reuse detection, RFC 7662/9701 introspection, and RFC 7009 revocation
  So that stolen or revoked credentials are invalidated immediately and never leak across organizations

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organizations "Acme" and "Globex" with registered OAuth clients and API keys

  # ── Token Endpoint Hygiene & Session Token ──────────────────────────────

  @negative @security
  Scenario: Enforce form encoding, forbid query-string secrets, and return 503 while sealed on token endpoints
    When a client sends POST "/oauth/token" with Content-Type "application/json"
    Then the response status should be 400 with error "invalid_request"
    When a client sends POST "/oauth/token?client_secret=leaked&refresh_token=wsr_x"
    Then the response status should be 400 with error "invalid_request"
    Given the server is sealed
    When a client sends a valid POST "/oauth/token" request
    Then the response status should be 503

  @happy-path @security @bdd-live
  Scenario: Mint first-party session tokens at POST /auth/token and refuse self-minting with an access token
    Given a signed-in user "alice@acme.test" with a browser session cookie
    When "alice@acme.test" submits same-origin POST "/auth/token"
    Then the response status should be 200 with "Cache-Control: no-store"
    And the response should return a JWT access token and a "wsr_" refresh token for "hekatekey-session"
    When POST "/auth/token" is called using that access token as Bearer instead of a session cookie
    Then the response status should be 401

  # ── Refresh Token Rotation & Reuse Detection ────────────────────────────

  @happy-path
  Scenario: Rotate refresh tokens on each use and allow scope, resource, and RAR narrowing for OAuth clients
    Given confidential client "web-app" holds refresh token RT1 for "alice@acme.test" with scopes "openid profile email" and resources ["https://api1.acme.test", "https://api2.acme.test"]
    When "web-app" exchanges RT1 at POST "/oauth/token" requesting narrowed scope "openid email" and resource "https://api1.acme.test"
    Then the response status should be 200
    And the response should return a new refresh token RT2 distinct from RT1
    And the new access token should have scope "openid email" and aud "https://api1.acme.test"
    And the refreshed ID token should omit the original "nonce" claim

  @security @negative @bdd-live
  Scenario: Detect refresh token reuse before expiry and revoke the entire token family and its access tokens
    Given "web-app" rotated refresh token RT1 to RT2 and obtained access token AT2
    When an attacker or client replays the already-used refresh token RT1 at POST "/oauth/token"
    Then the response status should be 400 with error "invalid_grant"
    And presenting the newer refresh token RT2 should now also fail with "invalid_grant"
    And introspecting AT2 should immediately report "active": false
    And a "refresh_reuse_detected" audit event should be recorded

  @negative @edge-case
  Scenario: Reject scope widening, cross-client refresh, and refresh after member removal or session end
    Given "web-app" holds refresh token RT1 with scopes "openid email" without "offline_access"
    When "web-app" attempts to refresh RT1 requesting widened scope "openid email profile"
    Then the response status should be 400 with error "invalid_scope"
    When another client "other-app" attempts to refresh RT1
    Then the response status should be 400 with error "invalid_grant"
    When "alice@acme.test"'s browser session ends
    Then refreshing non-offline RT1 should fail with "invalid_grant"
    Given "web-app" holds an "offline_access" refresh token RT_OFFLINE
    When "alice@acme.test"'s browser session ends while "revokeOfflineTokens" is false
    Then refreshing RT_OFFLINE should still succeed with status 200
    When "alice@acme.test" is removed from "Acme"
    Then refreshing RT_OFFLINE should fail with "invalid_grant"

  @edge-case
  Scenario: Keep the same refresh token without rotating under FAPI 2.0 profile
    Given a client configured under the FAPI 2.0 profile holding refresh token RT_FAPI
    When the client refreshes RT_FAPI with a valid sender-constraint proof
    Then the response status should be 200 and the returned refresh_token should remain RT_FAPI

  # ── Client Credentials & Client Authentication Methods ──────────────────

  @happy-path
  Scenario Outline: Authenticate confidential clients and obtain client_credentials access tokens
    Given a confidential OAuth client registered with auth method "<auth_method>" and grant "client_credentials"
    When the client calls POST "/oauth/token" with grant_type "client_credentials" using "<auth_method>"
    Then the response status should be 200
    And the response should contain an access token and no refresh_token

    Examples:
      | auth_method        |
      | client_secret_basic |
      | client_secret_post  |
      | client_secret_jwt   |
      | private_key_jwt     |

  @security @negative
  Scenario: Reject replayed jti on private_key_jwt, public clients on client_credentials, and disabled service accounts
    Given a confidential client using "private_key_jwt"
    When the client authenticates with a client_assertion carrying jti "ca-1"
    Then the first request should succeed with status 200
    When the client sends a second request with the same client_assertion jti "ca-1"
    Then the response status should be 401 with error "invalid_client"
    Given a public client "spa-public" with auth method "none"
    When "spa-public" calls POST "/oauth/token" with grant_type "client_credentials"
    Then the response status should be 400 with error "unauthorized_client"

  @happy-path @negative
  Scenario: Exchange an organization API key via client_credentials and enforce org suspension
    Given an active API key for "Acme" with scope "reports:read"
    When the caller exchanges the API key via POST "/oauth/token" with grant_type "client_credentials" and scope "reports:read"
    Then the response status should be 200
    When the caller requests scope "admin:write" outside the API key's scopes
    Then the response status should be 400 with error "invalid_scope"
    When "Acme" is suspended and the caller retries grant_type "client_credentials"
    Then the response status should be 401 or 403

  # ── JWT-Bearer Grant (RFC 7523 & ID-JAG) ────────────────────────────────

  @happy-path @security
  Scenario: Exchange a trusted JWT-Bearer assertion and reject replayed jti or platform operator targets
    Given "Acme" configures a trusted JWT-Bearer issuer with public JWKS
    And an active member "alice@acme.test" and a platform operator "op@acme.test" in "Acme"
    When a confidential client of "Acme" exchanges a signed JWT-Bearer assertion for "alice@acme.test" with jti "jb-1"
    Then the response status should be 200 and return an access token without a refresh token
    When the client replays the same assertion with jti "jb-1"
    Then the response status should be 400 with error "invalid_grant"
    When the client presents an assertion targeting platform operator "op@acme.test" by email
    Then the exchange should be refused

  # ── Token Introspection (RFC 7662 & RFC 9701) ───────────────────────────

  @happy-path
  Scenario: Introspect active access and refresh tokens in JSON and RFC 9701 signed JWT format
    Given confidential client "web-app" in "Acme" holds an active access token AT and refresh token RT
    When "web-app" calls POST "/oauth/introspect" for AT with Accept "application/json"
    Then the response status should be 200 with "active": true, "sub", "client_id", "scope", "exp", "org_id", and "jti"
    When "web-app" calls POST "/oauth/introspect" for AT with Accept "application/token-introspection+jwt"
    Then the response status should be 200 with Content-Type "application/token-introspection+jwt"
    And the signed JWS should have typ "token-introspection+jwt", aud "web-app", and claim "token_introspection.active" true
    When "web-app" calls POST "/oauth/introspect" for RT
    Then the response status should be 200 with "active": true and "token_type": "refresh_token"

  @security @cross-tenant @negative @bdd-live
  Scenario: Enforce caller authentication and strict cross-organization and audience isolation on introspection
    Given an active access token AT_ACME issued in "Acme" for resource "https://api-a.acme.test"
    And an active access token AT_GLOBEX issued in "Globex"
    When a public client or CIMD client calls POST "/oauth/introspect"
    Then the response status should be 401 with error "invalid_client"
    When a confidential client of "Acme" introspects AT_GLOBEX
    Then the response status should be 200 with "active": false
    When a resource-bound API key for "https://api-b.acme.test" in "Acme" introspects AT_ACME
    Then the response status should be 200 with "active": false
    When a resource-bound API key for "https://api-a.acme.test" in "Acme" introspects AT_ACME
    Then the response status should be 200 with "active": true

  # ── Token Revocation (RFC 7009) ─────────────────────────────────────────

  @happy-path @security @bdd-live
  Scenario: Revoke refresh tokens, denylist access tokens with descendants, and answer 200 silently for foreign tokens
    Given confidential client "web-app" holds access token AT1, a token-exchange child token AT_CHILD, and refresh token RT1
    When another client "other-app" attempts to revoke RT1 at POST "/oauth/revoke"
    Then the response status should be 200 with "Cache-Control: no-store"
    And RT1 should remain active
    When "web-app" revokes AT1 at POST "/oauth/revoke"
    Then the response status should be 200
    And introspecting both AT1 and its descendant AT_CHILD should report "active": false
    When "web-app" revokes RT1 at POST "/oauth/revoke"
    Then the response status should be 200
    And refreshing RT1 should fail with "invalid_grant"
    When an unauthenticated caller sends invalid client credentials to POST "/oauth/revoke"
    Then the response status should be 401 with error "invalid_client"
