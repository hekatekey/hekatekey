@domain-oauth @domain-oidc
Feature: OIDC Discovery, JWKS, UserInfo, RP-Initiated Logout, Back-Channel Logout, and Session Management
  As an OpenID Connect relying party
  I want standards-compliant discovery metadata, classical and post-quantum JWKS, scope-filtered UserInfo, and verified logout flows
  So that clients discover capabilities accurately and user sign-out propagates cleanly across all participating applications

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with active user "alice@acme.test" and OAuth client "web-app"

  # ── Discovery & Metadata ────────────────────────────────────────────────

  @happy-path @bdd-live
  Scenario: Serve OpenID Connect and OAuth Authorization Server discovery documents with conditional capabilities
    When an unauthenticated client calls GET "/.well-known/openid-configuration"
    Then the response status should be 200 with "Cache-Control: public, max-age=3600"
    And the document should advertise "issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "introspection_endpoint", "revocation_endpoint", "pushed_authorization_request_endpoint", "end_session_endpoint", and "authorization_response_iss_parameter_supported": true
    When an unauthenticated client calls GET "/.well-known/oauth-authorization-server"
    Then the response status should be 200 with matching metadata
    And empty optional arrays should be omitted from the JSON document

  @negative
  Scenario: Return 404 on discovery endpoints when neither issuer nor publicUrl is configured
    Given neither "issuer" nor "publicUrl" is configured on the deployment
    When an unauthenticated client calls GET "/.well-known/openid-configuration" or GET "/.well-known/oauth-authorization-server"
    Then the response status should be 404

  @edge-case
  Scenario: Support path-insertion (RFC 8414) and path-appending (OIDC Discovery) for issuers with a path component
    Given the deployment issuer is configured as "https://id.acme.test/tenant-a"
    When a client requests GET "/.well-known/oauth-authorization-server/tenant-a"
    Then the response status should be 200 with "issuer": "https://id.acme.test/tenant-a"
    When a client requests GET "/.well-known/openid-configuration/tenant-a"
    Then the response status should be 200 with "issuer": "https://id.acme.test/tenant-a"
    When a client requests GET "/tenant-a/.well-known/openid-configuration"
    Then the response status should be 200 with "issuer": "https://id.acme.test/tenant-a"

  @security @edge-case
  Scenario: Restrict advertised algorithms, auth methods, and modes when FAPI 2.0 profile is active
    Given the deployment enables FAPI 2.0 Message Signing profile
    When a client fetches GET "/.well-known/openid-configuration"
    Then "require_pushed_authorization_requests" should be true
    And "require_signed_request_object" should be true
    And signing algorithms should exclude "RS256" and symmetric "HS*" algorithms
    And "response_modes_supported" should include only JWT response modes

  # ── JWKS (Classical + Post-Quantum ML-DSA) ──────────────────────────────

  @happy-path @edge-case @bdd-live
  Scenario: Publish classical and NIST FIPS 204 ML-DSA keys in JWKS with deterministic RFC 7638 kids even while sealed
    When an unauthenticated client calls GET "/.well-known/jwks.json"
    Then the response status should be 200 with "Cache-Control: public, max-age=300"
    And the JWK Set should contain active public keys for "ML-DSA-65" (kty "AKP"), "ML-DSA-87" (kty "AKP"), "ES256", "PS256", and "RS256"
    And no JWK should contain private key parameters
    And every "kid" should match its RFC 7638 JWK thumbprint
    Given the server is restarted in sealed state
    When an unauthenticated client calls GET "/.well-known/jwks.json"
    Then the response status should still be 200 serving the previously published public keys

  # ── UserInfo Endpoint ───────────────────────────────────────────────────

  @happy-path
  Scenario: Return scope-filtered UserInfo claims over GET and POST and support signed JWT UserInfo responses
    Given "web-app" holds an access token for "alice@acme.test" with scope "openid email profile"
    When "web-app" calls GET "/oauth/userinfo" with "Authorization: Bearer <token>"
    Then the response status should be 200 with "Cache-Control: no-store" and "Pragma: no-cache"
    And the JSON body should include "sub", "email", "email_verified", and profile claims while omitting "phone_number" and "address"
    When "web-app" calls POST "/oauth/userinfo" with form-encoded "access_token=<token>"
    Then the response status should be 200 with the same claims
    Given client "signed-rp" registers "userinfo_signed_response_alg": "ES256"
    When "signed-rp" calls GET "/oauth/userinfo" with its access token
    Then the response status should be 200 with Content-Type "application/jwt" and signed "iss" and "aud" claims

  @negative @security
  Scenario: Enforce openid scope, reject query tokens and dual credentials, enforce DPoP/mTLS binding, and reject first-party session tokens at UserInfo
    Given "web-app" holds an access token AT_NO_OPENID without the "openid" scope
    When "web-app" calls GET "/oauth/userinfo" with AT_NO_OPENID
    Then the response status should be 403 with "WWW-Authenticate" containing error="insufficient_scope" and scope="openid"
    When a caller passes an access token in the query string GET "/oauth/userinfo?access_token=..."
    Then the response status should be 401
    When a caller sends an access token in both the Authorization header and POST form body
    Then the response status should be 400 with error "invalid_request"
    Given a first-party session access token minted at POST "/auth/token"
    When GET "/oauth/userinfo" is called with the first-party session access token
    Then the response status should be 403 with error "insufficient_scope"
    Given "web-app" holds a DPoP-bound access token AT_DPOP
    When "web-app" presents AT_DPOP to GET "/oauth/userinfo" under the "Bearer" scheme
    Then the response status should be 401

  # ── RP-Initiated Logout ─────────────────────────────────────────────────

  @happy-path
  Scenario: Complete RP-Initiated Logout with confirmation, session revocation, front-channel iframes, and verified redirect
    Given "alice@acme.test" signed in to "web-app" (which registers post_logout_redirect_uri "https://app.acme.test/bye" and frontchannel_logout_uri "https://app.acme.test/fc-logout")
    When the browser navigates to GET "/oauth/logout" with valid "id_token_hint", "post_logout_redirect_uri", and "state=s-9"
    Then the server should render the logout confirmation page bound to the browser with a CSRF token
    When "alice@acme.test" confirms logout via POST "/oauth/logout/confirm"
    Then the browser session should be revoked and session cookies cleared
    And the response should render front-channel logout loading "https://app.acme.test/fc-logout" with "iss" and "sid" before redirecting to "https://app.acme.test/bye?state=s-9"

  @edge-case
  Scenario: Allow staying signed in on cancel, accept expired id_token_hint, and skip confirmation when policy permits
    Given "alice@acme.test" has an active session and visits GET "/oauth/logout" with an expired but validly signed "id_token_hint"
    When "alice@acme.test" submits POST "/oauth/logout/confirm" with decision "cancel"
    Then the response status should be 200 showing logout cancelled and the browser session should remain active
    Given global setting "logout.skipConfirmationWithIdTokenHint" is true
    When "alice@acme.test" visits GET "/oauth/logout" with a matching "id_token_hint" (matching sid and sub) and registered "post_logout_redirect_uri"
    Then the session should end immediately and redirect with 303 See Other to the post_logout_redirect_uri

  @security @negative @cross-tenant
  Scenario: Never redirect on unverified, mismatched, unregistered, or cross-organization logout requests and enforce CSRF/single-use
    Given "alice@acme.test" is signed in to organization "Acme"
    When the browser navigates to GET "/oauth/logout" with an unregistered "post_logout_redirect_uri"
    Then the user may still sign out, but the server should display the signed-out page and never redirect to the unregistered URI
    When the browser navigates to GET "/oauth/logout" with an invalidly signed "id_token_hint" and a "post_logout_redirect_uri"
    Then the server should never redirect to that URI
    When the browser navigates to GET "/oauth/logout" with a "client_id" belonging to another organization "Globex"
    Then the server should mark the request problematic and never redirect to "Globex"'s URI
    When a second browser submits POST "/oauth/logout/confirm" with a stolen interaction ID and CSRF token without the browser binding cookie
    Then the response status should be 400 and the original session should remain untouched
    When a caller sends POST "/oauth/logout" with Content-Type "application/json" instead of form encoding
    Then the response status should be 400
    When GET "/oauth/logout" carries an "id_token_hint" whose "aud" does not contain the supplied "client_id"
    Then the server should mark the request invalid and never redirect to "post_logout_redirect_uri"
    Given global setting "logout.skipConfirmationWithIdTokenHint" is true
    When GET "/oauth/logout" carries a valid "id_token_hint" paired with a "logout_hint" naming a different user
    Then the server must NOT skip confirmation and must still ask the user before signing out

  # ── Back-Channel Logout 1.0 & Check Session Iframe ──────────────────────

  @happy-path @security
  Scenario: Deliver signed back-channel Logout Tokens when a session ends and retry transient RP errors
    Given "alice@acme.test" signed in through RP "rp-bc" with registered HTTPS "backchannel_logout_uri"
    When "alice@acme.test"'s session is ended (by logout, admin sign-out, or account disable)
    And the back-channel logout worker runs
    Then the server should POST form-encoded "logout_token" to "rp-bc"'s "backchannel_logout_uri"
    And the Logout Token should have typ "logout+jwt", valid signature, "iss", "sub", "aud", "sid", "jti", and the backchannel-logout event claim without a "nonce"
    When "rp-bc" responds with HTTP 503 on the first attempt and HTTP 200 on the second attempt
    Then the worker should retry with a freshly signed token keeping the same "jti" and mark delivery succeeded
    When another RP responds with HTTP 400
    Then the worker should treat the 400 as final and not retry

  @happy-path
  Scenario: Serve OIDC Session Management check_session iframe with frame-ancestors wildcard
    When a client requests GET "/oauth/check_session"
    Then the response status should be 200 with Content-Security-Policy containing "frame-ancestors *"
    When a client requests GET "/oauth/check_session/origins"
    Then the response status should be 200 returning registered check-session origins
