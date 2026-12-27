@domain-oauth @domain-oidc
Feature: OAuth 2.1 Authorization Code Flow, PKCE S256, PAR, JAR, JARM, and Headless Interactions
  As an OAuth 2.1 / OpenID Connect relying party
  I want standards-compliant authorization code issuance with mandatory PKCE S256, PAR, RFC 9207 issuer identification, JAR, and JARM
  So that authorization codes cannot be intercepted, replayed, or mixed up across issuers or clients

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And an organization "Acme" with active user "alice@acme.test" and an OAuth client "web-app"

  # ── Authorization Code + PKCE S256 + RFC 9207 ───────────────────────────

  @happy-path @bdd-live
  Scenario: Complete Authorization Code flow with PKCE S256, state, nonce, and RFC 9207 issuer parameter
    When "web-app" initiates GET "/oauth/authorize" with response_type "code", PKCE S256 challenge, state "st-1", nonce "n-1", and scope "openid profile email"
    And "alice@acme.test" signs in and approves consent on the hosted pages
    Then the server should redirect with 303 See Other to "web-app"'s exact registered redirect_uri
    And the redirect should include query parameters "code", "state=st-1", and "iss=https://id.acme.test"
    And the response should carry "Cache-Control: no-store" and "Pragma: no-cache"
    When "web-app" exchanges the code at POST "/oauth/token" with the matching PKCE code_verifier
    Then the response status should be 200
    And the response should contain an RFC 9068 access token (typ "at+jwt") and an ID token with nonce "n-1"

  @negative @security @bdd-live
  Scenario: Render an HTML error page and never redirect when client_id or redirect_uri is unverified
    When a browser requests GET "/oauth/authorize" with an unknown client_id
    Then the response should be an HTML error page with status 400 and no Location header
    When a browser requests GET "/oauth/authorize" for "web-app" with an unregistered redirect_uri "https://evil.test/cb"
    Then the response should be an HTML error page with status 400 and no Location header
    When a browser requests GET "/oauth/authorize" for a confidential web client with a non-loopback plain HTTP redirect_uri
    Then the response should be an HTML error page with status 400 and no Location header

  @edge-case
  Scenario: Permit dynamic loopback ports for native clients on plain HTTP redirect URIs
    Given a registered native OAuth client "cli-app" with redirect_uri "http://127.0.0.1/callback"
    When "cli-app" initiates GET "/oauth/authorize" with redirect_uri "http://127.0.0.1:43210/callback" and PKCE S256
    Then the authorization request should be accepted and redirect back to "http://127.0.0.1:43210/callback"

  @negative @security @bdd-live
  Scenario Outline: Enforce mandatory PKCE S256 and reject weak, missing, or mismatched PKCE parameters
    When "web-app" sends GET "/oauth/authorize" with code_challenge "<challenge>" and code_challenge_method "<method>"
    Then the server should redirect with error "invalid_request" and RFC 9207 "iss"

    Examples:
      | challenge                                   | method |
      |                                             |        |
      | E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM | plain  |
      | E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM |        |
      |                                             | S256   |
      | too-short                                   | S256   |

  @negative
  Scenario: Reject implicit response types, duplicate parameters, and prompt=create
    When "web-app" sends GET "/oauth/authorize" with response_type "token"
    Then the server should redirect with error "unsupported_response_type"
    When "web-app" sends GET "/oauth/authorize" with two "state" parameters
    Then the server should redirect with error "invalid_request"
    When "web-app" sends GET "/oauth/authorize" with prompt "create"
    Then the response should render the registration-not-allowed error page without redirecting

  # ── OIDC Prompt, max_age, acr_values, id_token_hint & Scopes ────────────

  @edge-case @negative
  Scenario: Enforce prompt=none failure modes and forbid combining prompt=none with other prompt values
    When "web-app" sends GET "/oauth/authorize" with prompt "none login"
    Then the server should redirect with error "invalid_request"
    When an unauthenticated browser requests GET "/oauth/authorize" with prompt "none"
    Then the server should redirect with error "login_required"
    Given "alice@acme.test" is signed in but has not yet consented to "web-app"
    When "web-app" requests GET "/oauth/authorize" with prompt "none"
    Then the server should redirect with error "consent_required"
    Given "alice@acme.test" has an outstanding required action in "Acme"
    When "web-app" requests GET "/oauth/authorize" with prompt "none"
    Then the server should redirect with error "interaction_required"

  @security @edge-case
  Scenario: Enforce max_age=0 fresh authentication, essential acr_values, and id_token_hint subject matching
    Given "alice@acme.test" has an existing browser session
    When "web-app" requests GET "/oauth/authorize" with max_age "0"
    Then the user should be required to re-authenticate before code issuance
    When "web-app" requests GET "/oauth/authorize" with claims requiring essential acr "urn:hekatekey:acr:2fa" for a user without MFA enrolled
    Then the server should redirect with error "unmet_authentication_requirements"
    When "web-app" requests GET "/oauth/authorize" with an id_token_hint belonging to "bob@acme.test" while "alice@acme.test" is signed in
    Then the server should force re-authentication and return "login_required" if the resulting subject still mismatches

  @edge-case
  Scenario: Gate offline_access on openid and refresh_token grant and filter API scopes by organization role
    Given a client "no-refresh" without the "refresh_token" grant
    When "no-refresh" requests scope "openid offline_access"
    Then "offline_access" should be omitted from the issued grant
    Given a "Viewer" user in "Acme" authorizing a client requesting an admin-only API scope
    Then the issued access token should exclude scopes outside the viewer's role

  # ── Response Modes, JARM & JAR ──────────────────────────────────────────

  @happy-path
  Scenario Outline: Deliver authorization responses via query, fragment, form_post, and JARM JWT response modes
    Given "web-app" registers response_mode "<mode>"
    When "alice@acme.test" completes authorization for "web-app" with response_mode "<mode>"
    Then the authorization response should be delivered using "<mode>"
    And any JARM JWT response should carry signed "iss", "aud", "exp", and "code" claims without an outer "iss" parameter

    Examples:
      | mode          |
      | query         |
      | fragment      |
      | form_post     |
      | query.jwt     |
      | fragment.jwt  |
      | form_post.jwt |

  @security @negative
  Scenario: Verify signed JAR request objects, reject alg none or JWE, and block replayed jti
    Given "web-app" has registered public JWKS for JAR signing
    When "web-app" initiates GET "/oauth/authorize" with a valid signed "request" JWT carrying jti "jar-1"
    Then the authorization request should use only the claims inside the signed request object
    When "web-app" submits a second request with the same jti "jar-1"
    Then the server should reject the replayed request object with "invalid_request_object"
    When "web-app" submits an unsigned "alg=none" request object
    Then the server should reject the request object with "invalid_request_object"
    When "web-app" sends both "request" and "request_uri" together
    Then the server should reject the request with "invalid_request"

  # ── Authorization Code Replay Revocation ────────────────────────────────

  @security @negative @bdd-live
  Scenario: Revoke refresh token family and denylist access token immediately on authorization code replay
    Given "web-app" has redeemed authorization code C1 for access token AT1 and refresh token RT1
    When "web-app" presents authorization code C1 a second time at POST "/oauth/token"
    Then the response status should be 400 with error "invalid_grant"
    And introspecting AT1 should immediately report "active": false
    And presenting RT1 at POST "/oauth/token" should fail with "invalid_grant"
    And an "authorization_code_replayed" audit event should be recorded

  @negative @cross-tenant
  Scenario: Reject authorization code redemption with wrong client, wrong redirect_uri, or wrong PKCE verifier
    Given "web-app" obtained authorization code C2 for redirect_uri "https://app.acme.test/cb"
    When another client "other-app" attempts to redeem C2
    Then the response status should be 400 with error "invalid_grant"
    When "web-app" attempts to redeem C2 with redirect_uri "https://app.acme.test/other"
    Then the response status should be 400 with error "invalid_grant"
    When "web-app" attempts to redeem C2 with a mismatched code_verifier
    Then the response status should be 400 with error "invalid_grant"

  # ── Pushed Authorization Requests (PAR, RFC 9126) ───────────────────────

  @happy-path
  Scenario: Push an authorization request via PAR and consume request_uri once on code issuance
    When "web-app" authenticates to POST "/oauth/par" with valid PKCE S256 parameters
    Then the response status should be 201
    And the response should contain "request_uri" starting with "urn:ietf:params:oauth:request_uri:" and "expires_in" <= 599
    And the response should carry "Cache-Control: no-store"
    When the browser loads GET "/oauth/authorize" with that "request_uri" twice before completing login
    Then reloading the authorization page before code issuance should still succeed
    When "alice@acme.test" completes sign-in and consent so an authorization code is issued
    And the browser attempts to reuse the same "request_uri" on GET "/oauth/authorize"
    Then the server should reject the reused PAR URI with "invalid_request_uri"

  @negative @security @cross-tenant
  Scenario: Enforce PAR client binding, forbid nested request_uri, enforce mandatory PAR policy, and reject expired PAR URIs
    When "web-app" posts to "/oauth/par" with a "request_uri" parameter included
    Then the response status should be 400 with error "invalid_request"
    When "web-app" pushes PAR URI P1 and another client "other-app" presents P1 at GET "/oauth/authorize"
    Then the server should render an error page with "invalid_request_uri"
    When PAR URI P2 expires past its TTL and "web-app" presents P2 at GET "/oauth/authorize"
    Then the server should reject P2 with "invalid_request_uri"
    Given "web-app" requires pushed authorization requests (or FAPI 2.0 is active)
    When "web-app" calls GET "/oauth/authorize" directly without a PAR "request_uri"
    Then the server should redirect with error "invalid_request"

  # ── Hosted Interaction Pages & Headless First-Party Interaction API ─────

  @happy-path @negative @security
  Scenario: Complete hosted login, MFA, organization picker, consent, and resume steps and reject CSRF or browser mismatches
    Given "alice@acme.test" has TOTP MFA enabled and belongs to "Acme" and "Globex"
    When "web-app" starts GET "/oauth/authorize" and Alice submits credentials to POST "/login", TOTP to POST "/login/mfa", organization choice to POST "/login/organization", and approval to POST "/consent"
    Then the server should redirect through GET "/oauth/authorize/resume" and issue an authorization code
    When a user declines consent on POST "/consent"
    Then the server should redirect to "web-app" with error "access_denied"
    When a second browser without the binding cookie or with an invalid CSRF token submits POST "/login", POST "/login/mfa", POST "/login/organization", or POST "/consent"
    Then every mismatched submission should fail with status 400 and never advance the interaction
    When a user submits a non-member or suspended organization ID on POST "/login/organization"
    Then the server should reject the selection without issuing a code
    When GET "/oauth/authorize/resume" is called with an unknown, expired, or incomplete interaction ID
    Then the server should render an error page and never issue an authorization code

  @happy-path @security @negative
  Scenario: Drive first-party headless interaction steps via POST /interaction/{id}/{step} and reject disallowed origins or invalid steps
    Given a first-party client "spa-app" with headlessLoginUri and allowed headlessOrigins ["https://app.acme.test"]
    When "spa-app" starts an authorization flow, reads GET "/interaction/{id}", and submits credentials and consent to POST "/interaction/{id}/{step}" with Origin "https://app.acme.test"
    Then each step should return status 200 with "Access-Control-Allow-Origin: https://app.acme.test" and "Cache-Control: no-store"
    When a request to GET "/interaction/{id}" or POST "/interaction/{id}/{step}" carries Origin "https://evil.test"
    Then the response status should be 403
    When POST "/interaction/{id}/{step}" submits an unknown step name, wrong password, or expired interaction ID
    Then the server should reject the request with 400 or 401 without issuing an authorization code

