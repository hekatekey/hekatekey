@domain-oauth @domain-oidc
Feature: Device Authorization Grant, CIBA Backchannel Authentication, and RFC 8693 Token Exchange
  As an OAuth 2.1 client, CLI device, or AI agent
  I want Device Flow (RFC 8628), CIBA (poll/ping/push), and Token Exchange (RFC 8693) with strict security bounds
  So that out-of-band human approvals and delegated token chains remain bounded, auditable, and revocable

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with active user "alice@acme.test"

  # ── Device Authorization Grant (RFC 8628) ───────────────────────────────

  @happy-path
  Scenario: Complete RFC 8628 Device Flow with mandatory consent and separate device session
    Given an OAuth client "tv-client" with grant "urn:ietf:params:oauth:grant-type:device_code"
    When "tv-client" calls POST "/oauth/device_authorization" with scope "openid profile"
    Then the response status should be 200
    And the response should include "device_code", an 8-character "XXXX-XXXX" "user_code", "verification_uri", "verification_uri_complete", "expires_in", and "interval"
    When "tv-client" polls POST "/oauth/token" with grant_type "urn:ietf:params:oauth:grant-type:device_code" before user approval
    Then the response status should be 400 with error "authorization_pending"
    When "alice@acme.test" submits the normalized user_code on "/device", signs in, and explicitly approves consent
    Then the device authorization should transition to approved
    When "tv-client" polls POST "/oauth/token" after the polling interval
    Then the response status should be 200 with an access token and ID token
    And polling the same device_code a second time should fail with "invalid_grant"

  @negative @edge-case @security
  Scenario: Enforce slow_down backoff, denial, expiry, cross-client ownership, and mandatory anti-phishing consent in Device Flow
    Given "tv-client" obtained device_code D1 with interval 5 seconds
    When another client "other-client" polls D1 immediately
    Then the response status should be 400 with error "invalid_grant"
    And "tv-client"'s polling timestamp should not be poisoned by "other-client"
    When "tv-client" polls D1 twice faster than the configured interval
    Then the second poll should fail with 400 "slow_down" and permanently increase the interval by 5 seconds
    Given "tv-client" obtained device_code D2 and "alice@acme.test" declines consent on "/device"
    When "tv-client" polls D2
    Then the response status should be 400 with error "access_denied"
    Given "tv-client" obtained device_code D3 whose TTL has elapsed
    When "tv-client" polls D3
    Then the response status should be 400 with error "expired_token"
    Given "alice@acme.test" previously consented to "tv-client" in a normal browser flow
    When "alice@acme.test" enters a new device code for "tv-client" on "/device"
    Then the consent page should still be shown explicitly and never skipped

  # ── CIBA (OpenID Connect CIBA Core 1.0) ─────────────────────────────────

  @happy-path
  Scenario: Complete CIBA poll flow initiated by a confidential client and approved via /auth/approvals
    Given CIBA is enabled globally and confidential client "ciba-poll" is configured for delivery mode "poll"
    When "ciba-poll" calls POST "/oauth/bc-authorize" with login_hint "alice@acme.test", scope "openid", and binding_message "Approve wire #42"
    Then the response status should be 200 with "auth_req_id", "expires_in", and "interval"
    When "ciba-poll" polls POST "/oauth/token" with grant_type "urn:openid:params:grant-type:ciba" before approval
    Then the response status should be 400 with error "authorization_pending"
    When "alice@acme.test" lists GET "/auth/approvals" and approves the request via POST "/auth/approvals/{approval_id}"
    Then the approval response status should be 200 or 204
    When "ciba-poll" polls POST "/oauth/token" after the interval
    Then the response status should be 200 with access token and ID token
    And polling the same auth_req_id a second time should fail with "invalid_grant"

  @happy-path @security
  Scenario: Deliver CIBA ping and push notifications with client_notification_token and roll back tokens on push failure
    Given CIBA is enabled globally
    And confidential client "ciba-ping" uses mode "ping" with a valid HTTPS notification endpoint
    And confidential client "ciba-push" uses mode "push" without sender-constraint requirements
    When "ciba-ping" initiates CIBA with a valid client_notification_token and "alice@acme.test" approves
    Then the server should POST {"auth_req_id": ...} to "ciba-ping" with "Authorization: Bearer <client_notification_token>"
    When "ciba-push" initiates CIBA with a valid client_notification_token and "alice@acme.test" approves
    Then the server should POST tokens with ID token containing "at_hash" and "urn:openid:params:jwt:claim:auth_req_id"
    And calling POST "/oauth/token" with a push-mode auth_req_id should fail with 400 "unauthorized_client"
    When "ciba-push"'s callback endpoint responds with HTTP 500
    Then the server should revoke the undelivered push tokens and schedule a backoff retry

  @negative @security @cross-tenant
  Scenario: Enforce CIBA bounds on hints, binding_message, FAPI/sender-constraint push ban, cross-org isolation, and rate limits
    Given CIBA is enabled globally
    When "ciba-poll" calls POST "/oauth/bc-authorize" with both "login_hint" and "id_token_hint"
    Then the response status should be 400 with error "invalid_request"
    When "ciba-poll" calls POST "/oauth/bc-authorize" with a "binding_message" of 101 characters or containing control characters
    Then the response status should be 400 with error "invalid_binding_message"
    When "ciba-poll" calls POST "/oauth/bc-authorize" with login_hint for a user belonging only to organization "Globex"
    Then the response status should be 400 with error "unknown_user_id"
    Given a client "dpop-ciba" with dpop_bound_access_tokens true or FAPI 2.0 active
    When "dpop-ciba" attempts to use CIBA delivery mode "push"
    Then the server should refuse push delivery with error "unauthorized_client"
    Given a CIMD client without an owning organization
    When the CIMD client calls POST "/oauth/bc-authorize"
    Then the response status should be 400 with error "unauthorized_client"
    When "ciba-poll" calls POST "/oauth/bc-authorize" with unsupported "login_hint_token"
    Then the response status should be 400 with error "unknown_user_id"
    When "ciba-poll" calls POST "/oauth/bc-authorize" with "requested_expiry" set to 0 or negative
    Then the response status should be 400 with error "invalid_request"
    When a ping or push client calls POST "/oauth/bc-authorize" omitting "client_notification_token"
    Then the response status should be 400 with error "invalid_request"
    When a client with a signed CIBA request replays the same "jti"
    Then the response status should be 400 with error "invalid_request"

  @happy-path @negative @security
  Scenario: Approve or deny CIBA requests on the hosted /approve/{approval_id} page with session, CSRF, and scope-digest enforcement
    Given CIBA is enabled globally and "ciba-poll" initiates a pending approval A1 for "alice@acme.test"
    When "alice@acme.test" opens GET "/approve/{approval_id}" and submits approval via POST "/approve/{approval_id}"
    Then the approval should succeed and allow "ciba-poll" to redeem the token
    When another user "bob@acme.test" opens GET "/approve/{approval_id}" or submits POST "/approve/{approval_id}" for Alice's approval
    Then the server should refuse Bob from approving Alice's request
    When "alice@acme.test" submits POST "/approve/{approval_id}" with a tampered CSRF token or mismatched scope digest
    Then the server should reject the submission with status 400
    When "alice@acme.test" denies approval A2 on POST "/approve/{approval_id}"
    Then polling A2 at POST "/oauth/token" should fail with 400 "access_denied"
    When approval A3 expires past its TTL without decision
    Then polling A3 at POST "/oauth/token" should fail with 400 "expired_token"
    When "ciba-poll" polls a pending approval faster than the configured interval
    Then the poll should fail with 400 "slow_down" and increase the interval

  # ── Token Exchange (RFC 8693) ───────────────────────────────────────────

  @happy-path
  Scenario: Downscope a holder's access token to a narrower scope and resource with TTL capped at subject expiry
    Given "web-app" holds an access token AT for "alice@acme.test" with scopes "read write" and resources ["https://api1.acme.test", "https://api2.acme.test"]
    When "web-app" calls POST "/oauth/token" with grant_type "urn:ietf:params:oauth:grant-type:token-exchange", subject_token AT, scope "read", and resource "https://api1.acme.test"
    Then the response status should be 200
    And "issued_token_type" should be "urn:ietf:params:oauth:token-type:access_token" with no refresh_token
    And the exchanged token should carry scope "read", aud "https://api1.acme.test", and exp <= AT.exp

  @happy-path @security
  Scenario: Perform two-step handoff and agent delegation building nested act chains within maxDelegationDepth
    Given "Acme" has registered agents "agent-1" and "agent-2" authorized to act for "alice@acme.test"
    And global tokenExchange maxDelegationDepth is 2
    When "web-app" exchanges "alice@acme.test"'s access token with requested_actor "<agent-1>"
    Then the server should issue a short-lived unbound handoff token with aud "https://id.acme.test/oauth/token" and claim "may_act.sub" equal to "<agent-1>"
    When "agent-2" attempts to exchange the handoff token meant for "agent-1"
    Then the response status should be 400 with error "invalid_request"
    When "agent-1" authenticates and exchanges the handoff token for resource "https://mcp.acme.test"
    Then the response status should be 200
    And the resulting access token should have sub equal to "alice@acme.test" and claim "act.sub" equal to "<agent-1>"
    When "agent-2" delegates further from "agent-1"'s delegated token
    Then the resulting access token should carry a depth-2 nested "act" chain ("agent-2" -> "agent-1")
    When a third agent attempts a depth-3 delegation beyond maxDelegationDepth
    Then the response status should be 400

  @negative @security
  Scenario: Enforce sender-constraint proof on subject_token, forbid impersonation by default, and reject widening
    Given "web-app" holds a DPoP-bound access token AT_DPOP for "alice@acme.test"
    When "web-app" attempts token exchange with subject_token AT_DPOP without a matching DPoP proof
    Then the response status should be 400 with error "invalid_request"
    When "web-app" attempts token exchange requesting a scope not present in AT_DPOP
    Then the response status should be 400 with error "invalid_scope"
    When "web-app" attempts token exchange requesting an unregistered or unwidened resource
    Then the response status should be 400 with error "invalid_target"
    Given "allowImpersonation" is false
    When an unrelated non-agent client "other-app" attempts to exchange "alice@acme.test"'s token
    Then the response status should be 400 with error "invalid_request"
    When a client submits a certificate-bound subject_token ("cnf.x5t#S256") without presenting the matching TLS client certificate
    Then the response status should be 400 with error "invalid_request"
    When a client submits "actor_token" without "actor_token_type", or requests unsupported "requested_token_type" ("urn:ietf:params:oauth:token-type:id-jag")
    Then the response status should be 400 with error "invalid_request"
    Given global setting "tokenExchange.acceptRefreshTokens" is false
    When a client attempts token exchange using a refresh_token as subject_token
    Then the response status should be 400 with error "invalid_request"
    When a client attempts token exchange using an id_token whose underlying grant has been revoked
    Then the response status should be 400 with error "invalid_request"
