@domain-auth @domain-security
Feature: Rate Limiting, Brute-Force Lockout, Trusted Proxies, and Sign-In Evidence
  As a Hekatekey operator
  I want deterministic rate limits, account lockouts, trusted-proxy IP extraction, and sign-in evidence checks
  So that brute-force attacks and stale or compromised sessions are reliably blocked

  Background:
    Given an initialized and unsealed Hekatekey server

  # ── Per-IP Rate Limiting & Trusted Proxies ──────────────────────────────

  @security @negative
  Scenario: Enforce per-IP rate limiting on authentication endpoints with standard rate-limit headers
    Given global auth rate limit is configured to 3 requests per 60 seconds
    When a client at IP "198.51.100.10" submits 4 POST "/auth/login" requests within the window
    Then the first 3 requests should be processed normally
    And the 4th request should fail with status 429
    And the 429 response should include headers "Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining", and "X-RateLimit-Reset"

  @security @edge-case
  Scenario: Ignore spoofed X-Forwarded-For headers from untrusted peers and resolve right-to-left for trusted proxies
    Given global auth rate limit is configured to 2 requests per 60 seconds
    And "trustedProxies" is empty
    When an untrusted peer at "198.51.100.20" sends 3 POST "/auth/login" requests with varying "X-Forwarded-For" headers
    Then the 3rd request should fail with status 429 because all requests are bucketed by the TCP peer IP
    Given "trustedProxies" includes "10.0.0.0/8"
    When a trusted proxy at "10.0.0.5" sends requests with "X-Forwarded-For: 203.0.113.1, 10.0.0.9"
    Then rate limiting and audit events should attribute the client IP to "203.0.113.1"

  @edge-case
  Scenario: Bucket IPv6 clients by /64 subnet for rate limiting
    Given global auth rate limit is configured to 2 requests per 60 seconds
    When requests arrive from "2001:db8:abcd:0012::1" and "2001:db8:abcd:0012::2" and "2001:db8:abcd:0012::3"
    Then the 3rd request should fail with status 429 because all three share the same /64 prefix

  @security @negative
  Scenario: Fail closed with 503 when the rate-limit storage backend is unavailable
    Given the rate-limit store returns an internal error
    When a client submits POST "/auth/login"
    Then the response status should be 503
    And the response should include header "Retry-After"

  # ── Global Lockout & Per-Organization Brute Force ───────────────────────

  @security @negative
  Scenario: Lock account after consecutive failed passwords without sliding the lock window
    Given global lockout policy is 3 failures within 1800 seconds locking for 900 seconds
    And an active user "alice@acme.test" with password "CorrectHorse#99!"
    When "alice@acme.test" submits 3 wrong passwords via POST "/auth/login"
    Then the account should be locked for 900 seconds
    When "alice@acme.test" submits her correct password while locked
    Then the response status should be 401 with error "wrong email or password"
    And the lock expiry timestamp should not extend on attempts made while already locked
    When the 900-second lock period elapses
    And "alice@acme.test" submits her correct password
    Then the response status should be 200

  @security @cross-tenant
  Scenario: Isolate per-organization brute-force lockouts between organizations
    Given a user "shared@multi.test" belonging to organizations "OrgA" and "OrgB"
    And "OrgA" configures per-organization brute-force protection with failureFactor 2 and waitIncrementSeconds 300
    When "shared@multi.test" fails authentication 2 times targeting "OrgA"
    Then signing in to "OrgA" should be rejected due to lockout
    And signing in to "OrgB" with the correct password should still succeed with status 200

  @security @edge-case
  Scenario: Apply permanent lockout when permanentLockout or maxSecondaryAuthFailures is exceeded
    Given organization "Acme" configures brute-force protection with permanentLockout true and failureFactor 2
    And an active user "alice@acme.test" in "Acme"
    When "alice@acme.test" fails authentication 2 times targeting "Acme"
    Then the account should remain locked indefinitely until an administrator clears brute-force status
    When an administrator clears brute-force status for "alice@acme.test"
    And "alice@acme.test" signs in with the correct password
    Then the response status should be 200

  @edge-case @security
  Scenario: Preserve second-factor failure counts when password login succeeds and clear everything on MFA success
    Given an active user "mfa@acme.test" with TOTP MFA enabled
    And "mfa@acme.test" has recorded failed second-factor attempts
    When "mfa@acme.test" passes the password factor on POST "/auth/login"
    Then the second-factor failure counter should remain intact
    When "mfa@acme.test" completes POST "/auth/mfa/verify" with a valid TOTP code
    Then both password and second-factor failure counters should be cleared

  # ── Sign-In Evidence & sign_in_again ────────────────────────────────────

  @security @negative
  Scenario: Invalidate sign-in evidence after revoking other sessions, disabling MFA, or deleting a passkey
    Given a signed-in user "alice@acme.test" in "Acme" who also belongs to "Globex"
    When "alice@acme.test" calls POST "/auth/sessions/revoke-others"
    And then calls POST "/auth/switch-organization" targeting "Globex"
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"
    When "alice@acme.test" signs in again and calls POST "/auth/switch-organization" targeting "Globex"
    Then the response status should be 200

  @security @negative
  Scenario: Require sign_in_again when creating an organization from a session whose sign-in exceeded global max lifetime
    Given a user "alice@acme.test" whose sign-in age exceeds the global session maximum lifetime
    When "alice@acme.test" calls POST "/organizations" with name "LateOrg"
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"

  @security @negative @edge-case
  Scenario: Invalidate unfinished in-flight sign-ins when password changes, MFA is disabled, passkey is deleted, or account/org is revoked mid-flow
    Given "alice@acme.test" starts a login or OAuth interaction (password verified, pending MFA or consent or org selection)
    When before Alice completes the interaction, her password is changed, her TOTP is disabled, her passkey is deleted, or an administrator signs her out
    And "alice@acme.test" attempts to finish the in-flight MFA challenge or OAuth interaction
    Then the server must refuse to mint a session or authorization code and force a fresh sign-in
