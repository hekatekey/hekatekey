@domain-mfa
Feature: Multi-Factor Authentication (TOTP, Backup Codes, and Organization Preservation)
  As a Hekatekey user
  I want TOTP second-factor authentication with single-use backup codes and durable cross-organization state
  So that my account resists credential theft and never loses second-factor protection unexpectedly

  Background:
    Given an initialized and unsealed Hekatekey server
    And a signed-in user "alice@acme.test" in organization "Acme" with password "CorrectHorse#99!"

  # ── Enrollment & Confirmation ───────────────────────────────────────────

  @happy-path
  Scenario: Enroll TOTP with password step-up, confirm with a valid 6-digit code, and receive 10 backup codes
    When "alice@acme.test" calls POST "/auth/mfa/enroll" with her current password
    Then the response status should be 200
    And the response should contain a base32 "secret" and an "otpauthUrl" containing the configured TOTP issuer
    When "alice@acme.test" calls GET "/auth/mfa" before confirming
    Then the JSON field "enabled" should be false
    And the JSON field "backupCodesRemaining" should be 0
    When "alice@acme.test" calls POST "/auth/mfa/confirm" with the current valid 6-digit TOTP code
    Then the response status should be 200
    And the response should return 10 backup codes formatted as "XXXXX-XXXXX"
    When "alice@acme.test" calls GET "/auth/mfa"
    Then the JSON field "enabled" should be true
    And the JSON field "backupCodesRemaining" should be 10

  @negative @edge-case
  Scenario: Reject TOTP enrollment without valid password step-up, while already enabled, or while server is sealed
    When "alice@acme.test" calls POST "/auth/mfa/enroll" with an empty password
    Then the response status should be 400
    When "alice@acme.test" calls POST "/auth/mfa/enroll" with a wrong password
    Then the response status should be 401
    Given "alice@acme.test" has confirmed TOTP MFA enabled
    When "alice@acme.test" calls POST "/auth/mfa/enroll" with her current password
    Then the response status should be 400
    Given the server is sealed
    When another user attempts POST "/auth/mfa/enroll" with their password
    Then the response status should be 503

  @edge-case @negative
  Scenario: Replace pending TOTP enrollment on re-enroll and reject backup-shaped code during confirmation
    When "alice@acme.test" calls POST "/auth/mfa/enroll" twice with her password
    Then the second secret should replace the pending first secret
    When "alice@acme.test" calls POST "/auth/mfa/confirm" with a backup-code shaped string "ABCDE-12345"
    Then the response status should be 400
    When "alice@acme.test" calls POST "/auth/mfa/confirm" with a valid 6-digit code from the replaced first secret
    Then the response status should be 400

  # ── Verification, Replay Prevention & Backup Codes ──────────────────────

  @happy-path @security
  Scenario: Complete two-step login with TOTP and prevent replaying the same TOTP step
    Given "alice@acme.test" has confirmed TOTP MFA enabled
    When "alice@acme.test" signs in via POST "/auth/login" with her valid password
    Then the response status should be 202
    And the JSON field "mfaRequired" should be true
    And the response should contain a "challengeToken" and methods ["totp", "backup_code"]
    When "alice@acme.test" submits the confirming TOTP step code to POST "/auth/mfa/verify"
    Then the response status should be 401 because the confirming TOTP step cannot be replayed
    When "alice@acme.test" submits a fresh valid TOTP code for the next time step to POST "/auth/mfa/verify"
    Then the response status should be 200
    And the response should set the "hekatekey_session" cookie
    When "alice@acme.test" starts a new login challenge and submits that exact same TOTP step code again
    Then the response status should be 401

  @happy-path @security
  Scenario: Complete login using a single-use backup code and reject its reuse
    Given "alice@acme.test" has confirmed TOTP MFA enabled with 10 backup codes
    When "alice@acme.test" initiates login and calls POST "/auth/mfa/verify" with backup code 1
    Then the response status should be 200
    When "alice@acme.test" calls GET "/auth/mfa"
    Then the JSON field "backupCodesRemaining" should be 9
    When "alice@acme.test" initiates another login and submits backup code 1 again
    Then the response status should be 401

  @negative @security @edge-case
  Scenario: Burn MFA challenge after 5 wrong attempts, on expiry, or when account is locked
    Given "alice@acme.test" has confirmed TOTP MFA enabled
    When "alice@acme.test" obtains an MFA challenge token via POST "/auth/login"
    And submits 5 wrong 6-digit codes to POST "/auth/mfa/verify"
    Then all 5 attempts should return 401
    When "alice@acme.test" submits a valid TOTP code on that same burned challenge token
    Then the response status should be 401
    Given "alice@acme.test" obtains a new MFA challenge token and its TTL expires
    When "alice@acme.test" submits a valid TOTP code to POST "/auth/mfa/verify"
    Then the response status should be 401

  @security @negative
  Scenario: Re-check disabled account, suspended organization, and expired password at MFA verification time
    Given "alice@acme.test" has confirmed TOTP MFA enabled
    When "alice@acme.test" obtains an MFA challenge token via POST "/auth/login"
    And a platform operator disables "alice@acme.test"'s account before verification
    And "alice@acme.test" submits a valid TOTP code to POST "/auth/mfa/verify"
    Then the response status should be 403
    And the challenge token should be burned

  # ── Regenerate Backup Codes & Disable MFA ───────────────────────────────

  @happy-path @security
  Scenario: Regenerate backup codes and disable MFA using either password or current code step-up
    Given "alice@acme.test" has confirmed TOTP MFA enabled with backup codes B1
    When "alice@acme.test" calls POST "/auth/mfa/backup-codes" with a valid TOTP code
    Then the response status should be 200
    And 10 fresh backup codes B2 should be returned while all codes from B1 become invalid
    When "alice@acme.test" calls POST "/auth/mfa/disable" with her current password
    Then the response status should be 204
    When "alice@acme.test" calls GET "/auth/mfa"
    Then the JSON field "enabled" should be false
    And the JSON field "backupCodesRemaining" should be 0
    When "alice@acme.test" calls POST "/auth/mfa/disable" a second time with her password
    Then the response status should be 204

  @negative
  Scenario: Refuse regenerating backup codes when MFA is disabled or without step-up credential
    When "alice@acme.test" calls POST "/auth/mfa/backup-codes" with her password while MFA is off
    Then the response status should be 400
    Given "alice@acme.test" has confirmed TOTP MFA enabled
    When "alice@acme.test" calls POST "/auth/mfa/disable" with neither password nor code
    Then the response status should be 400

  # ── TOTP Preservation When Deleting Organizations ───────────────────────

  @security @cross-tenant
  Scenario: Preserve account-level TOTP and backup codes when deleting the organization where MFA was enrolled
    Given "alice@acme.test" belongs to organizations "Acme" and "Globex"
    And "alice@acme.test" enrolls and confirms TOTP MFA while signed in to "Acme"
    When organization "Acme" is deleted
    Then "alice@acme.test"'s TOTP secret and remaining backup codes should remain active
    When "alice@acme.test" signs in targeting "Globex" via POST "/auth/login"
    Then the response status should be 202 with "mfaRequired" true
    And completing POST "/auth/mfa/verify" with her existing TOTP authenticator should succeed with status 200

  @edge-case
  Scenario: Cascade-delete TOTP data when deleting the sole organization of an email-less organization-scoped account
    Given an email-less account belonging solely to organization "TempOrg" with TOTP MFA enabled
    When organization "TempOrg" is deleted
    Then the email-less account and its TOTP enrollment and backup codes should be removed

  # ── Organization MFA Enforcement & OIDC Step-Up ─────────────────────────

  @security @happy-path
  Scenario: Enforce TOTP enrollment via organization CONFIGURE_TOTP required action and OIDC two-factor step-up
    Given organization "Acme" enables "CONFIGURE_TOTP" as a default required action
    When a newly invited user without TOTP signs in through the browser OAuth authorization flow
    Then the user should be directed to "/login/action" to enroll and confirm TOTP before completing sign-in
    Given a user "mfa@acme.test" with TOTP enabled holds a single-factor session
    When a client requests "/oauth/authorize" with two-factor "acr_values"
    Then the server should prompt "mfa@acme.test" to complete MFA before issuing an authorization code
