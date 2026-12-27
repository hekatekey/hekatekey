@domain-auth
Feature: Authentication, Account Lifecycle, Passwords, Verification, and Organization Switching
  As a Hekatekey user and organization member
  I want reliable sign-up, sign-in, password management, email verification, and organization switching
  So that accounts remain protected against enumeration, CSRF, stale sessions, and weak or expired credentials

  Background:
    Given an initialized and unsealed Hekatekey server with a configured issuer and public URL

  # ── Auth options & Sign-up ──────────────────────────────────────────────

  @happy-path @bdd-live
  Scenario: Report open sign-up availability according to deployment policy
    Given the deployment signup policy is "open"
    When an unauthenticated client requests GET "/auth/options"
    Then the response status should be 200
    And the JSON field "signupOpen" should be true

  @edge-case @bdd-live
  Scenario: Close sign-up automatically after the first account when policy is first-account-only
    Given the deployment signup policy is "first-account-only"
    And no user accounts exist yet
    When an unauthenticated client requests GET "/auth/options"
    Then the JSON field "signupOpen" should be true
    When a user signs up with email "founder@acme.test", a valid password, and organization "Acme"
    Then the response status should be 201
    And the response should set the "hekatekey_session" cookie with HttpOnly and SameSite=Lax
    When an unauthenticated client requests GET "/auth/options"
    Then the JSON field "signupOpen" should be false
    When another user attempts to sign up with email "second@acme.test", a valid password, and organization "Beta"
    Then the response status should be 403

  @edge-case @security
  Scenario: Allow only one account to succeed under concurrent first-account-only sign-ups
    Given the deployment signup policy is "first-account-only"
    And no user accounts exist yet
    When two users submit concurrent POST "/auth/signup" requests with distinct emails
    Then exactly one sign-up request should succeed with status 201
    And the other sign-up request should fail with status 403

  @negative @bdd-live
  Scenario: Reject sign-up when deployment policy is invite-only
    Given the deployment signup policy is "invite-only"
    When a user attempts to sign up with email "outsider@acme.test", a valid password, and organization "Outsider Org"
    Then the response status should be 403

  @negative @edge-case @bdd-live
  Scenario Outline: Reject sign-up with malformed email, invalid names, or duplicate email
    Given the deployment signup policy is "open"
    And an existing account with email "taken@acme.test"
    When a user attempts to sign up with email "<email>", password "<password>", displayName "<displayName>", and organization "<orgName>"
    Then the response status should be 400

    Examples:
      | email              | password            | displayName | orgName         |
      | not-an-email       | ValidPass#2026!     | Alice       | Valid Org       |
      | user@localhost     | ValidPass#2026!     | Alice       | Valid Org       |
      | taken@acme.test    | ValidPass#2026!     | Alice       | Another Org     |
      | TAKEN@ACME.TEST    | ValidPass#2026!     | Alice       | Another Org     |
      | valid@acme.test    | ValidPass#2026!     | Alice       |                 |
      | valid@acme.test    | short               | Alice       | Valid Org       |
      | valid@acme.test    | password            | Alice       | Valid Org       |

  @edge-case
  Scenario: Enforce organization and display name length bounds on sign-up
    Given the deployment signup policy is "open"
    When a user attempts to sign up with an organization name of 121 characters
    Then the response status should be 400
    When a user attempts to sign up with a display name of 121 characters
    Then the response status should be 400

  # ── Sign-in, Sign-out & CurrentUser boundaries ──────────────────────────

  @happy-path @bdd-live
  Scenario: Sign in with valid credentials, read current profile, and sign out
    Given an active user "alice@acme.test" in organization "Acme" with password "CorrectHorse#99!"
    When "alice@acme.test" signs in via POST "/auth/login"
    Then the response status should be 200
    And the response should set the "hekatekey_session" cookie with HttpOnly and SameSite=Lax
    And the JSON body should include organization "Acme"
    When "alice@acme.test" requests GET "/auth/me" with the session cookie
    Then the response status should be 200
    And the JSON field "user.email" should be "alice@acme.test"
    When "alice@acme.test" submits same-origin POST "/auth/logout"
    Then the response status should be 204
    And the response should clear the "hekatekey_session" cookie
    When "alice@acme.test" requests GET "/auth/me" with the revoked session cookie
    Then the response status should be 401
    And the response should include header "WWW-Authenticate" starting with "Bearer realm=\"hekatekey\""

  @happy-path
  Scenario: Sign in directly into a specific organization when belonging to multiple organizations
    Given an active user "multi@acme.test" belonging to organizations "Acme" and "Globex"
    When "multi@acme.test" signs in via POST "/auth/login" specifying organization "Globex"
    Then the response status should be 200
    And the active organization in the response should be "Globex"

  @security @negative
  Scenario: Return identical 401 error for unknown email, wrong password, and locked account
    Given an active user "alice@acme.test" in organization "Acme" with password "CorrectHorse#99!"
    And a locked user "locked@acme.test" in organization "Acme"
    When an unauthenticated client attempts POST "/auth/login" for "unknown@acme.test" with "AnyPass#2026!"
    And an unauthenticated client attempts POST "/auth/login" for "alice@acme.test" with "WrongPass#2026!"
    And an unauthenticated client attempts POST "/auth/login" for "locked@acme.test" with their valid password
    Then all three responses should have status 401
    And all three responses should return the identical error message "wrong email or password"

  @negative @security
  Scenario: Refuse sign-in for disabled accounts, suspended organizations, and future tokens-not-before
    Given a disabled account "disabled@acme.test" with valid password
    And an active user "suspended-org@beta.test" whose sole organization "Beta" is suspended
    And an active user "not-before@gamma.test" whose organization "Gamma" has tokens not-before set in the future
    When "disabled@acme.test" attempts to sign in via POST "/auth/login"
    Then the response status should be 403
    When "suspended-org@beta.test" attempts to sign in via POST "/auth/login"
    Then the response status should be 403
    When "not-before@gamma.test" attempts to sign in via POST "/auth/login"
    Then the response status should be 403

  @security @negative @bdd-live
  Scenario: Reject cookie-authenticated state-changing requests from cross-site origins
    Given a signed-in user "alice@acme.test" with a session cookie
    When a request is sent to POST "/auth/logout" with the session cookie and header "Sec-Fetch-Site: cross-site"
    Then the response status should be 403
    When a request is sent to POST "/auth/password" with the session cookie and mismatched "Origin" and "Host" headers
    Then the response status should be 403

  @security @negative
  Scenario: Reject API keys, AI agents, and third-party delegated OAuth tokens on CurrentUser endpoints
    Given an organization "Acme" with an API key, an AI agent token, and a third-party OAuth access token for "alice@acme.test"
    When GET "/auth/me" is called with the API key
    Then the response status should be 403
    When GET "/auth/me" is called with the AI agent token
    Then the response status should be 403
    When GET "/auth/me" is called with the third-party OAuth access token
    Then the response status should be 403

  # ── Organization Switching ──────────────────────────────────────────────

  @happy-path
  Scenario: Switch active organization and revoke the previous session
    Given a signed-in user "alice@acme.test" in organization "Acme" who is also an active member of "Globex"
    When "alice@acme.test" calls POST "/auth/switch-organization" targeting "Globex"
    Then the response status should be 200
    And the active organization in the response should be "Globex"
    And the response should issue a new "hekatekey_session" cookie
    And the previous session cookie for "Acme" should be revoked and return 401 on GET "/auth/me"

  @negative @cross-tenant
  Scenario: Refuse switching to a non-member, suspended, or federated-restricted organization
    Given a signed-in user "alice@acme.test" in organization "Acme"
    And an organization "Unrelated" where "alice@acme.test" is not a member
    And an organization "SuspendedOrg" where "alice@acme.test" is suspended
    When "alice@acme.test" calls POST "/auth/switch-organization" targeting "Unrelated"
    Then the response status should be 403
    When "alice@acme.test" calls POST "/auth/switch-organization" targeting "SuspendedOrg"
    Then the response status should be 403

  @security @negative
  Scenario: Require sign_in_again when switching to an organization with a shorter session max lifetime
    Given a user "alice@acme.test" belonging to "Acme" and "StrictOrg"
    And "StrictOrg" configures a maximum session lifetime shorter than the age of Alice's sign-in
    When "alice@acme.test" calls POST "/auth/switch-organization" targeting "StrictOrg"
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"

  @security @negative
  Scenario: Refuse organization switching from a federated sign-in session
    Given a user "fed@acme.test" signed in via a federated identity provider in "Acme"
    And "fed@acme.test" also belongs to organization "Globex"
    When "fed@acme.test" calls POST "/auth/switch-organization" targeting "Globex"
    Then the response status should be 403

  # ── Password Policy, Change, Expiration & Reset ─────────────────────────

  @happy-path @security
  Scenario: Change password and revoke all other sessions and refresh families while preserving the current session
    Given a user "alice@acme.test" with two active sessions S1 and S2 and an active refresh token family
    When "alice@acme.test" calls POST "/auth/password" from session S1 with her current password and a compliant new password
    Then the response status should be 204
    And session S1 should remain active on GET "/auth/me"
    And session S2 should be revoked and return 401 on GET "/auth/me"
    And refreshing the previous refresh token family should fail with "invalid_grant"

  @negative @edge-case
  Scenario: Enforce NIST global password policy, common password blocklist, and per-organization password rules
    Given an organization "StrictCorp" with password policy "length(12) and digits(1) and upperCase(1) and specialChars(1) and notEmail and passwordHistory(2)"
    And a signed-in user "alice@strictcorp.test" in "StrictCorp" without MFA enabled
    And the global password policy sets minLengthWithoutMfa to 15
    When "alice@strictcorp.test" attempts to change password to the same current password
    Then the response status should be 400
    When "alice@strictcorp.test" attempts to change password to "Short#12345!"
    Then the response status should be 400
    When "alice@strictcorp.test" attempts to change password to "alice@strictcorp.test#1A"
    Then the response status should be 400
    When "alice@strictcorp.test" changes password to a valid 16-character password and then attempts to revert to the previous password
    Then the revert attempt should fail with status 400 due to password history

  @security @edge-case
  Scenario: Check passwords against HIBP k-anonymity API when enabled, ignore padded lines, and fail open on upstream outage
    Given global password policy enables "hibpCheckEnabled": true
    When a user submits a password whose SHA-1 hash suffix appears with count > 0 in the HIBP k-anonymity range response
    Then the server should reject the password with status 400
    When the HIBP response includes a ":0" padded line matching the suffix
    Then the server should ignore the padded entry and accept the password
    When the HIBP upstream endpoint times out or returns 503
    Then the server should fail open with a warning and accept an otherwise policy-compliant password

  @happy-path @negative
  Scenario: Enforce realm sign-in name rules (username vs email, loginWithEmailAllowed, and email-less accounts)
    Given realm "acme" sets "loginWithEmailAllowed": false and contains user "jdoe" with email "jdoe@acme.test"
    When "jdoe" signs in on the realm hosted login page using username "jdoe"
    Then authentication should succeed
    When "jdoe" attempts to sign in on the realm hosted login page using email "jdoe@acme.test"
    Then authentication should be rejected because email login is disabled for the realm
    Given an email-less account "localonly" belonging to "acme"
    When "localonly" attempts global POST "/auth/login" without a realm context
    Then sign-in should be rejected while signing in through realm "acme" succeeds

  @negative @security
  Scenario: Enforce password history and rules across all organizations a multi-org user belongs to
    Given a user "shared@acme.test" belonging to "RelaxedOrg" and "StrictOrg"
    And "StrictOrg" requires at least 1 uppercase letter and 1 special character
    When "shared@acme.test" is signed in to "RelaxedOrg" and attempts to change password to "alllowercase123456"
    Then the response status should be 400

  @happy-path @security
  Scenario: Complete password reset flow, verify email, revoke all sessions, and prevent token reuse
    Given an active user "alice@acme.test" with unverified email and an active session S1
    When an unauthenticated client calls POST "/auth/password/forgot" for "alice@acme.test"
    Then the response status should be 202
    And an email containing a reset link with a fragment token should be delivered to "alice@acme.test"
    When the reset token is submitted to POST "/auth/password/reset" with a compliant new password
    Then the response status should be 204
    And session S1 should be revoked
    And "alice@acme.test" should be marked as email verified
    And signing in with the new password should succeed with status 200
    When the same reset token is submitted again to POST "/auth/password/reset"
    Then the response status should be 400

  @security @edge-case
  Scenario: Prevent account enumeration and supersede previous pending reset tokens
    Given an active user "alice@acme.test"
    When an unauthenticated client calls POST "/auth/password/forgot" for "nobody@acme.test"
    Then the response status should be 202
    And the response body should match the response returned for an existing account
    When two password reset links T1 and T2 are requested in sequence for "alice@acme.test"
    Then submitting T1 to POST "/auth/password/reset" should fail with status 400
    And submitting T2 to POST "/auth/password/reset" with a valid password should succeed with status 204

  @negative @security
  Scenario: Enforce per-account reset request cap and per-token attempt cap, and never create a password on an IdP-only account
    Given an active user "alice@acme.test" and an IdP-only user "sso@acme.test" with no local password
    When POST "/auth/password/forgot" is called for "sso@acme.test"
    Then the response status should be 202
    And no password reset email should be sent to "sso@acme.test"
    When POST "/auth/password/forgot" is called 4 times within an hour for "alice@acme.test"
    Then at most 3 password reset emails should be issued within the window
    When a password reset token for "alice@acme.test" is submitted with invalid passwords exceeding the per-link try cap
    Then subsequent attempts should fail with status 429

  # ── Email Verification & Password Expiration ────────────────────────────

  @happy-path @edge-case
  Scenario: Complete email verification via required-action code and reject invalid or expired codes
    Given an organization "Acme" where the "VERIFY_EMAIL" required action is demanded for "unverified@acme.test"
    When "unverified@acme.test" attempts direct POST "/auth/login"
    Then the response status should be 403
    And the error message should indicate "account_action_required"
    When "unverified@acme.test" signs in through the browser OAuth authorization flow
    Then the user should be directed to "/login/action" to verify their email
    And an 8-character verification code should be emailed to "unverified@acme.test"
    When "unverified@acme.test" submits an incorrect verification code
    Then the action page should reject the code without completing verification
    When "unverified@acme.test" submits the valid emailed verification code
    Then "unverified@acme.test" should be marked email verified and continue the authorization flow

  @security @negative
  Scenario: Enforce password expiration on direct login and force non-cancellable password update in browser flows
    Given an organization "Acme" with password rule "forceExpiredPasswordChange(30)"
    And a user "expired@acme.test" whose password was last set 45 days ago
    When "expired@acme.test" attempts to sign in via POST "/auth/login"
    Then the response status should be 403
    When "expired@acme.test" signs in through the browser OAuth authorization flow
    Then the user should be directed to "/login/action" with required action "UPDATE_PASSWORD"
    And cancelling the required action should not be permitted
    When "expired@acme.test" submits a compliant new password
    Then the password should be updated and the authorization flow should complete

  # ── Native OIDC Profile Management ──────────────────────────────────────

  @happy-path @negative @rbac
  Scenario: Read and update own OIDC profile via /auth/profile and allow platform operators to update profiles via /admin/users/{user_id}/profile
    Given a signed-in user "alice@acme.test" and a platform operator "op@platform.test"
    When "alice@acme.test" calls GET "/auth/profile" and PUT "/auth/profile" updating givenName, familyName, locale, and zoneinfo
    Then both calls should return status 200 and persist the updated OIDC claims
    When "alice@acme.test" attempts PUT "/auth/profile" with an invalid URL in "picture" or oversized profile fields
    Then the response status should be 400
    When "op@platform.test" calls PUT "/admin/users/{alice_id}/profile" updating Alice's profile
    Then the response status should be 200
    When a regular organization Owner (non-operator) attempts PUT "/admin/users/{alice_id}/profile"
    Then the response status should be 403
    When an unauthenticated client calls GET "/auth/profile"
    Then the response status should be 401

