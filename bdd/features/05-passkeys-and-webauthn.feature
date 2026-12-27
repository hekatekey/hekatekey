@domain-mfa @domain-webauthn
Feature: Passkeys and WebAuthn (FIDO2)
  As a Hekatekey user
  I want to register, list, authenticate with, and delete FIDO2 passkeys safely
  So that passwordless authentication is resistant to phishing, account enumeration, replay, and cloned authenticators

  Background:
    Given an initialized and unsealed Hekatekey server with WebAuthn RP ID "id.acme.test" and allowed origin "https://id.acme.test"
    And a freshly signed-in user "alice@acme.test" in organization "Acme"

  # ── Registration ────────────────────────────────────────────────────────

  @happy-path
  Scenario Outline: Register and list passkeys across supported COSE algorithms
    When "alice@acme.test" calls POST "/auth/passkeys/register/start"
    Then the response status should be 200
    And the options should set residentKey to "required", attestation to "none", and user.id to Alice's account ID
    When "alice@acme.test" completes POST "/auth/passkeys/register/finish" with a valid "<algorithm>" attestation labeled "Work Key" and transports ["internal", "hybrid"]
    Then the response status should be 201
    And the returned passkey label should be "Work Key"
    When "alice@acme.test" calls GET "/auth/passkeys"
    Then the passkey list should contain 1 passkey labeled "Work Key"

    Examples:
      | algorithm |
      | ES256     |
      | EdDSA     |
      | RS256     |

  @edge-case
  Scenario: Populate excludeCredentials on subsequent registration starts and normalize labels and transports
    Given "alice@acme.test" has registered a passkey P1
    When "alice@acme.test" calls POST "/auth/passkeys/register/start" with requireResidentKey false
    Then the options should include P1 in "excludeCredentials"
    And the options should set residentKey to "preferred"
    When "alice@acme.test" completes registration with an empty label and transports ["internal", "unknown-transport"]
    Then the stored passkey label should default to "Passkey"
    And the stored transports should contain only ["internal"]

  @negative @security
  Scenario: Reject passkey registration with stale sign-in, federated session, wrong origin, wrong RP ID, missing UP, duplicate credential, or oversized label
    Given "alice@acme.test" has a session whose auth_time is older than 300 seconds
    When "alice@acme.test" calls POST "/auth/passkeys/register/start"
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"
    Given a user signed in via a federated session
    When the federated user calls POST "/auth/passkeys/register/start"
    Then the response status should be 403
    Given a fresh registration challenge for "alice@acme.test"
    When "alice@acme.test" finishes registration with origin "https://evil.test"
    Then the response status should be 400
    When "alice@acme.test" finishes registration with crossOrigin true
    Then the response status should be 400
    When "alice@acme.test" finishes registration with a mismatched rpIdHash
    Then the response status should be 400
    When "alice@acme.test" finishes registration with User Presence bit cleared
    Then the response status should be 400
    When "alice@acme.test" finishes registration with a label of 121 characters
    Then the response status should be 400
    Given "alice@acme.test" has registered credential ID "cred-dup"
    When "alice@acme.test" attempts to register credential ID "cred-dup" again
    Then the response status should be 400

  # ── Discoverable Login & MFA Interaction ────────────────────────────────

  @happy-path @security
  Scenario: Perform discoverable usernameless passkey login with allowCredentials omitted by default
    Given "alice@acme.test" has registered a resident ES256 passkey with initial signCount 1
    When an unauthenticated client calls POST "/auth/passkeys/login/start"
    Then the response status should be 200
    And the response options should omit or leave empty "allowCredentials"
    When the client calls POST "/auth/passkeys/login/finish" with a valid assertion carrying UV=true and signCount 2
    Then the response status should be 200
    And the response should set the "hekatekey_session" cookie
    And the stored credential signCount should advance to 2

  @happy-path @edge-case
  Scenario: Complete passkey login without sending challengeId by matching challenge from clientDataJSON
    Given "alice@acme.test" has registered a passkey
    When an unauthenticated client starts passkey login and submits POST "/auth/passkeys/login/finish" omitting "challengeId"
    Then the response status should be 200

  @security @edge-case
  Scenario: Require TOTP second factor when passkey assertion has UV=false and bypass TOTP when UV=true
    Given "alice@acme.test" has both TOTP MFA enabled and a registered passkey
    When "alice@acme.test" authenticates with her passkey assertion carrying UV=false
    Then the response status should be 202
    And the JSON field "mfaRequired" should be true
    When "alice@acme.test" authenticates with her passkey assertion carrying UV=true
    Then the response status should be 200
    And the resulting session should satisfy two-factor authentication

  # ── Clone Detection, Replay & Security Bounds ───────────────────────────

  @security @negative
  Scenario: Detect authenticator cloning via signCount rollback while permitting 0-to-0 synced passkeys
    Given "alice@acme.test" has a synced passkey with signCount 0 and a hardware passkey with signCount 5
    When "alice@acme.test" signs in twice with the synced passkey reporting signCount 0 each time
    Then both sign-ins should succeed with status 200
    When "alice@acme.test" signs in with the hardware passkey reporting signCount 5 (non-advancing)
    Then the response status should be 401
    And a "passkey_clone_detected" audit event should be recorded
    When an attacker submits a forged bad signature with signCount 1 against the hardware passkey
    Then the response status should be 401
    And no "passkey_clone_detected" audit event should be recorded because signature verification runs before signCount checks

  @security @negative
  Scenario: Reject replayed, expired, wrong-kind, wrong-userHandle, and UV-missing assertions
    Given "alice@acme.test" has registered a passkey
    When "alice@acme.test" completes a passkey login using challenge C1
    And replays challenge C1 in a second POST "/auth/passkeys/login/finish" request
    Then the replay should fail with status 401
    When a registration challenge is submitted to POST "/auth/passkeys/login/finish"
    Then the response status should be 401
    When an assertion presents a userHandle belonging to another account
    Then the response status should be 401
    Given global WebAuthn setting "requireUserVerification" is true
    When an assertion with UV=false is submitted to POST "/auth/passkeys/login/finish"
    Then the response status should be 401

  # ── Deletion & Cross-User Isolation ─────────────────────────────────────

  @happy-path @security @cross-tenant
  Scenario: Delete own passkey with recent direct sign-in and isolate passkeys across users
    Given "alice@acme.test" has registered passkey P1 and "bob@acme.test" has registered passkey P2
    When "bob@acme.test" attempts to call DELETE "/auth/passkeys/{P1_id}"
    Then the response status should be 404
    Given "alice@acme.test" has a session whose auth_time is older than 300 seconds
    When "alice@acme.test" calls DELETE "/auth/passkeys/{P1_id}"
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"
    When "alice@acme.test" signs in freshly and calls DELETE "/auth/passkeys/{P1_id}"
    Then the response status should be 204
    And in-progress sign-ins for "alice@acme.test" should be invalidated
    And GET "/auth/passkeys" for "alice@acme.test" should no longer list P1
