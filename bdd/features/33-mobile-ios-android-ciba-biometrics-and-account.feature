@domain-mobile @domain-security
Feature: Mobile Apps (iOS/iPadOS & Android) — OAuth PKCE, CIBA + RAR Approvals, Biometric Lock, Deep-Links, and Self-Service Security
  As a Hekatekey iOS or Android mobile user
  I want secure system-browser OAuth login, fail-closed biometric approval gates, phishing-safe deep-links, screen/clipboard privacy, and self-service account controls
  So that human-in-the-loop AI agent approvals and account security cannot be bypassed or leaked on mobile devices

  # ── Mobile OAuth 2.1 PKCE, Forged Intents & Concurrent Refresh ──────────

  @happy-path @security
  Scenario: Complete mobile OAuth 2.1 PKCE login via custom scheme, revoke sessions, force logout a user, and revoke refresh token via RFC 7009
    Given a running Hekatekey loopback server with OIDC discovery enabled
    When a mobile client validates redirect URI "hekatekey://oauth/callback" and completes OAuth 2.1 PKCE login via ASWebAuthenticationSession or Chrome Custom Tabs (SHARE_STATE_OFF, never WebView)
    Then the mobile session should hold valid access and refresh tokens in Keychain or EncryptedSharedPreferences
    When the mobile user revokes all other self-service sessions, creates user "logout-target", force-logs them out (0 active sessions), and revokes the mobile refresh token via RFC 7009
    Then all operations should succeed and the refresh token should be revoked on the server

  @negative @security @edge-case
  Scenario: Reject unsafe mobile redirect URIs, forged Android OAuth intents, duplicate query params, intent replay, and concurrent refresh races
    When validating mobile redirect URIs "http://evil.example/callback", "hekatekey://evil/callback", "hekatekey://oauth/callback#frag", or duplicate query params "?a=1&a=2" or malformed "%ZZ" encoding
    Then validation must reject every unsafe URI
    When an external app sends a forged intent "hekatekey://oauth/callback?state=forged&error=access_denied" to Android MainActivity during an active login
    Then MainActivity must ignore the forged state in constant time without cancelling the active pendingOAuthAttempt and must clear intent.data after handling to prevent replay on screen rotation
    When multiple mobile coroutines hit HTTP 401 simultaneously on a single-use refresh token
    Then Mutex single-flight deduplication must issue only 1 refresh request without burning the refresh token family
    And switching active instances or realms mid-flight must discard stale async responses via epoch/instance guards

  # ── CIBA + RAR Human-in-the-Loop Approvals & Biometric Fail-Closed Gate ─

  @happy-path @negative @security
  Scenario: Review, approve with biometric verification, deny, guard duplicate submits, and hand off stepUpRequired CIBA + RAR approvals
    Given an authenticated mobile session with pending CIBA + RAR approval "appr-42" for "Payments Bot" (binding message "WIRE-8821")
    When the user lists pending approvals and approves "appr-42" after passing Face ID / Touch ID / Android BiometricPrompt
    Then the decision must be recorded as "approved" while duplicate concurrent submissions for "appr-42" are blocked by inFlightApprovalIDs
    When the user cancels or fails the biometric prompt, or biometrics/device lock screen are not enrolled on Android
    Then inline approval must fail closed (never silently approving) and Android must direct the user to browser step-up "/approve/{id}"
    When the user denies a pending approval
    Then submitting "deny" must return "denied" cleanly
    When an approval specifies "stepUpRequired": true
    Then the app must NOT call POST "/auth/approvals/{id}" and instead open same-origin "/approve/{id}" in the system browser

  # ── Deep-Link Routing, Device Verification Phishing Guard & Privacy ─────

  @happy-path @negative @security
  Scenario: Build strict same-origin approval and device URLs, show RFC 8628 deep-link phishing warnings, enforce biometric app lock, and protect screen and clipboard
    When building approval and device verification URLs on the active instance origin
    Then buildApproveUrl("appr-99") should return "/approve/appr-99" and buildDeviceVerificationUrl("abcd-efgh") should return "/device?user_code=ABCD-EFGH"
    And buildApproveUrl("../admin") and invalid device codes ("../admin", "BAD/CODE", or >32 characters) must be rejected
    When the app opens via deep-link "hekatekey://device?user_code=ABCD-EFGH"
    Then the device verification sheet must display an explicit RFC 8628 phishing warning (not shown on manual entry)
    When the app opens via "hekatekey://approve/appr-42" while Biometric App Lock is active
    Then the app must defer fetching approval details until biometric unlock succeeds
    When enabling or disabling Biometric App Lock or moving the app to background
    Then enabling must fail closed if no device authentication is configured, backgrounding must lock immediately, disabling must require biometric verification, iOS must render an opaque App Switcher privacy shield, Android must enforce FLAG_SECURE, and copying TOTP secrets or backup codes must use concealed/local-only clipboard attributes

  # ── Self-Service Account Security (Sessions, MFA TOTP & Passkeys) ───────

  @happy-path @negative
  Scenario: Manage mobile self-service sessions, MFA TOTP enrollment/backup codes/disable, and passkeys with confirmation guards
    Given an authenticated mobile session
    When the user lists active sessions, revokes "s-old", and revokes other sessions (keeping current session protected from individual revoke)
    And inspects MFA status (disabled), enrolls with password step-up, confirms with a valid 6-digit TOTP code, regenerates backup codes, and disables MFA
    And lists passkeys and deletes "pk-1" after confirmation
    Then every self-service operation should succeed and reflect updated state
    When an invalid 6-digit TOTP code is submitted during MFA confirmation, backup code regeneration, or disable
    Then the request must fail cleanly without mutating MFA state
