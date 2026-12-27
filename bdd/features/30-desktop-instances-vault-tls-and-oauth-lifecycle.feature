@domain-desktop @domain-security
Feature: Desktop and Mobile Instance Profiles, Encrypted Vault, Transport TLS, and OAuth 2.1 Loopback Lifecycle
  As a Hekatekey desktop or mobile administrator
  I want multi-instance profile management, fail-closed OS vaults, strict TLS/CA isolation, and hardened OAuth 2.1 PKCE login and logout
  So that credentials are isolated per instance, insecure endpoints are blocked before sending any request, and sessions revoke cleanly

  # ── Instance URL Validation, Origin Matching & Secret Redaction ─────────

  @happy-path @negative @security
  Scenario: Validate HTTPS and loopback instance URLs, reject remote HTTP and embedded credentials, and enforce exact OIDC discovery origins
    Given a fresh desktop instance store
    When I add an instance named "Production" with base URL "https://id.acme.example///" and realm "acme"
    Then the normalized base URL should be "https://id.acme.example" and the instance profile should be saved with realm "acme"
    When I validate loopback URLs "http://127.0.0.1:8080", "http://localhost:8080", and "http://[::1]:8080"
    Then all loopback URLs should be accepted
    When I attempt to validate "http://auth.acme.example" or "https://admin:secret@id.acme.example"
    Then remote plaintext HTTP should fail with a strict TLS error and embedded credentials should fail with an embedded credentials error
    When I validate discovery endpoints for issuer "https://[2001:db8::1]:8443"
    Then "https://[2001:db8::1]:8443/oauth/token" should be accepted while "https://evil.example/oauth/token", wrong port, query strings, fragments, and plaintext remote HTTP should fail with origin mismatch

  @security @negative
  Scenario: Redact secrets, bearer/basic auth, JWTs, structured JSON keys, multi-line PEM blocks, otpauth URIs, and database URLs from logs
    Given raw log output containing Authorization Bearer and Basic headers, a JWT, a postgres/mongodb+srv/rediss URL, JSON fields ("client_secret", "access_token", "bindCredential", "code_verifier", "passphrase"), an "otpauth://" URI, and a multi-line PEM private key
    When the secret redactor processes the logs
    Then no raw secret material should remain in the redacted output

  # ── Fail-Closed Encrypted Token Vault, OS Keychain & Keystore ───────────

  @happy-path @security @cross-tenant
  Scenario: Isolate stored OAuth tokens per instance inside the encrypted vault and enforce strict file permissions and instance-ID validation
    Given an encrypted token vault with instances "inst-a" and "inst-b"
    When I store "tok-alpha" for "inst-a" and "tok-beta" for "inst-b" and wipe "inst-a"
    Then "inst-a" should have no stored session while "inst-b" still returns "tok-beta"
    And vault storage should enforce directory mode 0700, atomic file mode 0600 with no leftover ".tmp" files, and return null gracefully on corrupted ciphertext
    When a caller passes an invalid instance ID ("../escape", "inst/1", empty, or >64 characters) to vault operations
    Then the vault should reject the path-injection attempt

  @negative @security
  Scenario: Fail closed when OS encryption is unavailable or Linux safeStorage uses basic_text or an unknown backend
    Given a Linux desktop environment where safeStorage reports backend "basic_text" or an unallowlisted backend, or OS encryption is unavailable
    When the vault attempts to persist tokens to disk
    Then disk persistence must be refused (VaultPersistenceRefusedError), any stale ".enc" file must be deleted, and memory-only fallback must write zero files while surfacing a Security Posture warning
    And Android Keystore initialization failure must fail closed without falling back to plaintext SharedPreferences while backups are excluded via allowBackup="false" and data_extraction_rules.xml
    And iOS Keychain items must use kSecAttrAccessibleWhenUnlockedThisDeviceOnly with kSecAttrSynchronizable=false and profile files excluded from backup

  # ── Transport TLS, Custom CA PEM & Payload Caps ─────────────────────────

  @security @negative
  Scenario: Neutralize NODE_TLS_REJECT_UNAUTHORIZED=0, validate custom CA PEM files, isolate CAs per instance, and cap HTTP response sizes
    Given "NODE_TLS_REJECT_UNAUTHORIZED=0" is present in the process environment
    When the desktop main process initializes HTTPS agents
    Then "NODE_TLS_REJECT_UNAUTHORIZED" must be removed and strict TLSv1.2+ certificate verification enforced
    When an instance configures a missing, directory, empty, >1 MiB, or non-PEM custom CA file
    Then validation must reject the CA file before issuing network requests
    When Instance A configures custom CA A and Instance B uses a different self-signed certificate
    Then Instance A's custom CA must never trust Instance B's server
    And HTTP clients must use redirect="manual" (never leaking Bearer tokens across 302 redirects) and enforce a 16 MiB response cap and 30-second timeout

  # ── OAuth 2.1 PKCE Loopback, Single-Flight Refresh & Logout Lifecycle ───

  @happy-path @security
  Scenario: Compute RFC 7636 PKCE S256, complete loopback login with RFC 9207 iss, silently refresh single-flight, recover from 401, and complete RFC 7009 logout
    Given the RFC 7636 Appendix B code verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    Then the computed PKCE S256 code challenge should equal "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    Given a running Hekatekey loopback server with OIDC discovery enabled and an active desktop profile
    When I check discovery health and sign in via the system browser loopback flow
    Then the session should be authenticated, bound to origin, clientId, and tokenEndpoint in the vault, and able to list realm "acme"
    When the cached access token is marked expired and 4 concurrent authenticated API calls run
    Then all 4 calls should succeed with exactly 1 refresh_token exchange and the rotated refresh token persisted
    When the server rejects one API call with HTTP 401
    Then the client should transparently refresh and retry once; when both access and refresh tokens are invalidated, it should return unauthorized and wipe the vault
    When I sign out from the active instance
    Then the server should receive an RFC 7009 revocation request for the refresh token, local tokens should be wiped, post-logout calls should fail unauthorized, and re-login should succeed

  @negative @security @edge-case
  Scenario: Reject forged state probes, missing/mismatched RFC 9207 iss, bad ID tokens, browser denial, non-GET/wrong-path callbacks, and race conditions
    Given a running Hekatekey loopback server with OIDC discovery enabled
    When a forged callback sends an invalid state, wrong path, or POST method before the real callback
    Then the listener should return 400 or 404 without aborting the pending legitimate sign-in
    When the callback omits "iss", sends mismatched "iss", omits "code", or returns "error=access_denied"
    Then the callback should fail without exchanging the code and leave the instance signed out
    When the server returns a cross-origin token_endpoint, malformed ID token, missing ID token for openid scope, bad nonce, expired exp, wrong iss, wrong single aud, or multi-audience ID token with missing/wrong azp
    Then sign-in must fail with a security policy error and store no session
    When a second sign-in starts while one is in flight, or user cancels, or loopback times out
    Then the previous listener must close cleanly without port leaks
    When sign-out runs while a token exchange or refresh is in flight (session epoch advances)
    Then stale tokens must never be written back into the vault
    When a transient HTTP 503 occurs during refresh, the vault must NOT be wiped, whereas HTTP 400/401 refresh failure or HTTP 403 with structured code="sign_in_again" must wipe the vault (and text-only 403 without code="sign_in_again" must NOT wipe the vault)

  @security @cross-tenant @edge-case
  Scenario: Isolate multi-instance sessions, wipe session on profile security-boundary edits, and complete local logout on revocation failure
    Given two running Hekatekey loopback servers for "staging" and "production"
    When I sign in to both instances and sign out from "staging"
    Then "staging" should be revoked and signed out while "production" remains signed in
    When the revocation endpoint returns HTTP 500 on sign-out
    Then sign-out should complete locally with a non-empty warning and wipe the local vault
    When an active profile's "baseUrl", "oauthClientId", or "customCaPemPath" is edited
    Then the client must revoke/wipe the stored session and refuse reusing old tokens against the new origin or boundary
    And if a stored token's origin mismatches the current profile baseUrl during sign-out, the refresh token must NOT be sent to the mismatched server
