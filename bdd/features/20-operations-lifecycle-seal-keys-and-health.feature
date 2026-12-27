@domain-ops
Feature: Server Lifecycle, Init, Seal/Unseal, Health Probes, Signing Key Rotation, and Settings
  As a Hekatekey platform operator
  I want deterministic initialization, root-key sealing/unsealing, accurate health/readiness probes, zero-downtime key rotation, and validated settings
  So that cryptographic secrets stay protected at rest and deployments operate safely across restarts and key rollovers

  # ── Initialization & CLI Lifecycle ──────────────────────────────────────

  @happy-path @edge-case
  Scenario: Initialize a fresh database once with seed provisioning and refuse re-initialization or uninitialized serve
    Given an empty PostgreSQL database
    When "hekatekey serve" is invoked before initialization
    Then startup should fail refusing to run against an uninitialized database without writing data
    When "hekatekey init --seed seed.toml" runs with operator, initial organization, issuer, and unseal passphrase file
    Then the command should exit with code 0 creating the operator, organization, settings, and sealed root key atomically
    When "hekatekey init --seed seed.toml" runs a second time against the same database
    Then the command should exit with code 2 (already initialized) without mutating existing state
    When "hekatekey openapi --check" runs
    Then it should verify the committed OpenAPI specification matches the router without opening any database connection

  @negative
  Scenario: Refuse initialization when accounts already exist without an installation marker or when seed secrets are too short
    Given a database containing pre-existing account rows without an installation record
    When "hekatekey init" attempts to initialize the database
    Then initialization should fail with an error and leave existing rows untouched
    When a seed file specifies a client secret shorter than 32 characters or an inline secret instead of client_secret_file
    Then validation should fail before any database write

  # ── Root Key Sealing & Unsealing ────────────────────────────────────────

  @happy-path @security @bdd-live
  Scenario: Start sealed, inspect seal status, unseal with valid passphrase, and handle idempotent re-unseal
    Given an initialized Hekatekey server started without an unseal passphrase file
    When a platform operator calls GET "/admin/seal"
    Then the response status should be 200 with "sealed": true and "provider": "passphrase"
    When the platform operator calls POST "/admin/unseal" with the valid passphrase
    Then the response status should be 204 and an "server_unsealed" audit event should be recorded
    When the platform operator calls GET "/admin/seal"
    Then the response status should be 200 with "sealed": false
    When the platform operator calls POST "/admin/unseal" again while already unsealed
    Then the response status should be 204 idempotently

  @negative @rbac @security
  Scenario: Enforce passphrase length bounds, wrong passphrase refusal, rate limiting, and operator-only access on seal/unseal
    Given a sealed Hekatekey server
    When an unauthenticated caller calls GET "/admin/seal" or POST "/admin/unseal"
    Then the response status should be 401
    When a non-operator organization Owner calls GET "/admin/seal" or POST "/admin/unseal"
    Then the response status should be 403
    When a platform operator submits a passphrase shorter than 12 characters or longer than 1024 characters to POST "/admin/unseal"
    Then the response status should be 400
    When a platform operator submits a wrong passphrase to POST "/admin/unseal"
    Then the response status should be 403
    When repeated invalid unseal attempts exceed the unseal rate limit or run concurrently
    Then the server should respond with status 429

  @security @bdd-live
  Scenario: Seal and unseal a root key with the hybrid post-quantum ML-KEM-768 plus Argon2id key provider
    Given a random 32-byte root key and a valid passphrase
    When the root key is sealed using the hybrid ML-KEM-768 passphrase provider
    Then unsealing with the correct passphrase and ML-KEM-768 decapsulation key should recover the exact root key
    And tampering with the ciphertext, salt, or passphrase should fail authentication

  # ── Sealed-State Behavior Matrix & Health Probes ────────────────────────

  @security @edge-case
  Scenario: Enforce exact sealed-state behavior across /healthz, /readyz, token issuance, discovery, JWKS, and revocation
    Given an initialized Hekatekey server in sealed state with existing published signing keys
    When unauthenticated clients request GET "/healthz", GET "/.well-known/openid-configuration", GET "/.well-known/jwks.json", and GET "/openapi.json"
    Then every one of those endpoints should return status 200
    When a client calls POST "/oauth/introspect" or POST "/oauth/revoke" while sealed
    Then introspection and revocation should continue working without requiring the unsealed private key
    When an unauthenticated client calls GET "/readyz" while sealed
    Then the response status should be 503
    When callers attempt POST "/oauth/token", POST "/auth/token", GET "/oauth/authorize", POST "/oauth/bc-authorize", POST "/auth/mfa/enroll", or POST "/auth/signing-keys/rotate" while sealed
    Then every operation requiring private signing or secret-sealing keys should return status 503
    When a platform operator unseals the server
    Then GET "/readyz" should return status 200 while the database is reachable
    When the database connection becomes unreachable
    Then GET "/healthz" should still return status 200 while GET "/readyz" returns status 503

  # ── Signing Key Rotation ────────────────────────────────────────────────

  @happy-path @security
  Scenario: Perform two-step graceful signing key rotation destroying demoted private material
    Given an unsealed Hekatekey server with active signing keys across ML-DSA-65, ML-DSA-87, ES256, PS256, and RS256
    When a platform operator calls GET "/auth/signing-keys"
    Then the response status should be 200 listing key metadata and states without any private material
    When the platform operator calls POST "/auth/signing-keys/rotate" (graceful mode)
    Then "next" keys for all 5 algorithms should be published in JWKS with future activate_after
    When the activation delay elapses and the rotation worker runs
    Then the "next" keys should promote to "active", previous "active" keys should move to "retiring" with private key material destroyed, and existing tokens signed by the retiring keys should still verify
    When the retirement grace period elapses and the rotation worker runs
    Then the "retiring" keys should move to "retired" and drop out of JWKS

  @edge-case @negative @rbac
  Scenario: Support immediate rotation with retiring-key cap and restrict key rotation to authorized direct sessions
    When a platform operator calls POST "/auth/signing-keys/rotate?immediate=true"
    Then new keys should become active immediately
    When immediate rotation is called until 10 retiring keys exist per algorithm
    Then the next immediate rotation should fail with status 409 Conflict
    When an organization Owner (not in keyAdminOrg and not a platform operator) calls POST "/auth/signing-keys/rotate"
    Then the response status should be 403
    When an authorized key administrator attempts POST "/auth/signing-keys/rotate" from a federated session
    Then the response status should be 403

  # ── Settings Management ─────────────────────────────────────────────────

  @happy-path @negative @rbac
  Scenario: Read, update, and delete global and per-organization settings with strict schema validation
    When a platform operator calls GET "/admin/settings" and PUT "/admin/settings" with valid configuration
    Then both should succeed and persist atomically
    When a platform operator sends an unknown field or out-of-range lifetime to PUT "/admin/settings"
    Then the response status should be 400 listing the validation violations
    When a platform operator creates, reads, and deletes per-organization overrides at "/admin/organizations/{org_id}/settings"
    Then the overrides should apply only to that organization and revert cleanly on DELETE
    When a non-operator attempts GET or PUT "/admin/settings"
    Then the response status should be 403

  # ── Per-Realm SMTP, Outbound Config & Graceful Shutdown ─────────────────

  @happy-path @security
  Scenario: Configure per-realm sealed SMTP server and drain HTTP requests and background workers cleanly on shutdown
    Given a platform operator configures per-realm "smtpServer" with STARTTLS and an SMTP password on realm "acme"
    Then the SMTP password should be sealed at rest and never returned in plaintext, and realm emails should use the realm's SMTP relay
    When the server is sealed and a realm email requires opening the sealed SMTP password
    Then sending should fail gracefully without crashing or leaking secrets
    When a running "hekatekey serve" process receives SIGTERM while an HTTP request is in flight and all 6 background workers are active
    Then in-flight HTTP requests should complete cleanly within the 20-second drain window and all 6 workers (ssf, logout, signing_key, directory_sync, ciba, storage_prune) should terminate within the 30-second shutdown budget
