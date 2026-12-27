@domain-ops @domain-storage
Feature: Storage Backends (PostgreSQL, MongoDB / Firestore Wire, DynamoDB) and Storage Contract Invariants
  As a Hekatekey deployment architect
  I want identical atomicity, concurrency, isolation, and pruning guarantees across PostgreSQL and MongoDB/Firestore wire-compatible backends
  So that deployments can choose their storage engine without sacrificing security invariants

  # ── Multi-Backend Parity & Wire Guardrails ──────────────────────────────

  @happy-path
  Scenario Outline: Run full server lifecycle and core identity, OAuth, MFA, passkey, SCIM, SAML, logout, and SSF flows on supported backends
    Given a running Hekatekey server connected to the "<backend>" storage backend
    When the server initializes, unseals, registers users and clients, executes OAuth PKCE + refresh rotation, enrolls TOTP, and serves discovery and JWKS
    Then every operation should satisfy identical HTTP semantics and security invariants

    Examples:
      | backend    |
      | postgres   |
      | mongodb    |

  @security @negative
  Scenario Outline: Enforce MongoDB and Firestore Enterprise wire connection guardrails at startup
    When opening the MongoDB storage backend with connection URL "<url>"
    Then backend initialization should fail with a configuration safety error

    Examples:
      | url                                                                           |
      | mongodb://127.0.0.1:27017/?replicaSet=rs0                                     |
      | mongodb://127.0.0.1:27017/hekatekey?replicaSet=rs0&retryWrites=true           |
      | mongodb://127.0.0.1:27017/hekatekey?replicaSet=rs0&w=1                        |
      | mongodb://127.0.0.1:27017/hekatekey?replicaSet=rs0&journal=false              |
      | mongodb://127.0.0.1:27017/hekatekey?replicaSet=rs0&readConcernLevel=local     |
      | mongodb://127.0.0.1:27017/hekatekey?replicaSet=rs0&readPreference=secondary   |
      | mongodb://127.0.0.1:27017/hekatekey                                           |

  @edge-case
  Scenario: Accept Firestore Enterprise loadBalanced=true MongoDB wire URL without requiring journal=true
    When opening the MongoDB storage backend with a "loadBalanced=true" Firestore Enterprise wire-compatible connection URL using "w=majority", "readConcernLevel=majority", and "readPreference=primary"
    Then the connection guardrails should accept the configuration and enforce majority snapshot transactions

  # ── Atomic One-Time Consumption & Concurrency Invariants ────────────────

  @security @edge-case
  Scenario: Guarantee single-winner atomic consumption under concurrency across one-time credentials and tokens
    Given a storage backend under concurrent load
    When two callers race concurrently to redeem the same authorization code
    Then exactly one caller should succeed and the second should trigger replay revocation
    When two callers race concurrently to exchange the same refresh token
    Then at most one rotation should succeed and reuse detection should revoke the family
    When two callers race concurrently to consume the same PAR request_uri, password reset token, invitation, MFA challenge, backup code, WebAuthn challenge, or DPoP jti
    Then strictly one caller should succeed and the racing caller should be rejected

  @security @edge-case
  Scenario: Preserve last-owner invariant, optimistic CAS, and deadlock-free lock ordering under concurrency
    Given an organization with two active Owners O1 and O2
    When two concurrent requests attempt to remove or suspend O1 and O2 simultaneously
    Then at least one active Owner must remain after both operations settle
    When two concurrent requests attempt to update global settings or custom_domain via optimistic CAS
    Then stale revisions should be detected without lost updates and unique custom_domain constraints should hold
    When a session creation races concurrently with account deletion, MFA removal, or member sign-out
    Then operations should complete without deadlocks and never leave an orphaned active session for a deleted or signed-out principal

  @edge-case
  Scenario: Maintain monotonic ordering of audit events and password history regardless of wall-clock skew
    Given an organization with audit logging and password history enabled
    When consecutive audit events and password updates are written while wall-clock timestamps skew backward
    Then storage listing and password history checks should preserve causal order

  @negative @cross-tenant @security
  Scenario: Enforce storage-level cross-tenant boundaries, per-organization username uniqueness, DynamoDB fault classification, and unsupported-backend refusal
    Given organizations "Acme" and "Globex" on any storage backend
    When storage is asked to create a child group in "Acme" pointing to a parent group in "Globex"
    Then storage should refuse the cross-organization parent link
    When two users in the same organization attempt to claim the same normalized username
    Then storage should reject the duplicate username while permitting the same username in another organization
    When DynamoDB returns a pure "ConditionalCheckFailed" cancellation reason
    Then the transaction helper should return the condition error immediately without retrying, while retrying "TransactionConflict" with exponential backoff and retrying 5xx with the same idempotency token
    When "hekatekey import-keycloak" is invoked against a MongoDB backend without a Keycloak importer
    Then the CLI should fail cleanly without mutating the database

  # ── TTL Pruning & Housekeeping ──────────────────────────────────────────

  @happy-path @edge-case
  Scenario: Prune expired ephemeral rows safely while honoring retention grace windows and updating pruned-row metrics
    Given expired authorization codes, PAR requests, replay keys, MFA challenges, sessions past grace retention, and still-active records
    When the storage pruner executes
    Then expired rows past their retention grace window should be removed in bounded batches
    And active rows and rows within grace periods (e.g., refresh families still needed for reuse detection) should be preserved
    And the "hekatekey_pruned_rows" counter should increment by the number of pruned rows
