@domain-federation @domain-ssf
Feature: Shared Signals Framework (SSF 1.0, CAEP, and RISC) Transmitter
  As a security signal receiver and organization administrator
  I want OpenID SSF 1.0 stream management, signed Security Event Tokens (SETs), and poll and push delivery
  So that session revocations, credential changes, assurance changes, and disabled accounts propagate in near real time

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test" and global setting "ssf.enabled" true
    And organizations "Acme" and "Globex" with client credentials R1 (in "Acme", scopes ["ssf:manage", "ssf:read"]) and R2 (in "Globex", scopes ["ssf:manage"])

  # ── Discovery, Feature Gate & SET Signing Keys ──────────────────────────

  @happy-path @negative
  Scenario: Serve SSF transmitter metadata and SET JWKS when enabled and return 404 when disabled
    When an unauthenticated client requests GET "/.well-known/ssf-configuration" and GET "/ssf/jwks.json"
    Then both responses should return status 200
    And metadata should advertise "issuer", "jwks_uri", "delivery_methods_supported", "configuration_endpoint", "status_endpoint", "add_subject_endpoint", "remove_subject_endpoint", and "verification_endpoint"
    Given global setting "ssf.enabled" is false
    When any caller requests GET "/.well-known/ssf-configuration", GET "/ssf/jwks.json", or GET "/ssf/streams"
    Then every SSF endpoint should return status 404

  @happy-path @rbac
  Scenario: Allow platform operators to inspect and rotate SET signing keys while refusing non-operators
    When a platform operator calls GET "/admin/ssf/signing-keys" and POST "/admin/ssf/signing-keys/rotate"
    Then both calls should succeed and publish the new key in GET "/ssf/jwks.json"
    When a regular organization Owner attempts POST "/admin/ssf/signing-keys/rotate"
    Then the response status should be 403

  # ── Stream Lifecycle, Receiver Authorization & Tenant Isolation ─────────

  @happy-path
  Scenario: Create, read, patch, replace, update status, manage subjects, verify, and delete an SSF poll stream
    When receiver R1 calls POST "/ssf/streams" configuring poll delivery and requesting CAEP/RISC event types
    Then the response status should be 201 with "Cache-Control: no-store", "stream_id", "events_delivered", and poll "endpoint_url"
    When R1 calls GET "/ssf/streams?stream_id={id}", PATCH "/ssf/streams", PUT "/ssf/streams", and GET/POST "/ssf/status"
    Then each stream management operation should succeed and update stream configuration
    When R1 calls POST "/ssf/subjects/add" for "alice@acme.test", POST "/ssf/verify" with state "v-1", and POST "/ssf/subjects/remove"
    Then all operations should succeed and enqueue a verification SET carrying state "v-1"
    When R1 calls DELETE "/ssf/streams?stream_id={id}"
    Then the response status should be 204

  @security @negative @cross-tenant
  Scenario: Reject human users and AI agents as SSF receivers, enforce scopes, and return 404 for foreign streams
    When a signed-in human user calls POST "/ssf/streams"
    Then the response status should be 403
    When an AI agent token calls POST "/ssf/streams"
    Then the response status should be 403
    When a client credential holding only "ssf:read" calls POST "/ssf/streams"
    Then the response status should be 403 with "WWW-Authenticate" carrying error="insufficient_scope"
    Given receiver R1 owns stream S1 in "Acme"
    When receiver R2 in "Globex" (or another receiver in "Acme") calls GET "/ssf/streams?stream_id={S1}" or POST "/ssf/poll/{S1}"
    Then the response status should be 404 (never 403, preventing stream ID probing)

  # ── CAEP/RISC Event Delivery (Poll RFC 8936 & Push) ─────────────────────

  @happy-path @security
  Scenario: Emit signed CAEP and RISC SETs on identity events and deliver via RFC 8936 poll with ack and setErrs
    Given receiver R1 owns an active poll stream S1 in "Acme" subscribed to session-revoked, credential-change, assurance-level-change, and account-disabled
    And "alice@acme.test" is a subject of S1
    When "alice@acme.test" enrolls TOTP MFA, changes password, signs out, and is suspended
    And R1 calls POST "/ssf/poll/{S1}" with "maxEvents": 10 and "returnImmediately": true
    Then the response status should be 200 containing signed JWTs with typ "secevent+jwt" verifiable against GET "/ssf/jwks.json"
    And the SETs should include "session-revoked", "credential-change", "assurance-level-change", and "account-disabled" events scoped to "Acme"
    When R1 calls POST "/ssf/poll/{S1}" acknowledging received JTIs in "ack" and reporting one error in "setErrs"
    Then acknowledged SETs should no longer be returned on subsequent polls

  @happy-path @security
  Scenario: Seal push authorization headers at rest, enforce HTTPS SSRF guards on push endpoints, and deliver SETs with retry
    Given the server is sealed
    When receiver R1 attempts POST "/ssf/streams" with push delivery and an "authorization_header"
    Then the response status should be 503 because sealing the push authorization requires an unsealed server
    Given the server is unsealed
    When receiver R1 attempts POST "/ssf/streams" with a push endpoint pointing to "http://plain.test/ssf" or "https://169.254.169.254/ssf"
    Then push delivery should be refused by HTTPS and SSRF guards
    When receiver R1 creates a push stream to a valid HTTPS receiver endpoint and an event is emitted
    Then the SSF push worker should POST the signed SET with the stored Authorization header and retry transient 5xx/429 failures with exponential backoff
    When the push receiver responds with a permanent 4xx error (e.g., 400 or 401)
    Then the SSF push worker should not infinitely retry permanent client rejections

  @negative @edge-case
  Scenario: Reject invalid SSF stream configurations, verification interval abuse, and malformed poll requests
    When receiver R1 calls POST "/ssf/streams" with an unknown delivery method, missing delivery endpoint_url for push, or malformed JSON
    Then the response status should be 400
    When receiver R1 calls POST "/ssf/verify" repeatedly faster than "min_verification_interval"
    Then the server should reject excessive verification requests with status 429
    When receiver R1 calls POST "/ssf/poll/{stream_id}" with an invalid poll payload or targeting a disabled stream
    Then the server should reject the poll request cleanly without acknowledging undelivered events

  # ── Admin Stream Oversight ──────────────────────────────────────────────

  @happy-path @rbac
  Scenario: Allow organization owners and admins to inspect and pause, disable, or enable organization SSF streams
    Given receiver R1 owns stream S1 in "Acme"
    When an "Admin" of "Acme" calls GET "/admin/organizations/{Acme_id}/ssf/streams"
    Then the response status should be 200 listing S1
    When the "Admin" calls POST "/admin/organizations/{Acme_id}/ssf/streams/{S1}/status" setting status "paused"
    Then the response status should be 200 and a "stream-updated" SET should be emitted to S1
    When an "Admin" of "Globex" calls GET "/admin/organizations/{Acme_id}/ssf/streams"
    Then the response status should be 404
