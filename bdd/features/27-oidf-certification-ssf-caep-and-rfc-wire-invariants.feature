@domain-federation @domain-ssf @domain-oauth @oidf-certification
Feature: OpenID Foundation SSF/CAEP Certification and Strict RFC Wire-Format Invariants
  As a standards-compliant identity server and SSF transmitter
  I want all OIDF SSF/CAEP transmitter modules and strict RFC 6749/6750/7009/7515-7523/7591-7592/7636/7638/7662/8252/8417/8628/8693/8705/9449/9470/9701/9728/CIMD wire invariants verified
  So that no subtle protocol parsing, encoding, or state-machine edge case breaks interoperability or security

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"

  # ── OIDF SSF 1.0 & CAEP 1.0 Transmitter Certification Modules ───────────

  @happy-path @oidf-certification
  Scenario: Pass SSF path-insertion discovery, dynamic client_credentials receiver auth, default poll creation, SET envelope, and CAEP payload schemas
    Given global setting "ssf.enabled" is true
    When an unauthenticated client fetches GET "/.well-known/ssf-configuration" (and "/.well-known/ssf-configuration/{path}" for path issuers)
    Then discovery must include "spec_version": "1_0", "authorization_schemes" with "spec_urn", "default_subjects", and omit unsupported CAEP types ("device-compliance-change", "risk-level-change")
    When a receiver dynamically obtains a token via POST "/oauth/token" (grant_type "client_credentials", scopes "ssf:manage ssf:read") and calls POST "/ssf/streams" omitting "delivery"
    Then the stream must default to poll delivery ("urn:ietf:rfc:8936"), filter unknown "events_requested" to supported intersection, and GET "/ssf/streams" without "stream_id" must return a JSON array
    When CAEP events are emitted for a subscribed subject (and NOT emitted for unsubscribed subjects)
    Then every SET must carry "typ": "secevent+jwt", "iss", "iat", unique "jti", "aud", "txn", top-level "sub_id", and MUST NOT contain top-level "sub" or "exp"
    And "credential-change" must include "credential_type" and "change_type", "assurance-level-change" must include "namespace"/"current_level"/"previous_level"/"change_direction", "session-established" must include "acr"/"amr", and "token-claims-change" must include "claims"

  @happy-path @edge-case @oidf-certification
  Scenario: Enforce SSF poll-only vs ack-only, push verification, paused vs disabled buffering, and PATCH/PUT stream update rules
    Given receiver R1 owns a poll stream S1 and a push stream S2
    When R1 polls S1 with "ack" omitted (poll-only)
    Then unacknowledged SETs must remain queued and be returned again on the next poll
    When R1 polls S1 with "maxEvents": 0, "ack": ["<jti>"], and "returnImmediately": true (ack-only)
    Then the acknowledged SET must be cleared and the response must return empty "sets": {}
    When R1 calls POST "/ssf/verify" on push stream S2 with "state": "v-push"
    Then S2 must receive a pushed Verification SET with "sub_id": {"format": "opaque", "id": "<S2>"} echoing "state": "v-push"
    When S1 is paused, an event occurs, and S1 is re-enabled
    Then the buffered event must be delivered in order alongside "stream-updated" SETs
    When S1 is disabled, an event occurs, and S1 is re-enabled
    Then events generated while disabled must be dropped and never delivered
    When R1 calls PATCH "/ssf/streams" omitting unchanged fields vs PUT "/ssf/streams" omitting optional fields
    Then PATCH must preserve omitted fields, PUT must clear omitted receiver-supplied fields, and both must reject mismatched transmitter-supplied fields ("iss", "aud", "events_delivered") with 400

  @negative @security @oidf-certification
  Scenario Outline: Enforce OIDF SSF stream-control negative modules (duplicate 409, invalid token 401, unknown 404, invalid body 400, push-no-auth)
    Given global setting "ssf.enabled" is true
    When a client executes SSF negative module "<module>"
    Then the transmitter must respond with the expected HTTP status "<status>"

    Examples:
      | module                                                              | status |
      | create-stream-with-duplicate-config                                 | 409    |
      | create-stream-with-invalid-token (POST /ssf/streams)                | 401    |
      | read-stream-with-invalid-token (GET /ssf/streams)                   | 401    |
      | update-stream-with-invalid-token (PATCH /ssf/streams)               | 401    |
      | replace-stream-with-invalid-token (PUT /ssf/streams)                | 401    |
      | delete-stream-with-invalid-token (DELETE /ssf/streams)              | 401    |
      | read-unknown-stream (GET /ssf/streams?stream_id=unknown)            | 404    |
      | update-unknown-stream (PATCH /ssf/streams)                          | 404    |
      | replace-unknown-stream (PUT /ssf/streams)                           | 404    |
      | delete-unknown-stream (DELETE /ssf/streams?stream_id=unknown)       | 404    |
      | update-stream-with-invalid-body (PATCH /ssf/streams)                | 400    |
      | replace-stream-with-invalid-body (PUT /ssf/streams)                 | 400    |
      | remove-implicit-stream-subject (POST /ssf/subjects/remove)          | 400    |

  # ── RFC 6749, 6750, 7009, 7662, 9701, 8252, 8705, 8707, 9470, 9728 Wire ─

  @negative @edge-case
  Scenario: Enforce RFC 6749, 7009, 7662, and 9701 token, revocation, and introspection wire invariants
    When a client sends GET "/oauth/token" or GET "/oauth/introspect"
    Then the response status must be 405 Method Not Allowed
    When a client sends BOTH "Authorization: Basic" AND form-body "client_secret" to POST "/oauth/token"
    Then the response status must be 400 with error "invalid_request"
    When a confidential client fails HTTP Basic auth at POST "/oauth/token"
    Then the 401 response must include "WWW-Authenticate: Basic" and valid percent-encoded Basic credentials must decode properly
    When a client omits "token" on POST "/oauth/revoke" or POST "/oauth/introspect"
    Then the response status must be 400 with error "invalid_request"
    When a client passes a wrong or unknown "token_type_hint" to POST "/oauth/revoke" or POST "/oauth/introspect"
    Then the server must still locate, introspect, or revoke the valid token across token types
    When a client introspects an expired, revoked, future-nbf, or foreign token in JSON or RFC 9701 JWT format
    Then JSON must contain ONLY {"active": false} and JWT introspection must omit top-level "sub"/"exp" and contain only {"active": false} inside "token_introspection"
    When a client refreshes with narrowed scope or narrowed "resource"
    Then the rotated refresh token must retain the original full granted scopes and resources for subsequent refreshes

  @happy-path @negative @edge-case
  Scenario: Enforce RFC 8252 native apps, RFC 8705 PKI subject exclusivity, RFC 9470 step-up claims, RFC 7591/7592 defaults, and CIMD syntax bounds
    When a native client registers with "http://[::1]/cb" or reverse-DNS custom scheme "com.acme.app:/cb"
    Then registration must succeed as public ("none"), allow dynamic IPv6 loopback ports while rejecting mismatched paths, and reject period-less custom schemes ("myapp://cb")
    When a client registers "tls_client_auth" with zero or two subject metadata fields (e.g., both "tls_client_auth_subject_dn" and "tls_client_auth_san_dns")
    Then registration must fail with 400 "invalid_client_metadata"
    When a client registers via DCR omitting optional metadata and passing "client_name#pt-BR"
    Then defaults ("client_secret_basic", "authorization_code", "code", "web", "RS256") and localized metadata must be applied
    And GET/PUT/DELETE "/oauth/register/nonexistent" must return 401 (never 404), and DELETE must immediately invalidate all active tokens of that client
    When a CIMD client_id lacks a path ("https://app.partner.test"), contains "." or ".." or userinfo or "#fragment", disagrees on ":443", or declares "client_secret"
    Then CIMD resolution must reject it without caching
    When a user completes step-up authentication with "max_age" and "acr_values"
    Then both the RFC 9068 JWT access token and POST "/oauth/introspect" must convey "auth_time" and "acr"
    When a ResourceServer is built for root resource "https://api.acme.test/" (trailing slash)
    Then RFC 9728 metadata must be served at "/.well-known/oauth-protected-resource" with normalized "resource"

  # ── RFC 7515, 7517, 7518, 7519, 7638 Strict Cryptographic Parsing ───────

  @security @negative
  Scenario Outline: Enforce RFC 7515-7519 and RFC 7638 strict JWS/JWK/JWT parsing and canonical encoding invariants
    When a verifier processes a JWS/JWT/JWK edge case "<case>"
    Then the server and SDK must satisfy the RFC cryptographic invariant

    Examples:
      | case                                                                    |
      | duplicate JSON keys in JWS header or JWT payload rejected               |
      | trailing garbage bytes after valid JSON object in JWS header/payload    |
      | empty crit array or crit naming standard alg or absent header rejected  |
      | unknown non-critical JWS header or JWT claim ignored cleanly            |
      | application/ prefix equivalence (application/at+jwt, application/dpop+jwt) |
      | RSA signature from key smaller than 2048 bits rejected                  |
      | HMAC secret smaller than 256 bits for HS256 rejected                    |
      | ASN.1 DER encoded ECDSA signature rejected while 64-byte raw R+S accepted |
      | JWT with exp equal to current timestamp (now == exp) rejected           |
      | JWT with string exp/nbf/iat rejected as malformed                       |
      | case-sensitive kid and exact Unicode code-point comparison (no NFC fold) |
      | RFC 7638 thumbprint invariant to optional JWK members (kid, use, alg)   |
