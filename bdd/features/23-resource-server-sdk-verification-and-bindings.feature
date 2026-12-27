@domain-resource-sdk
Feature: Resource Server SDK (hekatekey-resource) Verification, Sender Constraints, Metadata, and Delegation Claims
  As an API or MCP resource server linking hekatekey-resource
  I want offline JWKS and online introspection verification, DPoP and mTLS binding checks, RFC 9728 metadata, scope/step-up challenges, and act chain parsing
  So that every protected resource enforces Hekatekey access tokens accurately with standards-compliant challenges

  Background:
    Given an initialized and unsealed Hekatekey authorization server with issuer "https://id.acme.test"
    And a protected resource identifier "https://api.acme.test/mcp"

  # ── Configuration Validation & RFC 9728 Protected Resource Metadata ─────

  @happy-path @negative
  Scenario: Validate ResourceServerConfig URLs and serve RFC 9728 Protected Resource Metadata via Axum metadata_router
    When constructing a ResourceServer with resource "https://api.acme.test/mcp" and issuer "https://id.acme.test"
    Then construction should succeed and metadata_router should serve GET "/.well-known/oauth-protected-resource/mcp" with status 200 and "Cache-Control: public, max-age=3600"
    And the metadata document should list "resource", "authorization_servers", "scopes_supported", "bearer_methods_supported": ["header"], "dpop_signing_alg_values_supported", "dpop_bound_access_tokens_required", and "tls_client_certificate_bound_access_tokens"
    When constructing a ResourceServer with a non-HTTPS remote resource, a resource containing a fragment, or a non-HTTPS non-loopback issuer or jwks_uri
    Then construction should fail with ConfigError

  # ── Credential Extraction & RFC 6750 / 9728 Challenges ──────────────────

  @negative @security
  Scenario: Reject missing tokens with RFC 9728 challenges and reject query tokens, duplicate headers, or malformed credentials with 400
    Given a ResourceServer with DpopMode::Accepted requiring scopes ["tools:call"]
    When an unauthenticated request hits the protected route
    Then the response status should be 401 with "Cache-Control: no-store"
    And "WWW-Authenticate" headers should include both Bearer and DPoP challenges carrying "resource_metadata" and "scope=\"tools:call\"" without an "error" parameter
    When a request passes an access token in the URI query string "?access_token=..."
    Then the response status should be 400 with error "invalid_request"
    When a request sends multiple Authorization headers or a malformed Authorization header
    Then the response status should be 400 with error "invalid_request"

  # ── Offline JWT Verification (RFC 9068 & JWKS) ──────────────────────────

  @happy-path @edge-case
  Scenario: Verify valid RFC 9068 JWT access tokens offline across classical and post-quantum algorithms and refetch JWKS once on unknown kid
    Given a ResourceServer in VerificationMode::Jwt configured for resource "https://api.acme.test/mcp"
    When a request presents a Bearer access token signed by Hekatekey with "typ": "at+jwt", matching "iss", and "aud" containing "https://api.acme.test/mcp"
    Then authentication should succeed and Axum's Token extractor should yield sub, client_id, scopes, and custom claims
    And the Debug representation of Authenticated should never print the raw token string
    When Hekatekey rotates its signing keys and signs a new access token with an unseen "kid"
    Then ResourceServer should refetch JWKS once and accept the newly signed token

  @negative @security
  Scenario Outline: Reject invalid, mis-typed, wrong-audience, wrong-issuer, expired, future, or malformed JWT access tokens
    Given a ResourceServer in VerificationMode::Jwt configured for resource "https://api.acme.test/mcp"
    When a request presents a JWT failing check "<failure_case>"
    Then verification should fail with 401 "invalid_token"

    Examples:
      | failure_case                     |
      | typ is JWT (ID token) not at+jwt |
      | alg is none                      |
      | alg is HS256 (symmetric)         |
      | bad cryptographic signature      |
      | wrong iss                        |
      | aud targets another resource     |
      | exp past leeway                  |
      | iat or nbf in future past leeway |
      | missing jti or client_id         |
      | unknown or empty cnf field       |

  # ── Online Introspection Verification (RFC 7662) ────────────────────────

  @happy-path @negative
  Scenario: Verify tokens via RFC 7662 Introspection with exp-bounded cache and return 503 when authorization server is unreachable
    Given a ResourceServer in VerificationMode::Introspection with cache_seconds 60
    When a request presents an active token addressed to "https://api.acme.test/mcp"
    Then ResourceServer should call "/oauth/introspect", accept the request, and cache the result no longer than token exp
    When a request presents a revoked or wrong-audience token
    Then ResourceServer should reject the request with 401 "invalid_token"
    When the authorization server's introspection endpoint is unreachable
    Then ResourceServer should respond with 503 "temporarily_unavailable"

  # ── Sender Constraints: DPoP (RFC 9449) & mTLS (RFC 8705) ───────────────

  @happy-path @security
  Scenario: Enforce DPoP modes (Disabled, Accepted, Required), ath/jkt/htm/htu checks, jti replay, and server nonces
    Given a ResourceServer configured with DpopMode::Required and a NonceIssuer with require_nonce true
    When a request presents an unbound Bearer token
    Then ResourceServer should reject it with 401 "invalid_token" under the DPoP challenge
    When a request presents a DPoP-bound token with a valid proof missing a nonce
    Then ResourceServer should reject it with 401 "use_dpop_nonce" and a fresh "DPoP-Nonce" header
    When the client retries with the fresh "DPoP-Nonce" and matching "ath", "htm", "htu", and bound key
    Then authentication should succeed with VerifiedProof attached
    When the client replays that same DPoP proof "jti"
    Then ResourceServer should reject the replay with 401 "invalid_dpop_proof"
    When a request sends a DPoP-bound token under "Authorization: DPoP <token>" without a "DPoP" header, or with wrong "ath", wrong "htm"/"htu", or a key not matching "cnf.jkt"
    Then ResourceServer should reject the request with 401 "invalid_dpop_proof"
    Given a ResourceServer with DpopMode::Accepted
    When a request presents a DPoP-bound token ("cnf.jkt") under the "Bearer" scheme
    Then ResourceServer should reject it with 401 "invalid_token"
    When a request presents an unbound token under the "DPoP" scheme
    Then ResourceServer should reject it with 401 "invalid_token"
    Given a ResourceServer with DpopMode::Disabled
    When a request uses the "DPoP" authorization scheme
    Then ResourceServer should reject it with 400 "invalid_request"

  @happy-path @security
  Scenario: Enforce mTLS certificate-bound tokens (cnf.x5t#S256) via native TLS or trusted proxy header without cross-scheme substitution
    Given a ResourceServer configured with CertificateSource trusting proxy "10.0.0.1" with header "X-Client-Cert"
    And an access token carrying "cnf.x5t#S256" matching certificate C1
    When a request arrives via native TLS presenting certificate C1
    Then authentication should succeed with certificate_thumbprint equal to C1's thumbprint
    When a request arrives from trusted proxy "10.0.0.1" forwarding C1 in "X-Client-Cert" (PEM, RFC 9440, or XFCC format)
    Then authentication should succeed
    When a request arrives from an untrusted peer forging "X-Client-Cert" with C1
    Then the header should be ignored and authentication should fail with 401 "invalid_token"
    When a request presents a different certificate C2 or omits the client certificate
    Then authentication should fail with 401 "invalid_token"
    When an access token carries BOTH "cnf.jkt" and "cnf.x5t#S256"
    Then authentication should require BOTH a valid DPoP proof AND the bound TLS client certificate and refuse if either binding is missing
    Given a ResourceServer with "client_certificates" set to None
    When a request presents a certificate-bound token ("cnf.x5t#S256")
    Then ResourceServer should refuse the token with 401 "invalid_token"

  # ── Scopes, RFC 9470 Step-Up & RFC 8693 Delegation Claims (act) ─────────

  @happy-path @security
  Scenario: Enforce required scopes, emit RFC 9470 step-up challenges, and parse nested act delegation chains
    Given a ResourceServer verifying a valid token holding scopes ["tools:read"] and nested "act" chain ("agent-2" -> "agent-1")
    When the handler inspects authenticated.token.current_actor() and actor.chain()
    Then current_actor() should return "agent-2" and chain() should return ["agent-2", "agent-1"]
    When ResourceServer::require_scopes checks ["tools:read", "tools:write"]
    Then it should reject with 403 "insufficient_scope" and WWW-Authenticate naming both required scopes
    When the handler invokes ResourceServer::step_up requesting acr_values ["urn:hekatekey:acr:2fa"] and max_age 60
    Then it should reject with 401 "insufficient_user_authentication" carrying "acr_values" and "max_age" in the token's auth scheme
    When a token carries an "act" chain nested deeper than 16 levels
    Then token parsing should reject it as malformed
    When an Axum route uses ResourceLayer::require_scopes(&["tools:write"]) and receives a valid token holding only ["tools:read"]
    Then ResourceLayer should reject the request with 403 "insufficient_scope"
    When an Axum handler extracts Token on a route missing ResourceLayer
    Then extraction should fail closed with 500 Internal Server Error
