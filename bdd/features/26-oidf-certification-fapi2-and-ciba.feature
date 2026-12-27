@domain-oauth @domain-oidc @domain-security @oidf-certification
Feature: OpenID Foundation Certification — FAPI 2.0 Security Profile Final, Message Signing Final, and FAPI-CIBA ID1
  As a financial-grade OpenID Provider targeting FAPI 2.0 and FAPI-CIBA certification
  I want every normative FAPI 2.0 SP, FAPI 2.0 MS, DPoP, mTLS, PAR, JAR, JARM, and FAPI-CIBA certification module verified
  So that high-value APIs and decoupled authentication flows satisfy strict OIDF certification invariants

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with active user "alice@acme.test"

  # ── FAPI 2.0 SP & MS — JAR, PAR, PKCE, Response Modes & JARM ────────────

  @happy-path @edge-case @oidf-certification
  Scenario: Pass FAPI 2.0 positive JAR, PAR, clock skew, 64-char nonce, duplicate kid, and RAR combination certification modules
    Given a client "fapi-ms" under "fapi2-message-signing" with multi-key JWKS sharing a "kid" across keys distinguished by "use"/"alg" and "use_mtls_endpoint_aliases": true
    When "fapi-ms" pushes a signed JAR ("typ": "oauth-authz-req+jwt", "aud": ["https://id.acme.test", "https://other.example"], "nbf" 8 seconds in the future, 64-character "nonce", omitted "state", reversed scope order, and NO duplicate outer form parameters) to POST "/oauth/par"
    Then POST "/oauth/par" must succeed with status 201 and select the matching JWK despite duplicate "kid"
    When "fapi-ms" also sends a valid FAPI 2.0 PAR + JAR + JARM + RAR ("authorization_details") + OIDC "claims" request
    Then the server must process RAR and identity claims cleanly and return a signed JARM response
    When the user denies consent on a FAPI 2.0 Message Signing flow
    Then "error=access_denied" must be wrapped inside the signed JARM JWT with no outer "iss" parameter

  @negative @security @oidf-certification
  Scenario Outline: Enforce FAPI 2.0 JAR and PAR negative certification modules
    Given a client configured under FAPI 2.0 ("fapi2-security-profile" or "fapi2-message-signing")
    When the client triggers FAPI PAR/JAR negative case "<case>"
    Then the server must reject the request with the required OAuth/HTTP error

    Examples:
      | case                                                                      |
      | GET or PUT /oauth/par returns 405 Method Not Allowed                      |
      | unsigned plain PAR request under fapi2-message-signing                    |
      | JAR request object without exp claim                                      |
      | JAR request object without nbf claim                                      |
      | expired JAR request object                                                |
      | JAR request object with nbf more than 60 minutes in the past              |
      | JAR request object with nbf more than 60 seconds in the future            |
      | JAR request object with aud set to token or PAR endpoint URL              |
      | JAR request object signed by another client's key                         |
      | JAR request object omitting redirect_uri                                  |
      | PAR request omitting redirect_uri even with 1 registered URI              |
      | PAR request with unregistered redirect_uri returns 400 JSON               |
      | PAR request omitting PKCE S256 or using PKCE plain                        |
      | request_uri nested inside signed JAR request pushed to /oauth/par         |
      | response_type code id_token or code token or code id_token token          |
      | response_mode form_post.jwt when client registered only query.jwt         |
      | public client (auth method none) attempting FAPI 2.0 flow                 |

  @security @edge-case @oidf-certification
  Scenario: Enforce outer-vs-inner JAR state/nonce isolation, no CORS on /oauth/authorize, and strict HTTP 303 redirects
    Given a FAPI 2.0 Message Signing client pushing a signed JAR request
    When "state" is sent only outside the signed JAR request object
    Then the authorization response must NOT echo that outer "state"
    When conflicting "state" or "nonce" values appear outside vs inside the signed JAR request object
    Then the server must either reject the conflict or use strictly the signed inner values
    When a browser sends "Origin: https://app.acme.test" to GET "/oauth/authorize" or OPTIONS "/oauth/authorize"
    Then the response must NOT include "Access-Control-Allow-Origin"
    When POST "/login" and POST "/consent" redirect during authorization
    Then every redirect status must be 303 See Other and never 307 Temporary Redirect

  # ── FAPI 2.0 Token Endpoint, private_key_jwt, mTLS & DPoP Certification ─

  @negative @security @oidf-certification
  Scenario Outline: Enforce FAPI 2.0 token endpoint, client_assertion, code TTL, and holder-of-key negative certification modules
    Given a client configured under FAPI 2.0
    When the client triggers token-endpoint negative case "<case>"
    Then POST "/oauth/token" must reject the request with 400 or 401

    Examples:
      | case                                                                    |
      | omitted code_verifier when PKCE challenge was sent                      |
      | expired authorization code past the 60-second FAPI TTL cap              |
      | mismatched form client_id vs authenticated mTLS or private_key_jwt client |
      | omitted client_assertion or wrong client_assertion_type                 |
      | client_assertion signed with RS256 instead of PS256/ES256/EdDSA         |
      | client_assertion with exp 5 minutes in the past                         |
      | client_assertion with aud as token URL, PAR URL, or JSON array          |
      | client_assertion missing sub, jti, or exp, or with iss != sub           |
      | client_assertion with nbf more than 60 seconds in the future            |
      | mTLS-authenticated client with dpop_bound_access_tokens omitting DPoP   |

  @happy-path @negative @security @oidf-certification
  Scenario: Pass FAPI 2.0 DPoP clock skew, PAR header binding, dpop_jkt conflict, query/fragment htu rejection, and scheme case-insensitivity
    Given a FAPI 2.0 client using DPoP
    When the client sends a DPoP proof at POST "/oauth/par" without an explicit "dpop_jkt"
    Then the authorization code must be bound to that PAR DPoP key and redeeming with the same key must succeed while redeeming with a different key must fail
    When the client sends BOTH a "DPoP" proof header AND a conflicting "dpop_jkt" parameter at POST "/oauth/par"
    Then POST "/oauth/par" must fail immediately with 400 "invalid_dpop_proof"
    When the client sends a DPoP proof with "iat" 10 seconds in the past or 10 seconds in the future
    Then both proofs must be accepted within clock skew tolerance
    When the client sends a DPoP proof with "iat" > 60 seconds in the future, "htu" containing "?query" or "#fragment", "typ": "JWT", missing "jti"/"htm"/"htu"/"iat"/"jwk", symmetric "kty": "oct", or "alg": "RS256" under FAPI 2.0
    Then every invalid proof must fail with 400 "invalid_dpop_proof"
    When the client calls GET "/oauth/userinfo" using lowercase "Authorization: dpop <token>" (or "bearer <token>" for mTLS-bound)
    Then the case-insensitive authorization scheme must be accepted
    When the client calls GET "/oauth/userinfo" with a DPoP-bound token and wrong or missing "ath" in the DPoP proof, or an unbound token under the "DPoP" scheme
    Then GET "/oauth/userinfo" must fail with 401

  # ── FAPI-CIBA ID1 OP Certification Modules (Poll, Ping, Push) ───────────

  @happy-path @oidf-certification
  Scenario: Pass FAPI-CIBA discovery, signed JAR request (string and numeric requested_expiry), id_token_hint, acr_values, and error_description charset hygiene
    Given CIBA is enabled globally
    When a client fetches GET "/.well-known/openid-configuration"
    Then discovery must advertise "backchannel_authentication_endpoint", "backchannel_token_delivery_modes_supported", "backchannel_authentication_request_signing_alg_values_supported", "backchannel_user_code_parameter_supported": false, and "urn:openid:params:grant-type:ciba"
    When a confidential CIBA poll client pushes signed ES256 "request" JWTs to POST "/oauth/bc-authorize" with "requested_expiry" as string "120" and as number 120, an expired validly signed "id_token_hint", "acr_values", reversed scope order, and an unknown parameter "extra=1"
    Then both requests must succeed returning "auth_req_id" using only "[A-Za-z0-9._-]" with "expires_in" <= 120 and echoing achieved "acr" in the issued ID token
    When any CIBA, OAuth, or OIDC endpoint returns an "error_description"
    Then every character in "error_description" must belong strictly to RFC 6749 printable ASCII (%x20-21 / %x23-5B / %x5D-7E) with no double quotes or control characters

  @negative @security @oidf-certification
  Scenario Outline: Enforce FAPI-CIBA signed request, hint, client_notification_token, registration, and cross-client negative modules
    Given CIBA is enabled globally
    When a client triggers CIBA negative case "<case>"
    Then the server must reject the request with the expected CIBA/OAuth error

    Examples:
      | case                                                                    |
      | zero hints (neither login_hint, id_token_hint, nor login_hint_token)    |
      | missing openid scope on /oauth/bc-authorize                             |
      | id_token_hint signed by wrong key or aud not containing client          |
      | client_notification_token > 1024 chars or non-b64token characters       |
      | unsigned request when backchannel_authentication_request_signing_alg set |
      | signed CIBA request with alg=none, RS256 (FAPI), or wrong client key    |
      | signed CIBA request missing exp, nbf, iat, jti, iss, or aud             |
      | signed CIBA request with exp-nbf > 60m or nbf > 60m in the past         |
      | authentication parameters sent outside signed CIBA request JWT          |
      | client_assertion at /oauth/bc-authorize with wrong aud or replayed jti  |
      | another client polling Client 1's auth_req_id -> 400 invalid_grant      |
      | registering ping/push client without HTTPS notification endpoint        |

  @happy-path @negative @security @oidf-certification
  Scenario: Pass all 5 CIBA Ping notification endpoint response modules and Push rt_hash / error callback modules
    Given CIBA is enabled globally with a ping client and a push client
    When the ping client's notification endpoint returns HTTP 204 or HTTP 200 with a JSON response body
    Then the OP must treat both as delivered and allow the ping client to redeem tokens at POST "/oauth/token"
    When the ping client's notification endpoint returns HTTP 401, HTTP 403, or HTTP 302 redirect to another URL
    Then the OP must never follow the 302 redirect and must handle permanent 401/403 rejections without infinite retry
    When a push client's CIBA request includes "offline_access" and is approved
    Then the pushed ID token must contain "at_hash", "urn:openid:params:jwt:claim:auth_req_id", and "urn:openid:params:jwt:claim:rt_hash", and the initial ack must omit "interval"
    When a push client's CIBA request is denied or expires
    Then the OP must POST an error callback carrying "auth_req_id" and "error" ("access_denied" or "expired_token") to the notification endpoint
