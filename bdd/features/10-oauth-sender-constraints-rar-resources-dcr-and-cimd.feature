@domain-oauth @domain-security
Feature: DPoP, Mutual TLS, Rich Authorization Requests (RAR), Resource Indicators, DCR, and CIMD
  As an OAuth 2.1 security architect
  I want sender-constrained tokens (DPoP & mTLS), structured RAR grants, RFC 8707 audience binding, RFC 7591/7592 DCR, and per-org CIMD
  So that access tokens are cryptographically bound, least-privileged, and clients are safely onboarded

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organizations "Acme" and "Globex"

  # ── DPoP (RFC 9449) ─────────────────────────────────────────────────────

  @happy-path @security
  Scenario: Issue DPoP-bound access and refresh tokens with server nonces and verify proof on refresh and UserInfo
    Given global setting "dpop.requireNonce" is true
    And client "dpop-app" has "dpop_bound_access_tokens": true
    When "dpop-app" calls POST "/oauth/token" with a valid DPoP proof lacking a server nonce
    Then the response status should be 400 with error "use_dpop_nonce" and a fresh "DPoP-Nonce" header
    When "dpop-app" retries POST "/oauth/token" including that "DPoP-Nonce" in the DPoP proof
    Then the response status should be 200 with "token_type": "DPoP" and access token claim "cnf.jkt" equal to the proof key thumbprint
    When "dpop-app" refreshes using a DPoP proof signed by a different key
    Then the response status should be 400 with error "invalid_dpop_proof"
    And the original refresh token should NOT be rotated or burned by the mismatched proof

  @negative @security
  Scenario: Reject invalid DPoP proofs (replayed jti, wrong htm/htu, stale iat, alg none/HS256, private JWK, multiple headers)
    When a client submits a DPoP proof with "alg": "none" or "alg": "HS256"
    Then the response status should be 400 with error "invalid_dpop_proof"
    When a client submits a DPoP proof whose embedded "jwk" contains private member "d"
    Then the response status should be 400 with error "invalid_dpop_proof"
    When a client submits a DPoP proof with mismatched "htm" or "htu"
    Then the response status should be 400 with error "invalid_dpop_proof"
    When a client submits a DPoP proof with "iat" older than proofMaxAgeSeconds
    Then the response status should be 400 with error "invalid_dpop_proof"
    When a client submits two "DPoP" headers in the same request
    Then the response status should be 400 with error "invalid_dpop_proof"
    When a client replays a previously accepted DPoP proof "jti" within its validity window
    Then the response status should be 400 with error "invalid_dpop_proof"

  @edge-case @security
  Scenario: Bind authorization code to dpop_jkt from PAR or authorize and enforce key match on redemption
    When "dpop-app" pushes a PAR request with "dpop_jkt" set to thumbprint J1
    And later attempts to redeem the authorization code with a DPoP proof signed by key J2
    Then the token response should fail with 400 "invalid_dpop_proof"

  # ── Mutual TLS (RFC 8705) ───────────────────────────────────────────────

  @happy-path @security
  Scenario: Authenticate clients with tls_client_auth and self_signed_tls_client_auth and issue certificate-bound tokens
    Given global setting "mtls.enabled" is true with a trusted client CA and "mtlsBaseUrl" configured
    And confidential client "mtls-pki" uses "tls_client_auth" with "tls_client_auth_subject_dn" and "tls_client_certificate_bound_access_tokens": true
    And confidential client "mtls-self" uses "self_signed_tls_client_auth" with its certificate pinned in "jwks" x5c
    When "mtls-pki" calls POST "/oauth/token" presenting a CA-signed client certificate matching its subject DN
    Then the response status should be 200 and the access token should carry "cnf.x5t#S256" matching the leaf certificate DER SHA-256
    When "mtls-self" calls POST "/oauth/token" presenting its pinned self-signed client certificate
    Then the response status should be 200 with "cnf.x5t#S256"
    When discovery GET "/.well-known/openid-configuration" is fetched
    Then the document should advertise "mtls_endpoint_aliases" under "mtlsBaseUrl"

  @negative @security
  Scenario: Reject missing or mismatched client certificates, untrusted proxy headers, and mTLS when disabled
    Given global setting "mtls.enabled" is true with "mtls.clientCertificateHeader" set and "trustedProxies" containing "10.0.0.1"
    When an untrusted peer sends a forged client certificate header to POST "/oauth/token" for "mtls-pki"
    Then the header should be ignored and authentication should fail with 401 "invalid_client"
    When a caller presents a certificate-bound access token to GET "/oauth/userinfo" without the bound client certificate
    Then the response status should be 401
    When a caller attempts to refresh a certificate-bound refresh family with a different client certificate
    Then the response status should be 400 with error "invalid_grant"
    Given global setting "mtls.enabled" is false
    When a client presents a TLS client certificate to authenticate via "tls_client_auth"
    Then the certificate should never be read and authentication should fail

  # ── Rich Authorization Requests (RAR, RFC 9396) ─────────────────────────

  @happy-path @security
  Scenario: Validate registered RAR types, enforce explicit consent, narrow on token request, and filter by audience
    Given organization "Acme" registers RAR type "payment_initiation" with JSON Schema requiring "amount" and "currency" and default location "https://payments.acme.test"
    When "web-app" requests authorization with valid "authorization_details" for "payment_initiation"
    Then explicit user consent displaying the payment details should always be required even if prior consent exists
    When "web-app" redeems the code requesting resource "https://payments.acme.test" with a subset of actions
    Then the access token and token response should include the narrowed "authorization_details"
    When "web-app" exchanges for a different resource "https://other.acme.test" not in locations
    Then "payment_initiation" should be filtered out of the access token's "authorization_details"

  @negative @edge-case
  Scenario: Reject unregistered RAR types, schema violations, oversized payloads, and widening during narrowing
    When "web-app" sends "authorization_details" with an unregistered type "unknown_type"
    Then the server should reject the request with error "invalid_authorization_details"
    When "web-app" sends more than 20 entries, depth > 16, or > 16 KiB in "authorization_details"
    Then the server should reject the request with error "invalid_authorization_details"
    When "web-app" attempts to narrow "payment_initiation" at POST "/oauth/token" by omitting the granted "amount" field
    Then the response status should be 400 with error "invalid_authorization_details"

  # ── Resource Indicators (RFC 8707) ──────────────────────────────────────

  @happy-path @negative @cross-tenant @rbac @bdd-live
  Scenario: Register global and organization resources, bind token audience, and refuse unregistered, cross-org, or unauthorized targets
    Given a platform operator registers global resource "https://global.acme.test/api" via POST "/admin/resources" and lists GET "/admin/resources"
    And an admin of "Acme" registers resource "https://api.acme.test/v1" via POST "/organizations/current/resources"
    When a regular organization Owner (non-operator) attempts POST or DELETE "/admin/resources"
    Then the response status should be 403
    When a client of "Acme" requests a token with resource "https://api.acme.test/v1" or "https://global.acme.test/api"
    Then the issued access token "aud" claim should match the requested resource
    When a client of "Globex" requests a token with resource "https://api.acme.test/v1"
    Then the response status should be 400 with error "invalid_target"
    When an admin attempts to register a resource URL containing a fragment "https://api.acme.test/#frag"
    Then the response status should be 400
    When the platform operator deletes "https://global.acme.test/api" via DELETE "/admin/resources"
    Then subsequent token requests targeting "https://global.acme.test/api" should fail with 400 "invalid_target"

  # ── Admin OAuth Client Management & Client Policy ───────────────────────

  @happy-path @negative @rbac @cross-tenant
  Scenario: Manage organization OAuth clients, rotate client secrets, and configure client policies with strict RBAC and tenant isolation
    Given an "Owner" of "Acme" and a platform operator "op@platform.test"
    When the owner creates a confidential client via POST "/admin/organizations/{Acme_id}/clients", reads GET "/admin/organizations/{Acme_id}/clients/{client_id}", updates PUT "/admin/organizations/{Acme_id}/clients/{client_id}", and rotates its secret via POST "/admin/organizations/{Acme_id}/clients/{client_id}/rotate-secret"
    Then each operation should succeed and immediately invalidate the previous client secret
    When the owner calls DELETE "/admin/organizations/{Acme_id}/clients/{client_id}"
    Then the client should be deleted and subsequent token requests for that client should fail with 401
    When the owner of "Acme" attempts GET or POST "/admin/organizations/{Globex_id}/clients"
    Then the response status should be 404
    When a "Member" or "Viewer" of "Acme" attempts POST "/admin/organizations/{Acme_id}/clients"
    Then the response status should be 403
    When "op@platform.test" reads GET "/admin/oauth-clients/{client_id}/policy" and updates PUT "/admin/oauth-clients/{client_id}/policy" setting "firstParty", "allOrganizations", "requirePkce", "webOrigins", and token lifetimes
    Then the policy changes should persist and take effect on authorization and token endpoints
    When a non-operator organization Owner attempts GET or PUT "/admin/oauth-clients/{client_id}/policy"
    Then the response status should be 403

  # ── Dynamic Client Registration & Management (RFC 7591 & RFC 7592) ──────

  @happy-path @security @bdd-live
  Scenario: Register, read, update, and delete a client using an Initial Access Token and Registration Access Token
    Given deployment registration policy is "initial-access-token"
    And an admin of "Acme" mints an initial access token at POST "/admin/organizations/{Acme_id}/initial-access-tokens"
    When a client submits POST "/oauth/register" with that initial access token
    Then the response status should be 201 with "client_id", "registration_access_token", "registration_client_uri", and "Cache-Control: no-store"
    When the client reads GET "/oauth/register/{client_id}" with its registration access token
    Then the response status should be 200
    When the client updates PUT "/oauth/register/{client_id}" with updated client_name
    Then the response status should be 200
    When the client calls DELETE "/oauth/register/{client_id}"
    Then the response status should be 204
    And subsequent GET "/oauth/register/{client_id}" should return 401
    When an admin lists GET "/admin/organizations/{Acme_id}/initial-access-tokens" and revokes an unused token via DELETE "/admin/organizations/{Acme_id}/initial-access-tokens/{token_id}"
    Then calling POST "/oauth/register" with the revoked initial access token should fail with status 401

  @negative @security @cross-tenant
  Scenario: Enforce open registration restrictions, disabled policy, software statements, and cross-client RAT isolation
    Given deployment registration policy is "disabled"
    When a caller submits POST "/oauth/register"
    Then the response status should be 403 with error "access_denied"
    And discovery metadata should omit "registration_endpoint"
    Given deployment registration policy is "open"
    When an unauthenticated caller attempts POST "/oauth/register" requesting grant "client_credentials" or administrative scope "admin"
    Then the server should refuse the privileged grant or strip administrative scopes
    Given dynamic clients C1 and C2 with registration access tokens RAT1 and RAT2
    When RAT1 is presented to GET "/oauth/register/{C2_id}"
    Then the response status should be 403 with error "access_denied"
    When C1 calls PUT "/oauth/register/{C1_id}" attempting to overwrite server-assigned fields ("registration_access_token", "registration_client_uri", "client_id_issued_at") or a mismatched "client_id"
    Then the response status should be 400
    When C1 sends unsupported HTTP method PATCH "/oauth/register/{C1_id}"
    Then the response status should be 405 Method Not Allowed
    Given global setting "clients.registration.requireSoftwareStatement" is true with a trusted softwareStatementIssuer
    When a client calls POST "/oauth/register" without a software_statement or signed by an untrusted issuer
    Then the response status should be 400 with error "unapproved_software_statement"
    When a client calls POST "/oauth/register" with a malformed software_statement JWT
    Then the response status should be 400 with error "invalid_software_statement"
    When a client calls POST "/oauth/register" with a valid signed software_statement whose claims conflict with outer body fields
    Then the software_statement claims must override the outer request body

  # ── Client ID Metadata Documents (CIMD per Organization) ────────────────

  @happy-path @edge-case
  Scenario: Resolve and cache a valid HTTPS CIMD document per organization respecting domain allowlist and Cache-Control
    Given "Acme" enables CIMD with domain allowlist ["app.partner.test"]
    And "https://app.partner.test/client.json" serves a valid metadata document with "Cache-Control: max-age=600"
    When a browser initiates GET "/oauth/authorize" for organization "Acme" with client_id "https://app.partner.test/client.json"
    Then the server should fetch, validate, and cache the metadata document
    When a second request arrives within the cache lifetime
    Then the server should serve from cache while re-validating against the active organization's policy
    When "https://app.partner.test/nostore.json" returns "Cache-Control: no-store"
    Then the document should be used for the request and not cached

  @negative @security @cross-tenant
  Scenario: Reject CIMD when disabled, when domain is disallowed for the organization, or when pointing to private SSRF addresses
    Given "Globex" keeps CIMD disabled while "Acme" enables it only for "app.partner.test"
    When a request targets "Globex" with client_id "https://app.partner.test/client.json"
    Then the server should refuse the CIMD client
    When a request targets "Acme" with client_id "https://untrusted.other.test/client.json"
    Then the server should refuse the CIMD client before reading any cache entry
    When a request targets "Acme" with client_id "https://169.254.169.254/latest/meta-data" or plain "http://app.partner.test/client.json"
    Then the server should refuse the CIMD client
