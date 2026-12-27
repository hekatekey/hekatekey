@domain-oauth @domain-security
Feature: FAPI 2.0 Security & Message Signing Profiles, JWS Cryptographic Hardening, Pairwise Subjects, and Custom Domains
  As a financial-grade relying party and security architect
  I want FAPI 2.0 compliance, strict JWS verification, pairwise subject isolation, custom-domain tenant routing, and deep SSRF resistance
  So that high-assurance deployments resist token theft, algorithm confusion, cross-RP correlation, and network pivoting

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organizations "Acme" and "Globex"

  # ── FAPI 2.0 Security Profile & Message Signing Profile ─────────────────

  @happy-path @security
  Scenario: Complete full FAPI 2.0 Message Signing flow with PAR, signed JAR, PKCE S256, JARM, private_key_jwt, DPoP, and x-fapi-interaction-id
    Given a client "fapi-bank" configured under "fapi2-message-signing" with ES256 JWKS and "dpop_bound_access_tokens": true
    When "fapi-bank" authenticates via private_key_jwt and pushes a signed JAR request (aud=issuer, exp-nbf <= 60m, unique jti) to POST "/oauth/par" with PKCE S256 and DPoP proof
    Then POST "/oauth/par" should succeed with status 201 and "expires_in" < 600
    When the user authorizes and the server responds with a signed JARM "query.jwt" response
    And "fapi-bank" exchanges the code at POST "/oauth/token" with matching PKCE verifier, private_key_jwt, and DPoP proof
    And "fapi-bank" calls GET "/oauth/userinfo" sending header "x-fapi-interaction-id: fapi-trace-42"
    Then all steps should succeed with PS256 or ES256 signatures and UserInfo should echo "x-fapi-interaction-id: fapi-trace-42"
    When "fapi-bank" calls GET "/oauth/userinfo" without "x-fapi-interaction-id"
    Then the response should return a freshly generated UUIDv4 "x-fapi-interaction-id"

  @negative @security
  Scenario Outline: Enforce strict FAPI 2.0 refusals across auth methods, sender constraints, algorithms, and grants
    Given a client configured under the FAPI 2.0 profile
    When the client attempts violation "<violation>"
    Then the server should reject the request

    Examples:
      | violation                                                        |
      | authorize directly without PAR request_uri                       |
      | omit PKCE S256 even as a confidential OIDC client                |
      | authenticate with client_secret_basic or client_secret_post      |
      | request token without either DPoP proof or mTLS certificate      |
      | use query or fragment response_mode under fapi2-message-signing  |
      | sign JAR request object with RS256 or HS256 instead of PS256/ES256/EdDSA |
      | submit JAR request object with exp minus nbf exceeding 60 minutes |
      | submit JAR request object with aud other than exact issuer       |
      | use grant_type password under FAPI 2.0                           |
      | register CIBA push delivery mode under FAPI 2.0                  |

  # ── JWS / JWT Cryptographic Attack Resistance ───────────────────────────

  @security @negative
  Scenario Outline: Reject cryptographic JWS/JWT attacks across token, JAR, client_assertion, DPoP, and UserInfo verification
    When a verifier receives a JWS exhibiting attack "<attack>"
    Then verification must fail closed without leaking verification internals

    Examples:
      | attack                                                           |
      | header alg set to none with empty signature                      |
      | key-confusion using RSA public key bytes as HS256 HMAC secret    |
      | header alg ES256 mismatched against an RS256 JWK                 |
      | unsupported critical header extension in crit                    |
      | compact JWS exceeding 64 KiB maximum size                        |
      | non-canonical base64url encoding with padding or whitespace      |
      | tampered payload or truncated signature                          |

  @edge-case @security
  Scenario: Compute at_hash and c_hash using SHAKE256 for post-quantum ML-DSA ID tokens
    Given a client receiving an ID token signed with "ML-DSA-65" or "ML-DSA-87"
    When the server issues an ID token accompanied by an access token (e.g., CIBA push or OIDC token response)
    Then "at_hash" should be computed with SHAKE256 per OpenID Connect post-quantum token hash rules

  # ── Pairwise Subject Identifiers (OIDC Core §8.1) ───────────────────────

  @happy-path @security
  Scenario: Issue distinct pairwise subjects across sectors and identical subjects within a shared sector across all OIDC endpoints
    Given clients "rp-sector-a1" and "rp-sector-a2" sharing sector_identifier_uri "https://sector-a.test/uris.json" with subject_type "pairwise"
    And client "rp-sector-b" with sector_identifier_uri "https://sector-b.test/uris.json" and subject_type "pairwise"
    When "alice@acme.test" signs in to "rp-sector-a1", "rp-sector-a2", and "rp-sector-b"
    Then "rp-sector-a1" and "rp-sector-a2" should receive the exact same pairwise "sub" (distinct from Alice's raw UUID)
    And "rp-sector-b" should receive a different pairwise "sub"
    And UserInfo, CIBA id_token_hint resolution, RP-Initiated Logout id_token_hint, and Back-Channel Logout tokens for each client should use that client's exact pairwise "sub"

  @negative @security
  Scenario: Reject pairwise client registration or CIMD resolution when sector_identifier_uri omits any redirect_uri
    When a client registers with subject_type "pairwise" and a "sector_identifier_uri" whose JSON array does not contain all registered redirect_uris
    Then registration should fail with 400 "invalid_client_metadata"

  # ── Custom Domains per Organization ─────────────────────────────────────

  @happy-path @negative @cross-tenant @security
  Scenario: Resolve organization from configured customDomain Host header while enforcing uniqueness and preventing tenant spoofing
    Given organization "Acme" configures customDomain "auth.acme.example"
    When a browser navigates to GET "/oauth/authorize" with Host "auth.acme.example" for a multi-org client
    Then the server should resolve organization "Acme" automatically from the Host header
    When organization "Globex" attempts to claim the already-taken customDomain "auth.acme.example"
    Then settings validation or concurrent CAS should reject the duplicate customDomain
    When a single-org client of "Globex" is called with Host "auth.acme.example"
    Then the server should reject the cross-organization mismatch

  # ── Deep Outbound SSRF, DNS Rebinding, Proxy Mappings & Custom CAs ──────

  @security @negative
  Scenario Outline: Block special-use IPv4, IPv6, IPv4-mapped IPv6, and cloud metadata endpoints across all outbound fetchers
    When an outbound third-party fetch (CIMD, jwks_uri, request_uri, OIDC broker, SAML metadata, SSF push, CIBA notification, or back-channel logout) targets "<target_url>"
    Then the post-DNS SSRF guard must block the request before connecting

    Examples:
      | target_url                                         |
      | https://127.0.0.1/metadata                         |
      | https://10.0.0.1/internal                          |
      | https://100.64.0.1/cgnat                           |
      | https://169.254.169.254/latest/meta-data/          |
      | https://168.63.129.16/machine                      |
      | https://[::1]/loopback                             |
      | https://[::ffff:127.0.0.1]/mapped-loopback         |
      | https://[::ffff:169.254.169.254]/mapped-metadata   |
      | https://0.0.0.0/unspecified                        |
      | http://external.example.com/plaintext              |

  @security @edge-case
  Scenario: Prevent broad CIDR allowlists from unlocking cloud metadata IPs and refuse HTTP redirects on outbound security fetches
    Given "[outbound].allowed_private_hosts" contains broad CIDR "0.0.0.0/0" or "169.254.0.0/16"
    When an outbound third-party fetch targets "https://169.254.169.254/latest/meta-data/"
    Then the SSRF guard must STILL block the cloud metadata IP unless that exact IP is explicitly listed
    When an allowed external HTTPS endpoint responds with a 302 redirect to "https://127.0.0.1/secret"
    Then the outbound client must refuse to follow the redirect
