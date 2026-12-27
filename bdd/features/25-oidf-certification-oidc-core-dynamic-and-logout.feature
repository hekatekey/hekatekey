@domain-oauth @domain-oidc @oidf-certification
Feature: OpenID Foundation Certification — OIDC Core (Config, Basic, Form Post, Dynamic, 3rd-Party Login), Logout, and Session Management
  As an OpenID Connect Provider targeting official OpenID Foundation certification
  I want every normative OIDC Core, Dynamic OP, Form Post, 3rd-Party Initiated Login, Logout, and Session Management certification test module verified end-to-end
  So that any compliant relying party interoperates cleanly across positive, edge, and negative certification flows

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with active user "alice@acme.test" and registered OIDC clients

  # ── OIDC Core Config, Basic & Form Post OP Certification Modules ────────

  @happy-path @oidf-certification
  Scenario: Pass OIDC Discovery, POST /oauth/authorize, unknown parameters, alternate scope order, display, locales, login_hint, and voluntary acr_values
    When a client fetches GET "/.well-known/openid-configuration"
    Then "issuer" must match the discovery base URL exactly with no trailing slash mismatch
    And "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported" (including "RS256", excluding "none"), "scopes_supported" (including "openid"), "claims_supported", "token_endpoint_auth_methods_supported", and "jwks_uri" (with no duplicate kids) must all be valid
    When a client initiates authorization via POST "/oauth/authorize" with Content-Type "application/x-www-form-urlencoded", unrecognized extra parameter "extra=foo", reversed scope order "email profile openid", "login_hint=alice@acme.test", "display=popup", "claims_locales=en-US", unsupported "ui_locales=xx-XX", and voluntary "acr_values=urn:unknown:acr"
    Then the authorization request must succeed without error and issue a valid authorization code and ID token carrying "kid" present in JWKS

  @happy-path @edge-case @oidf-certification
  Scenario: Support authorization code flow without nonce, confidential PKCE nonce exception, and reject unsolicited code_verifier
    When a client initiates GET "/oauth/authorize" with PKCE S256 and NO "nonce" parameter
    Then authorization must succeed and the issued ID token must omit the "nonce" claim
    Given a confidential OIDC client with policy "requirePkce": false
    When the client authorizes with scope "openid", a "nonce", and NO "code_challenge"
    Then redeeming the code without "code_verifier" must succeed
    When that same client sends an unsolicited "code_verifier" for a code issued without a "code_challenge"
    Then POST "/oauth/token" must reject the downgrade attempt with 400 "invalid_grant"

  @happy-path @edge-case @oidf-certification
  Scenario: Enforce prompt=none logged-in success, prompt=login auth_time refresh, prompt=consent re-prompt, max_age=1, max_age=10000, default_max_age, and require_auth_time
    Given "alice@acme.test" has an active session with prior consent for "web-app" and auth_time T0
    When "web-app" calls GET "/oauth/authorize" with "prompt=none" and valid "id_token_hint" matching Alice
    Then the OP must silently redirect with a code without showing login or consent pages
    When "web-app" calls GET "/oauth/authorize" with "max_age=10000" while the session age is under 10000 seconds
    Then the OP must NOT force re-authentication and the ID token must contain "auth_time" equal to T0
    When more than 1 second elapses and "web-app" calls GET "/oauth/authorize" with "max_age=1"
    Then the OP must force re-authentication and return an ID token with "auth_time" strictly greater than T0
    When "web-app" calls GET "/oauth/authorize" with "prompt=login"
    Then the OP must force re-authentication and advance "auth_time"
    When "web-app" calls GET "/oauth/authorize" with "prompt=consent"
    Then the OP must display the consent page even though prior consent exists
    Given a client registered with "require_auth_time": true or "default_max_age": 3600
    Then every ID token issued to that client must include "auth_time"

  @happy-path @oidf-certification
  Scenario: Enforce OIDC claims parameter, individual scope-to-claim mappings, POST UserInfo Bearer header, RS256 ID/UserInfo signing, and non-OIDC code flow
    Given "alice@acme.test" has profile, email, address, and phone attributes populated
    When a client requests GET "/oauth/authorize" with OIDC JSON parameter "claims" requesting essential "email" in id_token and essential "name" in userinfo plus an unknown claim
    Then the ID token must include "email", UserInfo must include "name", and the unknown claim must not cause an error
    When clients request scopes "openid email", "openid address", "openid phone", and "openid profile email address phone"
    Then UserInfo must release only the claims corresponding to each granted scope set and match ID token "sub" exactly
    When a client calls POST "/oauth/userinfo" with "Authorization: Bearer <token>" and an empty body
    Then the response status must be 200 with matching claims
    Given a dynamic client registered with "id_token_signed_response_alg": "RS256" and "userinfo_signed_response_alg": "RS256"
    Then both the ID token and UserInfo JWT must be signed with RS256 and carry matching "iss", "aud", and "sub"
    When a client completes authorization WITHOUT scope "openid"
    Then the token response must omit "id_token"

  @negative @security @oidf-certification
  Scenario: Enforce OP-Response-Missing, OP-OAuth-2nd-30s replay revocation, form_post error HTML escaping, and client_secret_post auth on code redemption
    When "web-app" calls GET "/oauth/authorize" omitting "response_type"
    Then the server must redirect with error "invalid_request", echoed "state", and "iss"
    When "web-app" redeems authorization code C1 and replays C1 after 30 seconds have elapsed
    Then the replay must still fail with 400 "invalid_grant" and revoke the access and refresh tokens issued from C1
    When a client using "response_mode=form_post" triggers an authorization error with special characters in "state"
    Then the server must return a 200 HTML auto-submit POST form with "Cache-Control: no-store", "Pragma: no-cache", CSP nonce, and HTML-escaped hidden inputs for "error", "error_description", "state", and "iss"
    Given a client registered with "token_endpoint_auth_method": "client_secret_post"
    When the client redeems a code using form body "client_id" and "client_secret"
    Then redemption must succeed, while presenting HTTP Basic auth instead must fail with 401 "invalid_client"

  # ── OIDC Dynamic OP & 3rd-Party Initiated Login Certification Modules ───

  @happy-path @negative @oidf-certification
  Scenario: Enforce OIDC Dynamic OP redirect_uri rules (missing, query OK/mismatch/added, case sensitivity, fragment rejection) and metadata URIs
    Given a client registered with redirect_uri "https://rp.acme.test/Callback?dummy1=lorem&dummy2=ipsum"
    When the client calls GET "/oauth/authorize" with that exact redirect_uri
    Then the redirect must preserve "dummy1=lorem&dummy2=ipsum" and append "code", "state", and "iss" with "&"
    When the client calls GET "/oauth/authorize" omitting "redirect_uri", or changing "dummy1=other", or adding "&extra=1", or changing "/Callback" to "/callback"
    Then every invalid request must render an HTML error page without redirecting
    When a client attempts DCR POST "/oauth/register" with a redirect_uri containing "#fragment", or non-HTTPS "logo_uri"/"policy_uri"/"tos_uri" (e.g., "javascript:alert(1)"), or BOTH "jwks" and "jwks_uri"
    Then registration must fail with 400 ("invalid_redirect_uri" or "invalid_client_metadata")
    When a client registers valid HTTPS "logo_uri", "policy_uri", "tos_uri", and "initiate_login_uri"
    Then registration must succeed and echo those URIs
    When a client registers a non-HTTPS "initiate_login_uri" (OP-3rd_party-init-login-nohttps)
    Then registration must fail with 400 "invalid_client_metadata"

  @happy-path @negative @oidf-certification
  Scenario: Support remote jwks_uri with RP key rotation refetch and remote HTTPS request_uri verification
    Given a confidential client registered with HTTPS "jwks_uri" and registered "request_uris"
    When the client rotates its signing key at "jwks_uri" to a new "kid" and submits a refresh_token grant with "private_key_jwt" signed by the new key
    Then the OP must refetch "jwks_uri" on the unseen "kid" and accept the rotated key (OP-Rotation-RP-Sig)
    When the client initiates GET "/oauth/authorize" with a registered HTTPS "request_uri" hosting a signed RS256 request object containing "redirect_uri"
    Then the OP must fetch, verify, and honor the inner "redirect_uri"
    When "request_uri" is unregistered (with require_request_uri_registration true), uses plain HTTP, hosts an unsigned alg=none object, or returns an HTTP error
    Then authorization must fail with "invalid_request_uri" or "invalid_request_object"

  # ── OIDC RP-Initiated, Front-Channel, Back-Channel Logout & Session Mgmt ─

  @happy-path @negative @oidf-certification
  Scenario: Pass all OIDC RP-Initiated Logout certification matrix variations including form-encoded POST logout
    Given "alice@acme.test" is signed in to "web-app" with registered post_logout_redirect_uri "https://app.acme.test/bye"
    When the browser submits form-encoded POST "/oauth/logout" with valid "id_token_hint", "post_logout_redirect_uri", and "state=p1"
    Then the server must store the request, redirect via 303 to GET "/oauth/logout?request=...", and complete logout cleanly
    When GET "/oauth/logout" is called with no parameters at all, or with only "state=s1", or with valid "id_token_hint" and NO "post_logout_redirect_uri"
    Then the user must be able to sign out and remain on the OP signed-out page without redirecting
    When GET "/oauth/logout" is called with valid "id_token_hint" and registered "post_logout_redirect_uri" and NO "state"
    Then post-logout redirect must target "https://app.acme.test/bye" without adding a "state" parameter
    When GET "/oauth/logout" is called with "post_logout_redirect_uri" and NO "id_token_hint" or "client_id", or with an extra "?query_added=1" on the URI, or with a modified/alg=none "id_token_hint"
    Then the server must NEVER redirect back to the RP

  @happy-path @negative @oidf-certification
  Scenario: Pass OIDC Front-Channel Logout, Back-Channel Logout, and Session Management discovery, registration, and protocol certification modules
    When a client fetches GET "/.well-known/openid-configuration"
    Then it must advertise "frontchannel_logout_supported", "frontchannel_logout_session_supported", "backchannel_logout_supported", "backchannel_logout_session_supported", and HTTPS "check_session_iframe"
    When a client attempts to register a relative or fragment-bearing "frontchannel_logout_uri" or "backchannel_logout_uri", or a "frontchannel_logout_uri" with origin differing from its redirect_uris
    Then registration must fail with 400 "invalid_client_metadata"
    Given "alice@acme.test" signed in to RP1 (frontchannel_logout_uri with "?x=1" and frontchannel_logout_session_required=true) and RP2 (frontchannel_logout_session_required=false) in the same session
    When "alice@acme.test" confirms logout
    Then the front-channel page must render iframes for BOTH RP1 (retaining "?x=1" and appending BOTH "iss" and "sid") and RP2 (omitting "iss" and "sid")
    Given RP3 registers "backchannel_logout_uri" with "?k=v" and responds HTTP 204
    When the session ends and the back-channel worker delivers the logout_token
    Then the POST must preserve "?k=v", carry a logout_token with "events": {"http://schemas.openid.net/event/backchannel-logout": {}}, "exp" <= iat + 120s, matching "sid", and treat HTTP 204 as delivered
    When "web-app" completes authorization, the redirect must include space-free "session_state" (omitted on error redirects)
    And framing "/oauth/check_session" must answer "unchanged" before logout and "changed" after RP-initiated logout
