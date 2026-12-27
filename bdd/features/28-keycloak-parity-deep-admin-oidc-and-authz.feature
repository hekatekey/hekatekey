@domain-keycloak @domain-rbac
Feature: Keycloak Deep Parity — Lifetimes, Remember-Me, Signing Split, SMTP, Brute Force, Service Accounts, Authz & Import
  As a team migrating production workloads and Terraform configurations from Keycloak to Hekatekey
  I want full behavioral parity with Keycloak's integration test invariants across realms, OIDC, Account API, Admin RBAC, Required Actions, Authorization Services, and Import
  So that migrations and Keycloak tooling behave identically without security regressions

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL with issuer "https://id.acme.test"
    And a platform operator "op@platform.test" and realms "acme" and "globex"

  # ── Lifetimes, Remember-Me, Signing Split, Realm SMTP & Naming ──────────

  @happy-path @edge-case
  Scenario: Enforce per-realm and per-client session/token lifetimes retroactively, rememberMe lifespans, and case-sensitive realm names
    Given realm "Acme_1.0" configures "ssoSessionIdleTimeout", "ssoSessionMaxLifespan", "offlineSessionIdleTimeout", "accessTokenLifespan", "accessCodeLifespan", "oauth2DeviceCodeLifespan", and "rememberMe": true with remembered lifespans
    When a client queries GET "/realms/acme_1.0" with wrong case or attempts to create a second realm "acme_1.0"
    Then wrong case must return 404 and creating a case-colliding realm must be rejected
    When "op@platform.test" shortens "ssoSessionMaxLifespan" below an active session's age
    Then the already-running session and its derived access tokens must immediately become invalid
    When "rememberMe" is set to false and a login form submits a forged remember-me field
    Then the server must ignore the forged remember-me flag and apply standard session lifetimes
    When a client configures "access.token.lifespan" override (including "-1" for deployment max and "" to clear)
    Then issued access tokens must honor the override within deployment maximum bounds

  @happy-path @negative @security
  Scenario: Enforce per-realm signing algorithm split, realm SMTP secret-exfiltration protection, and strict realm CSP with form_post
    When "op@platform.test" sets "defaultSignatureAlgorithm": "RS256" on realm "acme" while configuring a split "responseSigningAlgorithm": "ES256"
    Then "/realms/acme/protocol/openid-connect/certs" must order the active RS256 key first, sign access tokens with RS256, and sign ID/JARM/introspection JWTs with ES256 while "globex" stays on ML-DSA-65
    When a non-operator realm owner calls PUT "/admin/realms/acme" changing "defaultSignatureAlgorithm" or "smtpServer" or "browserSecurityHeaders"
    Then the response status must be 403 while round-tripping the unchanged GET representation succeeds
    When "op@platform.test" updates "smtpServer.host" on realm "acme" sending back the masked password "**********"
    Then the stored SMTP password must be dropped so credentials can never be redirected to a different host
    When realm "acme"'s SMTP relay is unreachable during a password reset
    Then sending must fail without silently falling back to the deployment relay and without burning the user's hourly reset quota
    And shared multi-org accounts and platform operators must never route reset emails through a single tenant's SMTP server
    When realm "acme" sets a strict "browserSecurityHeaders.contentSecurityPolicy"
    Then "response_mode=form_post" auto-submit must still function cleanly under its nonce CSP

  # ── Keycloak OIDC Client IDs, ROPC OTP, Offline Split & Brute Force ─────

  @happy-path @negative @security
  Scenario: Translate Keycloak clientId across all OIDC/PAR/JAR/Device/CIBA/Logout flows, support ROPC with TOTP (rejecting backup codes), and split online/offline revocation
    Given realm "acme" has admin-registered client "kc-web" with "directAccessGrantsEnabled": true and "alice@acme.test" has TOTP MFA enabled
    When "kc-web" uses its Keycloak "clientId" in PAR, JAR, private_key_jwt, Device Auth, CIBA, JARM, UserInfo, Introspection, Revocation, and Back-Channel Logout
    Then every endpoint must resolve "kc-web" cleanly without leaking or colliding with shared global clients
    When "kc-web" calls POST "/realms/acme/protocol/openid-connect/token" with grant_type "password", Alice's password, and a valid 6-digit "otp" (or "totp") parameter
    Then authentication must succeed, whereas passing a backup code in "otp" must fail
    When Alice holds both an online session and an "offline_access" JWT refresh token ("typ": "Offline")
    And an admin calls DELETE "/admin/realms/acme/sessions/{session}?isOffline=true"
    Then ONLY the offline refresh token must be revoked while the online session stays alive (and vice versa for isOffline=false)
    When "kc-web" requests unsupported Keycloak built-in scopes ("roles", "web-origins", "acr", "microprofile-jwt")
    Then the authorization/token endpoint must return "invalid_scope"

  @security @edge-case @cross-tenant
  Scenario: Enforce Keycloak BruteForceTest semantics (LINEAR vs MULTIPLE, quickLoginCheck, maxDeltaTime, maxTemporaryLockouts, shared-account isolation)
    Given realm "acme" configures "bruteForceProtected": true, "bruteForceStrategy": "LINEAR", "quickLoginCheckMilliSeconds": 1000, "minimumQuickLoginWaitSeconds": 60, "maxDeltaTimeSeconds": 300, and "maxTemporaryLockouts": 2
    When two failed logins arrive within 500ms (below failureFactor)
    Then quick-login check must trigger a temporary wait
    When a user triggers 2 temporary lockouts
    Then the account must escalate to permanent lockout while keeping "enabled": true
    When a non-operator admin of "acme" queries GET or calls DELETE "/admin/realms/acme/attack-detection/brute-force/users/{shared_user_id}" for a multi-org account
    Then the admin must see and clear ONLY "acme"'s own realm counters and never see or clear deployment-level lockouts

  # ── Account API, Service Accounts & Fine-Grained Admin RBAC ─────────────

  @happy-path @negative @security
  Scenario: Enforce Account API email-verification reset, resource-token exclusion, Service Account lifecycle, and immediate RBAC revocation
    Given "alice@acme.test" has a verified email in realm "acme"
    When "alice@acme.test" changes her email via POST "/realms/acme/account"
    Then "emailVerified" must reset to false until the new email is re-verified
    When "alice@acme.test" obtains an access token targeting an explicit RFC 8707 resource server "https://api.acme.test"
    Then that token must omit audience "account" and receive 401 on GET and POST "/realms/acme/account"
    Given confidential client "worker-svc" has "serviceAccountsEnabled": true
    Then its service account user must be excluded from bare GET "/admin/realms/acme/users" and SCIM, refused on password/browser login and org membership roles, and emit "client_id", "clientId", "clientHost", and "clientAddress" (plus an "id_token" when scope includes "openid")
    When "serviceAccountsEnabled" is disabled and re-enabled on "worker-svc"
    Then prior roles and groups on the service account must be cleared
    Given a user holds "realm-management:manage-users" with an active access token
    When an admin revokes "manage-users" from that user
    Then subsequent Admin API calls using the still-unexpired access token must fail immediately with 403
    When a caller with only "manage-identity-providers" attempts to create a new IdP, change its endpoints/clientId, or enable email-linking, or a caller with only "view-clients" attempts GET ".../client-secret"
    Then every escalation attempt must fail with 403

  # ── Required Actions, Authorization Services & Import Deep Parity ───────

  @security @edge-case
  Scenario: Enforce Required Actions across Device Flow and headless API, email-code address binding, form-action matching, and priority ordering
    Given "alice@acme.test" has demanded required actions "TERMS_AND_CONDITIONS" (priority 20) and "VERIFY_EMAIL" (priority 50)
    When "alice@acme.test" attempts Device Flow approval on "/device" or headless "/interaction/{id}/{step}"
    Then neither flow may complete before both actions finish in priority order (20 then 50)
    When Alice changes her email before entering a previously emailed verification code
    Then the old code must be rejected because verification codes are bound to the exact email address
    When a browser posts an "UPDATE_PASSWORD" payload to a "/login/action" form currently showing "UPDATE_PROFILE"
    Then the server must reject the mismatched action submission
    And organization "base.html" template overrides must not apply to "/login/action"
    When an application sends an unknown "kc_action" (e.g., "UPDATE_EMAIL") in an active session
    Then the OP must redirect back with "kc_action_status=error" without bypassing realm-demanded actions

  @security @edge-case
  Scenario: Enforce Authorization Services deleted-entity non-inheritance, service-account default eval, org timezone, enforcement modes, and 503 backpressure
    Given confidential client "authz-app" has a user policy referencing user U1 and a time policy in timezone "America/Sao_Paulo"
    When U1 is deleted and a new user U2 is created with the same username, and the policy is read and written back unchanged
    Then evaluating the policy for U2 must return "DENY" (never inheriting deleted U1's grant)
    When POST ".../policy/evaluate" omits "userId"
    Then evaluation must run against "authz-app"'s service account
    When "policyEnforcementMode" is set to "DISABLED" vs "PERMISSIVE" vs "ENFORCING" on a resource with no matching permissions
    Then "DISABLED" and "PERMISSIVE" must permit while "ENFORCING" must deny
    When concurrent heavy authorization evaluations saturate the per-realm work semaphore past its wait budget
    Then excess evaluation requests must return 503 while lightweight GET ".../scope" requests remain responsive

  @security @negative
  Scenario: Enforce partialImport overwrite cleanup, whole-realm sub-hijack refusal, concurrent realm creation race, and legacy PBKDF2/Argon2 rehash
    Given realm "acme" has client C1 with active tokens and user U1 with an in-flight sign-in
    When "owner@acme.test" executes partialImport with "ifResourceExists": "OVERWRITE" replacing C1 and U1
    Then C1's prior secret and active tokens must immediately become invalid and U1's in-flight sign-in must terminate
    When "op@platform.test" attempts whole-realm import POST "/admin/realms" specifying a user "id" already owned by another account, or importing a user with platform-operator privileges, or importing a realm with "fullScopeAllowed": false
    Then the entire realm import must fail and roll back atomically
    When two concurrent POST "/admin/realms" requests race to create realm "race-realm"
    Then exactly one must return 201 and the other 409 with zero partial rows
    When a user imported with a legacy PBKDF2-SHA256 hash signs in for the first time
    Then authentication must succeed and transparently rehash the password to Argon2id
