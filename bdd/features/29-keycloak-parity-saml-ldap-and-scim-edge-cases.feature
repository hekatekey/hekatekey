@domain-federation @domain-keycloak @domain-mfa
Feature: Deep Federation & Provisioning Parity — SAML IsPassive/AuthnContext/Cross-Protocol SLO, LDAP Security/Sync, SCIM 2.0 RFC/IdP Idioms, and RFC 6238 TOTP
  As an enterprise identity architect
  I want deep SAML 2.0, LDAP/Active Directory, SCIM 2.0, and RFC 6238 TOTP edge cases and attack resistances verified
  So that enterprise federation, provisioning, and second factors remain resilient under real-world IdP quirks and adversarial inputs

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL with issuer "https://id.acme.test"
    And realm (organization) "acme"

  # ── SAML 2.0 Deep Edge Cases (SamlAdapterTest Parity) ───────────────────

  @happy-path @negative @security
  Scenario: Enforce SAML IdP IsPassive (NoPassive), RequestedAuthnContext (NoAuthnContext / MFA step-up), and all 5 NameID formats
    Given "acme" has registered SAML SP "app-sp" and active user "alice@acme.test" (with TOTP) plus an email-less user "noemail"
    When "app-sp" sends an AuthnRequest with "IsPassive=true" without an active browser session
    Then the IdP must never render a login page and must immediately return a signed SAMLResponse with status "NoPassive"
    When "app-sp" sends an AuthnRequest with "RequestedAuthnContext" requiring REFEDS MFA
    Then Alice must be stepped up through MFA and receive an assertion carrying the requested AuthnContextClassRef, while a user without MFA must receive status "NoAuthnContext"
    When SAML SPs request NameID formats "unspecified", "email", "transient", "persistent", and "username"
    Then each format must be emitted accurately ("persistent" stable per SP, "transient" random), and "noemail" must be refused when the SP demands "email" NameID

  @happy-path @security @edge-case
  Scenario: Enforce cross-protocol OIDC-to-SAML SLO fan-out, deferred SLO while sealed, idle-session SLO, and SP-scoped LogoutRequest
    Given "alice@acme.test" signed in through both an OIDC RP and two SAML SPs (SP1 with SOAP/POST SLO, SP2 redirect-only) in the same session
    When "alice@acme.test" triggers RP-Initiated OIDC logout (or an admin revokes her session)
    Then SAML SLO must fan out to SP1 without falsely counting redirect-only SP2 as back-channel notified
    When a session ends while the server is sealed
    Then the local session must terminate immediately and queued SAML LogoutRequests must be delivered once unsealed
    When a session past its idle timeout is logged out
    Then SLO must still notify participating SAML SPs
    When SP1 sends a SAML LogoutRequest
    Then it must terminate only sessions in which SP1 participated and count each SP LogoutResponse once

  @edge-case @security
  Scenario: Enforce SAML SP multi-cert rollover, kc_idp_hint single-use, mid-flight provider disable, and optimistic concurrency on metadata refresh
    Given upstream SAML provider "corp-saml" holds 2 active X.509 certificates for rollover
    Then ACS must accept assertions signed by either configured certificate
    When a browser starts login with "kc_idp_hint=corp-saml" and cancels back to the login page
    Then "kc_idp_hint" must apply only once so the browser does not enter a redirect loop
    When "corp-saml" is disabled mid-flight before ACS completes
    Then ACS must abort sign-in and leave zero orphan user or federated link records
    When automatic metadata refresh races with an administrator editing "corp-saml"
    Then optimistic concurrency must prevent metadata refresh from overwriting the administrator's update

  # ── LDAP & Active Directory Deep Parity (LDAPStorageProviderTest) ───────

  @security @negative
  Scenario: Block LDAP filter injection, ambiguous multi-DN matches, account takeover, outage local-password fallback, and username enumeration
    Given realm "acme" has an enabled LDAP directory and a local user "local@acme.test"
    When an attacker submits username ")(|(uid=*" or "*)(objectClass=*" or a NUL byte on sign-in
    Then LDAP search filters must escape special characters as literal values and authenticate nobody
    When an LDAP search matches 2 distinct entries for the same username
    Then authentication must fail closed and sync must not erroneously suspend an ambiguous entry
    When the LDAP directory returns an entry whose email matches "local@acme.test"
    Then LDAP must never hijack or overwrite the existing local account
    When the LDAP directory becomes unreachable during sign-in for a directory-owned user
    Then sign-in must fail closed and never fall back to any stale local password
    When unknown usernames vs wrong passwords are tried across one or multiple LDAP directories
    Then error responses must remain indistinguishable without leaking account existence

  @happy-path @edge-case @security
  Scenario: Enforce LDAP edit modes (READ_ONLY, WRITABLE, UNSYNCED), MSAD/eDirectory attributes, ROPC delegation, and SCIM protection
    Given realm "acme" tests LDAP directories in "READ_ONLY", "WRITABLE" (with RFC 3062 Password Modify), and "UNSYNCED" edit modes
    When a user in a "READ_ONLY" directory is targeted by SCIM to mutate directory-managed attributes
    Then SCIM must refuse modifying attributes owned by the directory
    When a user in an "UNSYNCED" directory changes password
    Then the new password must be stored locally without writing to LDAP
    When a user in a "WRITABLE" directory changes password
    Then the password must update in LDAP and revoke all active sessions and in-flight sign-ins
    When an Active Directory entry carries MSAD "userAccountControl" disabled or expired-password flags, or an eDirectory entry carries a binary GUID
    Then Hekatekey must enforce account disabled, force "UPDATE_PASSWORD", and decode the binary GUID accurately
    When a client submits ROPC grant_type "password" for an LDAP user
    Then authentication must bind against LDAP and apply realm brute-force lockout on wrong passwords without locking on valid-password post-bind rejections

  @security @edge-case
  Scenario: Enforce LDAP sync mass-disappearance circuit breaker, runaway budget isolation, failing-mapper safety, admin suspension precedence, and admin-role mapper guards
    Given an LDAP directory whose next sync unexpectedly returns 0 entries after previously syncing 50 active members
    When LDAP sync runs
    Then the mass-disappearance circuit breaker must halt automatic suspension and wait for administrator review
    When a slow/endless LDAP directory exceeds its per-sync entry or time budget
    Then it must stop cleanly without starving other organizations' directory syncs
    When an attribute or group mapper fails during sync while a member was removed from LDAP
    Then the removed member must still be suspended and signed out
    When an administrator manually suspends an LDAP-synced member and a later sync still sees the member active in LDAP
    Then the administrator's suspension must take precedence and remain active
    When "group-ldap-mapper" or "role-ldap-mapper" attempts to map a realm-administering group or role
    Then mapping must be refused, while "remove-imported-users" and "unlink-users" operate cleanly and "keycloakToFed" sync returns 501

  # ── SCIM 2.0 Deep RFC 7643/7644 & IdP Idioms (Entra ID & Okta) ──────────

  @happy-path @negative @edge-case
  Scenario: Enforce SCIM 2.0 PUT replacement, atomic PATCH rollback, mutability/noTarget errors, primary clearing, and password sensitivity
    Given SCIM user "alice@acme.test" exists in "acme" with a work email marked "primary": true
    When a SCIM client calls PUT "/scim/v2/{acme_id}/Users/{unknown_id}"
    Then the response status must be 404 (PUT never creates new users)
    When a SCIM client calls PUT "/scim/v2/{acme_id}/Users/{alice_id}" omitting optional fields and supplying a new "password"
    Then omitted readWrite fields must be cleared, "password" must be write-only (never returned), and readOnly "groups" must be ignored
    When a SCIM client sends a multi-op PATCH where operation 1 succeeds and operation 2 attempts to remove required/immutable "userName" ("mutability") or replace a non-matching valuePath ("noTarget")
    Then the entire PATCH must roll back atomically with 400 and the appropriate "scimType"
    When a SCIM client sends a no-op PATCH "add"
    Then "meta.version" (ETag) and "meta.lastModified" must remain unchanged
    When a SCIM client sends a PATCH setting a second email to "primary": true
    Then the previous email's "primary" flag must automatically clear to false
    When a SCIM client queries GET "/scim/v2/{acme_id}/Users?filter=password eq \"x\""
    Then the server must refuse filtering on sensitive attributes with 400 or 403 ("scimType": "sensitive")

  @happy-path @edge-case
  Scenario: Enforce SCIM filter precedence, sorting, pagination bounds, tooMany limit, out-of-order/circular Bulk IDs, sub-group protection, and Entra ID / Okta idioms
    Given multiple SCIM users and groups (including an Enterprise User extension and a Keycloak sub-group under a parent group)
    When a SCIM client queries with filter precedence "() > not > and > or", complex valuePath "emails[type eq \"work\" and value co \"@acme.test\"]", "sortBy=userName&sortOrder=descending", "excludedAttributes=id,displayName", "startIndex=0", and "count=-1"
    Then filter precedence and sorting must be accurate, "id" and "schemas" must never be stripped by excludedAttributes, "startIndex" must clamp to 1, and "count=-1" must return totalResults with 0 items
    When a SCIM query matches more than the configured maximum results limit
    Then the server must return 400 with "scimType": "tooMany"
    When a SCIM client runs POST "/scim/v2/{acme_id}/Bulk" with out-of-order "bulkId" references and circular "bulkId" references
    Then out-of-order references must resolve cleanly and circular references must be handled deterministically
    When a SCIM client attempts to DELETE a parent group that has Keycloak sub-groups
    Then deletion must be refused to protect the sub-group hierarchy
    When Entra ID or Okta style PATCH requests use path filter expressions like "members[value eq \"<uid>\"]" with "Accept: application/json"
    Then SCIM provisioning must process the request cleanly with RFC 7644 error status strings on failures

  # ── RFC 6238 TOTP Vectors & Post-2038 64-bit Time Counter ───────────────

  @edge-case @security
  Scenario: Verify RFC 6238 Appendix B TOTP test vectors and 64-bit time counter correctness past year 2038
    Given the RFC 6238 SHA-1 reference test secret
    When computing TOTP codes for RFC 6238 Appendix B timestamps including year-2038+ 64-bit Unix timestamps (e.g., 2000000000 and 20000000000)
    Then every generated 6-digit code must match the RFC 6238 specification without 32-bit timestamp overflow
    And newly enrolled users must each receive an independent 160-bit CSPRNG TOTP secret
