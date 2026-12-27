@domain-federation @domain-saml
Feature: SAML 2.0 Service Provider (SP), Identity Provider (IdP), Single Logout (SLO), and XML Security Bounds
  As an enterprise administrator
  I want SAML 2.0 SP brokering, SAML 2.0 IdP assertion issuance, Single Logout, and strict XML signature verification
  So that enterprise SAML integrations are interoperable and immune to XXE, signature wrapping, replay, and privilege escalation

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with owner "owner@acme.test"

  # ── Admin CRUD, Metadata Refresh & Key Rollover ─────────────────────────

  @happy-path @security
  Scenario: Manage upstream SAML providers, metadata refresh, downstream SAML clients, org signing keys, and deployment SAML key rollover
    When "owner@acme.test" creates, reads, updates, and refreshes metadata on an upstream SAML provider via "/organizations/current/saml/providers/{provider_id}" and POST "/organizations/current/saml/providers/{provider_id}/metadata"
    And creates, reads, updates, and deletes a downstream SAML SP client via "/organizations/current/saml/clients/{client_id}"
    And inspects and deletes an imported organization SAML signing key via GET and DELETE "/organizations/current/saml/signing-key"
    Then all SAML management operations should succeed with strict organization scoping
    When a signing-key administrator calls POST "/auth/saml-signing-keys/prepare"
    Then GET "/saml/acme/idp/metadata" should publish both the active and prepared next X.509 signing certificates (active first)
    When the administrator activates the prepared key via POST "/auth/saml-signing-keys/{kid}/activate"
    Then the previous private key should be destroyed and the previous key moved to "retiring"
    When the administrator retires the old key via POST "/auth/saml-signing-keys/{kid}/retire"
    Then the retired key should be removed from IdP metadata
    And attempting to retire the currently active key should fail with status 409

  @negative @security @cross-tenant
  Scenario: Reject unsigned or expired SAML metadata refreshes, disabled SP clients, ForceAuthn violations, and cross-org SAML access
    Given an upstream SAML provider configured with a pinned signed metadataUrl
    When POST "/organizations/current/saml/providers/{provider_id}/metadata" fetches unsigned metadata or metadata with an expired "validUntil"
    Then unsigned trust changes should be refused and expired metadata should fail with status 503
    When a disabled SAML SP client or an SP client registered in another organization "Globex" sends an AuthnRequest to "/saml/acme/idp/sso"
    Then the IdP should refuse the request with status 400
    When a SAML SP requiring signed requests has no configured certificate or sends an unsigned AuthnRequest
    Then the IdP should reject the AuthnRequest with status 400
    When a SAML AuthnRequest specifies "ForceAuthn=true" while the user holds an existing session
    Then the IdP must require fresh authentication before issuing an assertion
    When an owner of "Globex" attempts GET, PUT, or DELETE on "/organizations/current/saml/providers/{acme_provider_id}" or "/organizations/current/saml/clients/{acme_client_id}"
    Then the response status should be 404

  @security @negative
  Scenario: Refuse mapping SAML groups to realm-administering groups at configuration time and at sign-in time
    Given group "RealmAdmins" in "Acme" holds a "realm-management" administrative role
    When "owner@acme.test" attempts to add a SAML provider groupMapping targeting "RealmAdmins"
    Then the server should refuse the mapping with status 400
    Given a previously mapped non-admin group "Staff" is later granted a "realm-management" administrative role
    When a user signs in via SAML asserting group "Staff"
    Then SAML group sync must refuse to add the user to "Staff" and record "refusedAdministering" in audit metadata

  # ── Phase 1: SAML 2.0 Service Provider (SP) Flow ────────────────────────

  @happy-path
  Scenario: Complete SP-initiated SAML 2.0 SSO over HTTP-Redirect and HTTP-POST bindings
    Given "Acme" has an enabled upstream SAML IdP "okta" with pinned X.509 certificate and principalType "subject"
    When a client requests GET "/saml/acme/metadata"
    Then the response status should be 200 with Content-Type "application/samlmetadata+xml" containing SPSSODescriptor
    When a browser navigates to GET "/saml/acme/okta/login?binding=redirect"
    Then the server should issue a DEFLATE+base64 AuthnRequest and set a browser binding cookie
    When the upstream IdP posts a validly signed SAMLResponse matching InResponseTo, Issuer, Destination, Recipient, Audience, and time bounds to POST "/saml/acme/okta/acs"
    Then the user should be signed in with a federated session scoped to "Acme"

  @security @negative
  Scenario: Enforce XMLDSig pinning, InResponseTo, assertion replay, IdP-initiated gate, and principalType bounds on SP ACS
    Given "Acme" has upstream SAML IdP "okta" with "allowIdpInitiated": false
    When an attacker posts a SAMLResponse signed by a self-signed key embedded inside "<ds:X509Certificate>" instead of the pinned certificate
    Then POST "/saml/acme/okta/acs" should reject the assertion with status 400
    When an attacker replays an already-accepted SAML Assertion ID or reuses a consumed InResponseTo
    Then POST "/saml/acme/okta/acs" should reject the replay with status 400
    When an unsolicited IdP-initiated SAMLResponse (without InResponseTo) is posted while "allowIdpInitiated" is false
    Then POST "/saml/acme/okta/acs" should reject the response with status 400
    When an assertion contains a mismatched Audience, Destination, Recipient, or expired NotOnOrAfter
    Then POST "/saml/acme/okta/acs" should reject the assertion with status 400
    When an assertion uses NameID format "transient" under principalType "subject"
    Then POST "/saml/acme/okta/acs" should reject the transient principal

  # ── Phase 2: SAML 2.0 Identity Provider (IdP) & Single Logout (SLO) ─────

  @happy-path
  Scenario: Issue signed SAML 2.0 Assertions as an IdP over HTTP-Redirect and HTTP-POST and execute Single Logout (SLO)
    Given "Acme" has a registered downstream SAML SP "app-sp" with ACS URL, SLO URL, and SP signing certificate
    And "alice@acme.test" is an active user in "Acme"
    When "app-sp" sends a signed AuthnRequest with matching Destination to GET "/saml/acme/idp/sso" (or "/realms/acme/protocol/saml")
    And "alice@acme.test" authenticates within the organization's interaction TTL
    Then the IdP should return an auto-submit HTTP-POST HTML form with strict nonce CSP carrying a signed SAMLResponse for "app-sp"
    When "app-sp" sends a signed LogoutRequest to GET "/saml/acme/idp/slo"
    Then the IdP should revoke Alice's session, fan out SLO requests to other participating SAML SPs via "/saml/logout/continue" or SOAP back-channel, and return a signed LogoutResponse

  @happy-path
  Scenario: Support Keycloak IdP-initiated SAML SSO URL for a configured SAML client
    Given SAML client "legacy-sp" in realm "acme" has an IdP-initiated SSO URL name "legacy"
    When an authenticated user navigates to GET "/realms/acme/protocol/saml/clients/legacy"
    Then the IdP should issue a signed SAMLResponse posted to "legacy-sp"'s registered ACS URL

  # ── XML Security & Parser Bounds ────────────────────────────────────────

  @security @negative @edge-case
  Scenario: Reject XXE/DTD payloads, excessive Exc-C14N prefixes, oversized SAML forms, oversized RelayState, and verify SignedInfo before transforms
    When a SAML endpoint receives XML containing a "<!DOCTYPE" or external entity declaration
    Then the request should be rejected with status 400 without resolving external entities
    When a SAML endpoint receives a POST form exceeding 512 KiB or a RelayState exceeding MAX_RELAY_STATE_BYTES
    Then the request should be rejected (413 or 400)
    When a SAML message carries an invalid SignedInfo signature with excessive Exc-C14N InclusiveNamespaces PrefixList entries
    Then verification should fail closed without excessive CPU or memory consumption
    When a signed AuthnRequest omits the Destination attribute or targets a different endpoint URL
    Then the IdP should reject the message with status 400
