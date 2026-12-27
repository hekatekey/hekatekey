@domain-federation @domain-scim
Feature: SCIM 2.0 Provisioning (Users, Groups, Search, Filters, ETags, and Bulk Operations)
  As an identity provider or enterprise provisioning client
  I want an RFC 7643/7644 compliant SCIM 2.0 service provider per organization
  So that automated user and group lifecycle provisioning works reliably with strict tenant isolation and Owner protection

  Background:
    Given an initialized and unsealed Hekatekey server
    And organizations "Acme" and "Globex" with active SCIM provisioning tokens "scim-acme" and "scim-globex"

  # ── Discovery, Protocol Hygiene & ETags ─────────────────────────────────

  @happy-path @negative
  Scenario: Serve unauthenticated SCIM 2.0 discovery documents and reject unsupported SCIM versions and /Me
    When an unauthenticated caller requests GET "/scim/v2/{Acme_id}/ServiceProviderConfig", "/ResourceTypes", and "/Schemas"
    Then all responses should return status 200 with Content-Type "application/scim+json"
    When a caller requests GET "/scim/v1/{Acme_id}/Users"
    Then the response status should be 400 with SCIM error "scimType": "invalidVers"
    When an authenticated SCIM caller requests GET "/scim/v2/{Acme_id}/Me"
    Then the response status should be 501

  @happy-path @edge-case
  Scenario: Enforce weak ETag concurrency with If-Match (412) and conditional GET with If-None-Match (304)
    Given SCIM user "alice@acme.test" exists in "Acme" with ETag E1
    When the SCIM client calls GET "/scim/v2/{Acme_id}/Users/{id}" with "If-None-Match: E1"
    Then the response status should be 304
    When the SCIM client calls PATCH "/scim/v2/{Acme_id}/Users/{id}" with stale "If-Match: W/\"stale\""
    Then the response status should be 412 Precondition Failed

  # ── Token Management, Cross-Tenant Isolation & Owner Protection ─────────

  @security @cross-tenant @negative
  Scenario: Isolate SCIM tokens per organization, reject revoked tokens, and protect organization Owners and platform operators
    When "scim-acme" is presented to GET "/scim/v2/{Globex_id}/Users"
    Then the response status should be 401 or 403
    When an admin of "Acme" revokes "scim-acme" via DELETE "/admin/organizations/{Acme_id}/scim-tokens/{token_id}"
    And "scim-acme" is presented to GET "/scim/v2/{Acme_id}/Users"
    Then the response status should be 401
    When an active SCIM token for "Acme" attempts PATCH, PUT, or DELETE against an organization "Owner" or a platform operator
    Then the SCIM server should refuse the mutation so automated provisioning cannot take over or remove an Owner

  # ── Users CRUD, Filtering, Projection, Pagination & Deactivation ────────

  @happy-path @security
  Scenario: Provision, filter, project, paginate, patch, deactivate, and delete SCIM Users
    When the SCIM client creates user "jane@acme.test" via POST "/scim/v2/{Acme_id}/Users"
    Then the response status should be 201 with "Location" header, "ETag", and "meta.version"
    When the SCIM client queries GET "/scim/v2/{Acme_id}/Users?filter=userName eq \"jane@acme.test\"&attributes=userName,active"
    Then the response status should be 200 returning "jane@acme.test" with only the requested attributes projected
    When the SCIM client sends POST "/scim/v2/{Acme_id}/Users/.search" with "startIndex": 1, "count": 10, and filter "emails.value sw \"jane\""
    Then the response status should be 200 with accurate "totalResults", "startIndex", and "itemsPerPage"
    When the SCIM client sends PATCH "/scim/v2/{Acme_id}/Users/{id}" setting "active": false
    Then the response status should be 200, "jane@acme.test"'s membership should be suspended, and all her active sessions in "Acme" should be revoked
    When the SCIM client sends DELETE "/scim/v2/{Acme_id}/Users/{id}"
    Then the response status should be 204 and "jane@acme.test" should be removed from "Acme"

  @edge-case @negative @cross-tenant
  Scenario: Enforce Unicode PRECIS normalization, reject missing auth, malformed bodies, invalid filters/paths, duplicate users, and foreign IDs
    Given SCIM user "alice@acme.test" exists in "Acme"
    When an unauthenticated client calls GET "/scim/v2/{Acme_id}/Users"
    Then the response status should be 401 with Content-Type "application/scim+json"
    When the SCIM client sends malformed JSON or missing required "userName" to POST "/scim/v2/{Acme_id}/Users"
    Then the response status should be 400 with "scimType": "invalidSyntax" or "invalidValue"
    When the SCIM client attempts POST "/scim/v2/{Acme_id}/Users" with "ALICE@acme.test"
    Then the response status should be 409 with "scimType": "uniqueness"
    When the SCIM client queries GET "/scim/v2/{Acme_id}/Users?filter=userName invalidOp \"x\""
    Then the response status should be 400 with "scimType": "invalidFilter"
    When the SCIM client sends PATCH "/scim/v2/{Acme_id}/Users/{id}" with an invalid path expression
    Then the response status should be 400 with "scimType": "invalidPath"
    When the SCIM client of "Globex" requests GET or DELETE "/scim/v2/{Globex_id}/Users/{alice_in_acme_id}"
    Then the response status should be 404

  # ── Groups CRUD & Cross-Resource Search ─────────────────────────────────

  @happy-path
  Scenario: Create, patch members on, search across, and delete SCIM Groups
    Given SCIM users U1 and U2 exist in "Acme"
    When the SCIM client creates group "Developers" via POST "/scim/v2/{Acme_id}/Groups" with member U1
    Then the response status should be 201
    When the SCIM client sends PATCH "/scim/v2/{Acme_id}/Groups/{gid}" adding member U2 and removing member U1
    Then GET "/scim/v2/{Acme_id}/Groups/{gid}" should list only U2 in "members"
    When the SCIM client sends POST "/scim/v2/{Acme_id}/.search" at the root
    Then the response should return matching resources across both Users and Groups
    When the SCIM client deletes group "Developers"
    Then the response status should be 204

  # ── Bulk Operations ─────────────────────────────────────────────────────

  @happy-path @edge-case
  Scenario: Execute SCIM Bulk operations with bulkId cross-references and honor failOnErrors threshold
    When the SCIM client sends POST "/scim/v2/{Acme_id}/Bulk" creating user with "bulkId": "u1" and group referencing "bulkId:u1" in its members
    Then the response status should be 200 with both sub-operations succeeding and the new user placed in the new group
    When the SCIM client sends POST "/scim/v2/{Acme_id}/Bulk" with "failOnErrors": 1 containing two invalid operations followed by a valid operation
    Then bulk processing should halt immediately after the 1st error and never execute the subsequent operations
    When the SCIM client sends a Bulk payload exceeding maximum operations or maximum payload bytes
    Then the response status should be 413
