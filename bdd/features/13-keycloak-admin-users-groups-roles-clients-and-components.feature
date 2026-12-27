@domain-keycloak @domain-rbac
Feature: Keycloak Admin REST API for Users, Groups, Roles, Clients, Components, and Fine-Grained RBAC
  As a Keycloak realm administrator
  I want complete Admin REST API management of users, groups, roles, clients, client scopes, and components with strict privilege boundaries
  So that realm administration mirrors Keycloak semantics while preventing privilege escalation and cross-realm leaks

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL
    And realms "acme" and "globex" with full realm administrator "admin@acme.test" and owner "owner@acme.test"

  # ── Users & Credentials ─────────────────────────────────────────────────

  @happy-path
  Scenario: Create, search, count, update, reset password, trigger action emails, force logout, and delete users
    When "admin@acme.test" calls POST "/admin/realms/acme/users" creating "jdoe" with email "jdoe@acme.test" and a temporary password
    Then the response status should be 201 with a Location header
    And "jdoe" should automatically have required action "UPDATE_PASSWORD"
    When "admin@acme.test" calls GET "/admin/realms/acme/users?search=jdoe" and GET "/admin/realms/acme/users/count"
    Then the user should be returned and counted
    When "admin@acme.test" calls PUT "/admin/realms/acme/users/{id}/reset-password" with temporary false
    Then the response status should be 204 and "UPDATE_PASSWORD" should be lifted
    When "admin@acme.test" calls PUT "/admin/realms/acme/users/{id}/send-verify-email"
    Then the response status should be 204 and a verification action email should be sent
    When "admin@acme.test" calls POST "/admin/realms/acme/users/{id}/logout"
    Then the response status should be 204 and all sessions and refresh tokens of "jdoe" in "acme" should end
    When "admin@acme.test" calls GET "/admin/realms/acme/users/{id}/credentials"
    Then the response status should be 200 listing password metadata without secrets
    When "admin@acme.test" calls DELETE "/admin/realms/acme/users/{id}"
    Then the response status should be 204

  @negative @security
  Scenario: Enforce credential removal ownership, duplicate email conflict, action email rate limit, and Owner protection on Users API
    Given "jdoe@acme.test" already exists globally
    When "admin@acme.test" calls POST "/admin/realms/acme/users" with email "jdoe@acme.test"
    Then the response status should be 409
    When "admin@acme.test" attempts to delete credentials of a multi-organization user not owned solely by "acme"
    Then the response status should be 403
    When "admin@acme.test" calls PUT "/admin/realms/acme/users/{owner_id}/reset-password" targeting realm Owner "owner@acme.test"
    Then the response status should be 403
    When "admin@acme.test" calls PUT "/admin/realms/acme/users/{id}/execute-actions-email" more than 3 times in one hour
    Then the 4th request should fail with status 429

  # ── Groups ──────────────────────────────────────────────────────────────

  @happy-path @negative
  Scenario: Manage hierarchical groups, path lookups, membership, group role mappings, and reject sibling duplicates or moves
    When "admin@acme.test" creates top-level group "Engineering" and child subgroup "Backend" via POST "/admin/realms/acme/groups/{eng_id}/children"
    Then GET "/admin/realms/acme/group-by-path/Engineering/Backend" should return status 200 with full path "/Engineering/Backend"
    When "admin@acme.test" attempts to create another child group named "Backend" under "Engineering"
    Then the response status should be 409
    When "admin@acme.test" attempts to move an existing group by passing its existing id to POST "/admin/realms/acme/groups/{other_id}/children"
    Then the response status should be 501
    When "admin@acme.test" adds a user and a service account to "Backend" via PUT "/admin/realms/acme/users/{uid}/groups/{backend_id}"
    Then GET "/admin/realms/acme/groups/{backend_id}/members" should list both members

  # ── Roles & Composites ──────────────────────────────────────────────────

  @happy-path @security @negative
  Scenario: Manage realm, client, and composite roles while protecting built-in membership roles and rejecting cycles
    When "admin@acme.test" creates realm roles "analyst" and "auditor" and adds "auditor" as a composite of "analyst"
    Then assigning "analyst" to a user should grant both "analyst" and "auditor" in GET ".../role-mappings/realm/composite" and in issued tokens
    When "admin@acme.test" attempts to create a cycle by adding "analyst" as a composite of "auditor"
    Then the response status should be 400
    When "admin@acme.test" attempts to update, delete, or add built-in role "owner" to a composite or group
    Then the server should refuse the mutation (400 or 501)
    When "admin@acme.test" queries GET "/admin/realms/acme/roles-by-id/{role_id}" and client roles under "/admin/realms/acme/clients/{cid}/roles"
    Then both endpoints should manage and return role representations accurately

  # ── Clients, SAML Clients & Client Scopes ───────────────────────────────

  @happy-path @negative
  Scenario: Manage OIDC and SAML clients, rotate client secrets, inspect service accounts, and manage client scopes
    When "admin@acme.test" creates confidential OIDC client "billing-svc" with serviceAccountsEnabled true
    Then GET "/admin/realms/acme/clients/{id}/service-account-user" should return the service account user
    And POST "/admin/realms/acme/clients/{id}/client-secret" should rotate and return a new client secret
    When "admin@acme.test" attempts to create a client with implicitFlowEnabled true, bearerOnly true, or wildcard redirect "https://app.acme.test/*"
    Then the response status should be 400
    When "admin@acme.test" attempts to modify or delete built-in client "realm-management" or "broker"
    Then the response status should be 400
    When "admin@acme.test" creates a SAML client via POST "/admin/realms/acme/clients" with protocol "saml"
    And calls POST "/admin/realms/acme/clients/{id}/certificates/saml.signing/generate"
    Then a signing certificate and private key should be generated
    When "admin@acme.test" calls POST "/admin/realms/acme/clients/{id}/certificates/saml.signing/download"
    Then the response status should be 501
    When "admin@acme.test" creates a client scope "custom-scope", attaches it to "billing-svc", and attempts to delete it while attached
    Then the delete should fail with status 400 until detached
    When "admin@acme.test" attempts to delete the last remaining client scope in realm "acme"
    Then the delete should fail with status 403
    When "admin@acme.test" attempts PUT "/admin/realms/acme/users/{id}/reset-password" with credential type other than "password" or pre-hashed secretData
    Then the server should reject the request (400 or 501)
    When a limited caller holding only "realm-management:manage-clients" attempts to read GET ".../client-secret" of a client holding admin scopes or belonging to an AI agent
    Then the response status should be 403

  # ── Fine-Grained realm-management RBAC & Cross-Realm Isolation ──────────

  @rbac @cross-tenant @security
  Scenario: Enforce fine-grained realm-management roles, prevent privilege escalation, and return 404 across realms
    Given a limited user "viewer-ops@acme.test" holding only client role "realm-management:view-users" in realm "acme"
    When "viewer-ops@acme.test" calls GET "/admin/realms/acme/users"
    Then the response status should be 200
    When "viewer-ops@acme.test" attempts POST "/admin/realms/acme/users"
    Then the response status should be 403
    Given a limited user "user-mgr@acme.test" holding "realm-management:manage-users" (without "manage-realm")
    When "user-mgr@acme.test" attempts to grant "realm-management:manage-realm" to a user or add them to a group holding "manage-realm"
    Then the response status should be 403
    When "admin@acme.test" calls GET "/admin/realms/globex/users"
    Then the response status should be 404 so realm existence is not leaked across tenants

  # ── Components (LDAP Storage Providers) ─────────────────────────────────

  @happy-path @negative
  Scenario: Create, list, update, and delete LDAP user storage components and mappers via Keycloak Components API
    When "owner@acme.test" creates an LDAP user storage component via POST "/admin/realms/acme/components"
    Then the response status should be 201 and GET "/admin/realms/acme/components" should mask the bindCredential
    When a limited caller without full org admin authority attempts to create or widen an LDAP component
    Then the response status should be 403
