@domain-desktop @domain-keycloak @domain-security
Feature: Desktop Client Administration Workflows, Advisory Headers, Partial Parity, and First-Party Boundaries
  As a Hekatekey desktop administrator
  I want complete Keycloak-compatible and native administration workflows from the desktop client with clear advisory banners, graceful partial-parity handling, and strict path safety
  So that every realm, user, group, role, client, federation, audit, and AI agent operation works predictably from the desktop app

  Background:
    Given an authenticated desktop session against a running Hekatekey loopback server

  # ── Realms, ServerInfo, Users, Groups, Roles & Client Scopes ────────────

  @happy-path
  Scenario: Inspect serverinfo, manage realms with Hekatekey-Without-Effect headers, and execute full Users, Credentials, Sessions, Brute-Force, and Profile CRUD
    When I fetch "/admin/serverinfo" and list realms
    Then serverinfo should report version "26.0.0" and cryptoProvider "hekatekey" and realm "acme" should surface defaultSignatureAlgorithm "ML-DSA-65" and Hekatekey-Without-Effect fields
    When I update realm "acme" displayName and rememberMe settings
    Then re-fetching realm "acme" should reflect the updates
    When I create, search, update, disable, reset password, send execute-actions-email, inspect credentials, delete a credential, inspect and clear brute-force lockout, revoke an individual session, force logout all user sessions, read and update the declarative user profile JSON, and delete the user
    Then every user lifecycle operation should succeed and remove the user cleanly on delete

  @happy-path
  Scenario: Manage Groups, Subgroups, Group Role Mappings, Realm Roles, Composites, Client Roles, Clients, SAML SPs, and Client Scopes
    When I create group "engineering", rename it to "platform-eng", create subgroup "security", add member "alice.bdd", verify user groups and group members, assign and remove realm roles on the group, and delete the group
    And I create realm roles "auditor" and "compliance-lead", attach and detach composites, assign and remove realm and client roles on users, list users in role, and update role description
    And I create confidential client "billing-api", update with "serviceAccountsEnabled": true (checking Hekatekey-Without-Effect), rotate its secret, fetch its service account user, create SAML SP "urn:acme:sp", generate "saml.signing" keys, and upload a valid PEM certificate
    And I create, update, attach/detach default and optional client scopes, inspect realm default-default and default-optional scopes, and delete the scope
    Then every directory, RBAC, client, SAML, and scope operation should succeed

  # ── Federation, LDAP, Audit, Keys, AI Agents & SSF ──────────────────────

  @happy-path @negative
  Scenario: Manage OIDC IdPs, LDAP directories and held removals, JWKS keys, filtered audit events, AI Agent kill switch, SSF streams, and first-party 403 boundaries
    When I create, update, list, and delete upstream OIDC provider "corp-sso"
    And I test LDAP connection and authentication to "ldaps://ldap.acme.test:636", register and update "Corporate LDAP", run full and changed-users sync, inspect heldRemovals, confirm held removals, unlink and remove imported users, and delete the LDAP component
    And I inspect active realm signing keys (including "ML-DSA-65"), query filtered login and admin events, update events config, push revocation, and clear all realm brute-force lockouts
    And I list, create, and trigger the irreversible AI Agent kill switch ("status": "disabled"), pause an SSF stream ("status": "paused"), and manage native API keys, SCIM tokens, and organization audit events when permitted
    Then every permitted administrative operation should succeed
    When the server returns HTTP 403 on realm-wide logout or first-party-only API key endpoints
    Then the desktop client should surface a typed "forbidden" error cleanly without wiping the session

  # ── Security Guards & Partial Parity Negative Cases ─────────────────────

  @negative @security
  Scenario: Block path-segment traversal, invalid SAML PEM uploads, malformed profile JSON, and surface 409 conflicts and 501/404 partial-parity gaps cleanly
    When a caller passes path-traversal or control-character segments ("../evil", "..", ".", "a/b", "a\\b", "", or NUL/newline) to realm or resource APIs
    Then the client must throw SecurityPolicyError before issuing any HTTP request
    When a caller attempts to upload a private key PEM ("-----BEGIN PRIVATE KEY-----") or malformed text as a SAML certificate, or invalid JSON to the User Profile editor
    Then validation must reject the payload locally before issuing any HTTP request
    When the server returns HTTP 409 Conflict, HTTP 501 Not Implemented, or HTTP 404 on optional parity panels (e.g., IdP returns 404 while LDAP succeeds)
    Then 409 must map to typed kind="conflict", 501/404 must set isPartialParityGap=true, and non-JSON or secret-bearing error bodies must be redacted before display
