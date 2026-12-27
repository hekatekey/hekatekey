@domain-keycloak
Feature: Keycloak Required Actions, Authorization Services, and Partial & Whole Realm Import
  As a Keycloak realm administrator and platform operator
  I want required action enforcement, Authorization Services policy evaluation, and atomic partial and whole realm import
  So that migrations, user onboarding gates, and fine-grained policy simulations behave predictably and safely

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL
    And a platform operator "op@platform.test" and realm "acme" with owner "owner@acme.test"

  # ── Required Actions ────────────────────────────────────────────────────

  @happy-path @edge-case
  Scenario: Configure required actions, adjust priorities, auto-demand default actions, and handle Application-Initiated Actions
    When "owner@acme.test" calls GET "/admin/realms/acme/authentication/required-actions"
    Then all 7 built-in required actions ("TERMS_AND_CONDITIONS", "UPDATE_PROFILE", "VERIFY_EMAIL", "CONFIGURE_TOTP", "UPDATE_PASSWORD", "delete_account", "webauthn-register") should be returned
    When "owner@acme.test" enables "TERMS_AND_CONDITIONS" with defaultAction true and raises its priority
    Then newly added members of "acme" should automatically have "TERMS_AND_CONDITIONS" demanded
    When a client initiates OAuth authorization with "kc_action=UPDATE_PROFILE" for a freshly authenticated user
    Then "/login/action" should present the profile update form
    And cancelling AIA should redirect with "kc_action_status=cancelled" while completing should redirect with "kc_action_status=success"

  @negative @security
  Scenario: Enforce delete_account restrictions, maxAuthAge re-auth, and federated credential-change barriers on required actions
    When "owner@acme.test" attempts to set "defaultAction": true on "delete_account" or demand "delete_account" on a user
    Then the server should refuse with status 400
    When a user with a session older than 300 seconds triggers "kc_action=UPDATE_PASSWORD"
    Then the server should require fresh authentication before showing the password update form
    When a user signed in through a federated OIDC broker attempts credential-changing required action "UPDATE_PASSWORD" or "CONFIGURE_TOTP"
    Then the credential-changing barrier should block the action because account credentials span organizations

  # ── Authorization Services ──────────────────────────────────────────────

  @happy-path
  Scenario: Configure Authorization Services resources, scopes, policies, and permissions and evaluate decisions
    Given confidential client "authz-app" in realm "acme" with serviceAccountsEnabled true and authorizationServicesEnabled true
    When "owner@acme.test" creates scopes "read" and "write" and resource "invoices" with URI "/invoices/{id}" and scopes ["read", "write"]
    And creates a "role" policy for role "accountant", a "group" policy, a "user" policy, a "client" policy, a "client-scope" policy, a "time" policy, a "regex" policy, and an "aggregate" policy
    And creates resource-based and scope-based permissions with decision strategies "AFFIRMATIVE", "UNANIMOUS", and "CONSENSUS"
    And submits POST "/admin/realms/acme/clients/{id}/authz/resource-server/policy/evaluate" for an "accountant" user requesting "/invoices/42#read"
    Then the evaluation response should return "status": "PERMIT" with matched resource and scope permissions in the simulated result

  @happy-path
  Scenario: Export and import Authorization Services resource server settings atomically
    Given confidential client "authz-app" has configured resources, scopes, policies, and permissions
    When "owner@acme.test" calls GET "/admin/realms/acme/clients/{id}/authz/resource-server/settings"
    Then the response status should be 200 containing the complete export
    When "owner@acme.test" imports that export into another confidential client via POST ".../authz/resource-server/import"
    Then all resources, scopes, policies, and permissions should be created atomically

  @negative @security @edge-case
  Scenario: Reject unsupported policy providers, cycles, unsafe regex, in-use deletions, and ensure NEGATIVE logic never inverts Failed into Permit
    Given confidential client "authz-app" with authorizationServicesEnabled true
    When "owner@acme.test" attempts to enable authorizationServicesEnabled on a public or SAML client
    Then the response status should be 400
    When "owner@acme.test" attempts to create a "js" policy, a "uma" permission, an unbounded "time" policy, a regex policy with look-around, or a cyclic "aggregate" policy
    Then every attempt should fail with status 400
    When "owner@acme.test" attempts to delete a scope attached to a resource or a policy referenced by a permission
    Then deleting the attached scope should fail with 400 and deleting the referenced policy should fail with 409
    When a permission uses "NEGATIVE" logic over a policy whose evaluation yields "Failed" (e.g., unreadable claim or deleted target)
    Then POST ".../policy/evaluate" must return "DENY" and never invert "Failed" into "PERMIT"
    When a request passes "entitlements": true or reserved context key "kc.client.id" to evaluate
    Then the response status should be 400
    When "owner@acme.test" attempts to downgrade an authorizationServicesEnabled client to a public client
    Then the response status should be 400
    When POST ".../policy/evaluate" targets a disabled or suspended user
    Then the response status should be 400
    When an administrator of realm "globex" attempts to read or modify Authorization Services or Required Actions of realm "acme"
    Then the response status should be 404

  # ── Partial Import, Partial Export & Whole Realm Import ─────────────────

  @happy-path
  Scenario: Perform whole realm import via POST /admin/realms and partial export masking client secrets
    When "op@platform.test" submits a valid Keycloak realm JSON export to POST "/admin/realms" containing users (with PBKDF2/bcrypt/Argon2 hashes), groups, roles, composites, clients, and IdPs
    Then the response status should be 201 and the entire realm should be created in a single atomic transaction
    When "op@platform.test" calls POST "/admin/realms/{new_realm}/partial-export?exportClients=true&exportGroupsAndRoles=true"
    Then the response status should be 200 omitting regular users and masking confidential client secrets as "**********"

  @happy-path @edge-case
  Scenario: Execute partialImport with FAIL, SKIP, and OVERWRITE conflict policies
    Given realm "acme" already has role "existing-role" and client "existing-client"
    When "owner@acme.test" calls POST "/admin/realms/acme/partialImport" with "ifResourceExists": "FAIL" containing "existing-role"
    Then the entire import should abort atomically with status 409 and write nothing
    When "owner@acme.test" calls POST "/admin/realms/acme/partialImport" with "ifResourceExists": "SKIP" containing "existing-role" and "new-role"
    Then the response status should be 200 with skipped 1, added 1, and "new-role" created
    When "owner@acme.test" calls POST "/admin/realms/acme/partialImport" with "ifResourceExists": "OVERWRITE" containing an updated "existing-role"
    Then the response status should be 200 with overwritten 1

  @negative @security
  Scenario: Enforce full-admin requirement, sealed refusal, shared-account overwrite guard, and CLI import-keycloak dry-run and blocking exit code
    Given a limited caller with only "manage-realm" role in "acme"
    When the limited caller calls POST "/admin/realms/acme/partialImport"
    Then the response status should be 403
    Given the server is sealed
    When "owner@acme.test" calls POST "/admin/realms/acme/partialImport"
    Then the response status should be 503
    When "owner@acme.test" calls partialImport with "OVERWRITE" targeting a shared multi-organization account
    Then the overwrite should be refused to protect the other organization
    When "owner@acme.test" submits a partialImport payload containing unsupported "identityProviderMappers" or exceeding 8 MiB
    Then the server should reject the import without writing partial state
    When an administrator of realm "globex" attempts POST "/admin/realms/acme/partialImport"
    Then the response status should be 404
    When an operator runs "hekatekey import-keycloak --realm-file blocked.json --dry-run" with a blocking error
    Then the CLI should exit with code 3 and write nothing to the database
