@domain-auth @domain-rbac
Feature: Organizations, Invitations, Roles, Owner Protection, API Keys, and Cross-Tenant Administration
  As an organization owner, administrator, member, viewer, or platform operator
  I want strict role enforcement, invitation lifecycle controls, owner protection, and cross-tenant isolation
  So that no principal can escalate privileges or access another organization's resources

  Background:
    Given an initialized and unsealed Hekatekey server with organizations "Acme" and "Globex"

  # ── Organization Management ─────────────────────────────────────────────

  @happy-path @bdd-live
  Scenario: Create a new organization, update its name and timezone, and set its slug
    Given a signed-in user "alice@acme.test" in organization "Acme"
    When "alice@acme.test" calls POST "/organizations" with name "NewCo"
    Then the response status should be 201
    And the active organization should switch to "NewCo" with role "owner"
    When "alice@acme.test" calls PATCH "/organizations/current" with name "NewCo Labs" and timezone "America/Sao_Paulo"
    Then the response status should be 200
    And the organization name should be "NewCo Labs" and timezone should be "America/Sao_Paulo"
    When "alice@acme.test" calls PUT "/organizations/current/slug" with slug "newco-labs"
    Then the response status should be 200

  @negative @edge-case
  Scenario: Reject invalid organization timezone, non-manager organization updates, and federated organization creation
    Given a signed-in "Owner" "owner@acme.test", a "Member" "member@acme.test", and a federated user "fed@acme.test" in "Acme"
    When "owner@acme.test" calls PATCH "/organizations/current" with timezone "Mars/Olympus_Mons"
    Then the response status should be 400
    When "member@acme.test" calls PATCH "/organizations/current" with name "Hijacked"
    Then the response status should be 403
    When "fed@acme.test" calls POST "/organizations" with name "FederatedOrg"
    Then the response status should be 403

  # ── Invitations ─────────────────────────────────────────────────────────

  @happy-path @bdd-live
  Scenario: Create, preview, accept as a new user, and prevent replay of invitations
    Given a signed-in "Admin" "admin@acme.test" in organization "Acme"
    When "admin@acme.test" calls POST "/organizations/current/invitations" for "newbie@acme.test" with role "member"
    Then the response status should be 201
    And the response should return a one-time invitation token
    When an unauthenticated client calls GET "/invitations/{token}"
    Then the response status should be 200
    And the preview should show organization "Acme", role "member", and accountExists false
    When "newbie@acme.test" calls POST "/invitations/{token}/accept" with a valid password and displayName "Newbie"
    Then the response status should be 200
    And "newbie@acme.test" should become an active "member" of "Acme" without automatically verifying their email
    When "newbie@acme.test" attempts to accept the same invitation token a second time
    Then the response status should be 400

  @happy-path
  Scenario: Accept an invitation as an already signed-in user or anonymous existing user with MFA
    Given an active user "existing@globex.test" in "Globex" with TOTP MFA enabled
    And a pending invitation for "existing@globex.test" to join "Acme" as "viewer"
    When an unauthenticated request accepts the invitation with "existing@globex.test"'s valid password
    Then the response status should be 202
    And the response should require MFA completion with a challenge token
    And "existing@globex.test" should already be added as a member of "Acme"

  @negative @rbac @security
  Scenario: Enforce invitation role restrictions, email matching, revocation, sign_in_again, and joined_action_required
    Given a signed-in "Owner" "owner@acme.test" in "Acme"
    When "owner@acme.test" attempts to create an invitation with role "owner"
    Then the response status should be 400
    When "owner@acme.test" attempts to create an invitation with role "super_admin"
    Then the response status should be 400
    When "owner@acme.test" creates and immediately revokes an invitation via DELETE "/organizations/current/invitations/{invitation_id}" for "revoked@acme.test" with role "member"
    Then accepting the revoked invitation token should fail with status 400
    And attempting DELETE "/organizations/current/invitations/{other_org_invitation_id}" should return 404
    Given a pending invitation for "target@acme.test" to join "Acme"
    And a signed-in user "other@acme.test" with a different email
    When "other@acme.test" attempts to accept the invitation for "target@acme.test"
    Then the response status should be 403
    Given a signed-in user "stale@acme.test" whose sign-in proof is expired for "Acme"
    And a pending invitation for "stale@acme.test" to join "Acme"
    When "stale@acme.test" attempts to accept the invitation
    Then the response status should be 403
    And the JSON field "code" should be "sign_in_again"
    And the invitation should remain in "pending" state
    Given "Acme" has a default required action "VERIFY_EMAIL" enabled
    And a pending invitation for "actionuser@acme.test" to join "Acme"
    When "actionuser@acme.test" accepts the invitation as a new user
    Then the response status should be 403
    And the JSON field "code" should be "joined_action_required"

  # ── Roles, Membership & Owner Protection ────────────────────────────────

  @rbac @security @bdd-live
  Scenario: Enforce role matrix for Owner, Admin, Member, and Viewer on membership mutations
    Given organization "Acme" has an "Owner" "owner1@acme.test", a second "Owner" "owner2@acme.test", an "Admin" "admin@acme.test", a "Member" "member@acme.test", and a "Viewer" "viewer@acme.test"
    When "viewer@acme.test" lists GET "/organizations/current/members"
    Then the response status should be 200
    When "member@acme.test" attempts to change "viewer@acme.test"'s role via PATCH "/organizations/current/members/{id}"
    Then the response status should be 403
    When "admin@acme.test" changes "viewer@acme.test"'s role to "member"
    Then the response status should be 204
    When "admin@acme.test" attempts to promote "member@acme.test" to "owner"
    Then the response status should be 403
    When "admin@acme.test" attempts to demote "owner2@acme.test" to "admin"
    Then the response status should be 403
    When "admin@acme.test" attempts to remove "owner2@acme.test"
    Then the response status should be 403
    When "owner1@acme.test" demotes "owner2@acme.test" to "admin"
    Then the response status should be 204
    When "owner1@acme.test" attempts to grant role "super_admin"
    Then the response status should be 400

  @security @edge-case @bdd-live
  Scenario: Protect the last active owner from demotion, removal, suspension, or leaving
    Given organization "Acme" has a sole active "Owner" "sole@acme.test" and an "Admin" "admin@acme.test"
    When "sole@acme.test" attempts to demote themselves to "admin"
    Then the response status should be 400
    When "sole@acme.test" attempts to remove themselves via DELETE "/organizations/current/members/{self}"
    Then the response status should be 400
    When "sole@acme.test" attempts to leave via POST "/organizations/current/leave"
    Then the response status should be 400
    When "sole@acme.test" transfers ownership to "admin@acme.test" via POST "/organizations/current/transfer-ownership"
    Then the response status should be 204
    And "admin@acme.test" should hold role "owner" and "sole@acme.test" should hold role "admin"
    When "sole@acme.test" calls POST "/organizations/current/leave"
    Then the response status should be 204

  @negative @security
  Scenario: Refuse transferring ownership by non-owners, via federated session, or to suspended or disabled members
    Given organization "Acme" with "Owner" "owner@acme.test", "Admin" "admin@acme.test", and suspended member "suspended@acme.test"
    When "admin@acme.test" calls POST "/organizations/current/transfer-ownership" naming "admin@acme.test"
    Then the response status should be 403
    When "owner@acme.test" calls POST "/organizations/current/transfer-ownership" naming "owner@acme.test"
    Then the response status should be 400
    When "owner@acme.test" calls POST "/organizations/current/transfer-ownership" naming "suspended@acme.test"
    Then the response status should be 400

  @security @edge-case
  Scenario: Downgrade federated Owner sessions so they cannot perform owner-only actions
    Given "owner@acme.test" is an "Owner" of "Acme" signed in through a federated OIDC broker session
    When "owner@acme.test" attempts to transfer ownership of "Acme"
    Then the response status should be 403
    When "owner@acme.test" attempts to promote another member to "owner"
    Then the response status should be 403

  # ── API Keys ────────────────────────────────────────────────────────────

  @happy-path @security
  Scenario: Mint, use, configure DPoP requirement on, and revoke organization API keys
    Given a signed-in "Admin" "admin@acme.test" in "Acme"
    And the deployment scope catalog includes "reports:read"
    When "admin@acme.test" calls POST "/organizations/current/api-keys" with name "CI Key" and scopes ["reports:read"]
    Then the response status should be 201
    And the response should return a secret key starting with "wsk_"
    When "admin@acme.test" calls PUT "/organizations/current/api-keys/{key_id}/token-settings" with dpopBoundAccessTokens true
    Then the response status should be 200
    When "admin@acme.test" calls DELETE "/organizations/current/api-keys/{key_id}"
    Then the response status should be 204
    And using the revoked API key on an authenticated endpoint should fail with status 401

  @negative @rbac
  Scenario: Reject API key creation with unknown scopes or by non-managers
    Given a signed-in "Admin" "admin@acme.test" and a "Member" "member@acme.test" in "Acme"
    When "admin@acme.test" calls POST "/organizations/current/api-keys" with scopes ["nonexistent:scope"]
    Then the response status should be 400
    When "member@acme.test" calls POST "/organizations/current/api-keys" with name "Unauthorized Key"
    Then the response status should be 403

  # ── Self-Service & Cross-Tenant Organization / Platform Administration ──

  @happy-path @security
  Scenario: Manage own sessions with opaque session references and revoke other sessions
    Given a user "alice@acme.test" with three active sessions S1, S2, and S3
    When "alice@acme.test" requests GET "/auth/sessions" from S1
    Then the response status should be 200
    And every listed session should expose an opaque "sessionRef" distinct from the raw session token
    When "alice@acme.test" calls DELETE "/auth/sessions/{S2_ref}" from S1
    Then the response status should be 204
    And S2 should return 401 while S1 and S3 remain valid
    When "alice@acme.test" calls POST "/auth/sessions/revoke-others" from S1
    Then the response status should be 200
    And the JSON field "revoked" should be 1
    And S3 should return 401 while S1 remains valid

  @cross-tenant @security @negative @bdd-live
  Scenario: Enforce strict cross-tenant isolation on organization admin routes returning 404 for other organizations
    Given "alice@acme.test" is an "Owner" of both "Acme" and "Globex", currently signed in to "Acme"
    When "alice@acme.test" calls GET "/admin/organizations/{Globex_id}/users"
    Then the response status should be 404
    When "alice@acme.test" calls GET "/admin/organizations/{Globex_id}/sessions"
    Then the response status should be 404
    When "alice@acme.test" calls POST "/admin/organizations/{Globex_id}/users/{any_user}/suspend"
    Then the response status should be 404

  @rbac @security
  Scenario: Enforce Owner protection and self-target protection on organization user administration routes
    Given organization "Acme" with "Owner" "owner@acme.test", "Admin" "admin@acme.test", and "Member" "member@acme.test"
    When "admin@acme.test" suspends "member@acme.test" via POST "/admin/organizations/{Acme_id}/users/{member_id}/suspend"
    Then the response status should be 200
    And "member@acme.test"'s active sessions and refresh tokens in "Acme" should be revoked
    When "admin@acme.test" reactivates "member@acme.test" via POST "/admin/organizations/{Acme_id}/users/{member_id}/reactivate"
    Then the response status should be 204
    When "admin@acme.test" signs out "member@acme.test" via POST "/admin/organizations/{Acme_id}/users/{member_id}/sign-out"
    Then the response status should be 200 and revoke all active sessions and refresh families of "member@acme.test" in "Acme"
    When "admin@acme.test" revokes a single session via DELETE "/admin/organizations/{Acme_id}/sessions/{session_ref}"
    Then the response status should be 204 and attempting to revoke an unknown or other-org session_ref should return 404
    When "admin@acme.test" attempts to suspend, sign out, revoke a session of, or remove "owner@acme.test"
    Then every attempt should fail with status 403
    When "admin@acme.test" attempts to suspend or sign out themselves
    Then every attempt should fail with status 403

  @rbac @security
  Scenario: Allow platform operators to disable accounts and suspend organizations while blocking non-operators and federated operators
    Given a platform operator "op@platform.test" with a direct session
    And an organization "Acme" with sole owner "owner@acme.test" and an active API key
    When "owner@acme.test" attempts to call POST "/admin/organizations/{Acme_id}/suspend"
    Then the response status should be 403
    When "op@platform.test" calls POST "/admin/organizations/{Acme_id}/suspend"
    Then the response status should be 200
    And "owner@acme.test"'s session and "Acme"'s API key should be rejected
    When "op@platform.test" calls POST "/admin/organizations/{Acme_id}/reactivate"
    Then the response status should be 204
    When "op@platform.test" calls POST "/admin/users/{owner_id}/disable"
    Then the response status should be 200
    And "owner@acme.test" should be signed out everywhere
    When "op@platform.test" attempts to disable themselves
    Then the response status should be 403
    When "op@platform.test" signs in through a federated session and attempts POST "/admin/users/{owner_id}/enable"
    Then the response status should be 403
