@domain-agents
Feature: AI Agents Lifecycle, Sponsor Binding, Owner Protection, Delegation, Key Rotation, and Kill Switch
  As an organization member, sponsor, administrator, or owner
  I want AI agents registered as first-class public-key principals bound to an accountable human sponsor with hard ceilings and an irreversible kill switch
  So that automated principals never exceed their sponsor's authority, cannot compromise owners, and can be halted instantaneously

  Background:
    Given an initialized and unsealed Hekatekey server with issuer "https://id.acme.test"
    And organization "Acme" with registered resource "https://mcp.acme.test/mcp" and scopes ["tickets:read", "tickets:write", "billing:admin"]
    And organization "Acme" has an "Owner" "owner@acme.test", an "Admin" "admin@acme.test", a "Member" "member@acme.test", and a "Viewer" "viewer@acme.test"

  # ── Registration, Bounds & Role Matrix ──────────────────────────────────

  @happy-path @bdd-live
  Scenario: Register, list, and retrieve an AI agent with public JWKS, declared ceilings, and DPoP enabled by default
    When "owner@acme.test" calls POST "/organizations/current/agents" with name "Triage Bot", description "Labels incoming tickets", public ES256 JWKS, scopes ["tickets:read"], resources ["https://mcp.acme.test/mcp"], and mayActFor "sponsor"
    Then the response status should be 201
    And the response should include "agentId", "clientId" starting with "wsc_", "sponsorUserId" equal to "owner@acme.test", "dpopBoundAccessTokens": true, "mayActFor": "sponsor", and "status": "active"
    And the default "expiresAt" should be 90 days ahead
    When "owner@acme.test" calls GET "/organizations/current/agents" and GET "/organizations/current/agents/{agentId}"
    Then both responses should succeed with status 200 and omit any private key material

  @rbac @negative
  Scenario: Enforce role restrictions when registering AI agents
    When "viewer@acme.test" attempts POST "/organizations/current/agents"
    Then the response status should be 403
    When "member@acme.test" registers an agent sponsored by themselves with scopes within their role and mayActFor "sponsor"
    Then the response status should be 201
    When "member@acme.test" attempts to register an agent naming "admin@acme.test" as sponsor
    Then the response status should be 403
    When "member@acme.test" attempts to register an agent with mayActFor "members"
    Then the response status should be 403
    When "member@acme.test" attempts to register an agent with scope "billing:admin" outside their role's scopes
    Then the response status should be 403
    When "admin@acme.test" registers an agent naming "member@acme.test" as sponsor with mayActFor "members"
    Then the response status should be 201

  @negative @edge-case
  Scenario: Reject invalid agent names, descriptions, JWKS, private keys, unregistered resources, unknown scopes, and invalid expiry
    When "owner@acme.test" calls POST "/organizations/current/agents" with a blank name or a name exceeding 100 characters or containing control characters
    Then the response status should be 400
    When "owner@acme.test" calls POST "/organizations/current/agents" with a description exceeding 1000 characters
    Then the response status should be 400
    When "owner@acme.test" calls POST "/organizations/current/agents" with empty JWKS, more than 10 JWKs, or a JWK containing private member "d"
    Then the response status should be 400
    When "owner@acme.test" calls POST "/organizations/current/agents" with an unregistered resource "https://unknown.acme.test" or unknown scope "fake:scope"
    Then the response status should be 400
    When "owner@acme.test" calls POST "/organizations/current/agents" with "expiresAt" in the past or more than 366 days ahead
    Then the response status should be 400

  # ── Owner Protection ────────────────────────────────────────────────────

  @security @rbac @negative
  Scenario: Protect organization Owners from unauthorized agent sponsorship, key replacement, and delegation by non-owners
    When "admin@acme.test" attempts to call POST "/organizations/current/agents" naming "owner@acme.test" as sponsorUserId
    Then the response status should be 403
    Given "owner@acme.test" registers an agent "Owner Agent" sponsored by themselves
    When "admin@acme.test" attempts to replace the keys of "Owner Agent" via PUT "/organizations/current/agents/{agentId}/keys"
    Then the response status should be 403
    When "owner@acme.test" replaces the keys of "Owner Agent" via PUT "/organizations/current/agents/{agentId}/keys"
    Then the response status should be 200

  @security @negative
  Scenario: Refuse AI agent tokens on user-only, Keycloak Admin, and Shared Signals receiver endpoints
    Given an active agent "Triage Bot" holding its own client_credentials access token
    When "Triage Bot" calls GET "/auth/me"
    Then the response status should be 403
    When "Triage Bot" calls GET "/admin/realms/acme/users"
    Then the response status should be 403
    When "Triage Bot" calls POST "/ssf/streams"
    Then the response status should be 403

  # ── Agent Authentication, Own Tokens & Sponsor Binding ──────────────────

  @happy-path @security
  Scenario: Authenticate an agent with private_key_jwt and DPoP to mint kind=agent tokens within resource and scope ceilings
    Given "owner@acme.test" registered active agent "Triage Bot" with scopes ["tickets:read"] and resources ["https://mcp.acme.test/mcp"]
    When "Triage Bot" calls POST "/oauth/token" with grant_type "client_credentials", valid private_key_jwt client_assertion, DPoP proof, and resource "https://mcp.acme.test/mcp"
    Then the response status should be 200 with "token_type": "DPoP" and no refresh_token
    And the access token should carry "kind": "agent", "sub" equal to agentId, "agent_id" equal to agentId, "aud": "https://mcp.acme.test/mcp", and "cnf.jkt"
    When "Triage Bot" calls POST "/oauth/token" omitting "resource" when allowedResources is non-empty
    Then the response status should be 400 with error "invalid_target"
    When "Triage Bot" calls POST "/oauth/token" omitting the required DPoP proof
    Then the response status should be 400 with error "invalid_dpop_proof"

  @security @negative
  Scenario: Halt agent authentication and shrink effective scopes immediately when the sponsor changes standing or role
    Given "member@acme.test" sponsors active agent "Member Bot" with scopes ["tickets:read", "tickets:write"]
    When "admin@acme.test" demotes "member@acme.test" to "Viewer" whose role holds only ["tickets:read"]
    And "Member Bot" requests a token with scope "tickets:write"
    Then the request should fail with 400 "invalid_scope" while requesting "tickets:read" still succeeds
    When "admin@acme.test" suspends "member@acme.test" in "Acme"
    And "Member Bot" attempts to authenticate at POST "/oauth/token"
    Then the response status should be 401 with error "invalid_client"
    And introspecting previously issued tokens of "Member Bot" should report "active": false

  @negative @cross-tenant @bdd-live
  Scenario: Isolate agents strictly per organization
    Given organization "Globex" has an active owner "owner@globex.test"
    And "Acme" has an active agent "Acme Bot"
    When "owner@globex.test" calls GET "/organizations/current/agents/{Acme_Bot_id}"
    Then the response status should be 404
    When "owner@globex.test" calls POST "/organizations/current/agents/{Acme_Bot_id}/disable"
    Then the response status should be 404

  # ── Delegation (may_act / act) & CIBA ───────────────────────────────────

  @happy-path @security
  Scenario: Enforce mayActFor delegation scope across none, sponsor, and members via RFC 8693 token exchange
    Given agent "None Bot" with mayActFor "none", agent "Sponsor Bot" sponsored by "member@acme.test" with mayActFor "sponsor", and agent "Org Bot" with mayActFor "members"
    When "None Bot" attempts token exchange on a user access token
    Then the response status should be 400 with error "invalid_request"
    When "Sponsor Bot" performs token exchange on "member@acme.test"'s access token
    Then the response status should be 200 with "sub" equal to "member@acme.test" and "act.sub" equal to "Sponsor Bot"
    When "Sponsor Bot" attempts token exchange on "admin@acme.test"'s access token
    Then the response status should be 400 with error "invalid_request"
    When "Org Bot" performs token exchange on "member@acme.test"'s access token
    Then the response status should be 200 with "act.sub" equal to "Org Bot"

  @happy-path @security
  Scenario: Allow an agent to initiate CIBA human approval within its mayActFor and resource ceilings
    Given CIBA is enabled globally and agent "Sponsor Bot" is sponsored by "member@acme.test" with mayActFor "sponsor" and allowed resource "https://mcp.acme.test/mcp"
    When "Sponsor Bot" calls POST "/oauth/bc-authorize" for "member@acme.test" with resource "https://mcp.acme.test/mcp"
    Then the response status should be 200 with an "auth_req_id"
    When "member@acme.test" approves the request and "Sponsor Bot" polls POST "/oauth/token"
    Then the issued access token should carry "act.sub" equal to "Sponsor Bot" and "agent_id" equal to "Sponsor Bot"
    When "Sponsor Bot" calls POST "/oauth/bc-authorize" for "admin@acme.test" outside its mayActFor ceiling
    Then the response status should be 403 with error "access_denied"

  # ── Key Rotation & Irreversible Kill Switch ─────────────────────────────

  @happy-path @rbac
  Scenario: Rotate an agent's public keys immediately invalidating the previous signing key
    Given "member@acme.test" sponsors active agent "Member Bot" with key pair K1
    When another regular member "other@acme.test" attempts PUT "/organizations/current/agents/{id}/keys"
    Then the response status should be 403
    When "member@acme.test" replaces the agent's JWKS with key pair K2 via PUT "/organizations/current/agents/{id}/keys"
    Then the response status should be 200
    And authenticating at POST "/oauth/token" with K1 should fail with 401 "invalid_client"
    And authenticating at POST "/oauth/token" with K2 should succeed with status 200

  @security @happy-path @bdd-live
  Scenario: Trigger the irreversible kill switch and immediately invalidate own and delegated tokens
    Given "member@acme.test" sponsors active agent "Killable Bot"
    And "Killable Bot" holds its own access token AT_OWN and a delegated user access token AT_DELEGATED
    When "admin@acme.test" calls POST "/organizations/current/agents/{id}/disable" with reason "Compromised runtime"
    Then the response status should be 200
    And the agent view should show "status": "disabled", non-null "disabledAt", and "disabledReason": "Compromised runtime"
    And authenticating as "Killable Bot" at POST "/oauth/token" should fail immediately with 401 "invalid_client"
    And introspecting AT_OWN should immediately report "active": false
    And introspecting AT_DELEGATED should immediately report "active": false
    And calling POST "/organizations/current/agents/{id}/disable" a second time should be idempotent with status 200
    And no endpoint should exist to re-enable a disabled agent
    And the "hekatekey_agent_kill_switch" metric and an "agent_disabled" audit event should be recorded
