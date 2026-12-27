@domain-federation @domain-ldap
Feature: LDAP and Active Directory User Federation, Bind Authentication, and Synchronization
  As an enterprise administrator
  I want LDAP/Active Directory user federation with sealed bind credentials, TLS enforcement, JIT sign-in, and scheduled sync
  So that corporate directory users authenticate seamlessly and lose access immediately when removed from the directory

  Background:
    Given an initialized and unsealed Hekatekey server on PostgreSQL
    And an organization (realm) "acme" and an accessible mock LDAP directory server

  # ── Configuration, Sealed Credentials & Connection Testing ──────────────

  @happy-path @security
  Scenario: Configure an LDAP provider with sealed bind credentials and test connection and authentication
    When an owner of "acme" creates an LDAP user storage component with TLS enabled and a bind password
    Then the bind password should be sealed at rest with organization-scoped AAD and never returned in plaintext
    When the owner triggers LDAP connection test and authentication test against the directory
    Then both tests should report success
    Given the server is restarted in sealed state
    When an operation attempts to open the LDAP bind password while sealed
    Then the server should refuse with status 503

  @security @negative @rbac @cross-tenant
  Scenario: Enforce TLS/StartTLS, reject bad bind credentials or unreachable directories, and enforce RBAC and cross-realm isolation on LDAP components
    Given outbound config "allow_plaintext_ldap" is false
    When an organization configures a plain "ldap://" connection URL without StartTLS
    Then connecting to the directory should be refused
    When an LDAP component is tested with invalid bind credentials or an unreachable directory endpoint
    Then connection and authentication tests should report failure without exposing credentials
    When a "Member" or "Viewer" attempts to create, update, or sync an LDAP component in "acme"
    Then the response status should be 403
    When an administrator of realm "globex" attempts to read, modify, or sync an LDAP component belonging to "acme"
    Then the response status should be 404

  # ── Bind Authentication, JIT Import & Password Management ───────────────

  @happy-path @security
  Scenario: Authenticate LDAP user via directory bind, JIT-import into organization, and scope session as federated
    Given "acme" has an enabled LDAP directory containing user "jdoe" with email "jdoe@corp.test"
    When "jdoe" signs in to realm "acme" with their LDAP directory password
    Then Hekatekey should verify credentials via LDAP bind, import "jdoe" into "acme" once, and issue a federated session scoped strictly to "acme"
    When "jdoe" is removed or disabled in the LDAP directory
    And "jdoe" attempts to sign in again
    Then sign-in should fail with 401

  @happy-path @negative
  Scenario: Enforce writable vs read-only LDAP directory password changes and must_change_password required actions
    Given a user "ro-user" linked to a read-only LDAP directory
    When "ro-user" attempts to change password via POST "/auth/password" or password reset
    Then the password change should be refused without mutating local state
    Given a user "rw-user" linked to a writable LDAP directory whose directory flags "must_change_password"
    When "rw-user" signs in through the browser OAuth flow
    Then "rw-user" should be routed to "/login/action" for "UPDATE_PASSWORD" and updating the password should write to the LDAP directory

  # ── Full Sync, Changed-Users Sync & Telemetry ───────────────────────────

  @happy-path @edge-case
  Scenario: Run full and changed-users LDAP synchronization with distributed lease and suspend removed members
    Given "acme" has an enabled LDAP directory with users "u1" and "u2" and mapped group "Ops"
    When a full LDAP sync runs
    Then "u1" and "u2" should be imported into "acme" with mapped attributes and membership in "Ops"
    And Prometheus gauges "hekatekey_directories" and "hekatekey_directory_last_check_timestamp_seconds" should reflect healthy directory state
    When "u2" is deleted from the LDAP directory and a subsequent sync runs
    Then "u2" should be suspended or deactivated in "acme" and lose active sessions
    When two server instances attempt to sync the same LDAP directory concurrently
    Then the distributed sync lease should ensure only one sync executes at a time

  @security @edge-case
  Scenario: Enforce bounded BER decoding and concurrent single-import uniqueness for LDAP users
    When an LDAP server returns an oversized or malformed BER message
    Then the LDAP client should reject the message safely within configured BER bounds
    When two concurrent first-time logins arrive for the same new LDAP user "race-user"
    Then exactly one user record should be imported into "acme" without duplicate conflicts
