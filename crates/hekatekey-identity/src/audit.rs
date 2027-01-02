//! Security audit trail — append-only records of who did what to which
//! account, from where. [`AuditStore`] is the trait boundary a host
//! implements over its own storage (`hekatekey-postgres`'s
//! `PgAuditStore` is the reference implementation); everything else here is
//! plain data plus two pure helpers ([`sanitize_metadata`],
//! [`AuditQuery::effective_limit`]).
//!
//! # Emitting an event
//!
//! Build a [`NewAuditEvent`] with [`NewAuditEvent::new`] and the builder
//! methods, then [`AuditStore::record`] it. That is the whole API a new
//! emitter needs — a feature that wants its own event kind adds a variant
//! to [`AuditEventType`] (and its `as_str`/`parse` arms) and nothing else.
//!
//! ```ignore
//! audit.record(
//!     NewAuditEvent::new(AuditEventType::LoginFailed)
//!         .target_user(user_id)
//!         .ip(client_ip)
//!         .metadata(serde_json::json!({ "reason": "invalid_credentials" })),
//! ).await?;
//! ```
//!
//! # What an event must never carry
//!
//! A password, a TOTP secret or code, a backup code, a session id, an API
//! key, a reset or invitation token, a challenge token — anything that
//! would let a reader of the audit log ACT as someone. An audit log is read
//! by more people, kept longer and copied to more places than the secrets
//! it describes. [`sanitize_metadata`] (which [`AuditStore::record`]
//! implementations must apply) redacts values under the obvious key names
//! as a backstop, but the rule is on the emitter: identify the actor by id,
//! never by credential. The same reasoning is why actors are ids only and
//! there is no email column.
//!
//! # Scope and tenancy
//!
//! [`NewAuditEvent::org_id`] is the organization the event happened IN,
//! when there is one: a sign-in into org A, an API key of org B. Some
//! events have none — a failed sign-in for an email that matches no
//! account, or an MFA change (MFA is user-global, like the password) made
//! outside any session. Those rows are visible to whoever operates the
//! deployment, never to an organization's admins: [`AuditQuery::org_id`]
//! matches exactly, and a `NULL` org never matches an org filter. Listing
//! "everything about users of my org" across orgs would leak what those
//! users do in OTHER organizations, so there is deliberately no such query.
//!
//! # Append-only
//!
//! The trait has no update and no delete. Retention (dropping rows older
//! than N days) is an operator's job, done in the database, not an
//! application capability a compromised handler could call.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What happened. Stored as [`AuditEventType::as_str`]; add a variant (and
/// both match arms) for a new kind of event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    /// A session was started (both factors, when the account has MFA).
    LoginSucceeded,
    /// A password (or second factor, see `MfaFailed`) did not check out,
    /// or the account was locked. `metadata.reason` says which.
    LoginFailed,
    /// The failure that locked the account.
    LockedOut,
    /// A password check passed for an MFA account; a challenge was issued.
    MfaChallengeIssued,
    /// A TOTP or backup code completed a sign-in.
    MfaVerified,
    /// A TOTP or backup code was wrong.
    MfaFailed,
    /// TOTP enrollment was confirmed: MFA is now on.
    MfaEnrolled,
    MfaDisabled,
    BackupCodesRegenerated,
    /// A WebAuthn passkey / FIDO2 credential was registered.
    PasskeyRegistered,
    /// A WebAuthn passkey / FIDO2 credential was deleted.
    PasskeyDeleted,
    /// A WebAuthn assertion presented a non-advancing signCount (potential cloned authenticator).
    PasskeyCloneDetected,
    Logout,
    PasswordChanged,
    /// A request was refused by a per-source rate limit.
    RateLimited,
    /// An authorization request succeeded: a code went to the client.
    /// `metadata` carries the client id and granted scopes.
    AuthorizationGranted,
    /// An authorization request ended in an error sent to the client
    /// (the user declined, `prompt=none` could not be satisfied, ...).
    AuthorizationDenied,
    /// The user approved a client's access on the consent screen.
    ConsentGranted,
    /// A client (or an agent) asked for a user's approval through the back
    /// channel (CIBA). `metadata`: client, agent, what was asked.
    AuthorizationRequested,
    /// An access token (and possibly a refresh or ID token) was issued.
    /// `metadata.grant` says by which grant.
    TokenIssued,
    /// A token or a refresh family was revoked. `metadata.reason` says why.
    TokenRevoked,
    /// A used refresh token was presented again; its family is revoked.
    RefreshReuseDetected,
    /// A used authorization code was presented again; what it produced is
    /// revoked.
    AuthorizationCodeReplayed,
    /// An agent was registered. `metadata`: agent id, sponsor, scopes.
    AgentCreated,
    /// An agent's public keys were replaced.
    AgentKeysRotated,
    /// An agent's kill switch was pulled. `metadata.reason`.
    AgentDisabled,
    /// A token exchange (RFC 8693) issued a token. `metadata`: subject,
    /// the full actor chain, audience, scope, jti.
    TokenExchanged,
    /// An OAuth client was registered (by an administrator or through
    /// dynamic registration). `metadata.clientId`, `metadata.source`.
    ClientCreated,
    /// An OAuth client's metadata was replaced.
    ClientUpdated,
    /// An OAuth client was deleted.
    ClientDeleted,
    /// An OAuth client's secret was replaced.
    ClientSecretRotated,
    /// A SCIM provisioning token was minted. `metadata.credentialId`,
    /// `metadata.name`, `metadata.provisioningDomain`.
    ScimTokenCreated,
    /// A SCIM provisioning token was revoked. `metadata.credentialId`.
    ScimTokenRevoked,
    /// SCIM created or linked a User (`target_user_id`).
    /// `metadata.accountCreated`.
    ScimUserCreated,
    /// SCIM changed a User. `metadata.changes` lists what: `attributes`,
    /// `active`, `role`, `password`.
    ScimUserUpdated,
    /// SCIM removed a User from the organization. `metadata.accountDeleted`.
    ScimUserDeleted,
    /// SCIM created a Group. `metadata.groupId`.
    ScimGroupCreated,
    /// SCIM changed a Group. `metadata.groupId`.
    ScimGroupUpdated,
    /// SCIM deleted a Group. `metadata.groupId`.
    ScimGroupDeleted,
    /// A credential was stored in the vault. `metadata`: `reference`,
    /// `credentialId`, `kind`.
    VaultCredentialCreated,
    /// A vault credential got a new value. `metadata`: `reference`,
    /// `credentialId`, `version`.
    VaultCredentialRotated,
    /// A vault credential was revoked and its values destroyed.
    /// `metadata`: `reference`, `credentialId`.
    VaultCredentialRevoked,
    /// A vault credential was read by reference (its value, or an access
    /// token obtained with it). `metadata`: `reference`, `credentialId`,
    /// `version`, who read it (`subject`, `subjectKind`, `clientId`), the
    /// agent (`agentId`) and actor chain (`actors`) it read through, and
    /// the `resource` it was read for.
    VaultCredentialRead,
    /// A read by reference was refused. `metadata`: `reference`,
    /// `reason`, and who asked, as for `VaultCredentialRead`.
    VaultReadDenied,
    /// An upstream Identity Provider was configured for an organization.
    IdentityProviderCreated,
    /// An upstream Identity Provider configuration was updated.
    IdentityProviderUpdated,
    /// An upstream Identity Provider was deleted.
    IdentityProviderDeleted,
    /// A user signed in via an upstream brokered Identity Provider.
    BrokerLoginSucceeded,
    /// A brokered upstream login failed (invalid state, bad token, policy).
    BrokerLoginFailed,
    /// An upstream external subject was linked to an existing local account.
    BrokerIdentityLinked,
    /// The link of an account got the name by which this server now knows its
    /// user at the provider, or went because another link had it
    /// (`linkRemoved`).
    BrokerIdentityRenamed,
    /// An application read the tokens an upstream Identity Provider issued
    /// for its user. `metadata`: `alias`, `providerId`, `clientId`.
    BrokerTokenRead,
    /// A new local user was JIT-provisioned from an upstream Identity Provider.
    BrokerUserProvisioned,
    /// A member was imported from an LDAP directory.
    DirectoryUserImported,
    /// A member was suspended because the directory they come from no longer
    /// has them, or has them disabled.
    DirectoryUserSuspended,
    /// Such a suspension ended: the directory has the member again.
    DirectoryUserRestored,
    /// A directory has an entry under the user name of a member who is not
    /// that entry: it was not linked, nor imported.
    DirectoryNameConflict,
    /// An administrator took the user name from a member their directory no
    /// longer has.
    DirectoryNameReleased,
    /// So many members were missing from a directory at once that none was
    /// suspended.
    DirectoryRemovalsHeld,
    /// A directory was synchronized on an administrator's request.
    DirectorySynchronized,
    /// A directory, or a mapper of one, was added to an organization.
    ComponentCreated,
    /// A directory or a mapper was changed.
    ComponentUpdated,
    /// A directory or a mapper was deleted.
    ComponentDeleted,
    /// A realm changed how it uses a required action.
    RequiredActionConfigured,
    /// An administrator demanded actions of a member, or lifted some.
    RequiredActionsDemanded,
    /// A member did what the organization demanded.
    RequiredActionCompleted,
    /// A member signed in without what the organization demands of them,
    /// which their account cannot do.
    RequiredActionsNotAsked,
    /// A SAML 2.0 upstream IdP was configured for an organization.
    SamlProviderCreated,
    /// A SAML 2.0 upstream IdP configuration was updated.
    SamlProviderUpdated,
    /// A SAML 2.0 upstream IdP configuration was deleted.
    SamlProviderDeleted,
    /// The metadata of a SAML 2.0 upstream IdP could not be read again, or
    /// said something nobody known vouches for: nothing changed.
    SamlMetadataRefused,
    /// A SAML 2.0 upstream IdP changed the mapped groups a user is in.
    SamlGroupsSynchronized,
    /// A SAML 2.0 downstream SP client was registered for an organization.
    SamlClientCreated,
    /// A SAML 2.0 downstream SP client configuration was updated.
    SamlClientUpdated,
    /// A SAML 2.0 downstream SP client was deleted.
    SamlClientDeleted,
    /// A user signed in via a SAML 2.0 upstream Identity Provider.
    SamlLoginSucceeded,
    /// A SAML 2.0 ACS assertion callback was rejected.
    SamlLoginFailed,
    /// HekateKey (as SAML 2.0 IdP) issued a signed assertion to an SP.
    SamlAssertionIssued,
    /// An operator published the next SAML signing key.
    SamlSigningKeyPrepared,
    /// An operator made the next SAML signing key the one that signs.
    SamlSigningKeyActivated,
    /// An operator took a SAML signing key out of the metadata.
    SamlSigningKeyRetired,
    /// A password-reset link was sent to the account (`target_user_id`).
    PasswordResetRequested,
    /// A member was suspended from an organization (`target_user_id`).
    MemberSuspended,
    /// A member's suspension was lifted.
    MemberReactivated,
    /// A member was signed out of an organization, offline access included.
    MemberSignedOut,
    /// A member left an organization or was removed from it; the actor is
    /// the member when they left themselves.
    MemberRemoved,
    /// A member's role changed. `metadata.from`, `metadata.to`.
    MemberRoleChanged,
    /// Sessions were ended by a person: one (`metadata.reference`, its
    /// `sessionRef`) or every other session of theirs (`metadata.count`).
    SessionRevoked,
    /// An account was disabled in every organization.
    UserDisabled,
    /// A disabled account was enabled again.
    UserEnabled,
    /// A platform operator replaced an account's profile.
    UserUpdated,
    OrganizationCreated,
    /// An organization's own fields changed. `metadata.changes` names them.
    OrganizationUpdated,
    OrganizationDeleted,
    OrganizationSuspended,
    OrganizationReactivated,
    /// Everyone was signed out of an organization, offline access included.
    OrganizationSignedOut,
    /// Settings were replaced or removed: the deployment's (no `org_id`) or an
    /// organization's. Never the values, which can hold credentials.
    SettingsUpdated,
    /// An API key was created. `metadata`: `credentialId`, `name`, `scopes`.
    ApiKeyCreated,
    /// An API key's token settings changed. `metadata.credentialId`.
    ApiKeyUpdated,
    /// An API key was revoked. `metadata.credentialId`.
    ApiKeyRevoked,
    /// Signing keys were rotated. `metadata.use` (`tokens` or
    /// `shared_signals`) and `metadata.kids`.
    SigningKeysRotated,
    /// An instance was unsealed over HTTP.
    ServerUnsealed,
    /// An invitation was sent. `metadata`: `invitationId`, `role`.
    InvitationCreated,
    /// An open invitation was revoked. `metadata.invitationId`.
    InvitationRevoked,
    /// Someone joined an organization by invitation.
    /// `metadata`: `invitationId`, `role`.
    InvitationAccepted,
    /// A client-registration credential was minted. `metadata.credentialId`.
    InitialAccessTokenCreated,
    /// A client-registration credential was revoked. `metadata.credentialId`.
    InitialAccessTokenRevoked,
    /// An OAuth client's provider policy was replaced. `metadata.clientId`.
    ClientPolicyUpdated,
    /// A resource indicator was registered. `metadata.resource`.
    ResourceCreated,
    /// A resource indicator was removed. `metadata.resource`.
    ResourceDeleted,
    /// The hosted pages' theme, stylesheet, templates or files changed.
    /// `metadata`: `part`, `action`.
    AppearanceUpdated,
    /// An administrator changed a Shared Signals stream's status.
    /// `metadata`: `streamId`, `status`.
    SharedSignalsStreamUpdated,
    /// A realm or client role was created. `metadata`: `roleId`, `role` and,
    /// for a client role, `clientId`.
    RoleCreated,
    /// A role or its composites changed. `metadata` as for `RoleCreated`, and
    /// `composites` (`added` or `removed`).
    RoleUpdated,
    /// A role was deleted. `metadata` as for `RoleCreated`.
    RoleDeleted,
    /// Roles were given to a user (`target_user_id`) or a group
    /// (`metadata.groupId`). `metadata.roles`, `metadata.clientId`.
    RoleMappingsAdded,
    /// Roles were taken from a user or a group. `metadata` as for
    /// `RoleMappingsAdded`.
    RoleMappingsRemoved,
    /// A user (`target_user_id`) joined a group. `metadata.groupId`.
    GroupMemberAdded,
    /// A user left a group. `metadata.groupId`.
    GroupMemberRemoved,
    /// A client scope was created. `metadata`: `scopeId`, `name`.
    ClientScopeCreated,
    /// A client scope was replaced (`metadata`: `scopeId`, `name`), or its
    /// protocol mappers or role scope mappings changed (`scopeId`, `changed`).
    ClientScopeUpdated,
    /// A client scope was deleted. `metadata`: `scopeId`, `name`.
    ClientScopeDeleted,
    /// A client scope became a client's (`metadata.clientId`), or a default
    /// or optional one of the realm. `metadata`: `scopeId`, `optional`.
    ClientScopeAssigned,
    /// A client scope was taken from a client or from the realm's defaults.
    /// `metadata` as for `ClientScopeAssigned`.
    ClientScopeUnassigned,
    /// The Authorization Services settings of a client changed. `metadata`:
    /// `clientId`, `kind` (`resource-server`, `resource`, `scope` or
    /// `policy`), `operation` (`CREATE`, `UPDATE` or `DELETE`) and the `path`
    /// below the resource server.
    AuthorizationServicesUpdated,
    /// An organization's user-profile configuration was replaced.
    UserProfileUpdated,
    /// An administrator removed a credential of a user. `metadata.kind`.
    CredentialRemoved,
    /// An administrator or the user named or moved an authenticator app.
    /// `metadata.credentialId` and `metadata.changed`.
    CredentialUpdated,
    /// An administrator cleared the failed sign-ins of a user, or of every
    /// member (no `target_user_id`).
    LockoutCleared,
    /// An administrator opened a least-privilege impersonation session for a
    /// realm member. `target_user_id` is the impersonated user; `metadata`
    /// records the impersonator and session id.
    UserImpersonated,
    /// An administrator's impersonation request was refused (insufficient
    /// privilege, protected operator/admin target, or disabled/locked user).
    UserImpersonationDenied,
}

impl AuditEventType {
    pub const ALL: [AuditEventType; 132] = [
        AuditEventType::LoginSucceeded,
        AuditEventType::LoginFailed,
        AuditEventType::LockedOut,
        AuditEventType::MfaChallengeIssued,
        AuditEventType::MfaVerified,
        AuditEventType::MfaFailed,
        AuditEventType::MfaEnrolled,
        AuditEventType::MfaDisabled,
        AuditEventType::BackupCodesRegenerated,
        AuditEventType::PasskeyRegistered,
        AuditEventType::PasskeyDeleted,
        AuditEventType::PasskeyCloneDetected,
        AuditEventType::Logout,
        AuditEventType::PasswordChanged,
        AuditEventType::RateLimited,
        AuditEventType::AuthorizationGranted,
        AuditEventType::AuthorizationDenied,
        AuditEventType::ConsentGranted,
        AuditEventType::AuthorizationRequested,
        AuditEventType::TokenIssued,
        AuditEventType::TokenRevoked,
        AuditEventType::RefreshReuseDetected,
        AuditEventType::AuthorizationCodeReplayed,
        AuditEventType::AgentCreated,
        AuditEventType::AgentKeysRotated,
        AuditEventType::AgentDisabled,
        AuditEventType::TokenExchanged,
        AuditEventType::ClientCreated,
        AuditEventType::ClientUpdated,
        AuditEventType::ClientDeleted,
        AuditEventType::ClientSecretRotated,
        AuditEventType::ScimTokenCreated,
        AuditEventType::ScimTokenRevoked,
        AuditEventType::ScimUserCreated,
        AuditEventType::ScimUserUpdated,
        AuditEventType::ScimUserDeleted,
        AuditEventType::ScimGroupCreated,
        AuditEventType::ScimGroupUpdated,
        AuditEventType::ScimGroupDeleted,
        AuditEventType::VaultCredentialCreated,
        AuditEventType::VaultCredentialRotated,
        AuditEventType::VaultCredentialRevoked,
        AuditEventType::VaultCredentialRead,
        AuditEventType::VaultReadDenied,
        AuditEventType::IdentityProviderCreated,
        AuditEventType::IdentityProviderUpdated,
        AuditEventType::IdentityProviderDeleted,
        AuditEventType::BrokerLoginSucceeded,
        AuditEventType::BrokerLoginFailed,
        AuditEventType::BrokerIdentityLinked,
        AuditEventType::BrokerIdentityRenamed,
        AuditEventType::BrokerTokenRead,
        AuditEventType::BrokerUserProvisioned,
        AuditEventType::DirectoryUserImported,
        AuditEventType::DirectoryUserSuspended,
        AuditEventType::DirectoryUserRestored,
        AuditEventType::DirectoryNameConflict,
        AuditEventType::DirectoryNameReleased,
        AuditEventType::DirectoryRemovalsHeld,
        AuditEventType::DirectorySynchronized,
        AuditEventType::ComponentCreated,
        AuditEventType::ComponentUpdated,
        AuditEventType::ComponentDeleted,
        AuditEventType::RequiredActionConfigured,
        AuditEventType::RequiredActionsDemanded,
        AuditEventType::RequiredActionCompleted,
        AuditEventType::RequiredActionsNotAsked,
        AuditEventType::SamlProviderCreated,
        AuditEventType::SamlProviderUpdated,
        AuditEventType::SamlProviderDeleted,
        AuditEventType::SamlMetadataRefused,
        AuditEventType::SamlGroupsSynchronized,
        AuditEventType::SamlClientCreated,
        AuditEventType::SamlClientUpdated,
        AuditEventType::SamlClientDeleted,
        AuditEventType::SamlLoginSucceeded,
        AuditEventType::SamlLoginFailed,
        AuditEventType::SamlAssertionIssued,
        AuditEventType::SamlSigningKeyPrepared,
        AuditEventType::SamlSigningKeyActivated,
        AuditEventType::SamlSigningKeyRetired,
        AuditEventType::PasswordResetRequested,
        AuditEventType::MemberSuspended,
        AuditEventType::MemberReactivated,
        AuditEventType::MemberSignedOut,
        AuditEventType::MemberRemoved,
        AuditEventType::MemberRoleChanged,
        AuditEventType::SessionRevoked,
        AuditEventType::UserDisabled,
        AuditEventType::UserEnabled,
        AuditEventType::UserUpdated,
        AuditEventType::OrganizationCreated,
        AuditEventType::OrganizationUpdated,
        AuditEventType::OrganizationDeleted,
        AuditEventType::OrganizationSuspended,
        AuditEventType::OrganizationReactivated,
        AuditEventType::OrganizationSignedOut,
        AuditEventType::SettingsUpdated,
        AuditEventType::ApiKeyCreated,
        AuditEventType::ApiKeyUpdated,
        AuditEventType::ApiKeyRevoked,
        AuditEventType::SigningKeysRotated,
        AuditEventType::ServerUnsealed,
        AuditEventType::InvitationCreated,
        AuditEventType::InvitationRevoked,
        AuditEventType::InvitationAccepted,
        AuditEventType::InitialAccessTokenCreated,
        AuditEventType::InitialAccessTokenRevoked,
        AuditEventType::ClientPolicyUpdated,
        AuditEventType::ResourceCreated,
        AuditEventType::ResourceDeleted,
        AuditEventType::AppearanceUpdated,
        AuditEventType::SharedSignalsStreamUpdated,
        AuditEventType::RoleCreated,
        AuditEventType::RoleUpdated,
        AuditEventType::RoleDeleted,
        AuditEventType::RoleMappingsAdded,
        AuditEventType::RoleMappingsRemoved,
        AuditEventType::GroupMemberAdded,
        AuditEventType::GroupMemberRemoved,
        AuditEventType::ClientScopeCreated,
        AuditEventType::ClientScopeUpdated,
        AuditEventType::ClientScopeDeleted,
        AuditEventType::ClientScopeAssigned,
        AuditEventType::ClientScopeUnassigned,
        AuditEventType::AuthorizationServicesUpdated,
        AuditEventType::UserProfileUpdated,
        AuditEventType::CredentialRemoved,
        AuditEventType::CredentialUpdated,
        AuditEventType::LockoutCleared,
        AuditEventType::UserImpersonated,
        AuditEventType::UserImpersonationDenied,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            AuditEventType::LoginSucceeded => "login_succeeded",
            AuditEventType::LoginFailed => "login_failed",
            AuditEventType::LockedOut => "locked_out",
            AuditEventType::MfaChallengeIssued => "mfa_challenge_issued",
            AuditEventType::MfaVerified => "mfa_verified",
            AuditEventType::MfaFailed => "mfa_failed",
            AuditEventType::MfaEnrolled => "mfa_enrolled",
            AuditEventType::MfaDisabled => "mfa_disabled",
            AuditEventType::BackupCodesRegenerated => "backup_codes_regenerated",
            AuditEventType::PasskeyRegistered => "passkey_registered",
            AuditEventType::PasskeyDeleted => "passkey_deleted",
            AuditEventType::PasskeyCloneDetected => "passkey_clone_detected",
            AuditEventType::Logout => "logout",
            AuditEventType::PasswordChanged => "password_changed",
            AuditEventType::RateLimited => "rate_limited",
            AuditEventType::AuthorizationGranted => "authorization_granted",
            AuditEventType::AuthorizationDenied => "authorization_denied",
            AuditEventType::ConsentGranted => "consent_granted",
            AuditEventType::AuthorizationRequested => "authorization_requested",
            AuditEventType::TokenIssued => "token_issued",
            AuditEventType::TokenRevoked => "token_revoked",
            AuditEventType::RefreshReuseDetected => "refresh_reuse_detected",
            AuditEventType::AuthorizationCodeReplayed => "authorization_code_replayed",
            AuditEventType::AgentCreated => "agent_created",
            AuditEventType::AgentKeysRotated => "agent_keys_rotated",
            AuditEventType::AgentDisabled => "agent_disabled",
            AuditEventType::TokenExchanged => "token_exchanged",
            AuditEventType::ClientCreated => "client_created",
            AuditEventType::ClientUpdated => "client_updated",
            AuditEventType::ClientDeleted => "client_deleted",
            AuditEventType::ClientSecretRotated => "client_secret_rotated",
            AuditEventType::ScimTokenCreated => "scim_token_created",
            AuditEventType::ScimTokenRevoked => "scim_token_revoked",
            AuditEventType::ScimUserCreated => "scim_user_created",
            AuditEventType::ScimUserUpdated => "scim_user_updated",
            AuditEventType::ScimUserDeleted => "scim_user_deleted",
            AuditEventType::ScimGroupCreated => "scim_group_created",
            AuditEventType::ScimGroupUpdated => "scim_group_updated",
            AuditEventType::ScimGroupDeleted => "scim_group_deleted",
            AuditEventType::VaultCredentialCreated => "vault_credential_created",
            AuditEventType::VaultCredentialRotated => "vault_credential_rotated",
            AuditEventType::VaultCredentialRevoked => "vault_credential_revoked",
            AuditEventType::VaultCredentialRead => "vault_credential_read",
            AuditEventType::VaultReadDenied => "vault_read_denied",
            AuditEventType::IdentityProviderCreated => "identity_provider_created",
            AuditEventType::IdentityProviderUpdated => "identity_provider_updated",
            AuditEventType::IdentityProviderDeleted => "identity_provider_deleted",
            AuditEventType::BrokerLoginSucceeded => "broker_login_succeeded",
            AuditEventType::BrokerLoginFailed => "broker_login_failed",
            AuditEventType::BrokerIdentityLinked => "broker_identity_linked",
            AuditEventType::BrokerIdentityRenamed => "broker_identity_renamed",
            AuditEventType::BrokerTokenRead => "broker_token_read",
            AuditEventType::BrokerUserProvisioned => "broker_user_provisioned",
            AuditEventType::DirectoryUserImported => "directory_user_imported",
            AuditEventType::DirectoryUserSuspended => "directory_user_suspended",
            AuditEventType::DirectoryUserRestored => "directory_user_restored",
            AuditEventType::DirectoryNameConflict => "directory_name_conflict",
            AuditEventType::DirectoryNameReleased => "directory_name_released",
            AuditEventType::DirectoryRemovalsHeld => "directory_removals_held",
            AuditEventType::DirectorySynchronized => "directory_synchronized",
            AuditEventType::ComponentCreated => "component_created",
            AuditEventType::ComponentUpdated => "component_updated",
            AuditEventType::ComponentDeleted => "component_deleted",
            AuditEventType::RequiredActionConfigured => "required_action_configured",
            AuditEventType::RequiredActionsDemanded => "required_actions_demanded",
            AuditEventType::RequiredActionCompleted => "required_action_completed",
            AuditEventType::RequiredActionsNotAsked => "required_actions_not_asked",
            AuditEventType::SamlProviderCreated => "saml_provider_created",
            AuditEventType::SamlProviderUpdated => "saml_provider_updated",
            AuditEventType::SamlProviderDeleted => "saml_provider_deleted",
            AuditEventType::SamlMetadataRefused => "saml_metadata_refused",
            AuditEventType::SamlGroupsSynchronized => "saml_groups_synchronized",
            AuditEventType::SamlClientCreated => "saml_client_created",
            AuditEventType::SamlClientUpdated => "saml_client_updated",
            AuditEventType::SamlClientDeleted => "saml_client_deleted",
            AuditEventType::SamlLoginSucceeded => "saml_login_succeeded",
            AuditEventType::SamlLoginFailed => "saml_login_failed",
            AuditEventType::SamlAssertionIssued => "saml_assertion_issued",
            AuditEventType::SamlSigningKeyPrepared => "saml_signing_key_prepared",
            AuditEventType::SamlSigningKeyActivated => "saml_signing_key_activated",
            AuditEventType::SamlSigningKeyRetired => "saml_signing_key_retired",
            AuditEventType::PasswordResetRequested => "password_reset_requested",
            AuditEventType::MemberSuspended => "member_suspended",
            AuditEventType::MemberReactivated => "member_reactivated",
            AuditEventType::MemberSignedOut => "member_signed_out",
            AuditEventType::MemberRemoved => "member_removed",
            AuditEventType::MemberRoleChanged => "member_role_changed",
            AuditEventType::SessionRevoked => "session_revoked",
            AuditEventType::UserDisabled => "user_disabled",
            AuditEventType::UserEnabled => "user_enabled",
            AuditEventType::UserUpdated => "user_updated",
            AuditEventType::OrganizationCreated => "organization_created",
            AuditEventType::OrganizationUpdated => "organization_updated",
            AuditEventType::OrganizationDeleted => "organization_deleted",
            AuditEventType::OrganizationSuspended => "organization_suspended",
            AuditEventType::OrganizationReactivated => "organization_reactivated",
            AuditEventType::OrganizationSignedOut => "organization_signed_out",
            AuditEventType::SettingsUpdated => "settings_updated",
            AuditEventType::ApiKeyCreated => "api_key_created",
            AuditEventType::ApiKeyUpdated => "api_key_updated",
            AuditEventType::ApiKeyRevoked => "api_key_revoked",
            AuditEventType::SigningKeysRotated => "signing_keys_rotated",
            AuditEventType::ServerUnsealed => "server_unsealed",
            AuditEventType::InvitationCreated => "invitation_created",
            AuditEventType::InvitationRevoked => "invitation_revoked",
            AuditEventType::InvitationAccepted => "invitation_accepted",
            AuditEventType::InitialAccessTokenCreated => "initial_access_token_created",
            AuditEventType::InitialAccessTokenRevoked => "initial_access_token_revoked",
            AuditEventType::ClientPolicyUpdated => "client_policy_updated",
            AuditEventType::ResourceCreated => "resource_created",
            AuditEventType::ResourceDeleted => "resource_deleted",
            AuditEventType::AppearanceUpdated => "appearance_updated",
            AuditEventType::SharedSignalsStreamUpdated => "shared_signals_stream_updated",
            AuditEventType::RoleCreated => "role_created",
            AuditEventType::RoleUpdated => "role_updated",
            AuditEventType::RoleDeleted => "role_deleted",
            AuditEventType::RoleMappingsAdded => "role_mappings_added",
            AuditEventType::RoleMappingsRemoved => "role_mappings_removed",
            AuditEventType::GroupMemberAdded => "group_member_added",
            AuditEventType::GroupMemberRemoved => "group_member_removed",
            AuditEventType::ClientScopeCreated => "client_scope_created",
            AuditEventType::ClientScopeUpdated => "client_scope_updated",
            AuditEventType::ClientScopeDeleted => "client_scope_deleted",
            AuditEventType::ClientScopeAssigned => "client_scope_assigned",
            AuditEventType::ClientScopeUnassigned => "client_scope_unassigned",
            AuditEventType::AuthorizationServicesUpdated => "authorization_services_updated",
            AuditEventType::UserProfileUpdated => "user_profile_updated",
            AuditEventType::CredentialRemoved => "credential_removed",
            AuditEventType::CredentialUpdated => "credential_updated",
            AuditEventType::LockoutCleared => "lockout_cleared",
            AuditEventType::UserImpersonated => "user_impersonated",
            AuditEventType::UserImpersonationDenied => "user_impersonation_denied",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|event_type| event_type.as_str() == raw)
    }
}

/// An event to record. `occurred_at` defaults to construction time, so the
/// stored time is when the thing happened, not when the write landed.
#[derive(Clone, Debug, PartialEq)]
pub struct NewAuditEvent {
    pub event_type: AuditEventType,
    pub org_id: Option<Uuid>,
    /// The signed-in user who did it, when a user did.
    pub actor_user_id: Option<Uuid>,
    /// The service account (API key) that did it, when one did.
    pub actor_client_id: Option<Uuid>,
    /// The account the event is ABOUT, when that differs from (or there
    /// is no) actor — a failed sign-in has no authenticated actor but does
    /// have a target.
    pub target_user_id: Option<Uuid>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// Free-form context — see the module doc comment on what must never
    /// go here. Always a JSON object once stored.
    pub metadata: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

impl NewAuditEvent {
    pub fn new(event_type: AuditEventType) -> Self {
        NewAuditEvent {
            event_type,
            org_id: None,
            actor_user_id: None,
            actor_client_id: None,
            target_user_id: None,
            ip: None,
            user_agent: None,
            metadata: serde_json::Value::Object(Default::default()),
            occurred_at: Utc::now(),
        }
    }

    pub fn org(mut self, org_id: Uuid) -> Self {
        self.org_id = Some(org_id);
        self
    }

    pub fn maybe_org(mut self, org_id: Option<Uuid>) -> Self {
        self.org_id = org_id;
        self
    }

    pub fn actor_user(mut self, user_id: Uuid) -> Self {
        self.actor_user_id = Some(user_id);
        self
    }

    pub fn actor_client(mut self, client_id: Uuid) -> Self {
        self.actor_client_id = Some(client_id);
        self
    }

    pub fn target_user(mut self, user_id: Uuid) -> Self {
        self.target_user_id = Some(user_id);
        self
    }

    pub fn maybe_target_user(mut self, user_id: Option<Uuid>) -> Self {
        self.target_user_id = user_id;
        self
    }

    pub fn ip(mut self, ip: Option<impl Into<String>>) -> Self {
        self.ip = ip.map(Into::into);
        self
    }

    pub fn user_agent(mut self, user_agent: Option<impl Into<String>>) -> Self {
        self.user_agent = user_agent.map(Into::into);
        self
    }

    pub fn metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }

    pub fn occurred_at(mut self, occurred_at: DateTime<Utc>) -> Self {
        self.occurred_at = occurred_at;
        self
    }
}

/// A stored event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub event_type: AuditEventType,
    pub org_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>,
    pub actor_client_id: Option<Uuid>,
    pub target_user_id: Option<Uuid>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Keyset position for the next page: the last event of the previous page.
/// Events are listed newest first, ordered by `(created_at, event_id)`
/// descending, so this is stable under concurrent inserts (an offset would
/// skip or repeat rows as new events arrive at the head).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditCursor {
    pub created_at: DateTime<Utc>,
    pub event_id: Uuid,
}

impl AuditCursor {
    /// Opaque wire form: `<unix micros>.<event id>`.
    pub fn encode(&self) -> String {
        format!("{}.{}", self.created_at.timestamp_micros(), self.event_id)
    }

    pub fn decode(raw: &str) -> Option<Self> {
        let (micros, id) = raw.split_once('.')?;
        Some(AuditCursor {
            created_at: DateTime::from_timestamp_micros(micros.parse().ok()?)?,
            event_id: Uuid::parse_str(id).ok()?,
        })
    }
}

pub const DEFAULT_AUDIT_PAGE_SIZE: u32 = 50;
pub const MAX_AUDIT_PAGE_SIZE: u32 = 200;

/// Filters for [`AuditStore::list`]. Every `Some` narrows; all `None` lists
/// everything (an operator's view — an organization-facing caller must always set
/// `org_id`, see the module doc comment).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditQuery {
    pub org_id: Option<Uuid>,
    /// Matches an event whose actor OR target is this user.
    pub user_id: Option<Uuid>,
    pub event_type: Option<AuditEventType>,
    /// Inclusive lower bound on `created_at`.
    pub since: Option<DateTime<Utc>>,
    /// Exclusive upper bound on `created_at`.
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<u32>,
    pub cursor: Option<AuditCursor>,
}

impl AuditQuery {
    /// The page size actually used: the requested one clamped to
    /// `1..=MAX_AUDIT_PAGE_SIZE`, [`DEFAULT_AUDIT_PAGE_SIZE`] when unset.
    pub fn effective_limit(&self) -> u32 {
        self.limit
            .unwrap_or(DEFAULT_AUDIT_PAGE_SIZE)
            .clamp(1, MAX_AUDIT_PAGE_SIZE)
    }
}

/// One page of events, newest first, and where the next one starts
/// (`None` on the last page).
#[derive(Clone, Debug, PartialEq)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub next_cursor: Option<AuditCursor>,
}

/// Key names whose values are replaced by `"[REDACTED]"` wherever they
/// appear in metadata (case-insensitive, at any depth).
const SENSITIVE_KEY_FRAGMENTS: [&str; 7] = [
    "password", "secret", "token", "code", "otp", "session", "key",
];

/// Turn arbitrary emitter metadata into what may be stored: always a JSON
/// object (a non-object is wrapped as `{"value": ...}`), with the value of
/// every key whose name contains one of the obviously sensitive fragments
/// (`password`, `secret`, `token`, `code`, `otp`, `session`, `key`)
/// replaced by `"[REDACTED]"`, at any depth. A backstop, not a licence:
/// see the module doc comment.
pub fn sanitize_metadata(metadata: serde_json::Value) -> serde_json::Value {
    fn is_sensitive(key: &str) -> bool {
        let key = key.to_ascii_lowercase();
        SENSITIVE_KEY_FRAGMENTS
            .iter()
            .any(|fragment| key.contains(fragment))
    }
    fn scrub(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => serde_json::Value::Object(
                map.into_iter()
                    .map(|(key, value)| {
                        if is_sensitive(&key) {
                            (key, serde_json::Value::String("[REDACTED]".to_string()))
                        } else {
                            (key, scrub(value))
                        }
                    })
                    .collect(),
            ),
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(scrub).collect())
            }
            other => other,
        }
    }
    match scrub(metadata) {
        object @ serde_json::Value::Object(_) => object,
        serde_json::Value::Null => serde_json::Value::Object(Default::default()),
        other => serde_json::json!({ "value": other }),
    }
}

/// Append-only storage for audit events. See the module doc comment.
#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Persist one event (after [`sanitize_metadata`]) and return it as
    /// stored, with its assigned `event_id`.
    async fn record(&self, event: NewAuditEvent) -> Result<AuditEvent, Error>;

    /// Events matching `query`, newest first, one page at a time.
    async fn list(&self, query: &AuditQuery) -> Result<AuditPage, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_event_type_round_trips_through_its_stored_name() {
        for event_type in AuditEventType::ALL {
            assert_eq!(AuditEventType::parse(event_type.as_str()), Some(event_type));
            // The serde name is the stored name, so an API response and a
            // database row spell it the same way.
            assert_eq!(
                serde_json::to_value(event_type).unwrap(),
                json!(event_type.as_str())
            );
        }
        assert_eq!(AuditEventType::parse("login_maybe"), None);
    }

    #[test]
    fn sensitive_values_are_redacted_at_any_depth() {
        let clean = sanitize_metadata(json!({
            "reason": "invalid_credentials",
            "password": "hunter2",
            "nested": { "backupCode": "ABCDE-12345", "method": "totp" },
            "list": [{ "challengeToken": "abc" }],
            "API_KEY": "wsk_x",
        }));
        assert_eq!(clean["reason"], "invalid_credentials");
        assert_eq!(clean["password"], "[REDACTED]");
        assert_eq!(clean["nested"]["backupCode"], "[REDACTED]");
        assert_eq!(clean["nested"]["method"], "totp");
        assert_eq!(clean["list"][0]["challengeToken"], "[REDACTED]");
        assert_eq!(clean["API_KEY"], "[REDACTED]");
        let text = clean.to_string();
        for secret in ["hunter2", "ABCDE-12345", "wsk_x"] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
    }

    #[test]
    fn metadata_is_always_an_object() {
        assert_eq!(sanitize_metadata(serde_json::Value::Null), json!({}));
        assert_eq!(sanitize_metadata(json!(3)), json!({ "value": 3 }));
    }

    #[test]
    fn cursors_round_trip_and_reject_garbage() {
        let cursor = AuditCursor {
            created_at: DateTime::from_timestamp_micros(1_774_000_000_123_456).unwrap(),
            event_id: Uuid::now_v7(),
        };
        assert_eq!(AuditCursor::decode(&cursor.encode()), Some(cursor));
        assert_eq!(AuditCursor::decode("nope"), None);
        assert_eq!(AuditCursor::decode("12.not-a-uuid"), None);
    }

    #[test]
    fn page_size_is_clamped() {
        let mut query = AuditQuery::default();
        assert_eq!(query.effective_limit(), DEFAULT_AUDIT_PAGE_SIZE);
        query.limit = Some(0);
        assert_eq!(query.effective_limit(), 1);
        query.limit = Some(10_000);
        assert_eq!(query.effective_limit(), MAX_AUDIT_PAGE_SIZE);
    }

    #[test]
    fn the_builder_sets_what_it_says() {
        let org = Uuid::now_v7();
        let user = Uuid::now_v7();
        let event = NewAuditEvent::new(AuditEventType::LoginSucceeded)
            .org(org)
            .actor_user(user)
            .ip(Some("10.0.0.1"))
            .user_agent(None::<String>);
        assert_eq!(event.org_id, Some(org));
        assert_eq!(event.actor_user_id, Some(user));
        assert_eq!(event.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(event.user_agent, None);
        assert_eq!(event.metadata, json!({}));
    }
}
