//! Storage for SCIM provisioning: the organization's view of its members
//! (User resources) and groups (Group resources), and SCIM tokens.
//!
//! # The model
//!
//! A hekatekey account ([`crate::org_store::User`]) is global: one email,
//! one password, many organizations. A SCIM User resource is one
//! organization's view of one of its **members** — the `userName`, name,
//! emails, enterprise attributes and so on its identity provider manages —
//! stored per `(organization, user)`, next to the membership. Every member
//! is a User resource; a member no identity provider has touched yet reads
//! with its account email as `userName`. The `userName` is the member's one
//! user name in the organization: tokens carry it, the Keycloak Admin REST
//! API and import write it, and it signs the member in
//! ([`ScimStore::member_named`]).
//!
//! - `id` is the account's `user_id`: stable, never reassigned.
//! - `active` is the membership not being suspended.
//! - `roles` is the membership role.
//! - `groups` is the organization's groups the member is directly in.
//! - `externalId` is kept per **provisioning domain** (each SCIM token
//!   names one), so two identity providers feeding one organization never
//!   see or overwrite each other's identifiers.
//!
//! **Accounts an organization owns.** Creating a User for an email no
//! account has creates the account, and that organization *owns* it: while
//! nothing else relies on the account, SCIM updates also change
//! the account's email and display name, and SCIM may set its password.
//! Creating a User for an email an account already has links that account
//! instead (adding the membership when missing): the organization's view is
//! its own, but the account's email, display name and password stay out of
//! its reach, because other organizations (and the person) rely on them.
//!
//! **Accounts without an email.** A User with no email creates an account
//! without one. No other organization can link it, so it belongs to the
//! organization that created it alone, and is deleted with its membership.
//!
//! **Owners are out of SCIM's reach.** SCIM acts with an administrator's
//! authority: it cannot grant the owner role, and it cannot demote,
//! deactivate or delete an owner (so it can never leave an organization
//! without one). Their other attributes it manages like anyone's.
//!
//! **Deleting** a User removes the membership (and the member from the
//! organization's groups); the account itself is deleted only when the
//! organization owns it, it belongs to no other organization and is not a
//! platform operator's.
//!
//! # Concurrency
//!
//! Every write runs in one transaction, serialized per organization, and
//! checks the resource's `revision` (an internal counter bumped on every
//! SCIM write) against the one the caller read: a caller does
//! read-modify-write and retries on [`ScimStoreError::RevisionMismatch`].

use crate::required_actions::RequiredAction;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::error::ScimError;
use super::token::{NewScimToken, ScimToken};
use crate::role::{MemberStatus, Role};

/// Why a password that is not the organization's to set is refused.
pub const PASSWORD_NOT_PROVISIONED: &str =
    "the password can only be set for an account this organization provisioned and that nothing \
     outside it relies on";

/// Why a SCIM write failed.
#[derive(Debug, thiserror::Error)]
pub enum ScimStoreError {
    /// No such resource in this organization.
    #[error("not found")]
    NotFound,
    /// SCIM does not demote, deactivate or remove an owner.
    #[error(
        "owners cannot be demoted, deactivated or removed through SCIM; transfer ownership first"
    )]
    OwnerProtected,
    /// The resource changed since the caller read it.
    #[error("the resource changed concurrently")]
    RevisionMismatch,
    /// A unique value (userName, an account email, a group name) is taken.
    #[error("{0}")]
    Uniqueness(String),
    #[error("{0}")]
    InvalidValue(String),
    #[error("{0}")]
    Mutability(String),
    #[error("{0}")]
    Conflict(String),
    /// The change is not allowed to SCIM (it would act on an owner, or
    /// grant ownership).
    #[error("{0}")]
    Forbidden(String),
    #[error(transparent)]
    Storage(#[from] Error),
}

impl From<ScimStoreError> for ScimError {
    fn from(error: ScimStoreError) -> Self {
        match error {
            ScimStoreError::NotFound => ScimError::not_found("no such resource"),
            ScimStoreError::RevisionMismatch => ScimError::precondition_failed(),
            ScimStoreError::Uniqueness(m) => ScimError::uniqueness(m),
            ScimStoreError::InvalidValue(m) => ScimError::invalid_value(m),
            ScimStoreError::Mutability(m) => ScimError::mutability(m),
            ScimStoreError::Conflict(m) => ScimError::conflict(m),
            ScimStoreError::Forbidden(m) => ScimError::forbidden(m),
            ScimStoreError::OwnerProtected => ScimError::forbidden(error.to_string()),
            ScimStoreError::Storage(_) => ScimError::internal(),
        }
    }
}

/// The part of a User resource the organization's identity provider
/// stored (absent for members no provider has written yet).
#[derive(Clone, Debug, PartialEq)]
pub struct ProvisionedUser {
    pub user_name: String,
    /// The stored attributes other than `userName`, `externalId`, `active`,
    /// `roles` and `password` (canonical names, extensions under their
    /// URN).
    pub document: Map<String, Value>,
    /// Whether this organization's SCIM created the account.
    pub owns_account: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One member of an organization as SCIM sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct ScimUserRecord {
    pub user_id: Uuid,
    /// The account's own email (if it has one) and display name.
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: Role,
    pub status: MemberStatus,
    pub suspended_at: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
    /// When the membership was created.
    pub member_since: DateTime<Utc>,
    pub joined_at: Option<DateTime<Utc>>,
    pub provisioned: Option<ProvisionedUser>,
    /// The `externalId` in the caller's provisioning domain.
    pub external_id: Option<String>,
    /// `(group_id, group name)` of the organization's groups the member is
    /// directly in.
    pub groups: Vec<(Uuid, String)>,
    /// 0 while there is no provisioned part.
    pub revision: i64,
}

impl ScimUserRecord {
    /// Whether the member may act in the organization (the SCIM `active`).
    pub fn is_active(&self) -> bool {
        self.status == MemberStatus::Active
            && self.suspended_at.is_none()
            && self.disabled_at.is_none()
    }

    /// The `userName`: the provisioned one, else the account email. An
    /// account without an email is only ever created with a name; if its
    /// record is gone, its id stands in, which names nobody else.
    pub fn user_name(&self) -> String {
        match (&self.provisioned, &self.email) {
            (Some(provisioned), _) => provisioned.user_name.clone(),
            (None, Some(email)) => email.clone(),
            (None, None) => self.user_id.to_string(),
        }
    }
}

/// What a write does to the email of the account itself. Only an
/// organization that created the account and shares it with no other can
/// change it, and only an owner or a platform operator an owner's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountEmail {
    /// Leave it as it is.
    Keep,
    /// Create the account with this email, or (`None`) without one; on an
    /// update, change it where the organization can and leave it elsewhere.
    Set(Option<String>),
    /// As `Set`, but refuse the whole write
    /// ([`ScimStoreError::Mutability`]) where the organization cannot.
    Require(Option<String>),
}

impl AccountEmail {
    /// The email asked for, if any.
    pub fn address(&self) -> Option<&str> {
        match self {
            Self::Keep => None,
            Self::Set(email) | Self::Require(email) => email.as_deref(),
        }
    }
}

/// The full desired state of a User, written by a create or an update.
#[derive(Clone, Debug, PartialEq)]
pub struct UserWrite {
    pub user_name: String,
    /// [`super::precis::user_name_key`] of `user_name`.
    pub user_name_key: String,
    pub document: Map<String, Value>,
    pub domain: String,
    pub external_id: Option<String>,
    /// `None`: leave the role as it is (a new membership is `member`).
    pub role: Option<Role>,
    /// `None`: leave as it is (a new membership is active).
    pub active: Option<bool>,
    /// An Argon2id hash to set as the account password.
    pub password_hash: Option<String>,
    /// How many previous passwords to keep when `password_hash` replaces one
    /// (see `CredentialStore::set_password_hash`).
    pub keep_passwords: usize,
    pub account_email: AccountEmail,
    pub account_display_name: Option<String>,
    /// Whether creating this User may link an account another organization
    /// already owns. Anonymous self-registration sets this to false.
    pub allow_existing_account: bool,
    /// The role this is written with. A credential, a directory and a
    /// federated session write as [`Role::Admin`] at most: an owner's email
    /// and password are not theirs to change (`crate::admin::acts_on`).
    pub acting_as: Role,
    /// What a create demands of the member, over the organization's default
    /// actions. An update demands nothing.
    pub required_actions: Vec<RequiredAction>,
}

/// What a create did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatedUser {
    pub user_id: Uuid,
    /// A new account was created (otherwise an existing one was linked).
    pub account_created: bool,
}

/// What an update changed that needs acting on after it committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserUpdate {
    pub deactivated: bool,
    pub reactivated: bool,
    pub password_changed: bool,
    pub role_changed: bool,
}

/// What a delete did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeletedUser {
    /// The account was deleted too (the organization owned it and it
    /// belonged nowhere else).
    pub account_deleted: bool,
}

/// One member of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub user_id: Uuid,
    /// The member's `userName` in this organization.
    pub display: String,
}

/// One group as SCIM sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct ScimGroupRecord {
    pub group_id: Uuid,
    pub name: String,
    pub parent_group_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub external_id: Option<String>,
    pub members: Vec<GroupMember>,
    /// 0 until SCIM first writes the group.
    pub revision: i64,
}

/// The full desired state of a Group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupWrite {
    pub display_name: String,
    /// Direct members; each must be a member of the organization.
    pub members: Vec<Uuid>,
    pub domain: String,
    pub external_id: Option<String>,
    /// The role this is written with. Only an owner or a platform operator
    /// may add or remove an owner from a group (`crate::admin::acts_on`).
    pub acting_as: Role,
}

/// SCIM Users and Groups of an organization. See the module doc comment.
#[async_trait]
pub trait ScimStore: Send + Sync {
    async fn list_users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error>;

    async fn get_user(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Uuid,
    ) -> Result<Option<ScimUserRecord>, Error>;

    /// The member's own `userName`; `None` for one that goes by the account
    /// email.
    async fn user_name(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<String>, Error>;

    /// The member `key` ([`super::precis::user_name_key`] of what was typed)
    /// signs in as: the one whose account email it is, when `by_email`, else
    /// the one whose user name it is (Keycloak's order,
    /// `KeycloakModelUtils.java:341`), else, `by_email`, the only member let
    /// in whose account has no email and whose document has this one.
    ///
    /// An answer tells whether a name exists: it must not reach the caller
    /// before a password verified, and a miss must cost the same work.
    async fn member_named(
        &self,
        org_id: Uuid,
        key: &str,
        by_email: bool,
    ) -> Result<Option<Uuid>, Error>;

    /// Whether this organization may set the member's password: it created
    /// the account and nothing outside it relies on it.
    async fn may_set_password(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error>;

    /// Create (or link, see the module doc comment) a User. `password_hash`
    /// only applies to a new account.
    async fn create_user(
        &self,
        org_id: Uuid,
        write: &UserWrite,
    ) -> Result<CreatedUser, ScimStoreError>;

    /// Replace a User's state, if its revision is still `expected_revision`.
    async fn update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Result<UserUpdate, ScimStoreError>;

    /// Remove the member (see the module doc comment).
    async fn delete_user(&self, org_id: Uuid, user_id: Uuid)
        -> Result<DeletedUser, ScimStoreError>;

    async fn list_groups(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimGroupRecord>, Error>;

    async fn get_group(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupRecord>, Error>;

    async fn create_group(&self, org_id: Uuid, write: &GroupWrite) -> Result<Uuid, ScimStoreError>;

    async fn update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
    ) -> Result<(), ScimStoreError>;

    /// Delete a group. Refused ([`ScimStoreError::Conflict`]) while it has
    /// sub-groups, which SCIM cannot see, and
    /// ([`ScimStoreError::OwnerProtected`]) when deleting it would remove an
    /// owner the caller may not act on.
    async fn delete_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        acting_as: Role,
    ) -> Result<(), ScimStoreError>;
}

/// SCIM tokens.
#[async_trait]
pub trait ScimTokenStore: Send + Sync {
    async fn create_token(&self, new: &NewScimToken) -> Result<ScimToken, Error>;

    /// Every token of the organization, newest first (revoked ones too).
    async fn list_tokens(&self, org_id: Uuid) -> Result<Vec<ScimToken>, Error>;

    /// Revoke a token of the organization. `false` when there is no such
    /// unrevoked token.
    async fn revoke_token(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error>;

    /// The token with this hash, whatever its state.
    async fn find_token(&self, token_hash: &str) -> Result<Option<ScimToken>, Error>;

    /// Record a use (at most every few minutes).
    async fn touch_token(&self, token_id: Uuid) -> Result<(), Error>;
}
