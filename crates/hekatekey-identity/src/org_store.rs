//! Trait boundary for organization/user/membership storage: this crate
//! defines WHAT an organization/member model needs, a backend decides HOW
//! it's persisted (`hekatekey-postgres`'s `PgOrganizationStore` is the
//! reference implementation).
//!
//! **No tenancy concept beyond the organization boundary itself.** This
//! trait knows about organizations, users, and memberships — it says
//! nothing about Postgres, row-level security, or how a backend scopes
//! queries against any larger account hierarchy above "organization".
//!
//! **What this is NOT.** This module — the org/user/membership shape —
//! deliberately carries no credential of its own: [`User`] has no
//! password/secret field, and a `user_id` here can equally be one a host
//! authenticated via [`crate::credential::Authenticator`] (this crate's own
//! first-party password login) or via an entirely separate federated IdP
//! it never tells this module about. Federation itself (SAML/OIDC/LDAP brokering) is still
//! entirely a host concern — see the crate root doc comment. Billing is
//! also out of scope. This module models exactly one thing: who belongs to
//! which organization, with what role and status, plus the business rules
//! (`rules.rs`) that keep that membership data internally consistent —
//! never leaving an organization without an active owner, chief among
//! them.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::role::{MemberStatus, Role};

/// Minimal identity reference — enough to relate a store's membership rows
/// to a principal, nothing more. Deliberately carries no password,
/// credential, or session field: authenticating a `User` (establishing
/// that a request really is who it claims) is entirely a host concern (see
/// this module's doc comment). `email`/`display_name` are here only
/// because organization features (invites by email, a member list showing
/// names) are unusable without SOME profile data — this is not meant to
/// grow into a full user-profile system.
///
/// `email` is `None` for an account that has none (a person known only by a
/// user name). Such an account belongs to at most one organization, whose
/// member's user name is the only way to sign in to it, and nothing can link
/// to it by email. An empty string is not an email: stores refuse it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub user_id: Uuid,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub org_id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    /// IANA tz database name (e.g. `"America/Sao_Paulo"`), validated against
    /// [`chrono_tz::Tz`] at every write (see [`validate_timezone`]) — never
    /// stored unchecked. Defaults to `"UTC"` for every organization created
    /// via [`OrganizationStore::create_organization`]. Hekatekey only stores
    /// and validates it; applications read it to interpret an
    /// organization's calendar day the way that organization experiences it.
    pub timezone: String,
}

/// Validates `tz` is a real IANA tz database name, returning the parsed
/// [`chrono_tz::Tz`] on success. The only gate on what a caller can store in
/// [`Organization::timezone`] — `OrganizationStore` implementations MUST
/// call this (or re-validate equivalently) before persisting, never trust a
/// caller-supplied string unchecked into storage.
pub fn validate_timezone(tz: &str) -> Result<chrono_tz::Tz, Error> {
    tz.parse::<chrono_tz::Tz>()
        .map_err(|_| Error::bad_request(format!("not a valid IANA timezone name: {tz:?}")))
}

/// `email` as an account may store it: `None`, or not blank. The gate every
/// [`OrganizationStore::upsert_user`] implementation passes it through.
pub fn check_email(email: Option<&str>) -> Result<Option<&str>, Error> {
    match email {
        Some(email) if email.trim().is_empty() => Err(Error::bad_request(
            "an empty string is not an email; leave the email out",
        )),
        email => Ok(email),
    }
}

/// `raw` as an account's email (trimmed, lowercase), if mail and a sign-in
/// can use it.
pub fn usable_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_ascii_lowercase();
    let (local, domain) = email.split_once('@')?;
    let usable = email.len() <= 254
        && !email.chars().any(char::is_whitespace)
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.');
    usable.then_some(email)
}

/// The refusal for an account without an email in more than one organization.
pub fn one_organization_only() -> Error {
    Error::bad_request("an account without an email belongs to one organization only")
}

/// One row of an organization's membership: a user, their [`Role`], and
/// whether they've accepted an invite yet ([`MemberStatus`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub role: Role,
    pub status: MemberStatus,
    pub invited_at: DateTime<Utc>,
    /// `None` while `status == Pending`; set the moment an invite is
    /// accepted (`set_member_status` to `Active`).
    pub joined_at: Option<DateTime<Utc>>,
}

/// What a host needs to implement to back organization/user/membership
/// data with its own storage. Every mutating method is a single, focused
/// operation. An implementation applies one `rules.rs` guard itself, in the
/// write: [`validate_owner_loss`](crate::rules::validate_owner_loss). A
/// change it refuses fails with that violation and changes nothing, however
/// many run at once. The other guards are the caller's to run BEFORE calling
/// a mutating method here.
#[async_trait]
pub trait OrganizationStore: Send + Sync {
    async fn create_organization(&self, name: &str) -> Result<Organization, Error>;

    /// [`create_organization`](Self::create_organization) with a
    /// caller-chosen `org_id` (for example one fixed at initialization, so
    /// other systems can be configured with it in advance). Errors when the
    /// id is taken.
    async fn create_organization_with_id(
        &self,
        org_id: Uuid,
        name: &str,
    ) -> Result<Organization, Error>;

    /// Change an organization's display name. Errors with
    /// [`Error::NotFound`] when it does not exist.
    async fn rename_organization(&self, org_id: Uuid, name: &str) -> Result<Organization, Error>;

    /// Errors with [`Error::NotFound`] if no organization
    /// exists with this id.
    async fn get_organization(&self, org_id: Uuid) -> Result<Organization, Error>;

    /// Changes [`Organization::timezone`]. Implementations MUST call
    /// [`validate_timezone`] (or re-validate equivalently) before writing —
    /// never persist a caller-supplied string unchecked. Errors with
    /// [`Error::NotFound`] if no organization exists with
    /// this id, or whatever [`Error`] [`validate_timezone`] itself
    /// produces (`Validation`) on an invalid IANA name.
    async fn update_organization_timezone(
        &self,
        org_id: Uuid,
        timezone: &str,
    ) -> Result<Organization, Error>;

    /// Deletes the organization and every membership row under it. A
    /// caller should have already checked
    /// [`can_delete_org`](crate::rules::can_delete_org) against the
    /// actor's role — this method itself performs no authorization, only
    /// the deletion. Its members without an email are deleted with it, as in
    /// [`remove_member`](Self::remove_member).
    async fn delete_organization(&self, org_id: Uuid) -> Result<(), Error>;

    /// Create-or-update a user's profile fields by id. A host typically
    /// calls this on first sign-in (after its own authentication layer has
    /// established the user's identity) and on profile edits — this trait
    /// has no separate `create_user`/`update_user` split because nothing
    /// here needs one: there's no credential to set only once.
    ///
    /// `email: None` is an account without an email (see [`User`]): a 400
    /// for an account that belongs to several organizations. A blank email
    /// is a 400 too ([`check_email`]).
    async fn upsert_user(
        &self,
        user_id: Uuid,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<User, Error>;

    /// Errors with [`Error::NotFound`] if no user exists
    /// with this id.
    ///
    /// **Trust boundary, deliberately NOT enforced here**: `User` is a
    /// global identity (one user can belong to many organizations, see
    /// [`list_organizations_for_user`]), so this lookup is intentionally
    /// unscoped by `org_id` — there is no membership row to scope it
    /// against for an id the caller has never interacted with. That means
    /// a host MUST NOT expose this directly on a `user_id` an end-user
    /// supplies from outside their own session — an org member could
    /// otherwise probe another org's member's email/display name by id.
    /// Only call this for: the caller's own `user_id`, or a `user_id`
    /// already confirmed via [`get_membership`]/[`list_members`] against
    /// an org the caller actually belongs to. Same discipline the org
    /// rules in `rules.rs` already assume: this crate hands the host a
    /// primitive, not the authorization decision (this exact anti-pattern,
    /// "authorization as a per-handler-remembered discipline", generalized).
    ///
    /// [`list_organizations_for_user`]: OrganizationStore::list_organizations_for_user
    /// [`get_membership`]: OrganizationStore::get_membership
    /// [`list_members`]: OrganizationStore::list_members
    async fn get_user(&self, user_id: Uuid) -> Result<User, Error>;

    /// Errors with [`Error::NotFound`] if no user exists with
    /// this email (case-insensitively — matches the unique index the
    /// Postgres reference implementation keeps on `lower(email)`).
    ///
    /// **Trust boundary, deliberately NOT enforced here**: this is a
    /// second, email-keyed door onto the exact same global, org-unscoped
    /// [`User`] lookup [`get_user`](Self::get_user)'s doc comment already
    /// warns about — the only reason it exists at all is that a login flow
    /// necessarily starts from an email, not a `user_id` the caller doesn't
    /// have yet. It carries the same anti-pattern risk `get_user` does, PLUS
    /// a new one specific to email: calling it directly and branching on
    /// `Ok` vs `EntityNotFound` from outside a constant-time flow turns it
    /// into a user-enumeration oracle ("does an account with this email
    /// exist"). A host MUST NOT expose this directly on a handler an
    /// unauthenticated caller reaches — the only intended caller is an
    /// [`Authenticator`](crate::credential::Authenticator) implementation
    /// (see [`crate::credential::PasswordAuthenticator`], which is built
    /// precisely so nothing downstream of it ever learns whether the email
    /// or the password was the reason a login failed).
    async fn get_user_by_email(&self, email: &str) -> Result<User, Error>;

    /// Add `user_id` to `org_id` at `role`/`status`.
    ///
    /// A host must never call this with `role == `[`Role::SuperAdmin`] —
    /// that's a platform-operator role, not an organization membership;
    /// persisting it here would let a `SuperAdmin` be counted (or removed)
    /// as if it were an ordinary org member, which the `rules.rs` guards
    /// are not designed to reason about. Implementations are encouraged
    /// (though not required by the trait signature, since rejecting it
    /// cleanly needs a `Error` at the call site rather than a
    /// panic) to reject that role explicitly.
    ///
    /// An account without an email that belongs to another organization is
    /// refused ([`one_organization_only`]).
    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: Role,
        status: MemberStatus,
    ) -> Result<Membership, Error>;

    /// Errors with [`Error::NotFound`] if no membership
    /// exists for this `(org_id, user_id)` pair. An account without an email
    /// is deleted with its only membership: nobody could sign in to it. The
    /// organization's last usable owner is refused (see the trait).
    async fn remove_member(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error>;

    /// Refuses to demote the last usable owner (see the trait).
    async fn change_member_role(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new_role: Role,
    ) -> Result<Membership, Error>;

    /// Sets a membership's status directly — the mechanism both "accept an
    /// invite" (`Pending` -> `Active`, also stamping `joined_at`) and any
    /// other status transition a host needs go through. The last usable
    /// owner stays active (see the trait).
    async fn set_member_status(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        status: MemberStatus,
    ) -> Result<Membership, Error>;

    /// Make `to` an owner and `from` an admin, both or neither, if
    /// [`validate_transfer_ownership`](crate::rules::validate_transfer_ownership)
    /// allows it by what they are at that moment. A new owner who cannot act
    /// does not replace the last usable one (see the trait).
    async fn transfer_ownership(&self, org_id: Uuid, from: Uuid, to: Uuid) -> Result<(), Error>;

    /// Errors with [`Error::NotFound`] if no membership
    /// exists for this `(org_id, user_id)` pair — the read a caller uses
    /// to get the `target_role`/`target_status` a `rules.rs` guard needs
    /// before calling a mutating method above.
    async fn get_membership(&self, org_id: Uuid, user_id: Uuid) -> Result<Membership, Error>;

    async fn list_members(&self, org_id: Uuid) -> Result<Vec<Membership>, Error>;

    /// Same trust boundary as [`get_user`](OrganizationStore::get_user):
    /// unscoped by design (a user's own org list has no single `org_id` to
    /// check membership against). A host must only call this for the
    /// caller's own `user_id`, never one an end-user supplies for someone
    /// else.
    async fn list_organizations_for_user(&self, user_id: Uuid) -> Result<Vec<Organization>, Error>;
}
