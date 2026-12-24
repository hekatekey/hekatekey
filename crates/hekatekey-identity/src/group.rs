//! Hierarchical sub-groups within an organization (membership and hierarchy
//! only, no role mappings; see "What this module deliberately leaves out"
//! below).
//!
//! A [`Group`] belongs to exactly one [`crate::org_store::Organization`]
//! and may have a `parent_group_id` pointing at another group in the SAME
//! organization, forming a tree ("Engenharia" -> "Engenharia / Backend").
//! [`GroupStore`] is the trait boundary a host implements over its own
//! storage, same shape as [`crate::org_store::OrganizationStore`]
//! (`hekatekey-postgres`'s `PgGroupStore` is the reference
//! implementation).
//!
//! # Every method takes `org_id` and uses it in the storage query itself
//!
//! This is called out explicitly because it is exactly the kind of thing
//! that's easy to get wrong once and never notice: a trait method that
//! *accepts* an `org_id` parameter but whose implementation forgets to put
//! it in the `WHERE` clause (relying only on `group_id`, which happens to
//! be globally unique so the query "works" — until a caller from Org A
//! passes an Org B's `group_id` and the method happily operates on it
//! anyway). [`crate::org_store::OrganizationStore::get_user`]'s doc comment
//! documents a real instance of this exact class of bug already found in
//! this codebase's history. Every [`GroupStore`] method below
//! is scoped by `org_id` in its signature FOR THIS REASON, and
//! `hekatekey-postgres`'s reference implementation puts `org_id` in
//! every query's `WHERE` clause even where a `group_id`-only query would
//! also happen to return correct rows — see that crate's `group_store.rs`
//! for the actual SQL. A host implementing this trait against its own
//! storage must do the same: treat `org_id` as a real filter, not a
//! parameter that merely exists.
//!
//! # What this module deliberately leaves out: group-scoped permissions
//!
//! Many identity servers let a group carry its own role mappings, additive
//! with a member's individual roles. This module does NOT model that — a [`Group`]
//! is purely a membership/hierarchy primitive here, with no `role` or
//! `permissions` field of its own. Three reasons, not just one:
//!
//! 1. **Resolution policy is genuinely a host decision, not a storage
//!    concern.** The moment a group can grant permissions, something has to
//!    decide how a user's EFFECTIVE permission set is computed when they
//!    belong to their org (with one [`crate::role::Role`]) AND two sibling
//!    groups (each with their own grants) AND an ancestor group two levels
//!    up. The most common answer (union everything, no negative/deny
//!    grants) is one reasonable policy, not the only one — baking it into
//!    this crate's trait shape would force every host into it.
//! 2. **[`crate::permission::PermissionCatalog`] already owns "resolve a
//!    principal to permissions".** Adding a second, competing resolution
//!    path on [`Group`] itself would fragment that single source of truth
//!    instead of extending it.
//! 3. **Nothing in this crate's current call sites needs it yet.** Per this
//!    workspace's own stated discipline (see `hekatekey_core`'s "add
//!    a variant when a real caller needs one, not preemptively"), this
//!    module ships the primitive (groups, hierarchy, membership) that a
//!    group-scoped permission feature would be built ON TOP OF, and stops
//!    there.
//!
//! A host that wants group-scoped grants today implements its own
//! [`crate::permission::PermissionCatalog`] that also queries
//! [`GroupStore::list_groups_for_user`] and unions in whatever it stores
//! per-group elsewhere (its own table, keyed by `group_id`) — entirely
//! possible without any change to this module, which is the point of
//! keeping the trait boundary narrow.
//!
//! # What this module also leaves out: re-parenting
//!
//! `parent_group_id` is set once, at [`GroupStore::create_group`] time, and
//! this trait has no "move this group under a different parent" method.
//! Re-parenting a live tree needs cycle detection (a group can't become its
//! own ancestor) that's easy to get wrong across two different backends
//! with two different query shapes; since nothing in this task's scope
//! requires it, it's left out rather than shipped half-considered. A host
//! that needs it can delete-and-recreate (losing the `group_id`, which may
//! be acceptable) or add its own cycle-safe `update_parent` on top of this
//! trait.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub group_id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    /// `None` for a top-level group. When `Some`, the referenced group is
    /// guaranteed (by every conforming [`GroupStore`] implementation) to
    /// belong to the SAME `org_id` — see [`GroupStore::create_group`]'s doc
    /// comment for the trust boundary this protects.
    pub parent_group_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// What a host needs to implement to back group/hierarchy/membership data
/// with its own storage. See this module's doc comment for the org-scoping
/// discipline every method here must follow, and for what's deliberately
/// out of scope (group-scoped permissions, re-parenting).
#[async_trait]
pub trait GroupStore: Send + Sync {
    /// Create a group under `org_id`, optionally as a child of
    /// `parent_group_id`.
    ///
    /// **Trust boundary**: if `parent_group_id` is `Some`, an
    /// implementation MUST verify that group actually belongs to `org_id`
    /// before creating the child — the same cross-org-reference bug class
    /// [`crate::org_store::OrganizationStore::get_user`]'s doc comment
    /// warns about, specialized to "the parent I'm attaching to might
    /// belong to a different org than the child I'm about to create."
    /// Errors with [`Error::NotFound`] (not a generic
    /// validation error) when the referenced parent doesn't exist WITHIN
    /// `org_id` — from the caller's perspective, a parent belonging to
    /// another org is indistinguishable from a parent that doesn't exist at
    /// all, which is exactly the property that keeps this from leaking
    /// cross-org information (compare
    /// [`crate::org_store::OrganizationStore::get_user`]'s discipline).
    async fn create_group(
        &self,
        org_id: Uuid,
        name: &str,
        parent_group_id: Option<Uuid>,
    ) -> Result<Group, Error>;

    /// Errors with [`Error::NotFound`] if no group with this
    /// id exists WITHIN `org_id` (a `group_id` that exists but belongs to a
    /// different org must be reported identically to a `group_id` that
    /// doesn't exist anywhere — see the module doc comment on why `org_id`
    /// is a real filter, not a decoration).
    async fn get_group(&self, org_id: Uuid, group_id: Uuid) -> Result<Group, Error>;

    /// Deletes the group. Any child groups (`parent_group_id == group_id`)
    /// and membership rows cascade — a host's storage schema decides the
    /// exact mechanism (a Postgres `ON DELETE CASCADE` FK, for the
    /// reference implementation), this trait only guarantees the caller
    /// doesn't have to clean those up manually first.
    async fn delete_group(&self, org_id: Uuid, group_id: Uuid) -> Result<(), Error>;

    /// Add `user_id` to `group_id`. Both `group_id` (via [`get_group`](Self::get_group)'s
    /// same trust boundary) and `user_id` must resolve within `org_id` — an
    /// implementation should reject (with
    /// [`Error::NotFound`]) adding a user who has no
    /// membership row in `org_id` at all, so group membership can never
    /// silently outlive/precede org membership.
    async fn add_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error>;

    /// Remove `user_id` from `group_id`. Not an error if the user wasn't a
    /// member — same "removing something absent is a no-op" reasoning
    /// [`crate::credential::CredentialStore::delete_password_hash`]
    /// documents, for the same kind of defensive-call use case ("make sure
    /// this user is out of this group" without checking membership first).
    async fn remove_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error>;

    /// Direct members of `group_id` only — NOT transitively including
    /// members of child groups. See the module doc comment's "what this
    /// module leaves out" for why a recursive/"include sub-groups" variant
    /// isn't provided here: a host that wants it composes
    /// [`list_groups_for_org`](Self::list_groups_for_org) (filtering by
    /// `parent_group_id`) with repeated calls to this method, entirely from
    /// the data this trait already exposes.
    async fn list_group_members(&self, org_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error>;

    /// Every group in `org_id`, flat (a caller reconstructs the tree from
    /// each [`Group::parent_group_id`] if it needs one — this trait doesn't
    /// impose a particular tree-walk order).
    async fn list_groups_for_org(&self, org_id: Uuid) -> Result<Vec<Group>, Error>;

    /// Groups `user_id` directly belongs to within `org_id` — direct
    /// membership only, same "no implicit inheritance from ancestor groups"
    /// choice [`list_group_members`](Self::list_group_members) makes, for
    /// the same reason.
    async fn list_groups_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Group>, Error>;
}
