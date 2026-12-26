//! Session and user administration: who may list and end whose sessions,
//! and who may suspend, reactivate, sign out, remove or disable whom.
//!
//! Three layers, same split as the rest of this crate:
//!
//! - **Pure authorization rules** — [`effective_admin_role`],
//!   [`authorize_member_action`], [`authorize_platform_action`],
//!   [`validate_owner_loss`]. Zero I/O: the caller reads the actor's role,
//!   the target's membership and the owner counts from storage and these
//!   functions only compare them.
//! - **[`session_ref`]** — the public, non-secret handle of a session. A
//!   [`Session::session_id`](crate::session::Session::session_id) is the
//!   bearer token itself (see the session module), so it must never appear
//!   in a listing: anyone who could read a "your active sessions" page, or
//!   an admin reading a member's sessions, would otherwise be handed every
//!   one of those sessions to use. A listing shows `session_ref` instead,
//!   and a revoke-by-ref resolves it back against the caller's own
//!   already-authorized list of sessions.
//! - **Storage traits** — [`UserAdminStore`] (suspension, global disable,
//!   organization suspension, platform-operator lookup, the admin member
//!   directory) and [`SessionAdminStore`] (organization-scoped session
//!   listing and revocation). They are separate traits rather than new
//!   methods on [`OrganizationStore`](crate::org_store::OrganizationStore)/
//!   [`SessionStore`](crate::session::SessionStore) so a host that does not
//!   offer administration implements nothing new.
//!
//! # Scoping
//!
//! An organization owner or admin acts only within the organization their
//! own session is in. A **platform operator** (a user the host has
//! registered as one, see [`UserAdminStore::is_platform_admin`]) acts as
//! [`Role::SuperAdmin`] in every organization. Organization-scoped session
//! operations only ever see sessions whose `org_id` is that organization: a
//! member's sessions in another organization are that organization's
//! business, not this one's.
//!
//! # Three kinds of "blocked"
//!
//! - **Member suspension** — one membership: the user cannot act in that
//!   organization, everything else about them is untouched. Owners and
//!   admins manage it.
//! - **User disable** — the account: the user cannot sign in or act
//!   anywhere. Platform operators only.
//! - **Organization suspension** — every member and every API key of the
//!   organization stop working in it. Platform operators only.
//!
//! [`AccessState::is_blocked`] folds all three into the single check a
//! host runs when it authenticates a request.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::org_store::{Membership, User};
use crate::role::{MemberStatus, Role};
use crate::rules::OrgRuleViolation;
use crate::session::Session;

// ── session refs ─────────────────────────────────────────────────────────

/// Domain separator, so a session ref can never collide with any other
/// SHA-256 of a UUID this crate or a host computes.
const SESSION_REF_DOMAIN: &[u8] = b"hekatekey-identity/session-ref/v1\0";

/// The public handle of the session `session_id`: the first 128 bits of a
/// domain-separated SHA-256 of it, shaped as a UUID for convenience.
///
/// Deterministic (no storage needed) and one-way: knowing a ref gives no
/// way back to the session id, which stays inside the server.
pub fn session_ref(session_id: Uuid) -> Uuid {
    let digest = Sha256::new()
        .chain_update(SESSION_REF_DOMAIN)
        .chain_update(session_id.as_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

/// The session among `sessions` whose [`session_ref`] is `wanted` — how a
/// revoke-by-ref is resolved against a list the caller was already allowed
/// to see. `None` when it is not there, which a caller reports as "not
/// found" whether the session exists elsewhere or not at all.
pub fn find_by_ref(sessions: &[Session], wanted: Uuid) -> Option<&Session> {
    sessions
        .iter()
        .find(|session| session_ref(session.session_id) == wanted)
}

// ── authorization ────────────────────────────────────────────────────────

/// Why an administrative action is refused. Converts to a 403-shaped
/// [`Error::Forbidden`], except [`AdminDenied::OutsideOrganization`]
/// which a host should answer as "not found" — see its doc comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AdminDenied {
    /// The actor is neither a member of the target organization nor a
    /// platform operator. A host reports this exactly like a missing
    /// organization or member, so an id from another organization cannot
    /// be probed.
    #[error("no such organization")]
    OutsideOrganization,
    /// The actor belongs to the organization but cannot manage it.
    #[error("only owners and admins can administer this organization's members")]
    NotAManager,
    /// Only an owner (or a platform operator) may act on an owner.
    #[error("only an owner can act on another owner")]
    OwnerProtected,
    /// Suspending, removing or disabling yourself through an admin path is
    /// refused: use your own session routes, or leave the organization.
    #[error("you cannot do this to your own account from the admin console")]
    SelfTarget,
    /// Reserved for platform operators.
    #[error("only a platform operator can do this")]
    PlatformOperatorOnly,
}

impl From<AdminDenied> for Error {
    fn from(denied: AdminDenied) -> Self {
        match denied {
            AdminDenied::OutsideOrganization => Error::not_found("Organization", ""),
            other => Error::forbidden(other.to_string()),
        }
    }
}

/// An action an organization administrator takes on one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberAction {
    /// Block the member from acting in the organization and end their
    /// sessions in it.
    Suspend,
    /// Lift a suspension.
    Reactivate,
    /// End every session the member has in the organization.
    SignOut,
    /// End one session the member has in the organization.
    RevokeSession,
    /// Take the member out of the organization.
    Remove,
}

/// The role `actor` holds for administering `target_org_id`, or `None` when
/// it has none there.
///
/// A platform operator is [`Role::SuperAdmin`] everywhere. Anyone else has
/// their session organization's role, and only in that organization: an
/// owner of one organization is nobody in another, even one they also
/// belong to, until they switch their session to it — the same rule every
/// other `/organizations/current` route follows.
pub fn effective_admin_role(
    is_platform_admin: bool,
    session_org_id: Uuid,
    session_role: Role,
    target_org_id: Uuid,
) -> Option<Role> {
    if is_platform_admin {
        Some(Role::SuperAdmin)
    } else if session_org_id == target_org_id {
        Some(session_role)
    } else {
        None
    }
}

/// Whether an actor with `actor_role` (from [`effective_admin_role`]) may
/// read the organization's member directory and session list.
pub fn authorize_admin_read(actor_role: Option<Role>) -> Result<Role, AdminDenied> {
    let role = actor_role.ok_or(AdminDenied::OutsideOrganization)?;
    if role.can_manage() {
        Ok(role)
    } else {
        Err(AdminDenied::NotAManager)
    }
}

/// Whether an actor with `actor_role` may take `action` on a member whose
/// role is `target_role`.
///
/// - The actor must manage the organization ([`Role::can_manage`]).
/// - Only an owner or a platform operator acts on an owner: an admin can
///   never suspend, sign out or remove the people who own the organization.
/// - Suspending, removing or signing out yourself goes through your own
///   routes, not this one. Revoking one of your own sessions is allowed.
///
/// This is authorization only. Whether the organization would be left
/// without a usable owner is [`validate_owner_loss`]'s question, which a
/// caller asks next.
pub fn authorize_member_action(
    actor_role: Option<Role>,
    actor_is_target: bool,
    target_role: Role,
    action: MemberAction,
) -> Result<(), AdminDenied> {
    let role = authorize_admin_read(actor_role)?;
    if actor_is_target && action != MemberAction::RevokeSession {
        return Err(AdminDenied::SelfTarget);
    }
    if target_role == Role::Owner && !matches!(role, Role::Owner | Role::SuperAdmin) {
        return Err(AdminDenied::OwnerProtected);
    }
    Ok(())
}

/// An action reserved for platform operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformAction {
    /// Disable an account everywhere and end all its sessions.
    DisableUser,
    /// Re-enable a disabled account.
    EnableUser,
    /// Suspend an organization: nobody (and no API key) can act in it.
    SuspendOrganization,
    /// Lift an organization's suspension.
    ReactivateOrganization,
}

/// Whether the actor may take a platform-wide `action`. `actor_is_target`
/// is whether the actor is the user being disabled/enabled (always `false`
/// for organization actions): an operator cannot lock themselves out.
pub fn authorize_platform_action(
    is_platform_admin: bool,
    actor_is_target: bool,
    action: PlatformAction,
) -> Result<(), AdminDenied> {
    if !is_platform_admin {
        return Err(AdminDenied::PlatformOperatorOnly);
    }
    if actor_is_target && action == PlatformAction::DisableUser {
        return Err(AdminDenied::SelfTarget);
    }
    Ok(())
}

/// Guard for suspending or removing a member, on top of
/// [`crate::rules::validate_member_removal`]: the organization must keep
/// at least one **usable** owner — active, not suspended, account not
/// disabled.
///
/// `target_is_usable_owner` is whether the target currently counts toward
/// `usable_owner_count` (an active owner who is neither suspended nor
/// disabled). Taking out an owner who is already unusable never lowers the
/// count, so it is always fine as far as this rule goes.
pub fn validate_owner_loss(
    target_is_usable_owner: bool,
    usable_owner_count: u32,
) -> Result<(), OrgRuleViolation> {
    if target_is_usable_owner && usable_owner_count <= 1 {
        return Err(OrgRuleViolation::LastActiveOwner);
    }
    Ok(())
}

// ── access state ─────────────────────────────────────────────────────────

/// Everything that can stop a user (or an organization's API key) from
/// acting in an organization, besides the session and membership checks a
/// host already makes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessState {
    /// The account was disabled by a platform operator.
    pub user_disabled_at: Option<DateTime<Utc>>,
    /// The membership in this organization was suspended.
    pub membership_suspended_at: Option<DateTime<Utc>>,
    /// The organization itself was suspended by a platform operator.
    pub organization_suspended_at: Option<DateTime<Utc>>,
    /// Tokens and sessions of the organization from before this moment are
    /// refused (a Keycloak realm's `notBefore`). It blocks nobody: signing
    /// in again is enough.
    pub tokens_not_before: Option<DateTime<Utc>>,
    /// When this user's sign-ins in progress were last ended everywhere:
    /// signed out everywhere, disabled, a second factor or a passkey removed.
    /// Never moves back, like `sign_ins_since`.
    pub account_sign_ins_since: Option<DateTime<Utc>>,
    /// The same in this organization: signed out of it, suspended or removed
    /// from it, or all of its members were.
    pub sign_ins_since: Option<DateTime<Utc>>,
    /// The time of this answer by the clock of the other times, and after
    /// the last two ([`first_after`]).
    pub read_at: DateTime<Utc>,
}

/// `now`, or just after `event` if a clock says that is still to come: what
/// begins now has not ended already, and an event is never before the last.
pub fn first_after(now: DateTime<Utc>, event: Option<DateTime<Utc>>) -> DateTime<Utc> {
    event.map_or(now, |event| {
        now.max(event + chrono::Duration::microseconds(1))
    })
}

impl AccessState {
    /// Whether any of the three blocks applies.
    pub fn is_blocked(&self) -> bool {
        self.user_disabled_at.is_some()
            || self.membership_suspended_at.is_some()
            || self.organization_suspended_at.is_some()
    }

    /// Whether a token or session from `issued_at` is older than the
    /// organization accepts. In whole seconds, the resolution of `iat`: one
    /// issued in the same second is accepted, as in Keycloak
    /// (`TokenManager.java:1605`).
    pub fn is_stale(&self, issued_at: DateTime<Utc>) -> bool {
        self.tokens_not_before
            .is_some_and(|not_before| issued_at.timestamp() < not_before.timestamp())
    }
}

// ── member directory ─────────────────────────────────────────────────────

/// One row of an organization's admin member directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub user: User,
    /// The member's user name in this organization: the one it was given,
    /// else the account email. `None` for a member with neither.
    pub user_name: Option<String>,
    pub membership: Membership,
    /// Set while the membership is suspended.
    pub suspended_at: Option<DateTime<Utc>>,
    /// Set while the account is disabled platform-wide.
    pub disabled_at: Option<DateTime<Utc>>,
    /// When the member last started a session in this organization, derived
    /// from the session registry (so it only reaches back as far as the
    /// registry keeps rows).
    pub last_sign_in_at: Option<DateTime<Utc>>,
    /// When any of their sessions in this organization was last seen.
    pub last_seen_at: Option<DateTime<Utc>>,
}

impl MemberRecord {
    /// Whether this member counts toward [`validate_owner_loss`]'s usable
    /// owner count.
    pub fn is_usable_owner(&self) -> bool {
        self.membership.role == Role::Owner
            && self.membership.status == MemberStatus::Active
            && self.suspended_at.is_none()
            && self.disabled_at.is_none()
    }
}

/// Upper bound on [`MemberQuery::limit`].
pub const MAX_MEMBER_PAGE: u32 = 200;

/// Filters for [`UserAdminStore::list_member_records`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberQuery {
    /// Case-insensitive substring of the email or display name.
    pub search: Option<String>,
    pub status: Option<MemberStatus>,
    /// `Some(true)`: only suspended members; `Some(false)`: only
    /// unsuspended ones.
    pub suspended: Option<bool>,
    /// Clamped to `1..=`[`MAX_MEMBER_PAGE`] by implementations.
    pub limit: u32,
    pub offset: u32,
}

// ── storage traits ───────────────────────────────────────────────────────

/// Storage for member suspension, account disable, organization suspension
/// and the platform-operator registry.
///
/// Like [`OrganizationStore`](crate::org_store::OrganizationStore), it
/// performs no authorization: a caller runs the rules above first.
#[async_trait]
pub trait UserAdminStore: Send + Sync {
    /// A page of the organization's members with their admin-relevant
    /// state, oldest membership first, and the total matching `query`
    /// ignoring `limit`/`offset`.
    async fn list_member_records(
        &self,
        org_id: Uuid,
        query: &MemberQuery,
    ) -> Result<(Vec<MemberRecord>, u64), Error>;

    /// One member's record. [`Error::NotFound`] when
    /// `user_id` is not a member of `org_id` — including when they belong
    /// to another organization.
    async fn get_member_record(&self, org_id: Uuid, user_id: Uuid) -> Result<MemberRecord, Error>;

    /// Suspend (`true`) or reactivate (`false`) a membership. Suspending an
    /// already-suspended one keeps its first timestamp.
    /// [`Error::NotFound`] when there is no such membership.
    async fn set_member_suspended(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        suspended: bool,
    ) -> Result<(), Error>;

    /// Owners of `org_id` that are active, not suspended and whose account
    /// is not disabled — the count [`validate_owner_loss`] takes.
    async fn count_usable_owners(&self, org_id: Uuid) -> Result<u32, Error>;

    /// Disable (`true`) or re-enable (`false`) an account platform-wide.
    /// [`Error::NotFound`] when there is no such user.
    async fn set_user_disabled(&self, user_id: Uuid, disabled: bool) -> Result<(), Error>;

    /// Suspend (`true`) or reactivate (`false`) an organization.
    /// [`Error::NotFound`] when there is no such
    /// organization.
    async fn set_organization_suspended(&self, org_id: Uuid, suspended: bool) -> Result<(), Error>;

    /// Refuse the organization's tokens and sessions from before
    /// `not_before`, or none for their age (`None`).
    /// [`Error::NotFound`] when there is no such organization.
    async fn set_tokens_not_before(
        &self,
        org_id: Uuid,
        not_before: Option<DateTime<Utc>>,
    ) -> Result<(), Error>;

    /// What blocks `user_id` in `org_id`, or — with `user_id == None`, for
    /// an API key — only the organization's suspension and not-before time.
    /// A missing user,
    /// membership or organization reads as "not blocked" here; the host's
    /// session and membership checks already refuse those.
    async fn access_state(&self, user_id: Option<Uuid>, org_id: Uuid)
        -> Result<AccessState, Error>;

    /// Whether the host registered `user_id` as a platform operator
    /// ([`Role::SuperAdmin`] in every organization). There is deliberately
    /// no way to become one through this trait's callers' ordinary routes;
    /// see [`UserAdminStore::grant_platform_admin`].
    async fn is_platform_admin(&self, user_id: Uuid) -> Result<bool, Error>;

    /// Register `user_id` as a platform operator. For operator tooling and
    /// bootstrap, never for a route an end user reaches. Idempotent.
    async fn grant_platform_admin(&self, user_id: Uuid) -> Result<(), Error>;

    /// Undo [`UserAdminStore::grant_platform_admin`]. Idempotent.
    async fn revoke_platform_admin(&self, user_id: Uuid) -> Result<(), Error>;
}

/// Organization-scoped session listing and revocation, next to
/// [`SessionStore`](crate::session::SessionStore)'s per-user operations.
/// Every method filters by `org_id` itself, so a session in another
/// organization is never listed or revoked through it.
#[async_trait]
pub trait SessionAdminStore: Send + Sync {
    /// Active sessions (not revoked, not expired) in `org_id`, newest
    /// first, optionally only `user_id`'s.
    async fn list_active_sessions_for_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<Vec<Session>, Error>;

    /// Revoke every active session `user_id` has in `org_id` and end their
    /// sign-ins in progress there; returns how many sessions were revoked.
    async fn revoke_sessions_for_user_in_org(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, Error>;

    /// Revoke every active session in `org_id` and end the sign-ins in
    /// progress there; returns how many sessions.
    async fn revoke_all_sessions_for_org(&self, org_id: Uuid) -> Result<u64, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    const ALL_ACTIONS: [MemberAction; 5] = [
        MemberAction::Suspend,
        MemberAction::Reactivate,
        MemberAction::SignOut,
        MemberAction::RevokeSession,
        MemberAction::Remove,
    ];

    #[test]
    fn a_session_ref_is_stable_distinct_and_not_the_session_id() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert_eq!(session_ref(a), session_ref(a));
        assert_ne!(session_ref(a), session_ref(b));
        assert_ne!(session_ref(a), a);
    }

    #[test]
    fn find_by_ref_resolves_only_within_the_given_list() {
        let now = Utc::now();
        let session = Session {
            session_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            created_at: now,
            last_seen_at: now,
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            ip_address: None,
            user_agent: None,
            idle_expires_at: None,
            remember_me: false,
            proved_at: now,
            own_event_at: None,
        };
        let list = vec![session.clone()];
        assert_eq!(
            find_by_ref(&list, session_ref(session.session_id)),
            Some(&session)
        );
        // The raw session id is not a ref: presenting the token finds
        // nothing.
        assert_eq!(find_by_ref(&list, session.session_id), None);
        assert_eq!(find_by_ref(&list, session_ref(Uuid::now_v7())), None);
    }

    #[test]
    fn the_effective_role_is_the_session_role_only_in_the_session_org() {
        let home = Uuid::now_v7();
        let other = Uuid::now_v7();
        assert_eq!(
            effective_admin_role(false, home, Role::Owner, home),
            Some(Role::Owner)
        );
        assert_eq!(effective_admin_role(false, home, Role::Owner, other), None);
        assert_eq!(
            effective_admin_role(true, home, Role::Viewer, other),
            Some(Role::SuperAdmin)
        );
    }

    #[test]
    fn members_and_viewers_cannot_administer() {
        for role in [Role::Member, Role::Viewer] {
            assert_eq!(
                authorize_admin_read(Some(role)),
                Err(AdminDenied::NotAManager)
            );
            for action in ALL_ACTIONS {
                assert_eq!(
                    authorize_member_action(Some(role), false, Role::Viewer, action),
                    Err(AdminDenied::NotAManager)
                );
            }
        }
    }

    #[test]
    fn nobody_acts_across_organizations_without_being_an_operator() {
        assert_eq!(
            authorize_admin_read(None),
            Err(AdminDenied::OutsideOrganization)
        );
        for action in ALL_ACTIONS {
            assert_eq!(
                authorize_member_action(None, false, Role::Member, action),
                Err(AdminDenied::OutsideOrganization)
            );
        }
        // And the refusal reads as "not found", never as "forbidden".
        let err: Error = AdminDenied::OutsideOrganization.into();
        assert_eq!(err.status_code(), 404);
    }

    #[test]
    fn an_admin_cannot_act_on_an_owner() {
        for action in ALL_ACTIONS {
            assert_eq!(
                authorize_member_action(Some(Role::Admin), false, Role::Owner, action),
                Err(AdminDenied::OwnerProtected),
                "{action:?}"
            );
        }
        let err: Error = AdminDenied::OwnerProtected.into();
        assert_eq!(err.status_code(), 403);
    }

    #[test]
    fn an_admin_acts_on_admins_members_and_viewers() {
        for target in [Role::Admin, Role::Member, Role::Viewer] {
            for action in ALL_ACTIONS {
                assert!(authorize_member_action(Some(Role::Admin), false, target, action).is_ok());
            }
        }
    }

    #[test]
    fn owners_and_operators_act_on_owners() {
        for actor in [Role::Owner, Role::SuperAdmin] {
            for action in ALL_ACTIONS {
                assert!(authorize_member_action(Some(actor), false, Role::Owner, action).is_ok());
            }
        }
    }

    #[test]
    fn nobody_suspends_removes_or_signs_out_themselves_here() {
        for action in [
            MemberAction::Suspend,
            MemberAction::Reactivate,
            MemberAction::SignOut,
            MemberAction::Remove,
        ] {
            assert_eq!(
                authorize_member_action(Some(Role::Owner), true, Role::Owner, action),
                Err(AdminDenied::SelfTarget)
            );
        }
        // Ending one of your own sessions is fine.
        assert!(authorize_member_action(
            Some(Role::Admin),
            true,
            Role::Admin,
            MemberAction::RevokeSession
        )
        .is_ok());
    }

    #[test]
    fn platform_actions_need_an_operator_who_is_not_disabling_themselves() {
        for action in [
            PlatformAction::DisableUser,
            PlatformAction::EnableUser,
            PlatformAction::SuspendOrganization,
            PlatformAction::ReactivateOrganization,
        ] {
            assert_eq!(
                authorize_platform_action(false, false, action),
                Err(AdminDenied::PlatformOperatorOnly)
            );
            assert!(authorize_platform_action(true, false, action).is_ok());
        }
        assert_eq!(
            authorize_platform_action(true, true, PlatformAction::DisableUser),
            Err(AdminDenied::SelfTarget)
        );
    }

    #[test]
    fn the_last_usable_owner_cannot_be_taken_out() {
        assert_eq!(
            validate_owner_loss(true, 1),
            Err(OrgRuleViolation::LastActiveOwner)
        );
        assert!(validate_owner_loss(true, 2).is_ok());
        // Already suspended/disabled: taking them out loses nothing.
        assert!(validate_owner_loss(false, 1).is_ok());
        assert!(validate_owner_loss(false, 0).is_ok());
    }

    #[test]
    fn any_of_the_three_blocks_blocks_access() {
        let now = Some(Utc::now());
        assert!(!AccessState::default().is_blocked());
        for state in [
            AccessState {
                user_disabled_at: now,
                ..Default::default()
            },
            AccessState {
                membership_suspended_at: now,
                ..Default::default()
            },
            AccessState {
                organization_suspended_at: now,
                ..Default::default()
            },
        ] {
            assert!(state.is_blocked());
        }
    }

    #[test]
    fn only_an_active_unsuspended_enabled_owner_is_usable() {
        let now = Utc::now();
        let record = |role, status, suspended_at, disabled_at| MemberRecord {
            user: User {
                user_id: Uuid::nil(),
                email: Some("a@example.com".into()),
                display_name: None,
                created_at: now,
            },
            user_name: None,
            membership: Membership {
                org_id: Uuid::nil(),
                user_id: Uuid::nil(),
                role,
                status,
                invited_at: now,
                joined_at: Some(now),
            },
            suspended_at,
            disabled_at,
            last_sign_in_at: None,
            last_seen_at: None,
        };
        assert!(record(Role::Owner, MemberStatus::Active, None, None).is_usable_owner());
        assert!(!record(Role::Owner, MemberStatus::Pending, None, None).is_usable_owner());
        assert!(!record(Role::Owner, MemberStatus::Active, Some(now), None).is_usable_owner());
        assert!(!record(Role::Owner, MemberStatus::Active, None, Some(now)).is_usable_owner());
        assert!(!record(Role::Admin, MemberStatus::Active, None, None).is_usable_owner());
    }
}
