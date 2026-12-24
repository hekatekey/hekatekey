//! Pure organization business rules — zero I/O, zero storage. Every guard
//! here takes whatever numbers/state it needs as plain arguments (in
//! particular `active_owner_count`) rather than reaching into a store
//! itself: the CALLER (an [`OrganizationStore`](crate::org_store::OrganizationStore)
//! implementation, or a host's service layer sitting in front of one)
//! computes that count from storage, and these functions only ever compare
//! it. That split keeps the actual business rule (the "last active owner"
//! invariant, invite lifecycle rules, ownership transfer preconditions)
//! testable with plain values and independent of any particular backend.
//!
//! **This is validation, not authorization.** [`OrgRuleViolation`] is a
//! 400-shaped "this request is internally inconsistent" error (you can't
//! remove the only owner; you can't cancel an invite that was already
//! accepted) — distinct from a 403 "you're not allowed to do this"
//! decision, which is [`Role::can_manage`](crate::role::Role::can_manage)
//! (or a host's own authorization layer) deciding whether the ACTOR may
//! attempt the action at all. A caller typically checks both: authorize
//! the actor first, then run the relevant guard here before writing.

use crate::role::{MemberStatus, Role};

/// A business-rule violation on an organization-membership operation.
/// Convert to [`hekatekey_core::Error::Validation`] (a
/// 400-shaped response) via the provided `From` impl — deliberately NOT a
/// new root error type, per this crate's error-handling convention (see
/// the crate root doc comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OrgRuleViolation {
    /// Removing, demoting, or otherwise taking this action would leave the
    /// organization with zero active owners.
    #[error("cannot remove or demote the organization's last active owner")]
    LastActiveOwner,
    /// The sole active owner tried to leave without transferring ownership
    /// first — same underlying invariant as `LastActiveOwner`, called out
    /// separately because the caller-facing action (leaving, not being
    /// removed) reads differently.
    #[error("cannot leave the organization as its last active owner — transfer ownership first")]
    LastActiveOwnerCannotLeave,
    /// An invite can only be cancelled or resent while still `Pending` — it
    /// was already accepted (the invitee is now an `Active` member).
    #[error("invite has already been accepted and can no longer be cancelled or resent")]
    InviteAlreadyAccepted,
    /// Only the organization's current owner may transfer ownership away.
    #[error("only the organization's current owner can transfer ownership")]
    OnlyOwnerCanTransferOwnership,
    /// Ownership can only transfer to a member who has actually accepted
    /// their invite — never to a still-`Pending` one.
    #[error("ownership can only be transferred to an active member")]
    TargetNotActiveMember,
}

impl From<OrgRuleViolation> for hekatekey_core::Error {
    fn from(violation: OrgRuleViolation) -> Self {
        hekatekey_core::Error::Validation {
            field: "organization".to_string(),
            message: violation.to_string(),
        }
    }
}

/// Whether `actor_role` may manage this organization's membership/settings
/// — a thin, explicitly-named wrapper over [`Role::can_manage`] so callers
/// reading `rules::can_manage_org(role)` don't need to also know about
/// `Role`'s own method to find the org-management check.
pub fn can_manage_org(actor_role: Role) -> bool {
    actor_role.can_manage()
}

/// Whether `actor_role` may delete this organization outright — see
/// [`Role::can_delete_org`] for why this is stricter than `can_manage_org`.
pub fn can_delete_org(actor_role: Role) -> bool {
    actor_role.can_delete_org()
}

/// Guard for removing a member. Fails only when the target IS the
/// organization's sole active owner — removing anyone else (including a
/// `Pending` invitee at any role, or an `Active` owner when at least one
/// OTHER active owner exists) is fine as far as this rule is concerned.
///
/// `active_owner_count` is the count the CALLER computed from storage
/// (typically [`OrganizationStore::count_active_owners`](crate::org_store::OrganizationStore::count_active_owners))
/// — this function only compares it, it never queries anything itself.
pub fn validate_member_removal(
    target_role: Role,
    target_status: MemberStatus,
    active_owner_count: u32,
) -> Result<(), OrgRuleViolation> {
    if target_role == Role::Owner
        && target_status == MemberStatus::Active
        && active_owner_count <= 1
    {
        return Err(OrgRuleViolation::LastActiveOwner);
    }
    Ok(())
}

/// Guard for changing a member's role. Fails only when demoting the
/// organization's sole active owner away from `Owner` — promoting anyone,
/// or changing the role of anyone who isn't currently the last active
/// owner, is fine.
pub fn validate_role_change(
    target_role: Role,
    target_status: MemberStatus,
    new_role: Role,
    active_owner_count: u32,
) -> Result<(), OrgRuleViolation> {
    if target_role == Role::Owner
        && target_status == MemberStatus::Active
        && new_role != Role::Owner
        && active_owner_count <= 1
    {
        return Err(OrgRuleViolation::LastActiveOwner);
    }
    Ok(())
}

/// Guard for a member voluntarily leaving an organization — same
/// last-active-owner invariant as [`validate_member_removal`], surfaced as
/// a distinct violation ([`OrgRuleViolation::LastActiveOwnerCannotLeave`])
/// since "I tried to leave" and "someone tried to remove me" are different
/// caller-facing actions even though they protect the same invariant.
pub fn validate_leave(
    member_role: Role,
    member_status: MemberStatus,
    active_owner_count: u32,
) -> Result<(), OrgRuleViolation> {
    if member_role == Role::Owner
        && member_status == MemberStatus::Active
        && active_owner_count <= 1
    {
        return Err(OrgRuleViolation::LastActiveOwnerCannotLeave);
    }
    Ok(())
}

/// Guard for cancelling a pending invite — a no-op once the invitee has
/// already accepted (they're an `Active` member at that point; cancelling
/// membership is [`validate_member_removal`]'s job, not an invite
/// operation's).
pub fn validate_cancel_invite(invite_status: MemberStatus) -> Result<(), OrgRuleViolation> {
    match invite_status {
        MemberStatus::Pending => Ok(()),
        MemberStatus::Active => Err(OrgRuleViolation::InviteAlreadyAccepted),
    }
}

/// Guard for resending a pending invite — same precondition as
/// [`validate_cancel_invite`].
pub fn validate_resend_invite(invite_status: MemberStatus) -> Result<(), OrgRuleViolation> {
    match invite_status {
        MemberStatus::Pending => Ok(()),
        MemberStatus::Active => Err(OrgRuleViolation::InviteAlreadyAccepted),
    }
}

/// Guard for transferring ownership from `actor_role` to a target member
/// currently in `target_status`. Requires the actor to actually hold
/// `Owner` today (a platform operator acting through `SuperAdmin` is
/// deliberately NOT allowed to transfer ownership through this path — that
/// kind of override, if a host needs one at all, is its own explicit
/// operation, not a side door through the ordinary transfer flow) and the
/// target to have already accepted their invite.
pub fn validate_transfer_ownership(
    actor_role: Role,
    target_status: MemberStatus,
) -> Result<(), OrgRuleViolation> {
    if actor_role != Role::Owner {
        return Err(OrgRuleViolation::OnlyOwnerCanTransferOwnership);
    }
    if target_status != MemberStatus::Active {
        return Err(OrgRuleViolation::TargetNotActiveMember);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_the_last_active_owner_is_rejected() {
        let err = validate_member_removal(Role::Owner, MemberStatus::Active, 1).unwrap_err();
        assert_eq!(err, OrgRuleViolation::LastActiveOwner);
    }

    #[test]
    fn removing_an_owner_when_another_active_owner_exists_is_allowed() {
        assert!(validate_member_removal(Role::Owner, MemberStatus::Active, 2).is_ok());
    }

    #[test]
    fn removing_a_pending_owner_invite_never_trips_the_last_owner_guard() {
        // Not yet active, so removing them can never leave the org
        // ownerless in a way this guard cares about.
        assert!(validate_member_removal(Role::Owner, MemberStatus::Pending, 1).is_ok());
    }

    #[test]
    fn removing_a_non_owner_is_always_allowed_regardless_of_owner_count() {
        assert!(validate_member_removal(Role::Admin, MemberStatus::Active, 1).is_ok());
        assert!(validate_member_removal(Role::Member, MemberStatus::Active, 0).is_ok());
    }

    #[test]
    fn demoting_the_last_active_owner_is_rejected() {
        let err =
            validate_role_change(Role::Owner, MemberStatus::Active, Role::Admin, 1).unwrap_err();
        assert_eq!(err, OrgRuleViolation::LastActiveOwner);
    }

    #[test]
    fn demoting_an_owner_when_another_active_owner_exists_is_allowed() {
        assert!(validate_role_change(Role::Owner, MemberStatus::Active, Role::Admin, 2).is_ok());
    }

    #[test]
    fn promoting_the_last_active_owner_to_owner_again_is_a_no_op_allowed() {
        // new_role == Owner is never a demotion, so the guard passes
        // regardless of active_owner_count.
        assert!(validate_role_change(Role::Owner, MemberStatus::Active, Role::Owner, 1).is_ok());
    }

    #[test]
    fn the_last_active_owner_cannot_leave() {
        let err = validate_leave(Role::Owner, MemberStatus::Active, 1).unwrap_err();
        assert_eq!(err, OrgRuleViolation::LastActiveOwnerCannotLeave);
    }

    #[test]
    fn a_non_sole_owner_can_leave() {
        assert!(validate_leave(Role::Owner, MemberStatus::Active, 2).is_ok());
        assert!(validate_leave(Role::Member, MemberStatus::Active, 1).is_ok());
    }

    #[test]
    fn cancel_and_resend_invite_require_pending_status() {
        assert!(validate_cancel_invite(MemberStatus::Pending).is_ok());
        assert!(validate_resend_invite(MemberStatus::Pending).is_ok());
        assert_eq!(
            validate_cancel_invite(MemberStatus::Active).unwrap_err(),
            OrgRuleViolation::InviteAlreadyAccepted
        );
        assert_eq!(
            validate_resend_invite(MemberStatus::Active).unwrap_err(),
            OrgRuleViolation::InviteAlreadyAccepted
        );
    }

    #[test]
    fn transfer_ownership_requires_actor_to_be_owner_and_target_to_be_active() {
        assert!(validate_transfer_ownership(Role::Owner, MemberStatus::Active).is_ok());
        assert_eq!(
            validate_transfer_ownership(Role::Admin, MemberStatus::Active).unwrap_err(),
            OrgRuleViolation::OnlyOwnerCanTransferOwnership
        );
        assert_eq!(
            validate_transfer_ownership(Role::Owner, MemberStatus::Pending).unwrap_err(),
            OrgRuleViolation::TargetNotActiveMember
        );
    }

    #[test]
    fn org_rule_violation_converts_to_a_400_shaped_platform_error() {
        let platform_err: hekatekey_core::Error = OrgRuleViolation::LastActiveOwner.into();
        assert_eq!(platform_err.status_code(), 400);
    }
}
