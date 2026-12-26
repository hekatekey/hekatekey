//! Pure organization business rules — zero I/O, zero storage. Every guard
//! here takes the state it needs as plain arguments rather than reaching
//! into a store itself. That split keeps the actual business rule (the
//! last-owner rule, invite lifecycle rules, ownership transfer
//! preconditions) testable with plain values and independent of any
//! particular backend.
//!
//! The last-owner rule ([`validate_owner_loss`]) is the storage's to apply,
//! in the write that ends or lowers an ownership: a caller that read the
//! owners first could not know who else was leaving.
//!
//! **This is validation, not authorization.** [`OrgRuleViolation`] is a
//! 400-shaped "this request is internally inconsistent" error (you can't
//! remove the only owner; you can't cancel an invite that was already
//! accepted) — distinct from a 403 "you're not allowed to do this"
//! decision, which is [`Role::can_manage`](crate::role::Role::can_manage)
//! (or a host's own authorization layer) deciding whether the ACTOR may
//! attempt the action at all. A caller typically checks both: authorize
//! the actor first, then the relevant guard here holds.

use uuid::Uuid;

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
    /// The new owner could not act: their membership is suspended or their
    /// account is disabled.
    #[error("ownership cannot be transferred to a suspended member or a disabled account")]
    TargetCannotAct,
    /// The owner named themselves as the new owner.
    #[error("ownership cannot be transferred to the owner who gives it")]
    TransferToSelf,
}

/// The field of a violation's [`hekatekey_core::Error::Validation`].
const FIELD: &str = "organization";

impl OrgRuleViolation {
    /// The violation a store refused a change with, if that is why it did.
    pub fn of(error: &hekatekey_core::Error) -> Option<Self> {
        let hekatekey_core::Error::Validation { field, message } = error else {
            return None;
        };
        [
            Self::LastActiveOwner,
            Self::LastActiveOwnerCannotLeave,
            Self::InviteAlreadyAccepted,
            Self::OnlyOwnerCanTransferOwnership,
            Self::TargetNotActiveMember,
            Self::TargetCannotAct,
            Self::TransferToSelf,
        ]
        .into_iter()
        .find(|violation| field == FIELD && *message == violation.to_string())
    }
}

impl From<OrgRuleViolation> for hekatekey_core::Error {
    fn from(violation: OrgRuleViolation) -> Self {
        hekatekey_core::Error::Validation {
            field: FIELD.to_string(),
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

/// What the last-owner rule looks at in a membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberStanding {
    pub role: Role,
    pub status: MemberStatus,
    /// The membership is suspended.
    pub suspended: bool,
    /// The account is disabled in the whole deployment.
    pub disabled: bool,
}

impl MemberStanding {
    /// An owner who accepted, able to act or not.
    pub fn is_active_owner(&self) -> bool {
        self.role == Role::Owner && self.status == MemberStatus::Active
    }

    /// An owner who can act: active, not suspended, account not disabled.
    pub fn is_usable_owner(&self) -> bool {
        self.is_active_owner() && !self.suspended && !self.disabled
    }

    /// Whether becoming `next` ends or lowers what the membership gives an
    /// owner, whatever the state of their account: it may be enabled at any
    /// moment, by a write that knows nothing of this one.
    pub fn owns_less_as(&self, next: Option<&Self>) -> bool {
        let acts = |member: &Self| member.is_active_owner() && !member.suspended;
        (self.is_active_owner() && !next.is_some_and(Self::is_active_owner))
            || (acts(self) && !next.is_some_and(acts))
    }
}

/// The last-owner rule. A member goes from `now` to `next` (`None`: no
/// longer a member) beside `others`, the organization's other members (its
/// other owners are enough). Refused when it takes the last usable owner
/// away, or the last active one, whether they could act or not.
pub fn validate_owner_loss(
    now: MemberStanding,
    next: Option<MemberStanding>,
    others: &[MemberStanding],
) -> Result<(), OrgRuleViolation> {
    let takes_the_last = |counts: fn(&MemberStanding) -> bool| {
        counts(&now) && !next.as_ref().is_some_and(counts) && !others.iter().any(counts)
    };
    if takes_the_last(MemberStanding::is_usable_owner)
        || takes_the_last(MemberStanding::is_active_owner)
    {
        return Err(OrgRuleViolation::LastActiveOwner);
    }
    Ok(())
}

/// Guard for cancelling a pending invite — a no-op once the invitee has
/// already accepted (they're an `Active` member at that point, and leave by
/// being removed: [`validate_owner_loss`]).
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

/// Guard for transferring ownership from `actor` to another member,
/// `target`. Requires the actor to actually hold
/// `Owner` today (a platform operator acting through `SuperAdmin` is
/// deliberately NOT allowed to transfer ownership through this path — that
/// kind of override, if a host needs one at all, is its own explicit
/// operation, not a side door through the ordinary transfer flow) and the
/// target to have accepted their invite and to be able to act.
pub fn validate_transfer_ownership(
    (actor_id, actor_role): (Uuid, Role),
    (target_id, target): (Uuid, MemberStanding),
) -> Result<(), OrgRuleViolation> {
    if actor_role != Role::Owner {
        return Err(OrgRuleViolation::OnlyOwnerCanTransferOwnership);
    }
    if actor_id == target_id {
        return Err(OrgRuleViolation::TransferToSelf);
    }
    if target.status != MemberStatus::Active {
        return Err(OrgRuleViolation::TargetNotActiveMember);
    }
    if target.suspended || target.disabled {
        return Err(OrgRuleViolation::TargetCannotAct);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: MemberStanding = MemberStanding {
        role: Role::Owner,
        status: MemberStatus::Active,
        suspended: false,
        disabled: false,
    };
    const ADMIN: MemberStanding = MemberStanding {
        role: Role::Admin,
        ..OWNER
    };
    const INVITED: MemberStanding = MemberStanding {
        status: MemberStatus::Pending,
        ..OWNER
    };
    const SUSPENDED: MemberStanding = MemberStanding {
        suspended: true,
        ..OWNER
    };
    const DISABLED: MemberStanding = MemberStanding {
        disabled: true,
        ..OWNER
    };

    #[test]
    fn the_last_usable_owner_stays_one() {
        // Removed or leaving, demoted, back to an invitation, suspended.
        for next in [None, Some(ADMIN), Some(INVITED), Some(SUSPENDED)] {
            for others in [&[][..], &[ADMIN, INVITED, SUSPENDED, DISABLED]] {
                assert_eq!(
                    validate_owner_loss(OWNER, next, others),
                    Err(OrgRuleViolation::LastActiveOwner),
                    "{next:?} beside {others:?}"
                );
            }
            assert_eq!(validate_owner_loss(OWNER, next, &[ADMIN, OWNER]), Ok(()));
        }
        assert_eq!(validate_owner_loss(OWNER, Some(OWNER), &[]), Ok(()));
    }

    #[test]
    fn who_is_no_owner_yet_or_any_more_may_go() {
        for now in [ADMIN, INVITED] {
            assert_eq!(validate_owner_loss(now, None, &[]), Ok(()));
        }
    }

    #[test]
    fn an_owner_who_cannot_act_goes_only_beside_another() {
        for now in [SUSPENDED, DISABLED] {
            for next in [None, Some(ADMIN)] {
                assert!(validate_owner_loss(now, next, &[]).is_err());
                assert!(validate_owner_loss(now, next, &[SUSPENDED]).is_ok());
            }
            // Suspending again, or besides, changes nothing.
            assert_eq!(validate_owner_loss(now, Some(SUSPENDED), &[]), Ok(()));
        }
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
    fn a_membership_owns_less_whatever_the_state_of_the_account() {
        let both = MemberStanding {
            suspended: true,
            ..DISABLED
        };
        assert!(DISABLED.owns_less_as(Some(&both)));
        assert!(OWNER.owns_less_as(Some(&SUSPENDED)));
        for now in [OWNER, SUSPENDED, DISABLED] {
            assert!(now.owns_less_as(None));
            assert!(now.owns_less_as(Some(&ADMIN)));
            assert!(!now.owns_less_as(Some(&now)));
        }
        assert!(!both.owns_less_as(Some(&DISABLED)));
        for now in [ADMIN, INVITED] {
            assert!(!now.owns_less_as(None));
        }
    }

    #[test]
    fn ownership_goes_from_an_owner_to_another_member_who_can_act() {
        use OrgRuleViolation as V;
        let (from, to) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let transfer = |role, id, target| validate_transfer_ownership((from, role), (id, target));
        assert_eq!(transfer(Role::Owner, to, ADMIN), Ok(()));
        for (role, id, target, refused) in [
            (Role::Admin, to, ADMIN, V::OnlyOwnerCanTransferOwnership),
            (Role::Owner, from, OWNER, V::TransferToSelf),
            (Role::Owner, to, INVITED, V::TargetNotActiveMember),
            (Role::Owner, to, SUSPENDED, V::TargetCannotAct),
            (Role::Owner, to, DISABLED, V::TargetCannotAct),
        ] {
            assert_eq!(transfer(role, id, target), Err(refused));
        }
    }

    #[test]
    fn org_rule_violation_converts_to_a_400_shaped_platform_error() {
        let platform_err: hekatekey_core::Error = OrgRuleViolation::LastActiveOwner.into();
        assert_eq!(platform_err.status_code(), 400);
        assert_eq!(
            OrgRuleViolation::of(&platform_err),
            Some(OrgRuleViolation::LastActiveOwner)
        );
        let other = hekatekey_core::Error::bad_request("something else");
        assert_eq!(OrgRuleViolation::of(&other), None);
    }
}
