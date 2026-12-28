//! Pure RBAC domain model: the role hierarchy and member status that
//! `rules.rs`'s organization guards and `permission.rs`'s catalog are built
//! on. Zero I/O — nothing here touches a store, a network call, or even
//! `async`.
//!
//! **What this is not.** Identity federation (SAML/OIDC/LDAP brokering) is
//! entirely a host concern — see the crate root doc comment. This module
//! itself models no credential (that's [`crate::credential`]'s job); it is
//! only "who is this principal within an organization, and what does that
//! role let them do," never "how did we establish who they are."

use serde::{Deserialize, Serialize};

/// A member's privilege level within an organization, in decreasing order
/// of privilege.
///
/// `SuperAdmin` is a platform-operator role, not an organization member —
/// a host must never persist it via [`crate::org_store::OrganizationStore::add_member`]
/// (see that method's doc comment). It exists on this enum so a host's own
/// operator-override paths (impersonation, support tooling, an internal
/// admin console) can reuse the same privilege ordering and `can_manage`
/// semantics instead of maintaining a parallel enum just for that one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SuperAdmin,
    Owner,
    Admin,
    Member,
    Viewer,
}

impl Role {
    /// Stable wire/storage representation — round-trips through
    /// [`normalize_role`].
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::SuperAdmin => "super_admin",
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
            Role::Viewer => "viewer",
        }
    }

    /// True for roles with organization-management rights (member/role
    /// mutation, invites, org settings): `SuperAdmin`, `Owner`, `Admin`.
    /// `Member`/`Viewer` can act within the organization but never manage
    /// its membership or settings.
    ///
    /// This is a domain-level capability check, not the whole authorization
    /// story — a host still decides where/how it's enforced (e.g. as a
    /// guard before calling an [`OrganizationStore`](crate::org_store::OrganizationStore)
    /// mutating method).
    pub fn can_manage(&self) -> bool {
        matches!(self, Role::SuperAdmin | Role::Owner | Role::Admin)
    }

    /// The one of the two that may do less.
    pub fn lesser(self, other: Role) -> Role {
        // Declared from the most privileged down.
        match self as u8 >= other as u8 {
            true => self,
            false => other,
        }
    }

    /// Whether this role may delete the organization outright — stricter
    /// than [`Role::can_manage`]: an `Admin` can manage day-to-day
    /// membership but deleting the organization is reserved for whoever
    /// actually owns it (or a platform operator).
    pub fn can_delete_org(&self) -> bool {
        matches!(self, Role::SuperAdmin | Role::Owner)
    }
}

/// Lenient parse: any unrecognized or empty value normalizes to the
/// least-privileged role (`Viewer`) instead of erroring. A host reading a
/// role value out of storage (or an external IdP claim / JWT custom claim)
/// that predates a since-removed role name, or that arrives blank or
/// garbled, degrades safely to "can view, can't manage" rather than
/// failing the read outright.
pub fn normalize_role(input: &str) -> Role {
    match input.trim().to_ascii_lowercase().as_str() {
        "super_admin" | "superadmin" => Role::SuperAdmin,
        "owner" => Role::Owner,
        "admin" => Role::Admin,
        "member" => Role::Member,
        _ => Role::Viewer,
    }
}

/// A member's standing within an organization — orthogonal to [`Role`]
/// (which governs privilege once active): a `Pending` member has been
/// invited but hasn't accepted yet, so most organization guards (see
/// `rules.rs`) treat them differently from an `Active` one even at the
/// same `Role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatus {
    Pending,
    Active,
}

impl MemberStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemberStatus::Pending => "pending",
            MemberStatus::Active => "active",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_privilege_order_and_manage() {
        assert!(Role::SuperAdmin.can_manage());
        assert!(Role::Owner.can_manage());
        assert!(Role::Admin.can_manage());
        assert!(!Role::Member.can_manage());
        assert!(!Role::Viewer.can_manage());
    }

    #[test]
    fn the_lesser_of_two_roles() {
        assert_eq!(Role::Owner.lesser(Role::Member), Role::Member);
        assert_eq!(Role::Viewer.lesser(Role::Admin), Role::Viewer);
        assert_eq!(Role::Admin.lesser(Role::Admin), Role::Admin);
    }

    #[test]
    fn only_super_admin_and_owner_can_delete_org() {
        assert!(Role::SuperAdmin.can_delete_org());
        assert!(Role::Owner.can_delete_org());
        assert!(!Role::Admin.can_delete_org());
        assert!(!Role::Member.can_delete_org());
        assert!(!Role::Viewer.can_delete_org());
    }

    #[test]
    fn normalize_role_recognizes_every_known_variant_case_insensitively() {
        assert_eq!(normalize_role("Owner"), Role::Owner);
        assert_eq!(normalize_role("ADMIN"), Role::Admin);
        assert_eq!(normalize_role("member"), Role::Member);
        assert_eq!(normalize_role("viewer"), Role::Viewer);
        assert_eq!(normalize_role("super_admin"), Role::SuperAdmin);
        assert_eq!(normalize_role("superadmin"), Role::SuperAdmin);
        assert_eq!(normalize_role("  owner  "), Role::Owner);
    }

    #[test]
    fn normalize_role_defaults_unknown_or_empty_to_viewer() {
        assert_eq!(normalize_role(""), Role::Viewer);
        assert_eq!(normalize_role("not-a-role"), Role::Viewer);
        assert_eq!(normalize_role("owner "), Role::Owner);
        assert_eq!(normalize_role("ownerx"), Role::Viewer);
    }

    #[test]
    fn as_str_round_trips_through_normalize_role() {
        for role in [
            Role::SuperAdmin,
            Role::Owner,
            Role::Admin,
            Role::Member,
            Role::Viewer,
        ] {
            assert_eq!(normalize_role(role.as_str()), role);
        }
    }
}
