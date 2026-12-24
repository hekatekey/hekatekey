//! Role -> permission resolution.
//!
//! [`seed_permissions_for_role`] is a static fallback: management roles
//! (`SuperAdmin`/`Owner`/`Admin`) get the wildcard permission (`["*"]` —
//! every permission an org-scoped action might check), non-management
//! roles (`Member`/`Viewer`) get none by default. This mirrors the
//! well-known RBAC seed pattern of "grant everything to admins, nothing to
//! everyone else until explicitly widened" — a host with more granular
//! needs (e.g. letting `Member` do a specific handful of actions) wires
//! that up through its own [`PermissionCatalog`] implementation rather
//! than by changing this seed.

use async_trait::async_trait;
use hekatekey_core::Error;

use crate::role::Role;

/// Static fallback permission set for a role. `SuperAdmin`/`Owner`/`Admin`
/// resolve to the wildcard; `Member`/`Viewer` resolve to no permissions —
/// see the module doc comment.
pub fn seed_permissions_for_role(role: Role) -> Vec<String> {
    match role {
        Role::SuperAdmin | Role::Owner | Role::Admin => vec!["*".to_string()],
        Role::Member | Role::Viewer => Vec::new(),
    }
}

/// Resolves a [`Role`] to the permission strings it grants. The trait
/// exists (rather than callers just invoking [`seed_permissions_for_role`]
/// directly) so a host can layer runtime-editable permissions in front of
/// the static seed — an admin UI letting an operator grant `Member` a
/// specific permission without a redeploy, for instance — while every
/// caller that only needs "what can this role do" keeps calling `resolve`
/// regardless of which implementation is wired up.
#[async_trait]
pub trait PermissionCatalog: Send + Sync {
    /// Resolve `role` to its current permission set. An implementation
    /// backed by a dynamic override store should fall back to
    /// [`seed_permissions_for_role`] for any role it has no override
    /// recorded for — never return an empty set for a management role
    /// just because a lookup found nothing, unless a host has genuinely
    /// and deliberately narrowed it.
    async fn resolve(&self, role: Role) -> Result<Vec<String>, Error>;
}

/// The static seed as a zero-configuration [`PermissionCatalog`] — a host
/// with no runtime-editable permission requirements uses this directly
/// instead of writing its own trivial pass-through implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct StaticPermissionCatalog;

#[async_trait]
impl PermissionCatalog for StaticPermissionCatalog {
    async fn resolve(&self, role: Role) -> Result<Vec<String>, Error> {
        Ok(seed_permissions_for_role(role))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_roles_get_the_wildcard() {
        assert_eq!(seed_permissions_for_role(Role::SuperAdmin), vec!["*"]);
        assert_eq!(seed_permissions_for_role(Role::Owner), vec!["*"]);
        assert_eq!(seed_permissions_for_role(Role::Admin), vec!["*"]);
    }

    #[test]
    fn non_management_roles_get_nothing_by_default() {
        assert!(seed_permissions_for_role(Role::Member).is_empty());
        assert!(seed_permissions_for_role(Role::Viewer).is_empty());
    }

    #[tokio::test]
    async fn static_catalog_resolves_straight_through_to_the_seed() {
        let catalog = StaticPermissionCatalog;
        assert_eq!(catalog.resolve(Role::Owner).await.unwrap(), vec!["*"]);
        assert!(catalog.resolve(Role::Viewer).await.unwrap().is_empty());
    }
}
