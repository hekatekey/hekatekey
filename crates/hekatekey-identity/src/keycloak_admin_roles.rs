//! The client roles of Keycloak's `realm-management` client: least
//! privilege on the Admin REST API.
//!
//! Every realm has the client and its roles, with Keycloak's composites
//! (`RealmManager.setupRealmAdminManagement`). Their ids are derived from
//! the realm, and a privilege hangs on the id, never on a name: a client or
//! role an administrator creates cannot pass for one of these.

use std::collections::HashSet;

use uuid::Uuid;

use crate::keycloak_import::{hekatekey_client_id, BUILT_IN_CLIENTS};

/// The Keycloak `clientId` of the account client and its built-in roles.
pub const ACCOUNT: &str = "account";
pub const ACCOUNT_ROLES: [&str; 8] = [
    "manage-account",
    "manage-account-links",
    "manage-consent",
    "view-consent",
    "view-applications",
    "view-profile",
    "delete-account",
    "view-groups",
];

/// The Keycloak `clientId` of the client the roles belong to.
pub const REALM_MANAGEMENT: &str = "realm-management";

const NAMESPACE: Uuid = Uuid::from_u128(0x51d0_8c3e_6b27_4f19_a4d2_0e9c_7f35_0a03);

/// A role of the `realm-management` client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminRole {
    RealmAdmin,
    ViewRealm,
    ViewUsers,
    ViewClients,
    ViewEvents,
    ViewIdentityProviders,
    ViewAuthorization,
    ViewOrganizations,
    ManageRealm,
    ManageUsers,
    ManageClients,
    ManageEvents,
    ManageIdentityProviders,
    ManageAuthorization,
    ManageOrganizations,
    QueryRealms,
    QueryUsers,
    QueryClients,
    QueryGroups,
    QueryOrganizations,
    CreateClient,
    Impersonation,
}

impl AdminRole {
    pub const ALL: [AdminRole; 22] = [
        AdminRole::RealmAdmin,
        AdminRole::ViewRealm,
        AdminRole::ViewUsers,
        AdminRole::ViewClients,
        AdminRole::ViewEvents,
        AdminRole::ViewIdentityProviders,
        AdminRole::ViewAuthorization,
        AdminRole::ViewOrganizations,
        AdminRole::ManageRealm,
        AdminRole::ManageUsers,
        AdminRole::ManageClients,
        AdminRole::ManageEvents,
        AdminRole::ManageIdentityProviders,
        AdminRole::ManageAuthorization,
        AdminRole::ManageOrganizations,
        AdminRole::QueryRealms,
        AdminRole::QueryUsers,
        AdminRole::QueryClients,
        AdminRole::QueryGroups,
        AdminRole::QueryOrganizations,
        AdminRole::CreateClient,
        AdminRole::Impersonation,
    ];

    pub fn name(self) -> &'static str {
        match self {
            AdminRole::RealmAdmin => "realm-admin",
            AdminRole::ViewRealm => "view-realm",
            AdminRole::ViewUsers => "view-users",
            AdminRole::ViewClients => "view-clients",
            AdminRole::ViewEvents => "view-events",
            AdminRole::ViewIdentityProviders => "view-identity-providers",
            AdminRole::ViewAuthorization => "view-authorization",
            AdminRole::ViewOrganizations => "view-organizations",
            AdminRole::ManageRealm => "manage-realm",
            AdminRole::ManageUsers => "manage-users",
            AdminRole::ManageClients => "manage-clients",
            AdminRole::ManageEvents => "manage-events",
            AdminRole::ManageIdentityProviders => "manage-identity-providers",
            AdminRole::ManageAuthorization => "manage-authorization",
            AdminRole::ManageOrganizations => "manage-organizations",
            AdminRole::QueryRealms => "query-realms",
            AdminRole::QueryUsers => "query-users",
            AdminRole::QueryClients => "query-clients",
            AdminRole::QueryGroups => "query-groups",
            AdminRole::QueryOrganizations => "query-organizations",
            AdminRole::CreateClient => "create-client",
            AdminRole::Impersonation => "impersonation",
        }
    }

    /// The roles it contains directly.
    pub fn composites(self) -> Vec<AdminRole> {
        match self {
            AdminRole::RealmAdmin => Self::ALL
                .into_iter()
                .filter(|r| *r != AdminRole::RealmAdmin)
                .collect(),
            AdminRole::ViewUsers => vec![AdminRole::QueryUsers, AdminRole::QueryGroups],
            AdminRole::ViewClients => vec![AdminRole::QueryClients],
            AdminRole::ViewOrganizations => vec![AdminRole::QueryOrganizations],
            _ => Vec::new(),
        }
    }

    /// Its id in the realm of organization `org_id`.
    pub fn id(self, org_id: Uuid) -> Uuid {
        let mut name = org_id.as_bytes().to_vec();
        name.extend_from_slice(self.name().as_bytes());
        Uuid::new_v5(&NAMESPACE, &name)
    }

    /// The role whose id in `org_id`'s realm is `id`.
    pub fn of_id(org_id: Uuid, id: Uuid) -> Option<AdminRole> {
        Self::ALL.into_iter().find(|r| r.id(org_id) == id)
    }
}

/// The Keycloak `clientId` of the client whose role [`READ_TOKEN`] lets a
/// user's applications read the tokens an identity provider issued for them.
pub const BROKER: &str = "broker";

pub const READ_TOKEN: &str = "read-token";

/// The Hekatekey id of the realm's `broker` client.
pub fn broker_client_id(org_id: Uuid) -> String {
    built_in_client_id(org_id, BROKER)
}

/// The Hekatekey id of one of the realm's built-in clients.
pub fn built_in_client_id(org_id: Uuid, name: &str) -> String {
    hekatekey_client_id(&org_id.to_string(), name)
}

/// The Hekatekey ids of the clients every realm has.
pub fn built_in_client_ids(org_id: Uuid) -> [String; 6] {
    BUILT_IN_CLIENTS.map(|name| built_in_client_id(org_id, name))
}

/// The id of an `account` client role in the realm.
pub fn account_role_id(org_id: Uuid, name: &str) -> Uuid {
    let mut key = org_id.as_bytes().to_vec();
    key.extend_from_slice(ACCOUNT.as_bytes());
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    Uuid::new_v5(&NAMESPACE, &key)
}

/// The roles an `account` client role contains directly.
pub fn account_role_composites(name: &str) -> &'static [&'static str] {
    match name {
        "manage-account" => &["manage-account-links"],
        "manage-consent" => &["view-consent"],
        _ => &[],
    }
}

/// The Hekatekey id of the realm's `realm-management` client.
pub fn realm_management_client_id(org_id: Uuid) -> String {
    built_in_client_id(org_id, REALM_MANAGEMENT)
}

/// The admin roles someone holds, with everything `realm-admin` stands for
/// spelled out by its composites.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminRoles(HashSet<AdminRole>);

impl AdminRoles {
    /// The admin roles among `role_ids`, roles of `org_id`'s realm already
    /// expanded through their composites.
    pub fn among<'a>(org_id: Uuid, role_ids: impl IntoIterator<Item = &'a Uuid>) -> Self {
        AdminRoles(
            role_ids
                .into_iter()
                .filter_map(|id| AdminRole::of_id(org_id, *id))
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn holds_any(&self, roles: &[AdminRole]) -> bool {
        roles.iter().any(|role| self.0.contains(role))
    }

    /// Whether every admin role is held.
    pub fn covers_all(&self) -> bool {
        AdminRole::ALL.iter().all(|role| self.0.contains(role))
    }

    /// Whether every role of `other` is held.
    pub fn covers(&self, other: &AdminRoles) -> bool {
        other.0.is_subset(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_is_known_by_its_id_in_its_own_realm_only() {
        let (acme, globex) = (Uuid::now_v7(), Uuid::now_v7());
        for role in AdminRole::ALL {
            assert_eq!(AdminRole::of_id(acme, role.id(acme)), Some(role));
            assert_eq!(AdminRole::of_id(globex, role.id(acme)), None);
        }
        assert_ne!(
            realm_management_client_id(acme),
            realm_management_client_id(globex)
        );
    }

    #[test]
    fn every_stock_client_and_account_role_has_a_stable_identity() {
        let org = Uuid::now_v7();
        assert_eq!(built_in_client_ids(org).len(), BUILT_IN_CLIENTS.len());
        for name in ACCOUNT_ROLES {
            assert_eq!(account_role_id(org, name), account_role_id(org, name));
            for child in account_role_composites(name) {
                assert!(ACCOUNT_ROLES.contains(child));
            }
        }
        assert_eq!(
            account_role_composites("manage-account"),
            ["manage-account-links"]
        );
        assert_eq!(account_role_composites("manage-consent"), ["view-consent"]);
    }

    #[test]
    fn covering_needs_every_role() {
        let org = Uuid::now_v7();
        let of = |roles: &[AdminRole]| {
            let ids: Vec<Uuid> = roles.iter().map(|r| r.id(org)).collect();
            AdminRoles::among(org, &ids)
        };
        let users = of(&[AdminRole::ManageUsers, AdminRole::ViewUsers]);
        assert!(users.covers(&of(&[AdminRole::ManageUsers])));
        assert!(users.covers(&AdminRoles::default()));
        assert!(!users.covers(&of(&[AdminRole::ManageUsers, AdminRole::ViewRealm])));
        assert!(!of(&[AdminRole::ViewUsers]).covers(&users));
        assert_eq!(AdminRole::RealmAdmin.composites().len(), 21);
        assert_eq!(
            AdminRole::ViewOrganizations.composites(),
            vec![AdminRole::QueryOrganizations]
        );
    }
}
