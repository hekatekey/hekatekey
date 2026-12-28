//! The realm roles every Keycloak realm starts with: the default role,
//! which every new user and service account gets, and the two it contains
//! (`KeycloakModelUtils.setupDefaultRole`).
//!
//! They are stored like any other role. The default role is known by its id,
//! derived from the realm, never by its name: a role an administrator
//! creates cannot pass for it.

use uuid::Uuid;

pub const OFFLINE_ACCESS: &str = "offline_access";

pub const UMA_AUTHORIZATION: &str = "uma_authorization";

/// The roles the default role contains at first.
pub const CONTAINED: [&str; 2] = [OFFLINE_ACCESS, UMA_AUTHORIZATION];

/// Stable: ids are derived from it.
const NAMESPACE: Uuid = Uuid::from_u128(0x7e14_c9b2_50ad_4d36_9f08_61b3_d27a_0a04);

/// The id of the default role of the realm.
pub fn default_role_id(org_id: Uuid) -> Uuid {
    Uuid::new_v5(&NAMESPACE, org_id.as_bytes())
}

/// The names the default role of `realm` may have, the first that is free
/// being its own.
pub fn default_role_names(realm: &str) -> impl Iterator<Item = String> {
    let name = format!("default-roles-{}", realm.to_lowercase());
    let numbered = name.clone();
    std::iter::once(name).chain((1..).map(move |n: u32| format!("{numbered}-{n}")))
}

/// What Keycloak's own realm role `name` says of itself.
pub fn description(name: &str) -> String {
    match name {
        OFFLINE_ACCESS => "${role_offline-access}".to_string(),
        _ => format!("${{role_{name}}}"),
    }
}

pub const DEFAULT_ROLE_DESCRIPTION: &str = "${role_default-roles}";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_role_is_of_its_realm_and_named_after_it() {
        let (acme, globex) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(default_role_id(acme), default_role_id(acme));
        assert_ne!(default_role_id(acme), default_role_id(globex));
        let names: Vec<String> = default_role_names("Acme").take(3).collect();
        let expected = [
            "default-roles-acme",
            "default-roles-acme-1",
            "default-roles-acme-2",
        ];
        assert_eq!(names, expected);
        assert_eq!(description(OFFLINE_ACCESS), "${role_offline-access}");
    }
}
