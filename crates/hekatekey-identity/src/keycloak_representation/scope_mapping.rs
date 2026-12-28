//! ScopeMappingRepresentations: the `scopeMappings` and
//! `clientScopeMappings` of a realm, which are the roles in the scope of its
//! clients and client scopes.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Roles in the scope of a client or of a client scope.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScopeMapping {
    pub client: Option<String>,
    pub client_scope: Option<String>,
    pub roles: Vec<String>,
}

/// What roles are mapped to the scope of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeOwner {
    /// By Keycloak `clientId`.
    Client(String),
    ClientScope(String),
}

/// Every role in the scope of one client or client scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleScope {
    pub owner: ScopeOwner,
    pub realm_roles: Vec<String>,
    /// By the `clientId` whose roles they are.
    pub client_roles: BTreeMap<String, Vec<String>>,
}

/// The `scopeMappings` (`of_realm`) and `clientScopeMappings` (`of_clients`)
/// of a realm, together for each client and client scope. One that names
/// neither says nothing.
pub fn by_owner(
    of_realm: &[ScopeMapping],
    of_clients: &BTreeMap<String, Vec<ScopeMapping>>,
) -> Vec<RoleScope> {
    let of_realm = of_realm.iter().map(|m| (None, m));
    let of_clients = of_clients
        .iter()
        .flat_map(|(client, all)| all.iter().map(move |m| (Some(client), m)));
    let mut found: Vec<RoleScope> = Vec::new();
    for (client, mapping) in of_realm.chain(of_clients) {
        let owner = match (&mapping.client, &mapping.client_scope) {
            (Some(client), _) => ScopeOwner::Client(client.clone()),
            (None, Some(scope)) => ScopeOwner::ClientScope(scope.clone()),
            (None, None) => continue,
        };
        let index = found.iter().position(|scope| scope.owner == owner);
        let index = index.unwrap_or_else(|| {
            found.push(RoleScope {
                owner,
                realm_roles: Vec::new(),
                client_roles: BTreeMap::new(),
            });
            found.len() - 1
        });
        let roles = match client {
            Some(client) => found[index].client_roles.entry(client.clone()).or_default(),
            None => &mut found[index].realm_roles,
        };
        roles.extend(mapping.roles.iter().cloned());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_mappings_of_one_scope_come_together() {
        let of_realm: Vec<ScopeMapping> = serde_json::from_value(json!([
            { "client": "web", "roles": ["reader"] },
            { "clientScope": "billing", "roles": ["payer"] },
            { "roles": ["nobody's"] },
        ]))
        .unwrap();
        let of_clients = serde_json::from_value(json!({
            "api": [{ "client": "web", "roles": ["call"] }],
        }))
        .unwrap();
        let web = RoleScope {
            owner: ScopeOwner::Client("web".into()),
            realm_roles: vec!["reader".into()],
            client_roles: BTreeMap::from([("api".into(), vec!["call".into()])]),
        };
        let billing = RoleScope {
            owner: ScopeOwner::ClientScope("billing".into()),
            realm_roles: vec!["payer".into()],
            client_roles: BTreeMap::new(),
        };
        assert_eq!(by_owner(&of_realm, &of_clients), [web, billing]);
    }
}
