//! How much one representation may hold, counted before any of it is read.

use serde_json::{Map, Value};

use super::Refused;

/// How many items one representation may hold.
pub const MAX_ITEMS: usize = 2_000;

/// How many names its items may give one another: role mappings, composites,
/// groups of users, client scopes of clients; and credentials, protocol mappers
/// and role scope mappings.
pub const MAX_LINKS: usize = 20_000;

/// How many clients, identity providers and passwords in clear it may hold:
/// each takes a hash, or a request to the provider's own server.
pub const MAX_SECRETS: usize = 200;

#[derive(Default)]
struct Count {
    items: usize,
    links: usize,
    secrets: usize,
}

fn list<'a>(body: &'a Value, field: &str) -> &'a [Value] {
    let items = body.get(field).and_then(Value::as_array);
    items.map_or(&[], Vec::as_slice)
}

/// The names in the list `field`, or in the lists of the object it is.
fn names(body: &Value, field: &str) -> usize {
    match body.get(field) {
        Some(Value::Array(names)) => names.len(),
        Some(Value::Object(lists)) => lists
            .values()
            .map(|names| 1 + names.as_array().map_or(0, Vec::len))
            .sum(),
        _ => 0,
    }
}

impl Count {
    fn of(body: &Map<String, Value>) -> Self {
        let mut count = Count::default();
        let of_field = |field: &str| body.get(field).and_then(Value::as_array);
        let each = |field: &str| of_field(field).into_iter().flatten();
        for field in [
            "clientScopes",
            "clients",
            "identityProviders",
            "users",
            "groups",
            "organizations",
        ] {
            count.items += of_field(field).map_or(0, Vec::len);
        }
        for field in ["defaultDefaultClientScopes", "defaultOptionalClientScopes"] {
            count.links += of_field(field).map_or(0, Vec::len);
        }
        count.secrets += each("identityProviders").count();
        for client in each("clients") {
            count.secrets += 1;
            count.links += names(client, "defaultClientScopes");
            count.links += names(client, "optionalClientScopes");
            count.links += list(client, "protocolMappers").len();
            if let Some(authz) = client.get("authorizationSettings") {
                count.links += list(authz, "scopes").len()
                    + list(authz, "resources").len()
                    + list(authz, "policies").len();
            }
        }
        for org in each("organizations") {
            count.links += list(org, "domains").len()
                + list(org, "members").len()
                + list(org, "identityProviders").len()
                + names(org, "attributes");
        }
        for scope in each("clientScopes") {
            count.links += list(scope, "protocolMappers").len();
        }
        each("scopeMappings").for_each(|mapping| count.links += 1 + names(mapping, "roles"));
        let of_clients = body.get("clientScopeMappings").and_then(Value::as_object);
        for given in of_clients.into_iter().flat_map(Map::values) {
            for mapping in given.as_array().into_iter().flatten() {
                count.links += 1 + names(mapping, "roles");
            }
        }
        for user in each("users") {
            count.links += names(user, "realmRoles");
            count.links += names(user, "clientRoles");
            count.links += names(user, "groups");
            for credential in list(user, "credentials") {
                let clear = credential.get("value").and_then(Value::as_str);
                match clear.is_some_and(|value| !value.is_empty()) {
                    true => count.secrets += 1,
                    false => count.links += 1,
                }
            }
        }
        each("groups").for_each(|group| count.group(group));
        if let Some(roles) = body.get("roles") {
            count.roles(list(roles, "realm"));
            let clients = roles.get("client").and_then(Value::as_object);
            for given in clients.into_iter().flat_map(Map::values) {
                count.links += 1;
                count.roles(given.as_array().map_or(&[], Vec::as_slice));
            }
        }
        count
    }

    fn roles(&mut self, roles: &[Value]) {
        self.items += roles.len();
        for composites in roles.iter().filter_map(|role| role.get("composites")) {
            self.links += names(composites, "realm") + names(composites, "client");
        }
    }

    fn group(&mut self, group: &Value) {
        self.links += names(group, "realmRoles") + names(group, "clientRoles");
        let children = list(group, "subGroups");
        self.items += children.len();
        children.iter().for_each(|child| self.group(child));
    }
}

/// Refuse a `body` that holds more than one request may ask for.
pub(super) fn check(body: &Map<String, Value>, refused: &mut Refused) {
    let count = Count::of(body);
    for (count, most, what) in [
        (count.items, MAX_ITEMS, "items"),
        (
            count.links,
            MAX_LINKS,
            "role mappings, composites, group memberships, client scopes of clients, \
             protocol mappers, scope mappings and credentials",
        ),
        (
            count.secrets,
            MAX_SECRETS,
            "clients, identity providers and passwords in clear",
        ),
    ] {
        if count > most {
            let message = format!("more than {most} {what}: use `hekatekey import-keycloak`");
            refused.invalid("realm", &message);
        }
    }
}
