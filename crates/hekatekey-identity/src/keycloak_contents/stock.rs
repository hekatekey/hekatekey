//! What Keycloak 26.8.4 gives every new realm (`stock-26.8.4.json`, from an
//! export of an empty realm: Apache-2.0, without ids and keys).
//!
//! An item is stock when it is the same as Keycloak's, never by its name or
//! by a `builtIn` it says of itself.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

const STOCK: &str = include_str!("stock-26.8.4.json");

/// What a key provider's component carries of its keys.
const KEY_MATERIAL: [&str; 4] = ["privateKey", "certificate", "secret", "kid"];

/// The realm `{realm}` stands for in the file.
pub(super) struct Stock(Map<String, Value>);

/// `value` without ids and nulls, its lists in one order.
fn plain(value: &Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .filter(|(name, value)| {
                    !matches!(name.as_str(), "id" | "_id" | "containerId") && !value.is_null()
                })
                .map(|(name, value)| (name.clone(), plain(value)))
                .collect(),
        ),
        Value::Array(items) => {
            let mut items: Vec<Value> = items.iter().map(plain).collect();
            items.sort_by_cached_key(Value::to_string);
            Value::Array(items)
        }
        other => other.clone(),
    }
}

fn without_keys(component: &Value) -> Value {
    let mut component = component.clone();
    if let Some(config) = component.get_mut("config").and_then(Value::as_object_mut) {
        config.retain(|name, _| !KEY_MATERIAL.contains(&name.as_str()));
    }
    component
}

fn named<'a>(item: &'a Value, name: &str) -> &'a str {
    let named = item.get(name).and_then(Value::as_str);
    named.unwrap_or("an item without a name")
}

impl Stock {
    pub(super) fn of(realm: &str) -> Self {
        fn fill(value: &mut Value, realm: &str) {
            match value {
                Value::String(text) if text.contains("{realm}") => {
                    *text = text.replace("{realm}", realm);
                }
                Value::Array(items) => items.iter_mut().for_each(|item| fill(item, realm)),
                Value::Object(members) => {
                    members.values_mut().for_each(|value| fill(value, realm));
                }
                _ => {}
            }
        }
        let mut stock = serde_json::from_str(STOCK).unwrap_or_default();
        fill(&mut stock, realm);
        match plain(&stock) {
            Value::Object(stock) => Stock(stock),
            _ => Stock(Map::new()),
        }
    }

    fn items(&self, pointer: &[&str]) -> &[Value] {
        let mut value = None;
        for (depth, name) in pointer.iter().enumerate() {
            value = match depth {
                0 => self.0.get(*name),
                _ => value.and_then(|value: &Value| value.get(*name)),
            };
        }
        value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
    }

    /// The items of `given` that Keycloak does not make, by name.
    pub(super) fn changed(&self, field: &str, name: &str, given: &Value) -> BTreeSet<String> {
        let Some(own) = self.0.get(field) else {
            return BTreeSet::from([field.to_string()]);
        };
        if field == "defaultRole" {
            if let (Value::Object(own), Value::Object(given)) = (own, given) {
                let original = given
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("defaultRole")
                    .to_string();
                let mut normalized = given.clone();
                if let Some(name) = own.get("name") {
                    normalized.insert("name".to_string(), name.clone());
                }
                return if Value::Object(own.clone()) == plain(&Value::Object(normalized)) {
                    BTreeSet::new()
                } else {
                    BTreeSet::from([original.to_string()])
                };
            }
        }
        match (own, given) {
            (Value::Array(own), Value::Array(given)) => given
                .iter()
                .filter(|item| !own.contains(&plain(item)))
                .map(|item| named(item, name).to_string())
                .collect(),
            _ if *own == plain(given) => BTreeSet::new(),
            (_, Value::Object(given)) if name.is_empty() => given
                .iter()
                .filter(|(member, value)| own.get(member) != Some(&plain(value)))
                .map(|(member, _)| member.clone())
                .collect(),
            _ if name.is_empty() => BTreeSet::from([field.to_string()]),
            _ => BTreeSet::from([named(given, name).to_string()]),
        }
    }

    pub(super) fn changed_components(&self, kind: &str, given: &Value) -> BTreeSet<String> {
        let own = self.items(&["components", kind]);
        let given = given.as_array().into_iter().flatten();
        given
            .filter(|item| !own.contains(&plain(&without_keys(item))))
            .map(|item| named(item, "name").to_string())
            .collect()
    }

    /// Whether `item` is identical to one of Keycloak's stock entries in `field`.
    pub(super) fn is_stock_item(&self, field: &str, item: &Value) -> bool {
        self.items(&[field]).contains(&plain(item))
    }

    /// Whether Keycloak already ships an authenticator config of this alias.
    pub(super) fn has_authenticator_config(&self, alias: &str) -> bool {
        self.find(&["authenticatorConfig"], "alias", alias)
            .is_some()
    }

    /// `given` is a stock flow once `authenticatorConfig` links in `allowed`
    /// are removed. A new alias, a changed requirement, or a stock link that
    /// was rewritten stays unequal.
    pub(super) fn flow_is_stock_plus_amr(&self, given: &Value, allowed: &BTreeSet<String>) -> bool {
        let Some(alias) = given.get("alias").and_then(Value::as_str) else {
            return false;
        };
        let Some(own) = self.find(&["authenticationFlows"], "alias", alias) else {
            return false;
        };
        let mut stripped = given.clone();
        if let Some(executions) = stripped
            .get_mut("authenticationExecutions")
            .and_then(Value::as_array_mut)
        {
            for execution in executions {
                let link = execution
                    .get("authenticatorConfig")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if link.is_some_and(|alias| allowed.contains(&alias)) {
                    if let Some(object) = execution.as_object_mut() {
                        object.remove("authenticatorConfig");
                    }
                }
            }
        }
        own == &plain(&stripped)
    }

    /// Keycloak's own item called `name` of a list, if there is one.
    fn find(&self, pointer: &[&str], key: &str, name: &str) -> Option<&Value> {
        let mut items = self.items(pointer).iter();
        items.find(|item| item.get(key).and_then(Value::as_str) == Some(name))
    }

    /// `None`: Keycloak has no client of that name. Otherwise, whether
    /// `given` is it.
    pub(super) fn client(&self, name: &str, given: &Value) -> Option<bool> {
        let own = self.find(&["clients"], "clientId", name)?;
        Some(*own == plain(given))
    }

    pub(super) fn has_client(&self, name: &str) -> bool {
        self.find(&["clients"], "clientId", name).is_some()
    }

    /// As [`Self::client`], for a client scope.
    pub(super) fn scope(&self, name: &str, given: &Value) -> Option<bool> {
        let own = self.find(&["clientScopes"], "name", name)?;
        Some(*own == plain(given))
    }

    fn own_role(&self, client: Option<&str>, name: &str) -> Option<&Value> {
        match client {
            None => self.find(&["roles", "realm"], "name", name),
            Some(client) => self.find(&["roles", "client", client], "name", name),
        }
    }

    /// As [`Self::client`], for a role of the realm or of a client.
    pub(super) fn role(&self, client: Option<&str>, name: &str, given: &Value) -> Option<bool> {
        if client.is_none() && name.starts_with("default-roles-") {
            fn without_implicit_account_roles(value: &Value) -> Value {
                let mut value = value.clone();
                let composites = value.get_mut("composites").and_then(Value::as_object_mut);
                if let Some(composites) = composites {
                    let clients = composites.get_mut("client").and_then(Value::as_object_mut);
                    if let Some(clients) = clients {
                        clients.remove("account");
                        if clients.is_empty() {
                            composites.remove("client");
                        }
                    }
                }
                value
            }
            let own = self.items(&["roles", "realm"]).iter().find(|item| {
                item.get("description").and_then(Value::as_str) == Some("${role_default-roles}")
            })?;
            let own = without_implicit_account_roles(own);
            let mut normalized = without_implicit_account_roles(given);
            normalized["name"] = own["name"].clone();
            return Some(own == plain(&normalized));
        }
        let own = self.own_role(client, name)?;
        Some(*own == plain(given))
    }

    pub(super) fn has_role(&self, client: Option<&str>, name: &str) -> bool {
        if client.is_none() && name.starts_with("default-roles-") {
            return true;
        }
        self.own_role(client, name).is_some()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_default_role_from_another_realm_is_stock() {
        let stock = Stock::of("copy");
        let given = json!({
            "attributes": {},
            "clientRole": false,
            "composite": true,
            "composites": { "realm": ["offline_access", "uma_authorization"] },
            "description": "${role_default-roles}",
            "id": "2cd9d3d7-6edd-5004-ac12-8477d8ad7dae",
            "name": "default-roles-acme"
        });
        assert_eq!(stock.role(None, "default-roles-acme", &given), Some(true));
    }
}
