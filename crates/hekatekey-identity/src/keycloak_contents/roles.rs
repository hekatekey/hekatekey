//! Roles, their composites, and groups.

use super::*;
use crate::keycloak_representation::{group, role};

/// A role: the Keycloak `clientId` of its client, `None` for the realm's,
/// and its name.
type RoleKey = (Option<String>, String);

/// The roles something is mapped to.
#[derive(Default)]
pub(super) struct Mapped {
    pub realm: Vec<String>,
    pub client: BTreeMap<String, Vec<String>>,
}

impl Reader<'_> {
    pub(super) fn roles(&mut self) {
        let Some(given) = self.body.get("roles").filter(|given| !given.is_null()) else {
            return;
        };
        let Some(given) = given.as_object() else {
            return self.refused.invalid("roles", "an object");
        };
        let class = "RolesRepresentation";
        self.fields(Of::Roles, class, "roles", given, &["realm", "client"], &[]);
        let mut all: Vec<(Option<&str>, &Map<String, Value>)> = Vec::new();
        for body in self.list(given, "realm") {
            all.push((None, body));
        }
        let by_client = given.get("client").and_then(Value::as_object);
        for (client, _) in by_client.into_iter().flatten() {
            let bodies = by_client.map(|clients| self.list(clients, client));
            let bodies = bodies.unwrap_or_default();
            if !self.stock.has_client(client) && !self.has_client(client) {
                let message = "roles of a client that is not in the representation";
                self.refused.invalid(&format!("roles of {client}"), message);
                continue;
            }
            all.extend(bodies.into_iter().map(|body| (Some(client.as_str()), body)));
        }
        let mut composites = Vec::new();
        for (client, body) in all {
            composites.extend(self.role(client, body));
        }
        // Every role has its place by now.
        for (at, given) in composites {
            let role = &self.contents.roles[at];
            let subject = role_subject(role.client.as_deref(), &role.name);
            let mapped = self.mapped(&subject, given, "realm", "client", false);
            self.contents.roles[at].composites =
                Some(json!({ "realm": mapped.realm, "client": mapped.client }));
        }
    }

    fn has_client(&self, id: &str) -> bool {
        let contents = &self.contents;
        contents.clients.iter().any(|client| client.client_id == id)
            || contents
                .saml_clients
                .iter()
                .any(|client| client.keycloak_client_id == id)
    }

    fn role_index(&self, client: Option<&str>, name: &str) -> Option<usize> {
        let mut roles = self.contents.roles.iter();
        roles.position(|role| role.client.as_deref() == client && role.name == name)
    }

    /// Plan one role; its place and the composites it is still to be given.
    fn role<'v>(
        &mut self,
        client: Option<&str>,
        body: &'v Map<String, Value>,
    ) -> Option<(usize, &'v Map<String, Value>)> {
        let fields = match role::fields(body) {
            Ok(fields) => fields,
            Err(refusal) => {
                self.refused.refusal("roles", &refusal);
                return None;
            }
        };
        let Some(name) = fields.name.filter(|name| !name.is_empty()) else {
            self.refused.invalid("roles", "Role name is missing");
            return None;
        };
        let subject = role_subject(client, &name);
        match self.stock.role(client, &name, &Value::Object(body.clone())) {
            Some(true) => {
                self.left_out(match client {
                    None => format!("roles.{name}"),
                    Some(client) => format!("roles.{client}"),
                });
                return None;
            }
            Some(false) => {
                self.refused
                    .unsupported(&subject, "a built-in role, changed");
                return None;
            }
            None if client.is_some_and(|client| self.stock.has_client(client)) => {
                self.refused
                    .unsupported(&subject, "a role of a built-in client");
                return None;
            }
            None => {}
        }
        let known = [
            "name",
            "description",
            "attributes",
            "composite",
            "composites",
            "clientRole",
            "containerId",
        ];
        let class = "RoleRepresentation";
        self.fields(Of::Role, class, &subject, body, &known, &["id"]);
        let membership = client.is_none() && role::membership(&name).is_some();
        if membership || self.role_index(client, &name).is_some() {
            self.refused
                .conflict(&subject, "a role with this name already exists");
            return None;
        }
        self.contents.roles.push(PlannedRole {
            client: client.map(str::to_string),
            name,
            description: fields.description,
            attributes: fields.attributes.unwrap_or_else(|| json!({})),
            composites: None,
        });
        let composites = body.get("composites").and_then(Value::as_object)?;
        Some((self.contents.roles.len() - 1, composites))
    }

    /// The roles `body` names in its `realm` and `client` members. As in
    /// Keycloak, what a user or a group is mapped to is made when it is not
    /// there (`create`); a composite is not.
    pub(super) fn mapped(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
        realm: &str,
        client: &str,
        create: bool,
    ) -> Mapped {
        let mut mapped = Mapped::default();
        for name in self.names(subject, body, realm) {
            if self.is_mapped(subject, None, &name, create) {
                mapped.realm.push(name);
            }
        }
        let by_client = match body.get(client) {
            None | Some(Value::Null) => return mapped,
            Some(Value::Object(by_client)) => by_client,
            Some(_) => {
                let message = format!("{client} is an object of clients to role names");
                self.refused.invalid(subject, &message);
                return mapped;
            }
        };
        for id in by_client.keys() {
            for name in self.names(subject, by_client, id) {
                if self.is_mapped(subject, Some(id), &name, create) {
                    mapped.client.entry(id.clone()).or_default().push(name);
                }
            }
        }
        mapped
    }

    fn is_mapped(&mut self, subject: &str, client: Option<&str>, name: &str, create: bool) -> bool {
        let shown = role_subject(client, name);
        if name.is_empty() {
            self.refused.invalid(subject, "Role name is missing");
            return false;
        }
        if client == Some(REALM_MANAGEMENT) && AdminRole::ALL.iter().any(|r| r.name() == name) {
            return true;
        }
        if self.role_index(client, name).is_some() {
            return true;
        }
        if self.stock.has_role(client, name) {
            let collection = subject.split(' ').next().unwrap_or(subject);
            self.left_out(format!("{collection}: {shown}"));
            return false;
        }
        if client.is_none() && role::membership(name).is_some() {
            let message = format!("{shown} is a membership role: give it at role-mappings");
            self.refused.unsupported(subject, &message);
            return false;
        }
        if client.is_some_and(|client| !self.has_client(client)) {
            let message = format!("{shown}: no such client in the representation");
            self.refused.invalid(subject, &message);
            return false;
        }
        if !create {
            let message = format!("{shown}: no such role in the representation");
            self.refused.invalid(subject, &message);
            return false;
        }
        self.contents.roles.push(PlannedRole {
            client: client.map(str::to_string),
            name: name.to_string(),
            description: None,
            attributes: json!({}),
            composites: None,
        });
        true
    }

    /// Refuse a role that contains itself, at any depth.
    pub(super) fn role_cycles(&mut self) {
        let key = |role: &PlannedRole| -> RoleKey { (role.client.clone(), role.name.clone()) };
        let names = |value: Option<&Value>| -> Vec<String> {
            let names = value.and_then(Value::as_array).into_iter().flatten();
            names
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        };
        let mut waiting: BTreeMap<RoleKey, BTreeSet<RoleKey>> = BTreeMap::new();
        for role in &self.contents.roles {
            let mut children = BTreeSet::new();
            if let Some(composites) = &role.composites {
                let realm = names(composites.get("realm")).into_iter();
                children.extend(realm.map(|name| (None, name)));
                let clients = composites.get("client").and_then(Value::as_object);
                for (client, given) in clients.into_iter().flatten() {
                    let given = names(Some(given)).into_iter();
                    children.extend(given.map(|name| (Some(client.clone()), name)));
                }
            }
            waiting.insert(key(role), children);
        }
        // Take away the roles whose children are all gone: a cycle stays.
        loop {
            let done: Vec<RoleKey> = waiting
                .iter()
                .filter(|(_, children)| !children.iter().any(|child| waiting.contains_key(child)))
                .map(|(role, _)| role.clone())
                .collect();
            if done.is_empty() {
                break;
            }
            for role in done {
                waiting.remove(&role);
            }
        }
        for (client, name) in waiting.keys() {
            let subject = role_subject(client.as_deref(), name);
            let message = "composite roles cannot form a cycle";
            self.refused.invalid(&subject, message);
        }
    }

    pub(super) fn groups(&mut self) {
        for body in self.list(self.body, "groups") {
            self.group(body, None);
        }
    }

    fn group(&mut self, body: &Map<String, Value>, parent: Option<&str>) {
        let name = match group::name(body) {
            Ok(name) => name,
            Err(refusal) => return self.refused.refusal("groups", &refusal),
        };
        let path = format!("{}/{name}", parent.unwrap_or_default());
        let subject = format!("groups {path}");
        let known = [
            "name",
            "path",
            "parentId",
            "subGroupCount",
            "subGroups",
            "attributes",
            "realmRoles",
            "clientRoles",
            "access",
        ];
        let class = "GroupRepresentation";
        let dropped = ["id", "description"];
        self.fields(Of::Group, class, &subject, body, &known, &dropped);
        let attributes = match group::attributes(body) {
            Ok(attributes) => attributes.unwrap_or_else(|| json!({})),
            Err(refusal) => return self.refused.refusal(&subject, &refusal),
        };
        if self.contents.groups.iter().any(|group| group.path == path) {
            self.refused
                .conflict(&subject, "a group with this name already exists there");
            return;
        }
        let mapped = self.mapped(&subject, body, "realmRoles", "clientRoles", true);
        self.contents.groups.push(PlannedGroup {
            path: path.clone(),
            name,
            parent_path: parent.map(str::to_string),
            attributes: users::lists(&attributes),
            realm_roles: mapped.realm,
            client_roles: mapped.client,
        });
        for child in self.list(body, "subGroups") {
            self.group(child, Some(&path));
        }
    }
}

fn role_subject(client: Option<&str>, name: &str) -> String {
    match client {
        None => format!("roles {name}"),
        Some(client) => format!("roles {client}/{name}"),
    }
}
