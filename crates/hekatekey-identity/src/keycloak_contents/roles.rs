//! Roles, their composites, scope mappings, and groups.

use super::*;
use crate::keycloak_representation::scope_mapping::{
    by_owner, RoleScope, ScopeMapping, ScopeOwner,
};
use crate::keycloak_representation::{group, role};

/// A role: the Keycloak `clientId` of its client, `None` for the realm's,
/// and its name.
pub(super) type RoleKey = (Option<String>, String);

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
        let by_client = match given.get("client") {
            None | Some(Value::Null) => None,
            Some(Value::Object(by_client)) => Some(by_client),
            Some(_) => return self.refused.invalid("roles", "client: an object"),
        };
        for (client, _) in by_client.into_iter().flatten() {
            let bodies = by_client.map(|clients| self.list(clients, client));
            let bodies = bodies.unwrap_or_default();
            if !self.stock.has_client(client) && !self.clients.contains(client) {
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

    fn has_role(&self, client: Option<&str>, name: &str) -> bool {
        let key = (client.map(str::to_string), name.to_string());
        self.roles.contains_key(&key) || self.known_roles.contains(&key)
    }

    /// Plan `role`; its place, refusing any built-in client.
    fn add_role(&mut self, role: PlannedRole) -> Option<usize> {
        if role
            .client
            .as_deref()
            .is_some_and(|c| c == REALM_MANAGEMENT || self.stock.has_client(c))
        {
            let subject = role_subject(role.client.as_deref(), &role.name);
            self.refused
                .unsupported(&subject, "a role of a built-in client");
            return None;
        }
        let at = self.contents.roles.len();
        self.roles
            .insert((role.client.clone(), role.name.clone()), at);
        self.contents.roles.push(role);
        Some(at)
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
            None if client.is_some_and(|client| {
                client == REALM_MANAGEMENT || self.stock.has_client(client)
            }) =>
            {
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
        if membership || self.has_role(client, &name) {
            self.refused
                .conflict(&subject, "a role with this name already exists");
            return None;
        }
        let at = self.add_role(PlannedRole {
            client: client.map(str::to_string),
            name,
            description: fields.description,
            attributes: fields.attributes.unwrap_or_else(|| json!({})),
            composites: None,
        })?;
        match body.get("composites") {
            None | Some(Value::Null) => None,
            Some(Value::Object(composites)) => Some((at, composites)),
            Some(_) => {
                self.refused.invalid(&subject, "composites: an object");
                None
            }
        }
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
        if client.is_none() && role::membership(name).is_some() {
            let message = format!("{shown} is a membership role: give it at role-mappings");
            self.refused.unsupported(subject, &message);
            return false;
        }
        if self.has_role(client, name) {
            return true;
        }
        if self.stock.has_role(client, name) {
            let collection = subject.split(' ').next().unwrap_or(subject);
            self.left_out(format!("{collection}: {shown}"));
            return false;
        }
        if client.is_some_and(|c| c == REALM_MANAGEMENT || self.stock.has_client(c)) {
            let message = format!("{shown}: a role of a built-in client");
            self.refused.unsupported(subject, &message);
            return false;
        }
        if client.is_some_and(|client| !self.clients.contains(client)) {
            let message = format!("{shown}: no such client in the representation");
            self.refused.invalid(subject, &message);
            return false;
        }
        if !create {
            let message = format!("{shown}: no such role in the representation");
            self.refused.invalid(subject, &message);
            return false;
        }
        self.add_role(PlannedRole {
            client: client.map(str::to_string),
            name: name.to_string(),
            description: None,
            attributes: json!({}),
            composites: None,
        })
        .is_some()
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
        let mut parents: BTreeMap<RoleKey, Vec<RoleKey>> = BTreeMap::new();
        for (role, children) in &waiting {
            for child in children.iter().filter(|child| waiting.contains_key(child)) {
                parents.entry(child.clone()).or_default().push(role.clone());
            }
        }
        let mut left: BTreeMap<RoleKey, usize> = waiting.keys().map(|k| (k.clone(), 0)).collect();
        for role in parents.values().flatten() {
            *left.entry(role.clone()).or_default() += 1;
        }
        let free = left.iter().filter(|(_, children)| **children == 0);
        let mut done: Vec<RoleKey> = free.map(|(role, _)| role.clone()).collect();
        while let Some(role) = done.pop() {
            waiting.remove(&role);
            for parent in parents.remove(&role).unwrap_or_default() {
                if let Some(children) = left.get_mut(&parent) {
                    *children -= 1;
                    if *children == 0 {
                        done.push(parent);
                    }
                }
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
            "description",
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
        let dropped = ["id"];
        self.fields(Of::Group, class, &subject, body, &known, &dropped);
        let attributes = match group::attributes(body) {
            Ok(attributes) => attributes.unwrap_or_else(|| json!({})),
            Err(refusal) => return self.refused.refusal(&subject, &refusal),
        };
        let description = match group::description(body) {
            Ok(description) => description.flatten(),
            Err(refusal) => return self.refused.refusal(&subject, &refusal),
        };
        if !self.groups.insert(path.clone()) {
            self.refused
                .conflict(&subject, "a group with this name already exists there");
            return;
        }
        let mapped = self.mapped(&subject, body, "realmRoles", "clientRoles", true);
        self.contents.groups.push(PlannedGroup {
            path: path.clone(),
            name,
            parent_path: parent.map(str::to_string),
            description,
            attributes: users::lists(&attributes),
            realm_roles: mapped.realm,
            client_roles: mapped.client,
        });
        for child in self.list(body, "subGroups") {
            self.group(child, Some(&path));
        }
    }

    /// The roles in the scope of the clients and client scopes.
    pub(super) fn scope_mappings(&mut self) {
        let of_realm = self.mappings(self.body.get("scopeMappings"), "scopeMappings");
        let mut of_clients = BTreeMap::new();
        match self.body.get("clientScopeMappings") {
            None | Some(Value::Null) => {}
            Some(Value::Object(clients)) => {
                for (client, given) in clients {
                    let mappings = self.mappings(Some(given), "clientScopeMappings");
                    of_clients.insert(client.clone(), mappings);
                }
            }
            Some(_) => self.refused.invalid("clientScopeMappings", "an object"),
        }
        for scope in by_owner(&of_realm, &of_clients) {
            let subject = match &scope.owner {
                ScopeOwner::Client(id) if self.stock.has_client(id) => {
                    self.left_out(format!("scopeMappings.{id}"));
                    continue;
                }
                ScopeOwner::Client(id) => {
                    let subject = format!("scopeMappings of client {id}");
                    if !self.contents.clients.iter().any(|c| c.client_id == *id) {
                        let message = "no such openid-connect client in the representation";
                        self.refused.invalid(&subject, message);
                        continue;
                    }
                    subject
                }
                ScopeOwner::ClientScope(name) => {
                    let subject = format!("scopeMappings of client scope {name}");
                    if !self.scopes.contains_key(name) {
                        let message = "no such client scope in the representation";
                        self.refused.invalid(&subject, message);
                        continue;
                    }
                    subject
                }
            };
            let Some(planned) = self.scope_mapping(&subject, scope) else {
                continue;
            };
            self.contents.scope_mappings.push(planned);
        }
    }

    fn mappings(&mut self, given: Option<&Value>, field: &str) -> Vec<ScopeMapping> {
        let given = given.filter(|given| !given.is_null());
        let read = given.map(|given| serde_json::from_value(given.clone()));
        match read.transpose() {
            Ok(mappings) => mappings.unwrap_or_default(),
            Err(_) => {
                self.refused.invalid(field, "a list of scope mappings");
                Vec::new()
            }
        }
    }

    /// `scope` with the roles that are there. One it names and the realm does
    /// not get would leave it open to more users, or let less through.
    fn scope_mapping(&mut self, subject: &str, scope: RoleScope) -> Option<PlannedScopeMapping> {
        let mut membership = Vec::new();
        let mut realm_roles = Vec::new();
        for name in scope.realm_roles {
            match role::membership(&name) {
                Some(role) => membership.push(role),
                // Keycloak's own are everyone's.
                None if self.stock.has_role(None, &name) => {
                    self.left_out(format!("scopeMappings: {}", role_subject(None, &name)));
                }
                None => realm_roles.push(name),
            }
        }
        let named =
            realm_roles
                .iter()
                .map(|name| (None, name))
                .chain((scope.client_roles.iter()).flat_map(|(client, names)| {
                    names.iter().map(move |name| (Some(client), name))
                }));
        let mut whole = true;
        for (client, name) in named {
            let admin = client.is_some_and(|client| client == REALM_MANAGEMENT)
                && AdminRole::ALL.iter().any(|role| role.name() == name);
            if !admin && !self.has_role(client.map(String::as_str), name) {
                let shown = role_subject(client.map(String::as_str), name);
                let message = format!("{shown}: no such role in the representation");
                self.refused.invalid(subject, &message);
                whole = false;
            }
        }
        whole.then_some(PlannedScopeMapping {
            scope: RoleScope {
                owner: scope.owner,
                realm_roles,
                client_roles: scope.client_roles,
            },
            membership,
        })
    }
}

fn role_subject(client: Option<&str>, name: &str) -> String {
    match client {
        None => format!("roles {name}"),
        Some(client) => format!("roles {client}/{name}"),
    }
}
