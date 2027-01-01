//! What `POST /partial-import` adds to a realm that is there already
//! (Keycloak's `PartialImportManager`): items of a representation, each new,
//! left as it is or in the place of the one of its name.

use uuid::Uuid;

use super::*;
use crate::keycloak_import::{uuid_of, Replaced};
use crate::keycloak_representation::role;
use crate::scim::precis::user_name_key;

/// What becomes of an item whose name is taken (`ifResourceExists`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IfExists {
    #[default]
    Fail,
    Skip,
    Overwrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Overwritten,
    Skipped,
    Added,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Overwritten => "OVERWRITTEN",
            Action::Skipped => "SKIPPED",
            Action::Added => "ADDED",
        }
    }
}

/// In the order Keycloak writes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResourceType {
    Client,
    RealmRole,
    ClientRole,
    IdentityProvider,
    IdentityProviderMapper,
    Group,
    User,
    Organization,
}

impl ResourceType {
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceType::Client => "CLIENT",
            ResourceType::RealmRole => "REALM_ROLE",
            ResourceType::ClientRole => "CLIENT_ROLE",
            ResourceType::IdentityProvider => "IDP",
            ResourceType::IdentityProviderMapper => "IDP_MAPPER",
            ResourceType::Group => "GROUP",
            ResourceType::User => "USER",
            ResourceType::Organization => "ORGANIZATION",
        }
    }
}

/// What became of one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub action: Action,
    pub resource: ResourceType,
    pub name: String,
    /// The `clientId` a client role is of.
    pub client: Option<String>,
    /// The id of what was there; one that is written has another.
    pub existing: Option<Uuid>,
}

/// A client the realm has.
#[derive(Clone, Debug)]
pub struct KnownClient {
    /// The id of its representation.
    pub id: Uuid,
    pub protocol: KnownProtocol,
    /// The id of its service account.
    pub service_account: Option<Uuid>,
}

#[derive(Clone, Debug)]
pub enum KnownProtocol {
    /// The Hekatekey `client_id`.
    OpenId(String),
    /// The id of the Service Provider.
    Saml(Uuid),
}

#[derive(Clone, Debug)]
pub struct KnownUser {
    pub id: Uuid,
    pub username: String,
    pub email: Option<String>,
}

#[derive(Clone, Debug)]
pub struct KnownOrganization {
    pub id: Uuid,
    pub name: String,
    pub alias: String,
}

/// What the realm has already, by name.
#[derive(Clone, Debug, Default)]
pub struct Known {
    pub scopes: BTreeSet<String>,
    /// By Keycloak `clientId`.
    pub clients: BTreeMap<String, KnownClient>,
    /// By the `clientId` of their client, `None` for the realm's.
    pub roles: BTreeMap<(Option<String>, String), Uuid>,
    /// By path.
    pub groups: BTreeMap<String, Uuid>,
    pub users: Vec<KnownUser>,
    /// By alias, in lower case.
    pub providers: BTreeMap<String, Uuid>,
    /// Keycloak organizations stored on the realm document.
    pub organizations: Vec<KnownOrganization>,
    /// Existing identity provider mappers: `(alias_lower, name) -> mapper id`.
    pub provider_mappers: BTreeMap<(String, String), String>,
}

/// What to write.
pub struct Partial {
    pub contents: Contents,
    pub replaced: Replaced,
    /// Existing realm organizations replaced by `ifResourceExists=OVERWRITE`.
    pub replaced_organizations: Vec<Uuid>,
    /// Ids of existing identity provider mappers replaced by `OVERWRITE`.
    pub replaced_mapper_ids: Vec<String>,
    /// In Keycloak's order.
    pub items: Vec<Item>,
}

/// What a PartialImportRepresentation has that is read.
const FIELDS: [&str; 8] = [
    "ifResourceExists",
    "clients",
    "roles",
    "identityProviders",
    "identityProviderMappers",
    "groups",
    "users",
    "organizations",
];

/// The clients every realm has of its own, as Keycloak passes over them.
fn is_built_in_client(stock: &Stock, client: &str) -> bool {
    client == REALM_MANAGEMENT || client.ends_with("-realm") || stock.has_client(client)
}

/// Read `body` against what the realm has. `operator`: the ids of the file
/// are kept. Below a platform operator, an account gets an id of its own,
/// except the one it takes the place of: a subject may be known elsewhere.
pub fn read_partial(
    body: &Map<String, Value>,
    rules: Rules<'_>,
    known: &Known,
    operator: bool,
) -> Result<Partial, Refused> {
    let mut body = counted_and_typed(body)?;
    let mut sorter = Sorter {
        if_exists: if_exists(&body)?,
        known,
        stock: Stock::of(rules.realm),
        email_as_username: rules.email_as_username,
        clients: BTreeSet::new(),
        replaced_clients: BTreeSet::new(),
        replaced_groups: Vec::new(),
        replaced_users: BTreeMap::new(),
        replaced_organizations: Vec::new(),
        replaced: Replaced::default(),
        replaced_mapper_ids: Vec::new(),
        items: Vec::new(),
        refused: Refused::default(),
        left_out: LeftOut::default(),
    };
    sorter.sort(&mut body);
    let Sorter {
        stock,
        replaced_clients,
        replaced_groups,
        replaced_users,
        replaced_organizations,
        replaced,
        replaced_mapper_ids,
        mut items,
        refused,
        left_out,
        ..
    } = sorter;
    items.sort_by_key(|item| (item.resource, item.action));

    let mut reader = Reader::new(&body, rules, refused);
    reader.contents.left_out = left_out;
    reader.scopes = known.scopes.iter().map(|name| (name.clone(), 0)).collect();
    let stay =
        |client: &String| !replaced_clients.contains(client) && !is_built_in_client(&stock, client);
    reader.clients = known.clients.keys().filter(|c| stay(c)).cloned().collect();
    reader.oidc_clients = known
        .clients
        .iter()
        .filter(|(c, k)| stay(c) && matches!(k.protocol, KnownProtocol::OpenId(_)))
        .map(|(c, _)| c.clone())
        .collect();
    let roles = known.roles.iter().filter(|((client, _), id)| {
        client.as_ref().is_none_or(stay) && !replaced.roles.contains(id)
    });
    reader.known_roles = roles.map(|(key, _)| key.clone()).collect();
    let gone = |path: &String| {
        replaced_groups
            .iter()
            .any(|top| path == top || path.starts_with(&format!("{top}/")))
    };
    let groups = known.groups.keys().filter(|path| !gone(path));
    reader.groups = groups.cloned().collect();
    reader.providers = known
        .providers
        .iter()
        .filter(|(_, id)| !replaced.providers.contains(id))
        .map(|(alias, _)| alias.clone())
        .collect();
    reader.known_users = known
        .users
        .iter()
        .filter(|u| !replaced.users.contains(&u.id))
        .cloned()
        .collect();
    for org in &known.organizations {
        if !replaced_organizations.contains(&org.id) {
            reader.known_org_names.insert(org.name.clone());
            reader.known_org_names.insert(org.alias.clone());
            reader.known_org_count += 1;
        }
    }
    reader.clients();
    reader.roles();
    reader.groups();
    reader.identity_providers();
    reader.identity_provider_mappers();
    reader.users();
    reader.organizations();
    reader.role_cycles();
    if !reader.refused.is_empty() {
        return Err(reader.refused);
    }
    let mut contents = reader.contents;
    if !operator {
        own_ids(&mut contents, known, &replaced_users, &replaced_clients);
    }
    Ok(Partial {
        contents,
        replaced,
        replaced_organizations,
        replaced_mapper_ids,
        items,
    })
}

fn if_exists(body: &Map<String, Value>) -> Result<IfExists, Refused> {
    match body.get("ifResourceExists") {
        None | Some(Value::Null) => Ok(IfExists::Fail),
        Some(value) => match value.as_str() {
            Some("FAIL") => Ok(IfExists::Fail),
            Some("SKIP") => Ok(IfExists::Skip),
            Some("OVERWRITE") => Ok(IfExists::Overwrite),
            _ => {
                let mut refused = Refused::default();
                refused.invalid("ifResourceExists", "FAIL, SKIP or OVERWRITE");
                Err(refused)
            }
        },
    }
}

/// Leave out the ids the file gives accounts, except the id of the specific
/// account or service account each entry replaces.
fn own_ids(
    contents: &mut Contents,
    known: &Known,
    replaced_users: &BTreeMap<String, Uuid>,
    replaced_clients: &BTreeSet<String>,
) {
    let users = contents.users.iter_mut().map(|new| {
        let expected =
            user_name_key(&new.user.username).and_then(|key| replaced_users.get(&key).copied());
        let own = expected.is_some() && uuid_of(new.user.keycloak_id.as_deref()) == expected;
        (&mut new.user.keycloak_id, own)
    });
    let service_accounts = contents.service_accounts.iter_mut().map(|account| {
        let expected = replaced_clients
            .contains(&account.client)
            .then(|| known.clients.get(&account.client)?.service_account)
            .flatten();
        let own = expected.is_some() && uuid_of(account.keycloak_id.as_deref()) == expected;
        (&mut account.keycloak_id, own)
    });
    for (id, own) in users.chain(service_accounts) {
        if !own && id.take().is_some() {
            contents
                .left_out
                .add("users.id (a new one is made)".to_string());
        }
    }
}

/// Tells the items to write from those that are not.
struct Sorter<'a> {
    if_exists: IfExists,
    known: &'a Known,
    stock: Stock,
    email_as_username: bool,
    /// The clients that are written.
    clients: BTreeSet<String>,
    replaced_clients: BTreeSet<String>,
    /// By path.
    replaced_groups: Vec<String>,
    /// Normalized username key to replaced user id.
    replaced_users: BTreeMap<String, Uuid>,
    replaced_organizations: Vec<Uuid>,
    replaced: Replaced,
    replaced_mapper_ids: Vec<String>,
    items: Vec<Item>,
    refused: Refused,
    left_out: LeftOut,
}

/// Keep the objects of the list `field` that `keep` says; what is not an
/// object is for the reader to refuse.
fn retain(
    body: &mut Map<String, Value>,
    field: &str,
    mut keep: impl FnMut(&Map<String, Value>) -> bool,
) {
    if let Some(items) = body.get_mut(field).and_then(Value::as_array_mut) {
        items.retain(|item| item.as_object().is_none_or(&mut keep));
    }
}

impl Sorter<'_> {
    fn sort(&mut self, body: &mut Map<String, Value>) {
        for (field, value) in body.iter() {
            // As Keycloak, which reads nothing else.
            if !FIELDS.contains(&field.as_str()) && not_supported::holds(value) {
                self.left_out.add(field.clone());
            }
        }
        retain(body, "clients", |client| self.client(client));
        if let Some(roles) = body.get_mut("roles").and_then(Value::as_object_mut) {
            retain(roles, "realm", |role| self.realm_role(role));
            if let Some(by_client) = roles.get_mut("client").and_then(Value::as_object_mut) {
                self.client_roles(by_client);
            }
        }
        retain(body, "identityProviders", |provider| {
            self.provider(provider)
        });
        retain(body, "identityProviderMappers", |mapper| {
            self.provider_mapper(mapper)
        });
        retain(body, "groups", |group| self.group(group));
        retain(body, "users", |user| self.user(user));
        retain(body, "organizations", |org| self.organization(org));
    }

    fn provider_mapper(&mut self, body: &Map<String, Value>) -> bool {
        let name = string(body, "name").map(str::trim).unwrap_or_default();
        let alias = string(body, "identityProviderAlias")
            .map(str::trim)
            .unwrap_or_default();
        if name.is_empty() || alias.is_empty() {
            return true;
        }
        let key = (alias.to_lowercase(), name.to_string());
        let existing_id = self.known.provider_mappers.get(&key).cloned();
        let existing = existing_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .or_else(|| existing_id.as_ref().map(|_| Uuid::nil()));
        let taken = format!("Identity provider mapper '{name}' already exists for '{alias}'");
        if !self.decide(
            ResourceType::IdentityProviderMapper,
            name,
            Some(alias),
            existing,
            taken,
        ) {
            return false;
        }
        if let Some(id) = existing_id {
            self.replaced_mapper_ids.push(id);
        }
        true
    }

    /// Whether the item called `name` is written, when `existing` has its
    /// name; `taken` says so.
    fn decide(
        &mut self,
        resource: ResourceType,
        name: &str,
        client: Option<&str>,
        existing: Option<Uuid>,
        taken: String,
    ) -> bool {
        let action = match (existing, self.if_exists) {
            (None, _) => Action::Added,
            (Some(_), IfExists::Skip) => Action::Skipped,
            (Some(_), IfExists::Overwrite) => Action::Overwritten,
            (Some(_), IfExists::Fail) => {
                self.refused.conflicts.push(taken);
                return false;
            }
        };
        self.items.push(Item {
            action,
            resource,
            name: name.to_string(),
            client: client.map(str::to_string),
            existing,
        });
        action != Action::Skipped
    }

    /// The clients every realm has of its own, as Keycloak passes over them.
    fn is_built_in(&self, client: &str) -> bool {
        is_built_in_client(&self.stock, client)
    }

    fn client(&mut self, body: &Map<String, Value>) -> bool {
        let id = string(body, "clientId").map(str::trim).unwrap_or_default();
        if id.is_empty() {
            return true;
        }
        if self.is_built_in(id) {
            self.left_out.add(format!("clients.{id}"));
            return false;
        }
        let known = self.known.clients.get(id);
        let taken = format!("Client id '{id}' already exists");
        let existing = known.map(|client| client.id);
        if !self.decide(ResourceType::Client, id, None, existing, taken) {
            return false;
        }
        self.clients.insert(id.to_string());
        let known = known.filter(|_| self.replaced_clients.insert(id.to_string()));
        match known.map(|client| &client.protocol) {
            Some(KnownProtocol::OpenId(client)) => self.replaced.clients.push(client.clone()),
            Some(KnownProtocol::Saml(client)) => self.replaced.saml_clients.push(*client),
            None => {}
        }
        true
    }

    fn realm_role(&mut self, body: &Map<String, Value>) -> bool {
        let name = string(body, "name").map(str::trim).unwrap_or_default();
        // The reader leaves out or refuses Keycloak's own.
        if name.is_empty() || self.stock.has_role(None, name) {
            return true;
        }
        let existing = self.known.roles.get(&(None, name.to_string())).copied();
        let taken = format!("Realm role '{name}' already exists.");
        if !self.decide(ResourceType::RealmRole, name, None, existing, taken) {
            return false;
        }
        if role::membership(name).is_some() {
            let message = "a membership role cannot be replaced";
            self.refused.unsupported(&format!("roles {name}"), message);
            return false;
        }
        self.replaced.roles.extend(existing);
        true
    }

    fn client_roles(&mut self, by_client: &mut Map<String, Value>) {
        by_client.retain(|client, _| {
            let built_in = self.is_built_in(client);
            if built_in {
                self.left_out.add(format!("roles.{client}"));
            }
            !built_in
        });
        let clients: Vec<String> = by_client.keys().cloned().collect();
        for client in clients {
            if !self.clients.contains(&client) && !self.known.clients.contains_key(&client) {
                by_client.remove(&client);
                let message = "cannot import client roles for a client that does not exist";
                self.refused.invalid(&format!("roles of {client}"), message);
                continue;
            }
            retain(by_client, &client, |body| self.client_role(&client, body));
        }
    }

    fn client_role(&mut self, client: &str, body: &Map<String, Value>) -> bool {
        let role = string(body, "name").map(str::trim).unwrap_or_default();
        if role.is_empty() {
            return true;
        }
        let key = (Some(client.to_string()), role.to_string());
        let existing = self.known.roles.get(&key).copied();
        let taken = format!("Client role '{role}' for client '{client}' already exists.");
        let name = format!("{client}-->{role}");
        let resource = ResourceType::ClientRole;
        if !self.decide(resource, &name, Some(client), existing, taken) {
            return false;
        }
        // The roles of a client that is replaced go with it.
        if !self.replaced_clients.contains(client) {
            self.replaced.roles.extend(existing);
        }
        true
    }

    fn provider(&mut self, body: &Map<String, Value>) -> bool {
        let alias = string(body, "alias")
            .map(|alias| alias.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if alias.is_empty() {
            return true;
        }
        let existing = self.known.providers.get(&alias).copied();
        let taken = format!("Identity Provider '{alias}' already exists.");
        let resource = ResourceType::IdentityProvider;
        let write = self.decide(resource, &alias, None, existing, taken);
        if write {
            self.replaced.providers.extend(existing);
        }
        write
    }

    /// A group at the top, always at `/{name}`.
    fn group(&mut self, body: &Map<String, Value>) -> bool {
        let name = string(body, "name").map(str::trim).unwrap_or_default();
        if name.is_empty() {
            return true;
        }
        let path = format!("/{name}");
        if let Some(given) = string(body, "path").filter(|path| !path.is_empty()) {
            if given != path {
                let message = format!("path must match {path}");
                self.refused.invalid(&format!("groups {path}"), &message);
                return false;
            }
        }
        let existing = self.known.groups.get(&path).copied();
        let taken = format!("Group '{path}' already exists");
        if !self.decide(ResourceType::Group, name, None, existing, taken) {
            return false;
        }
        if let Some(group) = existing {
            self.replaced.groups.push(group);
            self.replaced_groups.push(path);
        }
        true
    }

    fn user(&mut self, body: &Map<String, Value>) -> bool {
        let given = |field: &str| {
            let text = string(body, field).map(|text| text.trim().to_lowercase());
            text.filter(|text| !text.is_empty())
        };
        let email = given("email");
        let service_account = string(body, "serviceAccountClientId");
        let username = match given("username") {
            Some(name) if service_account.is_some() || !self.email_as_username => Some(name),
            _ => email.clone(),
        };
        let Some(username) = username else {
            return true;
        };
        let taken = format!("User with user name {username} already exists.");
        // Usernames are unique among users and service accounts.
        let mut accounts = self.known.clients.iter();
        let account = accounts.find_map(|(client, known)| {
            let id = known.service_account?;
            (service_account_username(client) == username).then_some((client, id))
        });
        if service_account.is_some() || account.is_some() {
            let existing = account.map(|(_, id)| id);
            if !self.decide(ResourceType::User, &username, None, existing, taken) {
                return false;
            }
            let written = service_account.is_some_and(|client| self.clients.contains(client));
            if existing.is_some() && !written {
                let message = "a service account is replaced with its client";
                self.refused
                    .unsupported(&format!("users {username}"), message);
                return false;
            }
            return true;
        }
        let key = user_name_key(&username);
        let named = |user: &&KnownUser| user_name_key(&user.username) == key;
        let reached = |user: &&KnownUser| {
            let own = user.email.as_ref().map(|email| email.to_lowercase());
            email.is_some() && own == email
        };
        let mut users = self.known.users.iter();
        let known = users.clone().find(named).or_else(|| users.find(reached));
        let existing = known.map(|user| user.id);
        if !self.decide(ResourceType::User, &username, None, existing, taken) {
            return false;
        }
        if let Some(id) = existing {
            if !self.replaced.users.contains(&id) {
                self.replaced.users.push(id);
            }
            if let Some(key) = key {
                self.replaced_users.insert(key, id);
            }
        }
        true
    }

    fn organization(&mut self, body: &Map<String, Value>) -> bool {
        let name = string(body, "name").map(str::trim).unwrap_or_default();
        if name.is_empty() {
            return true;
        }
        let alias = string(body, "alias")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        let existing = self
            .known
            .organizations
            .iter()
            .find(|org| {
                org.name == name || org.alias == alias || org.name == alias || org.alias == name
            })
            .map(|org| org.id);
        let taken = format!("Organization '{name}' already exists.");
        if !self.decide(ResourceType::Organization, name, None, existing, taken) {
            return false;
        }
        if let Some(id) = existing {
            if !self.replaced_organizations.contains(&id) {
                self.replaced_organizations.push(id);
            }
        }
        true
    }
}
