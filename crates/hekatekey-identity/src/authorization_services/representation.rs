//! Keycloak's JSON for the settings of a resource server, both ways.
//!
//! [`Draft`] turns representations into [`Change`]s. What a representation
//! says and this server would not do is refused, never dropped: a permission
//! short of one of its policies would grant what the original denies. A
//! deleted thing a policy names is written by its id, and naming it by that
//! id in the same policy keeps the place: it goes on denying until somebody
//! leaves it out.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::evaluate::{claim_path, parse_date, GroupNode, TIME_PARTS};
use super::pattern::whole_match;
use super::uri::invalid_template;
use super::{
    Change, Enforcement, Logic, Owner, Policy, PolicyKind, Reference, Resource, ResourceQuery,
    ResourceServer, Scope, Settings, Strategy, Target, MAX_DEPTH, MAX_PER_RESOURCE, MAX_SCOPES,
    MAX_SETTING, MAX_TEXT,
};

/// A role by the names it is written with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedRole {
    pub target: Target,
    /// Its id in representations.
    pub id: Uuid,
    /// Keycloak `clientId` of the client it belongs to.
    pub client: Option<String>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedClient {
    /// The Hekatekey id.
    pub client_id: String,
    /// Its id in representations.
    pub id: Uuid,
    /// The Keycloak `clientId`.
    pub name: String,
}

/// What the ids and names in representations stand for in the realm.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    pub roles: Vec<NamedRole>,
    pub clients: Vec<NamedClient>,
    pub groups: Vec<GroupNode>,
    pub client_scopes: Vec<(Uuid, String)>,
    /// Id and username, of the users at hand only: see [`mentioned_users`].
    pub users: Vec<(Uuid, String)>,
}

impl Directory {
    /// A role by id, by name, or as `clientId/name`.
    pub fn role(&self, text: &str) -> Option<&NamedRole> {
        if let Some((client, name)) = text.split_once('/') {
            return self
                .roles
                .iter()
                .find(|role| role.client.as_deref() == Some(client) && role.name == name);
        }
        let by_id = Uuid::parse_str(text)
            .ok()
            .and_then(|id| self.roles.iter().find(|role| role.id == id));
        by_id.or_else(|| {
            self.roles
                .iter()
                .find(|role| role.client.is_none() && role.name == text)
        })
    }

    /// A client by `clientId` or id.
    pub fn client(&self, text: &str) -> Option<&NamedClient> {
        let by_name = self.clients.iter().find(|client| client.name == text);
        by_name.or_else(|| {
            let id = Uuid::parse_str(text).ok()?;
            self.clients.iter().find(|client| client.id == id)
        })
    }

    /// The `clientId` of the client with this Hekatekey id.
    pub fn name_of(&self, client_id: &str) -> Option<&str> {
        let client = self.clients.iter().find(|c| c.client_id == client_id);
        client.map(|client| client.name.as_str())
    }

    /// A user by id or username.
    pub fn user(&self, text: &str) -> Option<Uuid> {
        let id = Uuid::parse_str(text).ok();
        let by_id = self.users.iter().find(|(user, _)| Some(*user) == id);
        by_id
            .or_else(|| {
                (self.users.iter()).find(|(_, name)| name.to_lowercase() == text.to_lowercase())
            })
            .map(|(user, _)| *user)
    }

    /// The users that `texts` name, each by id or username.
    pub fn users_named(&self, texts: &[String]) -> BTreeSet<Uuid> {
        let known = Lookup::new(self);
        texts.iter().filter_map(|text| known.user(text)).collect()
    }

    /// The roles a token names in `realm_access` and `resource_access`.
    pub fn roles_in(&self, claims: &Map<String, Value>) -> HashSet<Target> {
        fn names(access: &Value) -> HashSet<&str> {
            let roles = access.get("roles").and_then(Value::as_array);
            (roles.into_iter().flatten())
                .filter_map(Value::as_str)
                .collect()
        }
        let realm = claims.get("realm_access").map(names).unwrap_or_default();
        let clients = claims.get("resource_access").and_then(Value::as_object);
        let clients: HashMap<&str, HashSet<&str>> = (clients.into_iter().flatten())
            .map(|(client, access)| (client.as_str(), names(access)))
            .collect();
        self.roles
            .iter()
            .filter(|role| match &role.client {
                None => realm.contains(role.name.as_str()),
                Some(client) => (clients.get(client.as_str()))
                    .is_some_and(|names| names.contains(role.name.as_str())),
            })
            .map(|role| role.target.clone())
            .collect()
    }
}

/// Why a representation is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// A name is taken, or what is to be deleted is in use: 409. Otherwise 400.
    pub conflict: bool,
    /// Keycloak's `error`, where it answers with one and a description.
    pub error: Option<String>,
    pub message: String,
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal {
        conflict: false,
        error: None,
        message: message.into(),
    })
}

type Body = Map<String, Value>;

/// How many names a refusal has at most.
const MAX_SHOWN: usize = 10;

/// The JSON names of the parts of a representation this server knows. An
/// unknown one is refused, as Keycloak's own reader does.
fn only(body: &Body, what: &str, known: &[&str]) -> Result<(), Refusal> {
    match body.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => invalid(format!("Unrecognized field \"{key}\" of a {what}")),
        None => Ok(()),
    }
}

fn text(body: &Body, name: &str) -> Result<Option<String>, Refusal> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => invalid(format!("{name} must be a string")),
    }
}

/// [`text`], where an empty string is what a form sends for nothing.
fn filled(body: &Body, name: &str) -> Result<Option<String>, Refusal> {
    Ok(text(body, name)?.filter(|text| !text.trim().is_empty()))
}

fn flag(body: &Body, name: &str) -> Result<Option<bool>, Refusal> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => invalid(format!("{name} must be a boolean")),
    }
}

fn id(body: &Body, name: &str) -> Result<Option<Uuid>, Refusal> {
    match filled(body, name)? {
        None => Ok(None),
        Some(text) => match Uuid::parse_str(&text) {
            Ok(id) => Ok(Some(id)),
            Err(_) => invalid(format!("{name} [{text}] is not a UUID")),
        },
    }
}

fn name_of(body: &Body, what: &str) -> Result<String, Refusal> {
    match filled(body, "name")? {
        Some(name) => Ok(name),
        None => invalid(format!("A {what} must have a name")),
    }
}

fn list<'v>(body: &'v Body, name: &str) -> Result<Option<&'v Vec<Value>>, Refusal> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => Ok(Some(values)),
        Some(_) => invalid(format!("{name} must be a list")),
    }
}

fn strings(values: &[Value], name: &str) -> Result<Vec<String>, Refusal> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for value in values {
        let Some(text) = value.as_str() else {
            return invalid(format!("{name} must be a list of strings"));
        };
        if !text.is_empty() && seen.insert(text) {
            out.push(text.to_string());
        }
    }
    Ok(out)
}

/// Texts that fit the columns of Keycloak's database.
fn short<'t>(texts: impl IntoIterator<Item = &'t String>) -> Result<(), Refusal> {
    for text in texts {
        if text.chars().count() > MAX_TEXT {
            let start: String = text.chars().take(20).collect();
            return invalid(format!("[{start}...] is longer than {MAX_TEXT} characters"));
        }
    }
    Ok(())
}

fn object<'v>(value: &'v Value, what: &str) -> Result<&'v Body, Refusal> {
    match value {
        Value::Object(body) => Ok(body),
        _ => invalid(format!("A {what} must be an object")),
    }
}

impl Enforcement {
    pub fn as_str(self) -> &'static str {
        match self {
            Enforcement::Enforcing => "ENFORCING",
            Enforcement::Permissive => "PERMISSIVE",
            Enforcement::Disabled => "DISABLED",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Enforcing, Self::Permissive, Self::Disabled]
            .into_iter()
            .find(|mode| mode.as_str() == name)
    }
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Strategy::Affirmative => "AFFIRMATIVE",
            Strategy::Unanimous => "UNANIMOUS",
            Strategy::Consensus => "CONSENSUS",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Affirmative, Self::Unanimous, Self::Consensus]
            .into_iter()
            .find(|strategy| strategy.as_str() == name)
    }
}

impl Logic {
    pub fn as_str(self) -> &'static str {
        match self {
            Logic::Positive => "POSITIVE",
            Logic::Negative => "NEGATIVE",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Positive, Self::Negative]
            .into_iter()
            .find(|logic| logic.as_str() == name)
    }
}

fn one_of<T>(
    body: &Body,
    name: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, Refusal> {
    match text(body, name)? {
        None => Ok(None),
        Some(text) => match parse(&text) {
            Some(value) => Ok(Some(value)),
            None => invalid(format!("[{text}] is not a value of {name}")),
        },
    }
}

const RESOURCE_FIELDS: [&str; 14] = [
    "_id",
    "id",
    "name",
    "displayName",
    "type",
    "uri",
    "uris",
    "icon_uri",
    "iconUri",
    "owner",
    "ownerManagedAccess",
    "attributes",
    "scopes",
    "resource_scopes",
];

/// The names and ids of resources a representation mentions.
fn mentioned_resources(body: &Value) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut add = |value: Option<&Value>| match value {
        Some(Value::Array(values)) => {
            found.extend(values.iter().filter_map(Value::as_str).map(str::to_string));
        }
        Some(Value::String(text)) => {
            let listed: Vec<String> = serde_json::from_str(text).unwrap_or_default();
            found.extend(listed);
        }
        _ => {}
    };
    let policies = body.get("policies").and_then(Value::as_array);
    for policy in std::iter::once(body).chain(policies.into_iter().flatten()) {
        add(policy.get("resources"));
        add(policy.pointer("/config/resources"));
    }
    let resources = body.get("resources").and_then(Value::as_array);
    for resource in std::iter::once(body).chain(resources.into_iter().flatten()) {
        for name in ["_id", "id", "name"] {
            if let Some(text) = resource.get(name).and_then(Value::as_str) {
                found.insert(text.to_string());
            }
        }
    }
    found.into_iter().collect()
}

/// What finds the resources `body` mentions, `users` being those it names:
/// a resource of a user, by name, is only found with its owner.
pub fn mentioned_query(body: &Value, users: &BTreeSet<Uuid>) -> Option<ResourceQuery> {
    let mentioned = mentioned_resources(body);
    (!mentioned.is_empty()).then(|| ResourceQuery {
        mentioned: Some(mentioned),
        mentioned_owners: users.iter().copied().collect(),
        brief: true,
        ..ResourceQuery::default()
    })
}

/// What finds the resource server's own resources that share a type with
/// one of `resources` that is somebody else's, or with one that `imported`
/// brings in.
pub fn typed_query(
    resources: &[Resource],
    imported: Option<(&Value, &Directory, &str)>,
) -> Option<ResourceQuery> {
    let mut kinds: BTreeSet<String> = (resources.iter())
        .filter(|resource| resource.owner != Owner::Server)
        .filter_map(|resource| resource.kind.clone())
        .collect();
    if let Some((body, directory, client_id)) = imported {
        if let Some(items) = body.get("resources").and_then(Value::as_array) {
            let known = Lookup::new(directory);
            let existing: HashSet<Uuid> = (resources.iter())
                .filter(|resource| resource.owner != Owner::Server)
                .map(|resource| resource.id)
                .collect();
            fn trimmed<'a>(map: &'a Body, name: &str) -> Option<&'a str> {
                map.get(name)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }
            for item in items.iter().filter_map(Value::as_object) {
                let Some(kind) = trimmed(item, "type") else {
                    continue;
                };
                let owner_text = match item.get("owner") {
                    Some(Value::String(text)) => Some(text.trim()).filter(|s| !s.is_empty()),
                    Some(Value::Object(owner)) => {
                        trimmed(owner, "id").or_else(|| trimmed(owner, "name"))
                    }
                    _ => None,
                };
                let of_user = match owner_text {
                    Some(text) => {
                        !known.client(text).is_some_and(|c| c.client_id == client_id)
                            && known.user(text).is_some()
                    }
                    None => ["_id", "id"]
                        .into_iter()
                        .filter_map(|field| trimmed(item, field))
                        .filter_map(|id| Uuid::parse_str(id).ok())
                        .any(|id| existing.contains(&id)),
                };
                if of_user {
                    kinds.insert(kind.to_string());
                }
            }
        }
    }
    (!kinds.is_empty()).then(|| ResourceQuery {
        kinds: Some(kinds.into_iter().collect()),
        owner: Some(Owner::Server),
        brief: true,
        ..ResourceQuery::default()
    })
}

/// The ids and usernames of users a representation mentions.
pub fn mentioned_users(body: &Value) -> Vec<String> {
    let mut found = BTreeSet::new();
    let list_of = |body: &Value, name: &str| body.get(name).and_then(Value::as_array).cloned();
    let policies = list_of(body, "policies").unwrap_or_default();
    for policy in std::iter::once(body).chain(&policies) {
        let listed = policy
            .pointer("/config/users")
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str(text).ok());
        for users in [list_of(policy, "users"), listed].into_iter().flatten() {
            found.extend(users.iter().filter_map(Value::as_str).map(str::to_string));
        }
    }
    let resources = list_of(body, "resources").unwrap_or_default();
    for resource in std::iter::once(body).chain(&resources) {
        let owner = resource.get("owner");
        for text in [
            owner,
            owner.and_then(|owner| owner.get("id")),
            owner.and_then(|owner| owner.get("name")),
        ] {
            found.extend(text.and_then(Value::as_str).map(str::to_string));
        }
    }
    found.into_iter().collect()
}

/// How a policy is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `PolicyRepresentation`: the settings in `config`, as strings.
    Generic,
    /// The representation of the type, its settings beside the rest.
    Typed(PolicyKind),
}

/// [`Directory`], for many questions.
#[derive(Debug)]
struct Lookup<'a> {
    roles: HashMap<Uuid, &'a NamedRole>,
    /// By the client it is of and name.
    named_roles: HashMap<(Option<&'a str>, &'a str), &'a NamedRole>,
    clients: HashMap<Uuid, &'a NamedClient>,
    named_clients: HashMap<&'a str, &'a NamedClient>,
    groups: HashMap<Uuid, &'a GroupNode>,
    paths: HashMap<&'a str, Vec<&'a GroupNode>>,
    client_scopes: HashMap<Uuid, Uuid>,
    named_client_scopes: HashMap<&'a str, Uuid>,
    users: HashSet<Uuid>,
    named_users: HashMap<String, Uuid>,
}

impl<'a> Lookup<'a> {
    fn new(directory: &'a Directory) -> Self {
        let mut paths: HashMap<&str, Vec<&GroupNode>> = HashMap::new();
        for group in &directory.groups {
            paths.entry(&group.path).or_default().push(group);
        }
        let roles = directory.roles.iter();
        let clients = directory.clients.iter();
        let scopes = directory.client_scopes.iter();
        let users = directory.users.iter();
        Self {
            roles: roles.clone().map(|role| (role.id, role)).collect(),
            named_roles: roles
                .map(|role| ((role.client.as_deref(), role.name.as_str()), role))
                .collect(),
            clients: clients.clone().map(|c| (c.id, c)).collect(),
            named_clients: clients.map(|c| (c.name.as_str(), c)).collect(),
            groups: directory.groups.iter().map(|g| (g.id, g)).collect(),
            paths,
            client_scopes: scopes.clone().map(|(id, _)| (*id, *id)).collect(),
            named_client_scopes: scopes.map(|(id, name)| (name.as_str(), *id)).collect(),
            users: users.clone().map(|(id, _)| *id).collect(),
            named_users: users.map(|(id, name)| (name.to_lowercase(), *id)).collect(),
        }
    }

    fn role(&self, text: &str) -> Option<&'a NamedRole> {
        let by_id = Uuid::parse_str(text).ok();
        let of_client = text
            .split_once('/')
            .map(|(client, name)| (Some(client), name));
        (by_id.and_then(|id| self.roles.get(&id)))
            .or_else(|| self.named_roles.get(&of_client?))
            .or_else(|| self.named_roles.get(&(None, text)))
            .copied()
    }

    fn client(&self, text: &str) -> Option<&'a NamedClient> {
        let by_name = self.named_clients.get(text);
        by_name
            .or_else(|| self.clients.get(&Uuid::parse_str(text).ok()?))
            .copied()
    }

    fn client_scope(&self, text: &str) -> Option<Uuid> {
        let by_id = Uuid::parse_str(text).ok();
        (by_id.and_then(|id| self.client_scopes.get(&id)))
            .or_else(|| self.named_client_scopes.get(text))
            .copied()
    }

    fn user(&self, text: &str) -> Option<Uuid> {
        let by_id = Uuid::parse_str(text).ok();
        (by_id.filter(|id| self.users.contains(id)))
            .or_else(|| self.named_users.get(&text.to_lowercase()).copied())
    }
}

/// Where the items of a list are, by id and by whose they are and name.
#[derive(Debug, Default)]
struct Places {
    ids: HashMap<Uuid, usize>,
    names: HashMap<(Owner, String), usize>,
}

impl Places {
    fn new<'i>(items: impl Iterator<Item = (Uuid, Owner, &'i str)>) -> Self {
        let mut places = Self::default();
        for (at, (id, owner, name)) in items.enumerate() {
            places.ids.insert(id, at);
            places.names.insert((owner, name.to_string()), at);
        }
        places
    }

    /// Where to write an item, over itself or after `length` others.
    /// `true`: it is new.
    fn put(
        &mut self,
        id: Uuid,
        name: (Owner, &str),
        before: Option<&str>,
        length: usize,
    ) -> (usize, bool) {
        let known = self.ids.get(&id).copied();
        let at = known.unwrap_or(length);
        if let Some(before) = before {
            self.names.remove(&(name.0, before.to_string()));
        }
        self.ids.insert(id, at);
        self.names.insert((name.0, name.1.to_string()), at);
        (at, known.is_none())
    }

    fn named(&self, owner: Owner, name: &str) -> Option<usize> {
        self.names.get(&(owner, name.to_string())).copied()
    }

    /// By id, or by the name of one of the resource server's own.
    fn find(&self, text: &str) -> Option<usize> {
        let by_id = Uuid::parse_str(text).ok();
        (by_id.and_then(|id| self.ids.get(&id).copied()))
            .or_else(|| self.named(Owner::Server, text))
    }
}

fn set<T>(items: &mut Vec<T>, at: usize, item: T) {
    match items.get_mut(at) {
        Some(place) => *place = item,
        None => items.push(item),
    }
}

/// Changes to a resource server being put together. What was read stays
/// valid for what comes after it, so a whole import is one draft.
#[derive(Debug)]
pub struct Draft<'a> {
    known: Lookup<'a>,
    pub settings: Settings,
    /// The resources at hand: those mentioned, and the resource server's own
    /// of the same types.
    pub resources: Vec<Resource>,
    pub changes: Vec<Change>,
    scopes_at: Places,
    policies_at: Places,
    resources_at: Places,
}

impl<'a> Draft<'a> {
    pub fn new(settings: Settings, resources: Vec<Resource>, directory: &'a Directory) -> Self {
        let scopes = settings.scopes.iter();
        let policies = settings.policies.iter();
        Self {
            known: Lookup::new(directory),
            scopes_at: Places::new(scopes.map(|s| (s.id, Owner::Server, s.name.as_str()))),
            policies_at: Places::new(policies.map(|p| (p.id, Owner::Server, p.name.as_str()))),
            resources_at: Places::new((resources.iter()).map(|r| (r.id, r.owner, r.name.as_str()))),
            settings,
            resources,
            changes: Vec::new(),
        }
    }

    /// The settings of the resource server itself. What is absent has
    /// Keycloak's default.
    pub fn server(&mut self, body: &Body) -> Result<(), Refusal> {
        let server = ResourceServer {
            client_id: self.settings.server.client_id.clone(),
            allow_remote_resource_management: flag(body, "allowRemoteResourceManagement")?
                .unwrap_or(true),
            enforcement: one_of(body, "policyEnforcementMode", Enforcement::parse)?
                .unwrap_or_default(),
            strategy: one_of(body, "decisionStrategy", Strategy::parse)?.unwrap_or_default(),
        };
        self.settings.server = server.clone();
        self.changes.push(Change::Server(server));
        Ok(())
    }

    /// A `ResourceServerRepresentation` (`RepresentationToModel.toModel`):
    /// what it has is written over what is here by the same id or name, the
    /// rest stays.
    pub fn import(&mut self, body: &Value) -> Result<(), Refusal> {
        let body = object(body, "resource server")?;
        only(
            body,
            "resource server",
            &[
                "id",
                "clientId",
                "name",
                "allowRemoteResourceManagement",
                "policyEnforcementMode",
                "decisionStrategy",
                "resources",
                "policies",
                "scopes",
            ],
        )?;
        self.server(body)?;
        for scope in list(body, "scopes")?.into_iter().flatten() {
            self.scope(object(scope, "scope")?, None)?;
        }
        for resource in list(body, "resources")?.into_iter().flatten() {
            self.write_resource(object(resource, "resource")?, None, true)?;
        }
        let mut policies: Vec<&Body> = Vec::new();
        for policy in list(body, "policies")?.into_iter().flatten() {
            policies.push(object(policy, "policy")?);
        }
        let from = self.changes.len();
        for policy in in_order(&policies)? {
            self.write_policy(policy, Form::Generic, None)?;
        }
        self.check(from)
    }

    /// Write a scope: over `target`, over the one with its id or name, or as
    /// a new one.
    pub fn scope(&mut self, body: &Body, target: Option<Uuid>) -> Result<Uuid, Refusal> {
        only(
            body,
            "scope",
            &[
                "id",
                "name",
                "displayName",
                "iconUri",
                "policies",
                "resources",
            ],
        )?;
        for links in ["policies", "resources"] {
            if list(body, links)?.is_some_and(|links| !links.is_empty()) {
                return invalid(format!("The {links} of a scope are set on the {links}"));
            }
        }
        let name = name_of(body, "scope")?;
        let given = id(body, "id")?;
        let same_name = self.scopes_at.named(Owner::Server, &name);
        let same_name = same_name.map(|at| self.settings.scopes[at].id);
        let existing = target.or_else(|| {
            let same_id = given.filter(|id| self.scopes_at.ids.contains_key(id));
            same_id.or(same_name)
        });
        if same_name.is_some() && same_name != existing {
            return Err(taken("Scope", &name));
        }
        let scope = Scope {
            id: existing.or(given).unwrap_or_else(Uuid::new_v4),
            name,
            display_name: text(body, "displayName")?,
            icon_uri: text(body, "iconUri")?,
        };
        short([&scope.name].into_iter().chain(&scope.display_name))?;
        short(&scope.icon_uri)?;
        let id = scope.id;
        let scopes = &mut self.settings.scopes;
        let before = self
            .scopes_at
            .ids
            .get(&id)
            .map(|at| scopes[*at].name.clone());
        let name = (Owner::Server, scope.name.as_str());
        let (at, new) = (self.scopes_at).put(id, name, before.as_deref(), scopes.len());
        set(scopes, at, scope.clone());
        if scopes.len() > MAX_SCOPES {
            return invalid(format!(
                "A resource server can have at most {MAX_SCOPES} scopes"
            ));
        }
        self.changes.push(if new {
            Change::AddScope(scope)
        } else {
            Change::SetScope(scope)
        });
        Ok(id)
    }

    /// A new resource. Its id or name being taken is a conflict.
    pub fn create_resource(&mut self, body: &Body) -> Result<Uuid, Refusal> {
        let name = name_of(body, "resource")?;
        let owner = self.owner(body, false)?.unwrap_or(Owner::Server);
        let given = self.resource_id(body)?;
        if given.is_some_and(|id| self.resources_at.ids.contains_key(&id))
            || self.resources_at.named(owner, &name).is_some()
        {
            return Err(taken("Resource", &name));
        }
        self.write_resource(body, None, false)
    }

    pub fn update_resource(&mut self, body: &Body, target: Uuid) -> Result<Uuid, Refusal> {
        self.write_resource(body, Some(target), false)
    }

    fn resource_id(&self, body: &Body) -> Result<Option<Uuid>, Refusal> {
        Ok(id(body, "_id")?.or(id(body, "id")?))
    }

    fn write_resource(
        &mut self,
        body: &Body,
        target: Option<Uuid>,
        by_username: bool,
    ) -> Result<Uuid, Refusal> {
        only(body, "resource", &RESOURCE_FIELDS)?;
        let name = name_of(body, "resource")?;
        let owner = self.owner(body, by_username)?;
        let given = self.resource_id(body)?;
        let wanted = owner.unwrap_or(Owner::Server);
        let places = &self.resources_at;
        let existing = match target {
            Some(target) => places.ids.get(&target).copied(),
            None => (given.and_then(|id| places.ids.get(&id).copied()))
                .or_else(|| places.named(wanted, &name)),
        };
        let existing = existing.map(|at| self.resources[at].clone());
        if let Some(existing) = &existing {
            if owner.is_some_and(|owner| owner != existing.owner) {
                return invalid("The owner of a resource cannot be changed");
            }
        }
        let owner = existing.as_ref().map_or(wanted, |r| r.owner);
        let id = (existing.as_ref().map(|r| r.id))
            .or(target)
            .or(given)
            .unwrap_or_else(Uuid::new_v4);
        let same_name = self.resources_at.named(owner, &name);
        if same_name.is_some_and(|at| self.resources[at].id != id) {
            return Err(taken("Resource", &name));
        }

        let mut uris = match list(body, "uris")? {
            Some(uris) => strings(uris, "uris")?,
            None => Vec::new(),
        };
        if let Some(uri) = filled(body, "uri")? {
            if !uris.contains(&uri) {
                uris.push(uri);
            }
        }
        for uri in &uris {
            if let Some(why) = invalid_template(uri) {
                return Err(Refusal {
                    conflict: false,
                    error: Some("invalid_request".into()),
                    message: format!("URI [{uri}] is not a valid template: {why}"),
                });
            }
        }
        let attributes = match body.get("attributes") {
            // Those there are stay, whether they are known here or not.
            None | Some(Value::Null) => existing.as_ref().and_then(|r| r.attributes.clone()),
            Some(Value::Object(given)) => {
                let mut attributes = BTreeMap::new();
                for (name, values) in given {
                    let values = match values {
                        Value::String(value) => vec![value.clone()],
                        Value::Array(values) => strings(values, name)?,
                        _ => return invalid(format!("{name} must be a list of strings")),
                    };
                    attributes.insert(name.clone(), values);
                }
                Some(attributes)
            }
            Some(_) => return invalid("attributes must be an object"),
        };
        let mut scopes = Vec::new();
        let mut seen = HashSet::new();
        for field in ["scopes", "resource_scopes"] {
            for scope in list(body, field)?.into_iter().flatten() {
                let scope = self.scope_of_resource(scope)?;
                if seen.insert(scope) {
                    scopes.push(scope);
                }
            }
        }
        let resource = Resource {
            id,
            name,
            display_name: text(body, "displayName")?,
            kind: filled(body, "type")?,
            uris,
            icon_uri: match text(body, "icon_uri")? {
                None => text(body, "iconUri")?,
                given => given,
            },
            owner,
            owner_managed_access: flag(body, "ownerManagedAccess")?.unwrap_or(false),
            attributes,
            scopes,
        };
        let texts = [&resource.name].into_iter().chain(&resource.uris);
        short(texts.chain(&resource.display_name))?;
        short(resource.kind.iter().chain(&resource.icon_uri))?;
        let attributes = resource.attributes.iter().flatten();
        for (name, values) in attributes.clone() {
            short([name].into_iter().chain(values))?;
        }
        let attributes = attributes.map(|(_, values)| 1 + values.len());
        for (count, what) in [
            (resource.uris.len(), "URIs"),
            (resource.scopes.len(), "scopes"),
            (attributes.sum(), "attributes and their values"),
        ] {
            if count > MAX_PER_RESOURCE {
                return invalid(format!(
                    "A resource can have at most {MAX_PER_RESOURCE} {what}"
                ));
            }
        }
        let before = existing.map(|r| r.name);
        let name = (owner, resource.name.as_str());
        let length = self.resources.len();
        let (at, new) = (self.resources_at).put(id, name, before.as_deref(), length);
        set(&mut self.resources, at, resource.clone());
        // One that is not at hand under the id in a path is written over too.
        self.changes.push(if new && target.is_none() {
            Change::AddResource(resource)
        } else {
            Change::SetResource(resource)
        });
        Ok(id)
    }

    /// A scope named by a resource: an existing one as it is, or a new one.
    fn scope_of_resource(&mut self, value: &Value) -> Result<Uuid, Refusal> {
        let body = match value {
            Value::String(name) => Map::from_iter([("name".to_string(), json!(name))]),
            value => object(value, "scope")?.clone(),
        };
        let given = filled(&body, "id")?;
        let name = filled(&body, "name")?;
        let places = &self.scopes_at;
        let known = (given.and_then(|id| Uuid::parse_str(&id).ok()))
            .and_then(|id| places.ids.get(&id).copied())
            .or_else(|| places.named(Owner::Server, &name?));
        match known {
            Some(at) => Ok(self.settings.scopes[at].id),
            None => self.scope(&body, None),
        }
    }

    /// `None`: the representation names no owner.
    fn owner(&self, body: &Body, by_username: bool) -> Result<Option<Owner>, Refusal> {
        let named = match body.get("owner") {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(text)) => Some(text.clone()),
            Some(Value::Object(owner)) => {
                only(owner, "resource owner", &["id", "name"])?;
                match filled(owner, "id")? {
                    None if by_username => filled(owner, "name")?,
                    id => id,
                }
            }
            Some(_) => return invalid("owner must be an object"),
        };
        let Some(text) = named else {
            return invalid("You must specify the resource owner.");
        };
        let own = &self.settings.server.client_id;
        if (self.known.client(&text)).is_some_and(|client| client.client_id == *own) {
            return Ok(Some(Owner::Server));
        }
        match self.known.user(&text) {
            Some(user) => Ok(Some(Owner::User(user))),
            None => invalid(
                "Owner must be a valid username or user identifier. If the resource server, the \
                 client id or null.",
            ),
        }
    }

    pub fn delete_resource(&mut self, id: Uuid) {
        self.changes.push(Change::DeleteResource(id));
    }

    /// Remove a scope no resource has. A permission only about it goes too.
    pub fn delete_scope(&mut self, id: Uuid) {
        for policy in &mut self.settings.policies {
            if policy.scopes == [id] {
                self.changes.push(Change::DeletePolicy(policy.id));
            }
        }
        self.changes.push(Change::DeleteScope(id));
    }

    /// Remove a policy that no other applies: one that did would go on
    /// without its denial. In Keycloak a foreign key stops it.
    pub fn delete_policy(&mut self, id: Uuid) -> Result<(), Refusal> {
        let applying: Vec<&str> = (self.settings.policies.iter())
            .filter(|policy| policy.policies.contains(&id))
            .map(|policy| policy.name.as_str())
            .collect();
        if !applying.is_empty() {
            let more = match applying.len().saturating_sub(MAX_SHOWN) {
                0 => String::new(),
                more => format!(" and {more} more"),
            };
            let shown = applying[..applying.len().min(MAX_SHOWN)].join(", ");
            return Err(Refusal {
                conflict: true,
                error: None,
                message: format!("The policy is applied by [{shown}]{more}: change them first"),
            });
        }
        self.changes.push(Change::DeletePolicy(id));
        Ok(())
    }

    /// Write a policy or permission: over `target`, over the one with its
    /// id or name in an import (a [`Form::Generic`] without `target`), or as
    /// a new one.
    pub fn policy(
        &mut self,
        body: &Body,
        form: Form,
        target: Option<Uuid>,
    ) -> Result<Uuid, Refusal> {
        let from = self.changes.len();
        let id = self.write_policy(body, form, target)?;
        self.check(from)?;
        Ok(id)
    }

    fn write_policy(
        &mut self,
        body: &Body,
        form: Form,
        target: Option<Uuid>,
    ) -> Result<Uuid, Refusal> {
        let kind = match (form, filled(body, "type")?) {
            (Form::Typed(kind), None) => kind,
            (Form::Typed(kind), Some(given)) if given == kind.as_str() => kind,
            (Form::Typed(kind), Some(given)) => {
                return invalid(format!(
                    "[{given}] is not the type of a {} policy",
                    kind.as_str()
                ))
            }
            (Form::Generic, None) => return invalid("A policy must have a type"),
            (Form::Generic, Some(given)) => match PolicyKind::parse(&given) {
                Some(kind) => kind,
                None => return invalid(format!("Policies of type [{given}] are not supported")),
            },
        };
        let mut known = vec![
            "id",
            "name",
            "description",
            "type",
            "policies",
            "resources",
            "scopes",
            "logic",
            "decisionStrategy",
            "owner",
            "resourceType",
            "resourcesData",
            "scopesData",
        ];
        match form {
            Form::Generic => known.push("config"),
            Form::Typed(kind) => known.extend(typed_fields(kind)),
        }
        only(body, "policy", &known)?;
        if filled(body, "owner")?.is_some() {
            return invalid("A policy of a user is not set through the resource server");
        }
        for (copy, original) in [("resourcesData", "resources"), ("scopesData", "scopes")] {
            let given = list(body, copy)?.is_some_and(|copy| !copy.is_empty());
            if given && list(body, original)?.is_none() {
                return invalid(format!("{copy} is only read: use {original}"));
            }
        }
        let empty = Map::new();
        let config = match body.get("config") {
            None | Some(Value::Null) => &empty,
            Some(config) => object(config, "policy's config")?,
        };

        let name = name_of(body, "policy")?;
        let given = id(body, "id")?;
        let places = &self.policies_at;
        let same_name = places.named(Owner::Server, &name);
        let existing = match target {
            Some(target) => places.ids.get(&target).copied(),
            None => (given.and_then(|id| places.ids.get(&id).copied())).or(same_name),
        };
        let taken = same_name.is_some() && same_name != existing;
        let existing = existing.map(|at| self.settings.policies[at].clone());
        if taken {
            return Err(policy_taken(&name));
        }
        if existing
            .as_ref()
            .is_some_and(|existing| existing.kind != kind)
        {
            return invalid("The type of a policy cannot be changed");
        }

        let mut policy = Policy {
            id: (existing.as_ref().map(|p| p.id))
                .or(given)
                .unwrap_or_else(Uuid::new_v4),
            name,
            description: text(body, "description")?,
            kind,
            logic: one_of(body, "logic", Logic::parse)?.unwrap_or_default(),
            strategy: one_of(body, "decisionStrategy", Strategy::parse)?.unwrap_or_default(),
            resource_type: match filled(body, "resourceType")? {
                None => filled(config, "defaultResourceType")?,
                given => given,
            },
            references: Vec::new(),
            settings: BTreeMap::new(),
            // Links that are not given stay as they are.
            resources: existing
                .as_ref()
                .map(|p| p.resources.clone())
                .unwrap_or_default(),
            scopes: existing
                .as_ref()
                .map(|p| p.scopes.clone())
                .unwrap_or_default(),
            policies: existing
                .as_ref()
                .map(|p| p.policies.clone())
                .unwrap_or_default(),
        };
        self.links(body, config, &mut policy)?;
        let gone: HashSet<&str> = (existing.iter())
            .flat_map(|policy| &policy.references)
            .filter(|reference| reference.target.is_none())
            .map(|reference| reference.id.as_str())
            .collect();
        self.details(body, config, form, &gone, &mut policy)?;
        short([&policy.name].into_iter().chain(&policy.description))?;
        short(&policy.resource_type)?;
        for (name, value) in &policy.settings {
            if value.chars().count() > MAX_SETTING {
                return invalid(format!("{name} is longer than {MAX_SETTING} characters"));
            }
        }
        self.check_parts(&policy)?;

        let id = policy.id;
        let before = existing.map(|policy| policy.name);
        let name = (Owner::Server, policy.name.as_str());
        let policies = &mut self.settings.policies;
        let (at, new) = (self.policies_at).put(id, name, before.as_deref(), policies.len());
        set(policies, at, policy.clone());
        self.changes.push(if new && target.is_none() {
            Change::AddPolicy(policy)
        } else {
            Change::SetPolicy(policy)
        });
        Ok(id)
    }

    /// A new policy. Its id or name being taken is a conflict.
    pub fn create_policy(&mut self, body: &Body, form: Form) -> Result<Uuid, Refusal> {
        let name = name_of(body, "policy")?;
        let given = id(body, "id")?;
        if given.is_some_and(|id| self.policies_at.ids.contains_key(&id))
            || (self.policies_at.named(Owner::Server, &name)).is_some()
        {
            return Err(policy_taken(&name));
        }
        self.policy(body, form, None)
    }

    fn links(&self, body: &Body, config: &Body, policy: &mut Policy) -> Result<(), Refusal> {
        if let Some(names) = listed(body, config, "resources", "resources")? {
            policy.resources = (names.into_iter())
                .map(|name| match self.resources_at.find(&name) {
                    Some(at) => Ok(self.resources[at].id),
                    None => invalid(format!(
                        "Resource with id or name [{name}] does not exist or is not owned by \
                         the resource server"
                    )),
                })
                .collect::<Result<_, _>>()?;
        }
        if let Some(names) = listed(body, config, "scopes", "scopes")? {
            policy.scopes = (names.into_iter())
                .map(|name| match self.scopes_at.find(&name) {
                    Some(at) => Ok(self.settings.scopes[at].id),
                    None => invalid(format!("Scope with id or name [{name}] does not exist")),
                })
                .collect::<Result<_, _>>()?;
        }
        if let Some(names) = listed(body, config, "policies", "applyPolicies")? {
            policy.policies = (names.into_iter())
                .map(|name| match self.policies_at.find(&name) {
                    Some(at) => Ok(self.settings.policies[at].id),
                    None => invalid(format!("Policy with id or name [{name}] does not exist")),
                })
                .collect::<Result<_, _>>()?;
        }
        // By id and by name, one is still one.
        for ids in [
            &mut policy.resources,
            &mut policy.scopes,
            &mut policy.policies,
        ] {
            let mut seen = HashSet::new();
            ids.retain(|id| seen.insert(*id));
        }
        Ok(())
    }

    /// The settings and references of the policy's kind.
    fn details(
        &self,
        body: &Body,
        config: &Body,
        form: Form,
        gone: &HashSet<&str>,
        policy: &mut Policy,
    ) -> Result<(), Refusal> {
        let own = config_fields(policy.kind);
        if let Some(name) = config.keys().find(|name| !own.contains(&name.as_str())) {
            return invalid(format!(
                "[{name}] is not a setting of a {} policy",
                policy.kind.as_str()
            ));
        }
        let given = Given { body, config, form };
        let mut seen = HashSet::new();
        // `found`: what a name or id stands for and its id. One that is gone
        // keeps its place, also when something new has the id by now.
        let mut refer = |what: &str, text: &str, flag, found: Option<(Target, String)>| {
            let (target, id) = match found {
                _ if gone.contains(text) => (None, text.to_string()),
                Some((target, id)) => (Some(target), id),
                None => return invalid(format!("{what} [{text}] could not be found")),
            };
            if !seen.insert(id.clone()) {
                return invalid(format!("{what} can't be specified multiple times - {text}"));
            }
            policy.references.push(Reference { target, id, flag });
            Ok(())
        };
        match policy.kind {
            PolicyKind::Role => {
                for entry in given.named("roles")? {
                    let (text, required) = entry_of(&entry, "role", "id", "required")?;
                    let role = self.known.role(&text);
                    let role = role.map(|role| (role.target.clone(), role.id.to_string()));
                    refer("Role", &text, required, role)?;
                }
                if given.flag("fetchRoles")? {
                    policy.settings.insert("fetchRoles".into(), "true".into());
                }
            }
            PolicyKind::Client => {
                for text in strings(&given.named("clients")?, "clients")? {
                    let client = self.known.client(&text);
                    let client =
                        client.map(|c| (Target::Client(c.client_id.clone()), c.id.to_string()));
                    refer("Client", &text, false, client)?;
                }
            }
            PolicyKind::User => {
                for text in strings(&given.named("users")?, "users")? {
                    let user = self.known.user(&text);
                    let user = user.map(|id| (Target::User(id), id.to_string()));
                    refer("User", &text, false, user)?;
                }
            }
            PolicyKind::Group => {
                for entry in given.named("groups")? {
                    let entry = object(&entry, "group")?;
                    only(entry, "group", &["id", "path", "extendChildren"])?;
                    let (id, path) = (filled(entry, "id")?, filled(entry, "path")?);
                    let text = id.clone().or(path.clone()).unwrap_or_default();
                    let path = path.map(|path| match path.starts_with('/') {
                        true => path,
                        false => format!("/{path}"),
                    });
                    let found = match (&id, &path) {
                        (Some(id), _) => {
                            let id = Uuid::parse_str(id).ok();
                            id.and_then(|id| self.known.groups.get(&id)).copied()
                        }
                        (None, Some(path)) => match self.known.paths.get(path.as_str()) {
                            Some(groups) if groups.len() > 1 => {
                                return invalid(format!(
                                    "Several groups have the path [{path}]: name one by its id"
                                ))
                            }
                            groups => groups.and_then(|groups| groups.first()).copied(),
                        },
                        (None, None) => None,
                    };
                    let found = found.map(|group| (Target::Group(group.id), group.id.to_string()));
                    let children = flag(entry, "extendChildren")?.unwrap_or(false);
                    refer("Group", &text, children, found)?;
                }
                if let Some(claim) = given.text("groupsClaim")? {
                    policy.settings.insert("groupsClaim".into(), claim);
                }
            }
            PolicyKind::ClientScope => {
                for entry in given.named("clientScopes")? {
                    let (text, required) = entry_of(&entry, "client scope", "id", "required")?;
                    let scope = self.known.client_scope(&text);
                    let scope = scope.map(|id| (Target::ClientScope(id), id.to_string()));
                    refer("Client scope", &text, required, scope)?;
                }
            }
            PolicyKind::Time => {
                for (name, stored) in time_fields(form) {
                    if let Some(value) = given.text(&name)? {
                        policy.settings.insert(stored, value);
                    }
                }
                check_time(&policy.settings)?;
            }
            PolicyKind::Regex => {
                for name in ["targetClaim", "pattern"] {
                    match given.text(name)? {
                        Some(value) => policy.settings.insert(name.into(), value),
                        None => return invalid(format!("A regex policy must have a {name}")),
                    };
                }
                if claim_path(&policy.settings["targetClaim"]).is_none() {
                    return invalid("targetClaim is not the name of a claim or a path in one");
                }
                if given.flag("targetContextAttributes")? {
                    (policy.settings).insert("targetContextAttributes".into(), "true".into());
                }
            }
            PolicyKind::Aggregate | PolicyKind::Resource | PolicyKind::Scope => {}
        }
        let names_something = matches!(
            policy.kind,
            PolicyKind::Role
                | PolicyKind::Client
                | PolicyKind::User
                | PolicyKind::Group
                | PolicyKind::ClientScope
        );
        if names_something && policy.references.is_empty() {
            return invalid(format!(
                "A {0} policy must name at least one {0}",
                policy.kind.as_str()
            ));
        }
        Ok(())
    }

    /// What the changes made since `from` come to: first how much there is,
    /// and only then what takes longer the more there is.
    fn check(&self, from: usize) -> Result<(), Refusal> {
        self.check_limits()?;
        let mut of_types = None;
        for change in &self.changes[from..] {
            let (Change::AddPolicy(policy) | Change::SetPolicy(policy)) = change else {
                continue;
            };
            if let Some(Err(why)) = policy.settings.get("pattern").map(|p| whole_match(p)) {
                return invalid(format!(
                    "The pattern is not a regular expression this server can evaluate: {why}"
                ));
            }
            if policy.resource_type.is_none() && !policy.scopes.is_empty() {
                let of_types = of_types.get_or_insert_with(|| self.scopes_of_types());
                self.check_scopes(policy, of_types)?;
            }
        }
        Ok(())
    }

    /// The scopes of the resource server's own resources, for each type that
    /// somebody else has a resource of.
    fn scopes_of_types(&self) -> HashMap<&str, HashSet<Uuid>> {
        let (own, others): (Vec<&Resource>, Vec<&Resource>) =
            (self.resources.iter()).partition(|resource| resource.owner == Owner::Server);
        let mut types: HashMap<&str, HashSet<Uuid>> = (others.iter())
            .filter_map(|resource| Some((resource.kind.as_deref()?, HashSet::new())))
            .collect();
        for resource in own {
            if let Some(scopes) = resource.kind.as_deref().and_then(|k| types.get_mut(k)) {
                scopes.extend(&resource.scopes);
            }
        }
        types
    }

    /// The scopes of a permission are of one of its resources, if it has any.
    fn check_scopes(
        &self,
        policy: &Policy,
        of_types: &HashMap<&str, HashSet<Uuid>>,
    ) -> Result<(), Refusal> {
        if policy.resources.is_empty() {
            return Ok(());
        }
        let mut left: HashSet<Uuid> = policy.scopes.iter().copied().collect();
        let mut types: HashSet<&str> = HashSet::new();
        for at in (policy.resources.iter()).filter_map(|id| self.resources_at.ids.get(id)) {
            let resource = &self.resources[*at];
            for scope in &resource.scopes {
                left.remove(scope);
            }
            if left.is_empty() {
                return Ok(());
            }
            // A resource of a user has the scopes of its type too.
            types.extend((resource.kind.as_deref()).filter(|_| resource.owner != Owner::Server));
        }
        for scopes in types.iter().filter_map(|kind| of_types.get(kind)) {
            left.retain(|scope| !scopes.contains(scope));
        }
        match policy.scopes.iter().find(|scope| left.contains(scope)) {
            None => Ok(()),
            Some(scope) => {
                let name = self.settings.scope(*scope).map_or("", |s| s.name.as_str());
                invalid(format!(
                    "Scope [{name}] is not associated with any of the resources set to the \
                     permission"
                ))
            }
        }
    }

    /// What a policy of its kind can have.
    fn check_parts(&self, policy: &Policy) -> Result<(), Refusal> {
        let kind = policy.kind;
        let combines = kind.is_permission() || kind == PolicyKind::Aggregate;
        for (given, allowed, what) in [
            (!policy.policies.is_empty(), combines, "policies"),
            (
                !policy.resources.is_empty(),
                kind.is_permission(),
                "resources",
            ),
            (
                !policy.scopes.is_empty(),
                kind == PolicyKind::Scope,
                "scopes",
            ),
            (
                policy.resource_type.is_some(),
                kind.is_permission(),
                "a resource type",
            ),
            (
                policy.logic == Logic::Negative,
                !kind.is_permission(),
                "NEGATIVE logic",
            ),
        ] {
            if given && !allowed {
                return invalid(format!("A {} policy cannot have {what}", kind.as_str()));
            }
        }
        for id in &policy.policies {
            let applied = self.policies_at.ids.get(id);
            let applied = applied.map(|at| &self.settings.policies[*at]);
            if let Some(applied) = applied.filter(|applied| applied.kind.is_permission()) {
                return invalid(format!("[{}] is a permission, not a policy", applied.name));
            }
        }
        Ok(())
    }

    /// What holds for all the policies together.
    fn check_limits(&self) -> Result<(), Refusal> {
        if let Some(excess) = self.settings.excess() {
            return invalid(excess);
        }
        let depths = self.settings.depths();
        for policy in &self.settings.policies {
            match depths.get(&policy.id) {
                None => return invalid(format!("Circular reference found [{}].", policy.name)),
                // A permission is not a level of policies.
                Some(depth) if depth - usize::from(policy.kind.is_permission()) > MAX_DEPTH => {
                    return invalid(format!(
                        "[{}] applies more than {MAX_DEPTH} levels of policies",
                        policy.name
                    ))
                }
                Some(_) => {}
            }
        }
        Ok(())
    }
}

/// Policies to import, each after the ones it applies.
fn in_order<'v>(policies: &[&'v Body]) -> Result<Vec<&'v Body>, Refusal> {
    let mut at: HashMap<String, usize> = HashMap::new();
    for (place, policy) in policies.iter().enumerate() {
        let name = name_of(policy, "policy")?;
        if at.insert(name.clone(), place).is_some() {
            return invalid(format!("Policy with name [{name}] is defined twice"));
        }
    }
    let mut waits = vec![0_usize; policies.len()];
    let mut above: Vec<Vec<usize>> = vec![Vec::new(); policies.len()];
    for (place, policy) in policies.iter().enumerate() {
        for name in applied(policy)?.unwrap_or_default() {
            if let Some(other) = at.get(&name) {
                above[*other].push(place);
                waits[place] += 1;
            }
        }
    }
    let mut order: Vec<usize> = (0..policies.len()).filter(|at| waits[*at] == 0).collect();
    let mut next = 0;
    while let Some(place) = order.get(next).copied() {
        next += 1;
        for other in std::mem::take(&mut above[place]) {
            waits[other] -= 1;
            if waits[other] == 0 {
                order.push(other);
            }
        }
    }
    match waits.iter().position(|left| *left > 0) {
        Some(place) => invalid(format!(
            "Circular reference found [{}].",
            name_of(policies[place], "policy")?
        )),
        None => Ok(order.into_iter().map(|place| policies[place]).collect()),
    }
}

fn taken(what: &str, name: &str) -> Refusal {
    Refusal {
        conflict: true,
        error: Some("invalid_request".into()),
        message: format!("{what} with name [{name}] already exists."),
    }
}

fn policy_taken(name: &str) -> Refusal {
    Refusal {
        conflict: true,
        error: Some(format!("Policy with name [{name}] already exists")),
        message: "Conflicting policy".into(),
    }
}

/// The names in a list field, or in the JSON list a setting holds.
fn listed(
    body: &Body,
    config: &Body,
    field: &str,
    setting: &str,
) -> Result<Option<Vec<String>>, Refusal> {
    if let Some(values) = list(body, field)? {
        return strings(values, field).map(Some);
    }
    match filled(config, setting)? {
        None => Ok(None),
        Some(text) => strings(&json_list(&text, setting)?, setting).map(Some),
    }
}

fn applied(policy: &Body) -> Result<Option<Vec<String>>, Refusal> {
    let empty = Map::new();
    let config = policy.get("config").and_then(Value::as_object);
    listed(
        policy,
        config.unwrap_or(&empty),
        "policies",
        "applyPolicies",
    )
}

fn json_list(text: &str, name: &str) -> Result<Vec<Value>, Refusal> {
    match serde_json::from_str(text) {
        Ok(Value::Array(values)) => Ok(values),
        _ => invalid(format!("{name} must be a JSON list")),
    }
}

/// The settings of a policy, where its form keeps them.
struct Given<'v> {
    body: &'v Body,
    config: &'v Body,
    form: Form,
}

impl Given<'_> {
    fn text(&self, name: &str) -> Result<Option<String>, Refusal> {
        match self.form {
            Form::Generic => filled(self.config, name),
            Form::Typed(_) => filled(self.body, name),
        }
    }

    fn flag(&self, name: &str) -> Result<bool, Refusal> {
        match self.form {
            Form::Typed(_) => Ok(flag(self.body, name)?.unwrap_or(false)),
            Form::Generic => match filled(self.config, name)?.as_deref() {
                None | Some("false") => Ok(false),
                Some("true") => Ok(true),
                Some(_) => invalid(format!("{name} must be true or false")),
            },
        }
    }

    fn named(&self, name: &str) -> Result<Vec<Value>, Refusal> {
        match self.form {
            Form::Typed(_) => Ok(list(self.body, name)?.cloned().unwrap_or_default()),
            Form::Generic => match filled(self.config, name)? {
                Some(text) => json_list(&text, name),
                None => Ok(Vec::new()),
            },
        }
    }
}

fn entry_of(value: &Value, what: &str, key: &str, option: &str) -> Result<(String, bool), Refusal> {
    let entry = object(value, what)?;
    only(entry, what, &[key, option])?;
    match filled(entry, key)? {
        Some(text) => Ok((text, flag(entry, option)?.unwrap_or(false))),
        None => invalid(format!("A {what} must have an {key}")),
    }
}

/// The time settings: the name in the form given, and the stored one.
fn time_fields(form: Form) -> Vec<(String, String)> {
    let bounds = match form {
        Form::Generic => [("nbf", "nbf"), ("noa", "noa")],
        Form::Typed(_) => [("notBefore", "nbf"), ("notOnOrAfter", "noa")],
    };
    bounds
        .into_iter()
        .map(|(name, stored)| (name.to_string(), stored.to_string()))
        .chain(TIME_PARTS.iter().flat_map(|(part, _)| {
            [part.to_string(), format!("{part}End")].map(|name| (name.clone(), name))
        }))
        .collect()
}

fn check_time(settings: &BTreeMap<String, String>) -> Result<(), Refusal> {
    if settings.is_empty() {
        return invalid("A time policy must have at least one limit");
    }
    let mut dates = Vec::new();
    for name in ["nbf", "noa"] {
        if let Some(value) = settings.get(name) {
            match parse_date(value) {
                Some(date) => dates.push(date),
                None => return invalid(format!("Unable to parse a date using format [{value}]")),
            }
        }
    }
    if let [from, until] = dates[..] {
        if until < from {
            return invalid("Expire time can't be set to a date before start time");
        }
    }
    for (part, range) in TIME_PARTS {
        let value = |name: &str| match settings.get(name) {
            None => Ok(None),
            Some(text) => match text.parse::<i64>().ok().filter(|v| range.contains(v)) {
                Some(value) => Ok(Some(value)),
                None => invalid(format!(
                    "{name} must be from {} to {}",
                    range.start(),
                    range.end()
                )),
            },
        };
        let end = format!("{part}End");
        match (value(part)?, value(&end)?) {
            (None, Some(_)) => return invalid(format!("{end} needs {part}")),
            // It would never hold, and inverted it would always.
            (Some(from), Some(until)) if until < from => {
                return invalid(format!("{end} is before {part}"))
            }
            _ => {}
        }
    }
    Ok(())
}

/// The fields of a kind's own representation.
fn typed_fields(kind: PolicyKind) -> Vec<&'static str> {
    match kind {
        PolicyKind::Role => vec!["roles", "fetchRoles"],
        PolicyKind::Client => vec!["clients"],
        PolicyKind::User => vec!["users"],
        PolicyKind::Group => vec!["groups", "groupsClaim"],
        PolicyKind::ClientScope => vec!["clientScopes"],
        PolicyKind::Time => vec![
            "notBefore",
            "notOnOrAfter",
            "dayMonth",
            "dayMonthEnd",
            "month",
            "monthEnd",
            "year",
            "yearEnd",
            "hour",
            "hourEnd",
            "minute",
            "minuteEnd",
        ],
        PolicyKind::Regex => vec!["targetClaim", "pattern", "targetContextAttributes"],
        PolicyKind::Aggregate | PolicyKind::Resource | PolicyKind::Scope => Vec::new(),
    }
}

/// The settings a kind may have in `config`.
fn config_fields(kind: PolicyKind) -> Vec<&'static str> {
    let mut fields = match kind {
        PolicyKind::Time => vec!["nbf", "noa"],
        _ => Vec::new(),
    };
    fields.extend(
        typed_fields(kind)
            .into_iter()
            .filter(|name| !["notBefore", "notOnOrAfter"].contains(name)),
    );
    if kind.is_permission() {
        fields.extend(["defaultResourceType", "resources", "scopes"]);
    }
    if kind.is_permission() || kind == PolicyKind::Aggregate {
        fields.push("applyPolicies");
    }
    fields
}

// ------------------------------------------------------------------ writing

fn optional(value: &mut Value, name: &str, content: &Option<String>) {
    if let Some(content) = content {
        value[name] = json!(content);
    }
}

pub fn scope_json(scope: &Scope) -> Value {
    let mut value = json!({ "id": scope.id, "name": scope.name });
    optional(&mut value, "displayName", &scope.display_name);
    optional(&mut value, "iconUri", &scope.icon_uri);
    value
}

/// Its settings, without what it keeps.
pub fn server_json(server: &ResourceServer) -> Value {
    json!({
        "allowRemoteResourceManagement": server.allow_remote_resource_management,
        "policyEnforcementMode": server.enforcement.as_str(),
        "decisionStrategy": server.strategy.as_str(),
    })
}

/// What representations of resources write by name or in full, found by id.
pub struct Names<'a> {
    pub scopes: HashMap<Uuid, &'a Scope>,
    /// The client that is the resource server.
    server: Option<&'a NamedClient>,
    users: HashMap<Uuid, &'a str>,
}

impl<'a> Names<'a> {
    pub fn new(settings: &'a Settings, directory: &'a Directory) -> Self {
        let users = directory.users.iter();
        Self {
            scopes: settings.scopes.iter().map(|s| (s.id, s)).collect(),
            server: (directory.clients.iter())
                .find(|client| client.client_id == settings.server.client_id),
            users: users.map(|(id, name)| (*id, name.as_str())).collect(),
        }
    }

    /// What is known of these scopes.
    pub fn scopes_json(&self, ids: &[Uuid]) -> Value {
        let scopes = ids.iter().filter_map(|id| self.scopes.get(id));
        scopes.map(|scope| scope_json(scope)).collect()
    }
}

/// A `ResourceRepresentation`; `deep`: with its scopes and attributes.
pub fn resource_json(resource: &Resource, names: &Names<'_>, deep: bool) -> Value {
    let owner = match resource.owner {
        Owner::Server => (names.server).map(|c| json!({ "id": c.id, "name": c.name })),
        Owner::User(id) => Some(json!({ "id": id, "name": names.users.get(&id) })),
    };
    let mut value = json!({
        "_id": resource.id,
        "name": resource.name,
        "uris": resource.uris,
        "owner": owner,
        "ownerManagedAccess": resource.owner_managed_access,
    });
    optional(&mut value, "displayName", &resource.display_name);
    optional(&mut value, "type", &resource.kind);
    optional(&mut value, "icon_uri", &resource.icon_uri);
    if deep {
        value["scopes"] = names.scopes_json(&resource.scopes);
        value["attributes"] = json!(resource.attributes.clone().unwrap_or_default());
    }
    value
}

fn policy_base(policy: &Policy) -> Value {
    let mut value = json!({
        "id": policy.id,
        "name": policy.name,
        "type": policy.kind.as_str(),
        "logic": policy.logic.as_str(),
        "decisionStrategy": policy.strategy.as_str(),
    });
    optional(&mut value, "description", &policy.description);
    value
}

/// What the things policies name are called, where a name says which one.
fn names_of(directory: &Directory) -> HashMap<Target, String> {
    let mut paths: HashMap<&str, usize> = HashMap::new();
    for group in &directory.groups {
        *paths.entry(&group.path).or_default() += 1;
    }
    let roles = directory.roles.iter().map(|role| {
        let name = match &role.client {
            Some(client) => format!("{client}/{}", role.name),
            None => role.name.clone(),
        };
        (role.target.clone(), name)
    });
    let clients = (directory.clients.iter()).map(|client| {
        (
            Target::Client(client.client_id.clone()),
            client.name.clone(),
        )
    });
    let groups = (directory.groups.iter())
        .filter(|group| paths[group.path.as_str()] == 1)
        .map(|group| (Target::Group(group.id), group.path.clone()));
    let scopes = directory.client_scopes.iter();
    let scopes = scopes.map(|(id, name)| (Target::ClientScope(*id), name.clone()));
    let users = directory.users.iter();
    let users = users.map(|(id, name)| (Target::User(*id), name.clone()));
    (roles
        .chain(clients)
        .chain(groups)
        .chain(scopes)
        .chain(users))
    .collect()
}

/// The settings of a policy by its typed fields. What it names is written by
/// its name in `names`, or by its id.
fn details_json(policy: &Policy, names: &HashMap<Target, String>) -> Map<String, Value> {
    let values = (policy.references.iter())
        .map(|reference| {
            let (id, flag) = (&reference.id, reference.flag);
            let name = reference.target.as_ref().and_then(|t| names.get(t));
            let text = name.unwrap_or(id);
            match (policy.kind, name) {
                (PolicyKind::Role | PolicyKind::ClientScope, _) => {
                    json!({ "id": text, "required": flag })
                }
                (PolicyKind::Group, Some(path)) => {
                    json!({ "path": path, "extendChildren": flag })
                }
                (PolicyKind::Group, None) => json!({ "id": id, "extendChildren": flag }),
                _ => json!(text),
            }
        })
        .collect();
    let list = match policy.kind {
        PolicyKind::Role => Some("roles"),
        PolicyKind::Client => Some("clients"),
        PolicyKind::User => Some("users"),
        PolicyKind::Group => Some("groups"),
        PolicyKind::ClientScope => Some("clientScopes"),
        _ => None,
    };
    let mut fields = Map::new();
    if let Some(list) = list {
        fields.insert(list.into(), Value::Array(values));
    }
    for (name, value) in &policy.settings {
        let value = match value.as_str() {
            "true" if ["fetchRoles", "targetContextAttributes"].contains(&name.as_str()) => {
                json!(true)
            }
            value => json!(value),
        };
        fields.insert(name.clone(), value);
    }
    fields
}

/// `config`: the same settings, every one as a string.
fn config_json(policy: &Policy, names: &HashMap<Target, String>) -> Map<String, Value> {
    let mut config: Map<String, Value> = details_json(policy, names)
        .into_iter()
        .map(|(name, value)| match value {
            Value::String(text) => (name, json!(text)),
            value => (name, json!(value.to_string())),
        })
        .collect();
    if let Some(kind) = &policy.resource_type {
        config.insert("defaultResourceType".into(), json!(kind));
    }
    config
}

/// A policy as `form` writes it.
pub fn policy_json(policy: &Policy, form: Form) -> Value {
    let by_id = HashMap::new();
    let mut value = policy_base(policy);
    match form {
        Form::Generic => value["config"] = config_json(policy, &by_id).into(),
        Form::Typed(_) => {
            for (name, content) in details_json(policy, &by_id) {
                let name = match name.as_str() {
                    "nbf" => "notBefore",
                    "noa" => "notOnOrAfter",
                    name => name,
                };
                value[name] = content;
            }
            optional(&mut value, "resourceType", &policy.resource_type);
        }
    }
    value
}

/// The whole of a resource server, by names, as `import` reads it back
/// (`ModelToRepresentation.toRepresentation` with export).
pub fn export(settings: &Settings, resources: &[Resource], directory: &Directory) -> Value {
    let names = |ids: &[Uuid], name: &dyn Fn(Uuid) -> Option<String>| -> Value {
        let names: Vec<String> = ids.iter().filter_map(|id| name(*id)).collect();
        json!(json!(names).to_string())
    };
    let called = names_of(directory);
    let known = Names::new(settings, directory);
    let scopes: HashMap<Uuid, &str> = (known.scopes.iter())
        .map(|(id, scope)| (*id, scope.name.as_str()))
        .collect();
    let policies: HashMap<Uuid, &str> = (settings.policies.iter())
        .map(|policy| (policy.id, policy.name.as_str()))
        .collect();
    let by_id: HashMap<Uuid, &Resource> = resources.iter().map(|r| (r.id, r)).collect();
    let mut value = server_json(&settings.server);
    value["scopes"] = (settings.scopes.iter())
        .map(|scope| without_id(scope_json(scope), "id"))
        .collect();
    value["resources"] = resources
        .iter()
        .map(|resource| {
            let mut value = resource_json(resource, &known, false);
            match resource.owner {
                Owner::Server => value = without_id(without_id(value, "owner"), "_id"),
                // It keeps its id, the only way a permission can name it.
                Owner::User(id) => value["owner"] = json!({ "name": known.users.get(&id) }),
            }
            value["attributes"] = json!(resource.attributes.clone().unwrap_or_default());
            value["scopes"] = (resource.scopes.iter())
                .filter_map(|id| scopes.get(id))
                .map(|name| json!({ "name": name }))
                .collect();
            value
        })
        .collect();
    let (permissions, conditions): (Vec<&Policy>, Vec<&Policy>) =
        (settings.policies.iter()).partition(|policy| policy.kind.is_permission());
    value["policies"] = (conditions.into_iter().chain(permissions))
        .map(|policy| {
            let mut value = without_id(policy_base(policy), "id");
            let mut config = config_json(policy, &called);
            if !policy.resources.is_empty() {
                let by_name = |id| {
                    let resource = by_id.get(&id)?;
                    // Only the resource server's own are found by name.
                    Some(match resource.owner {
                        Owner::Server => resource.name.clone(),
                        Owner::User(_) => resource.id.to_string(),
                    })
                };
                config.insert("resources".into(), names(&policy.resources, &by_name));
            }
            if !policy.scopes.is_empty() {
                let by_name = |id| scopes.get(&id).map(|name| name.to_string());
                config.insert("scopes".into(), names(&policy.scopes, &by_name));
            }
            if !policy.policies.is_empty() {
                let by_name = |id| policies.get(&id).map(|name| name.to_string());
                config.insert("applyPolicies".into(), names(&policy.policies, &by_name));
            }
            value["config"] = config.into();
            value
        })
        .collect();
    value
}

fn without_id(mut value: Value, field: &str) -> Value {
    if let Some(body) = value.as_object_mut() {
        body.remove(field);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::Role;

    fn uuid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn directory() -> Directory {
        let role = |n, client: Option<&str>, name: &str| NamedRole {
            target: Target::Role(uuid(n)),
            id: uuid(n),
            client: client.map(str::to_string),
            name: name.into(),
        };
        Directory {
            roles: vec![
                role(1, None, "reader"),
                role(2, Some("web"), "editor"),
                NamedRole {
                    target: Target::MembershipRole(Role::Owner),
                    ..role(3, None, "owner")
                },
            ],
            clients: vec![
                NamedClient {
                    client_id: "hk_api".into(),
                    id: uuid(10),
                    name: "api".into(),
                },
                NamedClient {
                    client_id: "hk_web".into(),
                    id: uuid(11),
                    name: "web".into(),
                },
            ],
            groups: vec![GroupNode {
                id: uuid(20),
                parent: None,
                name: "eng".into(),
                path: "/eng".into(),
            }],
            client_scopes: vec![(uuid(30), "profile".into())],
            users: vec![(uuid(40), "alice".into())],
        }
    }

    fn empty() -> Settings {
        Settings {
            revision: 0,
            server: ResourceServer::new("hk_api"),
            scopes: Vec::new(),
            policies: Vec::new(),
        }
    }

    fn body(value: Value) -> Body {
        value.as_object().cloned().unwrap()
    }

    /// Every kind of policy, as Keycloak exports it.
    fn full() -> Value {
        let policy = |name: &str, kind: &str, config: Value| {
            json!({ "name": name, "type": kind, "logic": "POSITIVE",
                    "decisionStrategy": "UNANIMOUS", "config": config })
        };
        json!({
            "allowRemoteResourceManagement": false,
            "policyEnforcementMode": "PERMISSIVE",
            "decisionStrategy": "AFFIRMATIVE",
            "scopes": [{ "name": "view", "displayName": "View", "iconUri": "https://x/i" }, { "name": "edit" }],
            "resources": [
                { "name": "album", "type": "urn:album", "uris": ["/album/{id}"], "ownerManagedAccess": false,
                  "displayName": "Album", "icon_uri": "https://x/a", "attributes": { "k": ["v", "w"] },
                  "scopes": [{ "name": "view" }] },
                { "_id": uuid(77), "name": "mine", "uris": [], "owner": { "name": "alice" }, "ownerManagedAccess": true,
                  "attributes": {}, "scopes": [] }
            ],
            "policies": [
                // Applies what comes later.
                policy("all", "aggregate", json!({ "applyPolicies": "[\"readers\",\"office hours\"]" })),
                policy("clients", "client", json!({ "clients": "[\"web\"]" })),
                policy("groups", "group", json!({ "groups": "[{\"extendChildren\":true,\"path\":\"/eng\"}]", "groupsClaim": "groups" })),
                policy("mail", "regex", json!({ "targetClaim": "email", "pattern": ".+@x", "targetContextAttributes": "true" })),
                policy("office hours", "time", json!({ "hour": "9", "hourEnd": "17", "nbf": "2026-01-01 00:00:00" })),
                policy("readers", "role", json!({ "fetchRoles": "true",
                    "roles": "[{\"id\":\"reader\",\"required\":true},{\"id\":\"web/editor\",\"required\":false},{\"id\":\"owner\",\"required\":false}]" })),
                policy("scopes", "client-scope", json!({ "clientScopes": "[{\"id\":\"profile\",\"required\":true}]" })),
                policy("users", "user", json!({ "users": "[\"alice\"]" })),
                policy("album", "resource", json!({ "applyPolicies": "[\"all\"]", "defaultResourceType": "urn:album" })),
                policy("mine", "resource", json!({ "applyPolicies": "[\"users\"]", "resources": format!("[\"{}\"]", uuid(77)) })),
                policy("view album", "scope", json!({ "applyPolicies": "[\"users\",\"clients\"]",
                    "resources": "[\"album\"]", "scopes": "[\"view\"]" })),
            ]
        })
    }

    fn sorted(mut settings: Settings, resources: &mut [Resource]) -> Settings {
        settings.scopes.sort_by(|a, b| a.name.cmp(&b.name));
        settings.policies.sort_by(|a, b| a.name.cmp(&b.name));
        resources.sort_by(|a, b| a.name.cmp(&b.name));
        settings
    }

    #[test]
    fn what_is_imported_is_exported_the_same() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        let given = full();
        draft.import(&given).unwrap();
        assert_eq!(draft.changes.len(), 1 + 2 + 2 + 11);
        let settings = sorted(draft.settings, &mut draft.resources);
        let written = export(&settings, &draft.resources, &directory);

        let by_name = |value: &Value, list: &str| -> BTreeMap<String, Value> {
            value[list]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| (item["name"].as_str().unwrap().to_string(), item.clone()))
                .collect()
        };
        for list in ["scopes", "resources", "policies"] {
            assert_eq!(by_name(&written, list), by_name(&given, list), "{list}");
        }
        for name in [
            "allowRemoteResourceManagement",
            "policyEnforcementMode",
            "decisionStrategy",
        ] {
            assert_eq!(written[name], given[name]);
        }

        // Again, over itself: nothing new.
        let mut again = Draft::new(settings.clone(), draft.resources.clone(), &directory);
        again.import(&written).unwrap();
        assert_eq!(sorted(again.settings, &mut again.resources), settings);
        assert_eq!(again.resources, draft.resources);
    }

    #[test]
    fn a_typed_policy_reads_back_what_it_writes() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&full()).unwrap();
        for policy in draft.settings.policies.clone() {
            for form in [Form::Typed(policy.kind), Form::Generic] {
                let written = body(policy_json(&policy, form));
                draft.policy(&written, form, Some(policy.id)).unwrap();
                assert_eq!(
                    draft.settings.policy(policy.id),
                    Some(&policy),
                    "{written:?}"
                );
            }
        }
        let time = draft
            .settings
            .policies
            .iter()
            .find(|p| p.kind == PolicyKind::Time);
        let time = policy_json(time.unwrap(), Form::Typed(PolicyKind::Time));
        assert_eq!(time["notBefore"], "2026-01-01 00:00:00");
    }

    #[test]
    fn what_could_not_be_done_is_refused() {
        let directory = directory();
        let mut base = Draft::new(empty(), Vec::new(), &directory);
        base.import(&full()).unwrap();
        for (what, policy) in [
            (
                "[js] are not supported",
                json!({ "type": "js", "config": { "code": "$evaluation.grant()" } }),
            ),
            ("[script-x.js]", json!({ "type": "script-x.js" })),
            ("must have a type", json!({})),
            (
                "targetClaim is longer than 1000",
                json!({ "type": "regex", "config": { "targetClaim": "c".repeat(1_001), "pattern": "a" } }),
            ),
            (
                "Role [nobody]",
                json!({ "type": "role", "config": { "roles": "[{\"id\":\"nobody\"}]" } }),
            ),
            ("at least one role", json!({ "type": "role", "config": {} })),
            (
                "multiple times",
                json!({ "type": "role", "config": { "roles":
                format!("[{{\"id\":\"reader\"}},{{\"id\":\"{}\"}}]", uuid(1)) } }),
            ),
            (
                "Client [x]",
                json!({ "type": "client", "config": { "clients": "[\"x\"]" } }),
            ),
            (
                "User [x]",
                json!({ "type": "user", "config": { "users": "[\"x\"]" } }),
            ),
            (
                "Group [/x]",
                json!({ "type": "group", "config": { "groups": "[{\"path\":\"/x\"}]" } }),
            ),
            (
                "Client scope [x]",
                json!({ "type": "client-scope", "config": { "clientScopes": "[{\"id\":\"x\"}]" } }),
            ),
            (
                "not a setting",
                json!({ "type": "time", "config": { "hour": "1", "code": "x" } }),
            ),
            (
                "at least one limit",
                json!({ "type": "time", "config": {} }),
            ),
            (
                "from 0 to 23",
                json!({ "type": "time", "config": { "hour": "24" } }),
            ),
            (
                "hourEnd is before",
                json!({ "type": "time", "config": { "hour": "22", "hourEnd": "6" } }),
            ),
            (
                "hourEnd needs",
                json!({ "type": "time", "config": { "hourEnd": "6" } }),
            ),
            (
                "parse a date",
                json!({ "type": "time", "config": { "nbf": "tomorrow" } }),
            ),
            (
                "before start",
                json!({ "type": "time", "config": { "nbf": "2026-02-01", "noa": "2026-01-01" } }),
            ),
            (
                "look-around",
                json!({ "type": "regex", "config": { "targetClaim": "a", "pattern": "(?=x)" } }),
            ),
            (
                "have a pattern",
                json!({ "type": "regex", "config": { "targetClaim": "a" } }),
            ),
            (
                "Policy with id or name [x]",
                json!({ "type": "aggregate", "policies": ["x"] }),
            ),
            (
                "is a permission",
                json!({ "type": "aggregate", "policies": ["album"] }),
            ),
            (
                "Resource with id or name [x]",
                json!({ "type": "resource", "resources": ["x"] }),
            ),
            (
                "Scope with id or name [x]",
                json!({ "type": "scope", "scopes": ["x"] }),
            ),
            (
                "Scope [edit] is not associated",
                json!({ "type": "scope", "scopes": ["edit"], "resources": ["album"] }),
            ),
            (
                "NEGATIVE logic",
                json!({ "type": "resource", "logic": "NEGATIVE" }),
            ),
            (
                "cannot have scopes",
                json!({ "type": "resource", "scopes": ["view"] }),
            ),
            (
                "cannot have policies",
                json!({ "type": "user", "policies": ["readers"], "config": { "users": "[\"alice\"]" } }),
            ),
            (
                "of a user",
                json!({ "type": "user", "owner": "alice", "config": { "users": "[\"alice\"]" } }),
            ),
            (
                "Unrecognized field",
                json!({ "type": "user", "users": ["alice"] }),
            ),
            (
                "resourcesData is only read",
                json!({ "type": "resource", "resourcesData": [{ "name": "album" }] }),
            ),
            (
                "not a value of logic",
                json!({ "type": "aggregate", "logic": "MAYBE" }),
            ),
        ] {
            let mut policy = policy;
            policy["name"] = json!("new");
            let mut draft = Draft::new(base.settings.clone(), base.resources.clone(), &directory);
            let refusal = draft.import(&json!({ "policies": [policy] })).unwrap_err();
            assert!(
                refusal.message.contains(what),
                "{what}: {}",
                refusal.message
            );
        }
        for (what, resource) in [
            (
                "not a valid template",
                json!({ "name": "r", "uris": ["/a*"] }),
            ),
            ("valid username", json!({ "name": "r", "owner": "bob" })),
            ("must have a name", json!({ "uris": ["/a"] })),
            ("not a UUID", json!({ "name": "r", "_id": "x" })),
            ("Unrecognized field", json!({ "name": "r", "url": "/a" })),
            ("longer than 255", json!({ "name": "\u{e9}".repeat(256) })),
            (
                "longer than 255",
                json!({ "name": "r", "type": "t".repeat(256) }),
            ),
            (
                "longer than 255",
                json!({ "name": "r", "uris": [format!("/{}", "u".repeat(255))] }),
            ),
            (
                "longer than 255",
                json!({ "name": "r", "attributes": { "a": ["v".repeat(256)] } }),
            ),
            (
                "at most 500 URIs",
                json!({ "name": "r", "uris": (0..501).map(|i| format!("/{i}")).collect::<Vec<_>>() }),
            ),
            (
                "at most 500 attributes",
                json!({ "name": "r", "attributes": { "a": (0..500).map(|i| i.to_string()).collect::<Vec<_>>() } }),
            ),
            (
                "at most 500 scopes",
                json!({ "name": "r", "scopes": (0..501).map(|i| i.to_string()).collect::<Vec<_>>() }),
            ),
        ] {
            let mut draft = Draft::new(empty(), Vec::new(), &directory);
            let refusal = draft.create_resource(&body(resource)).unwrap_err();
            assert!(
                refusal.message.contains(what),
                "{what}: {}",
                refusal.message
            );
        }
    }

    #[test]
    fn an_aggregate_cannot_reach_itself() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        let circle = json!({ "policies": [
            { "name": "a", "type": "aggregate", "policies": ["b"] },
            { "name": "b", "type": "aggregate", "policies": ["a"] }
        ] });
        assert!(draft
            .import(&circle)
            .unwrap_err()
            .message
            .contains("Circular"));
        let chain = json!({ "policies": [
            { "name": "u", "type": "user", "config": { "users": "[\"alice\"]" } },
            { "name": "a", "type": "aggregate", "policies": ["u"] },
            { "name": "b", "type": "aggregate", "policies": ["a"] }
        ] });
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&chain).unwrap();
        let id = |draft: &Draft, name: &str| {
            draft
                .settings
                .policies
                .iter()
                .find(|p| p.name == name)
                .unwrap()
                .id
        };
        let a = id(&draft, "a");
        let closing = body(json!({ "name": "a", "policies": ["b"] }));
        let refusal = draft.policy(&closing, Form::Typed(PolicyKind::Aggregate), Some(a));
        assert!(refusal.unwrap_err().message.contains("Circular"));
    }

    #[test]
    fn a_policy_that_another_applies_is_not_deleted() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        let who = json!({ "name": "u", "type": "user", "config": { "users": "[\"alice\"]" } });
        let above =
            |i: u32| json!({ "name": format!("a{i:02}"), "type": "aggregate", "policies": ["u"] });
        let all: Vec<Value> = [who].into_iter().chain((0..12).map(above)).collect();
        draft.import(&json!({ "policies": all })).unwrap();
        draft.changes.clear();
        let id = |name: &str| {
            let mut policies = draft.settings.policies.iter();
            policies.find(|policy| policy.name == name).unwrap().id
        };
        let (below, top) = (id("u"), id("a00"));
        let refusal = draft.delete_policy(below).unwrap_err();
        assert!(refusal.conflict && draft.changes.is_empty());
        assert!(
            refusal.message.contains("[a00, a01, a02"),
            "{}",
            refusal.message
        );
        assert!(
            refusal.message.contains("a09] and 2 more"),
            "{}",
            refusal.message
        );
        draft.delete_policy(top).unwrap();
        assert_eq!(draft.changes, [Change::DeletePolicy(top)]);
    }

    #[test]
    fn a_permission_about_a_deleted_scope_goes_with_it() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&full()).unwrap();
        draft.changes.clear();
        let view = draft
            .settings
            .scopes
            .iter()
            .find(|s| s.name == "view")
            .unwrap()
            .id;
        let about = draft
            .settings
            .policies
            .iter()
            .find(|p| p.name == "view album")
            .unwrap()
            .id;
        draft.delete_scope(view);
        assert_eq!(
            draft.changes,
            [Change::DeletePolicy(about), Change::DeleteScope(view)]
        );
    }

    #[test]
    fn the_levels_and_number_of_policies_are_bounded() {
        use super::super::{MAX_LINKS, MAX_PATTERNS, MAX_POLICIES};
        let directory = directory();
        // The last one first: in the worst order for whoever sorts them.
        let chain = |levels: usize| -> Vec<Value> {
            let of = |level: usize| match level {
                1 => json!({ "name": "1", "type": "user", "config": { "users": "[\"alice\"]" } }),
                _ => json!({ "name": level.to_string(), "type": "aggregate",
                             "policies": [(level - 1).to_string()] }),
            };
            (1..=levels).rev().map(of).collect()
        };
        let import = |policies: Vec<Value>| {
            let mut draft = Draft::new(empty(), Vec::new(), &directory);
            let done = draft.import(&json!({ "policies": policies }));
            done.map(|()| draft.settings)
                .map_err(|refusal| refusal.message)
        };
        let deepest = import(chain(MAX_DEPTH)).unwrap();
        let error = import(chain(MAX_DEPTH + 1)).unwrap_err();
        assert!(error.contains("32 levels"), "{error}");
        // One more on top, on its own; a permission is not a level.
        let mut draft = Draft::new(deepest, Vec::new(), &directory);
        let top = MAX_DEPTH.to_string();
        let more = body(json!({ "name": "more", "policies": [top] }));
        (draft.create_policy(&more, Form::Typed(PolicyKind::Resource))).unwrap();
        let more = body(json!({ "name": "again", "policies": [top] }));
        let refusal = draft.create_policy(&more, Form::Typed(PolicyKind::Aggregate));
        assert!(refusal.unwrap_err().message.contains("32 levels"));

        let users = |count: usize| -> Vec<Value> {
            let of = |i: usize| {
                json!({ "name": format!("u{i}"), "type": "user",
                                       "config": { "users": "[\"alice\"]" } })
            };
            (0..count).map(of).collect()
        };
        let started = std::time::Instant::now();
        let full = import(users(MAX_POLICIES)).unwrap();
        assert!(import(users(MAX_POLICIES + 1))
            .unwrap_err()
            .contains("at most"));
        assert!(import(chain(20_000)).unwrap_err().contains("at most"));
        // Linear: a fraction of a second, against minutes when each policy
        // looked at every other.
        let taken = started.elapsed();
        assert!(taken.as_secs() < 10, "{taken:?}");
        // As many links as there can be, and one more.
        let linked = |links: usize| -> Vec<Value> {
            let all: Vec<String> = (0..1_000).map(|i| format!("u{i}")).collect();
            let each = |i: usize| {
                let some = &all[..(links - 1_000 - 1_000 * i).min(1_000)];
                json!({ "name": format!("a{i}"), "type": "aggregate", "policies": some })
            };
            users(1_000).into_iter().chain((0..99).map(each)).collect()
        };
        let mut most = linked(MAX_LINKS);
        import(most.clone()).unwrap();
        most.push(json!({ "name": "more", "type": "user", "config": { "users": "[\"alice\"]" } }));
        assert!(import(most).unwrap_err().contains("100000 links"));

        let patterns = |count: usize| -> Vec<Value> {
            let of = |i: usize| {
                json!({ "name": format!("r{i}"), "type": "regex",
                        "config": { "targetClaim": "x", "pattern": format!("a{i}") } })
            };
            (0..count).map(of).collect()
        };
        import(patterns(MAX_PATTERNS)).unwrap();
        let error = import(patterns(MAX_PATTERNS + 1)).unwrap_err();
        assert!(error.contains("200 regex"), "{error}");

        let mut draft = Draft::new(full, Vec::new(), &directory);
        let more = body(json!({ "name": "more", "users": ["alice"] }));
        let refusal = draft.create_policy(&more, Form::Typed(PolicyKind::User));
        assert!(refusal.unwrap_err().message.contains("at most"));
    }

    #[test]
    fn how_much_there_is_comes_before_what_takes_long() {
        use super::super::MAX_PATTERNS;
        let directory = directory();
        let import = |body: Value| {
            let mut draft = Draft::new(empty(), Vec::new(), &directory);
            draft.import(&body).unwrap_err().message
        };
        let regex = |name: String, pattern: &str| {
            json!({ "name": name, "type": "regex",
                    "config": { "targetClaim": "x", "pattern": pattern } })
        };
        // One that is no pattern is not even compiled when there are too many.
        let wrong = regex("wrong".into(), "(");
        let more = (0..MAX_PATTERNS).map(|i| regex(format!("r{i}"), "a"));
        let error = import(json!({ "policies": [wrong.clone()] }));
        assert!(error.contains("not a regular expression"), "{error}");
        let all: Vec<Value> = [wrong].into_iter().chain(more).collect();
        let error = import(json!({ "policies": all }));
        assert!(error.contains("200 regex"), "{error}");

        // Nor are the scopes of its resources looked at.
        let about = json!({ "name": "about", "type": "scope",
                            "config": { "resources": "[\"r\"]", "scopes": "[\"b\"]" } });
        let body = |policies: Vec<Value>| {
            json!({ "scopes": [{ "name": "a" }, { "name": "b" }], "policies": policies,
                    "resources": [{ "name": "r", "scopes": [{ "name": "a" }] }] })
        };
        let error = import(body(vec![about.clone()]));
        assert!(error.contains("Scope [b] is not associated"), "{error}");
        let more = (0..=MAX_PATTERNS).map(|i| regex(format!("r{i}"), "a"));
        let error = import(body([about].into_iter().chain(more).collect()));
        assert!(error.contains("200 regex"), "{error}");
    }

    /// As many scopes and resources as there can be, or nearly: a second or
    /// two, against minutes when each looked through all the others.
    #[test]
    fn many_scopes_are_written_and_checked_in_one_pass() {
        let directory = directory();
        let scope = |i: usize| Scope {
            id: Uuid::from_u128(1_000_000 + i as u128),
            name: format!("s{i}"),
            display_name: None,
            icon_uri: None,
        };
        let mut settings = empty();
        settings.scopes = (0..MAX_SCOPES).map(scope).collect();
        let last: Vec<Uuid> = (settings.scopes.iter().rev())
            .take(MAX_PER_RESOURCE)
            .map(|scope| scope.id)
            .collect();
        let resource = |i: usize, owner: Owner, scopes: &[Uuid]| Resource {
            id: Uuid::from_u128(2_000_000 + i as u128),
            name: format!("r{i}"),
            display_name: None,
            kind: Some("album".into()),
            uris: Vec::new(),
            icon_uri: None,
            owner,
            owner_managed_access: false,
            attributes: None,
            scopes: scopes.to_vec(),
        };
        let mut resources: Vec<Resource> = (1..1_000)
            .map(|i| resource(i, Owner::Server, &last))
            .collect();
        let started = std::time::Instant::now();
        let exported = export(&settings, &resources, &directory);
        let written = exported["resources"][0]["scopes"].as_array().unwrap();
        assert_eq!(written.len(), MAX_PER_RESOURCE);
        let names = Names::new(&settings, &directory);
        let written: Vec<Value> = (resources.iter())
            .map(|resource| resource_json(resource, &names, true))
            .collect();
        assert_eq!(written[998]["scopes"][0]["name"], "s9999");

        // Permissions about one of somebody else, which has the scopes of all
        // of its type; every other one names no scope.
        let theirs = resource(0, Owner::User(uuid(40)), &[]);
        let about = theirs.id.to_string();
        resources.push(theirs);
        let policy = |i: usize| {
            let scopes = if i.is_multiple_of(2) {
                "[\"s9999\"]"
            } else {
                "[]"
            };
            json!({ "name": format!("p{i}"), "type": "scope",
                    "config": { "resources": json!([about]).to_string(), "scopes": scopes } })
        };
        let policies: Vec<Value> = (0..1_000).map(policy).collect();
        let mut draft = Draft::new(settings, resources, &directory);
        draft.import(&json!({ "policies": policies })).unwrap();
        let taken = started.elapsed();
        assert!(taken.as_secs() < 30, "{taken:?}");
    }

    #[test]
    fn something_gone_keeps_its_place_until_it_is_left_out() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&full()).unwrap();
        let mut settings = draft.settings;
        for policy in &mut settings.policies {
            for reference in &mut policy.references {
                reference.target = None;
            }
        }
        // Everything has something new under the old id by now.
        let named: Vec<Policy> = (settings.policies.iter())
            .filter(|policy| !policy.references.is_empty())
            .cloned()
            .collect();
        assert_eq!(named.len(), 5);
        for policy in &named {
            for form in [Form::Typed(policy.kind), Form::Generic] {
                let mut draft = Draft::new(settings.clone(), Vec::new(), &directory);
                let read = body(policy_json(policy, form));
                draft.policy(&read, form, Some(policy.id)).unwrap();
                assert_eq!(draft.settings.policy(policy.id), Some(policy), "{read:?}");
            }
        }
        let exported = export(&settings, &draft.resources, &directory);
        let mut again = Draft::new(settings.clone(), draft.resources.clone(), &directory);
        again.import(&exported).unwrap();
        for policy in &named {
            assert_eq!(again.settings.policy(policy.id), Some(policy));
        }

        // Named again it is the new one, and somewhere else there is none.
        let users = named.iter().find(|p| p.kind == PolicyKind::User).unwrap();
        let mut draft = Draft::new(settings, Vec::new(), &directory);
        let by_name = body(json!({ "name": "users", "users": ["alice"] }));
        let form = Form::Typed(PolicyKind::User);
        draft.policy(&by_name, form, Some(users.id)).unwrap();
        let written = draft.settings.policy(users.id).unwrap();
        assert_eq!(written.references[0].target, Some(Target::User(uuid(40))));
        let nobody = Directory::default();
        let mut elsewhere = Draft::new(empty(), Vec::new(), &nobody);
        let read = body(policy_json(users, form));
        let refusal = elsewhere.create_policy(&read, form).unwrap_err();
        assert!(refusal.message.contains("could not be found"));
    }

    #[test]
    fn a_name_is_taken_only_by_another() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&full()).unwrap();
        let album = body(json!({ "name": "album" }));
        assert!(draft.create_resource(&album).unwrap_err().conflict);
        let of_alice = body(json!({ "name": "album", "owner": { "id": "alice" } }));
        let theirs = draft.create_resource(&of_alice).unwrap();
        assert_eq!(draft.resources.last().unwrap().owner, Owner::User(uuid(40)));
        let moved = body(json!({ "name": "album", "owner": { "id": uuid(10) } }));
        assert!(draft.update_resource(&moved, theirs).is_err());
        let unnamed = body(json!({ "name": "x", "owner": { "name": "alice" } }));
        assert!(draft
            .create_resource(&unnamed)
            .unwrap_err()
            .message
            .contains("owner"));
        let users = body(json!({ "name": "users", "users": ["alice"] }));
        let refusal = draft
            .create_policy(&users, Form::Typed(PolicyKind::User))
            .unwrap_err();
        assert!(refusal.conflict);
    }

    #[test]
    fn roles_are_read_from_the_claims_of_a_token() {
        let claims = body(json!({
            "realm_access": { "roles": ["reader", "editor", "owner"] },
            "resource_access": { "web": { "roles": ["reader"] } }
        }));
        let roles = directory().roles_in(&claims);
        let expected = [Target::Role(uuid(1)), Target::MembershipRole(Role::Owner)];
        assert_eq!(roles, HashSet::from(expected));
    }

    #[test]
    fn mentioned_query_reads_all_mentioned_owners_at_once() {
        let users = BTreeSet::from([uuid(40), uuid(41)]);
        let payload = json!({
            "resources": [
                { "name": "album", "owner": { "id": "alice" } },
                { "name": "notes", "owner": { "id": uuid(41) } }
            ]
        });
        let query = mentioned_query(&payload, &users).expect("query");
        assert_eq!(query.owner, None);
        assert_eq!(query.mentioned_owners, vec![uuid(40), uuid(41)]);
        assert_eq!(query.mentioned, Some(vec!["album".into(), "notes".into()]));
        assert!(mentioned_query(&json!({}), &users).is_none());
    }

    #[test]
    fn typed_query_includes_types_of_newly_imported_user_resources() {
        let directory = directory();
        let existing_user = Resource {
            id: uuid(70),
            name: "existing".into(),
            display_name: None,
            kind: None,
            uris: Vec::new(),
            icon_uri: None,
            owner: Owner::User(uuid(40)),
            owner_managed_access: false,
            attributes: None,
            scopes: Vec::new(),
        };
        let payload = json!({
            "resources": [
                { "name": "new-user", "type": "album", "owner": { "name": "alice" } },
                { "name": "new-server", "type": "server-only", "owner": { "id": "web" } },
                { "_id": uuid(70), "name": "existing", "type": "retyped" }
            ]
        });
        let query = typed_query(&[existing_user], Some((&payload, &directory, "client-web")))
            .expect("query");
        assert_eq!(query.owner, Some(Owner::Server));
        assert_eq!(query.kinds, Some(vec!["album".into(), "retyped".into()]));
        // Server-owned resources alone do not ask for typed server resources.
        let server_only = json!({
            "resources": [
                { "name": "new-server", "type": "server-only", "owner": { "id": "web" } }
            ]
        });
        assert!(typed_query(&[], Some((&server_only, &directory, "client-web"))).is_none());
    }
}
