//! Keycloak's JSON for the settings of a resource server, both ways.
//!
//! [`Draft`] turns representations into [`Change`]s. What a representation
//! says and this server would not do is refused, never dropped: a permission
//! short of one of its policies would grant what the original denies.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::evaluate::{parse_date, whole_match, GroupNode, TIME_PARTS};
use super::uri::invalid_template;
use super::{
    Change, Enforcement, Logic, Owner, Policy, PolicyKind, Reference, Resource, ResourceServer,
    Scope, Settings, Strategy, Target,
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

    pub fn username(&self, id: Uuid) -> Option<&str> {
        self.users
            .iter()
            .find(|(user, _)| *user == id)
            .map(|(_, name)| name.as_str())
    }

    fn client_scope(&self, text: &str) -> Option<Uuid> {
        let id = Uuid::parse_str(text).ok();
        self.client_scopes
            .iter()
            .find(|(scope, name)| Some(*scope) == id || name == text)
            .map(|(scope, _)| *scope)
    }

    /// The roles a token names in `realm_access` and `resource_access`.
    pub fn roles_in(&self, claims: &Map<String, Value>) -> HashSet<Target> {
        let names = |access: Option<&Value>| -> Vec<String> {
            access
                .and_then(|access| access.get("roles"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|name| name.as_str().map(str::to_string))
                .collect()
        };
        let realm = names(claims.get("realm_access"));
        let clients = claims.get("resource_access").and_then(Value::as_object);
        self.roles
            .iter()
            .filter(|role| match &role.client {
                None => realm.contains(&role.name),
                Some(client) => clients
                    .and_then(|clients| clients.get(client))
                    .is_some_and(|access| names(Some(access)).contains(&role.name)),
            })
            .map(|role| role.target.clone())
            .collect()
    }
}

/// Why a representation is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// A name is taken: 409. Otherwise 400.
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
    for value in values {
        let Some(text) = value.as_str() else {
            return invalid(format!("{name} must be a list of strings"));
        };
        if !text.is_empty() && !out.iter().any(|other| other == text) {
            out.push(text.to_string());
        }
    }
    Ok(out)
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

/// The names and ids of resources a representation mentions, for its reader
/// to load before a [`Draft`].
pub fn mentioned_resources(body: &Value) -> Vec<String> {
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

/// Changes to a resource server being put together. What was read stays
/// valid for what comes after it, so a whole import is one draft.
#[derive(Debug)]
pub struct Draft<'a> {
    directory: &'a Directory,
    pub settings: Settings,
    /// The resources at hand: those mentioned, and the resource server's own
    /// of the same types.
    pub resources: Vec<Resource>,
    pub changes: Vec<Change>,
}

impl<'a> Draft<'a> {
    pub fn new(settings: Settings, resources: Vec<Resource>, directory: &'a Directory) -> Self {
        Self {
            directory,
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
        // A policy comes after the ones it applies, in whatever order they
        // are given.
        let mut left: Vec<&Body> = Vec::new();
        for policy in list(body, "policies")?.into_iter().flatten() {
            left.push(object(policy, "policy")?);
        }
        let mut names = HashSet::new();
        for policy in &left {
            let name = name_of(policy, "policy")?;
            if !names.insert(name.clone()) {
                return invalid(format!("Policy with name [{name}] is defined twice"));
            }
        }
        while !left.is_empty() {
            let waiting: Vec<String> = left
                .iter()
                .map(|policy| name_of(policy, "policy"))
                .collect::<Result<_, _>>()?;
            let (now, later): (Vec<&Body>, Vec<&Body>) = left.iter().partition(|policy| {
                applied(policy).is_ok_and(|names| {
                    names
                        .unwrap_or_default()
                        .iter()
                        .all(|n| !waiting.contains(n))
                })
            });
            if now.is_empty() {
                for policy in &later {
                    applied(policy)?;
                }
                return invalid(format!("Circular reference found [{}].", waiting[0]));
            }
            for policy in now {
                self.policy(policy, Form::Generic, None)?;
            }
            left = later;
        }
        Ok(())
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
        let same_name = self.settings.scopes.iter().find(|s| s.name == name);
        let existing = target.or_else(|| {
            let same_id = self.settings.scopes.iter().find(|s| Some(s.id) == given);
            same_id.or(same_name).map(|scope| scope.id)
        });
        if same_name.is_some_and(|scope| Some(scope.id) != existing) {
            return Err(taken("Scope", &name));
        }
        let scope = Scope {
            id: existing.or(given).unwrap_or_else(Uuid::new_v4),
            name,
            display_name: text(body, "displayName")?,
            icon_uri: text(body, "iconUri")?,
        };
        self.settings.scopes.retain(|other| other.id != scope.id);
        self.settings.scopes.push(scope.clone());
        let id = scope.id;
        self.changes.push(Change::PutScope(scope));
        Ok(id)
    }

    /// A new resource. Its id or name being taken is a conflict.
    pub fn create_resource(&mut self, body: &Body) -> Result<Uuid, Refusal> {
        let name = name_of(body, "resource")?;
        let owner = self.owner(body, false)?.unwrap_or(Owner::Server);
        let given = self.resource_id(body)?;
        if (self.resources.iter())
            .any(|r| Some(r.id) == given || (r.name == name && r.owner == owner))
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
        let existing = self
            .resources
            .iter()
            .find(|r| match target {
                Some(target) => r.id == target,
                None => Some(r.id) == given || (r.name == name && r.owner == wanted),
            })
            .cloned();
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
        if (self.resources.iter()).any(|r| r.id != id && r.name == name && r.owner == owner) {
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
            None | Some(Value::Null) => existing.map(|r| r.attributes).unwrap_or_default(),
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
                attributes
            }
            Some(_) => return invalid("attributes must be an object"),
        };
        let mut scopes = Vec::new();
        for field in ["scopes", "resource_scopes"] {
            for scope in list(body, field)?.into_iter().flatten() {
                let scope = self.scope_of_resource(scope)?;
                if !scopes.contains(&scope) {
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
        self.resources.retain(|other| other.id != id);
        self.resources.push(resource.clone());
        self.changes.push(Change::PutResource(resource));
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
        let known = self.settings.scopes.iter().find(|scope| {
            given.as_ref() == Some(&scope.id.to_string()) || name.as_ref() == Some(&scope.name)
        });
        match known {
            Some(scope) => Ok(scope.id),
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
        if (self.directory.client(&text)).is_some_and(|client| client.client_id == *own) {
            return Ok(Some(Owner::Server));
        }
        match self.directory.user(&text) {
            Some(user) => Ok(Some(Owner::User(user))),
            None => invalid(
                "Owner must be a valid username or user identifier. If the resource server, the \
                 client id or null.",
            ),
        }
    }

    /// Remove a resource. A permission left without any resource goes too:
    /// it would speak of every resource instead of none.
    pub fn delete_resource(&mut self, id: Uuid) {
        for policy in &mut self.settings.policies {
            let before = policy.resources.len();
            policy.resources.retain(|resource| *resource != id);
            if policy.resources.len() == before {
                continue;
            }
            self.changes.push(if policy.resources.is_empty() {
                Change::DeletePolicy(policy.id)
            } else {
                Change::PutPolicy(policy.clone())
            });
        }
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

    /// Remove a policy. What applied it goes on without it, and without any
    /// other denies.
    pub fn delete_policy(&mut self, id: Uuid) {
        self.settings.policies.retain(|policy| policy.id != id);
        self.changes.push(Change::DeletePolicy(id));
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

        if kind == PolicyKind::Uma {
            return invalid(ONLY_ITS_OWNER);
        }
        let name = name_of(body, "policy")?;
        let given = id(body, "id")?;
        let same_name = self.settings.policies.iter().find(|p| p.name == name);
        let existing = match target {
            Some(target) => self.settings.policy(target),
            None => given.and_then(|id| self.settings.policy(id)).or(same_name),
        }
        .cloned();
        if same_name.is_some_and(|p| Some(p.id) != existing.as_ref().map(|e| e.id)) {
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
        self.details(body, config, form, &mut policy)?;
        self.check(&policy)?;

        self.settings.policies.retain(|other| other.id != policy.id);
        self.settings.policies.push(policy.clone());
        let id = policy.id;
        self.changes.push(Change::PutPolicy(policy));
        Ok(id)
    }

    /// A new policy. Its id or name being taken is a conflict.
    pub fn create_policy(&mut self, body: &Body, form: Form) -> Result<Uuid, Refusal> {
        let name = name_of(body, "policy")?;
        let given = id(body, "id")?;
        if (self.settings.policies.iter()).any(|p| p.name == name || Some(p.id) == given) {
            return Err(policy_taken(&name));
        }
        self.policy(body, form, None)
    }

    /// Write what the owner of `resource` shares of it: over `target`, or as
    /// a new permission (`UserManagedPermissionRepresentation`).
    pub fn share(
        &mut self,
        body: &Body,
        resource: &Resource,
        target: Option<Uuid>,
    ) -> Result<Uuid, Refusal> {
        only(
            body,
            "permission",
            &[
                "id",
                "name",
                "description",
                "type",
                "logic",
                "decisionStrategy",
                "scopes",
                "resources",
                "resourceType",
                "roles",
                "groups",
                "clients",
                "users",
                "condition",
            ],
        )?;
        if filled(body, "condition")?.is_some() {
            return invalid("condition: JavaScript policies are not supported");
        }
        if filled(body, "resourceType")?.is_some() {
            return invalid("Resource type cannot be set on a user-managed permission");
        }
        if filled(body, "type")?.is_some_and(|kind| kind != PolicyKind::Uma.as_str()) {
            return invalid("The type of a user-managed permission is uma");
        }
        if one_of(body, "logic", Logic::parse)? == Some(Logic::Negative) {
            return invalid("A uma policy cannot have NEGATIVE logic");
        }
        let given = id(body, "id")?;
        if target.is_none() && given.is_some() {
            return invalid("Newly created uma policies should not have an id");
        }
        if given.is_some() && given != target {
            return invalid("The id of a permission cannot be changed");
        }
        for named in strings(
            list(body, "resources")?.map_or(&[], Vec::as_slice),
            "resources",
        )? {
            if named != resource.id.to_string() && named != resource.name {
                return invalid("A user-managed permission is about its own resource only");
            }
        }
        let name = name_of(body, "permission")?;
        if (self.settings.policies.iter()).any(|p| p.name == name && Some(p.id) != target) {
            return Err(policy_taken(&name));
        }
        let mut policy = Policy {
            id: target.unwrap_or_else(Uuid::new_v4),
            name,
            description: text(body, "description")?,
            kind: PolicyKind::Uma,
            logic: Logic::Positive,
            strategy: one_of(body, "decisionStrategy", Strategy::parse)?.unwrap_or_default(),
            resource_type: None,
            references: Vec::new(),
            settings: BTreeMap::new(),
            resources: vec![resource.id],
            scopes: Vec::new(),
            policies: Vec::new(),
        };
        let names = |field: &str| -> Result<Vec<String>, Refusal> {
            strings(list(body, field)?.map_or(&[], Vec::as_slice), field)
        };
        for text in names("scopes")? {
            let known = (self.settings.scopes.iter())
                .find(|scope| scope.name == text || scope.id.to_string() == text)
                .filter(|scope| resource.scopes.contains(&scope.id));
            match known {
                Some(scope) if policy.scopes.contains(&scope.id) => {}
                Some(scope) => policy.scopes.push(scope.id),
                None => return invalid(format!("Scope [{text}] is not one of the resource's")),
            }
        }
        if policy.scopes.is_empty() {
            policy.scopes = resource.scopes.clone();
        }
        for text in names("roles")? {
            let Some(role) = self.directory.role(&text) else {
                return invalid(format!("Role [{text}] could not be found"));
            };
            add_reference(&mut policy, "Role", &text, role.target.clone(), false)?;
        }
        for text in names("groups")? {
            let path = format!("/{}", text.trim_start_matches('/'));
            let mut found = (self.directory.groups.iter())
                .filter(|group| group.path == path || group.id.to_string() == text);
            let (Some(group), None) = (found.next(), found.next()) else {
                return invalid(format!("Group [{text}] could not be found"));
            };
            add_reference(&mut policy, "Group", &text, Target::Group(group.id), false)?;
        }
        for text in names("clients")? {
            let Some(client) = self.directory.client(&text) else {
                return invalid(format!("Client [{text}] could not be found"));
            };
            let client = Target::Client(client.client_id.clone());
            add_reference(&mut policy, "Client", &text, client, false)?;
        }
        for text in names("users")? {
            let Some(user) = self.directory.user(&text) else {
                return invalid(format!("User [{text}] could not be found"));
            };
            add_reference(&mut policy, "User", &text, Target::User(user), false)?;
        }
        if policy.references.is_empty() {
            return invalid(
                "A user-managed permission must name roles, groups, clients or users it is for",
            );
        }
        self.settings.policies.retain(|other| other.id != policy.id);
        self.settings.policies.push(policy.clone());
        let id = policy.id;
        self.changes.push(Change::PutPolicy(policy));
        Ok(id)
    }

    fn links(&self, body: &Body, config: &Body, policy: &mut Policy) -> Result<(), Refusal> {
        if let Some(names) = listed(body, config, "resources", "resources")? {
            policy.resources.clear();
            for name in names {
                let by_id = |r: &&Resource| r.id.to_string() == name;
                let by_name = |r: &&Resource| r.name == name && r.owner == Owner::Server;
                let found = (self.resources.iter().find(by_id))
                    .or_else(|| self.resources.iter().find(by_name));
                match found {
                    Some(resource) if policy.resources.contains(&resource.id) => {}
                    Some(resource) => policy.resources.push(resource.id),
                    None => {
                        return invalid(format!(
                            "Resource with id or name [{name}] does not exist or is not owned by \
                             the resource server"
                        ))
                    }
                }
            }
        }
        if let Some(names) = listed(body, config, "scopes", "scopes")? {
            policy.scopes.clear();
            for name in names {
                match (self.settings.scopes.iter())
                    .find(|s| s.id.to_string() == name || s.name == name)
                {
                    Some(scope) if policy.scopes.contains(&scope.id) => {}
                    Some(scope) => policy.scopes.push(scope.id),
                    None => {
                        return invalid(format!("Scope with id or name [{name}] does not exist"))
                    }
                }
            }
        }
        if let Some(names) = listed(body, config, "policies", "applyPolicies")? {
            policy.policies.clear();
            for name in names {
                match (self.settings.policies.iter())
                    .find(|p| p.id.to_string() == name || p.name == name)
                {
                    Some(other) if policy.policies.contains(&other.id) => {}
                    Some(other) => policy.policies.push(other.id),
                    None => {
                        return invalid(format!("Policy with id or name [{name}] does not exist"))
                    }
                }
            }
        }
        Ok(())
    }

    /// The settings and references of the policy's kind.
    fn details(
        &self,
        body: &Body,
        config: &Body,
        form: Form,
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
        match policy.kind {
            PolicyKind::Role => {
                for entry in given.named("roles")? {
                    let (text, required) = entry_of(&entry, "role", "id", "required")?;
                    let Some(role) = self.directory.role(&text) else {
                        return invalid(format!("Role [{text}] could not be found"));
                    };
                    add_reference(policy, "Role", &role.name, role.target.clone(), required)?;
                }
                if given.flag("fetchRoles")? {
                    policy.settings.insert("fetchRoles".into(), "true".into());
                }
            }
            PolicyKind::Client => {
                for text in strings(&given.named("clients")?, "clients")? {
                    let Some(client) = self.directory.client(&text) else {
                        return invalid(format!("Client [{text}] could not be found"));
                    };
                    let target = Target::Client(client.client_id.clone());
                    add_reference(policy, "Client", &client.name, target, false)?;
                }
            }
            PolicyKind::User => {
                for text in strings(&given.named("users")?, "users")? {
                    let Some(user) = self.directory.user(&text) else {
                        return invalid(format!("User [{text}] could not be found"));
                    };
                    add_reference(policy, "User", &text, Target::User(user), false)?;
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
                    let mut found = self.directory.groups.iter().filter(|group| match &id {
                        Some(id) => group.id.to_string() == *id,
                        None => Some(&group.path) == path.as_ref(),
                    });
                    let group = found.next();
                    let (Some(group), None) = (group, found.next()) else {
                        return invalid(format!("Group [{text}] could not be found"));
                    };
                    let children = flag(entry, "extendChildren")?.unwrap_or(false);
                    add_reference(policy, "Group", &text, Target::Group(group.id), children)?;
                }
                if let Some(claim) = given.text("groupsClaim")? {
                    policy.settings.insert("groupsClaim".into(), claim);
                }
            }
            PolicyKind::ClientScope => {
                for entry in given.named("clientScopes")? {
                    let (text, required) = entry_of(&entry, "client scope", "id", "required")?;
                    let Some(scope) = self.directory.client_scope(&text) else {
                        return invalid(format!("Client scope [{text}] could not be found"));
                    };
                    let target = Target::ClientScope(scope);
                    add_reference(policy, "Client scope", &text, target, required)?;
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
                if whole_match(&policy.settings["pattern"]).is_err() {
                    return invalid(
                        "The pattern is not a regular expression this server can evaluate: \
                         look-around and back-references are not supported",
                    );
                }
                if given.flag("targetContextAttributes")? {
                    (policy.settings).insert("targetContextAttributes".into(), "true".into());
                }
            }
            PolicyKind::Aggregate | PolicyKind::Resource | PolicyKind::Scope | PolicyKind::Uma => {}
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

    /// What holds for the policy as a whole.
    fn check(&self, policy: &Policy) -> Result<(), Refusal> {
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
            let Some(applied) = self.settings.policy(*id) else {
                continue;
            };
            if applied.kind.is_permission() {
                return invalid(format!("[{}] is a permission, not a policy", applied.name));
            }
            if self.reaches(applied, policy.id, &mut HashSet::new()) {
                return invalid(format!("Circular reference found [{}].", policy.name));
            }
        }
        if policy.resource_type.is_some() || policy.resources.is_empty() {
            return Ok(());
        }
        let resources: Vec<&Resource> = (self.resources.iter())
            .filter(|resource| policy.resources.contains(&resource.id))
            .collect();
        for scope in &policy.scopes {
            let has = |resource: &Resource| resource.scopes.contains(scope);
            let covered = resources.iter().any(|resource| {
                has(resource)
                    || (resource.kind.is_some()
                        && resource.owner != Owner::Server
                        && self.resources.iter().any(|other| {
                            other.owner == Owner::Server
                                && other.kind == resource.kind
                                && has(other)
                        }))
            });
            if !covered {
                let name = self.settings.scope(*scope).map_or("", |s| s.name.as_str());
                return invalid(format!(
                    "Scope [{name}] is not associated with any of the resources set to the \
                     permission"
                ));
            }
        }
        Ok(())
    }

    fn reaches(&self, from: &Policy, target: Uuid, seen: &mut HashSet<Uuid>) -> bool {
        from.id == target
            || (seen.insert(from.id)
                && from.policies.iter().any(|id| {
                    (self.settings.policy(*id)).is_some_and(|p| self.reaches(p, target, seen))
                }))
    }
}

const ONLY_ITS_OWNER: &str =
    "A uma policy is written by the owner of its resource, through the Protection API";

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

fn add_reference(
    policy: &mut Policy,
    what: &str,
    name: &str,
    target: Target,
    flag: bool,
) -> Result<(), Refusal> {
    let target = Some(target);
    if policy.references.iter().any(|other| other.target == target) {
        return invalid(format!("{what} can't be specified multiple times - {name}"));
    }
    policy.references.push(Reference { target, flag });
    Ok(())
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
        PolicyKind::Aggregate | PolicyKind::Resource | PolicyKind::Scope | PolicyKind::Uma => {
            Vec::new()
        }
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

/// A `ResourceRepresentation`; `deep`: with its scopes and attributes.
pub fn resource_json(
    resource: &Resource,
    settings: &Settings,
    directory: &Directory,
    deep: bool,
) -> Value {
    let owner = match resource.owner {
        Owner::Server => (directory.clients.iter())
            .find(|client| client.client_id == settings.server.client_id)
            .map(|client| json!({ "id": client.id, "name": client.name })),
        Owner::User(id) => Some(json!({ "id": id, "name": directory.username(id) })),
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
        let scopes = resource.scopes.iter().filter_map(|id| settings.scope(*id));
        value["scopes"] = scopes.map(scope_json).collect();
        value["attributes"] = json!(resource.attributes);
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

/// How the things a policy names are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Id,
    Name,
}

/// The settings of a policy by its typed fields.
fn details_json(policy: &Policy, directory: &Directory, by: By) -> Map<String, Value> {
    let targets = policy
        .references
        .iter()
        .filter_map(|reference| Some((reference.target.as_ref()?, reference.flag)));
    let text = |id: &dyn std::fmt::Display, name: &str| match by {
        By::Id => id.to_string(),
        By::Name => name.to_string(),
    };
    let mut values = Vec::new();
    for (target, flag) in targets {
        values.extend(match target {
            Target::MembershipRole(_) | Target::Role(_) => (directory.roles.iter())
                .find(|r| r.target == *target)
                .map(|role| {
                    let name = match &role.client {
                        Some(client) => format!("{client}/{}", role.name),
                        None => role.name.clone(),
                    };
                    json!({ "id": text(&role.id, &name), "required": flag })
                }),
            Target::Client(id) => (directory.clients.iter())
                .find(|client| client.client_id == *id)
                .map(|client| json!(text(&client.id, &client.name))),
            Target::User(id) => match by {
                By::Id => Some(json!(id)),
                By::Name => directory.username(*id).map(|name| json!(name)),
            },
            Target::Group(id) => (directory.groups.iter())
                .find(|g| g.id == *id)
                .map(|group| match by {
                    By::Id => json!({ "id": id, "extendChildren": flag }),
                    By::Name => json!({ "path": group.path, "extendChildren": flag }),
                }),
            Target::ClientScope(id) => (directory.client_scopes.iter())
                .find(|(scope, _)| scope == id)
                .map(|(id, name)| json!({ "id": text(id, name), "required": flag })),
        });
    }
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
fn config_json(policy: &Policy, directory: &Directory, by: By) -> Map<String, Value> {
    let mut config: Map<String, Value> = details_json(policy, directory, by)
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
pub fn policy_json(policy: &Policy, directory: &Directory, form: Form) -> Value {
    let mut value = policy_base(policy);
    match form {
        Form::Generic => value["config"] = config_json(policy, directory, By::Id).into(),
        Form::Typed(_) => {
            for (name, content) in details_json(policy, directory, By::Id) {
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

/// What an owner shares, by names, as [`Draft::share`] reads it back.
pub fn shared_policy_json(policy: &Policy, settings: &Settings, directory: &Directory) -> Value {
    let mut value = policy_base(policy);
    value["scopes"] = (policy.scopes.iter())
        .filter_map(|id| settings.scope(*id))
        .map(|scope| scope.name.clone())
        .collect();
    let mut named: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for target in policy.references.iter().filter_map(|r| r.target.as_ref()) {
        let (list, name) = match target {
            Target::Role(_) | Target::MembershipRole(_) => (
                "roles",
                (directory.roles.iter())
                    .find(|role| role.target == *target)
                    .map(|role| match &role.client {
                        Some(client) => format!("{client}/{}", role.name),
                        None => role.name.clone(),
                    }),
            ),
            Target::Group(id) => (
                "groups",
                (directory.groups.iter())
                    .find(|group| group.id == *id)
                    .map(|group| group.path.clone()),
            ),
            Target::Client(id) => ("clients", directory.name_of(id).map(str::to_string)),
            Target::User(id) => ("users", directory.username(*id).map(str::to_string)),
            Target::ClientScope(_) => continue,
        };
        named.entry(list).or_default().extend(name);
    }
    for (list, names) in named {
        value[list] = json!(names);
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
    let mut value = server_json(&settings.server);
    value["scopes"] = (settings.scopes.iter())
        .map(|scope| without_id(scope_json(scope), "id"))
        .collect();
    value["resources"] = resources
        .iter()
        .map(|resource| {
            let mut value = resource_json(resource, settings, directory, true);
            match resource.owner {
                Owner::Server => value = without_id(without_id(value, "owner"), "_id"),
                // It keeps its id, the only way a permission can name it.
                Owner::User(id) => value["owner"] = json!({ "name": directory.username(id) }),
            }
            value["scopes"] = (resource.scopes.iter())
                .filter_map(|id| settings.scope(*id))
                .map(|scope| json!({ "name": scope.name }))
                .collect();
            value
        })
        .collect();
    let (permissions, policies): (Vec<&Policy>, Vec<&Policy>) =
        // What owners share is theirs, and is not part of an export.
        (settings.policies.iter())
            .filter(|policy| policy.kind != PolicyKind::Uma)
            .partition(|policy| policy.kind.is_permission());
    value["policies"] = (policies.into_iter().chain(permissions))
        .map(|policy| {
            let mut value = without_id(policy_base(policy), "id");
            let mut config = config_json(policy, directory, By::Name);
            if !policy.resources.is_empty() {
                let by_name = |id| {
                    let resource = resources.iter().find(|r| r.id == id)?;
                    // Only the resource server's own are found by name.
                    Some(match resource.owner {
                        Owner::Server => resource.name.clone(),
                        Owner::User(_) => resource.id.to_string(),
                    })
                };
                config.insert("resources".into(), names(&policy.resources, &by_name));
            }
            if !policy.scopes.is_empty() {
                let by_name = |id| settings.scope(id).map(|scope| scope.name.clone());
                config.insert("scopes".into(), names(&policy.scopes, &by_name));
            }
            if !policy.policies.is_empty() {
                let by_name = |id| settings.policy(id).map(|policy| policy.name.clone());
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
                let written = body(policy_json(&policy, &directory, form));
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
        let time = policy_json(time.unwrap(), &directory, Form::Typed(PolicyKind::Time));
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
    fn a_permission_never_gets_wider_by_a_deletion() {
        let directory = directory();
        let mut draft = Draft::new(empty(), Vec::new(), &directory);
        draft.import(&full()).unwrap();
        draft.changes.clear();
        let album = draft
            .resources
            .iter()
            .find(|r| r.name == "album")
            .unwrap()
            .id;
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
        draft.delete_resource(album);
        assert_eq!(
            draft.changes,
            [Change::DeletePolicy(about), Change::DeleteResource(album)]
        );
        draft.changes.clear();
        draft.delete_scope(view);
        assert_eq!(
            draft.changes,
            [Change::DeletePolicy(about), Change::DeleteScope(view)]
        );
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
}
