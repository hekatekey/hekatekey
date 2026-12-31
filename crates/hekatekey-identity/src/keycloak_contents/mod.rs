//! What a RealmRepresentation holds (its clients, roles, groups, users, ...)
//! read by the rules of the Admin API: every item is one its own route would
//! create, or the whole is refused with the items that are not. Zero I/O.
//!
//! - What is not supported is refused, and listed in one place
//!   ([`not_supported`]).
//! - What every realm of Keycloak has is left out only when it is the same as
//!   Keycloak's ([`stock`]); changed, it is refused.
//! - A refusal names items and fields, never their values: a representation
//!   carries secrets and password hashes.
//!
//! `hekatekey import-keycloak` is lenient instead ([`crate::keycloak_import`]): it
//! writes what it can and reports the rest.

mod limits;
mod not_supported;
mod organizations;
pub mod partial;
mod providers;
mod roles;
mod stock;
#[cfg(test)]
mod tests;
mod users;

pub use limits::{MAX_ITEMS, MAX_LINKS, MAX_SECRETS};
pub use organizations::{NewOrganization, NewOrganizationDomain, NewOrganizationMember};
pub use providers::{unmapped, Unmapped};
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::client_scope;
use crate::keycloak_admin_roles::{AdminRole, REALM_MANAGEMENT};
use crate::keycloak_auth_flows::{self, ImportedFlows};
use crate::keycloak_default_roles::{OFFLINE_ACCESS, UMA_AUTHORIZATION};
use crate::keycloak_import::{
    PlannedDefaultRoleComposites, PlannedGroup, PlannedRole, PlannedSamlClient,
    PlannedScopeMapping, PlannedServiceAccount, PlannedUser,
};
use crate::keycloak_realm;
use crate::keycloak_representation::client::{self, ClientParts};
use crate::keycloak_representation::{
    flag, mapper, profile, scope, string, type_fields, Kind, Refusal,
};
use crate::keycloak_storage::{service_account_username, MAX_DEFAULT_GROUPS};
use crate::ldap::component::STORAGE_PROVIDER;
use crate::oauth_client::{validate_metadata, ClientMetadata, RegistrationPolicy};
use crate::protocol_mapper::{ProtocolMapper, OPENID_CONNECT};
use crate::saml::keycloak as saml_client;

use not_supported::Of;
use stock::Stock;

/// How many of the parts left out are told, and how long each may be.
const MAX_TOLD: usize = 200;
const MAX_TOLD_LENGTH: usize = 160;

pub const USER_PROFILE_PROVIDER: &str = "org.keycloak.userprofile.UserProfileProvider";
pub const USER_PROFILE_CONFIG: &str = "kc.user.profile.config";

/// A client scope to create.
#[derive(Clone, Debug, PartialEq)]
pub struct NewScope {
    pub name: String,
    pub representation: Value,
    /// Whether it is one of the realm's default (`Some(false)`) or optional
    /// (`Some(true)`) scopes.
    pub optional: Option<bool>,
    pub mappers: Vec<ProtocolMapper>,
}

/// The client scopes of a client, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeNames {
    pub default: Vec<String>,
    pub optional: Vec<String>,
}

/// An OpenID Connect client to create.
#[derive(Clone)]
pub struct NewClient {
    /// Keycloak's `clientId`.
    pub client_id: String,
    pub parts: ClientParts,
    pub enabled: bool,
    /// The secret it is given; `None` where one is generated, or none used.
    pub secret: Option<Zeroizing<String>>,
    /// `None` for the realm's default and optional scopes.
    pub scopes: Option<ScopeNames>,
    pub mappers: Vec<ProtocolMapper>,
    /// Its `authorizationSettings`, when `authorizationServicesEnabled` is true.
    pub authorization: Option<Value>,
}

/// A user to create.
#[derive(Clone)]
pub struct NewUser {
    pub user: PlannedUser,
    /// A password in clear, to be hashed.
    pub password: Option<Zeroizing<String>>,
}

/// An identity provider to create, as its own route reads it.
#[derive(Clone)]
pub struct NewProvider {
    pub alias: String,
    pub representation: Map<String, Value>,
}

/// What a realm starts with.
#[derive(Clone, Default)]
pub struct Contents {
    pub scopes: Vec<NewScope>,
    pub roles: Vec<PlannedRole>,
    pub default_role_composites: PlannedDefaultRoleComposites,
    pub groups: Vec<PlannedGroup>,
    pub default_groups: Vec<String>,
    pub clients: Vec<NewClient>,
    pub saml_clients: Vec<PlannedSamlClient>,
    pub users: Vec<NewUser>,
    pub service_accounts: Vec<PlannedServiceAccount>,
    pub scope_mappings: Vec<PlannedScopeMapping>,
    pub identity_providers: Vec<NewProvider>,
    pub organizations: Vec<NewOrganization>,
    /// Normalized identity provider mapper records stored under `_hkIdpMappers`.
    pub identity_provider_mappers: Vec<Value>,
    /// Validated custom authentication flows, authenticator configs, and flow bindings.
    pub authentication_flows: ImportedFlows,
    /// The configuration of its user profile, when it is not Keycloak's.
    pub user_profile: Option<Value>,
    pub left_out: LeftOut,
}

/// What was in the representation and is not in the realm: fields and names
/// of its configuration, never of its users, and how many times each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOut(BTreeMap<String, usize>);

impl LeftOut {
    fn add(&mut self, what: String) {
        *self.0.entry(what).or_default() += 1;
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, what: &str) -> bool {
        self.0.contains_key(what)
    }

    /// As it is told, in the log and in the audit event.
    pub fn told(&self) -> Vec<String> {
        let mut told: Vec<String> = self
            .0
            .iter()
            .take(MAX_TOLD)
            .map(|(what, times)| {
                let mut shown: String = what.chars().take(MAX_TOLD_LENGTH).collect();
                if shown.len() < what.len() {
                    shown.push_str("...");
                }
                match times {
                    1 => shown,
                    times => format!("{shown} ({times} times)"),
                }
            })
            .collect();
        let more = self.0.len().saturating_sub(MAX_TOLD);
        if more > 0 {
            told.push(format!("and {more} more"));
        }
        told
    }
}

/// What the new realm goes by.
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub realm: &'a str,
    /// What an administrator of the realm registers clients under.
    pub registration: &'a RegistrationPolicy,
    /// Whether the realm follows a FAPI profile.
    pub fapi: bool,
    /// `registrationEmailAsUsername`: a user goes by the email.
    pub email_as_username: bool,
}

/// Why a representation is refused: every item, never its values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    pub invalid: Vec<String>,
    /// Two items that cannot both be.
    pub conflicts: Vec<String>,
    pub unsupported: Vec<String>,
}

impl Refused {
    fn is_empty(&self) -> bool {
        self.invalid.is_empty() && self.conflicts.is_empty() && self.unsupported.is_empty()
    }

    fn invalid(&mut self, subject: &str, message: &str) {
        self.invalid.push(format!("{subject}: {message}"));
    }

    fn conflict(&mut self, subject: &str, message: &str) {
        self.conflicts.push(format!("{subject}: {message}"));
    }

    fn unsupported(&mut self, subject: &str, message: &str) {
        self.unsupported.push(format!("{subject}: {message}"));
    }

    fn refusal(&mut self, subject: &str, refusal: &Refusal) {
        let message = without_values(refusal.message());
        match refusal {
            Refusal::Invalid(_) => self.invalid(subject, &message),
            Refusal::Unsupported(_) => self.unsupported(subject, &message),
            Refusal::Conflict(_) => self.conflict(subject, &message),
        }
    }
}

/// `message` with what it quotes left out: the rules of single items quote
/// the value they refuse.
pub fn without_values(message: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in message.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => {
                if !quoted {
                    out.push_str("\"...\"");
                }
                quoted = !quoted;
            }
            _ if !quoted => out.push(c),
            _ => {}
        }
    }
    out
}

/// The parts of a representation, read one after the other.
struct Reader<'a> {
    body: &'a Map<String, Value>,
    rules: Rules<'a>,
    stock: Stock,
    contents: Contents,
    refused: Refused,
    /// Where what others name is in `contents`.
    scopes: BTreeMap<String, usize>,
    clients: BTreeSet<String>,
    /// OIDC clients (existing or being created) eligible for OAuth consent grants.
    oidc_clients: BTreeSet<String>,
    /// The clients with a service account.
    accounts: BTreeSet<String>,
    roles: BTreeMap<roles::RoleKey, usize>,
    /// Those the realm has already.
    known_roles: BTreeSet<roles::RoleKey>,
    groups: BTreeSet<String>,
    /// Identity provider aliases (lowercase -> canonical) present in the realm or being created.
    providers: BTreeSet<String>,
    /// Existing users of the realm (used during partialImport).
    known_users: Vec<partial::KnownUser>,
    /// Existing organization names/aliases in the realm (used during partialImport).
    known_org_names: BTreeSet<String>,
    /// Count of existing non-replaced organizations in the realm.
    known_org_count: usize,
    provider_aliases: BTreeMap<String, String>,
    /// The credential ids of the passkeys of its users.
    passkeys: BTreeSet<Vec<u8>>,
}

/// Read what `body`, the representation of a new realm, holds. Its own
/// fields have their types already ([`type_fields`]).
pub fn read(body: &Map<String, Value>, rules: Rules<'_>) -> Result<Contents, Refused> {
    let body = counted_and_typed(body)?;
    let mut reader = Reader::new(&body, rules, Refused::default());
    reader.realm();
    reader.authentication_flows();
    reader.scopes();
    reader.clients();
    reader.roles();
    reader.default_role();
    reader.groups();
    reader.default_groups();
    reader.identity_providers();
    reader.identity_provider_mappers();
    reader.users();
    reader.organizations();
    reader.role_cycles();
    reader.scope_mappings();
    if reader.refused.is_empty() {
        Ok(reader.contents)
    } else {
        Err(reader.refused)
    }
}

/// `body`, when it holds no more than it may, with the switches and numbers
/// of its items what they are.
fn counted_and_typed(body: &Map<String, Value>) -> Result<Map<String, Value>, Refused> {
    let mut refused = Refused::default();
    limits::check(body, &mut refused);
    if !refused.is_empty() {
        return Err(refused);
    }
    let mut body = body.clone();
    type_items(&mut body, &mut refused);
    if refused.is_empty() {
        Ok(body)
    } else {
        Err(refused)
    }
}

/// Make the switches and numbers of every item what they are.
fn type_items(body: &mut Map<String, Value>, refused: &mut Refused) {
    fn typed(kind: Kind, what: &str, key: &str, items: &mut Value, refused: &mut Refused) {
        for item in items.as_array_mut().into_iter().flatten() {
            let Some(item) = item.as_object_mut() else {
                continue;
            };
            if let Err(refusal) = type_fields(kind, item) {
                let name = string(item, key).unwrap_or("without a name");
                refused.refusal(&format!("{what} {name}"), &refusal);
            }
            if let Some(children) = item.get_mut("subGroups").filter(|_| kind == Kind::Group) {
                typed(kind, what, key, children, refused);
            }
        }
    }
    for (field, kind, key) in [
        ("clients", Kind::Client, "clientId"),
        ("users", Kind::User, "username"),
        ("groups", Kind::Group, "name"),
        ("identityProviders", Kind::Provider, "alias"),
    ] {
        if let Some(items) = body.get_mut(field) {
            typed(kind, field, key, items, refused);
        }
    }
    let Some(roles) = body.get_mut("roles").and_then(Value::as_object_mut) else {
        return;
    };
    if let Some(items) = roles.get_mut("realm") {
        typed(Kind::Role, "roles", "name", items, refused);
    }
    let clients = roles.get_mut("client").and_then(Value::as_object_mut);
    for (client, items) in clients.into_iter().flatten() {
        let what = format!("roles of {client}");
        typed(Kind::Role, &what, "name", items, refused);
    }
}

impl<'a> Reader<'a> {
    fn new(body: &'a Map<String, Value>, rules: Rules<'a>, refused: Refused) -> Self {
        Reader {
            body,
            rules,
            stock: Stock::of(rules.realm),
            contents: Contents::default(),
            refused,
            scopes: BTreeMap::new(),
            clients: BTreeSet::new(),
            oidc_clients: BTreeSet::new(),
            accounts: BTreeSet::new(),
            roles: BTreeMap::new(),
            known_roles: BTreeSet::new(),
            groups: BTreeSet::new(),
            providers: BTreeSet::new(),
            known_users: Vec::new(),
            known_org_names: BTreeSet::new(),
            known_org_count: 0,
            provider_aliases: BTreeMap::new(),
            passkeys: BTreeSet::new(),
        }
    }
}

impl Reader<'_> {
    fn left_out(&mut self, what: impl Into<String>) {
        self.contents.left_out.add(what.into());
    }

    /// The objects of the list `field` of `body`.
    fn list<'v>(
        &mut self,
        body: &'v Map<String, Value>,
        field: &str,
    ) -> Vec<&'v Map<String, Value>> {
        let items = match body.get(field) {
            None | Some(Value::Null) => return Vec::new(),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.refused.invalid(field, "a list");
                return Vec::new();
            }
        };
        let objects: Vec<_> = items.iter().filter_map(Value::as_object).collect();
        if objects.len() != items.len() {
            self.refused.invalid(field, "a list of objects");
        }
        objects
    }

    /// Refuse a field a representation of `class` does not have, and report
    /// one that is not kept. `known` is read, or computed by Keycloak.
    fn fields(
        &mut self,
        of: Of,
        class: &str,
        subject: &str,
        body: &Map<String, Value>,
        known: &[&str],
        dropped: &[&str],
    ) {
        not_supported::check(of, subject, body, &mut self.refused);
        self.known_fields(of, class, subject, body, known, dropped);
    }

    /// Fields that Keycloak does not have are invalid; `dropped` ones are told.
    fn known_fields(
        &mut self,
        of: Of,
        class: &str,
        subject: &str,
        body: &Map<String, Value>,
        known: &[&str],
        dropped: &[&str],
    ) {
        for (field, value) in body {
            let name = field.as_str();
            if dropped.contains(&name) {
                if not_supported::holds(value) {
                    let collection = subject.split(' ').next().unwrap_or(subject);
                    self.left_out(format!("{collection}.{name}"));
                }
            } else if !known.contains(&name) && !not_supported::is_listed(of, name) {
                let message = format!("Unrecognized field (class {class}): {name}");
                self.refused.invalid(subject, &message);
            }
        }
    }

    /// The realm's own fields and components.
    fn realm(&mut self) {
        let body = self.body;
        not_supported::check(Of::Realm, "realm", body, &mut self.refused);
        for field in ["attributes", "components"] {
            let given = body.get(field).filter(|value| !value.is_null());
            if given.is_some_and(|value| !value.is_object()) {
                self.refused.invalid(field, "an object");
            }
        }
        for field in keycloak_realm::realm_without_effect(body) {
            self.left_out(field);
        }
        if body.get("id").is_some_and(not_supported::holds) {
            // The realm gets an id of its own.
            self.left_out("id");
        }
        if let Some(attributes) = body.get("attributes").and_then(Value::as_object) {
            let of = Of::RealmAttributes;
            not_supported::check(of, "realm attributes", attributes, &mut self.refused);
        }
        for same in not_supported::check_stock(body, &self.stock, &mut self.refused) {
            self.left_out(same);
        }
        let components = body.get("components").and_then(Value::as_object);
        for (kind, given) in components.into_iter().flatten() {
            let refused = &mut self.refused;
            if !not_supported::holds(given) {
                continue;
            }
            let items = given.as_array().map(Vec::as_slice).unwrap_or_default();
            if items.is_empty() || !items.iter().all(Value::is_object) {
                refused.invalid("components", &format!("{kind}: a list of objects"));
                continue;
            }
            if not_supported::check_components(kind, given, &self.stock, refused) {
                self.left_out(format!("components.{kind}"));
            } else if kind == USER_PROFILE_PROVIDER {
                self.user_profile(given);
            } else if kind == STORAGE_PROVIDER {
                refused.unsupported(
                    "components",
                    "user federation (create it at components, or use `hekatekey import-keycloak`)",
                );
            } else {
                refused.unsupported("components", &format!("providers of {kind}"));
            }
        }
    }

    fn authentication_flows(&mut self) {
        let has_any = self
            .body
            .get(keycloak_auth_flows::FIELD)
            .is_some_and(not_supported::holds)
            || self
                .body
                .get(keycloak_auth_flows::CONFIG_FIELD)
                .is_some_and(not_supported::holds)
            || keycloak_auth_flows::FLOW_BINDING_DEFAULTS
                .iter()
                .any(|(b, _)| self.body.get(*b).is_some_and(|v| !v.is_null()));
        if !has_any {
            return;
        }
        let amr_aliases = not_supported::amr_config_aliases(self.body, &self.stock);
        match keycloak_auth_flows::plan_imported_flows(
            self.rules.realm,
            self.body,
            |_alias, flow| {
                self.stock.is_stock_item(keycloak_auth_flows::FIELD, flow)
                    || self.stock.flow_is_stock_plus_amr(flow, &amr_aliases)
            },
            |alias, cfg| {
                self.stock
                    .is_stock_item(keycloak_auth_flows::CONFIG_FIELD, cfg)
                    || amr_aliases.contains(alias)
            },
        ) {
            Ok(imported) => {
                if imported.flows.is_empty()
                    && self
                        .body
                        .get(keycloak_auth_flows::FIELD)
                        .is_some_and(not_supported::holds)
                {
                    self.left_out(keycloak_auth_flows::FIELD);
                }
                if imported.configs.is_empty()
                    && self
                        .body
                        .get(keycloak_auth_flows::CONFIG_FIELD)
                        .is_some_and(not_supported::holds)
                {
                    self.left_out(keycloak_auth_flows::CONFIG_FIELD);
                }
                self.contents.authentication_flows = imported;
            }
            Err(errs) => {
                for err in errs {
                    self.refused.invalid("authenticationFlows", &err);
                }
            }
        }
    }

    fn default_groups(&mut self) {
        let raw = self.names("realm", self.body, "defaultGroups");
        if raw.is_empty() {
            return;
        }
        let mut out = Vec::new();
        for given in raw {
            if given.is_empty() {
                self.refused
                    .invalid("defaultGroups", "group path must not be empty");
                continue;
            }
            let path = format!("/{}", given.trim_start_matches('/'));
            if !self.groups.contains(&path) {
                self.refused
                    .invalid("defaultGroups", "no such group in the representation");
                continue;
            }
            if !out.contains(&path) {
                if out.len() >= MAX_DEFAULT_GROUPS {
                    self.refused.invalid(
                        "defaultGroups",
                        &format!("at most {MAX_DEFAULT_GROUPS} default groups per realm"),
                    );
                    break;
                }
                out.push(path);
            }
        }
        self.contents.default_groups = out;
    }

    fn default_role(&mut self) {
        let Some(raw) = self.body.get("defaultRole").filter(|v| !v.is_null()) else {
            return;
        };
        let Some(obj) = raw.as_object() else {
            self.refused.invalid("defaultRole", "an object");
            return;
        };
        let Some(composites) = obj.get("composites").filter(|v| !v.is_null()) else {
            self.left_out("defaultRole");
            return;
        };
        let Some(comp_obj) = composites.as_object() else {
            self.refused
                .invalid("defaultRole", "composites must be an object");
            return;
        };
        let default_name = format!("default-roles-{}", self.rules.realm.to_lowercase());
        if let Some(realm_roles) = comp_obj.get("realm").filter(|v| !v.is_null()) {
            let Some(arr) = realm_roles.as_array() else {
                self.refused
                    .invalid("defaultRole", "composites.realm must be a list of names");
                return;
            };
            for val in arr {
                let Some(name) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    self.refused
                        .invalid("defaultRole", "composites.realm must be a list of names");
                    continue;
                };
                if name == OFFLINE_ACCESS
                    || name == UMA_AUTHORIZATION
                    || name.eq_ignore_ascii_case(&default_name)
                {
                    continue;
                }
                let key = (None, name.to_string());
                if !self.roles.contains_key(&key) && !self.known_roles.contains(&key) {
                    self.refused.invalid(
                        "defaultRole",
                        &format!("no realm role {name} in the representation"),
                    );
                    continue;
                }
                if !self
                    .contents
                    .default_role_composites
                    .realm
                    .iter()
                    .any(|r| r == name)
                {
                    self.contents
                        .default_role_composites
                        .realm
                        .push(name.to_string());
                }
            }
        }
        if let Some(client_map) = comp_obj.get("client").filter(|v| !v.is_null()) {
            let Some(map) = client_map.as_object() else {
                self.refused
                    .invalid("defaultRole", "composites.client must be an object");
                return;
            };
            for (cid, roles_val) in map {
                let Some(arr) = roles_val.as_array() else {
                    self.refused.invalid(
                        "defaultRole",
                        &format!("composites.client.{cid} must be a list of names"),
                    );
                    continue;
                };
                if cid == "account" {
                    continue;
                }
                if cid == REALM_MANAGEMENT {
                    if !arr.is_empty() {
                        self.refused.invalid(
                            "defaultRole",
                            "realm-management roles cannot be added to defaultRole composites",
                        );
                    }
                    continue;
                }
                let mut valid = Vec::new();
                for val in arr {
                    let Some(name) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        self.refused.invalid(
                            "defaultRole",
                            &format!("composites.client.{cid} must be a list of names"),
                        );
                        continue;
                    };
                    let key = (Some(cid.clone()), name.to_string());
                    if !self.roles.contains_key(&key) && !self.known_roles.contains(&key) {
                        self.refused.invalid(
                            "defaultRole",
                            &format!("no role {name} of client {cid} in the representation"),
                        );
                        continue;
                    }
                    if !valid.iter().any(|r| r == name) {
                        valid.push(name.to_string());
                    }
                }
                if !valid.is_empty() {
                    self.contents
                        .default_role_composites
                        .client
                        .insert(cid.clone(), valid);
                }
            }
        }
        if self.contents.default_role_composites.is_empty() {
            self.left_out("defaultRole");
        }
    }

    fn user_profile(&mut self, given: &Value) {
        const SUBJECT: &str = "components: user profile";
        let Some([one]) = given.as_array().map(Vec::as_slice) else {
            return self.refused.invalid(SUBJECT, "one component");
        };
        let given = match one.get("config") {
            None | Some(Value::Null) => None,
            Some(Value::Object(config)) => config.get(USER_PROFILE_CONFIG),
            Some(_) => return self.refused.invalid(SUBJECT, "config is an object"),
        };
        let text = match given {
            // A component without the configuration follows Keycloak's.
            None | Some(Value::Null) => return,
            Some(Value::Array(texts)) if texts.is_empty() => return,
            Some(Value::Array(texts)) if texts.len() == 1 => texts[0].as_str(),
            Some(_) => None,
        };
        let Some(text) = text else {
            let message = format!("{USER_PROFILE_CONFIG} is a list of one text");
            return self.refused.invalid(SUBJECT, &message);
        };
        match serde_json::from_str::<Value>(text) {
            Err(_) => self.refused.invalid(SUBJECT, "not a JSON document"),
            Ok(config) => match profile::check(&config) {
                Err(refusal) => self.refused.refusal(SUBJECT, &refusal),
                Ok(()) => self.contents.user_profile = Some(config),
            },
        }
    }

    /// The names the list `field` of `body` has.
    fn names(&mut self, subject: &str, body: &Map<String, Value>, field: &str) -> Vec<String> {
        match body.get(field) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
                let names = items.iter().filter_map(Value::as_str);
                names.map(|name| name.trim().to_string()).collect()
            }
            Some(_) => {
                let message = format!("{field} is a list of names");
                self.refused.invalid(subject, &message);
                Vec::new()
            }
        }
    }

    /// The client scopes: those given, or the ones every realm starts with.
    fn scopes(&mut self) {
        let given = self.body.get("clientScopes").is_some_and(Value::is_array);
        if !given {
            let builtins = client_scope::builtins().into_iter();
            self.contents.scopes = builtins
                .map(|scope| NewScope {
                    name: scope.name.to_string(),
                    representation: scope.representation,
                    optional: scope.optional,
                    mappers: scope.mappers,
                })
                .collect();
        }
        for (at, scope) in self.contents.scopes.iter().enumerate() {
            self.scopes.insert(scope.name.clone(), at);
        }
        for body in self.list(self.body, "clientScopes") {
            self.scope(body);
        }
        let lists = [
            ("defaultDefaultClientScopes", false),
            ("defaultOptionalClientScopes", true),
        ];
        // Either one given says which they are.
        if lists
            .iter()
            .any(|(field, _)| self.body.get(*field).is_some_and(Value::is_array))
        {
            for scope in &mut self.contents.scopes {
                scope.optional = None;
            }
        }
        for (field, optional) in lists {
            for name in self.names("realm", self.body, field) {
                match self.scopes.get(&name) {
                    Some(at) => {
                        let scope = &mut self.contents.scopes[*at];
                        scope.optional = scope.optional.or(Some(optional));
                    }
                    // As Keycloak, which logs it.
                    None => self.left_out(format!("{field}.{name}")),
                }
            }
        }
    }

    fn scope(&mut self, body: &Map<String, Value>) {
        let name = string(body, "name").unwrap_or_default().to_string();
        let subject = format!("clientScopes {name}");
        let protocol = string(body, "protocol").unwrap_or(OPENID_CONNECT);
        if protocol != OPENID_CONNECT && protocol != saml_client::PROTOCOL {
            match self.stock.scope(&name, &Value::Object(body.clone())) {
                Some(true) => self.left_out(format!("clientScopes.{name}")),
                _ => self
                    .refused
                    .unsupported(&subject, "client scopes of openid-connect or saml only"),
            }
            return;
        }
        let known = [
            "name",
            "description",
            "protocol",
            "attributes",
            "protocolMappers",
        ];
        let class = "ClientScopeRepresentation";
        self.fields(Of::Scope, class, &subject, body, &known, &["id"]);
        let mut body = body.clone();
        // Every realm has Keycloak's own, also with mappers only Keycloak has.
        if self.stock.scope(&name, &Value::Object(body.clone())) == Some(true) {
            if let Some(Value::Array(mappers)) = body.get_mut("protocolMappers") {
                mappers.retain(|given| {
                    let read = if protocol == saml_client::PROTOCOL {
                        saml_client::parse_mapper(given, None).is_ok()
                    } else {
                        ProtocolMapper::parse(given).is_ok()
                    };
                    if !read {
                        let mapper = given["name"].as_str().unwrap_or_default();
                        self.left_out(format!("clientScopes.{name}.protocolMappers.{mapper}"));
                    }
                    read
                });
            }
        }
        match scope::parse(body) {
            Err(refusal) => self.refused.refusal(&subject, &refusal),
            Ok((name, ..)) if self.scopes.contains_key(&name) => {
                self.refused.conflict(&subject, "named twice");
            }
            Ok((name, representation, mappers)) => {
                self.scopes.insert(name.clone(), self.contents.scopes.len());
                self.contents.scopes.push(NewScope {
                    name,
                    representation,
                    optional: None,
                    mappers: mappers.unwrap_or_default(),
                });
            }
        }
    }

    fn clients(&mut self) {
        let mut seen = BTreeSet::new();
        for body in self.list(self.body, "clients") {
            let id = string(body, "clientId").map(str::trim).unwrap_or_default();
            if id.is_empty() {
                self.refused.invalid("clients", "clientId is required");
                continue;
            }
            let subject = format!("clients {id}");
            if !seen.insert(id.to_string()) {
                self.refused.conflict(&subject, "named twice");
                continue;
            }
            match self.stock.client(id, &Value::Object(body.clone())) {
                Some(true) => self.left_out(format!("clients.{id}")),
                Some(false) => {
                    let message = "a built-in client, changed";
                    self.refused.unsupported(&subject, message);
                }
                None if string(body, "protocol") == Some(saml_client::PROTOCOL) => {
                    self.saml_client(&subject, id, body);
                }
                None => self.client(&subject, id, body),
            }
        }
    }

    /// The fields of a client nothing is done with.
    fn client_fields(
        &mut self,
        subject: &str,
        id: &str,
        body: &Map<String, Value>,
        has_authorization: bool,
    ) {
        not_supported::check(Of::Client, subject, body, &mut self.refused);
        match body.get("attributes") {
            None | Some(Value::Null) => {}
            Some(Value::Object(attributes)) => {
                let of = Of::ClientAttributes;
                not_supported::check(of, subject, attributes, &mut self.refused);
            }
            Some(_) => self.refused.invalid(subject, "attributes: an object"),
        }
        for field in keycloak_realm::client_unknown(body) {
            let message = format!("Unrecognized field (class ClientRepresentation): {field}");
            self.refused.invalid(subject, &message);
        }
        for field in keycloak_realm::client_without_effect(body) {
            if has_authorization && field == "authorizationSettings" {
                continue;
            }
            self.left_out(format!("clients.{id}.{field}"));
        }
        if body.contains_key("id") {
            self.left_out("clients.id");
        }
    }

    fn saml_client(&mut self, subject: &str, id: &str, body: &Map<String, Value>) {
        self.client_fields(subject, id, body, false);
        match saml_client::apply(body, None) {
            Err(message) => self.refused.invalid(subject, &without_values(&message)),
            Ok(wanted) => {
                for message in &wanted.unsupported {
                    self.refused.unsupported(subject, &without_values(message));
                }
                let name = wanted.client.settings.idp_initiated_url_name.as_deref();
                let mut others = self.contents.saml_clients.iter();
                if name.is_some()
                    && others.any(|c| c.client.settings.idp_initiated_url_name.as_deref() == name)
                {
                    let message = "another client has its saml_idp_initiated_sso_url_name";
                    self.refused.conflict(subject, message);
                }
                self.clients.insert(id.to_string());
                self.contents.saml_clients.push(PlannedSamlClient {
                    keycloak_client_id: id.to_string(),
                    client: wanted.client,
                });
            }
        }
    }

    fn client(&mut self, subject: &str, id: &str, body: &Map<String, Value>) {
        let mut body_copy = body.clone();
        let authz = match client::authorization_services(&mut body_copy, false) {
            Ok(authz) => authz,
            Err(refusal) => {
                self.refused.refusal(subject, &refusal);
                return;
            }
        };
        let authorization =
            (authz.enabled == Some(true)).then(|| authz.settings.unwrap_or_else(|| json!({})));
        self.client_fields(subject, id, &body_copy, authorization.is_some());
        if !client::is_valid_client_id(id) {
            return self.refused.invalid(subject, client::CLIENT_ID_REFUSAL);
        }
        let parts = match client::create(&body_copy, ClientParts::new(self.rules.fapi)) {
            Ok(parts) => parts,
            Err(refusal) => return self.refused.refusal(subject, &refusal),
        };
        let mappers = mapper::given(&body_copy).unwrap_or_else(|refusal| {
            self.refused.refusal(subject, &refusal);
            None
        });
        let metadata = ClientMetadata::from_json(&Value::Object(parts.metadata.clone()));
        if let Err(e) =
            metadata.and_then(|metadata| validate_metadata(metadata, self.rules.registration))
        {
            self.refused
                .invalid(subject, &without_values(&e.description));
        }
        // Kept as it is written, as at the client's own route.
        let uris = body_copy.get("redirectUris").and_then(Value::as_array);
        let mut uris = uris.into_iter().flatten().filter_map(Value::as_str);
        if uris.any(|uri| uri.ends_with('*')) {
            let why = "a wildcard matches no redirect: they are compared exactly";
            self.left_out(format!("clients.{id}.redirectUris ({why})"));
        }
        // An export for others to read has asterisks in its place.
        let secret = string(&body_copy, "secret").filter(|secret| !secret.is_empty());
        let masked = secret.is_some_and(|secret| secret.chars().all(|c| c == '*'));
        if masked {
            self.left_out(format!("clients.{id}.secret (masked: a new one is made)"));
        }
        let lists = ["defaultClientScopes", "optionalClientScopes"];
        let scopes = lists
            .iter()
            .any(|field| body_copy.get(*field).is_some_and(Value::is_array));
        let scopes = scopes.then(|| {
            let kept = lists.map(|field| {
                let names = self.names(subject, &body_copy, field).into_iter();
                let (kept, unknown): (Vec<String>, Vec<String>) =
                    names.partition(|name| self.scopes.contains_key(name));
                // As Keycloak, which logs it.
                for name in unknown {
                    self.left_out(format!("clients.{id}.{field}.{name}"));
                }
                kept
            });
            let [default, mut optional] = kept;
            let both: BTreeSet<&String> = default.iter().collect();
            optional.retain(|name| !both.contains(name));
            ScopeNames { default, optional }
        });
        self.clients.insert(id.to_string());
        self.oidc_clients.insert(id.to_string());
        if users::has_service_account(&parts) {
            self.accounts.insert(id.to_string());
        }
        self.contents.clients.push(NewClient {
            client_id: id.to_string(),
            parts,
            enabled: flag(&body_copy, "enabled") != Some(false),
            secret: secret
                .filter(|_| !masked)
                .map(|secret| Zeroizing::new(secret.to_string())),
            scopes,
            mappers: mappers.unwrap_or_default(),
            authorization,
        });
    }
}
