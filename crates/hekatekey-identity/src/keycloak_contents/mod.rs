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
//! `hekatekey import` is lenient instead ([`crate::keycloak_import`]): it
//! writes what it can and reports the rest.

mod not_supported;
mod providers;
mod roles;
mod stock;
#[cfg(test)]
mod tests;
mod users;

pub use providers::{unmapped, Unmapped};
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::keycloak_admin_roles::{AdminRole, REALM_MANAGEMENT};
use crate::keycloak_import::{
    PlannedGroup, PlannedRole, PlannedSamlClient, PlannedServiceAccount, PlannedUser,
};
use crate::keycloak_realm;
use crate::keycloak_representation::client::{self, ClientParts};
use crate::keycloak_representation::{flag, profile, scope, string, Refusal};
use crate::ldap::component::STORAGE_PROVIDER;
use crate::oauth_client::{validate_metadata, ClientMetadata, RegistrationPolicy};
use crate::saml::keycloak as saml_client;

use not_supported::Of;
use stock::Stock;

/// How many items one representation may hold.
pub const MAX_ITEMS: usize = 2_000;

/// How many clients, identity providers and passwords in clear it may hold:
/// each takes a hash, or a request to the provider's own server.
pub const MAX_SECRETS: usize = 200;

const USER_PROFILE_PROVIDER: &str = "org.keycloak.userprofile.UserProfileProvider";
const USER_PROFILE_CONFIG: &str = "kc.user.profile.config";

/// A client scope to create.
#[derive(Clone, Debug, PartialEq)]
pub struct NewScope {
    pub name: String,
    pub representation: Value,
    /// Whether it is one of the realm's default (`Some(false)`) or optional
    /// (`Some(true)`) scopes.
    pub optional: Option<bool>,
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
    pub groups: Vec<PlannedGroup>,
    pub clients: Vec<NewClient>,
    pub saml_clients: Vec<PlannedSamlClient>,
    pub users: Vec<NewUser>,
    pub service_accounts: Vec<PlannedServiceAccount>,
    pub identity_providers: Vec<NewProvider>,
    /// The configuration of its user profile, when it is not Keycloak's.
    pub user_profile: Option<Value>,
    /// What was in the representation and is not in the realm, by name.
    pub left_out: BTreeSet<String>,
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
    stock: Stock,
    contents: Contents,
    refused: Refused,
}

/// Read what `body`, the representation of the new realm `realm`, holds.
/// `policy` is what an administrator of the realm registers clients under,
/// and `fapi` whether the realm follows a FAPI profile.
pub fn read(
    body: &Map<String, Value>,
    realm: &str,
    policy: &RegistrationPolicy,
    fapi: bool,
) -> Result<Contents, Refused> {
    let mut reader = Reader {
        body,
        stock: Stock::of(realm),
        contents: Contents::default(),
        refused: Refused::default(),
    };
    reader.realm();
    reader.scopes();
    reader.clients(policy, fapi);
    reader.roles();
    reader.groups();
    reader.users();
    reader.identity_providers();
    reader.role_cycles();
    reader.limits();
    if reader.refused.is_empty() {
        Ok(reader.contents)
    } else {
        Err(reader.refused)
    }
}

impl Reader<'_> {
    fn left_out(&mut self, what: impl Into<String>) {
        self.contents.left_out.insert(what.into());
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
            if not_supported::check_components(kind, given, &self.stock, refused) {
                self.left_out(format!("components.{kind}"));
            } else if kind == USER_PROFILE_PROVIDER {
                self.user_profile(given);
            } else if kind == STORAGE_PROVIDER {
                refused.unsupported(
                    "components",
                    "user federation (create it at components, or use `hekatekey import`)",
                );
            } else {
                refused.unsupported("components", &format!("providers of {kind}"));
            }
        }
    }

    fn user_profile(&mut self, given: &Value) {
        const SUBJECT: &str = "components: user profile";
        let config = match given.as_array().map(Vec::as_slice) {
            Some([one]) => one.get("config"),
            _ => None,
        };
        let text = config
            .and_then(|config| config.get(USER_PROFILE_CONFIG))
            .and_then(|values| values.get(0))
            .and_then(Value::as_str);
        // A component without the configuration follows Keycloak's.
        let Some(text) = text else {
            if config.is_none() {
                self.refused.invalid(SUBJECT, "one component");
            }
            return;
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
            let builtins = scope::builtins().into_iter();
            self.contents.scopes = builtins
                .map(|scope| NewScope {
                    name: scope.name.to_string(),
                    representation: scope.representation,
                    optional: scope.optional,
                })
                .collect();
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
                let mut scopes = self.contents.scopes.iter_mut();
                match scopes.find(|scope| scope.name == name) {
                    Some(scope) => scope.optional = scope.optional.or(Some(optional)),
                    // As Keycloak, which logs it.
                    None => self.left_out(format!("{field}.{name}")),
                }
            }
        }
    }

    fn scope(&mut self, body: &Map<String, Value>) {
        let whole = Value::Object(body.clone());
        let name = string(body, "name").unwrap_or_default().to_string();
        let subject = format!("clientScopes {name}");
        match self.stock.scope(&name, &whole) {
            None => {
                let known = ["name", "description", "protocol", "attributes"];
                let class = "ClientScopeRepresentation";
                self.fields(Of::Scope, class, &subject, body, &known, &["id"]);
                if string(body, "protocol").is_some_and(|p| p != scope::OPENID_CONNECT) {
                    self.refused
                        .unsupported(&subject, "client scopes of openid-connect only");
                }
            }
            Some(false) => {
                let message = "a built-in client scope, changed";
                return self.refused.unsupported(&subject, message);
            }
            Some(true) if string(body, "protocol") != Some(scope::OPENID_CONNECT) => {
                return self.left_out(format!("clientScopes.{name}"));
            }
            // What the mappers of these say, tokens say here.
            Some(true) => self.left_out("clientScopes.protocolMappers"),
        }
        let mut kept = body.clone();
        kept.remove("protocolMappers");
        match scope::parse(kept) {
            Err(refusal) => self.refused.refusal("clientScopes", &refusal),
            Ok((name, _)) if self.contents.scopes.iter().any(|scope| scope.name == name) => {
                self.refused.conflict(&subject, "named twice");
            }
            Ok((name, representation)) => self.contents.scopes.push(NewScope {
                name,
                representation,
                optional: None,
            }),
        }
    }

    fn clients(&mut self, policy: &RegistrationPolicy, fapi: bool) {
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
                None => self.client(&subject, id, body, policy, fapi),
            }
        }
    }

    /// The fields of a client nothing is done with.
    fn client_fields(&mut self, subject: &str, id: &str, body: &Map<String, Value>) {
        not_supported::check(Of::Client, subject, body, &mut self.refused);
        if let Some(attributes) = body.get("attributes").and_then(Value::as_object) {
            let of = Of::ClientAttributes;
            not_supported::check(of, subject, attributes, &mut self.refused);
        }
        for field in keycloak_realm::client_unknown(body) {
            let message = format!("Unrecognized field (class ClientRepresentation): {field}");
            self.refused.invalid(subject, &message);
        }
        for field in keycloak_realm::client_without_effect(body) {
            self.left_out(format!("clients.{id}.{field}"));
        }
        if body.contains_key("id") {
            self.left_out("clients.id");
        }
    }

    fn saml_client(&mut self, subject: &str, id: &str, body: &Map<String, Value>) {
        self.client_fields(subject, id, body);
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
                self.contents.saml_clients.push(PlannedSamlClient {
                    keycloak_client_id: id.to_string(),
                    client: wanted.client,
                });
            }
        }
    }

    fn client(
        &mut self,
        subject: &str,
        id: &str,
        body: &Map<String, Value>,
        policy: &RegistrationPolicy,
        fapi: bool,
    ) {
        self.client_fields(subject, id, body);
        if !client::is_valid_client_id(id) {
            let message = "clientId: 1 to 255 characters of letters, digits and - . _ ~ :";
            return self.refused.invalid(subject, message);
        }
        let parts = match client::apply(body, ClientParts::new(fapi)) {
            Ok(parts) => parts,
            Err(refusal) => return self.refused.refusal(subject, &refusal),
        };
        let metadata = ClientMetadata::from_json(&Value::Object(parts.metadata.clone()));
        if let Err(e) = metadata.and_then(|metadata| validate_metadata(metadata, policy)) {
            self.refused
                .invalid(subject, &without_values(&e.description));
        }
        // Kept as it is written, as at the client's own route.
        let uris = body.get("redirectUris").and_then(Value::as_array);
        let mut uris = uris.into_iter().flatten().filter_map(Value::as_str);
        if uris.any(|uri| uri.ends_with('*')) {
            let why = "a wildcard matches no redirect: they are compared exactly";
            self.left_out(format!("clients.{id}.redirectUris ({why})"));
        }
        // An export for others to read has asterisks in its place.
        let secret = string(body, "secret").filter(|secret| !secret.is_empty());
        let masked = secret.is_some_and(|secret| secret.chars().all(|c| c == '*'));
        if masked {
            self.left_out(format!("clients.{id}.secret (masked: a new one is made)"));
        }
        let lists = ["defaultClientScopes", "optionalClientScopes"];
        let scopes = lists
            .iter()
            .any(|field| body.get(*field).is_some_and(Value::is_array));
        let scopes = scopes.then(|| {
            let mut kept = lists.map(|field| {
                let names = self.names(subject, body, field).into_iter();
                let (kept, unknown): (Vec<String>, Vec<String>) =
                    names.partition(|name| self.contents.scopes.iter().any(|s| s.name == *name));
                // As Keycloak, which logs it.
                for name in unknown {
                    self.left_out(format!("clients.{id}.{field}.{name}"));
                }
                kept
            });
            kept[1].retain({
                let default = kept[0].clone();
                move |name| !default.contains(name)
            });
            let [default, optional] = kept;
            ScopeNames { default, optional }
        });
        self.contents.clients.push(NewClient {
            client_id: id.to_string(),
            parts,
            enabled: flag(body, "enabled") != Some(false),
            secret: secret
                .filter(|_| !masked)
                .map(|secret| Zeroizing::new(secret.to_string())),
            scopes,
        });
    }

    fn limits(&mut self) {
        let contents = &self.contents;
        let items = contents.scopes.len()
            + contents.roles.len()
            + contents.groups.len()
            + contents.clients.len()
            + contents.saml_clients.len()
            + contents.users.len()
            + contents.identity_providers.len();
        let secrets = contents.clients.len()
            + contents.identity_providers.len()
            + contents
                .users
                .iter()
                .filter(|user| user.password.is_some())
                .count();
        for (count, most, what) in [
            (items, MAX_ITEMS, "items"),
            (
                secrets,
                MAX_SECRETS,
                "clients, identity providers and passwords in clear",
            ),
        ] {
            if count > most {
                let message = format!("more than {most} {what}: use `hekatekey import`");
                self.refused.invalid("realm", &message);
            }
        }
    }
}
