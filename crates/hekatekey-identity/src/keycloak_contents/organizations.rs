//! Keycloak organizations (`RealmRepresentation.organizations`) parsed by the
//! rules of `/admin/realms/{realm}/organizations`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use uuid::Uuid;

use super::Reader;
use crate::keycloak_import::uuid_of;
use crate::keycloak_representation::{string, switch};
use crate::scim::precis::user_name_key;

const MAX_ORGS: usize = 1_000;
const MAX_MEMBERS: usize = 10_000;
const MAX_DOMAINS: usize = 100;
const MAX_NAME: usize = 255;
const MAX_TEXT: usize = 4_000;
const MAX_ATTR_KEYS: usize = 100;
const MAX_ATTR_VALUES: usize = 100;
const MAX_ATTR_KEY_LEN: usize = MAX_NAME;
const MAX_ATTR_VALUE_LEN: usize = MAX_TEXT;

const KNOWN: [&str; 10] = [
    "id",
    "name",
    "alias",
    "enabled",
    "description",
    "redirectUrl",
    "domains",
    "attributes",
    "members",
    "identityProviders",
];

/// A domain of an imported Keycloak organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewOrganizationDomain {
    pub name: String,
    pub verified: bool,
}

/// A user reference inside an imported Keycloak organization's `members`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewOrganizationMember {
    pub id: Option<Uuid>,
    pub username: Option<String>,
}

/// A Keycloak organization to store on the realm document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewOrganization {
    pub id: Option<Uuid>,
    pub name: String,
    pub alias: String,
    pub enabled: bool,
    pub description: Option<String>,
    pub redirect_url: Option<String>,
    pub domains: Vec<NewOrganizationDomain>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub members: Vec<NewOrganizationMember>,
    pub identity_providers: Vec<String>,
}

impl Reader<'_> {
    pub(super) fn organizations(&mut self) {
        let items = self.list(self.body, "organizations");
        if items.is_empty() {
            return;
        }
        if self.known_org_count + items.len() > MAX_ORGS {
            self.refused
                .invalid("organizations", "too many organizations");
            return;
        }

        let mut seen_names: BTreeSet<String> = self.known_org_names.clone();
        for body in items {
            let raw_name = string(body, "name").map(str::trim).unwrap_or_default();
            let subject = if raw_name.is_empty() {
                "organizations".to_string()
            } else {
                format!("organizations {raw_name}")
            };

            for key in body.keys() {
                if !KNOWN.contains(&key.as_str()) {
                    let message =
                        format!("Unrecognized field (class OrganizationRepresentation): {key}");
                    self.refused.invalid(&subject, &message);
                }
            }

            if raw_name.is_empty() {
                self.refused.invalid(&subject, "name is required");
                continue;
            }
            if raw_name.len() > MAX_NAME {
                self.refused.invalid(&subject, "name is too long");
                continue;
            }
            let name = raw_name.to_string();

            let alias = match body.get("alias") {
                None | Some(Value::Null) => name.clone(),
                Some(Value::String(text)) => {
                    let trimmed = text.trim();
                    if trimmed.is_empty() {
                        name.clone()
                    } else if trimmed.len() > MAX_NAME {
                        self.refused.invalid(&subject, "alias is too long");
                        continue;
                    } else {
                        trimmed.to_string()
                    }
                }
                Some(_) => {
                    self.refused.invalid(&subject, "alias must be a string");
                    continue;
                }
            };

            if seen_names.contains(&name) || seen_names.contains(&alias) {
                self.refused
                    .conflict(&subject, "another organization has this name or alias");
                continue;
            }
            seen_names.insert(name.clone());
            seen_names.insert(alias.clone());

            let id = match body.get("id") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) if text.trim().is_empty() => None,
                Some(Value::String(text)) => match uuid_of(Some(text.trim())) {
                    Some(id) => Some(id),
                    None => {
                        self.refused.invalid(&subject, "id must be a UUID");
                        continue;
                    }
                },
                Some(_) => {
                    self.refused.invalid(&subject, "id must be a UUID");
                    continue;
                }
            };

            let enabled = match body.get("enabled") {
                None | Some(Value::Null) => true,
                Some(value) => match switch(value) {
                    Some(on) => on,
                    None => {
                        self.refused.invalid(&subject, "enabled must be a boolean");
                        continue;
                    }
                },
            };

            let description = self.optional_org_text(&subject, body, "description");
            let redirect_url = self.optional_org_text(&subject, body, "redirectUrl");
            let domains = self.org_domains(&subject, body);
            let attributes = self.org_attributes(&subject, body);
            let identity_providers = self.org_providers(&subject, body);
            let members = self.org_members(&subject, body);

            self.contents.organizations.push(NewOrganization {
                id,
                name,
                alias,
                enabled,
                description,
                redirect_url,
                domains,
                attributes,
                members,
                identity_providers,
            });
        }
    }

    fn optional_org_text(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
        key: &str,
    ) -> Option<String> {
        match body.get(key) {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => {
                if text.len() > MAX_TEXT {
                    self.refused.invalid(subject, &format!("{key} is too long"));
                    None
                } else if text.is_empty() {
                    None
                } else {
                    Some(text.clone())
                }
            }
            Some(_) => {
                self.refused
                    .invalid(subject, &format!("{key} must be a string"));
                None
            }
        }
    }

    fn org_domains(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
    ) -> Vec<NewOrganizationDomain> {
        let Some(value) = body.get("domains").filter(|v| !v.is_null()) else {
            return Vec::new();
        };
        let Some(items) = value.as_array() else {
            self.refused.invalid(subject, "domains must be an array");
            return Vec::new();
        };
        if items.len() > MAX_DOMAINS {
            self.refused.invalid(subject, "too many domains");
            return Vec::new();
        }
        let mut out = Vec::with_capacity(items.len());
        let mut seen = BTreeSet::new();
        for item in items {
            let Some(domain) = item.as_object() else {
                self.refused.invalid(subject, "a domain must be an object");
                continue;
            };
            let name = domain
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty()
                || name.len() > MAX_NAME
                || name.contains("://")
                || name.contains('/')
                || name.chars().any(char::is_whitespace)
            {
                self.refused.invalid(subject, "a domain needs a valid name");
                continue;
            }
            let verified = match domain.get("verified") {
                None | Some(Value::Null) => false,
                Some(v) => match switch(v) {
                    Some(flag) => flag,
                    None => {
                        self.refused.invalid(subject, "verified must be a boolean");
                        continue;
                    }
                },
            };
            let lower = name.to_ascii_lowercase();
            if seen.insert(lower.clone()) {
                out.push(NewOrganizationDomain {
                    name: lower,
                    verified,
                });
            }
        }
        out
    }

    fn org_attributes(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
    ) -> BTreeMap<String, Vec<String>> {
        let Some(value) = body.get("attributes").filter(|v| !v.is_null()) else {
            return BTreeMap::new();
        };
        let Some(map) = value.as_object() else {
            self.refused
                .invalid(subject, "attributes must be an object");
            return BTreeMap::new();
        };
        if map.len() > MAX_ATTR_KEYS {
            self.refused.invalid(subject, "too many attributes");
            return BTreeMap::new();
        }
        let mut out = BTreeMap::new();
        for (key, item) in map {
            if key.is_empty() || key.len() > MAX_ATTR_KEY_LEN {
                self.refused
                    .invalid(subject, "attribute name is empty or too long");
                continue;
            }
            match item {
                Value::String(text) => {
                    if text.len() > MAX_ATTR_VALUE_LEN {
                        self.refused.invalid(subject, "attribute value is too long");
                        continue;
                    }
                    out.insert(key.clone(), vec![text.clone()]);
                }
                Value::Array(items) => {
                    if items.len() > MAX_ATTR_VALUES {
                        self.refused.invalid(subject, "too many attribute values");
                        continue;
                    }
                    let mut values = Vec::with_capacity(items.len());
                    let mut ok = true;
                    for entry in items {
                        match entry.as_str() {
                            Some(text) if text.len() <= MAX_ATTR_VALUE_LEN => {
                                values.push(text.to_string());
                            }
                            Some(_) => {
                                self.refused.invalid(subject, "attribute value is too long");
                                ok = false;
                                break;
                            }
                            None => {
                                self.refused
                                    .invalid(subject, "attribute values must be strings");
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        out.insert(key.clone(), values);
                    }
                }
                _ => {
                    self.refused
                        .invalid(subject, "attribute values must be strings");
                }
            }
        }
        out
    }

    fn org_providers(&mut self, subject: &str, body: &Map<String, Value>) -> Vec<String> {
        let Some(value) = body.get("identityProviders").filter(|v| !v.is_null()) else {
            return Vec::new();
        };
        let Some(items) = value.as_array() else {
            self.refused
                .invalid(subject, "identityProviders must be an array");
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for item in items {
            let alias = match item {
                Value::String(text) => Some(text.trim()),
                Value::Object(map) => string(map, "alias").map(str::trim),
                _ => None,
            }
            .filter(|s| !s.is_empty());
            let Some(alias) = alias else {
                self.refused
                    .invalid(subject, "identityProviders: alias is required");
                continue;
            };
            let lower = alias.to_ascii_lowercase();
            if !self.providers.contains(&lower) {
                self.refused.invalid(
                    subject,
                    "identityProviders: no such identity provider in the realm",
                );
                continue;
            }
            if seen.insert(lower) {
                out.push(alias.to_string());
            }
        }
        out
    }

    fn org_members(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
    ) -> Vec<NewOrganizationMember> {
        let Some(value) = body.get("members").filter(|v| !v.is_null()) else {
            return Vec::new();
        };
        let Some(items) = value.as_array() else {
            self.refused.invalid(subject, "members must be an array");
            return Vec::new();
        };
        if items.len() > MAX_MEMBERS {
            self.refused.invalid(subject, "too many members");
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for item in items {
            let (raw_id, raw_username, raw_email) = match item {
                Value::String(text) => {
                    let trimmed = text.trim();
                    if let Some(id) = uuid_of(Some(trimmed)) {
                        (Some(id), None, None)
                    } else {
                        (None, Some(trimmed.to_string()), None)
                    }
                }
                Value::Object(map) => {
                    let id = string(map, "id").and_then(|s| uuid_of(Some(s.trim())));
                    let username = string(map, "username")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let email = string(map, "email")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    (id, username, email)
                }
                _ => {
                    self.refused
                        .invalid(subject, "members: each entry must be a user or id");
                    continue;
                }
            };
            if raw_id.is_none() && raw_username.is_none() && raw_email.is_none() {
                self.refused
                    .invalid(subject, "members: id or username is required");
                continue;
            }
            if let Some(resolved) = self.resolve_org_member(raw_id, raw_username, raw_email) {
                let dedup_key = resolved
                    .id
                    .map(|id| format!("id:{id}"))
                    .or_else(|| {
                        resolved
                            .username
                            .as_deref()
                            .and_then(user_name_key)
                            .map(|k| format!("u:{k}"))
                    })
                    .unwrap_or_default();
                if seen.insert(dedup_key) {
                    out.push(resolved);
                }
            } else {
                self.refused
                    .invalid(subject, "members: no such user in the realm");
            }
        }
        out
    }

    fn resolve_org_member(
        &self,
        raw_id: Option<Uuid>,
        raw_username: Option<String>,
        raw_email: Option<String>,
    ) -> Option<NewOrganizationMember> {
        let wanted_key = raw_username
            .as_deref()
            .and_then(|u| user_name_key(&u.to_lowercase()));
        let wanted_email = raw_email.as_deref().map(str::to_lowercase);

        // 1. Match against newly imported users in this representation.
        for new_user in &self.contents.users {
            let matches_id =
                raw_id.is_some() && uuid_of(new_user.user.keycloak_id.as_deref()) == raw_id;
            let matches_username =
                wanted_key.is_some() && user_name_key(&new_user.user.username) == wanted_key;
            let matches_email = wanted_email.is_some()
                && new_user.user.email.as_deref().map(str::to_lowercase) == wanted_email;
            if matches_id || matches_username || matches_email {
                return Some(NewOrganizationMember {
                    id: uuid_of(new_user.user.keycloak_id.as_deref()),
                    username: Some(new_user.user.username.clone()),
                });
            }
        }

        // 2. Match against existing realm users (partialImport).
        for known in &self.known_users {
            let matches_id = raw_id == Some(known.id);
            let matches_username =
                wanted_key.is_some() && user_name_key(&known.username) == wanted_key;
            let matches_email = wanted_email.is_some()
                && known.email.as_deref().map(str::to_lowercase) == wanted_email;
            if matches_id || matches_username || matches_email {
                return Some(NewOrganizationMember {
                    id: Some(known.id),
                    username: Some(known.username.clone()),
                });
            }
        }

        None
    }
}
