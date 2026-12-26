//! Components as Keycloak's Admin API represents them
//! (`ComponentRepresentation.java`): a provider, or a mapper whose parent
//! is one, with multi-valued settings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// `providerType` of a directory.
pub const STORAGE_PROVIDER: &str = "org.keycloak.storage.UserStorageProvider";
/// `providerType` of a directory's mapper.
pub const STORAGE_MAPPER: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
/// `providerId` of an LDAP directory.
pub const LDAP: &str = "ldap";
/// The setting that is sealed, never part of [`Component::config`].
pub const BIND_CREDENTIAL: &str = "bindCredential";

/// Settings of one component, and the length of each value.
const MAX_SETTINGS: usize = 200;
const MAX_VALUE: usize = 16 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: String,
    pub name: String,
    pub provider_id: String,
    pub provider_type: String,
    /// The directory a mapper belongs to; `None` for the realm.
    pub parent_id: Option<String>,
    pub sub_type: Option<String>,
    pub config: BTreeMap<String, Vec<String>>,
}

impl Component {
    pub fn is_directory(&self) -> bool {
        self.provider_type == STORAGE_PROVIDER
    }

    pub fn is_mapper(&self) -> bool {
        self.provider_type == STORAGE_MAPPER
    }

    /// A setting's first value, unless it is blank.
    pub fn get(&self, key: &str) -> Option<&str> {
        let value = self.config.get(key)?.first()?.trim();
        (!value.is_empty()).then_some(value)
    }

    pub fn flag(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.config.insert(key.to_string(), vec![value.into()]);
    }

    /// A comma-separated setting.
    pub fn list(&self, key: &str) -> Vec<String> {
        let value = self.get(key).unwrap_or_default();
        value
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether it is small enough to store.
    pub fn is_bounded(&self) -> bool {
        self.config.values().map(Vec::len).sum::<usize>() <= MAX_SETTINGS
            && self.config.len() <= MAX_SETTINGS
            && self.config.iter().all(|(key, values)| {
                key.len() <= 255 && values.iter().all(|v| v.len() <= MAX_VALUE)
            })
    }
}

/// An id a client may choose: Keycloak's are a UUID or a shorter word.
pub fn is_component_id(id: &str) -> bool {
    (1..=36).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
