//! Keycloak-compatible Identity Provider Mappers and `syncMode` evaluation.
//!
//! Pure domain logic (zero I/O): validates mapper records, resolves effective
//! `syncMode` (`INHERIT`, `IMPORT`, `FORCE`, `LEGACY`), and evaluates OIDC and
//! SAML attribute, role, group, and hardcoded mappers against verified upstream
//! claims or SAML assertions.

use std::collections::{BTreeMap, BTreeSet};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::broker::claim;
use crate::saml::ValidatedSamlAssertion;

/// Key in the realm document storing identity provider mapper records.
pub const REALM_DOC_FIELD: &str = "_hkIdpMappers";

/// Maximum identity provider mappers stored per realm.
pub const MAX_MAPPERS: usize = 1_000;

/// Maximum length of a mapper name, attribute name, or role/group target.
pub const MAX_NAME_LEN: usize = 255;

/// Maximum length of a single mapped attribute value.
pub const MAX_VALUE_LEN: usize = 4_096;

/// Maximum values stored for a single mapped attribute.
pub const MAX_VALUES_PER_ATTR: usize = 100;

/// Maximum user attributes persisted by mappers.
pub const MAX_USER_ATTRS: usize = 100;

/// Maximum conditions in an advanced claim/attribute mapper.
const MAX_CONDITIONS: usize = 32;

/// Regex compilation memory cap (prevents ReDoS from untrusted patterns).
const MAX_REGEX_BYTES: usize = 64 * 1024;

/// Provider-level synchronization mode for brokered logins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SyncMode {
    /// Apply mappers and profile copy only on first broker login.
    #[default]
    Import,
    /// Apply mappers and profile updates on every broker login, reconciling
    /// mapped attributes, roles, and groups.
    Force,
    /// Apply on first login and additively update on returning logins.
    Legacy,
}

impl SyncMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "IMPORT" => Some(Self::Import),
            "FORCE" => Some(Self::Force),
            "LEGACY" => Some(Self::Legacy),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Import => "IMPORT",
            Self::Force => "FORCE",
            Self::Legacy => "LEGACY",
        }
    }
}

/// Per-mapper synchronization mode (`INHERIT` defers to the provider's mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MapperSyncMode {
    #[default]
    Inherit,
    Import,
    Force,
    Legacy,
}

impl MapperSyncMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "INHERIT" => Some(Self::Inherit),
            "IMPORT" => Some(Self::Import),
            "FORCE" => Some(Self::Force),
            "LEGACY" => Some(Self::Legacy),
            _ => None,
        }
    }

    pub fn resolve(self, provider: SyncMode) -> SyncMode {
        match self {
            Self::Inherit => provider,
            Self::Import => SyncMode::Import,
            Self::Force => SyncMode::Force,
            Self::Legacy => SyncMode::Legacy,
        }
    }
}

/// Catalog entry for a supported Keycloak identity provider mapper type.
#[derive(Clone, Copy, Debug)]
pub struct MapperKind {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub help: &'static str,
}

/// Supported Keycloak 26.8.4 OIDC and SAML identity provider mapper types.
pub const KINDS: &[MapperKind] = &[
    MapperKind {
        id: "oidc-user-attribute-idp-mapper",
        name: "Attribute Importer",
        category: "Attribute Importer",
        help: "Imports a claim from the identity provider token into a user attribute.",
    },
    MapperKind {
        id: "hardcoded-attribute-idp-mapper",
        name: "Hardcoded Attribute",
        category: "Attribute Importer",
        help: "Sets a user attribute to a fixed value when the user signs in through the provider.",
    },
    MapperKind {
        id: "oidc-hardcoded-role-idp-mapper",
        name: "Hardcoded Role",
        category: "Role Importer",
        help: "Grants a fixed role when the user signs in through the provider.",
    },
    MapperKind {
        id: "oidc-role-idp-mapper",
        name: "Claim to Role",
        category: "Role Importer",
        help: "Grants a role when a claim in the identity provider token has a given value.",
    },
    MapperKind {
        id: "keycloak-oidc-role-idp-mapper",
        name: "External Role to Role",
        category: "Role Importer",
        help: "Maps an external Keycloak role claim to a local realm or client role.",
    },
    MapperKind {
        id: "keycloak-oidc-role-to-role-idp-mapper",
        name: "Keycloak Role to Role",
        category: "Role Importer",
        help: "Maps an external Keycloak role claim to a local realm or client role.",
    },
    MapperKind {
        id: "oidc-advanced-role-idp-mapper",
        name: "Advanced Claim to Role",
        category: "Role Importer",
        help: "Grants a role when all configured OIDC claims match.",
    },
    MapperKind {
        id: "oidc-hardcoded-group-idp-mapper",
        name: "Hardcoded Group",
        category: "Group Importer",
        help: "Adds the user to a fixed group when they sign in through the provider.",
    },
    MapperKind {
        id: "oidc-advanced-group-idp-mapper",
        name: "Advanced Claim to Group",
        category: "Group Importer",
        help: "Adds the user to a group when claims in the identity provider token match.",
    },
    MapperKind {
        id: "saml-user-attribute-idp-mapper",
        name: "SAML Attribute Importer",
        category: "Attribute Importer",
        help: "Imports a SAML attribute into a user attribute.",
    },
    MapperKind {
        id: "saml-role-idp-mapper",
        name: "SAML Attribute to Role",
        category: "Role Importer",
        help: "Grants a role when a SAML attribute has a given value.",
    },
    MapperKind {
        id: "saml-advanced-role-idp-mapper",
        name: "SAML Advanced Attribute to Role",
        category: "Role Importer",
        help: "Grants a role when all configured SAML attributes match.",
    },
    MapperKind {
        id: "saml-hardcoded-role-idp-mapper",
        name: "SAML Hardcoded Role",
        category: "Role Importer",
        help: "Grants a fixed role when the user signs in through the SAML provider.",
    },
    MapperKind {
        id: "saml-advanced-group-idp-mapper",
        name: "SAML Advanced Attribute to Group",
        category: "Group Importer",
        help: "Adds the user to a group when configured SAML attributes match.",
    },
    MapperKind {
        id: "saml-hardcoded-group-idp-mapper",
        name: "SAML Hardcoded Group",
        category: "Group Importer",
        help: "Adds the user to a fixed group when they sign in through the SAML provider.",
    },
];

/// Whether `id` is a supported identity provider mapper type.
pub fn is_known_kind(id: &str) -> bool {
    KINDS.iter().any(|kind| kind.id == id)
}

/// Validate a mapper `config` JSON object (optional `syncMode`, bounded strings).
pub fn validate_config(value: Option<&Value>) -> Result<Value, String> {
    let map = match value {
        None | Some(Value::Null) => return Ok(json!({})),
        Some(Value::Object(map)) => map,
        Some(_) => return Err("config must be an object".to_string()),
    };
    if let Some(sync) = map.get("syncMode").and_then(Value::as_str) {
        if MapperSyncMode::parse(sync).is_none() {
            return Err("config.syncMode must be INHERIT, IMPORT, FORCE, or LEGACY".to_string());
        }
    }
    Ok(Value::Object(map.clone()))
}

/// Verified upstream data presented to the mapper engine.
pub enum MapperSource<'a> {
    Oidc(&'a Map<String, Value>),
    Saml(&'a ValidatedSamlAssertion),
}

/// Net changes produced by evaluating all mappers for one brokered login.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MapperEffects {
    /// Mapped `email` field, if any attribute mapper targeted `email`.
    pub email: Option<String>,
    /// Mapped `firstName` field, if any attribute mapper targeted `firstName`.
    pub first_name: Option<String>,
    /// Mapped `lastName` field, if any attribute mapper targeted `lastName`.
    pub last_name: Option<String>,
    /// Custom user attributes to write (`key -> values`).
    pub set_attributes: BTreeMap<String, Vec<String>>,
    /// Custom user attributes to clear (targeted by a `FORCE` mapper whose
    /// source claim/attribute was absent, and not set by another mapper).
    pub clear_attributes: BTreeSet<String>,
    /// Role targets (`"role"` or `"clientId.role"`) to grant.
    pub grant_roles: BTreeSet<String>,
    /// Role targets to remove (targeted by a non-matching `FORCE` mapper and
    /// not granted by any matching mapper).
    pub revoke_roles: BTreeSet<String>,
    /// Group targets (path `"/a/b"` or name `"a"`) to add the user to.
    pub grant_groups: BTreeSet<String>,
    /// Group targets to remove the user from (targeted by a non-matching
    /// `FORCE` mapper and not granted by any matching mapper).
    pub revoke_groups: BTreeSet<String>,
}

impl MapperEffects {
    pub fn is_empty(&self) -> bool {
        self.email.is_none()
            && self.first_name.is_none()
            && self.last_name.is_none()
            && self.set_attributes.is_empty()
            && self.clear_attributes.is_empty()
            && self.grant_roles.is_empty()
            && self.revoke_roles.is_empty()
            && self.grant_groups.is_empty()
            && self.revoke_groups.is_empty()
    }
}

/// Evaluate all mappers belonging to a provider for a single login.
///
/// `first_login` is `true` when the broker link is newly created (JIT
/// provisioning or initial email linking) and `false` on returning logins.
pub fn evaluate(
    mappers: &[Value],
    provider_sync_mode: SyncMode,
    first_login: bool,
    source: &MapperSource<'_>,
) -> MapperEffects {
    let mut effects = MapperEffects::default();
    let mut force_clear_attrs = BTreeSet::new();
    let mut force_revoke_roles = BTreeSet::new();
    let mut force_revoke_groups = BTreeSet::new();

    for mapper in mappers.iter().take(MAX_MAPPERS) {
        let Some(kind) = mapper.get("identityProviderMapper").and_then(Value::as_str) else {
            continue;
        };
        let empty = Map::new();
        let cfg = mapper
            .get("config")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let mode = cfg
            .get("syncMode")
            .and_then(Value::as_str)
            .and_then(MapperSyncMode::parse)
            .unwrap_or(MapperSyncMode::Inherit)
            .resolve(provider_sync_mode);

        // IMPORT runs strictly on first broker login.
        if mode == SyncMode::Import && !first_login {
            continue;
        }
        let reconcile = mode == SyncMode::Force && !first_login;

        match (kind, source) {
            ("oidc-user-attribute-idp-mapper", MapperSource::Oidc(claims)) => {
                let Some(target) = cfg_str(cfg, "user.attribute") else {
                    continue;
                };
                let Some(claim_path) = cfg_str(cfg, "claim") else {
                    continue;
                };
                let values = claim(claims, claim_path)
                    .map(extract_strings)
                    .unwrap_or_default();
                apply_attribute(
                    &mut effects,
                    &mut force_clear_attrs,
                    target,
                    values,
                    reconcile,
                );
            }
            ("saml-user-attribute-idp-mapper", MapperSource::Saml(assertion)) => {
                let Some(target) = cfg_str(cfg, "user.attribute") else {
                    continue;
                };
                let values = saml_attribute_values(
                    assertion,
                    cfg_str(cfg, "attribute.name"),
                    cfg_str(cfg, "attribute.friendly.name"),
                );
                apply_attribute(
                    &mut effects,
                    &mut force_clear_attrs,
                    target,
                    values,
                    reconcile,
                );
            }
            ("hardcoded-attribute-idp-mapper", _) => {
                let Some(target) =
                    cfg_str(cfg, "attribute").or_else(|| cfg_str(cfg, "user.attribute"))
                else {
                    continue;
                };
                let Some(value) = cfg_str(cfg, "attribute.value") else {
                    continue;
                };
                let values = bound_values(vec![value.to_string()]);
                apply_attribute(
                    &mut effects,
                    &mut force_clear_attrs,
                    target,
                    values,
                    reconcile,
                );
            }
            ("oidc-hardcoded-role-idp-mapper", MapperSource::Oidc(_))
            | ("saml-hardcoded-role-idp-mapper", MapperSource::Saml(_)) => {
                if let Some(role) = cfg_str(cfg, "role") {
                    if role.len() <= MAX_NAME_LEN {
                        effects.grant_roles.insert(role.to_string());
                    }
                }
            }
            ("oidc-role-idp-mapper", MapperSource::Oidc(claims)) => {
                let Some(role) = cfg_str(cfg, "role").filter(|r| r.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = match (cfg_str(cfg, "claim"), cfg_str(cfg, "claim.value")) {
                    (Some(path), Some(wanted)) => oidc_claim_matches(claims, path, wanted, false),
                    _ => false,
                };
                record_target(
                    matched,
                    reconcile,
                    role,
                    &mut effects.grant_roles,
                    &mut force_revoke_roles,
                );
            }
            (
                "keycloak-oidc-role-idp-mapper" | "keycloak-oidc-role-to-role-idp-mapper",
                MapperSource::Oidc(claims),
            ) => {
                let Some(role) = cfg_str(cfg, "role").filter(|r| r.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = if let Some(external) = cfg_str(cfg, "external.role") {
                    keycloak_external_role_matches(claims, external)
                } else if let (Some(path), Some(wanted)) =
                    (cfg_str(cfg, "claim"), cfg_str(cfg, "claim.value"))
                {
                    oidc_claim_matches(claims, path, wanted, false)
                } else {
                    false
                };
                record_target(
                    matched,
                    reconcile,
                    role,
                    &mut effects.grant_roles,
                    &mut force_revoke_roles,
                );
            }
            ("oidc-advanced-role-idp-mapper", MapperSource::Oidc(claims)) => {
                let Some(role) = cfg_str(cfg, "role").filter(|r| r.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = oidc_advanced_matches(claims, cfg);
                record_target(
                    matched,
                    reconcile,
                    role,
                    &mut effects.grant_roles,
                    &mut force_revoke_roles,
                );
            }
            ("saml-role-idp-mapper", MapperSource::Saml(assertion)) => {
                let Some(role) = cfg_str(cfg, "role").filter(|r| r.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = match cfg_str(cfg, "attribute.value") {
                    Some(wanted) => saml_attribute_values(
                        assertion,
                        cfg_str(cfg, "attribute.name"),
                        cfg_str(cfg, "attribute.friendly.name"),
                    )
                    .iter()
                    .any(|v| v == wanted),
                    None => false,
                };
                record_target(
                    matched,
                    reconcile,
                    role,
                    &mut effects.grant_roles,
                    &mut force_revoke_roles,
                );
            }
            ("saml-advanced-role-idp-mapper", MapperSource::Saml(assertion)) => {
                let Some(role) = cfg_str(cfg, "role").filter(|r| r.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = saml_advanced_matches(assertion, cfg);
                record_target(
                    matched,
                    reconcile,
                    role,
                    &mut effects.grant_roles,
                    &mut force_revoke_roles,
                );
            }
            ("oidc-hardcoded-group-idp-mapper", MapperSource::Oidc(_))
            | ("saml-hardcoded-group-idp-mapper", MapperSource::Saml(_)) => {
                if let Some(group) = cfg_str(cfg, "group") {
                    if group.len() <= MAX_NAME_LEN {
                        effects.grant_groups.insert(group.to_string());
                    }
                }
            }
            ("oidc-advanced-group-idp-mapper", MapperSource::Oidc(claims)) => {
                let Some(group) = cfg_str(cfg, "group").filter(|g| g.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = oidc_advanced_matches(claims, cfg);
                record_target(
                    matched,
                    reconcile,
                    group,
                    &mut effects.grant_groups,
                    &mut force_revoke_groups,
                );
            }
            ("saml-advanced-group-idp-mapper", MapperSource::Saml(assertion)) => {
                let Some(group) = cfg_str(cfg, "group").filter(|g| g.len() <= MAX_NAME_LEN) else {
                    continue;
                };
                let matched = saml_advanced_matches(assertion, cfg);
                record_target(
                    matched,
                    reconcile,
                    group,
                    &mut effects.grant_groups,
                    &mut force_revoke_groups,
                );
            }
            _ => {}
        }
    }

    // Reconcile conflicts: any explicit grant/set wins over a non-matching FORCE revocation.
    for key in force_clear_attrs {
        if !effects.set_attributes.contains_key(&key) {
            effects.clear_attributes.insert(key);
        }
    }
    for role in force_revoke_roles {
        if !effects.grant_roles.contains(&role) {
            effects.revoke_roles.insert(role);
        }
    }
    for group in force_revoke_groups {
        if !effects.grant_groups.contains(&group) {
            effects.revoke_groups.insert(group);
        }
    }
    effects
}

fn cfg_str<'a>(cfg: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    cfg.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn cfg_bool(cfg: &Map<String, Value>, key: &str) -> bool {
    match cfg.get(key) {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn record_target(
    matched: bool,
    reconcile: bool,
    target: &str,
    grants: &mut BTreeSet<String>,
    revokes: &mut BTreeSet<String>,
) {
    if matched {
        grants.insert(target.to_string());
    } else if reconcile {
        revokes.insert(target.to_string());
    }
}

fn bound_values(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .filter(|v| !v.is_empty() && v.len() <= MAX_VALUE_LEN)
        .take(MAX_VALUES_PER_ATTR)
        .collect()
}

fn extract_strings(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Bool(b) => out.push(b.to_string()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(items) => {
            for item in items.iter().take(MAX_VALUES_PER_ATTR) {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Bool(b) => out.push(b.to_string()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    bound_values(out)
}

fn apply_attribute(
    effects: &mut MapperEffects,
    force_clear: &mut BTreeSet<String>,
    target: &str,
    values: Vec<String>,
    reconcile: bool,
) {
    if target.is_empty() || target.len() > MAX_NAME_LEN {
        return;
    }
    let first = values.first().cloned();
    if target.eq_ignore_ascii_case("email") {
        if let Some(email) = first {
            effects.email = Some(email);
        }
        return;
    }
    if target.eq_ignore_ascii_case("firstName") || target.eq_ignore_ascii_case("first_name") {
        if let Some(first_name) = first {
            effects.first_name = Some(first_name);
        }
        return;
    }
    if target.eq_ignore_ascii_case("lastName") || target.eq_ignore_ascii_case("last_name") {
        if let Some(last_name) = first {
            effects.last_name = Some(last_name);
        }
        return;
    }
    if !values.is_empty() {
        if effects.set_attributes.len() < MAX_USER_ATTRS
            || effects.set_attributes.contains_key(target)
        {
            effects.set_attributes.insert(target.to_string(), values);
        }
    } else if reconcile {
        force_clear.insert(target.to_string());
    }
}

fn value_matches(actual: &str, wanted: &str, is_regex: bool) -> bool {
    if !is_regex {
        return actual == wanted;
    }
    if wanted.len() > MAX_NAME_LEN {
        return false;
    }
    RegexBuilder::new(&format!("^(?:{wanted})$"))
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .is_ok_and(|re| re.is_match(actual))
}

fn oidc_claim_matches(
    claims: &Map<String, Value>,
    path: &str,
    wanted: &str,
    is_regex: bool,
) -> bool {
    let Some(value) = claim(claims, path) else {
        return false;
    };
    extract_strings(value)
        .iter()
        .any(|actual| value_matches(actual, wanted, is_regex))
}

fn keycloak_external_role_matches(claims: &Map<String, Value>, external_role: &str) -> bool {
    // Check realm_access.roles first (exact match, supporting dotted realm role names).
    if oidc_claim_matches(claims, "realm_access.roles", external_role, false) {
        return true;
    }
    // Check resource_access.<client>.roles when written as "<client>.<role>".
    if let Some((client, role)) = external_role.split_once('.') {
        if let Some(roles) = claims
            .get("resource_access")
            .and_then(|v| v.get(client))
            .and_then(|v| v.get("roles"))
        {
            if extract_strings(roles).iter().any(|actual| actual == role) {
                return true;
            }
        }
    }
    false
}

fn parse_key_value_conditions(raw: Option<&Value>) -> Vec<(String, String)> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let parsed: Option<Value> = match raw {
        Value::String(text) => serde_json::from_str(text).ok(),
        Value::Array(_) => Some(raw.clone()),
        _ => None,
    };
    let Some(Value::Array(entries)) = parsed else {
        return Vec::new();
    };
    entries
        .into_iter()
        .take(MAX_CONDITIONS)
        .filter_map(|entry| {
            let obj = entry.as_object()?;
            let key = obj.get("key").and_then(Value::as_str)?.trim().to_string();
            let val = obj.get("value").and_then(Value::as_str)?.trim().to_string();
            (!key.is_empty()).then_some((key, val))
        })
        .collect()
}

fn oidc_advanced_matches(claims: &Map<String, Value>, cfg: &Map<String, Value>) -> bool {
    let is_regex = cfg_bool(cfg, "are.claim.values.regex");
    let conditions = parse_key_value_conditions(cfg.get("claims"));
    if !conditions.is_empty() {
        return conditions
            .iter()
            .all(|(path, wanted)| oidc_claim_matches(claims, path, wanted, is_regex));
    }
    match (cfg_str(cfg, "claim"), cfg_str(cfg, "claim.value")) {
        (Some(path), Some(wanted)) => oidc_claim_matches(claims, path, wanted, is_regex),
        _ => false,
    }
}

fn saml_attribute_values(
    assertion: &ValidatedSamlAssertion,
    name: Option<&str>,
    friendly: Option<&str>,
) -> Vec<String> {
    if let Some(name) = name {
        if let Some(values) = assertion.attributes.get(name) {
            return bound_values(values.clone());
        }
        if let Some(values) = assertion.friendly_attributes.get(name) {
            return bound_values(values.clone());
        }
    }
    if let Some(friendly) = friendly {
        if let Some(values) = assertion.friendly_attributes.get(friendly) {
            return bound_values(values.clone());
        }
        if let Some(values) = assertion.attributes.get(friendly) {
            return bound_values(values.clone());
        }
    }
    Vec::new()
}

fn saml_advanced_matches(assertion: &ValidatedSamlAssertion, cfg: &Map<String, Value>) -> bool {
    let is_regex = cfg_bool(cfg, "are.attribute.values.regex");
    let conditions = parse_key_value_conditions(cfg.get("attributes"));
    if !conditions.is_empty() {
        return conditions.iter().all(|(attr_name, wanted)| {
            saml_attribute_values(assertion, Some(attr_name), Some(attr_name))
                .iter()
                .any(|actual| value_matches(actual, wanted, is_regex))
        });
    }
    match cfg_str(cfg, "attribute.value") {
        Some(wanted) => saml_attribute_values(
            assertion,
            cfg_str(cfg, "attribute.name"),
            cfg_str(cfg, "attribute.friendly.name"),
        )
        .iter()
        .any(|actual| value_matches(actual, wanted, is_regex)),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn oidc_claims(val: Value) -> Map<String, Value> {
        val.as_object().unwrap().clone()
    }

    fn saml_assertion(
        attrs: Vec<(&str, Vec<&str>)>,
        friendly: Vec<(&str, Vec<&str>)>,
    ) -> ValidatedSamlAssertion {
        ValidatedSamlAssertion {
            response_id: "_resp".into(),
            assertion_id: "_assert".into(),
            issuer: "https://idp.example".into(),
            in_response_to: None,
            name_id: "ada@example.com".into(),
            name_id_format: None,
            session_index: None,
            email: Some("ada@example.com".into()),
            given_name: None,
            surname: None,
            display_name: None,
            groups: Vec::new(),
            attributes: attrs
                .into_iter()
                .map(|(k, vs)| (k.to_string(), vs.into_iter().map(str::to_string).collect()))
                .collect(),
            friendly_attributes: friendly
                .into_iter()
                .map(|(k, vs)| (k.to_string(), vs.into_iter().map(str::to_string).collect()))
                .collect(),
            authn_instant: Some(Utc::now()),
            not_on_or_after: Utc::now(),
            accepted_until: Utc::now(),
        }
    }

    #[test]
    fn import_runs_only_on_first_login_while_force_reconciles_returning() {
        let mappers = vec![
            json!({
                "name": "dept",
                "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                "config": { "claim": "profile.department", "user.attribute": "department" }
            }),
            json!({
                "name": "eng-role",
                "identityProviderMapper": "oidc-role-idp-mapper",
                "config": { "claim": "roles", "claim.value": "engineer", "role": "dev" }
            }),
            json!({
                "name": "eng-group",
                "identityProviderMapper": "oidc-advanced-group-idp-mapper",
                "config": {
                    "claims": "[{\"key\":\"team\",\"value\":\"core\"}]",
                    "group": "/engineering"
                }
            }),
        ];
        let claims = oidc_claims(json!({
            "profile": { "department": "R&D" },
            "roles": ["engineer"],
            "team": "core"
        }));

        // IMPORT on first login applies everything.
        let first = evaluate(
            &mappers,
            SyncMode::Import,
            true,
            &MapperSource::Oidc(&claims),
        );
        assert_eq!(
            first.set_attributes.get("department"),
            Some(&vec!["R&D".to_string()])
        );
        assert!(first.grant_roles.contains("dev"));
        assert!(first.grant_groups.contains("/engineering"));

        // IMPORT on returning login does nothing.
        let returning_import = evaluate(
            &mappers,
            SyncMode::Import,
            false,
            &MapperSource::Oidc(&claims),
        );
        assert!(returning_import.is_empty());

        // FORCE on returning login with missing claims revokes roles/groups and clears attributes.
        let empty = oidc_claims(json!({}));
        let returning_force = evaluate(
            &mappers,
            SyncMode::Force,
            false,
            &MapperSource::Oidc(&empty),
        );
        assert!(returning_force.clear_attributes.contains("department"));
        assert!(returning_force.revoke_roles.contains("dev"));
        assert!(returning_force.revoke_groups.contains("/engineering"));

        // LEGACY on returning login is additive only (does not clear or revoke).
        let returning_legacy = evaluate(
            &mappers,
            SyncMode::Legacy,
            false,
            &MapperSource::Oidc(&empty),
        );
        assert!(returning_legacy.is_empty());
    }

    #[test]
    fn keycloak_external_role_and_per_mapper_override_work() {
        let mappers = vec![
            json!({
                "name": "kc-client-role",
                "identityProviderMapper": "keycloak-oidc-role-idp-mapper",
                "config": {
                    "external.role": "billing.editor",
                    "role": "app.billing-writer",
                    "syncMode": "FORCE"
                }
            }),
            json!({
                "name": "fixed",
                "identityProviderMapper": "hardcoded-attribute-idp-mapper",
                "config": { "attribute": "source", "attribute.value": "partner", "syncMode": "IMPORT" }
            }),
        ];
        let claims = oidc_claims(json!({
            "resource_access": { "billing": { "roles": ["editor"] } }
        }));
        let first = evaluate(
            &mappers,
            SyncMode::Import,
            true,
            &MapperSource::Oidc(&claims),
        );
        assert!(first.grant_roles.contains("app.billing-writer"));
        assert_eq!(
            first.set_attributes.get("source"),
            Some(&vec!["partner".to_string()])
        );

        // On returning login under provider IMPORT, the FORCE mapper still reconciles while IMPORT mapper skips.
        let empty = oidc_claims(json!({}));
        let second = evaluate(
            &mappers,
            SyncMode::Import,
            false,
            &MapperSource::Oidc(&empty),
        );
        assert!(second.revoke_roles.contains("app.billing-writer"));
        assert!(second.set_attributes.is_empty());
    }

    #[test]
    fn saml_mappers_handle_attributes_roles_and_groups() {
        let mappers = vec![
            json!({
                "name": "dept",
                "identityProviderMapper": "saml-user-attribute-idp-mapper",
                "config": { "attribute.friendly.name": "department", "user.attribute": "department" }
            }),
            json!({
                "name": "role",
                "identityProviderMapper": "saml-role-idp-mapper",
                "config": { "attribute.name": "urn:roles", "attribute.value": "ops", "role": "operator" }
            }),
            json!({
                "name": "grp",
                "identityProviderMapper": "saml-advanced-group-idp-mapper",
                "config": {
                    "attributes": "[{\"key\":\"urn:team\",\"value\":\"infra-.*\"}]",
                    "are.attribute.values.regex": "true",
                    "group": "/infra"
                }
            }),
        ];
        let assertion = saml_assertion(
            vec![("urn:roles", vec!["ops"]), ("urn:team", vec!["infra-core"])],
            vec![("department", vec!["platform"])],
        );
        let out = evaluate(
            &mappers,
            SyncMode::Force,
            true,
            &MapperSource::Saml(&assertion),
        );
        assert_eq!(
            out.set_attributes.get("department"),
            Some(&vec!["platform".to_string()])
        );
        assert!(out.grant_roles.contains("operator"));
        assert!(out.grant_groups.contains("/infra"));
    }

    #[test]
    fn matching_mapper_wins_over_non_matching_force_mapper_for_same_target() {
        let mappers = vec![
            json!({
                "name": "by-a",
                "identityProviderMapper": "oidc-role-idp-mapper",
                "config": { "claim": "a", "claim.value": "yes", "role": "shared" }
            }),
            json!({
                "name": "by-b",
                "identityProviderMapper": "oidc-role-idp-mapper",
                "config": { "claim": "b", "claim.value": "yes", "role": "shared" }
            }),
        ];
        let claims = oidc_claims(json!({ "a": "yes" }));
        let out = evaluate(
            &mappers,
            SyncMode::Force,
            false,
            &MapperSource::Oidc(&claims),
        );
        assert!(out.grant_roles.contains("shared"));
        assert!(!out.revoke_roles.contains("shared"));
    }
}
