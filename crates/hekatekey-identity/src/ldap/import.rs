//! The directories of a Keycloak realm export. What has no behaviour here
//! is adjusted or left out, and reported.

use std::collections::BTreeMap;

use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::component::{
    is_component_id, Component, BIND_CREDENTIAL, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER,
};
use super::config::{Directory, EditMode, Tls, TRUST_EMAIL};
use super::mapper::{Mapper, MapperKind, MembershipsOf, LDAP_ENTRY_DN, LDAP_ID};

/// A directory to create, disabled: an import has no bind password to give
/// it, and its administrator looks at it before it signs anyone in.
#[derive(Clone, Debug)]
pub struct PlannedDirectory {
    pub component: Component,
    pub mappers: Vec<Component>,
    /// Users of the realm may have a password of their own.
    pub unsynced: bool,
    /// They may choose a new one, here or there.
    pub takes_passwords: bool,
    /// What it decides about: paths groups are under, and the clients
    /// (`None`: the realm) roles are of.
    group_paths: Vec<String>,
    role_clients: Vec<Option<String>>,
}

/// The entry a user of the export comes from, and which of the user's
/// groups and roles are the directory's to take away again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedLink {
    pub component_id: String,
    pub external_id: String,
    pub dn: String,
    pub groups: Vec<String>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
}

/// Something to report: whether it was left out, about what, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub left_out: bool,
    pub subject: String,
    pub message: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Exported {
    id: Option<String>,
    name: String,
    provider_id: String,
    sub_type: Option<String>,
    sub_components: BTreeMap<String, Vec<Exported>>,
    config: BTreeMap<String, Vec<Option<String>>>,
}

impl Exported {
    fn component(&self, provider_type: &str, parent_id: Option<String>) -> Component {
        let id = self.id.clone().filter(|id| is_component_id(id));
        let config = self.config.iter().map(|(key, values)| {
            let values: Vec<String> = values.iter().flatten().cloned().collect();
            (key.clone(), values)
        });
        let mut component = Component {
            id: id.unwrap_or_else(|| Uuid::new_v4().to_string()),
            name: self.name.clone(),
            provider_id: self.provider_id.clone(),
            provider_type: provider_type.to_string(),
            parent_id,
            sub_type: self.sub_type.clone(),
            config: config.collect(),
        };
        if component.name.is_empty() {
            component.name.clone_from(&component.provider_id);
        }
        component
    }
}

struct Notes(Vec<Note>);

impl Notes {
    fn push(&mut self, left_out: bool, component: &Component, message: impl Into<String>) {
        self.0.push(Note {
            left_out,
            subject: format!("userFederation:{}", component.name),
            message: message.into(),
        });
    }

    /// `key` has no behaviour here with the value it has.
    fn change(&mut self, component: &mut Component, key: &str, to: &str, why: &str) {
        let was = component.get(key).unwrap_or_default().to_string();
        component.set(key, to);
        self.push(
            false,
            component,
            format!("{key} {was:?} becomes {to:?}: {why}"),
        );
    }
}

/// The user federation providers of an export's `components`.
pub fn plan(providers: &[serde_json::Value]) -> (Vec<PlannedDirectory>, Vec<Note>) {
    let mut notes = Notes(Vec::new());
    let mut planned = Vec::new();
    for provider in providers {
        let exported = match Exported::deserialize(provider) {
            Ok(exported) => exported,
            Err(e) => {
                notes.push(true, &Component::default(), format!("not a component: {e}"));
                continue;
            }
        };
        planned.extend(directory(&exported, &mut notes));
    }
    (planned, notes.0)
}

fn directory(exported: &Exported, notes: &mut Notes) -> Option<PlannedDirectory> {
    let mut component = exported.component(STORAGE_PROVIDER, None);
    component.config.remove(BIND_CREDENTIAL);
    if component.provider_id != LDAP {
        let message = format!("provider {:?} is not supported", component.provider_id);
        notes.push(true, &component, message);
        return None;
    }
    adjust(&mut component, notes);
    let placeholder = Zeroizing::new("password".to_string());
    let open = |component: &Component, mappers: &[Component]| {
        Directory::new(
            Uuid::nil(),
            Uuid::nil(),
            component,
            mappers,
            Some(&placeholder),
        )
    };
    let bounded = |component: &Component| {
        let bounded = component.name.len() <= 255 && component.is_bounded();
        bounded.then_some(()).ok_or("it is too large".to_string())
    };
    let opened = match bounded(&component).and_then(|()| open(&component, &[])) {
        Ok(opened) => opened,
        Err(e) => {
            notes.push(true, &component, e);
            return None;
        }
    };
    let mut mappers = Vec::new();
    let (mut group_paths, mut role_clients) = (Vec::new(), Vec::new());
    for mapper in exported
        .sub_components
        .get(STORAGE_MAPPER)
        .into_iter()
        .flatten()
    {
        let mut mapper = mapper.component(STORAGE_MAPPER, Some(component.id.clone()));
        adjust_mapper(&mut mapper, notes);
        let read = bounded(&mapper).and_then(|()| {
            Mapper::new(
                &mapper,
                opened.vendor,
                opened.edit_mode,
                &opened.username_attribute,
            )
        });
        match read {
            Ok(read) => {
                if let MapperKind::Memberships(memberships) = read.kind {
                    match memberships.of {
                        _ if memberships.import_only => {}
                        MembershipsOf::Groups { path, .. } => group_paths.push(path),
                        MembershipsOf::Roles { client } => role_clients.push(client),
                    }
                }
                mappers.push(mapper);
            }
            Err(e) => notes.push(true, &mapper, e),
        }
    }
    component.set("enabled", "false");
    notes.push(
        false,
        &component,
        "imported disabled and without its bind credential: enter the credential and enable it \
         for its users to sign in",
    );
    notes.push(
        false,
        &component,
        "the emails of its users are kept in the organization: their accounts have none, unless \
         a platform operator turns trustEmail on",
    );
    if opened.connection.servers.iter().any(|s| s.tls == Tls::None) {
        notes.push(
            false,
            &component,
            "the connection is not encrypted: it cannot be enabled before it uses ldaps:// or \
             StartTLS, unless hekatekey.toml allows plaintext LDAP",
        );
    }
    if !group_paths.is_empty() || !role_clients.is_empty() {
        notes.push(
            false,
            &component,
            "groups and roles of its users that its mappers decide about are taken as the \
             directory's: one given by hand in Keycloak, or that administers the realm, is \
             removed when the user is next read",
        );
    }
    Some(PlannedDirectory {
        component,
        mappers,
        unsynced: opened.edit_mode == EditMode::Unsynced,
        takes_passwords: opened.edit_mode != EditMode::ReadOnly,
        group_paths,
        role_clients,
    })
}

fn adjust(component: &mut Component, notes: &mut Notes) {
    if component.flag(TRUST_EMAIL) {
        let why = "it would make the directory's emails those of accounts in the whole \
                   deployment, which only a platform operator turns on";
        notes.change(component, TRUST_EMAIL, "false", why);
    }
    for (key, why) in [
        ("allowKerberosAuthentication", "Kerberos is not supported"),
        (
            "useKerberosForPasswordAuthentication",
            "Kerberos is not supported",
        ),
        (
            "syncRegistrations",
            "users are not created in the directory",
        ),
        (
            "enableLdapPasswordPolicy",
            "the password policy control is not supported",
        ),
    ] {
        if component.flag(key) {
            notes.change(component, key, "false", why);
        }
    }
    if component.get("importEnabled").is_some() && !component.flag("importEnabled") {
        let why = "a directory's users are always imported";
        notes.change(component, "importEnabled", "true", why);
    }
    if component.get("referral").is_some_and(|r| r != "ignore") {
        notes.change(
            component,
            "referral",
            "ignore",
            "referrals are never followed",
        );
    }
}

fn adjust_mapper(mapper: &mut Component, notes: &mut Notes) {
    if mapper.get("mode") == Some("LDAP_ONLY") {
        let why = "memberships are not written to the directory";
        notes.change(mapper, "mode", "READ_ONLY", why);
    }
    if mapper.get("mapped.group.attributes").is_some() {
        let why = "groups have no attributes here";
        notes.change(mapper, "mapped.group.attributes", "", why);
    }
}

impl PlannedDirectory {
    /// The link of a user of the export with these attributes, groups and
    /// roles; `None` when the export does not say which entry it is.
    pub fn link(
        &self,
        attributes: &BTreeMap<String, Vec<String>>,
        groups: &[String],
        realm_roles: &[String],
        client_roles: &BTreeMap<String, Vec<String>>,
    ) -> Option<PlannedLink> {
        let value = |name: &str| attributes.get(name)?.first().filter(|v| !v.is_empty());
        let under = |group: &str| {
            self.group_paths.iter().any(|path| {
                let path = path.trim_end_matches('/');
                group
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        let of_realm = self.role_clients.contains(&None);
        Some(PlannedLink {
            component_id: self.component.id.clone(),
            external_id: value(LDAP_ID)?.clone(),
            dn: value(LDAP_ENTRY_DN).cloned().unwrap_or_default(),
            groups: groups.iter().filter(|g| under(g)).cloned().collect(),
            realm_roles: realm_roles.iter().filter(|_| of_realm).cloned().collect(),
            client_roles: client_roles
                .iter()
                .filter(|(client, _)| self.role_clients.contains(&Some((*client).clone())))
                .map(|(client, roles)| (client.clone(), roles.clone()))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn provider(config: serde_json::Value, mappers: serde_json::Value) -> serde_json::Value {
        let mut all = json!({
            "connectionUrl": ["ldaps://ldap.example"], "bindDn": ["cn=admin"],
            "bindCredential": ["very secret"], "usersDn": ["ou=people,dc=example"],
            "editMode": ["READ_ONLY"], "enabled": ["true"],
        });
        for (key, value) in config.as_object().unwrap() {
            all[key] = value.clone();
        }
        json!({ "id": "dir", "name": "corp", "providerId": "ldap", "config": all,
                "subComponents": { STORAGE_MAPPER: mappers } })
    }

    #[test]
    fn a_directory_is_planned_disabled_and_without_its_password() {
        let (planned, notes) = plan(&[provider(json!({}), json!([]))]);
        let component = &planned[0].component;
        assert_eq!(component.id, "dir");
        assert_eq!(component.get("enabled"), Some("false"));
        assert!(!format!("{planned:?} {notes:?}").contains("very secret"));
        assert_eq!(notes.len(), 2);
    }

    #[test]
    fn what_has_no_behaviour_here_is_adjusted_or_left_out() {
        let config = json!({
            "allowKerberosAuthentication": ["true"], "syncRegistrations": ["true"],
            "importEnabled": ["false"], "referral": ["follow"], "trustEmail": ["true"],
        });
        let mappers = json!([
            { "id": "g", "name": "groups", "providerId": "group-ldap-mapper", "config": {
                "groups.dn": ["ou=groups,dc=example"], "mode": ["LDAP_ONLY"],
                "mapped.group.attributes": ["description"] } },
            { "id": "k", "name": "krb", "providerId": "kerberos-principal-attribute-mapper" },
        ]);
        let (planned, notes) = plan(&[
            provider(config, mappers),
            provider(json!({ "usersDn": ["nowhere"] }), json!([])),
            json!({ "name": "krb5", "providerId": "kerberos" }),
            json!("nonsense"),
        ]);
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].component.get(TRUST_EMAIL), Some("false"));
        assert!(notes
            .iter()
            .any(|note| note.message.starts_with("trustEmail")));
        assert_eq!(planned[0].mappers.len(), 1);
        assert_eq!(planned[0].mappers[0].get("mode"), Some("READ_ONLY"));
        let left_out = notes.iter().filter(|note| note.left_out);
        assert_eq!(left_out.count(), 4, "{notes:#?}");
    }

    #[test]
    fn a_link_holds_what_the_mappers_decide_about() {
        let mapper = |provider: &str, config: serde_json::Value| json!({ "name": provider, "providerId": provider, "config": config });
        let mappers = json!([
            mapper(
                "group-ldap-mapper",
                json!({
                "groups.dn": ["ou=groups,dc=example"], "groups.path": ["/ldap"] })
            ),
            mapper(
                "role-ldap-mapper",
                json!({
                "roles.dn": ["ou=roles,dc=example"], "client.id": ["app"],
                "use.realm.roles.mapping": ["false"] })
            ),
        ]);
        let (planned, _) = plan(&[provider(json!({}), mappers)]);
        let list = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let clients = BTreeMap::from([
            ("app".to_string(), list(&["seller"])),
            ("other".to_string(), list(&["buyer"])),
        ]);
        let groups = list(&["/ldap/sales", "/ldapish", "/staff"]);
        let link = |attributes: &BTreeMap<String, Vec<String>>| {
            planned[0].link(attributes, &groups, &list(&["user"]), &clients)
        };
        assert_eq!(link(&BTreeMap::new()), None);
        let id = BTreeMap::from([(LDAP_ID.to_string(), list(&["1-2-3"]))]);
        let link = link(&id).unwrap();
        assert_eq!(link.external_id, "1-2-3");
        assert_eq!(link.groups, ["/ldap/sales"]);
        assert_eq!(link.realm_roles, [""; 0]);
        assert_eq!(link.client_roles.keys().collect::<Vec<_>>(), ["app"]);
    }
}
