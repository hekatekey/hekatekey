//! Keycloak's SAML protocol mappers: what a client's assertions say about
//! the user besides the `NameID`. The mapper is the same
//! [`ProtocolMapper`] OpenID Connect clients have, of protocol `saml`.
//!
//! The behaviour is that of
//! `KC:services/src/main/java/org/keycloak/protocol/saml/mappers`. A mapper
//! that would have no effect is refused by [`validate`].

use std::collections::BTreeMap;

use uuid::Uuid;

use super::idp::SamlAttribute;
use super::{ATTRNAME_FORMAT_BASIC, ATTRNAME_FORMAT_UNSPECIFIED, ATTRNAME_FORMAT_URI};
use crate::keycloak_storage::RoleClaims;
use crate::protocol_mapper::{ProtocolMapper, Subject};

const NAME: &str = "attribute.name";
const NAME_FORMAT: &str = "attribute.nameformat";
const FRIENDLY_NAME: &str = "friendly.name";
const VALUE: &str = "attribute.value";
const USER_ATTRIBUTE: &str = "user.attribute";
const AGGREGATE: &str = "aggregate.attrs";
const NOTE: &str = "note";
const SINGLE: &str = "single";
const FULL_PATH: &str = "full.path";
const ROLE: &str = "role";
const NEW_ROLE_NAME: &str = "new.role.name";

/// The one session note there is something to read from.
const AUTH_TIME: &str = "AUTH_TIME";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    UserAttribute,
    UserProperty,
    HardcodedAttribute,
    SessionNote,
    Groups,
    RoleList,
    RoleName,
    HardcodedRole,
}

const KINDS: &[(&str, Kind)] = &[
    ("saml-user-attribute-mapper", Kind::UserAttribute),
    ("saml-user-property-mapper", Kind::UserProperty),
    ("saml-hardcode-attribute-mapper", Kind::HardcodedAttribute),
    ("saml-user-session-note-mapper", Kind::SessionNote),
    ("saml-group-membership-mapper", Kind::Groups),
    ("saml-role-list-mapper", Kind::RoleList),
    ("saml-role-name-mapper", Kind::RoleName),
    ("saml-hardcode-role-mapper", Kind::HardcodedRole),
];

fn kind(mapper: &ProtocolMapper) -> Option<Kind> {
    KINDS
        .iter()
        .find(|(name, _)| *name == mapper.protocol_mapper)
        .map(|(_, kind)| *kind)
}

/// The mapper of the `role_list` client scope, which every SAML client of a
/// realm gets by default (`SamlProtocolFactory.java`).
fn role_list() -> ProtocolMapper {
    let config = [(NAME, "Role"), (NAME_FORMAT, "Basic"), (SINGLE, "false")];
    ProtocolMapper {
        id: Uuid::nil(),
        name: "role list".into(),
        protocol: super::keycloak::PROTOCOL.into(),
        protocol_mapper: "saml-role-list-mapper".into(),
        config: config.map(|(k, v)| (k.into(), v.into())).into(),
    }
}

/// Check what is particular to a SAML mapper; its name and sizes are
/// checked by [`crate::protocol_mapper::validate`].
pub fn validate(mapper: &ProtocolMapper) -> Result<(), String> {
    let Some(kind) = kind(mapper) else {
        return Err(format!(
            "protocolMapper {:?} is not supported ({})",
            mapper.protocol_mapper,
            KINDS.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")
        ));
    };
    let required = |key: &str| {
        mapper
            .config(key)
            .ok_or_else(|| format!("{key} is required"))
    };
    match kind {
        Kind::RoleName => {
            required(ROLE)?;
            required(NEW_ROLE_NAME)?;
            return Ok(());
        }
        Kind::HardcodedRole => {
            required(ROLE)?;
            return Ok(());
        }
        Kind::UserAttribute => {
            required(USER_ATTRIBUTE)?;
        }
        Kind::UserProperty => mapper.check_property()?,
        Kind::HardcodedAttribute => {
            required(VALUE)?;
        }
        Kind::SessionNote => {
            let note = required(NOTE)?;
            if note != AUTH_TIME {
                return Err(format!(
                    "{NOTE}: there is no session note {note:?} ({AUTH_TIME})"
                ));
            }
        }
        Kind::Groups | Kind::RoleList => {}
    }
    required(NAME)?;
    match mapper.config(NAME_FORMAT) {
        None => Ok(()),
        Some(format) if name_format(format).is_some() => Ok(()),
        Some(format) => Err(format!(
            "{NAME_FORMAT}: {format:?} is not Basic, URI Reference or Unspecified"
        )),
    }
}

fn name_format(format: &str) -> Option<&'static str> {
    match format {
        "Basic" => Some(ATTRNAME_FORMAT_BASIC),
        "URI Reference" => Some(ATTRNAME_FORMAT_URI),
        "Unspecified" => Some(ATTRNAME_FORMAT_UNSPECIFIED),
        _ => None,
    }
}

/// The user's roles, and what mappers make of their names.
struct Roles<'a> {
    held: &'a RoleClaims,
    renamed: BTreeMap<&'a str, &'a str>,
    hardcoded: Vec<&'a str>,
}

impl<'a> Roles<'a> {
    fn new(held: &'a RoleClaims, mappers: &'a [ProtocolMapper]) -> Self {
        let mut roles = Roles {
            held,
            renamed: BTreeMap::new(),
            hardcoded: Vec::new(),
        };
        for mapper in mappers {
            match (kind(mapper), mapper.config(ROLE)) {
                (Some(Kind::RoleName), Some(role)) => {
                    let name = mapper.config(NEW_ROLE_NAME).unwrap_or(role);
                    roles.renamed.entry(role).or_insert(name);
                }
                (Some(Kind::HardcodedRole), Some(role)) => roles.hardcoded.push(role),
                _ => {}
            }
        }
        roles
    }

    /// Hardcoded names as they are, then the user's, renamed; a client's
    /// role is known to a mapper as `clientId.name`.
    fn names(&self) -> Vec<String> {
        let given = |known_as: &str, name: &str| {
            let renamed = self.renamed.get(known_as).copied();
            renamed.unwrap_or(name).to_string()
        };
        let mut names: Vec<String> = self.hardcoded.iter().map(|r| r.to_string()).collect();
        names.extend(self.held.realm.iter().map(|name| given(name, name)));
        for (client, roles) in &self.held.clients {
            names.extend(
                roles
                    .iter()
                    .map(|name| given(&format!("{client}.{name}"), name)),
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        names.retain(|name| seen.insert(name.clone()));
        names
    }
}

/// The attributes `mappers` make of the user; `defaults` adds the realm's
/// `role_list`, which a role list of the client's own replaces.
pub fn evaluate(
    mappers: &[ProtocolMapper],
    defaults: bool,
    subject: &Subject,
    held: &RoleClaims,
    auth_time: i64,
) -> Vec<SamlAttribute> {
    let default_list = role_list();
    let own_list = mappers.iter().rfind(|m| kind(m) == Some(Kind::RoleList));
    let list = own_list.or(defaults.then_some(&default_list));
    let mut out = Vec::new();
    for mapper in mappers {
        let values = match kind(mapper) {
            Some(Kind::UserAttribute) => {
                let name = mapper.config(USER_ATTRIBUTE).unwrap_or_default();
                subject.attribute(name, mapper.flag(AGGREGATE))
            }
            Some(Kind::UserProperty) => mapper.property_of(subject).into_iter().collect(),
            Some(Kind::HardcodedAttribute) => mapper
                .config(VALUE)
                .map(str::to_string)
                .into_iter()
                .collect(),
            Some(Kind::SessionNote) => vec![auth_time.to_string()],
            Some(Kind::Groups) => subject
                .groups
                .iter()
                .map(|group| {
                    let full = mapper.flag(FULL_PATH);
                    if full { &group.path } else { &group.name }.clone()
                })
                .collect(),
            Some(Kind::RoleList | Kind::RoleName | Kind::HardcodedRole) | None => Vec::new(),
        };
        let each = kind(mapper) == Some(Kind::Groups) && !mapper.flag(SINGLE);
        write(&mut out, mapper, values, each);
    }
    if let Some(list) = list {
        let names = Roles::new(held, mappers).names();
        write(&mut out, list, names, !list.flag(SINGLE));
    }
    out
}

/// One attribute with every value or, with `each`, one attribute for each.
fn write(out: &mut Vec<SamlAttribute>, mapper: &ProtocolMapper, values: Vec<String>, each: bool) {
    let Some(name) = mapper.config(NAME).filter(|_| !values.is_empty()) else {
        return;
    };
    let format = mapper.config(NAME_FORMAT).and_then(name_format);
    let attribute = |values| SamlAttribute {
        name: name.to_string(),
        name_format: Some(format.unwrap_or(ATTRNAME_FORMAT_BASIC).to_string()),
        friendly_name: mapper.config(FRIENDLY_NAME).map(str::to_string),
        values,
    };
    if each {
        out.extend(values.into_iter().map(|value| attribute(vec![value])));
    } else {
        out.push(attribute(values));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_mapper::GroupMembership;
    use serde_json::json;

    fn mapper(kind: &str, config: serde_json::Value) -> ProtocolMapper {
        ProtocolMapper::parse(
            "saml",
            &json!({
                "name": kind, "protocol": "saml", "protocolMapper": kind, "config": config,
            }),
        )
        .unwrap()
    }

    fn refused(kind: &str, config: serde_json::Value) -> String {
        ProtocolMapper::parse(
            "saml",
            &json!({
                "name": kind, "protocol": "saml", "protocolMapper": kind, "config": config,
            }),
        )
        .unwrap_err()
    }

    fn ada() -> (Subject, RoleClaims) {
        let subject = Subject {
            id: "u1".into(),
            username: Some("ada".into()),
            attributes: json!({ "department": ["R&D", "Ops"] })
                .as_object()
                .cloned()
                .unwrap(),
            groups: vec![
                GroupMembership {
                    name: "core".into(),
                    path: "/eng/core".into(),
                    attributes: Vec::new(),
                },
                GroupMembership {
                    name: "all".into(),
                    path: "/all".into(),
                    attributes: Vec::new(),
                },
            ],
            ..Subject::default()
        };
        let roles = RoleClaims {
            realm: vec!["member".into(), "staff".into()],
            clients: BTreeMap::from([("https://sp.test".into(), vec!["staff".into()])]),
        };
        (subject, roles)
    }

    /// `name=value,value` of each attribute.
    fn told(mappers: &[ProtocolMapper], defaults: bool) -> Vec<String> {
        let (subject, roles) = ada();
        evaluate(mappers, defaults, &subject, &roles, 1_700_000_000)
            .into_iter()
            .map(|a| format!("{}={}", a.name, a.values.join(",")))
            .collect()
    }

    #[test]
    fn attributes_say_what_their_mappers_read() {
        let mappers = [
            mapper(
                "saml-user-attribute-mapper",
                json!({ "user.attribute": "department", "attribute.name": "dept" }),
            ),
            mapper(
                "saml-user-attribute-mapper",
                json!({ "user.attribute": "absent", "attribute.name": "absent" }),
            ),
            mapper(
                "saml-user-property-mapper",
                json!({ "user.attribute": "username", "attribute.name": "uid" }),
            ),
            mapper(
                "saml-hardcode-attribute-mapper",
                json!({ "attribute.name": "tenant", "attribute.value": "acme" }),
            ),
            mapper(
                "saml-user-session-note-mapper",
                json!({ "note": "AUTH_TIME", "attribute.name": "since" }),
            ),
        ];
        assert_eq!(
            told(&mappers, false),
            ["dept=R&D,Ops", "uid=ada", "tenant=acme", "since=1700000000"]
        );
    }

    #[test]
    fn names_and_formats_are_the_mapper_s() {
        let (subject, roles) = ada();
        let one = |config| {
            let mapper = mapper("saml-hardcode-attribute-mapper", config);
            evaluate(&[mapper], false, &subject, &roles, 0).remove(0)
        };
        let plain = one(json!({ "attribute.name": "a", "attribute.value": "1" }));
        assert_eq!(plain.name_format.as_deref(), Some(ATTRNAME_FORMAT_BASIC));
        assert_eq!(plain.friendly_name, None);
        let named = one(json!({
            "attribute.name": "urn:oid:2.5.4.42", "attribute.value": "1",
            "attribute.nameformat": "URI Reference", "friendly.name": "givenName",
        }));
        assert_eq!(named.name_format.as_deref(), Some(ATTRNAME_FORMAT_URI));
        assert_eq!(named.friendly_name.as_deref(), Some("givenName"));
    }

    #[test]
    fn groups_are_one_attribute_or_many() {
        let groups = |config| mapper("saml-group-membership-mapper", config);
        assert_eq!(
            told(
                &[groups(
                    json!({ "attribute.name": "member", "single": "true" })
                )],
                false
            ),
            ["member=core,all"]
        );
        assert_eq!(
            told(
                &[groups(
                    json!({ "attribute.name": "member", "full.path": "true" })
                )],
                false
            ),
            ["member=/eng/core", "member=/all"]
        );
    }

    #[test]
    fn roles_are_renamed_added_and_listed_once() {
        assert!(told(&[], false).is_empty());
        assert_eq!(told(&[], true), ["Role=member", "Role=staff"]);
        let changes = [
            mapper("saml-hardcode-role-mapper", json!({ "role": "guest" })),
            mapper(
                "saml-role-name-mapper",
                json!({ "role": "https://sp.test.staff", "new.role.name": "editor" }),
            ),
        ];
        assert_eq!(
            told(&changes, true),
            ["Role=guest", "Role=member", "Role=staff", "Role=editor"]
        );
        // The client's own list takes the place of the realm's.
        let list = mapper(
            "saml-role-list-mapper",
            json!({ "attribute.name": "roles", "single": "true" }),
        );
        assert_eq!(told(&[list], true), ["roles=member,staff"]);
    }

    #[test]
    fn a_mapper_without_effect_is_refused() {
        for (kind, config, why) in [
            ("saml-audience-mapper", json!({}), "not supported"),
            ("saml-javascript-mapper", json!({}), "not supported"),
            ("saml-role-list-mapper", json!({}), "attribute.name"),
            (
                "saml-user-attribute-mapper",
                json!({ "attribute.name": "a" }),
                "user.attribute",
            ),
            (
                "saml-user-property-mapper",
                json!({ "attribute.name": "a", "user.attribute": "password" }),
                "password",
            ),
            (
                "saml-user-session-note-mapper",
                json!({ "attribute.name": "a", "note": "clientHost" }),
                "clientHost",
            ),
            (
                "saml-role-name-mapper",
                json!({ "role": "staff" }),
                "new.role.name",
            ),
            (
                "saml-role-list-mapper",
                json!({ "attribute.name": "a", "attribute.nameformat": "urn" }),
                "urn",
            ),
        ] {
            let error = refused(kind, config);
            assert!(error.contains(why), "{kind}: {error}");
        }
    }
}
