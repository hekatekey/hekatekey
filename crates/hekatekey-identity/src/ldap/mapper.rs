//! What an entry becomes: the mappers of `federation/ldap/.../mappers`.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::client::{Entry, Scope, Search};
use super::component::Component;
use super::config::{Directory, EditMode, Vendor};
use super::dn::{self, Dn};
use super::filter::{is_attribute, Filter, RULE_IN_CHAIN};
use crate::scim::precis::user_name_key;

/// Values of one mapped attribute, and the bytes of each. What is over is
/// left out: an attribute ends up in tokens and pages.
pub const MAX_VALUES: usize = 200;
pub const MAX_VALUE: usize = 4096;
/// Groups or roles one mapper reads for one user.
pub const MAX_MEMBERSHIPS: usize = 1000;
/// Groups or roles one mapper synchronizes.
pub const MAX_GROUPS: usize = 10_000;
/// Groups inside groups.
pub const MAX_GROUP_DEPTH: usize = 16;

/// Attributes Keycloak gives a user of a directory (`LDAPConstants.java`).
pub const LDAP_ID: &str = "LDAP_ID";
pub const LDAP_ENTRY_DN: &str = "LDAP_ENTRY_DN";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapper {
    pub id: String,
    pub name: String,
    pub kind: MapperKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapperKind {
    Attribute {
        user: String,
        ldap: String,
        binary: bool,
    },
    FullName {
        ldap: String,
        write_only: bool,
    },
    HardcodedAttribute {
        user: String,
        value: String,
    },
    /// Only used when an entry is created, which never happens here.
    HardcodedLdapAttribute,
    HardcodedGroup {
        path: String,
    },
    HardcodedRole {
        role: String,
    },
    Memberships(Box<Memberships>),
    AccountControl {
        /// Active Directory Lightweight Directory Services.
        lightweight: bool,
    },
}

/// Groups or roles read from group entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memberships {
    pub of: MembershipsOf,
    pub base: String,
    pub name_attribute: String,
    pub object_classes: Vec<String>,
    pub filter: Option<Filter>,
    pub member_attribute: String,
    /// The user attribute `member_attribute` holds; `None`: the DN.
    pub member_is: Option<String>,
    pub member_of_attribute: String,
    pub strategy: Strategy,
    /// Read when a user is imported, never again.
    pub import_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipsOf {
    Groups {
        preserve_inheritance: bool,
        drop_missing: bool,
        /// The local group they are under; `/` for the top.
        path: String,
    },
    /// Roles of the realm (`None`) or of a client.
    Roles { client: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Member,
    MemberOf,
    /// Active Directory's: groups of groups too, resolved by the server.
    Recursive,
}

const UNSUPPORTED_MODE: &str = "Mode LDAP_ONLY is not supported: group and role memberships are \
     never written to the directory. Use READ_ONLY or IMPORT";

impl Mapper {
    /// The error is for the directory's administrator.
    pub fn new(
        component: &Component,
        vendor: Vendor,
        edit_mode: EditMode,
        username_attribute: &str,
    ) -> Result<Self, String> {
        let required = |key: &str| {
            component
                .get(key)
                .map(str::to_string)
                .ok_or_else(|| format!("{}: {key} is required", component.name))
        };
        let attribute = |key: &str, default: Option<&str>| {
            let name = component
                .get(key)
                .or(default)
                .ok_or_else(|| format!("{}: {key} is required", component.name))?;
            if is_attribute(name) {
                Ok(name.to_string())
            } else {
                Err(format!(
                    "{}: {key} is not an attribute name",
                    component.name
                ))
            }
        };
        let kind = match component.provider_id.as_str() {
            "user-attribute-ldap-mapper" => MapperKind::Attribute {
                user: required("user.model.attribute")?,
                ldap: attribute("ldap.attribute", None)?,
                binary: component.flag("is.binary.attribute"),
            },
            "full-name-ldap-mapper" => {
                let write_only = component.flag("write.only");
                if write_only && edit_mode != EditMode::Writable {
                    return Err(
                        "Can not set write only when LDAP provider mode is not WRITABLE".into(),
                    );
                }
                if write_only && component.flag("read.only") {
                    return Err("Can not set write-only and read-only together".into());
                }
                MapperKind::FullName {
                    ldap: attribute("ldap.full.name.attribute", Some("cn"))?,
                    write_only,
                }
            }
            "hardcoded-attribute-mapper" => MapperKind::HardcodedAttribute {
                user: required("user.model.attribute")?,
                value: required("attribute.value")?,
            },
            "hardcoded-ldap-attribute-mapper" => MapperKind::HardcodedLdapAttribute,
            "hardcoded-ldap-group-mapper" => MapperKind::HardcodedGroup {
                path: required("group")?,
            },
            "hardcoded-ldap-role-mapper" => MapperKind::HardcodedRole {
                role: required("role")?,
            },
            "msad-user-account-control-mapper" => MapperKind::AccountControl { lightweight: false },
            "msad-lds-user-account-control-mapper" => {
                MapperKind::AccountControl { lightweight: true }
            }
            kind @ ("group-ldap-mapper" | "role-ldap-mapper") => {
                let groups = kind == "group-ldap-mapper";
                let by_uid = match component.get("membership.attribute.type") {
                    None | Some("DN") => false,
                    Some("UID") => true,
                    Some(other) => {
                        return Err(format!("membership.attribute.type {other:?} is not known"))
                    }
                };
                let of = if groups {
                    let preserve_inheritance = component.flag("preserve.group.inheritance");
                    if preserve_inheritance && by_uid {
                        return Err("Not possible to preserve group inheritance and use UID membership type together.".into());
                    }
                    if component.get("mapped.group.attributes").is_some() {
                        return Err(
                            "Groups have no attributes here: leave mapped.group.attributes empty"
                                .into(),
                        );
                    }
                    MembershipsOf::Groups {
                        preserve_inheritance,
                        drop_missing: component.flag("drop.non.existing.groups.during.sync"),
                        path: component.get("groups.path").unwrap_or("/").to_string(),
                    }
                } else if component.get("use.realm.roles.mapping").is_none()
                    || component.flag("use.realm.roles.mapping")
                {
                    MembershipsOf::Roles { client: None }
                } else {
                    let client = component.get("client.id").ok_or(
                        "Client ID needs to be provided in config when Realm Roles Mapping is not used.",
                    )?;
                    MembershipsOf::Roles {
                        client: Some(client.to_string()),
                    }
                };
                let (base, name, classes, filter) = if groups {
                    (
                        "groups.dn",
                        "group.name.ldap.attribute",
                        "group.object.classes",
                        "groups.ldap.filter",
                    )
                } else {
                    (
                        "roles.dn",
                        "role.name.ldap.attribute",
                        "role.object.classes",
                        "roles.ldap.filter",
                    )
                };
                let base = required(base)?;
                if Dn::parse(&base).map_or(true, |dn| dn.is_empty()) {
                    return Err(format!(
                        "{}: {base:?} is not a distinguished name",
                        component.name
                    ));
                }
                let mut object_classes = component.list(classes);
                if object_classes.is_empty() {
                    let default = match vendor {
                        Vendor::ActiveDirectory => "group",
                        _ => "groupOfNames",
                    };
                    object_classes = vec![default.to_string()];
                }
                Self::mode(component)?;
                let strategy = component
                    .get("user.roles.retrieve.strategy")
                    .unwrap_or("BY_MEMBER_ATTRIBUTE");
                MapperKind::Memberships(Box::new(Memberships {
                    of,
                    base,
                    name_attribute: attribute(name, Some("cn"))?,
                    object_classes,
                    filter: component
                        .get(filter)
                        .map(Filter::parse)
                        .transpose()
                        .map_err(|_| {
                            format!("{}: {filter} is not an LDAP filter", component.name)
                        })?,
                    member_attribute: attribute("membership.ldap.attribute", Some("member"))?,
                    member_is: by_uid
                        .then(|| {
                            attribute("membership.user.ldap.attribute", Some(username_attribute))
                        })
                        .transpose()?,
                    member_of_attribute: attribute("memberof.ldap.attribute", Some("memberOf"))?,
                    strategy: if strategy.contains("USER_MEMBEROF") {
                        Strategy::MemberOf
                    } else if strategy.ends_with("RECURSIVELY") {
                        Strategy::Recursive
                    } else {
                        Strategy::Member
                    },
                    import_only: Self::mode(component)?,
                }))
            }
            other => return Err(format!("Mapper type {other:?} is not supported")),
        };
        Ok(Mapper {
            id: component.id.clone(),
            name: component.name.clone(),
            kind,
        })
    }

    /// Whether memberships are read at the import only.
    fn mode(component: &Component) -> Result<bool, String> {
        match component.get("mode") {
            None | Some("READ_ONLY") => Ok(false),
            Some("IMPORT") => Ok(true),
            Some("LDAP_ONLY") => Err(UNSUPPORTED_MODE.into()),
            Some(other) => Err(format!("mode {other:?} is not known")),
        }
    }
}

/// An entry read as a user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryUser {
    /// The directory's stable identifier.
    pub external_id: String,
    pub dn: String,
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    /// Mapped attributes the entry has no value for.
    pub absent: Vec<String>,
    /// `false`: the directory has the account disabled.
    pub enabled: bool,
}

/// Why an entry is not a user. For the log and the sync report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    #[error("the entry has no stable identifier")]
    NoIdentifier,
    #[error("the entry has no usable user name")]
    NoUsername,
    #[error("the entry is outside the users DN")]
    OutsideBase,
}

/// `ACCOUNTDISABLE` of `userAccountControl`.
const ACCOUNT_DISABLED: i64 = 0x2;
/// `accountExpires` of an account that never does, besides 0.
const NEVER_EXPIRES: i64 = i64::MAX;
/// From the first day of 1601 to that of 1970, in seconds: Active Directory
/// counts from the one, in tenths of a microsecond.
const FROM_1601: i64 = 11_644_473_600;
/// `PASSWD_NOTREQD` and `PASSWORD_EXPIRED`, cleared by a new password.
const PASSWORD_FLAGS: i64 = 0x20 | 0x80_0000;

/// `userAccountControl` once a password was set.
pub fn control_with_password(control: i64) -> i64 {
    control & !PASSWORD_FLAGS
}

impl Directory {
    fn is_guid(&self) -> bool {
        self.uuid_attribute.eq_ignore_ascii_case("objectGUID")
    }

    /// The identifier of eDirectory: a GUID too, written as its bytes are
    /// (`LDAPUtil.decodeGuid`).
    fn is_edirectory_guid(&self) -> bool {
        self.vendor == Vendor::EDirectory && self.uuid_attribute.eq_ignore_ascii_case("guid")
    }

    /// An entry's stable identifier, as text.
    pub fn external_id(&self, entry: &Entry) -> Option<String> {
        let [value] = entry.values(&self.uuid_attribute) else {
            return None;
        };
        let id = if self.is_guid() {
            Uuid::from_bytes_le(value.as_slice().try_into().ok()?).to_string()
        } else if self.is_edirectory_guid() {
            Uuid::from_slice(value).ok()?.to_string()
        } else {
            std::str::from_utf8(value).ok()?.trim().to_string()
        };
        (1..=255).contains(&id.len()).then_some(id)
    }

    fn identifier(&self, external_id: &str) -> Option<Vec<u8>> {
        if self.is_guid() {
            return Some(Uuid::parse_str(external_id).ok()?.to_bytes_le().to_vec());
        }
        if self.is_edirectory_guid() {
            return Some(Uuid::parse_str(external_id).ok()?.as_bytes().to_vec());
        }
        Some(external_id.as_bytes().to_vec())
    }

    /// What is asked for of a user's entry.
    fn attributes(&self) -> Vec<String> {
        let mut names = vec![
            self.uuid_attribute.as_str(),
            self.username_attribute.as_str(),
        ];
        match self.vendor {
            Vendor::ActiveDirectory => names.extend(["userAccountControl", "accountExpires"]),
            Vendor::RedHat => names.push("nsAccountLock"),
            _ => names.push("pwdAccountLockedTime"),
        }
        for mapper in &self.mappers {
            match &mapper.kind {
                MapperKind::Attribute {
                    ldap,
                    binary: false,
                    ..
                }
                | MapperKind::FullName {
                    ldap,
                    write_only: false,
                } => names.push(ldap),
                MapperKind::Memberships(memberships) => {
                    if memberships.strategy == Strategy::MemberOf {
                        names.push(&memberships.member_of_attribute);
                    }
                    names.extend(memberships.member_is.as_deref());
                }
                MapperKind::AccountControl { lightweight } => names.push(if *lightweight {
                    "msDS-UserAccountDisabled"
                } else {
                    "userAccountControl"
                }),
                _ => {}
            }
        }
        let mut seen = HashSet::new();
        names
            .into_iter()
            .filter(|name| seen.insert(name.to_ascii_lowercase()))
            .map(str::to_string)
            .collect()
    }

    fn search(&self, condition: Option<Filter>, limit: usize) -> Search {
        let mut parts = Filter::object_classes(&self.object_classes);
        parts.extend(self.custom_filter.clone());
        parts.extend(condition);
        Search {
            base: self.users_dn.clone(),
            scope: self.scope,
            filter: Filter::And(parts),
            attributes: self.attributes(),
            limit,
        }
    }

    /// The searches for what someone typed: by user name, and by email when
    /// it could be one. Two entries are enough to refuse an ambiguous name.
    pub fn named(&self, name: &str, by_email: bool) -> Vec<Search> {
        let name = name.trim();
        let mut searches =
            vec![self.search(Some(Filter::equal(&self.username_attribute, name)), 2)];
        if let Some(email) = self
            .email_attribute()
            .filter(|_| by_email && name.contains('@'))
        {
            searches.push(self.search(Some(Filter::equal(email, name)), 2));
        }
        searches
    }

    /// The attribute mapped to a user's email.
    fn email_attribute(&self) -> Option<&str> {
        self.mappers.iter().find_map(|mapper| match &mapper.kind {
            MapperKind::Attribute {
                user,
                ldap,
                binary: false,
            } if user.eq_ignore_ascii_case("email") => Some(ldap.as_str()),
            _ => None,
        })
    }

    /// The search for users already known.
    pub fn identified(&self, external_ids: &[&str]) -> Search {
        let ids = external_ids
            .iter()
            .filter_map(|id| self.identifier(id))
            .map(|id| Filter::equal(&self.uuid_attribute, id))
            .collect();
        // One more: an identifier two entries have identifies none.
        self.search(Some(Filter::Or(ids)), external_ids.len() + 1)
    }

    /// The search for every user, or those created or changed since.
    pub fn everyone(&self, since: Option<DateTime<Utc>>) -> Search {
        let changed = since.map(|since| {
            let (created, modified, format) = match self.vendor {
                Vendor::ActiveDirectory => ("whenCreated", "whenChanged", "%Y%m%d%H%M%S.0Z"),
                _ => ("createTimestamp", "modifyTimestamp", "%Y%m%d%H%M%SZ"),
            };
            let since = since.format(format).to_string().into_bytes();
            Filter::Or(vec![
                Filter::AtLeast(created.into(), since.clone()),
                Filter::AtLeast(modified.into(), since),
            ])
        });
        self.search(changed, self.max_users)
    }

    /// The search that tells whether the users DN can be read at all.
    pub fn base(&self) -> Search {
        Search {
            base: self.users_dn.clone(),
            scope: Scope::Base,
            filter: Filter::Present("objectClass".into()),
            attributes: vec!["objectClass".into()],
            limit: 1,
        }
    }

    pub fn user(&self, entry: &Entry) -> Result<DirectoryUser, EntryError> {
        let external_id = self.external_id(entry).ok_or(EntryError::NoIdentifier)?;
        let within =
            |base: &str| Some(Dn::parse(&entry.dn).ok()?.is_within(&Dn::parse(base).ok()?));
        if within(&self.users_dn) != Some(true) {
            return Err(EntryError::OutsideBase);
        }
        let username = entry
            .text(&self.username_attribute)
            .filter(|name| name.len() <= 255 && user_name_key(name).is_some())
            .ok_or(EntryError::NoUsername)?;
        let mut user = DirectoryUser {
            external_id,
            dn: entry.dn.clone(),
            username: username.to_string(),
            enabled: self.is_enabled(entry, Utc::now()),
            ..DirectoryUser::default()
        };
        for mapper in &self.mappers {
            match &mapper.kind {
                MapperKind::Attribute {
                    user: name,
                    ldap,
                    binary: false,
                } => user.set(name, entry.texts(ldap)),
                MapperKind::FullName {
                    ldap,
                    write_only: false,
                } => {
                    if let Some(name) = entry.text(ldap).filter(|name| name.len() <= MAX_VALUE) {
                        let (first, last) = match name.rsplit_once(' ') {
                            Some((first, last)) => (Some(first.trim().to_string()), last),
                            None => (None, name),
                        };
                        user.first_name = first.or(user.first_name.take());
                        user.last_name = Some(last.to_string());
                    }
                }
                MapperKind::HardcodedAttribute { user: name, value } => {
                    user.set(name, std::iter::once(value.as_str()));
                }
                _ => {}
            }
        }
        user.attributes
            .insert(LDAP_ID.into(), vec![user.external_id.clone()]);
        user.attributes
            .insert(LDAP_ENTRY_DN.into(), vec![user.dn.clone()]);
        Ok(user)
    }

    /// Whether the directory lets the user in now, as far as the entry says.
    fn is_enabled(&self, entry: &Entry, now: DateTime<Utc>) -> bool {
        let number = |attribute: &str| entry.text(attribute)?.parse::<i64>().ok();
        let control = number("userAccountControl").unwrap_or(0);
        let expired = number("accountExpires")
            .filter(|at| !matches!(*at, 0 | NEVER_EXPIRES))
            .is_some_and(|at| at / 10_000_000 - FROM_1601 <= now.timestamp());
        let is = |attribute: &str, value: &str| {
            entry
                .text(attribute)
                .is_some_and(|found| found.eq_ignore_ascii_case(value))
        };
        control & ACCOUNT_DISABLED == 0
            && !expired
            && !is("msDS-UserAccountDisabled", "true")
            && !is("nsAccountLock", "true")
            // Locked by an administrator, not by wrong passwords
            // (draft-behera-ldap-password-policy §5.3.3).
            && !is("pwdAccountLockedTime", "000001010000Z")
    }
}

impl DirectoryUser {
    fn set<'a>(&mut self, name: &str, values: impl Iterator<Item = &'a str>) {
        let mut values = values
            .map(str::trim)
            .filter(|value| (1..=MAX_VALUE).contains(&value.len()) && !value.contains('\0'))
            .take(MAX_VALUES)
            .map(str::to_string);
        match name.to_ascii_lowercase().as_str() {
            // From the directory's own setting; `email` is never verified
            // here, whatever a mapper says.
            "username" | "emailverified" => {}
            "email" => {
                self.email = values
                    .next()
                    .map(|email| email.to_ascii_lowercase())
                    .filter(|email| is_email(email));
            }
            "firstname" => self.first_name = values.next(),
            "lastname" => self.last_name = values.next(),
            "enabled" => {
                self.enabled &= !values
                    .next()
                    .is_some_and(|value| value.eq_ignore_ascii_case("false"));
            }
            _ => {
                let values: Vec<String> = values.collect();
                if values.is_empty() {
                    if !self.attributes.contains_key(name) {
                        self.absent.push(name.to_string());
                    }
                } else {
                    self.absent.retain(|absent| absent != name);
                    self.attributes.insert(name.to_string(), values);
                }
            }
        }
    }
}

fn is_email(email: &str) -> bool {
    email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}

/// A group entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryGroup {
    pub dn: Dn,
    pub name: String,
    /// The members that are names; only read to build the tree.
    members: Vec<Dn>,
}

impl Memberships {
    fn search(&self, member: Option<Filter>, limit: usize) -> Search {
        let mut parts = Filter::object_classes(&self.object_classes);
        parts.extend(self.filter.clone());
        let mut attributes = vec![self.name_attribute.clone()];
        let tree = matches!(
            self.of,
            MembershipsOf::Groups {
                preserve_inheritance: true,
                ..
            }
        );
        if member.is_none() && tree {
            attributes.push(self.member_attribute.clone());
        }
        parts.extend(member);
        Search {
            base: self.base.clone(),
            scope: Scope::Subtree,
            filter: Filter::And(parts),
            attributes,
            limit,
        }
    }

    /// The search for every group.
    pub fn everything(&self) -> Search {
        self.search(None, MAX_GROUPS)
    }

    /// Where a user's groups are: in a search, or already in the entry.
    pub fn of_user(&self, entry: &Entry) -> UserMemberships {
        if self.strategy == Strategy::MemberOf {
            let Ok(base) = Dn::parse(&self.base) else {
                return UserMemberships::Known(Vec::new());
            };
            return UserMemberships::Known(
                entry
                    .texts(&self.member_of_attribute)
                    .filter(|group| Dn::parse(group).is_ok_and(|group| group.is_within(&base)))
                    .filter_map(|group| dn::leaf(group, &self.name_attribute))
                    .take(MAX_MEMBERSHIPS)
                    .collect(),
            );
        }
        let member = match &self.member_is {
            None => Some(entry.dn.as_str()),
            Some(attribute) => entry.text(attribute),
        };
        let Some(member) = member else {
            return UserMemberships::Known(Vec::new());
        };
        let condition = if self.strategy == Strategy::Recursive {
            Filter::Extensible {
                attribute: Some(self.member_attribute.clone()),
                rule: Some(RULE_IN_CHAIN.into()),
                dn_attributes: false,
                value: member.as_bytes().to_vec(),
            }
        } else {
            Filter::equal(&self.member_attribute, member)
        };
        UserMemberships::Search(self.search(Some(condition), MAX_MEMBERSHIPS))
    }

    /// The entry as a group, if it has a usable name.
    pub fn group(&self, entry: &Entry) -> Option<DirectoryGroup> {
        let name = entry
            .text(&self.name_attribute)
            .filter(|name| name.len() <= 255 && !name.contains('\0'))?;
        Some(DirectoryGroup {
            dn: Dn::parse(&entry.dn).ok()?,
            name: name.to_string(),
            members: entry
                .texts(&self.member_attribute)
                .filter_map(|member| Dn::parse(member).ok())
                .collect(),
        })
    }
}

#[derive(Debug, Clone)]
pub enum UserMemberships {
    /// Names.
    Known(Vec<String>),
    Search(Search),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupTreeError {
    #[error("group {0:?} is inside more than one group: the inheritance cannot be preserved")]
    SeveralParents(String),
    #[error("group {0:?} is inside itself, or nested too deep")]
    TooDeep(String),
}

/// Groups as a tree, parents before children: each with its parent's index
/// (`GroupTreeResolver.java`). Missing members are not groups, or are
/// outside the groups DN, and are left out.
pub fn group_tree(
    groups: Vec<DirectoryGroup>,
) -> Result<Vec<(DirectoryGroup, Option<usize>)>, GroupTreeError> {
    let by_dn: HashMap<Dn, usize> = groups
        .iter()
        .enumerate()
        .map(|(at, group)| (group.dn.clone(), at))
        .collect();
    let mut parents: Vec<Option<usize>> = vec![None; groups.len()];
    for (at, group) in groups.iter().enumerate() {
        for member in &group.members {
            let Some(&child) = by_dn.get(member) else {
                continue;
            };
            if parents[child].is_some_and(|parent| parent != at) {
                return Err(GroupTreeError::SeveralParents(groups[child].name.clone()));
            }
            parents[child] = Some(at);
        }
    }
    let mut depths = Vec::with_capacity(groups.len());
    for at in 0..groups.len() {
        let (mut depth, mut parent) = (0, parents[at]);
        while let Some(up) = parent {
            depth += 1;
            if depth > MAX_GROUP_DEPTH {
                return Err(GroupTreeError::TooDeep(groups[at].name.clone()));
            }
            parent = parents[up];
        }
        depths.push(depth);
    }
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&at| depths[at]);
    let mut places = vec![0; groups.len()];
    for (place, &at) in order.iter().enumerate() {
        places[at] = place;
    }
    let mut groups: Vec<Option<DirectoryGroup>> = groups.into_iter().map(Some).collect();
    Ok(order
        .into_iter()
        .filter_map(|at| Some((groups[at].take()?, parents[at].map(|up| places[up]))))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::config::default_mappers;
    use super::super::config::tests::{component, directory};
    use super::*;

    fn entry(dn: &str, attributes: &[(&str, &[&str])]) -> Entry {
        Entry {
            dn: dn.into(),
            attributes: attributes
                .iter()
                .map(|(name, values)| {
                    let values = values.iter().map(|v| v.as_bytes().to_vec()).collect();
                    (name.to_ascii_lowercase(), values)
                })
                .collect(),
        }
    }

    fn mapper(provider_id: &str, settings: &[(&str, &str)]) -> Component {
        let mut mapper = Component {
            id: provider_id.into(),
            name: provider_id.into(),
            provider_id: provider_id.into(),
            provider_type: super::super::component::STORAGE_MAPPER.into(),
            parent_id: Some("directory".into()),
            ..Component::default()
        };
        for (key, value) in settings {
            mapper.set(key, *value);
        }
        mapper
    }

    fn ana() -> Entry {
        entry(
            "uid=ana,ou=people,dc=example,dc=org",
            &[
                ("entryUUID", &["6c1a8d2e-0000-4000-8000-000000000001"]),
                ("uid", &["ana"]),
                ("cn", &["Ana"]),
                ("sn", &["Silva"]),
                ("mail", &["Ana@Example.org"]),
            ],
        )
    }

    #[test]
    fn an_entry_becomes_a_user() {
        let mut mappers = default_mappers(&component(&[]));
        mappers.push(mapper(
            "user-attribute-ldap-mapper",
            &[
                ("user.model.attribute", "phone"),
                ("ldap.attribute", "telephoneNumber"),
            ],
        ));
        mappers.push(mapper(
            "hardcoded-attribute-mapper",
            &[
                ("user.model.attribute", "source"),
                ("attribute.value", "directory"),
            ],
        ));
        let directory = directory(&[], &mappers).unwrap();
        let mut entry = ana();
        let long = "9".repeat(MAX_VALUE + 1);
        entry.attributes.insert(
            "telephonenumber".into(),
            vec![b"1".to_vec(), long.into_bytes(), b"2".to_vec()],
        );
        let user = directory.user(&entry).unwrap();
        assert_eq!(user.username, "ana");
        assert_eq!(user.email.as_deref(), Some("ana@example.org"));
        assert_eq!(user.first_name.as_deref(), Some("Ana"));
        assert_eq!(user.last_name.as_deref(), Some("Silva"));
        assert_eq!(user.attributes["phone"], ["1", "2"]);
        assert_eq!(user.attributes["source"], ["directory"]);
        assert_eq!(user.attributes[LDAP_ENTRY_DN], [entry.dn.clone()]);
        assert!(user.enabled);

        for (attribute, error) in [
            ("entryuuid", EntryError::NoIdentifier),
            ("uid", EntryError::NoUsername),
        ] {
            let mut entry = entry.clone();
            entry.attributes.remove(attribute);
            assert_eq!(directory.user(&entry), Err(error));
        }
        // Two identifiers identify nobody, and an entry from elsewhere is
        // not one of the directory's users.
        entry
            .attributes
            .get_mut("entryuuid")
            .unwrap()
            .push(b"other".to_vec());
        assert_eq!(directory.user(&entry), Err(EntryError::NoIdentifier));
        let mut outside = ana();
        outside.dn = "uid=ana,ou=admins,dc=example,dc=org".into();
        assert_eq!(directory.user(&outside), Err(EntryError::OutsideBase));
    }

    #[test]
    fn full_names_are_split_at_the_last_space() {
        let directory = directory(&[], &[mapper("full-name-ldap-mapper", &[])]).unwrap();
        let names = |cn: &str| {
            let mut entry = ana();
            entry
                .attributes
                .insert("cn".into(), vec![cn.as_bytes().to_vec()]);
            let user = directory.user(&entry).unwrap();
            (user.first_name, user.last_name)
        };
        assert_eq!(
            names("Ana Maria Silva"),
            (Some("Ana Maria".into()), Some("Silva".into()))
        );
        assert_eq!(names("Ana"), (None, Some("Ana".into())));
    }

    #[test]
    fn disabled_accounts_are_recognized() {
        let enabled = |vendor: &str, attribute: &str, value: &str| {
            let directory = directory(
                &[("vendor", vendor), ("uuidLDAPAttribute", "entryUUID")],
                &[],
            )
            .unwrap();
            assert!(directory
                .everyone(None)
                .attributes
                .iter()
                .any(|name| name == attribute));
            let mut entry = ana();
            entry
                .attributes
                .insert(attribute.to_ascii_lowercase(), vec![value.into()]);
            directory.user(&entry).unwrap().enabled
        };
        assert!(enabled("ad", "userAccountControl", "512"));
        assert!(!enabled("ad", "userAccountControl", "514"));
        // Never, in both ways; at the start of 2001; in the year 3000.
        for (expires, still) in [
            ("0", true),
            ("9223372036854775807", true),
            ("126227808000000000", false),
            ("441481536000000000", true),
        ] {
            assert_eq!(enabled("ad", "accountExpires", expires), still, "{expires}");
        }
        assert!(!enabled("rhds", "nsAccountLock", "TRUE"));
        assert!(!enabled("other", "pwdAccountLockedTime", "000001010000Z"));
        assert!(enabled("other", "pwdAccountLockedTime", "20260101000000Z"));
        assert_eq!(control_with_password(0x200 | 0x20 | 0x2 | 0x80_0000), 0x202);
    }

    /// The value of `LDAPUtilTest.testEncodeEDirectoryGUID`: what Keycloak
    /// has in `LDAP_ID`, so that its users are found again.
    #[test]
    fn edirectory_guids_are_written_as_keycloak_does() {
        const ID: &str = "bcdf4a91-ccb1-ae49-a18f-bcdf4a91ccff";
        let directory = directory(&[("vendor", "edirectory")], &[]).unwrap();
        let bytes = vec![
            0xbc, 0xdf, 0x4a, 0x91, 0xcc, 0xb1, 0xae, 0x49, 0xa1, 0x8f, 0xbc, 0xdf, 0x4a, 0x91,
            0xcc, 0xff,
        ];
        let mut entry = Entry::default();
        entry.attributes.insert("guid".into(), vec![bytes.clone()]);
        assert_eq!(directory.external_id(&entry).as_deref(), Some(ID));
        assert_eq!(directory.identifier(ID), Some(bytes));
        entry.attributes.insert("guid".into(), vec![vec![1, 2, 3]]);
        assert_eq!(directory.external_id(&entry), None);
    }

    #[test]
    fn object_guids_are_written_as_active_directory_shows_them() {
        let directory = directory(&[("vendor", "ad")], &[]).unwrap();
        let bytes: Vec<u8> = (0..16).collect();
        let mut entry = Entry::default();
        entry
            .attributes
            .insert("objectguid".into(), vec![bytes.clone()]);
        let id = directory.external_id(&entry).unwrap();
        assert_eq!(id, "03020100-0504-0706-0809-0a0b0c0d0e0f");
        let Filter::And(parts) = directory.identified(&[&id]).filter else {
            panic!()
        };
        assert_eq!(
            parts.last(),
            Some(&Filter::Or(vec![Filter::equal("objectGUID", bytes)]))
        );
    }

    #[test]
    fn a_typed_name_is_a_value() {
        let directory = directory(&[], &default_mappers(&component(&[]))).unwrap();
        let searches = directory.named("*)(uid=*@x", true);
        assert_eq!(searches.len(), 2);
        assert_eq!(
            searches[0].filter.to_string(),
            r"(&(objectClass=inetOrgPerson)(objectClass=organizationalPerson)(uid=\2a\29\28uid=\2a@x))"
        );
        assert!(searches[1]
            .filter
            .to_string()
            .ends_with(r"(mail=\2a\29\28uid=\2a@x))"));
        assert_eq!(directory.named("ana@example.org", false).len(), 1);
        assert_eq!(directory.named("ana", true).len(), 1);
    }

    #[test]
    fn unsupported_mappers_are_refused() {
        let refused = |provider_id: &str, settings: &[(&str, &str)]| {
            directory(&[], &[mapper(provider_id, settings)]).unwrap_err()
        };
        assert!(refused("certificate-ldap-mapper", &[]).contains("not supported"));
        let groups = ("groups.dn", "ou=groups,dc=example,dc=org");
        assert_eq!(
            refused("group-ldap-mapper", &[groups, ("mode", "LDAP_ONLY")]),
            UNSUPPORTED_MODE
        );
        assert!(refused(
            "group-ldap-mapper",
            &[
                groups,
                ("preserve.group.inheritance", "true"),
                ("membership.attribute.type", "UID")
            ]
        )
        .starts_with("Not possible to preserve"));
        assert!(refused("group-ldap-mapper", &[]).contains("groups.dn is required"));
        assert!(refused(
            "role-ldap-mapper",
            &[
                ("roles.dn", "ou=roles,dc=x"),
                ("use.realm.roles.mapping", "false")
            ]
        )
        .starts_with("Client ID needs"));
    }

    #[test]
    fn a_users_groups_come_from_a_search_or_the_entry() {
        let memberships = |settings: &[(&str, &str)]| {
            let mut all = vec![("groups.dn", "ou=groups,dc=example,dc=org")];
            all.extend(settings);
            let directory = directory(&[], &[mapper("group-ldap-mapper", &all)]).unwrap();
            let MapperKind::Memberships(memberships) = directory.mappers[0].kind.clone() else {
                panic!()
            };
            memberships
        };
        let mut entry = ana();
        entry.attributes.insert(
            "memberof".into(),
            vec![
                b"cn=Sales,ou=groups,dc=example,dc=org".to_vec(),
                b"cn=admins,ou=other,dc=example,dc=org".to_vec(),
            ],
        );
        let filter = |settings: &[(&str, &str)]| match memberships(settings).of_user(&entry) {
            UserMemberships::Search(search) => search.filter.to_string(),
            UserMemberships::Known(names) => names.join(","),
        };
        let strategy = "user.roles.retrieve.strategy";
        assert_eq!(
            filter(&[]),
            "(&(objectClass=groupOfNames)(member=uid=ana,ou=people,dc=example,dc=org))"
        );
        assert_eq!(
            filter(&[
                ("membership.attribute.type", "UID"),
                ("membership.ldap.attribute", "memberUid"),
                ("group.object.classes", "posixGroup")
            ]),
            "(&(objectClass=posixGroup)(memberUid=ana))"
        );
        assert_eq!(
            filter(&[(strategy, "GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE")]),
            "Sales"
        );
        assert!(
            filter(&[(strategy, "LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY")])
                .contains("(member:1.2.840.113556.1.4.1941:=uid=ana")
        );
    }

    fn group(name: &str, members: &[&str]) -> DirectoryGroup {
        let dn = |name: &str| Dn::parse(&format!("cn={name},ou=groups")).unwrap();
        DirectoryGroup {
            dn: dn(name),
            name: name.into(),
            members: members.iter().map(|name| dn(name)).collect(),
        }
    }

    #[test]
    fn nested_groups_are_a_bounded_tree() {
        let tree = group_tree(vec![
            group("north", &[]),
            group("sales", &["north", "missing"]),
            group("all", &["sales"]),
        ])
        .unwrap();
        let shape: Vec<_> = tree
            .iter()
            .map(|(group, parent)| (group.name.as_str(), *parent))
            .collect();
        assert_eq!(
            shape,
            [("all", None), ("sales", Some(0)), ("north", Some(1))]
        );

        assert!(matches!(
            group_tree(vec![group("a", &["b"]), group("b", &["a"])]),
            Err(GroupTreeError::TooDeep(_))
        ));
        assert!(matches!(
            group_tree(vec![group("a", &["a"])]),
            Err(GroupTreeError::TooDeep(_))
        ));
        assert!(matches!(
            group_tree(vec![
                group("a", &["c"]),
                group("b", &["c"]),
                group("c", &[])
            ]),
            Err(GroupTreeError::SeveralParents(_))
        ));
        let deep: Vec<_> = (0..=MAX_GROUP_DEPTH + 1)
            .map(|at| group(&format!("g{at}"), &[&format!("g{}", at + 1)]))
            .collect();
        assert!(group_tree(deep).is_err());
    }
}
