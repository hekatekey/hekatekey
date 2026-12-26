//! A directory's entry as a member of the organization: imported the first
//! time, brought up to date after that, suspended when the directory has it
//! disabled or no longer.
//!
//! What a directory says never gives administration of anything: a member
//! is imported as a plain member, and groups and roles that lead to an
//! administrator's role are left out. Whoever answers for the directory can
//! otherwise make themselves one.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::audit::{AuditEventType, NewAuditEvent};
use hekatekey_identity::group::Group;
use hekatekey_identity::keycloak_admin_roles::{realm_management_client_id, AdminRole};
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder};
use hekatekey_identity::ldap::client::{DirectoryError, Entry};
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::mapper::{
    group_tree, DirectoryUser, EntryError, GroupTreeError, MapperKind, Memberships, MembershipsOf,
    UserMemberships,
};
use hekatekey_identity::ldap::store::{DirectoryStore, ImportError, Link};
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, ScimUserRecord, UserWrite};
use hekatekey_identity::security_event::InitiatingEntity;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::auth::login_hardening::record;
use crate::ssf::events::{self, Audience};
use crate::HekatekeyState;

/// The provisioning domain of what directories write: they use no
/// `externalId`, and disturb nobody else's.
const DOMAIN: &str = "ldap";

#[derive(Debug, thiserror::Error)]
pub(crate) enum MemberError {
    #[error(transparent)]
    Entry(#[from] EntryError),
    #[error("the user name is another member's")]
    NameTaken,
    #[error("the directory has the account disabled")]
    Disabled,
    #[error(transparent)]
    Groups(#[from] GroupTreeError),
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    #[error(transparent)]
    Storage(#[from] Error),
}

impl MemberError {
    /// Whether it says something about this entry only.
    pub(crate) fn is_of_the_entry(&self) -> bool {
        matches!(
            self,
            MemberError::Entry(_) | MemberError::NameTaken | MemberError::Disabled
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Imported,
    Updated,
    None,
}

/// What groups and roles the organization has, read once per run.
pub(crate) struct Realm {
    org_id: Uuid,
    groups: Vec<Group>,
    /// By the client's Hekatekey id, `None` for the realm's.
    roles: Vec<KeycloakRole>,
    /// Roles that are, or contain, one of `realm-management`'s.
    admin_roles: HashSet<Uuid>,
    /// Whether a group itself holds one of those.
    admin_groups: HashMap<Uuid, bool>,
    /// Mappers whose groups were read from the directory in this run.
    synced: HashSet<String>,
}

pub(crate) fn store(state: &HekatekeyState) -> Result<&dyn DirectoryStore, Error> {
    let store = state.storage.directories.as_deref();
    store.ok_or_else(|| Error::Internal("this storage has no directories".into()))
}

impl Realm {
    pub(crate) async fn load(state: &HekatekeyState, org_id: Uuid) -> Result<Self, Error> {
        let edges = state.keycloak().composite_edges(org_id).await?;
        let mut admin_roles: HashSet<Uuid> =
            AdminRole::ALL.iter().map(|role| role.id(org_id)).collect();
        let mut queue: Vec<Uuid> = admin_roles.iter().copied().collect();
        while let Some(child) = queue.pop() {
            for (parent, _) in edges.iter().filter(|(_, c)| *c == child) {
                if admin_roles.insert(*parent) {
                    queue.push(*parent);
                }
            }
        }
        Ok(Realm {
            org_id,
            groups: state.storage.groups.list_groups_for_org(org_id).await?,
            roles: state.keycloak().all_roles(org_id).await?,
            admin_roles,
            admin_groups: HashMap::new(),
            synced: HashSet::new(),
        })
    }

    fn group(&self, id: Uuid) -> Option<&Group> {
        self.groups.iter().find(|group| group.group_id == id)
    }

    /// The group and those it is in; members of one have the roles of all.
    fn with_parents(&self, id: Uuid) -> Vec<Uuid> {
        let mut path = vec![id];
        while let Some(parent) = self
            .group(path[path.len() - 1])
            .and_then(|group| group.parent_group_id)
            .filter(|parent| !path.contains(parent))
        {
            path.push(parent);
        }
        path
    }

    async fn administers(&mut self, state: &HekatekeyState, group: Uuid) -> Result<bool, Error> {
        for id in self.with_parents(group) {
            let holds = match self.admin_groups.get(&id) {
                Some(holds) => *holds,
                None => {
                    let held = state
                        .keycloak()
                        .held_roles(self.org_id, RoleHolder::Group(id))
                        .await?;
                    let holds = held.iter().any(|r| self.admin_roles.contains(&r.role_id));
                    self.admin_groups.insert(id, holds);
                    holds
                }
            };
            if holds {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The group at `/a/b`: `Some(None)` for the top, `None` when there is
    /// none, or two.
    fn at_path(&self, path: &str) -> Option<Option<Uuid>> {
        path.split('/')
            .filter(|name| !name.is_empty())
            .try_fold(None, |parent, name| self.child(parent, name).map(Some))
    }

    fn child(&self, parent: Option<Uuid>, name: &str) -> Option<Uuid> {
        self.only(|group| group.parent_group_id == parent && group.name == name)
    }

    fn only(&self, is: impl Fn(&Group) -> bool) -> Option<Uuid> {
        let mut found = self.groups.iter().filter(|group| is(group));
        match (found.next(), found.next()) {
            (Some(group), None) => Some(group.group_id),
            _ => None,
        }
    }

    fn within(&self, id: Uuid, top: Option<Uuid>) -> bool {
        top.is_none_or(|top| id != top && self.with_parents(id).contains(&top))
    }

    async fn create_group(
        &mut self,
        state: &HekatekeyState,
        name: &str,
        parent: Option<Uuid>,
    ) -> Result<Uuid, Error> {
        let group = state
            .storage
            .groups
            .create_group(self.org_id, name, parent)
            .await?;
        let id = group.group_id;
        self.groups.push(group);
        Ok(id)
    }
}

/// A run's report, as Keycloak's `SynchronizationResult`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub added: u32,
    pub updated: u32,
    pub removed: u32,
    pub failed: u32,
}

/// Read a mapper's groups or roles from the directory into the
/// organization.
pub(crate) async fn sync_memberships(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    mapper_id: &str,
    memberships: &Memberships,
) -> Result<Counts, MemberError> {
    let entries = state
        .ldap
        .search(directory, &memberships.everything())
        .await?;
    let found: Vec<_> = entries
        .iter()
        .filter_map(|entry| memberships.group(entry))
        .collect();
    let mut counts = Counts {
        failed: u32::try_from(entries.len() - found.len()).unwrap_or(u32::MAX),
        ..Counts::default()
    };
    realm.synced.insert(mapper_id.to_string());
    let MembershipsOf::Groups {
        preserve_inheritance,
        drop_missing,
        path,
    } = &memberships.of
    else {
        for group in &found {
            match role_named(state, realm, memberships, &group.name).await? {
                Some((_, true)) => counts.added += 1,
                Some((_, false)) => counts.updated += 1,
                None => counts.failed += 1,
            }
        }
        return Ok(counts);
    };
    let Some(top) = realm.at_path(path) else {
        return Err(Error::bad_request(format!("there is no group {path}")).into());
    };
    let tree = if *preserve_inheritance {
        group_tree(found)?
    } else {
        found.into_iter().map(|group| (group, None)).collect()
    };
    let mut places: Vec<Uuid> = Vec::with_capacity(tree.len());
    for (group, parent) in &tree {
        let parent = parent.map(|at| places[at]).or(top);
        // Found by name wherever it is, as Keycloak does; one that moved in
        // the directory stays where it is here.
        let known = if *preserve_inheritance {
            realm.only(|g| g.name == group.name && realm.within(g.group_id, top))
        } else {
            realm.child(parent, &group.name)
        };
        places.push(match known {
            Some(id) => {
                counts.updated += 1;
                id
            }
            None => {
                counts.added += 1;
                realm.create_group(state, &group.name, parent).await?
            }
        });
    }
    if *drop_missing {
        let kept: HashSet<Uuid> = places.into_iter().collect();
        let dropped: Vec<Uuid> = realm
            .groups
            .iter()
            .map(|group| group.group_id)
            .filter(|id| !kept.contains(id) && realm.within(*id, top))
            // What is under one that stays goes, what is above it does not.
            .filter(|id| {
                !kept
                    .iter()
                    .any(|kept| realm.with_parents(*kept).contains(id))
            })
            .collect();
        for id in dropped {
            if realm.group(id).is_none() || realm.administers(state, id).await? {
                continue;
            }
            state.storage.groups.delete_group(realm.org_id, id).await?;
            counts.removed += 1;
            let gone: HashSet<Uuid> = realm
                .groups
                .iter()
                .map(|group| group.group_id)
                .filter(|other| realm.with_parents(*other).contains(&id))
                .collect();
            realm.groups.retain(|group| !gone.contains(&group.group_id));
        }
    }
    Ok(counts)
}

/// The role `name` of the mapper's container and whether it was created
/// now; `None` for a name a directory does not decide about.
async fn role_named(
    state: &HekatekeyState,
    realm: &mut Realm,
    memberships: &Memberships,
    name: &str,
) -> Result<Option<(Uuid, bool)>, Error> {
    let MembershipsOf::Roles { client } = &memberships.of else {
        return Ok(None);
    };
    let client = match client {
        None => None,
        Some(id) => match state
            .keycloak()
            .hekatekey_client_id(realm.org_id, id)
            .await?
        {
            Some(id) if id != realm_management_client_id(realm.org_id) => Some(id),
            _ => return Ok(None),
        },
    };
    find_or_create_role(state, realm, client, name).await
}

async fn find_or_create_role(
    state: &HekatekeyState,
    realm: &mut Realm,
    client_id: Option<String>,
    name: &str,
) -> Result<Option<(Uuid, bool)>, Error> {
    // The membership roles are realm roles too, and not a directory's.
    let membership = ["owner", "admin", "member", "viewer"];
    if client_id.is_none() && membership.contains(&name.to_ascii_lowercase().as_str()) {
        return Ok(None);
    }
    let known = |realm: &Realm| {
        let mut roles = realm.roles.iter();
        roles
            .find(|role| role.client_id == client_id && role.name == name)
            .map(|role| role.role_id)
    };
    if let Some(id) = known(realm) {
        return Ok(Some((id, false)));
    }
    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: client_id.clone(),
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    };
    if state.keycloak().create_role(realm.org_id, &role).await? {
        let id = role.role_id;
        realm.roles.push(role);
        return Ok(Some((id, true)));
    }
    // Created meanwhile.
    realm.roles = state.keycloak().all_roles(realm.org_id).await?;
    Ok(known(realm).map(|id| (id, false)))
}

/// Groups and roles the directory gives a user: those to follow, and those
/// only given at the import.
#[derive(Default)]
struct Granted {
    groups: HashSet<Uuid>,
    roles: HashSet<Uuid>,
    imported_groups: HashSet<Uuid>,
    imported_roles: HashSet<Uuid>,
}

async fn granted(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    entry: &Entry,
    importing: bool,
) -> Result<Granted, MemberError> {
    let mut granted = Granted::default();
    for mapper in &directory.mappers {
        match &mapper.kind {
            MapperKind::HardcodedGroup { path } => {
                match realm.at_path(path).flatten() {
                    Some(id) => granted.groups.insert(id),
                    None => continue,
                };
            }
            MapperKind::HardcodedRole { role } => {
                if let Some(id) = hardcoded_role(state, realm, role).await? {
                    granted.roles.insert(id);
                }
            }
            MapperKind::Memberships(memberships) if importing || !memberships.import_only => {
                let names = match memberships.of_user(entry) {
                    UserMemberships::Known(names) => names,
                    UserMemberships::Search(search) => {
                        let found = state.ldap.search(directory, &search).await?;
                        let groups = found.iter().filter_map(|entry| memberships.group(entry));
                        groups.map(|group| group.name).collect()
                    }
                };
                let once = memberships.import_only;
                for name in names {
                    if matches!(memberships.of, MembershipsOf::Roles { .. }) {
                        let role = role_named(state, realm, memberships, &name).await?;
                        if let Some((id, _)) = role {
                            let to = if once {
                                &mut granted.imported_roles
                            } else {
                                &mut granted.roles
                            };
                            to.insert(id);
                        }
                    } else if let Some(id) =
                        group_named(state, directory, realm, &mapper.id, memberships, &name).await?
                    {
                        let to = if once {
                            &mut granted.imported_groups
                        } else {
                            &mut granted.groups
                        };
                        to.insert(id);
                    }
                }
            }
            _ => {}
        }
    }
    for groups in [&mut granted.groups, &mut granted.imported_groups] {
        for id in groups.clone() {
            if realm.administers(state, id).await? {
                groups.remove(&id);
            }
        }
    }
    for roles in [&mut granted.roles, &mut granted.imported_roles] {
        roles.retain(|id| !realm.admin_roles.contains(id));
    }
    Ok(granted)
}

/// `role` or `client.role`, as Keycloak writes it
/// (`KeycloakModelUtils.parseRole`).
async fn hardcoded_role(
    state: &HekatekeyState,
    realm: &Realm,
    role: &str,
) -> Result<Option<Uuid>, Error> {
    let find = |client: Option<&str>, name: &str| {
        let mut roles = realm.roles.iter();
        roles
            .find(|role| role.client_id.as_deref() == client && role.name == name)
            .map(|role| role.role_id)
    };
    for (at, _) in role.match_indices('.') {
        let (client, name) = (&role[..at], &role[at + 1..]);
        let client = state
            .keycloak()
            .hekatekey_client_id(realm.org_id, client)
            .await?;
        if let Some(client) = client {
            return Ok(find(Some(&client), name));
        }
    }
    Ok(find(None, role))
}

async fn group_named(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    mapper_id: &str,
    memberships: &Memberships,
    name: &str,
) -> Result<Option<Uuid>, MemberError> {
    let MembershipsOf::Groups {
        preserve_inheritance,
        path,
        ..
    } = &memberships.of
    else {
        return Ok(None);
    };
    let Some(top) = realm.at_path(path) else {
        return Ok(None);
    };
    if !preserve_inheritance {
        if realm
            .groups
            .iter()
            .any(|group| group.parent_group_id == top && group.name == name)
        {
            return Ok(realm.child(top, name));
        }
        return Ok(Some(realm.create_group(state, name, top).await?));
    }
    let find =
        |realm: &Realm| realm.only(|group| group.name == name && realm.within(group.group_id, top));
    if let Some(id) = find(realm) {
        return Ok(Some(id));
    }
    // Where it belongs is only known from the whole tree.
    if !realm.synced.contains(mapper_id) {
        sync_memberships(state, directory, realm, mapper_id, memberships).await?;
    }
    Ok(find(realm))
}

fn document(user: &DirectoryUser, mut document: Map<String, Value>) -> Map<String, Value> {
    let mut name = match document.remove("name") {
        Some(Value::Object(name)) => name,
        _ => Map::new(),
    };
    name.remove("formatted");
    for (key, value) in [
        ("givenName", &user.first_name),
        ("familyName", &user.last_name),
    ] {
        match value {
            Some(value) => name.insert(key.into(), json!(value)),
            None => name.remove(key),
        };
    }
    if !name.is_empty() {
        document.insert("name".into(), Value::Object(name));
    }
    match &user.email {
        Some(email) => document.insert(
            "emails".into(),
            json!([{ "value": email, "type": "work", "primary": true }]),
        ),
        None => document.remove("emails"),
    };
    document
}

fn write(user: &DirectoryUser, stored: Map<String, Value>) -> Result<UserWrite, EntryError> {
    let names = [user.first_name.as_deref(), user.last_name.as_deref()];
    let full_name = names.into_iter().flatten().collect::<Vec<_>>().join(" ");
    Ok(UserWrite {
        user_name: user.username.clone(),
        user_name_key: user_name_key(&user.username).ok_or(EntryError::NoUsername)?,
        document: document(user, stored),
        domain: DOMAIN.into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        account_email: AccountEmail::Set(user.email.clone()),
        account_display_name: (!full_name.is_empty()).then_some(full_name),
    })
}

/// Bring the member of `entry` up to date, importing them if there is none.
/// Disabled entries are imported suspended.
pub(crate) async fn apply(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    entry: &Entry,
) -> Result<(Change, Link), MemberError> {
    let user = directory.user(entry)?;
    let store = store(state)?;
    let org_id = directory.org_id;
    let ids = [user.external_id.clone()];
    let known = store.links(org_id, &directory.id, &ids).await?.pop();
    // Whatever else the entry says, or fails to.
    if let Some(mut link) = known.clone().filter(|_| !user.enabled) {
        link.checked_at = Utc::now();
        if !link.suspended || stands(state, &link).await? {
            suspend(state, &mut link, "disabled").await?;
            return Ok((Change::Updated, link));
        }
    }
    let granted = granted(state, directory, realm, entry, known.is_none()).await?;
    let (mut change, mut link) = match known {
        Some(link) => (update(state, &user, &link).await?, link),
        None => match import(state, directory, &user).await {
            Ok(link) => (Change::Imported, link),
            // By another instance, or another sign-in, meanwhile.
            Err(ImportError::AlreadyLinked) => {
                let link = store.links(org_id, &directory.id, &ids).await?.pop();
                let link =
                    link.ok_or_else(|| Error::Internal("an imported member is gone".into()))?;
                (update(state, &user, &link).await?, link)
            }
            Err(ImportError::NameTaken) => return Err(MemberError::NameTaken),
            Err(ImportError::Storage(e)) => return Err(e.into()),
        },
    };
    let moved = link.dn != user.dn;
    link.dn.clone_from(&user.dn);
    link.checked_at = Utc::now();
    let regrouped = grant(state, &mut link, granted).await?;
    if user.enabled && link.suspended {
        restore(state, &mut link).await?;
        change = Change::Updated;
    } else {
        store.update_link(&link).await?;
        if change == Change::None && (moved || regrouped) {
            change = Change::Updated;
        }
    }
    Ok((change, link))
}

async fn import(
    state: &HekatekeyState,
    directory: &Directory,
    user: &DirectoryUser,
) -> Result<Link, ImportError> {
    let internal = |e: EntryError| ImportError::Storage(Error::Internal(e.to_string()));
    let mut write = write(user, Map::new()).map_err(internal)?;
    write.active = Some(user.enabled);
    let link = Link {
        org_id: directory.org_id,
        component_id: directory.id.clone(),
        external_id: user.external_id.clone(),
        user_id: Uuid::now_v7(),
        dn: user.dn.clone(),
        suspended: !user.enabled,
        groups: Vec::new(),
        roles: Vec::new(),
        checked_at: Utc::now(),
    };
    store(state)?.import_user(&link, &write).await?;
    state
        .keycloak()
        .set_user_attributes(link.org_id, link.user_id, &json!(user.attributes))
        .await?;
    audit(
        state,
        &link,
        AuditEventType::DirectoryUserImported,
        json!({}),
    )
    .await;
    Ok(link)
}

/// The member's names, email and attributes.
async fn update(
    state: &HekatekeyState,
    user: &DirectoryUser,
    link: &Link,
) -> Result<Change, MemberError> {
    let mut change = Change::None;
    let scim = &state.storage.scim;
    let current = scim
        .get_user(link.org_id, DOMAIN, link.user_id)
        .await?
        .ok_or_else(|| Error::Internal("a linked member is gone".into()))?;
    let (stored, name) = match &current.provisioned {
        Some(provisioned) => (provisioned.document.clone(), Some(&provisioned.user_name)),
        None => (Map::new(), None),
    };
    let mut next = write(user, stored.clone())?;
    let same_email = current.email == user.email;
    // An email that is another account's stays theirs; the document has it.
    let same = next.document == stored && name == Some(&next.user_name);
    if !same || (!same_email && next.document.get("emails") != stored.get("emails")) {
        if same_email {
            next.account_email = AccountEmail::Keep;
        }
        change = Change::Updated;
        rewrite(state, link, &current, next).await?;
    }

    let attributes = state
        .keycloak()
        .user_attributes(link.org_id, &[link.user_id])
        .await?
        .remove(&link.user_id);
    let before = match attributes {
        Some(Value::Object(attributes)) => attributes,
        _ => Map::new(),
    };
    let mut after = before.clone();
    for (name, values) in &user.attributes {
        after.insert(name.clone(), json!(values));
    }
    for name in &user.absent {
        after.remove(name);
    }
    if after != before {
        change = Change::Updated;
        state
            .keycloak()
            .set_user_attributes(link.org_id, link.user_id, &Value::Object(after))
            .await?;
    }
    Ok(change)
}

async fn rewrite(
    state: &HekatekeyState,
    link: &Link,
    current: &ScimUserRecord,
    mut next: UserWrite,
) -> Result<(), MemberError> {
    let write = |next: UserWrite| async move {
        let scim = &state.storage.scim;
        scim.update_user(link.org_id, link.user_id, current.revision, &next)
            .await
    };
    let mut result = write(next.clone()).await;
    if matches!(result, Err(ScimStoreError::Uniqueness(_))) {
        next.account_email = AccountEmail::Keep;
        result = write(next.clone()).await;
    }
    match result {
        Ok(_) => Ok(()),
        // Someone else goes by the new name: the old one stays.
        Err(ScimStoreError::Uniqueness(_)) => Err(MemberError::NameTaken),
        // Written meanwhile; the next run is soon enough.
        Err(ScimStoreError::RevisionMismatch) => Ok(()),
        Err(ScimStoreError::Storage(e)) => Err(e.into()),
        Err(e) => Err(Error::Internal(e.to_string()).into()),
    }
}

/// Give what the directory gives now and take away what it gave before.
/// Groups and roles given here by someone are left alone. The link is the
/// caller's to store. Returns whether anything changed.
async fn grant(
    state: &HekatekeyState,
    link: &mut Link,
    granted: Granted,
) -> Result<bool, MemberError> {
    let (org, user) = (link.org_id, link.user_id);
    let now_in = state.storage.groups.list_groups_for_user(org, user).await?;
    let now_in: HashSet<Uuid> = now_in.into_iter().map(|group| group.group_id).collect();
    let holder = RoleHolder::User(user);
    let held = state.keycloak().held_roles(org, holder).await?;
    let held: HashSet<Uuid> = held.into_iter().map(|role| role.role_id).collect();

    let plan =
        |wanted: &HashSet<Uuid>, once: &HashSet<Uuid>, has: &HashSet<Uuid>, ours: &[Uuid]| {
            let add: Vec<Uuid> = wanted
                .union(once)
                .filter(|id| !has.contains(id))
                .copied()
                .collect();
            let gone = |id: &&Uuid| !wanted.contains(id);
            let remove: Vec<Uuid> = ours.iter().filter(gone).copied().collect();
            let mut kept: Vec<Uuid> = wanted
                .iter()
                .filter(|id| ours.contains(id) || !has.contains(id))
                .copied()
                .collect();
            kept.sort();
            (add, remove, kept)
        };
    let (add, remove, groups) = plan(
        &granted.groups,
        &granted.imported_groups,
        &now_in,
        &link.groups,
    );
    let (add_roles, remove_roles, roles) =
        plan(&granted.roles, &granted.imported_roles, &held, &link.roles);
    let changed =
        !(add.is_empty() && remove.is_empty() && add_roles.is_empty() && remove_roles.is_empty());
    if changed {
        // Whose they are is stored before they are given: a failure in
        // between never leaves one that nothing takes away.
        let mut marked = link.clone();
        marked.groups.extend(&groups);
        marked.roles.extend(&roles);
        store(state)?.update_link(&marked).await?;
    }
    for id in remove {
        ignore_missing(
            state
                .storage
                .groups
                .remove_group_member(org, id, user)
                .await,
        )?;
    }
    for id in add {
        ignore_missing(state.storage.groups.add_group_member(org, id, user).await)?;
    }
    for id in remove_roles {
        let keycloak = state.keycloak();
        keycloak.set_role_mapping(org, holder, id, false).await?;
    }
    for id in add_roles {
        let keycloak = state.keycloak();
        ignore_missing(keycloak.set_role_mapping(org, holder, id, true).await)?;
    }
    link.groups = groups;
    link.roles = roles;
    Ok(changed)
}

/// The group or role was deleted meanwhile.
fn ignore_missing(result: Result<(), Error>) -> Result<(), Error> {
    match result {
        Err(e) if e.is_not_found() => Ok(()),
        result => result,
    }
}

/// End the member's access: their membership here, sessions and refresh
/// tokens, and store the link.
pub(crate) async fn suspend(
    state: &HekatekeyState,
    link: &mut Link,
    why: &'static str,
) -> Result<(), Error> {
    let (org, user) = (link.org_id, link.user_id);
    let member = state.storage.admin.get_member_record(org, user).await?;
    if member.suspended_at.is_none() {
        // Stored first: a suspension nobody owns is never lifted.
        link.suspended = true;
        store(state)?.update_link(link).await?;
        let admin = &state.storage.admin;
        admin.set_member_suspended(org, user, true).await?;
        audit(
            state,
            link,
            AuditEventType::DirectoryUserSuspended,
            json!({ "reason": why }),
        )
        .await;
        if member.membership.role == Role::Owner {
            tracing::warn!(org_id = %org, user_id = %user, "a directory suspended an owner");
        }
        let audience = Audience::Organization(org);
        events::account_disabled(state, user, audience, REASON).await;
    } else {
        store(state)?.update_link(link).await?;
    }
    sign_out(state, link).await
}

const REASON: &str = "The organization's directory has the user disabled, or no longer";

pub(crate) async fn sign_out(state: &HekatekeyState, link: &Link) -> Result<(), Error> {
    let reason = FamilyRevocationReason::MembershipEnded;
    let (org, user) = (link.org_id, link.user_id);
    let ended = crate::auth::admin_routes::sign_out_in_org(state, org, user, reason).await?;
    if ended > 0 {
        let audience = Audience::Organization(org);
        events::sessions_revoked(state, user, audience, InitiatingEntity::Admin, REASON).await;
    }
    Ok(())
}

/// Undo [`suspend`], and store the link.
async fn restore(state: &HekatekeyState, link: &mut Link) -> Result<(), Error> {
    let (org, user) = (link.org_id, link.user_id);
    let admin = &state.storage.admin;
    admin.set_member_suspended(org, user, false).await?;
    link.suspended = false;
    store(state)?.update_link(link).await?;
    audit(
        state,
        link,
        AuditEventType::DirectoryUserRestored,
        json!({}),
    )
    .await;
    events::account_enabled(state, user, Audience::Organization(org), REASON).await;
    Ok(())
}

/// Whether the member may act in the organization now.
pub(crate) async fn stands(state: &HekatekeyState, link: &Link) -> Result<bool, Error> {
    let admin = &state.storage.admin;
    let found = admin.get_member_record(link.org_id, link.user_id).await?;
    Ok(found.suspended_at.is_none()
        && found.disabled_at.is_none()
        && found.membership.status == MemberStatus::Active)
}

async fn audit(state: &HekatekeyState, link: &Link, event: AuditEventType, mut metadata: Value) {
    metadata["componentId"] = json!(link.component_id);
    record(
        state,
        NewAuditEvent::new(event)
            .org(link.org_id)
            .target_user(link.user_id)
            .metadata(metadata),
    )
    .await;
}
