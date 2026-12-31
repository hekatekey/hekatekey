//! A directory's entry as a member of the organization: imported the first
//! time, brought up to date after that, suspended when the directory has it
//! disabled or no longer.
//!
//! What a directory says never gives administration of anything: a member
//! is imported as a plain member, and groups and roles that lead to an
//! administrator's role are left out. Whoever answers for the directory can
//! otherwise make themselves one. Its emails are the organization's word and
//! not the account's ([`Directory::trust_email`]).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::{AuditEventType, NewAuditEvent};
use hekatekey_identity::group::Group;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole,
};
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder};
use hekatekey_identity::ldap::client::{DirectoryError, Entry};
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::mapper::{
    group_tree, DirectoryUser, EntryError, GroupTreeError, Mapper, MapperKind, Memberships,
    MembershipsOf, UserMemberships,
};
use hekatekey_identity::ldap::store::{DirectoryStore, ImportError, Link};
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, ScimUserRecord, UserWrite};
use hekatekey_identity::security_event::InitiatingEntity;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::sync::Lease;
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
    #[error("the directory has as many members here as it may")]
    Full,
    /// Reading a mapper's groups or roles failed.
    #[error("mapper {name:?}: {error}")]
    Mapper {
        name: String,
        error: Box<MemberError>,
    },
    #[error(transparent)]
    Groups(#[from] GroupTreeError),
    #[error("there is no group {0}")]
    NoSuchPath(String),
    #[error("the directory returned no groups: those created here were left alone")]
    NoGroups,
    #[error("the run took too long and goes on next time")]
    TimeLimit,
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    #[error(transparent)]
    Storage(#[from] Error),
}

impl MemberError {
    /// Whether a run can go on with the next entry: it says something about
    /// this one, or about a mapper.
    pub(crate) fn is_of_the_entry(&self) -> bool {
        matches!(
            self,
            MemberError::Entry(_)
                | MemberError::NameTaken
                | MemberError::Full
                | MemberError::Mapper { .. }
        )
    }

    /// Whether the directory itself did not answer.
    pub(crate) fn is_unanswered(&self) -> bool {
        match self {
            MemberError::Directory(DirectoryError::Result { .. }) => false,
            MemberError::Directory(_) => true,
            MemberError::Mapper { error, .. } => error.is_unanswered(),
            _ => false,
        }
    }

    fn of(mapper: &Mapper, error: MemberError) -> Self {
        match error {
            error @ (MemberError::Storage(_) | MemberError::TimeLimit) => error,
            error => MemberError::Mapper {
                name: mapper.name.clone(),
                error: Box::new(error),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Imported,
    Updated,
    None,
}

/// The groups of an organization, by what they are looked up by.
#[derive(Default)]
struct Groups {
    by_id: HashMap<Uuid, Group>,
    /// Oldest first, the order in which Keycloak takes the first match.
    by_name: HashMap<String, Vec<Uuid>>,
}

impl Groups {
    fn new(mut groups: Vec<Group>) -> Self {
        groups.sort_by_key(|group| (group.created_at, group.group_id));
        let mut all = Groups::default();
        for group in groups {
            all.insert(group);
        }
        all
    }

    fn insert(&mut self, group: Group) {
        let id = group.group_id;
        let named = self.by_name.entry(group.name.clone()).or_default();
        if !named.contains(&id) {
            named.push(id);
        }
        self.by_id.insert(id, group);
    }

    fn remove(&mut self, id: Uuid) {
        if let Some(group) = self.by_id.remove(&id) {
            if let Some(named) = self.by_name.get_mut(&group.name) {
                named.retain(|other| *other != id);
            }
        }
    }

    fn named(&self, name: &str) -> impl Iterator<Item = &Group> {
        let ids = self.by_name.get(name).into_iter().flatten();
        ids.filter_map(|id| self.by_id.get(id))
    }

    /// The group and those it is in; members of one have the roles of all.
    fn with_parents(&self, id: Uuid) -> Vec<Uuid> {
        let mut path = vec![id];
        while let Some(parent) = self
            .by_id
            .get(&path[path.len() - 1])
            .and_then(|group| group.parent_group_id)
            .filter(|parent| !path.contains(parent))
        {
            path.push(parent);
        }
        path
    }

    /// The group at `/a/b`: `Some(None)` for the top, `None` when there is
    /// none.
    fn at_path(&self, path: &str) -> Option<Option<Uuid>> {
        path.split('/')
            .filter(|name| !name.is_empty())
            .try_fold(None, |parent, name| self.child(parent, name).map(Some))
    }

    fn child(&self, parent: Option<Uuid>, name: &str) -> Option<Uuid> {
        let mut named = self.named(name);
        named
            .find(|group| group.parent_group_id == parent)
            .map(|group| group.group_id)
    }

    /// The first group `name` below `top`, however deep.
    fn below(&self, top: Option<Uuid>, name: &str) -> Option<Uuid> {
        let mut named = self.named(name);
        named
            .find(|group| self.is_below(group.group_id, top))
            .map(|group| group.group_id)
    }

    fn is_below(&self, id: Uuid, top: Option<Uuid>) -> bool {
        top.is_none_or(|top| id != top && self.with_parents(id).contains(&top))
    }

    /// Those of `created` a directory no longer has, those inside before
    /// those around them. One stays with a group inside it that does.
    fn dropped(
        &self,
        created: &HashSet<Uuid>,
        kept: &HashSet<Uuid>,
        top: Option<Uuid>,
    ) -> Vec<Uuid> {
        let is_candidate =
            |id: &Uuid| created.contains(id) && !kept.contains(id) && self.is_below(*id, top);
        let candidates: HashSet<Uuid> = self.by_id.keys().copied().filter(is_candidate).collect();
        let staying = self.by_id.keys().filter(|id| !candidates.contains(id));
        let around: HashSet<Uuid> = staying.flat_map(|id| self.with_parents(*id)).collect();
        let mut dropped: Vec<Uuid> = candidates.difference(&around).copied().collect();
        dropped.sort_by_key(|id| (std::cmp::Reverse(self.with_parents(*id).len()), *id));
        dropped
    }
}

/// A role is one client's, by its Hekatekey id, or (`None`) the realm's.
type RoleName = (Option<String>, String);

#[derive(Default)]
struct Roles {
    by_name: HashMap<RoleName, Uuid>,
    /// Those that are, or contain, one of `realm-management`'s.
    admin: HashSet<Uuid>,
}

/// What groups and roles the organization has: read when the directory
/// gives a user the first one, and once per run.
pub(crate) struct Realm {
    org_id: Uuid,
    groups: Option<Groups>,
    roles: Option<Roles>,
    /// Whether a group itself holds an administrator's role.
    admin_groups: HashMap<Uuid, bool>,
    /// Clients of the mappers' settings, by Keycloak `clientId`.
    clients: HashMap<String, Option<String>>,
    /// Mappers whose groups were read from the directory in this run, or
    /// could not be.
    synced: HashSet<String>,
}

pub(crate) fn store(state: &HekatekeyState) -> Result<&dyn DirectoryStore, Error> {
    let store = state.storage.directories.as_deref();
    store.ok_or_else(|| Error::Internal("this storage has no directories".into()))
}

impl Realm {
    pub(crate) fn new(org_id: Uuid) -> Self {
        Realm {
            org_id,
            groups: None,
            roles: None,
            admin_groups: HashMap::new(),
            clients: HashMap::new(),
            synced: HashSet::new(),
        }
    }

    async fn groups(&mut self, state: &HekatekeyState) -> Result<&mut Groups, Error> {
        if self.groups.is_none() {
            let groups = state.storage.groups.list_groups_for_org(self.org_id);
            self.groups = Some(Groups::new(groups.await?));
        }
        Ok(self.groups.get_or_insert_with(Groups::default))
    }

    async fn roles(&mut self, state: &HekatekeyState) -> Result<&mut Roles, Error> {
        if self.roles.is_none() {
            self.roles = Some(read_roles(state, self.org_id).await?);
        }
        Ok(self.roles.get_or_insert_with(Roles::default))
    }

    /// The Hekatekey id of a client.
    async fn client(
        &mut self,
        state: &HekatekeyState,
        client: &str,
    ) -> Result<Option<String>, Error> {
        if let Some(known) = self.clients.get(client) {
            return Ok(known.clone());
        }
        let keycloak = state.keycloak();
        let id = keycloak.hekatekey_client_id(self.org_id, client).await?;
        self.clients.insert(client.to_string(), id.clone());
        Ok(id)
    }

    /// Whether members of the group have an administrator's role.
    async fn administers(&mut self, state: &HekatekeyState, group: Uuid) -> Result<bool, Error> {
        for id in self.groups(state).await?.with_parents(group) {
            let holds = match self.admin_groups.get(&id) {
                Some(holds) => *holds,
                None => {
                    let held = state
                        .keycloak()
                        .held_roles(self.org_id, RoleHolder::Group(id))
                        .await?;
                    let admin = &self.roles(state).await?.admin;
                    let holds = held.iter().any(|role| admin.contains(&role.role_id));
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

    /// The mapper's group `name` directly under `parent`, created if there
    /// is none, and whether it was.
    async fn group_under(
        &mut self,
        state: &HekatekeyState,
        mapper: &Mapper,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<(Uuid, bool), Error> {
        let org_id = self.org_id;
        let groups = self.groups(state).await?;
        if let Some(id) = groups.child(parent, name) {
            return Ok((id, false));
        }
        let created = store(state)?.group_under(org_id, &mapper.id, parent, name);
        let (group, new) = created.await?;
        let id = group.group_id;
        groups.insert(group);
        Ok((id, new))
    }
}

async fn read_roles(state: &HekatekeyState, org_id: Uuid) -> Result<Roles, Error> {
    let mut parents: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (parent, child) in state.keycloak().composite_edges(org_id).await? {
        parents.entry(child).or_default().push(parent);
    }
    let mut admin: HashSet<Uuid> = AdminRole::ALL.iter().map(|role| role.id(org_id)).collect();
    let mut queue: Vec<Uuid> = admin.iter().copied().collect();
    while let Some(child) = queue.pop() {
        for parent in parents.get(&child).into_iter().flatten() {
            if admin.insert(*parent) {
                queue.push(*parent);
            }
        }
    }
    let mut roles = Roles {
        admin,
        ..Roles::default()
    };
    for role in state.keycloak().all_roles(org_id).await? {
        let name = (role.client_id, role.name);
        roles.by_name.entry(name).or_insert(role.role_id);
    }
    Ok(roles)
}

/// A run's report, as Keycloak's `SynchronizationResult`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub added: u32,
    pub updated: u32,
    pub removed: u32,
    pub failed: u32,
    /// Members that are missing and were not suspended, being too many.
    pub held: Option<u32>,
}

impl Counts {
    pub(super) fn add(&mut self, other: Counts) {
        self.added += other.added;
        self.updated += other.updated;
        self.removed += other.removed;
        self.failed += other.failed;
        self.held = self.held.or(other.held);
    }
}

/// Read a mapper's groups or roles from the directory into the
/// organization. Only a synchronization does: `lease` is its own.
pub(super) async fn sync_memberships(
    lease: &Lease<'_>,
    directory: &Directory,
    realm: &mut Realm,
    mapper: &Mapper,
    memberships: &Memberships,
) -> Result<Counts, MemberError> {
    let state = lease.state;
    realm.synced.insert(mapper.id.clone());
    let mut counts = Counts::default();
    let mut found = Vec::new();
    let search = memberships.everything();
    let mut pages = state.ldap.pages(directory, &search).await?;
    while let Some(entries) = pages.next().await? {
        lease.go_on().await?;
        for entry in &entries {
            match memberships.group(entry) {
                Some(group) => found.push(group),
                None => counts.failed += 1,
            }
        }
    }
    let MembershipsOf::Groups {
        preserve_inheritance,
        drop_missing,
        path,
    } = &memberships.of
    else {
        for group in &found {
            lease.go_on().await?;
            match role_named(state, realm, memberships, &group.name).await? {
                Some((_, true)) => counts.added += 1,
                Some((_, false)) => counts.updated += 1,
                None => counts.failed += 1,
            }
        }
        return Ok(counts);
    };
    let top = realm.groups(state).await?.at_path(path);
    let top = top.ok_or_else(|| MemberError::NoSuchPath(path.clone()))?;
    let is_empty = found.is_empty();
    let tree = if *preserve_inheritance {
        group_tree(found)?
    } else {
        found.into_iter().map(|group| (group, None)).collect()
    };
    // Looked up where each belongs, the first of that name there, as Keycloak
    // does (`updateKeycloakGroupTreeEntry`).
    let mut places: Vec<Uuid> = Vec::with_capacity(tree.len());
    for (group, parent) in &tree {
        lease.go_on().await?;
        let parent = parent.map(|at| places[at]).or(top);
        let (id, new) = realm
            .group_under(state, mapper, parent, &group.name)
            .await?;
        if new {
            counts.added += 1;
        } else {
            counts.updated += 1;
        }
        places.push(id);
    }
    if *drop_missing {
        // Keycloak deletes every group below the path that is not in the
        // directory. Here only those the mapper created go, and none on the
        // word of a directory that shows no group at all.
        let created = store(state)?.groups_created(realm.org_id, &mapper.id);
        let created: HashSet<Uuid> = created.await?.into_iter().collect();
        let kept: HashSet<Uuid> = places.into_iter().collect();
        let dropped = realm.groups(state).await?.dropped(&created, &kept, top);
        if is_empty && !dropped.is_empty() {
            return Err(MemberError::NoGroups);
        }
        for id in dropped {
            lease.go_on().await?;
            if realm.administers(state, id).await? {
                continue;
            }
            let groups = &state.storage.groups;
            ignore_missing(groups.delete_group(realm.org_id, id).await)?;
            realm.groups(state).await?.remove(id);
            counts.removed += 1;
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
        Some(id) => match realm.client(state, id).await? {
            None => return Ok(None),
            Some(id)
                if id == realm_management_client_id(realm.org_id)
                    || id == broker_client_id(realm.org_id) =>
            {
                return Ok(None);
            }
            id => id,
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
    let org_id = realm.org_id;
    let key: RoleName = (client_id, name.to_string());
    if let Some(id) = realm.roles(state).await?.by_name.get(&key) {
        return Ok(Some((*id, false)));
    }
    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: key.0.clone(),
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    };
    if state.keycloak().create_role(org_id, &role).await? {
        let roles = realm.roles(state).await?;
        roles.by_name.insert(key, role.role_id);
        return Ok(Some((role.role_id, true)));
    }
    // Created meanwhile.
    realm.roles = None;
    let known = realm.roles(state).await?.by_name.get(&key);
    Ok(known.map(|id| (*id, false)))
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

/// `lease`: of the synchronization the user is read in.
async fn granted(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    entry: &Entry,
    importing: bool,
    lease: Option<&Lease<'_>>,
) -> Result<Granted, MemberError> {
    let mut granted = Granted::default();
    for mapper in &directory.mappers {
        let given = granted_by(state, directory, realm, mapper, entry, importing, lease).await;
        let given = given.map_err(|error| MemberError::of(mapper, error))?;
        granted.groups.extend(given.groups);
        granted.roles.extend(given.roles);
        granted.imported_groups.extend(given.imported_groups);
        granted.imported_roles.extend(given.imported_roles);
    }
    for groups in [&mut granted.groups, &mut granted.imported_groups] {
        for id in groups.clone() {
            if realm.administers(state, id).await? {
                groups.remove(&id);
            }
        }
    }
    for roles in [&mut granted.roles, &mut granted.imported_roles] {
        if !roles.is_empty() {
            let admin = &realm.roles(state).await?.admin;
            roles.retain(|id| !admin.contains(id));
        }
    }
    Ok(granted)
}

async fn granted_by(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    mapper: &Mapper,
    entry: &Entry,
    importing: bool,
    lease: Option<&Lease<'_>>,
) -> Result<Granted, MemberError> {
    let mut granted = Granted::default();
    match &mapper.kind {
        MapperKind::HardcodedGroup { path } => {
            let group = realm.groups(state).await?.at_path(path).flatten();
            granted.groups.extend(group);
        }
        MapperKind::HardcodedRole { role } => {
            granted
                .roles
                .extend(hardcoded_role(state, realm, role).await?);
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
            let of_roles = matches!(memberships.of, MembershipsOf::Roles { .. });
            let to = match (of_roles, memberships.import_only) {
                (true, true) => &mut granted.imported_roles,
                (true, false) => &mut granted.roles,
                (false, true) => &mut granted.imported_groups,
                (false, false) => &mut granted.groups,
            };
            for name in names {
                if of_roles {
                    let role = role_named(state, realm, memberships, &name).await?;
                    to.extend(role.map(|(id, _)| id));
                } else {
                    let group =
                        group_named(state, directory, realm, mapper, memberships, &name, lease);
                    to.extend(group.await?);
                }
            }
        }
        _ => {}
    }
    Ok(granted)
}

/// `role` or `client.role`, as Keycloak writes it
/// (`KeycloakModelUtils.parseRole`).
async fn hardcoded_role(
    state: &HekatekeyState,
    realm: &mut Realm,
    role: &str,
) -> Result<Option<Uuid>, Error> {
    let mut key: RoleName = (None, role.to_string());
    for (at, _) in role.match_indices('.') {
        if let Some(client) = realm.client(state, &role[..at]).await? {
            key = (Some(client), role[at + 1..].to_string());
            break;
        }
    }
    Ok(realm.roles(state).await?.by_name.get(&key).copied())
}

async fn group_named(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    mapper: &Mapper,
    memberships: &Memberships,
    name: &str,
    lease: Option<&Lease<'_>>,
) -> Result<Option<Uuid>, MemberError> {
    let MembershipsOf::Groups {
        preserve_inheritance,
        path,
        ..
    } = &memberships.of
    else {
        return Ok(None);
    };
    let Some(top) = realm.groups(state).await?.at_path(path) else {
        return Ok(None);
    };
    if !preserve_inheritance {
        let (id, _) = realm.group_under(state, mapper, top, name).await?;
        return Ok(Some(id));
    }
    if let Some(id) = realm.groups(state).await?.below(top, name) {
        return Ok(Some(id));
    }
    // Where it belongs is only known from the whole tree, which a sign-in
    // does not read: it is the user's from the next synchronization on.
    if let Some(lease) = lease.filter(|_| !realm.synced.contains(&mapper.id)) {
        Box::pin(sync_memberships(
            lease,
            directory,
            realm,
            mapper,
            memberships,
        ))
        .await?;
    }
    Ok(realm.groups(state).await?.below(top, name))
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

/// The email the account is to have: none, unless the directory's are
/// trusted.
fn account_email<'u>(directory: &Directory, user: &'u DirectoryUser) -> Option<&'u str> {
    user.email.as_deref().filter(|_| directory.trust_email)
}

fn write(
    directory: &Directory,
    user: &DirectoryUser,
    stored: Map<String, Value>,
) -> Result<UserWrite, EntryError> {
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
        keep_passwords: 0,
        account_email: AccountEmail::Set(account_email(directory, user).map(str::to_string)),
        account_display_name: (!full_name.is_empty()).then_some(full_name),
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    })
}

/// Bring the member of `entry` up to date, importing them if there is none.
/// Disabled entries are imported suspended. `read_at` is when the entry was
/// read, or before: what was learned of the member since stays.
pub(super) async fn apply(
    state: &HekatekeyState,
    directory: &Directory,
    realm: &mut Realm,
    entry: &Entry,
    read_at: DateTime<Utc>,
    lease: Option<&Lease<'_>>,
) -> Result<(Change, Link), MemberError> {
    let user = directory.user(entry)?;
    let store = store(state)?;
    let org_id = directory.org_id;
    let ids = [user.external_id.clone()];
    let known = store.links(org_id, &directory.id, &ids).await?.pop();
    // A check asks only whether they may come in: once one has looked, the
    // rest of an entry read before it is still news, but not that. The store
    // sees to one that looks from now on.
    if let Some(link) = &known {
        if link.refreshed_at > read_at {
            return Ok((Change::None, link.clone()));
        }
        let is_checked = link.checked_at > read_at;
        // Whatever else the entry says, or fails to.
        if !user.enabled && !is_checked {
            let suspended = suspend(state, link, false, read_at).await?;
            if suspended || !link.suspended {
                let mut link = link.clone();
                link.suspended = true;
                return Ok((Change::Updated, link));
            }
        }
    }
    let granted = granted(state, directory, realm, entry, known.is_none(), lease).await?;
    let (mut change, mut link) = match known {
        Some(link) => (update(state, directory, &user, &link).await?, link),
        None if store.count_links(org_id, &directory.id).await? >= directory.max_users as u64 => {
            return Err(MemberError::Full)
        }
        None => match import(state, directory, &user, read_at).await {
            Ok(link) => (Change::Imported, link),
            // By another instance, or another sign-in, meanwhile.
            Err(ImportError::AlreadyLinked) => {
                let link = store.links(org_id, &directory.id, &ids).await?.pop();
                let link =
                    link.ok_or_else(|| Error::Internal("an imported member is gone".into()))?;
                (update(state, directory, &user, &link).await?, link)
            }
            Err(ImportError::NameTaken) => return Err(MemberError::NameTaken),
            Err(ImportError::Storage(e)) => return Err(e.into()),
        },
    };
    if directory.trust_email {
        verify_email(state, &user, &link).await?;
    }
    let moved = link.dn != user.dn;
    link.dn.clone_from(&user.dn);
    link.checked_at = read_at;
    link.refreshed_at = read_at;
    let regrouped = grant(state, &mut link, granted).await?;
    link = store.update_link(&link).await?.unwrap_or(link);
    if user.enabled && link.suspended && restore(state, &link, read_at).await? {
        link.suspended = false;
        change = Change::Updated;
    } else if change == Change::None && (moved || regrouped) {
        change = Change::Updated;
    }
    Ok((change, link))
}

async fn import(
    state: &HekatekeyState,
    directory: &Directory,
    user: &DirectoryUser,
    read_at: DateTime<Utc>,
) -> Result<Link, ImportError> {
    let internal = |e: EntryError| ImportError::Storage(Error::Internal(e.to_string()));
    let mut write = write(directory, user, Map::new()).map_err(internal)?;
    write.active = Some(user.enabled);
    let link = Link {
        org_id: directory.org_id,
        component_id: directory.id.clone(),
        external_id: user.external_id.clone(),
        user_id: Uuid::now_v7(),
        dn: user.dn.clone(),
        suspended: !user.enabled,
        gone_since: None,
        groups: Vec::new(),
        roles: Vec::new(),
        checked_at: read_at,
        refreshed_at: read_at,
        sign_out_due: false,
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
    directory: &Directory,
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
    let mut next = write(directory, user, stored.clone())?;
    let same = next.document == stored && name == Some(&next.user_name);
    let same_email = current.email.as_deref() == account_email(directory, user);
    if same_email {
        next.account_email = AccountEmail::Keep;
    }
    if (!same || !same_email) && rewrite(state, link, &current, next, same).await? {
        change = Change::Updated;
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

/// Whether anything was written. `same`: only the account's email changes.
async fn rewrite(
    state: &HekatekeyState,
    link: &Link,
    current: &ScimUserRecord,
    mut next: UserWrite,
    same: bool,
) -> Result<bool, MemberError> {
    let write = |next: UserWrite| async move {
        let scim = &state.storage.scim;
        scim.update_user(link.org_id, link.user_id, current.revision, &next)
            .await
    };
    let mut result = write(next.clone()).await;
    if matches!(result, Err(ScimStoreError::Uniqueness(_)))
        && next.account_email != AccountEmail::Keep
    {
        // An email that is another account's stays theirs.
        if same {
            return Ok(false);
        }
        next.account_email = AccountEmail::Keep;
        result = write(next.clone()).await;
    }
    match result {
        Ok(_) => Ok(true),
        // Someone else goes by the new name: the old one stays.
        Err(ScimStoreError::Uniqueness(_)) => Err(MemberError::NameTaken),
        // Written meanwhile; the next run is soon enough.
        Err(ScimStoreError::RevisionMismatch) => Ok(false),
        // An owner's account identity is protected from directory rewrites.
        Err(ScimStoreError::OwnerProtected) => {
            tracing::warn!(
                org_id = %link.org_id,
                user_id = %link.user_id,
                "skipping directory identity update for protected owner account"
            );
            Ok(false)
        }
        Err(ScimStoreError::Storage(e)) => Err(e.into()),
        Err(e) => Err(Error::Internal(e.to_string()).into()),
    }
}

/// As `LDAPStorageProvider.doImportUser` with `trustEmail`; only the email
/// the directory states, not another the account has.
async fn verify_email(
    state: &HekatekeyState,
    user: &DirectoryUser,
    link: &Link,
) -> Result<(), Error> {
    let oidc = &state.provider.oidc;
    let Some(profile) = oidc.user_profile(link.user_id).await? else {
        return Ok(());
    };
    let Some(email) = &user.email else {
        return Ok(());
    };
    if profile.email == user.email && profile.email_verified != Some(true) {
        oidc.verify_email(link.user_id, email).await?;
    }
    Ok(())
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

/// End the member's access because the directory has them disabled, or no
/// more (`gone`): their membership here, sessions and refresh tokens. A
/// sign-out that fails is due until it succeeds. Whether they had access. What
/// it said at `read_at` counts only until it is asked again.
pub(super) async fn suspend(
    state: &HekatekeyState,
    link: &Link,
    gone: bool,
    read_at: DateTime<Utc>,
) -> Result<bool, Error> {
    let (org, user) = (link.org_id, link.user_id);
    let store = store(state)?;
    let Some(suspended) = store.suspend_linked(link, gone, read_at).await? else {
        return Ok(false);
    };
    if suspended {
        let reason = if gone { "removed" } else { "disabled" };
        let event = AuditEventType::DirectoryUserSuspended;
        audit(state, link, event, json!({ "reason": reason })).await;
        let member = state.orgs.get_membership(org, user).await;
        if member.is_ok_and(|member| member.role == Role::Owner) {
            tracing::warn!(org_id = %org, user_id = %user, "a directory suspended an owner");
        }
        let audience = Audience::Organization(org);
        events::account_disabled(state, user, audience, REASON).await;
    }
    if suspended || link.sign_out_due {
        sign_out(state, link).await?;
        store.signed_out(link).await?;
    }
    Ok(suspended)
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

/// Undo [`suspend`], except for whom an administrator suspended too. Whether
/// the directory lets them in, by what it said at `read_at`.
pub(super) async fn restore(
    state: &HekatekeyState,
    link: &Link,
    read_at: DateTime<Utc>,
) -> Result<bool, Error> {
    let restored = store(state)?.restore_linked(link, read_at).await?;
    if restored {
        let event = AuditEventType::DirectoryUserRestored;
        audit(state, link, event, json!({})).await;
        let audience = Audience::Organization(link.org_id);
        events::account_enabled(state, link.user_id, audience, REASON).await;
    }
    Ok(restored)
}

/// Tell the organization that a directory has an entry under the name of a
/// member who is not that entry: they are never linked by name.
pub(super) async fn report_name_taken(
    state: &HekatekeyState,
    directory: &Directory,
    entry: &Entry,
) -> Result<(), Error> {
    let name = entry.text(&directory.username_attribute);
    let holder = match name.and_then(user_name_key) {
        Some(key) => {
            let scim = &state.storage.scim;
            scim.member_named(directory.org_id, &key, false).await?
        }
        None => None,
    };
    let link = match holder {
        Some(holder) => store(state)?.link_of(directory.org_id, holder).await?,
        None => None,
    };
    record(
        state,
        NewAuditEvent::new(AuditEventType::DirectoryNameConflict)
            .org(directory.org_id)
            .maybe_target_user(holder)
            .metadata(json!({
                "componentId": directory.id,
                "externalId": directory.external_id(entry),
                // Only then can the name be released.
                "holderIsGone": link.is_some_and(|link| link.gone_since.is_some()),
            })),
    )
    .await;
    Ok(())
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
