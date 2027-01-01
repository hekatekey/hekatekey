//! What a realm's tokens are made from: the protocol mappers and the role
//! scope mappings of clients and client scopes, and who a token is about.
//!
//! Both kinds live in collections of their own, with the client or client
//! scope they belong to in `container`. Every write to one also writes to that
//! document, so that it neither outlives its container nor misses what another
//! write added, and to `authz_rev`, so that [`of_one_moment!`] never reads what
//! was already taken away.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hekatekey_core::Error;
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_storage::{
    MapperContainer, MapperWrite, RoleClaims, RoleName, ScopeMappings, TokenConfiguration,
    TokenScope,
};
use hekatekey_identity::oauth_client::{looks_like_client_id, ClientMetadata};
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::protocol_mapper::{check_count, GroupMembership, ProtocolMapper, Subject};
use hekatekey_identity::role::normalize_role;
use mongodb::bson::{doc, Document};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::keycloak::{
    expand_roles_in, named_claims, no_client, no_scope, roles_in, scope_name_value, with_contained,
};
use super::oauth_client::name_value;
use super::oidc::profile_from;
use super::org::{authorization_changed, member_id};
use super::{
    of_one_moment, CLIENT_SCOPES, CLIENT_SCOPE_LINKS, GROUPS, GROUP_MEMBERS, KEYCLOAK_ROLES,
    OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES, ORGANIZATIONS, PROTOCOL_MAPPERS, REALM_DEFAULT_SCOPES,
    REALM_SETTINGS, SCIM_USERS, SCOPE_MAPPINGS, SERVICE_ACCOUNTS, SERVICE_ACCOUNT_GROUPS, USERS,
    USER_ATTRIBUTES,
};
use crate::db::Db;
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::hashed;
use crate::value::{json, uuid, uuids, Fields, IN};

/// Scope mappings written by one transaction: Firestore takes 400 writes.
const MAPPINGS: usize = 300;

/// The client scope of clients with a service account.
pub(super) const SERVICE_ACCOUNT_SCOPE: &str = "service_account";

/// The container as `container` names it.
pub(super) fn key(container: &MapperContainer) -> String {
    match container {
        MapperContainer::Scope(scope_id) => format!("scope:{scope_id}"),
        MapperContainer::Client(client_id) => format!("client:{client_id}"),
    }
}

fn container_of(key: &str) -> Result<MapperContainer, Error> {
    let unknown = || Error::Database(format!("a protocol mapper of {key}"));
    match key.split_once(':') {
        Some(("client", client_id)) => Ok(MapperContainer::Client(client_id.to_string())),
        Some(("scope", id)) => Uuid::parse_str(id)
            .map(MapperContainer::Scope)
            .map_err(|_| unknown()),
        _ => Err(unknown()),
    }
}

fn in_container(org_id: Uuid, container: &MapperContainer) -> Document {
    doc! { "org_id": uuid(org_id), "container": key(container) }
}

/// Write to the container and to the organization. Returns whether the
/// organization has the container.
async fn touch(tx: &mut Tx, org_id: Uuid, container: &MapperContainer) -> Result<bool, TxError> {
    let (collection, id) = match container {
        MapperContainer::Scope(scope_id) => (CLIENT_SCOPES, uuid(*scope_id)),
        MapperContainer::Client(client_id) => (OAUTH_CLIENTS, client_id.as_str().into()),
    };
    let own = doc! { "_id": id.clone(), "org_id": uuid(org_id) };
    if tx.find(collection, own).await?.is_none() {
        return Ok(false);
    }
    authorization_changed(tx, org_id).await?;
    tx.touch(collection, id).await
}

fn missing(container: &MapperContainer) -> Error {
    match container {
        MapperContainer::Scope(scope_id) => no_scope(*scope_id),
        MapperContainer::Client(client_id) => no_client(client_id),
    }
}

/// Delete what belongs to a client or client scope that is being deleted.
pub(super) async fn delete_of(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<(), TxError> {
    for collection in [PROTOCOL_MAPPERS, SCOPE_MAPPINGS] {
        tx.delete(collection, in_container(org_id, container))
            .await?;
    }
    Ok(())
}

// ── protocol mappers ─────────────────────────────────────────────────────

fn mapper_document(
    org_id: Uuid,
    container: &MapperContainer,
    mapper: &ProtocolMapper,
) -> Result<Document, Error> {
    Ok(doc! {
        "_id": uuid(mapper.id),
        "org_id": uuid(org_id),
        "container": key(container),
        "mapper": json(mapper)?,
    })
}

/// The mappers in `documents`, by name.
fn mappers_from(documents: &[Document]) -> Result<Vec<ProtocolMapper>, Error> {
    let mut mappers: Vec<ProtocolMapper> = documents
        .iter()
        .map(|document| document.json("mapper"))
        .collect::<Result<_, _>>()?;
    mappers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(mappers)
}

async fn mappers_in(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<Vec<ProtocolMapper>, TxError> {
    let found = tx
        .list(PROTOCOL_MAPPERS, in_container(org_id, container))
        .await?;
    Ok(mappers_from(&found)?)
}

fn same_name(a: &ProtocolMapper, b: &ProtocolMapper) -> bool {
    a.protocol == b.protocol && a.name == b.name
}

/// Insert `mappers`, leaving out those whose name is taken.
pub(super) async fn insert_missing_mappers(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<(), TxError> {
    let present = mappers_in(tx, org_id, container).await?;
    for mapper in mappers {
        if !present.iter().any(|other| same_name(other, mapper)) {
            let document = mapper_document(org_id, container, mapper)?;
            tx.insert_missing(PROTOCOL_MAPPERS, document).await?;
        }
    }
    Ok(())
}

pub(super) async fn all_mappers(
    db: &Db,
    org_id: Uuid,
) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
    let found = of_one_moment!(db, org_id, |tx| {
        tx.list(PROTOCOL_MAPPERS, doc! { "org_id": uuid(org_id) })
            .await
    })?;
    let mut all: HashMap<MapperContainer, Vec<ProtocolMapper>> = HashMap::new();
    for document in found.unwrap_or_default() {
        let container = container_of(&document.text("container")?)?;
        let mapper = document.json("mapper")?;
        all.entry(container).or_default().push(mapper);
    }
    for mappers in all.values_mut() {
        mappers.sort_by(|a, b| a.name.cmp(&b.name));
    }
    Ok(all)
}

pub(super) async fn mappers(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<Vec<ProtocolMapper>, Error> {
    let found = of_one_moment!(db, org_id, |tx| { mappers_in(tx, org_id, container).await })?;
    Ok(found.unwrap_or_default())
}

pub(super) async fn add_mappers(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<MapperWrite, Error> {
    let twice = |(i, mapper): (usize, &ProtocolMapper)| {
        mappers[..i].iter().any(|other| same_name(other, mapper))
    };
    let repeated = mappers.iter().enumerate().any(twice);
    transaction!(db, |tx| {
        if !touch(tx, org_id, container).await? {
            return Err(missing(container).into());
        }
        let present = mappers_in(tx, org_id, container).await?;
        if check_count(present.len() + mappers.len()).is_err() {
            return Ok(MapperWrite::TooMany);
        }
        let taken = |mapper: &ProtocolMapper| present.iter().any(|p| same_name(p, mapper));
        if repeated || mappers.iter().any(taken) {
            return Ok(MapperWrite::NameTaken);
        }
        for mapper in mappers {
            let document = mapper_document(org_id, container, mapper)?;
            let taken = || Error::Conflict(format!("the protocol mapper id {}", mapper.id));
            tx.insert_new(PROTOCOL_MAPPERS, document, taken).await?;
        }
        Ok(MapperWrite::Written)
    })
}

pub(super) async fn update_mapper(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
    mapper: &ProtocolMapper,
) -> Result<MapperWrite, Error> {
    transaction!(db, |tx| {
        if !touch(tx, org_id, container).await? {
            return Ok(MapperWrite::Missing);
        }
        let present = mappers_in(tx, org_id, container).await?;
        if !present.iter().any(|other| other.id == mapper.id) {
            return Ok(MapperWrite::Missing);
        }
        let taken = |other: &ProtocolMapper| other.id != mapper.id && same_name(other, mapper);
        if present.iter().any(taken) {
            return Ok(MapperWrite::NameTaken);
        }
        let document = mapper_document(org_id, container, mapper)?;
        tx.put(PROTOCOL_MAPPERS, uuid(mapper.id), document).await?;
        Ok(MapperWrite::Written)
    })
}

pub(super) async fn delete_mapper(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
    mapper_id: Uuid,
) -> Result<bool, Error> {
    transaction!(db, |tx| {
        if !touch(tx, org_id, container).await? {
            return Ok(false);
        }
        let mut own = in_container(org_id, container);
        own.insert("_id", uuid(mapper_id));
        Ok(tx.delete(PROTOCOL_MAPPERS, own).await? == 1)
    })
}

pub(super) async fn replace_mappers(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<(), Error> {
    transaction!(db, |tx| {
        if !touch(tx, org_id, container).await? {
            return Err(missing(container).into());
        }
        replace_mappers_in(tx, org_id, container, mappers).await
    })
}

/// Make `mappers` the container's only ones. One it has by the same name
/// keeps its id.
pub(super) async fn replace_mappers_in(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
    mappers: &[ProtocolMapper],
) -> Result<(), TxError> {
    let present = mappers_in(tx, org_id, container).await?;
    for old in &present {
        if !mappers.iter().any(|mapper| same_name(mapper, old)) {
            tx.delete(PROTOCOL_MAPPERS, doc! { "_id": uuid(old.id) })
                .await?;
        }
    }
    for mapper in mappers {
        let mut mapper = mapper.clone();
        if let Some(old) = present.iter().find(|old| same_name(old, &mapper)) {
            mapper.id = old.id;
        }
        let document = mapper_document(org_id, container, &mapper)?;
        tx.put(PROTOCOL_MAPPERS, uuid(mapper.id), document).await?;
    }
    Ok(())
}

// ── role scope mappings ──────────────────────────────────────────────────

pub(super) async fn scope_mappings(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<ScopeMappings, Error> {
    let found = of_one_moment!(db, org_id, |tx| {
        tx.list(SCOPE_MAPPINGS, in_container(org_id, container))
            .await
    })?;
    let mut mappings = ScopeMappings::default();
    for document in found.unwrap_or_default() {
        mappings.roles.extend(document.opt_uuid("role_id")?);
        let membership = document.opt_text("membership_role")?;
        let membership = membership.as_deref().map(normalize_role);
        mappings.membership.extend(membership);
    }
    Ok(mappings)
}

/// The documents of `mappings` by their ids: one role is in a container once.
pub(super) fn scope_mapping_documents(
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
) -> BTreeMap<String, Document> {
    let container_key = key(container);
    let of_role = |role_id: &Uuid| (role_id.to_string(), doc! { "role_id": uuid(*role_id) });
    let roles = mappings.roles.iter().map(of_role);
    let membership = mappings.membership.iter().map(|role| {
        let name = role.as_str();
        (name.to_string(), doc! { "membership_role": name })
    });
    roles
        .chain(membership)
        .map(|(role, mut document)| {
            let id = mapping_id(&container_key, &role);
            document.insert("_id", &id);
            document.insert("org_id", uuid(org_id));
            document.insert("container", &container_key);
            (id, document)
        })
        .collect()
}

/// The ids of the scope mappings the container has.
pub(super) async fn scope_mapping_ids(
    tx: &mut Tx,
    org_id: Uuid,
    container: &MapperContainer,
) -> Result<BTreeSet<String>, TxError> {
    let found = tx
        .list(SCOPE_MAPPINGS, in_container(org_id, container))
        .await?;
    let ids = found.iter().map(|document| document.text("_id"));
    Ok(ids.collect::<Result<_, _>>()?)
}

pub(super) async fn change_scope_mappings(
    db: &Db,
    org_id: Uuid,
    container: &MapperContainer,
    mappings: &ScopeMappings,
    add: bool,
) -> Result<(), Error> {
    let wanted = scope_mapping_documents(org_id, container, mappings);
    let wanted: Vec<(String, Document)> = wanted.into_iter().collect();
    for part in wanted.chunks(MAPPINGS) {
        transaction!(db, |tx| {
            if !touch(tx, org_id, container).await? {
                return match add {
                    true => Err(missing(container).into()),
                    false => Ok(()),
                };
            }
            if !add {
                for part in part.chunks(IN) {
                    let ids: Vec<&str> = part.iter().map(|(id, _)| id.as_str()).collect();
                    let own = doc! { "_id": { "$in": ids }, "org_id": uuid(org_id) };
                    tx.delete(SCOPE_MAPPINGS, own).await?;
                }
                return Ok(());
            }
            let mut role_ids = Vec::new();
            for (_, document) in part {
                role_ids.extend(document.opt_uuid("role_id")?);
            }
            // Only roles of the organization.
            let own: HashSet<Uuid> = roles_in(tx, org_id, &role_ids)
                .await?
                .into_iter()
                .map(|role| role.role_id)
                .collect();
            for (id, document) in part {
                let role_id = document.opt_uuid("role_id")?;
                if role_id.is_none_or(|role_id| own.contains(&role_id)) {
                    tx.put(SCOPE_MAPPINGS, id.as_str(), document.clone())
                        .await?;
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Put `role_id` in the scope of client scope `scope_id`, if nothing is.
pub(super) async fn map_first_role(
    tx: &mut Tx,
    org_id: Uuid,
    scope_id: Uuid,
    role_id: Uuid,
) -> Result<(), TxError> {
    let container = MapperContainer::Scope(scope_id);
    let own = doc! { "org_id": uuid(org_id), "container": key(&container) };
    if tx.find(SCOPE_MAPPINGS, own).await?.is_some() || !touch(tx, org_id, &container).await? {
        return Ok(());
    }
    let id = mapping_id(&key(&container), &role_id.to_string());
    let mapping = doc! {
        "_id": &id,
        "org_id": uuid(org_id),
        "container": key(&container),
        "role_id": uuid(role_id),
    };
    tx.put(SCOPE_MAPPINGS, id.as_str(), mapping).await
}

/// The id of the document that puts `role` in the scope of `container`.
fn mapping_id(container: &str, role: &str) -> String {
    format!("{}:{role}", hashed(&[container]))
}

// ── what a client's tokens are made from ─────────────────────────────────

/// Whether the client's own scopes were ever written
/// ([`client_scope_links`](super::keycloak)).
pub(super) fn has_own_scopes(client: &Document) -> Result<bool, Error> {
    let own = client.opt("client_scopes_initialized", mongodb::bson::Bson::as_bool)?;
    Ok(own == Some(true))
}

/// The scopes a client gets the first time: the realm's defaults, and
/// `service_account` when it may have one.
pub(super) async fn first_links(
    tx: &mut Tx,
    org_id: Uuid,
    client: Option<&Document>,
) -> Result<BTreeMap<Uuid, bool>, TxError> {
    let mut links = BTreeMap::new();
    if client.map(has_service_account).transpose()? == Some(true) {
        let org = org_id.to_string();
        let name = [org.as_str(), SERVICE_ACCOUNT_SCOPE];
        if let Some(owner) = scope_name_value(&name).owner_in(tx).await? {
            let scope_id = Uuid::parse_str(&owner)
                .map_err(|_| Error::Database("the owner of a unique client_scope".into()))?;
            links.insert(scope_id, false);
        }
    }
    let defaults = tx
        .list(REALM_DEFAULT_SCOPES, doc! { "org_id": uuid(org_id) })
        .await?;
    let default_ids: Vec<Uuid> = defaults
        .iter()
        .map(|d| d.uuid("scope_id"))
        .collect::<Result<_, _>>()?;
    let mut oidc_ids = HashSet::new();
    for part in default_ids.chunks(IN) {
        let own = doc! {
            "_id": { "$in": uuids(part.iter().copied()) },
            "org_id": uuid(org_id),
        };
        for scope in tx.list(CLIENT_SCOPES, own).await? {
            let repr: Value = scope.json("representation")?;
            if repr
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or(hekatekey_identity::protocol_mapper::OPENID_CONNECT)
                == hekatekey_identity::protocol_mapper::OPENID_CONNECT
            {
                oidc_ids.insert(scope.uuid("_id")?);
            }
        }
    }
    for default in &defaults {
        let scope_id = default.uuid("scope_id")?;
        if oidc_ids.contains(&scope_id) {
            links.insert(scope_id, default.flag("optional")?);
        }
    }
    Ok(links)
}

pub(super) fn has_service_account(client: &Document) -> Result<bool, Error> {
    let metadata: ClientMetadata = client.json("metadata")?;
    let mut grants = metadata.grant_types.iter().flatten();
    Ok(grants.any(|grant| grant == "client_credentials"))
}

/// Every document of `collection` of the `containers`, by container.
async fn by_container(
    tx: &mut Tx,
    collection: &str,
    org_id: Uuid,
    containers: &[String],
) -> Result<HashMap<String, Vec<Document>>, TxError> {
    let mut found: HashMap<String, Vec<Document>> = HashMap::new();
    for part in containers.chunks(IN) {
        let own = doc! { "org_id": uuid(org_id), "container": { "$in": part } };
        for document in tx.list(collection, own).await? {
            let container = document.text("container")?;
            found.entry(container).or_default().push(document);
        }
    }
    Ok(found)
}

pub(super) async fn token_configuration(
    db: &Db,
    org_id: Uuid,
    client_id: &str,
) -> Result<TokenConfiguration, Error> {
    let found = of_one_moment!(db, org_id, |tx| {
        configuration_in(tx, org_id, client_id).await
    })?;
    Ok(found.unwrap_or_else(|| TokenConfiguration {
        client_id: client_id.to_string(),
        asks_consent: true,
        ..TokenConfiguration::default()
    }))
}

async fn configuration_in(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<TokenConfiguration, TxError> {
    let settings = tx
        .list_projected(
            REALM_SETTINGS,
            doc! { "_id": uuid(org_id) },
            doc! { "_id": 1, "client_scope_mappers_seeded": 1 },
        )
        .await?;
    let seeded = match settings.first() {
        Some(found) => found.opt("client_scope_mappers_seeded", mongodb::bson::Bson::as_bool)?,
        None => None,
    };
    let default = doc! { "_id": uuid(default_role_id(org_id)), "org_id": uuid(org_id) };
    let default_roles = tx.find(KEYCLOAK_ROLES, default).await?.is_some();
    // By its id alone: a client of another organization may be used here too.
    let client = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?;
    let of_realm = match &client {
        Some(client) => client.opt_uuid("org_id")? == Some(org_id),
        None => false,
    };

    let links = match &client {
        Some(client) if of_realm && has_own_scopes(client)? => {
            let own = doc! { "org_id": uuid(org_id), "client_id": client_id };
            let links = tx.list(CLIENT_SCOPE_LINKS, own).await?;
            let links = links.iter();
            links
                .map(|link| Ok((link.uuid("scope_id")?, link.flag("optional")?)))
                .collect::<Result<BTreeMap<_, _>, Error>>()?
        }
        // The scopes a client of another organization was given are those of
        // its own realm: here it has this realm's defaults.
        client => first_links(tx, org_id, client.as_ref()).await?,
    };
    let extras: Option<Value> = match &client {
        Some(client) => client.opt_json("extras")?,
        None => None,
    };
    let restricted = extras.is_some_and(|extras| match &extras["fullScopeAllowed"] {
        Value::Bool(allowed) => !allowed,
        Value::String(allowed) => allowed.eq_ignore_ascii_case("false"),
        _ => false,
    });

    let own_key = key(&MapperContainer::Client(client_id.to_string()));
    let scope_key = |scope_id: &Uuid| key(&MapperContainer::Scope(*scope_id));
    let mut containers: Vec<String> = links.keys().map(scope_key).collect();
    containers.push(own_key.clone());
    let mappers = by_container(tx, PROTOCOL_MAPPERS, org_id, &containers).await?;
    if !restricted {
        containers.pop();
    }
    let mapped = by_container(tx, SCOPE_MAPPINGS, org_id, &containers).await?;
    let mut lets = lets(tx, org_id, &mapped, restricted.then_some(client_id)).await?;

    let mut scopes = Vec::with_capacity(links.len());
    let scope_ids: Vec<Uuid> = links.keys().copied().collect();
    for part in scope_ids.chunks(IN) {
        let own = doc! {
            "_id": { "$in": uuids(part.iter().copied()) },
            "org_id": uuid(org_id),
        };
        for scope in tx.list(CLIENT_SCOPES, own).await? {
            let scope_id = scope.uuid("_id")?;
            let mut representation: Value = scope.json("representation")?;
            if representation
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or(hekatekey_identity::protocol_mapper::OPENID_CONNECT)
                != hekatekey_identity::protocol_mapper::OPENID_CONNECT
            {
                continue;
            }
            let attributes = match representation["attributes"].take() {
                Value::Object(attributes) => attributes,
                _ => Map::new(),
            };
            let container = scope_key(&scope_id);
            scopes.push(TokenScope {
                scope_id,
                name: scope.text("name")?,
                optional: links.get(&scope_id).copied().unwrap_or_default(),
                attributes,
                mappers: match mappers.get(&container) {
                    Some(found) => mappers_from(found)?,
                    None => Vec::new(),
                },
                roles: lets.remove(&container).unwrap_or_default(),
                api: false,
            });
        }
    }
    scopes.sort_by(|a, b| a.name.cmp(&b.name));
    let own_mappers = match mappers.get(&own_key) {
        Some(found) => mappers_from(found)?,
        None => Vec::new(),
    };
    let of_scopes = scopes.iter().flat_map(|scope| &scope.mappers);
    let named: BTreeSet<String> = of_scopes
        .chain(&own_mappers)
        .filter_map(|mapper| mapper.config.get("included.client.audience"))
        .cloned()
        .collect();
    let mut known_audiences = Vec::new();
    for name in named {
        if is_client(tx, org_id, &name).await? {
            known_audiences.push(name);
        }
    }

    let policy = tx
        .find(OAUTH_CLIENT_POLICIES, doc! { "_id": client_id })
        .await?;
    let (web_origins, first_party) = match &policy {
        Some(policy) => (policy.texts("web_origins")?, policy.flag("first_party")?),
        None => (Vec::new(), false),
    };
    let (
        name,
        redirect_uris,
        use_lightweight_access_token,
        allow_userinfo_with_lightweight_access_token,
    ) = match &client {
        Some(client) => {
            let metadata: ClientMetadata = client.json("metadata")?;
            let name = client.opt_text("keycloak_client_id")?;
            (
                name.filter(|_| of_realm),
                metadata.redirect_uris,
                metadata.use_lightweight_access_token.unwrap_or(false),
                metadata
                    .allow_userinfo_with_lightweight_access_token
                    .unwrap_or(false),
            )
        }
        None => (None, Vec::new(), false, false),
    };
    Ok(TokenConfiguration {
        seeded: seeded == Some(true),
        default_roles,
        client_id: name
            .filter(|name| !looks_like_client_id(name))
            .unwrap_or_else(|| client_id.to_string()),
        scopes,
        mappers: own_mappers,
        restricted,
        roles: lets.remove(&own_key).unwrap_or_default(),
        redirect_uris,
        web_origins,
        asks_consent: !first_party,
        known_audiences,
        use_lightweight_access_token,
        allow_userinfo_with_lightweight_access_token,
    })
}

/// The roles each container lets into tokens: those `mapped` to it, the own
/// ones of `restricted`, and those they contain.
async fn lets(
    tx: &mut Tx,
    org_id: Uuid,
    mapped: &HashMap<String, Vec<Document>>,
    restricted: Option<&str>,
) -> Result<HashMap<String, Vec<RoleName>>, TxError> {
    let mut lets: HashMap<String, Vec<RoleName>> = HashMap::new();
    let mut stored: HashMap<String, HashSet<Uuid>> = HashMap::new();
    for (container, documents) in mapped {
        for document in documents {
            if let Some(role_id) = document.opt_uuid("role_id")? {
                stored.entry(container.clone()).or_default().insert(role_id);
            }
            if let Some(name) = document.opt_text("membership_role")? {
                let role = RoleName { name, client: None };
                lets.entry(container.clone()).or_default().push(role);
            }
        }
    }
    if let Some(client_id) = restricted {
        let own = doc! { "org_id": uuid(org_id), "client_id": client_id };
        let container = key(&MapperContainer::Client(client_id.to_string()));
        for role in tx.list(KEYCLOAK_ROLES, own).await? {
            let roles = stored.entry(container.clone()).or_default();
            roles.insert(role.uuid("_id")?);
        }
    }
    for (container, roles) in stored {
        let roles = with_contained(tx, org_id, roles).await?;
        let roles: Vec<Uuid> = roles.into_iter().collect();
        let roles = roles_in(tx, org_id, &roles).await?;
        let claims = named_claims(tx, org_id, roles).await?;
        let of_realm = claims.realm.into_iter().map(|name| (name, None));
        let of_clients = claims.clients.into_iter().flat_map(|(client, names)| {
            let names = names.into_iter();
            names.map(move |name| (name, Some(client.clone())))
        });
        let named = of_realm.chain(of_clients);
        let named = named.map(|(name, client)| RoleName { name, client });
        lets.entry(container).or_default().extend(named);
    }
    Ok(lets)
}

/// Whether an enabled client of the organization is called `name` in Keycloak.
/// A missing `enabled` is on, the same default as a new client.
async fn is_client(tx: &mut Tx, org_id: Uuid, name: &str) -> Result<bool, TxError> {
    let org = org_id.to_string();
    let owner = name_value(&[&org, name]).owner_in(tx).await?;
    let id = owner.unwrap_or_else(|| name.to_string());
    let own = doc! { "_id": &id, "org_id": uuid(org_id) };
    let Some(client) = tx.find(OAUTH_CLIENTS, own).await? else {
        return Ok(false);
    };
    let called = client.opt_text("keycloak_client_id")?.unwrap_or(id);
    let enabled = client
        .get("enabled")
        .and_then(mongodb::bson::Bson::as_bool)
        .unwrap_or(true);
    Ok(called == name && enabled)
}

// ── who a token is about ─────────────────────────────────────────────────

/// The groups `user_id` is directly in, by path.
pub(super) async fn groups_in(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<GroupMembership>, TxError> {
    let own = doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) };
    let mut direct = HashSet::new();
    for collection in [GROUP_MEMBERS, SERVICE_ACCOUNT_GROUPS] {
        for member in tx.list(collection, own.clone()).await? {
            direct.insert(member.uuid("group_id")?);
        }
    }
    if direct.is_empty() {
        return Ok(Vec::new());
    }
    let groups = tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?;
    let mut by_id: HashMap<Uuid, &Document> = HashMap::with_capacity(groups.len());
    for group in &groups {
        by_id.insert(group.uuid("_id")?, group);
    }
    let mut found = Vec::with_capacity(direct.len());
    for id in direct {
        let (mut names, mut attributes) = (Vec::new(), Vec::new());
        let mut visited = HashSet::new();
        let mut current = Some(id);
        while let Some(id) = current {
            // One whose parents are gone, or go in a circle, has no path.
            let Some(group) = by_id.get(&id).filter(|_| visited.insert(id)) else {
                names.clear();
                break;
            };
            names.push(group.text("name")?);
            attributes.push(group.opt_json("attributes")?.unwrap_or_default());
            current = group.opt_uuid("parent_group_id")?;
        }
        let Some(name) = names.first().cloned() else {
            continue;
        };
        names.reverse();
        found.push(GroupMembership {
            name,
            path: format!("/{}", names.join("/")),
            attributes,
        });
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

pub(super) async fn token_subject(
    db: &Db,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<(Subject, RoleClaims)>, Error> {
    let found = of_one_moment!(db, org_id, |tx| { subject_in(tx, org_id, user_id).await })?;
    Ok(found.flatten())
}

async fn subject_in(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<(Subject, RoleClaims)>, TxError> {
    let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? else {
        return Ok(None);
    };
    let own = doc! { "_id": uuid(user_id), "org_id": uuid(org_id) };
    let mut subject = match tx.find(SERVICE_ACCOUNTS, own).await? {
        // It has no email and no profile.
        Some(account) => Subject {
            username: Some(account.text("username")?),
            profile: UserProfile {
                given_name: account.opt_text("first_name")?,
                family_name: account.opt_text("last_name")?,
                ..UserProfile::default()
            },
            created_at: Some(account.at("created_at")?.timestamp_millis()),
            attributes: account.json("attributes")?,
            ..Subject::default()
        },
        None => match member_in(tx, org_id, user_id).await? {
            Some(member) => member,
            None => return Ok(None),
        },
    };
    subject.id = user_id.to_string();
    subject.groups = groups_in(tx, org_id, user_id).await?;
    let alias = org.opt_text("slug")?;
    let alias = alias.unwrap_or_else(|| org_id.to_string());
    subject.organization = Some((alias, org_id));
    let roles = expand_roles_in(tx, org_id, user_id).await?;
    let roles = named_claims(tx, org_id, roles).await?;
    Ok(Some((subject, roles)))
}

/// The account `user_id`, with what the organization has about it.
async fn member_in(tx: &mut Tx, org_id: Uuid, user_id: Uuid) -> Result<Option<Subject>, TxError> {
    let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
        return Ok(None);
    };
    let id = member_id(org_id, user_id);
    let mut profile = profile_from(&user)?;
    let mut username = profile.email.clone();
    if let Some(scim) = tx.find(SCIM_USERS, doc! { "_id": &id }).await? {
        username = Some(scim.text("user_name")?);
        let document: Value = scim.json("document")?;
        let part = |name: &str| document["name"][name].as_str().map(str::to_string);
        profile.given_name = part("givenName").or(profile.given_name);
        profile.family_name = part("familyName").or(profile.family_name);
    }
    let attributes = match tx.find(USER_ATTRIBUTES, doc! { "_id": &id }).await? {
        Some(found) => found.json("attributes")?,
        None => Map::new(),
    };
    Ok(Some(Subject {
        username,
        profile,
        created_at: Some(user.at("created_at")?.timestamp_millis()),
        attributes,
        ..Subject::default()
    }))
}
