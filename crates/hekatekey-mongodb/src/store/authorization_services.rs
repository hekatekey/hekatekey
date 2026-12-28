//! Keycloak Authorization Services resource servers, scopes, resources, and
//! policies ([`hekatekey_identity::authorization_services::AuthorizationServicesStore`]).
//!
//! Layout:
//! - [`AUTHZ_SERVERS`]: `_id = client_id`, holding `org_id`, `instance_id`
//!   (generation UUID rotated on every `enable`), `revision` (strictly
//!   monotonically increasing `i64` from `deployment["_id": "authz_revisions"]`),
//!   and resource server settings.
//! - [`AUTHZ_SCOPES`]: `_id = "{server_instance_id}:{scope_id}"`, `entity_id = uuid(scope_id)`,
//!   scoped by `(client_id, server_instance_id)`.
//! - [`AUTHZ_RESOURCES`]: `_id = "{server_instance_id}:{resource_id}"`, `entity_id = uuid(resource_id)`,
//!   scoped by `(client_id, server_instance_id)`, carrying `owner_kind`,
//!   `owner_id`, and `owner_tag` so resources owned by a removed member or
//!   deleted service account immediately become invisible even if the same ID
//!   is recreated later.
//! - [`AUTHZ_POLICIES`]: `_id = "{server_instance_id}:{policy_id}"`, `entity_id = uuid(policy_id)`,
//!   scoped by `(client_id, server_instance_id)`, embedding `had_resources`,
//!   `resources`, `scopes`, `policies`, and `references` (each recording the
//!   target's `instance_id` so recreating a deleted client, service account,
//!   role, group, client scope, or membership under the same ID never
//!   resurrects a stale policy reference).

use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use futures_util::future::try_join;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::evaluate::GroupNode;
use hekatekey_identity::authorization_services::representation::{
    mentioned_query, mentioned_users, typed_query, Directory, Draft, NamedClient, NamedRole,
};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Enforcement, Logic, Owner, Policy, PolicyKind,
    Reference, Resource, ResourceQuery, ResourceServer, Scope, Settings, Strategy, Target,
    NEEDS_CONFIDENTIAL,
};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::oauth_client::ClientMetadata;
use hekatekey_identity::role::normalize_role;
use hekatekey_identity::scim::precis::user_name_key;
use mongodb::bson::{doc, Bson, Document};
use mongodb::options::ReturnDocument;
use serde_json::Value;
use uuid::Uuid;

use super::keycloak;
use super::oauth_client::no_client;
use super::oidc::redirect_origins_of;
use super::org::{authorization_changed, member_id, user_name_value};
use super::{
    of_one_moment, AUTHZ_POLICIES, AUTHZ_RESOURCES, AUTHZ_SCOPES, AUTHZ_SERVERS, CLIENT_SCOPES,
    DEPLOYMENT, GROUPS, KEYCLOAK_ROLES, MEMBERSHIPS, OAUTH_CLIENTS, ORGANIZATIONS, SCIM_USERS,
    SERVICE_ACCOUNTS, USERS,
};
use crate::db::{db_error, micros, Db};
use crate::plan::{ID_BUCKET, MAX_WRITES};
use crate::transaction;
use crate::tx::{Attempts, Tx, TxError};
use crate::value::{as_uuid, json, now, uuid, uuids, Fields};
use crate::work::{Job, Pending};

const IN_BATCH: usize = 30;
/// Maximum entity writes inside a single transaction (leaves headroom below
/// Firestore Enterprise's 500-write transaction limit; larger `apply()` deltas
/// stage a new generation copy-on-write in <= 400-doc batches and swap
/// atomically via `AUTHZ_SERVERS.instance_id`).
const MAX_TX_WRITES: usize = MAX_WRITES;
/// Up to this many, an import changes a generation where it is.
const MAX_REPLACED: usize = 300;
const REVISION_COUNTER_ID: &str = "authz_revisions";

fn entity_doc_id(server_instance_id: Uuid, entity_id: Uuid) -> String {
    format!("{server_instance_id}:{entity_id}")
}

#[derive(Clone, Debug)]
pub struct MongoAuthorizationServicesStore {
    db: Db,
}

impl MongoAuthorizationServicesStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

/// Strictly increasing global revision number (analogous to PostgreSQL's
/// `hekatekey_authz_revisions` sequence), never reused across disable/enable.
async fn next_revision(db: &Db) -> Result<i64, Error> {
    reserve_revisions(db, 1).await
}

/// Reserve `count` consecutive strictly increasing revision numbers, returning
/// the first reserved value.
pub(super) async fn reserve_revisions(db: &Db, count: i64) -> Result<i64, Error> {
    if count <= 0 {
        return Ok(0);
    }
    let updated = db
        .collection::<Document>(DEPLOYMENT)
        .find_one_and_update(
            doc! { "_id": REVISION_COUNTER_ID },
            doc! { "$inc": { "seq": count } },
        )
        .upsert(true)
        .return_document(ReturnDocument::After)
        .await
        .map_err(db_error)?
        .ok_or_else(|| {
            Error::Database("authz revision counter did not return a document".into())
        })?;
    let end = updated
        .get_i64("seq")
        .map_err(|e| Error::Database(format!("authz revision counter: {e}")))?;
    Ok(end - count + 1)
}

/// Read the instance discriminator of a referencable document (falling back to
/// `created_at` / `invited_at` micros as a string for pre-existing documents
/// written before `instance_id` was stamped). Fails closed if no discriminator
/// field is present.
fn doc_instance_tag(document: &Document) -> Result<String, Error> {
    if let Some(id) = document.opt_uuid("instance_id")? {
        return Ok(id.to_string());
    }
    if let Some(at) = document.opt_at("created_at")? {
        return Ok(format!("c:{}", micros(at)));
    }
    if let Some(at) = document.opt_at("invited_at")? {
        return Ok(format!("i:{}", micros(at)));
    }
    Err(Error::Database(
        "referenced document is missing an instance discriminator".into(),
    ))
}

fn unreadable(what: &str, value: &str) -> Error {
    Error::Database(format!("{what} {value:?} is not known"))
}

fn uuid_list(document: &Document, field: &str) -> Result<Vec<Uuid>, Error> {
    document
        .opt(field, |value| {
            value
                .as_array()?
                .iter()
                .map(as_uuid)
                .collect::<Option<Vec<_>>>()
        })?
        .ok_or_else(|| Error::Database(format!("missing uuid array {field}")))
}

#[derive(Clone, Debug)]
struct StoredScope {
    scope: Scope,
}

#[derive(Clone, Debug)]
struct StoredResource {
    resource: Resource,
    owner_kind: String, // "server" | "user" | "account"
    owner_id: Option<Uuid>,
    owner_tag: Option<String>,
}

#[derive(Clone, Debug)]
struct StoredRef {
    id: String,
    flag: bool,
    target_kind: Option<String>, // "membership_role" | "role" | "group" | "client_scope" | "client" | "user" | "account"
    target_id: Option<String>,
    target_tag: Option<String>,
}

#[derive(Clone, Debug)]
struct StoredPolicy {
    id: Uuid,
    name: String,
    description: Option<String>,
    kind: PolicyKind,
    logic: Logic,
    strategy: Strategy,
    resource_type: Option<String>,
    settings: BTreeMap<String, String>,
    had_resources: bool,
    resources: Vec<Uuid>,
    scopes: Vec<Uuid>,
    policies: Vec<Uuid>,
    references: Vec<StoredRef>,
}

fn server_from(
    client_id: &str,
    doc: &Document,
) -> Result<(ResourceServer, i64, Uuid, Uuid), Error> {
    let org_id = doc.uuid("org_id")?;
    let instance_id = doc.uuid("instance_id")?;
    let revision = doc
        .get_i64("revision")
        .map_err(|e| Error::Database(format!("authz server revision: {e}")))?;
    let enforcement = doc.text("enforcement")?;
    let strategy = doc.text("strategy")?;
    let server = ResourceServer {
        client_id: client_id.to_string(),
        allow_remote_resource_management: doc.flag("remote_management")?,
        enforcement: Enforcement::parse(&enforcement)
            .ok_or_else(|| unreadable("enforcement mode", &enforcement))?,
        strategy: Strategy::parse(&strategy)
            .ok_or_else(|| unreadable("decision strategy", &strategy))?,
    };
    Ok((server, revision, org_id, instance_id))
}

fn scope_from(doc: &Document) -> Result<StoredScope, Error> {
    Ok(StoredScope {
        scope: Scope {
            id: doc.uuid("entity_id")?,
            name: doc.text("name")?,
            display_name: doc.opt_text("display_name")?,
            icon_uri: doc.opt_text("icon_uri")?,
        },
    })
}

fn scope_document(
    org_id: Uuid,
    client_id: &str,
    server_instance_id: Uuid,
    scope: &Scope,
) -> Document {
    doc! {
        "_id": entity_doc_id(server_instance_id, scope.id),
        "entity_id": uuid(scope.id),
        "org_id": uuid(org_id),
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
        "name": &scope.name,
        "display_name": &scope.display_name,
        "icon_uri": &scope.icon_uri,
    }
}

fn resource_from(doc: &Document) -> Result<StoredResource, Error> {
    let owner_kind = doc.text("owner_kind")?;
    let owner_id = doc.opt_uuid("owner_id")?;
    let owner_tag = doc.opt_text("owner_tag")?;
    let owner = match owner_id {
        Some(uid) if owner_kind != "server" => Owner::User(uid),
        _ => Owner::Server,
    };
    let attributes: BTreeMap<String, Vec<String>> = doc.opt_json("attributes")?.unwrap_or_default();
    Ok(StoredResource {
        resource: Resource {
            id: doc.uuid("entity_id")?,
            name: doc.text("name")?,
            display_name: doc.opt_text("display_name")?,
            kind: doc.opt_text("kind")?,
            uris: doc.texts("uris")?,
            icon_uri: doc.opt_text("icon_uri")?,
            owner,
            owner_managed_access: doc.flag("owner_managed_access")?,
            attributes: Some(attributes),
            scopes: uuid_list(doc, "scopes")?,
        },
        owner_kind,
        owner_id,
        owner_tag,
    })
}

fn resource_document(
    org_id: Uuid,
    client_id: &str,
    server_instance_id: Uuid,
    stored: &StoredResource,
) -> Result<Document, Error> {
    let r = &stored.resource;
    let empty = BTreeMap::<String, Vec<String>>::new();
    let attrs = r.attributes.as_ref().unwrap_or(&empty);
    Ok(doc! {
        "_id": entity_doc_id(server_instance_id, r.id),
        "entity_id": uuid(r.id),
        "org_id": uuid(org_id),
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
        "name": &r.name,
        "display_name": &r.display_name,
        "kind": &r.kind,
        "uris": &r.uris,
        "icon_uri": &r.icon_uri,
        "owner_kind": &stored.owner_kind,
        "owner_id": stored.owner_id.map(uuid),
        "owner_tag": &stored.owner_tag,
        "owner_managed_access": r.owner_managed_access,
        "attributes": json(attrs)?,
        "scopes": uuids(r.scopes.iter().copied()),
    })
}

fn policy_from(doc: &Document) -> Result<StoredPolicy, Error> {
    let kind = doc.text("kind")?;
    let logic = doc.text("logic")?;
    let strategy = doc.text("strategy")?;
    let settings: BTreeMap<String, String> = doc.opt_json("settings")?.unwrap_or_default();
    let Some(Bson::Array(arr)) = doc.get("references") else {
        return Err(Error::Database("missing policy references array".into()));
    };
    let mut references = Vec::with_capacity(arr.len());
    for item in arr {
        let entry = item
            .as_document()
            .ok_or_else(|| Error::Database("expected document in policy references".into()))?;
        references.push(StoredRef {
            id: entry.text("named")?,
            flag: entry.flag("flag")?,
            target_kind: entry.opt_text("target_kind")?,
            target_id: entry.opt_text("target_id")?,
            target_tag: entry.opt_text("target_tag")?,
        });
    }
    Ok(StoredPolicy {
        id: doc.uuid("entity_id")?,
        name: doc.text("name")?,
        description: doc.opt_text("description")?,
        kind: PolicyKind::parse(&kind).ok_or_else(|| unreadable("policy type", &kind))?,
        logic: Logic::parse(&logic).ok_or_else(|| unreadable("logic", &logic))?,
        strategy: Strategy::parse(&strategy)
            .ok_or_else(|| unreadable("decision strategy", &strategy))?,
        resource_type: doc.opt_text("resource_type")?,
        settings,
        had_resources: doc.flag("had_resources")?,
        resources: uuid_list(doc, "resources")?,
        scopes: uuid_list(doc, "scopes")?,
        policies: uuid_list(doc, "policies")?,
        references,
    })
}

fn policy_document(
    org_id: Uuid,
    client_id: &str,
    server_instance_id: Uuid,
    policy: &StoredPolicy,
) -> Result<Document, Error> {
    let refs: Vec<Document> = policy
        .references
        .iter()
        .map(|r| {
            doc! {
                "named": &r.id,
                "flag": r.flag,
                "target_kind": &r.target_kind,
                "target_id": &r.target_id,
                "target_tag": &r.target_tag,
            }
        })
        .collect();
    Ok(doc! {
        "_id": entity_doc_id(server_instance_id, policy.id),
        "entity_id": uuid(policy.id),
        "org_id": uuid(org_id),
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
        "name": &policy.name,
        "description": &policy.description,
        "kind": policy.kind.as_str(),
        "logic": policy.logic.as_str(),
        "strategy": policy.strategy.as_str(),
        "resource_type": &policy.resource_type,
        "settings": json(&policy.settings)?,
        "had_resources": policy.had_resources,
        "resources": uuids(policy.resources.iter().copied()),
        "scopes": uuids(policy.scopes.iter().copied()),
        "policies": uuids(policy.policies.iter().copied()),
        "references": refs,
    })
}

/// Match `haystack` against `pattern` case-insensitively where `*` matches any
/// sequence of characters and all other characters (including `%` and `_`) are
/// matched literally as a substring.
fn wildcard_contains(haystack: &str, pattern: &str) -> bool {
    let hay = haystack.to_lowercase();
    let pat = pattern.to_lowercase();
    let mut pos = 0;
    for part in pat.split('*') {
        if part.is_empty() {
            continue;
        }
        let Some(found) = hay[pos..].find(part) else {
            return false;
        };
        pos += found + part.len();
    }
    true
}

/// Check liveness + `instance_id` tags of all resource owners and policy
/// references in bounded `$in <= 30` queries inside `tx`.
struct LiveTargets {
    roles: HashMap<Uuid, String>,
    groups: HashMap<Uuid, String>,
    client_scopes: HashMap<Uuid, String>,
    clients: HashMap<String, String>,
    service_accounts: HashMap<Uuid, String>,
    memberships: HashMap<Uuid, String>,
}

impl LiveTargets {
    async fn load(
        tx: &mut Tx,
        org_id: Uuid,
        resources: &[StoredResource],
        policies: &[StoredPolicy],
    ) -> Result<Self, TxError> {
        let mut role_ids = HashSet::new();
        let mut group_ids = HashSet::new();
        let mut cs_ids = HashSet::new();
        let mut client_ids = HashSet::new();
        let mut sa_ids = HashSet::new();
        let mut member_ids = HashSet::new();

        for r in resources {
            if let Some(uid) = r.owner_id {
                match r.owner_kind.as_str() {
                    "account" => {
                        sa_ids.insert(uid);
                    }
                    "user" => {
                        member_ids.insert(uid);
                    }
                    _ => {}
                }
            }
        }
        for p in policies {
            for r in &p.references {
                let (Some(kind), Some(raw_id)) = (&r.target_kind, &r.target_id) else {
                    continue;
                };
                match kind.as_str() {
                    "role" => {
                        if let Ok(id) = Uuid::parse_str(raw_id) {
                            role_ids.insert(id);
                        }
                    }
                    "group" => {
                        if let Ok(id) = Uuid::parse_str(raw_id) {
                            group_ids.insert(id);
                        }
                    }
                    "client_scope" => {
                        if let Ok(id) = Uuid::parse_str(raw_id) {
                            cs_ids.insert(id);
                        }
                    }
                    "client" => {
                        client_ids.insert(raw_id.clone());
                    }
                    "account" => {
                        if let Ok(id) = Uuid::parse_str(raw_id) {
                            sa_ids.insert(id);
                        }
                    }
                    "user" => {
                        if let Ok(id) = Uuid::parse_str(raw_id) {
                            member_ids.insert(id);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut roles = HashMap::new();
        let role_vec: Vec<Uuid> = role_ids.into_iter().collect();
        for batch in role_vec.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    KEYCLOAK_ROLES,
                    doc! { "_id": { "$in": uuids(batch.iter().copied()) }, "org_id": uuid(org_id) },
                )
                .await?
            {
                roles.insert(doc.uuid("_id")?, doc_instance_tag(&doc)?);
            }
        }

        let mut groups = HashMap::new();
        let group_vec: Vec<Uuid> = group_ids.into_iter().collect();
        for batch in group_vec.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    GROUPS,
                    doc! { "_id": { "$in": uuids(batch.iter().copied()) }, "org_id": uuid(org_id) },
                )
                .await?
            {
                groups.insert(doc.uuid("_id")?, doc_instance_tag(&doc)?);
            }
        }

        let mut client_scopes = HashMap::new();
        let cs_vec: Vec<Uuid> = cs_ids.into_iter().collect();
        for batch in cs_vec.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    CLIENT_SCOPES,
                    doc! { "_id": { "$in": uuids(batch.iter().copied()) }, "org_id": uuid(org_id) },
                )
                .await?
            {
                client_scopes.insert(doc.uuid("_id")?, doc_instance_tag(&doc)?);
            }
        }

        let mut clients = HashMap::new();
        let client_vec: Vec<String> = client_ids.into_iter().collect();
        for batch in client_vec.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    OAUTH_CLIENTS,
                    doc! { "_id": { "$in": batch }, "org_id": uuid(org_id) },
                )
                .await?
            {
                clients.insert(doc.text("_id")?, doc_instance_tag(&doc)?);
            }
        }

        let mut service_accounts = HashMap::new();
        let sa_vec: Vec<Uuid> = sa_ids.into_iter().collect();
        for batch in sa_vec.chunks(IN_BATCH) {
            for doc in tx
                .list(
                    SERVICE_ACCOUNTS,
                    doc! { "_id": { "$in": uuids(batch.iter().copied()) }, "org_id": uuid(org_id) },
                )
                .await?
            {
                service_accounts.insert(doc.uuid("_id")?, doc_instance_tag(&doc)?);
            }
        }

        let mut memberships = HashMap::new();
        let member_vec: Vec<Uuid> = member_ids.into_iter().collect();
        for batch in member_vec.chunks(IN_BATCH) {
            let mut live_users = HashSet::new();
            for udoc in tx
                .list(
                    USERS,
                    doc! { "_id": { "$in": uuids(batch.iter().copied()) } },
                )
                .await?
            {
                live_users.insert(udoc.uuid("_id")?);
            }
            if live_users.is_empty() {
                continue;
            }
            let ids: Vec<String> = live_users.iter().map(|&u| member_id(org_id, u)).collect();
            for doc in tx.list(MEMBERSHIPS, doc! { "_id": { "$in": ids } }).await? {
                memberships.insert(doc.uuid("user_id")?, doc_instance_tag(&doc)?);
            }
        }

        Ok(Self {
            roles,
            groups,
            client_scopes,
            clients,
            service_accounts,
            memberships,
        })
    }

    fn resource_owner_live(&self, r: &StoredResource) -> bool {
        match (r.owner_kind.as_str(), r.owner_id) {
            ("server", _) => true,
            ("account", Some(uid)) => self
                .service_accounts
                .get(&uid)
                .is_some_and(|tag| r.owner_tag.as_deref() == Some(tag.as_str())),
            ("user", Some(uid)) => self
                .memberships
                .get(&uid)
                .is_some_and(|tag| r.owner_tag.as_deref() == Some(tag.as_str())),
            _ => false,
        }
    }

    fn resolve_ref(&self, r: &StoredRef) -> Reference {
        let target = match (&r.target_kind, &r.target_id) {
            (Some(kind), Some(raw_id)) => match kind.as_str() {
                "membership_role" => Some(Target::MembershipRole(normalize_role(raw_id))),
                "role" => Uuid::parse_str(raw_id).ok().and_then(|id| {
                    self.roles
                        .get(&id)
                        .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                        .map(|_| Target::Role(id))
                }),
                "group" => Uuid::parse_str(raw_id).ok().and_then(|id| {
                    self.groups
                        .get(&id)
                        .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                        .map(|_| Target::Group(id))
                }),
                "client_scope" => Uuid::parse_str(raw_id).ok().and_then(|id| {
                    self.client_scopes
                        .get(&id)
                        .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                        .map(|_| Target::ClientScope(id))
                }),
                "client" => self
                    .clients
                    .get(raw_id)
                    .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                    .map(|_| Target::Client(raw_id.clone())),
                "account" => Uuid::parse_str(raw_id).ok().and_then(|id| {
                    self.service_accounts
                        .get(&id)
                        .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                        .map(|_| Target::User(id))
                }),
                "user" => Uuid::parse_str(raw_id).ok().and_then(|id| {
                    self.memberships
                        .get(&id)
                        .filter(|tag| r.target_tag.as_deref() == Some(tag.as_str()))
                        .map(|_| Target::User(id))
                }),
                _ => None,
            },
            _ => None,
        };
        Reference {
            id: r.id.clone(),
            target,
            flag: r.flag,
        }
    }
}

fn is_orphaned_policy(p: &StoredPolicy, live_resources: &HashSet<Uuid>) -> bool {
    p.resource_type.is_none()
        && p.had_resources
        && !p.resources.iter().any(|rid| live_resources.contains(rid))
}

struct ServerSnapshot {
    server: ResourceServer,
    revision: i64,
    scopes: Vec<Scope>,
    resources: Vec<Resource>,
    policies: Vec<Policy>,
}

/// Lightweight projection of a resource header for `settings()`, avoiding
/// loading `uris`, `attributes`, `display_name`, and `icon_uri` for thousands
/// of resources that `settings()` discards.
struct ResourceHeader {
    id: Uuid,
    name: String,
    owner_kind: String,
    owner_id: Option<Uuid>,
    owner_tag: Option<String>,
}

fn resource_header_live(targets: &LiveTargets, r: &ResourceHeader) -> bool {
    match (r.owner_kind.as_str(), r.owner_id) {
        ("server", _) => true,
        ("account", Some(uid)) => targets
            .service_accounts
            .get(&uid)
            .is_some_and(|tag| r.owner_tag.as_deref() == Some(tag.as_str())),
        ("user", Some(uid)) => targets
            .memberships
            .get(&uid)
            .is_some_and(|tag| r.owner_tag.as_deref() == Some(tag.as_str())),
        _ => false,
    }
}

/// Build [`Policy`] entries from `raw_policies`, keeping `all_policy_names`
/// from before orphan filtering so references to pending/dangling policies stay
/// fail-closed (`Effect::Failed`).
fn build_policies(
    raw_policies: Vec<StoredPolicy>,
    live_resource_ids: &HashSet<Uuid>,
    live_resource_names: &HashMap<Uuid, String>,
    scope_names: &HashMap<Uuid, String>,
    targets: &LiveTargets,
) -> Vec<Policy> {
    let all_policy_names: HashMap<Uuid, String> = raw_policies
        .iter()
        .map(|p| (p.id, p.name.clone()))
        .collect();
    let visible_policies: Vec<StoredPolicy> = raw_policies
        .into_iter()
        .filter(|p| !is_orphaned_policy(p, live_resource_ids))
        .collect();

    let mut policies: Vec<Policy> = Vec::with_capacity(visible_policies.len());
    for stored in visible_policies {
        let mut res_ids: Vec<Uuid> = stored
            .resources
            .into_iter()
            .filter(|rid| live_resource_ids.contains(rid))
            .collect();
        res_ids.sort_by(|a, b| {
            live_resource_names[a]
                .cmp(&live_resource_names[b])
                .then_with(|| a.cmp(b))
        });

        let mut sc_ids: Vec<Uuid> = stored
            .scopes
            .into_iter()
            .filter(|sid| scope_names.contains_key(sid))
            .collect();
        sc_ids.sort_by(|a, b| scope_names[a].cmp(&scope_names[b]));

        let mut pol_ids: Vec<Uuid> = stored
            .policies
            .into_iter()
            .filter(|pid| all_policy_names.contains_key(pid))
            .collect();
        pol_ids.sort_by(|a, b| all_policy_names[a].cmp(&all_policy_names[b]));

        let references: Vec<Reference> = stored
            .references
            .iter()
            .map(|r| targets.resolve_ref(r))
            .collect();

        policies.push(Policy {
            id: stored.id,
            name: stored.name,
            description: stored.description,
            kind: stored.kind,
            logic: stored.logic,
            strategy: stored.strategy,
            resource_type: stored.resource_type,
            references,
            settings: stored.settings,
            resources: res_ids,
            scopes: sc_ids,
            policies: pol_ids,
        });
    }
    policies.sort_by(|a, b| a.name.cmp(&b.name));
    policies
}

async fn load_settings_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<Option<Settings>, TxError> {
    if tx
        .find(
            OAUTH_CLIENTS,
            doc! { "_id": client_id, "org_id": uuid(org_id) },
        )
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let Some(server_doc) = tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await? else {
        return Ok(None);
    };
    let (server, revision, server_org, server_instance_id) = server_from(client_id, &server_doc)?;
    if server_org != org_id {
        return Ok(None);
    }
    let filter = doc! {
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
    };
    let scope_docs = tx.list(AUTHZ_SCOPES, filter.clone()).await?;
    let policy_docs = tx.list(AUTHZ_POLICIES, filter).await?;

    let mut scopes: Vec<Scope> = scope_docs
        .iter()
        .map(|d| scope_from(d).map(|s| s.scope))
        .collect::<Result<_, _>>()?;
    scopes.sort_by(|a, b| a.name.cmp(&b.name));
    let scope_names: HashMap<Uuid, String> =
        scopes.iter().map(|s| (s.id, s.name.clone())).collect();

    let raw_policies: Vec<StoredPolicy> = policy_docs
        .iter()
        .map(policy_from)
        .collect::<Result<_, _>>()?;

    let mut needed_rids: Vec<Uuid> = raw_policies
        .iter()
        .flat_map(|p| p.resources.iter().copied())
        .collect();
    needed_rids.sort_unstable();
    needed_rids.dedup();
    let projection = doc! {
        "_id": 1,
        "entity_id": 1,
        "name": 1,
        "owner_kind": 1,
        "owner_id": 1,
        "owner_tag": 1,
    };
    let mut headers: Vec<ResourceHeader> = Vec::with_capacity(needed_rids.len());
    for batch in needed_rids.chunks(IN_BATCH) {
        let doc_ids: Vec<String> = batch
            .iter()
            .map(|&rid| entity_doc_id(server_instance_id, rid))
            .collect();
        for doc in tx
            .list_projected(
                AUTHZ_RESOURCES,
                doc! { "_id": { "$in": doc_ids } },
                projection.clone(),
            )
            .await?
        {
            headers.push(ResourceHeader {
                id: doc.uuid("entity_id")?,
                name: doc.text("name")?,
                owner_kind: doc.text("owner_kind")?,
                owner_id: doc.opt_uuid("owner_id")?,
                owner_tag: doc.opt_text("owner_tag")?,
            });
        }
    }

    let owner_refs: Vec<StoredResource> = headers
        .iter()
        .map(|h| StoredResource {
            resource: Resource {
                id: h.id,
                name: String::new(),
                display_name: None,
                kind: None,
                uris: Vec::new(),
                icon_uri: None,
                owner: Owner::Server,
                owner_managed_access: false,
                attributes: None,
                scopes: Vec::new(),
            },
            owner_kind: h.owner_kind.clone(),
            owner_id: h.owner_id,
            owner_tag: h.owner_tag.clone(),
        })
        .collect();
    let targets = LiveTargets::load(tx, org_id, &owner_refs, &raw_policies).await?;

    let mut live_resource_ids: HashSet<Uuid> = HashSet::new();
    let mut live_resource_names: HashMap<Uuid, String> = HashMap::new();
    for h in headers {
        if resource_header_live(&targets, &h) {
            live_resource_ids.insert(h.id);
            live_resource_names.insert(h.id, h.name);
        }
    }

    let policies = build_policies(
        raw_policies,
        &live_resource_ids,
        &live_resource_names,
        &scope_names,
        &targets,
    );
    Ok(Some(Settings {
        revision,
        server,
        scopes,
        policies,
    }))
}

async fn load_snapshot_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<Option<ServerSnapshot>, TxError> {
    if tx
        .find(
            OAUTH_CLIENTS,
            doc! { "_id": client_id, "org_id": uuid(org_id) },
        )
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let Some(server_doc) = tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await? else {
        return Ok(None);
    };
    let (server, revision, server_org, server_instance_id) = server_from(client_id, &server_doc)?;
    if server_org != org_id {
        return Ok(None);
    }
    let filter = doc! {
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
    };
    let scope_docs = tx.list(AUTHZ_SCOPES, filter.clone()).await?;
    let resource_docs = tx.list(AUTHZ_RESOURCES, filter.clone()).await?;
    let policy_docs = tx.list(AUTHZ_POLICIES, filter).await?;

    let mut scopes: Vec<Scope> = scope_docs
        .iter()
        .map(|d| scope_from(d).map(|s| s.scope))
        .collect::<Result<_, _>>()?;
    scopes.sort_by(|a, b| a.name.cmp(&b.name));
    let scope_names: HashMap<Uuid, String> =
        scopes.iter().map(|s| (s.id, s.name.clone())).collect();

    let raw_resources: Vec<StoredResource> = resource_docs
        .iter()
        .map(resource_from)
        .collect::<Result<_, _>>()?;
    let raw_policies: Vec<StoredPolicy> = policy_docs
        .iter()
        .map(policy_from)
        .collect::<Result<_, _>>()?;

    let targets = LiveTargets::load(tx, org_id, &raw_resources, &raw_policies).await?;

    let mut live_resources: Vec<Resource> = Vec::with_capacity(raw_resources.len());
    let mut live_resource_names: HashMap<Uuid, String> = HashMap::new();
    for mut stored in raw_resources {
        if !targets.resource_owner_live(&stored) {
            continue;
        }
        stored
            .resource
            .scopes
            .retain(|sid| scope_names.contains_key(sid));
        stored
            .resource
            .scopes
            .sort_by(|a, b| scope_names[a].cmp(&scope_names[b]));
        live_resource_names.insert(stored.resource.id, stored.resource.name.clone());
        live_resources.push(stored.resource);
    }
    live_resources.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    let live_resource_ids: HashSet<Uuid> = live_resources.iter().map(|r| r.id).collect();
    let policies = build_policies(
        raw_policies,
        &live_resource_ids,
        &live_resource_names,
        &scope_names,
        &targets,
    );

    Ok(Some(ServerSnapshot {
        server,
        revision,
        scopes,
        resources: live_resources,
        policies,
    }))
}

fn filter_resources(all: &[Resource], query: &ResourceQuery) -> Vec<Resource> {
    let name_lower = query.name.as_deref().map(str::to_lowercase);
    let uri_lower = query.uri.as_deref().map(str::to_lowercase);
    let mut matched: Vec<Resource> = all
        .iter()
        .filter(|r| {
            if let Some(ids) = &query.ids {
                if !ids.contains(&r.id) {
                    return false;
                }
            }
            if let Some(mentioned) = &query.mentioned {
                let id_str = r.id.to_string();
                let by_id = mentioned.iter().any(|m| m == &id_str);
                let by_name = mentioned.iter().any(|m| m == &r.name) && {
                    if query.owner.is_some() {
                        true
                    } else {
                        match r.owner {
                            Owner::Server => true,
                            Owner::User(uid) => query.mentioned_owners.contains(&uid),
                        }
                    }
                };
                if !by_id && !by_name {
                    return false;
                }
            }
            if let Some(name_like) = &query.name_like {
                if !wildcard_contains(&r.name, name_like) {
                    return false;
                }
            }
            if let Some(kind_like) = &query.kind_like {
                let Some(kind) = &r.kind else {
                    return false;
                };
                if !wildcard_contains(kind, kind_like) {
                    return false;
                }
            }
            if let Some(name) = &name_lower {
                if r.name.to_lowercase() != *name {
                    return false;
                }
            }
            if let Some(kinds) = &query.kinds {
                let Some(kind) = &r.kind else {
                    return false;
                };
                if !kinds.iter().any(|k| k == kind) {
                    return false;
                }
            }
            if let Some(uri) = &uri_lower {
                if !r.uris.iter().any(|u| u.to_lowercase() == *uri) {
                    return false;
                }
            }
            if let Some(owner) = query.owner {
                if r.owner != owner {
                    return false;
                }
            }
            if let Some(any_scope) = &query.any_scope {
                if !r.scopes.iter().any(|sid| any_scope.contains(sid)) {
                    return false;
                }
            }
            !(query.with_uris && r.uris.is_empty())
        })
        .cloned()
        .collect();

    let first = usize::try_from(query.first.max(0)).unwrap_or(usize::MAX);
    if first >= matched.len() {
        matched.clear();
    } else if first > 0 {
        matched.drain(..first);
    }
    if let Some(max) = query.max.filter(|&m| m >= 0) {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        matched.truncate(max);
    }

    if query.brief {
        for r in &mut matched {
            r.display_name = None;
            r.uris.clear();
            r.icon_uri = None;
            r.attributes = None;
        }
    } else if let Some(max_size) = query.max_size {
        let mut before: i64 = 0;
        let mut kept = Vec::with_capacity(matched.len());
        for r in matched {
            if before <= max_size {
                before = before.saturating_add(i64::try_from(r.size()).unwrap_or(i64::MAX));
                kept.push(r);
            } else {
                break;
            }
        }
        matched = kept;
    }

    if let Some(max_scopes) = query.max_scopes.filter(|&m| m >= 0) {
        let mut remaining = usize::try_from(max_scopes).unwrap_or(usize::MAX);
        for r in &mut matched {
            if r.scopes.len() <= remaining {
                remaining -= r.scopes.len();
            } else {
                r.scopes.truncate(remaining);
                remaining = 0;
            }
        }
    }

    matched
}

/// Import a client's Keycloak `authorizationSettings` in a transaction that is
/// [planned](crate::plan), all or nothing. Because `Draft::import` and all
/// checks run before any write, returning `Ok(Some(reason))` leaves `tx`
/// without one. What is to be started after it goes to `jobs`.
pub(super) async fn import_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
    exported: &Value,
    dry_run: bool,
    jobs: &mut Vec<Pending>,
) -> Result<Option<String>, TxError> {
    let Some(client_doc) = tx
        .find(
            OAUTH_CLIENTS,
            doc! { "_id": client_id, "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(Some("the client does not exist".into()));
    };
    let metadata: ClientMetadata = client_doc.json("metadata")?;
    if !metadata.can_be_resource_server() {
        return Ok(Some(NEEDS_CONFIDENTIAL.into()));
    }

    let existing_server = tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await?;
    let (
        created_server,
        mut server,
        server_instance_id,
        current_rev,
        current_settings,
        current_resources,
    ) = match existing_server {
        Some(_) => {
            let Some(snap) = load_snapshot_in_tx(tx, org_id, client_id).await? else {
                return Ok(Some("the client does not exist".into()));
            };
            let sdoc = tx
                .find(AUTHZ_SERVERS, doc! { "_id": client_id })
                .await?
                .ok_or_else(|| no_client(client_id))?;
            let (_, _, _, instance_id) = server_from(client_id, &sdoc)?;
            let settings = Settings {
                revision: snap.revision,
                server: snap.server.clone(),
                scopes: snap.scopes,
                policies: snap.policies,
            };
            (
                false,
                snap.server,
                instance_id,
                snap.revision,
                settings,
                snap.resources,
            )
        }
        None => {
            let rs = ResourceServer::new(client_id);
            let settings = Settings {
                revision: 0,
                server: rs.clone(),
                scopes: Vec::new(),
                policies: Vec::new(),
            };
            (true, rs, Uuid::new_v4(), 0, settings, Vec::new())
        }
    };

    let users = mentioned_users(exported);
    let directory = import_directory_snapshot(tx, org_id, &users).await?;
    let mut known = match mentioned_query(exported, &directory.users_named(&users)) {
        Some(query) => filter_resources(&current_resources, &query),
        None => Vec::new(),
    };
    if let Some(query) = typed_query(&known, Some((exported, &directory, client_id))) {
        known.extend(filter_resources(&current_resources, &query));
    }
    let mut seen = HashSet::new();
    known.retain(|r| seen.insert(r.id));

    let mut draft = Draft::new(current_settings, known, &directory);
    if let Err(refusal) = draft.import(exported) {
        return Ok(Some(refusal.message));
    }

    let (mut new_scopes, mut new_resources, mut new_policies) = (vec![], vec![], vec![]);
    for change in &draft.changes {
        match change {
            Change::AddScope(scope) => new_scopes.push(scope.id),
            Change::AddResource(resource) => new_resources.push(resource.id),
            Change::AddPolicy(policy) => new_policies.push(policy.id),
            _ => {}
        }
    }
    let new_ids = [&new_scopes[..], &new_resources, &new_policies].concat();
    lock_entity_id_buckets(tx, &new_ids).await?;
    let ours = [server_instance_id];
    for (collection, ids) in [
        (AUTHZ_SCOPES, &new_scopes),
        (AUTHZ_RESOURCES, &new_resources),
        (AUTHZ_POLICIES, &new_policies),
    ] {
        if any_id_taken_elsewhere(tx, collection, ids, client_id, &ours).await? {
            return Ok(Some("an id is another resource server's already".into()));
        }
    }

    let (scope_docs, resource_docs, policy_docs) = if created_server {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let filter = doc! {
            "client_id": client_id,
            "server_instance_id": uuid(server_instance_id),
        };
        (
            tx.list(AUTHZ_SCOPES, filter.clone()).await?,
            tx.list(AUTHZ_RESOURCES, filter.clone()).await?,
            tx.list(AUTHZ_POLICIES, filter).await?,
        )
    };

    let mut scopes: HashMap<Uuid, Scope> = HashMap::with_capacity(scope_docs.len());
    for doc in &scope_docs {
        let s = scope_from(doc)?.scope;
        scopes.insert(s.id, s);
    }
    let mut raw_resources: Vec<StoredResource> = resource_docs
        .iter()
        .map(resource_from)
        .collect::<Result<_, _>>()?;
    let raw_policies: Vec<StoredPolicy> = policy_docs
        .iter()
        .map(policy_from)
        .collect::<Result<_, _>>()?;
    let targets = LiveTargets::load(tx, org_id, &raw_resources, &raw_policies).await?;

    let mut dirty_scopes: HashSet<Uuid> = HashSet::new();
    let mut deleted_scopes: HashSet<Uuid> = HashSet::new();
    let mut dirty_resources: HashSet<Uuid> = HashSet::new();
    let mut deleted_resources: HashSet<Uuid> = HashSet::new();
    let mut dirty_policies: HashSet<Uuid> = HashSet::new();
    let mut deleted_policies: HashSet<Uuid> = HashSet::new();

    let mut resources: HashMap<Uuid, StoredResource> = HashMap::with_capacity(raw_resources.len());
    for r in raw_resources.drain(..) {
        if targets.resource_owner_live(&r) {
            resources.insert(r.resource.id, r);
        } else {
            deleted_resources.insert(r.resource.id);
        }
    }
    let live_rids: HashSet<Uuid> = resources.keys().copied().collect();
    let mut policies: HashMap<Uuid, StoredPolicy> = HashMap::with_capacity(raw_policies.len());
    for mut p in raw_policies {
        if is_orphaned_policy(&p, &live_rids) {
            deleted_policies.insert(p.id);
        } else {
            let before = p.resources.len();
            p.resources.retain(|rid| live_rids.contains(rid));
            if p.resources.len() != before {
                dirty_policies.insert(p.id);
            }
            policies.insert(p.id, p);
        }
    }

    for change in &draft.changes {
        match change {
            Change::Server(next) => {
                server.allow_remote_resource_management = next.allow_remote_resource_management;
                server.enforcement = next.enforcement;
                server.strategy = next.strategy;
            }
            Change::AddScope(scope) => {
                if scopes.contains_key(&scope.id) || scopes.values().any(|s| s.name == scope.name) {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                scopes.insert(scope.id, scope.clone());
                deleted_scopes.remove(&scope.id);
                dirty_scopes.insert(scope.id);
            }
            Change::SetScope(scope) => {
                if !scopes.contains_key(&scope.id) {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                if scopes
                    .values()
                    .any(|s| s.id != scope.id && s.name == scope.name)
                {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                scopes.insert(scope.id, scope.clone());
                dirty_scopes.insert(scope.id);
            }
            Change::DeleteScope(id) => {
                if scopes.remove(id).is_some() {
                    dirty_scopes.remove(id);
                    deleted_scopes.insert(*id);
                    for r in resources.values_mut() {
                        let before = r.resource.scopes.len();
                        r.resource.scopes.retain(|sid| sid != id);
                        if r.resource.scopes.len() != before {
                            dirty_resources.insert(r.resource.id);
                        }
                    }
                    for p in policies.values_mut() {
                        let before = p.scopes.len();
                        p.scopes.retain(|sid| sid != id);
                        if p.scopes.len() != before {
                            dirty_policies.insert(p.id);
                        }
                    }
                }
            }
            Change::AddResource(resource) => {
                if resources.contains_key(&resource.id) {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                let key = owner_name_key(resource.owner, &resource.name);
                if resources
                    .values()
                    .any(|r| owner_name_key(r.resource.owner, &r.resource.name) == key)
                {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                if resource.scopes.iter().any(|sid| !scopes.contains_key(sid)) {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                let Some((owner_kind, owner_id, owner_tag)) =
                    resolve_owner_in_tx(tx, org_id, resource.owner).await?
                else {
                    return Ok(Some("it refers to something that does not exist".into()));
                };
                let mut saved = resource.clone();
                if saved.attributes.is_none() {
                    saved.attributes = Some(BTreeMap::new());
                }
                let mut unique_scopes = saved.scopes;
                unique_scopes.sort_unstable();
                unique_scopes.dedup();
                saved.scopes = unique_scopes;
                resources.insert(
                    saved.id,
                    StoredResource {
                        resource: saved,
                        owner_kind,
                        owner_id,
                        owner_tag,
                    },
                );
                deleted_resources.remove(&resource.id);
                dirty_resources.insert(resource.id);
            }
            Change::SetResource(resource) => {
                let Some(existing) = resources.get(&resource.id) else {
                    return Ok(Some("it refers to something that does not exist".into()));
                };
                let key = owner_name_key(resource.owner, &resource.name);
                if resources.values().any(|r| {
                    r.resource.id != resource.id
                        && owner_name_key(r.resource.owner, &r.resource.name) == key
                }) {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                if resource.scopes.iter().any(|sid| !scopes.contains_key(sid)) {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                let Some((owner_kind, owner_id, owner_tag)) =
                    resolve_owner_in_tx(tx, org_id, resource.owner).await?
                else {
                    return Ok(Some("it refers to something that does not exist".into()));
                };
                let mut saved = resource.clone();
                if saved.attributes.is_none() {
                    saved.attributes = existing.resource.attributes.clone();
                }
                let mut unique_scopes = saved.scopes;
                unique_scopes.sort_unstable();
                unique_scopes.dedup();
                saved.scopes = unique_scopes;
                resources.insert(
                    saved.id,
                    StoredResource {
                        resource: saved,
                        owner_kind,
                        owner_id,
                        owner_tag,
                    },
                );
                dirty_resources.insert(resource.id);
            }
            Change::DeleteResource(id) => {
                if resources.remove(id).is_some() {
                    dirty_resources.remove(id);
                    deleted_resources.insert(*id);
                    for p in policies.values_mut() {
                        let before = p.resources.len();
                        p.resources.retain(|rid| rid != id);
                        if p.resources.len() != before {
                            dirty_policies.insert(p.id);
                        }
                    }
                }
            }
            Change::AddPolicy(policy) => {
                if policies.contains_key(&policy.id)
                    || policies.values().any(|p| p.name == policy.name)
                {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                if policy
                    .resources
                    .iter()
                    .any(|rid| !resources.contains_key(rid))
                    || policy.scopes.iter().any(|sid| !scopes.contains_key(sid))
                    || policy
                        .policies
                        .iter()
                        .any(|pid| pid != &policy.id && !policies.contains_key(pid))
                {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                let mut refs = Vec::with_capacity(policy.references.len());
                for r in &policy.references {
                    let Some(resolved) = resolve_reference_in_tx(tx, org_id, r).await? else {
                        return Ok(Some("it refers to something that does not exist".into()));
                    };
                    refs.push(resolved);
                }
                let mut res_ids = policy.resources.clone();
                res_ids.sort_unstable();
                res_ids.dedup();
                let mut sc_ids = policy.scopes.clone();
                sc_ids.sort_unstable();
                sc_ids.dedup();
                let mut pol_ids = policy.policies.clone();
                pol_ids.sort_unstable();
                pol_ids.dedup();
                policies.insert(
                    policy.id,
                    StoredPolicy {
                        id: policy.id,
                        name: policy.name.clone(),
                        description: policy.description.clone(),
                        kind: policy.kind,
                        logic: policy.logic,
                        strategy: policy.strategy,
                        resource_type: policy.resource_type.clone(),
                        settings: policy.settings.clone(),
                        had_resources: !res_ids.is_empty(),
                        resources: res_ids,
                        scopes: sc_ids,
                        policies: pol_ids,
                        references: refs,
                    },
                );
                deleted_policies.remove(&policy.id);
                dirty_policies.insert(policy.id);
            }
            Change::SetPolicy(policy) => {
                if !policies.contains_key(&policy.id) {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                if policies
                    .values()
                    .any(|p| p.id != policy.id && p.name == policy.name)
                {
                    return Ok(Some("an id is another resource server's already".into()));
                }
                if policy
                    .resources
                    .iter()
                    .any(|rid| !resources.contains_key(rid))
                    || policy.scopes.iter().any(|sid| !scopes.contains_key(sid))
                    || policy
                        .policies
                        .iter()
                        .any(|pid| pid != &policy.id && !policies.contains_key(pid))
                {
                    return Ok(Some("it refers to something that does not exist".into()));
                }
                let mut refs = Vec::with_capacity(policy.references.len());
                for r in &policy.references {
                    let Some(resolved) = resolve_reference_in_tx(tx, org_id, r).await? else {
                        return Ok(Some("it refers to something that does not exist".into()));
                    };
                    refs.push(resolved);
                }
                let mut res_ids = policy.resources.clone();
                res_ids.sort_unstable();
                res_ids.dedup();
                let mut sc_ids = policy.scopes.clone();
                sc_ids.sort_unstable();
                sc_ids.dedup();
                let mut pol_ids = policy.policies.clone();
                pol_ids.sort_unstable();
                pol_ids.dedup();
                policies.insert(
                    policy.id,
                    StoredPolicy {
                        id: policy.id,
                        name: policy.name.clone(),
                        description: policy.description.clone(),
                        kind: policy.kind,
                        logic: policy.logic,
                        strategy: policy.strategy,
                        resource_type: policy.resource_type.clone(),
                        settings: policy.settings.clone(),
                        had_resources: !res_ids.is_empty(),
                        resources: res_ids,
                        scopes: sc_ids,
                        policies: pol_ids,
                        references: refs,
                    },
                );
                dirty_policies.insert(policy.id);
            }
            Change::DeletePolicy(id) => {
                if policies.remove(id).is_some() {
                    dirty_policies.remove(id);
                    deleted_policies.insert(*id);
                }
            }
        }
    }

    let final_rids: HashSet<Uuid> = resources.keys().copied().collect();
    let orphaned_after: Vec<Uuid> = policies
        .values()
        .filter(|p| is_orphaned_policy(p, &final_rids))
        .map(|p| p.id)
        .collect();
    for pid in orphaned_after {
        policies.remove(&pid);
        dirty_policies.remove(&pid);
        deleted_policies.insert(pid);
    }
    for p in policies.values() {
        if p.policies.iter().any(|pid| !policies.contains_key(pid)) {
            return Ok(Some("a policy it removes is applied by another".into()));
        }
    }

    // Reserved after the current one was read, so it is larger. If another is
    // written meanwhile, this transaction does not take effect.
    let revision = if dry_run {
        current_rev + 1
    } else {
        reserve_revisions(&tx.db, 1).await?
    };
    let writes = deleted_scopes.len()
        + dirty_scopes.len()
        + deleted_resources.len()
        + dirty_resources.len()
        + deleted_policies.len()
        + dirty_policies.len();
    // Too much to replace at once: a new generation, seen when the server
    // names it. That of a new server is not seen before either.
    let replaced = !created_server && writes > MAX_REPLACED;
    let instance_id = if replaced {
        Uuid::new_v4()
    } else {
        server_instance_id
    };
    if replaced {
        dirty_scopes = scopes.keys().copied().collect();
        dirty_resources = resources.keys().copied().collect();
        dirty_policies = policies.keys().copied().collect();
    } else {
        for (collection, deleted) in [
            (AUTHZ_SCOPES, deleted_scopes),
            (AUTHZ_RESOURCES, deleted_resources),
            (AUTHZ_POLICIES, deleted_policies),
        ] {
            let deleted = deleted.into_iter();
            let deleted: Vec<String> = deleted.map(|id| entity_doc_id(instance_id, id)).collect();
            for batch in deleted.chunks(IN_BATCH) {
                tx.delete(collection, doc! { "_id": { "$in": batch } })
                    .await?;
            }
        }
    }
    let built = (created_server || replaced)
        && tx.begin_build(Job::AuthzServer(client_id.to_string(), instance_id));
    for scope in dirty_scopes.iter().filter_map(|id| scopes.get(id)) {
        let document = scope_document(org_id, client_id, instance_id, scope);
        let id = entity_doc_id(instance_id, scope.id);
        tx.put(AUTHZ_SCOPES, id, document).await?;
    }
    for resource in dirty_resources.iter().filter_map(|id| resources.get(id)) {
        let document = resource_document(org_id, client_id, instance_id, resource)?;
        let id = entity_doc_id(instance_id, resource.resource.id);
        tx.put(AUTHZ_RESOURCES, id, document).await?;
    }
    for policy in dirty_policies.iter().filter_map(|id| policies.get(id)) {
        let document = policy_document(org_id, client_id, instance_id, policy)?;
        let id = entity_doc_id(instance_id, policy.id);
        tx.put(AUTHZ_POLICIES, id, document).await?;
    }
    if built {
        tx.publish();
        // Nobody else takes one of the ids until this generation is seen.
        lock_entity_id_buckets(tx, &new_ids).await?;
    }
    let server_doc = doc! {
        "_id": client_id,
        "org_id": uuid(org_id),
        "instance_id": uuid(instance_id),
        "remote_management": server.allow_remote_resource_management,
        "enforcement": server.enforcement.as_str(),
        "strategy": server.strategy.as_str(),
        "revision": revision,
    };
    tx.put(AUTHZ_SERVERS, client_id, server_doc).await?;
    if replaced {
        let old = Job::AuthzServer(client_id.to_string(), server_instance_id);
        jobs.push(old.leave(tx).await?);
    }
    Ok(None)
}

async fn import_directory_snapshot(
    tx: &mut Tx,
    org_id: Uuid,
    users: &[String],
) -> Result<Directory, TxError> {
    let org_b = uuid(org_id);
    let client_docs = tx.list(OAUTH_CLIENTS, doc! { "org_id": &org_b }).await?;
    let clients: Vec<NamedClient> = client_docs
        .iter()
        .map(|doc| {
            let client_id = doc.text("_id")?;
            let name = doc
                .opt_text("keycloak_client_id")?
                .unwrap_or_else(|| client_id.clone());
            Ok(NamedClient {
                id: client_uuid(&client_id),
                name,
                client_id,
            })
        })
        .collect::<Result<_, Error>>()?;

    let role_docs = tx.list(KEYCLOAK_ROLES, doc! { "org_id": &org_b }).await?;
    let mut roles = Vec::new();
    for doc in &role_docs {
        let id = doc.uuid("_id")?;
        let name = doc.text("name")?;
        let client = match doc.opt_text("client_id")? {
            None => None,
            Some(cid) => {
                let Some(found) = clients.iter().find(|c| c.client_id == cid) else {
                    continue;
                };
                Some(found.name.clone())
            }
        };
        roles.push(NamedRole {
            target: Target::Role(id),
            id,
            client,
            name,
        });
    }

    let group_docs = tx.list(GROUPS, doc! { "org_id": &org_b }).await?;
    let mut by_id: HashMap<Uuid, (String, Option<Uuid>)> = HashMap::with_capacity(group_docs.len());
    for doc in &group_docs {
        by_id.insert(
            doc.uuid("_id")?,
            (doc.text("name")?, doc.opt_uuid("parent_group_id")?),
        );
    }
    let mut groups = Vec::with_capacity(by_id.len());
    for (&id, (name, parent)) in &by_id {
        let mut segments = Vec::new();
        let mut cur = Some(id);
        let mut seen = HashSet::new();
        let mut valid = true;
        while let Some(gid) = cur {
            if !seen.insert(gid) {
                valid = false;
                break;
            }
            let Some((gname, gparent)) = by_id.get(&gid) else {
                valid = false;
                break;
            };
            segments.push(gname.as_str());
            cur = *gparent;
        }
        if valid && !segments.is_empty() {
            segments.reverse();
            groups.push(GroupNode {
                id,
                parent: *parent,
                name: name.clone(),
                path: format!("/{}", segments.join("/")),
            });
        }
    }

    let cs_docs = tx.list(CLIENT_SCOPES, doc! { "org_id": &org_b }).await?;
    let client_scopes: Vec<(Uuid, String)> = cs_docs
        .iter()
        .map(|d| Ok((d.uuid("_id")?, d.text("name")?)))
        .collect::<Result<_, Error>>()?;

    let org = org_id.to_string();
    let mut resolved_users: Vec<(Uuid, String)> = Vec::new();
    for user in users {
        // Either may be meant, by name or by id.
        let mut ids: Vec<Uuid> = Uuid::parse_str(user).into_iter().collect();
        if let Some(key) = user_name_key(user) {
            let owner = user_name_value(&[&org, &key]).owner_in(tx).await?;
            ids.extend(owner.and_then(|owner| Uuid::parse_str(&owner).ok()));
        }
        let account =
            keycloak::service_account_by_username_in_tx(tx, org_id, &user.to_lowercase()).await?;
        ids.extend(account);
        for id in ids {
            if resolved_users.iter().any(|(known, _)| *known == id) {
                continue;
            }
            let member = doc! { "_id": member_id(org_id, id) };
            if let Some(member) = tx.find(SCIM_USERS, member).await? {
                resolved_users.push((id, member.text("user_name")?));
                continue;
            }
            let account = doc! { "_id": uuid(id), "org_id": &org_b };
            if let Some(account) = tx.find(SERVICE_ACCOUNTS, account).await? {
                resolved_users.push((id, account.text("username")?));
            }
        }
    }

    Ok(Directory {
        roles,
        clients,
        groups,
        client_scopes,
        users: resolved_users,
    })
}

/// Remove the resource server document (if present) when an OAuth client is
/// deleted inside `tx`, returning a [`Pending`] cleanup job if one existed.
pub(crate) async fn delete_for_client(
    tx: &mut Tx,
    client_id: &str,
) -> Result<Option<Pending>, TxError> {
    let Some(server) = tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await? else {
        return Ok(None);
    };
    let instance_id = server.uuid("instance_id")?;
    tx.delete(AUTHZ_SERVERS, doc! { "_id": client_id }).await?;
    let job = Job::AuthzServer(client_id.to_string(), instance_id)
        .leave(tx)
        .await?;
    Ok(Some(job))
}

/// Delete all scopes, resources, and policies belonging to a disabled or
/// deleted resource server instance, for `work`.
pub(crate) async fn delete_server_data(
    db: &Db,
    client_id: &str,
    server_instance_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    let filter = doc! {
        "client_id": client_id,
        "server_instance_id": uuid(server_instance_id),
    };
    for collection in [AUTHZ_POLICIES, AUTHZ_RESOURCES, AUTHZ_SCOPES] {
        work.delete_all(db, collection, &filter).await?;
    }
    Ok(())
}

/// Resolve and verify `owner` in `org_id` inside `tx`.
async fn resolve_owner_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    owner: Owner,
) -> Result<Option<(String, Option<Uuid>, Option<String>)>, TxError> {
    match owner {
        Owner::Server => Ok(Some(("server".into(), None, None))),
        Owner::User(uid) => {
            if let Some(sa) = tx
                .find(
                    SERVICE_ACCOUNTS,
                    doc! { "_id": uuid(uid), "org_id": uuid(org_id) },
                )
                .await?
            {
                return Ok(Some((
                    "account".into(),
                    Some(uid),
                    Some(doc_instance_tag(&sa)?),
                )));
            }
            if let Some(member) = tx
                .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, uid) })
                .await?
            {
                if tx.find(USERS, doc! { "_id": uuid(uid) }).await?.is_some() {
                    return Ok(Some((
                        "user".into(),
                        Some(uid),
                        Some(doc_instance_tag(&member)?),
                    )));
                }
            }
            Ok(None)
        }
    }
}

/// Resolve and verify a policy [`Reference`] in `org_id` inside `tx`.
async fn resolve_reference_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    reference: &Reference,
) -> Result<Option<StoredRef>, TxError> {
    let (kind, id, tag) = match &reference.target {
        None => (None, None, None),
        Some(Target::MembershipRole(role)) => (
            Some("membership_role".to_string()),
            Some(role.as_str().to_string()),
            None,
        ),
        Some(Target::Role(rid)) => {
            let Some(doc) = tx
                .find(
                    KEYCLOAK_ROLES,
                    doc! { "_id": uuid(*rid), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(None);
            };
            (
                Some("role".to_string()),
                Some(rid.to_string()),
                Some(doc_instance_tag(&doc)?),
            )
        }
        Some(Target::Group(gid)) => {
            let Some(doc) = tx
                .find(GROUPS, doc! { "_id": uuid(*gid), "org_id": uuid(org_id) })
                .await?
            else {
                return Ok(None);
            };
            (
                Some("group".to_string()),
                Some(gid.to_string()),
                Some(doc_instance_tag(&doc)?),
            )
        }
        Some(Target::ClientScope(sid)) => {
            let Some(doc) = tx
                .find(
                    CLIENT_SCOPES,
                    doc! { "_id": uuid(*sid), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(None);
            };
            (
                Some("client_scope".to_string()),
                Some(sid.to_string()),
                Some(doc_instance_tag(&doc)?),
            )
        }
        Some(Target::Client(cid)) => {
            let Some(doc) = tx
                .find(OAUTH_CLIENTS, doc! { "_id": cid, "org_id": uuid(org_id) })
                .await?
            else {
                return Ok(None);
            };
            (
                Some("client".to_string()),
                Some(cid.clone()),
                Some(doc_instance_tag(&doc)?),
            )
        }
        Some(Target::User(uid)) => {
            if let Some(sa) = tx
                .find(
                    SERVICE_ACCOUNTS,
                    doc! { "_id": uuid(*uid), "org_id": uuid(org_id) },
                )
                .await?
            {
                (
                    Some("account".to_string()),
                    Some(uid.to_string()),
                    Some(doc_instance_tag(&sa)?),
                )
            } else if let Some(member) = tx
                .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, *uid) })
                .await?
            {
                if tx.find(USERS, doc! { "_id": uuid(*uid) }).await?.is_none() {
                    return Ok(None);
                }
                (
                    Some("user".to_string()),
                    Some(uid.to_string()),
                    Some(doc_instance_tag(&member)?),
                )
            } else {
                return Ok(None);
            }
        }
    };
    Ok(Some(StoredRef {
        id: reference.id.clone(),
        flag: reference.flag,
        target_kind: kind,
        target_id: id,
        target_tag: tag,
    }))
}

fn owner_name_key(owner: Owner, name: &str) -> (Uuid, String) {
    let owner_uuid = match owner {
        Owner::Server => Uuid::nil(),
        Owner::User(uid) => uid,
    };
    (owner_uuid, name.to_string())
}

/// Lock deterministic, ascending buckets in `LOCKS` (at most 32 writes) to
/// serialize concurrent cross-organization inserts of the same entity UUID.
async fn lock_entity_id_buckets(tx: &mut Tx, ids: &[Uuid]) -> Result<(), TxError> {
    let mut buckets: Vec<u8> = ids.iter().map(|id| id.as_bytes()[0] & 0x1f).collect();
    buckets.sort_unstable();
    buckets.dedup();
    for b in buckets {
        tx.lock(&format!("{ID_BUCKET}{b:02x}")).await?;
    }
    Ok(())
}

/// Returns `true` if any UUID in `ids` is currently owned by a *live* resource
/// server generation in a live organization other than `(client_id, ignored_instances)`.
/// Stale documents awaiting `Job::AuthzServer` or `Job::Organization` cleanup,
/// and resources whose owner is no longer live (awaiting lazy purge), are
/// ignored so deleted servers or members never cause spurious conflicts.
async fn any_id_taken_elsewhere(
    tx: &mut Tx,
    collection: &str,
    ids: &[Uuid],
    client_id: &str,
    ignored_instances: &[Uuid],
) -> Result<bool, TxError> {
    if ids.is_empty() {
        return Ok(false);
    }
    let mut live_servers: HashMap<(String, Uuid, Uuid), bool> = HashMap::new();
    for batch in ids.chunks(IN_BATCH) {
        let existing = tx
            .list(
                collection,
                doc! { "entity_id": { "$in": uuids(batch.iter().copied()) } },
            )
            .await?;
        for doc in existing {
            let other_client = doc.text("client_id")?;
            let other_instance = doc.uuid("server_instance_id")?;
            if other_client == client_id && ignored_instances.contains(&other_instance) {
                continue;
            }
            let other_org = doc.uuid("org_id")?;
            let key = (other_client.clone(), other_instance, other_org);
            let is_live = match live_servers.get(&key) {
                Some(&live) => live,
                None => {
                    let live = match tx
                        .find(AUTHZ_SERVERS, doc! { "_id": &other_client })
                        .await?
                    {
                        Some(server)
                            if server.uuid("instance_id")? == other_instance
                                && server.uuid("org_id")? == other_org =>
                        {
                            tx.find(ORGANIZATIONS, doc! { "_id": uuid(other_org) })
                                .await?
                                .is_some()
                        }
                        _ => false,
                    };
                    live_servers.insert(key, live);
                    live
                }
            };
            if !is_live {
                continue;
            }
            if collection == AUTHZ_RESOURCES {
                let stored = resource_from(&doc)?;
                if stored.owner_kind != "server" {
                    let targets =
                        LiveTargets::load(tx, other_org, std::slice::from_ref(&stored), &[])
                            .await?;
                    if !targets.resource_owner_live(&stored) {
                        continue;
                    }
                }
            }
            return Ok(true);
        }
    }
    Ok(false)
}

async fn id_taken_elsewhere(
    tx: &mut Tx,
    collection: &str,
    id: Uuid,
    client_id: &str,
    server_instance_id: Uuid,
) -> Result<bool, TxError> {
    any_id_taken_elsewhere(tx, collection, &[id], client_id, &[server_instance_id]).await
}

struct CowStage {
    org_id: Uuid,
    org_authz_rev: Uuid,
    old_instance_id: Uuid,
    server: ResourceServer,
    docs: Vec<(&'static str, String, Document)>,
    new_scope_ids: Vec<Uuid>,
    new_resource_ids: Vec<Uuid>,
    new_policy_ids: Vec<Uuid>,
    checked_resources: Vec<StoredResource>,
    checked_policies: Vec<StoredPolicy>,
}

enum ApplyStep {
    Done,
    Failed(Applied),
    StageCow(Box<CowStage>),
}

#[async_trait]
impl AuthorizationServicesStore for MongoAuthorizationServicesStore {
    #[tracing::instrument(skip(self, server), fields(%org_id, client_id = %server.client_id))]
    async fn enable(&self, org_id: Uuid, server: &ResourceServer) -> Result<bool, Error> {
        let client_id = server.client_id.as_str();
        // Fast pre-check so invalid or duplicate calls never advance the global revision counter.
        let (client, org) = try_join(
            self.db.authorizing_read_projected(
                OAUTH_CLIENTS,
                client_id,
                doc! { "_id": 1, "org_id": 1, "metadata": 1 },
            ),
            self.db
                .authorizing_read_projected(ORGANIZATIONS, uuid(org_id), doc! { "_id": 1 }),
        )
        .await?;
        let (Some(client), Some(_)) = (client, org) else {
            return Ok(false);
        };
        if client.uuid("org_id")? != org_id {
            return Ok(false);
        }
        let meta: ClientMetadata = client.json("metadata")?;
        if !meta.can_be_resource_server() {
            return Err(Error::bad_request(NEEDS_CONFIDENTIAL));
        }
        if self
            .db
            .authorizing_read_projected(AUTHZ_SERVERS, client_id, doc! { "_id": 1 })
            .await?
            .is_some()
        {
            return Ok(false);
        }

        let instance_id = Uuid::new_v4();
        let revision = next_revision(&self.db).await?;
        let mut attempts = Attempts::new(&self.db).await?;
        loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<(), ()>, TxError> = async {
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => return Ok(Err(())),
                    Err(e) => return Err(e),
                }
                let Some(client) = tx
                    .find(
                        OAUTH_CLIENTS,
                        doc! { "_id": client_id, "org_id": uuid(org_id) },
                    )
                    .await?
                else {
                    return Ok(Err(()));
                };
                if !tx.touch(OAUTH_CLIENTS, client_id).await? {
                    return Ok(Err(()));
                }
                let metadata: ClientMetadata = client.json("metadata")?;
                if !metadata.can_be_resource_server() {
                    return Err(Error::bad_request(NEEDS_CONFIDENTIAL).into());
                }
                if tx
                    .find(AUTHZ_SERVERS, doc! { "_id": client_id })
                    .await?
                    .is_some()
                {
                    return Ok(Err(()));
                }
                tx.insert_missing(
                    AUTHZ_SERVERS,
                    doc! {
                        "_id": client_id,
                        "org_id": uuid(org_id),
                        "instance_id": uuid(instance_id),
                        "remote_management": server.allow_remote_resource_management,
                        "enforcement": server.enforcement.as_str(),
                        "strategy": server.strategy.as_str(),
                        "revision": revision,
                    },
                )
                .await?;
                Ok(Ok(()))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                return Ok(done.is_ok());
            }
        }
    }

    #[tracing::instrument(skip(self, metadata), fields(%client_id))]
    async fn disable(
        &self,
        client_id: &str,
        metadata: Option<&ClientMetadata>,
    ) -> Result<bool, Error> {
        let encoded_meta = metadata.map(json).transpose()?;
        let redirect_origins = metadata.map(|m| redirect_origins_of(&m.redirect_uris));
        let drops_service_account = metadata.is_some_and(|m| {
            !m.grant_types()
                .iter()
                .any(|grant| grant == "client_credentials")
        });

        let mut attempts = Attempts::new(&self.db).await?;
        let job: Option<Pending> = loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<Option<Pending>, ()>, TxError> = async {
                let client = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?;
                let Some(client) = client else {
                    if metadata.is_some() {
                        return Err(no_client(client_id).into());
                    }
                    return Ok(Err(()));
                };
                let org_id = client.uuid("org_id")?;
                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => {
                        if metadata.is_some() {
                            return Err(no_client(client_id).into());
                        }
                        return Ok(Err(()));
                    }
                    Err(e) => return Err(e),
                }
                if !tx.touch(OAUTH_CLIENTS, client_id).await? {
                    if metadata.is_some() {
                        return Err(no_client(client_id).into());
                    }
                    return Ok(Err(()));
                }
                let job = delete_for_client(tx, client_id).await?;
                if job.is_none() && metadata.is_none() {
                    // No-op: abort so authz_rev and OAUTH_CLIENTS.rev are not bumped.
                    return Ok(Err(()));
                }
                if let (Some(encoded), Some(origins)) = (&encoded_meta, &redirect_origins) {
                    tx.update(
                        OAUTH_CLIENTS,
                        client_id,
                        doc! {
                            "$set": {
                                "metadata": encoded,
                                "redirect_origins": origins,
                                "updated_at": micros(now()),
                            }
                        },
                    )
                    .await?;
                    if drops_service_account {
                        keycloak::delete_client_service_account(tx, org_id, client_id).await?;
                    }
                }
                Ok(Ok(job))
            }
            .await;
            if let Some(done) = attempts.end_with(outcome).await? {
                break done.ok().flatten();
            }
        };

        let was_enabled = job.is_some();
        if let Some(job) = job {
            job.start(&self.db).await;
        }
        Ok(was_enabled)
    }

    #[tracing::instrument(skip(self), fields(%client_id))]
    async fn settings(&self, client_id: &str) -> Result<Option<Settings>, Error> {
        let Some(client) = self
            .db
            .authorizing_read_projected(OAUTH_CLIENTS, client_id, doc! { "org_id": 1 })
            .await?
        else {
            return Ok(None);
        };
        let org_id = client.uuid("org_id")?;
        let snapshot = of_one_moment!(&self.db, org_id, |tx| {
            load_settings_in_tx(tx, org_id, client_id).await
        })?;
        Ok(snapshot.flatten())
    }

    #[tracing::instrument(skip(self, queries), fields(%client_id, queries = queries.len()))]
    async fn read(
        &self,
        client_id: &str,
        queries: &[ResourceQuery],
    ) -> Result<Option<(Settings, Vec<Vec<Resource>>)>, Error> {
        let Some(client) = self
            .db
            .authorizing_read_projected(OAUTH_CLIENTS, client_id, doc! { "org_id": 1 })
            .await?
        else {
            return Ok(None);
        };
        let org_id = client.uuid("org_id")?;
        let snapshot = of_one_moment!(&self.db, org_id, |tx| {
            load_snapshot_in_tx(tx, org_id, client_id).await
        })?;
        let Some(snapshot) = snapshot.flatten() else {
            return Ok(None);
        };
        let found: Vec<Vec<Resource>> = queries
            .iter()
            .map(|q| filter_resources(&snapshot.resources, q))
            .collect();
        let settings = Settings {
            revision: snapshot.revision,
            server: snapshot.server,
            scopes: snapshot.scopes,
            policies: snapshot.policies,
        };
        Ok(Some((settings, found)))
    }

    #[tracing::instrument(skip(self, query), fields(%client_id))]
    async fn resources(
        &self,
        client_id: &str,
        query: &ResourceQuery,
    ) -> Result<(i64, Vec<Resource>), Error> {
        let Some(client) = self
            .db
            .authorizing_read_projected(OAUTH_CLIENTS, client_id, doc! { "org_id": 1 })
            .await?
        else {
            return Ok((0, Vec::new()));
        };
        let org_id = client.uuid("org_id")?;
        let snapshot = of_one_moment!(&self.db, org_id, |tx| {
            load_snapshot_in_tx(tx, org_id, client_id).await
        })?;
        let Some(snapshot) = snapshot.flatten() else {
            return Ok((0, Vec::new()));
        };
        let found = filter_resources(&snapshot.resources, query);
        Ok((snapshot.revision, found))
    }

    #[tracing::instrument(skip(self, changes), fields(%client_id, revision, changes = changes.len()))]
    async fn apply(
        &self,
        client_id: &str,
        revision: i64,
        changes: &[Change],
    ) -> Result<Applied, Error> {
        // Fast pre-check so missing or stale calls do not advance the global revision counter.
        let Some(server_pre) = self
            .db
            .authorizing_read_projected(AUTHZ_SERVERS, client_id, doc! { "revision": 1 })
            .await?
        else {
            return Ok(Applied::Missing);
        };
        if server_pre.get_i64("revision").ok() != Some(revision) {
            return Ok(Applied::Stale);
        }

        let next_rev = next_revision(&self.db).await?;
        let cow_instance_id = Uuid::new_v4();
        let mut attempts = Attempts::new(&self.db).await?;
        let step = loop {
            let tx: &mut Tx = attempts.begin().await?;
            let outcome: Result<Result<ApplyStep, ApplyStep>, TxError> = async {
                let Some(client_doc) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?
                else {
                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                };
                let org_id = client_doc.uuid("org_id")?;
                let Some(org_authz_rev) = super::revision_in(tx, org_id).await? else {
                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                };
                let Some(server_doc) = tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await?
                else {
                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                };
                let (mut server, current_rev, server_org, server_instance_id) =
                    server_from(client_id, &server_doc)?;
                if server_org != org_id {
                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                }
                if current_rev != revision {
                    return Ok(Err(ApplyStep::Failed(Applied::Stale)));
                }

                let filter = doc! {
                    "client_id": client_id,
                    "server_instance_id": uuid(server_instance_id),
                };
                let scope_docs = tx.list(AUTHZ_SCOPES, filter.clone()).await?;
                let resource_docs = tx.list(AUTHZ_RESOURCES, filter.clone()).await?;
                let policy_docs = tx.list(AUTHZ_POLICIES, filter).await?;

                let mut scopes: HashMap<Uuid, Scope> = HashMap::with_capacity(scope_docs.len());
                for doc in &scope_docs {
                    let s = scope_from(doc)?.scope;
                    scopes.insert(s.id, s);
                }
                let mut raw_resources: Vec<StoredResource> = resource_docs
                    .iter()
                    .map(resource_from)
                    .collect::<Result<_, _>>()?;
                let raw_policies: Vec<StoredPolicy> = policy_docs
                    .iter()
                    .map(policy_from)
                    .collect::<Result<_, _>>()?;

                let targets = LiveTargets::load(tx, org_id, &raw_resources, &raw_policies).await?;

                // Track explicit vs lazy-purge delta so opportunistic purge
                // never pushes a small apply over Firestore's 500-write cap.
                let mut dirty_scopes: HashSet<Uuid> = HashSet::new();
                let mut deleted_scopes: HashSet<Uuid> = HashSet::new();
                let mut dirty_resources: HashSet<Uuid> = HashSet::new();
                let mut deleted_resources: HashSet<Uuid> = HashSet::new();
                let mut lazy_deleted_resources: HashSet<Uuid> = HashSet::new();
                let mut dirty_policies: HashSet<Uuid> = HashSet::new();
                let mut lazy_dirty_policies: HashSet<Uuid> = HashSet::new();
                let mut deleted_policies: HashSet<Uuid> = HashSet::new();
                let mut lazy_deleted_policies: HashSet<Uuid> = HashSet::new();
                let mut new_scope_ids: Vec<Uuid> = Vec::new();
                let mut new_resource_ids: Vec<Uuid> = Vec::new();
                let mut new_policy_ids: Vec<Uuid> = Vec::new();

                let mut resources: HashMap<Uuid, StoredResource> =
                    HashMap::with_capacity(raw_resources.len());
                for r in raw_resources.drain(..) {
                    if targets.resource_owner_live(&r) {
                        resources.insert(r.resource.id, r);
                    } else {
                        lazy_deleted_resources.insert(r.resource.id);
                    }
                }

                let live_rids: HashSet<Uuid> = resources.keys().copied().collect();
                let mut policies: HashMap<Uuid, StoredPolicy> =
                    HashMap::with_capacity(raw_policies.len());
                for mut p in raw_policies {
                    if is_orphaned_policy(&p, &live_rids) {
                        lazy_deleted_policies.insert(p.id);
                    } else {
                        let before = p.resources.len();
                        p.resources.retain(|rid| live_rids.contains(rid));
                        if p.resources.len() != before {
                            lazy_dirty_policies.insert(p.id);
                        }
                        policies.insert(p.id, p);
                    }
                }

                for change in changes {
                    match change {
                        Change::Server(next) => {
                            server.allow_remote_resource_management =
                                next.allow_remote_resource_management;
                            server.enforcement = next.enforcement;
                            server.strategy = next.strategy;
                        }
                        Change::AddScope(scope) => {
                            if scopes.contains_key(&scope.id)
                                || (!deleted_scopes.contains(&scope.id)
                                    && id_taken_elsewhere(
                                        tx,
                                        AUTHZ_SCOPES,
                                        scope.id,
                                        client_id,
                                        server_instance_id,
                                    )
                                    .await?)
                                || scopes.values().any(|s| s.name == scope.name)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            scopes.insert(scope.id, scope.clone());
                            deleted_scopes.remove(&scope.id);
                            dirty_scopes.insert(scope.id);
                            new_scope_ids.push(scope.id);
                        }
                        Change::SetScope(scope) => {
                            if !scopes.contains_key(&scope.id) {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            if scopes
                                .values()
                                .any(|s| s.id != scope.id && s.name == scope.name)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            scopes.insert(scope.id, scope.clone());
                            dirty_scopes.insert(scope.id);
                        }
                        Change::DeleteScope(id) => {
                            if scopes.remove(id).is_some() {
                                dirty_scopes.remove(id);
                                deleted_scopes.insert(*id);
                                for r in resources.values_mut() {
                                    let before = r.resource.scopes.len();
                                    r.resource.scopes.retain(|sid| sid != id);
                                    if r.resource.scopes.len() != before {
                                        dirty_resources.insert(r.resource.id);
                                    }
                                }
                                for p in policies.values_mut() {
                                    let before = p.scopes.len();
                                    p.scopes.retain(|sid| sid != id);
                                    if p.scopes.len() != before {
                                        dirty_policies.insert(p.id);
                                    }
                                }
                            }
                        }
                        Change::AddResource(resource) => {
                            if resources.contains_key(&resource.id)
                                || (!deleted_resources.contains(&resource.id)
                                    && !lazy_deleted_resources.contains(&resource.id)
                                    && id_taken_elsewhere(
                                        tx,
                                        AUTHZ_RESOURCES,
                                        resource.id,
                                        client_id,
                                        server_instance_id,
                                    )
                                    .await?)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            let key = owner_name_key(resource.owner, &resource.name);
                            if resources
                                .values()
                                .any(|r| owner_name_key(r.resource.owner, &r.resource.name) == key)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            if resource.scopes.iter().any(|sid| !scopes.contains_key(sid)) {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            let Some((owner_kind, owner_id, owner_tag)) =
                                resolve_owner_in_tx(tx, org_id, resource.owner).await?
                            else {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            };
                            let mut saved = resource.clone();
                            if saved.attributes.is_none() {
                                saved.attributes = Some(BTreeMap::new());
                            }
                            let mut unique_scopes = saved.scopes;
                            unique_scopes.sort_unstable();
                            unique_scopes.dedup();
                            saved.scopes = unique_scopes;
                            resources.insert(
                                saved.id,
                                StoredResource {
                                    resource: saved,
                                    owner_kind,
                                    owner_id,
                                    owner_tag,
                                },
                            );
                            deleted_resources.remove(&resource.id);
                            lazy_deleted_resources.remove(&resource.id);
                            dirty_resources.insert(resource.id);
                            new_resource_ids.push(resource.id);
                        }
                        Change::SetResource(resource) => {
                            let Some(existing) = resources.get(&resource.id) else {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            };
                            let key = owner_name_key(resource.owner, &resource.name);
                            if resources.values().any(|r| {
                                r.resource.id != resource.id
                                    && owner_name_key(r.resource.owner, &r.resource.name) == key
                            }) {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            if resource.scopes.iter().any(|sid| !scopes.contains_key(sid)) {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            let Some((owner_kind, owner_id, owner_tag)) =
                                resolve_owner_in_tx(tx, org_id, resource.owner).await?
                            else {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            };
                            let mut saved = resource.clone();
                            if saved.attributes.is_none() {
                                saved.attributes = existing.resource.attributes.clone();
                            }
                            let mut unique_scopes = saved.scopes;
                            unique_scopes.sort_unstable();
                            unique_scopes.dedup();
                            saved.scopes = unique_scopes;
                            resources.insert(
                                saved.id,
                                StoredResource {
                                    resource: saved,
                                    owner_kind,
                                    owner_id,
                                    owner_tag,
                                },
                            );
                            dirty_resources.insert(resource.id);
                        }
                        Change::DeleteResource(id) => {
                            if resources.remove(id).is_some() {
                                dirty_resources.remove(id);
                                deleted_resources.insert(*id);
                                for p in policies.values_mut() {
                                    let before = p.resources.len();
                                    p.resources.retain(|rid| rid != id);
                                    if p.resources.len() != before {
                                        dirty_policies.insert(p.id);
                                    }
                                }
                            }
                        }
                        Change::AddPolicy(policy) => {
                            if policies.contains_key(&policy.id)
                                || (!deleted_policies.contains(&policy.id)
                                    && !lazy_deleted_policies.contains(&policy.id)
                                    && id_taken_elsewhere(
                                        tx,
                                        AUTHZ_POLICIES,
                                        policy.id,
                                        client_id,
                                        server_instance_id,
                                    )
                                    .await?)
                                || policies.values().any(|p| p.name == policy.name)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            if policy
                                .resources
                                .iter()
                                .any(|rid| !resources.contains_key(rid))
                                || policy.scopes.iter().any(|sid| !scopes.contains_key(sid))
                                || policy
                                    .policies
                                    .iter()
                                    .any(|pid| pid != &policy.id && !policies.contains_key(pid))
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            let mut refs = Vec::with_capacity(policy.references.len());
                            for r in &policy.references {
                                let Some(resolved) = resolve_reference_in_tx(tx, org_id, r).await?
                                else {
                                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                                };
                                refs.push(resolved);
                            }
                            let mut res_ids = policy.resources.clone();
                            res_ids.sort_unstable();
                            res_ids.dedup();
                            let mut sc_ids = policy.scopes.clone();
                            sc_ids.sort_unstable();
                            sc_ids.dedup();
                            let mut pol_ids = policy.policies.clone();
                            pol_ids.sort_unstable();
                            pol_ids.dedup();
                            policies.insert(
                                policy.id,
                                StoredPolicy {
                                    id: policy.id,
                                    name: policy.name.clone(),
                                    description: policy.description.clone(),
                                    kind: policy.kind,
                                    logic: policy.logic,
                                    strategy: policy.strategy,
                                    resource_type: policy.resource_type.clone(),
                                    settings: policy.settings.clone(),
                                    had_resources: !res_ids.is_empty(),
                                    resources: res_ids,
                                    scopes: sc_ids,
                                    policies: pol_ids,
                                    references: refs,
                                },
                            );
                            deleted_policies.remove(&policy.id);
                            lazy_deleted_policies.remove(&policy.id);
                            dirty_policies.insert(policy.id);
                            new_policy_ids.push(policy.id);
                        }
                        Change::SetPolicy(policy) => {
                            if !policies.contains_key(&policy.id) {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            if policies
                                .values()
                                .any(|p| p.id != policy.id && p.name == policy.name)
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                            }
                            if policy
                                .resources
                                .iter()
                                .any(|rid| !resources.contains_key(rid))
                                || policy.scopes.iter().any(|sid| !scopes.contains_key(sid))
                                || policy
                                    .policies
                                    .iter()
                                    .any(|pid| pid != &policy.id && !policies.contains_key(pid))
                            {
                                return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                            }
                            let mut refs = Vec::with_capacity(policy.references.len());
                            for r in &policy.references {
                                let Some(resolved) = resolve_reference_in_tx(tx, org_id, r).await?
                                else {
                                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                                };
                                refs.push(resolved);
                            }
                            let mut res_ids = policy.resources.clone();
                            res_ids.sort_unstable();
                            res_ids.dedup();
                            let mut sc_ids = policy.scopes.clone();
                            sc_ids.sort_unstable();
                            sc_ids.dedup();
                            let mut pol_ids = policy.policies.clone();
                            pol_ids.sort_unstable();
                            pol_ids.dedup();
                            policies.insert(
                                policy.id,
                                StoredPolicy {
                                    id: policy.id,
                                    name: policy.name.clone(),
                                    description: policy.description.clone(),
                                    kind: policy.kind,
                                    logic: policy.logic,
                                    strategy: policy.strategy,
                                    resource_type: policy.resource_type.clone(),
                                    settings: policy.settings.clone(),
                                    had_resources: !res_ids.is_empty(),
                                    resources: res_ids,
                                    scopes: sc_ids,
                                    policies: pol_ids,
                                    references: refs,
                                },
                            );
                            dirty_policies.insert(policy.id);
                        }
                        Change::DeletePolicy(id) => {
                            if policies.remove(id).is_some() {
                                dirty_policies.remove(id);
                                lazy_dirty_policies.remove(id);
                                deleted_policies.insert(*id);
                            }
                        }
                    }
                }

                let final_rids: HashSet<Uuid> = resources.keys().copied().collect();
                let orphaned_after: Vec<Uuid> = policies
                    .values()
                    .filter(|p| is_orphaned_policy(p, &final_rids))
                    .map(|p| p.id)
                    .collect();
                for pid in orphaned_after {
                    policies.remove(&pid);
                    dirty_policies.remove(&pid);
                    lazy_dirty_policies.remove(&pid);
                    deleted_policies.insert(pid);
                }

                for p in policies.values() {
                    if p.policies.iter().any(|pid| !policies.contains_key(pid)) {
                        return Ok(Err(ApplyStep::Failed(Applied::InUse)));
                    }
                }

                new_scope_ids.retain(|id| scopes.contains_key(id));
                new_scope_ids.sort_unstable();
                new_scope_ids.dedup();
                new_resource_ids.retain(|id| resources.contains_key(id));
                new_resource_ids.sort_unstable();
                new_resource_ids.dedup();
                new_policy_ids.retain(|id| policies.contains_key(id));
                new_policy_ids.sort_unstable();
                new_policy_ids.dedup();

                let explicit_writes = deleted_scopes.len()
                    + dirty_scopes.len()
                    + deleted_resources.len()
                    + dirty_resources.len()
                    + deleted_policies.len()
                    + dirty_policies.len();

                if explicit_writes > MAX_TX_WRITES {
                    let mut docs =
                        Vec::with_capacity(scopes.len() + resources.len() + policies.len());
                    for scope in scopes.values() {
                        docs.push((
                            AUTHZ_SCOPES,
                            entity_doc_id(cow_instance_id, scope.id),
                            scope_document(org_id, client_id, cow_instance_id, scope),
                        ));
                    }
                    for r in resources.values() {
                        docs.push((
                            AUTHZ_RESOURCES,
                            entity_doc_id(cow_instance_id, r.resource.id),
                            resource_document(org_id, client_id, cow_instance_id, r)?,
                        ));
                    }
                    for p in policies.values() {
                        docs.push((
                            AUTHZ_POLICIES,
                            entity_doc_id(cow_instance_id, p.id),
                            policy_document(org_id, client_id, cow_instance_id, p)?,
                        ));
                    }
                    let mut checked_res_ids: HashSet<Uuid> = dirty_resources
                        .iter()
                        .copied()
                        .filter(|id| resources.contains_key(id))
                        .collect();
                    let mut checked_policies: Vec<StoredPolicy> = Vec::new();
                    for pid in &dirty_policies {
                        if let Some(p) = policies.get(pid) {
                            for &rid in &p.resources {
                                if resources.contains_key(&rid) {
                                    checked_res_ids.insert(rid);
                                }
                            }
                            checked_policies.push(p.clone());
                        }
                    }
                    let checked_resources: Vec<StoredResource> = checked_res_ids
                        .into_iter()
                        .filter_map(|rid| resources.get(&rid).cloned())
                        .collect();
                    return Ok(Err(ApplyStep::StageCow(Box::new(CowStage {
                        org_id,
                        org_authz_rev,
                        old_instance_id: server_instance_id,
                        server,
                        docs,
                        new_scope_ids,
                        new_resource_ids,
                        new_policy_ids,
                        checked_resources,
                        checked_policies,
                    }))));
                }

                match authorization_changed(tx, org_id).await {
                    Ok(()) => {}
                    Err(TxError::Answer(e)) if e.is_not_found() => {
                        return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                    }
                    Err(e) => return Err(e),
                }
                if !tx.touch(OAUTH_CLIENTS, client_id).await? {
                    return Ok(Err(ApplyStep::Failed(Applied::Missing)));
                }
                let mut all_new_ids = Vec::with_capacity(
                    new_scope_ids.len() + new_resource_ids.len() + new_policy_ids.len(),
                );
                all_new_ids.extend_from_slice(&new_scope_ids);
                all_new_ids.extend_from_slice(&new_resource_ids);
                all_new_ids.extend_from_slice(&new_policy_ids);
                if !all_new_ids.is_empty() {
                    lock_entity_id_buckets(tx, &all_new_ids).await?;
                    if any_id_taken_elsewhere(
                        tx,
                        AUTHZ_SCOPES,
                        &new_scope_ids,
                        client_id,
                        &[server_instance_id],
                    )
                    .await?
                        || any_id_taken_elsewhere(
                            tx,
                            AUTHZ_RESOURCES,
                            &new_resource_ids,
                            client_id,
                            &[server_instance_id],
                        )
                        .await?
                        || any_id_taken_elsewhere(
                            tx,
                            AUTHZ_POLICIES,
                            &new_policy_ids,
                            client_id,
                            &[server_instance_id],
                        )
                        .await?
                    {
                        return Ok(Err(ApplyStep::Failed(Applied::Conflict)));
                    }
                }

                let mut budget = MAX_TX_WRITES - explicit_writes;
                for rid in lazy_deleted_resources {
                    if budget == 0 {
                        break;
                    }
                    if deleted_resources.insert(rid) {
                        budget -= 1;
                    }
                }
                for pid in lazy_deleted_policies {
                    if budget == 0 {
                        break;
                    }
                    if deleted_policies.insert(pid) {
                        budget -= 1;
                    }
                }
                for pid in lazy_dirty_policies {
                    if budget == 0 {
                        break;
                    }
                    if policies.contains_key(&pid) && dirty_policies.insert(pid) {
                        budget -= 1;
                    }
                }

                let del_scope_vec: Vec<String> = deleted_scopes
                    .into_iter()
                    .map(|id| entity_doc_id(server_instance_id, id))
                    .collect();
                for batch in del_scope_vec.chunks(IN_BATCH) {
                    tx.delete(AUTHZ_SCOPES, doc! { "_id": { "$in": batch } })
                        .await?;
                }
                for id in dirty_scopes {
                    if let Some(scope) = scopes.get(&id) {
                        let doc_id = entity_doc_id(server_instance_id, id);
                        let doc = scope_document(org_id, client_id, server_instance_id, scope);
                        tx.put(AUTHZ_SCOPES, doc_id, doc).await?;
                    }
                }

                let del_res_vec: Vec<String> = deleted_resources
                    .into_iter()
                    .map(|id| entity_doc_id(server_instance_id, id))
                    .collect();
                for batch in del_res_vec.chunks(IN_BATCH) {
                    tx.delete(AUTHZ_RESOURCES, doc! { "_id": { "$in": batch } })
                        .await?;
                }
                for id in dirty_resources {
                    if let Some(r) = resources.get(&id) {
                        let doc_id = entity_doc_id(server_instance_id, id);
                        let doc = resource_document(org_id, client_id, server_instance_id, r)?;
                        tx.put(AUTHZ_RESOURCES, doc_id, doc).await?;
                    }
                }

                let del_pol_vec: Vec<String> = deleted_policies
                    .into_iter()
                    .map(|id| entity_doc_id(server_instance_id, id))
                    .collect();
                for batch in del_pol_vec.chunks(IN_BATCH) {
                    tx.delete(AUTHZ_POLICIES, doc! { "_id": { "$in": batch } })
                        .await?;
                }
                for id in dirty_policies {
                    if let Some(p) = policies.get(&id) {
                        let doc_id = entity_doc_id(server_instance_id, id);
                        let doc = policy_document(org_id, client_id, server_instance_id, p)?;
                        tx.put(AUTHZ_POLICIES, doc_id, doc).await?;
                    }
                }

                tx.update(
                    AUTHZ_SERVERS,
                    client_id,
                    doc! {
                        "$set": {
                            "remote_management": server.allow_remote_resource_management,
                            "enforcement": server.enforcement.as_str(),
                            "strategy": server.strategy.as_str(),
                            "revision": next_rev,
                        }
                    },
                )
                .await?;
                Ok(Ok(ApplyStep::Done))
            }
            .await;

            if let Some(done) = attempts.end_with(outcome).await? {
                break match done {
                    Ok(step) | Err(step) => step,
                };
            }
        };

        let stage = match step {
            ApplyStep::Done => return Ok(Applied::Done),
            ApplyStep::Failed(applied) => return Ok(applied),
            ApplyStep::StageCow(stage) => stage,
        };

        // Persist a durable cleanup job BEFORE staging any copy-on-write
        // documents so a crash or transient error never leaks orphaned docs.
        let cow_job = transaction!(&self.db, |tx| {
            Job::AuthzServer(client_id.to_string(), cow_instance_id)
                .leave(tx)
                .await
        })?;

        let run_cow: Result<Result<Pending, Applied>, Error> = async {
            for chunk in stage.docs.chunks(MAX_TX_WRITES) {
                let staged = transaction!(&self.db, |tx| {
                    if !cow_job.put_off(tx).await? {
                        return Ok(false);
                    }
                    for (collection, doc_id, doc) in chunk {
                        tx.put(collection, doc_id.as_str(), doc.clone()).await?;
                    }
                    Ok(true)
                })?;
                if !staged {
                    return Ok(Err(Applied::Stale));
                }
            }

            let ignored = [stage.old_instance_id, cow_instance_id];
            let mut all_new_ids = Vec::with_capacity(
                stage.new_scope_ids.len()
                    + stage.new_resource_ids.len()
                    + stage.new_policy_ids.len(),
            );
            all_new_ids.extend_from_slice(&stage.new_scope_ids);
            all_new_ids.extend_from_slice(&stage.new_resource_ids);
            all_new_ids.extend_from_slice(&stage.new_policy_ids);

            let mut cas_attempts = Attempts::new(&self.db).await?;
            loop {
                let tx: &mut Tx = cas_attempts.begin().await?;
                let outcome: Result<Result<Pending, Applied>, TxError> = async {
                    let Some(client_doc) = tx
                        .find(
                            OAUTH_CLIENTS,
                            doc! { "_id": client_id, "org_id": uuid(stage.org_id) },
                        )
                        .await?
                    else {
                        return Ok(Err(Applied::Missing));
                    };
                    let meta: ClientMetadata = client_doc.json("metadata")?;
                    if !meta.can_be_resource_server() {
                        return Ok(Err(Applied::Missing));
                    }
                    let Some(current_authz_rev) = super::revision_in(tx, stage.org_id).await?
                    else {
                        return Ok(Err(Applied::Missing));
                    };
                    match authorization_changed(tx, stage.org_id).await {
                        Ok(()) => {}
                        Err(TxError::Answer(e)) if e.is_not_found() => {
                            return Ok(Err(Applied::Missing));
                        }
                        Err(e) => return Err(e),
                    }
                    if !tx.touch(OAUTH_CLIENTS, client_id).await? {
                        return Ok(Err(Applied::Missing));
                    }
                    let Some(server_doc) =
                        tx.find(AUTHZ_SERVERS, doc! { "_id": client_id }).await?
                    else {
                        return Ok(Err(Applied::Missing));
                    };
                    let (_, current_rev, server_org, current_instance) =
                        server_from(client_id, &server_doc)?;
                    if server_org != stage.org_id {
                        return Ok(Err(Applied::Missing));
                    }
                    if current_rev != revision || current_instance != stage.old_instance_id {
                        return Ok(Err(Applied::Stale));
                    }
                    // Ensure no background pass has started sweeping the staged generation.
                    if !cow_job.cancel_if_untouched(tx).await? {
                        return Ok(Err(Applied::Stale));
                    }
                    // Fast path O(1) when org authz_rev did not change during staging;
                    // otherwise revalidate touched resource owners and policy references.
                    if current_authz_rev != stage.org_authz_rev
                        && (!stage.checked_resources.is_empty()
                            || !stage.checked_policies.is_empty())
                    {
                        let targets = LiveTargets::load(
                            tx,
                            stage.org_id,
                            &stage.checked_resources,
                            &stage.checked_policies,
                        )
                        .await?;
                        if stage
                            .checked_resources
                            .iter()
                            .any(|r| !targets.resource_owner_live(r))
                        {
                            return Ok(Err(Applied::Missing));
                        }
                        if stage.checked_policies.iter().any(|p| {
                            p.references.iter().any(|rf| {
                                rf.target_kind.is_some() && targets.resolve_ref(rf).target.is_none()
                            })
                        }) {
                            return Ok(Err(Applied::Missing));
                        }
                    }
                    if !all_new_ids.is_empty() {
                        lock_entity_id_buckets(tx, &all_new_ids).await?;
                        if any_id_taken_elsewhere(
                            tx,
                            AUTHZ_SCOPES,
                            &stage.new_scope_ids,
                            client_id,
                            &ignored,
                        )
                        .await?
                            || any_id_taken_elsewhere(
                                tx,
                                AUTHZ_RESOURCES,
                                &stage.new_resource_ids,
                                client_id,
                                &ignored,
                            )
                            .await?
                            || any_id_taken_elsewhere(
                                tx,
                                AUTHZ_POLICIES,
                                &stage.new_policy_ids,
                                client_id,
                                &ignored,
                            )
                            .await?
                        {
                            return Ok(Err(Applied::Conflict));
                        }
                    }
                    tx.update(
                        AUTHZ_SERVERS,
                        client_id,
                        doc! {
                            "$set": {
                                "instance_id": uuid(cow_instance_id),
                                "remote_management": stage.server.allow_remote_resource_management,
                                "enforcement": stage.server.enforcement.as_str(),
                                "strategy": stage.server.strategy.as_str(),
                                "revision": next_rev,
                            }
                        },
                    )
                    .await?;
                    let old_job = Job::AuthzServer(client_id.to_string(), stage.old_instance_id)
                        .leave(tx)
                        .await?;
                    Ok(Ok(old_job))
                }
                .await;

                if let Some(done) = cas_attempts.end_with(outcome).await? {
                    return Ok(done);
                }
            }
        }
        .await;

        match run_cow {
            Ok(Ok(old_job)) => {
                old_job.start(&self.db).await;
                Ok(Applied::Done)
            }
            Ok(Err(applied)) => {
                cow_job.start(&self.db).await;
                Ok(applied)
            }
            Err(err) => {
                cow_job.start(&self.db).await;
                Err(err)
            }
        }
    }
}
