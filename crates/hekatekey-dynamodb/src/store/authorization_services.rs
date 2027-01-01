//! Keycloak Authorization Services in the OAuth client's partition.
//!
//! Settings, scopes and policies share one optimistically revised item.
//! Resources have their own items. Entity ids have global pointers so two
//! resource servers cannot accidentally share a scope, resource or policy.

use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Enforcement, Logic, Owner, Policy, PolicyKind,
    Reference, Resource, ResourceQuery, ResourceServer, Scope, Settings, Strategy, Target,
    NEEDS_CONFIDENTIAL,
};
use hekatekey_identity::oauth_client::{
    ClientMetadata, OAuthClientStore, GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::role::normalize_role;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::keycloak::{delete_client_service_account, DynamoKeycloakStore};
use super::oauth_client::{client_key, DynamoOAuthClientStore};
use super::{from_json, in_live_org, lost_race, org_key, to_json, MAX_RACES};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::TxError;

store! {
    /// Keycloak Authorization Services.
    DynamoAuthorizationServicesStore
}

pub(super) fn settings_key(client_id: &str) -> Key {
    Key::new(client_key(client_id).pk, "KC#AUTHZ#SETTINGS")
}
fn resource_prefix() -> &'static str {
    "KC#AUTHZ#RESOURCE#"
}
fn resource_key(client_id: &str, resource_id: Uuid) -> Key {
    Key::new(
        client_key(client_id).pk,
        format!("{}{resource_id}", resource_prefix()),
    )
}
fn entity_pointer_key(entity_id: Uuid) -> Key {
    Key::meta(format!("KCAUTHZ#{entity_id}"))
}
fn revision_counter_key() -> Key {
    Key::new("DEPLOYMENT", "KC#AUTHZ#REVISIONS")
}

#[derive(Clone, Debug)]
struct StoredReference {
    reference: Reference,
    tag: Option<String>,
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
    references: Vec<StoredReference>,
}

#[derive(Clone, Debug)]
struct StoredSettings {
    revision: i64,
    server: ResourceServer,
    scopes: Vec<Scope>,
    policies: Vec<StoredPolicy>,
}

#[derive(Clone, Debug)]
struct StoredResource {
    resource: Resource,
    owner_tag: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireScope {
    id: Uuid,
    name: String,
    display_name: Option<String>,
    icon_uri: Option<String>,
}

impl From<&Scope> for WireScope {
    fn from(scope: &Scope) -> Self {
        Self {
            id: scope.id,
            name: scope.name.clone(),
            display_name: scope.display_name.clone(),
            icon_uri: scope.icon_uri.clone(),
        }
    }
}
impl From<WireScope> for Scope {
    fn from(scope: WireScope) -> Self {
        Self {
            id: scope.id,
            name: scope.name,
            display_name: scope.display_name,
            icon_uri: scope.icon_uri,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireReference {
    kind: Option<String>,
    target_id: Option<String>,
    id: String,
    flag: bool,
    tag: Option<String>,
}

impl From<&StoredReference> for WireReference {
    fn from(reference: &StoredReference) -> Self {
        let (kind, target_id) = match &reference.reference.target {
            None => (None, None),
            Some(Target::MembershipRole(role)) => {
                (Some("membership_role".into()), Some(role.as_str().into()))
            }
            Some(Target::Role(id)) => (Some("role".into()), Some(id.to_string())),
            Some(Target::Client(id)) => (Some("client".into()), Some(id.clone())),
            Some(Target::User(id)) => (Some("user".into()), Some(id.to_string())),
            Some(Target::Group(id)) => (Some("group".into()), Some(id.to_string())),
            Some(Target::ClientScope(id)) => (Some("client_scope".into()), Some(id.to_string())),
        };
        Self {
            kind,
            target_id,
            id: reference.reference.id.clone(),
            flag: reference.reference.flag,
            tag: reference.tag.clone(),
        }
    }
}

impl TryFrom<WireReference> for StoredReference {
    type Error = Error;
    fn try_from(reference: WireReference) -> Result<Self, Error> {
        let target = match (reference.kind.as_deref(), reference.target_id) {
            (None, None) => None,
            (Some("membership_role"), Some(id)) => {
                Some(Target::MembershipRole(normalize_role(&id)))
            }
            (Some("role"), Some(id)) => Some(Target::Role(parse_uuid(&id)?)),
            (Some("client"), Some(id)) => Some(Target::Client(id)),
            (Some("user"), Some(id)) => Some(Target::User(parse_uuid(&id)?)),
            (Some("group"), Some(id)) => Some(Target::Group(parse_uuid(&id)?)),
            (Some("client_scope"), Some(id)) => Some(Target::ClientScope(parse_uuid(&id)?)),
            _ => return Err(malformed("authorization policy reference")),
        };
        Ok(Self {
            reference: Reference {
                target,
                id: reference.id,
                flag: reference.flag,
            },
            tag: reference.tag,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WirePolicy {
    id: Uuid,
    name: String,
    description: Option<String>,
    kind: String,
    logic: String,
    strategy: String,
    resource_type: Option<String>,
    settings: BTreeMap<String, String>,
    had_resources: bool,
    resources: Vec<Uuid>,
    scopes: Vec<Uuid>,
    policies: Vec<Uuid>,
    references: Vec<WireReference>,
}

impl From<&StoredPolicy> for WirePolicy {
    fn from(policy: &StoredPolicy) -> Self {
        Self {
            id: policy.id,
            name: policy.name.clone(),
            description: policy.description.clone(),
            kind: policy.kind.as_str().into(),
            logic: policy.logic.as_str().into(),
            strategy: policy.strategy.as_str().into(),
            resource_type: policy.resource_type.clone(),
            settings: policy.settings.clone(),
            had_resources: policy.had_resources,
            resources: policy.resources.clone(),
            scopes: policy.scopes.clone(),
            policies: policy.policies.clone(),
            references: policy.references.iter().map(WireReference::from).collect(),
        }
    }
}

impl TryFrom<WirePolicy> for StoredPolicy {
    type Error = Error;
    fn try_from(policy: WirePolicy) -> Result<Self, Error> {
        Ok(Self {
            id: policy.id,
            name: policy.name,
            description: policy.description,
            kind: PolicyKind::parse(&policy.kind)
                .ok_or_else(|| malformed("authorization policy kind"))?,
            logic: Logic::parse(&policy.logic)
                .ok_or_else(|| malformed("authorization policy logic"))?,
            strategy: Strategy::parse(&policy.strategy)
                .ok_or_else(|| malformed("authorization policy strategy"))?,
            resource_type: policy.resource_type,
            settings: policy.settings,
            had_resources: policy.had_resources,
            resources: policy.resources,
            scopes: policy.scopes,
            policies: policy.policies,
            references: policy
                .references
                .into_iter()
                .map(StoredReference::try_from)
                .collect::<Result<_, _>>()?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireResource {
    id: Uuid,
    name: String,
    display_name: Option<String>,
    kind: Option<String>,
    uris: Vec<String>,
    icon_uri: Option<String>,
    owner: String,
    owner_id: Option<Uuid>,
    owner_managed_access: bool,
    attributes: Option<BTreeMap<String, Vec<String>>>,
    scopes: Vec<Uuid>,
    owner_tag: Option<String>,
}

impl From<&StoredResource> for WireResource {
    fn from(stored: &StoredResource) -> Self {
        let resource = &stored.resource;
        let (owner, owner_id) = match resource.owner {
            Owner::Server => ("server".into(), None),
            Owner::User(id) => ("user".into(), Some(id)),
        };
        Self {
            id: resource.id,
            name: resource.name.clone(),
            display_name: resource.display_name.clone(),
            kind: resource.kind.clone(),
            uris: resource.uris.clone(),
            icon_uri: resource.icon_uri.clone(),
            owner,
            owner_id,
            owner_managed_access: resource.owner_managed_access,
            attributes: resource.attributes.clone(),
            scopes: resource.scopes.clone(),
            owner_tag: stored.owner_tag.clone(),
        }
    }
}

impl TryFrom<WireResource> for StoredResource {
    type Error = Error;
    fn try_from(resource: WireResource) -> Result<Self, Error> {
        let owner = match (resource.owner.as_str(), resource.owner_id) {
            ("server", None) => Owner::Server,
            ("user", Some(id)) => Owner::User(id),
            _ => return Err(malformed("authorization resource owner")),
        };
        Ok(Self {
            resource: Resource {
                id: resource.id,
                name: resource.name,
                display_name: resource.display_name,
                kind: resource.kind,
                uris: resource.uris,
                icon_uri: resource.icon_uri,
                owner,
                owner_managed_access: resource.owner_managed_access,
                attributes: resource.attributes,
                scopes: resource.scopes,
            },
            owner_tag: resource.owner_tag,
        })
    }
}

fn malformed(what: &str) -> Error {
    Error::Database(format!("malformed {what}"))
}
fn parse_uuid(value: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(value).map_err(|_| malformed("authorization target id"))
}
fn owner_name_key(owner: Owner, name: &str) -> (Option<Uuid>, &str) {
    match owner {
        Owner::Server => (None, name),
        Owner::User(id) => (Some(id), name),
    }
}
fn sorted(ids: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    ids.into_iter().filter(|id| seen.insert(*id)).collect()
}

impl StoredPolicy {
    fn from_policy(policy: &Policy, references: Vec<StoredReference>) -> Self {
        Self {
            id: policy.id,
            name: policy.name.clone(),
            description: policy.description.clone(),
            kind: policy.kind,
            logic: policy.logic,
            strategy: policy.strategy,
            resource_type: policy.resource_type.clone(),
            settings: policy.settings.clone(),
            had_resources: !policy.resources.is_empty(),
            resources: sorted(policy.resources.clone()),
            scopes: sorted(policy.scopes.clone()),
            policies: sorted(policy.policies.clone()),
            references,
        }
    }

    fn public_policy(&self, references: Vec<Reference>) -> Policy {
        Policy {
            id: self.id,
            name: self.name.clone(),
            description: self.description.clone(),
            kind: self.kind,
            logic: self.logic,
            strategy: self.strategy,
            resource_type: self.resource_type.clone(),
            references,
            settings: self.settings.clone(),
            resources: self.resources.clone(),
            scopes: self.scopes.clone(),
            policies: self.policies.clone(),
        }
    }
}

fn is_orphaned_policy(policy: &StoredPolicy, resources: &HashSet<Uuid>) -> bool {
    policy.resource_type.is_none()
        && policy.had_resources
        && !policy.resources.iter().any(|id| resources.contains(id))
}

fn server_from(item: &Item) -> Result<ResourceServer, Error> {
    Ok(ResourceServer {
        client_id: item.str("client_id")?.into(),
        allow_remote_resource_management: item.flag("remote_management")?,
        enforcement: Enforcement::parse(item.str("enforcement")?)
            .ok_or_else(|| malformed("authorization enforcement"))?,
        strategy: Strategy::parse(item.str("strategy")?)
            .ok_or_else(|| malformed("authorization strategy"))?,
    })
}

fn settings_from(item: &Item) -> Result<StoredSettings, Error> {
    let scopes: Vec<WireScope> = from_json(item, "scopes")?;
    let policies: Vec<WirePolicy> = from_json(item, "policies")?;
    Ok(StoredSettings {
        revision: item.int("authz_revision")?,
        server: server_from(item)?,
        scopes: scopes.into_iter().map(Scope::from).collect(),
        policies: policies
            .into_iter()
            .map(StoredPolicy::try_from)
            .collect::<Result<_, _>>()?,
    })
}

fn settings_item(client_id: &str, org_id: Uuid, settings: &StoredSettings) -> Result<Item, Error> {
    let scopes: Vec<WireScope> = settings.scopes.iter().map(WireScope::from).collect();
    let policies: Vec<WirePolicy> = settings.policies.iter().map(WirePolicy::from).collect();
    Ok(
        Item::new(settings_key(client_id), "keycloak_authorization_server")
            .with("client_id", client_id)
            .with("org_id", org_id)
            .with("authz_revision", settings.revision)
            .with(
                "remote_management",
                settings.server.allow_remote_resource_management,
            )
            .with("enforcement", settings.server.enforcement.as_str())
            .with("strategy", settings.server.strategy.as_str())
            .with("scopes", &to_json(&scopes)?)
            .with("policies", &to_json(&policies)?),
    )
}

fn resource_from(item: &Item) -> Result<StoredResource, Error> {
    let resource: WireResource = from_json(item, "resource")?;
    StoredResource::try_from(resource)
}

fn resource_item(client_id: &str, org_id: Uuid, resource: &StoredResource) -> Result<Item, Error> {
    Ok(Item::new(
        resource_key(client_id, resource.resource.id),
        "keycloak_authorization_resource",
    )
    .with("client_id", client_id)
    .with("org_id", org_id)
    .with("resource", &to_json(&WireResource::from(resource))?))
}

impl DynamoAuthorizationServicesStore {
    fn keycloak(&self) -> DynamoKeycloakStore {
        DynamoKeycloakStore::new(self.table.clone())
    }

    async fn next_revision(&self) -> Result<i64, Error> {
        let update = Expr::new("SET seq = if_not_exists(seq, :zero) + :one")
            .value(":zero", 0_i64)
            .value(":one", 1_i64);
        self.table
            .update(revision_counter_key(), update, None)
            .await?
            .ok_or_else(|| malformed("authorization revision counter"))?
            .int("seq")
    }

    async fn load(&self, client_id: &str) -> Result<Option<(Uuid, Item, StoredSettings)>, Error> {
        let client = in_live_org(&self.table, self.table.get(client_key(client_id)).await?).await?;
        let Some(client) = client else {
            return Ok(None);
        };
        let Some(item) = self.table.get(settings_key(client_id)).await? else {
            return Ok(None);
        };
        let org_id = client.uuid("org_id")?;
        if item.opt_uuid("org_id")? != Some(org_id) {
            return Err(malformed("authorization server organization"));
        }
        Ok(Some((org_id, client, settings_from(&item)?)))
    }

    async fn stored_resources(&self, client_id: &str) -> Result<Vec<StoredResource>, Error> {
        self.table
            .query(&client_key(client_id).pk, resource_prefix())
            .await?
            .iter()
            .map(resource_from)
            .collect()
    }

    async fn owner_is_live(&self, org_id: Uuid, resource: &StoredResource) -> Result<bool, Error> {
        match resource.resource.owner {
            Owner::Server => Ok(true),
            Owner::User(user_id) => Ok(self
                .keycloak()
                .authorization_target_tag(org_id, &Target::User(user_id))
                .await?
                == resource.owner_tag),
        }
    }

    async fn visible_resources(
        &self,
        org_id: Uuid,
        resources: Vec<StoredResource>,
    ) -> Result<Vec<StoredResource>, Error> {
        let mut visible = Vec::new();
        for resource in resources {
            if self.owner_is_live(org_id, &resource).await? {
                visible.push(resource);
            }
        }
        visible.sort_by(|a, b| {
            a.resource
                .name
                .cmp(&b.resource.name)
                .then_with(|| a.resource.id.cmp(&b.resource.id))
        });
        Ok(visible)
    }

    async fn resolve_reference(
        &self,
        org_id: Uuid,
        reference: &StoredReference,
    ) -> Result<Reference, Error> {
        let mut public = reference.reference.clone();
        if let Some(target) = &public.target {
            let current = self
                .keycloak()
                .authorization_target_tag(org_id, target)
                .await?;
            if current != reference.tag {
                public.target = None;
            }
        }
        Ok(public)
    }

    async fn store_reference(
        &self,
        org_id: Uuid,
        reference: &Reference,
    ) -> Result<Option<StoredReference>, Error> {
        let tag = match &reference.target {
            None => None,
            Some(target) => {
                let Some(tag) = self
                    .keycloak()
                    .authorization_target_tag(org_id, target)
                    .await?
                else {
                    return Ok(None);
                };
                Some(tag)
            }
        };
        Ok(Some(StoredReference {
            reference: reference.clone(),
            tag,
        }))
    }

    async fn public_settings(
        &self,
        org_id: Uuid,
        stored: &StoredSettings,
        live_resources: &HashSet<Uuid>,
    ) -> Result<Settings, Error> {
        let mut policies = Vec::with_capacity(stored.policies.len());
        for policy in &stored.policies {
            if is_orphaned_policy(policy, live_resources) {
                continue;
            }
            let mut references = Vec::with_capacity(policy.references.len());
            for reference in &policy.references {
                references.push(self.resolve_reference(org_id, reference).await?);
            }
            let mut public = policy.public_policy(references);
            public.resources.retain(|id| live_resources.contains(id));
            policies.push(public);
        }
        let mut scopes = stored.scopes.clone();
        scopes.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        policies.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(Settings {
            revision: stored.revision,
            server: stored.server.clone(),
            scopes,
            policies,
        })
    }

    async fn entity_taken(&self, client_id: &str, entity_id: Uuid) -> Result<bool, Error> {
        Ok(self
            .table
            .get(entity_pointer_key(entity_id))
            .await?
            .is_some_and(|item| item.opt_str("client_id").ok().flatten() != Some(client_id)))
    }

    async fn consistent_snapshot(
        &self,
        client_id: &str,
    ) -> Result<Option<(Uuid, StoredSettings, Vec<StoredResource>)>, Error> {
        for attempt in 0..MAX_RACES {
            let Some((org_id, _, settings)) = self.load(client_id).await? else {
                return Ok(None);
            };
            let resources = self.stored_resources(client_id).await?;
            let Some((_, _, again)) = self.load(client_id).await? else {
                return Ok(None);
            };
            if settings.revision == again.revision {
                let resources = self.visible_resources(org_id, resources).await?;
                return Ok(Some((org_id, settings, resources)));
            }
            backoff(attempt).await;
        }
        Err(lost_race("Authorization Services snapshot"))
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();
    let mut previous = vec![false; text.len() + 1];
    previous[0] = true;
    for token in pattern {
        let mut current = vec![false; text.len() + 1];
        match token {
            '*' | '%' => {
                current[0] = previous[0];
                for i in 1..=text.len() {
                    current[i] = previous[i] || current[i - 1];
                }
            }
            '_' => {
                current[1..].copy_from_slice(&previous[..text.len()]);
            }
            literal => {
                for i in 1..=text.len() {
                    current[i] = previous[i - 1] && text[i - 1] == literal;
                }
            }
        }
        previous = current;
    }
    previous[text.len()]
}

fn contains_match(pattern: &str, text: &str) -> bool {
    wildcard_match(&format!("%{pattern}%"), text)
}

fn mentioned(resource: &Resource, query: &ResourceQuery) -> bool {
    let Some(mentioned) = &query.mentioned else {
        return true;
    };
    if mentioned.contains(&resource.id.to_string()) {
        return true;
    }
    if !mentioned.contains(&resource.name) {
        return false;
    }
    match resource.owner {
        Owner::Server => query.owner.is_none() || query.owner == Some(Owner::Server),
        Owner::User(id) => {
            query.owner == Some(Owner::User(id))
                || (query.owner.is_none() && query.mentioned_owners.contains(&id))
        }
    }
}

fn matches(resource: &Resource, query: &ResourceQuery) -> bool {
    if query
        .ids
        .as_ref()
        .is_some_and(|ids| !ids.contains(&resource.id))
        || !mentioned(resource, query)
        || query
            .name
            .as_ref()
            .is_some_and(|name| !resource.name.eq_ignore_ascii_case(name))
        || query
            .name_like
            .as_ref()
            .is_some_and(|name| !contains_match(name, &resource.name))
        || query.owner.is_some_and(|owner| owner != resource.owner)
        || query.with_uris && resource.uris.is_empty()
        || query.uri.as_ref().is_some_and(|uri| {
            !resource
                .uris
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(uri))
        })
        || query.any_scope.as_ref().is_some_and(|scopes| {
            scopes.is_empty() || !resource.scopes.iter().any(|id| scopes.contains(id))
        })
    {
        return false;
    }
    match (&query.kind_like, &query.kinds, &resource.kind) {
        (Some(pattern), _, Some(kind)) if !contains_match(pattern, kind) => false,
        (_, Some(kinds), Some(kind)) if !kinds.contains(kind) => false,
        (Some(_), _, None) | (_, Some(_), None) => false,
        _ => true,
    }
}

fn filter_resources(resources: &[StoredResource], query: &ResourceQuery) -> Vec<Resource> {
    if query.max == Some(0) {
        return Vec::new();
    }
    let mut answer = Vec::new();
    let mut position = 0_i64;
    let mut scope_count = 0_i64;
    let mut size = 0_i64;
    for stored in resources {
        let mut resource = stored.resource.clone();
        if !matches(&resource, query) {
            continue;
        }
        position += 1;
        if position <= query.first.max(0) {
            continue;
        }
        let stored_scopes = resource.scopes.len() as i64;
        if let Some(max) = query.max_scopes {
            let remaining = (max - scope_count).max(0) as usize;
            resource.scopes.truncate(remaining);
        }
        scope_count += stored_scopes;
        size += resource.size() as i64;
        if query.brief {
            resource.display_name = None;
            resource.uris.clear();
            resource.icon_uri = None;
            resource.attributes = None;
        }
        answer.push(resource);
        if query.max_size.is_some_and(|max| size > max) {
            break;
        }
        if query
            .max
            .is_some_and(|max| answer.len() >= max.max(0) as usize)
        {
            break;
        }
    }
    answer
}

#[async_trait]
impl AuthorizationServicesStore for DynamoAuthorizationServicesStore {
    async fn enable(&self, org_id: Uuid, server: &ResourceServer) -> Result<bool, Error> {
        let client_id = server.client_id.as_str();
        let client = in_live_org(&self.table, self.table.get(client_key(client_id)).await?).await?;
        let Some(client) = client else {
            return Ok(false);
        };
        if client.opt_uuid("org_id")? != Some(org_id) {
            return Ok(false);
        }
        let metadata: ClientMetadata = from_json(&client, "metadata")?;
        if !metadata.can_be_resource_server() {
            return Err(Error::bad_request(NEEDS_CONFIDENTIAL));
        }
        if self.table.get(settings_key(client_id)).await?.is_some() {
            return Ok(false);
        }
        let settings = StoredSettings {
            revision: self.next_revision().await?,
            server: server.clone(),
            scopes: Vec::new(),
            policies: Vec::new(),
        };
        let mut tx = Tx::new();
        let put = tx.put(
            &self.table,
            settings_item(client_id, org_id, &settings)?,
            Some(Expr::absent()),
        );
        tx.check(
            &self.table,
            client_key(client_id),
            Expr::at_revision(client.revision()?),
        );
        tx.check(&self.table, org_key(org_id), Expr::live());
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(put) => Ok(false),
            Err(e) => Err(e.unexpected("enable Authorization Services")),
        }
    }

    async fn disable(
        &self,
        client_id: &str,
        metadata: Option<&ClientMetadata>,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let Some((org_id, client, settings)) = self.load(client_id).await? else {
                if let Some(metadata) = metadata {
                    DynamoOAuthClientStore::new(self.table.clone())
                        .update_metadata(client_id, metadata)
                        .await?;
                }
                return Ok(false);
            };
            let resources = self.stored_resources(client_id).await?;
            let writes = 2 * resources.len() + settings.scopes.len() + settings.policies.len() + 2;
            if writes > MAX_ACTIONS {
                return Err(Error::bad_request(
                    "too many Authorization Services entities for one disable transaction",
                ));
            }
            let mut tx = Tx::new();
            let deleted = tx.delete(
                &self.table,
                settings_key(client_id),
                Some(Expr::new("authz_revision = :read").value(":read", settings.revision)),
            );
            for scope in &settings.scopes {
                tx.delete(&self.table, entity_pointer_key(scope.id), None);
            }
            for policy in &settings.policies {
                tx.delete(&self.table, entity_pointer_key(policy.id), None);
            }
            for resource in &resources {
                tx.delete(
                    &self.table,
                    resource_key(client_id, resource.resource.id),
                    None,
                );
                tx.delete(&self.table, entity_pointer_key(resource.resource.id), None);
            }
            if let Some(metadata) = metadata {
                let update =
                    Expr::new("SET #metadata = :metadata, updated_at = :now, v = v + :one")
                        .name("#metadata", "metadata")
                        .value(":metadata", &to_json(metadata)?)
                        .value(":now", super::now())
                        .value(":one", 1);
                tx.update(
                    &self.table,
                    client_key(client_id),
                    update,
                    Some(Expr::at_revision(client.revision()?)),
                );
                if !metadata
                    .grant_types()
                    .iter()
                    .any(|grant| grant == GRANT_CLIENT_CREDENTIALS)
                {
                    delete_client_service_account(&self.table, &mut tx, org_id, client_id).await?;
                }
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(deleted) => return Ok(false),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("disable Authorization Services")),
            }
        }
        Err(lost_race("disable Authorization Services"))
    }

    async fn settings(&self, client_id: &str) -> Result<Option<Settings>, Error> {
        let Some((org_id, stored, resources)) = self.consistent_snapshot(client_id).await? else {
            return Ok(None);
        };
        let live = resources
            .iter()
            .map(|resource| resource.resource.id)
            .collect();
        Ok(Some(self.public_settings(org_id, &stored, &live).await?))
    }

    async fn read(
        &self,
        client_id: &str,
        queries: &[ResourceQuery],
    ) -> Result<Option<(Settings, Vec<Vec<Resource>>)>, Error> {
        let Some((org_id, stored, resources)) = self.consistent_snapshot(client_id).await? else {
            return Ok(None);
        };
        let live = resources
            .iter()
            .map(|resource| resource.resource.id)
            .collect();
        let settings = self.public_settings(org_id, &stored, &live).await?;
        let found = queries
            .iter()
            .map(|query| filter_resources(&resources, query))
            .collect();
        Ok(Some((settings, found)))
    }

    async fn resources(
        &self,
        client_id: &str,
        query: &ResourceQuery,
    ) -> Result<(i64, Vec<Resource>), Error> {
        let Some((_, settings, resources)) = self.consistent_snapshot(client_id).await? else {
            return Ok((0, Vec::new()));
        };
        Ok((settings.revision, filter_resources(&resources, query)))
    }

    async fn apply(
        &self,
        client_id: &str,
        revision: i64,
        changes: &[Change],
    ) -> Result<Applied, Error> {
        for attempt in 0..MAX_RACES {
            let Some((org_id, _, stored)) = self.load(client_id).await? else {
                return Ok(Applied::Missing);
            };
            if stored.revision != revision {
                return Ok(Applied::Stale);
            }
            let raw_resources = self.stored_resources(client_id).await?;
            let visible = self.visible_resources(org_id, raw_resources).await?;
            let mut scopes: HashMap<Uuid, Scope> = stored
                .scopes
                .iter()
                .cloned()
                .map(|scope| (scope.id, scope))
                .collect();
            let mut policies: HashMap<Uuid, StoredPolicy> = HashMap::new();
            let mut resources: HashMap<Uuid, StoredResource> = visible
                .into_iter()
                .map(|resource| (resource.resource.id, resource))
                .collect();
            let mut server = stored.server.clone();
            let mut dirty_scopes = HashSet::new();
            let mut dirty_resources = HashSet::new();
            let mut dirty_policies = HashSet::new();
            let mut new_scopes = HashSet::new();
            let mut new_resources = HashSet::new();
            let mut new_policies = HashSet::new();
            let mut deleted_scopes = HashSet::new();
            let mut deleted_resources = HashSet::new();
            let mut deleted_policies = HashSet::new();

            let live_resources: HashSet<Uuid> = resources.keys().copied().collect();
            for mut policy in stored.policies.iter().cloned() {
                if is_orphaned_policy(&policy, &live_resources) {
                    deleted_policies.insert(policy.id);
                    continue;
                }
                let before = policy.resources.len();
                policy.resources.retain(|id| live_resources.contains(id));
                if policy.resources.len() != before {
                    dirty_policies.insert(policy.id);
                }
                policies.insert(policy.id, policy);
            }

            for change in changes {
                match change {
                    Change::Server(next) => server = next.clone(),
                    Change::AddScope(scope) => {
                        if scopes.contains_key(&scope.id)
                            || scopes.values().any(|other| other.name == scope.name)
                            || self.entity_taken(client_id, scope.id).await?
                        {
                            return Ok(Applied::Conflict);
                        }
                        scopes.insert(scope.id, scope.clone());
                        deleted_scopes.remove(&scope.id);
                        dirty_scopes.insert(scope.id);
                        new_scopes.insert(scope.id);
                    }
                    Change::SetScope(scope) => {
                        if !scopes.contains_key(&scope.id) {
                            return Ok(Applied::Missing);
                        }
                        if scopes
                            .values()
                            .any(|other| other.id != scope.id && other.name == scope.name)
                        {
                            return Ok(Applied::Conflict);
                        }
                        scopes.insert(scope.id, scope.clone());
                        dirty_scopes.insert(scope.id);
                    }
                    Change::DeleteScope(id) => {
                        if scopes.remove(id).is_some() {
                            dirty_scopes.remove(id);
                            new_scopes.remove(id);
                            deleted_scopes.insert(*id);
                            for resource in resources.values_mut() {
                                let before = resource.resource.scopes.len();
                                resource.resource.scopes.retain(|scope| scope != id);
                                if resource.resource.scopes.len() != before {
                                    dirty_resources.insert(resource.resource.id);
                                }
                            }
                            for policy in policies.values_mut() {
                                let before = policy.scopes.len();
                                policy.scopes.retain(|scope| scope != id);
                                if policy.scopes.len() != before {
                                    dirty_policies.insert(policy.id);
                                }
                            }
                        }
                    }
                    Change::AddResource(resource) => {
                        if resources.contains_key(&resource.id)
                            || resources.values().any(|other| {
                                owner_name_key(other.resource.owner, &other.resource.name)
                                    == owner_name_key(resource.owner, &resource.name)
                            })
                            || self.entity_taken(client_id, resource.id).await?
                        {
                            return Ok(Applied::Conflict);
                        }
                        if resource.scopes.iter().any(|id| !scopes.contains_key(id)) {
                            return Ok(Applied::Missing);
                        }
                        let owner_tag = match resource.owner {
                            Owner::Server => None,
                            Owner::User(user_id) => {
                                let Some(tag) = self
                                    .keycloak()
                                    .authorization_target_tag(org_id, &Target::User(user_id))
                                    .await?
                                else {
                                    return Ok(Applied::Missing);
                                };
                                Some(tag)
                            }
                        };
                        let mut saved = resource.clone();
                        if saved.attributes.is_none() {
                            saved.attributes = Some(BTreeMap::new());
                        }
                        saved.scopes = sorted(saved.scopes);
                        resources.insert(
                            saved.id,
                            StoredResource {
                                resource: saved,
                                owner_tag,
                            },
                        );
                        deleted_resources.remove(&resource.id);
                        dirty_resources.insert(resource.id);
                        new_resources.insert(resource.id);
                    }
                    Change::SetResource(resource) => {
                        let Some(existing) = resources.get(&resource.id) else {
                            return Ok(Applied::Missing);
                        };
                        if resources.values().any(|other| {
                            other.resource.id != resource.id
                                && owner_name_key(other.resource.owner, &other.resource.name)
                                    == owner_name_key(resource.owner, &resource.name)
                        }) {
                            return Ok(Applied::Conflict);
                        }
                        if resource.scopes.iter().any(|id| !scopes.contains_key(id)) {
                            return Ok(Applied::Missing);
                        }
                        let owner_tag = match resource.owner {
                            Owner::Server => None,
                            Owner::User(user_id) => {
                                let Some(tag) = self
                                    .keycloak()
                                    .authorization_target_tag(org_id, &Target::User(user_id))
                                    .await?
                                else {
                                    return Ok(Applied::Missing);
                                };
                                Some(tag)
                            }
                        };
                        let mut saved = resource.clone();
                        if saved.attributes.is_none() {
                            saved.attributes = existing.resource.attributes.clone();
                        }
                        saved.scopes = sorted(saved.scopes);
                        resources.insert(
                            saved.id,
                            StoredResource {
                                resource: saved,
                                owner_tag,
                            },
                        );
                        dirty_resources.insert(resource.id);
                    }
                    Change::DeleteResource(id) => {
                        if resources.remove(id).is_some() {
                            dirty_resources.remove(id);
                            new_resources.remove(id);
                            deleted_resources.insert(*id);
                            for policy in policies.values_mut() {
                                let before = policy.resources.len();
                                policy.resources.retain(|resource| resource != id);
                                if policy.resources.len() != before {
                                    dirty_policies.insert(policy.id);
                                }
                            }
                        }
                    }
                    Change::AddPolicy(policy) => {
                        if policies.contains_key(&policy.id)
                            || policies.values().any(|other| other.name == policy.name)
                            || self.entity_taken(client_id, policy.id).await?
                        {
                            return Ok(Applied::Conflict);
                        }
                        if policy
                            .resources
                            .iter()
                            .any(|id| !resources.contains_key(id))
                            || policy.scopes.iter().any(|id| !scopes.contains_key(id))
                            || policy
                                .policies
                                .iter()
                                .any(|id| id != &policy.id && !policies.contains_key(id))
                        {
                            return Ok(Applied::Missing);
                        }
                        let mut references = Vec::with_capacity(policy.references.len());
                        for reference in &policy.references {
                            let Some(reference) = self.store_reference(org_id, reference).await?
                            else {
                                return Ok(Applied::Missing);
                            };
                            references.push(reference);
                        }
                        policies.insert(policy.id, StoredPolicy::from_policy(policy, references));
                        deleted_policies.remove(&policy.id);
                        dirty_policies.insert(policy.id);
                        new_policies.insert(policy.id);
                    }
                    Change::SetPolicy(policy) => {
                        if !policies.contains_key(&policy.id) {
                            return Ok(Applied::Missing);
                        }
                        if policies
                            .values()
                            .any(|other| other.id != policy.id && other.name == policy.name)
                        {
                            return Ok(Applied::Conflict);
                        }
                        if policy
                            .resources
                            .iter()
                            .any(|id| !resources.contains_key(id))
                            || policy.scopes.iter().any(|id| !scopes.contains_key(id))
                            || policy
                                .policies
                                .iter()
                                .any(|id| id != &policy.id && !policies.contains_key(id))
                        {
                            return Ok(Applied::Missing);
                        }
                        let mut references = Vec::with_capacity(policy.references.len());
                        for reference in &policy.references {
                            let Some(reference) = self.store_reference(org_id, reference).await?
                            else {
                                return Ok(Applied::Missing);
                            };
                            references.push(reference);
                        }
                        policies.insert(policy.id, StoredPolicy::from_policy(policy, references));
                        dirty_policies.insert(policy.id);
                    }
                    Change::DeletePolicy(id) => {
                        if policies.remove(id).is_some() {
                            dirty_policies.remove(id);
                            new_policies.remove(id);
                            deleted_policies.insert(*id);
                        }
                    }
                }
            }

            let live_resources: HashSet<Uuid> = resources.keys().copied().collect();
            let orphaned: Vec<Uuid> = policies
                .values()
                .filter(|policy| is_orphaned_policy(policy, &live_resources))
                .map(|policy| policy.id)
                .collect();
            for id in orphaned {
                policies.remove(&id);
                dirty_policies.remove(&id);
                new_policies.remove(&id);
                deleted_policies.insert(id);
            }
            if policies
                .values()
                .any(|policy| policy.policies.iter().any(|id| !policies.contains_key(id)))
            {
                return Ok(Applied::InUse);
            }

            let pointer_adds = new_scopes.len() + new_resources.len() + new_policies.len();
            let pointer_deletes =
                deleted_scopes.len() + deleted_resources.len() + deleted_policies.len();
            let writes = 1
                + pointer_adds
                + pointer_deletes
                + dirty_resources.len()
                + deleted_resources.len();
            if writes > MAX_ACTIONS {
                return Err(Error::bad_request(
                    "too many Authorization Services changes for one DynamoDB transaction",
                ));
            }
            let next = StoredSettings {
                revision: self.next_revision().await?,
                server,
                scopes: scopes.into_values().collect(),
                policies: policies.into_values().collect(),
            };
            let mut tx = Tx::new();
            let put = tx.put(
                &self.table,
                settings_item(client_id, org_id, &next)?,
                Some(Expr::new("authz_revision = :read").value(":read", stored.revision)),
            );
            for id in &new_scopes {
                tx.put(
                    &self.table,
                    Item::new(entity_pointer_key(*id), "keycloak_authorization_entity")
                        .with("client_id", client_id)
                        .with("org_id", org_id),
                    Some(Expr::absent()),
                );
            }
            for id in &dirty_resources {
                tx.put(
                    &self.table,
                    resource_item(client_id, org_id, &resources[id])?,
                    None,
                );
            }
            for id in &new_resources {
                tx.put(
                    &self.table,
                    Item::new(entity_pointer_key(*id), "keycloak_authorization_entity")
                        .with("client_id", client_id)
                        .with("org_id", org_id),
                    Some(Expr::absent()),
                );
            }
            for id in &new_policies {
                tx.put(
                    &self.table,
                    Item::new(entity_pointer_key(*id), "keycloak_authorization_entity")
                        .with("client_id", client_id)
                        .with("org_id", org_id),
                    Some(Expr::absent()),
                );
            }
            for id in deleted_scopes.into_iter().chain(deleted_policies) {
                tx.delete(&self.table, entity_pointer_key(id), None);
            }
            for id in deleted_resources {
                tx.delete(&self.table, resource_key(client_id, id), None);
                tx.delete(&self.table, entity_pointer_key(id), None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(Applied::Done),
                Err(e) if e.failed_at(put) => {
                    return Ok(if self.load(client_id).await?.is_none() {
                        Applied::Missing
                    } else {
                        Applied::Stale
                    });
                }
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("apply Authorization Services changes")),
            }
        }
        Err(lost_race("apply Authorization Services changes"))
    }
}

/// Snapshot every Authorization Services item that [`delete_with_client`] removes
/// so an import rollback can restore them verbatim.
pub(super) async fn snapshot_with_client(
    table: &Table,
    client_id: &str,
) -> Result<Vec<Item>, Error> {
    let Some(item) = table.get(settings_key(client_id)).await? else {
        return Ok(Vec::new());
    };
    let settings = settings_from(&item)?;
    let mut keys = Vec::new();
    for scope in &settings.scopes {
        keys.push(entity_pointer_key(scope.id));
    }
    for policy in &settings.policies {
        keys.push(entity_pointer_key(policy.id));
    }
    let resources = table
        .query(&client_key(client_id).pk, resource_prefix())
        .await?;
    for res_item in &resources {
        let resource = resource_from(res_item)?.resource;
        keys.push(entity_pointer_key(resource.id));
    }
    let mut items = vec![item];
    items.extend(resources);
    if !keys.is_empty() {
        items.extend(table.get_many(&keys).await?.into_iter().flatten());
    }
    Ok(items)
}

/// Plan the removal of everything owned by a client's resource server. The
/// caller removes the client in the same transaction.
pub(super) async fn delete_with_client(
    table: &Table,
    client_id: &str,
    tx: &mut Tx,
) -> Result<(), Error> {
    let Some(item) = table.get(settings_key(client_id)).await? else {
        tx.check(table, settings_key(client_id), Expr::absent());
        return Ok(());
    };
    let settings = settings_from(&item)?;
    let resources = table
        .query(&client_key(client_id).pk, resource_prefix())
        .await?;
    let writes = 2 * resources.len() + settings.scopes.len() + settings.policies.len() + 1;
    if writes > 90 {
        return Err(Error::bad_request(
            "too many Authorization Services entities for one client deletion transaction",
        ));
    }
    tx.delete(
        table,
        settings_key(client_id),
        Some(Expr::new("authz_revision = :read").value(":read", settings.revision)),
    );
    for scope in settings.scopes {
        tx.delete(table, entity_pointer_key(scope.id), None);
    }
    for policy in settings.policies {
        tx.delete(table, entity_pointer_key(policy.id), None);
    }
    for item in resources {
        let resource = resource_from(&item)?.resource;
        tx.delete(table, resource_key(client_id, resource.id), None);
        tx.delete(table, entity_pointer_key(resource.id), None);
    }
    Ok(())
}
