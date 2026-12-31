//! Realm roles, client roles, composites and role mappings.
//!
//! Hekatekey's membership roles are realm roles of every realm: `owner`,
//! `admin`, `member` and `viewer`. They cannot be created, renamed,
//! deleted, mapped to groups or made part of a composite; a member holds
//! exactly one, and mapping another to them changes their membership role
//! (owners stay out of reach, as with SCIM). Every other role is stored in
//! `hekatekey_keycloak_roles`.
//!
//! The roles of the `realm-management` client administer the realm
//! ([`super::permissions`]): a caller gives and takes only the ones they
//! hold, whether named directly or inside a composite.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::group::Group;
use hekatekey_identity::keycloak_admin_roles::{built_in_client_ids, AdminRoles};
use hekatekey_identity::keycloak_default_roles::default_role_id;
use hekatekey_identity::keycloak_representation::{client::client_uuid, role};
use hekatekey_identity::keycloak_storage::{KeycloakRole, KeycloakStore, RoleHolder};
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::role::Role;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::{any_client_by_uuid, org_clients, ClientIds};
use super::permissions::check_not_built_in;
use super::service_accounts::{self, account};
use super::users::{all_records, record, representations};
use super::{
    created, db, page, saml_clients, scopes, search_term, typed, Admin, KcError, KcResult, Kind,
    Realm,
};
use crate::auth::login_hardening::ClientContext;
use crate::scim::service;
use crate::HekatekeyState;

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

const ROLE_NAMESPACE: Uuid = Uuid::from_u128(0x2c4e_6a8b_0d1f_4a3c_8e5b_7d9f_1b3d_0a02);

pub(super) fn built_in_id(org_id: Uuid, role: Role) -> Uuid {
    let mut name = org_id.as_bytes().to_vec();
    name.extend_from_slice(role.as_str().as_bytes());
    Uuid::new_v5(&ROLE_NAMESPACE, &name)
}

pub(super) type RoleRow = KeycloakRole;

/// A role of a realm or client.
#[derive(Clone, Debug)]
pub(super) enum AnyRole {
    BuiltIn(Role),
    Stored(RoleRow),
}

impl AnyRole {
    pub(super) fn id(&self, org_id: Uuid) -> Uuid {
        match self {
            AnyRole::BuiltIn(role) => built_in_id(org_id, *role),
            AnyRole::Stored(row) => row.role_id,
        }
    }

    pub(super) fn name(&self) -> &str {
        match self {
            AnyRole::BuiltIn(role) => role.as_str(),
            AnyRole::Stored(row) => &row.name,
        }
    }

    fn of_client(&self) -> bool {
        matches!(self, AnyRole::Stored(row) if row.client_id.is_some())
    }
}

/// Where a role lives.
#[derive(Clone)]
pub(super) enum Container {
    Realm,
    Client(Box<OAuthClient>),
}

impl Container {
    fn client_id(&self) -> Option<&str> {
        match self {
            Container::Realm => None,
            Container::Client(c) => Some(&c.client_id),
        }
    }
}

fn role_json(realm: &Realm, role: &AnyRole, composite: bool) -> Value {
    match role {
        AnyRole::BuiltIn(r) => json!({
            "id": built_in_id(realm.org_id, *r),
            "name": r.as_str(),
            "description": format!("Hekatekey membership role: {}", r.as_str()),
            "composite": false,
            "clientRole": false,
            "containerId": realm.org_id,
            "attributes": {}
        }),
        AnyRole::Stored(row) => {
            let mut v = json!({
                "id": row.role_id,
                "name": row.name,
                "composite": composite,
                "clientRole": row.client_id.is_some(),
                "containerId": match &row.client_id {
                    Some(c) => client_uuid(c),
                    None => realm.org_id,
                },
                "attributes": row.attributes
            });
            if let Some(d) = &row.description {
                v["description"] = Value::String(d.clone());
            }
            v
        }
    }
}

/// A role as a list shows it, without its attributes
/// (`ModelToRepresentation.toBriefRepresentation`).
pub(super) fn brief(mut role: Value) -> Value {
    if let Some(role) = role.as_object_mut() {
        role.remove("attributes");
    }
    role
}

// ── the default role ─────────────────────────────────────────────────────

/// Give the realm its built-in client scopes and its default role, the first
/// time: `offline_access` goes in the scope of the one of that name.
pub(crate) async fn seed_defaults(
    store: &dyn KeycloakStore,
    org_id: Uuid,
) -> Result<(), hekatekey_core::Error> {
    scopes::seed(store, org_id).await?;
    store.seed_default_roles(org_id).await
}

async fn defaults(state: &HekatekeyState, org_id: Uuid) -> KcResult<()> {
    seed_defaults(state.keycloak(), org_id)
        .await
        .map_err(db("creating the default roles"))
}

/// The realm's default role, as its representation names it.
pub(super) async fn default_role(state: &HekatekeyState, realm: &Realm) -> KcResult<Value> {
    let id = default_role_id(realm.org_id).to_string();
    let role = by_id(state, realm, &id).await?;
    let shown = render(state, realm, &[role]).await?.pop();
    Ok(shown.map(brief).unwrap_or_default())
}

/// Refuse to add a user or a service account, who get the default role, to a
/// caller who does not hold the admin roles that gives.
pub(super) async fn check_default_role(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
) -> KcResult<()> {
    if !admin.is_limited() {
        return Ok(());
    }
    defaults(state, realm.org_id).await?;
    let gives = closure(state, realm.org_id, &[default_role_id(realm.org_id)]).await?;
    admin.check_grants(realm, &gives)
}

// ── storage ──────────────────────────────────────────────────────────────

async fn stored_roles(
    state: &HekatekeyState,
    org_id: Uuid,
    container: &Container,
) -> KcResult<Vec<RoleRow>> {
    defaults(state, org_id).await?;
    state
        .keycloak()
        .roles(org_id, container.client_id())
        .await
        .map_err(db("listing roles"))
}

/// Every role of the realm by name and the `clientId` it is of, the
/// membership roles among them.
pub(super) async fn all_named(
    state: &HekatekeyState,
    realm: &Realm,
    ids: &ClientIds,
) -> KcResult<BTreeMap<(Option<String>, String), Uuid>> {
    let membership = role::MEMBERSHIP.into_iter();
    let mut named: BTreeMap<_, _> = membership
        .map(|role| {
            let id = built_in_id(realm.org_id, role);
            ((None, role.as_str().to_string()), id)
        })
        .collect();
    let built_in = built_in_client_ids(realm.org_id);
    for role in all_stored(state, realm.org_id).await? {
        if role
            .client_id
            .as_ref()
            .is_some_and(|id| built_in.contains(id))
        {
            continue;
        }
        let client = role.client_id.as_deref().map(|id| ids.of(id).to_string());
        named.insert((client, role.name), role.role_id);
    }
    Ok(named)
}

pub(super) async fn all_stored(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<RoleRow>> {
    defaults(state, org_id).await?;
    state
        .keycloak()
        .all_roles(org_id)
        .await
        .map_err(db("listing roles"))
}

/// Ids of the roles (among `ids`) that have composites.
async fn composites_among(state: &HekatekeyState, ids: &[Uuid]) -> KcResult<HashSet<Uuid>> {
    state
        .keycloak()
        .roles_with_composites(ids)
        .await
        .map_err(db("reading composites"))
}

pub(super) async fn render(
    state: &HekatekeyState,
    realm: &Realm,
    roles: &[AnyRole],
) -> KcResult<Vec<Value>> {
    let ids: Vec<Uuid> = roles
        .iter()
        .filter_map(|r| match r {
            AnyRole::Stored(row) => Some(row.role_id),
            AnyRole::BuiltIn(_) => None,
        })
        .collect();
    let composite = composites_among(state, &ids).await?;
    Ok(roles
        .iter()
        .map(|r| role_json(realm, r, composite.contains(&r.id(realm.org_id))))
        .collect())
}

/// Every role of a container (built-in roles first for the realm).
pub(super) async fn container_roles(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let mut roles: Vec<AnyRole> = match container {
        Container::Realm => role::MEMBERSHIP.into_iter().map(AnyRole::BuiltIn).collect(),
        Container::Client(_) => Vec::new(),
    };
    roles.extend(
        stored_roles(state, realm.org_id, container)
            .await?
            .into_iter()
            .map(AnyRole::Stored),
    );
    Ok(roles)
}

fn role_not_found() -> KcError {
    KcError::not_found("Could not find role")
}

pub(super) async fn by_name(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
    name: &str,
) -> KcResult<AnyRole> {
    if matches!(container, Container::Realm) {
        if let Some(role) = role::membership(name) {
            return Ok(AnyRole::BuiltIn(role));
        }
    }
    stored_roles(state, realm.org_id, container)
        .await?
        .into_iter()
        .find(|r| r.name == name)
        .map(AnyRole::Stored)
        .ok_or_else(role_not_found)
}

pub(super) async fn by_id(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<AnyRole> {
    let id = Uuid::parse_str(raw).map_err(|_| role_not_found())?;
    if let Some(role) = role::MEMBERSHIP
        .into_iter()
        .find(|r| built_in_id(realm.org_id, *r) == id)
    {
        return Ok(AnyRole::BuiltIn(role));
    }
    all_stored(state, realm.org_id)
        .await?
        .into_iter()
        .find(|r| r.role_id == id)
        .map(AnyRole::Stored)
        .ok_or_else(role_not_found)
}

/// The roles a request body names (`[{"id": ...} | {"name": ...}]`), in
/// `container` (or, without one, any role of the realm by id).
async fn resolve(
    state: &HekatekeyState,
    realm: &Realm,
    container: Option<&Container>,
    body: &Value,
) -> KcResult<Vec<AnyRole>> {
    let items = body
        .as_array()
        .ok_or_else(|| KcError::bad_request("the body is an array of roles"))?;
    let mut out = Vec::new();
    for item in items {
        let id = item.get("id").and_then(Value::as_str);
        let name = item.get("name").and_then(Value::as_str);
        let role = match (id, name, container) {
            (Some(id), _, _) => by_id(state, realm, id).await?,
            (None, Some(name), Some(container)) => by_name(state, realm, container, name).await?,
            (None, Some(name), None) => by_name(state, realm, &Container::Realm, name).await?,
            (None, None, _) => return Err(KcError::bad_request("a role needs an id or a name")),
        };
        if let Some(container) = container {
            match &role {
                AnyRole::Stored(row) if row.client_id.as_deref() != container.client_id() => {
                    return Err(role_not_found());
                }
                AnyRole::BuiltIn(_) if container.client_id().is_some() => {
                    return Err(role_not_found());
                }
                _ => {}
            }
        }
        out.push(role);
    }
    Ok(out)
}

async fn check_role_client(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client_id: Option<&str>,
) -> KcResult<()> {
    let Some(client_id) = client_id else {
        return Ok(());
    };
    check_not_built_in(realm, Some(client_id))?;
    if let Some(client) = state
        .oauth
        .store
        .get(client_id)
        .await
        .map_err(db("reading a client"))?
    {
        admin.check_client(state, realm, &client).await?;
        if !admin.operator
            && state
                .provider
                .oidc
                .client_policy(&client.client_id)
                .await?
                .all_organizations
        {
            return Err(KcError::forbidden());
        }
    }
    Ok(())
}

async fn create_role(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    container: &Container,
    body: Value,
) -> KcResult<(String, Uuid)> {
    check_role_client(state, admin, realm, container.client_id()).await?;
    let body = typed(Kind::Role, body)?;
    let role::Fields {
        name,
        description,
        attributes,
    } = role::fields(&body)?;
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or_else(|| KcError::bad_request("Role name is missing"))?;
    let taken = || KcError::conflict(format!("Role with name {name} already exists"));
    if matches!(container, Container::Realm) && role::membership(&name).is_some() {
        return Err(taken());
    }
    // Resolved before anything is written: a refused composite leaves no
    // role behind. `composites.client` is Keycloak's map of clientId to
    // role names (`RoleContainerResource.doCreateRole`). An unknown client
    // is skipped. A missing role of a known client is 404.
    let mut children = match body
        .get("composites")
        .and_then(|c| c.get("realm"))
        .and_then(Value::as_array)
    {
        Some(names) if !names.is_empty() => {
            admin.check_role(false, true)?;
            let named: Vec<Value> = names.iter().map(|n| json!({ "name": n })).collect();
            resolve(state, realm, Some(&Container::Realm), &Value::Array(named)).await?
        }
        _ => Vec::new(),
    };
    children.extend(composites_from_clients(state, admin, realm, &body).await?);
    check_roles(state, admin, realm, &children).await?;
    defaults(state, realm.org_id).await?;
    let id = Uuid::now_v7();
    let role = KeycloakRole {
        role_id: id,
        client_id: container.client_id().map(str::to_string),
        name: name.clone(),
        description,
        attributes: attributes.unwrap_or_else(|| json!({})),
    };
    if !state
        .keycloak()
        .create_role(realm.org_id, &role)
        .await
        .map_err(db("creating a role"))?
    {
        return Err(taken());
    }
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::RoleCreated,
            None,
            role_metadata(&role),
        )
        .await;
    add_composites(state, realm, id, &children).await?;
    Ok((name, id))
}

/// What an audit event says about a role.
fn role_metadata(role: &KeycloakRole) -> Value {
    let mut metadata = json!({ "roleId": role.role_id, "role": role.name });
    if let Some(client) = &role.client_id {
        metadata["clientId"] = json!(client);
    }
    metadata
}

fn built_in_refused() -> KcError {
    KcError::bad_request(
        "owner, admin, member and viewer are Hekatekey's membership roles and cannot be changed",
    )
}

async fn update_role(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    role: &AnyRole,
    body: Value,
) -> KcResult<()> {
    let AnyRole::Stored(row) = role else {
        return Err(built_in_refused());
    };
    check_role_client(state, admin, realm, row.client_id.as_deref()).await?;
    check_roles(state, admin, realm, std::slice::from_ref(role)).await?;
    let body = typed(Kind::Role, body)?;
    let role::Fields {
        name,
        description,
        attributes,
    } = role::fields(&body)?;
    let name = name.filter(|n| !n.is_empty()).unwrap_or(row.name.clone());
    if row.client_id.is_none() && role::membership(&name).is_some() {
        return Err(KcError::conflict(format!(
            "Role with name {name} already exists"
        )));
    }
    let updated = KeycloakRole {
        name: name.clone(),
        description: if body.contains_key("description") {
            description
        } else {
            row.description.clone()
        },
        attributes: attributes.unwrap_or_else(|| row.attributes.clone()),
        ..row.clone()
    };
    if !state
        .keycloak()
        .update_role(realm.org_id, &updated)
        .await
        .map_err(db("updating a role"))?
    {
        return Err(KcError::conflict(format!(
            "Role with name {name} already exists"
        )));
    }
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::RoleUpdated,
            None,
            role_metadata(&updated),
        )
        .await;
    Ok(())
}

async fn delete_role(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    role: &AnyRole,
) -> KcResult<()> {
    let AnyRole::Stored(row) = role else {
        return Err(built_in_refused());
    };
    // `RoleContainerResource.java:301`, `RoleByIdResource.java:136`.
    if row.role_id == default_role_id(realm.org_id) {
        return Err(KcError::bad_request(format!(
            "{} is default role of the realm and cannot be removed.",
            row.name
        )));
    }
    check_role_client(state, admin, realm, row.client_id.as_deref()).await?;
    check_roles(state, admin, realm, std::slice::from_ref(role)).await?;
    state
        .keycloak()
        .delete_role(realm.org_id, row.role_id)
        .await
        .map_err(db("deleting a role"))?;
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::RoleDeleted,
            None,
            role_metadata(row),
        )
        .await;
    Ok(())
}

/// Client roles named by `composites.client` on role create.
async fn composites_from_clients(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    body: &serde_json::Map<String, Value>,
) -> KcResult<Vec<AnyRole>> {
    let listed = match body.get("composites").and_then(|c| c.get("client")) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(KcError::bad_request(
                "composites.client is a map of clientId to role names",
            ));
        }
    };
    if listed.is_empty() {
        return Ok(Vec::new());
    }
    admin.check_role(true, true)?;
    let clients = org_clients(state, realm).await?;
    let ids = ClientIds::load(state, realm).await?;
    let providers = saml_clients::all(state, realm).await?;
    let mut out = Vec::new();
    for (public_id, names) in listed {
        let Some(names) = names.as_array() else {
            return Err(KcError::bad_request(
                "composites.client values are arrays of role names",
            ));
        };
        let Some(container) = container_for_client_id(&ids, &clients, &providers, public_id) else {
            continue;
        };
        for name in names {
            let Some(name) = name.as_str() else {
                return Err(KcError::bad_request(
                    "composites.client values are arrays of role names",
                ));
            };
            let role = match by_name(state, realm, &container, name).await {
                Ok(role) => role,
                Err(error) if error.status() == StatusCode::NOT_FOUND => {
                    return Err(KcError::not_found(format!(
                        "Client Role with name {name} does not exist"
                    )));
                }
                Err(error) => return Err(error),
            };
            out.push(role);
        }
    }
    Ok(out)
}

/// The client whose Keycloak `clientId` is `public_id`, if the realm has one.
fn container_for_client_id(
    ids: &ClientIds,
    clients: &[OAuthClient],
    providers: &[hekatekey_identity::saml::models::SamlServiceProvider],
    public_id: &str,
) -> Option<Container> {
    let internal = ids.hekatekey(public_id);
    if let Some(client) = clients.iter().find(|client| client.client_id == internal) {
        return Some(Container::Client(Box::new(client.clone())));
    }
    for provider in providers {
        let id = crate::saml::sign_in::client_id(provider.id);
        if id == internal || provider.entity_id == public_id {
            return Some(Container::Client(Box::new(saml_clients::as_client(
                provider,
            ))));
        }
    }
    None
}

fn composites_refused() -> KcError {
    KcError::not_implemented(
        "Hekatekey's membership roles (owner, admin, member, viewer) cannot be part of a composite",
    )
}

async fn children(state: &HekatekeyState, parent: Uuid) -> KcResult<Vec<RoleRow>> {
    state
        .keycloak()
        .composite_children(parent)
        .await
        .map_err(db("reading composites"))
}

async fn add_composites(
    state: &HekatekeyState,
    realm: &Realm,
    parent: Uuid,
    roles: &[AnyRole],
) -> KcResult<()> {
    for role in roles {
        let AnyRole::Stored(row) = role else {
            return Err(composites_refused());
        };
        if row.role_id == parent {
            return Err(KcError::bad_request("a role cannot contain itself"));
        }
        // No cycles: the parent must not be reachable from the child.
        if closure(state, realm.org_id, &[row.role_id])
            .await?
            .contains(&parent)
        {
            return Err(KcError::bad_request("composite roles cannot form a cycle"));
        }
        state
            .keycloak()
            .add_composite(parent, row.role_id)
            .await
            .map_err(db("adding a composite"))?;
    }
    Ok(())
}

async fn remove_composites(
    state: &HekatekeyState,
    parent: Uuid,
    roles: &[AnyRole],
) -> KcResult<()> {
    for role in roles {
        if let AnyRole::Stored(row) = role {
            state
                .keycloak()
                .remove_composite(parent, row.role_id)
                .await
                .map_err(db("removing a composite"))?;
        }
    }
    Ok(())
}

/// `ids` and every role they contain, transitively.
pub(super) async fn closure(
    state: &HekatekeyState,
    org_id: Uuid,
    ids: &[Uuid],
) -> KcResult<HashSet<Uuid>> {
    let edges = state
        .keycloak()
        .composite_edges(org_id)
        .await
        .map_err(db("reading composites"))?;
    let mut seen: HashSet<Uuid> = ids.iter().copied().collect();
    let mut queue: Vec<Uuid> = ids.to_vec();
    while let Some(id) = queue.pop() {
        for (_, child) in edges.iter().filter(|(p, _)| *p == id) {
            if seen.insert(*child) {
                queue.push(*child);
            }
        }
    }
    Ok(seen)
}

// ── mappings ─────────────────────────────────────────────────────────────

/// Whose mappings change, and in which container.
struct Target<'a> {
    holder: RoleHolder,
    container: &'a Container,
}

async fn direct(
    state: &HekatekeyState,
    org_id: Uuid,
    holder: RoleHolder,
) -> KcResult<Vec<RoleRow>> {
    defaults(state, org_id).await?;
    state
        .keycloak()
        .held_roles(org_id, holder)
        .await
        .map_err(db("reading role mappings"))
}

async fn map_roles(
    state: &HekatekeyState,
    realm: &Realm,
    holder: RoleHolder,
    roles: &[RoleRow],
    add: bool,
) -> KcResult<()> {
    for role in roles {
        state
            .keycloak()
            .set_role_mapping(realm.org_id, holder, role.role_id, add)
            .await
            .map_err(db("changing role mappings"))?;
    }
    Ok(())
}

/// The member's membership role.
pub(super) async fn membership_role(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
) -> KcResult<Role> {
    Ok(state.orgs.get_membership(realm.org_id, user_id).await?.role)
}

/// Set a member's membership role through SCIM (which keeps owners out of
/// reach).
async fn set_membership_role(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: ClientContext,
    user_id: Uuid,
    role: Role,
) -> KcResult<()> {
    let record = record(state, realm.org_id, &user_id.to_string()).await?;
    let ctx = admin.scim(state, realm, client).await?;
    let mut operations = Vec::new();
    if record.provisioned.is_none() {
        operations
            .push(json!({ "op": "replace", "path": "userName", "value": record.user_name() }));
    }
    operations.push(json!({ "op": "replace", "path": "roles", "value": [{ "value": role.as_str(), "primary": true }] }));
    service::patch_user(
        &ctx,
        &user_id.to_string(),
        &json!({ "schemas": [PATCH_OP], "Operations": operations }),
        None,
    )
    .await?;
    Ok(())
}

pub(super) fn split(roles: Vec<AnyRole>) -> (Vec<Role>, Vec<RoleRow>) {
    let mut built_in = Vec::new();
    let mut stored = Vec::new();
    for role in roles {
        match role {
            AnyRole::BuiltIn(r) => built_in.push(r),
            AnyRole::Stored(row) => stored.push(row),
        }
    }
    (built_in, stored)
}

/// The group and its ancestors.
async fn group_chain(state: &HekatekeyState, org_id: Uuid, group_id: Uuid) -> KcResult<Vec<Uuid>> {
    let groups = state.storage.groups.list_groups_for_org(org_id).await?;
    let mut chain = vec![group_id];
    let mut current = groups
        .iter()
        .find(|g| g.group_id == group_id)
        .and_then(|g| g.parent_group_id);
    while let Some(id) = current {
        if chain.contains(&id) || chain.len() > 64 {
            break;
        }
        chain.push(id);
        current = groups
            .iter()
            .find(|g| g.group_id == id)
            .and_then(|g| g.parent_group_id);
    }
    Ok(chain)
}

/// The roles a member of `group_id` or any of its descendant sub-groups gets
/// (including inherited ancestor roles and composites).
pub(super) async fn group_subtree_grants(
    state: &HekatekeyState,
    org_id: Uuid,
    group_id: Uuid,
) -> KcResult<HashSet<Uuid>> {
    let groups = state.storage.groups.list_groups_for_org(org_id).await?;
    let parent_of: HashMap<Uuid, Option<Uuid>> = groups
        .iter()
        .map(|g| (g.group_id, g.parent_group_id))
        .collect();
    let mut seen = HashSet::new();
    let mut cursor = Some(group_id);
    while let Some(id) = cursor {
        if !seen.insert(id) {
            break;
        }
        cursor = parent_of.get(&id).copied().flatten();
    }
    let mut queue = vec![group_id];
    while let Some(parent) = queue.pop() {
        for group in &groups {
            if group.parent_group_id == Some(parent) && seen.insert(group.group_id) {
                queue.push(group.group_id);
            }
        }
    }
    let mut ids = Vec::new();
    for id in seen {
        ids.extend(
            direct(state, org_id, RoleHolder::Group(id))
                .await?
                .into_iter()
                .map(|r| r.role_id),
        );
    }
    closure(state, org_id, &ids).await
}

/// The roles a member of the group gets: its own and its parents', with
/// their composites.
pub(super) async fn group_grants(
    state: &HekatekeyState,
    org_id: Uuid,
    group_id: Uuid,
) -> KcResult<HashSet<Uuid>> {
    let mut ids = Vec::new();
    for id in group_chain(state, org_id, group_id).await? {
        ids.extend(
            direct(state, org_id, RoleHolder::Group(id))
                .await?
                .into_iter()
                .map(|r| r.role_id),
        );
    }
    closure(state, org_id, &ids).await
}

/// Whether a role, itself or through its composites, administers the realm.
pub(crate) async fn role_administers(
    state: &HekatekeyState,
    org_id: Uuid,
    role_id: Uuid,
) -> Result<bool, crate::ApiError> {
    if state.storage.keycloak.is_none() {
        return Err(crate::ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "this storage does not say which roles administer the realm",
        ));
    }
    let grants = closure(state, org_id, &[role_id])
        .await
        .map_err(|e| crate::ApiError::new(e.status(), e.message()))?;
    Ok(!AdminRoles::among(org_id, &grants).is_empty())
}

/// Whether a member of the group administers the realm, in whole or part.
pub(crate) async fn group_administers(
    state: &HekatekeyState,
    org_id: Uuid,
    group_id: Uuid,
) -> Result<bool, crate::ApiError> {
    if state.storage.keycloak.is_none() {
        // Not `false`: nobody could tell.
        return Err(crate::ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "this storage does not say which groups administer the realm",
        ));
    }
    let grants = group_grants(state, org_id, group_id)
        .await
        .map_err(|e| crate::ApiError::new(e.status(), e.message()))?;
    Ok(!AdminRoles::among(org_id, &grants).is_empty())
}

/// Refuse roles that hold, themselves or through composites, an admin role
/// the caller does not.
async fn check_roles(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    roles: &[AnyRole],
) -> KcResult<()> {
    let ids: Vec<Uuid> = roles.iter().map(|r| r.id(realm.org_id)).collect();
    if ids.is_empty() {
        return Ok(());
    }
    admin.check_grants(realm, &closure(state, realm.org_id, &ids).await?)
}

async fn group_id(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<Uuid> {
    let not_found = || KcError::not_found("Could not find group by id");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    state
        .storage
        .groups
        .get_group(realm.org_id, id)
        .await
        .map_err(|e| {
            if e.is_not_found() {
                not_found()
            } else {
                KcError::internal("loading a group", e)
            }
        })
        .map(|g| g.group_id)
}

/// A holder's mappings in `container`.
async fn holder_mappings(
    state: &HekatekeyState,
    realm: &Realm,
    holder: RoleHolder,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let mut roles = Vec::new();
    if let (RoleHolder::User(user_id), Container::Realm) = (holder, container) {
        roles.push(AnyRole::BuiltIn(
            membership_role(state, realm, user_id).await?,
        ));
    }
    roles.extend(
        direct(state, realm.org_id, holder)
            .await?
            .into_iter()
            .filter(|r| r.client_id.as_deref() == container.client_id())
            .map(AnyRole::Stored),
    );
    Ok(roles)
}

/// The client roles among `stored`, by `clientId`, as `clientMappings`
/// shows them.
pub(super) async fn client_mappings(
    state: &HekatekeyState,
    realm: &Realm,
    stored: &[RoleRow],
) -> KcResult<BTreeMap<String, Value>> {
    let mut clients = org_clients(state, realm).await?;
    clients.extend(
        saml_clients::all(state, realm)
            .await?
            .iter()
            .map(saml_clients::as_client),
    );
    let ids = ClientIds::load(state, realm).await?;
    let mut by_client: BTreeMap<String, Value> = BTreeMap::new();
    for client in clients {
        let rows: Vec<AnyRole> = stored
            .iter()
            .filter(|r| r.client_id.as_deref() == Some(client.client_id.as_str()))
            .cloned()
            .map(AnyRole::Stored)
            .collect();
        if rows.is_empty() {
            continue;
        }
        let keycloak_id = ids.of(&client.client_id);
        by_client.insert(
            keycloak_id.to_string(),
            json!({
                "id": client_uuid(&client.client_id),
                "client": keycloak_id,
                "mappings": render(state, realm, &rows).await?
            }),
        );
    }
    Ok(by_client)
}

/// `{"realmMappings": [...], "clientMappings": {...}}`.
async fn all_mappings(
    state: &HekatekeyState,
    realm: &Realm,
    holder: RoleHolder,
) -> KcResult<Value> {
    let realm_roles = holder_mappings(state, realm, holder, &Container::Realm).await?;
    let mut result = json!({ "realmMappings": render(state, realm, &realm_roles).await? });
    let stored = direct(state, realm.org_id, holder).await?;
    let by_client = client_mappings(state, realm, &stored).await?;
    if !by_client.is_empty() {
        result["clientMappings"] = json!(by_client);
    }
    Ok(result)
}

/// `realmRoles` (names) and `clientRoles` (client id to names) of a group.
pub(super) async fn group_role_view(
    state: &HekatekeyState,
    realm: &Realm,
    group_id: Uuid,
) -> KcResult<(Value, Value)> {
    let rows = direct(state, realm.org_id, RoleHolder::Group(group_id)).await?;
    let realm_roles: Vec<&str> = rows
        .iter()
        .filter(|r| r.client_id.is_none())
        .map(|r| r.name.as_str())
        .collect();
    let ids = ClientIds::load(state, realm).await?;
    let mut clients: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for row in &rows {
        if let Some(client) = &row.client_id {
            clients
                .entry(ids.of(client))
                .or_default()
                .push(row.name.as_str());
        }
    }
    Ok((json!(realm_roles), json!(clients)))
}

async fn change_mappings(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: ClientContext,
    target: Target<'_>,
    body: &Value,
    add: bool,
) -> KcResult<()> {
    let Target { holder, container } = target;
    admin.check_user(state, realm, holder).await?;
    let roles = resolve(state, realm, Some(container), body).await?;
    check_roles(state, admin, realm, &roles).await?;
    let (built_in, stored) = split(roles);
    if add {
        if let RoleHolder::Group(group_id) = holder {
            if !stored.is_empty() {
                let added_ids: Vec<Uuid> = stored.iter().map(|r| r.role_id).collect();
                let added_grants = closure(state, realm.org_id, &added_ids).await?;
                if !AdminRoles::among(realm.org_id, &added_grants).is_empty()
                    && super::groups::subtree_contains_default_group(state, realm.org_id, group_id)
                        .await?
                {
                    admin.check_vouching()?;
                }
            }
        }
    }
    if !built_in.is_empty() {
        let user_id = match holder {
            RoleHolder::User(user_id) => user_id,
            RoleHolder::ServiceAccount(_) => {
                return Err(KcError::bad_request(
                    "owner, admin, member and viewer are held by members: a service account \
                     administers the realm with the roles of the realm-management client",
                ))
            }
            RoleHolder::Group(_) => {
                return Err(KcError::not_implemented(
                    "Hekatekey's membership roles are held by members, not groups",
                ))
            }
        };
        admin.check_membership_roles(&built_in)?;
        let current = membership_role(state, realm, user_id).await?;
        let wanted = if add {
            match built_in.as_slice() {
                [one] => Some(*one),
                _ => {
                    return Err(KcError::bad_request(
                        "a member holds exactly one of owner, admin, member and viewer",
                    ))
                }
            }
        } else if built_in.contains(&current) {
            if current == Role::Member {
                return Err(KcError::bad_request(
                    "a member holds exactly one of owner, admin, member and viewer: map \
                     another instead of removing member",
                ));
            }
            Some(Role::Member)
        } else {
            None
        };
        if let Some(wanted) = wanted.filter(|w| *w != current) {
            set_membership_role(state, admin, realm, client, user_id, wanted).await?;
        }
    }
    map_roles(state, realm, holder, &stored, add).await?;
    if stored.is_empty() {
        return Ok(());
    }
    let mut metadata = json!({
        "roles": stored.iter().map(|role| role.name.as_str()).collect::<Vec<_>>(),
    });
    if let Some(client) = container.client_id() {
        metadata["clientId"] = json!(client);
    }
    let user = match holder {
        RoleHolder::User(user) | RoleHolder::ServiceAccount(user) => Some(user),
        RoleHolder::Group(group) => {
            metadata["groupId"] = json!(group);
            None
        }
    };
    let event_type = if add {
        AuditEventType::RoleMappingsAdded
    } else {
        AuditEventType::RoleMappingsRemoved
    };
    admin
        .audit(state, realm.org_id, event_type, user, metadata)
        .await;
    Ok(())
}

// ── handlers: user mappings ──────────────────────────────────────────────

pub(super) async fn user_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let holder = account(&state, realm.org_id, &id).await?.holder();
    Ok(Json(all_mappings(&state, &realm, holder).await?))
}

async fn user_in_container(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    client: Option<&str>,
) -> KcResult<(Realm, RoleHolder, Container)> {
    let realm = admin.realm(state, realm).await?;
    let user = account(state, realm.org_id, id).await?.holder();
    let container = match client {
        None => Container::Realm,
        Some(raw) => Container::Client(Box::new(any_client_by_uuid(state, &realm, raw).await?)),
    };
    Ok((realm, user, container))
}

async fn list_holder(
    state: &HekatekeyState,
    realm: &Realm,
    holder: RoleHolder,
    container: &Container,
) -> KcResult<Json<Value>> {
    let roles = holder_mappings(state, realm, holder, container).await?;
    Ok(Json(Value::Array(render(state, realm, &roles).await?)))
}

async fn effective(
    state: &HekatekeyState,
    realm: &Realm,
    user: RoleHolder,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    defaults(state, realm.org_id).await?;
    let held = match user {
        RoleHolder::User(id) | RoleHolder::ServiceAccount(id) => state
            .keycloak()
            .effective_roles(realm.org_id, id)
            .await
            .map_err(db("reading role mappings"))?,
        RoleHolder::Group(id) => group_grants(state, realm.org_id, id).await?,
    };
    let mut roles = Vec::new();
    if let (Container::Realm, RoleHolder::User(id)) = (container, user) {
        roles.push(AnyRole::BuiltIn(membership_role(state, realm, id).await?));
    }
    roles.extend(
        stored_roles(state, realm.org_id, container)
            .await?
            .into_iter()
            .filter(|r| held.contains(&r.role_id))
            .map(AnyRole::Stored),
    );
    Ok(roles)
}

/// The roles of `container` the caller could still map to `user`.
async fn available(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    user: RoleHolder,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let held: HashSet<Uuid> = effective(state, realm, user, container)
        .await?
        .iter()
        .map(|r| r.id(realm.org_id))
        .collect();
    let mut roles = Vec::new();
    for role in container_roles(state, realm, container).await? {
        let mappable = match &role {
            AnyRole::BuiltIn(built_in) => {
                matches!(user, RoleHolder::User(_))
                    && admin.check_membership_roles(&[*built_in]).is_ok()
            }
            AnyRole::Stored(_) => check_roles(state, admin, realm, std::slice::from_ref(&role))
                .await
                .is_ok(),
        };
        if mappable && !held.contains(&role.id(realm.org_id)) {
            roles.push(role);
        }
    }
    Ok(roles)
}

pub(super) async fn user_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    list_holder(&state, &realm, user, &container).await
}

pub(super) async fn user_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    list_holder(&state, &realm, user, &container).await
}

pub(super) async fn user_realm_effective(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    let roles = effective(&state, &realm, user, &container).await?;
    Ok(Json(Value::Array(render(&state, &realm, &roles).await?)))
}

pub(super) async fn user_client_effective(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    let roles = effective(&state, &realm, user, &container).await?;
    Ok(Json(Value::Array(render(&state, &realm, &roles).await?)))
}

pub(super) async fn user_realm_available(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    let roles = available(&state, &admin, &realm, user, &container).await?;
    Ok(Json(Value::Array(render(&state, &realm, &roles).await?)))
}

pub(super) async fn user_client_available(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    let roles = available(&state, &admin, &realm, user, &container).await?;
    Ok(Json(Value::Array(render(&state, &realm, &roles).await?)))
}

pub(super) async fn add_user_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        client,
        Target {
            holder: user,
            container: &container,
        },
        &body,
        true,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_user_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        client,
        Target {
            holder: user,
            container: &container,
        },
        &body,
        false,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_user_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, client)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        context,
        Target {
            holder: user,
            container: &container,
        },
        &body,
        true,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_user_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, client)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        context,
        Target {
            holder: user,
            container: &container,
        },
        &body,
        false,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── handlers: group mappings ─────────────────────────────────────────────

async fn group_in_container(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    client: Option<&str>,
) -> KcResult<(Realm, Uuid, Container)> {
    let realm = admin.realm(state, realm).await?;
    let group = group_id(state, &realm, id).await?;
    let container = match client {
        None => Container::Realm,
        Some(raw) => Container::Client(Box::new(any_client_by_uuid(state, &realm, raw).await?)),
    };
    Ok((realm, group, container))
}

pub(super) async fn group_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let group = group_id(&state, &realm, &id).await?;
    Ok(Json(
        all_mappings(&state, &realm, RoleHolder::Group(group)).await?,
    ))
}

pub(super) async fn group_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, group, container) = group_in_container(&state, &admin, &realm, &id, None).await?;
    list_holder(&state, &realm, RoleHolder::Group(group), &container).await
}

pub(super) async fn group_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, group, container) =
        group_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    list_holder(&state, &realm, RoleHolder::Group(group), &container).await
}

pub(super) async fn add_group_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, group, container) = group_in_container(&state, &admin, &realm, &id, None).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        client,
        Target {
            holder: RoleHolder::Group(group),
            container: &container,
        },
        &body,
        true,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_group_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, group, container) = group_in_container(&state, &admin, &realm, &id, None).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        client,
        Target {
            holder: RoleHolder::Group(group),
            container: &container,
        },
        &body,
        false,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn add_group_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, client)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, group, container) =
        group_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        context,
        Target {
            holder: RoleHolder::Group(group),
            container: &container,
        },
        &body,
        true,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn remove_group_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, client)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let (realm, group, container) =
        group_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    change_mappings(
        &state,
        &admin,
        &realm,
        context,
        Target {
            holder: RoleHolder::Group(group),
            container: &container,
        },
        &body,
        false,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── handlers: roles ──────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
pub(super) struct RoleQuery {
    search: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
}

/// `GET /roles/{name}/groups`: `first` and `max` page the list, and
/// `briefRepresentation` defaults to the short form.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct RoleGroupQuery {
    first: Option<i64>,
    max: Option<i64>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    brief_representation: Option<bool>,
}

async fn list_in(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
    q: &RoleQuery,
) -> KcResult<Json<Value>> {
    let term = q.search.as_deref().map(search_term);
    let roles: Vec<AnyRole> = container_roles(state, realm, container)
        .await?
        .into_iter()
        .filter(|r| {
            let name = match r {
                AnyRole::BuiltIn(b) => b.as_str().to_string(),
                AnyRole::Stored(row) => row.name.to_lowercase(),
            };
            term.as_deref().is_none_or(|t| name.contains(t))
        })
        .collect();
    let rendered = render(state, realm, &roles).await?;
    Ok(Json(Value::Array(page(rendered, q.first, q.max))))
}

async fn client_container(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<Container> {
    Ok(Container::Client(Box::new(
        any_client_by_uuid(state, realm, raw).await?,
    )))
}

pub(super) async fn list_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<RoleQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    list_in(&state, &realm, &Container::Realm, &q).await
}

pub(super) async fn list_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<RoleQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    list_in(&state, &realm, &container, &q).await
}

fn name_path(name: &str) -> String {
    name.replace('%', "%25")
        .replace('/', "%2F")
        .replace(' ', "%20")
}

pub(super) async fn create_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let (name, _) = create_role(&state, &admin, &realm, &Container::Realm, body).await?;
    Ok(created(
        &state,
        &format!("/admin/realms/{}/roles/{}", realm.name, name_path(&name)),
    )
    .await)
}

pub(super) async fn create_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let (name, _) = create_role(&state, &admin, &realm, &container, body).await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/clients/{id}/roles/{}",
            realm.name,
            name_path(&name)
        ),
    )
    .await)
}

async fn one(state: &HekatekeyState, realm: &Realm, role: &AnyRole) -> KcResult<Json<Value>> {
    let rendered = render(state, realm, std::slice::from_ref(role)).await?;
    Ok(Json(rendered.into_iter().next().unwrap_or(Value::Null)))
}

pub(super) async fn get_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    one(&state, &realm, &role).await
}

pub(super) async fn get_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    one(&state, &realm, &role).await
}

pub(super) async fn get_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), false)?;
    one(&state, &realm, &role).await
}

pub(super) async fn update_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    update_role(&state, &admin, &realm, &role, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn update_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    update_role(&state, &admin, &realm, &role, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn update_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), true)?;
    update_role(&state, &admin, &realm, &role, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    delete_role(&state, &admin, &realm, &role).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_client(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    delete_role(&state, &admin, &realm, &role).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), true)?;
    delete_role(&state, &admin, &realm, &role).await?;
    Ok(StatusCode::NO_CONTENT)
}

// composites

async fn list_composites(
    state: &HekatekeyState,
    realm: &Realm,
    role: &AnyRole,
) -> KcResult<Json<Value>> {
    let rows = match role {
        AnyRole::BuiltIn(_) => Vec::new(),
        AnyRole::Stored(row) => children(state, row.role_id).await?,
    };
    let roles: Vec<AnyRole> = rows.into_iter().map(AnyRole::Stored).collect();
    Ok(Json(Value::Array(render(state, realm, &roles).await?)))
}

async fn change_composites(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    role: &AnyRole,
    body: &Value,
    add: bool,
) -> KcResult<StatusCode> {
    let AnyRole::Stored(row) = role else {
        return Err(composites_refused());
    };
    check_role_client(state, admin, realm, row.client_id.as_deref()).await?;
    check_roles(state, admin, realm, std::slice::from_ref(role)).await?;
    let roles = resolve(state, realm, None, body).await?;
    check_roles(state, admin, realm, &roles).await?;
    if add {
        let added_ids: Vec<Uuid> = roles
            .iter()
            .filter_map(|r| match r {
                AnyRole::Stored(s) => Some(s.role_id),
                AnyRole::BuiltIn(_) => None,
            })
            .collect();
        if !added_ids.is_empty() {
            let added_grants = closure(state, realm.org_id, &added_ids).await?;
            if !AdminRoles::among(realm.org_id, &added_grants).is_empty() {
                let mut protected_roots = vec![default_role_id(realm.org_id)];
                for dg in super::groups::default_group_ids(state, realm.org_id).await? {
                    for gid in group_chain(state, realm.org_id, dg).await? {
                        protected_roots.extend(
                            direct(state, realm.org_id, RoleHolder::Group(gid))
                                .await?
                                .into_iter()
                                .map(|r| r.role_id),
                        );
                    }
                }
                let protected = closure(state, realm.org_id, &protected_roots).await?;
                if protected.contains(&row.role_id) {
                    admin.check_vouching()?;
                }
            }
        }
        add_composites(state, realm, row.role_id, &roles).await?;
    } else {
        remove_composites(state, row.role_id, &roles).await?;
    }
    let mut metadata = role_metadata(row);
    metadata["composites"] = json!(if add { "added" } else { "removed" });
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::RoleUpdated,
            None,
            metadata,
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn realm_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    list_composites(&state, &realm, &role).await
}

pub(super) async fn client_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    list_composites(&state, &realm, &role).await
}

pub(super) async fn composites_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), false)?;
    list_composites(&state, &realm, &role).await
}

pub(super) async fn add_realm_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    change_composites(&state, &admin, &realm, &role, &body, true).await
}

pub(super) async fn remove_realm_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    change_composites(&state, &admin, &realm, &role, &body, false).await
}

pub(super) async fn add_client_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    change_composites(&state, &admin, &realm, &role, &body, true).await
}

pub(super) async fn remove_client_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    change_composites(&state, &admin, &realm, &role, &body, false).await
}

pub(super) async fn add_composites_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), true)?;
    change_composites(&state, &admin, &realm, &role, &body, true).await
}

pub(super) async fn remove_composites_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    admin.check_role(role.of_client(), true)?;
    change_composites(&state, &admin, &realm, &role, &body, false).await
}

// users of a role

async fn role_users(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    role: &AnyRole,
    q: &RoleQuery,
) -> KcResult<Json<Value>> {
    if !admin.sees_users() {
        return Ok(Json(json!([])));
    }
    let records = all_records(state, realm.org_id).await?;
    let mut service = Vec::new();
    let holders: Vec<_> = match role {
        AnyRole::BuiltIn(r) => {
            let members = state.orgs.list_members(realm.org_id).await?;
            records
                .into_iter()
                .filter(|rec| {
                    members
                        .iter()
                        .any(|m| m.user_id == rec.user_id && m.role == *r)
                })
                .collect()
        }
        AnyRole::Stored(row) => {
            let ids = state
                .keycloak()
                .role_members(realm.org_id, row.role_id)
                .await
                .map_err(db("reading role holders"))?;
            let clients = ClientIds::load(state, realm).await?;
            for account in service_accounts::all(state, realm).await? {
                if ids.contains(&account.user_id) {
                    service.push(service_accounts::representation(&account, &clients));
                }
            }
            records
                .into_iter()
                .filter(|rec| ids.contains(&rec.user_id))
                .collect()
        }
    };
    let mut users = representations(state, realm.org_id, &holders).await?;
    users.extend(service);
    Ok(Json(Value::Array(page(
        users,
        q.first,
        q.max.or(Some(100)),
    ))))
}

pub(super) async fn realm_role_users(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Query(q): Query<RoleQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    role_users(&state, &admin, &realm, &role, &q).await
}

pub(super) async fn client_role_users(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, name)): Path<(String, String, String)>,
    Query(q): Query<RoleQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let container = client_container(&state, &realm, &id).await?;
    let role = by_name(&state, &realm, &container, &name).await?;
    role_users(&state, &admin, &realm, &role, &q).await
}

/// The groups that hold `role` directly, in Keycloak's group order (name,
/// then path). A parent mapping or a composite does not count.
async fn groups_holding(
    state: &HekatekeyState,
    realm: &Realm,
    role: &AnyRole,
    brief: bool,
) -> KcResult<Vec<Value>> {
    let wanted = role.id(realm.org_id);
    let paths = super::groups::group_paths(state, realm.org_id).await?;
    let attributes = if brief {
        None
    } else {
        Some(
            state
                .keycloak()
                .group_attributes(realm.org_id)
                .await
                .map_err(db("reading group attributes"))?,
        )
    };
    let mut holders = Vec::new();
    for (path, group) in &paths {
        let rows = direct(state, realm.org_id, RoleHolder::Group(group.group_id)).await?;
        if !rows.iter().any(|row| row.role_id == wanted) {
            continue;
        }
        let mut value = group_holding(group, path);
        if !brief {
            let (realm_roles, client_roles) = group_role_view(state, realm, group.group_id).await?;
            value["realmRoles"] = realm_roles;
            value["clientRoles"] = client_roles;
            value["attributes"] = attributes
                .as_ref()
                .and_then(|all| all.get(&group.group_id).cloned())
                .unwrap_or_else(|| json!({}));
        }
        holders.push(value);
    }
    holders.sort_by(|left, right| {
        left["name"]
            .as_str()
            .unwrap_or("")
            .cmp(right["name"].as_str().unwrap_or(""))
            .then_with(|| {
                left["path"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(right["path"].as_str().unwrap_or(""))
            })
    });
    Ok(holders)
}

/// Keycloak's brief group on this route: id, name, path, and parent when
/// there is one. Roles and attributes stay off until the caller asks.
fn group_holding(group: &Group, path: &str) -> Value {
    let mut value = json!({
        "id": group.group_id,
        "name": group.name,
        "path": path,
    });
    if let Some(parent) = group.parent_group_id {
        value["parentId"] = json!(parent);
    }
    value
}

pub(super) async fn realm_role_groups(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Query(q): Query<RoleGroupQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    if !admin.sees_users() {
        return Ok(Json(json!([])));
    }
    let brief = q.brief_representation.unwrap_or(true);
    let holders = groups_holding(&state, &realm, &role, brief).await?;
    // Keycloak's default page is 100. A negative `max` is unbounded.
    Ok(Json(Value::Array(page(
        holders,
        q.first,
        q.max.or(Some(100)),
    ))))
}
