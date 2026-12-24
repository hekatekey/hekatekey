//! Realm roles, client roles, composites and role mappings.
//!
//! Hekatekey's membership roles are realm roles of every realm: `owner`,
//! `admin`, `member` and `viewer`. They cannot be created, renamed,
//! deleted, mapped to groups or made part of a composite; a member holds
//! exactly one, and mapping another to them changes their membership role
//! (owners stay out of reach, as with SCIM). Every other role is stored in
//! `hekatekey_keycloak_roles`.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::Role;
use hekatekey_postgres::PgGroupStore;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, client_uuid, org_clients, ClientIds};
use super::users::{all_records, record, representations};
use super::{created, db, object, page, search_term, Admin, KcError, KcResult, Realm};
use crate::auth::login_hardening::ClientContext;
use crate::scim::service;
use crate::HekatekeyState;

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// Hekatekey's membership roles, most privileged first.
const BUILT_IN: [Role; 4] = [Role::Owner, Role::Admin, Role::Member, Role::Viewer];

const ROLE_NAMESPACE: Uuid = Uuid::from_u128(0x2c4e_6a8b_0d1f_4a3c_8e5b_7d9f_1b3d_0a02);

fn built_in_id(org_id: Uuid, role: Role) -> Uuid {
    let mut name = org_id.as_bytes().to_vec();
    name.extend_from_slice(role.as_str().as_bytes());
    Uuid::new_v5(&ROLE_NAMESPACE, &name)
}

fn built_in_named(name: &str) -> Option<Role> {
    BUILT_IN.into_iter().find(|r| r.as_str() == name)
}

/// A stored role.
#[derive(Clone, Debug)]
pub(super) struct RoleRow {
    role_id: Uuid,
    client_id: Option<String>,
    name: String,
    description: Option<String>,
    attributes: Value,
}

/// A role of a realm or client.
#[derive(Clone, Debug)]
enum AnyRole {
    BuiltIn(Role),
    Stored(RoleRow),
}

impl AnyRole {
    fn id(&self, org_id: Uuid) -> Uuid {
        match self {
            AnyRole::BuiltIn(role) => built_in_id(org_id, *role),
            AnyRole::Stored(row) => row.role_id,
        }
    }
}

/// Where a role lives.
#[derive(Clone)]
enum Container {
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

// ── storage ──────────────────────────────────────────────────────────────

type RoleTuple = (Uuid, Option<String>, String, Option<String>, Value);

fn rows(tuples: Vec<RoleTuple>) -> Vec<RoleRow> {
    tuples
        .into_iter()
        .map(
            |(role_id, client_id, name, description, attributes)| RoleRow {
                role_id,
                client_id,
                name,
                description,
                attributes,
            },
        )
        .collect()
}

const COLUMNS: &str = "role_id, client_id, name, description, attributes";

async fn stored_roles(
    state: &HekatekeyState,
    org_id: Uuid,
    container: &Container,
) -> KcResult<Vec<RoleRow>> {
    sqlx::query_as::<_, RoleTuple>(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_roles \
         WHERE org_id = $1 AND client_id IS NOT DISTINCT FROM $2 ORDER BY name"
    ))
    .bind(org_id)
    .bind(container.client_id())
    .fetch_all(&state.pool)
    .await
    .map_err(db("listing roles"))
    .map(rows)
}

async fn all_stored(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<RoleRow>> {
    sqlx::query_as::<_, RoleTuple>(&format!(
        "SELECT {COLUMNS} FROM hekatekey_keycloak_roles WHERE org_id = $1"
    ))
    .bind(org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db("listing roles"))
    .map(rows)
}

/// Ids of the roles (among `ids`) that have composites.
async fn composites_among(state: &HekatekeyState, ids: &[Uuid]) -> KcResult<HashSet<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT parent_id FROM hekatekey_keycloak_role_composites WHERE parent_id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&state.pool)
    .await
    .map_err(db("reading composites"))?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

async fn render(state: &HekatekeyState, realm: &Realm, roles: &[AnyRole]) -> KcResult<Vec<Value>> {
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
async fn container_roles(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let mut roles: Vec<AnyRole> = match container {
        Container::Realm => BUILT_IN.into_iter().map(AnyRole::BuiltIn).collect(),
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

async fn by_name(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
    name: &str,
) -> KcResult<AnyRole> {
    if matches!(container, Container::Realm) {
        if let Some(role) = built_in_named(name) {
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

async fn by_id(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<AnyRole> {
    let id = Uuid::parse_str(raw).map_err(|_| role_not_found())?;
    if let Some(role) = BUILT_IN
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
        if let (Some(container), AnyRole::Stored(row)) = (container, &role) {
            if row.client_id.as_deref() != container.client_id() {
                return Err(role_not_found());
            }
        }
        out.push(role);
    }
    Ok(out)
}

fn representation_fields(
    body: &Map<String, Value>,
) -> KcResult<(Option<String>, Option<String>, Option<Value>)> {
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_string);
    let description = body
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string);
    let attributes = match body.get("attributes") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(Value::Object(map.clone())),
        Some(_) => {
            return Err(KcError::bad_request(
                "attributes is an object of names to lists of values",
            ))
        }
    };
    Ok((name, description, attributes))
}

async fn create_role(
    state: &HekatekeyState,
    realm: &Realm,
    container: &Container,
    body: Value,
) -> KcResult<(String, Uuid)> {
    let body = object(body)?;
    let (name, description, attributes) = representation_fields(&body)?;
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or_else(|| KcError::bad_request("Role name is missing"))?;
    let taken = || KcError::conflict(format!("Role with name {name} already exists"));
    if matches!(container, Container::Realm) && built_in_named(&name).is_some() {
        return Err(taken());
    }
    let id = Uuid::now_v7();
    let result = sqlx::query(
        "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name, description, attributes) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(realm.org_id)
    .bind(container.client_id())
    .bind(&name)
    .bind(&description)
    .bind(attributes.unwrap_or_else(|| json!({})))
    .execute(&state.pool)
    .await;
    match result {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Err(taken()),
        Err(e) => return Err(KcError::internal("creating a role", e)),
    }
    if let Some(Value::Array(children)) =
        body.get("composites")
            .and_then(|c| c.get("realm"))
            .map(|r| {
                Value::Array(
                    r.as_array()
                        .map(|names| names.iter().map(|n| json!({ "name": n })).collect())
                        .unwrap_or_default(),
                )
            })
    {
        if !children.is_empty() {
            let children = resolve(
                state,
                realm,
                Some(&Container::Realm),
                &Value::Array(children),
            )
            .await?;
            add_composites(state, realm, id, &children).await?;
        }
    }
    Ok((name, id))
}

fn built_in_refused() -> KcError {
    KcError::bad_request(
        "owner, admin, member and viewer are Hekatekey's membership roles and cannot be changed",
    )
}

async fn update_role(
    state: &HekatekeyState,
    realm: &Realm,
    role: &AnyRole,
    body: Value,
) -> KcResult<()> {
    let AnyRole::Stored(row) = role else {
        return Err(built_in_refused());
    };
    let body = object(body)?;
    let (name, description, attributes) = representation_fields(&body)?;
    let name = name.filter(|n| !n.is_empty()).unwrap_or(row.name.clone());
    if row.client_id.is_none() && built_in_named(&name).is_some() {
        return Err(KcError::conflict(format!(
            "Role with name {name} already exists"
        )));
    }
    let result = sqlx::query(
        "UPDATE hekatekey_keycloak_roles SET name = $3, description = $4, attributes = $5 \
         WHERE org_id = $1 AND role_id = $2",
    )
    .bind(realm.org_id)
    .bind(row.role_id)
    .bind(&name)
    .bind(if body.contains_key("description") {
        description
    } else {
        row.description.clone()
    })
    .bind(attributes.unwrap_or_else(|| row.attributes.clone()))
    .execute(&state.pool)
    .await;
    match result {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(KcError::conflict(
            format!("Role with name {name} already exists"),
        )),
        Err(e) => Err(KcError::internal("updating a role", e)),
    }
}

async fn delete_role(state: &HekatekeyState, realm: &Realm, role: &AnyRole) -> KcResult<()> {
    let AnyRole::Stored(row) = role else {
        return Err(built_in_refused());
    };
    sqlx::query("DELETE FROM hekatekey_keycloak_roles WHERE org_id = $1 AND role_id = $2")
        .bind(realm.org_id)
        .bind(row.role_id)
        .execute(&state.pool)
        .await
        .map_err(db("deleting a role"))?;
    Ok(())
}

fn composites_refused() -> KcError {
    KcError::not_implemented(
        "Hekatekey's membership roles (owner, admin, member, viewer) cannot be part of a composite",
    )
}

async fn children(state: &HekatekeyState, parent: Uuid) -> KcResult<Vec<RoleRow>> {
    sqlx::query_as::<_, RoleTuple>(&format!(
        "SELECT {} FROM hekatekey_keycloak_roles r JOIN hekatekey_keycloak_role_composites c \
         ON c.child_id = r.role_id WHERE c.parent_id = $1 ORDER BY r.name",
        COLUMNS
            .split(", ")
            .map(|c| format!("r.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .bind(parent)
    .fetch_all(&state.pool)
    .await
    .map_err(db("reading composites"))
    .map(rows)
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
        if closure(state, realm, &[row.role_id])
            .await?
            .contains(&parent)
        {
            return Err(KcError::bad_request("composite roles cannot form a cycle"));
        }
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(parent)
        .bind(row.role_id)
        .execute(&state.pool)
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
            sqlx::query(
                "DELETE FROM hekatekey_keycloak_role_composites WHERE parent_id = $1 AND child_id = $2",
            )
            .bind(parent)
            .bind(row.role_id)
            .execute(&state.pool)
            .await
            .map_err(db("removing a composite"))?;
        }
    }
    Ok(())
}

/// `ids` and every role they contain, transitively.
async fn closure(state: &HekatekeyState, realm: &Realm, ids: &[Uuid]) -> KcResult<HashSet<Uuid>> {
    let edges: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT c.parent_id, c.child_id FROM hekatekey_keycloak_role_composites c \
         JOIN hekatekey_keycloak_roles r ON r.role_id = c.parent_id WHERE r.org_id = $1",
    )
    .bind(realm.org_id)
    .fetch_all(&state.pool)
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

/// Who holds roles: a member or a group.
#[derive(Clone, Copy)]
enum Holder {
    User(Uuid),
    Group(Uuid),
}

/// Whose mappings change, and in which container.
struct Target<'a> {
    holder: Holder,
    container: &'a Container,
}

async fn direct(state: &HekatekeyState, holder: Holder) -> KcResult<Vec<RoleRow>> {
    let (table, column, id) = match holder {
        Holder::User(id) => ("hekatekey_keycloak_user_roles", "user_id", id),
        Holder::Group(id) => ("hekatekey_keycloak_group_roles", "group_id", id),
    };
    let columns = COLUMNS
        .split(", ")
        .map(|c| format!("r.{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    sqlx::query_as::<_, RoleTuple>(&format!(
        "SELECT {columns} FROM hekatekey_keycloak_roles r JOIN {table} m ON m.role_id = r.role_id \
         WHERE m.{column} = $1 ORDER BY r.name"
    ))
    .bind(id)
    .fetch_all(&state.pool)
    .await
    .map_err(db("reading role mappings"))
    .map(rows)
}

async fn map_roles(
    state: &HekatekeyState,
    realm: &Realm,
    holder: Holder,
    roles: &[RoleRow],
    add: bool,
) -> KcResult<()> {
    for role in roles {
        let query = match (holder, add) {
            (Holder::User(_), true) => {
                "INSERT INTO hekatekey_keycloak_user_roles (org_id, user_id, role_id) \
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
            }
            (Holder::User(_), false) => {
                "DELETE FROM hekatekey_keycloak_user_roles \
                 WHERE org_id = $1 AND user_id = $2 AND role_id = $3"
            }
            (Holder::Group(_), true) => {
                "INSERT INTO hekatekey_keycloak_group_roles (group_id, role_id) \
                 SELECT $2, $3 WHERE $1::uuid IS NOT NULL ON CONFLICT DO NOTHING"
            }
            (Holder::Group(_), false) => {
                "DELETE FROM hekatekey_keycloak_group_roles \
                 WHERE $1::uuid IS NOT NULL AND group_id = $2 AND role_id = $3"
            }
        };
        let id = match holder {
            Holder::User(id) | Holder::Group(id) => id,
        };
        sqlx::query(query)
            .bind(realm.org_id)
            .bind(id)
            .bind(role.role_id)
            .execute(&state.pool)
            .await
            .map_err(db("changing role mappings"))?;
    }
    Ok(())
}

/// The member's membership role.
async fn membership_role(state: &HekatekeyState, realm: &Realm, user_id: Uuid) -> KcResult<Role> {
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
        operations.push(json!({ "op": "replace", "path": "userName", "value": record.email }));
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

fn split(roles: Vec<AnyRole>) -> (Vec<Role>, Vec<RoleRow>) {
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
async fn group_chain(state: &HekatekeyState, realm: &Realm, group_id: Uuid) -> KcResult<Vec<Uuid>> {
    let groups = PgGroupStore::new(state.pool.clone())
        .list_groups_for_org(realm.org_id)
        .await?;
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

/// Every stored role a member holds: directly, through their groups (and
/// those groups' parents), and through composites.
async fn effective_stored(
    state: &HekatekeyState,
    realm: &Realm,
    user_id: Uuid,
) -> KcResult<HashSet<Uuid>> {
    let mut ids: Vec<Uuid> = direct(state, Holder::User(user_id))
        .await?
        .into_iter()
        .map(|r| r.role_id)
        .collect();
    let groups = PgGroupStore::new(state.pool.clone())
        .list_groups_for_user(realm.org_id, user_id)
        .await?;
    for group in groups {
        for id in group_chain(state, realm, group.group_id).await? {
            ids.extend(
                direct(state, Holder::Group(id))
                    .await?
                    .into_iter()
                    .map(|r| r.role_id),
            );
        }
    }
    closure(state, realm, &ids).await
}

async fn user_id(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<Uuid> {
    Ok(record(state, realm.org_id, raw).await?.user_id)
}

async fn group_id(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<Uuid> {
    let not_found = || KcError::not_found("Could not find group by id");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    PgGroupStore::new(state.pool.clone())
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
    holder: Holder,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let mut roles = Vec::new();
    if let (Holder::User(user_id), Container::Realm) = (holder, container) {
        roles.push(AnyRole::BuiltIn(
            membership_role(state, realm, user_id).await?,
        ));
    }
    roles.extend(
        direct(state, holder)
            .await?
            .into_iter()
            .filter(|r| r.client_id.as_deref() == container.client_id())
            .map(AnyRole::Stored),
    );
    Ok(roles)
}

/// `{"realmMappings": [...], "clientMappings": {...}}`.
async fn all_mappings(state: &HekatekeyState, realm: &Realm, holder: Holder) -> KcResult<Value> {
    let realm_roles = holder_mappings(state, realm, holder, &Container::Realm).await?;
    let mut result = json!({ "realmMappings": render(state, realm, &realm_roles).await? });
    let clients = org_clients(state, realm).await?;
    let ids = ClientIds::load(state, realm).await?;
    let stored = direct(state, holder).await?;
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
    let rows = direct(state, Holder::Group(group_id)).await?;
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
    let roles = resolve(state, realm, Some(container), body).await?;
    let (built_in, stored) = split(roles);
    if !built_in.is_empty() {
        let Holder::User(user_id) = holder else {
            return Err(KcError::not_implemented(
                "Hekatekey's membership roles are held by members, not groups",
            ));
        };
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
    map_roles(state, realm, holder, &stored, add).await
}

// ── handlers: user mappings ──────────────────────────────────────────────

pub(super) async fn user_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let user = user_id(&state, &realm, &id).await?;
    Ok(Json(
        all_mappings(&state, &realm, Holder::User(user)).await?,
    ))
}

async fn user_in_container(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    client: Option<&str>,
) -> KcResult<(Realm, Uuid, Container)> {
    let realm = admin.realm(state, realm).await?;
    let user = user_id(state, &realm, id).await?;
    let container = match client {
        None => Container::Realm,
        Some(raw) => Container::Client(Box::new(client_by_uuid(state, &realm, raw).await?)),
    };
    Ok((realm, user, container))
}

async fn list_holder(
    state: &HekatekeyState,
    realm: &Realm,
    holder: Holder,
    container: &Container,
) -> KcResult<Json<Value>> {
    let roles = holder_mappings(state, realm, holder, container).await?;
    Ok(Json(Value::Array(render(state, realm, &roles).await?)))
}

async fn effective(
    state: &HekatekeyState,
    realm: &Realm,
    user: Uuid,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let held = effective_stored(state, realm, user).await?;
    let mut roles = Vec::new();
    if matches!(container, Container::Realm) {
        roles.push(AnyRole::BuiltIn(membership_role(state, realm, user).await?));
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

async fn available(
    state: &HekatekeyState,
    realm: &Realm,
    user: Uuid,
    container: &Container,
) -> KcResult<Vec<AnyRole>> {
    let held: HashSet<Uuid> = effective(state, realm, user, container)
        .await?
        .iter()
        .map(|r| r.id(realm.org_id))
        .collect();
    Ok(container_roles(state, realm, container)
        .await?
        .into_iter()
        .filter(|r| !held.contains(&r.id(realm.org_id)))
        .collect())
}

pub(super) async fn user_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) = user_in_container(&state, &admin, &realm, &id, None).await?;
    list_holder(&state, &realm, Holder::User(user), &container).await
}

pub(super) async fn user_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    list_holder(&state, &realm, Holder::User(user), &container).await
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
    let roles = available(&state, &realm, user, &container).await?;
    Ok(Json(Value::Array(render(&state, &realm, &roles).await?)))
}

pub(super) async fn user_client_available(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, user, container) =
        user_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    let roles = available(&state, &realm, user, &container).await?;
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
            holder: Holder::User(user),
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
            holder: Holder::User(user),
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
            holder: Holder::User(user),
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
            holder: Holder::User(user),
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
        Some(raw) => Container::Client(Box::new(client_by_uuid(state, &realm, raw).await?)),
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
        all_mappings(&state, &realm, Holder::Group(group)).await?,
    ))
}

pub(super) async fn group_realm_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, group, container) = group_in_container(&state, &admin, &realm, &id, None).await?;
    list_holder(&state, &realm, Holder::Group(group), &container).await
}

pub(super) async fn group_client_mappings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, client)): Path<(String, String, String)>,
) -> KcResult<Json<Value>> {
    let (realm, group, container) =
        group_in_container(&state, &admin, &realm, &id, Some(&client)).await?;
    list_holder(&state, &realm, Holder::Group(group), &container).await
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
            holder: Holder::Group(group),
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
            holder: Holder::Group(group),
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
            holder: Holder::Group(group),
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
            holder: Holder::Group(group),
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
        client_by_uuid(state, realm, raw).await?,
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
    let (name, _) = create_role(&state, &realm, &Container::Realm, body).await?;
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
    let (name, _) = create_role(&state, &realm, &container, body).await?;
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
    update_role(&state, &realm, &role, body).await?;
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
    update_role(&state, &realm, &role, body).await?;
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
    update_role(&state, &realm, &role, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_realm(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    delete_role(&state, &realm, &role).await?;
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
    delete_role(&state, &realm, &role).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    delete_role(&state, &realm, &role).await?;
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
    realm: &Realm,
    role: &AnyRole,
    body: &Value,
    add: bool,
) -> KcResult<StatusCode> {
    let AnyRole::Stored(row) = role else {
        return Err(composites_refused());
    };
    let roles = resolve(state, realm, None, body).await?;
    if add {
        add_composites(state, realm, row.role_id, &roles).await?;
    } else {
        remove_composites(state, row.role_id, &roles).await?;
    }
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
    change_composites(&state, &realm, &role, &body, true).await
}

pub(super) async fn remove_realm_composites(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_name(&state, &realm, &Container::Realm, &name).await?;
    change_composites(&state, &realm, &role, &body, false).await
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
    change_composites(&state, &realm, &role, &body, true).await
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
    change_composites(&state, &realm, &role, &body, false).await
}

pub(super) async fn add_composites_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    change_composites(&state, &realm, &role, &body, true).await
}

pub(super) async fn remove_composites_by_id(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let role = by_id(&state, &realm, &id).await?;
    change_composites(&state, &realm, &role, &body, false).await
}

// users of a role

async fn role_users(
    state: &HekatekeyState,
    realm: &Realm,
    role: &AnyRole,
    q: &RoleQuery,
) -> KcResult<Json<Value>> {
    let records = all_records(state, realm.org_id).await?;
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
            let ids: Vec<(Uuid,)> = sqlx::query_as(
                "SELECT user_id FROM hekatekey_keycloak_user_roles WHERE org_id = $1 AND role_id = $2",
            )
            .bind(realm.org_id)
            .bind(row.role_id)
            .fetch_all(&state.pool)
            .await
            .map_err(db("reading role holders"))?;
            records
                .into_iter()
                .filter(|rec| ids.iter().any(|(id,)| *id == rec.user_id))
                .collect()
        }
    };
    let users = representations(state, realm.org_id, &holders).await?;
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
    role_users(&state, &realm, &role, &q).await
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
    role_users(&state, &realm, &role, &q).await
}
