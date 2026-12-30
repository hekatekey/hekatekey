//! `/admin/realms/{realm}/groups`: the organization's groups and their
//! hierarchy. Names are unique among siblings, as in Keycloak.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::group::Group;
use hekatekey_identity::keycloak_representation::group;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::ClientIds;
use super::roles::{group_grants, group_role_view, group_subtree_grants};
use super::service_accounts;
use super::users::{all_records, representations};
use super::{created, db, page, search_term, typed, Admin, KcError, KcResult, Kind, Realm};
use crate::auth::login_hardening::{record, ClientContext};
use crate::{HekatekeyState, Principal};

/// Every group of the organization with its path (`/parent/child`), in
/// path order.
pub(super) async fn group_paths(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<Vec<(String, Group)>> {
    let groups = state.storage.groups.list_groups_for_org(org_id).await?;
    let path_of = |group: &Group| {
        let mut names = vec![group.name.clone()];
        let mut parent = group.parent_group_id;
        let mut guard = 0;
        while let Some(id) = parent {
            guard += 1;
            let Some(p) = groups.iter().find(|g| g.group_id == id) else {
                break;
            };
            if guard > 64 {
                break;
            }
            names.push(p.name.clone());
            parent = p.parent_group_id;
        }
        names.reverse();
        format!("/{}", names.join("/"))
    };
    let mut out: Vec<(String, Group)> = groups.iter().map(|g| (path_of(g), g.clone())).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// A GroupRepresentation without sub-groups.
pub(super) fn group_brief(group: &Group, path: &str) -> Value {
    let mut value = json!({
        "id": group.group_id,
        "name": group.name,
        "path": path,
        "subGroupCount": 0,
        "subGroups": [],
        "attributes": {},
        "realmRoles": [],
        "clientRoles": {},
        "access": { "view": true, "viewMembers": true, "manageMembers": true, "manage": true, "manageMembership": true }
    });
    if let Some(parent) = group.parent_group_id {
        value["parentId"] = json!(parent);
    }
    value
}

/// A GroupRepresentation with its sub-groups, recursively.
fn group_tree(
    all: &[(String, Group)],
    attributes: &HashMap<Uuid, Value>,
    group: &Group,
    path: &str,
    depth: usize,
) -> Value {
    let mut value = group_brief(group, path);
    if let Some(own) = attributes.get(&group.group_id) {
        value["attributes"] = own.clone();
    }
    let children: Vec<&(String, Group)> = all
        .iter()
        .filter(|(_, g)| g.parent_group_id == Some(group.group_id))
        .collect();
    value["subGroupCount"] = json!(children.len());
    if depth < 32 {
        value["subGroups"] = Value::Array(
            children
                .iter()
                .map(|(p, g)| group_tree(all, attributes, g, p, depth + 1))
                .collect(),
        );
    }
    value
}

async fn find(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<(String, Group)> {
    let not_found = || KcError::not_found("Could not find group by id");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    group_paths(state, realm.org_id)
        .await?
        .into_iter()
        .find(|(_, g)| g.group_id == id)
        .ok_or_else(not_found)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct GroupQuery {
    search: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    exact: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    brief_representation: Option<bool>,
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<GroupQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    // `query-groups` alone may ask, and sees none.
    if !admin.sees_users() {
        return Ok(Json(json!([])));
    }
    let all = group_paths(&state, realm.org_id).await?;
    let term = q.search.as_deref().map(search_term);
    let exact = q.exact.unwrap_or(false);
    let name_matches = |g: &Group| match term.as_deref() {
        None | Some("") => true,
        Some(t) if exact => g.name.to_lowercase() == t,
        Some(t) => g.name.to_lowercase().contains(t),
    };
    // A search returns the top-level groups with a match at or under them.
    let has_match = |top: &str| {
        all.iter()
            .any(|(p, g)| (p == top || p.starts_with(&format!("{top}/"))) && name_matches(g))
    };
    let attributes = state.keycloak().group_attributes(realm.org_id).await?;
    let brief = q.brief_representation.unwrap_or(false) && term.is_none();
    let top: Vec<Value> = all
        .iter()
        .filter(|(_, g)| g.parent_group_id.is_none())
        .filter(|(p, _)| has_match(p))
        .map(|(p, g)| {
            if brief {
                let mut v = group_brief(g, p);
                v["subGroupCount"] = json!(all
                    .iter()
                    .filter(|(_, c)| c.parent_group_id == Some(g.group_id))
                    .count());
                v
            } else {
                group_tree(&all, &attributes, g, p, 0)
            }
        })
        .collect();
    Ok(Json(Value::Array(page(top, q.first, q.max))))
}

#[derive(Deserialize, Default)]
pub(super) struct CountQuery {
    search: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    top: Option<bool>,
}

pub(super) async fn count(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<CountQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    if !admin.sees_users() {
        return Ok(Json(json!({ "count": 0 })));
    }
    let all = group_paths(&state, realm.org_id).await?;
    // Keycloak's GroupsResource.getGroupCount: a present search, even an
    // empty one, counts name matches and ignores top. Otherwise top=true
    // counts groups with no parent, and the default counts every group.
    let n = match q.search {
        Some(search) => all
            .iter()
            .filter(|(_, group)| name_contains(&group.name, &search))
            .count(),
        None => {
            let only_top = q.top.unwrap_or(false);
            all.iter()
                .filter(|(_, group)| !only_top || group.parent_group_id.is_none())
                .count()
        }
    };
    Ok(Json(json!({ "count": n })))
}

/// Keycloak's `searchForGroupByNameStream` with `exact` false: `*` is the
/// only wildcard, and `\`, `%` and `_` stay literal.
fn name_contains(name: &str, search: &str) -> bool {
    let mut pattern = String::from('%');
    for ch in search.chars() {
        match ch {
            '\\' | '%' | '_' => {
                pattern.push('\\');
                pattern.push(ch);
            }
            '*' => pattern.push('%'),
            other => pattern.push(other),
        }
    }
    pattern.push('%');
    sql_like(&name.to_lowercase(), &pattern.to_lowercase())
}

/// SQL `LIKE` with `\` as the escape. `%` is any run, `_` is one character.
fn sql_like(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    fn go(text: &[char], pattern: &[char]) -> bool {
        let mut ti = 0;
        let mut pi = 0;
        while pi < pattern.len() {
            if pattern[pi] == '\\' {
                if pi + 1 >= pattern.len() || ti >= text.len() || text[ti] != pattern[pi + 1] {
                    return false;
                }
                ti += 1;
                pi += 2;
                continue;
            }
            if pattern[pi] == '%' {
                if pi + 1 == pattern.len() {
                    return true;
                }
                for skip in ti..=text.len() {
                    if go(&text[skip..], &pattern[pi + 1..]) {
                        return true;
                    }
                }
                return false;
            }
            if pattern[pi] == '_' {
                if ti >= text.len() {
                    return false;
                }
                ti += 1;
                pi += 1;
                continue;
            }
            if ti >= text.len() || text[ti] != pattern[pi] {
                return false;
            }
            ti += 1;
            pi += 1;
        }
        ti == text.len()
    }
    go(&text, &pattern)
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let all = group_paths(&state, realm.org_id).await?;
    let (path, group) = find(&state, &realm, &id).await?;
    Ok(Json(with_roles(&state, &realm, &all, &group, &path).await?))
}

/// One group with its sub-groups and the roles mapped to it.
async fn with_roles(
    state: &HekatekeyState,
    realm: &Realm,
    all: &[(String, Group)],
    group: &Group,
    path: &str,
) -> KcResult<Value> {
    let attributes = state.keycloak().group_attributes(realm.org_id).await?;
    let mut value = group_tree(all, &attributes, group, path, 0);
    let (realm_roles, client_roles) = group_role_view(state, realm, group.group_id).await?;
    value["realmRoles"] = realm_roles;
    value["clientRoles"] = client_roles;
    Ok(value)
}

pub(super) async fn by_path(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, path)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let all = group_paths(&state, realm.org_id).await?;
    let wanted = format!("/{}", path.trim_matches('/'));
    let (p, g) = all
        .iter()
        .find(|(p, _)| *p == wanted)
        .ok_or_else(|| KcError::not_found("Group path does not exist"))?;
    Ok(Json(with_roles(&state, &realm, &all, g, p).await?))
}

/// The audit event of a change to a group: an admin event of the realm.
async fn audit(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    event: AuditEventType,
    group_id: Uuid,
) {
    let mut entry = context
        .event(event)
        .maybe_org(Some(realm.org_id))
        .metadata(json!({ "groupId": group_id.to_string(), "source": "keycloak-admin" }));
    if let Principal::User { user_id, .. } = &admin.principal {
        entry = entry.actor_user(*user_id);
    }
    record(state, entry).await;
}

async fn sibling_taken(
    state: &HekatekeyState,
    realm: &Realm,
    parent: Option<Uuid>,
    name: &str,
    except: Option<Uuid>,
) -> KcResult<bool> {
    let all = group_paths(state, realm.org_id).await?;
    Ok(all
        .iter()
        .any(|(_, g)| g.parent_group_id == parent && g.name == name && Some(g.group_id) != except))
}

async fn create_in(
    state: &HekatekeyState,
    realm: &Realm,
    parent: Option<Uuid>,
    body: Value,
) -> KcResult<Uuid> {
    let body = typed(Kind::Group, body)?;
    if let Some(id) = body.get("id").and_then(Value::as_str) {
        if Uuid::parse_str(id).is_ok_and(|_| true) && find(state, realm, id).await.is_ok() {
            return Err(KcError::not_implemented(
                "moving an existing group is not supported: create a new one",
            ));
        }
    }
    let name = group::name(&body)?;
    let attributes = group::attributes(&body)?;
    if sibling_taken(state, realm, parent, &name, None).await? {
        return Err(KcError::conflict(match parent {
            None => format!("Top level group named '{name}' already exists."),
            Some(_) => format!("Sibling group named '{name}' already exists."),
        }));
    }
    let group = state
        .storage
        .groups
        .create_group(realm.org_id, &name, parent)
        .await?;
    if let Some(attributes) = attributes {
        state
            .keycloak()
            .set_group_attributes(realm.org_id, group.group_id, &attributes)
            .await?;
    }
    Ok(group.group_id)
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let id = create_in(&state, &realm, None, body).await?;
    let event = AuditEventType::ScimGroupCreated;
    audit(&state, &admin, &context, &realm, event, id).await;
    Ok(created(&state, &format!("/admin/realms/{}/groups/{id}", realm.name)).await)
}

pub(super) async fn children(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<GroupQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, parent) = find(&state, &realm, &id).await?;
    let all = group_paths(&state, realm.org_id).await?;
    let term = q.search.as_deref().map(search_term);
    let attributes = state.keycloak().group_attributes(realm.org_id).await?;
    let children: Vec<Value> = all
        .iter()
        .filter(|(_, g)| g.parent_group_id == Some(parent.group_id))
        .filter(|(_, g)| {
            term.as_deref()
                .is_none_or(|t| g.name.to_lowercase().contains(t))
        })
        .map(|(p, g)| group_tree(&all, &attributes, g, p, 0))
        .collect();
    Ok(Json(Value::Array(page(children, q.first, q.max))))
}

pub(super) async fn create_child(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, parent) = find(&state, &realm, &id).await?;
    admin.check_grants(
        &realm,
        &group_grants(&state, realm.org_id, parent.group_id).await?,
    )?;
    let child = create_in(&state, &realm, Some(parent.group_id), body).await?;
    let event = AuditEventType::ScimGroupCreated;
    audit(&state, &admin, &context, &realm, event, child).await;
    Ok(created(
        &state,
        &format!("/admin/realms/{}/groups/{child}", realm.name),
    )
    .await)
}

/// Rename a group, and replace its attributes when `attributes` is given
/// (other fields are accepted and left as they are).
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, group) = find(&state, &realm, &id).await?;
    let body = typed(Kind::Group, body)?;
    let attributes = group::attributes(&body)?;
    let mut changed = attributes.is_some();
    let new_name = if body.contains_key("name") {
        let name = group::name(&body)?;
        (name != group.name).then_some(name)
    } else {
        None
    };
    if new_name.is_some() || attributes.is_some() {
        // Other systems put people in a group by its name or attributes.
        admin.check_grants(
            &realm,
            &group_subtree_grants(&state, realm.org_id, group.group_id).await?,
        )?;
    }
    if let Some(name) = new_name {
        if sibling_taken(
            &state,
            &realm,
            group.parent_group_id,
            &name,
            Some(group.group_id),
        )
        .await?
        {
            return Err(KcError::conflict(format!(
                "Sibling group named '{name}' already exists."
            )));
        }
        state
            .keycloak()
            .rename_group(realm.org_id, group.group_id, &name)
            .await
            .map_err(db("renaming a group"))?;
        changed = true;
    }
    if let Some(attributes) = attributes {
        state
            .keycloak()
            .set_group_attributes(realm.org_id, group.group_id, &attributes)
            .await?;
    }
    if changed {
        let event = AuditEventType::ScimGroupUpdated;
        audit(&state, &admin, &context, &realm, event, group.group_id).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a group and its sub-groups.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, group) = find(&state, &realm, &id).await?;
    admin.check_grants(
        &realm,
        &group_subtree_grants(&state, realm.org_id, group.group_id).await?,
    )?;
    state
        .storage
        .groups
        .delete_group(realm.org_id, group.group_id)
        .await?;
    let event = AuditEventType::ScimGroupDeleted;
    audit(&state, &admin, &context, &realm, event, group.group_id).await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
pub(super) struct MemberQuery {
    first: Option<i64>,
    max: Option<i64>,
}

pub(super) async fn members(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<MemberQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, group) = find(&state, &realm, &id).await?;
    let ids = state
        .storage
        .groups
        .list_group_members(realm.org_id, group.group_id)
        .await?;
    let records: Vec<_> = all_records(&state, realm.org_id)
        .await?
        .into_iter()
        .filter(|r| ids.contains(&r.user_id))
        .collect();
    let mut users = representations(&state, realm.org_id, &records).await?;
    let client_ids = ClientIds::load(&state, &realm).await?;
    for account in service_accounts::all(&state, &realm).await? {
        let groups = state
            .keycloak()
            .service_account_groups(account.user_id)
            .await?;
        if groups.contains(&group.group_id) {
            users.push(service_accounts::representation(&account, &client_ids));
        }
    }
    Ok(Json(Value::Array(page(
        users,
        q.first,
        q.max.or(Some(100)),
    ))))
}
