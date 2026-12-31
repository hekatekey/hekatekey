//! `/admin/realms/{realm}/groups`: the organization's groups and their
//! hierarchy. Names are unique among siblings, as in Keycloak.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::group::Group;
use hekatekey_identity::keycloak_admin_roles::AdminRoles;
use hekatekey_identity::keycloak_representation::group;
use hekatekey_identity::keycloak_storage::{DEFAULT_GROUPS_DOC_FIELD, MAX_DEFAULT_GROUPS};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::ClientIds;
use super::roles::{group_grants, group_role_view, group_subtree_grants};
use super::service_accounts;
use super::users::{all_records, representations};
use super::{
    absolute, created, db, page, search_term, typed, Admin, KcError, KcResult, Kind, Realm,
};
use crate::auth::login_hardening::{record, ClientContext};
use crate::{HekatekeyState, Principal};

/// Every group of the organization with its path (`/parent/child`), in
/// path order.
pub(crate) async fn group_paths(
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
    descriptions: &HashMap<Uuid, String>,
    group: &Group,
    path: &str,
    depth: usize,
) -> Value {
    let mut value = group_brief(group, path);
    if let Some(own) = attributes.get(&group.group_id) {
        value["attributes"] = own.clone();
    }
    if let Some(desc) = descriptions.get(&group.group_id) {
        value["description"] = Value::String(desc.clone());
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
                .map(|(p, g)| group_tree(all, attributes, descriptions, g, p, depth + 1))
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
    let descriptions = state.keycloak().group_descriptions(realm.org_id).await?;
    let brief = q.brief_representation.unwrap_or(false) && term.is_none();
    let top: Vec<Value> = all
        .iter()
        .filter(|(_, g)| g.parent_group_id.is_none())
        .filter(|(p, _)| has_match(p))
        .map(|(p, g)| {
            if brief {
                let mut v = group_brief(g, p);
                if let Some(desc) = descriptions.get(&g.group_id) {
                    v["description"] = Value::String(desc.clone());
                }
                v["subGroupCount"] = json!(all
                    .iter()
                    .filter(|(_, c)| c.parent_group_id == Some(g.group_id))
                    .count());
                v
            } else {
                group_tree(&all, &attributes, &descriptions, g, p, 0)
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
/// Iterative two-pointer matcher in O(|text| * |pattern|) worst-case time and
/// O(1) extra space to avoid exponential backtracking on repeated wildcards.
fn sql_like(text: &str, pattern: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Token {
        Any,
        One,
        Literal(char),
    }

    let mut tokens = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    return false;
                };
                tokens.push(Token::Literal(next));
            }
            '%' => {
                if !matches!(tokens.last(), Some(Token::Any)) {
                    tokens.push(Token::Any);
                }
            }
            '_' => tokens.push(Token::One),
            other => tokens.push(Token::Literal(other)),
        }
    }

    let text: Vec<char> = text.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;

    while ti < text.len() {
        if pi < tokens.len() {
            match tokens[pi] {
                Token::Any => {
                    star = Some((pi, ti));
                    pi += 1;
                    continue;
                }
                Token::One => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                Token::Literal(c) if text[ti] == c => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                Token::Literal(_) => {}
            }
        }
        if let Some((star_pi, star_ti)) = star {
            let next_ti = star_ti + 1;
            star = Some((star_pi, next_ti));
            ti = next_ti;
            pi = star_pi + 1;
        } else {
            return false;
        }
    }
    while pi < tokens.len() && matches!(tokens[pi], Token::Any) {
        pi += 1;
    }
    pi == tokens.len()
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
    let descriptions = state.keycloak().group_descriptions(realm.org_id).await?;
    let mut value = group_tree(all, &attributes, &descriptions, group, path, 0);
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

/// Whether `create_or_move` created a new group or moved an existing one.
enum Upsert {
    Created(Uuid),
    Moved(Uuid),
}

async fn create_or_move(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    parent: Option<Uuid>,
    body: Value,
) -> KcResult<Upsert> {
    let body = typed(Kind::Group, body)?;
    if let Some(id) = body.get("id").and_then(Value::as_str) {
        if let Ok((_, existing)) = find(state, realm, id).await {
            // Check grants on the moved subtree, its old parent, and its new parent.
            admin.check_grants(
                realm,
                &group_subtree_grants(state, realm.org_id, existing.group_id).await?,
            )?;
            if let Some(old_parent) = existing.parent_group_id {
                admin.check_grants(realm, &group_grants(state, realm.org_id, old_parent).await?)?;
            }
            if let Some(new_parent) = parent {
                let new_parent_grants = group_grants(state, realm.org_id, new_parent).await?;
                admin.check_grants(realm, &new_parent_grants)?;
                if existing.parent_group_id != parent
                    && !AdminRoles::among(realm.org_id, &new_parent_grants).is_empty()
                    && subtree_contains_default_group(state, realm.org_id, existing.group_id)
                        .await?
                {
                    admin.check_vouching()?;
                }
            }
            let attributes = group::attributes(&body)?;
            let description = group::description(&body)?;
            let target_name = if body
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
            {
                group::name(&body)?
            } else {
                existing.name.clone()
            };
            if sibling_taken(state, realm, parent, &target_name, Some(existing.group_id)).await? {
                return Err(KcError::conflict(match parent {
                    None => format!("Top level group named '{target_name}' already exists."),
                    Some(_) => format!("Sibling group named '{target_name}' already exists."),
                }));
            }
            if existing.parent_group_id != parent {
                state
                    .keycloak()
                    .move_group(realm.org_id, existing.group_id, parent)
                    .await?;
            }
            if target_name != existing.name {
                state
                    .keycloak()
                    .rename_group(realm.org_id, existing.group_id, &target_name)
                    .await
                    .map_err(db("renaming a group"))?;
            }
            if let Some(attributes) = attributes {
                state
                    .keycloak()
                    .set_group_attributes(realm.org_id, existing.group_id, &attributes)
                    .await?;
            }
            if let Some(description) = description {
                state
                    .keycloak()
                    .set_group_description(realm.org_id, existing.group_id, description.as_deref())
                    .await?;
            }
            return Ok(Upsert::Moved(existing.group_id));
        }
    }
    let name = group::name(&body)?;
    let attributes = group::attributes(&body)?;
    let description = group::description(&body)?;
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
    if let Some(description) = description {
        state
            .keycloak()
            .set_group_description(realm.org_id, group.group_id, description.as_deref())
            .await?;
    }
    Ok(Upsert::Created(group.group_id))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    match create_or_move(&state, &admin, &realm, None, body).await? {
        Upsert::Created(id) => {
            let event = AuditEventType::ScimGroupCreated;
            audit(&state, &admin, &context, &realm, event, id).await;
            Ok(created(&state, &format!("/admin/realms/{}/groups/{id}", realm.name)).await)
        }
        Upsert::Moved(id) => {
            let event = AuditEventType::ScimGroupUpdated;
            audit(&state, &admin, &context, &realm, event, id).await;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
    }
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
    let descriptions = state.keycloak().group_descriptions(realm.org_id).await?;
    let children: Vec<Value> = all
        .iter()
        .filter(|(_, g)| g.parent_group_id == Some(parent.group_id))
        .filter(|(_, g)| {
            term.as_deref()
                .is_none_or(|t| g.name.to_lowercase().contains(t))
        })
        .map(|(p, g)| group_tree(&all, &attributes, &descriptions, g, p, 0))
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
    let (child, event) =
        match create_or_move(&state, &admin, &realm, Some(parent.group_id), body).await? {
            Upsert::Created(id) => (id, AuditEventType::ScimGroupCreated),
            Upsert::Moved(id) => (id, AuditEventType::ScimGroupUpdated),
        };
    audit(&state, &admin, &context, &realm, event, child).await;
    let all = group_paths(&state, realm.org_id).await?;
    let (path, group) = find(&state, &realm, &child.to_string()).await?;
    let shown = with_roles(&state, &realm, &all, &group, &path).await?;
    let location = absolute(
        &state,
        &format!("/admin/realms/{}/groups/{child}", realm.name),
    )
    .await;
    let mut response = (StatusCode::CREATED, Json(shown)).into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(response)
}

/// Rename a group, and replace its attributes or description when given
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
    let description = group::description(&body)?;
    let mut changed = attributes.is_some() || description.is_some();
    let new_name = if body.contains_key("name") {
        let name = group::name(&body)?;
        (name != group.name).then_some(name)
    } else {
        None
    };
    if new_name.is_some() || attributes.is_some() || description.is_some() {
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
    if let Some(description) = description {
        state
            .keycloak()
            .set_group_description(realm.org_id, group.group_id, description.as_deref())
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
    // Collect subtree group IDs before deletion so we can prune any of them
    // from `_hkDefaultGroups`.
    let all = group_paths(&state, realm.org_id).await?;
    let mut subtree: HashSet<Uuid> = HashSet::from([group.group_id]);
    loop {
        let before = subtree.len();
        for (_, candidate) in &all {
            if candidate
                .parent_group_id
                .is_some_and(|parent| subtree.contains(&parent))
            {
                subtree.insert(candidate.group_id);
            }
        }
        if subtree.len() == before {
            break;
        }
    }
    state
        .storage
        .groups
        .delete_group(realm.org_id, group.group_id)
        .await?;
    prune_default_groups(&state, realm.org_id, &subtree).await?;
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

// ── /default-groups ──────────────────────────────────────────────────────

fn default_group_ids_of(doc: &Value) -> Vec<Uuid> {
    doc.get(DEFAULT_GROUPS_DOC_FIELD)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|s| Uuid::parse_str(s).ok())
        .collect()
}

fn write_default_group_ids(doc: &mut Value, ids: &[Uuid]) {
    if !doc.is_object() {
        *doc = json!({});
    }
    if let Some(obj) = doc.as_object_mut() {
        if ids.is_empty() {
            obj.remove(DEFAULT_GROUPS_DOC_FIELD);
        } else {
            obj.insert(
                DEFAULT_GROUPS_DOC_FIELD.into(),
                Value::Array(ids.iter().map(|id| Value::String(id.to_string())).collect()),
            );
        }
    }
}

async fn prune_default_groups(
    state: &HekatekeyState,
    org_id: Uuid,
    removed: &HashSet<Uuid>,
) -> KcResult<()> {
    if removed.is_empty() {
        return Ok(());
    }
    let removed = removed.clone();
    state
        .keycloak()
        .update_realm_document(org_id, &move |doc| {
            let mut ids = default_group_ids_of(doc);
            let before = ids.len();
            ids.retain(|id| !removed.contains(id));
            if ids.len() != before {
                write_default_group_ids(doc, &ids);
            }
            Ok(())
        })
        .await?;
    Ok(())
}

/// Stored default group UUIDs for `org_id`.
pub(super) async fn default_group_ids(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<Uuid>> {
    let doc = state.keycloak().realm_document(org_id).await?;
    Ok(default_group_ids_of(&doc))
}

/// Whether `root_group_id` itself or any descendant group under it is currently
/// registered as a realm default group.
pub(super) async fn subtree_contains_default_group(
    state: &HekatekeyState,
    org_id: Uuid,
    root_group_id: Uuid,
) -> KcResult<bool> {
    let defaults = default_group_ids(state, org_id).await?;
    if defaults.is_empty() {
        return Ok(false);
    }
    if defaults.contains(&root_group_id) {
        return Ok(true);
    }
    let all = state.storage.groups.list_groups_for_org(org_id).await?;
    let mut subtree: HashSet<Uuid> = HashSet::from([root_group_id]);
    loop {
        let before = subtree.len();
        for g in &all {
            if g.parent_group_id
                .is_some_and(|parent| subtree.contains(&parent))
            {
                subtree.insert(g.group_id);
            }
        }
        if subtree.len() == before {
            break;
        }
    }
    Ok(defaults.iter().any(|id| subtree.contains(id)))
}

/// Live default groups for `org_id` as `(path, Group)` in stored order.
async fn resolved_default_groups(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<Vec<(String, Group)>> {
    let doc = state.keycloak().realm_document(org_id).await?;
    let ids = default_group_ids_of(&doc);
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let all = group_paths(state, org_id).await?;
    let by_id: HashMap<Uuid, (String, Group)> = all
        .into_iter()
        .map(|(path, group)| (group.group_id, (path, group)))
        .collect();
    let mut out = Vec::new();
    for id in ids {
        if let Some(entry) = by_id.get(&id) {
            out.push(entry.clone());
        }
    }
    Ok(out)
}

/// Canonical paths of the realm's default groups (for `GET /admin/realms/{realm}`).
pub(super) async fn default_group_paths(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<Vec<String>> {
    Ok(resolved_default_groups(state, org_id)
        .await?
        .into_iter()
        .map(|(path, _)| path)
        .collect())
}

/// Validate `defaultGroups` paths and return their resolved group IDs without
/// mutating storage (called before any mutation in `PUT /admin/realms/{realm}`).
pub(super) async fn validate_default_group_paths(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    raw: &Value,
) -> KcResult<Vec<Uuid>> {
    let Some(arr) = raw.as_array() else {
        return Err(KcError::bad_request(
            "defaultGroups must be an array of group paths",
        ));
    };
    let all = group_paths(state, realm.org_id).await?;
    let by_path: HashMap<String, Group> = all.into_iter().collect();
    let mut next_ids: Vec<Uuid> = Vec::new();
    for item in arr {
        let Some(text) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(KcError::bad_request(
                "defaultGroups must contain non-empty group path strings",
            ));
        };
        let path = format!("/{}", text.trim_start_matches('/'));
        let Some(group) = by_path.get(&path) else {
            return Err(KcError::not_found(format!(
                "Default group {path} not found."
            )));
        };
        if !next_ids.contains(&group.group_id) {
            if next_ids.len() >= MAX_DEFAULT_GROUPS {
                return Err(KcError::bad_request(format!(
                    "at most {MAX_DEFAULT_GROUPS} default groups per realm"
                )));
            }
            let grants = group_grants(state, realm.org_id, group.group_id).await?;
            admin.check_grants(realm, &grants)?;
            if !AdminRoles::among(realm.org_id, &grants).is_empty() {
                admin.check_vouching()?;
            }
            next_ids.push(group.group_id);
        }
    }
    Ok(next_ids)
}

/// Persist pre-validated default group IDs onto the realm document.
pub(super) async fn store_default_group_ids(
    state: &HekatekeyState,
    org_id: Uuid,
    ids: Vec<Uuid>,
) -> KcResult<()> {
    state
        .keycloak()
        .update_realm_document(org_id, &move |doc| {
            write_default_group_ids(doc, &ids);
            Ok(())
        })
        .await?;
    Ok(())
}

/// Refuse to create a user when any default group they would automatically join
/// grants `realm-management` roles the caller does not hold.
pub(super) async fn check_default_groups_grants(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
) -> KcResult<()> {
    if !admin.is_limited() {
        return Ok(());
    }
    for (_, group) in resolved_default_groups(state, realm.org_id).await? {
        let grants = group_grants(state, realm.org_id, group.group_id).await?;
        admin.check_grants(realm, &grants)?;
    }
    Ok(())
}

/// Automatically enroll a newly created user into every configured default
/// group of `org_id`. Safe to call even when Keycloak storage is disabled.
pub(crate) async fn enroll_in_default_groups(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    let Some(kc) = state.storage.keycloak.as_deref() else {
        return Ok(());
    };
    let doc = kc.realm_document(org_id).await?;
    let ids = default_group_ids_of(&doc);
    if ids.is_empty() {
        return Ok(());
    }
    for group_id in ids {
        match state
            .storage
            .groups
            .add_group_member(org_id, group_id, user_id)
            .await
        {
            Ok(()) => {}
            Err(err) if err.is_not_found() => {
                // Group was deleted concurrently; skip stale entry cleanly.
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// `GET /admin/realms/{realm}/default-groups`.
pub(super) async fn default_groups(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let groups: Vec<Value> = resolved_default_groups(&state, realm.org_id)
        .await?
        .into_iter()
        .map(|(path, group)| {
            json!({
                "id": group.group_id,
                "name": group.name,
                "path": path,
            })
        })
        .collect();
    Ok(Json(Value::Array(groups)))
}

/// `PUT /admin/realms/{realm}/default-groups/{groupId}`.
pub(super) async fn add_default_group(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, group_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let (_, group) = find(&state, &realm, &group_id).await?;
    let grants = group_grants(&state, realm.org_id, group.group_id).await?;
    admin.check_grants(&realm, &grants)?;
    if !AdminRoles::among(realm.org_id, &grants).is_empty() {
        admin.check_vouching()?;
    }
    let target = group.group_id;
    state
        .keycloak()
        .update_realm_document(realm.org_id, &move |doc| {
            let mut ids = default_group_ids_of(doc);
            if !ids.contains(&target) {
                if ids.len() >= MAX_DEFAULT_GROUPS {
                    return Err(Error::bad_request(format!(
                        "at most {MAX_DEFAULT_GROUPS} default groups per realm"
                    )));
                }
                ids.push(target);
                write_default_group_ids(doc, &ids);
            }
            Ok(())
        })
        .await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": ["defaultGroups"], "addedGroupId": target }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /admin/realms/{realm}/default-groups/{groupId}` (idempotent).
pub(super) async fn remove_default_group(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, group_id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let Ok(target) = Uuid::parse_str(&group_id) else {
        return Ok(StatusCode::NO_CONTENT);
    };
    state
        .keycloak()
        .update_realm_document(realm.org_id, &move |doc| {
            let mut ids = default_group_ids_of(doc);
            let before = ids.len();
            ids.retain(|&id| id != target);
            if ids.len() != before {
                write_default_group_ids(doc, &ids);
            }
            Ok(())
        })
        .await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": ["defaultGroups"], "removedGroupId": target }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
