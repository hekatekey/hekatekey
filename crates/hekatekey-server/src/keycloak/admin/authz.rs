//! `/clients/{id}/authz/resource-server`: Keycloak's Authorization Services
//! administration (`services/.../authorization/admin`).
//!
//! The model, what a representation may say and the decisions are
//! `hekatekey_identity::authorization_services`; here is what they need of
//! the realm ([`Directory`]) and the routes. Policies and permissions are
//! the same routes under two names: `PERMISSION` tells which.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization_services::evaluate::{local_time, GroupNode};
use hekatekey_identity::authorization_services::representation::{
    export, mentioned_resources, mentioned_users, policy_json, resource_json, scope_json,
    server_json, Directory, Draft, Form, NamedClient, NamedRole, Refusal,
};
use hekatekey_identity::authorization_services::{
    uri, Applied, AuthorizationServicesStore, Owner, Policy, PolicyKind, Resource, ResourceQuery,
    ResourceServer, Settings, Target, MAX_WORK,
};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::oauth_client::OAuthClient;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, client_uuid, org_clients, ClientIds};
use super::groups::group_paths;
use super::roles::{all_stored, built_in_id, BUILT_IN};
use super::users::{all_records, record};
use super::{db, object, page, scopes, service_accounts, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

pub(super) mod evaluation;
pub(crate) mod uma;

const DEFAULT_MAX: i64 = 100;

/// How often a request starts again because somebody else changed the
/// resource server while it was at it.
const ATTEMPTS: u32 = 20;

/// Up to how many users are read one by one, rather than all of the realm.
const FEW_USERS: usize = 8;

const CHANGED: &str = "The resource server was changed at the same time: try again";

/// A resource server and the realm around it.
pub(super) struct Server {
    realm: Realm,
    client: OAuthClient,
    settings: Settings,
    directory: Directory,
    moment: Moment,
}

/// What an earlier attempt read of a resource server at one moment: it went
/// on changing between one read and the next.
#[derive(Clone, Default)]
pub(super) struct Moment(Arc<Mutex<Snapshot>>);

#[derive(Default)]
struct Snapshot {
    settings: Option<Settings>,
    resources: Vec<(ResourceQuery, Vec<Resource>)>,
}

impl Moment {
    fn seen(&self) -> std::sync::MutexGuard<'_, Snapshot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn store(state: &HekatekeyState) -> KcResult<&dyn AuthorizationServicesStore> {
    state
        .storage
        .authorization_services
        .as_deref()
        .ok_or_else(|| {
            KcError::not_implemented("this storage backend has no Authorization Services")
        })
}

/// 404 for a client that is not a resource server, as in Keycloak.
async fn load(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    moment: &Moment,
) -> KcResult<Server> {
    let realm = admin.realm(state, realm).await?;
    let client = client_by_uuid(state, &realm, id).await?;
    open(state, realm, client, moment)
        .await?
        .ok_or_else(|| KcError::not_found("The client is not a resource server"))
}

/// `client`, of `realm`, as a resource server; `None` when it is none.
async fn open(
    state: &HekatekeyState,
    realm: Realm,
    client: OAuthClient,
    moment: &Moment,
) -> KcResult<Option<Server>> {
    let Some(settings) = settings_at(state, &client, moment).await? else {
        return Ok(None);
    };
    let directory = directory(state, &realm).await?;
    Ok(Some(Server {
        realm,
        client,
        settings,
        directory,
        moment: moment.clone(),
    }))
}

/// The settings an earlier attempt read, or those of now.
async fn settings_at(
    state: &HekatekeyState,
    client: &OAuthClient,
    moment: &Moment,
) -> KcResult<Option<Settings>> {
    let seen = moment.seen().settings.clone();
    if seen.is_some() {
        return Ok(seen);
    }
    let settings = store(state)?.settings(&client.client_id).await;
    settings.map_err(db("reading a resource server"))
}

/// [`load`], to change it: a client that can do more than the caller is not
/// the caller's to change, as at the routes of the client itself.
async fn load_to_change(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
) -> KcResult<Server> {
    // Always of now: what is written has to be on top of it.
    let server = load(state, admin, realm, id, &Moment::default()).await?;
    admin
        .check_client(state, &server.realm, &server.client)
        .await?;
    Ok(server)
}

/// An error that can say [`CHANGED`].
trait Repeatable {
    fn is_changed(&self) -> bool;
}

impl Repeatable for KcError {
    fn is_changed(&self) -> bool {
        self.status == StatusCode::CONFLICT && self.message == CHANGED
    }
}

/// Do `work`, which reads a resource server and decides or writes, again
/// from the start when it changed in between.
async fn consistently<T, F>(work: impl Fn() -> F) -> KcResult<T>
where
    F: std::future::Future<Output = KcResult<T>>,
{
    while_changing(work).await
}

/// [`consistently`], for work with errors of its own.
async fn while_changing<T, E: Repeatable, F>(work: impl Fn() -> F) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    for attempt in 1..ATTEMPTS {
        match work().await {
            Err(e) if e.is_changed() => {
                // Not all of those that failed together at once.
                let wait = Uuid::new_v4().as_u128() % (10 * u128::from(attempt));
                tokio::time::sleep(std::time::Duration::from_millis(wait as u64)).await;
            }
            done => return done,
        }
    }
    work().await
}

/// Everything of the realm that has a name, but its users.
async fn directory(state: &HekatekeyState, realm: &Realm) -> KcResult<Directory> {
    let ids = ClientIds::load(state, realm).await?;
    let roles = roles(realm, &ids, all_stored(state, realm.org_id).await?);
    let clients = (org_clients(state, realm).await?.into_iter())
        .map(|client| NamedClient {
            id: client_uuid(&client.client_id),
            name: ids.of(&client.client_id).to_string(),
            client_id: client.client_id,
        })
        .collect();
    Ok(Directory {
        roles,
        clients,
        groups: groups(state, realm).await?,
        client_scopes: client_scopes(state, realm).await?,
        users: Vec::new(),
    })
}

/// The realm's own roles and the stored ones.
fn roles(realm: &Realm, ids: &ClientIds, stored: Vec<KeycloakRole>) -> Vec<NamedRole> {
    (BUILT_IN.into_iter())
        .map(|role| NamedRole {
            target: Target::MembershipRole(role),
            id: built_in_id(realm.org_id, role),
            client: None,
            name: role.as_str().to_string(),
        })
        .chain(stored.into_iter().map(|role| NamedRole {
            target: Target::Role(role.role_id),
            id: role.role_id,
            client: role.client_id.map(|client| ids.of(&client).to_string()),
            name: role.name,
        }))
        .collect()
}

async fn groups(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<GroupNode>> {
    Ok((group_paths(state, realm.org_id).await?.into_iter())
        .map(|(path, group)| GroupNode {
            id: group.group_id,
            parent: group.parent_group_id,
            name: group.name,
            path,
        })
        .collect())
}

async fn client_scopes(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<(Uuid, String)>> {
    Ok((scopes::all(state, realm).await?.into_iter())
        .map(|scope| (scope.scope_id, scope.name))
        .collect())
}

fn users_of_policies(settings: &Settings) -> Vec<String> {
    (settings.policies.iter())
        .flat_map(|policy| &policy.references)
        .filter_map(|reference| match reference.target {
            Some(Target::User(id)) => Some(id.to_string()),
            _ => None,
        })
        .collect()
}

fn owners(resources: &[Resource]) -> Vec<String> {
    let owners: BTreeSet<Uuid> = (resources.iter())
        .filter_map(|resource| match resource.owner {
            Owner::User(id) => Some(id),
            Owner::Server => None,
        })
        .collect();
    owners.iter().map(Uuid::to_string).collect()
}

impl Server {
    /// Look up users by id or username.
    async fn know(&mut self, state: &HekatekeyState, users: Vec<String>) -> KcResult<()> {
        if users.is_empty() {
            return Ok(());
        }
        let known = &mut self.directory.users;
        let wanted: HashSet<String> = users.iter().map(|user| user.to_lowercase()).collect();
        let asked = |id: Uuid, name: &str| {
            wanted.contains(&id.to_string()) || wanted.contains(&name.to_lowercase())
        };
        for account in service_accounts::all(state, &self.realm).await? {
            if asked(account.user_id, &account.username) {
                known.push((account.user_id, account.username));
            }
        }
        if users.len() <= FEW_USERS && users.iter().all(|user| Uuid::parse_str(user).is_ok()) {
            for user in &users {
                match record(state, self.realm.org_id, user).await {
                    Ok(found) => known.push((found.user_id, found.user_name())),
                    Err(e) if e.status == StatusCode::NOT_FOUND => {}
                    Err(e) => return Err(e),
                }
            }
        } else {
            for found in all_records(state, self.realm.org_id).await? {
                if asked(found.user_id, &found.user_name()) {
                    known.push((found.user_id, found.user_name()));
                }
            }
        }
        Ok(())
    }

    /// The resources that match, of the moment the settings are of. When
    /// they are not any more, everything asked for so far is read again at
    /// one moment, for the next attempt ([`consistently`]).
    async fn find(&self, state: &HekatekeyState, query: &ResourceQuery) -> KcResult<Vec<Resource>> {
        let mut queries: Vec<ResourceQuery> = {
            let seen = self.moment.seen();
            if let Some((_, found)) = seen.resources.iter().find(|(asked, _)| asked == query) {
                return Ok(found.clone());
            }
            seen.resources
                .iter()
                .map(|(asked, _)| asked.clone())
                .collect()
        };
        let client = &self.client.client_id;
        let found = store(state)?.resources(client, query).await;
        let (revision, resources) = found.map_err(db("reading resources"))?;
        if revision == self.settings.revision {
            return Ok(resources);
        }
        queries.push(query.clone());
        let read = store(state)?.read(client, &queries).await;
        let read = read.map_err(db("reading a resource server"))?;
        *self.moment.seen() = match read {
            Some((settings, found)) => Snapshot {
                settings: Some(settings),
                resources: queries.into_iter().zip(found).collect(),
            },
            None => Snapshot::default(),
        };
        Err(KcError::conflict(CHANGED))
    }

    /// The resources, and the resource server's own that share a type with
    /// one of somebody else.
    async fn with_types(
        &self,
        state: &HekatekeyState,
        mut resources: Vec<Resource>,
    ) -> KcResult<Vec<Resource>> {
        let kinds: BTreeSet<String> = (resources.iter())
            .filter(|resource| resource.owner != Owner::Server)
            .filter_map(|resource| resource.kind.clone())
            .collect();
        let mut known: HashSet<Uuid> = resources.iter().map(|resource| resource.id).collect();
        for kind in kinds {
            let query = ResourceQuery {
                kind: Some(kind),
                owner: Some(Owner::Server),
                ..ResourceQuery::default()
            };
            let typed = self.find(state, &query).await?;
            resources.extend(typed.into_iter().filter(|typed| known.insert(typed.id)));
        }
        Ok(resources)
    }

    /// The resource of its own with the pattern `target` matches best.
    async fn by_pattern(&self, state: &HekatekeyState, target: &str) -> KcResult<Option<Resource>> {
        let all = ResourceQuery {
            owner: Some(Owner::Server),
            with_uris: true,
            ..ResourceQuery::default()
        };
        let candidates = self.find(state, &all).await?;
        let patterns = (candidates.iter()).flat_map(|r| r.uris.iter().map(String::as_str));
        let best = uri::best_match(patterns, target).map(str::to_string);
        Ok(best.and_then(|best| candidates.into_iter().find(|r| r.uris.contains(&best))))
    }

    /// The resource whose id is `raw`.
    async fn resource(&self, state: &HekatekeyState, raw: &str) -> KcResult<Resource> {
        let missing = || KcError::not_found("Could not find resource");
        let query = ResourceQuery {
            ids: Some(vec![Uuid::parse_str(raw).map_err(|_| missing())?]),
            ..ResourceQuery::default()
        };
        self.find(state, &query).await?.pop().ok_or_else(missing)
    }

    fn policy(&self, raw: &str) -> KcResult<&Policy> {
        Uuid::parse_str(raw)
            .ok()
            .and_then(|id| self.settings.policy(id))
            .ok_or_else(|| KcError::not_found("Could not find policy"))
    }

    fn scope(&self, raw: &str) -> KcResult<Uuid> {
        Uuid::parse_str(raw)
            .ok()
            .and_then(|id| self.settings.scope(id))
            .map(|scope| scope.id)
            .ok_or_else(|| KcError::not_found("Could not find scope"))
    }

    /// Changes to it, knowing what `body` mentions and `more`.
    async fn draft(
        &mut self,
        state: &HekatekeyState,
        body: &Value,
        more: Vec<Resource>,
    ) -> KcResult<Draft<'_>> {
        let users = mentioned_users(body);
        self.know(state, users.clone()).await?;
        let mentioned = mentioned_resources(body);
        let mut resources = Vec::new();
        if !mentioned.is_empty() {
            let query = ResourceQuery {
                mentioned: Some(mentioned.clone()),
                ..ResourceQuery::default()
            };
            resources = self.find(state, &query).await?;
            // One of a user, by name: only its owner makes it that one.
            let owners: BTreeSet<Uuid> = (users.iter())
                .filter_map(|user| self.directory.user(user))
                .collect();
            for user in owners {
                let query = ResourceQuery {
                    owner: Some(Owner::User(user)),
                    ..ResourceQuery::default()
                };
                resources.extend(
                    (self.find(state, &query).await?.into_iter())
                        .filter(|resource| mentioned.contains(&resource.name)),
                );
            }
        }
        for resource in more {
            if !resources.iter().any(|other| other.id == resource.id) {
                resources.push(resource);
            }
        }
        let mut seen = BTreeSet::new();
        resources.retain(|resource| seen.insert(resource.id));
        let resources = self.with_types(state, resources).await?;
        Ok(Draft::new(
            self.settings.clone(),
            resources,
            &self.directory,
        ))
    }
}

fn refused(refusal: Refusal) -> KcError {
    let status = if refusal.conflict {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    match refusal.error {
        None => KcError::new(status, refusal.message),
        // Keycloak answers these in OAuth's shape.
        Some(error) => KcError::raw(
            (
                status,
                Json(json!({ "error": error, "error_description": refusal.message })),
            )
                .into_response(),
        ),
    }
}

/// Write what a draft says.
async fn commit(state: &HekatekeyState, client_id: &str, draft: &Draft<'_>) -> KcResult<()> {
    let revision = draft.settings.revision;
    let applied = store(state)?
        .apply(client_id, revision, &draft.changes)
        .await;
    match applied.map_err(db("writing a resource server"))? {
        Applied::Done => Ok(()),
        Applied::Conflict => Err(KcError::conflict("The id or the name is already taken")),
        Applied::Stale => Err(KcError::conflict(CHANGED)),
        Applied::Missing => Err(KcError::conflict(
            "Something this refers to was removed at the same time: read it again",
        )),
    }
}

/// Record a change, `path` being what follows `resource-server`.
async fn log(
    state: &HekatekeyState,
    admin: &Admin,
    server: &Server,
    operation: &str,
    kind: &str,
    path: String,
) {
    let metadata = json!({
        "clientId": server.client.client_id,
        "operation": operation,
        "kind": kind,
        "path": path,
    });
    admin
        .audit(
            state,
            server.realm.org_id,
            AuditEventType::AuthorizationServicesUpdated,
            None,
            metadata,
        )
        .await;
}

/// Whether `value` has the part `pattern`, without case, `*` being anything
/// (the `LIKE '%…%'` of Keycloak's stores).
fn like(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.to_lowercase(), value.to_lowercase());
    let mut rest = value.as_str();
    pattern.split('*').all(|part| match rest.find(part) {
        Some(at) => {
            rest = &rest[at + part.len()..];
            true
        }
        None => false,
    })
}

fn json_list(values: impl Iterator<Item = Value>, first: Option<i64>, max: Option<i64>) -> Value {
    let max = max.or(Some(DEFAULT_MAX));
    Value::Array(page(values.collect(), first, max))
}

fn none() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

// ── a client becomes a resource server ───────────────────────────────────

/// What a client representation asks about authorization.
pub(super) struct Wanted {
    pub enabled: Option<bool>,
    /// Settings to import, on creation.
    pub settings: Option<Value>,
}

/// Read what `body` asks, `current` saying whether the client is a resource
/// server. One is confidential and has a service account, which is what its
/// Protection API tokens are for: switched on with it, as in Keycloak.
pub(super) fn wanted(body: &mut Map<String, Value>, current: bool) -> KcResult<Wanted> {
    let flag = |name: &str| body.get(name).and_then(Value::as_bool);
    let enabled = match body.get("authorizationServicesEnabled") {
        Some(value) if !value.is_null() && !value.is_boolean() => {
            return Err(KcError::bad_request(
                "authorizationServicesEnabled must be a boolean",
            ))
        }
        _ => flag("authorizationServicesEnabled"),
    };
    let settings = (body.get("authorizationSettings"))
        .filter(|settings| settings.as_object().is_some_and(|s| !s.is_empty()))
        .cloned();
    if enabled.unwrap_or(current) {
        if flag("publicClient") == Some(true) || flag("bearerOnly") == Some(true) {
            return Err(KcError::bad_request(
                "Only confidential clients are allowed to set authorization settings",
            ));
        }
        if flag("serviceAccountsEnabled") == Some(false) {
            return Err(KcError::bad_request(
                "a client with authorization services needs its service account: \
                 serviceAccountsEnabled cannot be false",
            ));
        }
        body.insert("serviceAccountsEnabled".into(), json!(true));
    }
    Ok(Wanted { enabled, settings })
}

pub(super) async fn is_enabled(state: &HekatekeyState, client_id: &str) -> KcResult<bool> {
    let Some(store) = state.storage.authorization_services.as_deref() else {
        return Ok(false);
    };
    let settings = store.settings(client_id).await;
    Ok(settings.map_err(db("reading a resource server"))?.is_some())
}

/// Turn `client` into a resource server with `settings`, or into one no
/// more.
pub(super) async fn set_enabled(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: &OAuthClient,
    enabled: bool,
    settings: Option<&Value>,
) -> KcResult<()> {
    let store = store(state)?;
    let id = client_uuid(&client.client_id).to_string();
    if !enabled {
        let server = load(state, admin, &realm.name, &id, &Moment::default()).await?;
        store
            .disable(&client.client_id)
            .await
            .map_err(db("removing a resource server"))?;
        log(
            state,
            admin,
            &server,
            "DELETE",
            "resource-server",
            String::new(),
        )
        .await;
        return Ok(());
    }
    store
        .enable(realm.org_id, &ResourceServer::new(&client.client_id))
        .await?;
    uma::give_protection_role(state, realm.org_id, &client.client_id).await?;
    let (name, id) = (&realm.name, &id);
    let server = consistently(|| async move {
        let mut server = load(state, admin, name, id, &Moment::default()).await?;
        if let Some(settings) = settings {
            let mut draft = server.draft(state, settings, Vec::new()).await?;
            draft.import(settings).map_err(refused)?;
            commit(state, &client.client_id, &draft).await?;
        }
        Ok(server)
    })
    .await?;
    log(
        state,
        admin,
        &server,
        "CREATE",
        "resource-server",
        String::new(),
    )
    .await;
    Ok(())
}

// ── the resource server ──────────────────────────────────────────────────

type OfServer = Path<(String, String)>;
type OfItem = Path<(String, String, String)>;

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
) -> KcResult<Json<Value>> {
    let server = load(&state, &admin, &realm, &id, &Moment::default()).await?;
    let mut value = server_json(&server.settings.server);
    let id = client_uuid(&server.client.client_id);
    value["id"] = json!(id);
    value["clientId"] = json!(id);
    value["name"] = json!(server.directory.client(&id.to_string()).map(|c| &c.name));
    Ok(Json(value))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let mut body = object(body.clone())?;
        // What it keeps is written at its own routes, or imported.
        for list in ["resources", "policies", "scopes"] {
            match body.remove(list) {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) if items.is_empty() => {}
                Some(_) => {
                    return Err(KcError::bad_request(format!(
                        "{list}: use the {list} routes, or import"
                    )))
                }
            }
        }
        let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
        draft.import(&Value::Object(body)).map_err(refused)?;
        commit(&state, &server.client.client_id, &draft).await?;
        log(
            &state,
            &admin,
            &server,
            "UPDATE",
            "resource-server",
            String::new(),
        )
        .await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(super) async fn get_settings(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    let (mut server, resources) = consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let resources = server.find(&state, &ResourceQuery::default()).await?;
        Ok((server, resources))
    })
    .await?;
    let mut users = users_of_policies(&server.settings);
    users.extend(owners(&resources));
    server.know(&state, users).await?;
    Ok(Json(export(
        &server.settings,
        &resources,
        &server.directory,
    )))
}

pub(super) async fn import(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let mut server = load_to_change(&state, &admin, &realm, &id).await?;
        let client_id = server.client.client_id.clone();
        let mut draft = server.draft(&state, &body, Vec::new()).await?;
        draft.import(&body).map_err(refused)?;
        commit(&state, &client_id, &draft).await?;
        log(
            &state,
            &admin,
            &server,
            "UPDATE",
            "resource-server",
            "/import".into(),
        )
        .await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

// ── resources ────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct ResourceFilter {
    #[serde(rename = "_id")]
    id: Option<String>,
    name: Option<String>,
    uri: Option<String>,
    owner: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    scope: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    matching_uri: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    exact_name: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    deep: Option<bool>,
    first: Option<i64>,
    max: Option<i64>,
}

/// Those a filter asks for (`ResourceSetService.find`).
async fn filtered(
    state: &HekatekeyState,
    server: &mut Server,
    filter: &ResourceFilter,
) -> KcResult<Vec<Resource>> {
    let given = |text: &Option<String>| text.clone().filter(|text| !text.trim().is_empty());
    let mut query = ResourceQuery {
        uri: given(&filter.uri),
        kind_like: given(&filter.kind),
        first: filter.first.unwrap_or(0),
        max: Some(filter.max.unwrap_or(DEFAULT_MAX)),
        ..ResourceQuery::default()
    };
    if let Some(id) = given(&filter.id) {
        match Uuid::parse_str(&id) {
            Ok(id) => query.ids = Some(vec![id]),
            Err(_) => return Ok(Vec::new()),
        }
    }
    match filter.exact_name {
        Some(true) => query.name = given(&filter.name),
        _ => query.name_like = given(&filter.name),
    }
    if let Some(owner) = given(&filter.owner) {
        server.know(state, vec![owner.clone()]).await?;
        let own = &server.client.client_id;
        let is_server = (server.directory.client(&owner)).is_some_and(|c| c.client_id == *own);
        query.owner = if is_server {
            Some(Owner::Server)
        } else {
            match server.directory.user(&owner) {
                Some(user) => Some(Owner::User(user)),
                None => return Ok(Vec::new()),
            }
        };
    }
    if let Some(name) = given(&filter.scope) {
        let scopes: Vec<Uuid> = (server.settings.scopes.iter())
            .filter(|scope| like(&name, &scope.name))
            .map(|scope| scope.id)
            .collect();
        query.any_scope = Some(scopes);
    }
    let found = server.find(state, &query).await?;
    let (Some(target), Some(true), true) = (&query.uri, filter.matching_uri, found.is_empty())
    else {
        return Ok(found);
    };
    Ok(server
        .by_pattern(state, target)
        .await?
        .into_iter()
        .collect())
}

pub(super) async fn list_resources(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(filter): Query<ResourceFilter>,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    consistently(|| async {
        let mut server = load(&state, &admin, &realm, &id, &moment).await?;
        let found = filtered(&state, &mut server, &filter).await?;
        server.know(&state, owners(&found)).await?;
        let deep = filter.deep.unwrap_or(true);
        Ok(Json(
            (found.iter())
                .map(|resource| resource_json(resource, &server.settings, &server.directory, deep))
                .collect(),
        ))
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct Named {
    name: Option<String>,
    fields: Option<String>,
}

impl Named {
    fn name(&self) -> KcResult<&str> {
        self.name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| KcError::bad_request("name is required"))
    }
}

pub(super) async fn search_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<Named>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let query = ResourceQuery {
            mentioned: Some(vec![q.name()?.to_string()]),
            owner: Some(Owner::Server),
            ..ResourceQuery::default()
        };
        let found = server.find(&state, &query).await?;
        let found = found.iter().find(|r| Some(&r.name) == q.name.as_ref());
        Ok(match found {
            Some(found) => Json(resource_json(
                found,
                &server.settings,
                &server.directory,
                true,
            ))
            .into_response(),
            None => none(),
        })
    })
    .await
}

pub(super) async fn create_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let created = consistently(|| async {
        let mut server = load_to_change(&state, &admin, &realm, &id).await?;
        let client_id = server.client.client_id.clone();
        let mut draft = server.draft(&state, &body, Vec::new()).await?;
        let created = draft
            .create_resource(&object(body.clone())?)
            .map_err(refused)?;
        commit(&state, &client_id, &draft).await?;
        Ok(created)
    })
    .await?;
    // Read apart: it is made only once.
    let moment = Moment::default();
    let (mut server, resource) = consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let resource = server.resource(&state, &created.to_string()).await?;
        Ok((server, resource))
    })
    .await?;
    server
        .know(&state, owners(std::slice::from_ref(&resource)))
        .await?;
    let path = format!("/resource/{created}");
    log(&state, &admin, &server, "CREATE", "resource", path).await;
    let shown = resource_json(&resource, &server.settings, &server.directory, true);
    Ok((StatusCode::CREATED, Json(shown)).into_response())
}

pub(super) async fn get_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, resource)): OfItem,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    consistently(|| async {
        let mut server = load(&state, &admin, &realm, &id, &moment).await?;
        let resource = server.resource(&state, &resource).await?;
        server
            .know(&state, owners(std::slice::from_ref(&resource)))
            .await?;
        Ok(Json(resource_json(
            &resource,
            &server.settings,
            &server.directory,
            true,
        )))
    })
    .await
}

pub(super) async fn update_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, resource)): OfItem,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let mut server = load_to_change(&state, &admin, &realm, &id).await?;
        let resource = server.resource(&state, &resource).await?;
        server
            .know(&state, owners(std::slice::from_ref(&resource)))
            .await?;
        let client_id = server.client.client_id.clone();
        let target = resource.id;
        let mut draft = server.draft(&state, &body, vec![resource]).await?;
        (draft.update_resource(&object(body.clone())?, target)).map_err(refused)?;
        commit(&state, &client_id, &draft).await?;
        let path = format!("/resource/{target}");
        log(&state, &admin, &server, "UPDATE", "resource", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

pub(super) async fn delete_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, resource)): OfItem,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let resource = server.resource(&state, &resource).await?.id;
        let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
        draft.delete_resource(resource);
        commit(&state, &server.client.client_id, &draft).await?;
        let path = format!("/resource/{resource}");
        log(&state, &admin, &server, "DELETE", "resource", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// What hangs on a resource: its `scopes`, `permissions` or `attributes`.
pub(super) async fn of_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, resource, what)): Path<(String, String, String, String)>,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let resource = server.resource(&state, &resource).await?;
        if what == "attributes" {
            return Ok(Json(json!(resource.attributes)));
        }
        let all = server.with_types(&state, vec![resource.clone()]).await?;
        let typed: Vec<&Resource> = all.iter().filter(|other| other.id != resource.id).collect();
        let mut scopes: Vec<Uuid> = resource.scopes.clone();
        scopes.extend(typed.iter().flat_map(|other| other.scopes.iter().copied()));
        if what == "scopes" {
            return Ok(Json(
                (server.settings.scopes.iter())
                    .filter(|scope| scopes.contains(&scope.id))
                    .map(|scope| json!({ "id": scope.id, "name": scope.name }))
                    .collect(),
            ));
        }
        if what != "permissions" {
            return Err(KcError::not_found("HTTP 404 Not Found"));
        }
        let about = |policy: &&Policy| {
            policy.kind.is_permission()
                && (policy.resources.contains(&resource.id)
                    || (typed.iter()).any(|other| policy.resources.contains(&other.id))
                    || (resource.kind.is_some() && policy.resource_type == resource.kind)
                    || (policy.kind == PolicyKind::Scope
                        && policy.resources.is_empty()
                        && policy.resource_type.is_none()
                        && policy.scopes.iter().any(|scope| scopes.contains(scope))))
        };
        Ok(Json(
            (server.settings.policies.iter())
                .filter(about)
                .map(brief)
                .collect(),
        ))
    })
    .await
}

fn brief(policy: &Policy) -> Value {
    json!({ "id": policy.id, "name": policy.name, "type": policy.kind.as_str() })
}

// ── scopes ───────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScopeFilter {
    scope_id: Option<String>,
    name: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
}

pub(super) async fn list_scopes(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<ScopeFilter>,
) -> KcResult<Json<Value>> {
    let server = load(&state, &admin, &realm, &id, &Moment::default()).await?;
    let found = (server.settings.scopes.iter())
        .filter(|scope| (q.scope_id.as_ref()).is_none_or(|id| scope.id.to_string() == *id))
        .filter(|scope| q.name.as_ref().is_none_or(|name| like(name, &scope.name)));
    Ok(Json(json_list(found.map(scope_json), q.first, q.max)))
}

pub(super) async fn search_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<Named>,
) -> KcResult<Response> {
    let server = load(&state, &admin, &realm, &id, &Moment::default()).await?;
    let name = q.name()?;
    let found = server.settings.scopes.iter().find(|s| s.name == name);
    Ok(found.map_or_else(none, |scope| Json(scope_json(scope)).into_response()))
}

/// As in Keycloak, a scope of the same name is written over.
pub(super) async fn create_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
        let created = draft.scope(&object(body.clone())?, None).map_err(refused)?;
        commit(&state, &server.client.client_id, &draft).await?;
        let path = format!("/scope/{created}");
        log(&state, &admin, &server, "CREATE", "scope", path).await;
        let shown = draft.settings.scope(created).map(scope_json);
        Ok((StatusCode::CREATED, Json(shown)).into_response())
    })
    .await
}

pub(super) async fn get_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope)): OfItem,
) -> KcResult<Json<Value>> {
    let server = load(&state, &admin, &realm, &id, &Moment::default()).await?;
    let scope = server.scope(&scope)?;
    Ok(Json(json!(server.settings.scope(scope).map(scope_json))))
}

pub(super) async fn update_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope)): OfItem,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let scope = server.scope(&scope)?;
        let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
        draft
            .scope(&object(body.clone())?, Some(scope))
            .map_err(refused)?;
        commit(&state, &server.client.client_id, &draft).await?;
        let path = format!("/scope/{scope}");
        log(&state, &admin, &server, "UPDATE", "scope", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn having_scope(
    state: &HekatekeyState,
    server: &Server,
    scope: Uuid,
) -> KcResult<Vec<Resource>> {
    let query = ResourceQuery {
        any_scope: Some(vec![scope]),
        ..ResourceQuery::default()
    };
    server.find(state, &query).await
}

pub(super) async fn delete_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope)): OfItem,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let scope = server.scope(&scope)?;
        if !having_scope(&state, &server, scope).await?.is_empty() {
            return Err(KcError::bad_request(
                "Scopes can not be removed while associated with resources.",
            ));
        }
        let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
        draft.delete_scope(scope);
        commit(&state, &server.client.client_id, &draft).await?;
        let path = format!("/scope/{scope}");
        log(&state, &admin, &server, "DELETE", "scope", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// What a scope is part of: `resources` or `permissions`.
pub(super) async fn of_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope, what)): Path<(String, String, String, String)>,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let scope = server.scope(&scope)?;
        match what.as_str() {
            "resources" => Ok(Json(
                (having_scope(&state, &server, scope).await?.iter())
                    .map(|resource| json!({ "_id": resource.id, "name": resource.name }))
                    .collect(),
            )),
            "permissions" => Ok(Json(
                (server.settings.policies.iter())
                    .filter(|policy| policy.scopes.contains(&scope))
                    .map(brief)
                    .collect(),
            )),
            _ => Err(KcError::not_found("HTTP 404 Not Found")),
        }
    })
    .await
}

// ── policies and permissions ─────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct PolicyFilter {
    policy_id: Option<String>,
    name: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    resource_type: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    permission: Option<bool>,
    fields: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
}

/// How a route shows a policy: `config` only in the untyped policy routes.
fn form(permission: bool, typed: bool, kind: PolicyKind) -> Form {
    if permission || typed {
        Form::Typed(kind)
    } else {
        Form::Generic
    }
}

/// A policy, with what it is about when `fields` asks for everything.
async fn shown(
    state: &HekatekeyState,
    server: &Server,
    policy: &Policy,
    form: Form,
    fields: Option<&str>,
) -> KcResult<Value> {
    let mut value = policy_json(policy, form);
    if fields == Some("*") {
        let mut resources = Vec::new();
        if !policy.resources.is_empty() {
            let query = ResourceQuery {
                ids: Some(policy.resources.clone()),
                ..ResourceQuery::default()
            };
            resources = server.find(state, &query).await?;
        }
        value["resources"] = json!(policy.resources);
        value["resourcesData"] = (resources.iter())
            .map(|r| resource_json(r, &server.settings, &server.directory, true))
            .collect();
        value["scopes"] = json!(policy.scopes);
        let scopes = policy
            .scopes
            .iter()
            .filter_map(|id| server.settings.scope(*id));
        value["scopesData"] = scopes.map(scope_json).collect();
    }
    Ok(value)
}

async fn list_where(
    state: &HekatekeyState,
    server: &Server,
    permission: bool,
    kind: Option<PolicyKind>,
    q: &PolicyFilter,
) -> KcResult<Response> {
    let given = |text: &Option<String>| text.clone().filter(|text| !text.trim().is_empty());
    let mut resources: Option<Vec<Uuid>> = None;
    if let Some(text) = given(&q.resource) {
        let query = match Uuid::parse_str(&text) {
            Ok(id) => ResourceQuery {
                ids: Some(vec![id]),
                ..ResourceQuery::default()
            },
            Err(_) => ResourceQuery {
                name_like: Some(text),
                ..ResourceQuery::default()
            },
        };
        let found = server.find(state, &query).await?;
        if found.is_empty() {
            return Ok(none());
        }
        resources = Some(found.iter().map(|resource| resource.id).collect());
    }
    let mut scopes: Option<Vec<Uuid>> = None;
    if let Some(text) = given(&q.scope) {
        let found: Vec<Uuid> = (server.settings.scopes.iter())
            .filter(|scope| scope.id.to_string() == text || like(&text, &scope.name))
            .map(|scope| scope.id)
            .collect();
        if found.is_empty() {
            return Ok(none());
        }
        scopes = Some(found);
    }
    let wanted = if permission { Some(true) } else { q.permission };
    let any = |ids: &[Uuid], of: &Option<Vec<Uuid>>| {
        of.as_ref()
            .is_none_or(|of| ids.iter().any(|id| of.contains(id)))
    };
    let found = (server.settings.policies.iter()).filter(|policy| {
        kind.is_none_or(|kind| policy.kind == kind)
            && wanted.is_none_or(|wanted| policy.kind.is_permission() == wanted)
            && given(&q.policy_id).is_none_or(|id| policy.id.to_string() == id)
            && given(&q.name).is_none_or(|name| like(&name, &policy.name))
            && given(&q.kind).is_none_or(|kind| policy.kind.as_str() == kind)
            && given(&q.resource_type).is_none_or(|kind| {
                policy
                    .resource_type
                    .as_ref()
                    .is_some_and(|t| like(&kind, t))
            })
            && any(&policy.resources, &resources)
            && any(&policy.scopes, &scopes)
    });
    let found = page(found.collect(), q.first, q.max.or(Some(DEFAULT_MAX)));
    let mut out = Vec::new();
    for policy in found {
        let form = form(permission, kind.is_some(), policy.kind);
        out.push(shown(state, server, policy, form, q.fields.as_deref()).await?);
    }
    Ok(Json(out).into_response())
}

async fn search_where(
    state: &HekatekeyState,
    server: &Server,
    permission: bool,
    kind: Option<PolicyKind>,
    q: &Named,
) -> KcResult<Response> {
    let name = q.name()?;
    let found = (server.settings.policies.iter())
        .find(|policy| policy.name == name && kind.is_none_or(|kind| policy.kind == kind));
    let Some(policy) = found else {
        return Ok(none());
    };
    let form = form(permission, kind.is_some(), policy.kind);
    let value = shown(state, server, policy, form, q.fields.as_deref()).await?;
    Ok(Json(value).into_response())
}

pub(super) async fn list_policies<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<PolicyFilter>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        list_where(&state, &server, PERMISSION, None, &q).await
    })
    .await
}

pub(super) async fn search_policy<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<Named>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        search_where(&state, &server, PERMISSION, None, &q).await
    })
    .await
}

pub(super) async fn providers<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
) -> KcResult<Json<Value>> {
    load(&state, &admin, &realm, &id, &Moment::default()).await?;
    Ok(Json(
        (PolicyKind::ALL.into_iter())
            .filter(|kind| !PERMISSION || kind.is_permission())
            .filter_map(|kind| {
                let (name, group) = kind.provider()?;
                Some(json!({ "type": kind.as_str(), "name": name, "group": group }))
            })
            .collect(),
    ))
}

fn check_space(permission: bool, kind: Option<PolicyKind>) -> KcResult<()> {
    match kind {
        Some(kind) if permission && !kind.is_permission() => Err(KcError::bad_request(format!(
            "a {} policy is not a permission",
            kind.as_str()
        ))),
        _ => Ok(()),
    }
}

async fn create(
    state: &HekatekeyState,
    admin: &Admin,
    mut server: Server,
    permission: bool,
    kind: Option<PolicyKind>,
    body: Value,
) -> KcResult<Response> {
    let named = body
        .get("type")
        .and_then(Value::as_str)
        .and_then(PolicyKind::parse);
    check_space(permission, kind.or(named))?;
    let client_id = server.client.client_id.clone();
    let mut draft = server.draft(state, &body, Vec::new()).await?;
    let written = kind.map_or(Form::Generic, Form::Typed);
    let created = (draft.create_policy(&object(body)?, written)).map_err(refused)?;
    commit(state, &client_id, &draft).await?;
    let mut value = Value::Null;
    if let Some(policy) = draft.settings.policy(created) {
        let form = form(permission, kind.is_some(), policy.kind);
        value = policy_json(policy, form);
        value["policies"] = json!(policy.policies);
        value["resources"] = json!(policy.resources);
        value["scopes"] = json!(policy.scopes);
    }
    let space = if permission { "permission" } else { "policy" };
    let path = format!("/{space}/{created}");
    log(state, admin, &server, "CREATE", "policy", path).await;
    Ok((StatusCode::CREATED, Json(value)).into_response())
}

pub(super) async fn create_policy<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        create(&state, &admin, server, PERMISSION, None, body.clone()).await
    })
    .await
}

/// `/{type}`: the policies of a type, or `/{id}`: one policy.
pub(super) async fn get_policy<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, policy)): OfItem,
    Query(q): Query<PolicyFilter>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        if let Some(kind) = PolicyKind::parse(&policy) {
            return list_where(&state, &server, PERMISSION, Some(kind), &q).await;
        }
        let policy = server.policy(&policy)?;
        let form = form(PERMISSION, false, policy.kind);
        let value = shown(&state, &server, policy, form, q.fields.as_deref()).await?;
        Ok(Json(value).into_response())
    })
    .await
}

pub(super) async fn create_typed<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, kind)): OfItem,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let kind = PolicyKind::parse(&kind).ok_or_else(|| {
            KcError::bad_request(format!("Policies of type [{kind}] are not supported"))
        })?;
        create(&state, &admin, server, PERMISSION, Some(kind), body.clone()).await
    })
    .await
}

async fn write(
    state: &HekatekeyState,
    admin: &Admin,
    mut server: Server,
    policy: &str,
    kind: Option<PolicyKind>,
    body: Value,
) -> KcResult<StatusCode> {
    let current = server.policy(policy)?.clone();
    if kind.is_some_and(|kind| kind != current.kind) {
        return Err(KcError::not_found("Could not find policy"));
    }
    // What it is about already, for what the body does not repeat.
    let mut about = Vec::new();
    if !current.resources.is_empty() {
        let query = ResourceQuery {
            ids: Some(current.resources.clone()),
            ..ResourceQuery::default()
        };
        about = server.find(state, &query).await?;
    }
    let client_id = server.client.client_id.clone();
    let mut draft = server.draft(state, &body, about).await?;
    let mut body = object(body)?;
    // The id in the path is the one that counts.
    body.remove("id");
    if kind.is_none() {
        body.entry("type").or_insert(json!(current.kind.as_str()));
    }
    let form = kind.map_or(Form::Generic, Form::Typed);
    (draft.policy(&body, form, Some(current.id))).map_err(refused)?;
    commit(state, &client_id, &draft).await?;
    let space = if current.kind.is_permission() {
        "permission"
    } else {
        "policy"
    };
    let path = format!("/{space}/{}", current.id);
    log(state, admin, &server, "UPDATE", "policy", path).await;
    Ok(StatusCode::CREATED)
}

async fn remove(
    state: &HekatekeyState,
    admin: &Admin,
    server: Server,
    policy: &str,
    kind: Option<PolicyKind>,
) -> KcResult<StatusCode> {
    let policy = server.policy(policy)?;
    if kind.is_some_and(|kind| kind != policy.kind) {
        return Err(KcError::not_found("Could not find policy"));
    }
    let mut draft = Draft::new(server.settings.clone(), Vec::new(), &server.directory);
    draft.delete_policy(policy.id);
    commit(state, &server.client.client_id, &draft).await?;
    let space = if policy.kind.is_permission() {
        "permission"
    } else {
        "policy"
    };
    let path = format!("/{space}/{}", policy.id);
    log(state, admin, &server, "DELETE", "policy", path).await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn update_policy(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, policy)): OfItem,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        write(&state, &admin, server, &policy, None, body.clone()).await
    })
    .await
}

pub(super) async fn delete_policy(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, policy)): OfItem,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        remove(&state, &admin, server, &policy, None).await
    })
    .await
}

/// `associatedPolicies`, `dependentPolicies`, `resources` or `scopes` of a
/// policy.
async fn links(
    state: &HekatekeyState,
    server: &Server,
    policy: &Policy,
    what: &str,
) -> KcResult<Json<Value>> {
    let shown = |policies: Vec<&Policy>| -> Value {
        policies
            .into_iter()
            .map(|policy| policy_json(policy, Form::Typed(policy.kind)))
            .collect()
    };
    let all = server.settings.policies.iter();
    Ok(Json(match what {
        "associatedPolicies" => shown(
            all.filter(|other| policy.policies.contains(&other.id))
                .collect(),
        ),
        "dependentPolicies" => shown(
            all.filter(|other| other.policies.contains(&policy.id))
                .collect(),
        ),
        "scopes" => (policy.scopes.iter())
            .filter_map(|id| server.settings.scope(*id))
            .map(|scope| json!({ "id": scope.id, "name": scope.name }))
            .collect(),
        "resources" => {
            let query = ResourceQuery {
                ids: Some(policy.resources.clone()),
                ..ResourceQuery::default()
            };
            (server.find(state, &query).await?.iter())
                .map(|resource| json!({ "_id": resource.id, "name": resource.name }))
                .collect()
        }
        _ => return Err(KcError::not_found("HTTP 404 Not Found")),
    }))
}

type OfTyped = Path<(String, String, String, String)>;

/// `/{type}/search`, `/{type}/{id}`, or `/{id}/scopes` and its like.
pub(super) async fn get_typed<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, first, second)): OfTyped,
    Query(q): Query<Named>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let Some(kind) = PolicyKind::parse(&first) else {
            let policy = server.policy(&first)?;
            return Ok(links(&state, &server, policy, &second)
                .await?
                .into_response());
        };
        if second == "search" {
            return search_where(&state, &server, PERMISSION, Some(kind), &q).await;
        }
        let policy = server.policy(&second)?;
        if policy.kind != kind {
            return Err(KcError::not_found("Could not find policy"));
        }
        let form = Form::Typed(kind);
        let value = shown(&state, &server, policy, form, q.fields.as_deref()).await?;
        Ok(Json(value).into_response())
    })
    .await
}

fn kind_or_404(name: &str) -> KcResult<PolicyKind> {
    let kind = PolicyKind::parse(name).filter(|kind| kind.provider().is_some());
    kind.ok_or_else(|| KcError::not_found("HTTP 404 Not Found"))
}

pub(super) async fn update_typed(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, kind, policy)): OfTyped,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let kind = kind_or_404(&kind)?;
        write(&state, &admin, server, &policy, Some(kind), body.clone()).await
    })
    .await
}

pub(super) async fn delete_typed(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, kind, policy)): OfTyped,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let kind = kind_or_404(&kind)?;
        remove(&state, &admin, server, &policy, Some(kind)).await
    })
    .await
}

/// `/{type}/{id}/scopes` and its like.
pub(super) async fn of_typed(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, kind, policy, what)): Path<(String, String, String, String, String)>,
) -> KcResult<Json<Value>> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load(&state, &admin, &realm, &id, &moment).await?;
        let kind = kind_or_404(&kind)?;
        let policy = server.policy(&policy)?;
        if policy.kind != kind {
            return Err(KcError::not_found("Could not find policy"));
        }
        links(&state, &server, policy, &what).await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::like;

    #[test]
    fn a_filter_finds_a_part_and_a_star_stands_for_anything() {
        for (pattern, value, expected) in [
            ("alb", "My Album", true),
            ("a*m", "My Album", true),
            ("m*a*x", "My Album", false),
            ("", "x", true),
            ("%", "x", false),
        ] {
            assert_eq!(like(pattern, value), expected, "{pattern} {value}");
        }
    }
}
