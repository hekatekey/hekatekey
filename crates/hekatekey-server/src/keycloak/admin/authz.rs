//! `/clients/{id}/authz/resource-server`: Keycloak's Authorization Services
//! administration (`services/.../authorization/admin`).
//!
//! The model, what a representation may say and the decisions are
//! `hekatekey_identity::authorization_services`; here is what they need of
//! the realm ([`Directory`]) and the routes. Policies and permissions are
//! the same routes under two names: `PERMISSION` tells which.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization_services::evaluate::{local_time, GroupNode, TooMuch};
use hekatekey_identity::authorization_services::representation::{
    export, mentioned_query, mentioned_users, policy_json, resource_json, scope_json, server_json,
    typed_query, Directory, Draft, Form, NamedClient, NamedRole, Names, Refusal,
};
use hekatekey_identity::authorization_services::{
    uri, Applied, AuthorizationServicesStore, Change, Owner, Policy, PolicyKind, Resource,
    ResourceQuery, ResourceServer, Settings, Target, MAX_LINKS, MAX_RESOURCES, MAX_WORK,
};
use hekatekey_identity::keycloak_representation::{client::client_uuid, role::MEMBERSHIP};
use hekatekey_identity::oauth_client::{ClientMetadata, OAuthClient};
use serde::{Deserialize, Serialize, Serializer as _};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, org_clients, ClientIds};
use super::groups::group_paths;
use super::roles::{all_stored, built_in_id};
use super::users::{all_records, record};
use super::{db, object, page, scopes, service_accounts, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

pub(crate) mod evaluation;

use evaluation::{in_place, Bounded, Place};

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
    /// Where work on it is done, from before it was read.
    place: Option<Place>,
}

/// How much the URIs and attributes of the resources one request reads can
/// take ([`Resource::size`]).
const MAX_SIZE: usize = 16 << 20;

/// What [`answer`] writes to.
type Answer = serde_json::Serializer<Bounded>;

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
    let seen = moment.seen().settings.clone();
    let settings = match seen {
        Some(settings) => settings,
        None => store(state)?
            .settings(&client.client_id)
            .await
            .map_err(db("reading a resource server"))?
            .ok_or_else(|| KcError::not_found("The client is not a resource server"))?,
    };
    let directory = directory(state, &realm).await?;
    Ok(Server {
        realm,
        client,
        settings,
        directory,
        moment: moment.clone(),
        place: None,
    })
}

/// [`load`], once there is a place to work in: what is read for the work is
/// a part of what it costs.
async fn load_to_work(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    moment: &Moment,
) -> KcResult<Server> {
    let org_id = admin.realm(state, realm).await?.org_id;
    let place = evaluation::place(org_id).await?;
    let mut server = load(state, admin, realm, id, moment).await?;
    server.place = Some(place);
    Ok(server)
}

/// [`load_to_work`], to change it: a client that can do more than the caller is not
/// the caller's to change, as at the routes of the client itself.
async fn load_to_change(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
) -> KcResult<Server> {
    // Always of now: what is written has to be on top of it.
    let server = load_to_work(state, admin, realm, id, &Moment::default()).await?;
    admin
        .check_client(state, &server.realm, &server.client)
        .await?;
    if !admin.operator
        && super::clients::policy(state, &server.client.client_id)
            .await?
            .all_organizations
    {
        return Err(KcError::forbidden());
    }
    Ok(server)
}

/// Do `work`, which reads a resource server and decides or writes, again
/// from the start when it changed in between.
async fn consistently<T, F>(work: impl Fn() -> F) -> KcResult<T>
where
    F: std::future::Future<Output = KcResult<T>>,
{
    for attempt in 1..ATTEMPTS {
        match work().await {
            Err(e) if e.status == StatusCode::CONFLICT && e.message == CHANGED => {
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
pub(crate) async fn directory(state: &HekatekeyState, realm: &Realm) -> KcResult<Directory> {
    let ids = ClientIds::load(state, realm).await?;
    let stored = all_stored(state, realm.org_id).await?;
    let roles = (MEMBERSHIP.into_iter())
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
        .collect();
    let clients = (org_clients(state, realm).await?.into_iter())
        .map(|client| NamedClient {
            id: client_uuid(&client.client_id),
            name: ids.of(&client.client_id).to_string(),
            client_id: client.client_id,
        })
        .collect();
    let groups = (group_paths(state, realm.org_id).await?.into_iter())
        .map(|(path, group)| GroupNode {
            id: group.group_id,
            parent: group.parent_group_id,
            name: group.name,
            path,
        })
        .collect();
    let client_scopes = (scopes::all(state, realm).await?.into_iter())
        .map(|scope| (scope.scope_id, scope.name))
        .collect();
    Ok(Directory {
        roles,
        clients,
        groups,
        client_scopes,
        users: Vec::new(),
    })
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

/// How many resources, and scopes of theirs, an evaluation can still read.
struct Left {
    resources: usize,
    scopes: usize,
}

impl Default for Left {
    fn default() -> Self {
        Self {
            resources: MAX_RESOURCES,
            // Each takes the evaluation a step or more.
            scopes: MAX_WORK,
        }
    }
}

fn scopes_of(resources: &[Resource]) -> usize {
    resources.iter().map(|resource| resource.scopes.len()).sum()
}

fn check_limits(found: &[Resource], instead: &str) -> KcResult<()> {
    if found.iter().map(Resource::size).sum::<usize>() > MAX_SIZE {
        return Err(KcError::bad_request(format!(
            "More than {} MiB of URIs and attributes: {instead}",
            MAX_SIZE >> 20
        )));
    }
    for (count, most, what) in [
        (found.len(), MAX_RESOURCES, "resources"),
        (scopes_of(found), MAX_LINKS, "scopes of the resources"),
    ] {
        if count > most {
            return Err(KcError::bad_request(format!(
                "More than {most} {what}: {instead}"
            )));
        }
    }
    Ok(())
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

    /// What matches `query` for an evaluation, which reads only so many: what
    /// `left` says, less those found.
    async fn some(
        &self,
        state: &HekatekeyState,
        query: ResourceQuery,
        left: &mut Left,
    ) -> KcResult<Vec<Resource>> {
        let query = ResourceQuery {
            brief: true,
            // The same whatever is left, so that an attempt finds what the one
            // before it read.
            max: Some(MAX_RESOURCES as i64 + 1),
            max_scopes: Some(MAX_WORK as i64 + 1),
            ..query
        };
        let found = self.find(state, &query).await?;
        let less = |left: usize, read: usize| {
            (left.checked_sub(read)).ok_or_else(|| evaluation::too_much(TooMuch))
        };
        left.resources = less(left.resources, found.len())?;
        left.scopes = less(left.scopes, scopes_of(&found))?;
        Ok(found)
    }

    /// What matches `query`, refused when it is more than one request works
    /// with: `instead` says what to do then.
    async fn bounded(
        &self,
        state: &HekatekeyState,
        query: ResourceQuery,
        instead: &str,
    ) -> KcResult<Vec<Resource>> {
        let all = MAX_RESOURCES as i64 + 1;
        let query = ResourceQuery {
            max: Some(query.max.map_or(all, |max| max.min(all))),
            max_scopes: query.max_scopes.or(Some(MAX_LINKS as i64 + 1)),
            max_size: Some(MAX_SIZE as i64),
            ..query
        };
        let found = self.find(state, &query).await?;
        check_limits(&found, instead)?;
        Ok(found)
    }

    /// The resources, and the resource server's own that share a type with
    /// one of somebody else (or one that `body` brings in).
    async fn with_types(
        &self,
        state: &HekatekeyState,
        mut resources: Vec<Resource>,
        body: Option<&Value>,
    ) -> KcResult<Vec<Resource>> {
        let mut known: HashSet<Uuid> = resources.iter().map(|resource| resource.id).collect();
        let imported = body.map(|body| (body, &self.directory, self.client.client_id.as_str()));
        if let Some(query) = typed_query(&resources, imported) {
            let instead = "too many have the type of a resource of a user";
            let typed = self.bounded(state, query, instead).await?;
            resources.extend(typed.into_iter().filter(|typed| known.insert(typed.id)));
        }
        Ok(resources)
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

    /// One resource, whose owner [`Server::know`] looked up.
    fn shown(&self, resource: &Resource) -> Value {
        resource_json(resource, &Names::new(&self.settings, &self.directory), true)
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

    /// The resources that `body` mentions, and `more`, to put changes
    /// together with.
    async fn mentioned(
        &mut self,
        state: &HekatekeyState,
        body: &Value,
        more: Vec<Resource>,
    ) -> KcResult<Vec<Resource>> {
        let users = mentioned_users(body);
        self.know(state, users.clone()).await?;
        let instead = "name fewer at once";
        let mut resources = match mentioned_query(body, &self.directory.users_named(&users)) {
            Some(query) => self.bounded(state, query, instead).await?,
            None => Vec::new(),
        };
        resources.extend(more);
        let mut seen = HashSet::new();
        resources.retain(|resource| seen.insert(resource.id));
        check_limits(&resources, instead)?;
        Ok(resources)
    }

    /// [`Server::mentioned`], for policies: those about a resource of a user
    /// can name the scopes of its type.
    async fn mentioned_by_policies(
        &mut self,
        state: &HekatekeyState,
        body: &Value,
        more: Vec<Resource>,
    ) -> KcResult<Vec<Resource>> {
        let resources = self.mentioned(state, body, more).await?;
        self.with_types(state, resources, Some(body)).await
    }

    /// The place [`load_to_work`] waited for, or one from now on.
    async fn place(&mut self) -> KcResult<Place> {
        if let Some(place) = &self.place {
            return Ok(place.clone());
        }
        let place = evaluation::place(self.realm.org_id).await?;
        self.place = Some(place.clone());
        Ok(place)
    }

    /// Put changes together, knowing `resources`: `work` says which.
    async fn draft<T: Send + 'static>(
        mut self,
        resources: Vec<Resource>,
        work: impl FnOnce(&mut Draft<'_>) -> Result<T, Refusal> + Send + 'static,
    ) -> KcResult<Drafted<T>> {
        let place = self.place().await?;
        // Not for what comes after: writing waits for others.
        self.place = None;
        let (server, drafted) = in_place(place, move || {
            let drafted = {
                let mut draft = Draft::new(self.settings.clone(), resources, &self.directory);
                work(&mut draft).map(|made| (made, draft.changes))
            };
            (self, drafted)
        })
        .await?;
        let (made, changes) = drafted.map_err(refused)?;
        Ok(Drafted {
            server,
            changes,
            made,
        })
    }
}

/// Changes to a resource server that can be written, and what `work` of
/// [`Server::draft`] made of them.
struct Drafted<T> {
    server: Server,
    changes: Vec<Change>,
    made: T,
}

impl<T> Drafted<T> {
    async fn commit(&self, state: &HekatekeyState) -> KcResult<()> {
        let (client, revision) = (&self.server.client, self.server.settings.revision);
        let applied = store(state)?
            .apply(&client.client_id, revision, &self.changes)
            .await;
        match applied.map_err(db("writing a resource server"))? {
            Applied::Done => Ok(()),
            Applied::Conflict => Err(KcError::conflict("The id or the name is already taken")),
            Applied::Stale => Err(KcError::conflict(CHANGED)),
            Applied::InUse => Err(KcError::conflict("The policy is applied by another one")),
            Applied::Missing => Err(KcError::conflict(
                "Something this refers to was removed at the same time: read it again",
            )),
        }
    }
}

/// The JSON that `work` writes of a resource server, where it holds up
/// nothing else, and only so much of it ([`MAX_ANSWER`]).
///
/// [`MAX_ANSWER`]: evaluation::MAX_ANSWER
async fn answer(
    mut server: Server,
    work: impl FnOnce(&Server, &mut Answer) -> serde_json::Result<()> + Send + 'static,
) -> KcResult<Response> {
    let place = server.place().await?;
    let written = in_place(place, move || {
        let mut out = Answer::new(Bounded::default());
        work(&server, &mut out).map(|()| out.into_inner().0)
    });
    let written = written.await?.map_err(evaluation::unwritten)?;
    Ok(([(header::CONTENT_TYPE, "application/json")], written).into_response())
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

pub(super) async fn is_enabled(state: &HekatekeyState, client_id: &str) -> KcResult<bool> {
    let Some(store) = state.storage.authorization_services.as_deref() else {
        return Ok(false);
    };
    let settings = store.settings(client_id).await;
    Ok(settings.map_err(db("reading a resource server"))?.is_some())
}

/// Make `client` a resource server no more, and give it the metadata that
/// this allows it: both, or neither.
pub(super) async fn turn_off(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: &OAuthClient,
    metadata: &ClientMetadata,
) -> KcResult<()> {
    let id = client_uuid(&client.client_id).to_string();
    let server = load(state, admin, &realm.name, &id, &Moment::default()).await?;
    store(state)?
        .disable(&client.client_id, Some(metadata))
        .await
        .map_err(db("removing a resource server"))?;
    let path = String::new();
    log(state, admin, &server, "DELETE", "resource-server", path).await;
    Ok(())
}

/// `server`, with what `body` has written over it.
async fn imported(
    state: &HekatekeyState,
    mut server: Server,
    body: Arc<Value>,
) -> KcResult<Server> {
    let resources = server
        .mentioned_by_policies(state, &body, Vec::new())
        .await?;
    let drafted = server
        .draft(resources, move |draft| draft.import(&body))
        .await?;
    drafted.commit(state).await?;
    Ok(drafted.server)
}

/// Turn `client` into a resource server with `settings`.
pub(super) async fn turn_on(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: &OAuthClient,
    settings: Option<&Value>,
) -> KcResult<()> {
    let store = store(state)?;
    let id = client_uuid(&client.client_id).to_string();
    store
        .enable(realm.org_id, &ResourceServer::new(&client.client_id))
        .await?;
    let (name, id) = (&realm.name, &id);
    let settings = &settings.cloned().map(Arc::new);
    let server = consistently(|| async move {
        let now = Moment::default();
        match settings {
            None => load(state, admin, name, id, &now).await,
            Some(settings) => {
                let server = load_to_work(state, admin, name, id, &now).await?;
                imported(state, server, settings.clone()).await
            }
        }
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
    crate::keycloak::uma::grant_protection(state, realm.org_id, &client.client_id)
        .await
        .map_err(db("granting uma_protection"))?;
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
        let body = Value::Object(body);
        let drafted = server.draft(Vec::new(), move |draft| draft.import(&body));
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        log(
            &state,
            &admin,
            &drafted.server,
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
) -> KcResult<Response> {
    let moment = Moment::default();
    let (mut server, resources) = consistently(|| async {
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let instead = "an export holds no more";
        let all = server.bounded(&state, ResourceQuery::default(), instead);
        let resources = all.await?;
        Ok((server, resources))
    })
    .await?;
    let mut users = users_of_policies(&server.settings);
    users.extend(owners(&resources));
    server.know(&state, users).await?;
    answer(server, move |server, out| {
        export(&server.settings, &resources, &server.directory).serialize(out)
    })
    .await
}

/// Export the Authorization Services settings of `client` as JSON, or `None`
/// when Authorization Services is not enabled on that client.
pub(super) async fn export_settings(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client_id: &str,
) -> KcResult<Option<Value>> {
    if !is_enabled(state, client_id).await? {
        return Ok(None);
    }
    let id = client_uuid(client_id).to_string();
    let moment = Moment::default();
    let (mut server, resources) = consistently(|| async {
        let server = load_to_work(state, admin, &realm.name, &id, &moment).await?;
        let instead = "an export holds no more";
        let all = server.bounded(state, ResourceQuery::default(), instead);
        let resources = all.await?;
        Ok((server, resources))
    })
    .await?;
    let mut users = users_of_policies(&server.settings);
    users.extend(owners(&resources));
    server.know(state, users).await?;
    let exported = serde_json::to_value(export(&server.settings, &resources, &server.directory))
        .map_err(|e| KcError::internal("exporting authorization settings", e))?;
    Ok(Some(exported))
}

pub(super) async fn import(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let body = Arc::new(body);
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let server = imported(&state, server, body.clone()).await?;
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
        first: filter.first.unwrap_or(0).max(0),
        // `server.bounded` below hard-caps both item count (10_000) and total
        // serialized byte size (16 MiB), returning 400 when exceeded.
        max: match filter.max {
            None => Some(DEFAULT_MAX),
            Some(max) if max < 0 => None,
            Some(max) => Some(max),
        },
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
    let instead = "ask for fewer with first and max";
    let found = server.bounded(state, query.clone(), instead).await?;
    let (Some(target), Some(true), true) = (&query.uri, filter.matching_uri, found.is_empty())
    else {
        return Ok(found);
    };
    // Nothing has the URI itself: the resource whose pattern it matches, of
    // those the other filters ask for. Keycloak forgets these here.
    let patterned = ResourceQuery {
        owner: query.owner.or(Some(Owner::Server)),
        with_uris: true,
        uri: None,
        first: 0,
        max: None,
        ..query.clone()
    };
    let candidates = server.bounded(state, patterned, instead).await?;
    let target = target.clone();
    in_place(server.place().await?, move || {
        let patterns = (candidates.iter()).flat_map(|r| r.uris.iter().map(String::as_str));
        let best = uri::best_match(patterns, &target).map(str::to_string);
        best.and_then(|best| candidates.into_iter().find(|r| r.uris.contains(&best)))
            .into_iter()
            .collect()
    })
    .await
}

pub(super) async fn list_resources(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(filter): Query<ResourceFilter>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let mut server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let found = filtered(&state, &mut server, &filter).await?;
        server.know(&state, owners(&found)).await?;
        let deep = filter.deep.unwrap_or(true);
        answer(server, move |server, out| {
            let names = Names::new(&server.settings, &server.directory);
            // One at a time: together they can be longer than an answer.
            out.collect_seq((found.iter()).map(|resource| resource_json(resource, &names, deep)))
        })
        .await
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
            Some(found) => Json(server.shown(found)).into_response(),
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
        let resources = server.mentioned(&state, &body, Vec::new()).await?;
        let body = object(body.clone())?;
        let drafted = server.draft(resources, move |draft| draft.create_resource(&body));
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        Ok(drafted.made)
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
    Ok((StatusCode::CREATED, Json(server.shown(&resource))).into_response())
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
        Ok(Json(server.shown(&resource)))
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
        let target = resource.id;
        let resources = server.mentioned(&state, &body, vec![resource]).await?;
        let body = object(body.clone())?;
        let drafted = server.draft(resources, move |draft| draft.update_resource(&body, target));
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        let path = format!("/resource/{target}");
        log(&state, &admin, &drafted.server, "UPDATE", "resource", path).await;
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
        let drafted = server.draft(Vec::new(), move |draft| {
            draft.delete_resource(resource);
            Ok(())
        });
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        let path = format!("/resource/{resource}");
        log(&state, &admin, &drafted.server, "DELETE", "resource", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// What hangs on a resource: its `scopes`, `permissions` or `attributes`.
pub(super) async fn of_resource(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, resource, what)): Path<(String, String, String, String)>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let resource = server.resource(&state, &resource).await?;
        match what.as_str() {
            "attributes" => {
                answer(server, move |_, out| {
                    resource.attributes.unwrap_or_default().serialize(out)
                })
                .await
            }
            "scopes" => {
                let all = server.with_types(&state, vec![resource], None).await?;
                answer(server, move |server, out| {
                    let scopes: HashSet<Uuid> = (all.iter())
                        .flat_map(|resource| resource.scopes.iter().copied())
                        .collect();
                    let found = (server.settings.scopes.iter())
                        .filter(|scope| scopes.contains(&scope.id))
                        .map(|scope| json!({ "id": scope.id, "name": scope.name }));
                    out.collect_seq(found)
                })
                .await
            }
            "permissions" => {
                let all = server
                    .with_types(&state, vec![resource.clone()], None)
                    .await?;
                answer(server, move |server, out| {
                    let resources: HashSet<Uuid> = all.iter().map(|r| r.id).collect();
                    let scopes: HashSet<Uuid> = (all.iter())
                        .flat_map(|r| r.scopes.iter().copied())
                        .collect();
                    let about = |policy: &&Policy| {
                        policy.kind.is_permission()
                            && (policy.resources.iter().any(|id| resources.contains(id))
                                || (resource.kind.is_some()
                                    && policy.resource_type == resource.kind)
                                || (policy.kind == PolicyKind::Scope
                                    && policy.resources.is_empty()
                                    && policy.resource_type.is_none()
                                    && policy.scopes.iter().any(|scope| scopes.contains(scope))))
                    };
                    out.collect_seq(server.settings.policies.iter().filter(about).map(brief))
                })
                .await
            }
            _ => Err(KcError::not_found("HTTP 404 Not Found")),
        }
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
        let body = object(body.clone())?;
        let drafted = server.draft(Vec::new(), move |draft| {
            let created = draft.scope(&body, None)?;
            Ok((created, draft.settings.scope(created).map(scope_json)))
        });
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        let (created, shown) = &drafted.made;
        let path = format!("/scope/{created}");
        log(&state, &admin, &drafted.server, "CREATE", "scope", path).await;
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
        let body = object(body.clone())?;
        let drafted = server.draft(Vec::new(), move |draft| draft.scope(&body, Some(scope)));
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        let path = format!("/scope/{scope}");
        log(&state, &admin, &drafted.server, "UPDATE", "scope", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

fn having_scope(scope: Uuid) -> ResourceQuery {
    ResourceQuery {
        any_scope: Some(vec![scope]),
        brief: true,
        max_scopes: Some(0),
        ..ResourceQuery::default()
    }
}

/// The ids and names of what matches `query`.
async fn named(state: &HekatekeyState, server: Server, query: ResourceQuery) -> KcResult<Response> {
    let found = server.bounded(state, query, "list the resources").await?;
    answer(server, move |_, out| {
        let named = |r: &Resource| json!({ "_id": r.id, "name": r.name });
        out.collect_seq(found.iter().map(named))
    })
    .await
}

pub(super) async fn delete_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope)): OfItem,
) -> KcResult<StatusCode> {
    consistently(|| async {
        let server = load_to_change(&state, &admin, &realm, &id).await?;
        let scope = server.scope(&scope)?;
        let one = ResourceQuery {
            max: Some(1),
            ..having_scope(scope)
        };
        if !server.find(&state, &one).await?.is_empty() {
            return Err(KcError::bad_request(
                "Scopes can not be removed while associated with resources.",
            ));
        }
        let drafted = server.draft(Vec::new(), move |draft| {
            draft.delete_scope(scope);
            Ok(())
        });
        let drafted = drafted.await?;
        drafted.commit(&state).await?;
        let path = format!("/scope/{scope}");
        log(&state, &admin, &drafted.server, "DELETE", "scope", path).await;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// What a scope is part of: `resources` or `permissions`.
pub(super) async fn of_scope(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, scope, what)): Path<(String, String, String, String)>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let scope = server.scope(&scope)?;
        match what.as_str() {
            "resources" => named(&state, server, having_scope(scope)).await,
            "permissions" => {
                answer(server, move |server, out| {
                    let all = server.settings.policies.iter();
                    out.collect_seq(all.filter(|p| p.scopes.contains(&scope)).map(brief))
                })
                .await
            }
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

/// These policies, each with what it is about when `fields` asks for
/// everything; `alone`: not as a list.
async fn shown(
    state: &HekatekeyState,
    server: Server,
    policies: Vec<(Policy, Form)>,
    fields: Option<&str>,
    alone: bool,
) -> KcResult<Response> {
    let full = fields == Some("*");
    let mut resources: HashMap<Uuid, Resource> = HashMap::new();
    if full {
        let instead = "ask for fewer policies, or without fields";
        let about = policies.iter().flat_map(|(policy, _)| &policy.resources);
        let ids: BTreeSet<Uuid> = about.clone().copied().collect();
        if !ids.is_empty() {
            let query = ResourceQuery {
                ids: Some(ids.into_iter().collect()),
                ..ResourceQuery::default()
            };
            let found = server.bounded(state, query, instead).await?;
            resources = found.into_iter().map(|r| (r.id, r)).collect();
        }
        // The answer repeats a resource for each policy about it.
        let scopes = about.filter_map(|id| resources.get(id));
        if scopes.map(|resource| resource.scopes.len()).sum::<usize>() > MAX_LINKS {
            return Err(KcError::bad_request(format!(
                "More than {MAX_LINKS} scopes of the resources: {instead}"
            )));
        }
    }
    answer(server, move |server, out| {
        let names = Names::new(&server.settings, &server.directory);
        let shown = |(policy, form): (Policy, Form)| {
            let mut value = policy_json(&policy, form);
            if full {
                let resources = policy.resources.iter().filter_map(|id| resources.get(id));
                value["resourcesData"] = resources
                    .map(|resource| resource_json(resource, &names, true))
                    .collect();
                value["resources"] = json!(policy.resources);
                value["scopes"] = json!(policy.scopes);
                value["scopesData"] = names.scopes_json(&policy.scopes);
            }
            value
        };
        let mut all = policies.into_iter().map(shown);
        if alone {
            all.next().serialize(out)
        } else {
            out.collect_seq(all)
        }
    })
    .await
}

/// [`shown`], of one.
async fn shown_alone(
    state: &HekatekeyState,
    server: Server,
    policy: Policy,
    form: Form,
    fields: Option<&str>,
) -> KcResult<Response> {
    shown(state, server, vec![(policy, form)], fields, true).await
}

async fn list_where(
    state: &HekatekeyState,
    server: Server,
    permission: bool,
    kind: Option<PolicyKind>,
    q: &PolicyFilter,
) -> KcResult<Response> {
    let given = |text: &Option<String>| text.clone().filter(|text| !text.trim().is_empty());
    let mut resources: Option<HashSet<Uuid>> = None;
    if let Some(text) = given(&q.resource) {
        let query = match Uuid::parse_str(&text) {
            Ok(id) => ResourceQuery {
                ids: Some(vec![id]),
                ..ResourceQuery::default()
            },
            Err(_) => ResourceQuery {
                name_like: Some(text),
                brief: true,
                max_scopes: Some(0),
                ..ResourceQuery::default()
            },
        };
        let instead = "say more of the name of the resource";
        let found = server.bounded(state, query, instead).await?;
        if found.is_empty() {
            return Ok(none());
        }
        resources = Some(found.iter().map(|resource| resource.id).collect());
    }
    let mut scopes: Option<HashSet<Uuid>> = None;
    if let Some(text) = given(&q.scope) {
        let found: HashSet<Uuid> = (server.settings.scopes.iter())
            .filter(|scope| scope.id.to_string() == text || like(&text, &scope.name))
            .map(|scope| scope.id)
            .collect();
        if found.is_empty() {
            return Ok(none());
        }
        scopes = Some(found);
    }
    let wanted = if permission { Some(true) } else { q.permission };
    let any = |ids: &[Uuid], of: &Option<HashSet<Uuid>>| {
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
    let formed = |policy: &Policy| form(permission, kind.is_some(), policy.kind);
    let found = (found.into_iter())
        .map(|policy| (policy.clone(), formed(policy)))
        .collect();
    shown(state, server, found, q.fields.as_deref(), false).await
}

async fn search_where(
    state: &HekatekeyState,
    server: Server,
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
    let policy = policy.clone();
    shown_alone(state, server, policy, form, q.fields.as_deref()).await
}

pub(super) async fn list_policies<const PERMISSION: bool>(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Query(q): Query<PolicyFilter>,
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        list_where(&state, server, PERMISSION, None, &q).await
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
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        search_where(&state, server, PERMISSION, None, &q).await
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
            .map(|kind| {
                let (name, group) = kind.provider();
                json!({ "type": kind.as_str(), "name": name, "group": group })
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
    let resources = server
        .mentioned_by_policies(state, &body, Vec::new())
        .await?;
    let written = kind.map_or(Form::Generic, Form::Typed);
    let body = object(body)?;
    let drafted = server.draft(resources, move |draft| {
        let created = draft.create_policy(&body, written)?;
        let mut value = Value::Null;
        if let Some(policy) = draft.settings.policy(created) {
            let form = form(permission, kind.is_some(), policy.kind);
            value = policy_json(policy, form);
            value["policies"] = json!(policy.policies);
            value["resources"] = json!(policy.resources);
            value["scopes"] = json!(policy.scopes);
        }
        Ok((created, value))
    });
    let drafted = drafted.await?;
    drafted.commit(state).await?;
    let (created, value) = &drafted.made;
    let space = if permission { "permission" } else { "policy" };
    let path = format!("/{space}/{created}");
    log(state, admin, &drafted.server, "CREATE", "policy", path).await;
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
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        if let Some(kind) = PolicyKind::parse(&policy) {
            return list_where(&state, server, PERMISSION, Some(kind), &q).await;
        }
        let policy = server.policy(&policy)?.clone();
        let form = form(PERMISSION, false, policy.kind);
        shown_alone(&state, server, policy, form, q.fields.as_deref()).await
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
            brief: true,
            ..ResourceQuery::default()
        };
        let instead = "the policy is about too many";
        about = server.bounded(state, query, instead).await?;
    }
    let resources = server.mentioned_by_policies(state, &body, about).await?;
    let mut body = object(body)?;
    // The id in the path is the one that counts.
    body.remove("id");
    if kind.is_none() {
        body.entry("type").or_insert(json!(current.kind.as_str()));
    }
    let form = kind.map_or(Form::Generic, Form::Typed);
    let target = Some(current.id);
    let drafted = server.draft(resources, move |draft| draft.policy(&body, form, target));
    let drafted = drafted.await?;
    drafted.commit(state).await?;
    let space = if current.kind.is_permission() {
        "permission"
    } else {
        "policy"
    };
    let path = format!("/{space}/{}", current.id);
    log(state, admin, &drafted.server, "UPDATE", "policy", path).await;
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
    let id = policy.id;
    let space = if policy.kind.is_permission() {
        "permission"
    } else {
        "policy"
    };
    let drafted = server.draft(Vec::new(), move |draft| draft.delete_policy(id));
    let drafted = drafted.await?;
    drafted.commit(state).await?;
    let path = format!("/{space}/{id}");
    log(state, admin, &drafted.server, "DELETE", "policy", path).await;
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
    server: Server,
    policy: Uuid,
    what: &str,
) -> KcResult<Response> {
    let of = |server: &Server| server.settings.policy(policy).cloned();
    let policy = of(&server).ok_or_else(|| KcError::not_found("Could not find policy"))?;
    let what = match what {
        "resources" => {
            let query = ResourceQuery {
                ids: Some(policy.resources),
                brief: true,
                max_scopes: Some(0),
                ..ResourceQuery::default()
            };
            return named(state, server, query).await;
        }
        "associatedPolicies" | "dependentPolicies" | "scopes" => what.to_string(),
        _ => return Err(KcError::not_found("HTTP 404 Not Found")),
    };
    answer(server, move |server, out| {
        let shown = |policy: &Policy| policy_json(policy, Form::Typed(policy.kind));
        let all = server.settings.policies.iter();
        match what.as_str() {
            "associatedPolicies" => {
                let applied: HashSet<&Uuid> = policy.policies.iter().collect();
                out.collect_seq(all.filter(|p| applied.contains(&p.id)).map(shown))
            }
            "dependentPolicies" => {
                out.collect_seq(all.filter(|p| p.policies.contains(&policy.id)).map(shown))
            }
            _ => {
                let names = Names::new(&server.settings, &server.directory);
                let scopes = policy.scopes.iter().filter_map(|id| names.scopes.get(id));
                out.collect_seq(scopes.map(|s| json!({ "id": s.id, "name": s.name })))
            }
        }
    })
    .await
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
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let Some(kind) = PolicyKind::parse(&first) else {
            let policy = server.policy(&first)?.id;
            return links(&state, server, policy, &second).await;
        };
        if second == "search" {
            return search_where(&state, server, PERMISSION, Some(kind), &q).await;
        }
        let policy = server.policy(&second)?;
        if policy.kind != kind {
            return Err(KcError::not_found("Could not find policy"));
        }
        let (policy, form) = (policy.clone(), Form::Typed(kind));
        shown_alone(&state, server, policy, form, q.fields.as_deref()).await
    })
    .await
}

fn kind_or_404(name: &str) -> KcResult<PolicyKind> {
    PolicyKind::parse(name).ok_or_else(|| KcError::not_found("HTTP 404 Not Found"))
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
) -> KcResult<Response> {
    let moment = Moment::default();
    consistently(|| async {
        let server = load_to_work(&state, &admin, &realm, &id, &moment).await?;
        let kind = kind_or_404(&kind)?;
        let policy = server.policy(&policy)?;
        if policy.kind != kind {
            return Err(KcError::not_found("Could not find policy"));
        }
        let policy = policy.id;
        links(&state, server, policy, &what).await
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
