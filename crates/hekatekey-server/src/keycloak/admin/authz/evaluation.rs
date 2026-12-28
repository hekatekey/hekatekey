//! `/policy/evaluate`: what somebody would be granted now, and why
//! (`PolicyEvaluationService`, `PolicyEvaluationResponseBuilder`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::authorization_services::evaluate::{
    Budget, Caller, Decision, Effect, Evaluator, Questions, TooMuch,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::token::{AccessTokenClaims, AccessTokenGrant, TokenSubjectKind};

use serde::Serialize;
use serde_json::value::RawValue;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

use super::*;
use crate::auth::token_routes::{member_in_good_standing, within_role};
use crate::keycloak::claims::{self, RealmContext, Source};
use crate::keycloak::scoped;

/// How many resources, types and sets of scopes can be asked for by name,
/// and how many roles.
const MAX_NAMED: usize = 1_000;

/// How many scopes they can name, all together.
const MAX_SCOPES: usize = 10_000;

/// How many different sets of scopes can be asked for of whatever has them:
/// each is a search of its own.
const MAX_SEARCHES: usize = 100;

/// How many attributes a context can have, and how many bytes in all.
const MAX_ATTRIBUTES: usize = 100;
const MAX_CONTEXT: usize = 64 * 1024;

/// How long an answer can be, in bytes: it repeats every policy at every
/// resource it was applied to.
pub(super) const MAX_ANSWER: usize = 16 << 20;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::keycloak::admin) struct Asked {
    /// Ids or usernames, as in Keycloak.
    user_id: Option<String>,
    client_id: Option<String>,
    #[serde(default)]
    role_ids: Option<Vec<String>>,
    #[serde(default)]
    context: Option<Context>,
    #[serde(default)]
    resources: Option<Vec<Value>>,
    #[serde(default)]
    entitlements: bool,
    /// Of admin permissions. For any other client Keycloak reads it and it
    /// changes nothing.
    #[serde(default, rename = "resourceType")]
    _resource_type: Option<String>,
}

/// Keycloak takes any key, and reads this one.
#[derive(Default, Deserialize)]
struct Context {
    #[serde(default)]
    attributes: BTreeMap<String, Option<String>>,
}

pub(in crate::keycloak::admin) async fn evaluate(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): OfServer,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let asked: Asked = serde_json::from_value(body)
        .map_err(|e| KcError::bad_request(format!("not an evaluation request: {e}")))?;
    if asked
        .resources
        .as_ref()
        .is_some_and(|named| named.len() > MAX_NAMED)
    {
        let error = format!("resources: at most {MAX_NAMED} can be asked for at once");
        return Err(KcError::bad_request(error));
    }
    if asked.role_ids.iter().flatten().count() > MAX_NAMED {
        let error = format!("roleIds: at most {MAX_NAMED} can be named at once");
        return Err(KcError::bad_request(error));
    }
    let attributes = asked.context.iter().flat_map(|context| &context.attributes);
    let bytes = attributes
        .clone()
        .map(|(name, value)| name.len() + value.as_ref().map_or(0, String::len));
    if attributes.clone().count() > MAX_ATTRIBUTES || bytes.sum::<usize>() > MAX_CONTEXT {
        return Err(KcError::bad_request(format!(
            "context: at most {MAX_ATTRIBUTES} attributes and {MAX_CONTEXT} bytes"
        )));
    }
    let moment = Moment::default();
    let (mut server, caller, questions) =
        consistently(|| read(&state, &admin, &realm, &id, &asked, &moment)).await?;
    let answer = in_place(server.place().await?, move || {
        let (settings, groups) = (&server.settings, &server.directory.groups);
        let budget = Budget::default();
        let evaluator = Evaluator::new(settings, groups, &caller, &budget);
        let decisions = evaluator.decide(&questions).map_err(too_much)?;
        answer(settings, &caller, &questions.resources, &decisions)
    })
    .await??;
    Ok(([(header::CONTENT_TYPE, "application/json")], answer).into_response())
}

/// How much work on whole resource servers there is at once in this process:
/// less than there are processors, as the same threads check passwords.
static PLACES: LazyLock<usize> = LazyLock::new(|| {
    let processors = std::thread::available_parallelism().map_or(2, |n| n.get());
    (processors / 2).clamp(2, 4)
});

/// How much of it can be one realm's: the others always find a place it did
/// not take.
static OF_A_REALM: LazyLock<usize> = LazyLock::new(|| *PLACES / 2);

static FREE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(*PLACES)));

/// The share of each realm that has work or waits for it.
static REALMS: LazyLock<Mutex<HashMap<Uuid, Weak<Semaphore>>>> = LazyLock::new(Mutex::default);

fn share_of(org_id: Uuid) -> Arc<Semaphore> {
    let mut realms = REALMS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(share) = realms.get(&org_id).and_then(Weak::upgrade) {
        return share;
    }
    realms.retain(|_, share| share.strong_count() > 0);
    let share = Arc::new(Semaphore::new(*OF_A_REALM));
    realms.insert(org_id, Arc::downgrade(&share));
    share
}

/// How long a request waits for a place.
const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// A place to work in, of a realm's share and of all there are, until the
/// last clone of it goes.
#[derive(Clone)]
pub(super) struct Place(#[allow(dead_code)] Arc<[OwnedSemaphorePermit; 2]>);

/// Wait for a place for work of the realm `org_id`; 503 when there is none
/// for long.
pub(super) async fn place(org_id: Uuid) -> KcResult<Place> {
    let taken = async {
        // Its own share first: what waits for that is in nobody else's way.
        let own = share_of(org_id).acquire_owned().await?;
        Ok::<_, AcquireError>(Place(Arc::new([own, FREE.clone().acquire_owned().await?])))
    };
    match tokio::time::timeout(MAX_WAIT, taken).await {
        Ok(place) => {
            place.map_err(|e: AcquireError| KcError::internal("work on a resource server", e))
        }
        Err(_) => Err(KcError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too much is asked for at once: try again later",
        )),
    }
}

/// Do `work` where it holds up nothing else. It keeps its place until it
/// ends, also when nobody waits for the answer any more.
pub(super) async fn in_place<T: Send + 'static>(
    place: Place,
    work: impl FnOnce() -> T + Send + 'static,
) -> KcResult<T> {
    tokio::task::spawn_blocking(move || {
        let _place = place;
        work()
    })
    .await
    .map_err(|e| KcError::internal("work on a resource server", e))
}

/// Every place there is, for a test to see what waits for one.
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
pub(crate) async fn every_place() -> OwnedSemaphorePermit {
    let all = FREE.clone().acquire_many_owned(*PLACES as u32);
    all.await.unwrap()
}

pub(super) fn too_much(limit: TooMuch) -> KcError {
    KcError::bad_request(limit.to_string())
}

/// Everything a decision depends on, the settings and the resources of the
/// same moment.
async fn read(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    asked: &Asked,
    moment: &Moment,
) -> KcResult<(Server, Caller, Questions)> {
    let mut server = load_to_work(state, admin, realm, id, moment).await?;
    if asked.entitlements {
        return Err(KcError::bad_request(
            "entitlements: ask with no resources to evaluate all of them",
        ));
    }
    let caller = caller(state, admin, &mut server, asked).await?;
    let questions = questions(state, &server, &caller, asked).await?;
    Ok((server, caller, questions))
}

/// The caller an evaluation is about: the claims are those of a token the
/// client would get for the user now.
async fn caller(
    state: &HekatekeyState,
    admin: &Admin,
    server: &mut Server,
    asked: &Asked,
) -> KcResult<Caller> {
    let given = |text: &Option<String>| text.clone().filter(|text| !text.trim().is_empty());
    let mut attributes = BTreeMap::new();
    for (name, value) in asked.context.iter().flat_map(|c| &c.attributes) {
        // Keycloak lets this one stand for the client; `clientId` says it.
        if name == "kc.client.id" {
            return Err(KcError::bad_request(
                "kc.client.id: use clientId for the client that asks",
            ));
        }
        if let Some(value) = value {
            let values = value.split(',').map(str::to_string).collect();
            attributes.insert(name.clone(), values);
        }
    }

    let mut client = server.client.client_id.clone();
    if let Some(id) = given(&asked.client_id) {
        let named = server.directory.client(&id);
        // The same for one there is not: whether there is, is for those who
        // see clients.
        let own = named.is_some_and(|named| named.client_id == client);
        if !own && !admin.sees_clients() {
            return Err(KcError::new(
                StatusCode::FORBIDDEN,
                "You have no access to this client",
            ));
        }
        let named = named
            .ok_or_else(|| KcError::bad_request(format!("Client [{id}] could not be found")))?;
        client = named.client_id.clone();
    }
    let org_id = server.realm.org_id;
    let org = state.orgs.get_organization(org_id).await?;
    let now = Utc::now();
    let mut caller = Caller {
        client: Some(client.clone()),
        attributes,
        now: local_time(now, &org.timezone),
        ..Caller::default()
    };

    if let Some(user) = given(&asked.user_id) {
        if !admin.sees_users() {
            return Err(KcError::new(
                StatusCode::FORBIDDEN,
                "You have no access to this user",
            ));
        }
        server.know(state, vec![user.clone()]).await?;
        let subject = server
            .directory
            .user(&user)
            .ok_or_else(|| KcError::bad_request(format!("User [{user}] could not be found")))?;
        caller.subject = Some(subject);
        let account = state.keycloak().service_account(org_id, subject).await?;
        let role = match &account {
            Some(_) => None,
            None => {
                let role = member_in_good_standing(state, org_id, subject).await?;
                // There is no token to show what it would do.
                let refused = || KcError::bad_request(format!("User [{user}] is not active"));
                Some(role.ok_or_else(refused)?)
            }
        };
        let (claims, scopes) = token_claims(state, server, &client, subject, role).await?;
        caller.claims = claims;
        caller.client_scopes = scopes;
        held_by(state, org_id, subject, account.is_some(), &mut caller).await?;
        caller.stored_roles.extend(role.map(Target::MembershipRole));
        caller.roles = server.directory.roles_in(&caller.claims);
    } else {
        // Nobody in particular: the client itself, whose token would have only
        // the roles named.
        caller
            .claims
            .insert("azp".into(), json!(server.directory.name_of(&client)));
        let account = state.keycloak().client_service_account(&client).await?;
        if let Some(account) = account {
            caller.subject = Some(account.user_id);
            held_by(state, org_id, account.user_id, true, &mut caller).await?;
        }
    }
    for role in asked.role_ids.iter().flatten() {
        let role = server
            .directory
            .role(role)
            .ok_or_else(|| KcError::bad_request(format!("Role [{role}] could not be found")))?;
        caller.roles.insert(role.target.clone());
    }
    Ok(caller)
}

/// The groups and the stored roles of a member or a service account.
async fn held_by(
    state: &HekatekeyState,
    org_id: Uuid,
    subject: Uuid,
    account: bool,
    caller: &mut Caller,
) -> KcResult<()> {
    caller.groups = if account {
        let groups = state.keycloak().service_account_groups(subject).await?;
        groups.into_iter().collect()
    } else {
        let groups = &state.storage.groups;
        let groups = groups.list_groups_for_user(org_id, subject).await?;
        groups.into_iter().map(|group| group.group_id).collect()
    };
    let held = state.keycloak().effective_roles(org_id, subject).await?;
    caller.stored_roles = held.into_iter().map(Target::Role).collect();
    Ok(())
}

/// The claims of a token of `client` for `subject`, a member with `role` or
/// a service account, and the ids of the client scopes it would have.
async fn token_claims(
    state: &HekatekeyState,
    server: &Server,
    client: &str,
    subject: Uuid,
    role: Option<hekatekey_identity::role::Role>,
) -> KcResult<(Map<String, Value>, HashSet<Uuid>)> {
    let realm = &server.realm;
    let (realm, issuer) = crate::keycloak::Realm::load(state, &realm.name, realm.org_id)
        .await?
        .ok_or_else(|| KcError::bad_request("the realm issues no tokens: it has no issuer"))?;
    let source = Source::load(&realm, client, Some(subject)).await?;
    let mut requested = source.configuration().with_defaults(&[]);
    // A default scope of the API is there only when the member's role holds it.
    let defaults = source.configuration().scopes.iter();
    let of_api = defaults.filter(|scope| scope.api && !scope.optional);
    let of_api: Vec<String> = of_api.map(|scope| scope.name.clone()).collect();
    let refused: Vec<String> = match role {
        Some(_) => {
            let held = within_role(state, realm.org_id, role, &of_api).await?;
            requested.extend(held.iter().cloned());
            let refused = of_api.into_iter().filter(|name| !held.contains(name));
            refused.collect()
        }
        None => {
            requested.extend(of_api);
            Vec::new()
        }
    };
    let grant = AccessTokenGrant {
        issuer,
        audience: realm.default_audience.clone(),
        kind: match role {
            Some(_) => TokenSubjectKind::User,
            None => TokenSubjectKind::Client,
        },
        subject,
        org_id: realm.org_id,
        scopes: ScopeSet::from_stored(&requested),
        client_id: client.to_string(),
        role,
        family_id: None,
        ttl: Duration::minutes(5),
        more_audiences: Vec::new(),
        auth_time: None,
        acr: None,
        amr: None,
    };
    let mut token = AccessTokenClaims::new(grant, Utc::now());
    let scope_ids: HashMap<String, Uuid> = (source.configuration().scopes.iter())
        .map(|scope| (scope.name.clone(), scope.scope_id))
        .collect();
    let context = RealmContext {
        source: Some(Arc::new(source)),
        requested: Some(requested),
        ..RealmContext::default()
    };
    let alg = state
        .org_settings(realm.org_id)
        .await?
        .tokens
        .signing_algorithm;
    let enriched = claims::enrich_access_token(&realm, &mut token, alg, context);
    scoped(realm.clone(), enriched)
        .await
        .map_err(db("building the claims of a token"))?;
    let applied = claims::applied_scopes(&token);
    let applied = applied.iter().filter(|name| !refused.contains(name));
    let applied = applied.filter_map(|name| scope_ids.get(name).copied());
    let applied = applied.collect();
    match serde_json::to_value(&token) {
        Ok(Value::Object(claims)) => Ok((claims, applied)),
        _ => Err(KcError::internal("the claims of a token", "not an object")),
    }
}

/// How a request names resources.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Named<'a> {
    Id(Uuid),
    Name(&'a str),
    Type(&'a str),
    /// Whatever has one of the scopes at this place.
    Scopes(usize),
}

/// What to decide: everything the caller could ask for when nothing is named
/// (`Permissions.all`).
async fn questions(
    state: &HekatekeyState,
    server: &Server,
    caller: &Caller,
    asked: &Asked,
) -> KcResult<Questions> {
    let missing = |what: &str, name: &str| {
        KcError::bad_request(format!("{what} [{name}] could not be found"))
    };
    let mut questions = Questions::default();
    let mut left = Left::default();
    let named = asked.resources.as_deref().unwrap_or_default();
    if named.is_empty() {
        questions.scopes.push(BTreeSet::new());
        for owner in [Some(Owner::Server), caller.subject.map(Owner::User)] {
            let query = ResourceQuery {
                owner,
                ..ResourceQuery::default()
            };
            if owner.is_some() {
                let owned = server.some(state, query, &mut left).await?;
                questions.resources.extend(owned);
            }
        }
        for place in 0..questions.resources.len() {
            questions.ask(Some(place), 0).map_err(too_much)?;
        }
        return with_types(state, server, questions, left).await;
    }

    // What is named, and each set of scopes and each question once.
    let by_name: HashMap<&str, Uuid> = (server.settings.scopes.iter())
        .map(|scope| (scope.name.as_str(), scope.id))
        .collect();
    let mut sets: HashMap<BTreeSet<Uuid>, usize> = HashMap::new();
    let mut wanted: Vec<(Named, usize)> = Vec::new();
    let mut seen = HashSet::new();
    let mut names_left = MAX_SCOPES;
    for one in named {
        let text = |name: &str| one.get(name).and_then(Value::as_str);
        let scopes = one.get("scopes").and_then(Value::as_array);
        let mut ids = BTreeSet::new();
        for scope in scopes.into_iter().flatten() {
            names_left = names_left.checked_sub(1).ok_or_else(|| {
                KcError::bad_request(format!(
                    "resources: at most {MAX_SCOPES} scopes can be named at once"
                ))
            })?;
            let name = scope.as_str().or_else(|| scope.get("name")?.as_str());
            let name = name.unwrap_or_default();
            ids.insert(*by_name.get(name).ok_or_else(|| missing("Scope", name))?);
        }
        let next = sets.len();
        let set = *sets.entry(ids).or_insert(next);
        let name = if let Some(id) = text("_id") {
            Named::Id(Uuid::parse_str(id).map_err(|_| missing("Resource", id))?)
        } else if let Some(name) = text("name") {
            Named::Name(name)
        } else if let Some(kind) = text("type") {
            Named::Type(kind)
        } else {
            Named::Scopes(set)
        };
        if seen.insert((name, set)) {
            wanted.push((name, set));
        }
    }
    questions.scopes = vec![BTreeSet::new(); sets.len()];
    for (ids, place) in sets {
        questions.scopes[place] = ids;
    }

    // Those named one by one are read together.
    let ids: BTreeSet<Uuid> = (wanted.iter())
        .filter_map(|(name, _)| match name {
            Named::Id(id) => Some(*id),
            _ => None,
        })
        .collect();
    let names: BTreeSet<&str> = (wanted.iter())
        .filter_map(|(name, _)| match name {
            Named::Name(name) => Some(*name),
            _ => None,
        })
        .collect();
    let mut found: HashMap<Named, Vec<usize>> = HashMap::new();
    let mut places: HashMap<Uuid, usize> = HashMap::new();
    let mut keep = |resources: &mut Vec<Resource>, resource: Resource| -> usize {
        *places.entry(resource.id).or_insert_with(|| {
            resources.push(resource);
            resources.len() - 1
        })
    };
    if !ids.is_empty() {
        let query = ResourceQuery {
            ids: Some(ids.iter().copied().collect()),
            ..ResourceQuery::default()
        };
        for resource in server.some(state, query, &mut left).await? {
            let id = resource.id;
            let place = keep(&mut questions.resources, resource);
            found.entry(Named::Id(id)).or_default().push(place);
        }
    }
    if !names.is_empty() {
        let query = ResourceQuery {
            mentioned: Some(names.iter().map(|name| name.to_string()).collect()),
            owner: Some(Owner::Server),
            ..ResourceQuery::default()
        };
        for resource in server.some(state, query, &mut left).await? {
            let texts = BTreeSet::from([resource.id.to_string(), resource.name.clone()]);
            let place = keep(&mut questions.resources, resource);
            for name in texts.iter().filter_map(|text| names.get(text.as_str())) {
                found.entry(Named::Name(name)).or_default().push(place);
            }
        }
    }
    let kinds: BTreeSet<&str> = (wanted.iter())
        .filter_map(|(name, _)| match name {
            Named::Type(kind) => Some(*kind),
            _ => None,
        })
        .collect();
    if !kinds.is_empty() {
        let query = ResourceQuery {
            kinds: Some(kinds.iter().map(|kind| kind.to_string()).collect()),
            ..ResourceQuery::default()
        };
        for resource in server.some(state, query, &mut left).await? {
            let kind = resource.kind.as_deref().and_then(|kind| kinds.get(kind));
            let place = keep(&mut questions.resources, resource.clone());
            if let Some(kind) = kind {
                found.entry(Named::Type(kind)).or_default().push(place);
            }
        }
    }
    let searches = wanted.iter().filter(|(n, _)| matches!(n, Named::Scopes(_)));
    if searches.count() > MAX_SEARCHES {
        return Err(KcError::bad_request(format!(
            "resources: at most {MAX_SEARCHES} can be asked for by their scopes alone"
        )));
    }
    for (name, set) in &wanted {
        if let Named::Scopes(set) = name {
            let query = ResourceQuery {
                any_scope: Some(questions.scopes[*set].iter().copied().collect()),
                ..ResourceQuery::default()
            };
            let read = server.some(state, query, &mut left).await?;
            let read = read.into_iter();
            let read = read.map(|resource| keep(&mut questions.resources, resource));
            found.insert(*name, read.collect());
        }
        let matching = found.get(name).map_or(&[][..], Vec::as_slice);
        match name {
            Named::Id(id) if matching.is_empty() => {
                return Err(missing("Resource", &id.to_string()))
            }
            Named::Name(name) if matching.is_empty() => return Err(missing("Resource", name)),
            Named::Scopes(_) if matching.is_empty() => {
                // Each scope is asked for alone.
                for scope in questions.scopes[*set].clone() {
                    let alone = questions.scopes.len();
                    questions.scopes.push(BTreeSet::from([scope]));
                    questions.ask(None, alone).map_err(too_much)?;
                }
            }
            _ => {
                for place in matching {
                    questions.ask(Some(*place), *set).map_err(too_much)?;
                }
            }
        }
    }
    with_types(state, server, questions, left).await
}

/// The questions, with the resource server's own resources of the types that
/// users' resources have.
async fn with_types(
    state: &HekatekeyState,
    server: &Server,
    mut questions: Questions,
    mut left: Left,
) -> KcResult<Questions> {
    let kinds: BTreeSet<String> = (questions.resources.iter())
        .filter(|resource| resource.owner != Owner::Server)
        .filter_map(|resource| resource.kind.clone())
        .collect();
    let known: HashSet<Uuid> = questions.resources.iter().map(|r| r.id).collect();
    if !kinds.is_empty() {
        let query = ResourceQuery {
            kinds: Some(kinds.into_iter().collect()),
            owner: Some(Owner::Server),
            ..ResourceQuery::default()
        };
        let typed = server.some(state, query, &mut left).await?;
        let typed = typed.into_iter().filter(|typed| !known.contains(&typed.id));
        questions.resources.extend(typed);
    }
    Ok(questions)
}

/// What a policy said, as `PolicyResultRepresentation`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Said<'a> {
    policy: &'a RawValue,
    status: &'static str,
    associated_policies: Vec<Said<'a>>,
    /// Only of one that did not permit.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct NamedScope<'a> {
    id: Uuid,
    name: &'a str,
}

/// An `EvaluationResultRepresentation`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Outcome<'a> {
    resource: Value,
    scopes: Vec<NamedScope<'a>>,
    policies: Vec<Said<'a>>,
    status: &'static str,
    allowed_scopes: Vec<NamedScope<'a>>,
    denied_scopes: Vec<NamedScope<'a>>,
}

#[derive(Serialize)]
struct Granted<'a> {
    #[serde(flatten)]
    resource: Option<GrantedResource<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<&'a str>,
}

#[derive(Serialize)]
struct GrantedResource<'a> {
    rsid: Uuid,
    rsname: &'a str,
}

/// A text that ends with an error at [`MAX_ANSWER`].
#[derive(Default)]
pub(super) struct Bounded(pub(super) Vec<u8>);

impl Write for Bounded {
    fn write(&mut self, more: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + more.len() > MAX_ANSWER {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(more);
        Ok(more.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn status(permitted: bool) -> &'static str {
    if permitted {
        "PERMIT"
    } else {
        "DENY"
    }
}

/// A `PolicyEvaluationResponse`, written one result at a time.
fn answer(
    settings: &Settings,
    caller: &Caller,
    known: &[Resource],
    decisions: &[Decision],
) -> KcResult<Vec<u8>> {
    // Asked for with scopes there are not, two can be the same, unless one is
    // denied for just that.
    let mut seen = HashSet::new();
    let mut decided: Vec<(Option<&Resource>, &Decision)> = (decisions.iter())
        .filter(|decision| seen.insert((decision.resource, &decision.asked, decision.permitted)))
        .map(|decision| (decision.resource.map(|place| &known[place]), decision))
        .collect();
    let scopes: HashMap<Uuid, &str> = (settings.scopes.iter())
        .map(|scope| (scope.id, scope.name.as_str()))
        .collect();
    let resources: HashMap<Uuid, &str> = (known.iter())
        .map(|resource| (resource.id, resource.name.as_str()))
        .collect();
    let named = |ids: &mut dyn Iterator<Item = &Uuid>| -> Vec<NamedScope> {
        ids.filter_map(|id| {
            Some(NamedScope {
                id: *id,
                name: scopes.get(id)?,
            })
        })
        .collect()
    };
    let names = |ids: &[Uuid], names: &HashMap<Uuid, &str>| -> Value {
        ids.iter().filter_map(|id| names.get(id).copied()).collect()
    };

    // Every policy that was applied, once.
    let applied: HashSet<Uuid> = (decided.iter())
        .flat_map(|(_, decision)| &decision.permissions)
        .flat_map(|said| (said.policies.iter().map(|(id, _)| *id)).chain([said.permission]))
        .collect();
    let mut shown: HashMap<Uuid, (Box<RawValue>, Box<RawValue>)> = HashMap::new();
    let mut length = 0;
    for policy in settings.policies.iter().filter(|p| applied.contains(&p.id)) {
        let of = names(&policy.scopes, &scopes);
        let raw = |value: &Value| serde_json::value::to_raw_value(value).map_err(unwritten);
        let value = raw(&json!({
            "id": policy.id,
            "name": policy.name,
            "description": policy.description,
            "type": policy.kind.as_str(),
            "decisionStrategy": policy.strategy.as_str(),
            "resources": names(&policy.resources, &resources),
            "scopes": of,
        }))?;
        // The answer has each of them at least once.
        length += value.get().len();
        if length > MAX_ANSWER {
            return Err(too_long());
        }
        shown.insert(policy.id, (value, raw(&of)?));
    }
    let said = |id: Uuid, effect: Effect, associated_policies| {
        let (policy, scopes) = shown.get(&id)?;
        Some(Said {
            policy,
            status: status(effect == Effect::Permit),
            associated_policies,
            scopes: (effect != Effect::Permit).then_some(scopes),
        })
    };

    // Those of no resource first, as their name starts with "Any".
    decided.sort_by_key(|(resource, _)| resource.map(|r| (&r.name, r.id)));
    let mut out = Bounded::default();
    write!(out, "{{\"results\":[").map_err(unfinished)?;
    for (at, (resource, decision)) in decided.iter().enumerate() {
        if at > 0 {
            write!(out, ",").map_err(unfinished)?;
        }
        let asked = named(&mut decision.asked.iter());
        let list: Vec<&str> = asked.iter().map(|scope| scope.name).collect();
        let list = list.join(", ");
        let resource = match resource {
            None => json!({ "name": format!("Any Resource with Scopes [{list}]") }),
            Some(resource) if asked.is_empty() => {
                json!({ "_id": resource.id, "name": resource.name })
            }
            Some(resource) => json!({
                "_id": resource.id,
                "name": format!("{} with scopes [{list}]", resource.name),
            }),
        };
        let policies = (decision.permissions.iter())
            .filter_map(|answer| {
                let associated = (answer.policies.iter())
                    .filter_map(|(id, effect)| said(*id, *effect, Vec::new()))
                    .collect();
                said(answer.permission, answer.effect, associated)
            })
            .collect();
        let result = Outcome {
            resource,
            scopes: asked,
            policies,
            status: status(decision.permitted),
            allowed_scopes: named(&mut decision.scopes.iter()),
            denied_scopes: named(&mut decision.asked.difference(&decision.scopes)),
        };
        serde_json::to_writer(&mut out, &result).map_err(unwritten)?;
    }

    let permissions: Vec<Granted> = (decided.iter())
        .filter(|(_, decision)| decision.permitted)
        .map(|(resource, decision)| Granted {
            resource: resource.map(|resource| GrantedResource {
                rsid: resource.id,
                rsname: &resource.name,
            }),
            scopes: (decision.scopes.iter())
                .filter_map(|id| scopes.get(id).copied())
                .collect(),
        })
        .collect();
    #[derive(Serialize)]
    struct Rpt<'a> {
        #[serde(flatten)]
        claims: Map<String, Value>,
        authorization: Permissions<'a>,
    }
    #[derive(Serialize)]
    struct Permissions<'a> {
        permissions: Vec<Granted<'a>>,
    }
    let mut claims = caller.claims.clone();
    claims.remove("authorization");
    let rpt = Rpt {
        claims,
        authorization: Permissions { permissions },
    };
    // Nothing was decided: no grant, whatever Keycloak says there.
    let all = !decided.is_empty() && decided.iter().all(|(_, decision)| decision.permitted);
    let all = status(all);
    write!(
        out,
        "],\"entitlements\":false,\"status\":\"{all}\",\"rpt\":"
    )
    .map_err(unfinished)?;
    serde_json::to_writer(&mut out, &rpt).map_err(unwritten)?;
    write!(out, "}}").map_err(unfinished)?;
    Ok(out.0)
}

fn too_long() -> KcError {
    KcError::bad_request(format!(
        "The answer would be longer than {} MiB: ask for less",
        MAX_ANSWER >> 20
    ))
}

/// Only its length ends an answer early.
fn unfinished(_: std::io::Error) -> KcError {
    too_long()
}

pub(super) fn unwritten(e: serde_json::Error) -> KcError {
    if e.is_io() {
        too_long()
    } else {
        KcError::internal("an answer", e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn only_so_much_is_worked_on_at_once_also_when_nobody_waits() {
        let most = *PLACES;
        assert!((2..=4).contains(&most));
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        // Each of another realm.
        let run = || {
            let (now, peak) = (now.clone(), peak.clone());
            tokio::spawn(async move {
                let work = move || {
                    peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    now.fetch_sub(1, Ordering::SeqCst);
                };
                in_place(place(Uuid::new_v4()).await?, work).await
            })
        };
        let first: Vec<_> = (0..most).map(|_| run()).collect();
        while peak.load(Ordering::SeqCst) < most {
            tokio::task::yield_now().await;
        }
        // Whoever asked has gone: the work has not, and keeps its place.
        first.iter().for_each(|waiting| waiting.abort());
        for waiting in (0..2 * most).map(|_| run()).collect::<Vec<_>>() {
            assert!(waiting.await.unwrap().is_ok());
        }
        assert_eq!(peak.load(Ordering::SeqCst), most);

        // One realm takes its share, and another still finds a place.
        let (one, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut held = Vec::new();
        for _ in 0..*OF_A_REALM {
            held.push(place(one).await.ok().unwrap());
        }
        let soon = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, place(one)).await.is_err());
        assert!(tokio::time::timeout(soon, place(other)).await.is_ok());
        held.pop();
        assert!(tokio::time::timeout(soon, place(one)).await.is_ok());
        drop(held);
        // Nothing is kept of a realm without work.
        drop(share_of(other));
        assert!(!REALMS.lock().unwrap().contains_key(&one));
    }
}
