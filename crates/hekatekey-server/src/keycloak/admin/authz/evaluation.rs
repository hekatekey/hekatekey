//! `/policy/evaluate`: what somebody would be granted now, and why
//! (`PolicyEvaluationService`, `PolicyEvaluationResponseBuilder`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;

use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::authorization_services::evaluate::{
    Caller, Decision, Effect, Evaluator, Request, TooMuch,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::token::{AccessTokenClaims, AccessTokenGrant, TokenSubjectKind};

use serde::Serialize;
use serde_json::value::RawValue;

use super::*;
use crate::keycloak::{claims, scoped};

/// How many resources, types and sets of scopes can be asked for by name.
pub(super) const MAX_NAMED: usize = 1_000;

/// How long an answer can be, in bytes: it repeats every policy at every
/// resource it was applied to.
const MAX_ANSWER: usize = 16 << 20;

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
    let moment = Moment::default();
    let (server, caller, requests, known) =
        consistently(|| read(&state, &admin, &realm, &id, &asked, &moment)).await?;
    // Long enough at the limits to hold up what else this thread serves.
    let answer = tokio::task::spawn_blocking(move || {
        let evaluator = Evaluator::new(&server.settings, &server.directory.groups, &caller);
        let decisions = evaluator.decide(&requests).map_err(too_much)?;
        let decided = requests.iter().zip(&decisions).collect();
        answer(&server.settings, &caller, &known, decided)
    });
    let answer = answer
        .await
        .map_err(|e| KcError::internal("an evaluation", e))??;
    Ok(([(header::CONTENT_TYPE, "application/json")], answer).into_response())
}

fn too_much(limit: TooMuch) -> KcError {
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
) -> KcResult<(Server, Caller, Vec<Request>, Vec<Resource>)> {
    let mut server = load(state, admin, realm, id, moment).await?;
    if asked.entitlements {
        return Err(KcError::bad_request(
            "entitlements: ask with no resources to evaluate all of them",
        ));
    }
    let caller = caller(state, admin, &mut server, asked).await?;
    let (requests, known) = requests(state, &server, &caller, asked).await?;
    let about = known.iter().map(|resource| resource.id).collect();
    server.share(state, about).await?;
    Ok((server, caller, requests, known))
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
        let named = named
            .ok_or_else(|| KcError::bad_request(format!("Client [{id}] could not be found")))?;
        if named.client_id != client && !admin.sees_clients() {
            return Err(KcError::new(
                StatusCode::FORBIDDEN,
                "You have no access to this client",
            ));
        }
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
        let links = state.keycloak().client_scope_links(org_id, &client).await?;
        let scopes: Vec<&(Uuid, String)> = (server.directory.client_scopes.iter())
            .filter(|(id, _)| links.contains(&(*id, false)))
            .collect();
        caller.client_scopes = scopes.iter().map(|(id, _)| *id).collect();
        let names: Vec<&str> = scopes.iter().map(|(_, name)| name.as_str()).collect();
        let account = state.keycloak().service_account(org_id, subject).await?;
        let role = match &account {
            Some(_) => None,
            None => Some(state.orgs.get_membership(org_id, subject).await?.role),
        };
        caller.claims = token_claims(state, server, &client, subject, role, &names).await?;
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
    let own = state
        .keycloak()
        .client_service_account(&server.client.client_id);
    let own = own.await?.map(|account| account.user_id);
    caller.owns = caller.subject.map(|subject| match own == Some(subject) {
        true => Owner::Server,
        false => Owner::User(subject),
    });
    for role in asked.role_ids.iter().flatten() {
        let role = server
            .directory
            .role(role)
            .ok_or_else(|| KcError::bad_request(format!("Role [{role}] could not be found")))?;
        caller.roles.insert(role.target.clone());
    }
    Ok(caller)
}

/// The groups a member, or a service account, is directly in.
pub(super) async fn groups_of(
    state: &HekatekeyState,
    org_id: Uuid,
    subject: Uuid,
    account: bool,
) -> KcResult<HashSet<Uuid>> {
    if account {
        let groups = state.keycloak().service_account_groups(subject).await?;
        return Ok(groups.into_iter().collect());
    }
    let groups = &state.storage.groups;
    let groups = groups.list_groups_for_user(org_id, subject).await?;
    Ok(groups.into_iter().map(|group| group.group_id).collect())
}

/// The groups and the stored roles of a member or a service account.
async fn held_by(
    state: &HekatekeyState,
    org_id: Uuid,
    subject: Uuid,
    account: bool,
    caller: &mut Caller,
) -> KcResult<()> {
    caller.groups = groups_of(state, org_id, subject, account).await?;
    let held = state.keycloak().effective_roles(org_id, subject).await?;
    caller.stored_roles = held.into_iter().map(Target::Role).collect();
    Ok(())
}

async fn token_claims(
    state: &HekatekeyState,
    server: &Server,
    client: &str,
    subject: Uuid,
    role: Option<hekatekey_identity::role::Role>,
    scopes: &[&str],
) -> KcResult<Map<String, Value>> {
    let realm = &server.realm;
    let (realm, issuer) = crate::keycloak::Realm::load(state, &realm.name, realm.org_id)
        .await?
        .ok_or_else(|| KcError::bad_request("the realm issues no tokens: it has no issuer"))?;
    let grant = AccessTokenGrant {
        issuer,
        audience: realm.default_audience.clone(),
        kind: match role {
            Some(_) => TokenSubjectKind::User,
            None => TokenSubjectKind::Client,
        },
        subject,
        org_id: realm.org_id,
        scopes: ScopeSet::from_stored(scopes),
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
    let enriched = claims::enrich_access_token(&realm, &mut token);
    scoped(realm.clone(), enriched)
        .await
        .map_err(db("building the claims of a token"))?;
    match serde_json::to_value(&token) {
        Ok(Value::Object(claims)) => Ok(claims),
        _ => Err(KcError::internal("the claims of a token", "not an object")),
    }
}

/// What to decide, and the resources that took: everything the caller could
/// ask for when nothing is named (`Permissions.all`).
async fn requests(
    state: &HekatekeyState,
    server: &Server,
    caller: &Caller,
    asked: &Asked,
) -> KcResult<(Vec<Request>, Vec<Resource>)> {
    let mut found: Vec<(Resource, BTreeSet<Uuid>)> = Vec::new();
    // Each once, however often it is named.
    let mut seen: HashSet<(Option<Uuid>, BTreeSet<Uuid>)> = HashSet::new();
    let by_name: HashMap<&str, Uuid> = (server.settings.scopes.iter())
        .map(|scope| (scope.name.as_str(), scope.id))
        .collect();
    let mut requests = Vec::new();
    let named = asked.resources.as_deref().unwrap_or_default();
    if named.is_empty() {
        let own = caller.owns.filter(|owner| *owner != Owner::Server);
        for owner in [Some(Owner::Server), own] {
            let query = ResourceQuery {
                owner,
                ..ResourceQuery::default()
            };
            if owner.is_some() {
                let owned = server.find(state, &query).await?;
                found.extend(owned.into_iter().map(|r| (r, BTreeSet::new())));
            }
        }
    }
    for wanted in named {
        let missing = |what: &str, name: &str| {
            KcError::bad_request(format!("{what} [{name}] could not be found"))
        };
        let text = |name: &str| wanted.get(name).and_then(Value::as_str);
        let mut scopes = BTreeSet::new();
        for scope in (wanted.get("scopes").and_then(Value::as_array))
            .into_iter()
            .flatten()
        {
            let name = scope.as_str().or_else(|| scope.get("name")?.as_str());
            let name = name.unwrap_or_default();
            let known = by_name.get(name).ok_or_else(|| missing("Scope", name))?;
            scopes.insert(*known);
        }
        let query = if let Some(id) = text("_id") {
            let id = Uuid::parse_str(id).map_err(|_| missing("Resource", id))?;
            ResourceQuery {
                ids: Some(vec![id]),
                ..ResourceQuery::default()
            }
        } else if let Some(name) = text("name") {
            ResourceQuery {
                mentioned: Some(vec![name.to_string()]),
                owner: Some(Owner::Server),
                ..ResourceQuery::default()
            }
        } else if let Some(kind) = text("type") {
            ResourceQuery {
                kind: Some(kind.to_string()),
                ..ResourceQuery::default()
            }
        } else {
            ResourceQuery {
                any_scope: Some(scopes.iter().copied().collect()),
                ..ResourceQuery::default()
            }
        };
        let matching = server.find(state, &query).await?;
        if let (true, Some(name)) = (matching.is_empty(), text("_id").or(text("name"))) {
            return Err(missing("Resource", name));
        }
        if matching.is_empty() && text("type").is_none() {
            for scope in &scopes {
                if seen.insert((None, BTreeSet::from([*scope]))) {
                    requests.push(Request::for_scope(*scope));
                }
            }
        }
        for resource in matching {
            if seen.insert((Some(resource.id), scopes.clone())) {
                found.push((resource, scopes.clone()));
            }
        }
        if found.len() + requests.len() > MAX_WORK {
            return Err(too_much(TooMuch));
        }
    }
    let resources: Vec<Resource> = found.iter().map(|(resource, _)| resource.clone()).collect();
    let known = server.with_types(state, resources).await?;
    requests.extend(Request::for_resources(found, &known).map_err(too_much)?);
    let mut seen = HashSet::new();
    requests.retain(|request| {
        let resource = request.resource.as_ref().map(|resource| resource.id);
        seen.insert((resource, request.scopes.clone()))
    });
    Ok((requests, known))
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
struct Bounded(Vec<u8>);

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
    mut decided: Vec<(&Request, &Decision)>,
) -> KcResult<Vec<u8>> {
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
    decided.sort_by_key(|(request, _)| request.resource.as_ref().map(|r| (&r.name, r.id)));
    let mut out = Bounded(Vec::new());
    write!(out, "{{\"results\":[").map_err(unfinished)?;
    for (at, (request, decision)) in decided.iter().enumerate() {
        if at > 0 {
            write!(out, ",").map_err(unfinished)?;
        }
        let asked = named(&mut request.scopes.iter());
        let list: Vec<&str> = asked.iter().map(|scope| scope.name).collect();
        let list = list.join(", ");
        let resource = match &request.resource {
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
            denied_scopes: named(&mut request.scopes.difference(&decision.scopes)),
        };
        serde_json::to_writer(&mut out, &result).map_err(unwritten)?;
    }

    let permissions: Vec<Granted> = (decided.iter())
        .filter(|(_, decision)| decision.permitted)
        .map(|(request, decision)| Granted {
            resource: (request.resource.as_ref()).map(|resource| GrantedResource {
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
    let all = status(decided.iter().all(|(_, decision)| decision.permitted));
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
        "The answer would be longer than {} MiB: ask for fewer resources",
        MAX_ANSWER >> 20
    ))
}

/// Only its length ends an answer early.
fn unfinished(_: std::io::Error) -> KcError {
    too_long()
}

fn unwritten(e: serde_json::Error) -> KcError {
    if e.is_io() {
        too_long()
    } else {
        KcError::internal("the answer of an evaluation", e)
    }
}
