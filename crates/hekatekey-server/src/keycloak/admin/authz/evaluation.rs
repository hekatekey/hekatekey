//! `/policy/evaluate`: what somebody would be granted now, and why
//! (`PolicyEvaluationService`, `PolicyEvaluationResponseBuilder`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::extract::{Path, State};
use axum::Json;
use chrono::{Duration, Utc};
use hekatekey_identity::authorization_services::evaluate::{
    Caller, Decision, Effect, Evaluator, Request,
};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::token::{AccessTokenClaims, AccessTokenGrant, TokenSubjectKind};

use super::*;
use crate::keycloak::{claims, scoped};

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
) -> KcResult<Json<Value>> {
    let asked: Asked = serde_json::from_value(body)
        .map_err(|e| KcError::bad_request(format!("not an evaluation request: {e}")))?;
    // The settings and the resources are of the same moment.
    consistently(|| evaluate_once(&state, &admin, &realm, &id, &asked)).await
}

async fn evaluate_once(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    asked: &Asked,
) -> KcResult<Json<Value>> {
    let mut server = load(state, admin, realm, id).await?;
    if asked.entitlements {
        return Err(KcError::bad_request(
            "entitlements: ask with no resources to evaluate all of them",
        ));
    }
    let caller = caller(state, admin, &mut server, asked).await?;
    let (requests, known) = requests(state, &server, &caller, asked).await?;
    let evaluator = Evaluator::new(&server.settings, &server.directory.groups, &caller);
    let decided: Vec<(Request, Decision)> = requests
        .into_iter()
        .map(|request| {
            let decision = evaluator.decide(&request);
            (request, decision)
        })
        .collect();
    Ok(Json(answer(&server, &caller, &known, &decided)))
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
    let none = BTreeSet::new();
    let mut found: Vec<(Resource, BTreeSet<Uuid>)> = Vec::new();
    let mut requests = Vec::new();
    let named = asked.resources.as_deref().unwrap_or_default();
    if named.is_empty() {
        for owner in [Some(Owner::Server), caller.subject.map(Owner::User)] {
            let query = ResourceQuery {
                owner,
                ..ResourceQuery::default()
            };
            if owner.is_some() {
                let owned = server.find(state, &query).await?;
                found.extend(owned.into_iter().map(|r| (r, none.clone())));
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
            let known = server.settings.scopes.iter().find(|s| s.name == name);
            scopes.insert(known.ok_or_else(|| missing("Scope", name))?.id);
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
            requests.extend(scopes.iter().map(|scope| Request::for_scope(*scope)));
        }
        found.extend(matching.into_iter().map(|r| (r, scopes.clone())));
    }
    let resources: Vec<Resource> = found.iter().map(|(resource, _)| resource.clone()).collect();
    let known = server.with_types(state, resources).await?;
    requests.extend(
        (found.into_iter())
            .map(|(resource, scopes)| Request::for_resource(resource, &scopes, &known)),
    );
    let mut seen = HashSet::new();
    requests.retain(|request| {
        let resource = request.resource.as_ref().map(|resource| resource.id);
        seen.insert((resource, request.scopes.clone()))
    });
    Ok((requests, known))
}

/// A `PolicyEvaluationResponse`.
fn answer(
    server: &Server,
    caller: &Caller,
    known: &[Resource],
    decided: &[(Request, Decision)],
) -> Value {
    let settings = &server.settings;
    let status = |permitted: bool| if permitted { "PERMIT" } else { "DENY" };
    let scope_names = |ids: &mut dyn Iterator<Item = &Uuid>| -> Vec<String> {
        ids.filter_map(|id| settings.scope(*id))
            .map(|scope| scope.name.clone())
            .collect()
    };
    let scopes_json = |ids: &mut dyn Iterator<Item = &Uuid>| -> Value {
        ids.filter_map(|id| settings.scope(*id))
            .map(|scope| json!({ "id": scope.id, "name": scope.name }))
            .collect()
    };
    let policy_result = |id: Uuid, effect: Effect, associated: Vec<Value>| -> Option<Value> {
        let policy = settings.policy(id)?;
        let resources: Vec<&str> = (known.iter())
            .filter(|resource| policy.resources.contains(&resource.id))
            .map(|resource| resource.name.as_str())
            .collect();
        let names = scope_names(&mut policy.scopes.iter());
        let mut value = json!({
            "policy": {
                "id": policy.id,
                "name": policy.name,
                "description": policy.description,
                "type": policy.kind.as_str(),
                "decisionStrategy": policy.strategy.as_str(),
                "resources": resources,
                "scopes": names,
            },
            "status": status(effect == Effect::Permit),
            "associatedPolicies": associated,
        });
        if effect != Effect::Permit {
            value["scopes"] = value["policy"]["scopes"].clone();
        }
        Some(value)
    };
    let mut results: Vec<Value> = (decided.iter())
        .map(|(request, decision)| {
            let asked = scope_names(&mut request.scopes.iter());
            let resource = match &request.resource {
                None => json!({
                    "name": format!("Any Resource with Scopes [{}]", asked.join(", "))
                }),
                Some(resource) if asked.is_empty() => {
                    json!({ "_id": resource.id, "name": resource.name })
                }
                Some(resource) => json!({
                    "_id": resource.id,
                    "name": format!("{} with scopes [{}]", resource.name, asked.join(", ")),
                }),
            };
            let policies: Vec<Value> = (decision.permissions.iter())
                .filter_map(|answer| {
                    let associated = (answer.policies.iter())
                        .filter_map(|(id, effect)| policy_result(*id, *effect, Vec::new()))
                        .collect();
                    policy_result(answer.permission, answer.effect, associated)
                })
                .collect();
            let denied = request.scopes.difference(&decision.scopes);
            json!({
                "resource": resource,
                "scopes": scopes_json(&mut request.scopes.iter()),
                "policies": policies,
                "status": status(decision.permitted),
                "allowedScopes": scopes_json(&mut decision.scopes.iter()),
                "deniedScopes": scopes_json(&mut denied.into_iter()),
            })
        })
        .collect();
    results.sort_by_key(|result| result["resource"]["name"].as_str().map(str::to_string));

    let permissions: Vec<Value> = (decided.iter())
        .filter(|(_, decision)| decision.permitted)
        .map(|(request, decision)| {
            let mut permission = json!({});
            if let Some(resource) = &request.resource {
                permission["rsid"] = json!(resource.id);
                permission["rsname"] = json!(resource.name);
            }
            if !decision.scopes.is_empty() {
                permission["scopes"] = json!(scope_names(&mut decision.scopes.iter()));
            }
            permission
        })
        .collect();
    let mut rpt = caller.claims.clone();
    rpt.insert(
        "authorization".into(),
        json!({ "permissions": permissions }),
    );
    json!({
        "results": results,
        "entitlements": false,
        "status": status(decided.iter().all(|(_, decision)| decision.permitted)),
        "rpt": rpt,
    })
}
