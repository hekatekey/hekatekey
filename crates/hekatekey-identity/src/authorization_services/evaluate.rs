//! Decisions (Keycloak's `DefaultPolicyEvaluator`,
//! `DecisionPermissionCollector` and the policy providers).
//!
//! Pure: who asks, when and with which attributes come in as [`Caller`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Timelike, Utc};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::org_store::validate_timezone;

use super::pattern::compiled;
use super::{
    Enforcement, Logic, Owner, Policy, PolicyKind, Resource, Settings, Strategy, Target, MAX_DEPTH,
    MAX_WORK,
};

/// The attribute a time policy reads instead of the clock.
pub const DATE_TIME: &str = "kc.time.date_time";

/// The answer of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Permit,
    Deny,
    /// It could not be decided. Never a grant, whatever the logic.
    Failed,
}

/// A group as the evaluator needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupNode {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub name: String,
    /// `/parent/child`.
    pub path: String,
}

/// Who asks.
#[derive(Clone, Debug, Default)]
pub struct Caller {
    /// The user, or the service account of a client.
    pub subject: Option<Uuid>,
    /// Whose resources are theirs: the service account of a resource
    /// server owns what the resource server does.
    pub owns: Option<Owner>,
    /// The Hekatekey id of the client the token was issued to.
    pub client: Option<String>,
    /// The roles in the token.
    pub roles: HashSet<Target>,
    /// The roles held now, for a role policy with `fetchRoles`.
    pub stored_roles: HashSet<Target>,
    /// The groups held now, directly.
    pub groups: HashSet<Uuid>,
    /// The client scopes the token was issued with.
    pub client_scopes: HashSet<Uuid>,
    /// The claims of the token.
    pub claims: Map<String, Value>,
    /// The attributes of the request.
    pub attributes: BTreeMap<String, Vec<String>>,
    /// The organization's local time.
    pub now: NaiveDateTime,
}

/// How long a value a regex policy matches can be, in bytes: the time to match
/// grows with it.
const MAX_VALUE: usize = 2_000;

/// More would have to be read than [`MAX_WORK`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuch;

impl std::fmt::Display for TooMuch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Too much to evaluate at once: ask for fewer resources")
    }
}

/// The resource server's own resources and their scopes, by type.
struct Types<'a>(HashMap<&'a str, (Arc<[Uuid]>, BTreeSet<Uuid>)>);

impl<'a> Types<'a> {
    fn new(resources: &'a [Resource]) -> Self {
        let mut types: HashMap<&str, (Vec<Uuid>, BTreeSet<Uuid>)> = HashMap::new();
        for resource in resources.iter().filter(|r| r.owner == Owner::Server) {
            if let Some(kind) = &resource.kind {
                let (ids, scopes) = types.entry(kind).or_default();
                ids.push(resource.id);
                scopes.extend(&resource.scopes);
            }
        }
        let types = types.into_iter();
        Self(
            types
                .map(|(kind, (ids, scopes))| (kind, (ids.into(), scopes)))
                .collect(),
        )
    }
}

/// What is asked for: a resource, scopes, or scopes of a resource.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub resource: Option<Resource>,
    /// The resource server's own resources of the same type, when somebody
    /// else owns the resource: what is granted about them holds for it too.
    pub same_type: Arc<[Uuid]>,
    pub scopes: BTreeSet<Uuid>,
}

impl Request {
    /// Ask for some scopes of each resource, or for all of them when none is
    /// named (`Permissions.resolveScopes`). `known` has the resource server's
    /// own resources of the same types.
    pub fn for_resources(
        wanted: Vec<(Resource, BTreeSet<Uuid>)>,
        known: &[Resource],
    ) -> Result<Vec<Self>, TooMuch> {
        let types = Types::new(known);
        let mut left = MAX_WORK;
        (wanted.into_iter())
            .map(|(resource, wanted)| {
                let request = Self::for_resource(resource, &wanted, &types);
                left = (left.checked_sub(1 + request.scopes.len())).ok_or(TooMuch)?;
                Ok(request)
            })
            .collect()
    }

    fn for_resource(resource: Resource, wanted: &BTreeSet<Uuid>, types: &Types) -> Self {
        let kind = (resource.kind.as_deref()).filter(|_| resource.owner != Owner::Server);
        let typed = kind.and_then(|kind| types.0.get(kind));
        let of_type = typed.map(|(_, scopes)| scopes);
        let own: BTreeSet<Uuid> = resource.scopes.iter().copied().collect();
        let scopes = if wanted.is_empty() {
            own.into_iter()
                .chain(of_type.into_iter().flatten().copied())
                .collect()
        } else {
            let has = |scope: &&Uuid| {
                own.contains(scope) || of_type.is_some_and(|scopes| scopes.contains(scope))
            };
            wanted.iter().filter(has).copied().collect()
        };
        Self {
            same_type: typed.map(|(ids, _)| ids.clone()).unwrap_or_default(),
            resource: Some(resource),
            scopes,
        }
    }

    /// Ask for a scope of no resource in particular.
    pub fn for_scope(scope: Uuid) -> Self {
        Self {
            scopes: BTreeSet::from([scope]),
            ..Self::default()
        }
    }
}

/// What a permission answered, and the policies under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionAnswer {
    pub permission: Uuid,
    pub effect: Effect,
    pub policies: Vec<(Uuid, Effect)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub permitted: bool,
    /// The scopes granted, when permitted.
    pub scopes: BTreeSet<Uuid>,
    pub permissions: Vec<PermissionAnswer>,
}

/// Permissions, by their place in the settings, and what they count for.
#[derive(Debug, Default)]
struct Found {
    places: Vec<usize>,
    work: usize,
}

/// Evaluates requests of one caller against one resource server.
pub struct Evaluator<'a> {
    settings: &'a Settings,
    caller: &'a Caller,
    policies: HashMap<Uuid, &'a Policy>,
    /// Those that can be evaluated: in no circle, and not too deep. What is
    /// followed from one of them ends.
    sound: HashSet<Uuid>,
    /// More than is evaluated: nothing is permitted.
    too_large: bool,
    /// The permissions about a resource, about a type, and about a scope of
    /// anything.
    about: HashMap<Uuid, Found>,
    /// What owners share: of the one resource, not of its type.
    shared: HashMap<Uuid, Found>,
    about_type: HashMap<&'a str, Found>,
    about_scope: HashMap<Uuid, Found>,
    groups: HashMap<Uuid, &'a GroupNode>,
    /// The groups a path is of: several, when a name has a `/` in it.
    paths: HashMap<&'a str, Vec<Uuid>>,
    /// The groups at the top, by name.
    top: HashMap<&'a str, Vec<Uuid>>,
    /// A policy's answer depends on the caller only.
    answers: RefCell<HashMap<Uuid, Effect>>,
}

impl<'a> Evaluator<'a> {
    pub fn new(settings: &'a Settings, groups: &'a [GroupNode], caller: &'a Caller) -> Self {
        let too_large = settings.excess().is_some();
        let mut about: HashMap<Uuid, Found> = HashMap::new();
        let mut shared: HashMap<Uuid, Found> = HashMap::new();
        let mut about_type: HashMap<&str, Found> = HashMap::new();
        let mut about_scope: HashMap<Uuid, Found> = HashMap::new();
        let mut sound = HashSet::new();
        if !too_large {
            let permissions = settings.policies.iter().enumerate();
            for (at, policy) in permissions.filter(|(_, p)| p.kind.is_permission()) {
                let add = |found: &mut Found| {
                    found.places.push(at);
                    found.work += 1 + policy.scopes.len() + policy.policies.len();
                };
                let owned = policy.kind == PolicyKind::Uma;
                let about = if owned { &mut shared } else { &mut about };
                for resource in &policy.resources {
                    let found = about.entry(*resource).or_default();
                    add(found);
                    if owned {
                        found.work += policy.references.len();
                    }
                }
                if let Some(kind) = &policy.resource_type {
                    add(about_type.entry(kind).or_default());
                } else if policy.kind == PolicyKind::Scope && policy.resources.is_empty() {
                    for scope in &policy.scopes {
                        add(about_scope.entry(*scope).or_default());
                    }
                }
            }
            let depths = settings.depths().into_iter();
            sound.extend((depths.filter(|(_, depth)| *depth <= MAX_DEPTH)).map(|(id, _)| id));
        }
        let mut paths: HashMap<&str, Vec<Uuid>> = HashMap::new();
        let mut top: HashMap<&str, Vec<Uuid>> = HashMap::new();
        for group in groups {
            paths.entry(&group.path).or_default().push(group.id);
            if group.parent.is_none() {
                top.entry(&group.name).or_default().push(group.id);
            }
        }
        Self {
            settings,
            caller,
            policies: settings.policies.iter().map(|p| (p.id, p)).collect(),
            sound,
            too_large,
            about,
            shared,
            about_type,
            about_scope,
            groups: groups.iter().map(|group| (group.id, group)).collect(),
            paths,
            top,
            answers: RefCell::default(),
        }
    }

    /// A decision for each request. Nothing is decided when all together
    /// are more than one evaluation reads.
    pub fn decide(&self, requests: &[Request]) -> Result<Vec<Decision>, TooMuch> {
        let mut left = MAX_WORK;
        let mut count = |work: usize| -> Result<(), TooMuch> {
            left = left.checked_sub(work).ok_or(TooMuch)?;
            Ok(())
        };
        let work = |found: Option<&Found>| 1 + found.map_or(0, |found| found.work);
        for request in requests {
            if let Some(resource) = &request.resource {
                count(work(self.about.get(&resource.id)))?;
                count(work(self.shared.get(&resource.id)))?;
                let kind = resource.kind.as_deref();
                count(work(kind.and_then(|kind| self.about_type.get(kind))))?;
            }
            for other in request.same_type.iter() {
                count(work(self.about.get(other)))?;
            }
            for scope in &request.scopes {
                count(work(self.about_scope.get(scope)))?;
            }
        }
        Ok(requests
            .iter()
            .map(|request| self.decision(request))
            .collect())
    }

    fn decision(&self, request: &Request) -> Decision {
        let server = &self.settings.server;
        let lacks_scopes = request.scopes.is_empty()
            && (request.resource.as_ref()).is_some_and(|resource| !resource.scopes.is_empty());
        let nothing = request.resource.is_none() && request.scopes.is_empty();
        if server.enforcement == Enforcement::Disabled {
            return whole(request, !lacks_scopes && !nothing);
        }
        if self.too_large {
            return whole(request, false);
        }
        let applicable = self.applicable(request);
        if applicable.is_empty() {
            let owner_decides =
                (request.resource.as_ref()).is_some_and(|resource| resource.owner_managed_access);
            return whole(
                request,
                server.enforcement == Enforcement::Permissive
                    && !owner_decides
                    && !lacks_scopes
                    && !nothing,
            );
        }
        let directly =
            (request.resource.as_ref()).and_then(|resource| self.about.get(&resource.id));
        let directly = directly.map_or(0, |found| found.places.len());
        let answers: Vec<(&Policy, PermissionAnswer)> = applicable
            .into_iter()
            .map(|permission| (permission, self.answer(permission, request)))
            .collect();
        let granted = self.collect(request, &answers, directly);
        Decision {
            // Asking only for scopes a resource does not have is no grant of
            // the resource.
            permitted: granted.is_some() && !lacks_scopes,
            scopes: granted.unwrap_or_default(),
            permissions: answers.into_iter().map(|(_, answer)| answer).collect(),
        }
    }

    /// The permissions about a request, each once, the most direct first.
    fn applicable(&self, request: &Request) -> Vec<&'a Policy> {
        let mut found: Vec<&Policy> = Vec::new();
        let mut seen = HashSet::new();
        let mut add = |found_by: Vec<&Found>| {
            let places = found_by.into_iter().flat_map(|found| &found.places);
            let places: BTreeSet<usize> = places.copied().collect();
            for at in places {
                if seen.insert(at) {
                    found.push(&self.settings.policies[at]);
                }
            }
        };
        if let Some(resource) = &request.resource {
            add(self.about.get(&resource.id).into_iter().collect());
            add(self.shared.get(&resource.id).into_iter().collect());
            let kind = resource.kind.as_deref();
            add(kind
                .and_then(|k| self.about_type.get(k))
                .into_iter()
                .collect());
            let same_type = request.same_type.iter();
            add(same_type.filter_map(|id| self.about.get(id)).collect());
        }
        let scopes = request.scopes.iter();
        add(scopes.filter_map(|id| self.about_scope.get(id)).collect());
        found
    }

    fn answer(&self, permission: &Policy, request: &Request) -> PermissionAnswer {
        if permission.kind == PolicyKind::Uma {
            return PermissionAnswer {
                permission: permission.id,
                effect: self.shared(permission, request),
                policies: Vec::new(),
            };
        }
        let policies: Vec<(Uuid, Effect)> = permission
            .policies
            .iter()
            .map(|id| (*id, self.policy(*id)))
            .collect();
        let effects: Vec<Effect> = policies.iter().map(|(_, effect)| *effect).collect();
        PermissionAnswer {
            permission: permission.id,
            effect: combine(permission.strategy, &effects),
            policies,
        }
    }

    /// An owner's permission: each role, group, client and user it names is a
    /// policy of its own (`UMAPolicyProviderFactory`), and the owner needs
    /// none.
    fn shared(&self, permission: &Policy, request: &Request) -> Effect {
        let owner = request.resource.as_ref().map(|resource| resource.owner);
        if owner.is_some() && owner == self.caller.owns {
            return Effect::Permit;
        }
        let caller = self.caller;
        let effects: Vec<Effect> = (permission.references.iter())
            .map(|reference| match &reference.target {
                None => Effect::Failed,
                Some(target) => {
                    let holds = match target {
                        Target::Role(_) | Target::MembershipRole(_) => {
                            caller.roles.contains(target)
                        }
                        Target::Group(id) => caller.groups.contains(id),
                        Target::Client(id) => caller.client.as_ref() == Some(id),
                        Target::User(id) => caller.subject == Some(*id),
                        Target::ClientScope(_) => return Effect::Failed,
                    };
                    if holds {
                        Effect::Permit
                    } else {
                        Effect::Deny
                    }
                }
            })
            .collect();
        combine(permission.strategy, &effects)
    }

    /// The scopes granted; `None` when nothing is
    /// (`DecisionPermissionCollector.onComplete`). The first `directly` of the
    /// answers are of permissions that name the resource.
    fn collect(
        &self,
        request: &Request,
        answers: &[(&Policy, PermissionAnswer)],
        directly: usize,
    ) -> Option<BTreeSet<Uuid>> {
        let resource = request.resource.as_ref();
        let mut granted: BTreeSet<Uuid> = BTreeSet::new();
        let mut denied: BTreeSet<Uuid> = BTreeSet::new();
        let mut any_denied = false;
        let mut resource_granted = false;
        // What owners give holds whatever other permissions deny.
        let mut given: Option<BTreeSet<Uuid>> = None;
        for (at, (permission, answer)) in answers.iter().enumerate() {
            let about_it = at < directly;
            let about_scopes = permission.kind == PolicyKind::Scope;
            if permission.kind == PolicyKind::Uma {
                if answer.effect != Effect::Permit {
                    any_denied = true;
                    denied.extend(&permission.scopes);
                } else if resource.is_some_and(|resource| resource.owner_managed_access) {
                    let shared: BTreeSet<Uuid> = (permission.scopes.iter())
                        .filter(|scope| request.scopes.contains(scope))
                        .copied()
                        .collect();
                    // Without scopes it is the whole of a resource that has
                    // none.
                    let whole = permission.scopes.is_empty() && request.scopes.is_empty();
                    if whole || !shared.is_empty() {
                        given.get_or_insert_default().extend(shared);
                    }
                }
                continue;
            }
            if answer.effect == Effect::Permit {
                if about_scopes {
                    for scope in &permission.scopes {
                        if request.scopes.contains(scope) {
                            granted.insert(*scope);
                            // A scope the resource has through its type.
                            if resource.is_some_and(|r| !r.scopes.contains(scope)) {
                                denied.remove(scope);
                            }
                        }
                    }
                } else {
                    granted.extend(&request.scopes);
                }
                let of_a_user = resource.is_some_and(|r| r.owner != Owner::Server);
                resource_granted |= about_it && (!about_scopes || of_a_user);
            } else {
                any_denied = true;
                if about_scopes {
                    if about_it || permission.resources.is_empty() {
                        denied.extend(&permission.scopes);
                    }
                } else if about_it || !resource_granted {
                    denied.extend(&request.scopes);
                }
            }
        }
        if self.settings.server.strategy == Strategy::Affirmative {
            denied.retain(|scope| !granted.contains(scope));
        }
        granted.retain(|scope| !denied.contains(scope));
        if let Some(given) = given {
            granted.extend(given);
            return Some(granted);
        }
        let nothing =
            granted.is_empty() && (any_denied || (!resource_granted && !request.scopes.is_empty()));
        (!nothing).then_some(granted)
    }

    /// The answer of a policy that is not a permission.
    fn policy(&self, id: Uuid) -> Effect {
        if let Some(known) = self.answers.borrow().get(&id) {
            return *known;
        }
        let policy = self.policies.get(&id).filter(|_| self.sound.contains(&id));
        let Some(policy) = policy else {
            return Effect::Failed;
        };
        let effect = match (self.condition(policy), policy.logic) {
            (Effect::Permit, Logic::Negative) => Effect::Deny,
            (Effect::Deny, Logic::Negative) => Effect::Permit,
            (effect, _) => effect,
        };
        self.answers.borrow_mut().insert(id, effect);
        effect
    }

    fn condition(&self, policy: &Policy) -> Effect {
        let holds = match policy.kind {
            PolicyKind::Role => {
                let fetch = policy.settings.get("fetchRoles").map(String::as_str) == Some("true");
                let roles = if fetch {
                    &self.caller.stored_roles
                } else {
                    &self.caller.roles
                };
                return named(policy, |target| roles.contains(target));
            }
            PolicyKind::ClientScope => {
                return named(policy, |target| match target {
                    Target::ClientScope(id) => self.caller.client_scopes.contains(id),
                    _ => false,
                });
            }
            // Who asks is not known: not one of them, and not another.
            PolicyKind::Client if self.caller.client.is_none() => None,
            PolicyKind::User if self.caller.subject.is_none() => None,
            PolicyKind::Client => {
                return any(policy, |target| match target {
                    Target::Client(id) => self.caller.client.as_ref() == Some(id),
                    _ => false,
                });
            }
            PolicyKind::User => {
                return any(policy, |target| match target {
                    Target::User(id) => self.caller.subject == Some(*id),
                    _ => false,
                });
            }
            PolicyKind::Group => return self.group(policy),
            PolicyKind::Time => within(policy, self.caller),
            PolicyKind::Regex => matches_pattern(policy, self.caller),
            PolicyKind::Aggregate => {
                let effects: Vec<Effect> =
                    policy.policies.iter().map(|id| self.policy(*id)).collect();
                return combine(policy.strategy, &effects);
            }
            PolicyKind::Resource | PolicyKind::Scope | PolicyKind::Uma => None,
        };
        match holds {
            Some(true) => Effect::Permit,
            Some(false) => Effect::Deny,
            None => Effect::Failed,
        }
    }

    /// The groups in `groupsClaim`, when the token has any, or the groups
    /// held now (`GroupPolicyProvider`).
    fn group(&self, policy: &Policy) -> Effect {
        let named: HashMap<Uuid, bool> = (policy.references.iter())
            .filter_map(|reference| match &reference.target {
                Some(Target::Group(group)) => Some((*group, reference.flag)),
                _ => None,
            })
            .collect();
        let claim = (policy.settings.get("groupsClaim"))
            .and_then(|claim| self.caller.claims.get(claim))
            .filter(|value| !value.is_null());
        let claimed: &[Value] = match claim {
            None => &[],
            Some(Value::Array(values)) => values,
            Some(value) => std::slice::from_ref(value),
        };
        if claimed.is_empty() {
            let mut held = self.caller.groups.iter();
            return found(policy, held.any(|group| self.is_in(*group, &named, false)));
        }
        let mut unknown = false;
        for value in claimed {
            match value
                .as_str()
                .and_then(|text| self.claims_one(text, &named))
            {
                Some(true) => return Effect::Permit,
                Some(false) => {}
                None => unknown = true,
            }
        }
        // A policy for everyone else does not open to a group nobody knows.
        if unknown {
            Effect::Failed
        } else {
            found(policy, false)
        }
    }

    /// Whether the group a claim says is one of `named`: the one at the top
    /// with this name, or the one with this path. `None`: no group is known
    /// to be it, or several are and they differ.
    fn claims_one(&self, text: &str, named: &HashMap<Uuid, bool>) -> Option<bool> {
        let known = [self.top.get(text), self.paths.get(text)];
        let known: Vec<Uuid> = known.into_iter().flatten().flatten().copied().collect();
        if !known.is_empty() {
            let one = known.iter().filter(|id| self.is_in(**id, named, false));
            return match one.count() {
                0 => Some(false),
                some if some == known.len() => Some(true),
                _ => None,
            };
        }
        // A group that is not known, under one that is.
        let mut path = text;
        while let Some(end) = path.rfind('/') {
            path = &path[..end];
            if let Some(known) = self.paths.get(path) {
                let all = known.iter().all(|id| self.is_in(*id, named, true));
                return all.then_some(true);
            }
        }
        None
    }

    /// Whether `group`, or something `below` it, is one of `named` or under
    /// one that extends to its children.
    fn is_in(&self, group: Uuid, named: &HashMap<Uuid, bool>, below: bool) -> bool {
        let mut at = Some(group);
        for up in 0..=self.groups.len() {
            let Some(id) = at else {
                return false;
            };
            let direct = up == 0 && !below;
            if (named.get(&id)).is_some_and(|children| direct || *children) {
                return true;
            }
            at = self.groups.get(&id).and_then(|node| node.parent);
        }
        false
    }
}

fn whole(request: &Request, permitted: bool) -> Decision {
    Decision {
        permitted,
        scopes: if permitted {
            request.scopes.clone()
        } else {
            BTreeSet::new()
        },
        permissions: Vec::new(),
    }
}

/// Several answers as one. `Failed` when none was given, or when the ones
/// that failed could have changed the outcome.
fn combine(strategy: Strategy, effects: &[Effect]) -> Effect {
    let count = |effect| effects.iter().filter(|e| **e == effect).count();
    let (permits, denials, failures) = (
        count(Effect::Permit),
        count(Effect::Deny),
        count(Effect::Failed),
    );
    let (permit, deny) = match strategy {
        _ if effects.is_empty() => (false, false),
        Strategy::Affirmative => (permits > 0, permits + failures == 0),
        Strategy::Unanimous => (denials + failures == 0, denials > 0),
        Strategy::Consensus => (permits > denials + failures, permits + failures <= denials),
    };
    match (permit, deny) {
        (true, _) => Effect::Permit,
        (_, true) => Effect::Deny,
        _ => Effect::Failed,
    }
}

/// The answer of a policy that has one of the things it names or not. Not to
/// have it is unknown when one of them no longer exists: a policy for
/// everyone else does not open to those who had it.
fn found(policy: &Policy, has: bool) -> Effect {
    if has {
        Effect::Permit
    } else if policy.references.is_empty() || policy.references.iter().any(|r| r.target.is_none()) {
        Effect::Failed
    } else {
        Effect::Deny
    }
}

/// Whether the caller has one of the things named.
fn any(policy: &Policy, has: impl Fn(&Target) -> bool) -> Effect {
    let mut named = policy.references.iter().filter_map(|r| r.target.as_ref());
    found(policy, named.any(has))
}

/// [`any`], and all of those that are required.
fn named(policy: &Policy, has: impl Fn(&Target) -> bool) -> Effect {
    let mut required = policy.references.iter().filter(|r| r.flag);
    if policy
        .references
        .iter()
        .any(|r| r.flag && r.target.is_none())
    {
        return Effect::Failed;
    }
    if required.any(|r| r.target.as_ref().is_some_and(|target| !has(target))) {
        return Effect::Deny;
    }
    any(policy, has)
}

/// A date of a time policy: `yyyy-MM-dd HH:mm:ss`, or only the day.
pub(crate) fn parse_date(value: &str) -> Option<NaiveDateTime> {
    if value.len() == 10 {
        return NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0);
    }
    NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S").ok()
}

/// The time in `timezone`, which time policies are written in. Keycloak has
/// one time zone, the server's.
pub fn local_time(at: DateTime<Utc>, timezone: &str) -> NaiveDateTime {
    match validate_timezone(timezone) {
        Ok(timezone) => at.with_timezone(&timezone).naive_local(),
        Err(_) => at.naive_utc(),
    }
}

/// The parts of a date a time policy bounds: the setting (its end is the
/// same with `End`), and the values it takes.
pub(crate) const TIME_PARTS: [(&str, std::ops::RangeInclusive<i64>); 5] = [
    ("dayMonth", 1..=31),
    ("month", 1..=12),
    ("year", 1..=9999),
    ("hour", 0..=23),
    ("minute", 0..=59),
];

/// `None`: a setting or the time given cannot be read.
fn within(policy: &Policy, caller: &Caller) -> Option<bool> {
    let now = match caller.attributes.get(DATE_TIME) {
        Some(given) => parse_date(given.first()?)?,
        None => caller.now,
    };
    let setting = |name: &str| policy.settings.get(name);
    if policy.settings.is_empty() {
        return None;
    }
    if let Some(from) = setting("nbf") {
        if now < parse_date(from)? {
            return Some(false);
        }
    }
    if let Some(until) = setting("noa") {
        if now > parse_date(until)? {
            return Some(false);
        }
    }
    for (part, _) in TIME_PARTS {
        let Some(from) = setting(part) else {
            continue;
        };
        let from: i64 = from.parse().ok()?;
        let until: i64 = match setting(&format!("{part}End")) {
            Some(until) => until.parse().ok()?,
            None => from,
        };
        let actual = match part {
            "dayMonth" => now.day() as i64,
            "month" => now.month() as i64,
            "year" => now.year() as i64,
            "hour" => now.hour() as i64,
            _ => now.minute() as i64,
        };
        if !(from..=until).contains(&actual) {
            return Some(false);
        }
    }
    Some(true)
}

/// The names a claim's path is made of; a `.` in a name is written `\.`
/// (`JsonUtils.splitClaimPath`). `None`: it is not one.
pub(crate) fn claim_path(claim: &str) -> Option<Vec<String>> {
    let mut names = vec![String::new()];
    let mut chars = claim.chars();
    while let Some(c) = chars.next() {
        match c {
            '.' if names.last()?.is_empty() => return None,
            '.' => names.push(String::new()),
            '\\' => names.last_mut()?.push(chars.next()?),
            c => names.last_mut()?.push(c),
        }
    }
    let broken = names.last()?.is_empty() || names[1..].iter().any(|name| index_of(name).is_none());
    (!broken).then_some(names)
}

/// The name and place in `name[2]`, or a name alone.
fn index_of(name: &str) -> Option<(&str, Option<usize>)> {
    match name.strip_suffix(']') {
        None => Some((name, None)),
        Some(name) => {
            let (name, index) = name.split_once('[')?;
            Some((name.trim(), Some(index.trim().parse().ok()?)))
        }
    }
}

/// `value` as text, unless it is made of others.
fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(_) | Value::Array(_) => None,
        value => Some(value.to_string()),
    }
}

/// What is at `names` in `value` (`JsonUtils.getJsonValue`): the first list
/// or plain value met, a list as Java writes one. The outer `None`: it is an
/// object, which has no text of its own.
fn value_at(value: &Value, names: &[String]) -> Option<Option<String>> {
    let mut at = value;
    for name in names {
        let (name, index) = index_of(name)?;
        let next = at.get(name).map(|next| match (index, next) {
            (Some(index), Value::Array(values)) => values.get(index),
            _ => Some(next),
        });
        let Some(next) = next.flatten() else {
            return Some(None);
        };
        at = next;
        match at {
            Value::Object(_) => {}
            Value::Null => return Some(None),
            Value::Array(values) => {
                let texts: Option<Vec<String>> = values.iter().map(text_of).collect();
                let texts = texts?;
                return Some((!texts.is_empty()).then(|| format!("[{}]", texts.join(", "))));
            }
            value => {
                let text = text_of(value)?.trim().to_string();
                return Some(Some(text).filter(|text| !text.is_empty()));
            }
        }
    }
    None
}

/// `None`: the settings or the claim cannot be read. A caller without the
/// claim does not match.
fn matches_pattern(policy: &Policy, caller: &Caller) -> Option<bool> {
    let names = claim_path(policy.settings.get("targetClaim")?)?;
    let pattern = compiled(policy.settings.get("pattern")?).ok()?;
    let of_request = policy
        .settings
        .get("targetContextAttributes")
        .map(String::as_str)
        == Some("true");
    let (first, rest) = names.split_first()?;
    let given = if of_request {
        let values = caller.attributes.get(first);
        values
            .and_then(|v| v.first())
            .map(|v| Value::from(v.as_str()))
    } else {
        // The first of several, as Keycloak reads one.
        match caller.claims.get(first) {
            Some(Value::Array(values)) => values.first().cloned(),
            // An empty one is none, only here (`KeycloakIdentity`).
            value => value.cloned().filter(|value| *value != ""),
        }
    };
    let given = given.filter(|value| !value.is_null());
    let value = match (given, rest.is_empty()) {
        (None, _) => None,
        (Some(value), true) => Some(text_of(&value)?),
        (Some(value @ Value::Object(_)), false) => value_at(&value, rest)?,
        (Some(value), false) => {
            let inside: Value = serde_json::from_str(&text_of(&value)?).ok()?;
            value_at(&inside, rest)?
        }
    };
    match value {
        Some(value) if value.len() > MAX_VALUE => None,
        value => Some(value.is_some_and(|value| pattern.is_match(&value))),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Reference, ResourceServer, Scope, MAX_POLICIES};
    use super::*;
    use serde_json::json;

    const ALICE: Uuid = Uuid::from_u128(1);
    const BOB: Uuid = Uuid::from_u128(2);

    fn policy(id: u128, kind: PolicyKind) -> Policy {
        Policy {
            id: Uuid::from_u128(id),
            name: format!("{id:04}"),
            description: None,
            kind,
            logic: Logic::Positive,
            strategy: Strategy::Unanimous,
            resource_type: None,
            references: Vec::new(),
            settings: BTreeMap::new(),
            resources: Vec::new(),
            scopes: Vec::new(),
            policies: Vec::new(),
        }
    }

    fn naming(id: u128, kind: PolicyKind, targets: &[(Option<Target>, bool)]) -> Policy {
        Policy {
            references: targets
                .iter()
                .map(|(target, flag)| Reference {
                    target: target.clone(),
                    id: String::new(),
                    flag: *flag,
                })
                .collect(),
            ..policy(id, kind)
        }
    }

    fn with(id: u128, kind: PolicyKind, settings: &[(&str, &str)]) -> Policy {
        Policy {
            settings: settings
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            ..policy(id, kind)
        }
    }

    fn user(id: u128, who: Uuid) -> Policy {
        naming(id, PolicyKind::User, &[(Some(Target::User(who)), false)])
    }

    fn permission(
        id: u128,
        kind: PolicyKind,
        resources: &[u128],
        scopes: &[u128],
        policies: &[u128],
    ) -> Policy {
        let ids = |ids: &[u128]| ids.iter().map(|id| Uuid::from_u128(*id)).collect();
        Policy {
            resources: ids(resources),
            scopes: ids(scopes),
            policies: ids(policies),
            ..policy(id, kind)
        }
    }

    fn resource(id: u128, scopes: &[u128]) -> Resource {
        Resource {
            id: Uuid::from_u128(id),
            name: format!("r{id}"),
            display_name: None,
            kind: None,
            uris: Vec::new(),
            icon_uri: None,
            owner: Owner::Server,
            owner_managed_access: false,
            attributes: BTreeMap::new(),
            scopes: scopes.iter().map(|id| Uuid::from_u128(*id)).collect(),
        }
    }

    fn settings(policies: Vec<Policy>) -> Settings {
        Settings {
            revision: 0,
            server: ResourceServer::new("api"),
            scopes: [21, 22]
                .map(|id| Scope {
                    id: Uuid::from_u128(id),
                    name: format!("s{id}"),
                    display_name: None,
                    icon_uri: None,
                })
                .to_vec(),
            policies,
        }
    }

    fn alice() -> Caller {
        Caller {
            subject: Some(ALICE),
            client: Some("web".into()),
            now: parse_date("2026-03-10 12:30:00").unwrap(),
            ..Caller::default()
        }
    }

    fn answer(policy: Policy, caller: &Caller) -> Effect {
        let id = policy.id;
        let settings = settings(vec![policy]);
        Evaluator::new(&settings, &[], caller).policy(id)
    }

    fn decide(settings: &Settings, request: &Request) -> Decision {
        let caller = alice();
        let evaluator = Evaluator::new(settings, &[], &caller);
        evaluator
            .decide(std::slice::from_ref(request))
            .unwrap()
            .remove(0)
    }

    fn ask(settings: &Settings, resource: Resource, wanted: &[u128]) -> Decision {
        let wanted = wanted.iter().map(|id| Uuid::from_u128(*id)).collect();
        let requests = Request::for_resources(vec![(resource, wanted)], &[]).unwrap();
        decide(settings, &requests[0])
    }

    fn scopes(ids: &[u128]) -> BTreeSet<Uuid> {
        ids.iter().map(|id| Uuid::from_u128(*id)).collect()
    }

    #[test]
    fn nothing_said_is_a_denial_unless_the_mode_says_otherwise() {
        let mut settings = settings(Vec::new());
        assert!(!ask(&settings, resource(10, &[]), &[]).permitted);
        settings.server.enforcement = Enforcement::Permissive;
        assert!(ask(&settings, resource(10, &[21]), &[]).permitted);
        let shared = Resource {
            owner_managed_access: true,
            ..resource(10, &[])
        };
        assert!(!ask(&settings, shared, &[]).permitted);
        // A denial still counts.
        settings.policies = vec![
            user(100, BOB),
            permission(200, PolicyKind::Resource, &[10], &[], &[100]),
        ];
        assert!(!ask(&settings, resource(10, &[]), &[]).permitted);
        settings.server.enforcement = Enforcement::Disabled;
        assert!(ask(&settings, resource(10, &[]), &[]).permitted);
        let nothing = decide(&settings, &Request::default());
        assert!(!nothing.permitted);
    }

    #[test]
    fn a_permission_without_a_policy_or_with_a_failed_one_denies() {
        let mut broken = with(
            101,
            PolicyKind::Regex,
            &[("targetClaim", "x"), ("pattern", "(")],
        );
        broken.logic = Logic::Negative;
        for policies in [&[][..], &[101], &[999]] {
            let settings = settings(vec![
                broken.clone(),
                permission(200, PolicyKind::Resource, &[10], &[], policies),
            ]);
            assert!(
                !ask(&settings, resource(10, &[]), &[]).permitted,
                "{policies:?}"
            );
        }
    }

    #[test]
    fn a_failure_is_not_inverted_and_only_matters_when_it_could_change_the_answer() {
        use Effect::*;
        for (strategy, effects, expected) in [
            (Strategy::Affirmative, &[Permit, Failed][..], Permit),
            (Strategy::Affirmative, &[Deny, Failed], Failed),
            (Strategy::Affirmative, &[Deny], Deny),
            (Strategy::Unanimous, &[Permit, Permit], Permit),
            (Strategy::Unanimous, &[Permit, Failed], Failed),
            (Strategy::Unanimous, &[Deny, Failed], Deny),
            (Strategy::Consensus, &[Permit, Permit, Failed], Permit),
            (Strategy::Consensus, &[Permit, Deny], Deny),
            (Strategy::Consensus, &[Permit, Failed], Failed),
            (Strategy::Consensus, &[Deny, Failed], Deny),
            (Strategy::Unanimous, &[], Failed),
        ] {
            assert_eq!(
                combine(strategy, effects),
                expected,
                "{strategy:?} {effects:?}"
            );
        }
    }

    #[test]
    fn the_strategy_of_a_permission_combines_its_policies() {
        for (strategy, expected) in [
            (Strategy::Affirmative, true),
            (Strategy::Consensus, true),
            (Strategy::Unanimous, false),
        ] {
            let mut about = permission(200, PolicyKind::Resource, &[10], &[], &[100, 101, 102]);
            about.strategy = strategy;
            let settings = settings(vec![
                user(100, ALICE),
                user(101, ALICE),
                user(102, BOB),
                about,
            ]);
            assert_eq!(
                ask(&settings, resource(10, &[]), &[]).permitted,
                expected,
                "{strategy:?}"
            );
        }
    }

    #[test]
    fn scope_permissions_grant_their_scopes_and_the_server_combines_permissions() {
        let policies = vec![
            user(100, ALICE),
            user(101, BOB),
            permission(200, PolicyKind::Scope, &[10], &[21], &[100]),
            permission(201, PolicyKind::Scope, &[], &[22], &[101]),
        ];
        let mut settings = settings(policies);
        let all = ask(&settings, resource(10, &[21, 22]), &[]);
        assert_eq!((all.permitted, all.scopes), (true, scopes(&[21])));
        assert!(!ask(&settings, resource(10, &[21, 22]), &[22]).permitted);

        // The whole resource granted, one of its scopes denied.
        settings
            .policies
            .push(permission(202, PolicyKind::Resource, &[10], &[], &[100]));
        let mixed = ask(&settings, resource(10, &[21, 22]), &[]);
        assert_eq!(mixed.scopes, scopes(&[21]));
        settings.server.strategy = Strategy::Affirmative;
        let mixed = ask(&settings, resource(10, &[21, 22]), &[]);
        assert_eq!(mixed.scopes, scopes(&[21, 22]));
    }

    #[test]
    fn a_scope_the_resource_lacks_is_not_a_grant_of_the_resource() {
        let settings = settings(vec![
            user(100, ALICE),
            permission(200, PolicyKind::Resource, &[10], &[], &[100]),
        ]);
        assert!(!ask(&settings, resource(10, &[21]), &[22]).permitted);
    }

    #[test]
    fn a_type_reaches_the_resources_of_users_too() {
        let typed = Resource {
            kind: Some("album".into()),
            ..resource(10, &[21])
        };
        let of_bob = Resource {
            owner: Owner::User(BOB),
            scopes: Vec::new(),
            ..Resource {
                id: Uuid::from_u128(11),
                ..typed.clone()
            }
        };
        let all_of = |resource: Resource| {
            let known = std::slice::from_ref(&typed);
            let requests = Request::for_resources(vec![(resource, BTreeSet::new())], known);
            requests.unwrap().remove(0)
        };
        let request = all_of(of_bob.clone());
        assert_eq!(request.scopes, scopes(&[21]));
        assert_eq!(request.same_type[..], [typed.id]);

        let mut by_type = permission(200, PolicyKind::Resource, &[], &[], &[100]);
        by_type.resource_type = Some("album".into());
        let by_resource = permission(200, PolicyKind::Resource, &[10], &[], &[100]);
        for about in [by_type, by_resource] {
            let settings = settings(vec![user(100, ALICE), about]);
            let decision = decide(&settings, &request);
            assert_eq!((decision.permitted, decision.scopes), (true, scopes(&[21])));
        }
        // Another type, or the resource server's own, borrows nothing.
        let other = Resource {
            kind: Some("song".into()),
            ..of_bob
        };
        let request = all_of(other);
        assert!(request.scopes.is_empty() && request.same_type.is_empty());
    }

    #[test]
    fn a_role_policy_wants_one_role_and_every_required_one() {
        let role = |id| Some(Target::Role(Uuid::from_u128(id)));
        let mut caller = alice();
        caller.roles = HashSet::from([role(31).unwrap()]);
        caller.stored_roles = HashSet::from([role(32).unwrap()]);
        for (targets, expected) in [
            (&[(role(31), false), (role(32), false)][..], Effect::Permit),
            (&[(role(31), false), (role(32), true)], Effect::Deny),
            (&[(role(32), false)], Effect::Deny),
            // Deleted: not a denial that `NEGATIVE` would invert.
            (&[(None, false)], Effect::Failed),
            (&[(role(39), false), (None, false)], Effect::Failed),
            (&[(role(31), false), (None, true)], Effect::Failed),
            (&[(role(31), false), (None, false)], Effect::Permit),
            (&[], Effect::Failed),
        ] {
            assert_eq!(
                answer(naming(100, PolicyKind::Role, targets), &caller),
                expected,
                "{targets:?}"
            );
        }
        let mut fetching = naming(100, PolicyKind::Role, &[(role(32), true)]);
        fetching.settings.insert("fetchRoles".into(), "true".into());
        assert_eq!(answer(fetching, &caller), Effect::Permit);
    }

    #[test]
    fn users_clients_and_client_scopes_are_compared_by_id() {
        let mut caller = alice();
        let scope = Uuid::from_u128(41);
        caller.client_scopes = HashSet::from([scope]);
        for (kind, target, expected) in [
            (PolicyKind::User, Target::User(ALICE), Effect::Permit),
            (PolicyKind::User, Target::User(BOB), Effect::Deny),
            (
                PolicyKind::Client,
                Target::Client("web".into()),
                Effect::Permit,
            ),
            (
                PolicyKind::Client,
                Target::Client("api".into()),
                Effect::Deny,
            ),
            (
                PolicyKind::ClientScope,
                Target::ClientScope(scope),
                Effect::Permit,
            ),
            (
                PolicyKind::ClientScope,
                Target::ClientScope(ALICE),
                Effect::Deny,
            ),
        ] {
            let mut policy = naming(100, kind, &[(Some(target), false)]);
            assert_eq!(answer(policy.clone(), &caller), expected, "{policy:?}");
            policy.logic = Logic::Negative;
            assert_ne!(answer(policy.clone(), &caller), expected, "{policy:?}");
        }
    }

    #[test]
    fn a_group_policy_reads_the_claim_then_the_groups_held() {
        let node = |id: u128, parent: Option<u128>, name: &str, path: &str| GroupNode {
            id: Uuid::from_u128(id),
            parent: parent.map(Uuid::from_u128),
            name: name.into(),
            path: path.into(),
        };
        let groups = [
            node(51, None, "eng", "/eng"),
            node(52, Some(51), "core", "/eng/core"),
            // Named like a path of another.
            node(53, None, "eng/core", "/eng/core"),
        ];
        let about = |group: u128, children: bool, claim: bool| {
            let target = Some(Target::Group(Uuid::from_u128(group)));
            let mut policy = naming(100, PolicyKind::Group, &[(target, children)]);
            if claim {
                policy
                    .settings
                    .insert("groupsClaim".into(), "groups".into());
            }
            policy
        };
        let check = |policy: Policy, caller: &Caller| {
            let settings = settings(vec![policy]);
            Evaluator::new(&settings, &groups, caller).policy(Uuid::from_u128(100))
        };
        let mut caller = alice();
        caller.groups = HashSet::from([Uuid::from_u128(52)]);
        assert_eq!(check(about(52, false, false), &caller), Effect::Permit);
        assert_eq!(check(about(51, false, false), &caller), Effect::Deny);
        assert_eq!(check(about(51, true, false), &caller), Effect::Permit);
        // An empty claim falls back to the groups held.
        assert_eq!(check(about(52, false, true), &caller), Effect::Permit);
        caller.claims.insert("groups".into(), json!(["eng"]));
        assert_eq!(check(about(51, false, true), &caller), Effect::Permit);
        assert_eq!(check(about(52, false, true), &caller), Effect::Deny);
        for (claimed, group, children, expected) in [
            // Two groups have the path: known only when both are meant.
            (json!(["/eng/core"]), 53, false, Effect::Failed),
            (json!(["/eng/core"]), 51, true, Effect::Failed),
            (json!(["/eng/core", "/eng"]), 51, false, Effect::Permit),
            // A name at the top is that group, a `/` in it or not.
            (json!(["eng/core"]), 53, false, Effect::Permit),
            (json!(["eng/core"]), 51, true, Effect::Deny),
            // Not known, or not a group at all.
            (json!(["/sales"]), 51, true, Effect::Failed),
            (json!(["sales", "eng"]), 51, false, Effect::Permit),
            (json!(["core"]), 52, false, Effect::Failed),
            (json!([7]), 51, false, Effect::Failed),
            (json!({ "eng": true }), 51, false, Effect::Failed),
            // Under a known one.
            (json!(["/eng/new"]), 51, true, Effect::Permit),
            (json!(["/eng/new/x"]), 51, true, Effect::Permit),
            (json!(["/eng/new"]), 51, false, Effect::Failed),
            (json!(["/eng/core/new"]), 51, true, Effect::Failed),
            (json!("/eng"), 51, false, Effect::Permit),
            (json!("/eng"), 52, false, Effect::Deny),
        ] {
            caller.claims.insert("groups".into(), claimed.clone());
            let mut policy = about(group, children, true);
            assert_eq!(
                check(policy.clone(), &caller),
                expected,
                "{claimed} {group}"
            );
            policy.logic = Logic::Negative;
            let inverted = match expected {
                Effect::Permit => Effect::Deny,
                Effect::Deny => Effect::Permit,
                Effect::Failed => Effect::Failed,
            };
            assert_eq!(check(policy, &caller), inverted, "{claimed} {group}");
        }
    }

    #[test]
    fn a_time_policy_bounds_each_part() {
        let caller = alice();
        for (limits, expected) in [
            (&[("nbf", "2026-03-10 12:30:00")][..], Effect::Permit),
            (&[("nbf", "2026-03-10 12:30:01")], Effect::Deny),
            (&[("noa", "2026-03-10")], Effect::Deny),
            (&[("noa", "2026-03-11")], Effect::Permit),
            (
                &[("month", "3"), ("hour", "9"), ("hourEnd", "12")],
                Effect::Permit,
            ),
            (&[("hour", "9"), ("hourEnd", "11")], Effect::Deny),
            (&[("dayMonth", "10"), ("year", "2025")], Effect::Deny),
            (&[("minute", "x")], Effect::Failed),
            (&[("nbf", "yesterday")], Effect::Failed),
            (&[], Effect::Failed),
        ] {
            assert_eq!(
                answer(with(100, PolicyKind::Time, limits), &caller),
                expected,
                "{limits:?}"
            );
        }
        let mut later = caller;
        later
            .attributes
            .insert(DATE_TIME.into(), vec!["2027-01-01 00:00:00".into()]);
        let year = with(100, PolicyKind::Time, &[("year", "2027")]);
        assert_eq!(answer(year.clone(), &later), Effect::Permit);
        later.attributes.insert(DATE_TIME.into(), vec!["x".into()]);
        assert_eq!(answer(year, &later), Effect::Failed);
    }

    #[test]
    fn a_regex_policy_matches_the_whole_value_of_a_claim() {
        let mut caller = alice();
        caller.claims = json!({ "email": "a@x.org", "address": { "country": "BR" }, "age": 41,
                                "list": ["first", "second"], "none": null,
                                "a.b": "dotted", "text": "{\"k\":{\"n\":[1,\"x\"]}}", "blank": "",
                                "deep": { "a.b": " v ", "list": ["p", { "q": 1 }], "on": true } })
        .as_object()
        .cloned()
        .unwrap();
        caller
            .attributes
            .insert("ip".into(), vec!["10.0.0.1".into()]);
        caller
            .attributes
            .insert("blank".into(), vec![String::new()]);
        let long = "a".repeat(MAX_VALUE + 1);
        caller.attributes.insert("long".into(), vec![long]);
        for (claim, pattern, request, expected) in [
            ("email", r".+@x\.org", false, Effect::Permit),
            ("email", r"a|b", false, Effect::Deny),
            ("address.country", "BR|PT", false, Effect::Permit),
            ("address.city", ".*", false, Effect::Deny),
            ("age", "4.", false, Effect::Permit),
            ("list", "first", false, Effect::Permit),
            ("none", ".*", false, Effect::Deny),
            ("missing", ".*", false, Effect::Deny),
            ("ip", r"10\..*", false, Effect::Deny),
            ("ip", r"10\..*", true, Effect::Permit),
            ("email", "(", false, Effect::Failed),
            (r"a\.b", "dotted", false, Effect::Permit),
            (r"deep.a\.b", "v", false, Effect::Permit),
            ("deep.on", "true", false, Effect::Permit),
            ("deep.on.more", "true", false, Effect::Permit),
            // Empty: nothing in a claim, a value in the context.
            ("blank", ".*", false, Effect::Deny),
            ("blank", ".*", true, Effect::Permit),
            ("blank", ".+", true, Effect::Deny),
            ("long", ".*", true, Effect::Failed),
            // JSON in a text, a list as Java writes it, one of a list.
            ("text.k.n", r"\[1, x\]", false, Effect::Permit),
            ("text.k.n[1]", "x", false, Effect::Permit),
            ("text.k.n[2]", ".*", false, Effect::Deny),
            // Cannot be read: neither a match nor the lack of one.
            ("email.x", ".*", false, Effect::Failed),
            ("address", ".*", false, Effect::Failed),
            ("deep.list", ".*", false, Effect::Failed),
            ("address.", ".*", false, Effect::Failed),
            ("deep.a[x]", ".*", false, Effect::Failed),
        ] {
            let policy = with(
                100,
                PolicyKind::Regex,
                &[
                    ("targetClaim", claim),
                    ("pattern", pattern),
                    (
                        "targetContextAttributes",
                        if request { "true" } else { "false" },
                    ),
                ],
            );
            assert_eq!(answer(policy, &caller), expected, "{claim} {pattern}");
        }
    }

    #[test]
    fn an_aggregate_combines_policies_and_a_cycle_denies() {
        let aggregate = |id, policies: &[u128], logic| Policy {
            logic,
            ..permission(id, PolicyKind::Aggregate, &[], &[], policies)
        };
        let decide = |policies: Vec<Policy>, id| {
            let settings = settings(policies);
            Evaluator::new(&settings, &[], &alice()).policy(Uuid::from_u128(id))
        };
        let both = vec![
            user(100, ALICE),
            user(101, BOB),
            aggregate(102, &[100, 101], Logic::Negative),
        ];
        assert_eq!(decide(both, 102), Effect::Permit);
        let cycle = vec![
            aggregate(100, &[101], Logic::Negative),
            aggregate(101, &[100], Logic::Negative),
        ];
        assert_eq!(decide(cycle, 100), Effect::Failed);

        // As many levels as are evaluated, and one more.
        let chain = |levels: u128| {
            let mut policies = vec![user(1, ALICE)];
            policies.extend((2..=levels).map(|id| aggregate(id, &[id - 1], Logic::Positive)));
            decide(policies, levels)
        };
        assert_eq!(chain(MAX_DEPTH as u128), Effect::Permit);
        assert_eq!(chain(MAX_DEPTH as u128 + 1), Effect::Failed);
        assert_eq!(chain(100_000), Effect::Failed);
    }

    #[test]
    fn an_evaluation_reads_only_so_much() {
        // Each request counts for one, its two lookups, and the permission
        // of the type with its policies.
        let policies = MAX_POLICIES - 1;
        let mut by_type = permission(1, PolicyKind::Resource, &[], &[], &[]);
        by_type.resource_type = Some("album".into());
        by_type.policies = (2..=policies as u128 + 1).map(Uuid::from_u128).collect();
        let users = (2..=policies as u128 + 1).map(|id| user(id, ALICE));
        let settings = settings(users.chain([by_type]).collect());
        assert_eq!(settings.policies.len(), MAX_POLICIES);
        let caller = alice();
        let evaluator = Evaluator::new(&settings, &[], &caller);
        let albums = |count: usize| {
            let album = |id: usize| Resource {
                kind: Some("album".into()),
                ..resource(1_000_000 + id as u128, &[])
            };
            let wanted = (0..count).map(|id| (album(id), BTreeSet::new())).collect();
            Request::for_resources(wanted, &[]).unwrap()
        };
        let most = MAX_WORK / (3 + policies);
        let started = std::time::Instant::now();
        let decided = evaluator.decide(&albums(most)).unwrap();
        assert!(decided.len() == most && decided.iter().all(|one| one.permitted));
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
        assert_eq!(evaluator.decide(&albums(most + 1)).unwrap_err(), TooMuch);

        // So do scopes, before there is anything to decide.
        let scopes: Vec<u128> = (1..=1_000).collect();
        let wide = |count: usize| {
            let wanted = vec![(resource(7, &scopes), BTreeSet::new()); count];
            Request::for_resources(wanted, &[])
        };
        assert!(wide(MAX_WORK / 1_001).is_ok());
        assert_eq!(wide(MAX_WORK / 1_001 + 1).unwrap_err(), TooMuch);

        // And the resources of the same type, for each one of a user.
        let known: Vec<Resource> = (0..1_000)
            .map(|id| Resource {
                kind: Some("album".into()),
                ..resource(id, &[])
            })
            .collect();
        let of_bob = Resource {
            owner: Owner::User(BOB),
            ..known[0].clone()
        };
        let requests = Request::for_resources(vec![(of_bob, BTreeSet::new()); 200], &known);
        assert_eq!(evaluator.decide(&requests.unwrap()).unwrap_err(), TooMuch);
    }

    #[test]
    fn more_policies_than_are_evaluated_grant_nothing() {
        let mut settings = settings(vec![
            user(1, ALICE),
            permission(2, PolicyKind::Resource, &[10], &[], &[1]),
        ]);
        assert!(ask(&settings, resource(10, &[]), &[]).permitted);
        let more = (3..=MAX_POLICIES as u128 + 1).map(|id| user(id, ALICE));
        settings.policies.extend(more);
        assert!(!ask(&settings, resource(10, &[]), &[]).permitted);
        settings.server.enforcement = Enforcement::Permissive;
        assert!(!ask(&settings, resource(11, &[]), &[]).permitted);
    }
}
