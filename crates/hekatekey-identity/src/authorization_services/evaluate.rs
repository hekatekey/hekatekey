//! Decisions (Keycloak's `DefaultPolicyEvaluator`,
//! `DecisionPermissionCollector` and the policy providers).
//!
//! Pure: who asks, when and with which attributes come in as [`Caller`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Timelike, Utc};
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::org_store::validate_timezone;

use super::{Enforcement, Logic, Owner, Policy, PolicyKind, Resource, Settings, Strategy, Target};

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

/// What is asked for: a resource, scopes, or scopes of a resource.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub resource: Option<Resource>,
    /// The resource server's own resources of the same type, when somebody
    /// else owns the resource: what is granted about them holds for it too.
    pub same_type: Vec<Uuid>,
    pub scopes: BTreeSet<Uuid>,
}

impl Request {
    /// Ask for `wanted` scopes of `resource`, or for all of them when none
    /// is named (`Permissions.resolveScopes`). `typed` are the resource
    /// server's own resources of the same type.
    pub fn for_resource(resource: Resource, wanted: &BTreeSet<Uuid>, typed: &[Resource]) -> Self {
        let typed: Vec<&Resource> = typed
            .iter()
            .filter(|other| {
                resource.owner != Owner::Server
                    && other.owner == Owner::Server
                    && resource.kind.is_some()
                    && other.kind == resource.kind
            })
            .collect();
        let mut scopes: BTreeSet<Uuid> = resource.scopes.iter().copied().collect();
        scopes.extend(typed.iter().flat_map(|other| other.scopes.iter().copied()));
        if !wanted.is_empty() {
            scopes.retain(|scope| wanted.contains(scope));
        }
        Self {
            same_type: typed.iter().map(|other| other.id).collect(),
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

/// Evaluates requests of one caller against one resource server.
pub struct Evaluator<'a> {
    settings: &'a Settings,
    policies: HashMap<Uuid, &'a Policy>,
    groups: &'a [GroupNode],
    caller: &'a Caller,
    /// `None` while a policy is being evaluated: meeting it again is a
    /// cycle. A policy's answer depends on the caller only.
    answers: RefCell<HashMap<Uuid, Option<Effect>>>,
}

impl<'a> Evaluator<'a> {
    pub fn new(settings: &'a Settings, groups: &'a [GroupNode], caller: &'a Caller) -> Self {
        Self {
            settings,
            policies: settings.policies.iter().map(|p| (p.id, p)).collect(),
            groups,
            caller,
            answers: RefCell::default(),
        }
    }

    pub fn decide(&self, request: &Request) -> Decision {
        let server = &self.settings.server;
        let lacks_scopes = request.scopes.is_empty()
            && (request.resource.as_ref()).is_some_and(|resource| !resource.scopes.is_empty());
        let nothing = request.resource.is_none() && request.scopes.is_empty();
        if server.enforcement == Enforcement::Disabled {
            return whole(request, !lacks_scopes && !nothing);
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
        let answers: Vec<(&Policy, PermissionAnswer)> = applicable
            .into_iter()
            .map(|permission| (permission, self.answer(permission, request)))
            .collect();
        let granted = self.collect(request, &answers);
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
        let mut add = |matches: &dyn Fn(&Policy) -> bool| {
            for policy in &self.settings.policies {
                if policy.kind.is_permission()
                    && matches(policy)
                    && !found.iter().any(|other| other.id == policy.id)
                {
                    found.push(policy);
                }
            }
        };
        if let Some(resource) = &request.resource {
            add(&|policy| policy.resources.contains(&resource.id));
            if resource.kind.is_some() {
                add(&|policy| policy.resource_type == resource.kind);
            }
            // What an owner shares is the one resource, not its type.
            add(&|policy| {
                policy.kind != PolicyKind::Uma
                    && (policy.resources.iter()).any(|other| request.same_type.contains(other))
            });
        }
        add(&|policy| {
            policy.kind == PolicyKind::Scope
                && policy.resources.is_empty()
                && policy.resource_type.is_none()
                && (policy.scopes.iter()).any(|scope| request.scopes.contains(scope))
        });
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
    /// (`DecisionPermissionCollector.onComplete`).
    fn collect(
        &self,
        request: &Request,
        answers: &[(&Policy, PermissionAnswer)],
    ) -> Option<BTreeSet<Uuid>> {
        let resource = request.resource.as_ref();
        let mut granted: BTreeSet<Uuid> = BTreeSet::new();
        let mut denied: BTreeSet<Uuid> = BTreeSet::new();
        let mut any_denied = false;
        let mut resource_granted = false;
        // What owners give holds whatever other permissions deny.
        let mut given: Option<BTreeSet<Uuid>> = None;
        for (permission, answer) in answers {
            let about_it =
                resource.is_some_and(|resource| permission.resources.contains(&resource.id));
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
            return known.unwrap_or(Effect::Failed);
        }
        let Some(policy) = self.policies.get(&id) else {
            return Effect::Failed;
        };
        self.answers.borrow_mut().insert(id, None);
        let effect = match (self.condition(policy), policy.logic) {
            (Effect::Permit, Logic::Negative) => Effect::Deny,
            (Effect::Deny, Logic::Negative) => Effect::Permit,
            (effect, _) => effect,
        };
        self.answers.borrow_mut().insert(id, Some(effect));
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
    /// held now.
    fn group(&self, policy: &Policy) -> Effect {
        let claimed: Vec<&str> = policy
            .settings
            .get("groupsClaim")
            .and_then(|claim| self.caller.claims.get(claim))
            .map(|value| match value {
                Value::Array(values) => values.iter().filter_map(Value::as_str).collect(),
                value => value.as_str().into_iter().collect(),
            })
            .unwrap_or_default();
        let held: HashSet<Uuid> = if claimed.is_empty() {
            self.caller.groups.clone()
        } else {
            claimed
                .into_iter()
                .filter_map(|value| self.group_named(value))
                .collect()
        };
        let holds = policy.references.iter().any(|reference| {
            let Some(Target::Group(group)) = &reference.target else {
                return false;
            };
            held.contains(group)
                || (reference.flag && held.iter().any(|held| self.is_below(*held, *group)))
        });
        found(policy, holds)
    }

    /// The group a claim names, by path or, for a top-level one, by name.
    /// `None` also when a `/` in a name makes two groups have the path.
    fn group_named(&self, value: &str) -> Option<Uuid> {
        let mut found = self.groups.iter().filter(|group| {
            group.path == value
                || (!value.contains('/') && group.parent.is_none() && group.name == value)
        });
        let group = found.next()?;
        found.next().is_none().then_some(group.id)
    }

    fn is_below(&self, group: Uuid, ancestor: Uuid) -> bool {
        let mut at = Some(group);
        for _ in 0..=self.groups.len() {
            let Some(node) = at.and_then(|id| self.groups.iter().find(|node| node.id == id)) else {
                return false;
            };
            if node.parent == Some(ancestor) {
                return true;
            }
            at = node.parent;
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

/// `pattern`, which must match a whole value.
pub(crate) fn whole_match(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(&format!(r"\A(?:{pattern})\z"))
        .size_limit(1 << 20)
        .build()
}

/// `None`: the settings cannot be read. A caller without the claim does not
/// match.
fn matches_pattern(policy: &Policy, caller: &Caller) -> Option<bool> {
    let claim = policy.settings.get("targetClaim")?;
    let pattern = whole_match(policy.settings.get("pattern")?).ok()?;
    let of_request = policy
        .settings
        .get("targetContextAttributes")
        .map(String::as_str)
        == Some("true");
    let (first, path) = match claim.split_once('.') {
        Some((first, path)) => (first, Some(path)),
        None => (claim.as_str(), None),
    };
    let value = if of_request {
        (caller.attributes.get(first))
            .and_then(|values| values.first())
            .and_then(|value| match path {
                None => Some(Value::from(value.as_str())),
                Some(_) => serde_json::from_str(value).ok(),
            })
    } else {
        caller.claims.get(first).cloned()
    };
    let value = value.and_then(|value| match path {
        None => Some(value),
        Some(path) => path
            .split('.')
            .try_fold(&value, |at, name| at.get(name))
            .cloned(),
    });
    let value = match value {
        Some(Value::Array(values)) if path.is_none() => values.into_iter().next(),
        value => value,
    };
    Some(match value {
        None | Some(Value::Null) => false,
        Some(Value::String(text)) => pattern.is_match(&text),
        Some(other) => pattern.is_match(&other.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Reference, ResourceServer, Scope};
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

    fn ask(settings: &Settings, resource: Resource, wanted: &[u128]) -> Decision {
        let wanted = wanted.iter().map(|id| Uuid::from_u128(*id)).collect();
        let caller = alice();
        Evaluator::new(settings, &[], &caller).decide(&Request::for_resource(
            resource,
            &wanted,
            &[],
        ))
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
        let nothing = Evaluator::new(&settings, &[], &alice()).decide(&Request::default());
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
        let request = Request::for_resource(
            of_bob.clone(),
            &BTreeSet::new(),
            std::slice::from_ref(&typed),
        );
        assert_eq!(request.scopes, scopes(&[21]));
        assert_eq!(request.same_type, [typed.id]);

        let mut by_type = permission(200, PolicyKind::Resource, &[], &[], &[100]);
        by_type.resource_type = Some("album".into());
        let by_resource = permission(200, PolicyKind::Resource, &[10], &[], &[100]);
        for about in [by_type, by_resource] {
            let settings = settings(vec![user(100, ALICE), about]);
            let decision = Evaluator::new(&settings, &[], &alice()).decide(&request);
            assert_eq!((decision.permitted, decision.scopes), (true, scopes(&[21])));
        }
        // Another type, or the resource server's own, borrows nothing.
        let other = Resource {
            kind: Some("song".into()),
            ..of_bob
        };
        let request = Request::for_resource(other, &BTreeSet::new(), &[typed]);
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
        caller.claims.insert("groups".into(), json!(["/eng/core"]));
        assert_eq!(check(about(53, false, true), &caller), Effect::Deny);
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
                                "list": ["first", "second"], "none": null })
        .as_object()
        .cloned()
        .unwrap();
        caller
            .attributes
            .insert("ip".into(), vec!["10.0.0.1".into()]);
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
    }
}
