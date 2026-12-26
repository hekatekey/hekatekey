//! Decisions (Keycloak's `DefaultPolicyEvaluator`,
//! `DecisionPermissionCollector` and the policy providers).
//!
//! Pure: who asks, when and with which attributes come in as [`Caller`], and
//! what is asked for as [`Questions`].
//!
//! # What bounds an evaluation
//!
//! Nothing is copied for a resource that is asked for: a question is the
//! places of a resource and of a set of scopes. Every loop is one of these:
//!
//! | Loop | Bound |
//! |---|---|
//! | [`Evaluator::new`]: policies, their links, levels | [`Settings::excess`], checked first |
//! | [`Evaluator::new`]: groups of the realm, once | the groups |
//! | [`Questions::ask`]: what is asked for | [`MAX_WORK`] |
//! | `kinds`: resources of the types users' resources have, their scopes and permissions | the budget |
//! | `resolve`: scopes of a resource and its type, or those named | the budget, compared with the sizes first |
//! | `decision`: permissions x (their policies + their scopes, or the scopes asked for) | the budget, compared with the sizes first |
//! | `policy`: what a policy names or applies, once for all questions | the budget; [`MAX_DEPTH`] levels |
//! | `shared`: whom an owner's permission names | the budget; [`Settings::excess`] does not count them, who reads them does |
//! | `held`: groups held and those above, once | the budget |
//! | `group`: values of the claim x the groups above each | the budget |
//! | `matches_pattern`: compiling, reading and matching | the budget; `MAX_VALUE`, `MAX_JSON` |
//!
//! A loop of the last eight that is not over [`Budget::each`] or
//! [`Costly::each`] is a mistake.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Timelike, Utc};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::org_store::validate_timezone;

pub use super::budget::{Budget, TooMuch};

use super::budget::Costly;
use super::pattern::compiled;
use super::{
    Enforcement, Logic, Owner, Policy, PolicyKind, Reference, Resource, Settings, Strategy, Target,
    MAX_DEPTH, MAX_WORK,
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

/// The longest text a claim can be read from inside, as JSON.
const MAX_JSON: usize = 64 * 1024;

/// How many bytes of a compiled pattern or of a text count for one step.
const BYTES_A_STEP: usize = 100;

/// What is asked for. Resources and sets of scopes are here once, however
/// often a question is about them.
#[derive(Clone, Debug, Default)]
pub struct Questions {
    /// Those asked for, and the resource server's own that share a type with
    /// one of somebody else.
    pub resources: Vec<Resource>,
    /// Sets of scopes. An empty one stands for all of a resource
    /// (`Permissions.resolveScopes`).
    pub scopes: Vec<BTreeSet<Uuid>>,
    asked: Vec<Question>,
    /// The sets named, with every repetition.
    sets: usize,
}

/// A resource, scopes, or scopes of a resource, by their places.
#[derive(Clone, Debug)]
struct Question {
    resource: Option<usize>,
    scopes: Vec<usize>,
}

impl Questions {
    /// Ask for the scopes at `scopes` of the resource at `resource`, or of
    /// none in particular. The place of the question.
    pub fn ask(&mut self, resource: Option<usize>, scopes: usize) -> Result<usize, TooMuch> {
        self.asked.push(Question {
            resource,
            scopes: Vec::new(),
        });
        self.ask_too(self.asked.len() - 1, scopes)
    }

    /// Ask for the scopes at `scopes` too, in the question at `question`.
    pub fn ask_too(&mut self, question: usize, scopes: usize) -> Result<usize, TooMuch> {
        self.sets += 1;
        if self.sets > MAX_WORK {
            return Err(TooMuch);
        }
        self.asked[question].scopes.push(scopes);
        Ok(question)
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
    /// The place of the resource it is about.
    pub resource: Option<usize>,
    /// The scopes asked for that there are.
    pub asked: BTreeSet<Uuid>,
    pub permitted: bool,
    /// The scopes granted, when permitted.
    pub scopes: BTreeSet<Uuid>,
    pub permissions: Vec<PermissionAnswer>,
}

/// A policy as it is evaluated: what it lists costs a step each.
struct Rule<'a> {
    id: Uuid,
    kind: PolicyKind,
    logic: Logic,
    strategy: Strategy,
    settings: &'a BTreeMap<String, String>,
    /// About no resource in particular.
    anywhere: bool,
    scopes: Costly<'a, Uuid>,
    policies: Costly<'a, Uuid>,
    references: Costly<'a, Reference>,
}

impl<'a> Rule<'a> {
    fn new(policy: &'a Policy) -> Self {
        Self {
            id: policy.id,
            kind: policy.kind,
            logic: policy.logic,
            strategy: policy.strategy,
            settings: &policy.settings,
            anywhere: policy.resources.is_empty(),
            scopes: Costly::new(&policy.scopes),
            policies: Costly::new(&policy.policies),
            references: Costly::new(&policy.references),
        }
    }
}

/// Permissions by their place, in order, and their sizes together.
#[derive(Debug, Default)]
struct Found {
    places: Vec<usize>,
    /// What they list, where the scopes asked for do not matter.
    links: usize,
    /// How many are about whatever scopes are asked for.
    whole: usize,
}

impl Found {
    fn add(&mut self, at: usize, rule: &Rule) {
        self.places.push(at);
        self.links += 1 + rule.policies.len();
        match rule.kind {
            PolicyKind::Scope => self.links += rule.scopes.len(),
            PolicyKind::Uma => self.links += rule.scopes.len() + rule.references.len(),
            _ => self.whole += 1,
        }
    }

    /// The steps they take when `scopes` are asked for.
    fn steps(&self, scopes: usize) -> usize {
        (self.whole.saturating_mul(scopes)).saturating_add(self.links)
    }
}

/// The resource server's own resources of a type: what is granted about them
/// holds for one of somebody else, too.
#[derive(Default)]
struct Kind {
    scopes: BTreeSet<Uuid>,
    permissions: Found,
}

/// The groups held now and all of those above them.
struct Held {
    any: bool,
    above: HashSet<Uuid>,
}

/// Evaluates questions of one caller to one resource server.
pub struct Evaluator<'a> {
    settings: &'a Settings,
    caller: &'a Caller,
    budget: &'a Budget,
    rules: Vec<Rule<'a>>,
    places: HashMap<Uuid, usize>,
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
    held: OnceCell<Held>,
    /// A policy's answer depends on the caller only.
    answers: RefCell<HashMap<Uuid, Effect>>,
}

impl<'a> Evaluator<'a> {
    pub fn new(
        settings: &'a Settings,
        groups: &'a [GroupNode],
        caller: &'a Caller,
        budget: &'a Budget,
    ) -> Self {
        let too_large = settings.excess().is_some();
        let policies = if too_large {
            &[][..]
        } else {
            &settings.policies
        };
        let rules: Vec<Rule> = policies.iter().map(Rule::new).collect();
        let mut about: HashMap<Uuid, Found> = HashMap::new();
        let mut shared: HashMap<Uuid, Found> = HashMap::new();
        let mut about_type: HashMap<&str, Found> = HashMap::new();
        let mut about_scope: HashMap<Uuid, Found> = HashMap::new();
        for (at, policy) in policies.iter().enumerate() {
            if !policy.kind.is_permission() {
                continue;
            }
            let about = match policy.kind {
                PolicyKind::Uma => &mut shared,
                _ => &mut about,
            };
            for resource in &policy.resources {
                about.entry(*resource).or_default().add(at, &rules[at]);
            }
            if let Some(kind) = &policy.resource_type {
                about_type.entry(kind).or_default().add(at, &rules[at]);
            } else if policy.kind == PolicyKind::Scope && policy.resources.is_empty() {
                for scope in &policy.scopes {
                    about_scope.entry(*scope).or_default().add(at, &rules[at]);
                }
            }
        }
        let mut sound = HashSet::new();
        if !too_large {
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
            budget,
            places: rules.iter().enumerate().map(|(at, r)| (r.id, at)).collect(),
            rules,
            sound,
            too_large,
            about,
            shared,
            about_type,
            about_scope,
            groups: groups.iter().map(|group| (group.id, group)).collect(),
            paths,
            top,
            held: OnceCell::new(),
            answers: RefCell::default(),
        }
    }

    /// A decision for each question, or none at all when they are too much
    /// together.
    pub fn decide(&self, questions: &Questions) -> Result<Vec<Decision>, TooMuch> {
        let kinds = self.kinds(questions)?;
        let of_type = |resource: &Resource| {
            let kind = (resource.kind.as_deref()).filter(|_| resource.owner != Owner::Server);
            kind.and_then(|kind| kinds.get(kind))
        };
        let resource =
            |question: &Question| question.resource.map(|place| &questions.resources[place]);

        // First from the sizes alone, before a scope is looked at.
        self.budget.covers(questions.asked.iter().map(|question| {
            let named = named_scopes(questions, question);
            match resource(question) {
                None => named.unwrap_or(0),
                Some(resource) => {
                    let typed = of_type(resource).map_or(0, |kind| kind.scopes.len());
                    let typed = named.map_or(typed, |named| named.min(typed));
                    let looked_at = resource.scopes.len().saturating_add(typed);
                    (question.scopes.len().max(1)).saturating_mul(1 + looked_at)
                }
            }
        }))?;
        let mut asked = Vec::with_capacity(questions.asked.len());
        for question in &questions.asked {
            let resource = resource(question);
            let kind = resource.and_then(of_type);
            asked.push(self.resolve(questions, question, resource, kind)?);
        }

        // Then permissions, policies and scopes, before anything is decided.
        let found = |question: &Question, asked: &BTreeSet<Uuid>| {
            let resource = resource(question);
            let mut found: Vec<&Found> = Vec::with_capacity(3 + asked.len());
            if let Some(resource) = resource {
                found.extend(self.about.get(&resource.id));
                found.extend(self.shared.get(&resource.id));
                let kind = resource.kind.as_deref();
                found.extend(kind.and_then(|kind| self.about_type.get(kind)));
                found.extend(of_type(resource).map(|kind| &kind.permissions));
            }
            found.extend(asked.iter().filter_map(|id| self.about_scope.get(id)));
            found
        };
        let sizes = (questions.asked.iter().zip(&asked)).map(|(question, asked)| {
            let own = resource(question).map_or(0, |resource| resource.scopes.len());
            let found = found(question, asked);
            let each = found.iter().map(|found| found.steps(asked.len()));
            each.fold(1 + 2 * asked.len() + own, usize::saturating_add)
        });
        self.budget.covers(sizes)?;

        let mut decisions = Vec::with_capacity(asked.len());
        for (question, asked) in questions.asked.iter().zip(asked) {
            self.budget.spend(1 + 2 * asked.len())?;
            let found = found(question, &asked);
            let named = named_scopes(questions, question).is_some();
            let mut decision = self.decision(resource(question), named, asked, &found)?;
            decision.resource = question.resource;
            decisions.push(decision);
        }
        Ok(decisions)
    }

    /// The types of the resources of users that are asked for.
    fn kinds<'q>(&self, questions: &'q Questions) -> Result<HashMap<&'q str, Kind>, TooMuch> {
        let mut kinds: HashMap<&str, Kind> = HashMap::new();
        for question in self.budget.each(&questions.asked) {
            let resource = question?.resource.map(|place| &questions.resources[place]);
            if let Some(resource) = resource.filter(|r| r.owner != Owner::Server) {
                if let Some(kind) = &resource.kind {
                    kinds.entry(kind).or_default();
                }
            }
        }
        if kinds.is_empty() {
            return Ok(kinds);
        }
        let mut seen: HashSet<(&str, usize)> = HashSet::new();
        for resource in self.budget.each(&questions.resources) {
            let resource = resource?;
            let kind = (resource.kind.as_deref()).filter(|_| resource.owner == Owner::Server);
            let Some((name, kind)) = kind.and_then(|name| Some((name, kinds.get_mut(name)?)))
            else {
                continue;
            };
            for scope in self.budget.each(&resource.scopes) {
                kind.scopes.insert(*scope?);
            }
            for at in (self.about.get(&resource.id).into_iter())
                .flat_map(|found| self.budget.each(&found.places))
            {
                let at = *at?;
                if seen.insert((name, at)) {
                    kind.permissions.add(at, &self.rules[at]);
                }
            }
        }
        for kind in kinds.values_mut() {
            kind.permissions.places.sort_unstable();
        }
        Ok(kinds)
    }

    /// The scopes a question is about: those named that the resource has,
    /// itself or through its type, or all of these.
    fn resolve(
        &self,
        questions: &Questions,
        question: &Question,
        resource: Option<&Resource>,
        kind: Option<&Kind>,
    ) -> Result<BTreeSet<Uuid>, TooMuch> {
        let sets = question
            .scopes
            .iter()
            .map(|place| &questions.scopes[*place]);
        let sets: Vec<&BTreeSet<Uuid>> = self.budget.each(sets).collect::<Result<_, _>>()?;
        let mut asked = BTreeSet::new();
        let Some(resource) = resource else {
            for scope in sets.iter().flat_map(|set| self.budget.each(*set)) {
                asked.insert(*scope?);
            }
            return Ok(asked);
        };
        let named = named_scopes(questions, question);
        let wanted = |scope: &Uuid| -> Result<bool, TooMuch> {
            // A step for each set that is looked in.
            self.budget.spend(sets.len())?;
            Ok(named.is_none() || sets.iter().any(|set| set.contains(scope)))
        };
        for scope in &resource.scopes {
            if wanted(scope)? {
                asked.insert(*scope);
            }
        }
        if let Some(kind) = kind {
            if named.is_some_and(|named| named < kind.scopes.len()) {
                for scope in sets.iter().flat_map(|set| self.budget.each(*set)) {
                    asked.extend(Some(*scope?).filter(|scope| kind.scopes.contains(scope)));
                }
            } else {
                for scope in &kind.scopes {
                    if wanted(scope)? {
                        asked.insert(*scope);
                    }
                }
            }
        }
        Ok(asked)
    }

    /// `named`: scopes were named, or no resource. `found`: the permissions
    /// about it, the most direct first.
    fn decision(
        &self,
        resource: Option<&Resource>,
        named: bool,
        asked: BTreeSet<Uuid>,
        found: &[&Found],
    ) -> Result<Decision, TooMuch> {
        let server = &self.settings.server;
        // Scopes were named, and the resource has none of them. A token
        // request leaves it out (`AuthorizationTokenService.addPermission`);
        // `policy/evaluate` in Keycloak decides about the resource alone.
        let nothing = named && asked.is_empty();
        let whole = |asked: BTreeSet<Uuid>, permitted: bool| Decision {
            resource: None,
            permitted,
            scopes: match permitted {
                true => asked.clone(),
                false => BTreeSet::new(),
            },
            asked,
            permissions: Vec::new(),
        };
        if server.enforcement == Enforcement::Disabled {
            return Ok(whole(asked, !nothing));
        }
        if self.too_large {
            return Ok(whole(asked, false));
        }

        // Each permission once.
        let mut answers: Vec<(&Rule, PermissionAnswer)> = Vec::new();
        let mut seen = HashSet::new();
        for at in (found.iter()).flat_map(|found| self.budget.each(&found.places)) {
            let at = *at?;
            if seen.insert(at) {
                answers.push((&self.rules[at], self.answer(&self.rules[at], resource)?));
            }
        }
        if answers.is_empty() {
            let owner_decides = resource.is_some_and(|resource| resource.owner_managed_access);
            let permitted =
                server.enforcement == Enforcement::Permissive && !owner_decides && !nothing;
            return Ok(whole(asked, permitted));
        }
        let directly = resource.and_then(|resource| self.about.get(&resource.id));
        let directly = directly.map_or(0, |found| found.places.len());
        let granted = self.collect(resource, &asked, &answers, directly)?;
        Ok(Decision {
            resource: None,
            asked,
            permitted: granted.is_some() && !nothing,
            scopes: granted.unwrap_or_default(),
            permissions: answers.into_iter().map(|(_, answer)| answer).collect(),
        })
    }

    fn answer(
        &self,
        permission: &Rule,
        resource: Option<&Resource>,
    ) -> Result<PermissionAnswer, TooMuch> {
        if permission.kind == PolicyKind::Uma {
            return Ok(PermissionAnswer {
                permission: permission.id,
                effect: self.shared(permission, resource)?,
                policies: Vec::new(),
            });
        }
        let mut policies = Vec::with_capacity(permission.policies.len());
        for id in permission.policies.each(self.budget) {
            let id = *id?;
            policies.push((id, self.policy(id)?));
        }
        Ok(PermissionAnswer {
            permission: permission.id,
            effect: combine(
                permission.strategy,
                policies.iter().map(|(_, effect)| *effect),
            ),
            policies,
        })
    }

    /// An owner's permission: each role, group, client and user it names is a
    /// policy of its own (`UMAPolicyProviderFactory`), and the owner needs
    /// none.
    fn shared(&self, permission: &Rule, resource: Option<&Resource>) -> Result<Effect, TooMuch> {
        let owner = resource.map(|resource| resource.owner);
        if owner.is_some() && owner == self.caller.owns {
            return Ok(Effect::Permit);
        }
        let caller = self.caller;
        let mut effects = Vec::with_capacity(permission.references.len());
        for reference in permission.references.each(self.budget) {
            let holds = match &reference?.target {
                None | Some(Target::ClientScope(_)) => None,
                Some(target @ (Target::Role(_) | Target::MembershipRole(_))) => {
                    Some(caller.roles.contains(target))
                }
                Some(Target::Group(id)) => Some(caller.groups.contains(id)),
                Some(Target::Client(id)) => Some(caller.client.as_ref() == Some(id)),
                Some(Target::User(id)) => Some(caller.subject == Some(*id)),
            };
            effects.push(match holds {
                Some(true) => Effect::Permit,
                Some(false) => Effect::Deny,
                None => Effect::Failed,
            });
        }
        Ok(combine(permission.strategy, effects.into_iter()))
    }

    /// The scopes granted; `None` when nothing is
    /// (`DecisionPermissionCollector.onComplete`). The first `directly` of the
    /// answers are of permissions that name the resource.
    fn collect(
        &self,
        resource: Option<&Resource>,
        asked: &BTreeSet<Uuid>,
        answers: &[(&Rule, PermissionAnswer)],
        directly: usize,
    ) -> Result<Option<BTreeSet<Uuid>>, TooMuch> {
        let own = resource.map_or(&[][..], |resource| &resource.scopes);
        let own: HashSet<&Uuid> = self.budget.each(own).collect::<Result<_, _>>()?;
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
                let permits = answer.effect == Effect::Permit;
                any_denied |= !permits;
                let mut shared = BTreeSet::new();
                for scope in permission.scopes.each(self.budget) {
                    let scope = scope?;
                    if !permits {
                        denied.insert(*scope);
                    } else if asked.contains(scope) {
                        shared.insert(*scope);
                    }
                }
                // Without scopes it is the whole of a resource that has none.
                let whole = permission.scopes.len() == 0 && asked.is_empty();
                let managed = resource.is_some_and(|resource| resource.owner_managed_access);
                if permits && managed && (whole || !shared.is_empty()) {
                    given.get_or_insert_default().extend(shared);
                }
                continue;
            }
            if answer.effect == Effect::Permit {
                if about_scopes {
                    for scope in permission.scopes.each(self.budget) {
                        let scope = scope?;
                        if asked.contains(scope) {
                            granted.insert(*scope);
                            // A scope the resource has through its type.
                            if resource.is_some() && !own.contains(scope) {
                                denied.remove(scope);
                            }
                        }
                    }
                } else {
                    for scope in self.budget.each(asked) {
                        granted.insert(*scope?);
                    }
                }
                let of_a_user = resource.is_some_and(|r| r.owner != Owner::Server);
                resource_granted |= about_it && (!about_scopes || of_a_user);
            } else {
                any_denied = true;
                if about_scopes {
                    if about_it || permission.anywhere {
                        for scope in permission.scopes.each(self.budget) {
                            denied.insert(*scope?);
                        }
                    }
                } else if about_it || !resource_granted {
                    for scope in self.budget.each(asked) {
                        denied.insert(*scope?);
                    }
                }
            }
        }
        if self.settings.server.strategy == Strategy::Affirmative {
            denied.retain(|scope| !granted.contains(scope));
        }
        granted.retain(|scope| !denied.contains(scope));
        if let Some(given) = given {
            granted.extend(given);
            return Ok(Some(granted));
        }
        let nothing =
            granted.is_empty() && (any_denied || (!resource_granted && !asked.is_empty()));
        Ok((!nothing).then_some(granted))
    }

    /// The answer of a policy that is not a permission.
    fn policy(&self, id: Uuid) -> Result<Effect, TooMuch> {
        if let Some(known) = self.answers.borrow().get(&id) {
            return Ok(*known);
        }
        let place = self.places.get(&id).filter(|_| self.sound.contains(&id));
        let Some(place) = place else {
            return Ok(Effect::Failed);
        };
        let policy = &self.rules[*place];
        let effect = match (self.condition(policy)?, policy.logic) {
            (Effect::Permit, Logic::Negative) => Effect::Deny,
            (Effect::Deny, Logic::Negative) => Effect::Permit,
            (effect, _) => effect,
        };
        self.answers.borrow_mut().insert(id, effect);
        Ok(effect)
    }

    fn condition(&self, policy: &Rule) -> Result<Effect, TooMuch> {
        let caller = self.caller;
        let holds = match policy.kind {
            PolicyKind::Role => {
                let fetch = policy.settings.get("fetchRoles").map(String::as_str) == Some("true");
                let roles = if fetch {
                    &caller.stored_roles
                } else {
                    &caller.roles
                };
                return self.named(policy, true, |target, _| roles.contains(target));
            }
            PolicyKind::ClientScope => {
                return self.named(policy, true, |target, _| match target {
                    Target::ClientScope(id) => caller.client_scopes.contains(id),
                    _ => false,
                });
            }
            // Who asks is not known: not one of them, and not another.
            PolicyKind::Client if caller.client.is_none() => None,
            PolicyKind::User if caller.subject.is_none() => None,
            PolicyKind::Client => {
                return self.named(policy, false, |target, _| match target {
                    Target::Client(id) => caller.client.as_ref() == Some(id),
                    _ => false,
                });
            }
            PolicyKind::User => {
                return self.named(policy, false, |target, _| match target {
                    Target::User(id) => caller.subject == Some(*id),
                    _ => false,
                });
            }
            PolicyKind::Group => return self.group(policy),
            PolicyKind::Time => within(policy, caller),
            PolicyKind::Regex => matches_pattern(policy, caller, self.budget)?,
            PolicyKind::Aggregate => {
                let mut effects = Vec::with_capacity(policy.policies.len());
                for id in policy.policies.each(self.budget) {
                    effects.push(self.policy(*id?)?);
                }
                return Ok(combine(policy.strategy, effects.iter().copied()));
            }
            PolicyKind::Resource | PolicyKind::Scope | PolicyKind::Uma => None,
        };
        Ok(match holds {
            Some(true) => Effect::Permit,
            Some(false) => Effect::Deny,
            None => Effect::Failed,
        })
    }

    /// Whether the caller has one of the things a policy names, and all of
    /// those it requires when a flag means that.
    fn named(
        &self,
        policy: &Rule,
        requires: bool,
        has: impl Fn(&Target, bool) -> bool,
    ) -> Result<Effect, TooMuch> {
        let (mut any, mut gone, mut lacks, mut required_gone) = (false, false, false, false);
        for reference in policy.references.each(self.budget) {
            let reference = reference?;
            let required = requires && reference.flag;
            match &reference.target {
                None => {
                    gone = true;
                    required_gone |= required;
                }
                Some(target) if has(target, reference.flag) => any = true,
                Some(_) => lacks |= required,
            }
        }
        Ok(match (required_gone, lacks) {
            (true, _) => Effect::Failed,
            (_, true) => Effect::Deny,
            _ => found(any, gone, policy.references.len() == 0),
        })
    }

    /// The groups held now, and those above them.
    fn held(&self) -> Result<&Held, TooMuch> {
        if let Some(held) = self.held.get() {
            return Ok(held);
        }
        let mut above = HashSet::new();
        for group in self.budget.each(&self.caller.groups) {
            let mut at = self.above(*group?);
            while let Some(id) = at.filter(|id| above.insert(*id)) {
                self.budget.spend(1)?;
                at = self.above(id);
            }
        }
        let any = !self.caller.groups.is_empty();
        Ok(self.held.get_or_init(|| Held { any, above }))
    }

    fn above(&self, group: Uuid) -> Option<Uuid> {
        self.groups.get(&group).and_then(|node| node.parent)
    }

    /// The groups in `groupsClaim`, when the token has any, or the groups
    /// held now (`GroupPolicyProvider`).
    fn group(&self, policy: &Rule) -> Result<Effect, TooMuch> {
        let claim = (policy.settings.get("groupsClaim"))
            .and_then(|claim| self.caller.claims.get(claim))
            .filter(|value| !value.is_null());
        let claimed: &[Value] = match claim {
            None => &[],
            Some(Value::Array(values)) => values,
            Some(value) => std::slice::from_ref(value),
        };
        if claimed.is_empty() {
            let held = self.held()?;
            return self.named(policy, false, |target, children| match target {
                Target::Group(id) if held.any => {
                    self.caller.groups.contains(id) || (children && held.above.contains(id))
                }
                _ => false,
            });
        }
        let mut named: HashMap<Uuid, bool> = HashMap::new();
        let mut gone = false;
        for reference in policy.references.each(self.budget) {
            let reference = reference?;
            match &reference.target {
                Some(Target::Group(group)) => {
                    named.insert(*group, reference.flag);
                }
                _ => gone = true,
            }
        }
        let mut unknown = false;
        for value in self.budget.each(claimed) {
            let text = value?.as_str().filter(|text| text.len() <= MAX_VALUE);
            match text.map(|text| self.claims_one(text, &named)).transpose()? {
                Some(Some(true)) => return Ok(Effect::Permit),
                Some(Some(false)) => {}
                _ => unknown = true,
            }
        }
        // A policy for everyone else does not open to a group nobody knows.
        Ok(found(false, unknown || gone, named.is_empty()))
    }

    /// Whether the group a claim says is one of `named`: the one at the top
    /// with this name, or the one with this path. `None`: no group is known
    /// to be it, or several are and they differ.
    fn claims_one(&self, text: &str, named: &HashMap<Uuid, bool>) -> Result<Option<bool>, TooMuch> {
        let known = [self.top.get(text), self.paths.get(text)];
        let (mut all, mut some) = (true, false);
        let mut any_known = false;
        for id in self.budget.each(known.into_iter().flatten().flatten()) {
            let is_one = self.is_in(*id?, named, false)?;
            any_known = true;
            all &= is_one;
            some |= is_one;
        }
        if any_known {
            return Ok((all || !some).then_some(all));
        }
        // A group that is not known, under one that is.
        let mut path = text;
        while let Some(end) = path.rfind('/') {
            self.budget.spend(1)?;
            path = &path[..end];
            if let Some(known) = self.paths.get(path) {
                for id in self.budget.each(known) {
                    if !self.is_in(*id?, named, true)? {
                        return Ok(None);
                    }
                }
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    /// Whether `group`, or something `below` it, is one of `named` or under
    /// one that extends to its children.
    fn is_in(
        &self,
        group: Uuid,
        named: &HashMap<Uuid, bool>,
        below: bool,
    ) -> Result<bool, TooMuch> {
        let mut at = Some(group);
        for up in 0..=self.groups.len() {
            let Some(id) = at else {
                return Ok(false);
            };
            self.budget.spend(1)?;
            let direct = up == 0 && !below;
            if (named.get(&id)).is_some_and(|children| direct || *children) {
                return Ok(true);
            }
            at = self.above(id);
        }
        Ok(false)
    }
}

/// How many scopes a question names, `None` when it is for all there are.
fn named_scopes(questions: &Questions, question: &Question) -> Option<usize> {
    let sets = question.scopes.iter().map(|at| questions.scopes[*at].len());
    let mut total = 0_usize;
    for size in sets {
        if size == 0 && question.resource.is_some() {
            return None;
        }
        total = total.saturating_add(size);
    }
    Some(total)
}

/// Several answers as one. `Failed` when none was given, or when the ones
/// that failed could have changed the outcome.
fn combine(strategy: Strategy, effects: impl Iterator<Item = Effect>) -> Effect {
    let (mut permits, mut denials, mut failures) = (0, 0, 0);
    for effect in effects {
        *match effect {
            Effect::Permit => &mut permits,
            Effect::Deny => &mut denials,
            Effect::Failed => &mut failures,
        } += 1;
    }
    let (permit, deny) = match strategy {
        _ if permits + denials + failures == 0 => (false, false),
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
fn found(has: bool, some_gone: bool, nothing_named: bool) -> Effect {
    if has {
        Effect::Permit
    } else if some_gone || nothing_named {
        Effect::Failed
    } else {
        Effect::Deny
    }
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
fn within(policy: &Rule, caller: &Caller) -> Option<bool> {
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
fn text_of(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::String(text) => Some(Cow::Borrowed(text)),
        Value::Object(_) | Value::Array(_) => None,
        value => Some(Cow::Owned(value.to_string())),
    }
}

/// What a policy matches.
enum Read<'v> {
    /// Not there: it does not match.
    Nothing,
    Text(Cow<'v, str>),
    /// Neither a match nor the lack of one.
    Unreadable,
}

/// A list as Java writes one.
fn joined<'v>(values: &[Value], budget: &Budget) -> Result<Read<'v>, TooMuch> {
    if values.is_empty() {
        return Ok(Read::Nothing);
    }
    let mut text = String::from("[");
    for (at, value) in budget.each(values).enumerate() {
        let Some(value) = text_of(value?).filter(|_| text.len() <= MAX_VALUE) else {
            return Ok(Read::Unreadable);
        };
        text.push_str(if at > 0 { ", " } else { "" });
        text.push_str(&value);
    }
    text.push(']');
    Ok(Read::Text(Cow::Owned(text)))
}

/// What is at `names` in `value` (`JsonUtils.getJsonValue`): the first list
/// or plain value met. An object has no text of its own.
fn value_at<'v>(value: &'v Value, names: &[String], budget: &Budget) -> Result<Read<'v>, TooMuch> {
    let mut at = value;
    for name in names {
        let Some((name, index)) = index_of(name) else {
            return Ok(Read::Unreadable);
        };
        let next = at.get(name).map(|next| match (index, next) {
            (Some(index), Value::Array(values)) => values.get(index),
            _ => Some(next),
        });
        let Some(next) = next.flatten() else {
            return Ok(Read::Nothing);
        };
        at = next;
        match at {
            Value::Object(_) => {}
            Value::Null => return Ok(Read::Nothing),
            Value::Array(values) => return joined(values, budget),
            value => {
                let text = text_of(value).unwrap_or_default();
                return Ok(match text.trim() {
                    "" => Read::Nothing,
                    text => Read::Text(Cow::Owned(text.to_string())),
                });
            }
        }
    }
    Ok(Read::Unreadable)
}

/// `None`: the settings or the claim cannot be read. A caller without the
/// claim does not match.
fn matches_pattern(
    policy: &Rule,
    caller: &Caller,
    budget: &Budget,
) -> Result<Option<bool>, TooMuch> {
    let setting = |name: &str| policy.settings.get(name).map(String::as_str);
    let Some(names) = setting("targetClaim").and_then(claim_path) else {
        return Ok(None);
    };
    let Some(pattern) = setting("pattern").and_then(|pattern| compiled(pattern).ok()) else {
        return Ok(None);
    };
    // Whether it was kept or not, so that an answer does not depend on it.
    budget.spend(1 + pattern.size() / BYTES_A_STEP)?;
    let Some((first, rest)) = names.split_first() else {
        return Ok(None);
    };
    let value = if setting("targetContextAttributes") == Some("true") {
        let values = caller.attributes.get(first);
        match values.and_then(|values| values.first()) {
            None => Read::Nothing,
            Some(text) => inside(text, rest, budget)?,
        }
    } else {
        // The first of several, as Keycloak reads one.
        let given = match caller.claims.get(first) {
            Some(Value::Array(values)) => values.first(),
            // An empty one is none, only here (`KeycloakIdentity`).
            value => value.filter(|value| **value != ""),
        };
        match given {
            None | Some(Value::Null) => Read::Nothing,
            Some(value @ Value::Object(_)) if !rest.is_empty() => value_at(value, rest, budget)?,
            Some(value) => match text_of(value) {
                None => Read::Unreadable,
                Some(text) => inside(&text, rest, budget)?,
            },
        }
    };
    Ok(match value {
        Read::Nothing => Some(false),
        Read::Unreadable => None,
        Read::Text(text) if text.len() > MAX_VALUE => None,
        Read::Text(text) => Some(pattern.is_match(&text)),
    })
}

/// `text`, or what is at `names` in it when it is JSON.
fn inside(text: &str, names: &[String], budget: &Budget) -> Result<Read<'static>, TooMuch> {
    let most = if names.is_empty() {
        MAX_VALUE
    } else {
        MAX_JSON
    };
    if text.len() > most {
        return Ok(Read::Unreadable);
    }
    budget.spend(text.len() / BYTES_A_STEP)?;
    if names.is_empty() {
        return Ok(Read::Text(Cow::Owned(text.to_string())));
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Ok(Read::Unreadable);
    };
    Ok(match value_at(&value, names, budget)? {
        Read::Nothing => Read::Nothing,
        Read::Unreadable => Read::Unreadable,
        Read::Text(text) => Read::Text(Cow::Owned(text.into_owned())),
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Reference, ResourceServer, Scope, MAX_POLICIES, MAX_RESOURCES};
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
        let (settings, budget) = (settings(vec![policy]), Budget::default());
        (Evaluator::new(&settings, &[], caller, &budget).policy(id)).unwrap()
    }

    fn try_all(
        settings: &Settings,
        questions: &Questions,
        steps: usize,
    ) -> Result<Vec<Decision>, TooMuch> {
        let (caller, budget) = (alice(), Budget::new(steps));
        Evaluator::new(settings, &[], &caller, &budget).decide(questions)
    }

    /// `wanted` of every one of `resources`.
    fn about(resources: Vec<Resource>, wanted: &[u128]) -> Questions {
        let mut questions = Questions {
            scopes: vec![scopes(wanted)],
            ..Questions::default()
        };
        for place in 0..resources.len() {
            questions.ask(Some(place), 0).unwrap();
        }
        questions.resources = resources;
        questions
    }

    fn decide(settings: &Settings, questions: &Questions) -> Decision {
        try_all(settings, questions, MAX_WORK).unwrap().remove(0)
    }

    fn ask(settings: &Settings, resource: Resource, wanted: &[u128]) -> Decision {
        decide(settings, &about(vec![resource], wanted))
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
        let mut nothing = about(Vec::new(), &[]);
        nothing.ask(None, 0).unwrap();
        let nothing = decide(&settings, &nothing);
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
                combine(strategy, effects.iter().copied()),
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
        let mut settings = settings;
        for enforcement in [
            Enforcement::Enforcing,
            Enforcement::Permissive,
            Enforcement::Disabled,
        ] {
            settings.server.enforcement = enforcement;
            for has in [&[21][..], &[]] {
                assert!(!ask(&settings, resource(10, has), &[22]).permitted);
                assert!(ask(&settings, resource(10, has), &[]).permitted);
            }
        }
    }

    /// What a permission is about, in the order they are found.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum About {
        Resource,
        Type,
        /// The resource server's own resource of the same type.
        Typed,
        /// Its scopes, of any resource.
        Scopes,
    }

    /// One permission as Keycloak's collector sees it.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        scope_based: bool,
        about: About,
        scopes: &'static [u128],
        permits: bool,
    }

    /// `DecisionPermissionCollector.onComplete`, branch by branch, with
    /// `Result.getEffect` as `DefaultPolicyEvaluator` and
    /// `AbstractDecisionCollector.onDecision` leave it: `PERMIT` only after
    /// `grantAndComplete`, which is never the case once a policy was found.
    /// The strategy of the server is read in the other branch only.
    fn keycloak(
        server: &ResourceServer,
        of_a_user: bool,
        resource_scopes: &BTreeSet<Uuid>,
        requested: &BTreeSet<Uuid>,
        policies: &[Case],
    ) -> Option<BTreeSet<Uuid>> {
        let granted_at_once = server.enforcement == Enforcement::Disabled
            || (policies.is_empty() && server.enforcement == Enforcement::Permissive);
        if granted_at_once {
            if requested.is_empty() && !resource_scopes.is_empty() {
                return None;
            }
            return Some(requested.clone());
        }
        if policies.is_empty() {
            // Not `verified`: `onComplete` is not called.
            return None;
        }
        let mut granted_scopes = BTreeSet::new();
        let mut denied_scopes = BTreeSet::new();
        let mut resource_granted = false;
        let mut any_deny = false;
        for policy in policies {
            let policy_scopes = scopes(policy.scopes);
            let contains_resource = policy.about == About::Resource;
            let no_policy_resources = matches!(policy.about, About::Type | About::Scopes);
            if policy.permits {
                if policy.scope_based {
                    for scope in requested {
                        if policy_scopes.contains(scope) {
                            granted_scopes.insert(*scope);
                            if !resource_scopes.contains(scope) {
                                denied_scopes.remove(scope);
                            }
                        }
                    }
                } else {
                    granted_scopes.extend(requested);
                }
                if !resource_granted {
                    let granting_access_to_resource = !policy.scope_based || of_a_user;
                    resource_granted = granting_access_to_resource && contains_resource;
                }
            } else {
                if !policy.scope_based {
                    if contains_resource || !resource_granted {
                        denied_scopes.extend(requested);
                    }
                } else if contains_resource || no_policy_resources {
                    denied_scopes.extend(policy_scopes);
                }
                any_deny = true;
            }
        }
        if server.strategy == Strategy::Affirmative {
            denied_scopes.retain(|scope| !granted_scopes.contains(scope));
        }
        granted_scopes.retain(|scope| !denied_scopes.contains(scope));
        if !resource_granted && (granted_scopes.is_empty() && !requested.is_empty()) {
            return None;
        }
        if any_deny && granted_scopes.is_empty() {
            return None;
        }
        Some(granted_scopes)
    }

    #[test]
    fn every_small_case_is_decided_as_in_keycloak() {
        let mut cases = Vec::new();
        for permits in [true, false] {
            for about in [About::Resource, About::Type, About::Typed] {
                cases.push(Case {
                    scope_based: false,
                    about,
                    scopes: &[],
                    permits,
                });
            }
            for about in [About::Resource, About::Type, About::Typed, About::Scopes] {
                for scopes in [&[21][..], &[22], &[21, 22]] {
                    cases.push(Case {
                        scope_based: true,
                        about,
                        scopes,
                        permits,
                    });
                }
            }
        }
        // None, one, or two of them.
        let mut sets: Vec<Vec<Case>> = vec![Vec::new()];
        sets.extend(cases.iter().map(|case| vec![*case]));
        for one in &cases {
            sets.extend(cases.iter().map(|other| vec![*one, *other]));
        }
        let mut compared = 0;
        for policies in &sets {
            let mut all = vec![user(100, ALICE), user(101, BOB)];
            for (at, case) in policies.iter().enumerate() {
                let kind = match case.scope_based {
                    true => PolicyKind::Scope,
                    false => PolicyKind::Resource,
                };
                let resources: &[u128] = match case.about {
                    About::Resource => &[10],
                    About::Typed => &[11],
                    _ => &[],
                };
                let who = if case.permits { 100 } else { 101 };
                let mut policy = permission(200 + at as u128, kind, resources, case.scopes, &[who]);
                policy.resource_type = (case.about == About::Type).then(|| "album".into());
                all.push(policy);
            }
            let mut settings = settings(all);
            for of_a_user in [false, true] {
                for has in [&[][..], &[21], &[21, 22]] {
                    let resource = Resource {
                        kind: Some("album".into()),
                        owner: if of_a_user {
                            Owner::User(BOB)
                        } else {
                            Owner::Server
                        },
                        ..resource(10, has)
                    };
                    for wanted in [&[][..], &[21], &[22], &[21, 22]] {
                        let requested: BTreeSet<Uuid> = (scopes(has).into_iter())
                            .filter(|id| wanted.is_empty() || scopes(wanted).contains(id))
                            .collect();
                        let mut found: Vec<Case> = (policies.iter())
                            .filter(|case| match case.about {
                                About::Resource | About::Type => true,
                                About::Typed => of_a_user,
                                About::Scopes => !scopes(case.scopes).is_disjoint(&requested),
                            })
                            .copied()
                            .collect();
                        found.sort_by_key(|case| case.about);
                        let mut questions = about(vec![resource.clone()], wanted);
                        questions.resources.push(Resource {
                            id: Uuid::from_u128(11),
                            kind: Some("album".into()),
                            ..self::resource(11, &[])
                        });
                        for strategy in [
                            Strategy::Unanimous,
                            Strategy::Affirmative,
                            Strategy::Consensus,
                        ] {
                            for enforcement in [
                                Enforcement::Enforcing,
                                Enforcement::Permissive,
                                Enforcement::Disabled,
                            ] {
                                settings.server.strategy = strategy;
                                settings.server.enforcement = enforcement;
                                let mut expected = keycloak(
                                    &settings.server,
                                    of_a_user,
                                    &scopes(has),
                                    &requested,
                                    &found,
                                );
                                // Never asked in a token request.
                                if !wanted.is_empty() && requested.is_empty() {
                                    expected = None;
                                }
                                let got = decide(&settings, &questions);
                                assert_eq!(
                                    got.permitted.then_some(got.scopes),
                                    expected,
                                    "{strategy:?} {enforcement:?} {found:?}, of a user: \
                                     {of_a_user}, has {has:?}, wanted {wanted:?}"
                                );
                                compared += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(compared, sets.len() * 2 * 3 * 4 * 3 * 3);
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
            let mut questions = about(vec![resource], &[]);
            questions.resources.push(typed.clone());
            questions
        };
        let request = all_of(of_bob.clone());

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
        let by_resource = permission(200, PolicyKind::Resource, &[10], &[], &[100]);
        let settings = settings(vec![user(100, ALICE), by_resource]);
        let decision = decide(&settings, &all_of(other));
        assert!(!decision.permitted && decision.asked.is_empty());
        assert!(decision.permissions.is_empty());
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
            let budget = Budget::default();
            let evaluator = Evaluator::new(&settings, &groups, caller, &budget);
            evaluator.policy(Uuid::from_u128(100)).unwrap()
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
            let (caller, budget) = (alice(), Budget::default());
            let evaluator = Evaluator::new(&settings, &[], &caller, &budget);
            evaluator.policy(Uuid::from_u128(id)).unwrap()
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

    /// Steps taken by `questions`, found by trying.
    fn steps(settings: &Settings, questions: &Questions) -> usize {
        let (mut few, mut enough) = (0, 1 << 40);
        while enough - few > 1 {
            let steps = (few + enough) / 2;
            match try_all(settings, questions, steps) {
                Ok(_) => enough = steps,
                Err(TooMuch) => few = steps,
            }
        }
        enough
    }

    fn albums(count: u128, scopes: &[u128]) -> Vec<Resource> {
        let album = |id| Resource {
            kind: Some("album".into()),
            ..resource(1_000_000 + id, scopes)
        };
        (0..count).map(album).collect()
    }

    #[test]
    fn resources_and_scopes_multiply() {
        let named: Vec<u128> = (1..=100).collect();
        let settings = settings(Vec::new());
        // Scopes that no resource has cost nothing for each.
        let lacking = about(albums(100, &[]), &named);
        assert!(steps(&settings, &lacking) < 1_000);
        let having = about(albums(100, &named), &named);
        assert!(steps(&settings, &having) > 100 * 100);
        assert_eq!(try_all(&settings, &having, 9_999), Err(TooMuch));
        // Through its type, one of a user has them too.
        let mut of_bob = albums(100, &[]);
        for album in &mut of_bob {
            album.owner = Owner::User(BOB);
        }
        let mut typed = about(of_bob, &named);
        typed.resources.push(resource(1, &named));
        typed.resources[100].kind = Some("album".into());
        assert_eq!(try_all(&settings, &typed, 9_999), Err(TooMuch));
        assert!(steps(&settings, &typed) > 100 * 100);
        // So do sets of scopes about one resource.
        let mut often = about(albums(1, &named), &named);
        for _ in 0..100 {
            often.ask_too(0, 0).unwrap();
        }
        assert_eq!(try_all(&settings, &often, 9_999), Err(TooMuch));
    }

    #[test]
    fn permissions_and_scopes_multiply() {
        let named: Vec<u128> = (1..=100).collect();
        let mut policies = vec![user(1, ALICE)];
        policies.extend((2..=101).map(|id| permission(id, PolicyKind::Resource, &[7], &[], &[1])));
        let of_one = settings(policies);
        let one = about(vec![resource(7, &named)], &[]);
        assert!(steps(&of_one, &one) > 100 * 100);
        assert_eq!(try_all(&of_one, &one, 9_999), Err(TooMuch));
        assert!(try_all(&of_one, &one, 11_000).unwrap()[0].permitted);
        // Permissions of a type, about each resource of a user.
        let mut own = albums(100, &[]);
        let mut policies = vec![user(1, ALICE)];
        for (place, album) in own.iter().enumerate() {
            let about_it = permission(2, PolicyKind::Resource, &[], &[], &[1]);
            policies.push(Policy {
                id: Uuid::from_u128(1_000 + place as u128),
                resources: vec![album.id],
                ..about_it
            });
        }
        own.extend((0..100).map(|id| Resource {
            owner: Owner::User(BOB),
            kind: Some("album".into()),
            ..resource(id, &[])
        }));
        let of_type = settings(policies);
        assert_eq!(try_all(&of_type, &about(own, &[]), 9_999), Err(TooMuch));
    }

    #[test]
    fn groups_multiply_with_the_policies_about_them() {
        let depth = 50_u128;
        let groups: Vec<GroupNode> = (0..depth)
            .map(|id| GroupNode {
                id: Uuid::from_u128(id + 1),
                parent: id.checked_sub(1).map(|id| Uuid::from_u128(id + 1)),
                name: format!("g{id}"),
                path: format!("/g{id}"),
            })
            .collect();
        let mut policies = Vec::new();
        for id in 100..200 {
            let other = Target::Group(Uuid::from_u128(9_999));
            let mut policy = naming(id, PolicyKind::Group, &[(Some(other), true)]);
            policy
                .settings
                .insert("groupsClaim".into(), "groups".into());
            policies.push(policy);
        }
        let ids: Vec<u128> = (100..200).collect();
        policies.push(permission(1, PolicyKind::Resource, &[7], &[], &ids));
        let settings = settings(policies);
        let question = about(vec![resource(7, &[])], &[]);
        let ask = |caller: &Caller, steps| {
            let budget = Budget::new(steps);
            let decided = Evaluator::new(&settings, &groups, caller, &budget).decide(&question);
            decided.map(|decided| decided[0].permitted)
        };
        // The groups held are climbed once for all policies.
        let mut caller = alice();
        caller.groups = HashSet::from([Uuid::from_u128(depth)]);
        assert_eq!(ask(&caller, 1_000), Ok(false));
        // Those of a claim are for each.
        caller
            .claims
            .insert("groups".into(), json!([format!("/g{}", depth - 1)]));
        assert_eq!(ask(&caller, 4_999), Err(TooMuch));
        assert_eq!(ask(&caller, 6_000), Ok(false));
        caller
            .claims
            .insert("groups".into(), json!(["/".repeat(1_000)]));
        assert_eq!(ask(&caller, 50_000), Err(TooMuch));
    }

    /// Album 7 of Bob, managed by him, with an `uma` permission for Alice.
    fn album_of_bob(shared: &[u128]) -> (Resource, Policy) {
        let album = Resource {
            owner: Owner::User(BOB),
            owner_managed_access: true,
            kind: Some("album".into()),
            ..resource(7, &[1, 2])
        };
        let share = Policy {
            references: vec![Reference {
                target: Some(Target::User(ALICE)),
                id: ALICE.to_string(),
                flag: false,
            }],
            ..permission(500, PolicyKind::Uma, &[7], shared, &[])
        };
        (album, share)
    }

    #[test]
    fn an_owner_shares_one_resource_and_only_what_is_said() {
        let (album, share) = album_of_bob(&[1]);
        let of_bob = settings(vec![share.clone()]);
        let decision = ask(&of_bob, album.clone(), &[]);
        assert!(decision.permitted);
        assert_eq!(decision.scopes, scopes(&[1]));
        assert!(!ask(&of_bob, album.clone(), &[2]).permitted);
        // Whatever the resource server denies about all of its type.
        let deny = with(100, PolicyKind::User, &[]);
        let mut typed = permission(200, PolicyKind::Resource, &[], &[], &[100]);
        typed.resource_type = Some("album".into());
        let denied = settings(vec![deny, typed, share.clone()]);
        assert_eq!(ask(&denied, album.clone(), &[]).scopes, scopes(&[1]));

        // Not once its owner does not manage it, nor any other album.
        let unmanaged = Resource {
            owner_managed_access: false,
            ..album.clone()
        };
        assert!(!ask(&of_bob, unmanaged, &[]).permitted);
        let mut others = about(vec![resource(8, &[1])], &[]);
        others.resources[0].kind = Some("album".into());
        others.resources[0].owner = Owner::User(BOB);
        others.resources.push(album.clone());
        assert!(!decide(&of_bob, &others).permitted);
        // Nor to somebody else, or to who is gone.
        for target in [Some(Target::User(BOB)), None] {
            let mut share = share.clone();
            share.references[0].target = target;
            assert!(!ask(&settings(vec![share]), album.clone(), &[]).permitted);
        }
        // The owner needs not be named.
        let (caller, budget) = (
            Caller {
                subject: Some(BOB),
                owns: Some(Owner::User(BOB)),
                ..Caller::default()
            },
            Budget::default(),
        );
        let own = Evaluator::new(&of_bob, &[], &caller, &budget).decide(&about(vec![album], &[]));
        assert!(own.unwrap()[0].permitted);
    }

    #[test]
    fn whom_an_owner_names_counts() {
        let (album, mut share) = album_of_bob(&[1]);
        share.references = vec![share.references[0].clone(); 1_000];
        let question = about(vec![album], &[]);
        let of_bob = settings(vec![share]);
        assert_eq!(try_all(&of_bob, &question, 1_000), Err(TooMuch));
        assert!(try_all(&of_bob, &question, 1_100).unwrap()[0].permitted);
    }

    #[test]
    fn a_large_pattern_counts_for_its_size() {
        let mut policies: Vec<Policy> = (100..150)
            .map(|id| {
                let pattern = format!(".{{1,400}}{id}");
                with(
                    id,
                    PolicyKind::Regex,
                    &[("targetClaim", "x"), ("pattern", &pattern)],
                )
            })
            .collect();
        let ids: Vec<u128> = (100..150).collect();
        policies.push(permission(1, PolicyKind::Resource, &[7], &[], &ids));
        let settings = settings(policies);
        let started = std::time::Instant::now();
        let question = about(vec![resource(7, &[])], &[]);
        assert_eq!(try_all(&settings, &question, MAX_WORK), Err(TooMuch));
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn an_evaluation_at_the_limit_ends_soon() {
        let policies = MAX_POLICIES - 1;
        let mut by_type = permission(1, PolicyKind::Resource, &[], &[], &[]);
        by_type.resource_type = Some("album".into());
        by_type.policies = (2..=policies as u128 + 1).map(Uuid::from_u128).collect();
        let users = (2..=policies as u128 + 1).map(|id| user(id, ALICE));
        let full = settings(users.chain([by_type]).collect());
        assert_eq!(full.policies.len(), MAX_POLICIES);
        let timed = |settings: &Settings, questions: &Questions| {
            let started = std::time::Instant::now();
            let decided = try_all(settings, questions, MAX_WORK);
            assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
            decided
        };
        // Its policies once, and then its permission for each resource.
        let most = (MAX_WORK - policies) / (policies + 10);
        let decided = timed(&full, &about(albums(most as u128, &[]), &[])).unwrap();
        assert!(decided.len() == most && decided.iter().all(|one| one.permitted));
        let more = about(albums(most as u128 + 1, &[]), &[]);
        assert_eq!(timed(&full, &more), Err(TooMuch));

        // Every scope of many, of many resources, that they have or not.
        let scopes: Vec<u128> = (1..=10_000).collect();
        let none = settings(Vec::new());
        let lacking = about(albums(MAX_RESOURCES as u128, &[]), &scopes);
        assert_eq!(timed(&none, &lacking).unwrap().len(), MAX_RESOURCES);
        let having = about(albums(1_000, &scopes[..500]), &scopes);
        assert_eq!(timed(&none, &having), Err(TooMuch));

        // Nor are there more questions than steps.
        let mut same = about(albums(1, &[]), &[]);
        assert!((1..MAX_WORK).all(|_| same.ask(Some(0), 0).is_ok()));
        assert_eq!(same.ask(Some(0), 0), Err(TooMuch));
        assert_eq!(timed(&none, &same), Err(TooMuch));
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
