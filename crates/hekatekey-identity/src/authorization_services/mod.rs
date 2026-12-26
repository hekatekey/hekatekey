//! Keycloak's Authorization Services: a confidential client that is a
//! *resource server* keeps resources, scopes, policies and permissions, and
//! asks for decisions about them.
//!
//! - this module: the model and the storage port;
//! - [`evaluate`]: decisions, a pure function of the model and the caller;
//! - [`representation`]: Keycloak's JSON, both ways, and what is refused;
//! - [`uma`]: what owners share, and what is asked of them;
//! - [`uri`]: which resource a request path belongs to.
//!
//! # What an unknown answer means
//!
//! Keycloak's evaluator knows two answers, and a policy that could not be
//! decided counts as a denial that a `NEGATIVE` logic then turns into a
//! grant. Here a policy that cannot be decided (a deleted role, a cycle, an
//! unreadable setting) has a third answer, `Failed`, that no logic inverts
//! and that never makes a grant. The same holds for what the caller brings:
//! a group nobody knows or a claim that cannot be read is not a "no".

mod budget;
pub mod evaluate;
mod pattern;
pub mod representation;
pub mod uma;
pub mod uri;

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use hekatekey_core::Error;
use uuid::Uuid;

use crate::oauth_client::ClientMetadata;
use crate::role::Role;

use uma::{NewTicket, ShareQuery, Ticket, TicketQuery};

/// How many policies and permissions a resource server has at most. Every
/// decision reads all of them. Keycloak has no limit.
pub const MAX_POLICIES: usize = 5_000;

/// How many things they name or link to at most, all together.
pub const MAX_LINKS: usize = 100_000;

/// How many scopes a resource server has at most. Keycloak has no limit.
pub const MAX_SCOPES: usize = 10_000;

/// How many levels of policies a permission applies at most, one applying
/// the next.
pub const MAX_DEPTH: usize = 32;

/// How many of its policies are regular expressions at most: each is
/// compiled before it is matched.
pub const MAX_PATTERNS: usize = 200;

/// How many steps one evaluation takes at most: see [`evaluate`].
pub const MAX_WORK: usize = 100_000;

/// How many resources one evaluation reads at most.
pub const MAX_RESOURCES: usize = 10_000;

/// The longest name, type, URI, description or attribute, in characters, as
/// the columns of Keycloak's database.
pub const MAX_TEXT: usize = 255;

/// The longest setting of a policy, in characters. In Keycloak it has none.
pub const MAX_SETTING: usize = 1_000;

/// How many URIs, scopes and values of attributes a resource has at most.
/// Keycloak has no limit.
pub const MAX_PER_RESOURCE: usize = 500;

/// How many permissions of owners, and how many tickets, one evaluation reads
/// at most.
pub const MAX_SHARES: usize = 2_000;

/// What a client without a decision gets (`PolicyEnforcementMode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Enforcement {
    /// A resource no permission speaks of is denied.
    #[default]
    Enforcing,
    /// A resource no permission speaks of is granted.
    Permissive,
    /// Everything is granted.
    Disabled,
}

/// How several answers become one (`DecisionStrategy`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    /// One grant is enough.
    Affirmative,
    /// Every answer must be a grant.
    #[default]
    Unanimous,
    /// More grants than denials.
    Consensus,
}

/// Whether a policy's answer is taken as it is or inverted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Logic {
    #[default]
    Positive,
    Negative,
}

/// A client's authorization settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceServer {
    /// The Hekatekey id of the client.
    pub client_id: String,
    pub allow_remote_resource_management: bool,
    pub enforcement: Enforcement,
    /// How permissions about the same resource are combined.
    pub strategy: Strategy,
}

impl ResourceServer {
    /// What Keycloak gives a client that turns authorization on.
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            allow_remote_resource_management: true,
            enforcement: Enforcement::default(),
            strategy: Strategy::default(),
        }
    }
}

/// Something that can be done to a resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub id: Uuid,
    pub name: String,
    pub display_name: Option<String>,
    pub icon_uri: Option<String>,
}

/// Whose a resource is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Owner {
    /// The resource server itself.
    Server,
    /// A member of the realm, or a client's service account.
    User(Uuid),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    pub id: Uuid,
    /// Unique among the owner's resources.
    pub name: String,
    pub display_name: Option<String>,
    /// Resources of a type share the permissions given to the type.
    pub kind: Option<String>,
    pub uris: Vec<String>,
    pub icon_uri: Option<String>,
    pub owner: Owner,
    pub owner_managed_access: bool,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub scopes: Vec<Uuid>,
}

/// The policy types that are evaluated. A type that is not here (`js`, a
/// custom provider) cannot be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKind {
    Role,
    Client,
    User,
    Group,
    ClientScope,
    Time,
    Regex,
    Aggregate,
    /// A permission about resources, or about every resource of a type.
    Resource,
    /// A permission about scopes, of given resources or of any.
    Scope,
    /// A permission the owner of a resource gives about it. Written through
    /// the Protection API only.
    Uma,
}

impl PolicyKind {
    pub const ALL: [PolicyKind; 11] = [
        PolicyKind::Role,
        PolicyKind::Client,
        PolicyKind::User,
        PolicyKind::Group,
        PolicyKind::ClientScope,
        PolicyKind::Time,
        PolicyKind::Regex,
        PolicyKind::Aggregate,
        PolicyKind::Resource,
        PolicyKind::Scope,
        PolicyKind::Uma,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PolicyKind::Role => "role",
            PolicyKind::Client => "client",
            PolicyKind::User => "user",
            PolicyKind::Group => "group",
            PolicyKind::ClientScope => "client-scope",
            PolicyKind::Time => "time",
            PolicyKind::Regex => "regex",
            PolicyKind::Aggregate => "aggregate",
            PolicyKind::Resource => "resource",
            PolicyKind::Scope => "scope",
            PolicyKind::Uma => "uma",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// Whether it grants something, rather than only being a condition.
    pub fn is_permission(self) -> bool {
        matches!(
            self,
            PolicyKind::Resource | PolicyKind::Scope | PolicyKind::Uma
        )
    }

    /// The provider's name and group in the admin console; `None` for what
    /// is not written there.
    pub fn provider(self) -> Option<(&'static str, &'static str)> {
        Some(match self {
            PolicyKind::Role => ("Role", "Identity Based"),
            PolicyKind::Client => ("Client", "Identity Based"),
            PolicyKind::User => ("User", "Identity Based"),
            PolicyKind::Group => ("Group", "Identity Based"),
            PolicyKind::ClientScope => ("Client Scope", "Identity Based"),
            PolicyKind::Regex => ("Regex", "Identity Based"),
            PolicyKind::Time => ("Time", "Time Based"),
            PolicyKind::Aggregate => ("Aggregated", "Others"),
            PolicyKind::Resource => ("Resource-Based", "Permission"),
            PolicyKind::Scope => ("Scope-Based", "Permission"),
            PolicyKind::Uma => return None,
        })
    }
}

/// What a role, client, user, group or client scope policy names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// A member's role in the organization, which is not a stored role.
    MembershipRole(Role),
    Role(Uuid),
    /// By Hekatekey client id.
    Client(String),
    User(Uuid),
    Group(Uuid),
    ClientScope(Uuid),
}

/// One of the things a policy names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// `None` once the thing was deleted. The place stays, so that a policy
    /// that required it does not get looser, and so that something created
    /// later under the same id is not what the policy meant.
    pub target: Option<Target>,
    /// Its id in representations. That of a deleted thing is still shown, so
    /// that a policy written back as it was read keeps denying.
    pub id: String,
    /// `required` of a role or client scope, `extendChildren` of a group.
    pub flag: bool,
}

/// A policy or a permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub id: Uuid,
    /// Unique in the resource server.
    pub name: String,
    pub description: Option<String>,
    pub kind: PolicyKind,
    pub logic: Logic,
    /// How the answers of `policies` are combined.
    pub strategy: Strategy,
    /// The resource type a permission is about.
    pub resource_type: Option<String>,
    pub references: Vec<Reference>,
    /// The settings of the kind, by Keycloak's name.
    pub settings: BTreeMap<String, String>,
    pub resources: Vec<Uuid>,
    pub scopes: Vec<Uuid>,
    pub policies: Vec<Uuid>,
}

/// Everything about a resource server but its resources, which can be many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Changes with every [`AuthorizationServicesStore::apply`].
    pub revision: i64,
    pub server: ResourceServer,
    /// By name.
    pub scopes: Vec<Scope>,
    /// By name.
    pub policies: Vec<Policy>,
}

impl Settings {
    pub fn scope(&self, id: Uuid) -> Option<&Scope> {
        self.scopes.iter().find(|scope| scope.id == id)
    }

    pub fn policy(&self, id: Uuid) -> Option<&Policy> {
        self.policies.iter().find(|policy| policy.id == id)
    }

    /// What there is too much of to be evaluated, if anything. What owners
    /// share does not count: it is not the resource server's to stop, and
    /// only what is about a resource asked for is read.
    pub fn excess(&self) -> Option<String> {
        let links = |policy: &Policy| {
            policy.references.len()
                + policy.resources.len()
                + policy.scopes.len()
                + policy.policies.len()
        };
        let policies = || (self.policies.iter()).filter(|policy| policy.kind != PolicyKind::Uma);
        let patterns = policies().filter(|policy| policy.kind == PolicyKind::Regex);
        for (count, most, what) in [
            (self.scopes.len(), MAX_SCOPES, "scopes"),
            (policies().count(), MAX_POLICIES, "policies and permissions"),
            (
                policies().map(links).sum(),
                MAX_LINKS,
                "links to what they are about or apply",
            ),
            (patterns.count(), MAX_PATTERNS, "regex policies"),
        ] {
            if count > most {
                return Some(format!("A resource server can have at most {most} {what}"));
            }
        }
        None
    }

    /// How many levels of policies each one is, itself included. One that is
    /// missing is in a circle, or applies one that is.
    pub fn depths(&self) -> HashMap<Uuid, usize> {
        let mut left: HashMap<Uuid, usize> = HashMap::new();
        let mut above: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for policy in &self.policies {
            left.insert(policy.id, 0);
        }
        for policy in &self.policies {
            for applied in &policy.policies {
                if left.contains_key(applied) {
                    above.entry(*applied).or_default().push(policy.id);
                    *left.entry(policy.id).or_default() += 1;
                }
            }
        }
        let mut ready: Vec<Uuid> = (left.iter())
            .filter(|(_, left)| **left == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut below: HashMap<Uuid, usize> = HashMap::new();
        let mut depths = HashMap::with_capacity(self.policies.len());
        while let Some(id) = ready.pop() {
            let depth = 1 + below.get(&id).copied().unwrap_or(0);
            depths.insert(id, depth);
            for other in above.remove(&id).unwrap_or_default() {
                let deepest = below.entry(other).or_default();
                *deepest = depth.max(*deepest);
                if let Some(left) = left.get_mut(&other) {
                    *left -= 1;
                    if *left == 0 {
                        ready.push(other);
                    }
                }
            }
        }
        depths
    }
}

/// Which resources to read. Every condition given must hold; the answer is
/// ordered by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceQuery {
    pub ids: Option<Vec<Uuid>>,
    /// The id, or the whole name: of one the resource server owns, or of
    /// whichever `owner` or `ids` say.
    pub mentioned: Option<Vec<String>>,
    /// Part of the name, without case; `*` stands for anything.
    pub name_like: Option<String>,
    /// The whole name, without case.
    pub name: Option<String>,
    /// Part of the type, without case; `*` stands for anything.
    pub kind_like: Option<String>,
    /// One of these types, as they are written.
    pub kinds: Option<Vec<String>>,
    /// One of the URIs, without case.
    pub uri: Option<String>,
    pub owner: Option<Owner>,
    /// Having at least one of these scopes.
    pub any_scope: Option<Vec<Uuid>>,
    /// Having at least one URI.
    pub with_uris: bool,
    /// Leave out the URIs, the attributes and what is only shown.
    pub brief: bool,
    pub first: i64,
    pub max: Option<i64>,
}

/// One change to a resource server. An `Add` is of something new, a `Set`
/// writes the whole of something that is there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Server(ResourceServer),
    AddScope(Scope),
    SetScope(Scope),
    DeleteScope(Uuid),
    AddResource(Resource),
    SetResource(Resource),
    /// A permission left without any resource, and without a type, goes
    /// too: it would speak of every resource instead of none.
    DeleteResource(Uuid),
    AddPolicy(Policy),
    SetPolicy(Policy),
    /// Not of one that another still applies ([`Applied::InUse`]).
    DeletePolicy(Uuid),
}

/// How [`AuthorizationServicesStore::apply`] ended. Anything but `Done`
/// changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Done,
    /// A name is taken, or an id belongs to another resource server.
    Conflict,
    /// The resource server, something to write over, or something a change
    /// refers to, does not exist.
    Missing,
    /// Somebody else changed the resource server since it was read.
    Stale,
    /// A policy to delete is applied by another one. Without it that one
    /// could grant what it does not now.
    InUse,
}

/// Why a client's metadata and its authorization services exclude each other.
pub const NEEDS_CONFIDENTIAL: &str =
    "a client with authorization services is confidential and has the client_credentials grant";

/// Storage of the resource servers. Everything is found through its client,
/// so one resource server never reads or changes another's.
#[async_trait]
pub trait AuthorizationServicesStore: Send + Sync {
    /// Make `client_id`, a client of `org_id`, a resource server. `false`:
    /// it already is one, or is no client of the organization. A validation
    /// error: its metadata does not allow it, also when that changes at the
    /// same time.
    async fn enable(&self, org_id: Uuid, server: &ResourceServer) -> Result<bool, Error>;

    /// Stop `client_id` being a resource server, with everything it kept,
    /// and give the client the metadata that this allows it, if any: both, or
    /// neither. `false`: it was none.
    async fn disable(
        &self,
        client_id: &str,
        metadata: Option<&ClientMetadata>,
    ) -> Result<bool, Error>;

    /// `None`: `client_id` is not a resource server.
    async fn settings(&self, client_id: &str) -> Result<Option<Settings>, Error>;

    /// The settings, and what matches each query, all of the same moment.
    async fn read(
        &self,
        client_id: &str,
        queries: &[ResourceQuery],
    ) -> Result<Option<(Settings, Vec<Vec<Resource>>)>, Error>;

    /// The resources, and the revision they are of. What `settings` says
    /// goes with them when it has the same revision.
    async fn resources(
        &self,
        client_id: &str,
        query: &ResourceQuery,
    ) -> Result<(i64, Vec<Resource>), Error>;

    /// Apply every change to the resource server as it was at `revision`, in
    /// order, or none. What changes was decided from what was read: written
    /// over something newer it could undo a deletion or close a circle.
    async fn apply(
        &self,
        client_id: &str,
        revision: i64,
        changes: &[Change],
    ) -> Result<Applied, Error>;

    /// What owners share. [`settings`](Self::settings) does not have it: it
    /// is only about the resources somebody asks for.
    async fn shares(&self, client_id: &str, query: &ShareQuery) -> Result<Vec<Policy>, Error>;

    /// In the order they were made.
    async fn tickets(&self, client_id: &str, query: &TicketQuery) -> Result<Vec<Ticket>, Error>;

    /// Make those there is none for yet, whether granted or not, and answer
    /// their ids. One about something that is not the resource server's, or
    /// for somebody who is not of its organization, is not made.
    async fn add_tickets(&self, client_id: &str, tickets: &[NewTicket])
        -> Result<Vec<Uuid>, Error>;

    /// `false`: there is no such ticket.
    async fn grant_ticket(&self, client_id: &str, id: Uuid, granted: bool) -> Result<bool, Error>;

    /// `false`: there is no such ticket.
    async fn delete_ticket(&self, client_id: &str, id: Uuid) -> Result<bool, Error>;
}
