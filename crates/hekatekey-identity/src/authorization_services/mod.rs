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
//! and that never makes a grant.

pub mod evaluate;
pub mod representation;
pub mod uma;
pub mod uri;

use std::collections::BTreeMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use uuid::Uuid;

use crate::role::Role;

use uma::{NewTicket, Ticket, TicketQuery};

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
}

/// Which resources to read. Every condition given must hold; the answer is
/// ordered by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceQuery {
    pub ids: Option<Vec<Uuid>>,
    /// The id, or the whole name of one the resource server owns.
    pub mentioned: Option<Vec<String>>,
    /// Part of the name, without case; `*` stands for anything.
    pub name_like: Option<String>,
    /// The whole name, without case.
    pub name: Option<String>,
    /// Part of the type, without case; `*` stands for anything.
    pub kind_like: Option<String>,
    /// The whole type, as it is written.
    pub kind: Option<String>,
    /// One of the URIs, without case.
    pub uri: Option<String>,
    pub owner: Option<Owner>,
    /// Having at least one of these scopes.
    pub any_scope: Option<Vec<Uuid>>,
    /// Having at least one URI.
    pub with_uris: bool,
    pub first: i64,
    pub max: Option<i64>,
}

/// One change to a resource server. A `Put` writes the whole thing, new or
/// not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Server(ResourceServer),
    PutScope(Scope),
    DeleteScope(Uuid),
    PutResource(Resource),
    DeleteResource(Uuid),
    PutPolicy(Policy),
    DeletePolicy(Uuid),
}

/// How [`AuthorizationServicesStore::apply`] ended. Anything but `Done`
/// changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Done,
    /// A name is taken, or an id belongs to another resource server.
    Conflict,
    /// The resource server, or something a change refers to, does not
    /// exist.
    Missing,
}

/// Storage of the resource servers. Everything is found through its client,
/// so one resource server never reads or changes another's.
#[async_trait]
pub trait AuthorizationServicesStore: Send + Sync {
    /// Make `client_id`, a client of `org_id`, a resource server. `false`:
    /// it already is one, or is no client of the organization.
    async fn enable(&self, org_id: Uuid, server: &ResourceServer) -> Result<bool, Error>;

    /// Stop `client_id` being a resource server, with everything it kept.
    async fn disable(&self, client_id: &str) -> Result<bool, Error>;

    /// `None`: `client_id` is not a resource server.
    async fn settings(&self, client_id: &str) -> Result<Option<Settings>, Error>;

    async fn resources(
        &self,
        client_id: &str,
        query: &ResourceQuery,
    ) -> Result<Vec<Resource>, Error>;

    /// Apply every change, in order, or none.
    async fn apply(&self, client_id: &str, changes: &[Change]) -> Result<Applied, Error>;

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
