//! Agents: automated principals — an AI agent, an MCP client running
//! unattended, a bot — that act in an organization on their own account or
//! on behalf of its members, as a principal kind of their own, distinct
//! from users and from API-key service accounts ([`crate::client`]).
//!
//! # What makes an agent different from an API key
//!
//! - **A human sponsor.** Every agent is owned by one active member of its
//!   organization, who answers for it. An agent whose sponsor is no longer
//!   an active member (removed, suspended, account disabled) stops working;
//!   it does not outlive the person accountable for it.
//! - **A declared purpose and ceiling.** A name and description, the scopes
//!   it may ever hold ([`Agent::allowed_scopes`]) and the resources it may
//!   ever get tokens for ([`Agent::allowed_resources`]). Its tokens never
//!   exceed them, whoever it acts for.
//! - **A lifetime and a kill switch.** An expiry, and
//!   [`AgentStore::disable_agent`], which is immediate and one-way: every
//!   token of the agent — its own and every token delegated through it —
//!   stops being honored by the issuer at once, and new ones are refused.
//! - **No shared secret.** An agent IS an OAuth client
//!   ([`crate::oauth_client`], [`Agent::client_id`]) registered for
//!   `private_key_jwt` (RFC 7523 §2.2) with its public keys, so it
//!   authenticates like any other client; by default that client also has
//!   `dpop_bound_access_tokens`, so a copied token is useless without the
//!   key. This record adds what makes it an agent: the sponsor, the purpose,
//!   the ceilings, the lifetime and the kill switch.
//! - **Delegation.** An agent may act for a member through token exchange
//!   (RFC 8693) when [`Agent::may_act_for`] allows it — the member's tokens
//!   then carry an `act` claim naming the agent.
//!
//! Zero I/O: the rules are pure functions over [`Agent`]; storage is
//! [`AgentStore`] (`hekatekey-postgres`'s `PgAgentStore`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::client::ScopeSet;

/// Longest agent name.
pub const MAX_AGENT_NAME: usize = 100;
/// Longest description.
pub const MAX_AGENT_DESCRIPTION: usize = 1000;

/// For whom an agent may act through token exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationScope {
    /// Nobody: the agent only ever acts on its own account.
    None,
    /// Its sponsor only (the default).
    Sponsor,
    /// Any active member of its organization.
    Members,
}

impl DelegationScope {
    pub fn as_str(self) -> &'static str {
        match self {
            DelegationScope::None => "none",
            DelegationScope::Sponsor => "sponsor",
            DelegationScope::Members => "members",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "none" => Some(DelegationScope::None),
            "sponsor" => Some(DelegationScope::Sponsor),
            "members" => Some(DelegationScope::Members),
            _ => None,
        }
    }
}

/// An agent as stored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: Uuid,
    /// The OAuth client the agent authenticates as (`wsc_...`), in the same
    /// organization. Deleting the client deletes the agent.
    pub client_id: String,
    pub org_id: Uuid,
    /// The member accountable for this agent.
    pub sponsor_user_id: Uuid,
    pub name: String,
    /// What the agent is for.
    pub description: String,
    /// The most any token of this agent may carry; less while its sponsor's
    /// role holds less (the server's `live_agent`).
    pub allowed_scopes: ScopeSet,
    /// Resource indicators it may get tokens for. Empty: only the
    /// deployment's default audience.
    pub allowed_resources: Vec<String>,
    pub may_act_for: DelegationScope,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    /// After this instant the agent is expired.
    pub expires_at: Option<DateTime<Utc>>,
    /// Set by the kill switch; never cleared.
    pub disabled_at: Option<DateTime<Utc>>,
    pub disabled_reason: Option<String>,
}

/// Where an agent is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Expired,
    Disabled,
}

impl AgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentStatus::Active => "active",
            AgentStatus::Expired => "expired",
            AgentStatus::Disabled => "disabled",
        }
    }
}

impl Agent {
    /// Disabled wins over expired: the kill switch is the stronger fact.
    pub fn status(&self, now: DateTime<Utc>) -> AgentStatus {
        if self.disabled_at.is_some() {
            AgentStatus::Disabled
        } else if self.expires_at.is_some_and(|at| at <= now) {
            AgentStatus::Expired
        } else {
            AgentStatus::Active
        }
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.status(now) == AgentStatus::Active
    }

    /// Whether this agent may act for user `subject` of its organization,
    /// who is (`subject_is_active_member`) an active member of it. The
    /// sponsor's own standing is checked separately, for every use of the
    /// agent (see the module doc comment).
    pub fn may_act_for_user(&self, subject: Uuid, subject_is_active_member: bool) -> bool {
        if !subject_is_active_member {
            return false;
        }
        match self.may_act_for {
            DelegationScope::None => false,
            DelegationScope::Sponsor => subject == self.sponsor_user_id,
            DelegationScope::Members => true,
        }
    }

    /// Whether `resource` is one this agent may get tokens for.
    pub fn allows_resource(&self, resource: &str) -> bool {
        self.allowed_resources
            .iter()
            .any(|allowed| allowed == resource)
    }
}

/// Whether `name` is an acceptable agent name: 1 to [`MAX_AGENT_NAME`]
/// characters, no control characters, not only whitespace.
pub fn is_valid_agent_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= MAX_AGENT_NAME
        && !trimmed.chars().any(char::is_control)
}

/// An agent to create. Validated by the caller (names, scopes against the
/// catalog, resources against the registry, keys as public JWKs).
#[derive(Clone, Debug)]
pub struct NewAgent {
    /// Its OAuth client, already created in `org_id`.
    pub client_id: String,
    pub org_id: Uuid,
    pub sponsor_user_id: Uuid,
    pub name: String,
    pub description: String,
    pub allowed_scopes: ScopeSet,
    pub allowed_resources: Vec<String>,
    pub may_act_for: DelegationScope,
    pub created_by: Uuid,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Agent storage. Every method but [`Self::find_agent`] is scoped to an
/// organization.
#[async_trait]
pub trait AgentStore: Send + Sync {
    async fn create_agent(&self, new: NewAgent) -> Result<Agent, Error>;

    /// The agent `agent_id` of `org_id`; 404 when there is none (or it
    /// belongs to another organization — indistinguishable on purpose).
    async fn get_agent(&self, org_id: Uuid, agent_id: Uuid) -> Result<Agent, Error>;

    /// The agent whose OAuth client is `client_id` — the one unscoped
    /// read, after that client authenticated at the token endpoint.
    /// `None` when the client is not an agent's.
    async fn find_by_client(&self, client_id: &str) -> Result<Option<Agent>, Error>;

    /// Every agent of `org_id`, newest first.
    async fn list_agents(&self, org_id: Uuid) -> Result<Vec<Agent>, Error>;

    /// The kill switch. Idempotent; returns whether this call disabled it.
    async fn disable_agent(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        reason: &str,
    ) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn agent(now: DateTime<Utc>) -> Agent {
        Agent {
            agent_id: Uuid::now_v7(),
            client_id: "wsc_example".to_string(),
            org_id: Uuid::now_v7(),
            sponsor_user_id: Uuid::now_v7(),
            name: "triage bot".to_string(),
            description: "labels incoming tickets".to_string(),
            allowed_scopes: ScopeSet::parse(&["tickets:read"]).unwrap(),
            allowed_resources: vec!["https://mcp.example.com/mcp".to_string()],
            may_act_for: DelegationScope::Sponsor,
            created_by: Uuid::now_v7(),
            created_at: now,
            expires_at: Some(now + Duration::days(30)),
            disabled_at: None,
            disabled_reason: None,
        }
    }

    #[test]
    fn status_follows_expiry_and_the_kill_switch() {
        let now = Utc::now();
        let mut a = agent(now);
        assert_eq!(a.status(now), AgentStatus::Active);
        assert_eq!(a.status(now + Duration::days(31)), AgentStatus::Expired);
        a.disabled_at = Some(now);
        assert_eq!(a.status(now), AgentStatus::Disabled);
        assert_eq!(
            a.status(now + Duration::days(31)),
            AgentStatus::Disabled,
            "the kill switch wins"
        );
        a.expires_at = None;
        a.disabled_at = None;
        assert!(a.is_active(now + Duration::days(3650)));
    }

    #[test]
    fn delegation_follows_may_act_for_and_membership() {
        let now = Utc::now();
        let mut a = agent(now);
        let sponsor = a.sponsor_user_id;
        let other = Uuid::now_v7();
        assert!(a.may_act_for_user(sponsor, true));
        assert!(!a.may_act_for_user(other, true));
        assert!(!a.may_act_for_user(sponsor, false), "only active members");
        a.may_act_for = DelegationScope::Members;
        assert!(a.may_act_for_user(other, true));
        a.may_act_for = DelegationScope::None;
        assert!(!a.may_act_for_user(sponsor, true));
    }

    #[test]
    fn names_resources_and_scopes_parse() {
        assert!(is_valid_agent_name("Release notes writer"));
        assert!(!is_valid_agent_name("  "));
        assert!(!is_valid_agent_name("tab\there"));
        assert!(!is_valid_agent_name(&"x".repeat(MAX_AGENT_NAME + 1)));
        let a = agent(Utc::now());
        assert!(a.allows_resource("https://mcp.example.com/mcp"));
        assert!(!a.allows_resource("https://mcp.example.com/other"));
        for scope in [
            DelegationScope::None,
            DelegationScope::Sponsor,
            DelegationScope::Members,
        ] {
            assert_eq!(DelegationScope::parse(scope.as_str()), Some(scope));
        }
        assert_eq!(DelegationScope::parse("everyone"), None);
    }
}
