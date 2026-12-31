//! Agents. A client is at most one agent, and never becomes another's, so its
//! id is the `_id`.

use async_trait::async_trait;
use bson::{doc, Document};
use futures_util::future::try_join;
use hekatekey_core::Error;
use hekatekey_identity::agent::{Agent, AgentStore, DelegationScope, NewAgent};
use hekatekey_identity::client::ScopeSet;
use uuid::Uuid;

use super::oauth_client::no_client;
use super::org::no_user;
use super::{in_live_org, require_org, AGENTS, OAUTH_CLIENTS, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreAgentStore {
    db: Db,
}

fn agent_from(document: &Document) -> Result<Agent, Error> {
    Ok(Agent {
        agent_id: document.uuid("agent_id")?,
        client_id: document.text("_id")?,
        org_id: document.uuid("org_id")?,
        sponsor_user_id: document.uuid("sponsor_user_id")?,
        name: document.text("name")?,
        description: document.text("description")?,
        allowed_scopes: ScopeSet::from_stored(&document.texts("allowed_scopes")?),
        allowed_resources: document.texts("allowed_resources")?,
        // An unknown stored value grants the least: no delegation.
        may_act_for: DelegationScope::parse(&document.text("may_act_for")?)
            .unwrap_or(DelegationScope::None),
        created_by: document.uuid("created_by")?,
        created_at: document.at("created_at")?,
        expires_at: document.opt_at("expires_at")?,
        disabled_at: document.opt_at("disabled_at")?,
        disabled_reason: document.opt_text("disabled_reason")?,
    })
}

fn no_agent(agent_id: Uuid) -> Error {
    Error::not_found("agent", agent_id.to_string())
}

impl FirestoreAgentStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// The agent, while there are its organization and its sponsor: it goes
    /// after both.
    async fn find(&self, client_id: &str) -> Result<Option<Agent>, Error> {
        let agent: Option<Document> = self.db.authorizing_read(AGENTS, client_id).await?;
        let Some(agent) = agent else { return Ok(None) };
        let sponsor = uuid(agent.uuid("sponsor_user_id")?);
        let (agent, sponsor) = try_join(
            in_live_org(&self.db, Some(agent)),
            self.db.authorizing_read::<Document>(USERS, sponsor),
        )
        .await?;
        agent
            .filter(|_| sponsor.is_some())
            .as_ref()
            .map(agent_from)
            .transpose()
    }
}

#[async_trait]
impl AgentStore for FirestoreAgentStore {
    #[tracing::instrument(skip(self, new), fields(org_id = %new.org_id))]
    async fn create_agent(&self, new: NewAgent) -> Result<Agent, Error> {
        let client_id = new.client_id.as_str();
        let document = doc! {
            "_id": client_id,
            "agent_id": uuid(Uuid::now_v7()),
            "org_id": uuid(new.org_id),
            "sponsor_user_id": uuid(new.sponsor_user_id),
            "name": &new.name,
            "description": &new.description,
            "allowed_scopes": new.allowed_scopes.to_stored(),
            "allowed_resources": &new.allowed_resources,
            "may_act_for": new.may_act_for.as_str(),
            "created_by": uuid(new.created_by),
            "created_at": micros(now()),
            "expires_at": new.expires_at.map(micros),
            "disabled_at": null,
            "disabled_reason": null,
        };
        let agent = agent_from(&document)?;
        let taken = || Error::Database("the client is an agent already".into());
        transaction!(&self.db, |tx| {
            // One created while either is being deleted goes with the second
            // pass of that deletion.
            require_org(tx, new.org_id).await?;
            let sponsor = doc! { "_id": uuid(new.sponsor_user_id) };
            if tx.find(USERS, sponsor).await?.is_none() {
                return Err(no_user(new.sponsor_user_id).into());
            }
            // Conflicts with the deletion of the client, which takes its agent
            // along.
            let own = doc! { "_id": client_id, "org_id": uuid(new.org_id) };
            let found = tx.find(OAUTH_CLIENTS, own).await?.is_some();
            if !found || !tx.touch(OAUTH_CLIENTS, client_id).await? {
                return Err(no_client(client_id).into());
            }
            tx.insert_new(AGENTS, document.clone(), taken).await
        })?;
        Ok(agent)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %agent_id))]
    async fn get_agent(&self, org_id: Uuid, agent_id: Uuid) -> Result<Agent, Error> {
        // The client of an agent never changes, so this read may be old.
        let of_id = doc! { "agent_id": uuid(agent_id), "org_id": uuid(org_id) };
        let found = self.db.read(AGENTS, of_id).await?;
        let found = found.ok_or_else(|| no_agent(agent_id))?;
        match self.find(&found.text("_id")?).await? {
            Some(agent) if agent.agent_id == agent_id && agent.org_id == org_id => Ok(agent),
            _ => Err(no_agent(agent_id)),
        }
    }

    #[tracing::instrument(skip(self))]
    async fn find_by_client(&self, client_id: &str) -> Result<Option<Agent>, Error> {
        self.find(client_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_agents(&self, org_id: Uuid) -> Result<Vec<Agent>, Error> {
        let found = self.db.list(AGENTS, doc! { "org_id": uuid(org_id) });
        let agents: Result<Vec<_>, _> = found.await?.iter().map(agent_from).collect();
        let mut agents = agents?;
        agents.sort_by_key(|agent| std::cmp::Reverse((agent.created_at, agent.agent_id)));
        Ok(agents)
    }

    #[tracing::instrument(skip(self, reason), fields(%org_id, %agent_id))]
    async fn disable_agent(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        reason: &str,
    ) -> Result<bool, Error> {
        let enabled = doc! {
            "agent_id": uuid(agent_id),
            "org_id": uuid(org_id),
            "disabled_at": null,
        };
        let disabled = doc! { "disabled_at": micros(now()), "disabled_reason": reason };
        let agents = self.db.collection::<Document>(AGENTS);
        let updated = agents.update_one(enabled, doc! { "$set": disabled }).await;
        let disabled = updated.map_err(db_error)?.matched_count == 1;
        if !disabled {
            // Disabled already, or not an agent of this organization.
            self.get_agent(org_id, agent_id).await?;
        }
        Ok(disabled)
    }
}
