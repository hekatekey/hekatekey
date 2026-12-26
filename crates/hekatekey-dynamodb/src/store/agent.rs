use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::agent::{Agent, AgentStore, DelegationScope, NewAgent};
use hekatekey_identity::client::ScopeSet;
use uuid::Uuid;

use super::oauth_client::{agent_pointer_key, client_key};
use super::{change_once, get_array, live, now, org_key, org_pk, query_org, user_key, user_pk};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Agents.
    DynamoAgentStore
}

pub(crate) fn agent_key(org_id: Uuid, agent_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("AGENT#{agent_id}"))
}

/// Among the sponsor's items: deleting an account deletes its agents.
pub(crate) fn sponsor_key(sponsor: Uuid, agent_id: Uuid) -> Key {
    Key::new(user_pk(sponsor), format!("SPONSOR#{agent_id}"))
}

fn agent_from(item: &Item) -> Result<Agent, Error> {
    Ok(Agent {
        agent_id: item.uuid("agent_id")?,
        client_id: item.str("client_id")?.to_string(),
        org_id: item.uuid("org_id")?,
        sponsor_user_id: item.uuid("sponsor_user_id")?,
        name: item.str("name")?.to_string(),
        description: item.str("description")?.to_string(),
        allowed_scopes: ScopeSet::from_stored(&item.strings("allowed_scopes")?),
        allowed_resources: item.strings("allowed_resources")?,
        // An unknown stored value grants the least: no delegation.
        may_act_for: DelegationScope::parse(item.str("may_act_for")?)
            .unwrap_or(DelegationScope::None),
        created_by: item.uuid("created_by")?,
        created_at: item.time("created_at")?,
        expires_at: item.opt_time("expires_at")?,
        disabled_at: item.opt_time("disabled_at")?,
        disabled_reason: item.opt_str("disabled_reason")?.map(str::to_string),
    })
}

#[async_trait]
impl AgentStore for DynamoAgentStore {
    async fn create_agent(&self, new: NewAgent) -> Result<Agent, Error> {
        let agent_id = Uuid::now_v7();
        let item = Item::new(agent_key(new.org_id, agent_id), "agent")
            .with("agent_id", agent_id)
            .with("client_id", new.client_id.as_str())
            .with("org_id", new.org_id)
            .with("sponsor_user_id", new.sponsor_user_id)
            .with("name", new.name)
            .with("description", new.description)
            .with("allowed_scopes", &new.allowed_scopes.to_stored()[..])
            .with("allowed_resources", &new.allowed_resources[..])
            .with("may_act_for", new.may_act_for.as_str())
            .with("created_by", new.created_by)
            .with("created_at", now())
            .with_opt("expires_at", new.expires_at);
        let agent = agent_from(&item)?;
        let pointer = Item::new(agent_pointer_key(&new.client_id), "client_agent")
            .with("org_id", new.org_id)
            .with("agent_id", agent_id);
        let sponsored = sponsor_key(new.sponsor_user_id, agent_id);
        let sponsored = Item::new(sponsored, "sponsored_agent")
            .with("org_id", new.org_id)
            .with("agent_id", agent_id)
            .with("client_id", new.client_id.as_str());
        let mut tx = Tx::new();
        tx.put(&self.table, sponsored, None);
        tx.check(&self.table, org_key(new.org_id), Expr::live());
        tx.check(&self.table, user_key(new.sponsor_user_id), Expr::exists());
        tx.check(&self.table, client_key(&new.client_id), Expr::exists());
        tx.put(&self.table, pointer, Some(Expr::absent()));
        tx.put(&self.table, item, Some(Expr::absent()));
        self.table.commit(tx).await.map_err(|e| {
            e.unexpected(
                "the organization, sponsor or client does not exist, or the client has an agent",
            )
        })?;
        Ok(agent)
    }

    async fn get_agent(&self, org_id: Uuid, agent_id: Uuid) -> Result<Agent, Error> {
        let keys = [agent_key(org_id, agent_id), org_key(org_id)];
        let [agent, org] = get_array(&self.table, keys).await?;
        match (agent, live(org)?) {
            (Some(agent), Some(_)) => agent_from(&agent),
            _ => Err(Error::NotFound {
                entity: "agent",
                id: agent_id.to_string(),
            }),
        }
    }

    async fn find_by_client(&self, client_id: &str) -> Result<Option<Agent>, Error> {
        let Some(pointer) = self.table.get(agent_pointer_key(client_id)).await? else {
            return Ok(None);
        };
        let found = self.get_agent(pointer.uuid("org_id")?, pointer.uuid("agent_id")?);
        match found.await {
            Ok(agent) => Ok(Some(agent)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn list_agents(&self, org_id: Uuid) -> Result<Vec<Agent>, Error> {
        let items = query_org(&self.table, org_id, "AGENT#").await?;
        let mut agents = items
            .iter()
            .map(agent_from)
            .collect::<Result<Vec<_>, _>>()?;
        agents.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.agent_id)));
        Ok(agents)
    }

    async fn disable_agent(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        reason: &str,
    ) -> Result<bool, Error> {
        let disabled = Expr::new("SET disabled_at = :now, disabled_reason = :reason")
            .value(":now", now())
            .value(":reason", reason);
        let enabled = Expr::new("attribute_exists(pk) AND attribute_not_exists(disabled_at)");
        let changed = change_once(&self.table, agent_key(org_id, agent_id), disabled, enabled);
        let changed = changed.await?;
        if !changed {
            // Already disabled, or not an agent of this organization.
            self.get_agent(org_id, agent_id).await?;
        }
        Ok(changed)
    }
}
