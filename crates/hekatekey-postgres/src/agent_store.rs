//! [`PgAgentStore`] — implements [`hekatekey_identity::agent::AgentStore`]
//! over `hekatekey_agents` (see `schema_delegation.rs`). Every query but
//! [`find_agent`](PgAgentStore::find_agent) filters on `org_id`.

use async_trait::async_trait;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::agent::{Agent, AgentStore, DelegationScope, NewAgent};
use hekatekey_identity::client::ScopeSet;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgAgentStore {
    pool: PgPool,
}

impl PgAgentStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const COLUMNS: &str = "agent_id, client_id, org_id, sponsor_user_id, name, description, \
     allowed_scopes, allowed_resources, may_act_for, created_by, created_at, expires_at, \
     disabled_at, disabled_reason";

fn agent_from_row(row: &sqlx::postgres::PgRow) -> Result<Agent, Error> {
    let scopes: Vec<String> = row.try_get("allowed_scopes").map_err(db_err)?;
    let may_act_for: String = row.try_get("may_act_for").map_err(db_err)?;
    Ok(Agent {
        agent_id: row.try_get("agent_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        sponsor_user_id: row.try_get("sponsor_user_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        description: row.try_get("description").map_err(db_err)?,
        allowed_scopes: ScopeSet::from_stored(&scopes),
        allowed_resources: row.try_get("allowed_resources").map_err(db_err)?,
        // An unknown stored value grants the least: no delegation.
        may_act_for: DelegationScope::parse(&may_act_for).unwrap_or(DelegationScope::None),
        created_by: row.try_get("created_by").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        disabled_at: row.try_get("disabled_at").map_err(db_err)?,
        disabled_reason: row.try_get("disabled_reason").map_err(db_err)?,
    })
}

#[async_trait]
impl AgentStore for PgAgentStore {
    #[tracing::instrument(skip(self, new), fields(org_id = %new.org_id))]
    async fn create_agent(&self, new: NewAgent) -> Result<Agent, Error> {
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_agents \
                (agent_id, client_id, org_id, sponsor_user_id, name, description, \
                 allowed_scopes, allowed_resources, may_act_for, created_by, created_at, \
                 expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             RETURNING {COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(&new.client_id)
        .bind(new.org_id)
        .bind(new.sponsor_user_id)
        .bind(&new.name)
        .bind(&new.description)
        .bind(new.allowed_scopes.to_stored())
        .bind(&new.allowed_resources)
        .bind(new.may_act_for.as_str())
        .bind(new.created_by)
        .bind(Utc::now())
        .bind(new.expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        agent_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %agent_id))]
    async fn get_agent(&self, org_id: Uuid, agent_id: Uuid) -> Result<Agent, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_agents WHERE org_id = $1 AND agent_id = $2"
        ))
        .bind(org_id)
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::NotFound {
            entity: "agent",
            id: agent_id.to_string(),
        })?;
        agent_from_row(&row)
    }

    #[tracing::instrument(skip(self))]
    async fn find_by_client(&self, client_id: &str) -> Result<Option<Agent>, Error> {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_agents WHERE client_id = $1"
        ))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(|row| agent_from_row(&row))
        .transpose()
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_agents(&self, org_id: Uuid) -> Result<Vec<Agent>, Error> {
        sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_agents WHERE org_id = $1 \
             ORDER BY created_at DESC, agent_id DESC"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .iter()
        .map(agent_from_row)
        .collect()
    }

    #[tracing::instrument(skip(self, reason), fields(%org_id, %agent_id))]
    async fn disable_agent(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        reason: &str,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_agents SET disabled_at = $3, disabled_reason = $4 \
             WHERE org_id = $1 AND agent_id = $2 AND disabled_at IS NULL",
        )
        .bind(org_id)
        .bind(agent_id)
        .bind(Utc::now())
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            // Already disabled, or not an agent of this organization.
            self.get_agent(org_id, agent_id).await?;
        }
        Ok(result.rows_affected() > 0)
    }
}
