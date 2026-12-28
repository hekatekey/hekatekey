//! The required actions of realms and members
//! ([`hekatekey_identity::required_actions`]).

use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::required_actions::{RealmAction, RequiredAction, RequiredActionStore};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- What a realm changed of its actions; the others are as in a new realm.
CREATE TABLE IF NOT EXISTS hekatekey_realm_required_actions (
    org_id          UUID     NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    action          TEXT     NOT NULL,
    name            TEXT     NOT NULL,
    enabled         BOOLEAN  NOT NULL,
    default_action  BOOLEAN  NOT NULL,
    priority        INTEGER  NOT NULL,
    PRIMARY KEY (org_id, action)
);

-- What a member must still do before signing in to the realm.
CREATE TABLE IF NOT EXISTS hekatekey_member_required_actions (
    org_id       UUID        NOT NULL,
    user_id      UUID        NOT NULL,
    action       TEXT        NOT NULL,
    demanded_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Nobody demanded it of this member: the realm asks it of new ones.
    by_default   BOOLEAN     NOT NULL DEFAULT false,
    PRIMARY KEY (org_id, user_id, action),
    FOREIGN KEY (org_id, user_id) REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hekatekey_member_required_actions_demanded_user_idx
    ON hekatekey_member_required_actions (user_id)
    WHERE NOT by_default;
"#;

pub(crate) const VERIFIED_EMAIL_MIGRATIONS: &str = "\
-- The address the member proved in this organization, when it is not their
-- account's own.
ALTER TABLE hekatekey_memberships ADD COLUMN IF NOT EXISTS verified_email TEXT;
";

#[derive(Clone, Debug)]
pub struct PgRequiredActionStore {
    pool: PgPool,
}

impl PgRequiredActionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// An action nobody can carry out must not pass for none.
fn parse(alias: &str) -> Result<RequiredAction, Error> {
    RequiredAction::parse(alias)
        .ok_or_else(|| Error::Database(format!("unknown required action {alias:?}")))
}

fn aliases(actions: &[RequiredAction]) -> Vec<&'static str> {
    let mut aliases: Vec<&'static str> = actions.iter().map(|action| action.alias()).collect();
    aliases.sort_unstable();
    aliases.dedup();
    aliases
}

/// Demand the default actions of `org_id` of its new member `user_id`.
pub(crate) async fn demand_defaults(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hekatekey_member_required_actions (org_id, user_id, action, by_default) \
         SELECT org_id, $2, action, true FROM hekatekey_realm_required_actions \
         WHERE org_id = $1 AND enabled AND default_action \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Demand `actions` of a member; those that were not demanded before.
pub(crate) async fn demand(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
    actions: &[RequiredAction],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH written AS ( \
             INSERT INTO hekatekey_member_required_actions (org_id, user_id, action) \
             SELECT $1, $2, action \
             FROM (SELECT DISTINCT unnest($3::text[]) AS action ORDER BY 1) AS ordered \
             ON CONFLICT (org_id, user_id, action) DO UPDATE SET by_default = false \
             RETURNING action, xmax = 0 AS added) \
         SELECT action FROM written WHERE added",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(aliases(actions))
    .fetch_all(conn)
    .await
}

pub(crate) async fn write_realm_actions(
    conn: &mut PgConnection,
    org_id: Uuid,
    actions: &[RealmAction],
) -> Result<(), sqlx::Error> {
    let mut sorted: Vec<&RealmAction> = actions.iter().collect();
    sorted.sort_by_key(|own| own.action.alias());
    for own in sorted {
        sqlx::query(
            "INSERT INTO hekatekey_realm_required_actions \
                 (org_id, action, name, enabled, default_action, priority) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org_id, action) DO UPDATE SET name = EXCLUDED.name, \
                 enabled = EXCLUDED.enabled, default_action = EXCLUDED.default_action, \
                 priority = EXCLUDED.priority",
        )
        .bind(org_id)
        .bind(own.action.alias())
        .bind(&own.name)
        .bind(own.enabled)
        .bind(own.default_action)
        .bind(own.priority)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

async fn read_realm_actions(
    conn: &mut PgConnection,
    org_id: Uuid,
) -> Result<Vec<RealmAction>, Error> {
    let rows = sqlx::query(
        "SELECT action, name, enabled, default_action, priority \
         FROM hekatekey_realm_required_actions WHERE org_id = $1",
    )
    .bind(org_id)
    .fetch_all(conn)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|row| {
            Ok(RealmAction {
                action: parse(row.try_get("action").map_err(db_err)?)?,
                name: row.try_get("name").map_err(db_err)?,
                enabled: row.try_get("enabled").map_err(db_err)?,
                default_action: row.try_get("default_action").map_err(db_err)?,
                priority: row.try_get("priority").map_err(db_err)?,
            })
        })
        .collect()
}

#[async_trait]
impl RequiredActionStore for PgRequiredActionStore {
    async fn realm_actions(&self, org_id: Uuid) -> Result<Vec<RealmAction>, Error> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        read_realm_actions(&mut conn, org_id).await
    }

    async fn set_realm_actions(
        &self,
        org_id: Uuid,
        seen: &[RealmAction],
        actions: &[RealmAction],
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // One writer at a time, also of a first row, without blocking key-share reads.
        let found = "SELECT 1 FROM hekatekey_organizations WHERE org_id = $1 FOR NO KEY UPDATE";
        let found = sqlx::query(found).bind(org_id).fetch_optional(&mut *tx);
        if found.await.map_err(db_err)?.is_none() {
            return Err(Error::not_found("Organization", org_id.to_string()));
        }
        let now = read_realm_actions(&mut tx, org_id).await?;
        if now.len() != seen.len() || now.iter().any(|own| !seen.contains(own)) {
            return Ok(false);
        }
        write_realm_actions(&mut tx, org_id, actions)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn demanded(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<RequiredAction>>, Error> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT user_id, action FROM hekatekey_member_required_actions \
             WHERE org_id = $1 AND user_id = ANY($2) ORDER BY user_id, action",
        )
        .bind(org_id)
        .bind(users)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut demanded: HashMap<Uuid, Vec<RequiredAction>> = HashMap::new();
        for (user_id, action) in rows {
            demanded.entry(user_id).or_default().push(parse(&action)?);
        }
        Ok(demanded)
    }

    async fn demanded_by_someone(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, RequiredAction)>, Error> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT org_id, action FROM hekatekey_member_required_actions \
             WHERE user_id = $1 AND NOT by_default ORDER BY org_id, action",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter()
            .map(|(org_id, action)| Ok((org_id, parse(&action)?)))
            .collect()
    }

    async fn change_demanded(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        add: &[RequiredAction],
        lift: &[RequiredAction],
    ) -> Result<Vec<RequiredAction>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let member: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2 FOR NO KEY UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if member.is_none() {
            return Err(Error::not_found(
                "Membership",
                format!("{org_id}/{user_id}"),
            ));
        }
        sqlx::query(
            "DELETE FROM hekatekey_member_required_actions \
             WHERE org_id = $1 AND user_id = $2 AND action = ANY($3)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(aliases(lift))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let added = demand(&mut tx, org_id, user_id, add)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        added.iter().map(|alias| parse(alias)).collect()
    }

    async fn completed(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        action: RequiredAction,
    ) -> Result<bool, Error> {
        let done = sqlx::query(
            "DELETE FROM hekatekey_member_required_actions \
             WHERE org_id = $1 AND user_id = $2 AND action = $3",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(action.alias())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(done.rows_affected() > 0)
    }

    async fn verified_emails(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, Error> {
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT user_id, verified_email FROM hekatekey_memberships \
             WHERE org_id = $1 AND user_id = ANY($2) AND verified_email IS NOT NULL",
        )
        .bind(org_id)
        .bind(users)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().collect())
    }

    async fn set_verified_email(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        address: Option<&str>,
    ) -> Result<bool, Error> {
        let written = sqlx::query(
            "UPDATE hekatekey_memberships SET verified_email = $3 \
             WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(address)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(written.rows_affected() > 0)
    }
}
