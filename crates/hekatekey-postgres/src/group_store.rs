//! [`PgGroupStore`] — implements
//! [`hekatekey_identity::group::GroupStore`] against
//! `hekatekey_groups`/`hekatekey_group_members` (see
//! `schema.rs`).
//!
//! Every query that takes an `org_id` puts it directly in the `WHERE`
//! clause — never relies on a join alone to enforce the org boundary. See
//! `hekatekey_identity::group`'s module doc comment for why that discipline
//! is called out explicitly (the exact bug class it guards against: a
//! trait method that accepts `org_id` but whose query forgets to
//! use it).

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::group::{Group, GroupStore};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::memberships;

pub struct PgGroupStore {
    pool: PgPool,
}

impl PgGroupStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn group_from_row(row: &sqlx::postgres::PgRow) -> Result<Group, Error> {
    Ok(Group {
        group_id: row.try_get("group_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        parent_group_id: row.try_get("parent_group_id").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

#[async_trait]
impl GroupStore for PgGroupStore {
    #[tracing::instrument(skip(self, name), fields(%org_id, ?parent_group_id))]
    async fn create_group(
        &self,
        org_id: Uuid,
        name: &str,
        parent_group_id: Option<Uuid>,
    ) -> Result<Group, Error> {
        // Trust boundary (see GroupStore::create_group's doc comment): if a
        // parent is given, it must resolve WITHIN org_id before we attach
        // to it — otherwise a caller could stitch a group tree across two
        // different organizations by supplying a parent_group_id it merely
        // guessed (group_id is a UUID, globally unique, so the FK alone
        // would happily accept a parent belonging to a different org).
        if let Some(parent_id) = parent_group_id {
            let exists =
                sqlx::query("SELECT 1 FROM hekatekey_groups WHERE group_id = $1 AND org_id = $2")
                    .bind(parent_id)
                    .bind(org_id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(db_err)?;
            if exists.is_none() {
                return Err(Error::not_found("Group", parent_id.to_string()));
            }
        }

        let group_id = Uuid::now_v7();
        let row = sqlx::query(
            "INSERT INTO hekatekey_groups (group_id, org_id, name, parent_group_id) \
             VALUES ($1, $2, $3, $4) \
             RETURNING group_id, org_id, name, parent_group_id, created_at",
        )
        .bind(group_id)
        .bind(org_id)
        .bind(name)
        .bind(parent_group_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        group_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn get_group(&self, org_id: Uuid, group_id: Uuid) -> Result<Group, Error> {
        let row = sqlx::query(
            "SELECT group_id, org_id, name, parent_group_id, created_at \
             FROM hekatekey_groups WHERE group_id = $1 AND org_id = $2",
        )
        .bind(group_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Group", group_id.to_string()))?;

        group_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn delete_group(&self, org_id: Uuid, group_id: Uuid) -> Result<(), Error> {
        // Child groups and membership rows cascade via the FKs in
        // schema.rs.
        let result =
            sqlx::query("DELETE FROM hekatekey_groups WHERE group_id = $1 AND org_id = $2")
                .bind(group_id)
                .bind(org_id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Group", group_id.to_string()));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id, %user_id))]
    async fn add_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        // Both checks are scoped by org_id explicitly, not left to the FK:
        // the group must exist WITHIN this org, and the user must already
        // be a member of THIS org (group membership can't outlive/precede
        // org membership — see the trait doc comment).
        let group_exists =
            sqlx::query("SELECT 1 FROM hekatekey_groups WHERE group_id = $1 AND org_id = $2")
                .bind(group_id)
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        if group_exists.is_none() {
            return Err(Error::not_found("Group", group_id.to_string()));
        }

        let member_exists =
            sqlx::query("SELECT 1 FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2")
                .bind(org_id)
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        if member_exists.is_none() {
            return Err(Error::not_found("Membership", user_id.to_string()));
        }

        sqlx::query(
            "INSERT INTO hekatekey_group_members (org_id, group_id, user_id) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (group_id, user_id) DO NOTHING",
        )
        .bind(org_id)
        .bind(group_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| match e.as_database_error() {
            // Deleted since the checks above.
            Some(refused) if refused.is_foreign_key_violation() && !memberships::is_missing(&e) => {
                Error::not_found("Group", group_id.to_string())
            }
            _ => memberships::required(e, user_id),
        })?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id, %user_id))]
    async fn remove_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        sqlx::query(
            "DELETE FROM hekatekey_group_members \
             WHERE org_id = $1 AND group_id = $2 AND user_id = $3",
        )
        .bind(org_id)
        .bind(group_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        // No-op if the user wasn't a member — see the trait doc comment.
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn list_group_members(&self, org_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let rows = sqlx::query(
            "SELECT user_id FROM hekatekey_group_members \
             WHERE org_id = $1 AND group_id = $2 ORDER BY added_at ASC",
        )
        .bind(org_id)
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter()
            .map(|row| row.try_get::<Uuid, _>("user_id").map_err(db_err))
            .collect()
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_groups_for_org(&self, org_id: Uuid) -> Result<Vec<Group>, Error> {
        let rows = sqlx::query(
            "SELECT group_id, org_id, name, parent_group_id, created_at \
             FROM hekatekey_groups WHERE org_id = $1 ORDER BY created_at ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(group_from_row).collect()
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn list_groups_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Group>, Error> {
        let rows = sqlx::query(
            "SELECT g.group_id, g.org_id, g.name, g.parent_group_id, g.created_at \
             FROM hekatekey_groups g \
             JOIN hekatekey_group_members m ON m.group_id = g.group_id \
             WHERE m.org_id = $1 AND g.org_id = $1 AND m.user_id = $2 \
             ORDER BY g.created_at ASC",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(group_from_row).collect()
    }
}
