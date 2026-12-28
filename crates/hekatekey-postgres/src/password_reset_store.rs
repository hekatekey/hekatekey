//! [`PgPasswordResetStore`] — implements
//! [`hekatekey_identity::password_reset::PasswordResetStore`] against
//! `hekatekey_password_resets` (see `schema.rs`). Only token hashes
//! are stored; see the `password_reset` module doc comment in
//! `hekatekey-identity`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::password_reset::{PasswordReset, PasswordResetStore};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

pub struct PgPasswordResetStore {
    pool: PgPool,
}

impl PgPasswordResetStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// End the links mailed to an address that is no longer the account's; part
/// of every write that changes it. `stated`: what a directory gives an
/// account without one.
pub(crate) async fn end_links_to_other_addresses(
    conn: &mut PgConnection,
    user_id: Uuid,
    stated: Option<&str>,
) -> Result<(), sqlx::Error> {
    // A used one too: it may be given back.
    sqlx::query(
        "UPDATE hekatekey_password_resets r SET superseded_at = now() FROM hekatekey_users u \
         WHERE r.user_id = $1 AND u.user_id = $1 AND r.superseded_at IS NULL \
           AND lower(r.email) IS DISTINCT FROM lower(coalesce(u.email, $2))",
    )
    .bind(user_id)
    .bind(stated)
    .execute(conn)
    .await
    .map(|_| ())
}

const COLUMNS: &str =
    "reset_id, user_id, email, token_hash, created_at, expires_at, used_at, superseded_at, \
     password_set_at, first_password_of";

pub(crate) const FIRST_PASSWORD_MIGRATIONS: &str = "\
ALTER TABLE hekatekey_password_resets ADD COLUMN IF NOT EXISTS first_password_of UUID;
";

fn reset_from_row(row: &sqlx::postgres::PgRow) -> Result<PasswordReset, Error> {
    Ok(PasswordReset {
        reset_id: row.try_get("reset_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        email: row.try_get("email").map_err(db_err)?,
        token_hash: row.try_get("token_hash").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        used_at: row.try_get("used_at").map_err(db_err)?,
        superseded_at: row.try_get("superseded_at").map_err(db_err)?,
        password_set_at: row.try_get("password_set_at").map_err(db_err)?,
        first_password_of: row.try_get("first_password_of").map_err(db_err)?,
    })
}

#[async_trait]
impl PasswordResetStore for PgPasswordResetStore {
    #[tracing::instrument(skip(self, email, token_hash), fields(%user_id))]
    async fn create_password_reset(
        &self,
        user_id: Uuid,
        email: &str,
        token_hash: &str,
        ttl: Duration,
        first_password_of: Option<Uuid>,
    ) -> Result<PasswordReset, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;

        // Serialize concurrent requests for the same user on the user's own
        // row, so "supersede the old ones, insert the new one" is atomic
        // per user. NO KEY UPDATE rather than UPDATE: it does not block
        // foreign-key checks (sessions, memberships) that other requests
        // take against this row in the meantime.
        let theirs: Option<bool> = sqlx::query_scalar(
            "SELECT coalesce(lower(email) = lower($2), true) FROM hekatekey_users \
             WHERE user_id = $1 FOR NO KEY UPDATE",
        )
        .bind(user_id)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if theirs != Some(true) {
            return Err(Error::not_found("User", user_id.to_string()));
        }

        sqlx::query(
            "UPDATE hekatekey_password_resets SET superseded_at = now() \
             WHERE user_id = $1 AND used_at IS NULL AND superseded_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let reset_id = Uuid::now_v7();
        // Later than what ended the account's sign-ins until now, whatever the
        // clock says: the link stands for one.
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_password_resets \
                (reset_id, user_id, token_hash, expires_at, email, created_at, password_set_at, \
                 first_password_of) \
             SELECT $1, u.user_id, $3, now.at + $4, $5, now.at, c.updated_at, $6 \
             FROM hekatekey_users u LEFT JOIN hekatekey_credentials c USING (user_id), \
                  LATERAL (SELECT GREATEST(clock_timestamp(), \
                      u.sign_ins_since + interval '1 microsecond', \
                      c.updated_at + interval '1 microsecond') AS at) AS now \
             WHERE u.user_id = $2 \
             RETURNING {COLUMNS}"
        ))
        .bind(reset_id)
        .bind(user_id)
        .bind(token_hash)
        .bind(ttl)
        .bind(email)
        .bind(first_password_of)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;
        reset_from_row(&row)
    }

    #[tracing::instrument(skip_all)]
    async fn get_password_reset_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<PasswordReset, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_password_resets WHERE token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("PasswordReset", "token".to_string()))?;
        reset_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn count_password_resets_since(
        &self,
        user_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_password_resets \
             WHERE user_id = $1 AND created_at >= $2",
        )
        .bind(user_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    #[tracing::instrument(skip(self), fields(%reset_id))]
    async fn mark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_password_resets SET used_at = now() \
             WHERE reset_id = $1 AND used_at IS NULL AND superseded_at IS NULL \
               AND expires_at > now()",
        )
        .bind(reset_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    #[tracing::instrument(skip(self), fields(%reset_id))]
    async fn unmark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // The row `create_password_reset` locks: none is created meanwhile.
        sqlx::query(
            "SELECT 1 FROM hekatekey_users u JOIN hekatekey_password_resets r USING (user_id) \
             WHERE r.reset_id = $1 FOR NO KEY UPDATE OF u",
        )
        .bind(reset_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_password_resets r SET used_at = NULL \
             WHERE r.reset_id = $1 AND r.used_at IS NOT NULL AND r.superseded_at IS NULL \
               AND NOT EXISTS (SELECT 1 FROM hekatekey_password_resets newer \
                   WHERE newer.user_id = r.user_id AND newer.reset_id <> r.reset_id \
                     AND newer.created_at >= r.created_at)",
        )
        .bind(reset_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }
}
