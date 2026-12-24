//! [`PgLockoutStore`] — implements
//! [`hekatekey_identity::lockout::LockoutStore`] against
//! `hekatekey_login_lockouts` (see `schema.rs`). The window
//! arithmetic is entirely `hekatekey_identity::lockout::register_failure`'s;
//! this file's job is to apply it atomically per user (see
//! [`record_failed_attempt`](PgLockoutStore::record_failed_attempt)).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::lockout::{
    register_failure, FailureOutcome, LockoutPolicy, LockoutState, LockoutStore,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgLockoutStore {
    pool: PgPool,
}

impl PgLockoutStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn state_from_row(row: &sqlx::postgres::PgRow) -> Result<LockoutState, Error> {
    let failed_attempts: i32 = row.try_get("failed_attempts").map_err(db_err)?;
    Ok(LockoutState {
        failed_attempts: failed_attempts.max(0) as u32,
        last_failed_at: row.try_get("last_failed_at").map_err(db_err)?,
        locked_until: row.try_get("locked_until").map_err(db_err)?,
    })
}

#[async_trait]
impl LockoutStore for PgLockoutStore {
    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn get_lockout_state(&self, user_id: Uuid) -> Result<LockoutState, Error> {
        let row = sqlx::query(
            "SELECT failed_attempts, last_failed_at, locked_until \
             FROM hekatekey_login_lockouts WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        match row {
            Some(row) => state_from_row(&row),
            None => Ok(LockoutState::default()),
        }
    }

    /// Read-compute-write inside one transaction holding the user's row
    /// lock (`SELECT ... FOR UPDATE`), so concurrent failures for the same
    /// user serialize: each one sees the previous one's write. The row is
    /// created first (`ON CONFLICT DO NOTHING`) so there is always a row to
    /// lock — without it, two first-ever failures would both see "no row"
    /// and both write a count of 1.
    #[tracing::instrument(skip(self, policy), fields(%user_id))]
    async fn record_failed_attempt(
        &self,
        user_id: Uuid,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_login_lockouts (user_id) VALUES ($1) \
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT failed_attempts, last_failed_at, locked_until \
             FROM hekatekey_login_lockouts WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let current = state_from_row(&row)?;
        let outcome = register_failure(&current, policy, now);
        sqlx::query(
            "UPDATE hekatekey_login_lockouts \
             SET failed_attempts = $2, last_failed_at = $3, locked_until = $4, updated_at = now() \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(outcome.state.failed_attempts.min(i32::MAX as u32) as i32)
        .bind(outcome.state.last_failed_at)
        .bind(outcome.state.locked_until)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn clear(&self, user_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_login_lockouts WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }
}
