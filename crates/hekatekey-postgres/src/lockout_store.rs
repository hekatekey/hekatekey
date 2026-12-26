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
    register_failure, Cleared, FailedFactor, FailureOutcome, LockoutKey, LockoutPolicy,
    LockoutState, LockoutStore,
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
    let count = |column: &str| {
        let count: i32 = row.try_get(column).map_err(db_err)?;
        Ok::<u32, Error>(u32::try_from(count).unwrap_or(0))
    };
    Ok(LockoutState {
        failed_attempts: count("failed_attempts")?,
        last_failed_at: row.try_get("last_failed_at").map_err(db_err)?,
        locked_until: row.try_get("locked_until").map_err(db_err)?,
        temporary_lockouts: count("temporary_lockouts")?,
        second_factor_failures: count("second_factor_failures")?,
        permanent: row.try_get("permanent").map_err(db_err)?,
    })
}

fn stored(count: u32) -> i32 {
    i32::try_from(count).unwrap_or(i32::MAX)
}

/// `hekatekey_login_lockouts_key` has the deployment's count under the nil id.
fn org(key: LockoutKey) -> Uuid {
    key.org_id.unwrap_or_default()
}

#[async_trait]
impl LockoutStore for PgLockoutStore {
    #[tracing::instrument(skip(self))]
    async fn get_lockout_state(&self, key: LockoutKey) -> Result<LockoutState, Error> {
        let row = sqlx::query(
            "SELECT failed_attempts, last_failed_at, locked_until, temporary_lockouts, \
                second_factor_failures, permanent \
             FROM hekatekey_login_lockouts \
             WHERE user_id = $1 \
               AND COALESCE(org_id, '00000000-0000-0000-0000-000000000000') = $2",
        )
        .bind(key.user_id)
        .bind(org(key))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        match row {
            Some(row) => state_from_row(&row),
            None => Ok(LockoutState::default()),
        }
    }

    /// Read-compute-write inside one transaction holding the row's lock
    /// (`SELECT ... FOR UPDATE`), so concurrent failures for the same
    /// key serialize: each one sees the previous one's write. The row is
    /// created first (`ON CONFLICT DO NOTHING`) so there is always a row to
    /// lock — without it, two first-ever failures would both see "no row"
    /// and both write a count of 1.
    #[tracing::instrument(skip(self, policy))]
    async fn record_failed_attempt(
        &self,
        key: LockoutKey,
        policy: &LockoutPolicy,
        factor: FailedFactor,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_login_lockouts (user_id, org_id) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(key.user_id)
        .bind(key.org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT failed_attempts, last_failed_at, locked_until, temporary_lockouts, \
                second_factor_failures, permanent \
             FROM hekatekey_login_lockouts \
             WHERE user_id = $1 \
               AND COALESCE(org_id, '00000000-0000-0000-0000-000000000000') = $2 \
             FOR UPDATE",
        )
        .bind(key.user_id)
        .bind(org(key))
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let current = state_from_row(&row)?;
        let outcome = register_failure(&current, policy, factor, now);
        sqlx::query(
            "UPDATE hekatekey_login_lockouts \
             SET failed_attempts = $3, last_failed_at = $4, locked_until = $5, \
                 temporary_lockouts = $6, second_factor_failures = $7, permanent = $8, \
                 updated_at = now() \
             WHERE user_id = $1 \
               AND COALESCE(org_id, '00000000-0000-0000-0000-000000000000') = $2",
        )
        .bind(key.user_id)
        .bind(org(key))
        .bind(stored(outcome.state.failed_attempts))
        .bind(outcome.state.last_failed_at)
        .bind(outcome.state.locked_until)
        .bind(stored(outcome.state.temporary_lockouts))
        .bind(stored(outcome.state.second_factor_failures))
        .bind(outcome.state.permanent)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
    }

    #[tracing::instrument(skip(self))]
    async fn clear(&self, key: LockoutKey, what: Cleared) -> Result<(), Error> {
        let sql = match what {
            Cleared::Everything => {
                "DELETE FROM hekatekey_login_lockouts \
                 WHERE user_id = $1 \
                   AND COALESCE(org_id, '00000000-0000-0000-0000-000000000000') = $2"
            }
            Cleared::Password => {
                "UPDATE hekatekey_login_lockouts \
                 SET failed_attempts = 0, last_failed_at = NULL, locked_until = NULL, \
                     temporary_lockouts = 0, updated_at = now() \
                 WHERE user_id = $1 \
                   AND COALESCE(org_id, '00000000-0000-0000-0000-000000000000') = $2 \
                   AND NOT permanent"
            }
        };
        sqlx::query(sql)
            .bind(key.user_id)
            .bind(org(key))
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn clear_password_failures(&self, user_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_login_lockouts \
             SET failed_attempts = 0, last_failed_at = NULL, locked_until = NULL, \
                 temporary_lockouts = 0, updated_at = now() \
             WHERE user_id = $1 AND NOT permanent",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}
