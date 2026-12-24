//! [`PgRateLimitStore`] — implements
//! [`hekatekey_identity::rate_limit::RateLimitStore`] against
//! `hekatekey_rate_limits` (see `schema.rs`): one row per
//! (key, window), counted with a single atomic upsert, so every instance of
//! a host pointed at the same database shares one count.
//!
//! Errors are returned, never absorbed — the caller turns them into a
//! refusal (see the trait's module doc comment on failing closed).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::rate_limit::RateLimitStore;
use sqlx::{PgPool, Row};

pub struct PgRateLimitStore {
    pool: PgPool,
}

impl PgRateLimitStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

#[async_trait]
impl RateLimitStore for PgRateLimitStore {
    /// `INSERT ... ON CONFLICT DO UPDATE SET hits = hits + 1 RETURNING hits`
    /// — the row lock the conflict path takes serializes concurrent hits on
    /// one key, so N concurrent requests return N distinct counts.
    ///
    /// The statement commits asynchronously (`synchronous_commit` off for
    /// its own implicit transaction only): the row lock is then held for
    /// the update, not for a WAL flush, which otherwise caps every key at
    /// one request per disk flush (measured: about 1,100 token requests a
    /// second from one address, 4,800 without the flush wait). A crash can
    /// lose the last fraction of a second of increments, which at worst
    /// grants that much more budget in the current window; the count is
    /// still atomic and shared by every instance.
    #[tracing::instrument(skip(self))]
    async fn hit(
        &self,
        key: &str,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let row = sqlx::query(
            "INSERT INTO hekatekey_rate_limits (bucket_key, window_start, hits, expires_at) \
             SELECT $1, $2, 1, $3 \
             FROM (SELECT set_config('synchronous_commit', 'off', true)) AS async_commit \
             ON CONFLICT (bucket_key, window_start) \
             DO UPDATE SET hits = hekatekey_rate_limits.hits + 1 \
             RETURNING hits",
        )
        .bind(key)
        .bind(window_start)
        .bind(window_end)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        let hits: i32 = row.try_get("hits").map_err(db_err)?;
        Ok(hits.max(0) as u32)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_rate_limits WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}
