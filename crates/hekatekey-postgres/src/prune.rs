//! Unified background TTL / garbage-collection pruner for PostgreSQL.
//!
//! Deletes expired rows from ephemeral tables in bounded batches using their
//! `expires_at` indexes so a single pass never holds long locks or causes WAL
//! spikes even after extended downtime.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{PruneReport, StoragePruner};
use sqlx::PgPool;

/// Maximum rows deleted per table in a single pass.
pub const DEFAULT_BATCH_LIMIT: i64 = 10_000;

/// Retention grace period for decoupled grants (RFC 8628 device codes and
/// CIBA backchannel requests) so late client polls still receive
/// `expired_token` instead of `invalid_grant`.
const DECOUPLED_GRANT_RETENTION: Duration = Duration::days(1);

/// Ephemeral tables whose rows have zero meaning after `expires_at <= now`,
/// each backed by an `expires_at` index.
const IMMEDIATE_EXPIRY_TABLES: &[&str] = &[
    "hekatekey_authorization_codes",
    "hekatekey_pushed_requests",
    "hekatekey_interactions",
    "hekatekey_logout_requests",
    "hekatekey_mfa_challenges",
    "hekatekey_webauthn_challenges",
    "hekatekey_rate_limits",
    "hekatekey_revoked_access_tokens",
    "hekatekey_seen_jtis",
    "hekatekey_token_lineage",
    "hekatekey_jwt_replay",
    "hekatekey_broker_auth_states",
    "hekatekey_saml_auth_requests",
];

/// Decoupled-grant tables kept for [`DECOUPLED_GRANT_RETENTION`] past
/// `expires_at`, each backed by an `expires_at` index.
const RETAINED_GRANT_TABLES: &[&str] = &[
    "hekatekey_device_authorizations",
    "hekatekey_backchannel_requests",
];

/// PostgreSQL implementation of [`StoragePruner`].
#[derive(Clone, Debug)]
pub struct PgPruner {
    pool: PgPool,
    batch_limit: i64,
}

impl PgPruner {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            batch_limit: DEFAULT_BATCH_LIMIT,
        }
    }

    pub fn with_batch_limit(pool: PgPool, batch_limit: i64) -> Self {
        Self {
            pool,
            batch_limit: batch_limit.max(1),
        }
    }

    async fn prune_table(&self, table: &str, cutoff: DateTime<Utc>) -> Result<u64, Error> {
        let sql = format!(
            "DELETE FROM {table} WHERE ctid IN \
             (SELECT ctid FROM {table} WHERE expires_at <= $1 LIMIT $2)"
        );
        let result = sqlx::query(&sql)
            .bind(cutoff)
            .bind(self.batch_limit)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Database(format!("pruning {table}: {e}")))?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl StoragePruner for PgPruner {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error> {
        let mut total_deleted = 0u64;
        for table in IMMEDIATE_EXPIRY_TABLES {
            total_deleted = total_deleted.saturating_add(self.prune_table(table, now).await?);
        }
        let grant_cutoff = now - DECOUPLED_GRANT_RETENTION;
        for table in RETAINED_GRANT_TABLES {
            total_deleted =
                total_deleted.saturating_add(self.prune_table(table, grant_cutoff).await?);
        }
        Ok(PruneReport { total_deleted })
    }
}
