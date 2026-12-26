//! Unified background TTL / garbage-collection pruner for PostgreSQL.
//!
//! Deletes expired and settled rows from ephemeral and lifecycle tables in
//! bounded batches so a single pass never holds long locks or causes WAL
//! spikes even after extended downtime. A transaction-scoped PostgreSQL
//! advisory lock ensures that at most one active-active replica executes a
//! prune pass at a time (compatible with PgBouncer transaction pooling).

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{PruneReport, StoragePruner};
use sqlx::{PgPool, Postgres, Transaction};

/// Maximum rows deleted per table in a single pass.
pub const DEFAULT_BATCH_LIMIT: i64 = 10_000;

/// Retention grace period for decoupled grants (RFC 8628 device codes and
/// CIBA backchannel requests) so late client polls still receive
/// `expired_token` instead of `invalid_grant`.
const DECOUPLED_GRANT_RETENTION: Duration = Duration::days(1);

/// Retention grace period for password resets: `count_password_resets_since`
/// enforces a 24-hour per-account cap on `created_at`, so keeping resets for
/// 2 days guarantees rate-cap counts are never under-counted.
const PASSWORD_RESET_RETENTION: Duration = Duration::days(2);

/// Retention grace period for expired, revoked, or accepted invitations.
const INVITATION_RETENTION: Duration = Duration::days(30);

/// Retention grace period for expired or revoked sessions and refresh-token
/// families before cleanup.
const SESSION_AND_REFRESH_RETENTION: Duration = Duration::days(7);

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
    /// Transaction-scoped advisory lock key (`"HEKATEPR"` in ASCII) used to
    /// coordinate prune passes across active-active replicas.
    pub const LOCK_KEY: i64 = 0x4845_4B41_5445_5052;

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

    async fn prune_table(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        table: &str,
        cutoff: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let sql = format!(
            "DELETE FROM {table} WHERE ctid IN \
             (SELECT ctid FROM {table} WHERE expires_at <= $1 LIMIT $2)"
        );
        self.prune_query(tx, table, &sql, cutoff).await
    }

    async fn prune_query(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        label: &str,
        sql: &str,
        cutoff: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let result = sqlx::query(sql)
            .bind(cutoff)
            .bind(self.batch_limit)
            .execute(&mut **tx)
            .await
            .map_err(|e| Error::Database(format!("pruning {label}: {e}")))?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl StoragePruner for PgPruner {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Database(format!("starting prune transaction: {e}")))?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(Self::LOCK_KEY)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| Error::Database(format!("acquiring prune advisory lock: {e}")))?;
        if !acquired {
            let _ = tx.rollback().await;
            return Ok(PruneReport { total_deleted: 0 });
        }

        let mut total_deleted = 0u64;
        for table in IMMEDIATE_EXPIRY_TABLES {
            total_deleted =
                total_deleted.saturating_add(self.prune_table(&mut tx, table, now).await?);
        }
        let grant_cutoff = now - DECOUPLED_GRANT_RETENTION;
        for table in RETAINED_GRANT_TABLES {
            total_deleted =
                total_deleted.saturating_add(self.prune_table(&mut tx, table, grant_cutoff).await?);
        }

        // Password resets: keep for 2 days so 24h per-account request caps remain exact.
        let reset_cutoff = now - PASSWORD_RESET_RETENTION;
        total_deleted = total_deleted.saturating_add(
            self.prune_query(
                &mut tx,
                "hekatekey_password_resets",
                "DELETE FROM hekatekey_password_resets WHERE ctid IN \
                 (SELECT ctid FROM hekatekey_password_resets \
                  WHERE expires_at <= $1 AND created_at <= $1 LIMIT $2)",
                reset_cutoff,
            )
            .await?,
        );

        // Invitations: expired, revoked, or accepted beyond the retention window.
        let invitation_cutoff = now - INVITATION_RETENTION;
        total_deleted = total_deleted.saturating_add(
            self.prune_query(
                &mut tx,
                "hekatekey_invitations",
                "DELETE FROM hekatekey_invitations WHERE ctid IN \
                 (SELECT ctid FROM hekatekey_invitations \
                  WHERE expires_at <= $1 \
                     OR (revoked_at IS NOT NULL AND revoked_at <= $1) \
                     OR (accepted_at IS NOT NULL AND accepted_at <= $1) \
                  LIMIT $2)",
                invitation_cutoff,
            )
            .await?,
        );

        // Refresh-token families (cascades to hekatekey_refresh_tokens) MUST be
        // pruned BEFORE sessions so dead families release their session rows,
        // while live offline_access families keep their parent session intact.
        let lifecycle_cutoff = now - SESSION_AND_REFRESH_RETENTION;
        total_deleted = total_deleted.saturating_add(
            self.prune_query(
                &mut tx,
                "hekatekey_refresh_families",
                "DELETE FROM hekatekey_refresh_families WHERE ctid IN \
                 (SELECT f.ctid FROM hekatekey_refresh_families f \
                  WHERE f.absolute_expires_at <= $1 \
                     OR (f.revoked_at IS NOT NULL AND f.revoked_at <= $1) \
                     OR (f.created_at <= $1 \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM hekatekey_refresh_tokens rt \
                             WHERE rt.family_id = f.family_id \
                               AND rt.idle_expires_at > $1 \
                         )) \
                  LIMIT $2)",
                lifecycle_cutoff,
            )
            .await?,
        );

        // Drop stale session-client records of sessions that naturally expired
        // past retention so pruning the session row never triggers spurious
        // back-channel logout notices.
        total_deleted = total_deleted.saturating_add(
            self.prune_query(
                &mut tx,
                "hekatekey_session_clients",
                "DELETE FROM hekatekey_session_clients WHERE ctid IN \
                 (SELECT sc.ctid FROM hekatekey_session_clients sc \
                  JOIN hekatekey_sessions s ON s.session_id = sc.session_id \
                  WHERE sc.ended_at IS NULL \
                    AND s.revoked_at IS NULL \
                    AND s.expires_at <= $1 \
                  LIMIT $2)",
                lifecycle_cutoff,
            )
            .await?,
        );

        // Sessions: only prune rows that no longer back any refresh family or
        // unhandled back-channel logout grant.
        total_deleted = total_deleted.saturating_add(
            self.prune_query(
                &mut tx,
                "hekatekey_sessions",
                "DELETE FROM hekatekey_sessions WHERE ctid IN \
                 (SELECT s.ctid FROM hekatekey_sessions s \
                  WHERE (s.expires_at <= $1 \
                         OR (s.revoked_at IS NOT NULL AND s.revoked_at <= $1)) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM hekatekey_refresh_families f \
                        WHERE f.session_id = s.session_id \
                    ) \
                    AND NOT EXISTS ( \
                        SELECT 1 FROM hekatekey_session_clients sc \
                        WHERE sc.session_id = s.session_id \
                          AND sc.ended_at IS NULL \
                    ) \
                  LIMIT $2)",
                lifecycle_cutoff,
            )
            .await?,
        );

        tx.commit()
            .await
            .map_err(|e| Error::Database(format!("committing prune transaction: {e}")))?;
        Ok(PruneReport { total_deleted })
    }
}
