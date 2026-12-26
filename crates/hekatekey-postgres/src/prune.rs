//! Unified background TTL / garbage-collection pruner for PostgreSQL.
//!
//! Deletes expired and settled rows from ephemeral and lifecycle tables in
//! bounded, index-backed batches so a single pass never holds long locks or
//! causes WAL spikes even after extended downtime. A transaction-scoped
//! PostgreSQL advisory lock coordinates passes across active-active replicas
//! (compatible with PgBouncer transaction pooling), while each bounded
//! `DELETE` commits independently so row locks are released immediately and
//! an error on one table never rolls back prior tables.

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

struct PruneStep {
    label: &'static str,
    sql: String,
    cutoff: DateTime<Utc>,
}

fn build_steps(now: DateTime<Utc>) -> Vec<PruneStep> {
    let mut steps =
        Vec::with_capacity(IMMEDIATE_EXPIRY_TABLES.len() + RETAINED_GRANT_TABLES.len() + 10);
    for table in IMMEDIATE_EXPIRY_TABLES {
        steps.push(PruneStep {
            label: table,
            sql: format!(
                "DELETE FROM {table} WHERE ctid IN \
                 (SELECT ctid FROM {table} WHERE expires_at <= $1 LIMIT $2)"
            ),
            cutoff: now,
        });
    }
    let grant_cutoff = now - DECOUPLED_GRANT_RETENTION;
    for table in RETAINED_GRANT_TABLES {
        steps.push(PruneStep {
            label: table,
            sql: format!(
                "DELETE FROM {table} WHERE ctid IN \
                 (SELECT ctid FROM {table} WHERE expires_at <= $1 LIMIT $2)"
            ),
            cutoff: grant_cutoff,
        });
    }

    // Password resets: keep for 2 days so 24h per-account request caps stay exact.
    let reset_cutoff = now - PASSWORD_RESET_RETENTION;
    steps.push(PruneStep {
        label: "hekatekey_password_resets",
        sql: "DELETE FROM hekatekey_password_resets WHERE ctid IN \
              (SELECT ctid FROM hekatekey_password_resets \
               WHERE expires_at <= $1 AND created_at <= $1 LIMIT $2)"
            .to_string(),
        cutoff: reset_cutoff,
    });

    // Invitations: split per-index so each query uses its own index without OR scans.
    let invitation_cutoff = now - INVITATION_RETENTION;
    for (label, sql) in [
        (
            "hekatekey_invitations (expired)",
            "DELETE FROM hekatekey_invitations WHERE ctid IN \
             (SELECT ctid FROM hekatekey_invitations WHERE expires_at <= $1 LIMIT $2)",
        ),
        (
            "hekatekey_invitations (revoked)",
            "DELETE FROM hekatekey_invitations WHERE ctid IN \
             (SELECT ctid FROM hekatekey_invitations \
              WHERE revoked_at IS NOT NULL AND revoked_at <= $1 LIMIT $2)",
        ),
        (
            "hekatekey_invitations (accepted)",
            "DELETE FROM hekatekey_invitations WHERE ctid IN \
             (SELECT ctid FROM hekatekey_invitations \
              WHERE accepted_at IS NOT NULL AND accepted_at <= $1 LIMIT $2)",
        ),
    ] {
        steps.push(PruneStep {
            label,
            sql: sql.to_string(),
            cutoff: invitation_cutoff,
        });
    }

    // Refresh-token families (cascades to hekatekey_refresh_tokens) MUST be
    // pruned BEFORE sessions so dead families release their session rows,
    // while live offline_access families keep their parent session intact.
    let lifecycle_cutoff = now - SESSION_AND_REFRESH_RETENTION;
    for (label, sql) in [
        (
            "hekatekey_refresh_families (expired)",
            "DELETE FROM hekatekey_refresh_families WHERE ctid IN \
             (SELECT ctid FROM hekatekey_refresh_families \
              WHERE absolute_expires_at <= $1 LIMIT $2)",
        ),
        (
            "hekatekey_refresh_families (revoked)",
            "DELETE FROM hekatekey_refresh_families WHERE ctid IN \
             (SELECT ctid FROM hekatekey_refresh_families \
              WHERE revoked_at IS NOT NULL AND revoked_at <= $1 LIMIT $2)",
        ),
        (
            "hekatekey_refresh_families (idle)",
            "DELETE FROM hekatekey_refresh_families WHERE ctid IN \
             (SELECT f.ctid FROM hekatekey_refresh_families f \
              WHERE f.created_at <= $1 \
                AND NOT EXISTS ( \
                    SELECT 1 FROM hekatekey_refresh_tokens rt \
                    WHERE rt.family_id = f.family_id \
                      AND rt.idle_expires_at > $1 \
                ) \
              LIMIT $2)",
        ),
    ] {
        steps.push(PruneStep {
            label,
            sql: sql.to_string(),
            cutoff: lifecycle_cutoff,
        });
    }

    // Drop stale session-client records of sessions that naturally expired
    // past retention so pruning the session row never triggers spurious
    // back-channel logout notices.
    steps.push(PruneStep {
        label: "hekatekey_session_clients",
        sql: "DELETE FROM hekatekey_session_clients WHERE ctid IN \
              (SELECT sc.ctid FROM hekatekey_session_clients sc \
               JOIN hekatekey_sessions s ON s.session_id = sc.session_id \
               WHERE sc.ended_at IS NULL \
                 AND s.revoked_at IS NULL \
                 AND s.expires_at <= $1 \
               LIMIT $2)"
            .to_string(),
        cutoff: lifecycle_cutoff,
    });

    // Sessions: split per-index; only prune rows that no longer back any
    // refresh family or unhandled back-channel logout grant.
    for (label, sql) in [
        (
            "hekatekey_sessions (expired)",
            "DELETE FROM hekatekey_sessions WHERE ctid IN \
             (SELECT s.ctid FROM hekatekey_sessions s \
              WHERE s.expires_at <= $1 \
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
        ),
        (
            "hekatekey_sessions (revoked)",
            "DELETE FROM hekatekey_sessions WHERE ctid IN \
             (SELECT s.ctid FROM hekatekey_sessions s \
              WHERE s.revoked_at IS NOT NULL \
                AND s.revoked_at <= $1 \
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
        ),
    ] {
        steps.push(PruneStep {
            label,
            sql: sql.to_string(),
            cutoff: lifecycle_cutoff,
        });
    }

    steps
}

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

    /// Standard multi-connection path: keep one minimal transaction solely for
    /// the transaction-scoped advisory lock and run each bounded `DELETE` in
    /// autocommit on the pool so row locks release immediately and an error on
    /// a later table never rolls back prior tables.
    async fn run_with_dedicated_lock(&self, steps: &[PruneStep]) -> Result<PruneReport, Error> {
        let mut lock_tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Database(format!("starting prune lock transaction: {e}")))?;
        // This transaction only waits, for as long as the deletes take: a
        // timeout the server has for idle ones would give up the lock.
        sqlx::query("SET LOCAL idle_in_transaction_session_timeout = 0")
            .execute(&mut *lock_tx)
            .await
            .map_err(|e| Error::Database(format!("keeping the prune lock: {e}")))?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(Self::LOCK_KEY)
            .fetch_one(&mut *lock_tx)
            .await
            .map_err(|e| Error::Database(format!("acquiring prune advisory lock: {e}")))?;
        if !acquired {
            let _ = lock_tx.rollback().await;
            return Ok(PruneReport { total_deleted: 0 });
        }

        let mut total_deleted = 0u64;
        let mut step_error = None;
        for step in steps {
            match sqlx::query(&step.sql)
                .bind(step.cutoff)
                .bind(self.batch_limit)
                .execute(&self.pool)
                .await
            {
                Ok(result) => {
                    total_deleted = total_deleted.saturating_add(result.rows_affected());
                }
                Err(e) => {
                    step_error = Some(Error::Database(format!("pruning {}: {e}", step.label)));
                    break;
                }
            }
        }

        let _ = lock_tx.rollback().await;
        if let Some(err) = step_error {
            return Err(err);
        }
        Ok(PruneReport { total_deleted })
    }

    /// Single-connection pool fallback: holding a separate lock transaction
    /// would exhaust the 1-connection pool, so each bounded `DELETE` acquires
    /// the transaction-scoped advisory lock and commits on its own.
    async fn run_per_statement_locked(&self, steps: &[PruneStep]) -> Result<PruneReport, Error> {
        let mut total_deleted = 0u64;
        for step in steps {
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
                return Ok(PruneReport { total_deleted });
            }
            let result = sqlx::query(&step.sql)
                .bind(step.cutoff)
                .bind(self.batch_limit)
                .execute(&mut *tx)
                .await
                .map_err(|e| Error::Database(format!("pruning {}: {e}", step.label)))?;
            tx.commit()
                .await
                .map_err(|e| Error::Database(format!("committing prune step: {e}")))?;
            total_deleted = total_deleted.saturating_add(result.rows_affected());
        }
        Ok(PruneReport { total_deleted })
    }
}

#[async_trait]
impl StoragePruner for PgPruner {
    async fn prune_expired(&self, now: DateTime<Utc>) -> Result<PruneReport, Error> {
        let steps = build_steps(now);
        if self.pool.options().get_max_connections() > 1 {
            self.run_with_dedicated_lock(&steps).await
        } else {
            self.run_per_statement_locked(&steps).await
        }
    }
}
