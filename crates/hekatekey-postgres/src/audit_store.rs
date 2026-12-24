//! [`PgAuditStore`] — implements [`hekatekey_identity::audit::AuditStore`]
//! against `hekatekey_audit_events` (see `schema.rs`, including the
//! rule that turns any `UPDATE` of that table into a no-op).
//!
//! [`list`](PgAuditStore::list) is keyset-paginated on
//! `(created_at, event_id)` descending — the same order the table's indexes
//! are built in — and every filter is a bound parameter in one static
//! statement (`$n IS NULL OR column = $n`), so there is no query text
//! assembled from caller input.

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::audit::{
    sanitize_metadata, AuditCursor, AuditEvent, AuditEventType, AuditPage, AuditQuery, AuditStore,
    NewAuditEvent,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgAuditStore {
    pool: PgPool,
}

impl PgAuditStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const COLUMNS: &str = "event_id, event_type, org_id, actor_user_id, actor_client_id, \
                       target_user_id, ip, user_agent, metadata, created_at";

fn event_from_row(row: &sqlx::postgres::PgRow) -> Result<AuditEvent, Error> {
    let raw_type: String = row.try_get("event_type").map_err(db_err)?;
    let event_type = AuditEventType::parse(&raw_type).ok_or_else(|| {
        Error::Internal(format!("unknown audit event type in storage: {raw_type}"))
    })?;
    Ok(AuditEvent {
        event_id: row.try_get("event_id").map_err(db_err)?,
        event_type,
        org_id: row.try_get("org_id").map_err(db_err)?,
        actor_user_id: row.try_get("actor_user_id").map_err(db_err)?,
        actor_client_id: row.try_get("actor_client_id").map_err(db_err)?,
        target_user_id: row.try_get("target_user_id").map_err(db_err)?,
        ip: row.try_get("ip").map_err(db_err)?,
        user_agent: row.try_get("user_agent").map_err(db_err)?,
        metadata: row.try_get("metadata").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

/// Longest `user_agent` kept — the header is caller-controlled and
/// otherwise unbounded (up to the request size limit).
const MAX_USER_AGENT_LEN: usize = 512;

/// Insert `event` through `executor`: the pool, or a transaction whose
/// commit should also commit the event (see
/// `crate::PgRefreshTokenStore::exchange_recording`).
pub(crate) async fn insert_event<'e, E>(
    executor: E,
    event: NewAuditEvent,
) -> Result<AuditEvent, Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let user_agent = event
        .user_agent
        .map(|ua| ua.chars().take(MAX_USER_AGENT_LEN).collect::<String>());
    let row = sqlx::query(&format!(
        "INSERT INTO hekatekey_audit_events \
            (event_id, event_type, org_id, actor_user_id, actor_client_id, target_user_id, \
             ip, user_agent, metadata, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         RETURNING {COLUMNS}"
    ))
    .bind(Uuid::now_v7())
    .bind(event.event_type.as_str())
    .bind(event.org_id)
    .bind(event.actor_user_id)
    .bind(event.actor_client_id)
    .bind(event.target_user_id)
    .bind(event.ip)
    .bind(user_agent)
    .bind(sanitize_metadata(event.metadata))
    .bind(event.occurred_at)
    .fetch_one(executor)
    .await
    .map_err(db_err)?;
    event_from_row(&row)
}

#[async_trait]
impl AuditStore for PgAuditStore {
    #[tracing::instrument(skip(self, event), fields(event_type = event.event_type.as_str()))]
    async fn record(&self, event: NewAuditEvent) -> Result<AuditEvent, Error> {
        insert_event(&self.pool, event).await
    }

    #[tracing::instrument(skip(self, query))]
    async fn list(&self, query: &AuditQuery) -> Result<AuditPage, Error> {
        let limit = query.effective_limit();
        // One row past the page tells whether there is a next page without
        // a COUNT.
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_audit_events \
             WHERE ($1::uuid IS NULL OR org_id = $1) \
               AND ($2::uuid IS NULL OR actor_user_id = $2 OR target_user_id = $2) \
               AND ($3::text IS NULL OR event_type = $3) \
               AND ($4::timestamptz IS NULL OR created_at >= $4) \
               AND ($5::timestamptz IS NULL OR created_at < $5) \
               AND ($6::timestamptz IS NULL OR (created_at, event_id) < ($6, $7::uuid)) \
             ORDER BY created_at DESC, event_id DESC \
             LIMIT $8"
        ))
        .bind(query.org_id)
        .bind(query.user_id)
        .bind(query.event_type.map(|event_type| event_type.as_str()))
        .bind(query.since)
        .bind(query.until)
        .bind(query.cursor.map(|cursor| cursor.created_at))
        .bind(query.cursor.map(|cursor| cursor.event_id))
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut events = rows
            .iter()
            .map(event_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if events.len() > limit as usize {
            events.truncate(limit as usize);
            events.last().map(|last| AuditCursor {
                created_at: last.created_at,
                event_id: last.event_id,
            })
        } else {
            None
        };
        Ok(AuditPage {
            events,
            next_cursor,
        })
    }
}
