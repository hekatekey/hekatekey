//! Decoupled grants: [`PgDeviceAuthorizationStore`] (RFC 8628, implements
//! [`hekatekey_identity::device::DeviceAuthorizationStore`]) and
//! [`PgBackchannelStore`] (CIBA, implements
//! [`hekatekey_identity::backchannel::BackchannelStore`]).
//!
//! Every state change is one conditional `UPDATE ... RETURNING`, so of two
//! racing callers exactly one wins: one approval or denial per request,
//! one token issuance per approval. A poll is read and recorded in one
//! transaction holding the row lock, so the timing decision (`slow_down`)
//! is made against the poll before it, never a concurrent one.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::backchannel::{
    BackchannelDelivery, BackchannelParameters, BackchannelPoll, BackchannelRequest,
    BackchannelStatus, BackchannelStore, DeliveryMode, NewBackchannelRequest,
};
use hekatekey_identity::device::{
    poll_decision, ApprovedGrant, DeviceAuthorization, DeviceAuthorizationStore, DevicePoll,
    DeviceRequest, DeviceStatus, NewDeviceAuthorization, PollDecision,
};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// The tables. Run by [`crate::schema::migrate`] after the core schema.
/// Same rules as that file: idempotent statements, no `;` inside one.
pub const MIGRATIONS: &str = r#"
-- ── Device Authorization Grant (RFC 8628) ─────────────────────────────
-- One row per device authorization, by the SHA-256 of its device code
-- (never the code). user_code is normalized (no dash, upper case) and
-- unique while the row exists; rows are purged a day after they expire.
-- request: what the device asked for; grant_data: what the user approved.
CREATE TABLE IF NOT EXISTS hekatekey_device_authorizations (
    device_code_hash  TEXT        PRIMARY KEY,
    user_code         TEXT        NOT NULL,
    client_id         TEXT        NOT NULL,
    org_id            UUID        REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    request           JSONB       NOT NULL,
    status            TEXT        NOT NULL DEFAULT 'pending',
    grant_data        JSONB,
    interval_seconds  BIGINT      NOT NULL,
    last_polled_at    TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    decided_at        TIMESTAMPTZ,
    consumed_at       TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_device_authorizations_user_code_idx
    ON hekatekey_device_authorizations (user_code);

CREATE INDEX IF NOT EXISTS hekatekey_device_authorizations_expires_at_idx
    ON hekatekey_device_authorizations (expires_at);

-- ── CIBA backchannel authentication requests ───────────────────────────
-- By the SHA-256 of auth_req_id (the client's handle); approval_id is the
-- user's handle (the /approve/{id} page, the inbox). notification_token is
-- the client_notification_token sealed under the root key.
CREATE TABLE IF NOT EXISTS hekatekey_backchannel_requests (
    auth_req_id_hash       TEXT        PRIMARY KEY,
    approval_id            UUID        NOT NULL UNIQUE,
    client_id              TEXT        NOT NULL,
    org_id                 UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id                UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    agent_id               UUID,
    delivery_mode          TEXT        NOT NULL,
    notification_endpoint  TEXT,
    notification_token     JSONB,
    parameters             JSONB       NOT NULL,
    status                 TEXT        NOT NULL DEFAULT 'pending',
    grant_data             JSONB,
    csrf                   TEXT        NOT NULL,
    interval_seconds       BIGINT      NOT NULL,
    last_polled_at         TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at             TIMESTAMPTZ NOT NULL,
    decided_at             TIMESTAMPTZ,
    consumed_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_backchannel_requests_user_idx
    ON hekatekey_backchannel_requests (user_id, created_at)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS hekatekey_backchannel_requests_expires_at_idx
    ON hekatekey_backchannel_requests (expires_at);

ALTER TABLE hekatekey_backchannel_requests
    ADD COLUMN IF NOT EXISTS delivery_status TEXT;

ALTER TABLE hekatekey_backchannel_requests
    ADD COLUMN IF NOT EXISTS delivery_attempts INTEGER NOT NULL DEFAULT 0;

ALTER TABLE hekatekey_backchannel_requests
    ADD COLUMN IF NOT EXISTS delivery_next_attempt_at TIMESTAMPTZ;

ALTER TABLE hekatekey_backchannel_requests
    ADD COLUMN IF NOT EXISTS delivery_leased_until TIMESTAMPTZ;

ALTER TABLE hekatekey_backchannel_requests
    ADD COLUMN IF NOT EXISTS delivery_last_error TEXT;

CREATE INDEX IF NOT EXISTS hekatekey_backchannel_requests_delivery_due_idx
    ON hekatekey_backchannel_requests (delivery_next_attempt_at)
    WHERE delivery_status = 'pending';
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// How long a decided or expired row is kept (so a late poll still reads
/// `expired_token` or `access_denied` rather than `invalid_grant`).
fn retention() -> Duration {
    Duration::days(1)
}

// ── device authorizations ────────────────────────────────────────────────

pub struct PgDeviceAuthorizationStore {
    pool: PgPool,
}

impl PgDeviceAuthorizationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const DEVICE_COLUMNS: &str = "device_code_hash, user_code, client_id, request, status, \
     grant_data, interval_seconds, last_polled_at, created_at, expires_at";

fn device_from_row(row: &sqlx::postgres::PgRow) -> Result<DeviceAuthorization, Error> {
    let Json(request): Json<DeviceRequest> = row.try_get("request").map_err(db_err)?;
    let grant: Option<Json<ApprovedGrant>> = row.try_get("grant_data").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    Ok(DeviceAuthorization {
        device_code_hash: row.try_get("device_code_hash").map_err(db_err)?,
        user_code: row.try_get("user_code").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        request,
        status: DeviceStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("unknown device status {status}")))?,
        grant: grant.map(|Json(grant)| grant),
        interval_seconds: row.try_get("interval_seconds").map_err(db_err)?,
        last_polled_at: row.try_get("last_polled_at").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
    })
}

#[async_trait]
impl DeviceAuthorizationStore for PgDeviceAuthorizationStore {
    #[tracing::instrument(skip_all, fields(client_id = %new.client_id))]
    async fn create(&self, new: NewDeviceAuthorization) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_device_authorizations WHERE expires_at < $1")
            .bind(Utc::now() - retention())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        let inserted = sqlx::query(
            "INSERT INTO hekatekey_device_authorizations \
                (device_code_hash, user_code, client_id, org_id, request, interval_seconds, \
                 expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&new.device_code_hash)
        .bind(&new.user_code)
        .bind(&new.client_id)
        .bind(new.org_id)
        .bind(Json(&new.request))
        .bind(new.interval_seconds)
        .bind(new.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if inserted.rows_affected() == 0 {
            return Err(Error::invalid("user_code", "this user code is taken"));
        }
        Ok(())
    }

    async fn find_pending_by_user_code(
        &self,
        user_code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceAuthorization>, Error> {
        sqlx::query(&format!(
            "SELECT {DEVICE_COLUMNS} FROM hekatekey_device_authorizations \
             WHERE user_code = $1 AND status = 'pending' AND expires_at > $2"
        ))
        .bind(user_code)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(device_from_row)
        .transpose()
    }

    async fn get(&self, device_code_hash: &str) -> Result<Option<DeviceAuthorization>, Error> {
        sqlx::query(&format!(
            "SELECT {DEVICE_COLUMNS} FROM hekatekey_device_authorizations \
             WHERE device_code_hash = $1"
        ))
        .bind(device_code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(device_from_row)
        .transpose()
    }

    async fn poll(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<DevicePoll, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {DEVICE_COLUMNS} FROM hekatekey_device_authorizations \
             WHERE device_code_hash = $1 FOR UPDATE"
        ))
        .bind(device_code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(DevicePoll::Unknown);
        };
        let authorization = device_from_row(&row)?;
        let decision = poll_decision(
            authorization.last_polled_at,
            authorization.interval_seconds,
            now,
        );
        let interval = match decision {
            PollDecision::SlowDown { interval } => interval,
            PollDecision::OnTime => authorization.interval_seconds,
        };
        sqlx::query(
            "UPDATE hekatekey_device_authorizations \
             SET last_polled_at = $2, interval_seconds = $3 WHERE device_code_hash = $1",
        )
        .bind(device_code_hash)
        .bind(now)
        .bind(interval)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(DevicePoll::Found {
            authorization: Box::new(authorization),
            decision,
        })
    }

    async fn approve(
        &self,
        device_code_hash: &str,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_device_authorizations \
             SET status = 'approved', grant_data = $2, decided_at = $3 \
             WHERE device_code_hash = $1 AND status = 'pending' AND expires_at > $3",
        )
        .bind(device_code_hash)
        .bind(Json(grant))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn deny(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_device_authorizations SET status = 'denied', decided_at = $2 \
             WHERE device_code_hash = $1 AND status = 'pending'",
        )
        .bind(device_code_hash)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn consume(
        &self,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_device_authorizations SET status = 'consumed', consumed_at = $2 \
             WHERE device_code_hash = $1 AND status = 'approved' AND expires_at > $2 \
             RETURNING grant_data",
        )
        .bind(device_code_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        match row {
            None => Ok(None),
            Some(row) => {
                let grant: Option<Json<ApprovedGrant>> =
                    row.try_get("grant_data").map_err(db_err)?;
                Ok(grant.map(|Json(grant)| grant))
            }
        }
    }
}

// ── backchannel requests ─────────────────────────────────────────────────

pub struct PgBackchannelStore {
    pool: PgPool,
}

impl PgBackchannelStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

const BACKCHANNEL_COLUMNS: &str = "auth_req_id_hash, approval_id, client_id, org_id, user_id, \
     agent_id, delivery_mode, notification_endpoint, notification_token, parameters, status, \
     grant_data, csrf, interval_seconds, last_polled_at, created_at, expires_at, decided_at";

fn backchannel_from_row(row: &sqlx::postgres::PgRow) -> Result<BackchannelRequest, Error> {
    let Json(parameters): Json<BackchannelParameters> =
        row.try_get("parameters").map_err(db_err)?;
    let grant: Option<Json<ApprovedGrant>> = row.try_get("grant_data").map_err(db_err)?;
    let token: Option<Json<Value>> = row.try_get("notification_token").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    let mode: String = row.try_get("delivery_mode").map_err(db_err)?;
    Ok(BackchannelRequest {
        auth_req_id_hash: row.try_get("auth_req_id_hash").map_err(db_err)?,
        approval_id: row.try_get("approval_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        agent_id: row.try_get("agent_id").map_err(db_err)?,
        delivery_mode: DeliveryMode::parse(&mode)
            .ok_or_else(|| Error::Internal(format!("unknown delivery mode {mode}")))?,
        notification_endpoint: row.try_get("notification_endpoint").map_err(db_err)?,
        notification_token_sealed: token.map(|Json(token)| token),
        parameters,
        status: BackchannelStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("unknown backchannel status {status}")))?,
        grant: grant.map(|Json(grant)| grant),
        csrf: row.try_get("csrf").map_err(db_err)?,
        interval_seconds: row.try_get("interval_seconds").map_err(db_err)?,
        last_polled_at: row.try_get("last_polled_at").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        decided_at: row.try_get("decided_at").map_err(db_err)?,
    })
}

#[async_trait]
impl BackchannelStore for PgBackchannelStore {
    #[tracing::instrument(skip_all, fields(client_id = %new.client_id))]
    async fn create(&self, new: NewBackchannelRequest) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_backchannel_requests WHERE expires_at < $1")
            .bind(Utc::now() - retention())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_backchannel_requests \
                (auth_req_id_hash, approval_id, client_id, org_id, user_id, agent_id, \
                 delivery_mode, notification_endpoint, notification_token, parameters, csrf, \
                 interval_seconds, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&new.auth_req_id_hash)
        .bind(new.approval_id)
        .bind(&new.client_id)
        .bind(new.org_id)
        .bind(new.user_id)
        .bind(new.agent_id)
        .bind(new.delivery_mode.as_str())
        .bind(&new.notification_endpoint)
        .bind(new.notification_token_sealed.as_ref().map(Json))
        .bind(Json(&new.parameters))
        .bind(&new.csrf)
        .bind(new.interval_seconds)
        .bind(new.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn get(&self, auth_req_id_hash: &str) -> Result<Option<BackchannelRequest>, Error> {
        sqlx::query(&format!(
            "SELECT {BACKCHANNEL_COLUMNS} FROM hekatekey_backchannel_requests \
             WHERE auth_req_id_hash = $1"
        ))
        .bind(auth_req_id_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(backchannel_from_row)
        .transpose()
    }

    async fn get_by_approval(
        &self,
        approval_id: Uuid,
    ) -> Result<Option<BackchannelRequest>, Error> {
        sqlx::query(&format!(
            "SELECT {BACKCHANNEL_COLUMNS} FROM hekatekey_backchannel_requests \
             WHERE approval_id = $1"
        ))
        .bind(approval_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(backchannel_from_row)
        .transpose()
    }

    async fn pending_for_user(
        &self,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Vec<BackchannelRequest>, Error> {
        sqlx::query(&format!(
            "SELECT {BACKCHANNEL_COLUMNS} FROM hekatekey_backchannel_requests \
             WHERE user_id = $1 AND status = 'pending' AND expires_at > $2 \
             ORDER BY created_at DESC LIMIT 100"
        ))
        .bind(user_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .iter()
        .map(backchannel_from_row)
        .collect()
    }

    async fn poll(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<BackchannelPoll, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {BACKCHANNEL_COLUMNS} FROM hekatekey_backchannel_requests \
             WHERE auth_req_id_hash = $1 FOR UPDATE"
        ))
        .bind(auth_req_id_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        else {
            return Ok(BackchannelPoll::Unknown);
        };
        let request = backchannel_from_row(&row)?;
        let decision = poll_decision(request.last_polled_at, request.interval_seconds, now);
        let interval = match decision {
            PollDecision::SlowDown { interval } => interval,
            PollDecision::OnTime => request.interval_seconds,
        };
        sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET last_polled_at = $2, interval_seconds = $3 WHERE auth_req_id_hash = $1",
        )
        .bind(auth_req_id_hash)
        .bind(now)
        .bind(interval)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(BackchannelPoll::Found {
            request: Box::new(request),
            decision,
        })
    }

    async fn approve(
        &self,
        approval_id: Uuid,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET status = 'approved', \
                 grant_data = $2, \
                 decided_at = $3, \
                 delivery_status = CASE WHEN delivery_mode IN ('ping', 'push') THEN 'pending' ELSE NULL END, \
                 delivery_attempts = 0, \
                 delivery_next_attempt_at = CASE WHEN delivery_mode IN ('ping', 'push') THEN $3 ELSE NULL END, \
                 delivery_leased_until = NULL, \
                 delivery_last_error = NULL \
             WHERE approval_id = $1 AND status = 'pending' AND expires_at > $3",
        )
        .bind(approval_id)
        .bind(Json(grant))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn deny(&self, approval_id: Uuid, now: DateTime<Utc>) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET status = 'denied', \
                 decided_at = $2, \
                 delivery_status = CASE WHEN delivery_mode IN ('ping', 'push') THEN 'pending' ELSE NULL END, \
                 delivery_attempts = 0, \
                 delivery_next_attempt_at = CASE WHEN delivery_mode IN ('ping', 'push') THEN $2 ELSE NULL END, \
                 delivery_leased_until = NULL, \
                 delivery_last_error = NULL \
             WHERE approval_id = $1 AND status = 'pending' AND expires_at > $2",
        )
        .bind(approval_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn consume(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_backchannel_requests SET status = 'consumed', consumed_at = $2 \
             WHERE auth_req_id_hash = $1 AND status = 'approved' AND expires_at > $2 \
             RETURNING grant_data",
        )
        .bind(auth_req_id_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        match row {
            None => Ok(None),
            Some(row) => {
                let grant: Option<Json<ApprovedGrant>> =
                    row.try_get("grant_data").map_err(db_err)?;
                Ok(grant.map(|Json(grant)| grant))
            }
        }
    }

    async fn claim_pending_deliveries(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
        only_approval: Option<Uuid>,
    ) -> Result<Vec<BackchannelDelivery>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "WITH due AS ( \
                 SELECT auth_req_id_hash \
                 FROM hekatekey_backchannel_requests \
                 WHERE delivery_status = 'pending' \
                   AND status IN ('approved', 'denied') \
                   AND expires_at > $1 \
                   AND delivery_next_attempt_at <= $1 \
                   AND (delivery_leased_until IS NULL OR delivery_leased_until <= $1) \
                   AND ($4::uuid IS NULL OR approval_id = $4) \
                 ORDER BY delivery_next_attempt_at ASC \
                 LIMIT $3 \
                 FOR UPDATE SKIP LOCKED \
             ) \
             UPDATE hekatekey_backchannel_requests r \
             SET delivery_leased_until = $2 \
             FROM due \
             WHERE r.auth_req_id_hash = due.auth_req_id_hash \
             RETURNING r.auth_req_id_hash, r.approval_id, r.client_id, r.org_id, r.user_id, \
                       r.agent_id, r.delivery_mode, r.notification_endpoint, r.notification_token, \
                       r.parameters, r.status, r.grant_data, r.csrf, r.interval_seconds, \
                       r.last_polled_at, r.created_at, r.expires_at, r.decided_at, \
                       r.delivery_attempts",
        )
        .bind(now)
        .bind(now + lease)
        .bind(i64::from(limit))
        .bind(only_approval)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| {
                let request = backchannel_from_row(row)?;
                let attempts: i32 = row.try_get("delivery_attempts").map_err(db_err)?;
                Ok(BackchannelDelivery {
                    request,
                    attempts: u32::try_from(attempts.max(0)).unwrap_or(0),
                })
            })
            .collect()
    }

    async fn complete_delivery(
        &self,
        auth_req_id_hash: &str,
        now: DateTime<Utc>,
        consume: bool,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET delivery_status = 'delivered', \
                 delivery_leased_until = NULL, \
                 delivery_last_error = NULL, \
                 status = CASE WHEN $3 AND status = 'approved' THEN 'consumed' ELSE status END, \
                 consumed_at = CASE WHEN $3 AND status = 'approved' THEN $2 ELSE consumed_at END \
             WHERE auth_req_id_hash = $1",
        )
        .bind(auth_req_id_hash)
        .bind(now)
        .bind(consume)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn retry_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        next_attempt_at: DateTime<Utc>,
        error: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET delivery_status = 'pending', \
                 delivery_attempts = $2, \
                 delivery_next_attempt_at = $3, \
                 delivery_leased_until = NULL, \
                 delivery_last_error = $4 \
             WHERE auth_req_id_hash = $1 AND delivery_status = 'pending'",
        )
        .bind(auth_req_id_hash)
        .bind(i32::try_from(attempts).unwrap_or(i32::MAX))
        .bind(next_attempt_at)
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn fail_delivery(
        &self,
        auth_req_id_hash: &str,
        attempts: u32,
        error: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_backchannel_requests \
             SET delivery_status = 'failed', \
                 delivery_attempts = $2, \
                 delivery_leased_until = NULL, \
                 delivery_last_error = $3 \
             WHERE auth_req_id_hash = $1 AND delivery_status = 'pending'",
        )
        .bind(auth_req_id_hash)
        .bind(i32::try_from(attempts).unwrap_or(i32::MAX))
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}
