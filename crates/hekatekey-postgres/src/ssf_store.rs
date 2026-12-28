//! The Shared Signals transmitter's storage: [`PgSecurityEventSink`] (the
//! durable outbox every feature emits security events into) and
//! [`PgSsfStore`] (streams, subjects, the per-stream delivery queue and the
//! SET signing keys) — implementing
//! [`hekatekey_identity::security_event::SecurityEventSink`] and
//! [`hekatekey_identity::ssf::store::SsfStore`]. See the latter's module doc
//! comment for the queue's semantics; this file only maps them onto
//! Postgres.
//!
//! Concurrency: fan-out takes outbox rows with `FOR UPDATE SKIP LOCKED`
//! and processes each in the transaction that marks it done, and the push
//! worker leases a stream's head delivery (`lease_until`) — so any number
//! of instances may run the delivery worker at once.

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use hekatekey_identity::ssf::keys::SetSigningKey;
use hekatekey_identity::ssf::store::{
    Delivery, DeliveryMethod, FanOutPlan, NewDelivery, NewStream, SsfStore, StatusActor, Stream,
    StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{EventAliases, StreamSubject, SubjectIdentifier};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// An administrator paused or disabled the stream, so its receiver cannot
/// change its status until an administrator enables it.
pub(crate) const STOPPED_MIGRATIONS: &str = "ALTER TABLE hekatekey_ssf_streams \
     ADD COLUMN IF NOT EXISTS stopped_by_administrator BOOLEAN NOT NULL DEFAULT false";

/// The transmitter's tables. Run by [`crate::schema::migrate`] after the
/// core schema. Same rules as that file: idempotent statements, no `;`
/// inside a statement.
pub const MIGRATIONS: &str = r#"
-- ── Security events (the outbox) ───────────────────────────────────────
-- Every CAEP/RISC event a feature emits, as the JSON form of
-- hekatekey_identity::security_event::SecurityEvent. The delivery worker
-- fans each row out to the matching streams exactly once (processed_at).
-- org_ids is the allow list of organizations whose receivers may learn of
-- the event.
CREATE TABLE IF NOT EXISTS hekatekey_security_events (
    seq           BIGSERIAL   PRIMARY KEY,
    event_id      UUID        NOT NULL UNIQUE,
    event_type    TEXT        NOT NULL,
    org_ids       UUID[]      NOT NULL,
    event         JSONB       NOT NULL,
    occurred_at   TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_security_events_pending_idx
    ON hekatekey_security_events (seq) WHERE processed_at IS NULL;

-- ── Shared Signals streams ─────────────────────────────────────────────
-- One row per stream. receiver_id is the client (API key or OAuth client)
-- that created it, in org_id. The push Authorization header is stored
-- sealed under the key-encryption key, never in clear.
CREATE TABLE IF NOT EXISTS hekatekey_ssf_streams (
    stream_id            TEXT        PRIMARY KEY,
    org_id               UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    receiver_id          UUID        NOT NULL,
    audience             TEXT        NOT NULL,
    events_requested     TEXT[]      NOT NULL,
    events_delivered     TEXT[]      NOT NULL,
    delivery_method      TEXT        NOT NULL CHECK (delivery_method IN ('push', 'poll')),
    endpoint_url         TEXT,
    auth_kek_id          TEXT,
    auth_wrapped_dek     BYTEA,
    auth_dek_nonce       BYTEA,
    auth_ciphertext      BYTEA,
    auth_nonce           BYTEA,
    description          TEXT,
    status               TEXT        NOT NULL DEFAULT 'enabled'
                                     CHECK (status IN ('enabled', 'paused', 'disabled')),
    status_reason        TEXT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_verification_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_ssf_streams_org_idx
    ON hekatekey_ssf_streams (org_id, receiver_id);

-- Subjects a receiver added (included) or removed (NOT included).
-- subject_key is the canonical form (SubjectIdentifier::key).
CREATE TABLE IF NOT EXISTS hekatekey_ssf_stream_subjects (
    stream_id    TEXT        NOT NULL REFERENCES hekatekey_ssf_streams (stream_id) ON DELETE CASCADE,
    subject_key  TEXT        NOT NULL,
    subject      JSONB       NOT NULL,
    included     BOOLEAN     NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (stream_id, subject_key)
);

-- The per-stream delivery queue. A row leaves when the receiver accepts
-- (push) or acknowledges (poll) it. set_jwt is filled once, when first
-- signed, and every retry sends it unchanged.
CREATE TABLE IF NOT EXISTS hekatekey_ssf_deliveries (
    seq              BIGSERIAL   PRIMARY KEY,
    jti              TEXT        NOT NULL UNIQUE,
    stream_id        TEXT        NOT NULL REFERENCES hekatekey_ssf_streams (stream_id) ON DELETE CASCADE,
    event_id         UUID,
    event_type       TEXT        NOT NULL,
    control          BOOLEAN     NOT NULL DEFAULT false,
    claims           JSONB       NOT NULL,
    set_jwt          TEXT,
    status           TEXT        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'failed')),
    attempts         INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until      TIMESTAMPTZ,
    last_error       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (stream_id, event_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_ssf_deliveries_pending_idx
    ON hekatekey_ssf_deliveries (stream_id, seq) WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS hekatekey_ssf_deliveries_unsigned_idx
    ON hekatekey_ssf_deliveries (seq) WHERE set_jwt IS NULL AND status = 'pending';

-- SET signing keys (RS256), apart from the access-token keys. The private
-- half is sealed like a token signing key's and destroyed on rotation.
CREATE TABLE IF NOT EXISTS hekatekey_ssf_signing_keys (
    kid                 TEXT        PRIMARY KEY,
    state               TEXT        NOT NULL CHECK (state IN ('active', 'retiring', 'retired')),
    public_jwk          JSONB       NOT NULL,
    kek_id              TEXT,
    wrapped_dek         BYTEA,
    dek_nonce           BYTEA,
    private_ciphertext  BYTEA,
    private_nonce       BYTEA,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    retire_after        TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_ssf_signing_keys_one_active_idx
    ON hekatekey_ssf_signing_keys (state) WHERE state = 'active';
"#;

/// The version of [`SUBJECT_KEY_MIGRATIONS`].
pub const SUBJECT_KEY_VERSION: &str = "0033_ssf_subject_keys";

/// The lookup keys of `complex` and `aliases` subjects, so fan-out finds the
/// subjects an event may match by index instead of reading every subject of
/// a stream. Simple subjects are found by their own `subject_key`. Rows that
/// existed before this table are indexed by [`index_existing_subject_keys`].
pub const SUBJECT_KEY_MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_ssf_stream_subject_keys (
    stream_id    TEXT NOT NULL,
    subject_key  TEXT NOT NULL,
    match_key    TEXT NOT NULL,
    PRIMARY KEY (stream_id, match_key, subject_key),
    FOREIGN KEY (stream_id, subject_key)
        REFERENCES hekatekey_ssf_stream_subjects (stream_id, subject_key)
        ON DELETE CASCADE
)
"#;

/// Index the lookup keys of every `complex` or `aliases` subject already
/// stored (idempotent). Run once with [`SUBJECT_KEY_MIGRATIONS`].
pub(crate) async fn index_existing_subject_keys(
    conn: &mut sqlx::PgConnection,
) -> Result<u64, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT stream_id, subject_key, subject FROM hekatekey_ssf_stream_subjects \
         WHERE subject->>'format' IN ('complex', 'aliases')",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut indexed = 0;
    for row in rows {
        let stream_id: String = row.try_get("stream_id")?;
        let subject_key: String = row.try_get("subject_key")?;
        let Json(subject): Json<Value> = row.try_get("subject")?;
        let Ok(subject) = SubjectIdentifier::parse(subject) else {
            continue;
        };
        let done = sqlx::query(
            "INSERT INTO hekatekey_ssf_stream_subject_keys (stream_id, subject_key, match_key) \
             SELECT $1, $2, k FROM unnest($3::text[]) AS k \
             ON CONFLICT DO NOTHING",
        )
        .bind(&stream_id)
        .bind(&subject_key)
        .bind(subject.match_keys())
        .execute(&mut *conn)
        .await?;
        indexed += done.rows_affected();
    }
    Ok(indexed)
}

/// Serializes SET key installation — distinct from every other lock key.
const SET_KEY_LOCK_KEY: i64 = 0x5353_464b_4559_5321;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

// ── the outbox ───────────────────────────────────────────────────────────

/// Writes every emitted event to `hekatekey_security_events`. Durable once
/// `emit` returns.
#[derive(Clone)]
pub struct PgSecurityEventSink {
    pool: PgPool,
}

impl PgSecurityEventSink {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SecurityEventSink for PgSecurityEventSink {
    #[tracing::instrument(skip_all, fields(event_type = event.event_type()))]
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error> {
        if event.org_ids.is_empty() {
            // Nobody may learn about it: nothing to deliver.
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO hekatekey_security_events \
                (event_id, event_type, org_ids, event, occurred_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (event_id) DO NOTHING",
        )
        .bind(event.event_id)
        .bind(event.event_type())
        .bind(&event.org_ids)
        .bind(Json(&event))
        .bind(event.occurred_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

// ── streams ──────────────────────────────────────────────────────────────

const STREAM_COLUMNS: &str = "stream_id, org_id, receiver_id, audience, events_requested, \
     events_delivered, delivery_method, endpoint_url, auth_kek_id, auth_wrapped_dek, \
     auth_dek_nonce, auth_ciphertext, auth_nonce, description, status, status_reason, \
     stopped_by_administrator, created_at, updated_at, last_verification_at";

const DELIVERY_COLUMNS: &str =
    "seq, jti, stream_id, event_type, control, claims, set_jwt, attempts";

fn stream_from_row(row: &sqlx::postgres::PgRow) -> Result<Stream, Error> {
    let method: String = row.try_get("delivery_method").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    let kek_id: Option<String> = row.try_get("auth_kek_id").map_err(db_err)?;
    let push_authorization = match kek_id {
        Some(kek_id) => Some(SealedPrivateKey {
            kek_id,
            wrapped_dek: row.try_get("auth_wrapped_dek").map_err(db_err)?,
            dek_nonce: row.try_get("auth_dek_nonce").map_err(db_err)?,
            ciphertext: row.try_get("auth_ciphertext").map_err(db_err)?,
            nonce: row.try_get("auth_nonce").map_err(db_err)?,
        }),
        None => None,
    };
    Ok(Stream {
        stream_id: row.try_get("stream_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        receiver_id: row.try_get("receiver_id").map_err(db_err)?,
        audience: row.try_get("audience").map_err(db_err)?,
        events_requested: row.try_get("events_requested").map_err(db_err)?,
        events_delivered: row.try_get("events_delivered").map_err(db_err)?,
        delivery_method: DeliveryMethod::parse(&method)
            .ok_or_else(|| Error::Internal(format!("stream with delivery method {method:?}")))?,
        endpoint_url: row.try_get("endpoint_url").map_err(db_err)?,
        push_authorization,
        description: row.try_get("description").map_err(db_err)?,
        status: StreamStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("stream with status {status:?}")))?,
        status_reason: row.try_get("status_reason").map_err(db_err)?,
        stopped_by_administrator: row.try_get("stopped_by_administrator").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
        last_verification_at: row.try_get("last_verification_at").map_err(db_err)?,
    })
}

fn delivery_from_row(row: &sqlx::postgres::PgRow) -> Result<Delivery, Error> {
    let Json(claims): Json<Value> = row.try_get("claims").map_err(db_err)?;
    Ok(Delivery {
        seq: row.try_get("seq").map_err(db_err)?,
        jti: row.try_get("jti").map_err(db_err)?,
        stream_id: row.try_get("stream_id").map_err(db_err)?,
        event_type: row.try_get("event_type").map_err(db_err)?,
        control: row.try_get("control").map_err(db_err)?,
        claims,
        set_jwt: row.try_get("set_jwt").map_err(db_err)?,
        attempts: row.try_get("attempts").map_err(db_err)?,
    })
}

/// The five sealed-value columns, as nullable binds.
type SealedColumns<'a> = (
    Option<&'a str>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
);

fn sealed_parts(sealed: Option<&SealedPrivateKey>) -> SealedColumns<'_> {
    match sealed {
        Some(s) => (
            Some(s.kek_id.as_str()),
            Some(s.wrapped_dek.as_slice()),
            Some(s.dek_nonce.as_slice()),
            Some(s.ciphertext.as_slice()),
            Some(s.nonce.as_slice()),
        ),
        None => (None, None, None, None, None),
    }
}

async fn insert_delivery(
    tx: &mut Transaction<'_, Postgres>,
    delivery: &NewDelivery,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_ssf_deliveries \
            (jti, stream_id, event_id, event_type, control, claims) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&delivery.jti)
    .bind(&delivery.stream_id)
    .bind(delivery.event_id)
    .bind(&delivery.event_type)
    .bind(delivery.control)
    .bind(Json(&delivery.claims))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// The Postgres [`SsfStore`].
#[derive(Clone)]
pub struct PgSsfStore {
    pool: PgPool,
}

impl PgSsfStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn subjects_of(
        tx: &mut Transaction<'_, Postgres>,
        stream_id: &str,
    ) -> Result<Vec<StreamSubject>, Error> {
        let rows = sqlx::query(
            "SELECT subject, included FROM hekatekey_ssf_stream_subjects WHERE stream_id = $1",
        )
        .bind(stream_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        rows.iter()
            .filter_map(|row| {
                let Json(subject): Json<Value> = row.try_get("subject").ok()?;
                Some(Ok(StreamSubject {
                    subject: SubjectIdentifier::parse(subject).ok()?,
                    included: row.try_get("included").ok()?,
                }))
            })
            .collect()
    }

    async fn matching_subjects(
        tx: &mut Transaction<'_, Postgres>,
        stream_ids: &[String],
        candidate_keys: &[String],
    ) -> Result<HashMap<String, Vec<StreamSubject>>, Error> {
        if stream_ids.is_empty() || candidate_keys.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT s.stream_id, s.subject, s.included \
             FROM hekatekey_ssf_stream_subjects s \
             JOIN ( \
                 SELECT stream_id, subject_key \
                 FROM hekatekey_ssf_stream_subjects \
                 WHERE stream_id = ANY($1) AND subject_key = ANY($2) \
                 UNION \
                 SELECT stream_id, subject_key \
                 FROM hekatekey_ssf_stream_subject_keys \
                 WHERE stream_id = ANY($1) AND match_key = ANY($2) \
             ) m ON m.stream_id = s.stream_id AND m.subject_key = s.subject_key",
        )
        .bind(stream_ids)
        .bind(candidate_keys)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        let mut by_stream: HashMap<String, Vec<StreamSubject>> = HashMap::new();
        for row in &rows {
            let Ok(stream_id) = row.try_get::<String, _>("stream_id") else {
                continue;
            };
            let Ok(Json(subject)) = row.try_get::<Json<Value>, _>("subject") else {
                continue;
            };
            let Ok(subject) = SubjectIdentifier::parse(subject) else {
                continue;
            };
            let Ok(included) = row.try_get::<bool, _>("included") else {
                continue;
            };
            by_stream
                .entry(stream_id)
                .or_default()
                .push(StreamSubject { subject, included });
        }
        Ok(by_stream)
    }

    async fn index_subject_keys(
        tx: &mut Transaction<'_, Postgres>,
        stream_id: &str,
        subject_key: &str,
        subject: &SubjectIdentifier,
    ) -> Result<(), Error> {
        if !subject.is_complex() && subject.format() != "aliases" {
            return Ok(());
        }
        let keys = subject.match_keys();
        if keys.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO hekatekey_ssf_stream_subject_keys (stream_id, subject_key, match_key) \
             SELECT $1, $2, k FROM unnest($3::text[]) AS k \
             ON CONFLICT DO NOTHING",
        )
        .bind(stream_id)
        .bind(subject_key)
        .bind(&keys)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

/// Deliveries a stream may send now: its stream is enabled, or they are
/// control deliveries. Used as `<alias>.control OR s.status = 'enabled'`.
const ELIGIBLE: &str = "(d.control OR s.status = 'enabled')";

#[async_trait]
impl SsfStore for PgSsfStore {
    async fn create_stream(
        &self,
        stream: NewStream,
        max_per_receiver: u32,
    ) -> Result<Option<Stream>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Serialize creations per receiver so the limit holds under races.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
            .bind(stream.receiver_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_ssf_streams WHERE org_id = $1 AND receiver_id = $2",
        )
        .bind(stream.org_id)
        .bind(stream.receiver_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if count >= i64::from(max_per_receiver) {
            return Ok(None);
        }
        let p = &stream.properties;
        let (kek, dek, dek_nonce, ciphertext, nonce) = sealed_parts(p.push_authorization.as_ref());
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_ssf_streams \
                (stream_id, org_id, receiver_id, audience, events_requested, events_delivered, \
                 delivery_method, endpoint_url, auth_kek_id, auth_wrapped_dek, auth_dek_nonce, \
                 auth_ciphertext, auth_nonce, description) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             RETURNING {STREAM_COLUMNS}"
        ))
        .bind(&stream.stream_id)
        .bind(stream.org_id)
        .bind(stream.receiver_id)
        .bind(&stream.audience)
        .bind(&p.events_requested)
        .bind(&p.events_delivered)
        .bind(p.delivery_method.as_str())
        .bind(&p.endpoint_url)
        .bind(kek)
        .bind(dek)
        .bind(dek_nonce)
        .bind(ciphertext)
        .bind(nonce)
        .bind(&p.description)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let created = stream_from_row(&row)?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(created))
    }

    async fn get_stream(&self, stream_id: &str) -> Result<Option<Stream>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {STREAM_COLUMNS} FROM hekatekey_ssf_streams WHERE stream_id = $1"
        ))
        .bind(stream_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(stream_from_row).transpose()
    }

    async fn list_streams(
        &self,
        org_id: Uuid,
        receiver_id: Option<Uuid>,
    ) -> Result<Vec<Stream>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {STREAM_COLUMNS} FROM hekatekey_ssf_streams \
             WHERE org_id = $1 AND ($2::uuid IS NULL OR receiver_id = $2) \
             ORDER BY created_at, stream_id"
        ))
        .bind(org_id)
        .bind(receiver_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(stream_from_row).collect()
    }

    async fn update_stream(&self, stream_id: &str, p: StreamProperties) -> Result<Stream, Error> {
        let (kek, dek, dek_nonce, ciphertext, nonce) = sealed_parts(p.push_authorization.as_ref());
        let row = sqlx::query(&format!(
            "UPDATE hekatekey_ssf_streams SET \
                events_requested = $2, events_delivered = $3, delivery_method = $4, \
                endpoint_url = $5, auth_kek_id = $6, auth_wrapped_dek = $7, auth_dek_nonce = $8, \
                auth_ciphertext = $9, auth_nonce = $10, description = $11, updated_at = now() \
             WHERE stream_id = $1 RETURNING {STREAM_COLUMNS}"
        ))
        .bind(stream_id)
        .bind(&p.events_requested)
        .bind(&p.events_delivered)
        .bind(p.delivery_method.as_str())
        .bind(&p.endpoint_url)
        .bind(kek)
        .bind(dek)
        .bind(dek_nonce)
        .bind(ciphertext)
        .bind(nonce)
        .bind(&p.description)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Stream", stream_id))?;
        stream_from_row(&row)
    }

    async fn delete_stream(&self, stream_id: &str) -> Result<bool, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_ssf_streams WHERE stream_id = $1")
            .bind(stream_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_status(
        &self,
        stream_id: &str,
        status: StreamStatus,
        reason: Option<String>,
        by: StatusActor,
        announce: Option<NewDelivery>,
    ) -> Result<Option<Stream>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row = sqlx::query(&format!(
            "UPDATE hekatekey_ssf_streams SET status = $2, status_reason = $3, \
                stopped_by_administrator = $4 AND $5, updated_at = now() \
             WHERE stream_id = $1 AND ($4 OR NOT stopped_by_administrator) \
             RETURNING {STREAM_COLUMNS}"
        ))
        .bind(stream_id)
        .bind(status.as_str())
        .bind(&reason)
        .bind(by == StatusActor::Administrator)
        .bind(status != StreamStatus::Enabled)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            tx.rollback().await.map_err(db_err)?;
            return match self.get_stream(stream_id).await? {
                Some(_) => Ok(None),
                None => Err(Error::not_found("Stream", stream_id)),
            };
        };
        if status == StreamStatus::Disabled {
            // A disabled stream holds nothing (SSF 1.0 §8.1.2.1).
            sqlx::query(
                "DELETE FROM hekatekey_ssf_deliveries \
                 WHERE stream_id = $1 AND NOT control AND status = 'pending'",
            )
            .bind(stream_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        if let Some(announce) = &announce {
            insert_delivery(&mut tx, announce).await?;
        }
        let stream = stream_from_row(&row)?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(stream))
    }

    async fn record_verification(
        &self,
        stream_id: &str,
        now: DateTime<Utc>,
        min_interval: Duration,
        verification: Option<NewDelivery>,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let updated = sqlx::query(
            "UPDATE hekatekey_ssf_streams SET last_verification_at = $2 \
             WHERE stream_id = $1 \
               AND (last_verification_at IS NULL OR last_verification_at <= $3)",
        )
        .bind(stream_id)
        .bind(now)
        .bind(now - min_interval)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Ok(false);
        }
        if let Some(verification) = &verification {
            insert_delivery(&mut tx, verification).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn set_subject(
        &self,
        stream_id: &str,
        subject: &SubjectIdentifier,
        included: bool,
        max_per_stream: u32,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // One change at a time per stream, so the limit holds under races.
        sqlx::query("SELECT 1 FROM hekatekey_ssf_streams WHERE stream_id = $1 FOR NO KEY UPDATE")
            .bind(stream_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| Error::not_found("Stream", stream_id))?;
        let key = subject.key();
        let updated = sqlx::query(
            "UPDATE hekatekey_ssf_stream_subjects \
             SET included = $3, subject = $4, updated_at = now() \
             WHERE stream_id = $1 AND subject_key = $2",
        )
        .bind(stream_id)
        .bind(&key)
        .bind(included)
        .bind(Json(subject.as_value()))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() > 0 {
            Self::index_subject_keys(&mut tx, stream_id, &key, subject).await?;
            tx.commit().await.map_err(db_err)?;
            return Ok(true);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM hekatekey_ssf_stream_subjects WHERE stream_id = $1",
        )
        .bind(stream_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if count >= i64::from(max_per_stream) {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO hekatekey_ssf_stream_subjects (stream_id, subject_key, subject, included) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(stream_id)
        .bind(&key)
        .bind(Json(subject.as_value()))
        .bind(included)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        Self::index_subject_keys(&mut tx, stream_id, &key, subject).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn list_subjects(&self, stream_id: &str) -> Result<Vec<StreamSubject>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let subjects = Self::subjects_of(&mut tx, stream_id).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(subjects)
    }

    async fn enqueue(&self, delivery: NewDelivery) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        insert_delivery(&mut tx, &delivery).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    async fn fan_out(&self, issuer: &str, limit: u32, plan: &FanOutPlan) -> Result<u32, Error> {
        let mut processed = 0;
        for _ in 0..limit {
            let mut tx = self.pool.begin().await.map_err(db_err)?;
            let Some(row) = sqlx::query(
                "SELECT seq, event FROM hekatekey_security_events \
                 WHERE processed_at IS NULL ORDER BY seq LIMIT 1 FOR UPDATE SKIP LOCKED",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            else {
                break;
            };
            let seq: i64 = row.try_get("seq").map_err(db_err)?;
            let raw: Json<Value> = row.try_get("event").map_err(db_err)?;
            match serde_json::from_value::<SecurityEvent>(raw.0) {
                Ok(event) => {
                    let rows = sqlx::query(&format!(
                        "SELECT {STREAM_COLUMNS} FROM hekatekey_ssf_streams \
                         WHERE org_id = ANY($1) AND status <> 'disabled' \
                           AND $2 = ANY(events_delivered) \
                         ORDER BY stream_id"
                    ))
                    .bind(&event.org_ids)
                    .bind(event.event_type())
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(db_err)?;
                    let streams: Vec<Stream> =
                        rows.iter().map(stream_from_row).collect::<Result<_, _>>()?;
                    if !streams.is_empty() {
                        let stream_ids: Vec<String> =
                            streams.iter().map(|s| s.stream_id.clone()).collect();
                        let candidate_keys =
                            EventAliases::of(&event.subject, issuer).candidate_keys();
                        let mut by_stream =
                            Self::matching_subjects(&mut tx, &stream_ids, &candidate_keys).await?;
                        for stream in &streams {
                            let subjects = by_stream.remove(&stream.stream_id).unwrap_or_default();
                            if let Some(delivery) = plan(&event, stream, &subjects) {
                                insert_delivery(&mut tx, &delivery).await?;
                            }
                        }
                    }
                }
                Err(e) => {
                    // Written by a newer or older version in a shape this
                    // one cannot read: skipped, loudly, never retried in a
                    // loop.
                    tracing::error!(seq, error = %e, "security event does not parse; skipped");
                }
            }
            sqlx::query("UPDATE hekatekey_security_events SET processed_at = now() WHERE seq = $1")
                .bind(seq)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            processed += 1;
        }
        Ok(processed)
    }

    async fn unsigned_deliveries(&self, limit: u32) -> Result<Vec<Delivery>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {DELIVERY_COLUMNS} FROM hekatekey_ssf_deliveries \
             WHERE set_jwt IS NULL AND status = 'pending' ORDER BY seq LIMIT $1"
        ))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(delivery_from_row).collect()
    }

    async fn store_signed(&self, seq: i64, set_jwt: &str) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_ssf_deliveries SET set_jwt = $2 WHERE seq = $1 AND set_jwt IS NULL",
        )
        .bind(seq)
        .bind(set_jwt)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn claim_push(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
    ) -> Result<Vec<(Stream, Delivery)>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // The head of each push stream's eligible queue; claimed only when
        // it is signed, due and not leased by another worker.
        let seqs: Vec<i64> = sqlx::query_scalar(&format!(
            "WITH heads AS ( \
                SELECT DISTINCT ON (d.stream_id) d.seq, d.set_jwt, d.next_attempt_at, d.lease_until \
                FROM hekatekey_ssf_deliveries d \
                JOIN hekatekey_ssf_streams s ON s.stream_id = d.stream_id \
                WHERE d.status = 'pending' AND s.delivery_method = 'push' AND {ELIGIBLE} \
                ORDER BY d.stream_id, d.seq) \
             SELECT seq FROM heads \
             WHERE set_jwt IS NOT NULL AND next_attempt_at <= $1 \
               AND (lease_until IS NULL OR lease_until < $1) \
             ORDER BY seq LIMIT $2"
        ))
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut claimed = Vec::new();
        for seq in seqs {
            // Re-check under a row lock: another worker may have leased it
            // between the scan and now.
            let row = sqlx::query(&format!(
                "UPDATE hekatekey_ssf_deliveries SET lease_until = $2 \
                 WHERE seq = $1 AND status = 'pending' \
                   AND (lease_until IS NULL OR lease_until < $3) \
                 RETURNING {DELIVERY_COLUMNS}"
            ))
            .bind(seq)
            .bind(now + lease)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            let Some(row) = row else { continue };
            let delivery = delivery_from_row(&row)?;
            let stream_row = sqlx::query(&format!(
                "SELECT {STREAM_COLUMNS} FROM hekatekey_ssf_streams WHERE stream_id = $1"
            ))
            .bind(&delivery.stream_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            claimed.push((stream_from_row(&stream_row)?, delivery));
        }
        tx.commit().await.map_err(db_err)?;
        Ok(claimed)
    }

    async fn push_succeeded(&self, seq: i64) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_ssf_deliveries WHERE seq = $1")
            .bind(seq)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn push_failed(
        &self,
        seq: i64,
        retry_at: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_ssf_deliveries SET \
                attempts = attempts + 1, lease_until = NULL, last_error = $3, \
                status = CASE WHEN $2::timestamptz IS NULL THEN 'failed' ELSE 'pending' END, \
                next_attempt_at = COALESCE($2, next_attempt_at) \
             WHERE seq = $1",
        )
        .bind(seq)
        .bind(retry_at)
        .bind(error)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn poll(
        &self,
        stream_id: &str,
        ack: &[String],
        errors: &[(String, String)],
        max: u32,
    ) -> Result<(Vec<Delivery>, bool), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if !ack.is_empty() {
            sqlx::query(
                "DELETE FROM hekatekey_ssf_deliveries WHERE stream_id = $1 AND jti = ANY($2)",
            )
            .bind(stream_id)
            .bind(ack)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        if !errors.is_empty() {
            let (jtis, texts): (Vec<&str>, Vec<&str>) = errors
                .iter()
                .map(|(jti, error)| (jti.as_str(), error.as_str()))
                .unzip();
            sqlx::query(
                "UPDATE hekatekey_ssf_deliveries d SET status = 'failed', last_error = e.error \
                 FROM unnest($2::text[], $3::text[]) AS e(jti, error) \
                 WHERE d.stream_id = $1 AND d.jti = e.jti",
            )
            .bind(stream_id)
            .bind(jtis)
            .bind(texts)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        let rows = if max == 0 {
            Vec::new()
        } else {
            sqlx::query(&format!(
                "SELECT d.seq, d.jti, d.stream_id, d.event_type, d.control, d.claims, d.set_jwt, \
                        d.attempts \
                 FROM hekatekey_ssf_deliveries d \
                 JOIN hekatekey_ssf_streams s ON s.stream_id = d.stream_id \
                 WHERE d.stream_id = $1 AND d.status = 'pending' AND d.set_jwt IS NOT NULL \
                   AND {ELIGIBLE} \
                 ORDER BY d.seq LIMIT $2"
            ))
            .bind(stream_id)
            .bind(i64::from(max) + 1)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?
        };
        tx.commit().await.map_err(db_err)?;
        let mut deliveries = rows
            .iter()
            .map(delivery_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let more = deliveries.len() > max as usize;
        deliveries.truncate(max as usize);
        Ok((deliveries, more))
    }

    async fn prune(
        &self,
        before: DateTime<Utc>,
        abandoned_before: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let events = sqlx::query(
            "DELETE FROM hekatekey_security_events WHERE processed_at IS NOT NULL \
             AND processed_at < $1",
        )
        .bind(before)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        let failed = sqlx::query(
            "DELETE FROM hekatekey_ssf_deliveries WHERE status = 'failed' AND created_at < $1",
        )
        .bind(before)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        let abandoned = sqlx::query(
            "DELETE FROM hekatekey_ssf_deliveries WHERE status = 'pending' AND created_at < $1",
        )
        .bind(abandoned_before)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        let retired = sqlx::query(
            "UPDATE hekatekey_ssf_signing_keys SET state = 'retired' \
             WHERE state = 'retiring' AND retire_after < now()",
        )
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(events.rows_affected()
            + failed.rows_affected()
            + abandoned.rows_affected()
            + retired.rows_affected())
    }

    async fn list_set_keys(&self) -> Result<Vec<SetSigningKey>, Error> {
        let rows = sqlx::query(
            "SELECT kid, state, public_jwk, created_at, retire_after \
             FROM hekatekey_ssf_signing_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(set_key_from_row).collect()
    }

    async fn active_set_key(&self) -> Result<Option<(SetSigningKey, SealedPrivateKey)>, Error> {
        let row = sqlx::query(
            "SELECT kid, state, public_jwk, created_at, retire_after, kek_id, wrapped_dek, \
                    dek_nonce, private_ciphertext, private_nonce \
             FROM hekatekey_ssf_signing_keys WHERE state = 'active'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        let key = set_key_from_row(&row)?;
        let sealed = SealedPrivateKey {
            kek_id: row.try_get("kek_id").map_err(db_err)?,
            wrapped_dek: row.try_get("wrapped_dek").map_err(db_err)?,
            dek_nonce: row.try_get("dek_nonce").map_err(db_err)?,
            ciphertext: row.try_get("private_ciphertext").map_err(db_err)?,
            nonce: row.try_get("private_nonce").map_err(db_err)?,
        };
        Ok(Some((key, sealed)))
    }

    async fn install_set_key(
        &self,
        kid: &str,
        public_jwk: &Value,
        sealed: &SealedPrivateKey,
        now: DateTime<Utc>,
        rotate: Option<Duration>,
    ) -> Result<SetSigningKey, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SET_KEY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        match rotate {
            Some(window) => {
                sqlx::query(
                    "UPDATE hekatekey_ssf_signing_keys SET state = 'retiring', \
                        retire_after = $1, kek_id = NULL, wrapped_dek = NULL, dek_nonce = NULL, \
                        private_ciphertext = NULL, private_nonce = NULL \
                     WHERE state = 'active'",
                )
                .bind(now + window)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            None => {
                let existing = sqlx::query(
                    "SELECT kid, state, public_jwk, created_at, retire_after \
                     FROM hekatekey_ssf_signing_keys WHERE state = 'active'",
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
                if let Some(row) = existing {
                    let key = set_key_from_row(&row)?;
                    tx.commit().await.map_err(db_err)?;
                    return Ok(key);
                }
            }
        }
        let row = sqlx::query(
            "INSERT INTO hekatekey_ssf_signing_keys \
                (kid, state, public_jwk, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
                 private_nonce, created_at) \
             VALUES ($1, 'active', $2, $3, $4, $5, $6, $7, $8) \
             RETURNING kid, state, public_jwk, created_at, retire_after",
        )
        .bind(kid)
        .bind(Json(public_jwk))
        .bind(&sealed.kek_id)
        .bind(&sealed.wrapped_dek)
        .bind(&sealed.dek_nonce)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let key = set_key_from_row(&row)?;
        tx.commit().await.map_err(db_err)?;
        Ok(key)
    }
}

fn set_key_from_row(row: &sqlx::postgres::PgRow) -> Result<SetSigningKey, Error> {
    let state: String = row.try_get("state").map_err(db_err)?;
    let Json(public_jwk): Json<Value> = row.try_get("public_jwk").map_err(db_err)?;
    Ok(SetSigningKey {
        kid: row.try_get("kid").map_err(db_err)?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("SET key with state {state:?}")))?,
        public_jwk,
        created_at: row.try_get("created_at").map_err(db_err)?,
        retire_after: row.try_get("retire_after").map_err(db_err)?,
    })
}
