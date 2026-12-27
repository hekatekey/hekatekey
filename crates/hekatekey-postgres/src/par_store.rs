//! [`PgPushedRequestStore`] — implements
//! [`hekatekey_identity::par::PushedRequestStore`] against
//! `hekatekey_pushed_requests` (see [`MIGRATIONS`]).
//!
//! [`consume_pushed_request`](PgPushedRequestStore::consume_pushed_request)
//! is one `UPDATE ... WHERE consumed_at IS NULL`, so of two concurrent
//! authorizations from one `request_uri` exactly one wins.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::par::{PushedRequest, PushedRequestStore};
use sqlx::types::Json;
use sqlx::{PgPool, Row};

/// The tables of pushed authorization requests (RFC 9126). Run by
/// `schema::migrate` after the core schema.
pub const MIGRATIONS: &str = r#"
-- Pushed authorization requests (RFC 9126), by the SHA-256 of their
-- request_uri (never the URI itself). `parameters` is the validated
-- authorization request as [[name, value], ...]. No FK on client_id: a
-- client ID metadata document client is not stored.
CREATE TABLE IF NOT EXISTS hekatekey_pushed_requests (
    request_uri_hash  TEXT        PRIMARY KEY,
    client_id         TEXT        NOT NULL,
    parameters        JSONB       NOT NULL,
    signed            BOOLEAN     NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    consumed_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_pushed_requests_expires_at_idx
    ON hekatekey_pushed_requests (expires_at);
"#;

pub struct PgPushedRequestStore {
    pool: PgPool,
}

impl PgPushedRequestStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn from_row(row: &sqlx::postgres::PgRow) -> Result<PushedRequest, Error> {
    let Json(parameters): Json<Vec<(String, String)>> =
        row.try_get("parameters").map_err(db_err)?;
    Ok(PushedRequest {
        request_uri_hash: row.try_get("request_uri_hash").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        parameters,
        signed: row.try_get("signed").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
    })
}

#[async_trait]
impl PushedRequestStore for PgPushedRequestStore {
    #[tracing::instrument(skip_all, fields(client_id = %request.client_id))]
    async fn create_pushed_request(&self, request: &PushedRequest) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_pushed_requests \
                (request_uri_hash, client_id, parameters, signed, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&request.request_uri_hash)
        .bind(&request.client_id)
        .bind(Json(&request.parameters))
        .bind(request.signed)
        .bind(request.created_at)
        .bind(request.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn find_pushed_request(
        &self,
        request_uri_hash: &str,
    ) -> Result<Option<PushedRequest>, Error> {
        sqlx::query(
            "SELECT request_uri_hash, client_id, parameters, signed, created_at, expires_at, \
                    consumed_at \
             FROM hekatekey_pushed_requests WHERE request_uri_hash = $1",
        )
        .bind(request_uri_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(from_row)
        .transpose()
    }

    #[tracing::instrument(skip_all)]
    async fn consume_pushed_request(
        &self,
        request_uri_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_pushed_requests SET consumed_at = $2 \
             WHERE request_uri_hash = $1 AND consumed_at IS NULL AND expires_at > $2",
        )
        .bind(request_uri_hash)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_pushed_requests(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_pushed_requests WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}
