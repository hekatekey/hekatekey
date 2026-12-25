//! [`PgSessionStore`] — implements
//! [`hekatekey_identity::session::SessionStore`] against
//! `hekatekey_sessions` (see `schema.rs`).
//!
//! [`get_session`](PgSessionStore::get_session) intentionally returns
//! whatever is stored, expired-or-revoked-or-not — see the trait's own doc
//! comment. Every caller that authenticates a request by session token
//! must additionally check [`hekatekey_identity::session::is_session_active`].

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::session::{Session, SessionStore};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgSessionStore {
    pool: PgPool,
}

impl PgSessionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn session_from_row(row: &sqlx::postgres::PgRow) -> Result<Session, Error> {
    Ok(Session {
        session_id: row.try_get("session_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        last_seen_at: row.try_get("last_seen_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
        ip_address: row.try_get("ip_address").map_err(db_err)?,
        user_agent: row.try_get("user_agent").map_err(db_err)?,
    })
}

#[async_trait]
impl SessionStore for PgSessionStore {
    #[tracing::instrument(skip(self, ip_address, user_agent), fields(%user_id, %org_id))]
    async fn create_session(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        ttl: Duration,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<Session, Error> {
        let session_id = Uuid::now_v7();
        let expires_at: DateTime<Utc> = Utc::now() + ttl;
        let row = sqlx::query(
            "INSERT INTO hekatekey_sessions \
                (session_id, user_id, org_id, expires_at, ip_address, user_agent) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             RETURNING session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                       revoked_at, ip_address, user_agent",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(org_id)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        session_from_row(&row)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error> {
        let row = sqlx::query(
            "SELECT session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                    revoked_at, ip_address, user_agent \
             FROM hekatekey_sessions WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Session", session_ref(session_id).to_string()))?;

        session_from_row(&row)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn touch_session(&self, session_id: Uuid) -> Result<(), Error> {
        let result =
            sqlx::query("UPDATE hekatekey_sessions SET last_seen_at = now() WHERE session_id = $1")
                .bind(session_id)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found(
                "Session",
                session_ref(session_id).to_string(),
            ));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn revoke_session(&self, session_id: Uuid) -> Result<(), Error> {
        // COALESCE keeps revoked_at at its FIRST value if this is called
        // twice — a revoked session's revocation timestamp never moves.
        let result = sqlx::query(
            "UPDATE hekatekey_sessions \
             SET revoked_at = COALESCE(revoked_at, now()) \
             WHERE session_id = $1",
        )
        .bind(session_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found(
                "Session",
                session_ref(session_id).to_string(),
            ));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<u64, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_sessions \
             SET revoked_at = now() \
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error> {
        let rows = sqlx::query(
            "SELECT session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                    revoked_at, ip_address, user_agent \
             FROM hekatekey_sessions \
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() \
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(session_from_row).collect()
    }
}
