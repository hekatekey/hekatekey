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
use hekatekey_identity::session::{Session, SessionLimits, SessionStore};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

/// The idle limit and remember-me of a session, when a refresh token was
/// renewed, and the lifetimes a client has of its own (`null`: its
/// organization's). An organization's `sessionTtlHours` becomes its
/// `sessions.maxSeconds`.
pub(crate) const LIFETIME_MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_sessions
    ADD COLUMN IF NOT EXISTS idle_expires_at TIMESTAMPTZ;
ALTER TABLE hekatekey_sessions
    ADD COLUMN IF NOT EXISTS remember_me BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE hekatekey_refresh_tokens
    ADD COLUMN IF NOT EXISTS renewed_at TIMESTAMPTZ;
ALTER TABLE hekatekey_oauth_client_policies
    ADD COLUMN IF NOT EXISTS lifetimes JSONB;
UPDATE hekatekey_settings SET
    document = (CASE
        WHEN jsonb_typeof(document -> 'sessionTtlHours') = 'number'
             AND jsonb_typeof(document #> '{sessions,maxSeconds}') IS DISTINCT FROM 'number'
        THEN document || jsonb_build_object('sessions',
            (CASE WHEN jsonb_typeof(document -> 'sessions') = 'object'
                  THEN document -> 'sessions' ELSE '{}'::jsonb END)
            || jsonb_build_object('maxSeconds', (document ->> 'sessionTtlHours')::numeric * 3600))
        ELSE document END) - 'sessionTtlHours',
    version = version + 1,
    updated_at = now()
WHERE org_id IS NOT NULL AND document ? 'sessionTtlHours'
"#;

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
        idle_expires_at: row.try_get("idle_expires_at").map_err(db_err)?,
        remember_me: row.try_get("remember_me").map_err(db_err)?,
    })
}

/// Sign-ins begun up to then may not be finished: `AccessState::has_ended`.
pub(crate) const SIGN_IN_MIGRATIONS: &str = "\
ALTER TABLE hekatekey_users ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
ALTER TABLE hekatekey_memberships ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
ALTER TABLE hekatekey_organizations ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
-- Whom a reset link was mailed to. Those open before that was kept are over.
UPDATE hekatekey_password_resets SET superseded_at = now()
    WHERE used_at IS NULL AND superseded_at IS NULL;
ALTER TABLE hekatekey_password_resets ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
";

/// End the sign-ins in progress of an account.
pub(crate) async fn end_sign_ins(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE hekatekey_users SET sign_ins_since = clock_timestamp() WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// [`end_sign_ins`] in one organization.
pub(crate) async fn end_member_sign_ins(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE hekatekey_memberships SET sign_ins_since = clock_timestamp() \
         WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(conn)
    .await
    .map(|_| ())
}

#[async_trait]
impl SessionStore for PgSessionStore {
    #[tracing::instrument(skip(self, session_id, ip_address, user_agent), fields(%user_id, %org_id))]
    async fn create_session(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        org_id: Uuid,
        limits: SessionLimits,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<Session, Error> {
        let now = Utc::now();
        let expires_at: DateTime<Utc> = now + limits.max;
        let row = sqlx::query(
            "INSERT INTO hekatekey_sessions \
                (session_id, user_id, org_id, expires_at, ip_address, user_agent, \
                 idle_expires_at, remember_me) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             RETURNING session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                       revoked_at, ip_address, user_agent, idle_expires_at, remember_me",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(org_id)
        .bind(expires_at)
        .bind(ip_address)
        .bind(user_agent)
        .bind(limits.idle.map(|idle| now + idle))
        .bind(limits.remember_me)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        session_from_row(&row)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error> {
        let row = sqlx::query(
            "SELECT session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                    revoked_at, ip_address, user_agent, idle_expires_at, remember_me \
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
    async fn touch_session(&self, session_id: Uuid, idle: Option<Duration>) -> Result<(), Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_sessions SET last_seen_at = now(), \
                    idle_expires_at = CASE WHEN idle_expires_at <= now() \
                                           THEN idle_expires_at ELSE $2 END \
             WHERE session_id = $1",
        )
        .bind(session_id)
        .bind(idle.map(|idle| Utc::now() + idle))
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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_sessions \
             SET revoked_at = now() \
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        end_sign_ins(&mut tx, user_id).await.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn end_sign_ins(&self, user_id: Uuid, org_id: Option<Uuid>) -> Result<(), Error> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let ended = match org_id {
            Some(org_id) => end_member_sign_ins(&mut conn, org_id, user_id).await,
            None => end_sign_ins(&mut conn, user_id).await,
        };
        ended.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error> {
        let rows = sqlx::query(
            "SELECT session_id, user_id, org_id, created_at, last_seen_at, expires_at, \
                    revoked_at, ip_address, user_agent, idle_expires_at, remember_me \
             FROM hekatekey_sessions \
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() \
               AND (idle_expires_at IS NULL OR idle_expires_at > now()) \
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(session_from_row).collect()
    }
}
