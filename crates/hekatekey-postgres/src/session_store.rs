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
use hekatekey_identity::session::{NewSession, Session, SessionStore, SignInsEnded};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::admin_store::{access_state, session_from_row, SESSION_COLUMNS};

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

/// Sign-ins begun up to then may not be finished: `AccessState::has_ended`.
pub(crate) const SIGN_IN_MIGRATIONS: &str = "\
-- All at once, and what refers to an account before the account, as a sign-in
-- takes them.
LOCK TABLE hekatekey_sessions, hekatekey_mfa_challenges, hekatekey_password_resets,
    hekatekey_memberships, hekatekey_organizations, hekatekey_users
    IN ACCESS EXCLUSIVE MODE;
ALTER TABLE hekatekey_users ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
ALTER TABLE hekatekey_memberships ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
ALTER TABLE hekatekey_organizations ADD COLUMN IF NOT EXISTS sign_ins_since TIMESTAMPTZ;
-- The same for who was a member: they may be added again.
CREATE TABLE IF NOT EXISTS hekatekey_former_members (
    org_id UUID NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    removed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, user_id)
);
-- What a session proves. One from before that proves it from its start.
ALTER TABLE hekatekey_sessions ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ;
ALTER TABLE hekatekey_sessions ADD COLUMN IF NOT EXISTS own_event_at TIMESTAMPTZ;
-- What a first factor proved. Those waiting from before start again.
DELETE FROM hekatekey_mfa_challenges;
ALTER TABLE hekatekey_mfa_challenges ADD COLUMN IF NOT EXISTS began_at TIMESTAMPTZ NOT NULL;
ALTER TABLE hekatekey_mfa_challenges ADD COLUMN IF NOT EXISTS password_set_at TIMESTAMPTZ;
-- Whom a reset link was mailed to. Those open before that was kept are over.
UPDATE hekatekey_password_resets SET superseded_at = now()
    WHERE used_at IS NULL AND superseded_at IS NULL;
ALTER TABLE hekatekey_password_resets ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
ALTER TABLE hekatekey_password_resets ADD COLUMN IF NOT EXISTS password_set_at TIMESTAMPTZ;
";

/// The next `sign_ins_since` of the row being updated: now, but never before
/// the last one, whatever the clock says.
pub(crate) const NEXT_EVENT: &str =
    "GREATEST(clock_timestamp(), sign_ins_since + interval '1 microsecond')";

/// `AccessState::account_sign_ins_since` of `$2`.
pub(crate) const ACCOUNT_SIGN_INS_SINCE: &str =
    "(SELECT sign_ins_since FROM hekatekey_users WHERE user_id = $2)";

/// `AccessState::sign_ins_since` of `$2` in `$1`.
pub(crate) const SIGN_INS_SINCE: &str = "GREATEST( \
     (SELECT sign_ins_since FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2), \
     (SELECT removed_at FROM hekatekey_former_members WHERE org_id = $1 AND user_id = $2), \
     (SELECT sign_ins_since FROM hekatekey_organizations WHERE org_id = $1))";

/// The row whose events end sign-ins. Who starts a session holds each of them
/// `FOR KEY SHARE`, as the session's foreign keys do.
#[derive(Clone, Copy)]
pub(crate) enum SignInsOf {
    Account(Uuid),
    Member { org_id: Uuid, user_id: Uuid },
    Organization(Uuid),
}

impl SignInsOf {
    /// Before anything else of an event: wait for the sessions being started,
    /// which it then finds, and let others wait for it. Only this does: an
    /// `UPDATE` alone holds up no sign-in, however long its transaction takes.
    pub(crate) async fn lock(self, conn: &mut PgConnection) -> Result<(), sqlx::Error> {
        let query = match self {
            SignInsOf::Account(user_id) => {
                sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
                    .bind(user_id)
            }
            SignInsOf::Member { org_id, user_id } => sqlx::query(
                "SELECT 1 FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2 \
                 FOR UPDATE",
            )
            .bind(org_id)
            .bind(user_id),
            SignInsOf::Organization(org_id) => {
                sqlx::query("SELECT 1 FROM hekatekey_organizations WHERE org_id = $1 FOR UPDATE")
                    .bind(org_id)
            }
        };
        query.execute(conn).await.map(|_| ())
    }
}

/// End the sign-ins in progress of an account, but for the session `keep`.
pub(crate) async fn end_sign_ins(
    conn: &mut PgConnection,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<SignInsEnded, sqlx::Error> {
    // Before anything else of this event: see [`SignInsOf::lock`].
    let known: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT sign_ins_since FROM hekatekey_users WHERE user_id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(before) = known else {
        return Ok(nothing_ended());
    };
    let keep = still_proves(conn, user_id, keep).await?;
    let at = sqlx::query_scalar(&format!(
        "UPDATE hekatekey_users SET sign_ins_since = {NEXT_EVENT} WHERE user_id = $1 \
         RETURNING sign_ins_since"
    ))
    .bind(user_id)
    .fetch_one(&mut *conn)
    .await?;
    goes_on(conn, keep, at).await?;
    Ok(SignInsEnded { at, before })
}

fn nothing_ended() -> SignInsEnded {
    SignInsEnded {
        at: Utc::now(),
        before: None,
    }
}

/// `keep`, if it is an open session of `user_id` that no event ended as a
/// proof.
async fn still_proves(
    conn: &mut PgConnection,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<Option<Uuid>, sqlx::Error> {
    let Some(session_id) = keep else {
        return Ok(None);
    };
    let org_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT org_id FROM hekatekey_sessions \
         WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(org_id) = org_id else {
        return Ok(None);
    };
    sqlx::query_scalar(&format!(
        "SELECT session_id FROM hekatekey_sessions, \
             LATERAL (SELECT GREATEST({ACCOUNT_SIGN_INS_SINCE}, {SIGN_INS_SINCE}) AS last) AS e \
         WHERE session_id = $3 \
         AND (last IS NULL OR COALESCE(proved_at, created_at) > last OR own_event_at >= last)"
    ))
    .bind(org_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_optional(conn)
    .await
}

/// `session_id` outlives its own event.
async fn goes_on(
    conn: &mut PgConnection,
    session_id: Option<Uuid>,
    at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let Some(session_id) = session_id else {
        return Ok(());
    };
    sqlx::query("UPDATE hekatekey_sessions SET own_event_at = $2 WHERE session_id = $1")
        .bind(session_id)
        .bind(at)
        .execute(conn)
        .await
        .map(|_| ())
}

/// [`end_sign_ins`] in one organization.
pub(crate) async fn end_member_sign_ins(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<SignInsEnded, sqlx::Error> {
    let known: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT sign_ins_since FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2 \
         FOR UPDATE",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(before) = known else {
        return Ok(nothing_ended());
    };
    let keep = still_proves(conn, user_id, keep).await?;
    let at = sqlx::query_scalar(&format!(
        "UPDATE hekatekey_memberships SET sign_ins_since = {NEXT_EVENT} \
         WHERE org_id = $1 AND user_id = $2 RETURNING sign_ins_since"
    ))
    .bind(org_id)
    .bind(user_id)
    .fetch_one(&mut *conn)
    .await?;
    goes_on(conn, keep, at).await?;
    Ok(SignInsEnded { at, before })
}

/// Remember that somebody is removed from an organization, part of removing
/// them and before the membership goes: what they proved until then does not
/// count when they are added again.
pub(crate) async fn end_former_member_sign_ins(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    let member: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT sign_ins_since FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2 \
         FOR UPDATE",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(last) = member else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO hekatekey_former_members (org_id, user_id, removed_at) \
         VALUES ($1, $2, GREATEST(clock_timestamp(), $3 + interval '1 microsecond')) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET removed_at = \
             GREATEST(EXCLUDED.removed_at, \
                      hekatekey_former_members.removed_at + interval '1 microsecond')",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(last)
    .execute(conn)
    .await
    .map(|_| ())
}

#[async_trait]
impl SessionStore for PgSessionStore {
    #[tracing::instrument(skip_all, fields(user_id = %new.user_id, org_id = %new.org_id))]
    async fn create_session(&self, new: NewSession<'_>) -> Result<Option<Session>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // What every event that ends sign-ins writes, in the order in which
        // the writers of several of them take them. The user's also stands
        // for the password. See [`SignInsOf::lock`].
        sqlx::query(
            "WITH o AS (SELECT 1 FROM hekatekey_organizations WHERE org_id = $1 FOR KEY SHARE), \
                  u AS (SELECT 1 FROM hekatekey_users WHERE user_id = $2 FOR KEY SHARE), \
                  m AS (SELECT 1 FROM hekatekey_memberships \
                        WHERE org_id = $1 AND user_id = $2 FOR KEY SHARE) \
             SELECT (SELECT count(*) FROM o), (SELECT count(*) FROM u), (SELECT count(*) FROM m)",
        )
        .bind(new.org_id)
        .bind(new.user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        // Another statement: it sees what was committed while this one waited.
        let access = access_state(&mut tx, Some(new.user_id), new.org_id).await?;
        let password_set_at =
            sqlx::query_scalar("SELECT updated_at FROM hekatekey_credentials WHERE user_id = $1")
                .bind(new.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if access.is_blocked() || !new.proof.holds(&access, new.org_id, password_set_at) {
            return Ok(None);
        }

        let now = Utc::now();
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_sessions \
                (session_id, user_id, org_id, expires_at, ip_address, user_agent, \
                 idle_expires_at, remember_me, proved_at, own_event_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {SESSION_COLUMNS}"
        ))
        .bind(new.session_id)
        .bind(new.user_id)
        .bind(new.org_id)
        .bind(now + new.limits.max)
        .bind(new.ip_address)
        .bind(new.user_agent)
        .bind(new.limits.idle.map(|idle| now + idle))
        .bind(new.limits.remember_me)
        .bind(new.proof.proved_at(password_set_at))
        .bind(new.proof.own_event.map(|own| own.at))
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        session_from_row(&row).map(Some)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error> {
        let row = sqlx::query(&format!(
            "SELECT {SESSION_COLUMNS} FROM hekatekey_sessions WHERE session_id = $1"
        ))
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
        end_sign_ins(&mut tx, user_id, None).await.map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_sessions \
             SET revoked_at = now() \
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn end_sign_ins(
        &self,
        user_id: Uuid,
        org_id: Option<Uuid>,
        keep: Option<Uuid>,
    ) -> Result<SignInsEnded, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let ended = match org_id {
            Some(org_id) => end_member_sign_ins(&mut tx, org_id, user_id, keep).await,
            None => end_sign_ins(&mut tx, user_id, keep).await,
        };
        let ended = ended.map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(ended)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {SESSION_COLUMNS} FROM hekatekey_sessions \
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() \
               AND (idle_expires_at IS NULL OR idle_expires_at > now()) \
             ORDER BY created_at DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(session_from_row).collect()
    }
}
