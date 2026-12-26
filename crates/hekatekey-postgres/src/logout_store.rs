//! OpenID Connect logout's storage ([`PgLogoutStore`]):
//!
//! - **Which RPs a session signed in to** (`hekatekey_session_clients`):
//!   one row per (session, client), written when the authorization
//!   endpoint issues a code in that session. Front-channel logout reads it
//!   to render one iframe per RP; back-channel logout reads it to know whom
//!   to notify.
//! - **Ended sessions, noticed** ([`PgLogoutStore::ended_grants`]): a row
//!   whose session was revoked — by whatever path: RP-initiated logout,
//!   sign-out, an administrator, a disabled account, a password reset,
//!   SCIM deactivation, an organization suspended — or deleted with its
//!   account, and not yet handled. Handling one
//!   ([`PgLogoutStore::end_grant`]) marks it and, in the same transaction,
//!   queues the RP's back-channel logout, so each ended session notifies
//!   each RP exactly once whatever number of instances sweep at once.
//! - **The back-channel outbox** (`hekatekey_backchannel_logouts`): one row
//!   per logout request to send, leased by a worker while it is sent,
//!   retried with backoff on recoverable failures.
//! - **Pending logout confirmations** (`hekatekey_logout_requests`): an
//!   end-session request waiting for the user's answer, bound to one
//!   browser and single-use.

use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
pub use hekatekey_identity::storage::{BackchannelLogout, EndedGrant, LogoutRequestRow};
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// The logout tables. Run by [`crate::schema::migrate`] after the core
/// schema. Same rules as that file: idempotent statements, no `;` inside a
/// statement. No foreign keys to sessions or users: a session deleted with
/// its account must still be noticed as ended.
pub const MIGRATIONS: &str = r#"
-- ── RPs signed in to through a session ──────────────────────────────────
CREATE TABLE IF NOT EXISTS hekatekey_session_clients (
    session_id  UUID        NOT NULL,
    client_id   TEXT        NOT NULL,
    user_id     UUID        NOT NULL,
    org_id      UUID        NOT NULL,
    first_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- When the session's end was handled (back-channel logout queued).
    ended_at    TIMESTAMPTZ,
    PRIMARY KEY (session_id, client_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_session_clients_open_idx
    ON hekatekey_session_clients (session_id) WHERE ended_at IS NULL;

-- ── Back-channel logout outbox ──────────────────────────────────────────
-- logout_id is the Logout Token's jti, the same on every retransmission.
CREATE TABLE IF NOT EXISTS hekatekey_backchannel_logouts (
    logout_id        UUID        PRIMARY KEY,
    client_id        TEXT        NOT NULL,
    user_id          UUID        NOT NULL,
    org_id           UUID        NOT NULL,
    session_id       UUID        NOT NULL,
    uri              TEXT        NOT NULL,
    status           TEXT        NOT NULL DEFAULT 'pending',
    attempts         INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until      TIMESTAMPTZ,
    last_error       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_backchannel_logouts_due_idx
    ON hekatekey_backchannel_logouts (next_attempt_at) WHERE status = 'pending';

-- ── End-session requests awaiting the user's confirmation ──────────────
-- browser_hash: SHA-256 of the hekatekey_browser cookie of the browser the
-- request belongs to (NULL until a browser picks up a request that came
-- by cross-site POST, which carries no cookies).
CREATE TABLE IF NOT EXISTS hekatekey_logout_requests (
    request_id    UUID        PRIMARY KEY,
    browser_hash  TEXT,
    state         JSONB       NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    completed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_logout_requests_expires_idx
    ON hekatekey_logout_requests (expires_at)
"#;

/// The Keycloak realm each sign-in came through: a Logout Token carries the
/// issuer and the client id of the ID token it answers (Back-Channel Logout
/// §2.4), and only the sign-in knows which.
pub const REALM_MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_session_clients ADD COLUMN IF NOT EXISTS realm TEXT;
ALTER TABLE hekatekey_backchannel_logouts ADD COLUMN IF NOT EXISTS realm TEXT
"#;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const BACKCHANNEL_COLUMNS: &str = "logout_id, client_id, user_id, org_id, session_id, realm, uri, \
     attempts, status, last_error";

fn backchannel_from_row(row: &sqlx::postgres::PgRow) -> Result<BackchannelLogout, Error> {
    Ok(BackchannelLogout {
        logout_id: row.try_get("logout_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        session_id: row.try_get("session_id").map_err(db_err)?,
        realm: row.try_get("realm").map_err(db_err)?,
        uri: row.try_get("uri").map_err(db_err)?,
        attempts: row.try_get("attempts").map_err(db_err)?,
        status: row.try_get("status").map_err(db_err)?,
        last_error: row.try_get("last_error").map_err(db_err)?,
    })
}

/// See the module doc comment.
#[derive(Clone)]
pub struct PgLogoutStore {
    pool: PgPool,
}

impl PgLogoutStore {
    pub fn new(pool: PgPool) -> Self {
        PgLogoutStore { pool }
    }

    // ── sessions and their RPs ──────────────────────────────────────────

    /// Record that `client_id` got a grant in `session_id` (idempotent),
    /// under Keycloak realm `realm` if any (the latest sign-in's).
    pub async fn record_session_client(
        &self,
        session_id: Uuid,
        client_id: &str,
        user_id: Uuid,
        org_id: Uuid,
        realm: Option<&str>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_session_clients \
                (session_id, client_id, user_id, org_id, realm) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (session_id, client_id) DO UPDATE \
             SET last_at = now(), realm = EXCLUDED.realm",
        )
        .bind(session_id)
        .bind(client_id)
        .bind(user_id)
        .bind(org_id)
        .bind(realm)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// The clients that got a grant in `session_id`, oldest first.
    pub async fn clients_of_session(&self, session_id: Uuid) -> Result<Vec<String>, Error> {
        sqlx::query_scalar(
            "SELECT client_id FROM hekatekey_session_clients WHERE session_id = $1 \
             ORDER BY first_at, client_id",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    /// Up to `limit` grants whose session was revoked (or deleted) and that
    /// were not handled yet.
    pub async fn ended_grants(&self, limit: u32) -> Result<Vec<EndedGrant>, Error> {
        let rows = sqlx::query(
            "SELECT sc.session_id, sc.client_id, sc.user_id, sc.org_id, sc.realm \
             FROM hekatekey_session_clients sc \
             LEFT JOIN hekatekey_sessions s ON s.session_id = sc.session_id \
             WHERE sc.ended_at IS NULL \
               AND (s.session_id IS NULL OR s.revoked_at IS NOT NULL) \
             ORDER BY sc.first_at LIMIT $1",
        )
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| {
                Ok(EndedGrant {
                    session_id: row.try_get("session_id").map_err(db_err)?,
                    client_id: row.try_get("client_id").map_err(db_err)?,
                    user_id: row.try_get("user_id").map_err(db_err)?,
                    org_id: row.try_get("org_id").map_err(db_err)?,
                    realm: row.try_get("realm").map_err(db_err)?,
                })
            })
            .collect()
    }

    /// Mark `grant` handled and, when `backchannel_uri` is given, queue its
    /// back-channel logout — atomically. `false` when another worker
    /// handled it first (nothing is queued then).
    pub async fn end_grant(
        &self,
        grant: &EndedGrant,
        backchannel_uri: Option<&str>,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let marked = sqlx::query(
            "UPDATE hekatekey_session_clients SET ended_at = now() \
             WHERE session_id = $1 AND client_id = $2 AND ended_at IS NULL",
        )
        .bind(grant.session_id)
        .bind(&grant.client_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected()
            == 1;
        if marked {
            if let Some(uri) = backchannel_uri {
                sqlx::query(
                    "INSERT INTO hekatekey_backchannel_logouts \
                        (logout_id, client_id, user_id, org_id, session_id, realm, uri) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(Uuid::new_v4())
                .bind(&grant.client_id)
                .bind(grant.user_id)
                .bind(grant.org_id)
                .bind(grant.session_id)
                .bind(&grant.realm)
                .bind(uri)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(marked)
    }

    /// Revoke the offline (`offline_access`) refresh-token families issued
    /// from `session_id` — the ones that outlive their session unless the
    /// logout policy says otherwise. Returns how many.
    pub async fn revoke_offline_families(&self, session_id: Uuid) -> Result<u64, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_refresh_families \
             SET revoked_at = now(), revoked_reason = 'session_ended' \
             WHERE session_id = $1 AND revoked_at IS NULL AND offline",
        )
        .bind(session_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    // ── the back-channel outbox ─────────────────────────────────────────

    /// Lease up to `limit` due pending requests for `lease`.
    ///
    /// Due-ness and the lease are decided by the database clock, the one
    /// that stamps `next_attempt_at` when a request is queued (its
    /// default) and when a retry is scheduled ([`Self::backchannel_failed`]):
    /// comparing against the caller's clock instead left a request just
    /// queued (or made due) undelivered whenever that clock lagged the
    /// database's, even by a millisecond, and leases of instances with
    /// different clocks disagreed.
    pub async fn claim_backchannel(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let rows = sqlx::query(&format!(
            "UPDATE hekatekey_backchannel_logouts \
             SET lease_until = clock_timestamp() + make_interval(secs => $1) \
             WHERE logout_id IN ( \
                SELECT logout_id FROM hekatekey_backchannel_logouts \
                WHERE status = 'pending' AND next_attempt_at <= clock_timestamp() \
                  AND (lease_until IS NULL OR lease_until < clock_timestamp()) \
                ORDER BY next_attempt_at LIMIT $2 \
                FOR UPDATE SKIP LOCKED) \
             RETURNING {BACKCHANNEL_COLUMNS}"
        ))
        .bind(lease.num_milliseconds() as f64 / 1000.0)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(backchannel_from_row).collect()
    }

    /// The RP accepted the logout.
    pub async fn backchannel_delivered(&self, logout_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_backchannel_logouts \
             SET status = 'delivered', attempts = attempts + 1, lease_until = NULL, \
                 last_error = NULL, finished_at = now() \
             WHERE logout_id = $1",
        )
        .bind(logout_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// An attempt failed: retry after `retry_in` (on the database clock,
    /// see [`Self::claim_backchannel`]), or give up (`None`).
    pub async fn backchannel_failed(
        &self,
        logout_id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        match retry_in {
            Some(delay) => sqlx::query(
                "UPDATE hekatekey_backchannel_logouts \
                 SET attempts = attempts + 1, lease_until = NULL, \
                     next_attempt_at = clock_timestamp() + make_interval(secs => $2), \
                     last_error = $3 \
                 WHERE logout_id = $1",
            )
            .bind(logout_id)
            .bind(delay.num_milliseconds() as f64 / 1000.0)
            .bind(reason),
            None => sqlx::query(
                "UPDATE hekatekey_backchannel_logouts \
                 SET status = 'failed', attempts = attempts + 1, lease_until = NULL, \
                     last_error = $2, finished_at = now() \
                 WHERE logout_id = $1",
            )
            .bind(logout_id)
            .bind(reason),
        }
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Every back-channel logout queued for `session_id` (diagnostics and
    /// tests).
    pub async fn backchannel_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<BackchannelLogout>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {BACKCHANNEL_COLUMNS} FROM hekatekey_backchannel_logouts \
             WHERE session_id = $1 ORDER BY created_at, client_id"
        ))
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(backchannel_from_row).collect()
    }

    /// Housekeeping: drop finished deliveries and handled grants finished
    /// before `before`, grants of sessions that simply expired before
    /// `before`, and expired end-session requests.
    pub async fn prune(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let mut pruned = 0;
        for statement in [
            "DELETE FROM hekatekey_backchannel_logouts \
             WHERE status <> 'pending' AND finished_at < $1",
            "DELETE FROM hekatekey_session_clients WHERE ended_at < $1",
            "DELETE FROM hekatekey_session_clients sc USING hekatekey_sessions s \
             WHERE s.session_id = sc.session_id AND sc.ended_at IS NULL \
               AND s.revoked_at IS NULL AND s.expires_at < $1",
            "DELETE FROM hekatekey_logout_requests WHERE expires_at < $1",
        ] {
            pruned += sqlx::query(statement)
                .bind(before)
                .execute(&self.pool)
                .await
                .map_err(db_err)?
                .rows_affected();
        }
        Ok(pruned)
    }

    // ── end-session requests ────────────────────────────────────────────

    /// Store a request; `browser_hash` `None` until a browser picks it up.
    pub async fn create_request(
        &self,
        request_id: Uuid,
        browser_hash: Option<&str>,
        state: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_logout_requests (request_id, browser_hash, state, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(request_id)
        .bind(browser_hash)
        .bind(state)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// An open (not completed, not expired) request.
    pub async fn open_request(
        &self,
        request_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<LogoutRequestRow>, Error> {
        let row = sqlx::query(
            "SELECT request_id, browser_hash, state, expires_at FROM hekatekey_logout_requests \
             WHERE request_id = $1 AND completed_at IS NULL AND expires_at > $2",
        )
        .bind(request_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|row| {
            Ok(LogoutRequestRow {
                request_id: row.try_get("request_id").map_err(db_err)?,
                browser_hash: row.try_get("browser_hash").map_err(db_err)?,
                state: row.try_get("state").map_err(db_err)?,
                expires_at: row.try_get("expires_at").map_err(db_err)?,
            })
        })
        .transpose()
    }

    /// Bind an unbound request to a browser and replace its state. `false`
    /// when it was already bound (or is gone).
    pub async fn bind_request(
        &self,
        request_id: Uuid,
        browser_hash: &str,
        state: &Value,
    ) -> Result<bool, Error> {
        Ok(sqlx::query(
            "UPDATE hekatekey_logout_requests SET browser_hash = $2, state = $3 \
             WHERE request_id = $1 AND browser_hash IS NULL AND completed_at IS NULL",
        )
        .bind(request_id)
        .bind(browser_hash)
        .bind(state)
        .execute(&self.pool)
        .await
        .map_err(db_err)?
        .rows_affected()
            == 1)
    }

    /// Complete a request, once: `false` when it was already completed.
    pub async fn complete_request(
        &self,
        request_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        Ok(sqlx::query(
            "UPDATE hekatekey_logout_requests SET completed_at = $2 \
             WHERE request_id = $1 AND completed_at IS NULL AND expires_at > $2",
        )
        .bind(request_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?
        .rows_affected()
            == 1)
    }
}
