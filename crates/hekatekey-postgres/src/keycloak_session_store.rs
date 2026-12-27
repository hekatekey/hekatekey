//! The sessions of a realm as Keycloak lists them, by user and by client.
//!
//! The conditions here are `SessionLife::is_active` and
//! `is_refresh_token_active` in SQL, so that a page or a count does not read
//! every session; the storage contract compares them.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakSession, SessionPage, SessionQuery,
};
use hekatekey_identity::session::{SessionLimits, SessionRule};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// Whether the session `$column` has the reference `$parameter`, when one is
/// asked for: `hekatekey_identity::admin::session_ref` in SQL.
macro_rules! referenced {
    ($column:literal, $parameter:literal) => {
        concat!(
            "($",
            $parameter,
            "::uuid IS NULL OR uuid_send($",
            $parameter,
            ") = substring(sha256(",
            "'hekatekey-identity/session-ref/v1\\000'::bytea || uuid_send(",
            $column,
            ")",
            ") FOR 16))"
        )
    };
}

/// Sessions still active at `$3`: `$1` the organization, `$2` a user, `$4`
/// and `$5` when a regular session must have started and been used after,
/// `$6` and `$7` the same for a remembered one (`$6` null: there are none), `$8` a
/// reference.
const ACTIVE: &str = concat!(
    "s.org_id = $1 AND ($2::uuid IS NULL OR s.user_id = $2) \
     AND s.revoked_at IS NULL AND s.expires_at > $3 \
     AND (s.idle_expires_at IS NULL OR s.idle_expires_at > $3) \
     AND CASE WHEN s.remember_me \
         THEN s.created_at > $6 AND ($7::timestamptz IS NULL OR s.last_seen_at > $7) \
         ELSE s.created_at > $4 AND ($5::timestamptz IS NULL OR s.last_seen_at > $5) END AND ",
    referenced!("s.session_id", "8")
);

/// Offline access still usable at `$3`: `$1` the organization, `$2` a user,
/// `$4` the clients and, for each, `$5` when it must have been given and `$6`
/// used after, `$7` a reference.
const OFFLINE: &str = concat!(
    "hekatekey_refresh_families f \
     JOIN hekatekey_refresh_tokens t ON t.family_id = f.family_id AND t.used_at IS NULL \
     JOIN unnest($4::text[], $5::timestamptz[], $6::timestamptz[]) \
          AS p (client_id, given_after, used_after) ON p.client_id = f.client_id \
     WHERE f.org_id = $1 AND ($2::uuid IS NULL OR f.user_id = $2) \
       AND f.offline AND f.revoked_at IS NULL \
       AND f.absolute_expires_at > $3 AND f.created_at > p.given_after \
       AND t.idle_expires_at > $3 AND COALESCE(t.renewed_at, t.created_at) > p.used_after AND ",
    referenced!("f.session_id", "7")
);

/// The user's name in the organization (`ScimUserRecord::user_name`), for a
/// row `x`.
const USER_NAME: &str = "COALESCE( \
     (SELECT user_name FROM hekatekey_scim_users u \
       WHERE u.org_id = $1 AND u.user_id = x.user_id), \
     (SELECT email FROM hekatekey_users a WHERE a.user_id = x.user_id), \
     x.user_id::text) AS username";

type Cutoffs = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);

fn cutoffs(limits: Option<SessionLimits>, now: DateTime<Utc>) -> Cutoffs {
    limits.map_or((None, None), |limits| {
        (Some(now - limits.max), limits.idle.map(|idle| now - idle))
    })
}

fn bounds(page: SessionPage) -> (i64, Option<i64>) {
    (page.first.into(), page.max.map(i64::from))
}

fn session_from_row(row: &sqlx::postgres::PgRow) -> Result<KeycloakSession, Error> {
    Ok(KeycloakSession {
        session_id: row.try_get("session_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        ip_address: row.try_get("ip_address").map_err(db_err)?,
        started_at: row.try_get("started_at").map_err(db_err)?,
        last_access_at: row.try_get("last_access_at").map_err(db_err)?,
        remember_me: row.try_get("remember_me").map_err(db_err)?,
        clients: row.try_get("clients").map_err(db_err)?,
    })
}

fn counts(rows: Vec<(String, i64)>) -> HashMap<String, u64> {
    rows.into_iter()
        .map(|(client_id, count)| (client_id, count.unsigned_abs()))
        .collect()
}

pub(crate) async fn online_sessions(
    pool: &PgPool,
    query: &SessionQuery<'_>,
    rule: &SessionRule,
    page: SessionPage,
) -> Result<Vec<KeycloakSession>, Error> {
    let (regular, remembered) = (
        cutoffs(Some(rule.regular), query.now),
        cutoffs(rule.remembered, query.now),
    );
    let (first, max) = bounds(page);
    let rows = sqlx::query(&format!(
        "SELECT x.*, {USER_NAME}, \
             ARRAY(SELECT sc.client_id FROM hekatekey_session_clients sc \
                   WHERE sc.session_id = x.session_id AND sc.ended_at IS NULL \
                   ORDER BY sc.client_id) AS clients \
         FROM (SELECT s.session_id, s.user_id, s.ip_address, s.created_at AS started_at, \
                      s.last_seen_at AS last_access_at, s.remember_me \
               FROM hekatekey_sessions s \
               WHERE {ACTIVE} AND ($9::text IS NULL OR EXISTS ( \
                   SELECT 1 FROM hekatekey_session_clients sc \
                   WHERE sc.session_id = s.session_id AND sc.client_id = $9 \
                     AND sc.ended_at IS NULL)) \
               ORDER BY s.created_at DESC, s.session_id OFFSET $10 LIMIT $11) x \
         ORDER BY x.started_at DESC, x.session_id"
    ))
    .bind(query.org_id)
    .bind(query.user_id)
    .bind(query.now)
    .bind(regular.0)
    .bind(regular.1)
    .bind(remembered.0)
    .bind(remembered.1)
    .bind(query.reference)
    .bind(query.client_id)
    .bind(first)
    .bind(max)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    rows.iter().map(session_from_row).collect()
}

pub(crate) async fn online_session_counts(
    pool: &PgPool,
    query: &SessionQuery<'_>,
    rule: &SessionRule,
) -> Result<HashMap<String, u64>, Error> {
    let (regular, remembered) = (
        cutoffs(Some(rule.regular), query.now),
        cutoffs(rule.remembered, query.now),
    );
    sqlx::query_as(&format!(
        "SELECT sc.client_id, count(*) FROM hekatekey_sessions s \
         JOIN hekatekey_session_clients sc ON sc.session_id = s.session_id \
         WHERE {ACTIVE} AND sc.ended_at IS NULL AND ($9::text IS NULL OR sc.client_id = $9) \
         GROUP BY sc.client_id"
    ))
    .bind(query.org_id)
    .bind(query.user_id)
    .bind(query.now)
    .bind(regular.0)
    .bind(regular.1)
    .bind(remembered.0)
    .bind(remembered.1)
    .bind(query.reference)
    .bind(query.client_id)
    .fetch_all(pool)
    .await
    .map(counts)
    .map_err(db_err)
}

pub(crate) async fn offline_clients(
    pool: &PgPool,
    query: &SessionQuery<'_>,
) -> Result<Vec<(String, ClientLifetimes)>, Error> {
    let rows: Vec<(String, Option<Json<ClientLifetimes>>)> = sqlx::query_as(concat!(
        "SELECT c.client_id, p.lifetimes \
         FROM (SELECT DISTINCT f.client_id FROM hekatekey_refresh_families f \
               WHERE f.org_id = $1 AND ($2::uuid IS NULL OR f.user_id = $2) \
                 AND f.offline AND f.revoked_at IS NULL AND f.absolute_expires_at > $3 \
                 AND ($4::text IS NULL OR f.client_id = $4) AND ",
        referenced!("f.session_id", "5"),
        ") c LEFT JOIN hekatekey_oauth_client_policies p ON p.client_id = c.client_id \
         ORDER BY c.client_id"
    ))
    .bind(query.org_id)
    .bind(query.user_id)
    .bind(query.now)
    .bind(query.client_id)
    .bind(query.reference)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    let lifetimes = |own: Option<Json<_>>| own.map(|Json(own)| own).unwrap_or_default();
    Ok(rows
        .into_iter()
        .map(|(client_id, own)| (client_id, lifetimes(own)))
        .collect())
}

/// `$4`, `$5` and `$6` of [`OFFLINE`].
struct OfflineCutoffs {
    clients: Vec<String>,
    given_after: Vec<DateTime<Utc>>,
    used_after: Vec<DateTime<Utc>>,
}

impl OfflineCutoffs {
    fn new(policies: &[ClientRefreshPolicy], now: DateTime<Utc>) -> Self {
        let of = |after: fn(&ClientRefreshPolicy) -> chrono::Duration| {
            policies.iter().map(|p| now - after(p)).collect()
        };
        Self {
            clients: policies.iter().map(|p| p.client_id.clone()).collect(),
            given_after: of(|p| p.policy.absolute_lifetime),
            used_after: of(|p| p.policy.idle_timeout),
        }
    }
}

pub(crate) async fn offline_sessions(
    pool: &PgPool,
    query: &SessionQuery<'_>,
    policies: &[ClientRefreshPolicy],
    page: SessionPage,
) -> Result<Vec<KeycloakSession>, Error> {
    let cutoffs = OfflineCutoffs::new(policies, query.now);
    let (first, max) = bounds(page);
    let rows = sqlx::query(&format!(
        "SELECT x.*, {USER_NAME}, false AS remember_me, \
             (SELECT s.ip_address FROM hekatekey_sessions s \
               WHERE s.session_id = x.session_id) AS ip_address \
         FROM (SELECT f.session_id, f.user_id, min(f.created_at) AS started_at, \
                      max(COALESCE(t.renewed_at, t.created_at)) \
                          FILTER (WHERE $8::text IS NULL OR f.client_id = $8) AS last_access_at, \
                      array_agg(DISTINCT f.client_id ORDER BY f.client_id) AS clients \
               FROM {OFFLINE} \
               GROUP BY f.session_id, f.user_id \
               HAVING $8::text IS NULL OR bool_or(f.client_id = $8) \
               ORDER BY min(f.created_at) DESC, f.session_id OFFSET $9 LIMIT $10) x \
         ORDER BY x.started_at DESC, x.session_id"
    ))
    .bind(query.org_id)
    .bind(query.user_id)
    .bind(query.now)
    .bind(cutoffs.clients)
    .bind(cutoffs.given_after)
    .bind(cutoffs.used_after)
    .bind(query.reference)
    .bind(query.client_id)
    .bind(first)
    .bind(max)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;
    rows.iter().map(session_from_row).collect()
}

pub(crate) async fn offline_session_counts(
    pool: &PgPool,
    query: &SessionQuery<'_>,
    policies: &[ClientRefreshPolicy],
) -> Result<HashMap<String, u64>, Error> {
    let cutoffs = OfflineCutoffs::new(policies, query.now);
    sqlx::query_as(&format!(
        "SELECT f.client_id, count(DISTINCT f.session_id) FROM {OFFLINE} \
           AND ($8::text IS NULL OR f.client_id = $8) \
         GROUP BY f.client_id"
    ))
    .bind(query.org_id)
    .bind(query.user_id)
    .bind(query.now)
    .bind(cutoffs.clients)
    .bind(cutoffs.given_after)
    .bind(cutoffs.used_after)
    .bind(query.reference)
    .bind(query.client_id)
    .fetch_all(pool)
    .await
    .map(counts)
    .map_err(db_err)
}

pub(crate) async fn revoke_client_offline_families(
    pool: &PgPool,
    org_id: Uuid,
    user_id: Uuid,
    client_id: &str,
) -> Result<u64, Error> {
    let result = sqlx::query(
        "UPDATE hekatekey_refresh_families \
         SET revoked_at = now(), revoked_reason = 'revoked' \
         WHERE org_id = $1 AND user_id = $2 AND client_id = $3 \
           AND revoked_at IS NULL AND offline",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(client_id)
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(result.rows_affected())
}
