//! [`PgAdminStore`] — implements
//! [`hekatekey_identity::admin::UserAdminStore`] and
//! [`hekatekey_identity::admin::SessionAdminStore`] against the
//! `suspended_at`/`disabled_at` columns and the
//! `hekatekey_platform_admins` table (see the "Session and user
//! administration" block at the end of `schema.rs`), plus
//! `hekatekey_sessions`.
//!
//! Every organization-scoped query carries `org_id = $1` in its own
//! `WHERE` clause (never only through a join), so a member or session of
//! another organization can never be read or changed through this store.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::{
    first_after, AccessState, MemberQuery, MemberRecord, SessionAdminStore, UserAdminStore,
    MAX_MEMBER_PAGE,
};
use hekatekey_identity::org_store::{Membership, User};
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::session::Session;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::session_store::{SignInsOf, ACCOUNT_SIGN_INS_SINCE, NEXT_EVENT, SIGN_INS_SINCE};
use crate::store::membership_from_row;

pub struct PgAdminStore {
    pool: PgPool,
}

impl PgAdminStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// `user_id`'s membership of `org_id`, if any, with the blocks
    /// [`UserAdminStore::access_state`] reads: one round trip, every lookup
    /// by primary key.
    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    pub async fn member_standing(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<(Option<Membership>, AccessState), Error> {
        let row = sqlx::query(&format!(
            "SELECT m.org_id, m.user_id, m.role, m.status, m.invited_at, m.joined_at, \
               m.suspended_at AS membership_suspended_at, \
               (SELECT suspended_at FROM hekatekey_organizations \
                  WHERE org_id = $1) AS organization_suspended_at, \
               (SELECT tokens_not_before FROM hekatekey_organizations \
                  WHERE org_id = $1) AS tokens_not_before, \
               (SELECT disabled_at FROM hekatekey_users \
                  WHERE user_id = $2) AS user_disabled_at, \
               {ACCOUNT_SIGN_INS_SINCE} AS account_sign_ins_since, \
               {SIGN_INS_SINCE} AS sign_ins_since, \
               clock_timestamp() AS read_at \
             FROM (SELECT 1) AS one \
             LEFT JOIN hekatekey_memberships m ON m.org_id = $1 AND m.user_id = $2",
        ))
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        let found: Option<Uuid> = row.try_get("org_id").map_err(db_err)?;
        let membership = match found {
            Some(_) => Some(membership_from_row(&row)?),
            None => None,
        };
        Ok((membership, access_from(&row)?))
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// The member-directory row: membership, profile, block timestamps and the
/// member's latest session activity in this organization.
const MEMBER_RECORD_SELECT: &str = "\
    SELECT m.org_id, m.user_id, m.role, m.status, m.invited_at, m.joined_at, m.suspended_at, \
           u.email, u.display_name, u.created_at AS user_created_at, u.disabled_at, \
           coalesce(n.user_name, u.email) AS user_name, \
           s.last_sign_in_at, s.last_seen_at \
    FROM hekatekey_memberships m \
    JOIN hekatekey_users u ON u.user_id = m.user_id \
    LEFT JOIN hekatekey_scim_users n ON n.org_id = m.org_id AND n.user_id = m.user_id \
    LEFT JOIN LATERAL ( \
        SELECT max(created_at) AS last_sign_in_at, max(last_seen_at) AS last_seen_at \
        FROM hekatekey_sessions \
        WHERE org_id = m.org_id AND user_id = m.user_id \
    ) s ON true";

/// The shared filter of a directory page and its count. `$1` org, `$2`
/// search, `$3` status, `$4` suspended. `strpos` rather than `LIKE`, so a
/// `%` or `_` a caller types is matched literally.
const MEMBER_FILTER: &str = "\
    WHERE m.org_id = $1 \
      AND ($2::text IS NULL \
           OR strpos(lower(u.email), lower($2)) > 0 \
           OR strpos(lower(n.user_name), lower($2)) > 0 \
           OR strpos(lower(coalesce(u.display_name, '')), lower($2)) > 0) \
      AND ($3::text IS NULL OR m.status = $3) \
      AND ($4::bool IS NULL OR (m.suspended_at IS NOT NULL) = $4)";

fn member_record_from_row(row: &sqlx::postgres::PgRow) -> Result<MemberRecord, Error> {
    Ok(MemberRecord {
        user: User {
            user_id: row.try_get("user_id").map_err(db_err)?,
            email: row.try_get("email").map_err(db_err)?,
            display_name: row.try_get("display_name").map_err(db_err)?,
            created_at: row.try_get("user_created_at").map_err(db_err)?,
        },
        user_name: row.try_get("user_name").map_err(db_err)?,
        membership: membership_from_row(row)?,
        suspended_at: row.try_get("suspended_at").map_err(db_err)?,
        disabled_at: row.try_get("disabled_at").map_err(db_err)?,
        last_sign_in_at: row.try_get("last_sign_in_at").map_err(db_err)?,
        last_seen_at: row.try_get("last_seen_at").map_err(db_err)?,
    })
}

pub(crate) const SESSION_COLUMNS: &str = "session_id, user_id, org_id, created_at, last_seen_at, \
                               expires_at, revoked_at, ip_address, user_agent, \
                               idle_expires_at, remember_me, \
                               COALESCE(proved_at, created_at) AS proved_at, notes";

pub(crate) fn session_from_row(row: &sqlx::postgres::PgRow) -> Result<Session, Error> {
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
        proved_at: row.try_get("proved_at").map_err(db_err)?,
        notes: row
            .try_get::<sqlx::types::Json<BTreeMap<String, String>>, _>("notes")
            .map_err(db_err)?
            .0,
    })
}

/// [`UserAdminStore::access_state`], also inside a transaction.
pub(crate) async fn access_state(
    conn: &mut PgConnection,
    user_id: Option<Uuid>,
    org_id: Uuid,
) -> Result<AccessState, Error> {
    // One round trip; every lookup is by primary key. With no user,
    // the two user-level sub-selects read NULL.
    let row = sqlx::query(&format!(
        "SELECT \
           (SELECT suspended_at FROM hekatekey_organizations \
              WHERE org_id = $1) AS organization_suspended_at, \
           (SELECT tokens_not_before FROM hekatekey_organizations \
              WHERE org_id = $1) AS tokens_not_before, \
           (SELECT suspended_at FROM hekatekey_memberships \
              WHERE org_id = $1 AND user_id = $2) AS membership_suspended_at, \
           (SELECT disabled_at FROM hekatekey_users \
              WHERE user_id = $2) AS user_disabled_at, \
           {ACCOUNT_SIGN_INS_SINCE} AS account_sign_ins_since, \
               {SIGN_INS_SINCE} AS sign_ins_since, \
           clock_timestamp() AS read_at",
    ))
    .bind(org_id)
    .bind(user_id)
    .fetch_one(conn)
    .await
    .map_err(db_err)?;
    access_from(&row)
}

fn access_from(row: &sqlx::postgres::PgRow) -> Result<AccessState, Error> {
    let time = |name: &str| {
        row.try_get::<Option<DateTime<Utc>>, _>(name)
            .map_err(db_err)
    };
    let (account, here) = (time("account_sign_ins_since")?, time("sign_ins_since")?);
    let read_at = row.try_get("read_at").map_err(db_err)?;
    Ok(AccessState {
        user_disabled_at: time("user_disabled_at")?,
        membership_suspended_at: time("membership_suspended_at")?,
        organization_suspended_at: time("organization_suspended_at")?,
        tokens_not_before: time("tokens_not_before")?,
        account_sign_ins_since: account,
        sign_ins_since: here,
        read_at: first_after(read_at, account.max(here)),
    })
}

#[async_trait]
impl UserAdminStore for PgAdminStore {
    #[tracing::instrument(skip(self, query), fields(%org_id))]
    async fn list_member_records(
        &self,
        org_id: Uuid,
        query: &MemberQuery,
    ) -> Result<(Vec<MemberRecord>, u64), Error> {
        let search = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|search| !search.is_empty());
        let status = query.status.map(|status| status.as_str());
        let limit = i64::from(query.limit.clamp(1, MAX_MEMBER_PAGE));
        let offset = i64::from(query.offset);

        let total: i64 = sqlx::query(&format!(
            "SELECT COUNT(*) AS total \
             FROM hekatekey_memberships m \
             JOIN hekatekey_users u ON u.user_id = m.user_id \
             LEFT JOIN hekatekey_scim_users n ON n.org_id = m.org_id AND n.user_id = m.user_id \
             {MEMBER_FILTER}"
        ))
        .bind(org_id)
        .bind(search)
        .bind(status)
        .bind(query.suspended)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?
        .try_get("total")
        .map_err(db_err)?;

        let rows = sqlx::query(&format!(
            "{MEMBER_RECORD_SELECT} {MEMBER_FILTER} \
             ORDER BY m.invited_at, m.user_id LIMIT $5 OFFSET $6"
        ))
        .bind(org_id)
        .bind(search)
        .bind(status)
        .bind(query.suspended)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let records = rows
            .iter()
            .map(member_record_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((records, u64::try_from(total).unwrap_or(0)))
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn get_member_record(&self, org_id: Uuid, user_id: Uuid) -> Result<MemberRecord, Error> {
        let row = sqlx::query(&format!(
            "{MEMBER_RECORD_SELECT} WHERE m.org_id = $1 AND m.user_id = $2"
        ))
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Membership", user_id.to_string()))?;
        member_record_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn set_member_suspended(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        suspended: bool,
    ) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let change = |now| Some(MemberStanding { suspended, ..now });
        crate::owners::check_change(&mut tx, org_id, user_id, change).await?;
        let member = SignInsOf::Member { org_id, user_id };
        member.lock(&mut tx).await.map_err(db_err)?;
        let result = sqlx::query(&format!(
            "UPDATE hekatekey_memberships \
             SET suspended_at = CASE WHEN $3 THEN COALESCE(suspended_at, now()) ELSE NULL END, \
                 sign_ins_since = CASE WHEN $3 THEN {NEXT_EVENT} ELSE sign_ins_since END \
             WHERE org_id = $1 AND user_id = $2"
        ))
        .bind(org_id)
        .bind(user_id)
        .bind(suspended)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Membership", user_id.to_string()));
        }
        crate::directory_store::suspended_here(&mut tx, org_id, user_id, suspended)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn set_user_disabled(&self, user_id: Uuid, disabled: bool) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let account = SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        let result = sqlx::query(&format!(
            "UPDATE hekatekey_users \
             SET disabled_at = CASE WHEN $2 THEN COALESCE(disabled_at, now()) ELSE NULL END, \
                 sign_ins_since = CASE WHEN $2 THEN {NEXT_EVENT} ELSE sign_ins_since END, \
                 updated_at = now() \
             WHERE user_id = $1"
        ))
        .bind(user_id)
        .bind(disabled)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("User", user_id.to_string()));
        }
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn set_organization_suspended(&self, org_id: Uuid, suspended: bool) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let organization = SignInsOf::Organization(org_id);
        organization.lock(&mut tx).await.map_err(db_err)?;
        let result = sqlx::query(&format!(
            "UPDATE hekatekey_organizations \
             SET suspended_at = CASE WHEN $2 THEN COALESCE(suspended_at, now()) ELSE NULL END, \
                 sign_ins_since = CASE WHEN $2 THEN {NEXT_EVENT} ELSE sign_ins_since END, \
                 updated_at = now() \
             WHERE org_id = $1"
        ))
        .bind(org_id)
        .bind(suspended)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Organization", org_id.to_string()));
        }
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn set_tokens_not_before(
        &self,
        org_id: Uuid,
        not_before: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let organization = SignInsOf::Organization(org_id);
        organization.lock(&mut tx).await.map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_organizations SET tokens_not_before = $2, updated_at = now() \
             WHERE org_id = $1",
        )
        .bind(org_id)
        .bind(not_before)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Organization", org_id.to_string()));
        }
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn access_state(
        &self,
        user_id: Option<Uuid>,
        org_id: Uuid,
    ) -> Result<AccessState, Error> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        access_state(&mut conn, user_id, org_id).await
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn is_platform_admin(&self, user_id: Uuid) -> Result<bool, Error> {
        sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_platform_admins WHERE user_id = $1) \
             AS admin",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?
        .try_get("admin")
        .map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn grant_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_platform_admins (user_id) VALUES ($1) \
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn revoke_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_platform_admins WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }
}

#[async_trait]
impl SessionAdminStore for PgAdminStore {
    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_active_sessions_for_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<Vec<Session>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {SESSION_COLUMNS} FROM hekatekey_sessions \
             WHERE org_id = $1 AND ($2::uuid IS NULL OR user_id = $2) \
               AND revoked_at IS NULL AND expires_at > now() \
               AND (idle_expires_at IS NULL OR idle_expires_at > now()) \
             ORDER BY created_at DESC"
        ))
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(session_from_row).collect()
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn revoke_sessions_for_user_in_org(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        crate::session_store::end_member_sign_ins(&mut tx, org_id, user_id)
            .await
            .map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_sessions SET revoked_at = now() \
             WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now() \
               AND (idle_expires_at IS NULL OR idle_expires_at > now())",
        )
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn revoke_all_sessions_for_org(&self, org_id: Uuid) -> Result<u64, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let organization = SignInsOf::Organization(org_id);
        organization.lock(&mut tx).await.map_err(db_err)?;
        sqlx::query(&format!(
            "UPDATE hekatekey_organizations SET sign_ins_since = {NEXT_EVENT} \
             WHERE org_id = $1"
        ))
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let result = sqlx::query(
            "UPDATE hekatekey_sessions SET revoked_at = now() \
             WHERE org_id = $1 AND revoked_at IS NULL AND expires_at > now() \
               AND (idle_expires_at IS NULL OR idle_expires_at > now())",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(result.rows_affected())
    }
}
