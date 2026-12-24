//! [`PgInvitationStore`] — implements
//! [`hekatekey_identity::invitation::InvitationStore`] against
//! `hekatekey_invitations` (see `schema.rs`). Only token hashes are
//! stored; see the `invitation` module doc comment in `hekatekey-identity`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::invitation::{Invitation, InvitationStore};
use hekatekey_identity::role::{normalize_role, Role};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgInvitationStore {
    pool: PgPool,
}

impl PgInvitationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const COLUMNS: &str = "invitation_id, org_id, email, role, invited_by, created_at, expires_at, \
                       accepted_at, revoked_at";

pub(crate) fn invitation_from_row(row: &sqlx::postgres::PgRow) -> Result<Invitation, Error> {
    let role_raw: String = row.try_get("role").map_err(db_err)?;
    Ok(Invitation {
        invitation_id: row.try_get("invitation_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        email: row.try_get("email").map_err(db_err)?,
        role: normalize_role(&role_raw),
        invited_by: row.try_get("invited_by").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        accepted_at: row.try_get("accepted_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
    })
}

#[async_trait]
impl InvitationStore for PgInvitationStore {
    #[tracing::instrument(skip(self, email, token_hash), fields(%org_id, role = role.as_str()))]
    async fn create_invitation(
        &self,
        org_id: Uuid,
        email: &str,
        role: Role,
        invited_by: Uuid,
        token_hash: &str,
        ttl: Duration,
    ) -> Result<Invitation, Error> {
        let invitation_id = Uuid::now_v7();
        let expires_at: DateTime<Utc> = Utc::now() + ttl;
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_invitations \
                (invitation_id, org_id, email, role, invited_by, token_hash, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING {COLUMNS}"
        ))
        .bind(invitation_id)
        .bind(org_id)
        .bind(email)
        .bind(role.as_str())
        .bind(invited_by)
        .bind(token_hash)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        invitation_from_row(&row)
    }

    #[tracing::instrument(skip_all)]
    async fn get_invitation_by_token_hash(&self, token_hash: &str) -> Result<Invitation, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_invitations WHERE token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Invitation", "token".to_string()))?;
        invitation_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_open_invitations(&self, org_id: Uuid) -> Result<Vec<Invitation>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_invitations \
             WHERE org_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL \
             ORDER BY created_at ASC"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(invitation_from_row).collect()
    }

    #[tracing::instrument(skip(self), fields(%org_id, %invitation_id))]
    async fn revoke_invitation(&self, org_id: Uuid, invitation_id: Uuid) -> Result<(), Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_invitations SET revoked_at = now() \
             WHERE invitation_id = $1 AND org_id = $2 \
               AND accepted_at IS NULL AND revoked_at IS NULL",
        )
        .bind(invitation_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Invitation", invitation_id.to_string()));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%invitation_id))]
    async fn mark_invitation_accepted(&self, invitation_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(MARK_ACCEPTED)
            .bind(invitation_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }
}

/// The single conditional update that makes a token single-use — shared
/// with `provision.rs`, which runs it inside its own transaction.
pub(crate) const MARK_ACCEPTED: &str = "UPDATE hekatekey_invitations SET accepted_at = now() \
     WHERE invitation_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL \
       AND expires_at > now()";
