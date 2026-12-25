//! [`PgAuthorizationStore`] — implements
//! [`hekatekey_identity::authorization::AuthorizationCodeStore`],
//! [`hekatekey_identity::authorization::ConsentStore`] and
//! [`hekatekey_identity::authorization::ResourceStore`] against
//! `hekatekey_authorization_codes`, `hekatekey_consents` and
//! `hekatekey_resources` (see `schema.rs`).
//!
//! [`redeem_code`](PgAuthorizationStore::redeem_code) is the
//! security-critical method: one `UPDATE ... WHERE consumed_at IS NULL
//! RETURNING` consumes a code, so of two concurrent redemptions exactly one
//! gets the row back; the loser reads it as already used.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization::{
    union_scopes, AuthorizationCode, AuthorizationCodeStore, CodeRedemption, ConsentGrant,
    ConsentStore, IssuedFromCode, ResourceServer, ResourceStore,
};
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgAuthorizationStore {
    pool: PgPool,
}

impl PgAuthorizationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn code_from_row(row: &sqlx::postgres::PgRow) -> Result<AuthorizationCode, Error> {
    let Json(mut code): Json<AuthorizationCode> = row.try_get("grant_data").map_err(db_err)?;
    // The columns are authoritative for lifetime and use.
    code.expires_at = row.try_get("expires_at").map_err(db_err)?;
    code.consumed_at = row.try_get("consumed_at").map_err(db_err)?;
    Ok(code)
}

fn issued_from_row(row: &sqlx::postgres::PgRow) -> Result<IssuedFromCode, Error> {
    Ok(IssuedFromCode {
        family_id: row.try_get("family_id").map_err(db_err)?,
        access_token_jti: row.try_get("access_token_jti").map_err(db_err)?,
        access_token_expires_at: row.try_get("access_token_expires_at").map_err(db_err)?,
    })
}

#[async_trait]
impl AuthorizationCodeStore for PgAuthorizationStore {
    #[tracing::instrument(skip_all, fields(client_id = %code.client_id))]
    async fn create_code(&self, code: &AuthorizationCode) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_authorization_codes \
                (code_hash, client_id, org_id, user_id, session_id, grant_data, created_at, \
                 expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&code.code_hash)
        .bind(&code.client_id)
        .bind(code.org_id)
        .bind(code.user_id)
        .bind(code.session_id)
        .bind(Json(code))
        .bind(code.created_at)
        .bind(code.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip_all)]
    async fn redeem_code(
        &self,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<CodeRedemption, Error> {
        if let Some(row) = sqlx::query(
            "UPDATE hekatekey_authorization_codes SET consumed_at = $2 \
             WHERE code_hash = $1 AND consumed_at IS NULL \
             RETURNING grant_data, expires_at, consumed_at",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        {
            return Ok(CodeRedemption::Redeemed(code_from_row(&row)?));
        }
        let Some(row) = sqlx::query(
            "UPDATE hekatekey_authorization_codes \
             SET replayed_at = COALESCE(replayed_at, $2) WHERE code_hash = $1 \
             RETURNING grant_data, expires_at, consumed_at, family_id, access_token_jti, \
                       access_token_expires_at",
        )
        .bind(code_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(CodeRedemption::Unknown);
        };
        Ok(CodeRedemption::AlreadyUsed {
            code: code_from_row(&row)?,
            issued: issued_from_row(&row)?,
        })
    }

    #[tracing::instrument(skip_all)]
    async fn record_issued(&self, code_hash: &str, issued: &IssuedFromCode) -> Result<bool, Error> {
        let replayed = sqlx::query_scalar(
            "UPDATE hekatekey_authorization_codes \
             SET family_id = $2, access_token_jti = $3, access_token_expires_at = $4 \
             WHERE code_hash = $1 RETURNING replayed_at IS NOT NULL",
        )
        .bind(code_hash)
        .bind(issued.family_id)
        .bind(issued.access_token_jti)
        .bind(issued.access_token_expires_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(replayed.unwrap_or(false))
    }

    #[tracing::instrument(skip(self))]
    async fn purge_codes(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_authorization_codes WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

fn consent_from_row(row: &sqlx::postgres::PgRow) -> Result<ConsentGrant, Error> {
    Ok(ConsentGrant {
        user_id: row.try_get("user_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        scopes: row.try_get("scopes").map_err(db_err)?,
        granted_at: row.try_get("granted_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
    })
}

const CONSENT_COLUMNS: &str = "user_id, client_id, org_id, scopes, granted_at, updated_at";

#[async_trait]
impl ConsentStore for PgAuthorizationStore {
    #[tracing::instrument(skip(self))]
    async fn get_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<Option<ConsentGrant>, Error> {
        sqlx::query(&format!(
            "SELECT {CONSENT_COLUMNS} FROM hekatekey_consents \
             WHERE user_id = $1 AND client_id = $2 AND org_id = $3"
        ))
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(consent_from_row)
        .transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn grant_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
        scopes: &[String],
    ) -> Result<ConsentGrant, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let existing = sqlx::query(
            "SELECT scopes FROM hekatekey_consents \
             WHERE user_id = $1 AND client_id = $2 AND org_id = $3 FOR UPDATE",
        )
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let previous: Vec<String> = match existing {
            Some(row) => row.try_get("scopes").map_err(db_err)?,
            None => Vec::new(),
        };
        let union = union_scopes(&previous, scopes);
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_consents (user_id, client_id, org_id, scopes) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (user_id, client_id, org_id) \
             DO UPDATE SET scopes = $4, updated_at = now() \
             RETURNING {CONSENT_COLUMNS}"
        ))
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .bind(&union)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        consent_from_row(&row)
    }

    #[tracing::instrument(skip(self))]
    async fn revoke_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<(), Error> {
        sqlx::query(
            "DELETE FROM hekatekey_consents WHERE user_id = $1 AND client_id = $2 AND org_id = $3",
        )
        .bind(user_id)
        .bind(client_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn list_consents(&self, user_id: Uuid) -> Result<Vec<ConsentGrant>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {CONSENT_COLUMNS} FROM hekatekey_consents WHERE user_id = $1 \
             ORDER BY granted_at"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(consent_from_row).collect()
    }
}

fn resource_from_row(row: &sqlx::postgres::PgRow) -> Result<ResourceServer, Error> {
    Ok(ResourceServer {
        resource: row.try_get("resource").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

#[async_trait]
impl ResourceStore for PgAuthorizationStore {
    #[tracing::instrument(skip(self))]
    async fn find_resource(
        &self,
        resource: &str,
        org_id: Option<Uuid>,
    ) -> Result<Option<ResourceServer>, Error> {
        // The organization's own registration wins over a global one.
        sqlx::query(
            "SELECT resource, org_id, name, created_at FROM hekatekey_resources \
             WHERE resource = $1 AND (org_id IS NULL OR org_id = $2) \
             ORDER BY org_id NULLS LAST LIMIT 1",
        )
        .bind(resource)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(resource_from_row)
        .transpose()
    }

    #[tracing::instrument(skip(self, resource), fields(resource = %resource.resource))]
    async fn create_resource(&self, resource: &ResourceServer) -> Result<ResourceServer, Error> {
        insert_resource(&self.pool, resource).await
    }

    #[tracing::instrument(skip(self))]
    async fn list_resources(&self, org_id: Option<Uuid>) -> Result<Vec<ResourceServer>, Error> {
        let rows = sqlx::query(
            "SELECT resource, org_id, name, created_at FROM hekatekey_resources \
             WHERE org_id IS NOT DISTINCT FROM $1 ORDER BY created_at, resource",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(resource_from_row).collect()
    }

    #[tracing::instrument(skip(self))]
    async fn delete_resource(&self, resource: &str, org_id: Option<Uuid>) -> Result<(), Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_resources WHERE resource = $1 AND org_id IS NOT DISTINCT FROM $2",
        )
        .bind(resource)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("resource", resource.to_string()));
        }
        Ok(())
    }
}

/// Register `resource` through `executor` (the pool, or a caller's
/// transaction). An already registered one is an error.
pub(crate) async fn insert_resource<'e, E>(
    executor: E,
    resource: &ResourceServer,
) -> Result<ResourceServer, Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "INSERT INTO hekatekey_resources (resource_id, resource, org_id, name, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT DO NOTHING \
             RETURNING resource, org_id, name, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(&resource.resource)
    .bind(resource.org_id)
    .bind(&resource.name)
    .bind(resource.created_at)
    .fetch_optional(executor)
    .await
    .map_err(db_err)?
    .ok_or_else(|| Error::invalid("resource", "this resource is already registered"))?;
    resource_from_row(&row)
}
