//! [`PgClientStore`] — implements
//! [`hekatekey_identity::client::ClientStore`] against
//! `hekatekey_clients` (see `schema.rs`). Uses the trait's default
//! [`ClientStore::verify_client_secret`] implementation unchanged — a
//! single-query
//! [`get_client_secret_hash`](PgClientStore::get_client_secret_hash) plus
//! the shared constant-time compare is already exactly one round trip, so
//! there's no performance reason to override it here.

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::client::{Client, ClientStore, ScopeSet};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgClientStore {
    pool: PgPool,
}

impl PgClientStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn client_from_row(row: &sqlx::postgres::PgRow) -> Result<Client, Error> {
    Ok(Client {
        client_id: row.try_get("client_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        secret_rotated_at: row.try_get("secret_rotated_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
        // NULL here is a row from before the column existed, which
        // `from_stored` reads as full access rather than as none.
        scopes: ScopeSet::from_stored(&row.try_get::<Vec<String>, _>("scopes").map_err(db_err)?),
    })
}

#[async_trait]
impl ClientStore for PgClientStore {
    #[tracing::instrument(skip(self, name, secret_hash), fields(%org_id))]
    async fn create_client(
        &self,
        org_id: Uuid,
        name: &str,
        secret_hash: &str,
        scopes: ScopeSet,
    ) -> Result<Client, Error> {
        let client_id = Uuid::now_v7();
        let row = sqlx::query(
            "INSERT INTO hekatekey_clients (client_id, org_id, name, secret_hash, scopes) \
             VALUES ($1, $2, $3, $4, $5) \
             RETURNING client_id, org_id, name, created_at, secret_rotated_at, revoked_at, scopes",
        )
        .bind(client_id)
        .bind(org_id)
        .bind(name)
        .bind(secret_hash)
        .bind(scopes.to_stored())
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        client_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn get_client(&self, org_id: Uuid, client_id: Uuid) -> Result<Client, Error> {
        let row = sqlx::query(
            "SELECT client_id, org_id, name, created_at, secret_rotated_at, revoked_at, scopes \
             FROM hekatekey_clients WHERE client_id = $1 AND org_id = $2",
        )
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Client", client_id.to_string()))?;

        client_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn get_client_secret_hash(&self, org_id: Uuid, client_id: Uuid) -> Result<String, Error> {
        // revoked_at IS NULL is part of the WHERE, not a post-filter — see
        // the trait doc comment: unknown and already-revoked must be
        // indistinguishable to a caller.
        let row = sqlx::query(
            "SELECT secret_hash FROM hekatekey_clients \
             WHERE client_id = $1 AND org_id = $2 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Client", client_id.to_string()))?;

        row.try_get("secret_hash").map_err(db_err)
    }

    #[tracing::instrument(skip(self, new_secret_hash), fields(%org_id, %client_id))]
    async fn rotate_client_secret(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        new_secret_hash: &str,
    ) -> Result<(), Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_clients \
             SET secret_hash = $3, secret_rotated_at = now() \
             WHERE client_id = $1 AND org_id = $2 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .bind(org_id)
        .bind(new_secret_hash)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Client", client_id.to_string()));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn revoke_client(&self, org_id: Uuid, client_id: Uuid) -> Result<(), Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_clients \
             SET revoked_at = COALESCE(revoked_at, now()) \
             WHERE client_id = $1 AND org_id = $2",
        )
        .bind(client_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Client", client_id.to_string()));
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_clients(&self, org_id: Uuid) -> Result<Vec<Client>, Error> {
        let rows = sqlx::query(
            "SELECT client_id, org_id, name, created_at, secret_rotated_at, revoked_at, scopes \
             FROM hekatekey_clients WHERE org_id = $1 ORDER BY created_at ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(client_from_row).collect()
    }
}
