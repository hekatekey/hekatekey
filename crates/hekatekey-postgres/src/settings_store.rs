//! Settings documents: one global row and optional per-organization
//! override rows in `hekatekey_settings`.
//!
//! This store keeps JSON documents and knows nothing about what is in them:
//! the typed settings, their defaults and their validation live in
//! `hekatekey-server`'s `settings` module, which validates before every
//! write. Keeping the storage untyped means a new setting never needs a
//! migration.

use hekatekey_core::Error;
pub use hekatekey_identity::storage::{SettingsRow, SettingsScope};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub struct PgSettingsStore {
    pool: PgPool,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn row_to_settings(row: &sqlx::postgres::PgRow) -> Result<SettingsRow, Error> {
    let org_id: Option<Uuid> = row.try_get("org_id").map_err(db_err)?;
    Ok(SettingsRow {
        scope: match org_id {
            None => SettingsScope::Global,
            Some(org_id) => SettingsScope::Organization(org_id),
        },
        document: row.try_get("document").map_err(db_err)?,
        version: row.try_get("version").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
        updated_by: row.try_get("updated_by").map_err(db_err)?,
    })
}

const COLUMNS: &str = "org_id, document, version, updated_at, updated_by";

impl PgSettingsStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The document for `scope`, if one was ever written.
    pub async fn get(&self, scope: SettingsScope) -> Result<Option<SettingsRow>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_settings WHERE id = $1"
        ))
        .bind(scope.id())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(row_to_settings).transpose()
    }

    /// Every document: the global one (if any) and every organization's.
    pub async fn list(&self) -> Result<Vec<SettingsRow>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_settings ORDER BY id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(row_to_settings).collect()
    }

    /// Write `document` for `scope`, creating the row or replacing it and
    /// bumping its version. An organization that does not exist is a
    /// [`Error::NotFound`].
    pub async fn put(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        updated_by: Option<Uuid>,
    ) -> Result<SettingsRow, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row = put_in(&mut tx, scope, document, updated_by).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(row)
    }

    /// [`Self::put`], only while the document is still at `version` (`None`:
    /// while there is none). `None`: it is not, and nothing was written.
    pub async fn replace(
        &self,
        scope: SettingsScope,
        document: &serde_json::Value,
        version: Option<i64>,
        updated_by: Option<Uuid>,
    ) -> Result<Option<SettingsRow>, Error> {
        let insert = format!(
            "INSERT INTO hekatekey_settings (id, org_id, document, updated_by) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING RETURNING {COLUMNS}"
        );
        let update = format!(
            "UPDATE hekatekey_settings SET document = $3, version = version + 1, \
                 updated_at = now(), updated_by = $4 \
             WHERE id = $1 AND version = $2 RETURNING {COLUMNS}"
        );
        let written = match version {
            None => sqlx::query(&insert).bind(scope.id()).bind(scope.org_id()),
            Some(version) => sqlx::query(&update).bind(scope.id()).bind(version),
        };
        let row = written
            .bind(document)
            .bind(updated_by)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| write_error(e, scope))?;
        row.as_ref().map(row_to_settings).transpose()
    }

    /// Remove an organization's overrides (it then follows the global
    /// settings). `false` when there were none. The global row cannot be
    /// deleted.
    pub async fn delete_organization(&self, org_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_settings WHERE org_id = $1")
            .bind(org_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }
}

/// [`PgSettingsStore::put`] inside a caller's transaction.
pub(crate) async fn put_in(
    tx: &mut Transaction<'_, Postgres>,
    scope: SettingsScope,
    document: &serde_json::Value,
    updated_by: Option<Uuid>,
) -> Result<SettingsRow, Error> {
    let row = sqlx::query(&format!(
        "INSERT INTO hekatekey_settings (id, org_id, document, updated_by) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO UPDATE SET \
             document = EXCLUDED.document, \
             version = hekatekey_settings.version + 1, \
             updated_at = now(), \
             updated_by = EXCLUDED.updated_by \
         RETURNING {COLUMNS}"
    ))
    .bind(scope.id())
    .bind(scope.org_id())
    .bind(document)
    .bind(updated_by)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| write_error(e, scope))?;
    row_to_settings(&row)
}

fn write_error(e: sqlx::Error, scope: SettingsScope) -> Error {
    if let sqlx::Error::Database(database) = &e {
        if database.code().as_deref() == Some("23503") {
            return Error::not_found("Organization", scope.id());
        }
    }
    db_err(e)
}
