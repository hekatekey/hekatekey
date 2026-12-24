//! [`PgUiStore`] — hosted-UI customization: uploaded assets, custom
//! stylesheets and template overrides, each for one scope (`global` or
//! `org:<uuid>`). Validation (content sniffing, the CSS rules, the template
//! contract) is the server's job before it calls in here; this store keeps
//! versions and the one active version per scope (and page).

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub struct PgUiStore {
    pool: PgPool,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// An uploaded asset's metadata (without its bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiAsset {
    pub asset_id: Uuid,
    pub scope: String,
    pub kind: String,
    pub content_type: String,
    pub sha256: String,
    pub size: i64,
    pub created_at: DateTime<Utc>,
}

/// One stored version of a stylesheet or template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiVersion {
    pub version: i32,
    pub source: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
}

fn version_from_row(row: &sqlx::postgres::PgRow, column: &str) -> Result<UiVersion, Error> {
    Ok(UiVersion {
        version: row.try_get("version").map_err(db_err)?,
        source: row.try_get(column).map_err(db_err)?,
        active: row.try_get("active").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        created_by: row.try_get("created_by").map_err(db_err)?,
    })
}

async fn lock_scope(tx: &mut Transaction<'_, Postgres>, key: &str) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(key)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

impl PgUiStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── assets ──────────────────────────────────────────────────────────

    #[tracing::instrument(skip(self, bytes))]
    pub async fn create_asset(
        &self,
        scope: &str,
        kind: &str,
        content_type: &str,
        sha256: &str,
        bytes: &[u8],
        created_by: Option<Uuid>,
    ) -> Result<UiAsset, Error> {
        let row = sqlx::query(
            "INSERT INTO hekatekey_ui_assets \
                (asset_id, scope, kind, content_type, sha256, bytes, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING asset_id, scope, kind, content_type, sha256, length(bytes)::bigint AS size, \
                       created_at",
        )
        .bind(Uuid::new_v4())
        .bind(scope)
        .bind(kind)
        .bind(content_type)
        .bind(sha256)
        .bind(bytes)
        .bind(created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        asset_from_row(&row)
    }

    /// An asset and its bytes.
    #[tracing::instrument(skip(self))]
    pub async fn asset(&self, asset_id: Uuid) -> Result<Option<(UiAsset, Vec<u8>)>, Error> {
        let Some(row) = sqlx::query(
            "SELECT asset_id, scope, kind, content_type, sha256, length(bytes)::bigint AS size, \
                    created_at, bytes \
             FROM hekatekey_ui_assets WHERE asset_id = $1",
        )
        .bind(asset_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        Ok(Some((
            asset_from_row(&row)?,
            row.try_get("bytes").map_err(db_err)?,
        )))
    }

    #[tracing::instrument(skip(self))]
    pub async fn list_assets(&self, scope: &str) -> Result<Vec<UiAsset>, Error> {
        let rows = sqlx::query(
            "SELECT asset_id, scope, kind, content_type, sha256, length(bytes)::bigint AS size, \
                    created_at \
             FROM hekatekey_ui_assets WHERE scope = $1 ORDER BY created_at",
        )
        .bind(scope)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(asset_from_row).collect()
    }

    #[tracing::instrument(skip(self))]
    pub async fn delete_asset(&self, scope: &str, asset_id: Uuid) -> Result<(), Error> {
        let result =
            sqlx::query("DELETE FROM hekatekey_ui_assets WHERE asset_id = $1 AND scope = $2")
                .bind(asset_id)
                .bind(scope)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("asset", asset_id.to_string()));
        }
        Ok(())
    }

    // ── stylesheets ─────────────────────────────────────────────────────

    /// Store `css` as the next version for `scope` and make it active.
    #[tracing::instrument(skip(self, css))]
    pub async fn put_stylesheet(
        &self,
        scope: &str,
        css: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_scope(&mut tx, &format!("css:{scope}")).await?;
        sqlx::query(
            "UPDATE hekatekey_ui_stylesheets SET active = false WHERE scope = $1 AND active",
        )
        .bind(scope)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let row = sqlx::query(
            "INSERT INTO hekatekey_ui_stylesheets (scope, version, css, active, created_by) \
             VALUES ($1, COALESCE((SELECT max(version) FROM hekatekey_ui_stylesheets \
                                   WHERE scope = $1), 0) + 1, $2, true, $3) \
             RETURNING version, css, active, created_at, created_by",
        )
        .bind(scope)
        .bind(css)
        .bind(created_by)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        version_from_row(&row, "css")
    }

    /// The active stylesheet of `scope`.
    #[tracing::instrument(skip(self))]
    pub async fn active_stylesheet(&self, scope: &str) -> Result<Option<UiVersion>, Error> {
        sqlx::query(
            "SELECT version, css, active, created_at, created_by FROM hekatekey_ui_stylesheets \
             WHERE scope = $1 AND active",
        )
        .bind(scope)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .as_ref()
        .map(|row| version_from_row(row, "css"))
        .transpose()
    }

    #[tracing::instrument(skip(self))]
    pub async fn stylesheet_versions(&self, scope: &str) -> Result<Vec<UiVersion>, Error> {
        let rows = sqlx::query(
            "SELECT version, css, active, created_at, created_by FROM hekatekey_ui_stylesheets \
             WHERE scope = $1 ORDER BY version DESC",
        )
        .bind(scope)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| version_from_row(row, "css"))
            .collect()
    }

    /// Make `version` the active stylesheet again (`None`: deactivate all,
    /// back to no custom CSS). The version's text is returned for the
    /// caller to re-validate BEFORE calling this.
    #[tracing::instrument(skip(self))]
    pub async fn activate_stylesheet(
        &self,
        scope: &str,
        version: Option<i32>,
    ) -> Result<(), Error> {
        activate(&self.pool, "hekatekey_ui_stylesheets", scope, None, version).await
    }

    // ── templates ───────────────────────────────────────────────────────

    #[tracing::instrument(skip(self, source))]
    pub async fn put_template(
        &self,
        scope: &str,
        page: &str,
        source: &str,
        created_by: Option<Uuid>,
    ) -> Result<UiVersion, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_scope(&mut tx, &format!("template:{scope}:{page}")).await?;
        sqlx::query(
            "UPDATE hekatekey_ui_templates SET active = false \
             WHERE scope = $1 AND page = $2 AND active",
        )
        .bind(scope)
        .bind(page)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let row = sqlx::query(
            "INSERT INTO hekatekey_ui_templates (scope, page, version, source, active, created_by) \
             VALUES ($1, $2, COALESCE((SELECT max(version) FROM hekatekey_ui_templates \
                                       WHERE scope = $1 AND page = $2), 0) + 1, $3, true, $4) \
             RETURNING version, source, active, created_at, created_by",
        )
        .bind(scope)
        .bind(page)
        .bind(source)
        .bind(created_by)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        version_from_row(&row, "source")
    }

    /// Every active template override of `scope`: `(page, version, source)`.
    #[tracing::instrument(skip(self))]
    pub async fn active_templates(&self, scope: &str) -> Result<Vec<(String, i32, String)>, Error> {
        let rows = sqlx::query(
            "SELECT page, version, source FROM hekatekey_ui_templates \
             WHERE scope = $1 AND active ORDER BY page",
        )
        .bind(scope)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.try_get("page").map_err(db_err)?,
                    row.try_get("version").map_err(db_err)?,
                    row.try_get("source").map_err(db_err)?,
                ))
            })
            .collect()
    }

    #[tracing::instrument(skip(self))]
    pub async fn template_versions(
        &self,
        scope: &str,
        page: &str,
    ) -> Result<Vec<UiVersion>, Error> {
        let rows = sqlx::query(
            "SELECT version, source, active, created_at, created_by FROM hekatekey_ui_templates \
             WHERE scope = $1 AND page = $2 ORDER BY version DESC",
        )
        .bind(scope)
        .bind(page)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| version_from_row(row, "source"))
            .collect()
    }

    #[tracing::instrument(skip(self))]
    pub async fn activate_template(
        &self,
        scope: &str,
        page: &str,
        version: Option<i32>,
    ) -> Result<(), Error> {
        activate(
            &self.pool,
            "hekatekey_ui_templates",
            scope,
            Some(page),
            version,
        )
        .await
    }

    /// A fingerprint of every active customization of `scope` (stylesheet
    /// and template versions), for caches to notice a change.
    #[tracing::instrument(skip(self))]
    pub async fn customization_fingerprint(&self, scope: &str) -> Result<String, Error> {
        let row = sqlx::query(
            "SELECT COALESCE((SELECT string_agg(page || ':' || version, ',' ORDER BY page) \
                              FROM hekatekey_ui_templates WHERE scope = $1 AND active), '') \
                    || '|' || \
                    COALESCE((SELECT version::text FROM hekatekey_ui_stylesheets \
                              WHERE scope = $1 AND active), '') AS fingerprint",
        )
        .bind(scope)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        row.try_get("fingerprint").map_err(db_err)
    }
}

fn asset_from_row(row: &sqlx::postgres::PgRow) -> Result<UiAsset, Error> {
    Ok(UiAsset {
        asset_id: row.try_get("asset_id").map_err(db_err)?,
        scope: row.try_get("scope").map_err(db_err)?,
        kind: row.try_get("kind").map_err(db_err)?,
        content_type: row.try_get("content_type").map_err(db_err)?,
        sha256: row.try_get("sha256").map_err(db_err)?,
        size: row.try_get("size").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

async fn activate(
    pool: &PgPool,
    table: &'static str,
    scope: &str,
    page: Option<&str>,
    version: Option<i32>,
) -> Result<(), Error> {
    let page_clause = if page.is_some() { " AND page = $2" } else { "" };
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_scope(
        &mut tx,
        &match page {
            Some(page) => format!("template:{scope}:{page}"),
            None => format!("css:{scope}"),
        },
    )
    .await?;
    let deactivate =
        format!("UPDATE {table} SET active = false WHERE scope = $1{page_clause} AND active");
    let mut query = sqlx::query(&deactivate).bind(scope);
    if let Some(page) = page {
        query = query.bind(page);
    }
    query.execute(&mut *tx).await.map_err(db_err)?;
    if let Some(version) = version {
        let version_param = if page.is_some() { "$3" } else { "$2" };
        let reactivate = format!(
            "UPDATE {table} SET active = true WHERE scope = $1{page_clause} AND version = {version_param}"
        );
        let mut query = sqlx::query(&reactivate).bind(scope);
        if let Some(page) = page {
            query = query.bind(page);
        }
        let result = query
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("version", version.to_string()));
        }
    }
    tx.commit().await.map_err(db_err)?;
    Ok(())
}
