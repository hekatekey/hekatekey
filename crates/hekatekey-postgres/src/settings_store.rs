//! Settings documents: one global row and optional per-organization
//! override rows in `hekatekey_settings`.
//!
//! This store keeps JSON documents and knows nothing about what is in them,
//! but for `customDomain`, which one organization has: the typed settings,
//! their defaults and their validation live in `hekatekey-server`'s
//! `settings` module, which validates before every write. Keeping the storage
//! untyped means a new setting never needs a migration.
//!
//! # Custom domains
//!
//! A unique index on the domain in the document decides between writes at the
//! same time. Organizations that shared a domain before the index are left
//! out of it (`custom_domain_shared`) until one of them is left with it, so
//! that nothing chooses for the operator. No row joins them later, so looking
//! for the domain among them before a write is enough.

use hekatekey_core::Error;
use hekatekey_identity::custom_domain;
pub use hekatekey_identity::storage::{SettingsRow, SettingsScope};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// `document -> customDomain` as `custom_domain::host_name` has it, or NULL.
macro_rules! domain_in {
    ($document:literal) => {
        concat!(
            "NULLIF(lower(regexp_replace(",
            $document,
            " ->> 'customDomain', '[.]?(:[0-9]*)?$', '') COLLATE \"C\"), '')"
        )
    };
}

/// The version [`mark_shared_domains`] belongs to.
pub(crate) const DOMAIN_VERSION: &str = "0024_custom_domains";

/// The unique index is [`DOMAIN_INDEX_SQL`], made once shared domains are
/// marked.
pub(crate) const DOMAIN_MIGRATIONS: &str = "ALTER TABLE hekatekey_settings \
     ADD COLUMN IF NOT EXISTS custom_domain_shared BOOLEAN NOT NULL DEFAULT false";

const DOMAIN_INDEX: &str = "hekatekey_settings_custom_domain_key";

const DOMAIN_INDEX_SQL: &str = concat!(
    "CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_settings_custom_domain_key \
     ON hekatekey_settings ((",
    domain_in!("document"),
    ")) WHERE org_id IS NOT NULL AND NOT custom_domain_shared"
);

/// The rest of the migration. Returns a note for each domain several
/// organizations have. Their settings stay as they are.
pub(crate) async fn mark_shared_domains(
    conn: &mut PgConnection,
) -> Result<Vec<String>, sqlx::Error> {
    let shared: Vec<(String, Vec<Uuid>)> = sqlx::query_as(concat!(
        "SELECT ",
        domain_in!("document"),
        " AS domain, array_agg(org_id ORDER BY org_id) FROM hekatekey_settings \
         WHERE org_id IS NOT NULL GROUP BY 1 HAVING count(*) > 1 AND ",
        domain_in!("document"),
        " IS NOT NULL ORDER BY 1"
    ))
    .fetch_all(&mut *conn)
    .await?;
    let mut notes = Vec::new();
    for (domain, organizations) in shared {
        sqlx::query(
            "UPDATE hekatekey_settings SET custom_domain_shared = true WHERE org_id = ANY($1)",
        )
        .bind(&organizations)
        .execute(&mut *conn)
        .await?;
        let organizations: Vec<String> = organizations.iter().map(Uuid::to_string).collect();
        notes.push(format!(
            "customDomain {domain} is in the settings of several organizations ({}): requests on \
             it are of none of them until it is removed from all but one",
            organizations.join(", ")
        ));
    }
    sqlx::query(DOMAIN_INDEX_SQL).execute(&mut *conn).await?;
    Ok(notes)
}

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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let current = lock(&mut tx, scope).await?;
        if current.as_ref().map(|current| current.version) != version {
            return Ok(None);
        }
        let shared = domain_shared(&mut tx, scope, document, current.as_ref()).await?;
        let insert = format!(
            "INSERT INTO hekatekey_settings (id, org_id, document, updated_by, custom_domain_shared) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING RETURNING {COLUMNS}"
        );
        let update = format!(
            "UPDATE hekatekey_settings SET document = $3, version = version + 1, \
                 updated_at = now(), updated_by = $4, custom_domain_shared = $5 \
             WHERE id = $1 AND version = $2 RETURNING {COLUMNS}"
        );
        let written = match version {
            None => sqlx::query(&insert).bind(scope.id()).bind(scope.org_id()),
            Some(version) => sqlx::query(&update).bind(scope.id()).bind(version),
        };
        let row = written
            .bind(document)
            .bind(updated_by)
            .bind(shared)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| write_error(e, scope))?;
        tx.commit().await.map_err(db_err)?;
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

/// What a write replaces.
struct Current {
    version: i64,
    /// The custom domain several organizations have, this one among them.
    shared_domain: Option<String>,
}

/// The row of `scope`, kept from other writes until the transaction ends.
async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    scope: SettingsScope,
) -> Result<Option<Current>, Error> {
    let row: Option<(i64, Option<String>)> = sqlx::query_as(concat!(
        "SELECT version, CASE WHEN custom_domain_shared THEN ",
        domain_in!("document"),
        " END FROM hekatekey_settings WHERE id = $1 FOR UPDATE"
    ))
    .bind(scope.id())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(row.map(|(version, shared_domain)| Current {
        version,
        shared_domain,
    }))
}

/// Whether other organizations still have the custom domain of `document`,
/// which `current` already shared with them. A domain that would be shared
/// anew is refused.
async fn domain_shared(
    tx: &mut Transaction<'_, Postgres>,
    scope: SettingsScope,
    document: &serde_json::Value,
    current: Option<&Current>,
) -> Result<bool, Error> {
    if scope.org_id().is_none() {
        return Ok(false);
    }
    let (domain, others): (Option<String>, bool) = sqlx::query_as(concat!(
        "SELECT wanted.domain, EXISTS (SELECT 1 FROM hekatekey_settings \
             WHERE id <> $2 AND org_id IS NOT NULL AND ",
        domain_in!("document"),
        " = wanted.domain) FROM (SELECT ",
        domain_in!("$1::jsonb"),
        " AS domain) AS wanted"
    ))
    .bind(document)
    .bind(scope.id())
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    let unchanged = current.is_some_and(|c| c.shared_domain.is_some() && c.shared_domain == domain);
    match others {
        true if unchanged => Ok(true),
        true => Err(custom_domain::taken()),
        false => Ok(false),
    }
}

/// [`PgSettingsStore::put`] inside a caller's transaction.
pub(crate) async fn put_in(
    tx: &mut Transaction<'_, Postgres>,
    scope: SettingsScope,
    document: &serde_json::Value,
    updated_by: Option<Uuid>,
) -> Result<SettingsRow, Error> {
    let current = lock(tx, scope).await?;
    let shared = domain_shared(tx, scope, document, current.as_ref()).await?;
    let row = sqlx::query(&format!(
        "INSERT INTO hekatekey_settings (id, org_id, document, updated_by, custom_domain_shared) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (id) DO UPDATE SET \
             document = EXCLUDED.document, \
             version = hekatekey_settings.version + 1, \
             updated_at = now(), \
             updated_by = EXCLUDED.updated_by, \
             custom_domain_shared = EXCLUDED.custom_domain_shared \
         RETURNING {COLUMNS}"
    ))
    .bind(scope.id())
    .bind(scope.org_id())
    .bind(document)
    .bind(updated_by)
    .bind(shared)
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
        if database.constraint() == Some(DOMAIN_INDEX) {
            return custom_domain::taken();
        }
    }
    db_err(e)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::Executor;

    use super::*;

    /// A deployment from before the index, where organizations have one
    /// domain: they are reported, nothing is lost, and nobody is chosen.
    #[tokio::test]
    async fn domains_shared_before_the_index_stay_until_an_operator_decides() {
        let Ok(url) = std::env::var("HEKATEKEY_TEST_DATABASE_URL") else {
            eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
            return;
        };
        let schema = format!("domains_{}", Uuid::new_v4().simple());
        let path = format!("SET search_path TO {schema}");
        let admin = PgPool::connect(&url).await.unwrap();
        admin
            .execute(format!("CREATE SCHEMA {schema}").as_str())
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _| {
                let path = path.clone();
                Box::pin(async move { conn.execute(path.as_str()).await.map(|_| ()) })
            })
            .connect(&url)
            .await
            .unwrap();
        crate::schema::migrate(&pool).await.unwrap();
        for sql in [
            "ALTER TABLE hekatekey_settings DROP COLUMN custom_domain_shared CASCADE",
            "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%_custom_domains'",
        ] {
            pool.execute(sql).await.unwrap();
        }
        let mut orgs = Vec::new();
        for domain in ["login.a.test", "Login.a.test.", "login.b.test"] {
            let org = Uuid::now_v7();
            sqlx::query("INSERT INTO hekatekey_organizations (org_id, name) VALUES ($1, 'Acme')")
                .bind(org)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO hekatekey_settings (id, org_id, document) \
                 VALUES ('org:' || $1::text, $1, $2)",
            )
            .bind(org)
            .bind(json!({ "customDomain": domain, "a": 1 }))
            .execute(&pool)
            .await
            .unwrap();
            orgs.push(org);
        }
        let store = PgSettingsStore::new(pool.clone());
        let before = store.list().await.unwrap();
        // Again changes nothing.
        for _ in 0..2 {
            crate::schema::migrate(&pool).await.unwrap();
            assert_eq!(store.list().await.unwrap(), before);
        }
        let mut conn = pool.acquire().await.unwrap();
        let notes = mark_shared_domains(&mut conn).await.unwrap();
        drop(conn);
        assert_eq!(notes.len(), 1, "{notes:?}");
        for told in ["login.a.test", &orgs[0].to_string(), &orgs[1].to_string()] {
            assert!(notes[0].contains(told), "{notes:?}");
        }

        let write = async |org: usize, document: Value| {
            let scope = SettingsScope::Organization(orgs[org]);
            store.put(scope, &document, None).await.map(|_| ())
        };
        let taken = |written: Result<(), Error>| {
            let refused = written.unwrap_err();
            assert_eq!(refused.to_string(), custom_domain::taken().to_string());
        };
        // Another change to either goes through, and a third stays out.
        let a = |change: i64| json!({ "customDomain": "login.a.test", "a": change });
        write(0, a(2)).await.unwrap();
        write(1, a(2)).await.unwrap();
        let scope = SettingsScope::Organization(orgs[1]);
        let version = store.get(scope).await.unwrap().map(|row| row.version);
        let replaced = store.replace(scope, &a(5), version, None).await;
        assert!(replaced.unwrap().is_some());
        taken(write(2, a(2)).await);
        // One gives it up: it is the other's, and not to be had again.
        write(0, json!({ "a": 3 })).await.unwrap();
        taken(write(0, a(4)).await);
        write(1, a(3)).await.unwrap();
        taken(write(0, a(4)).await);
        taken(write(2, a(4)).await);
        let shared = "SELECT count(*) FROM hekatekey_settings WHERE custom_domain_shared";
        let shared: i64 = sqlx::query_scalar(shared).fetch_one(&pool).await.unwrap();
        assert_eq!(shared, 0);

        pool.close().await;
        admin
            .execute(format!("DROP SCHEMA {schema} CASCADE").as_str())
            .await
            .unwrap();
    }
}
