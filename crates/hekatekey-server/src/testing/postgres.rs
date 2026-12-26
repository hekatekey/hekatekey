//! PostgreSQL for the tests: a scratch database each, on a server where the
//! current user may `CREATE DATABASE`.

use std::str::FromStr;

use async_trait::async_trait;
use hekatekey_identity::storage::Storage;
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, PgPool};
use uuid::Uuid;

use super::database::{scheme, skipping, url, Stored, TestBackend, TestDb};

#[derive(Clone)]
pub(super) struct Postgres {
    admin: PgConnectOptions,
    name: String,
    pool: PgPool,
}

/// An empty database, not migrated.
pub(super) async fn create(url: &str, label: &str) -> Postgres {
    let options = PgConnectOptions::from_str(url).expect("a valid postgres:// URL");
    let admin = options.clone().database("postgres");
    let name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());
    let mut connection = admin
        .connect()
        .await
        .expect("connect to the admin database to create a scratch db");
    sqlx::query(&format!("CREATE DATABASE \"{name}\""))
        .execute(&mut connection)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::PgPoolOptions::new()
        .max_connections(20)
        .connect_lazy_with(options.database(&name));
    Postgres { admin, name, pool }
}

#[async_trait]
impl TestBackend for Postgres {
    fn storage(&self) -> Storage {
        self.pool.storage()
    }

    async fn remove(&self) {
        self.pool.close().await;
        let Ok(mut connection) = self.admin.connect().await else {
            return;
        };
        let drop = format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.name);
        let _ = sqlx::query(&drop).execute(&mut connection).await;
    }
}

impl Stored for PgPool {
    fn storage(&self) -> Storage {
        hekatekey_postgres::storage(self.clone())
    }
}

/// An empty database, not migrated, for the tests that still use SQL.
pub async fn empty_database(label: &str) -> Option<(PgConnectOptions, TestDb)> {
    let created = for_sql(label).await?;
    let options = created.admin.clone().database(&created.name);
    Some((options, TestDb::new(created)))
}

/// A migrated database and its pool, for the tests that still use SQL.
pub async fn isolated_pool(label: &str) -> Option<(PgPool, TestDb)> {
    let created = for_sql(label).await?;
    let migrated = hekatekey_postgres::schema::migrate(&created.pool).await;
    migrated.expect("migrate the scratch database");
    Some((created.pool.clone(), TestDb::new(created)))
}

async fn for_sql(label: &str) -> Option<Postgres> {
    let url = url(label)?;
    if !matches!(scheme(&url), "postgres" | "postgresql") {
        skipping(label, "it still uses SQL, and the backend is another");
        return None;
    }
    Some(create(&url, label).await)
}
