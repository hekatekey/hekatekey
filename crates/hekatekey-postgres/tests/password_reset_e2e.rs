//! Real-Postgres integration tests for `PgPasswordResetStore` — same
//! isolated-scratch-database pattern as `identity_e2e.rs`: each test creates
//! its own throwaway database, migrates it, runs, and drops it. Skipped (not
//! failed) when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use chrono::Duration;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::password_reset::{hash_password_reset_token, PasswordResetStore};
use hekatekey_postgres::{PgOrganizationStore, PgPasswordResetStore};
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());

    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("connect to admin database to create a scratch db");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");

    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate scratch database");

    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

async fn seed_user(pool: &sqlx::PgPool, email: &str) -> Uuid {
    let user_id = Uuid::now_v7();
    PgOrganizationStore::new(pool.clone())
        .upsert_user(user_id, Some(email), None)
        .await
        .expect("seed user");
    user_id
}

/// Deleting a user takes their resets with them.
#[tokio::test]
async fn resets_cascade_with_their_user() {
    let Some((pool, db)) = isolated_pool("reset_cascade").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let user_id = seed_user(&pool, "ada@example.com").await;
    let reset = store
        .create_password_reset(
            user_id,
            "ada@example.com",
            &hash_password_reset_token("x"),
            Duration::minutes(60),
            None,
        )
        .await
        .unwrap();
    sqlx::query("DELETE FROM hekatekey_users WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store
            .get_password_reset_by_token_hash(&reset.token_hash)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    db.cleanup().await;
}
