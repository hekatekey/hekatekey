//! The storage ports through `&dyn`, as the server uses them: each call must
//! reach the store and keep its documented guarantee. Same isolated
//! scratch-database pattern as `provision_e2e.rs`; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::storage::{
    JwtReplayStore, NewAccount, Provisioner, SettingsScope, SettingsStore, TokenBindingStore,
};
use hekatekey_postgres::{PgJwtReplayStore, PgProvisioner, PgSettingsStore, PgTokenBindingStore};
use serde_json::json;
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

#[tokio::test]
async fn ports_reach_the_stores_and_keep_their_guarantees() {
    let Some((pool, db)) = isolated_pool("ports").await else {
        return;
    };
    let until = Utc::now() + Duration::minutes(5);

    let replay = PgJwtReplayStore::new(pool.clone());
    let replay: &dyn JwtReplayStore = &replay;
    assert!(replay.record("ns", "jti", until).await.unwrap());
    assert!(!replay.record("ns", "jti", until).await.unwrap());
    assert!(replay.record("other", "jti", until).await.unwrap());

    let bindings = PgTokenBindingStore::new(pool.clone());
    let bindings: &dyn TokenBindingStore = &bindings;
    assert!(bindings.insert_seen("proof", until).await.unwrap());
    assert!(!bindings.insert_seen("proof", until).await.unwrap());

    let settings = PgSettingsStore::new(pool.clone());
    let settings: &dyn SettingsStore = &settings;
    assert!(settings.get(SettingsScope::Global).await.unwrap().is_none());

    let provisioner = PgProvisioner::new(pool.clone());
    let provisioner: &dyn Provisioner = &provisioner;
    assert!(!provisioner.any_account_exists().await.unwrap());
    let account = || NewAccount {
        email: "ada@example.com",
        display_name: None,
        password_hash: "not-a-real-hash",
    };
    provisioner
        .create_account_with_organization(account(), "First", None)
        .await
        .unwrap();
    assert!(provisioner.any_account_exists().await.unwrap());
    assert!(provisioner
        .create_account_with_organization(account(), "Second", None)
        .await
        .is_err());
    let organizations: i64 = sqlx::query_scalar("SELECT count(*) FROM hekatekey_organizations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(organizations, 1, "a refused account must write nothing");

    let first = settings
        .put(SettingsScope::Global, &json!({"a": 1}), None)
        .await
        .unwrap();
    let second = settings
        .put(SettingsScope::Global, &json!({"a": 2}), None)
        .await
        .unwrap();
    assert_eq!(second.version, first.version + 1);
    assert_eq!(second.document, json!({"a": 2}));

    pool.close().await;
    db.cleanup().await;
}
