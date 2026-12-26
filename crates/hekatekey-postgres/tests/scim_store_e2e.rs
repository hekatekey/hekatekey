//! What the shared contract cannot ask about `PgScimStore`, because it is
//! about its tables. The behavior is in `contract_e2e.rs`. Isolated scratch
//! database per test; skipped when `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;

use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{ScimStore, UserWrite};
use hekatekey_postgres::{PgOrganizationStore, PgScimStore};
use serde_json::{json, Map};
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
    let db_name = format!("hekatekey_scim_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("admin connection");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

fn write(user_name: &str, email: &str) -> UserWrite {
    let mut document = Map::new();
    document.insert("emails".into(), json!([{ "value": email }]));
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document,
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        account_email: Some(email.into()),
        account_display_name: None,
    }
}

#[tokio::test]
async fn removing_a_membership_deletes_its_scim_rows() {
    let Some((pool, db)) = isolated_pool("rows").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let store = PgScimStore::new(pool.clone());
    let acme = orgs.create_organization("Acme").await.unwrap();
    let created = store
        .create_user(acme.org_id, &write("ann", "ann@example.com"))
        .await
        .unwrap();
    let rows = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hekatekey_scim_users WHERE user_id = $1")
            .bind(created.user_id)
            .fetch_one(&pool)
    };
    assert_eq!(rows().await.unwrap(), 1);
    orgs.remove_member(acme.org_id, created.user_id)
        .await
        .unwrap();
    assert_eq!(rows().await.unwrap(), 0);
    db.cleanup().await;
}
