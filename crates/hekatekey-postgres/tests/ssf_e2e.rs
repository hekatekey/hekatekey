//! What the shared contract cannot ask about the Shared Signals storage,
//! because it is about its tables. The behavior is in `contract_e2e.rs`.
//! Scratch database per test; skipped when `HEKATEKEY_TEST_DATABASE_URL`
//! isn't set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::ssf::store::{
    DeliveryMethod, NewDelivery, NewStream, SsfStore, StreamProperties,
};
use hekatekey_postgres::{PgOrganizationStore, PgSsfStore};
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
    let db_name = format!("hekatekey_ssf_{label}_{}", Uuid::new_v4().simple());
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
async fn failed_deliveries_are_pruned() {
    let Some((pool, db)) = isolated_pool("prune").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap();
    let store = PgSsfStore::new(pool.clone());
    let new = NewStream {
        stream_id: "s1".into(),
        org_id: org.org_id,
        receiver_id: Uuid::now_v7(),
        audience: "r".into(),
        properties: StreamProperties {
            events_requested: vec![],
            events_delivered: vec![],
            delivery_method: DeliveryMethod::Push,
            endpoint_url: Some("https://receiver.example.com/events".into()),
            push_authorization: None,
            description: None,
        },
    };
    store.create_stream(new, 1).await.unwrap().unwrap();
    let delivery = NewDelivery {
        jti: "j1".into(),
        stream_id: "s1".into(),
        event_id: None,
        event_type: hekatekey_identity::ssf::SSF_VERIFICATION.into(),
        control: false,
        claims: json!({}),
    };
    store.enqueue(delivery).await.unwrap();
    let queued = store.unsigned_deliveries(1).await.unwrap();
    store
        .push_failed(queued[0].seq, None, "gave up")
        .await
        .unwrap();
    let month_ago = Utc::now() - Duration::days(30);
    let pruned = store.prune(Utc::now() + Duration::days(1), month_ago).await;
    assert_eq!(pruned.unwrap(), 1);
    db.cleanup().await;
}
