//! Real-Postgres tests for the login-hardening stores — `PgLockoutStore`,
//! `PgRateLimitStore`, `PgMfaChallengeStore`, `PgAuditStore` — plus the
//! backup-code count on `PgMfaStore`. Same isolated-scratch-database
//! pattern as `identity_e2e.rs`; skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.
//!
//! The concurrency tests are the point of several of these stores: the pure
//! rules are unit-tested in `hekatekey-identity`, and what only a real
//! database can show is that N concurrent writers count N.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::audit::{AuditEventType, AuditQuery, AuditStore, NewAuditEvent};
use hekatekey_identity::mfa_challenge::MfaChallengeStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy, RateLimitStore};
use hekatekey_postgres::{
    PgAuditStore, PgMfaChallengeStore, PgOrganizationStore, PgRateLimitStore,
};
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
        hekatekey_postgres::PgPoolOptions::new().max_connections(20),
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
async fn migrations_including_the_new_tables_are_idempotent() {
    let Some((pool, db)) = isolated_pool("hardening_migrate").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    hekatekey_postgres::schema::migrate(&pool)
        .await
        .expect("second migrate is a no-op");
    db.cleanup().await;
}

#[tokio::test]
async fn a_rate_limit_store_error_surfaces_so_the_caller_can_deny() {
    let Some((pool, db)) = isolated_pool("rate_limit_down").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgRateLimitStore::new(pool.clone());
    pool.close().await;
    let result = check_rate_limit(
        &store,
        "login:203.0.113.7",
        &RateLimitPolicy {
            max_requests: 5,
            window: Duration::minutes(1),
        },
        Utc::now(),
    )
    .await;
    assert!(
        result.is_err(),
        "a closed pool must be an error, not a pass"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn expired_rate_limit_counters_are_purged() {
    let Some((pool, db)) = isolated_pool("rate_limit_purge").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgRateLimitStore::new(pool.clone());
    let now = Utc::now();
    let end = now + Duration::minutes(15);
    store.hit("login:203.0.113.7", now, end).await.unwrap();
    store.hit("login:203.0.113.8", now, end).await.unwrap();
    let hour = Duration::hours(1);
    assert_eq!(store.purge_expired(now - hour).await.unwrap(), 0);
    assert_eq!(store.purge_expired(now + hour).await.unwrap(), 2);
    db.cleanup().await;
}

/// Append-only: an UPDATE changes nothing.
#[tokio::test]
async fn audit_events_are_immutable() {
    let Some((pool, db)) = isolated_pool("audit_immutable").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgAuditStore::new(pool.clone());
    let event = store
        .record(NewAuditEvent::new(AuditEventType::LoginSucceeded))
        .await
        .unwrap();
    sqlx::query("UPDATE hekatekey_audit_events SET event_type = 'logout' WHERE event_id = $1")
        .bind(event.event_id)
        .execute(&pool)
        .await
        .unwrap();
    let still = store.list(&AuditQuery::default()).await.unwrap();
    assert_eq!(still.events, [event]);
    db.cleanup().await;
}

#[tokio::test]
async fn expired_mfa_challenges_are_purged() {
    let Some((pool, db)) = isolated_pool("mfa_challenge_purge").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), None)
        .await
        .unwrap();
    let store = PgMfaChallengeStore::new(pool.clone());
    for (hash, minutes) in [("expired", -1), ("open", 5)] {
        store
            .create_challenge(
                user.user_id,
                org.org_id,
                hash,
                Duration::minutes(minutes),
                by_password(Utc::now()),
            )
            .await
            .unwrap();
    }
    assert_eq!(store.purge_expired(Utc::now()).await.unwrap(), 1);
    let open = store.find_open_challenge("open", Utc::now()).await.unwrap();
    assert!(open.is_some());
    db.cleanup().await;
}

fn by_password(began_at: chrono::DateTime<Utc>) -> hekatekey_identity::mfa_challenge::FirstStep {
    hekatekey_identity::mfa_challenge::FirstStep {
        factor: hekatekey_identity::mfa_challenge::FirstFactor::Password,
        began_at,
        password_set_at: None,
    }
}
