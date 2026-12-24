//! Real-Postgres integration tests for `PgPasswordResetStore` — same
//! isolated-scratch-database pattern as `identity_e2e.rs`: each test creates
//! its own throwaway database, migrates it, runs, and drops it. Skipped (not
//! failed) when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::password_reset::{
    generate_password_reset_token, hash_password_reset_token, password_reset_state,
    password_reset_token_matches, PasswordResetState, PasswordResetStore,
};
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
        .upsert_user(user_id, email, None)
        .await
        .expect("seed user");
    user_id
}

#[tokio::test]
async fn a_reset_is_found_by_hash_and_redeemed_exactly_once() {
    let Some((pool, db)) = isolated_pool("reset_once").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let user_id = seed_user(&pool, "ada@example.com").await;

    let token = generate_password_reset_token();
    let created = store
        .create_password_reset(
            user_id,
            &hash_password_reset_token(&token),
            Duration::minutes(60),
        )
        .await
        .unwrap();
    assert_eq!(created.user_id, user_id);
    assert_eq!(
        password_reset_state(&created, Utc::now()),
        PasswordResetState::Pending
    );

    let found = store
        .get_password_reset_by_token_hash(&hash_password_reset_token(&token))
        .await
        .unwrap();
    assert_eq!(found.reset_id, created.reset_id);
    assert!(password_reset_token_matches(&token, &found.token_hash));
    // The plaintext token is nowhere in the row.
    assert_ne!(found.token_hash, token);

    assert!(store
        .mark_password_reset_used(found.reset_id)
        .await
        .unwrap());
    assert!(
        !store
            .mark_password_reset_used(found.reset_id)
            .await
            .unwrap(),
        "a used reset cannot be used again"
    );
    let after = store
        .get_password_reset_by_token_hash(&hash_password_reset_token(&token))
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&after, Utc::now()),
        PasswordResetState::Used
    );

    let missing = store
        .get_password_reset_by_token_hash(&hash_password_reset_token("nope"))
        .await
        .unwrap_err();
    assert_eq!(missing.status_code(), 404);

    db.cleanup().await;
}

#[tokio::test]
async fn a_new_reset_supersedes_the_previous_pending_one() {
    let Some((pool, db)) = isolated_pool("reset_supersede").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let user_id = seed_user(&pool, "ada@example.com").await;
    let other_user = seed_user(&pool, "bob@example.com").await;

    let first = store
        .create_password_reset(
            user_id,
            &hash_password_reset_token("first"),
            Duration::minutes(60),
        )
        .await
        .unwrap();
    let others = store
        .create_password_reset(
            other_user,
            &hash_password_reset_token("bob"),
            Duration::minutes(60),
        )
        .await
        .unwrap();
    let second = store
        .create_password_reset(
            user_id,
            &hash_password_reset_token("second"),
            Duration::minutes(60),
        )
        .await
        .unwrap();

    let first_now = store
        .get_password_reset_by_token_hash(&first.token_hash)
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&first_now, Utc::now()),
        PasswordResetState::Superseded
    );
    assert!(!store
        .mark_password_reset_used(first.reset_id)
        .await
        .unwrap());

    // Another user's pending reset is untouched.
    let others_now = store
        .get_password_reset_by_token_hash(&others.token_hash)
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&others_now, Utc::now()),
        PasswordResetState::Pending
    );

    assert!(store
        .mark_password_reset_used(second.reset_id)
        .await
        .unwrap());

    db.cleanup().await;
}

#[tokio::test]
async fn an_expired_reset_cannot_be_redeemed() {
    let Some((pool, db)) = isolated_pool("reset_expired").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let user_id = seed_user(&pool, "ada@example.com").await;

    let expired = store
        .create_password_reset(
            user_id,
            &hash_password_reset_token("old"),
            Duration::seconds(-1),
        )
        .await
        .unwrap();
    assert_eq!(
        password_reset_state(&expired, Utc::now()),
        PasswordResetState::Expired
    );
    assert!(!store
        .mark_password_reset_used(expired.reset_id)
        .await
        .unwrap());

    db.cleanup().await;
}

#[tokio::test]
async fn requests_are_counted_per_user_within_the_window() {
    let Some((pool, db)) = isolated_pool("reset_count").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let user_id = seed_user(&pool, "ada@example.com").await;
    let other_user = seed_user(&pool, "bob@example.com").await;

    let since = Utc::now() - Duration::minutes(60);
    assert_eq!(
        store
            .count_password_resets_since(user_id, since)
            .await
            .unwrap(),
        0
    );
    for i in 0..3 {
        store
            .create_password_reset(
                user_id,
                &hash_password_reset_token(&format!("t{i}")),
                Duration::minutes(60),
            )
            .await
            .unwrap();
    }
    // Superseded and pending alike count toward the cap.
    assert_eq!(
        store
            .count_password_resets_since(user_id, since)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .count_password_resets_since(other_user, since)
            .await
            .unwrap(),
        0
    );
    // Nothing was created after a point in the future.
    assert_eq!(
        store
            .count_password_resets_since(user_id, Utc::now() + Duration::minutes(1))
            .await
            .unwrap(),
        0
    );

    db.cleanup().await;
}

#[tokio::test]
async fn a_reset_for_an_unknown_user_is_not_found() {
    let Some((pool, db)) = isolated_pool("reset_unknown").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgPasswordResetStore::new(pool.clone());
    let err = store
        .create_password_reset(
            Uuid::now_v7(),
            &hash_password_reset_token("x"),
            Duration::minutes(60),
        )
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 404);

    db.cleanup().await;
}

/// Many concurrent requests for one user still leave exactly one usable
/// reset: the per-user row lock serializes supersede-then-insert.
#[tokio::test]
async fn concurrent_requests_leave_exactly_one_pending_reset() {
    let Some((pool, db)) = isolated_pool("reset_concurrent").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = Arc::new(PgPasswordResetStore::new(pool.clone()));
    let user_id = seed_user(&pool, "ada@example.com").await;

    let mut handles = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        handles.push(tokio::spawn(async move {
            store
                .create_password_reset(
                    user_id,
                    &hash_password_reset_token(&format!("c{i}")),
                    Duration::minutes(60),
                )
                .await
        }));
    }
    for handle in handles {
        handle.await.unwrap().expect("every request succeeds");
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hekatekey_password_resets \
         WHERE user_id = $1 AND used_at IS NULL AND superseded_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pending, 1);

    db.cleanup().await;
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
            &hash_password_reset_token("x"),
            Duration::minutes(60),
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
