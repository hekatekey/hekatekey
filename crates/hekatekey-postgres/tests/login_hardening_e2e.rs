//! Real-Postgres tests for the login-hardening stores — `PgLockoutStore`,
//! `PgRateLimitStore`, `PgMfaChallengeStore`, `PgAuditStore` — plus the
//! backup-code count on `PgMfaStore`. Same isolated-scratch-database
//! pattern as `identity_e2e.rs`; skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.
//!
//! The concurrency tests are the point of several of these stores: the pure
//! rules are unit-tested in `hekatekey-identity`, and what only a real
//! database can show is that N concurrent writers count N.

use std::str::FromStr;
use std::sync::Arc;

use chrono::{Duration, TimeZone, Utc};
use hekatekey_identity::audit::{AuditEventType, AuditQuery, AuditStore, NewAuditEvent};
use hekatekey_identity::lockout::{is_locked, LockoutPolicy, LockoutStore};
use hekatekey_identity::mfa::{generate_current_totp_code, MfaStore};
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, MfaChallengeStore, MAX_MFA_CHALLENGE_ATTEMPTS,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::rate_limit::{check_rate_limit, RateLimitPolicy, RateLimitStore};
use hekatekey_postgres::{
    PgAuditStore, PgLockoutStore, PgMfaChallengeStore, PgMfaStore, PgOrganizationStore,
    PgRateLimitStore,
};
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

async fn user_in_org(pool: &sqlx::PgPool, email: &str) -> (Uuid, Uuid) {
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let user = orgs.upsert_user(Uuid::now_v7(), email, None).await.unwrap();
    (user.user_id, org.org_id)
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
async fn lockout_counts_locks_and_clears_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("lockout").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (user_id, _) = user_in_org(&pool, "lock@acme.test").await;
    let store = PgLockoutStore::new(pool.clone());
    let policy = LockoutPolicy::default();
    let now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();

    // An unknown user reads as "no failures", never an error.
    let unknown = store.get_lockout_state(Uuid::now_v7()).await.unwrap();
    assert_eq!(unknown.failed_attempts, 0);

    for attempt in 1..=4 {
        let outcome = store
            .record_failed_attempt(user_id, &policy, now)
            .await
            .unwrap();
        assert_eq!(outcome.state.failed_attempts, attempt);
        assert!(!outcome.newly_locked);
    }
    let fifth = store
        .record_failed_attempt(user_id, &policy, now)
        .await
        .unwrap();
    assert!(fifth.newly_locked);
    let stored = store.get_lockout_state(user_id).await.unwrap();
    assert!(is_locked(&stored, now));
    assert_eq!(stored.locked_until, Some(now + Duration::minutes(15)));

    // Failing while locked does not extend the lock.
    let during = store
        .record_failed_attempt(user_id, &policy, now + Duration::minutes(10))
        .await
        .unwrap();
    assert!(!during.newly_locked);
    assert_eq!(during.state.locked_until, stored.locked_until);

    store.clear(user_id).await.unwrap();
    let cleared = store.get_lockout_state(user_id).await.unwrap();
    assert_eq!(cleared.failed_attempts, 0);
    assert!(!is_locked(&cleared, now));
    // Idempotent.
    store.clear(user_id).await.unwrap();

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_failures_are_all_counted() {
    let Some((pool, db)) = isolated_pool("lockout_race").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (user_id, _) = user_in_org(&pool, "race@acme.test").await;
    let store = Arc::new(PgLockoutStore::new(pool.clone()));
    let policy = LockoutPolicy {
        max_failed_attempts: 1_000,
        ..LockoutPolicy::default()
    };
    let now = Utc::now();
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.record_failed_attempt(user_id, &policy, now).await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(
        store
            .get_lockout_state(user_id)
            .await
            .unwrap()
            .failed_attempts,
        12,
        "a lost update would let an attacker exceed the limit"
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_counts_exactly_under_concurrency_and_purges() {
    let Some((pool, db)) = isolated_pool("rate_limit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = Arc::new(PgRateLimitStore::new(pool.clone()));
    let policy = RateLimitPolicy {
        max_requests: 5,
        window: Duration::minutes(15),
    };
    let now = Utc::now();

    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move {
                check_rate_limit(store.as_ref(), "login:203.0.113.7", &policy, now)
                    .await
                    .unwrap()
                    .allowed
            })
        })
        .collect();
    let mut allowed = 0;
    for task in tasks {
        if task.await.unwrap() {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 5, "exactly the limit passes, however it races");

    // Another key is independent.
    assert!(
        check_rate_limit(store.as_ref(), "login:203.0.113.8", &policy, now)
            .await
            .unwrap()
            .allowed
    );

    // Everything above ends within the hour; purging from the far future
    // removes it all, purging from the past removes nothing.
    assert_eq!(
        store.purge_expired(now - Duration::hours(1)).await.unwrap(),
        0
    );
    assert_eq!(
        store.purge_expired(now + Duration::hours(1)).await.unwrap(),
        2
    );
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

#[tokio::test(flavor = "multi_thread")]
async fn mfa_challenges_are_single_use_expire_and_burn_after_too_many_wrong_codes() {
    let Some((pool, db)) = isolated_pool("mfa_challenge").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (user_id, org_id) = user_in_org(&pool, "challenge@acme.test").await;
    let store = Arc::new(PgMfaChallengeStore::new(pool.clone()));

    // Open, then consumed exactly once even when raced.
    let token = generate_challenge_token();
    let challenge = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&token),
            Duration::minutes(5),
        )
        .await
        .unwrap();
    assert_eq!(challenge.user_id, user_id);
    assert_eq!(challenge.org_id, org_id);
    let found = store
        .find_open_challenge(&hash_challenge_token(&token), Utc::now())
        .await
        .unwrap()
        .expect("open");
    assert_eq!(found.challenge_id, challenge.challenge_id);
    // The raw token never matches: only its hash is stored.
    assert!(store
        .find_open_challenge(&token, Utc::now())
        .await
        .unwrap()
        .is_none());

    let now = Utc::now();
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let store = store.clone();
            let id = challenge.challenge_id;
            tokio::spawn(async move { store.consume_challenge(id, now).await.unwrap() })
        })
        .collect();
    let mut consumed = 0;
    for task in tasks {
        if task.await.unwrap() {
            consumed += 1;
        }
    }
    assert_eq!(consumed, 1, "one challenge, one session");
    assert!(store
        .find_open_challenge(&hash_challenge_token(&token), Utc::now())
        .await
        .unwrap()
        .is_none());

    // Expired: not found, not consumable.
    let expired_token = generate_challenge_token();
    let expired = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&expired_token),
            Duration::minutes(5),
        )
        .await
        .unwrap();
    let later = Utc::now() + Duration::minutes(6);
    assert!(store
        .find_open_challenge(&hash_challenge_token(&expired_token), later)
        .await
        .unwrap()
        .is_none());
    assert!(!store
        .consume_challenge(expired.challenge_id, later)
        .await
        .unwrap());

    // Burned after the attempt limit.
    let burn_token = generate_challenge_token();
    let burn = store
        .create_challenge(
            user_id,
            org_id,
            &hash_challenge_token(&burn_token),
            Duration::minutes(5),
        )
        .await
        .unwrap();
    for expected in 1..MAX_MFA_CHALLENGE_ATTEMPTS {
        assert_eq!(
            store
                .record_failed_attempt(burn.challenge_id)
                .await
                .unwrap(),
            expected
        );
        assert!(store
            .find_open_challenge(&hash_challenge_token(&burn_token), Utc::now())
            .await
            .unwrap()
            .is_some());
    }
    assert_eq!(
        store
            .record_failed_attempt(burn.challenge_id)
            .await
            .unwrap(),
        MAX_MFA_CHALLENGE_ATTEMPTS
    );
    assert!(store
        .find_open_challenge(&hash_challenge_token(&burn_token), Utc::now())
        .await
        .unwrap()
        .is_none());
    assert!(!store
        .consume_challenge(burn.challenge_id, Utc::now())
        .await
        .unwrap());

    assert!(
        store
            .purge_expired(Utc::now() + Duration::hours(1))
            .await
            .unwrap()
            >= 3
    );

    db.cleanup().await;
}

#[tokio::test]
async fn audit_events_are_recorded_sanitized_filtered_paginated_and_immutable() {
    let Some((pool, db)) = isolated_pool("audit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgAuditStore::new(pool.clone());
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();
    let base = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();

    let first = store
        .record(
            NewAuditEvent::new(AuditEventType::LoginSucceeded)
                .org(org_a)
                .actor_user(alice)
                .ip(Some("203.0.113.7"))
                .user_agent(Some("test-agent"))
                .metadata(json!({ "method": "password", "password": "hunter2" }))
                .occurred_at(base),
        )
        .await
        .unwrap();
    assert_eq!(first.event_type, AuditEventType::LoginSucceeded);
    assert_eq!(first.created_at, base, "the event's own time is kept");
    assert_eq!(first.metadata["method"], "password");
    assert_eq!(first.metadata["password"], "[REDACTED]");
    assert_eq!(first.ip.as_deref(), Some("203.0.113.7"));

    for minute in 1..=4 {
        store
            .record(
                NewAuditEvent::new(AuditEventType::LoginFailed)
                    .org(org_a)
                    .target_user(bob)
                    .occurred_at(base + Duration::minutes(minute)),
            )
            .await
            .unwrap();
    }
    store
        .record(
            NewAuditEvent::new(AuditEventType::Logout)
                .org(org_b)
                .actor_user(alice)
                .occurred_at(base + Duration::minutes(5)),
        )
        .await
        .unwrap();
    // No org at all: never matches an org filter.
    store
        .record(
            NewAuditEvent::new(AuditEventType::LoginFailed)
                .occurred_at(base + Duration::minutes(6)),
        )
        .await
        .unwrap();

    // Org scoping is exact.
    let org_a_page = store
        .list(&AuditQuery {
            org_id: Some(org_a),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(org_a_page.events.len(), 5);
    assert!(org_a_page.events.iter().all(|e| e.org_id == Some(org_a)));
    // Newest first.
    assert!(org_a_page
        .events
        .windows(2)
        .all(|pair| pair[0].created_at >= pair[1].created_at));
    assert!(org_a_page.next_cursor.is_none());

    // By user matches actor or target, still within the org.
    let alice_in_a = store
        .list(&AuditQuery {
            org_id: Some(org_a),
            user_id: Some(alice),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(alice_in_a.events.len(), 1);
    let bob_everywhere = store
        .list(&AuditQuery {
            user_id: Some(bob),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(bob_everywhere.events.len(), 4);

    // Type and time range.
    let failed_window = store
        .list(&AuditQuery {
            event_type: Some(AuditEventType::LoginFailed),
            since: Some(base + Duration::minutes(2)),
            until: Some(base + Duration::minutes(4)),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(
        failed_window.events.len(),
        2,
        "since inclusive, until exclusive"
    );

    // Keyset pagination walks every row exactly once.
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = store
            .list(&AuditQuery {
                limit: Some(2),
                cursor,
                ..AuditQuery::default()
            })
            .await
            .unwrap();
        seen.extend(page.events.iter().map(|e| e.event_id));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(seen.len(), 7);
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 7);

    // Append-only: an UPDATE changes nothing.
    sqlx::query("UPDATE hekatekey_audit_events SET event_type = 'logout' WHERE event_id = $1")
        .bind(first.event_id)
        .execute(&pool)
        .await
        .unwrap();
    let still = store
        .list(&AuditQuery {
            org_id: Some(org_a),
            user_id: Some(alice),
            ..AuditQuery::default()
        })
        .await
        .unwrap();
    assert_eq!(still.events[0].event_type, AuditEventType::LoginSucceeded);

    db.cleanup().await;
}

#[tokio::test]
async fn unused_backup_codes_are_counted() {
    let Some((pool, db)) = isolated_pool("backup_count").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (user_id, org_id) = user_in_org(&pool, "codes@acme.test").await;
    let mfa = PgMfaStore::new(pool.clone());
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 0);
    let enrollment = mfa.enroll_totp(org_id, user_id).await.unwrap();
    let code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa.confirm_totp_enrollment(user_id, &code).await.unwrap();
    // Few codes: each is an Argon2 hash, slow in a debug build.
    let codes = mfa.generate_backup_codes(user_id, 3).await.unwrap();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 3);
    assert!(mfa.consume_backup_code(user_id, &codes[0]).await.unwrap());
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 2);
    mfa.disable_totp(user_id).await.unwrap();
    assert_eq!(mfa.count_unused_backup_codes(user_id).await.unwrap(), 0);
    db.cleanup().await;
}
