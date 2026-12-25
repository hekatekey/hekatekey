//! Real-Postgres E2E proof of [`PgPruner`] (`StoragePruner`) and
//! [`PgDiagnostics`] (`StorageDiagnostics`).
//!
//! Inserts expired and active rows across ephemeral tables, runs
//! `prune_expired(now)`, and verifies that expired rows are deleted while
//! active rows (and decoupled-grant rows within their 24h retention window)
//! are preserved intact.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::storage::{StorageDiagnostics, StoragePruner};
use hekatekey_postgres::{PgDiagnostics, PgOrganizationStore, PgPruner};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Row};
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
    let mut admin_conn = admin_opts.clone().connect().await.expect("admin");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(5),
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

async fn count(pool: &sqlx::PgPool, table: &str) -> i64 {
    sqlx::query(&format!("SELECT count(*) AS n FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test]
async fn diagnostics_ping_and_pool_stats_work() {
    let Some((pool, db)) = isolated_pool("diag").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let diag = PgDiagnostics::new(pool.clone());
    diag.ping().await.expect("ping succeeds on healthy pool");

    let stats = diag.pool_stats().expect("pg pool reports stats");
    assert!(
        stats.active + stats.idle >= 1,
        "at least one connection in pool after ping: {stats:?}"
    );

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn pruner_deletes_expired_rows_and_preserves_active_rows() {
    let Some((pool, db)) = isolated_pool("prune").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let now = Utc::now();
    let expired = now - Duration::minutes(5);
    let active = now + Duration::minutes(30);
    let ancient = now - Duration::days(2);
    let recently_expired = now - Duration::hours(2);

    // Seed an org and user for tables with foreign keys.
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Prune Org").await.unwrap();
    let user = orgs
        .upsert_user(Uuid::now_v7(), "prune@example.com", Some("Prune User"))
        .await
        .unwrap();

    // 1. hekatekey_rate_limits (expired + active)
    for (bucket, exp) in [("login:expired", expired), ("login:active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_rate_limits (bucket_key, window_start, hits, expires_at) \
             VALUES ($1, $2, 1, $3)",
        )
        .bind(bucket)
        .bind(now)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 2. hekatekey_seen_jtis (expired + active)
    for (key, exp) in [("dpop:expired", expired), ("dpop:active", active)] {
        sqlx::query("INSERT INTO hekatekey_seen_jtis (seen_key, expires_at) VALUES ($1, $2)")
            .bind(key)
            .bind(exp)
            .execute(&pool)
            .await
            .unwrap();
    }

    // 3. hekatekey_jwt_replay (expired + active)
    for (jti, exp) in [("jti-expired", expired), ("jti-active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_jwt_replay (namespace, jti, expires_at) VALUES ('client:c1', $1, $2)",
        )
        .bind(jti)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 4. hekatekey_interactions (expired + active)
    for exp in [expired, active] {
        sqlx::query(
            "INSERT INTO hekatekey_interactions (interaction_id, browser_hash, client_id, state, expires_at) \
             VALUES ($1, 'bh', 'c1', '{}'::jsonb, $2)",
        )
        .bind(Uuid::now_v7())
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 5. hekatekey_logout_requests (expired + active)
    for exp in [expired, active] {
        sqlx::query(
            "INSERT INTO hekatekey_logout_requests (request_id, state, expires_at) \
             VALUES ($1, '{}'::jsonb, $2)",
        )
        .bind(Uuid::now_v7())
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 6. hekatekey_pushed_requests (expired + active)
    for (hash, exp) in [("par-expired", expired), ("par-active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_pushed_requests (request_uri_hash, client_id, parameters, expires_at) \
             VALUES ($1, 'c1', '{}'::jsonb, $2)",
        )
        .bind(hash)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 7. hekatekey_mfa_challenges (expired + active)
    for (hash, exp) in [("mfa-expired", expired), ("mfa-active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_mfa_challenges (challenge_id, token_hash, user_id, org_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(hash)
        .bind(user.user_id)
        .bind(org.org_id)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 8. hekatekey_webauthn_challenges (expired + active)
    for (hash, exp) in [("wa-expired", expired), ("wa-active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_webauthn_challenges (id, challenge_hash, challenge, kind, expires_at) \
             VALUES ($1, $2, 'chal', 'authentication', $3)",
        )
        .bind(Uuid::now_v7())
        .bind(hash)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 9. hekatekey_revoked_access_tokens (expired + active)
    for exp in [expired, active] {
        sqlx::query(
            "INSERT INTO hekatekey_revoked_access_tokens (jti, org_id, expires_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(org.org_id)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 10. hekatekey_authorization_codes (expired + active)
    for (hash, exp) in [("code-expired", expired), ("code-active", active)] {
        sqlx::query(
            "INSERT INTO hekatekey_authorization_codes \
             (code_hash, client_id, org_id, user_id, session_id, grant_data, expires_at) \
             VALUES ($1, 'c1', $2, $3, $4, '{}'::jsonb, $5)",
        )
        .bind(hash)
        .bind(org.org_id)
        .bind(user.user_id)
        .bind(Uuid::now_v7())
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 11. hekatekey_token_lineage (expired + active)
    for exp in [expired, active] {
        sqlx::query(
            "INSERT INTO hekatekey_token_lineage (jti, org_id, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(org.org_id)
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 12. hekatekey_device_authorizations (ancient -> deleted; recently expired within 24h -> preserved; active -> preserved)
    for (hash, code, exp) in [
        ("dev-ancient", "ANCIENT1", ancient),
        ("dev-recent", "RECENT01", recently_expired),
        ("dev-active", "ACTIVE01", active),
    ] {
        sqlx::query(
            "INSERT INTO hekatekey_device_authorizations \
             (device_code_hash, user_code, client_id, org_id, request, interval_seconds, expires_at) \
             VALUES ($1, $2, 'c1', $3, $4, 5, $5)",
        )
        .bind(hash)
        .bind(code)
        .bind(org.org_id)
        .bind(json!({}))
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 13. hekatekey_backchannel_requests (ancient -> deleted; recently expired within 24h -> preserved; active -> preserved)
    for (hash, exp) in [
        ("ciba-ancient", ancient),
        ("ciba-recent", recently_expired),
        ("ciba-active", active),
    ] {
        sqlx::query(
            "INSERT INTO hekatekey_backchannel_requests \
             (auth_req_id_hash, approval_id, client_id, org_id, user_id, delivery_mode, parameters, csrf, interval_seconds, expires_at) \
             VALUES ($1, $2, 'c1', $3, $4, 'poll', $5, 'csrf', 5, $6)",
        )
        .bind(hash)
        .bind(Uuid::now_v7())
        .bind(org.org_id)
        .bind(user.user_id)
        .bind(json!({}))
        .bind(exp)
        .execute(&pool)
        .await
        .unwrap();
    }

    let pruner = PgPruner::new(pool.clone());
    let report = pruner.prune_expired(now).await.expect("first prune pass");
    // 11 immediate-expiry tables (1 expired each) + 2 decoupled-grant tables (1 ancient each) = 13
    assert_eq!(report.total_deleted, 13);

    for table in [
        "hekatekey_rate_limits",
        "hekatekey_seen_jtis",
        "hekatekey_jwt_replay",
        "hekatekey_interactions",
        "hekatekey_logout_requests",
        "hekatekey_pushed_requests",
        "hekatekey_mfa_challenges",
        "hekatekey_webauthn_challenges",
        "hekatekey_revoked_access_tokens",
        "hekatekey_authorization_codes",
        "hekatekey_token_lineage",
    ] {
        assert_eq!(
            count(&pool, table).await,
            1,
            "expected only active row remaining in {table}"
        );
    }

    // Decoupled grants retain recently expired rows for 24h alongside active rows.
    assert_eq!(count(&pool, "hekatekey_device_authorizations").await, 2);
    assert_eq!(count(&pool, "hekatekey_backchannel_requests").await, 2);

    // Second pass with the same timestamp is a no-op.
    let second = pruner.prune_expired(now).await.expect("second prune pass");
    assert_eq!(second.total_deleted, 0);

    pool.close().await;
    db.cleanup().await;
}
