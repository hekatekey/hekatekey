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
        .upsert_user(
            Uuid::now_v7(),
            Some("prune@example.com"),
            Some("Prune User"),
        )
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
            "INSERT INTO hekatekey_mfa_challenges \
                (challenge_id, token_hash, user_id, org_id, expires_at, began_at, first_factor) \
             VALUES ($1, $2, $3, $4, $5, now(), '{}')",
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

#[tokio::test]
async fn pruner_cleans_sessions_refresh_families_resets_and_invitations_safely() {
    let Some((pool, db)) = isolated_pool("prune_lifecycle").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let now = Utc::now();
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Lifecycle Org").await.unwrap();
    let user = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some("lifecycle@example.com"),
            Some("Lifecycle User"),
        )
        .await
        .unwrap();

    // 1. Password resets: one older than 2d (deleted), one expired 1h ago
    //    (retained so the 24h per-account cap stays accurate).
    sqlx::query(
        "INSERT INTO hekatekey_password_resets \
         (reset_id, user_id, token_hash, created_at, expires_at, used_at) \
         VALUES ($1, $2, 'reset-old', $3, $4, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(user.user_id)
    .bind(now - Duration::days(3))
    .bind(now - Duration::days(3) + Duration::hours(1))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_password_resets \
         (reset_id, user_id, token_hash, created_at, expires_at, superseded_at) \
         VALUES ($1, $2, 'reset-recent', $3, $4, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(user.user_id)
    .bind(now - Duration::hours(2))
    .bind(now - Duration::hours(1))
    .execute(&pool)
    .await
    .unwrap();

    // 2. Invitations: old expired + old accepted (deleted), recent expired +
    //    active pending (retained).
    for (hash, exp, accepted) in [
        ("inv-old-exp", now - Duration::days(35), None),
        (
            "inv-old-acc",
            now + Duration::days(1),
            Some(now - Duration::days(35)),
        ),
        ("inv-recent-exp", now - Duration::days(5), None),
        ("inv-active", now + Duration::days(7), None),
    ] {
        sqlx::query(
            "INSERT INTO hekatekey_invitations \
             (invitation_id, org_id, email, role, invited_by, token_hash, expires_at, accepted_at) \
             VALUES ($1, $2, 'invitee@example.com', 'member', $3, $4, $5, $6)",
        )
        .bind(Uuid::now_v7())
        .bind(org.org_id)
        .bind(user.user_id)
        .bind(hash)
        .bind(exp)
        .bind(accepted)
        .execute(&pool)
        .await
        .unwrap();
    }

    // 3. Sessions + refresh families:
    //    a) Dead expired session (>7d) with dead expired refresh family -> BOTH deleted
    //       (refresh tokens cascade).
    let dead_session = Uuid::now_v7();
    let dead_family = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(dead_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_refresh_families \
         (family_id, org_id, user_id, session_id, scopes, created_at, absolute_expires_at) \
         VALUES ($1, $2, $3, $4, ARRAY['openid'], $5, $6)",
    )
    .bind(dead_family)
    .bind(org.org_id)
    .bind(user.user_id)
    .bind(dead_session)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_refresh_tokens \
         (token_hash, family_id, generation, created_at, idle_expires_at) \
         VALUES ('rt-dead', $1, 1, $2, $3)",
    )
    .bind(dead_family)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();

    //    b) Expired session (>7d) backing a LIVE offline_access refresh family ->
    //       BOTH session and refresh family MUST be preserved.
    let offline_session = Uuid::now_v7();
    let offline_family = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(offline_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_refresh_families \
         (family_id, org_id, user_id, session_id, scopes, created_at, absolute_expires_at, offline) \
         VALUES ($1, $2, $3, $4, ARRAY['openid', 'offline_access'], $5, $6, true)",
    )
    .bind(offline_family)
    .bind(org.org_id)
    .bind(user.user_id)
    .bind(offline_session)
    .bind(now - Duration::days(20))
    .bind(now + Duration::days(60))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_refresh_tokens \
         (token_hash, family_id, generation, created_at, idle_expires_at) \
         VALUES ('rt-live-offline', $1, 1, $2, $3)",
    )
    .bind(offline_family)
    .bind(now - Duration::days(1))
    .bind(now + Duration::days(13))
    .execute(&pool)
    .await
    .unwrap();

    //    c) Recently revoked session (1 day ago) -> retained within 7d window.
    let recent_revoked_session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at, revoked_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(recent_revoked_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(2))
    .bind(now + Duration::days(5))
    .bind(now - Duration::days(1))
    .execute(&pool)
    .await
    .unwrap();

    //    d) Revoked session (>7d) with an unhandled back-channel logout grant ->
    //       preserved until the logout worker finishes handling it.
    let pending_logout_session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at, revoked_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(pending_logout_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_session_clients (session_id, client_id, user_id, org_id) \
         VALUES ($1, 'rp-1', $2, $3)",
    )
    .bind(pending_logout_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .execute(&pool)
    .await
    .unwrap();

    //    e) Naturally expired (non-revoked) session (>7d) with an open
    //       session_clients record -> stale session_clients row is dropped
    //       first, then the expired session is deleted cleanly.
    let expired_rp_session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(expired_rp_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_session_clients (session_id, client_id, user_id, org_id) \
         VALUES ($1, 'rp-expired', $2, $3)",
    )
    .bind(expired_rp_session)
    .bind(user.user_id)
    .bind(org.org_id)
    .execute(&pool)
    .await
    .unwrap();

    let pruner = PgPruner::new(pool.clone());

    // While another replica holds the transaction advisory lock, a concurrent
    // prune pass returns 0 immediately without deleting anything.
    let mut lock_tx = pool.begin().await.unwrap();
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(PgPruner::LOCK_KEY)
        .fetch_one(&mut *lock_tx)
        .await
        .unwrap();
    assert!(locked);
    let skipped = pruner.prune_expired(now).await.expect("locked prune pass");
    assert_eq!(skipped.total_deleted, 0);
    lock_tx.rollback().await.unwrap();

    // Once the lock is free, the prune pass cleans dead rows and preserves all
    // active, retained, offline-backed, and logout-pending rows.
    let report = pruner.prune_expired(now).await.expect("lifecycle prune");
    // 1 reset + 2 invitations + 1 refresh family + 1 stale session_client + 2 dead sessions = 7
    assert_eq!(report.total_deleted, 7);
    assert_eq!(count(&pool, "hekatekey_password_resets").await, 1);
    assert_eq!(count(&pool, "hekatekey_invitations").await, 2);
    assert_eq!(count(&pool, "hekatekey_refresh_families").await, 1);
    assert_eq!(count(&pool, "hekatekey_refresh_tokens").await, 1);
    assert_eq!(count(&pool, "hekatekey_session_clients").await, 1);
    assert_eq!(count(&pool, "hekatekey_sessions").await, 3);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn pruner_works_on_single_connection_pool_and_does_not_rollback_prior_tables_on_error() {
    let Some((pool, db)) = isolated_pool("prune_isolation").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let now = Utc::now();
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Isolation Org").await.unwrap();
    let user = orgs
        .upsert_user(Uuid::now_v7(), Some("isolation@example.com"), None)
        .await
        .unwrap();

    // 1. A 1-connection pool must complete without deadlocking on the lock.
    sqlx::query(
        "INSERT INTO hekatekey_rate_limits (bucket_key, window_start, hits, expires_at) \
         VALUES ('single-conn-expired', $1, 1, $2)",
    )
    .bind(now)
    .bind(now - Duration::minutes(5))
    .execute(&pool)
    .await
    .unwrap();
    let single_pool = hekatekey_postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(db.admin_opts.clone().database(&db.db_name))
        .await
        .unwrap();
    let single_report = PgPruner::new(single_pool.clone())
        .prune_expired(now)
        .await
        .expect("single-connection prune succeeds");
    assert_eq!(single_report.total_deleted, 1);
    assert_eq!(count(&pool, "hekatekey_rate_limits").await, 0);
    single_pool.close().await;

    // 2. An error on a later table (hekatekey_sessions) must NOT roll back
    //    earlier tables already pruned in autocommit.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION fail_session_delete() RETURNS trigger AS $$ \
         BEGIN RAISE EXCEPTION 'simulated session delete error'; END; \
         $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_session_delete_trg \
         BEFORE DELETE ON hekatekey_sessions \
         FOR EACH ROW EXECUTE FUNCTION fail_session_delete()",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO hekatekey_rate_limits (bucket_key, window_start, hits, expires_at) \
         VALUES ('before-err', $1, 1, $2)",
    )
    .bind(now)
    .bind(now - Duration::minutes(5))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_password_resets \
         (reset_id, user_id, token_hash, created_at, expires_at, used_at) \
         VALUES ($1, $2, 'reset-before-err', $3, $4, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(user.user_id)
    .bind(now - Duration::days(3))
    .bind(now - Duration::days(3) + Duration::hours(1))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_sessions \
         (session_id, user_id, org_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(user.user_id)
    .bind(org.org_id)
    .bind(now - Duration::days(20))
    .bind(now - Duration::days(10))
    .execute(&pool)
    .await
    .unwrap();

    let pruner = PgPruner::new(pool.clone());
    let err = pruner
        .prune_expired(now)
        .await
        .expect_err("trigger failure propagates");
    assert!(err.to_string().contains("hekatekey_sessions"), "{err}");
    assert_eq!(
        count(&pool, "hekatekey_rate_limits").await,
        0,
        "prior table deletes stay committed"
    );
    assert_eq!(
        count(&pool, "hekatekey_password_resets").await,
        0,
        "prior lifecycle table deletes stay committed"
    );
    assert_eq!(count(&pool, "hekatekey_sessions").await, 1);

    // Dropping the trigger allows the next pass to finish cleanly (lock was released).
    sqlx::query("DROP TRIGGER fail_session_delete_trg ON hekatekey_sessions")
        .execute(&pool)
        .await
        .unwrap();
    let recovered = pruner
        .prune_expired(now)
        .await
        .expect("subsequent pass acquires lock and succeeds");
    assert_eq!(recovered.total_deleted, 1);
    assert_eq!(count(&pool, "hekatekey_sessions").await, 0);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn a_prune_pass_keeps_its_lock_past_idle_timeouts() {
    let Some((pool, db)) = isolated_pool("prune_idle").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO hekatekey_jwt_replay (namespace, jti, expires_at) VALUES ('t', 'j', $1)",
    )
    .bind(now - Duration::minutes(1))
    .execute(&pool)
    .await
    .unwrap();

    // The delete waits here longer than the server lets a transaction idle.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM hekatekey_jwt_replay FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let impatient = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET idle_in_transaction_session_timeout = '100ms'")
                    .execute(conn)
                    .await
                    .map(|_| ())
            })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let pruning = tokio::spawn({
        let pruner = PgPruner::new(impatient.clone());
        async move { pruner.prune_expired(now).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let mut other = pool.begin().await.unwrap();
    let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(PgPruner::LOCK_KEY)
        .fetch_one(&mut *other)
        .await
        .unwrap();
    other.rollback().await.unwrap();
    assert!(!free, "one pass at a time");
    blocker.rollback().await.unwrap();

    assert_eq!(pruning.await.unwrap().unwrap().total_deleted, 1);
    impatient.close().await;
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn an_organizations_pages_end_with_it() {
    let Some((pool, db)) = isolated_pool("prune_pages").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let ui = hekatekey_postgres::storage(pool.clone()).ui;
    let orgs = PgOrganizationStore::new(pool.clone());
    let gone = orgs.create_organization("Gone").await.unwrap().org_id;
    let kept = orgs.create_organization("Kept").await.unwrap().org_id;
    let scopes = [
        format!("org:{gone}"),
        format!("org:{kept}"),
        "global".into(),
    ];
    for scope in &scopes {
        ui.put_stylesheet(scope, "a{}", None).await.unwrap();
        ui.put_template(scope, "login", "<p>", None).await.unwrap();
        ui.create_asset(scope, "logo", "image/png", "x", b"x", None)
            .await
            .unwrap();
    }
    orgs.delete_organization(gone).await.unwrap();
    for table in [
        "hekatekey_ui_assets",
        "hekatekey_ui_stylesheets",
        "hekatekey_ui_templates",
    ] {
        assert_eq!(count(&pool, table).await, 2, "{table}");
    }
    pool.close().await;
    db.cleanup().await;
}
