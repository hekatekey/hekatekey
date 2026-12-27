//! Real-Postgres proof of the deployment tables: settings documents (one
//! global row, per-organization rows, versions, cascade on organization
//! delete), the stored seal, the migration being re-runnable, and
//! initialization writing everything in one transaction exactly once.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use hekatekey_identity::install::{InitOutcome, Installation};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_postgres::install;
use hekatekey_postgres::{
    NewAccount, PgOrganizationStore, PgSealStore, PgSettingsStore, SettingsScope,
};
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

fn seal() -> SealedRootKey {
    SealedRootKey {
        provider: "passphrase".to_string(),
        params: json!({ "m_cost": 8, "t_cost": 1, "p_cost": 1 }),
        salt: vec![1; 16],
        nonce: vec![2; 12],
        wrapped_key: vec![3; 48],
        verifier: vec![4; 32],
    }
}

/// Several instances that start at once on an empty schema migrate it once,
/// and none of them leaves the migration lock behind.
#[tokio::test(flavor = "multi_thread")]
async fn instances_starting_together_migrate_an_empty_schema() {
    let Some((pool, db)) = isolated_pool("migrate_together").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    for statement in ["DROP SCHEMA public CASCADE", "CREATE SCHEMA public"] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    let migrate = || hekatekey_postgres::schema::migrate(&pool);
    let (a, b, c, d) = tokio::join!(migrate(), migrate(), migrate(), migrate());
    for outcome in [a, b, c, d] {
        outcome.unwrap();
    }
    let applied = hekatekey_postgres::schema::applied_migrations(&pool)
        .await
        .unwrap();
    assert_eq!(
        applied.len(),
        hekatekey_postgres::schema::ALL_MIGRATIONS.len()
    );
    let locks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(locks, 0);
    pool.close().await;
    db.cleanup().await;
}

/// The resources a settings document of an old version lists move into the
/// registry, once.
#[tokio::test]
async fn the_old_resources_setting_moves_into_the_registry() {
    let Some((pool, db)) = isolated_pool("registry_migration").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let settings = PgSettingsStore::new(pool.clone());
    let resources = ["http://127.0.0.1:9000/mcp", "https://api.example.test"];
    let old = json!({
        "issuer": "https://id.example.test",
        "tokens": { "accessTokenTtlSeconds": 300, "resources": resources }
    });
    settings
        .put(SettingsScope::Global, &old, None)
        .await
        .unwrap();
    for _ in 0..2 {
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    }
    let rows: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT resource, org_id FROM hekatekey_resources ORDER BY resource")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows, resources.map(|resource| (resource.to_string(), None)));
    let document = settings.get(SettingsScope::Global).await.unwrap();
    assert_eq!(
        document.unwrap().document,
        json!({
            "issuer": "https://id.example.test",
            "tokens": { "accessTokenTtlSeconds": 300 }
        })
    );
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn migrations_are_idempotent() {
    let Some((pool, db)) = isolated_pool("remigrate").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let initial = hekatekey_postgres::schema::applied_migrations(&pool)
        .await
        .unwrap();
    assert_eq!(
        initial.len(),
        hekatekey_postgres::schema::ALL_MIGRATIONS.len(),
        "every versioned migration recorded"
    );
    let expected_versions: Vec<&str> = hekatekey_postgres::schema::ALL_MIGRATIONS
        .iter()
        .map(|m| m.version)
        .collect();
    let actual_versions: Vec<&str> = initial.iter().map(|m| m.version.as_str()).collect();
    assert_eq!(actual_versions, expected_versions);
    for (row, spec) in initial
        .iter()
        .zip(hekatekey_postgres::schema::ALL_MIGRATIONS.iter())
    {
        assert_eq!(row.description, spec.description);
        assert_eq!(
            row.checksum_sha256,
            hekatekey_postgres::schema::checksum_sha256(spec.sql)
        );
    }

    // Re-running migrate on a warm database must skip already-applied bundles
    // (preserving applied_at timestamps) and remain strictly idempotent.
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    let after_rerun = hekatekey_postgres::schema::applied_migrations(&pool)
        .await
        .unwrap();
    assert_eq!(
        after_rerun, initial,
        "warm re-runs skip matching migrations without rewriting applied_at"
    );

    // If a migration checksum changes during additive pre-1.0 evolution,
    // re-running migrate re-applies that bundle idempotently and updates its
    // recorded checksum.
    sqlx::query(
        "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale' WHERE version = '0012_saml'",
    )
    .execute(&pool)
    .await
    .unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    let after_evolve = hekatekey_postgres::schema::applied_migrations(&pool)
        .await
        .unwrap();
    let saml_spec = hekatekey_postgres::schema::ALL_MIGRATIONS
        .iter()
        .find(|m| m.version == "0012_saml")
        .expect("0012_saml present");
    let saml_row = after_evolve
        .iter()
        .find(|m| m.version == "0012_saml")
        .expect("0012_saml recorded");
    assert_eq!(
        saml_row.checksum_sha256,
        hekatekey_postgres::schema::checksum_sha256(saml_spec.sql)
    );

    let tables: i64 =
        sqlx::query("SELECT count(*) AS n FROM pg_tables WHERE tablename LIKE 'hekatekey\\_%'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
    assert!(tables >= 25, "{tables}");
    let foreign: i64 = sqlx::query(
        "SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public' AND tablename NOT LIKE 'hekatekey\\_%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("n");
    assert_eq!(foreign, 0, "every table is prefixed");
    db.cleanup().await;
}

#[tokio::test]
async fn settings_documents_are_versioned_scoped_and_cascade() {
    let Some((pool, db)) = isolated_pool("settings").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgSettingsStore::new(pool.clone());
    assert!(store.get(SettingsScope::Global).await.unwrap().is_none());

    let actor = Uuid::now_v7();
    let first = store
        .put(SettingsScope::Global, &json!({ "signup": "open" }), None)
        .await
        .unwrap();
    assert_eq!(first.version, 1);
    assert_eq!(first.updated_by, None);
    let second = store
        .put(
            SettingsScope::Global,
            &json!({ "signup": "invite-only" }),
            Some(actor),
        )
        .await
        .unwrap();
    assert_eq!(second.version, 2);
    assert_eq!(second.updated_by, Some(actor));
    assert_eq!(
        store
            .get(SettingsScope::Global)
            .await
            .unwrap()
            .unwrap()
            .document,
        json!({ "signup": "invite-only" })
    );

    // An organization's row needs the organization.
    let missing = store
        .put(
            SettingsScope::Organization(Uuid::now_v7()),
            &json!({}),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(missing.status_code(), 404);

    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let scope = SettingsScope::Organization(org.org_id);
    assert_eq!(scope.id(), format!("org:{}", org.org_id));
    store
        .put(scope, &json!({ "accessTokenTtlSeconds": 120 }), None)
        .await
        .unwrap();
    let all = store.list().await.unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|row| row.scope == scope));

    // The id and the organization must agree.
    let forged = sqlx::query(
        "INSERT INTO hekatekey_settings (id, org_id, document) VALUES ('global', $1, '{}')",
    )
    .bind(org.org_id)
    .execute(&pool)
    .await;
    assert!(forged.is_err());

    // Deleting the organization deletes its overrides.
    orgs.delete_organization(org.org_id).await.unwrap();
    assert!(store.get(scope).await.unwrap().is_none());
    assert!(!store.delete_organization(org.org_id).await.unwrap());
    db.cleanup().await;
}

#[tokio::test]
async fn initialization_writes_everything_once() {
    let Some((pool, db)) = isolated_pool("install").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    assert!(!install::is_initialized(&pool).await.unwrap());
    assert!(PgSealStore::new(pool.clone())
        .get()
        .await
        .unwrap()
        .is_none());
    let org_id = Uuid::now_v7();
    let installation = || Installation {
        operator: NewAccount {
            email: "ops@example.com",
            display_name: Some("Ops"),
            password_hash: "hash",
        },
        organization_name: "Example",
        organization_id: Some(org_id),
        settings: json!({ "issuer": "https://id.example.test" }),
        seal: seal(),
        provisioning: Default::default(),
    };
    let outcome = install::initialize(&pool, installation()).await.unwrap();
    let InitOutcome::Initialized {
        operator_id,
        org_id: created,
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(created, org_id, "the requested organization id");
    assert!(install::is_initialized(&pool).await.unwrap());
    assert_eq!(
        PgSealStore::new(pool.clone()).get().await.unwrap(),
        Some(seal())
    );
    let operator: bool = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_platform_admins WHERE user_id = $1) AS yes",
    )
    .bind(operator_id)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("yes");
    assert!(operator);

    assert_eq!(
        install::initialize(&pool, installation()).await.unwrap(),
        InitOutcome::AlreadyInitialized
    );
    let users: i64 = sqlx::query("SELECT count(*) AS n FROM hekatekey_users")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(users, 1);

    // The seal and the marker are single rows.
    assert!(sqlx::query(
        "INSERT INTO hekatekey_seal (id, provider, params, salt, nonce, wrapped_key, verifier) \
         VALUES (2, 'x', '{}', '', '', '', '')"
    )
    .execute(&pool)
    .await
    .is_err());
    db.cleanup().await;
}

#[tokio::test]
async fn a_failed_initialization_leaves_nothing_behind() {
    let Some((pool, db)) = isolated_pool("install_fail").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    // An organization id that collides fails the transaction after the
    // user was inserted; nothing of it may remain.
    let orgs = PgOrganizationStore::new(pool.clone());
    let taken = orgs.create_organization("Taken").await.unwrap();
    let error = install::initialize(
        &pool,
        Installation {
            operator: NewAccount {
                email: "ops@example.com",
                display_name: None,
                password_hash: "hash",
            },
            organization_name: "Example",
            organization_id: Some(taken.org_id),
            settings: json!({}),
            seal: seal(),
            provisioning: Default::default(),
        },
    )
    .await;
    assert!(error.is_err());
    assert!(!install::is_initialized(&pool).await.unwrap());
    let users: i64 = sqlx::query("SELECT count(*) AS n FROM hekatekey_users")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(users, 0);
    assert!(PgSealStore::new(pool.clone())
        .get()
        .await
        .unwrap()
        .is_none());
    db.cleanup().await;
}

#[tokio::test]
async fn a_database_a_newer_version_migrated_is_left_alone() {
    use hekatekey_postgres::schema::{applied_migrations, migrate};
    let Some((pool, db)) = isolated_pool("newer_schema").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    for sql in [
        "INSERT INTO hekatekey_schema_migrations (version, description, checksum_sha256) \
         VALUES ('9999_later', 'a later one', 'x')",
        "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'newer' \
         WHERE version = '0012_saml'",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let before = applied_migrations(&pool).await.unwrap();
    let refused = migrate(&pool).await.unwrap_err().to_string();
    assert!(refused.contains("9999_later"), "{refused}");
    assert_eq!(applied_migrations(&pool).await.unwrap(), before);
    pool.close().await;
    db.cleanup().await;
}
