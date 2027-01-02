//! Real-Postgres integration tests for `PgOrganizationStore`/
//! `PgPermissionCatalog` — no mocks, per the project's testing standard.
//! Each test creates its own
//! throwaway database (`hekatekey_test_<label>_<uuid>`), migrates
//! it, runs, and drops it — safe to run in parallel, and safe to run
//! repeatedly without accumulating state. Needs `HEKATEKEY_TEST_DATABASE_URL` pointed at
//! an admin-capable connection (used only to `CREATE DATABASE`/`DROP
//! DATABASE` the scratch db); skipped (not failed) when it isn't set.

use std::str::FromStr;

use hekatekey_identity::client::{hash_client_secret, ClientStore, ScopeSet};
use hekatekey_identity::mfa::{generate_current_totp_code, MfaStore};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::permission::PermissionCatalog;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_postgres::{PgClientStore, PgMfaStore, PgOrganizationStore, PgPermissionCatalog};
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

/// `PgPermissionCatalog` falls back to the static seed for any role with
/// no override row, and a written override wins once one exists — both
/// against a real table, not an in-memory stand-in.
#[tokio::test]
async fn permission_catalog_resolves_via_static_seed_and_dynamic_override_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("permission_catalog").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let catalog = PgPermissionCatalog::new(pool);

    // No override rows yet: falls straight through to the static seed.
    assert_eq!(
        catalog.resolve(Role::Owner).await.unwrap(),
        vec!["*".to_string()]
    );
    assert_eq!(
        catalog.resolve(Role::Admin).await.unwrap(),
        vec!["*".to_string()]
    );
    assert!(catalog.resolve(Role::Member).await.unwrap().is_empty());
    assert!(catalog.resolve(Role::Viewer).await.unwrap().is_empty());

    // A host writes a dynamic override widening what Member can do —
    // resolve must now return exactly that, not the seed.
    catalog
        .put_override(
            Role::Member,
            &["workflows:read".to_string(), "runs:read".to_string()],
        )
        .await
        .unwrap();
    let member_permissions = catalog.resolve(Role::Member).await.unwrap();
    assert_eq!(
        member_permissions,
        vec!["workflows:read".to_string(), "runs:read".to_string()]
    );

    // Roles with no override are unaffected.
    assert_eq!(
        catalog.resolve(Role::Owner).await.unwrap(),
        vec!["*".to_string()]
    );

    db.cleanup().await;
}

/// A key minted with no scopes reads back with none, and the column never
/// holds NULL: an empty list is the only spelling of "nothing".
#[tokio::test]
async fn a_key_without_scopes_reads_back_empty_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("empty_scopes").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let client_store = PgClientStore::new(pool.clone());

    let org = org_store.create_organization("Empty Inc").await.unwrap();
    let hash = hash_client_secret("svc_empty_secret").unwrap();
    let client = client_store
        .create_client(org.org_id, "no-scopes", &hash, ScopeSet::empty())
        .await
        .unwrap();
    assert!(client.scopes.is_empty());

    let refused = sqlx::query("UPDATE hekatekey_clients SET scopes = NULL WHERE client_id = $1")
        .bind(client.client_id)
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "scopes is NOT NULL");

    let listed = client_store.list_clients(org.org_id).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].scopes.is_empty());

    db.cleanup().await;
}

/// 0026 deletes what an older version left, and the database keeps it so.
#[tokio::test]
async fn a_group_membership_needs_the_organization_membership() {
    let Some((pool, db)) = isolated_pool("group_membership").await else {
        return;
    };
    let storage = hekatekey_postgres::storage(pool.clone());
    let org = storage.orgs.create_organization("Acme").await.unwrap();
    let org = org.org_id;
    let group = storage.groups.create_group(org, "Staff", None).await;
    let group = group.unwrap().group_id;
    let (stays, left) = (Uuid::now_v7(), Uuid::now_v7());
    for (user, email) in [(stays, "ada@acme.test"), (left, "bob@acme.test")] {
        let orgs = &storage.orgs;
        orgs.upsert_user(user, Some(email), None).await.unwrap();
        orgs.add_member(org, user, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
        let joined = storage.groups.add_group_member(org, group, user).await;
        joined.unwrap();
    }
    // As before 0026.
    sqlx::raw_sql(
        "ALTER TABLE hekatekey_group_members \
         DROP CONSTRAINT hekatekey_group_members_membership; \
         DELETE FROM hekatekey_schema_migrations WHERE version = '0026_memberships'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM hekatekey_memberships WHERE user_id = $1")
        .bind(left)
        .execute(&pool)
        .await
        .unwrap();

    hekatekey_postgres::schema::migrate(&pool).await.unwrap();

    let members = "SELECT user_id FROM hekatekey_group_members";
    let kept: Vec<Uuid> = sqlx::query_scalar(members).fetch_all(&pool).await.unwrap();
    assert_eq!(kept, [stays]);
    let refused = sqlx::query("INSERT INTO hekatekey_group_members VALUES ($1, $2, $3)")
        .bind(org)
        .bind(group)
        .bind(left)
        .execute(&pool)
        .await
        .unwrap_err();
    let refused = refused.as_database_error().unwrap();
    assert!(refused.is_foreign_key_violation(), "{refused}");
    pool.close().await;
    db.cleanup().await;
}

/// Returns once a query of this database waits for a lock.
async fn until_one_waits(pool: &sqlx::PgPool) {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("no query waited for a lock");
}

/// An organization goes while one of its members does: both locks are taken
/// in the same order, and no account is left that nobody can sign in to.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_is_deleted_while_a_member_leaves() {
    let Some((pool, db)) = isolated_pool("delete_org").await else {
        return;
    };
    let store = PgOrganizationStore::new(pool.clone());
    let org = store.create_organization("Acme").await.unwrap().org_id;
    let (user, staying) = (Uuid::now_v7(), Uuid::now_v7());
    for user in [user, staying] {
        store.upsert_user(user, None, None).await.unwrap();
        let joined = store.add_member(org, user, Role::Member, MemberStatus::Active);
        joined.await.unwrap();
    }

    // What a removal does first, and then the rest of it.
    let mut leaving = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
        .bind(user)
        .execute(&mut *leaving)
        .await
        .unwrap();
    let deleting = tokio::spawn({
        let store = PgOrganizationStore::new(pool.clone());
        async move { store.delete_organization(org).await }
    });
    until_one_waits(&pool).await;
    for statement in [
        "DELETE FROM hekatekey_memberships WHERE user_id = $1",
        "DELETE FROM hekatekey_users WHERE user_id = $1",
    ] {
        let done = sqlx::query(statement).bind(user).execute(&mut *leaving);
        assert_eq!(done.await.unwrap().rows_affected(), 1);
    }
    leaving.commit().await.unwrap();
    deleting.await.unwrap().unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM hekatekey_users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    pool.close().await;
    db.cleanup().await;
}

/// Give what there is the secret `$1`: a device, or else an enrollment.
const SET_SEED: &str = "UPDATE hekatekey_mfa SET otp = CASE otp -> 'devices' \
    WHEN '[]' THEN jsonb_set(otp, '{pending,secret}', to_jsonb($1::text)) \
    ELSE jsonb_set(otp, '{devices,0,secret}', to_jsonb($1::text)) END";

/// A code counts for the seed it was computed from, not for the one that
/// took its place meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_is_only_accepted_for_the_seed_it_was_checked_against() {
    let Some((pool, db)) = isolated_pool("mfa_race").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let user = Uuid::now_v7();
    let email = Some("ada@example.com");
    orgs.upsert_user(user, email, None).await.unwrap();
    let store = std::sync::Arc::new(PgMfaStore::new(pool.clone()));
    store.install_seed_key(&[7; 32]);
    let code = |seed: &str| generate_current_totp_code(seed, chrono::Utc::now()).unwrap();
    // One newer than the one that confirmed the device.
    let next = |seed: &str| {
        let soon = chrono::Utc::now() + chrono::Duration::seconds(30);
        generate_current_totp_code(seed, soon).unwrap()
    };
    let keeper = hekatekey_identity::totp_seed::TotpSeedKeeper::default();
    keeper.install_key(&[7; 32]);
    let other_seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let sealed_other = keeper.seal(user, other_seed).unwrap();
    // Holds the row with another sealed seed in it, until it commits.
    let replacing = || {
        let pool = pool.clone();
        let sealed_other = sealed_other.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            // In the enrollment or in the device, whichever there is.
            sqlx::query(SET_SEED)
                .bind(&sealed_other)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx
        }
    };

    let enrollment = store
        .enroll_totp(org, user, Default::default())
        .await
        .unwrap();
    let tx = replacing().await;
    let confirming = tokio::spawn({
        let (store, code) = (store.clone(), code(&enrollment.secret_base32));
        async move { store.confirm_totp_enrollment(user, &code, "").await }
    });
    until_one_waits(&pool).await;
    tx.commit().await.unwrap();
    confirming
        .await
        .unwrap()
        .expect_err("a code of another seed");
    assert!(!store.is_totp_enabled(user).await.unwrap());

    let enrollment = store
        .enroll_totp(org, user, Default::default())
        .await
        .unwrap();
    store
        .confirm_totp_enrollment(user, &code(&enrollment.secret_base32), "")
        .await
        .unwrap();
    let tx = replacing().await;
    let verifying = tokio::spawn({
        // The next one, which is acceptable too.
        let (store, code) = (store.clone(), next(&enrollment.secret_base32));
        async move {
            store
                .verify_totp_code(user, &code, &Default::default())
                .await
        }
    });
    until_one_waits(&pool).await;
    tx.commit().await.unwrap();
    assert!(!verifying.await.unwrap().unwrap());

    // An unsealed row in hekatekey_mfa is refused even with the seed key
    // installed, until sealed explicitly via seal_stored_seeds.
    sqlx::query(SET_SEED)
        .bind(other_seed)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store
        .verify_totp_code(user, &code(other_seed), &Default::default())
        .await
        .is_err());
    assert_eq!(store.seal_stored_seeds().await.unwrap(), 1);
    let stored: String = sqlx::query_scalar("SELECT otp::text FROM hekatekey_mfa")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!stored.contains(other_seed));
    assert!(store
        .verify_totp_code(user, &next(other_seed), &Default::default())
        .await
        .unwrap());
    pool.close().await;
    db.cleanup().await;
}

/// A database from when each user had one secret: who had confirmed it has one
/// device with it, whose used codes stay used, and the backup codes stay.
#[tokio::test]
async fn the_one_secret_of_a_user_becomes_their_device() {
    let Some((pool, db)) = isolated_pool("otp_devices").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    sqlx::raw_sql(
        "DROP TABLE hekatekey_mfa CASCADE; \
         CREATE TABLE hekatekey_mfa ( \
             user_id UUID PRIMARY KEY REFERENCES hekatekey_users (user_id) ON DELETE CASCADE, \
             org_id UUID REFERENCES hekatekey_organizations (org_id) ON DELETE SET NULL, \
             secret_base32 TEXT NOT NULL, confirmed_at TIMESTAMPTZ, last_accepted_counter BIGINT, \
             created_at TIMESTAMPTZ NOT NULL DEFAULT now(), \
             updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), sign_ins_since TIMESTAMPTZ); \
         ALTER TABLE hekatekey_mfa_backup_codes ADD FOREIGN KEY (user_id) \
             REFERENCES hekatekey_mfa (user_id) ON DELETE CASCADE; \
         DELETE FROM hekatekey_schema_migrations WHERE version = '0043_otp_devices'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let keeper = hekatekey_identity::totp_seed::TotpSeedKeeper::default();
    keeper.install_key(&[7; 32]);
    let seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let used = chrono::Utc::now().timestamp() / 30;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    for (user, email, confirmed) in [
        (ada, "ada@example.com", true),
        (bob, "b@example.com", false),
    ] {
        orgs.upsert_user(user, Some(email), None).await.unwrap();
        sqlx::query(
            "INSERT INTO hekatekey_mfa \
                 (user_id, org_id, secret_base32, confirmed_at, last_accepted_counter) \
             VALUES ($1, $2, $3, CASE WHEN $4 THEN now() END, $5)",
        )
        .bind(user)
        .bind(org)
        .bind(keeper.seal(user, seed).unwrap())
        .bind(confirmed)
        .bind(confirmed.then_some(used))
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO hekatekey_mfa_backup_codes (code_id, user_id, code_hash) VALUES ($1, $1, '')",
    )
    .bind(ada)
    .execute(&pool)
    .await
    .unwrap();

    // The second time as if the bundle had changed: it runs again.
    for _ in 0..2 {
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
        sqlx::query("UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale'")
            .execute(&pool)
            .await
            .unwrap();
    }

    let store = PgMfaStore::new(pool.clone());
    store.install_seed_key(&[7; 32]);
    assert_eq!(store.otp_devices(ada).await.unwrap().len(), 1);
    assert_eq!(store.count_unused_backup_codes(ada).await.unwrap(), 1);
    assert!(!store.is_totp_enabled(bob).await.unwrap());
    let code = |step: i64| {
        let at = chrono::DateTime::from_timestamp(step * 30, 0).unwrap();
        generate_current_totp_code(seed, at).unwrap()
    };
    let verify = |code: String| {
        let store = &store;
        async move {
            store
                .verify_totp_code(ada, &code, &Default::default())
                .await
        }
    };
    assert!(!verify(code(used)).await.unwrap(), "used before");
    assert!(verify(code(used + 1)).await.unwrap());
    pool.close().await;
    db.cleanup().await;
}
