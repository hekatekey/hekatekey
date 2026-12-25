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
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::permission::PermissionCatalog;
use hekatekey_identity::role::Role;
use hekatekey_postgres::{PgClientStore, PgOrganizationStore, PgPermissionCatalog};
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

/// A rotated client secret invalidates the old one immediately, and a
/// revoked client's secret never verifies again even with the current
/// (correct, un-rotated) secret.
#[tokio::test]
async fn client_secret_rotation_invalidates_the_old_secret_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("client_secrets").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let client_store = PgClientStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();

    let original_secret = "svc_original_secret_value";
    let original_hash = hash_client_secret(original_secret).unwrap();
    let client = client_store
        .create_client(
            org.org_id,
            "workflow-runner",
            &original_hash,
            ScopeSet::parse(&["read", "run"]).unwrap(),
        )
        .await
        .unwrap();
    // The scopes asked for are the scopes stored — proven against real
    // Postgres, since the column is a TEXT[] round-tripping through sqlx.
    assert_eq!(client.scopes, ScopeSet::parse(&["read", "run"]).unwrap());
    assert!(!client.scopes.allows("author"));

    assert!(client_store
        .verify_client_secret(org.org_id, client.client_id, original_secret)
        .await
        .unwrap());
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, "totally wrong")
        .await
        .unwrap());

    // Rotate to a new secret.
    let new_secret = "svc_rotated_secret_value";
    let new_hash = hash_client_secret(new_secret).unwrap();
    client_store
        .rotate_client_secret(org.org_id, client.client_id, &new_hash)
        .await
        .unwrap();

    // The OLD secret no longer verifies...
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, original_secret)
        .await
        .unwrap());
    // ...but the NEW one does.
    assert!(client_store
        .verify_client_secret(org.org_id, client.client_id, new_secret)
        .await
        .unwrap());

    let rotated = client_store
        .get_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(rotated.secret_rotated_at >= client.secret_rotated_at);

    // Revoke the client entirely — even the CURRENT, correct secret must
    // now fail.
    client_store
        .revoke_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, new_secret)
        .await
        .unwrap());

    let revoked = client_store
        .get_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(revoked.revoked_at.is_some());

    // Listing clients for the org still shows it (revoked, not deleted).
    let clients = client_store.list_clients(org.org_id).await.unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].client_id, client.client_id);
    assert!(clients[0].revoked_at.is_some());

    db.cleanup().await;
}
