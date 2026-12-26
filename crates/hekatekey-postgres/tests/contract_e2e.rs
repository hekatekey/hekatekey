//! The scenarios every storage backend must pass, on PostgreSQL. Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::storage::Storage;
use hekatekey_storage_contract::administration;
use hekatekey_storage_contract::configuration::ConfigurationStores;
use hekatekey_storage_contract::saml::SamlStores;
use hekatekey_storage_contract::{DirectoryStores, MemberNameStores, Stores};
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

async fn scratch() -> Option<(Storage, TestDb)> {
    let (pool, db) = scratch_pool().await?;
    Some((hekatekey_postgres::storage(pool), db))
}

async fn scratch_pool() -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_contract_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts.clone().connect().await.expect("connect");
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

async fn open() -> Option<(Stores, TestDb)> {
    let (storage, db) = scratch().await?;
    Some((storage.into(), db))
}

async fn open_member_names() -> Option<(MemberNameStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = MemberNameStores {
        orgs: storage.orgs,
        scim: storage.scim,
        credentials: storage.credentials,
    };
    Some((stores, db))
}

async fn open_directories() -> Option<(DirectoryStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = DirectoryStores {
        orgs: storage.orgs,
        directories: storage.directories.expect("PostgreSQL has directories"),
        admin: storage.admin,
        groups: storage.groups,
        scim: storage.scim,
    };
    Some((stores, db))
}

async fn open_saml() -> Option<(SamlStores, TestDb)> {
    let (storage, db) = scratch().await?;
    Some((storage.into(), db))
}

async fn open_configuration() -> Option<(ConfigurationStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = ConfigurationStores {
        orgs: storage.orgs,
        oidc: storage.oidc,
        settings: storage.settings,
    };
    Some((stores, db))
}

hekatekey_storage_contract::identity_contract!(open);
hekatekey_storage_contract::configuration_contract!(open_configuration);
hekatekey_storage_contract::member_name_contract!(open_member_names);
hekatekey_storage_contract::directory_contract!(open_directories);
hekatekey_storage_contract::keycloak_contract!(open);
hekatekey_storage_contract::saml_contract!(open_saml);

/// Over what is there, two groups of one name included.
#[tokio::test]
async fn the_directory_migration_runs_again() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let org = Uuid::now_v7();
    sqlx::query("INSERT INTO hekatekey_organizations (org_id, name) VALUES ($1, 'Acme')")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
    for _ in 0..2 {
        sqlx::query("INSERT INTO hekatekey_groups (group_id, org_id, name) VALUES ($1, $2, 'a')")
            .bind(Uuid::now_v7())
            .bind(org)
            .execute(&pool)
            .await
            .unwrap();
    }
    let directory = "INSERT INTO hekatekey_components \
        (org_id, component_id, name, provider_id, provider_type, config, revision) \
        VALUES ($1, 'directory', 'corp', 'ldap', 'provider', '{}', $1)";
    sqlx::query(directory)
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
    for _ in 0..2 {
        let stale = "UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale' \
                     WHERE version LIKE '%\\_ldap'";
        let marked = sqlx::query(stale).execute(&pool).await.unwrap();
        assert_eq!(marked.rows_affected(), 1);
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM hekatekey_components")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 1);
    }
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn events_are_in_order_whatever_the_clock_says() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let storage = hekatekey_postgres::storage(pool.clone());
    let ahead = async |user: Uuid, org: Uuid, at: chrono::DateTime<chrono::Utc>| {
        for table in ["users", "memberships", "organizations"] {
            let key = if table == "organizations" {
                "org_id"
            } else {
                "user_id"
            };
            let set = format!("UPDATE hekatekey_{table} SET sign_ins_since = $2 WHERE {key} = $1");
            let set = sqlx::query(&set).bind(if key == "org_id" { org } else { user });
            let set = set.bind(at).execute(&pool).await.unwrap();
            assert_eq!(set.rows_affected(), 1, "{table}");
        }
    };
    let stores = Stores::from(storage);
    administration::events_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    db.cleanup().await;
}

/// Whatever ends sign-ins waits for the sessions that are being started, and
/// so finds them.
#[tokio::test(flavor = "multi_thread")]
async fn what_ends_sign_ins_waits_for_the_sessions_being_started() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let storage = hekatekey_postgres::storage(pool.clone());
    let org = storage.orgs.create_organization("Acme").await;
    let org = org.unwrap().org_id;
    for event in [
        "signed out everywhere",
        "ended everywhere",
        "ended here",
        "signed out here",
        "all signed out here",
        "another password",
        "password removed",
        "disabled",
        "suspended here",
        "organization suspended",
        "not before",
        "removed",
    ] {
        let email = format!("{}@example.test", event.replace(' ', "-"));
        let user = storage.orgs.create_user(&email, None).await;
        let user = user.unwrap().user_id;
        let (role, active) = (Role::Member, MemberStatus::Active);
        let joined = storage.orgs.add_member(org, user, role, active).await;
        joined.unwrap();
        let credentials = &storage.credentials;
        let set = credentials.set_password_hash(user, "first", 0, None).await;
        set.unwrap();

        // A session's own locks, before it reads what ended.
        let mut starting = pool.begin().await.unwrap();
        for (row, id) in [
            ("hekatekey_organizations WHERE org_id", org),
            ("hekatekey_users WHERE user_id", user),
            ("hekatekey_memberships WHERE user_id", user),
        ] {
            sqlx::query(&format!("SELECT 1 FROM {row} = $1 FOR KEY SHARE"))
                .bind(id)
                .execute(&mut *starting)
                .await
                .unwrap();
        }
        let (stores, now) = (storage.clone(), chrono::Utc::now());
        let ending = tokio::spawn(async move {
            let (sessions, admin) = (&stores.sessions, &stores.admin);
            match event {
                "signed out everywhere" => {
                    let revoked = sessions.revoke_all_sessions_for_user(user).await;
                    revoked.map(|_| ())
                }
                "ended everywhere" => sessions.end_sign_ins(user, None, None).await.map(|_| ()),
                "ended here" => {
                    let ended = sessions.end_sign_ins(user, Some(org), None).await;
                    ended.map(|_| ())
                }
                "signed out here" => {
                    let revoked = admin.revoke_sessions_for_user_in_org(org, user).await;
                    revoked.map(|_| ())
                }
                "all signed out here" => admin.revoke_all_sessions_for_org(org).await.map(|_| ()),
                "another password" => {
                    let credentials = &stores.credentials;
                    let set = credentials.set_password_hash(user, "second", 0, None).await;
                    set.map(|_| ())
                }
                "password removed" => stores.credentials.delete_password_hash(user).await,
                "disabled" => admin.set_user_disabled(user, true).await,
                "suspended here" => admin.set_member_suspended(org, user, true).await,
                "organization suspended" => {
                    admin.set_organization_suspended(org, true).await?;
                    admin.set_organization_suspended(org, false).await
                }
                "not before" => admin.set_tokens_not_before(org, Some(now)).await,
                "removed" => stores.orgs.remove_member(org, user).await,
                _ => unreachable!("{event}"),
            }
        });
        let blocked = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        loop {
            let waiting: i64 = sqlx::query_scalar(blocked).fetch_one(&pool).await.unwrap();
            if waiting == 1 {
                break;
            }
            assert!(!ending.is_finished(), "{event} does not wait");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        starting.rollback().await.unwrap();
        ending.await.unwrap().unwrap();
    }
    db.cleanup().await;
}
