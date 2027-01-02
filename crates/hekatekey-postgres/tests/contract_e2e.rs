//! The scenarios every storage backend must pass, on PostgreSQL. Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use hekatekey_identity::otp::ImportedOtp;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_identity::storage::Storage;
use hekatekey_storage_contract::administration;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::broker::BrokerStores;
use hekatekey_storage_contract::configuration::ConfigurationStores;
use hekatekey_storage_contract::installation::{InstallationStores, OperatorStores};
use hekatekey_storage_contract::keycloak_sessions::KeycloakSessionStores;
use hekatekey_storage_contract::logout::LogoutStores;
use hekatekey_storage_contract::pages::PagesStores;
use hekatekey_storage_contract::passkeys::PasskeyStores;
use hekatekey_storage_contract::saml::{SamlSessionStores, SamlStores};
use hekatekey_storage_contract::webauthn::WebAuthnStores;
use hekatekey_storage_contract::{
    DirectoryStores, ImportStores, MemberNameStores, RequiredActionStores, SsfStores, Stores,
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

async fn open_required_actions() -> Option<(RequiredActionStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = RequiredActionStores {
        orgs: storage.orgs,
        provisioner: storage.provisioner,
        scim: storage.scim,
        required_actions: storage.required_actions.expect("PostgreSQL has them"),
        oidc: storage.oidc,
    };
    Some((stores, db))
}

async fn open_keycloak_import() -> Option<(ImportStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = ImportStores {
        importer: storage.keycloak_importer.expect("PostgreSQL has one"),
        keycloak: storage.keycloak.expect("PostgreSQL has it"),
        mfa: storage.mfa,
        webauthn: storage.webauthn,
    };
    Some((stores, db))
}

async fn open_saml() -> Option<(SamlStores, TestDb)> {
    let (storage, db) = scratch().await?;
    Some((storage.into(), db))
}

async fn open_saml_sessions() -> Option<(SamlSessionStores, TestDb)> {
    let (storage, db) = scratch().await?;
    Some((storage.into(), db))
}

async fn open_webauthn() -> Option<(WebAuthnStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = WebAuthnStores {
        orgs: storage.orgs,
        webauthn: storage.webauthn,
    };
    Some((stores, db))
}

async fn open_broker() -> Option<(BrokerStores, TestDb)> {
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

async fn open_authorization_services() -> Option<(AuthorizationServicesStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let authorization_services = storage.authorization_services.clone()?;
    let stores = AuthorizationServicesStores {
        stores: storage.into(),
        authorization_services,
    };
    Some((stores, db))
}

async fn open_installation() -> Option<(InstallationStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = InstallationStores {
        installer: storage.installer,
        seal: storage.seal,
        settings: storage.settings,
        orgs: storage.orgs,
        credentials: storage.credentials,
    };
    Some((stores, db))
}

async fn open_operator() -> Option<(OperatorStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = OperatorStores {
        installer: storage.installer,
        orgs: storage.orgs,
        admin: storage.admin,
    };
    Some((stores, db))
}

async fn open_logout() -> Option<(LogoutStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = LogoutStores {
        orgs: storage.orgs,
        sessions: storage.sessions,
        refresh_tokens: storage.refresh_tokens,
        logout: storage.logout,
    };
    Some((stores, db))
}

async fn open_passkeys() -> Option<(PasskeyStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = PasskeyStores {
        orgs: storage.orgs,
        sessions: storage.sessions,
        admin: storage.admin,
        passkeys: storage.webauthn,
    };
    Some((stores, db))
}

async fn open_keycloak_sessions() -> Option<(KeycloakSessionStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = KeycloakSessionStores {
        logout: LogoutStores {
            orgs: storage.orgs,
            sessions: storage.sessions,
            refresh_tokens: storage.refresh_tokens,
            logout: storage.logout,
        },
        keycloak: storage.keycloak.expect("PostgreSQL has a KeycloakStore"),
        saml: storage.saml,
        scim: storage.scim,
        oidc: storage.oidc,
    };
    Some((stores, db))
}

async fn open_pages() -> Option<(PagesStores, TestDb)> {
    let (storage, db) = scratch().await?;
    Some((PagesStores { ui: storage.ui }, db))
}

async fn open_ssf() -> Option<(SsfStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let stores = SsfStores {
        orgs: storage.orgs,
        ssf: storage.ssf,
    };
    Some((stores, db))
}

hekatekey_storage_contract::identity_contract!(open);
hekatekey_storage_contract::authorization_services_contract!(open_authorization_services);
hekatekey_storage_contract::configuration_contract!(open_configuration);
hekatekey_storage_contract::member_name_contract!(open_member_names);
hekatekey_storage_contract::directory_contract!(open_directories);
hekatekey_storage_contract::required_action_contract!(open_required_actions);
hekatekey_storage_contract::installation_contract!(open_installation);
hekatekey_storage_contract::keycloak_contract!(open);
hekatekey_storage_contract::keycloak_import_contract!(open_keycloak_import);
hekatekey_storage_contract::logout_contract!(open_logout);
hekatekey_storage_contract::keycloak_session_contract!(open_keycloak_sessions);
hekatekey_storage_contract::operator_contract!(open_operator);
hekatekey_storage_contract::pages_contract!(open_pages);
hekatekey_storage_contract::passkey_contract!(open_passkeys);
hekatekey_storage_contract::saml_contract!(open_saml);
hekatekey_storage_contract::saml_keycloak_contract!(open_saml);
hekatekey_storage_contract::saml_session_contract!(open_saml_sessions);
hekatekey_storage_contract::webauthn_contract!(open_webauthn);
hekatekey_storage_contract::broker_contract!(open_broker);
hekatekey_storage_contract::ssf_stream_contract!(open_ssf);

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

#[tokio::test]
async fn passwords_are_in_order_whatever_the_clock_says() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let ahead = async |user: Uuid, at: chrono::DateTime<chrono::Utc>| {
        for set in ["users SET sign_ins_since", "credentials SET updated_at"] {
            let set = format!("UPDATE hekatekey_{set} = $2 WHERE user_id = $1");
            let set = sqlx::query(&set).bind(user).bind(at);
            assert_eq!(set.execute(&pool).await.unwrap().rows_affected(), 1);
        }
    };
    let stores = Stores::from(hekatekey_postgres::storage(pool.clone()));
    administration::passwords_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    db.cleanup().await;
}

/// How many statements in this database wait for a lock.
async fn waiting(pool: &sqlx::PgPool) -> i64 {
    let blocked = "SELECT count(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    sqlx::query_scalar(blocked).fetch_one(pool).await.unwrap()
}

/// Removing a factor and deleting the account at once: whichever is first,
/// the other one waits before it holds anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_factor_goes_while_its_account_is_deleted() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let storage = hekatekey_postgres::storage(pool.clone());
    storage.mfa.install_seed_key(&[7; 32]);
    let org = storage.orgs.create_organization("Acme").await;
    let org = org.unwrap().org_id;
    for factor in ["authenticator", "backup codes", "passkey"] {
        let user = Uuid::now_v7();
        let email = format!("{}@example.test", factor.replace(' ', "-"));
        let created = storage.orgs.upsert_user(user, Some(&email), None).await;
        created.unwrap();
        let passkey = Uuid::now_v7();
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        let own = [ImportedOtp::of_secret(secret)];
        let imported = storage.mfa.import_second_factor(org, user, &own, &[]);
        assert!(imported.await.unwrap());
        let key = "INSERT INTO hekatekey_webauthn_credentials \
                   (id, account_id, credential_id, public_key_cose, algorithm) \
                   VALUES ($2, $1, $2::text::bytea, '', -7)";
        let added = sqlx::query(key).bind(user).bind(passkey).execute(&pool);
        added.await.unwrap();
        let mut deleting = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
            .bind(user)
            .execute(&mut *deleting)
            .await
            .unwrap();
        let stores = storage.clone();
        let removing = tokio::spawn(async move {
            match factor {
                "authenticator" => stores.mfa.disable_totp(user).await.is_ok(),
                "backup codes" => {
                    // There is nobody left to have them.
                    stores.mfa.generate_backup_codes(user, 1).await.is_err()
                }
                _ => {
                    let removed = stores.webauthn.delete_credential(user, passkey).await;
                    removed.is_ok_and(|removed| !removed)
                }
            }
        });
        while waiting(&pool).await == 0 {
            assert!(!removing.is_finished(), "{factor}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        sqlx::query("DELETE FROM hekatekey_users WHERE user_id = $1")
            .bind(user)
            .execute(&mut *deleting)
            .await
            .expect(factor);
        deleting.commit().await.unwrap();
        assert!(removing.await.unwrap(), "{factor}");
    }
    db.cleanup().await;
}

/// A member goes, and the account with them, while a session of theirs is
/// being started: whoever comes second waits before it holds the membership.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_goes_with_the_account_while_signing_in() {
    let Some((pool, db)) = scratch_pool().await else {
        return;
    };
    let storage = hekatekey_postgres::storage(pool.clone());
    let org = storage.orgs.create_organization("Acme").await;
    let org = org.unwrap().org_id;
    for by in [
        "an administrator",
        "provisioning",
        "a new password",
        "its organization",
    ] {
        let user = Uuid::now_v7();
        let created = storage.orgs.upsert_user(user, None, None).await;
        created.unwrap();
        let (role, active) = (Role::Member, MemberStatus::Active);
        let joined = storage.orgs.add_member(org, user, role, active).await;
        joined.unwrap();
        let named = "INSERT INTO hekatekey_scim_users \
                     (org_id, user_id, user_name, user_name_key, owns_account) \
                     VALUES ($1, $2, $2::text, $2::text, true)";
        let named = sqlx::query(named).bind(org).bind(user);
        named.execute(&pool).await.unwrap();

        // A session's own locks, in its order: the others wait for the first
        // that concerns them.
        let locks = [
            ("hekatekey_organizations WHERE org_id", org),
            ("hekatekey_users WHERE user_id", user),
            ("hekatekey_memberships WHERE user_id", user),
        ]
        .map(|(row, id)| (format!("SELECT 1 FROM {row} = $1 FOR KEY SHARE"), id));
        let mut starting = pool.begin().await.unwrap();
        let first = if by == "its organization" { 1 } else { 2 };
        for (lock, id) in &locks[..first] {
            let lock = sqlx::query(lock).bind(id).execute(&mut *starting);
            lock.await.unwrap();
        }
        let stores = storage.clone();
        let removing = tokio::spawn(async move {
            match by {
                "an administrator" => stores.orgs.remove_member(org, user).await.is_ok(),
                "its organization" => stores.orgs.delete_organization(org).await.is_ok(),
                "a new password" => {
                    let name = user.to_string();
                    let write = UserWrite {
                        user_name: name.clone(),
                        user_name_key: name,
                        document: Default::default(),
                        domain: String::new(),
                        external_id: None,
                        role: None,
                        active: Some(false),
                        password_hash: Some("new".into()),
                        keep_passwords: 0,
                        account_email: AccountEmail::Keep,
                        account_display_name: None,
                        allow_existing_account: true,
                        acting_as: hekatekey_identity::role::Role::Owner,
                        required_actions: Vec::new(),
                    };
                    stores.scim.update_user(org, user, 1, &write).await.is_ok()
                }
                _ => stores.scim.delete_user(org, user).await.is_ok(),
            }
        });
        while waiting(&pool).await == 0 {
            assert!(!removing.is_finished(), "{by}");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        for (lock, id) in &locks[first..] {
            let lock = sqlx::query(lock).bind(id).execute(&mut *starting);
            lock.await.expect(by);
        }
        starting.commit().await.unwrap();
        assert!(removing.await.unwrap(), "{by}");
        let left = storage.orgs.get_user(user).await.is_ok();
        assert_eq!(left, by == "a new password", "{by}");
    }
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
        let user = Uuid::now_v7();
        let created = storage.orgs.upsert_user(user, Some(&email), None).await;
        created.unwrap();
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
                "ended everywhere" => sessions.end_sign_ins(user, None).await.map(|_| ()),
                "ended here" => {
                    let ended = sessions.end_sign_ins(user, Some(org)).await;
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
        while waiting(&pool).await == 0 {
            assert!(!ending.is_finished(), "{event} does not wait");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        starting.rollback().await.unwrap();
        ending.await.unwrap().unwrap();
    }
    db.cleanup().await;
}
