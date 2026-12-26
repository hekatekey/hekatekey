//! The scenarios every storage backend must pass, on PostgreSQL. Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use hekatekey_identity::storage::Storage;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::configuration::ConfigurationStores;
use hekatekey_storage_contract::saml::SamlStores;
use hekatekey_storage_contract::{MemberNameStores, Stores};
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
        hekatekey_postgres::storage(pool),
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

async fn open_authorization_services() -> Option<(AuthorizationServicesStores, TestDb)> {
    let (storage, db) = scratch().await?;
    let authorization_services = storage.authorization_services.clone()?;
    let stores = AuthorizationServicesStores {
        stores: storage.into(),
        authorization_services,
    };
    Some((stores, db))
}

hekatekey_storage_contract::identity_contract!(open);
hekatekey_storage_contract::authorization_services_contract!(open_authorization_services);
hekatekey_storage_contract::configuration_contract!(open_configuration);
hekatekey_storage_contract::member_name_contract!(open_member_names);
hekatekey_storage_contract::keycloak_contract!(open);
hekatekey_storage_contract::saml_contract!(open_saml);
