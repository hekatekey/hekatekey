//! The whole storage contract on a real Firestore Enterprise database
//! (MongoDB compatibility). Skipped unless `HEKATEKEY_TEST_FIRESTORE_URL` (or a
//! Firestore URL in `HEKATEKEY_TEST_DATABASE_URL`) is set.
//!
//! Firestore MongoDB compatibility requires the database name in the URL path
//! to be the Firestore database ID, so scenarios cannot each have a database of
//! their own. Instead they run one at a time under a process-wide lock on the
//! named database: `migrate` runs once, and every scenario gets empty
//! collections with their indexes intact (`delete_many` rather than dropping
//! collections, whose index rebuilds take a minute each). Run with
//! `--test-threads=1`:
//!
//! ```sh
//! HEKATEKEY_TEST_FIRESTORE_URL='mongodb://...:443/hekatekey-dev-mongo?firestoreAuth=adc' \
//!   cargo test -p hekatekey-mongodb --test firestore_contract -- --test-threads=1
//! ```

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hekatekey_identity::storage::Storage;
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::{connect, schema, Db};
use hekatekey_storage_contract::administration;
use hekatekey_storage_contract::authorization_services::AuthorizationServicesStores;
use hekatekey_storage_contract::installation::{InstallationStores, OperatorStores};
use hekatekey_storage_contract::keycloak_sessions::KeycloakSessionStores;
use hekatekey_storage_contract::logout::LogoutStores;
use hekatekey_storage_contract::passkeys::PasskeyStores;
use hekatekey_storage_contract::{
    DirectoryStores, ImportStores, MemberNameStores, RequiredActionStores, SsfStores, Stores,
};
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

fn test_url() -> Option<String> {
    std::env::var("HEKATEKEY_TEST_FIRESTORE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("HEKATEKEY_TEST_DATABASE_URL")
                .ok()
                .filter(|s| hekatekey_mongodb::firestore::is_firestore_url(s))
        })
}

fn scenario_lock() -> Arc<Mutex<()>> {
    static LOCK: OnceLock<Arc<Mutex<()>>> = OnceLock::new();
    LOCK.get_or_init(|| Arc::new(Mutex::new(()))).clone()
}

async fn open_client() -> Db {
    let url = test_url().expect("Firestore URL configured");
    let mut options = connect::options(&url, 48)
        .await
        .expect("valid Firestore URL");
    options.max_pool_size = Some(48);
    options.server_selection_timeout = Some(Duration::from_secs(45));
    connect::open(options)
        .await
        .expect("connect to Firestore database")
}

/// Migrate once per process. Only `()` is stored globally: a MongoDB `Client`
/// owns background SDAM/pool tasks on the runtime that opened it, and each
/// `#[tokio::test]` drops its own runtime on exit, so caching a `Db` across
/// tests kills its monitor. Every test opens its own `Client` on its own runtime.
async fn migrated_once() {
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            let db = open_client().await;
            let started = std::time::Instant::now();
            schema::migrate(&db)
                .await
                .expect("migrate Firestore schema to latest version");
            eprintln!(
                "firestore_contract: schema ready at version {} in {:?}",
                schema::version(&db).await.unwrap_or(-1),
                started.elapsed()
            );
        })
        .await;
}

async fn wipe_collection(db: Db, name: String) {
    const ATTEMPTS: u32 = 5;
    for attempt in 1..=ATTEMPTS {
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            db.collection::<Document>(&name).delete_many(doc! {}),
        )
        .await;
        match result {
            Ok(Ok(_)) => return,
            Ok(Err(error)) if attempt < ATTEMPTS => {
                eprintln!("wipe {name} attempt {attempt} failed: {error}; retrying");
            }
            Err(error) if attempt < ATTEMPTS => {
                eprintln!("wipe {name} attempt {attempt} timed out: {error}; retrying");
            }
            Ok(Err(error)) => panic!("wipe {name} failed after {ATTEMPTS} attempts: {error}"),
            Err(error) => panic!("wipe {name} timed out after {ATTEMPTS} attempts: {error}"),
        }
        tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
    }
}

async fn wipe(db: &Db) {
    let mut all: Vec<String> = db
        .database()
        .list_collection_names()
        .await
        .unwrap_or_default();
    for name in schema::all_collections() {
        if !all.iter().any(|n| n == name) {
            all.push(name.to_string());
        }
    }
    let mut names = all.into_iter().filter(|name| name.as_str() != "schema");
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        for name in names.by_ref().take(16) {
            let db = db.clone();
            jobs.spawn(async move {
                wipe_collection(db, name).await;
            });
        }
        let Some(joined) = jobs.join_next().await else {
            break;
        };
        joined.expect("wipe task panicked");
    }
}

struct Guard {
    db: Db,
    _permit: OwnedMutexGuard<()>,
}

impl Guard {
    async fn cleanup(self) {
        let db = self.db.clone();
        wipe(&db).await;
        drop(self);
    }
}

async fn scratch() -> Option<(Storage, Guard)> {
    test_url()?;
    let permit = scenario_lock().lock_owned().await;
    migrated_once().await;
    let db = open_client().await;
    wipe(&db).await;
    let storage = hekatekey_mongodb::storage(db.clone());
    Some((
        storage,
        Guard {
            db,
            _permit: permit,
        },
    ))
}

async fn open() -> Option<(Stores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((storage.into(), guard))
}

async fn open_member_names() -> Option<(MemberNameStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        MemberNameStores {
            orgs: storage.orgs,
            scim: storage.scim,
            credentials: storage.credentials,
        },
        guard,
    ))
}

async fn open_directories() -> Option<(DirectoryStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        DirectoryStores {
            orgs: storage.orgs,
            directories: storage.directories.clone().expect("directories store"),
            admin: storage.admin,
            groups: storage.groups,
            scim: storage.scim,
        },
        guard,
    ))
}

async fn open_required_actions() -> Option<(RequiredActionStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        RequiredActionStores {
            orgs: storage.orgs,
            provisioner: storage.provisioner,
            scim: storage.scim,
            required_actions: storage
                .required_actions
                .clone()
                .expect("required actions store"),
            oidc: storage.oidc,
        },
        guard,
    ))
}

async fn open_keycloak_import() -> Option<(ImportStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        ImportStores {
            importer: storage
                .keycloak_importer
                .clone()
                .expect("keycloak importer store"),
            mfa: storage.mfa.clone(),
            webauthn: storage.webauthn.clone(),
            keycloak: storage.keycloak.clone().expect("keycloak store"),
        },
        guard,
    ))
}

async fn open_saml() -> Option<(hekatekey_storage_contract::saml::SamlStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((storage.into(), guard))
}

async fn open_saml_sessions() -> Option<(hekatekey_storage_contract::saml::SamlSessionStores, Guard)>
{
    let (storage, guard) = scratch().await?;
    Some((storage.into(), guard))
}

async fn open_webauthn() -> Option<(hekatekey_storage_contract::webauthn::WebAuthnStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        hekatekey_storage_contract::webauthn::WebAuthnStores {
            orgs: storage.orgs,
            webauthn: storage.webauthn,
        },
        guard,
    ))
}

async fn open_broker() -> Option<(hekatekey_storage_contract::broker::BrokerStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((storage.into(), guard))
}

async fn open_configuration() -> Option<(
    hekatekey_storage_contract::configuration::ConfigurationStores,
    Guard,
)> {
    let (storage, guard) = scratch().await?;
    Some((
        hekatekey_storage_contract::configuration::ConfigurationStores {
            orgs: storage.orgs,
            oidc: storage.oidc,
            settings: storage.settings,
        },
        guard,
    ))
}

async fn open_authorization_services() -> Option<(AuthorizationServicesStores, Guard)> {
    let (storage, guard) = scratch().await?;
    let authorization_services = storage
        .authorization_services
        .clone()
        .expect("authorization services store");
    Some((
        AuthorizationServicesStores {
            stores: storage.into(),
            authorization_services,
        },
        guard,
    ))
}

async fn open_installation() -> Option<(InstallationStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        InstallationStores {
            installer: storage.installer,
            seal: storage.seal,
            settings: storage.settings,
            orgs: storage.orgs,
            credentials: storage.credentials,
        },
        guard,
    ))
}

async fn open_operator() -> Option<(OperatorStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        OperatorStores {
            installer: storage.installer,
            orgs: storage.orgs,
            admin: storage.admin,
        },
        guard,
    ))
}

async fn open_logout() -> Option<(LogoutStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        LogoutStores {
            orgs: storage.orgs,
            sessions: storage.sessions,
            refresh_tokens: storage.refresh_tokens,
            logout: storage.logout,
        },
        guard,
    ))
}

async fn open_keycloak_sessions() -> Option<(KeycloakSessionStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        KeycloakSessionStores {
            logout: LogoutStores {
                orgs: storage.orgs,
                sessions: storage.sessions,
                refresh_tokens: storage.refresh_tokens,
                logout: storage.logout,
            },
            keycloak: storage.keycloak.clone().expect("keycloak store"),
            saml: storage.saml,
            scim: storage.scim,
            oidc: storage.oidc,
        },
        guard,
    ))
}

async fn open_pages() -> Option<(hekatekey_storage_contract::pages::PagesStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        hekatekey_storage_contract::pages::PagesStores { ui: storage.ui },
        guard,
    ))
}

async fn open_passkeys() -> Option<(PasskeyStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        PasskeyStores {
            orgs: storage.orgs,
            sessions: storage.sessions,
            admin: storage.admin,
            passkeys: storage.webauthn,
        },
        guard,
    ))
}

async fn open_ssf() -> Option<(SsfStores, Guard)> {
    let (storage, guard) = scratch().await?;
    Some((
        SsfStores {
            orgs: storage.orgs,
            ssf: storage.ssf,
        },
        guard,
    ))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passwords_are_in_order_whatever_the_clock_says() {
    let Some((storage, guard)) = scratch().await else {
        return;
    };
    let s_db = guard.db.clone();
    let ahead = async |user: Uuid, at: DateTime<Utc>| {
        for (name, time) in [("users", "sign_ins_since"), ("credentials", "set_at")] {
            let documents = s_db.collection::<Document>(name);
            let set = doc! { "$set": { time: at.timestamp_micros() } };
            let id = doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*user.as_bytes()) };
            let set = documents.update_one(id, set).await.unwrap();
            assert_eq!(set.matched_count, 1, "{name}");
        }
    };
    let stores = Stores::from(storage);
    administration::passwords_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_are_in_order_whatever_the_clock_says() {
    let Some((storage, guard)) = scratch().await else {
        return;
    };
    let s_db = guard.db.clone();
    let ahead = async |user: Uuid, org: Uuid, at: DateTime<Utc>| {
        let micros = at.timestamp_micros();
        let set = doc! { "$set": { "sign_ins_since": micros } };
        let user_id = hekatekey_mongodb::bson::Uuid::from_bytes(*user.as_bytes());
        let org_id = hekatekey_mongodb::bson::Uuid::from_bytes(*org.as_bytes());
        let member_id = format!("{org}:{user}");
        for (collection, filter) in [
            ("users", doc! { "_id": user_id }),
            ("organizations", doc! { "_id": org_id }),
            ("memberships", doc! { "_id": &member_id }),
            ("session_activity", doc! { "_id": &member_id }),
        ] {
            let docs = s_db.collection::<Document>(collection);
            docs.update_one(filter, set.clone()).await.unwrap();
        }
    };
    let stores = Stores::from(storage);
    administration::events_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    guard.cleanup().await;
}

#[tokio::test]
async fn firestore_url_is_configured_and_migrated_once() {
    if test_url().is_none() {
        return;
    }
    migrated_once().await;
    let db = open_client().await;
    assert_eq!(
        schema::version(&db).await.expect("schema version"),
        schema::VERSION
    );
}
