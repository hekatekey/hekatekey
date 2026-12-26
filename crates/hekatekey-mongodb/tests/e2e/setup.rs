//! What the storage contract cannot see of the installation, settings and
//! hosted pages: what a whole seed writes, and deletions.

use chrono::{Duration, SubsecRound, Utc};
use futures_util::future::join_all;
use hekatekey_identity::authorization::{ResourceServer, ResourceStore};
use hekatekey_identity::install::{InitOutcome, Installation, Installer, Provisioning};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::Role;
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_identity::storage::{
    NewAccount, SealStore, SettingsScope, SettingsStore, StoredClientPolicy, UiStore,
};
use hekatekey_mongodb::bson::{doc, Bson, Document};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::{work, Db};
use serde_json::json;
use uuid::Uuid;

use crate::support::{migrated, test_db};

const API: &str = "https://api.test";

fn account(email: &str) -> NewAccount<'_> {
    NewAccount {
        email,
        display_name: None,
        password_hash: "hash",
    }
}

fn installation(org_id: Uuid) -> Installation<'static> {
    Installation {
        operator: account("ops@acme.test"),
        organization_name: "Acme",
        organization_id: Some(org_id),
        settings: json!({ "issuer": "https://id.acme.test" }),
        seal: SealedRootKey {
            provider: "passphrase".into(),
            params: json!({ "m_cost": 8 }),
            salt: vec![1; 16],
            nonce: vec![2; 12],
            wrapped_key: vec![3; 48],
            verifier: vec![4; 32],
        },
        provisioning: Provisioning::default(),
    }
}

fn client(org_id: Uuid) -> NewOAuthClient {
    let metadata = json!({ "redirect_uris": ["https://app.test/cb"] });
    NewOAuthClient {
        client_id: "app".into(),
        org_id,
        metadata: ClientMetadata::from_json(&metadata).expect("metadata"),
        source: ClientSource::Admin,
        secret_hash: Some("hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    }
}

async fn count(db: &Db, collection: &str) -> u64 {
    let documents = db.collection::<Document>(collection);
    documents.count_documents(doc! {}).await.expect("count")
}

#[tokio::test]
async fn a_seed_is_written_whole_or_not_at_all() {
    let Some(test) = test_db().await else { return };
    let db = || test.db.clone();
    let installer = MongoInstaller::new(db());
    assert!(!installer.is_initialized().await.unwrap(), "never migrated");
    installer.migrate().await.unwrap();

    let (org, more) = (Uuid::now_v7(), Uuid::now_v7());
    let seed = || Provisioning {
        organizations: vec![(more, "More")],
        accounts: vec![account("ada@acme.test")],
        memberships: vec![(more, "ada@acme.test", Role::Member)],
        resources: vec![ResourceServer {
            resource: API.into(),
            org_id: Some(more),
            name: "API".into(),
            created_at: Utc::now().trunc_subsecs(6),
        }],
        clients: vec![(
            client(org),
            StoredClientPolicy {
                first_party: true,
                web_origins: vec!["https://app.test".into()],
                ..StoredClientPolicy::default()
            },
        )],
    };
    // Each is wrong in what is written last.
    let mut again = seed();
    again.organizations.push((org, "Again"));
    let mut stranger = seed();
    stranger
        .memberships
        .push((org, "eve@acme.test", Role::Admin));
    let mut twice = seed();
    twice.memberships.push((org, "ops@acme.test", Role::Member));
    let mut nowhere = seed();
    nowhere.clients[0].0.org_id = Uuid::now_v7();
    for (wrong, status) in [(again, 400), (stranger, 400), (twice, 400), (nowhere, 404)] {
        let mut install = installation(org);
        install.provisioning = wrong;
        let refused = installer.initialize(install).await.unwrap_err();
        assert_eq!(refused.status_code(), status, "{refused}");
        for collection in ["users", "organizations", "unique", "installation", "seal"] {
            assert_eq!(count(&test.db, collection).await, 0, "{collection}");
        }
    }

    let mut install = installation(org);
    install.provisioning = seed();
    let expected = install.seal.clone();
    let outcome = installer.initialize(install).await.unwrap();
    let InitOutcome::Initialized {
        operator_id,
        org_id,
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(org_id, org);
    assert!(installer.is_initialized().await.unwrap());
    let sealed = MongoSealStore::new(db()).get().await.unwrap();
    assert_eq!(sealed, Some(expected));
    let clients = MongoOAuthClientStore::new(db());
    let app = clients.get("app").await.unwrap().unwrap();
    assert_eq!((app.org_id, app.has_secret), (Some(org), true));
    let resources = MongoAuthorizationStore::new(db());
    let api = resources.find_resource(API, Some(more)).await.unwrap();
    assert_eq!(api.unwrap().name, "API");
    let policies = test.db.collection::<Document>("oauth_client_policies");
    let policy = policies.find_one(doc! { "_id": "app" }).await.unwrap();
    let policy = policy.unwrap();
    assert!(policy.get_bool("first_party").unwrap());
    assert!(policy.get_bool("require_pkce").unwrap());
    let admins = test.db.collection::<Document>("platform_admins");
    let admin = admins.find_one(doc! {}).await.unwrap().unwrap();
    let Some(Bson::Binary(id)) = admin.get("_id") else {
        panic!("{admin:?}");
    };
    assert_eq!(id.bytes, operator_id.as_bytes());
    test.drop().await;
}

#[tokio::test]
async fn one_of_several_installations_is_done() {
    let Some(test) = migrated().await else { return };
    let mut instances = Vec::new();
    for _ in 0..4 {
        instances.push(MongoInstaller::new(test.other_instance().await));
    }
    let runs = instances.iter();
    let runs = runs.map(|instance| instance.initialize(installation(Uuid::now_v7())));
    let outcomes = join_all(runs).await.into_iter().map(Result::unwrap);
    let done = outcomes.filter(|outcome| *outcome != InitOutcome::AlreadyInitialized);
    assert_eq!(done.count(), 1);
    for collection in ["organizations", "users", "platform_admins", "settings"] {
        assert_eq!(count(&test.db, collection).await, 1, "{collection}");
    }
    test.drop().await;
}

#[tokio::test]
async fn an_organization_goes_with_its_settings_and_pages() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let settings = MongoSettingsStore::new(test.db.clone());
    let ui = MongoUiStore::new(test.db.clone());
    let document = json!({ "customDomain": "login.acme.test" });
    let [first, second] = [Uuid::now_v7(), Uuid::now_v7()];
    for id in [first, second] {
        orgs.create_organization_with_id(id, "Acme").await.unwrap();
        let scope = SettingsScope::Organization(id).id();
        ui.create_asset(&scope, "logo", "image/png", "abc", b"png", None)
            .await
            .unwrap();
        ui.put_stylesheet(&scope, "a{}", None).await.unwrap();
        ui.put_template(&scope, "login", "one", None).await.unwrap();
    }
    ui.put_stylesheet("global", "g{}", None).await.unwrap();
    let scope = SettingsScope::Organization(first);
    settings.put(scope, &document, None).await.unwrap();

    orgs.delete_organization(first).await.unwrap();
    assert!(settings.get(scope).await.unwrap().is_none());
    let refused = settings.put(scope, &document, None).await.unwrap_err();
    assert_eq!(refused.status_code(), 404);
    let refused = settings.replace(scope, &document, None, None).await;
    assert_eq!(refused.unwrap_err().status_code(), 404);
    let of_first = scope.id();
    assert!(ui.list_assets(&of_first).await.unwrap().is_empty());
    assert!(ui.stylesheet_versions(&of_first).await.unwrap().is_empty());
    assert!(ui.active_templates(&of_first).await.unwrap().is_empty());
    // Only its own, and its domain is free.
    let scope = SettingsScope::Organization(second);
    assert_eq!(ui.list_assets(&scope.id()).await.unwrap().len(), 1);
    assert_eq!(ui.active_templates(&scope.id()).await.unwrap().len(), 1);
    assert!(ui.active_stylesheet("global").await.unwrap().is_some());
    settings.put(scope, &document, None).await.unwrap();

    // One uploaded while the organization was deleted goes later.
    ui.put_stylesheet(&of_first, "late{}", None).await.unwrap();
    let later = Utc::now() + Duration::minutes(11);
    work::finish_due(&test.db, later).await.unwrap();
    assert!(ui.active_stylesheet(&of_first).await.unwrap().is_none());
    assert!(settings.get(scope).await.unwrap().is_some());
    test.drop().await;
}

/// Of a page changed and activated by many at once, one version is active.
#[tokio::test]
async fn a_page_has_one_active_version_however_many_change_it() {
    let Some(test) = migrated().await else { return };
    let ui = MongoUiStore::new(test.db.clone());
    let other = MongoUiStore::new(test.other_instance().await);
    ui.put_template("global", "login", "first", None)
        .await
        .unwrap();
    let puts = [&ui, &other, &ui, &other].map(|ui| ui.put_template("global", "login", "x", None));
    let (put, activated) = tokio::join!(
        join_all(puts),
        other.activate_template("global", "login", Some(1)),
    );
    activated.unwrap();
    let mut numbers: Vec<_> = put.into_iter().map(|put| put.unwrap().version).collect();
    numbers.sort_unstable();
    assert_eq!(numbers, [2, 3, 4, 5]);
    let versions = ui.template_versions("global", "login").await.unwrap();
    let active: Vec<_> = versions.iter().filter(|version| version.active).collect();
    let [active] = active[..] else {
        panic!("{versions:?}");
    };
    let current = ui.active_templates("global").await.unwrap();
    let expected = ("login".to_string(), active.version, active.source.clone());
    assert_eq!(current, [expected]);

    // What a cache compares tells a page from the stylesheet, and from nothing.
    let print = async || ui.customization_fingerprint("global").await.unwrap();
    let login = format!("login:{}|", active.version);
    assert_eq!(print().await, login);
    ui.put_stylesheet("global", "a { }", None).await.unwrap();
    assert_eq!(print().await, format!("{login}1"));
    ui.activate_template("global", "login", None).await.unwrap();
    assert_eq!(print().await, "|1");
    ui.activate_stylesheet("global", None).await.unwrap();
    assert_eq!(print().await, "|");
    test.drop().await;
}
