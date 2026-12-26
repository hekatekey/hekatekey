//! What `hekatekey init` relies on. Run with
//! [`crate::installation_contract!`] and [`crate::operator_contract!`].

use std::sync::Arc;

use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::install::{InitOutcome, Installation, Installer, Provisioning};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_identity::storage::{
    AdminStorage, NewAccount, SealStore, SettingsScope, SettingsStore,
};
use serde_json::json;
use uuid::Uuid;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct InstallationStores {
    pub installer: Arc<dyn Installer>,
    pub seal: Arc<dyn SealStore>,
    pub settings: Arc<dyn SettingsStore>,
    pub orgs: Arc<dyn OrganizationStore>,
    pub credentials: Arc<dyn CredentialStore>,
}

/// What the scenario of the first operator's rights uses besides.
#[derive(Clone)]
pub struct OperatorStores {
    pub installer: Arc<dyn Installer>,
    pub orgs: Arc<dyn OrganizationStore>,
    pub admin: Arc<dyn AdminStorage>,
}

fn seal(mark: u8) -> SealedRootKey {
    SealedRootKey {
        provider: "passphrase".into(),
        params: json!({"m_cost": 8, "t_cost": 1, "p_cost": 1}),
        salt: vec![mark; 16],
        nonce: vec![2; 12],
        wrapped_key: vec![3; 48],
        verifier: vec![4; 32],
    }
}

fn account(email: &str) -> NewAccount<'_> {
    NewAccount {
        email,
        display_name: Some("Ops"),
        password_hash: "hash",
    }
}

fn installation(org: Uuid, mark: u8) -> Installation<'static> {
    Installation {
        operator: account("ops@example.test"),
        organization_name: "Example",
        organization_id: Some(org),
        settings: json!({"issuer": "https://id.example.test"}),
        seal: seal(mark),
        provisioning: Provisioning::default(),
    }
}

/// Nothing an installation writes is there.
async fn assert_empty(stores: &InstallationStores) {
    assert!(!stores.installer.is_initialized().await.unwrap());
    assert_eq!(stores.seal.get().await.unwrap(), None);
    let settings = stores.settings.get(SettingsScope::Global).await.unwrap();
    assert!(settings.is_none());
    let operator = stores.orgs.get_user_by_email("ops@example.test").await;
    assert_eq!(operator.unwrap_err().status_code(), 404);
}

pub async fn an_installation_writes_everything_once(stores: &InstallationStores) {
    // Migrating again changes nothing.
    stores.installer.migrate().await.unwrap();
    assert_empty(stores).await;

    // At once: one initializes, with its own seal.
    let orgs = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
    let (a, b, c) = tokio::join!(
        stores.installer.initialize(installation(orgs[0], 0)),
        stores.installer.initialize(installation(orgs[1], 1)),
        stores.installer.initialize(installation(orgs[2], 2)),
    );
    let mut done = Vec::new();
    for (mark, outcome) in [a, b, c].into_iter().enumerate() {
        match outcome.unwrap() {
            InitOutcome::Initialized {
                operator_id,
                org_id,
            } => done.push((mark, operator_id, org_id)),
            InitOutcome::AlreadyInitialized => {}
        }
    }
    let [(mark, operator, org)] = done[..] else {
        panic!("one initializes: {done:?}");
    };
    assert_eq!(org, orgs[mark], "the id asked for");
    assert!(stores.installer.is_initialized().await.unwrap());
    let sealed = stores.seal.get().await.unwrap();
    assert_eq!(sealed, Some(seal(mark as u8)));
    let settings = stores.settings.get(SettingsScope::Global).await.unwrap();
    assert_eq!(
        settings.unwrap().document,
        json!({"issuer": "https://id.example.test"})
    );
    assert_eq!(stores.settings.list().await.unwrap().len(), 1);
    let user = stores.orgs.get_user_by_email("ops@example.test").await;
    assert_eq!(user.unwrap().user_id, operator);
    let password = stores.credentials.get_password_hash(operator).await;
    assert_eq!(password.unwrap(), "hash");
    let membership = stores.orgs.get_membership(org, operator).await.unwrap();
    assert_eq!(membership.role, Role::Owner);
    assert_eq!(membership.status, MemberStatus::Active);
    for other in orgs.into_iter().filter(|id| *id != org) {
        let missing = stores.orgs.get_organization(other).await;
        assert_eq!(missing.unwrap_err().status_code(), 404);
    }

    let again = stores.installer.initialize(installation(org, 9)).await;
    assert_eq!(again.unwrap(), InitOutcome::AlreadyInitialized);
    assert_eq!(stores.seal.get().await.unwrap(), sealed);
}

pub async fn a_seed_is_written_with_the_installation(stores: &InstallationStores) {
    let (org, more) = (Uuid::now_v7(), Uuid::now_v7());
    let mut install = installation(org, 0);
    install.provisioning = Provisioning {
        organizations: vec![(more, "More")],
        accounts: vec![account("ada@example.test")],
        memberships: vec![
            (org, "ada@example.test", Role::Viewer),
            (more, "ops@example.test", Role::Admin),
        ],
        ..Provisioning::default()
    };
    let outcome = stores.installer.initialize(install).await.unwrap();
    let InitOutcome::Initialized { operator_id, .. } = outcome else {
        panic!("{outcome:?}");
    };
    let ada = stores.orgs.get_user_by_email("ada@example.test").await;
    let ada = ada.unwrap().user_id;
    let password = stores.credentials.get_password_hash(ada).await;
    assert_eq!(password.unwrap(), "hash");
    let named = stores.orgs.get_organization(more).await.unwrap();
    assert_eq!(named.name, "More");
    for (org, user, role) in [(org, ada, Role::Viewer), (more, operator_id, Role::Admin)] {
        let membership = stores.orgs.get_membership(org, user).await.unwrap();
        assert_eq!(membership.role, role);
    }
}

pub async fn a_failed_installation_leaves_nothing(stores: &InstallationStores) {
    let taken = stores.orgs.create_organization("Taken").await.unwrap();
    let collides = stores.installer.initialize(installation(taken.org_id, 0));
    assert!(collides.await.is_err());
    assert_empty(stores).await;

    // An error in the seed, which is written after the operator.
    let first = Uuid::now_v7();
    let mut install = installation(first, 0);
    install.provisioning.organizations = vec![(taken.org_id, "Again")];
    assert!(stores.installer.initialize(install).await.is_err());
    assert_empty(stores).await;
    let missing = stores.orgs.get_organization(first).await;
    assert_eq!(missing.unwrap_err().status_code(), 404);

    let fresh = installation(Uuid::now_v7(), 0);
    let outcome = stores.installer.initialize(fresh).await.unwrap();
    assert!(matches!(outcome, InitOutcome::Initialized { .. }));
}

pub async fn storage_with_accounts_is_not_initialized(stores: &InstallationStores) {
    let id = Uuid::now_v7();
    let user = stores.orgs.upsert_user(id, Some("ada@acme.test"), None);
    user.await.unwrap();
    let refused = stores.installer.initialize(installation(Uuid::now_v7(), 0));
    assert_eq!(refused.await.unwrap_err().status_code(), 400);
    assert_empty(stores).await;
}

pub async fn only_the_operator_administers_the_platform(stores: &OperatorStores) {
    let mut install = installation(Uuid::now_v7(), 0);
    install.provisioning.accounts = vec![account("ada@example.test")];
    let outcome = stores.installer.initialize(install).await.unwrap();
    let InitOutcome::Initialized { operator_id, .. } = outcome else {
        panic!("{outcome:?}");
    };
    let ada = stores.orgs.get_user_by_email("ada@example.test").await;
    let ada = ada.unwrap().user_id;
    assert!(stores.admin.is_platform_admin(operator_id).await.unwrap());
    assert!(!stores.admin.is_platform_admin(ada).await.unwrap());
}
