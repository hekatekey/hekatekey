//! What an operator sets: settings documents and client policies. Run with
//! [`crate::configuration_contract!`].

use std::sync::Arc;

use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use hekatekey_identity::storage::{OidcStore, SettingsScope, SettingsStore, StoredClientPolicy};
use serde_json::json;

/// What these scenarios use, which a backend may not have yet.
#[derive(Clone)]
pub struct ConfigurationStores {
    pub orgs: Arc<dyn OrganizationStore>,
    pub oidc: Arc<dyn OidcStore>,
    pub settings: Arc<dyn SettingsStore>,
}

pub async fn a_client_policy_keeps_the_clients_lifetimes(stores: &ConfigurationStores) {
    let oidc = &stores.oidc;
    let unset = oidc.client_policy("wso_web").await.unwrap();
    assert_eq!(unset, StoredClientPolicy::default());

    let policy = StoredClientPolicy {
        first_party: true,
        web_origins: vec!["https://app.example.test".into()],
        lifetimes: ClientLifetimes {
            access_token_seconds: Some(90),
            session_idle_seconds: Some(600),
            session_max_seconds: Some(1200),
            offline_session_idle_seconds: Some(700),
            offline_session_max_seconds: Some(1300),
        },
        ..StoredClientPolicy::default()
    };
    let set = |policy| async move {
        oidc.set_client_policy("wso_web", &policy, None)
            .await
            .unwrap();
        assert_eq!(oidc.client_policy("wso_web").await.unwrap(), policy);
    };
    set(policy.clone()).await;
    // One of them alone, then none.
    let only = ClientLifetimes {
        session_max_seconds: Some(60),
        ..ClientLifetimes::default()
    };
    for lifetimes in [only, ClientLifetimes::default()] {
        let policy = StoredClientPolicy {
            lifetimes,
            ..policy.clone()
        };
        set(policy).await;
    }
    let other = oidc.client_policy("wso_other").await.unwrap();
    assert_eq!(other.lifetimes, ClientLifetimes::default());
}

pub async fn settings_are_replaced_only_at_the_version_that_was_read(stores: &ConfigurationStores) {
    let settings = &stores.settings;
    let org = stores.orgs.create_organization("Northwind").await.unwrap();
    for scope in [
        SettingsScope::Global,
        SettingsScope::Organization(org.org_id),
    ] {
        let replace = |value: i64, version| async move {
            let document = json!({ "a": value });
            let written = settings.replace(scope, &document, version, None).await;
            written.unwrap().map(|row| row.version)
        };
        assert_eq!(replace(1, Some(1)).await, None);
        assert!(settings.get(scope).await.unwrap().is_none());
        let first = replace(1, None).await.unwrap();
        // Someone else created it, or changed it, since.
        assert_eq!(replace(2, None).await, None);
        let put = settings.put(scope, &json!({ "a": 3 }), None).await.unwrap();
        assert_eq!(replace(2, Some(first)).await, None);
        let read = settings.get(scope).await.unwrap().unwrap();
        assert_eq!(
            (read.version, read.document),
            (put.version, json!({ "a": 3 }))
        );
        assert_eq!(replace(4, Some(put.version)).await, Some(put.version + 1));
        let read = settings.get(scope).await.unwrap().unwrap();
        assert_eq!(read.document, json!({ "a": 4 }));
    }
    // Of two at once, one is told to read again.
    let version = settings.get(SettingsScope::Global).await.unwrap().unwrap();
    let write = |value: i64| {
        let settings = settings.clone();
        async move {
            let (scope, document) = (SettingsScope::Global, json!({ "a": value }));
            let written = settings.replace(scope, &document, Some(version.version), None);
            written.await.unwrap().is_some()
        }
    };
    let (a, b) = tokio::join!(write(5), write(6));
    assert!(a ^ b);
}
