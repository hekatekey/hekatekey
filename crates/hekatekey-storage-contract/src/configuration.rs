//! What an operator sets: settings documents and client policies. Run with
//! [`crate::configuration_contract!`].

use std::sync::Arc;

use hekatekey_core::Error;
use hekatekey_identity::custom_domain::{host_name, taken};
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

fn domain(name: &str) -> serde_json::Value {
    json!({ "customDomain": name })
}

fn is_taken<T>(written: Result<T, Error>) -> bool {
    match written {
        Ok(_) => false,
        Err(e) => {
            assert_eq!((e.status_code(), e.to_string()), (400, taken().to_string()));
            true
        }
    }
}

pub async fn a_custom_domain_is_of_one_organization(stores: &ConfigurationStores) {
    let settings = &stores.settings;
    let mut scopes = Vec::new();
    for name in ["Northwind", "Contoso"] {
        let org = stores.orgs.create_organization(name).await.unwrap();
        scopes.push(SettingsScope::Organization(org.org_id));
    }
    let (first, second) = (scopes[0], scopes[1]);
    let kept = settings
        .put(first, &domain("login.acme.test"), None)
        .await
        .unwrap();
    // However it is written, as the lookup by host compares it.
    for same in [
        "login.acme.test",
        "LOGIN.acme.test",
        "login.acme.test.",
        "login.acme.test:8443",
        "Login.acme.test.:443",
    ] {
        assert_eq!(host_name(same), "login.acme.test");
        let document = domain(same);
        assert!(
            is_taken(settings.put(second, &document, None).await),
            "{same}"
        );
        let written = settings.replace(second, &document, None, None).await;
        assert!(is_taken(written), "{same}");
    }
    assert!(settings.get(second).await.unwrap().is_none());
    // What the second one had stays when its write is refused.
    let other = json!({ "customDomain": "other.acme.test", "a": 1 });
    let had = settings.put(second, &other, None).await.unwrap();
    let written = settings.replace(second, &kept.document, Some(had.version), None);
    assert!(is_taken(written.await));
    let read = settings.get(second).await.unwrap().unwrap();
    assert_eq!((read.version, read.document), (had.version, other));
    // Its own domain is no conflict, nor is having none.
    let again = json!({ "customDomain": "login.acme.test", "a": 2 });
    settings.put(first, &again, None).await.unwrap();
    for none in [json!({}), json!({ "customDomain": null }), json!({})] {
        for scope in [first, second] {
            settings.put(scope, &none, None).await.unwrap();
        }
    }
    // Free again: given up, or its settings removed.
    settings.put(second, &kept.document, None).await.unwrap();
    assert!(is_taken(settings.put(first, &kept.document, None).await));
    let SettingsScope::Organization(id) = second else {
        unreachable!()
    };
    assert!(settings.delete_organization(id).await.unwrap());
    settings.put(first, &kept.document, None).await.unwrap();
}

pub async fn of_writes_at_once_one_has_the_custom_domain(stores: &ConfigurationStores) {
    let mut scopes = Vec::new();
    for name in ["Northwind", "Contoso"] {
        let org = stores.orgs.create_organization(name).await.unwrap();
        scopes.push(SettingsScope::Organization(org.org_id));
    }
    // By `put` and by `replace`, creating the settings and changing them.
    for round in 0..20 {
        let write = |scope: SettingsScope, name: String| {
            let settings = stores.settings.clone();
            async move {
                let version = settings.get(scope).await.unwrap().map(|row| row.version);
                let document = domain(&name);
                if round % 2 == 0 {
                    return is_taken(settings.put(scope, &document, None).await);
                }
                let written = settings.replace(scope, &document, version, None).await;
                if let Ok(row) = &written {
                    assert!(row.is_some(), "nobody else wrote it");
                }
                is_taken(written)
            }
        };
        let name = format!("login{round}.acme.test");
        let (a, b) = tokio::join!(
            tokio::spawn(write(scopes[0], name.clone())),
            tokio::spawn(write(scopes[1], name.to_uppercase())),
        );
        assert!(a.unwrap() ^ b.unwrap(), "round {round}");
        let mut have = 0;
        for row in stores.settings.list().await.unwrap() {
            let stored = row.document["customDomain"].as_str().map(host_name);
            have += usize::from(stored.as_deref() == Some(name.as_str()));
        }
        assert_eq!(have, 1, "round {round}");
    }
}
