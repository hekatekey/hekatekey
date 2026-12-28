//! How the sessions of a realm are read: each query in the order of an index.

use hekatekey_identity::keycloak_storage::{
    ClientRefreshPolicy, KeycloakStore, SessionPage, SessionQuery,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::RefreshPolicy;
use hekatekey_identity::session::{SessionLimits, SessionRule};
use hekatekey_mongodb::bson::{doc, Bson, Document};
use hekatekey_mongodb::store::{MongoKeycloakStore, MongoOrganizationStore};

use crate::support::migrated;

/// The stages of a plan, wherever they are in what `explain` answers.
fn stages(plan: &Bson, found: &mut Vec<String>) {
    match plan {
        Bson::Document(fields) => {
            if let Ok(stage) = fields.get_str("stage") {
                found.push(stage.to_string());
            }
            fields.iter().for_each(|(_, value)| stages(value, found));
        }
        Bson::Array(values) => values.iter().for_each(|value| stages(value, found)),
        _ => {}
    }
}

#[tokio::test]
async fn lists_of_a_realm_neither_scan_nor_sort() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let org_id = orgs.create_organization("Acme").await.unwrap().org_id;
    let store = MongoKeycloakStore::new(test.db.clone());
    let every = SessionPage {
        first: 0,
        max: None,
    };
    let day = chrono::Duration::days(1);
    let rule = SessionRule::every(SessionLimits::lasting(day));
    let policies = [ClientRefreshPolicy {
        client_id: "app".into(),
        policy: RefreshPolicy {
            idle_timeout: day,
            absolute_lifetime: day,
        },
    }];
    test.sent.lock().unwrap().clear();
    for client_id in [None, Some("app")] {
        let query = SessionQuery {
            org_id,
            user_id: None,
            reference: None,
            client_id,
            now: chrono::Utc::now(),
        };
        store.online_sessions(&query, &rule, every).await.unwrap();
        store.online_session_counts(&query, &rule).await.unwrap();
        store.offline_clients(&query).await.unwrap();
        let sessions = store.offline_sessions(&query, &policies, every).await;
        sessions.unwrap();
        let counts = store.offline_session_counts(&query, &policies).await;
        counts.unwrap();
    }
    let sent = test.sent.lock().unwrap().clone();
    let finds: Vec<Document> = sent
        .iter()
        .filter(|sent| sent.command.contains_key("sort"))
        .map(|sent| {
            let of = |key: &str| sent.command.get(key).cloned().unwrap();
            doc! { "find": of("find"), "filter": of("filter"), "sort": of("sort") }
        })
        .collect();
    assert_eq!(finds.len(), 10);
    for find in finds {
        let explain = doc! { "explain": find.clone(), "verbosity": "queryPlanner" };
        let plan = test.db.database().run_command(explain).await.unwrap();
        let chosen = plan.get_document("queryPlanner").unwrap();
        let mut found = Vec::new();
        stages(chosen.get("winningPlan").unwrap(), &mut found);
        assert!(
            found.iter().any(|stage| stage == "IXSCAN"),
            "{find}: {found:?}"
        );
        for costly in ["COLLSCAN", "SORT"] {
            assert!(
                found.iter().all(|stage| stage != costly),
                "{find}: {found:?}"
            );
        }
    }
    test.drop().await;
}
