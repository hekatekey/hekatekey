//! Keycloak roles and composites on DynamoDB.

use hekatekey_dynamodb::store::{DynamoKeycloakStore, DynamoOrganizationStore};
use hekatekey_identity::keycloak_storage::KeycloakRole;
use hekatekey_identity::org_store::OrganizationStore;
use serde_json::json;
use uuid::Uuid;

mod support;

fn role(name: &str) -> KeycloakRole {
    KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_names_are_unique_and_composites_stay_in_their_realm() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    let store = DynamoKeycloakStore::new(table.clone());

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.spawn(async move { store.create_role(acme, &role("writer")).await });
    }
    let mut created = 0;
    while let Some(result) = tasks.join_next().await {
        created += usize::from(result.unwrap().unwrap());
    }
    assert_eq!(created, 1);
    assert!(store.create_role(other, &role("writer")).await.unwrap());

    let writer = store.roles(acme, None).await.unwrap().remove(0);
    assert!(!store.create_role(acme, &writer).await.unwrap());
    let reader = role("reader");
    assert!(store.create_role(acme, &reader).await.unwrap());
    for _ in 0..2 {
        store
            .add_composite(writer.role_id, reader.role_id)
            .await
            .unwrap();
    }
    assert_eq!(
        store.composite_children(writer.role_id).await.unwrap(),
        std::slice::from_ref(&reader)
    );
    assert_eq!(
        store
            .roles_with_composites(&[writer.role_id, reader.role_id])
            .await
            .unwrap(),
        [writer.role_id].into_iter().collect()
    );
    assert_eq!(
        store.composite_edges(acme).await.unwrap(),
        [(writer.role_id, reader.role_id)]
    );

    let foreign = store.roles(other, None).await.unwrap().remove(0);
    assert!(store
        .add_composite(writer.role_id, foreign.role_id)
        .await
        .is_err());
    assert!(
        store
            .composite_children(writer.role_id)
            .await
            .unwrap()
            .len()
            == 1
    );

    let mut editor = writer.clone();
    editor.name = "editor".to_string();
    editor.description = Some("Can edit".to_string());
    editor.attributes = json!({ "tier": ["staff"] });
    assert!(store.update_role(acme, &editor).await.unwrap());
    let stored = store.roles(acme, None).await.unwrap();
    assert!(stored.contains(&editor));

    let taken = role("taken");
    assert!(store.create_role(acme, &taken).await.unwrap());
    let mut conflicting = taken.clone();
    conflicting.name = "editor".to_string();
    assert!(!store.update_role(acme, &conflicting).await.unwrap());
    assert!(store.roles(acme, None).await.unwrap().contains(&taken));

    store.delete_role(acme, writer.role_id).await.unwrap();
    assert!(store
        .composite_children(writer.role_id)
        .await
        .unwrap()
        .is_empty());
    assert!(store.composite_edges(acme).await.unwrap().is_empty());
    assert!(store.create_role(acme, &role("editor")).await.unwrap());
    assert_eq!(store.roles(other, None).await.unwrap(), [foreign]);

    let client_role = KeycloakRole {
        client_id: Some("missing-client".to_string()),
        ..role("run")
    };
    assert!(store.create_role(acme, &client_role).await.is_err());

    support::drop_table(table).await;
}
