//! Keycloak realm metadata on DynamoDB.

use hekatekey_dynamodb::store::{DynamoKeycloakStore, DynamoOrganizationStore};
use hekatekey_identity::keycloak_storage::RealmMailServer;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::signing_key::SealedPrivateKey;
use serde_json::{json, Map, Value};

mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn realm_metadata_is_atomic_and_its_parts_stay_independent() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let org = orgs.create_organization("Acme").await.unwrap();
    let store = DynamoKeycloakStore::new(table.clone());

    assert_eq!(store.realm_document(org.org_id).await.unwrap(), json!({}));
    assert!(store.realm_mail_server(org.org_id).await.unwrap().is_none());
    assert_eq!(store.user_profile_config(org.org_id).await.unwrap(), None);

    store
        .set_realm_document(org.org_id, &json!({ "count": 0 }))
        .await
        .unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        tasks.spawn(async move {
            let mutate = |document: &mut Value| {
                let count = document["count"].as_i64().unwrap();
                *document = json!({ "count": count + 1 });
                Ok(())
            };
            store.update_realm_document(org.org_id, &mutate).await
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(
        store.realm_document(org.org_id).await.unwrap(),
        json!({ "count": 8 })
    );

    let fields = Map::from_iter([
        ("host".to_string(), json!("smtp.example.test")),
        ("from".to_string(), json!("acme@example.test")),
    ]);
    let password = SealedPrivateKey {
        kek_id: "test-key".to_string(),
        wrapped_dek: vec![1, 2, 3],
        dek_nonce: vec![4, 5],
        ciphertext: vec![6, 7, 8],
        nonce: vec![9, 10],
    };
    let server = RealmMailServer {
        fields: fields.clone(),
        password: Some(password.clone()),
    };
    store
        .set_realm_mail_server(org.org_id, Some(&server))
        .await
        .unwrap();
    let profile = json!({ "attributes": [{ "name": "department", "required": true }] });
    store
        .set_user_profile_config(org.org_id, &profile)
        .await
        .unwrap();

    let stored = store.realm_mail_server(org.org_id).await.unwrap().unwrap();
    assert_eq!(stored.fields, fields);
    let sealed = stored.password.unwrap();
    assert_eq!(sealed.kek_id, password.kek_id);
    assert_eq!(sealed.wrapped_dek, password.wrapped_dek);
    assert_eq!(sealed.dek_nonce, password.dek_nonce);
    assert_eq!(sealed.ciphertext, password.ciphertext);
    assert_eq!(sealed.nonce, password.nonce);
    assert_eq!(
        store.user_profile_config(org.org_id).await.unwrap(),
        Some(profile.clone())
    );

    store
        .set_realm_document(org.org_id, &json!({ "displayName": "Acme" }))
        .await
        .unwrap();
    assert_eq!(
        store
            .realm_mail_server(org.org_id)
            .await
            .unwrap()
            .unwrap()
            .fields,
        fields
    );
    assert_eq!(
        store.user_profile_config(org.org_id).await.unwrap(),
        Some(profile.clone())
    );

    store.set_realm_mail_server(org.org_id, None).await.unwrap();
    assert!(store.realm_mail_server(org.org_id).await.unwrap().is_none());
    assert_eq!(
        store.realm_document(org.org_id).await.unwrap(),
        json!({ "displayName": "Acme" })
    );
    assert_eq!(
        store.user_profile_config(org.org_id).await.unwrap(),
        Some(profile)
    );

    support::drop_table(table).await;
}
