//! Keycloak service accounts and their role mappings on DynamoDB.

use chrono::{SubsecRound, Utc};
use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder, ServiceAccount};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use serde_json::json;
use uuid::Uuid;

mod support;

async fn client(clients: &DynamoOAuthClientStore, org_id: Uuid, client_id: &str) {
    clients
        .create(NewOAuthClient {
            client_id: client_id.to_string(),
            org_id,
            metadata: ClientMetadata::from_json(&json!({
                "redirect_uris": [], "grant_types": ["client_credentials"]
            }))
            .unwrap(),
            source: ClientSource::Admin,
            secret_hash: Some("hash".to_string()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
}

fn account(client_id: &str, username: &str) -> ServiceAccount {
    ServiceAccount {
        user_id: Uuid::now_v7(),
        client_id: client_id.to_string(),
        username: username.to_string(),
        enabled: true,
        first_name: Some("Service".to_string()),
        last_name: Some("Robot".to_string()),
        attributes: json!({ "team": ["identity"] }),
        created_at: Utc::now().trunc_subsecs(6),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_accounts_are_unique_and_hold_roles_until_deleted() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    client(&clients, acme, "web").await;
    client(&clients, acme, "web-copy").await;
    client(&clients, other, "other").await;

    let robot = account("web", "service-account-web");
    assert!(store.create_service_account(acme, &robot).await.unwrap());
    assert!(store.create_service_account(acme, &robot).await.unwrap());
    assert_eq!(
        store.service_account(acme, robot.user_id).await.unwrap(),
        Some(robot.clone())
    );
    assert_eq!(
        store.client_service_account("web").await.unwrap(),
        Some(robot.clone())
    );
    assert_eq!(
        store.service_accounts(acme).await.unwrap(),
        std::slice::from_ref(&robot)
    );
    assert_eq!(
        store.service_account(other, robot.user_id).await.unwrap(),
        None
    );

    let duplicate = account("web-copy", "service-account-web");
    assert!(!store
        .create_service_account(acme, &duplicate)
        .await
        .unwrap());
    let foreign = account("other", "service-account-other");
    assert!(store.create_service_account(acme, &foreign).await.is_err());

    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: "runner".to_string(),
        description: None,
        attributes: json!({}),
    };
    assert!(store.create_role(acme, &role).await.unwrap());
    store
        .set_role_mapping(
            acme,
            RoleHolder::ServiceAccount(robot.user_id),
            role.role_id,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .held_roles(acme, RoleHolder::ServiceAccount(robot.user_id))
            .await
            .unwrap(),
        std::slice::from_ref(&role)
    );
    assert_eq!(
        store.role_members(acme, role.role_id).await.unwrap(),
        [robot.user_id]
    );

    let mut changed = robot.clone();
    changed.enabled = false;
    changed.first_name = Some("Changed".to_string());
    changed.last_name = None;
    changed.attributes = json!({ "team": ["platform"] });
    store.update_service_account(&changed).await.unwrap();
    assert_eq!(
        store.service_account(acme, robot.user_id).await.unwrap(),
        Some(changed)
    );

    store
        .delete_service_account(acme, robot.user_id)
        .await
        .unwrap();
    assert_eq!(
        store.service_account(acme, robot.user_id).await.unwrap(),
        None
    );
    assert_eq!(store.client_service_account("web").await.unwrap(), None);
    assert!(store
        .role_members(acme, role.role_id)
        .await
        .unwrap()
        .is_empty());
    assert!(store.create_service_account(acme, &robot).await.unwrap());
    assert!(store
        .held_roles(acme, RoleHolder::ServiceAccount(robot.user_id))
        .await
        .unwrap()
        .is_empty());
    assert!(!store
        .create_service_account(acme, &duplicate)
        .await
        .unwrap());

    support::drop_table(table).await;
}
