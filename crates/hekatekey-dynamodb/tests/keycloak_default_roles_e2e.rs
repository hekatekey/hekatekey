//! Keycloak default roles on DynamoDB.

use chrono::{SubsecRound, Utc};
use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::keycloak_default_roles::{
    default_role_id, CONTAINED, OFFLINE_ACCESS, UMA_AUTHORIZATION,
};
use hekatekey_identity::keycloak_storage::{
    ClientScopeRow, MapperContainer, RoleHolder, ServiceAccount,
};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use serde_json::json;
use uuid::Uuid;

mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_holder_gets_default_roles_until_they_are_taken_away() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let user = orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    orgs.add_member(acme, user, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    clients
        .create(NewOAuthClient {
            client_id: "web".to_string(),
            org_id: acme,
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
    let robot = ServiceAccount {
        user_id: Uuid::now_v7(),
        client_id: "web".to_string(),
        username: "service-account-web".to_string(),
        enabled: true,
        first_name: None,
        last_name: None,
        attributes: json!({}),
        created_at: Utc::now().trunc_subsecs(6),
    };
    store.create_service_account(acme, &robot).await.unwrap();
    let offline_scope = ClientScopeRow {
        scope_id: Uuid::now_v7(),
        name: OFFLINE_ACCESS.to_string(),
        representation: json!({}),
    };
    store
        .create_client_scope(acme, &offline_scope, &[])
        .await
        .unwrap();

    for _ in 0..2 {
        store.seed_default_roles(acme).await.unwrap();
    }
    let default_id = default_role_id(acme);
    let roles = store.roles(acme, None).await.unwrap();
    let default = roles
        .iter()
        .find(|role| role.role_id == default_id)
        .unwrap();
    assert!(default.name.starts_with("default-roles-acme"));
    let offline = roles
        .iter()
        .find(|role| role.name == OFFLINE_ACCESS)
        .unwrap();
    assert!(roles.iter().any(|role| role.name == UMA_AUTHORIZATION));
    let children = store.composite_children(default_id).await.unwrap();
    assert_eq!(children.len(), CONTAINED.len());
    assert_eq!(
        store
            .scope_mappings(acme, &MapperContainer::Scope(offline_scope.scope_id))
            .await
            .unwrap()
            .roles,
        [offline.role_id]
    );

    for holder in [
        RoleHolder::User(user),
        RoleHolder::ServiceAccount(robot.user_id),
    ] {
        assert!(store
            .held_roles(acme, holder)
            .await
            .unwrap()
            .iter()
            .any(|role| role.role_id == default_id));
    }
    let mut members = store.role_members(acme, default_id).await.unwrap();
    members.sort();
    let mut expected = vec![user, robot.user_id];
    expected.sort();
    assert_eq!(members, expected);
    let effective = store.effective_roles(acme, user).await.unwrap();
    assert!(effective.contains(&default_id));
    assert!(effective.contains(&offline.role_id));
    assert!(
        store
            .token_configuration(acme, "web")
            .await
            .unwrap()
            .default_roles
    );

    store
        .set_role_mapping(acme, RoleHolder::User(user), default_id, false)
        .await
        .unwrap();
    assert!(!store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .iter()
        .any(|role| role.role_id == default_id));
    assert!(!store
        .effective_roles(acme, user)
        .await
        .unwrap()
        .contains(&offline.role_id));
    assert_eq!(
        store.role_members(acme, default_id).await.unwrap(),
        [robot.user_id]
    );
    store
        .set_role_mapping(acme, RoleHolder::User(user), default_id, true)
        .await
        .unwrap();
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .iter()
        .any(|role| role.role_id == default_id));

    store
        .set_role_mapping(
            acme,
            RoleHolder::ServiceAccount(robot.user_id),
            default_id,
            false,
        )
        .await
        .unwrap();
    let mut changed = robot.clone();
    changed.first_name = Some("Robot".to_string());
    store.update_service_account(&changed).await.unwrap();
    assert!(!store
        .held_roles(acme, RoleHolder::ServiceAccount(robot.user_id))
        .await
        .unwrap()
        .iter()
        .any(|role| role.role_id == default_id));

    let mut renamed = offline.clone();
    renamed.name = "custom-offline".to_string();
    assert!(store.update_role(acme, &renamed).await.unwrap());
    store.seed_default_roles(acme).await.unwrap();
    assert!(store.roles(acme, None).await.unwrap().contains(&renamed));

    support::drop_table(table).await;
}
