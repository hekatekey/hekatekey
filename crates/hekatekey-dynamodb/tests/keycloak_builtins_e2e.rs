//! Built-in Keycloak realm-management and broker clients on DynamoDB.

use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, AdminRoles, BROKER, READ_TOKEN,
    REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::oauth_client::OAuthClientStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use uuid::Uuid;

mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn built_in_clients_and_admin_roles_are_seeded_once() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    for _ in 0..2 {
        store.seed_realm_management(acme).await.unwrap();
    }
    let management_id = realm_management_client_id(acme);
    assert!(clients.get(&management_id).await.unwrap().is_some());
    assert_eq!(
        store
            .keycloak_client_id(acme, &management_id)
            .await
            .unwrap(),
        Some(REALM_MANAGEMENT.to_string())
    );
    let roles = store.roles(acme, Some(&management_id)).await.unwrap();
    assert_eq!(roles.len(), AdminRole::ALL.len());
    for admin_role in AdminRole::ALL {
        assert!(roles
            .iter()
            .any(|role| { role.role_id == admin_role.id(acme) && role.name == admin_role.name() }));
    }
    let realm_admin = AdminRole::RealmAdmin.id(acme);
    assert_eq!(
        store.composite_children(realm_admin).await.unwrap().len(),
        AdminRole::ALL.len() - 1
    );
    assert_eq!(
        store
            .composite_children(AdminRole::ViewUsers.id(acme))
            .await
            .unwrap()
            .len(),
        2
    );

    let user = orgs
        .upsert_user(Uuid::now_v7(), Some("admin@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    orgs.add_member(acme, user, Role::Admin, MemberStatus::Active)
        .await
        .unwrap();
    store
        .set_role_mapping(acme, RoleHolder::User(user), realm_admin, true)
        .await
        .unwrap();
    let effective = store.effective_roles(acme, user).await.unwrap();
    let held = AdminRoles::among(acme, effective.iter());
    assert!(held.covers_all());
    let claims = store.role_claims(acme, user).await.unwrap();
    assert_eq!(claims.clients[REALM_MANAGEMENT].len(), AdminRole::ALL.len());

    let first = store.seed_broker(acme).await.unwrap();
    let second = store.seed_broker(acme).await.unwrap();
    assert_eq!(first, second);
    let broker_id = broker_client_id(acme);
    assert_eq!(
        store.keycloak_client_id(acme, &broker_id).await.unwrap(),
        Some(BROKER.to_string())
    );
    let roles = store.roles(acme, Some(&broker_id)).await.unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].role_id, first);
    assert_eq!(roles[0].name, READ_TOKEN);

    support::drop_table(table).await;
}
