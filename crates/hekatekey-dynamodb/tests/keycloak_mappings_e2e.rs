//! Keycloak role mappings on DynamoDB.

use hekatekey_dynamodb::store::{DynamoGroupStore, DynamoKeycloakStore, DynamoOrganizationStore};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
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
async fn mappings_are_idempotent_isolated_and_deleted_with_role_or_member() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let groups = DynamoGroupStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    let email = format!("{}@acme.test", Uuid::now_v7());
    let user = orgs
        .upsert_user(Uuid::now_v7(), Some(&email), None)
        .await
        .unwrap()
        .user_id;
    orgs.add_member(acme, user, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let group = groups.create_group(acme, "eng", None).await.unwrap();

    let writer = role("writer");
    let foreign = role("writer");
    assert!(store.create_role(acme, &writer).await.unwrap());
    assert!(store.create_role(other, &foreign).await.unwrap());
    for _ in 0..2 {
        store
            .set_role_mapping(acme, RoleHolder::User(user), writer.role_id, true)
            .await
            .unwrap();
        store
            .set_role_mapping(
                acme,
                RoleHolder::Group(group.group_id),
                writer.role_id,
                true,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        store
            .held_roles(acme, RoleHolder::User(user))
            .await
            .unwrap(),
        std::slice::from_ref(&writer)
    );
    assert_eq!(
        store
            .held_roles(acme, RoleHolder::Group(group.group_id))
            .await
            .unwrap(),
        std::slice::from_ref(&writer)
    );
    assert_eq!(
        store.role_members(acme, writer.role_id).await.unwrap(),
        [user]
    );
    assert!(store
        .held_roles(other, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .set_role_mapping(acme, RoleHolder::User(user), foreign.role_id, true)
        .await
        .is_err());

    for _ in 0..2 {
        store
            .set_role_mapping(acme, RoleHolder::User(user), writer.role_id, false)
            .await
            .unwrap();
    }
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    store
        .set_role_mapping(acme, RoleHolder::User(user), writer.role_id, true)
        .await
        .unwrap();

    store.delete_role(acme, writer.role_id).await.unwrap();
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .held_roles(acme, RoleHolder::Group(group.group_id))
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .role_members(acme, writer.role_id)
        .await
        .unwrap()
        .is_empty());

    assert!(store.create_role(acme, &writer).await.unwrap());
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    store
        .set_role_mapping(acme, RoleHolder::User(user), writer.role_id, true)
        .await
        .unwrap();
    orgs.remove_member(acme, user).await.unwrap();
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    assert!(store
        .role_members(acme, writer.role_id)
        .await
        .unwrap()
        .is_empty());

    orgs.add_member(acme, user, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    assert!(store
        .held_roles(acme, RoleHolder::User(user))
        .await
        .unwrap()
        .is_empty());
    let missing = Uuid::now_v7();
    assert!(store
        .set_role_mapping(acme, RoleHolder::User(missing), writer.role_id, true)
        .await
        .is_err());
    store
        .set_role_mapping(acme, RoleHolder::User(missing), writer.role_id, false)
        .await
        .unwrap();

    for _ in 0..8 {
        let raced = role("raced");
        assert!(store.create_role(acme, &raced).await.unwrap());
        let changed = store.set_role_mapping(acme, RoleHolder::User(user), raced.role_id, true);
        let deleted = store.delete_role(acme, raced.role_id);
        let (changed, deleted) = tokio::join!(changed, deleted);
        deleted.unwrap();
        if let Err(error) = changed {
            assert!(error.is_not_found(), "{error}");
        }
        store.delete_role(acme, raced.role_id).await.unwrap();
        assert!(store.create_role(acme, &raced).await.unwrap());
        assert!(store
            .held_roles(acme, RoleHolder::User(user))
            .await
            .unwrap()
            .is_empty());
        store.delete_role(acme, raced.role_id).await.unwrap();
    }

    assert_eq!(store.roles(other, None).await.unwrap(), [foreign]);

    support::drop_table(table).await;
}
