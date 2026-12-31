//! KeycloakStore account utilities on DynamoDB.

use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoCredentialStore, DynamoKeycloakStore, DynamoOrganizationStore,
};
use hekatekey_dynamodb::{Item, Key};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::keycloak_storage::KeycloakStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use uuid::Uuid;

mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owned_verified_and_orphaned_accounts_follow_their_guarantees() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let admin = DynamoAdminStore::new(table.clone());
    let credentials = DynamoCredentialStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let org_id = orgs.create_organization("Acme").await.unwrap().org_id;

    let orphan = orgs
        .upsert_user(Uuid::now_v7(), Some("orphan@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    let member = orgs
        .upsert_user(Uuid::now_v7(), Some("member@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    let operator = orgs
        .upsert_user(Uuid::now_v7(), Some("operator@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    orgs.add_member(org_id, member, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    admin.grant_platform_admin(operator).await.unwrap();
    assert!(credentials
        .set_password_hash(orphan, "hash", 2, None)
        .await
        .unwrap());

    table
        .put(
            Item::new(
                Key::new(format!("ORG#{org_id}"), format!("SCIMUSER#{member}")),
                "scim_user",
            )
            .with("org_id", org_id)
            .with("user_id", member)
            .with("owns_account", true),
            None,
        )
        .await
        .unwrap();
    assert_eq!(store.owned_accounts(org_id).await.unwrap(), [member]);
    assert!(store
        .owned_accounts(Uuid::now_v7())
        .await
        .unwrap()
        .is_empty());

    table
        .update(
            Key::meta(format!("USER#{member}")),
            hekatekey_dynamodb::tx::Expr::new("SET email_verified = :verified")
                .value(":verified", true),
            None,
        )
        .await
        .unwrap();
    let verified = store
        .emails_verified(&[member, orphan, Uuid::now_v7()])
        .await
        .unwrap();
    assert_eq!(verified.get(&member), Some(&true));
    assert_eq!(verified.get(&orphan), Some(&false));
    assert_eq!(verified.len(), 2);

    store
        .delete_orphaned_accounts(&[orphan, member, operator, orphan])
        .await
        .unwrap();
    assert!(orgs.get_user(orphan).await.is_err());
    assert!(orgs.get_user_by_email("orphan@acme.test").await.is_err());
    assert!(orgs.get_user(member).await.is_ok());
    assert!(orgs.get_user(operator).await.is_ok());
    assert!(table
        .get(Key::new(format!("USER#{orphan}"), "CREDENTIAL"))
        .await
        .unwrap()
        .is_none());

    let reused = orgs
        .upsert_user(Uuid::now_v7(), Some("orphan@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    assert_ne!(reused, orphan);

    support::drop_table(table).await;
}
