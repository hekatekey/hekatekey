//! MongoDB-specific E2E checks for [`MongoRequiredActionStore`]: parent
//! organization/membership liveness, deferred deletion cleanup, and SCIM
//! user removal.

use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::required_actions::{RealmAction, RequiredAction, RequiredActionStore};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, UserWrite};
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{MongoOrganizationStore, MongoRequiredActionStore, MongoScimStore};
use uuid::Uuid;

use crate::support::migrated;

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

#[tokio::test]
async fn required_actions_respect_deleted_organization_liveness_and_cleanup() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let actions = MongoRequiredActionStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let user = Uuid::now_v7();
    orgs.upsert_user(user, Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap();
    orgs.add_member(org, user, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();

    let default_terms = RealmAction {
        enabled: true,
        default_action: true,
        ..RealmAction::initial(RequiredAction::TermsAndConditions)
    };
    assert!(actions
        .set_realm_actions(org, &[], std::slice::from_ref(&default_terms))
        .await
        .unwrap());
    let added = actions
        .change_demanded(org, user, &[RequiredAction::UpdatePassword], &[])
        .await
        .unwrap();
    assert_eq!(added, vec![RequiredAction::UpdatePassword]);
    assert_eq!(actions.realm_actions(org).await.unwrap().len(), 1);
    assert_eq!(
        actions.demanded(org, &[user]).await.unwrap().get(&user),
        Some(&vec![RequiredAction::UpdatePassword])
    );
    assert_eq!(
        actions.demanded_by_someone(user).await.unwrap(),
        vec![(org, RequiredAction::UpdatePassword)]
    );

    // Direct deletion of the organization document hides all required-action
    // state immediately before Job::Organization runs, and rejects writes.
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(org) })
        .await
        .unwrap();
    assert!(actions.realm_actions(org).await.unwrap().is_empty());
    assert!(actions.demanded(org, &[user]).await.unwrap().is_empty());
    assert!(actions.demanded_by_someone(user).await.unwrap().is_empty());
    assert_eq!(
        actions
            .set_realm_actions(
                org,
                std::slice::from_ref(&default_terms),
                std::slice::from_ref(&default_terms)
            )
            .await
            .unwrap_err()
            .status_code(),
        404
    );
    assert_eq!(
        actions
            .change_demanded(org, user, &[RequiredAction::VerifyEmail], &[])
            .await
            .unwrap_err()
            .status_code(),
        404
    );
    assert!(!actions
        .completed(org, user, RequiredAction::UpdatePassword)
        .await
        .unwrap());

    // Deleting a live organization cleans both realm_required_actions and
    // member_required_actions through Job::Organization.
    let org2 = orgs.create_organization("Globex").await.unwrap().org_id;
    orgs.add_member(org2, user, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    assert!(actions
        .set_realm_actions(org2, &[], std::slice::from_ref(&default_terms))
        .await
        .unwrap());
    actions
        .change_demanded(org2, user, &[RequiredAction::ConfigureTotp], &[])
        .await
        .unwrap();
    orgs.delete_organization(org2).await.unwrap();

    assert_eq!(
        test.db
            .collection::<Document>("realm_required_actions")
            .count_documents(doc! { "_id": bson_uuid(org2) })
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        test.db
            .collection::<Document>("member_required_actions")
            .count_documents(doc! { "org_id": bson_uuid(org2) })
            .await
            .unwrap(),
        0
    );

    test.drop().await;
}

#[tokio::test]
async fn scim_delete_user_cleans_member_required_actions() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let scim = MongoScimStore::new(test.db.clone());
    let actions = MongoRequiredActionStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let write = UserWrite {
        user_name: "bob".into(),
        user_name_key: user_name_key("bob").unwrap(),
        document: serde_json::Map::new(),
        domain: String::new(),
        external_id: None,
        role: Some(Role::Member),
        active: Some(true),
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some("bob@acme.test".into())),
        account_display_name: Some("Bob".into()),
        allow_existing_account: true,
        acting_as: Role::Owner,
        required_actions: vec![RequiredAction::UpdatePassword, RequiredAction::VerifyEmail],
    };
    let bob = scim.create_user(org, &write).await.unwrap();
    assert_eq!(
        actions
            .demanded(org, &[bob.user_id])
            .await
            .unwrap()
            .get(&bob.user_id),
        Some(&vec![
            RequiredAction::UpdatePassword,
            RequiredAction::VerifyEmail
        ])
    );

    // Lifting and re-adding the same action in one call reports it as added.
    let readded = actions
        .change_demanded(
            org,
            bob.user_id,
            &[RequiredAction::UpdatePassword],
            &[RequiredAction::UpdatePassword],
        )
        .await
        .unwrap();
    assert_eq!(readded, vec![RequiredAction::UpdatePassword]);

    scim.delete_user(org, bob.user_id).await.unwrap();
    assert!(actions
        .demanded(org, &[bob.user_id])
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        test.db
            .collection::<Document>("member_required_actions")
            .count_documents(doc! { "org_id": bson_uuid(org), "user_id": bson_uuid(bob.user_id) })
            .await
            .unwrap(),
        0
    );

    test.drop().await;
}
