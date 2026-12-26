//! What the storage contract does not see of passkeys: what the end of an
//! account or an organization leaves.

use chrono::{Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::webauthn::{
    CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallengeKind, WebAuthnStore,
};
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::{MongoOrganizationStore, MongoWebAuthnStore};
use hekatekey_mongodb::work;
use uuid::Uuid;

use crate::support::migrated;

#[tokio::test]
async fn passkeys_and_challenges_end_with_the_account_and_the_organization() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let webauthn = MongoWebAuthnStore::new(test.db.clone());
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    // Without an email, the account ends with its only membership.
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, None, None).await.unwrap();
    let member = orgs.add_member(org, ada, Role::Member, MemberStatus::Active);
    member.await.unwrap();
    let passkey = NewWebAuthnCredential {
        account_id: ada,
        credential_id: vec![1, 2, 3],
        public_key_cose: vec![4],
        algorithm: CoseAlgorithm::EdDsa,
        sign_count: 0,
        transports: Vec::new(),
        label: String::new(),
        backup_eligible: false,
        backup_state: false,
    };
    let made = webauthn.create_credential(passkey.clone()).await.unwrap();
    let kind = WebAuthnChallengeKind::Authentication;
    let challenge = |value: &'static str, account, org| {
        webauthn.create_challenge(value, kind, account, org, false, Duration::minutes(5))
    };
    let of_ada = challenge("a", Some(ada), None).await.unwrap();
    let of_org = challenge("b", None, Some(org)).await.unwrap();
    let count = |collection, filter| {
        let documents = test.db.collection::<Document>(collection);
        async move { documents.count_documents(filter).await.unwrap() }
    };

    orgs.remove_member(org, ada).await.unwrap();
    let found = webauthn.get_credential_by_id(made.id).await.unwrap();
    assert_eq!(found, None);
    let listed = webauthn.list_credentials_for_account(ada).await.unwrap();
    assert!(listed.is_empty());
    let now = Utc::now();
    let used = webauthn.update_credential_usage(made.id, 1, false, false, now);
    assert!(!used.await.unwrap());
    assert!(!webauthn.delete_credential(ada, made.id).await.unwrap());
    let answered = webauthn.consume_challenge(of_ada.id, kind, now).await;
    assert!(answered.unwrap().is_none());
    assert!(webauthn.create_credential(passkey).await.is_err());

    orgs.delete_organization(org).await.unwrap();
    let answered = webauthn.consume_challenge(of_org.id, kind, now).await;
    assert!(answered.unwrap().is_none());
    assert!(challenge("c", None, Some(org)).await.is_err());
    work::finish_due(&test.db, now + Duration::hours(1))
        .await
        .unwrap();
    for collection in ["webauthn_credentials", "webauthn_challenges", "work"] {
        assert_eq!(count(collection, doc! {}).await, 0, "{collection}");
    }
    let names = doc! { "_id": { "$regex": "^passkey:" } };
    assert_eq!(count("unique", names).await, 0);
    test.drop().await;
}
