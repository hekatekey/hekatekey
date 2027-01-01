//! What the storage contract does not see of passkeys: what the end of an
//! account or an organization leaves.

use chrono::{Duration, SubsecRound, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::webauthn::{
    CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallengeKind, WebAuthnStore,
};
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::{MongoOrganizationStore, MongoWebAuthnStore};
use hekatekey_mongodb::work;
use uuid::Uuid;

use crate::support::{migrated, Sent};

async fn wait_for_command(sent: &Sent, name: &str) {
    loop {
        if sent.lock().unwrap().iter().any(|e| e.command_name == name) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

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
        passwordless: true,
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

#[tokio::test]
async fn passkeys_are_read_linearizable() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let webauthn = MongoWebAuthnStore::new(test.db.clone());
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();
    let made = webauthn
        .create_credential(NewWebAuthnCredential {
            account_id: ada,
            credential_id: vec![1, 2, 3],
            public_key_cose: vec![4],
            algorithm: CoseAlgorithm::EdDsa,
            sign_count: 0,
            transports: Vec::new(),
            label: "Key".into(),
            passwordless: true,
            backup_eligible: false,
            backup_state: false,
        })
        .await
        .unwrap();

    test.sent.lock().unwrap().clear();
    assert_eq!(
        webauthn.get_credential_by_id(made.id).await.unwrap(),
        Some(made.clone())
    );
    assert_eq!(
        webauthn
            .get_credential_by_credential_id(&[1, 2, 3])
            .await
            .unwrap(),
        Some(made.clone())
    );
    let sent = test.sent.lock().unwrap().clone();
    let reads: Vec<_> = sent
        .iter()
        .filter(|event| event.command_name == "find")
        .map(|event| {
            let level = event.command.get_document("readConcern").unwrap();
            let level = level.get_str("level").unwrap();
            (event.command.get_str("find").unwrap(), level)
        })
        .filter(|(collection, _)| *collection != "unique")
        .collect();
    assert_eq!(reads.len(), 4, "{reads:?}");
    assert!(
        reads.iter().all(|(_, level)| *level == "linearizable"),
        "{reads:?}"
    );

    // Listing passkeys confirms the account's `passkeys_rev` with linearizable.
    test.sent.lock().unwrap().clear();
    assert_eq!(
        webauthn.list_credentials_for_account(ada).await.unwrap(),
        [made]
    );
    let sent = test.sent.lock().unwrap().clone();
    let last = sent
        .iter()
        .rfind(|event| event.command_name == "find")
        .unwrap();
    assert_eq!(last.command.get_str("find").unwrap(), "users");
    let level = last.command.get_document("readConcern").unwrap();
    assert_eq!(level.get_str("level").unwrap(), "linearizable");
    test.drop().await;
}

/// A 0 -> 0 usage update with identical fields still increments `rev` so it
/// conflicts with a concurrent counter advance instead of committing a no-op
/// and reporting success after the counter already advanced.
#[tokio::test]
async fn zero_sign_count_update_conflicts_with_advancing_counter() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let webauthn = MongoWebAuthnStore::new(test.db.clone());
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();
    let made = webauthn
        .create_credential(NewWebAuthnCredential {
            account_id: ada,
            credential_id: vec![9, 9],
            public_key_cose: vec![4],
            algorithm: CoseAlgorithm::EdDsa,
            sign_count: 0,
            transports: Vec::new(),
            label: "Key".into(),
            passwordless: true,
            backup_eligible: false,
            backup_state: false,
        })
        .await
        .unwrap();
    let at = Utc::now().trunc_subsecs(6);
    // Prime the stored fields so a second 0 -> 0 update has identical `$set` values.
    assert!(webauthn
        .update_credential_usage(made.id, 0, false, false, at)
        .await
        .unwrap());

    let app = format!("passkey-zero-{}", made.id);
    let (other, sent) = test.instance_named(&app).await;
    let other_webauthn = MongoWebAuthnStore::new(other);
    let fault = test
        .fail(
            1,
            doc! {
                "failCommands": ["update"], "blockConnection": true,
                "blockTimeMS": 1500, "appName": &app,
            },
        )
        .await;
    let zero_update = other_webauthn.update_credential_usage(made.id, 0, false, false, at);
    let advance = async {
        wait_for_command(&sent, "update").await;
        assert!(webauthn
            .update_credential_usage(made.id, 5, false, false, at)
            .await
            .unwrap());
        fault.clear().await;
    };
    let (zero_ok, ()) = tokio::join!(zero_update, advance);
    assert!(
        !zero_ok.unwrap(),
        "stale 0 -> 0 update must conflict and fail after counter advanced to 5"
    );
    let stored = webauthn
        .get_credential_by_id(made.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.sign_count, 5);
    test.drop().await;
}
