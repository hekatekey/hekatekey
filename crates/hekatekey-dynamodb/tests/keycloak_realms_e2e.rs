//! Keycloak realm, group, client-origin and credential utilities on DynamoDB.

use chrono::{Duration, SubsecRound, Utc};
use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoCredentialStore, DynamoGroupStore, DynamoKeycloakStore,
    DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use serde_json::json;
use uuid::Uuid;

mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn realms_groups_origins_and_credential_dates_round_trip() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let admin = DynamoAdminStore::new(table.clone());
    let groups = DynamoGroupStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let credentials = DynamoCredentialStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    assert_eq!(store.realms().await.unwrap().len(), 2);
    assert_eq!(store.realm(acme).await.unwrap().unwrap().name, "Acme");
    assert_eq!(store.realm(Uuid::now_v7()).await.unwrap(), None);

    let not_before = (Utc::now() + Duration::minutes(1)).trunc_subsecs(6);
    admin.set_organization_suspended(acme, true).await.unwrap();
    admin
        .set_tokens_not_before(acme, Some(not_before))
        .await
        .unwrap();
    let realm = store.realm(acme).await.unwrap().unwrap();
    assert!(realm.suspended);
    assert_eq!(realm.tokens_not_before, Some(not_before));

    clients
        .create(NewOAuthClient {
            client_id: "web".to_string(),
            org_id: acme,
            metadata: ClientMetadata::from_json(&json!({
                "redirect_uris": ["https://app.test/cb"]
            }))
            .unwrap(),
            source: ClientSource::Admin,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
    assert_eq!(
        store.client_origin_sources("web").await.unwrap(),
        (vec!["https://app.test/cb".to_string()], Vec::new())
    );
    assert_eq!(
        store.client_origin_sources("missing").await.unwrap(),
        (Vec::new(), Vec::new())
    );

    let group = groups.create_group(acme, "eng", None).await.unwrap();
    store
        .rename_group(acme, group.group_id, "engineering")
        .await
        .unwrap();
    assert_eq!(
        groups.get_group(acme, group.group_id).await.unwrap().name,
        "engineering"
    );
    store
        .set_group_attributes(acme, group.group_id, &json!({ "region": ["br"] }))
        .await
        .unwrap();
    assert_eq!(
        store.group_attributes(acme).await.unwrap()[&group.group_id],
        json!({ "region": ["br"] })
    );
    assert!(store.group_attributes(other).await.unwrap().is_empty());

    let user = orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), None)
        .await
        .unwrap()
        .user_id;
    assert_eq!(store.credential_dates(user).await.unwrap().password, None);
    assert!(credentials
        .set_password_hash(user, "hash", 2, None)
        .await
        .unwrap());
    let dates = store.credential_dates(user).await.unwrap();
    assert_eq!(
        dates.password.as_ref().map(|(hash, _)| hash.as_str()),
        Some("hash")
    );
    assert_eq!(dates.totp_confirmed_at, None);
    assert_eq!(
        store
            .credential_dates(Uuid::now_v7())
            .await
            .unwrap()
            .password,
        None
    );

    orgs.delete_organization(other).await.unwrap();
    assert_eq!(store.realm(other).await.unwrap(), None);
    assert_eq!(store.realms().await.unwrap().len(), 1);

    support::drop_table(table).await;
}
