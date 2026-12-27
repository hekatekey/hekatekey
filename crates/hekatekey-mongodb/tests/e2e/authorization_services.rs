//! MongoDB-specific E2E checks for [`MongoAuthorizationServicesStore`]:
//! durable `Job::AuthzServer` cleanup across `disable` + re-`enable`,
//! `Job::Organization` cleanup across all four `authz_*` collections,
//! fail-closed reads after organization deletion, and `$in <= 30` batching
//! when validating >30 policy targets.

use std::collections::BTreeMap;

use chrono::{Duration, Utc};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Enforcement, Logic, Owner, Policy, PolicyKind,
    Reference, Resource, ResourceQuery, ResourceServer, Scope, Strategy, Target,
};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{
    MongoAuthorizationServicesStore, MongoGroupStore, MongoOAuthClientStore, MongoOrganizationStore,
};
use uuid::Uuid;

use crate::support::migrated;

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

async fn create_confidential_client(
    clients: &MongoOAuthClientStore,
    org_id: Uuid,
    client_id: &str,
) {
    let metadata = ClientMetadata::from_json(&serde_json::json!({
        "client_name": client_id,
        "grant_types": ["client_credentials"],
        "response_types": [],
        "token_endpoint_auth_method": "client_secret_basic",
    }))
    .unwrap();
    clients
        .create(NewOAuthClient {
            client_id: client_id.to_string(),
            org_id,
            metadata,
            source: ClientSource::Admin,
            secret_hash: Some("hash".into()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn authz_disable_reenable_and_org_delete_clean_up_all_collections() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());

    let org = orgs.create_organization("Authz Acme").await.unwrap().org_id;
    let client_id = "authz-client-cleanup";
    create_confidential_client(&clients, org, client_id).await;

    let server = ResourceServer {
        client_id: client_id.to_string(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    assert!(authz.enable(org, &server).await.unwrap());
    let rev1 = authz.settings(client_id).await.unwrap().unwrap().revision;

    let scope_id = Uuid::now_v7();
    let res_id = Uuid::now_v7();
    let pol_id = Uuid::now_v7();
    assert_eq!(
        authz
            .apply(
                client_id,
                rev1,
                &[
                    Change::AddScope(Scope {
                        id: scope_id,
                        name: "read".into(),
                        display_name: None,
                        icon_uri: None,
                    }),
                    Change::AddResource(Resource {
                        id: res_id,
                        name: "doc".into(),
                        display_name: None,
                        kind: None,
                        uris: vec!["/docs/*".into()],
                        icon_uri: None,
                        owner: Owner::Server,
                        owner_managed_access: false,
                        scopes: vec![scope_id],
                        attributes: Some(BTreeMap::new()),
                    }),
                    Change::AddPolicy(Policy {
                        id: pol_id,
                        name: "allow-doc".into(),
                        description: None,
                        kind: PolicyKind::Resource,
                        logic: Logic::Positive,
                        strategy: Strategy::Unanimous,
                        resource_type: None,
                        settings: BTreeMap::new(),
                        resources: vec![res_id],
                        scopes: vec![],
                        policies: vec![],
                        references: vec![],
                    }),
                ],
            )
            .await
            .unwrap(),
        Applied::Done
    );

    // Disable and immediately re-enable the same client_id; the old instance's
    // Job::AuthzServer must not disturb the new instance's data.
    assert!(authz.disable(client_id, None).await.unwrap());
    assert!(authz.enable(org, &server).await.unwrap());
    let rev2 = authz.settings(client_id).await.unwrap().unwrap().revision;
    assert!(rev2 > rev1);

    let new_scope = Uuid::now_v7();
    assert_eq!(
        authz
            .apply(
                client_id,
                rev2,
                &[Change::AddScope(Scope {
                    id: new_scope,
                    name: "write".into(),
                    display_name: None,
                    icon_uri: None,
                })],
            )
            .await
            .unwrap(),
        Applied::Done
    );

    // Run due jobs (second pass of Job::AuthzServer for the old instance).
    hekatekey_mongodb::work::finish_due(&test.db, Utc::now() + Duration::minutes(15))
        .await
        .unwrap();

    // New instance's scope is intact while old instance's docs are gone.
    let settings = authz.settings(client_id).await.unwrap().unwrap();
    assert_eq!(settings.scopes.len(), 1);
    assert_eq!(settings.scopes[0].id, new_scope);
    assert_eq!(
        test.db
            .collection::<Document>("authz_scopes")
            .count_documents(doc! { "client_id": client_id })
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        test.db
            .collection::<Document>("authz_resources")
            .count_documents(doc! { "client_id": client_id })
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        test.db
            .collection::<Document>("authz_policies")
            .count_documents(doc! { "client_id": client_id })
            .await
            .unwrap(),
        0
    );

    // Deleting the organization must fail-close reads immediately and purge
    // all four collections once Job::Organization finishes.
    orgs.delete_organization(org).await.unwrap();
    assert!(authz.settings(client_id).await.unwrap().is_none());
    assert!(authz
        .read(client_id, &[ResourceQuery::default()])
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        authz
            .resources(client_id, &ResourceQuery::default())
            .await
            .unwrap(),
        (0, Vec::new())
    );

    hekatekey_mongodb::work::finish_due(&test.db, Utc::now() + Duration::minutes(30))
        .await
        .unwrap();

    for collection in [
        "authz_servers",
        "authz_scopes",
        "authz_resources",
        "authz_policies",
    ] {
        assert_eq!(
            test.db
                .collection::<Document>(collection)
                .count_documents(doc! { "org_id": bson_uuid(org) })
                .await
                .unwrap(),
            0,
            "{collection} must be empty after organization cleanup"
        );
    }
}

#[tokio::test]
async fn authz_policy_validates_over_30_group_references_across_batches() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let groups = MongoGroupStore::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());

    let org = orgs
        .create_organization("Authz Batch Org")
        .await
        .unwrap()
        .org_id;
    let client_id = "authz-batch-client";
    create_confidential_client(&clients, org, client_id).await;

    let mut group_ids = Vec::with_capacity(35);
    for i in 0..35 {
        let g = groups
            .create_group(org, &format!("g-{i}"), None)
            .await
            .unwrap();
        group_ids.push(g.group_id);
    }

    let server = ResourceServer {
        client_id: client_id.to_string(),
        allow_remote_resource_management: false,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Affirmative,
    };
    assert!(authz.enable(org, &server).await.unwrap());
    let rev = authz.settings(client_id).await.unwrap().unwrap().revision;

    let pol_id = Uuid::now_v7();
    let refs: Vec<Reference> = group_ids
        .iter()
        .map(|gid| Reference {
            id: gid.to_string(),
            flag: false,
            target: Some(Target::Group(*gid)),
        })
        .collect();
    assert_eq!(
        authz
            .apply(
                client_id,
                rev,
                &[Change::AddPolicy(Policy {
                    id: pol_id,
                    name: "many-groups".into(),
                    description: None,
                    kind: PolicyKind::Group,
                    logic: Logic::Positive,
                    strategy: Strategy::Unanimous,
                    resource_type: None,
                    settings: BTreeMap::new(),
                    resources: vec![],
                    scopes: vec![],
                    policies: vec![],
                    references: refs,
                })],
            )
            .await
            .unwrap(),
        Applied::Done
    );

    let settings = authz.settings(client_id).await.unwrap().unwrap();
    assert_eq!(settings.policies.len(), 1);
    assert_eq!(settings.policies[0].references.len(), 35);

    // Delete one group from the second `$in` batch (> 30) and verify its target clears to None.
    groups.delete_group(org, group_ids[33]).await.unwrap();
    let settings = authz.settings(client_id).await.unwrap().unwrap();
    assert_eq!(settings.policies[0].references.len(), 35);
    assert_eq!(
        settings.policies[0]
            .references
            .iter()
            .filter(|r| r.target.is_some())
            .count(),
        34
    );
    let dropped = settings.policies[0]
        .references
        .iter()
        .find(|r| r.id == group_ids[33].to_string())
        .unwrap();
    assert_eq!(dropped.target, None);
    assert!(settings.policies[0]
        .references
        .iter()
        .all(|r| r.target != Some(Target::Group(group_ids[33]))));
}
