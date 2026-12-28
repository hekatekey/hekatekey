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

#[tokio::test]
async fn authz_unicode_queries_cross_client_uuid_reuse_client_delete_and_cow_over_500_docs() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());

    let org = orgs
        .create_organization("Authz Hardening Org")
        .await
        .unwrap()
        .org_id;
    let client_a = "authz-client-a";
    let client_b = "authz-client-b";
    create_confidential_client(&clients, org, client_a).await;
    create_confidential_client(&clients, org, client_b).await;

    let server_a = ResourceServer {
        client_id: client_a.into(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    let server_b = ResourceServer {
        client_id: client_b.into(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    assert!(authz.enable(org, &server_a).await.unwrap());
    assert!(authz.enable(org, &server_b).await.unwrap());

    // 1. Unicode exact case-insensitive matching on query.name and query.uri.
    let shared_scope_id = Uuid::now_v7();
    let unicode_res_id = Uuid::now_v7();
    let rev_a = authz.settings(client_a).await.unwrap().unwrap().revision;
    assert_eq!(
        authz
            .apply(
                client_a,
                rev_a,
                &[
                    Change::AddScope(Scope {
                        id: shared_scope_id,
                        name: "read".into(),
                        display_name: None,
                        icon_uri: None,
                    }),
                    Change::AddResource(Resource {
                        id: unicode_res_id,
                        name: "Café".into(),
                        display_name: None,
                        kind: None,
                        uris: vec!["/Cardápio/Café".into()],
                        icon_uri: None,
                        owner: Owner::Server,
                        owner_managed_access: false,
                        scopes: vec![shared_scope_id],
                        attributes: Some(BTreeMap::new()),
                    }),
                ],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    let (_, by_name) = authz
        .resources(
            client_a,
            &ResourceQuery {
                name: Some("café".into()),
                ..ResourceQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(by_name.len(), 1);
    assert_eq!(by_name[0].id, unicode_res_id);
    let (_, by_uri) = authz
        .resources(
            client_a,
            &ResourceQuery {
                uri: Some("/cardápio/café".into()),
                ..ResourceQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(by_uri.len(), 1);
    assert_eq!(by_uri[0].id, unicode_res_id);

    // 2. Cross-client UUID reuse immediately after client A is disabled (even
    // if stale docs existed before cleanup): client B must not get Conflict.
    assert!(authz.disable(client_a, None).await.unwrap());
    // No-op disable on already-disabled client returns false without error.
    assert!(!authz.disable(client_a, None).await.unwrap());

    let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
    assert_eq!(
        authz
            .apply(
                client_b,
                rev_b,
                &[Change::AddScope(Scope {
                    id: shared_scope_id,
                    name: "reused-read".into(),
                    display_name: None,
                    icon_uri: None,
                })],
            )
            .await
            .unwrap(),
        Applied::Done
    );

    // 3. Copy-on-write apply() with >500 resources (520 docs) and a single
    // DeleteScope touching all 520 resources, followed by lazy purge of >500
    // dead-owner resources on a trivial Change::Server.
    let member_id = Uuid::now_v7();
    orgs.upsert_user(member_id, Some("cow@acme.test"), Some("Cow"))
        .await
        .unwrap();
    orgs.add_member(
        org,
        member_id,
        hekatekey_identity::role::Role::Member,
        hekatekey_identity::role::MemberStatus::Active,
    )
    .await
    .unwrap();

    let mut bulk_changes = Vec::with_capacity(520);
    for i in 0..520 {
        bulk_changes.push(Change::AddResource(Resource {
            id: Uuid::now_v7(),
            name: format!("res-{i}"),
            display_name: None,
            kind: None,
            uris: Vec::new(),
            icon_uri: None,
            owner: Owner::User(member_id),
            owner_managed_access: false,
            scopes: vec![shared_scope_id],
            attributes: Some(BTreeMap::new()),
        }));
    }
    let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
    assert_eq!(
        authz.apply(client_b, rev_b, &bulk_changes).await.unwrap(),
        Applied::Done
    );
    let (_, all_res) = authz
        .resources(client_b, &ResourceQuery::default())
        .await
        .unwrap();
    assert_eq!(all_res.len(), 520);

    // Deleting the scope removes it from all 520 resources via copy-on-write.
    let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
    assert_eq!(
        authz
            .apply(client_b, rev_b, &[Change::DeleteScope(shared_scope_id)])
            .await
            .unwrap(),
        Applied::Done
    );
    let (_, after_scope_del) = authz
        .resources(client_b, &ResourceQuery::default())
        .await
        .unwrap();
    assert_eq!(after_scope_del.len(), 520);
    assert!(after_scope_del.iter().all(|r| r.scopes.is_empty()));

    // Remove the owner of all 520 resources; a trivial Change::Server must
    // still succeed cleanly (bounded lazy purge) and read 0 resources.
    orgs.remove_member(org, member_id).await.unwrap();
    let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
    assert_eq!(
        authz
            .apply(
                client_b,
                rev_b,
                &[Change::Server(ResourceServer {
                    enforcement: Enforcement::Permissive,
                    ..server_b.clone()
                })],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    let (_, after_owner_del) = authz
        .resources(client_b, &ResourceQuery::default())
        .await
        .unwrap();
    assert!(after_owner_del.is_empty());

    // 4. Deleting the OAuth client triggers Job::AuthzServer and drains all 4
    // authz_* collections after finish_due.
    assert!(clients.delete(client_b).await.unwrap());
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
                .count_documents(doc! { "client_id": client_b })
                .await
                .unwrap(),
            0,
            "{collection} must be empty after OAuthClientStore::delete + finish_due"
        );
    }
}

#[tokio::test]
async fn authz_cow_concurrency_stale_cleanup_missing_owner_and_cross_org_uuid_uniqueness() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());

    let org_a = orgs.create_organization("Cow Org A").await.unwrap().org_id;
    let org_b = orgs.create_organization("Cow Org B").await.unwrap().org_id;
    let client_a = "cow-client-a";
    let client_b = "cow-client-b";
    create_confidential_client(&clients, org_a, client_a).await;
    create_confidential_client(&clients, org_b, client_b).await;

    let server_a = ResourceServer {
        client_id: client_a.into(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    let server_b = ResourceServer {
        client_id: client_b.into(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    assert!(authz.enable(org_a, &server_a).await.unwrap());
    assert!(authz.enable(org_b, &server_b).await.unwrap());

    // 1. Cross-organization concurrent apply() inserting the exact same scope
    // UUID must produce exactly 1 Done and 1 Conflict (no write-skew).
    for _ in 0..4 {
        let shared_id = Uuid::now_v7();
        let rev_a = authz.settings(client_a).await.unwrap().unwrap().revision;
        let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
        let scope = |name: &str| {
            vec![Change::AddScope(Scope {
                id: shared_id,
                name: name.into(),
                display_name: None,
                icon_uri: None,
            })]
        };
        let s_a = scope(&format!("s-a-{shared_id}"));
        let s_b = scope(&format!("s-b-{shared_id}"));
        let (r1, r2) = tokio::join!(
            authz.apply(client_a, rev_a, &s_a),
            authz.apply(client_b, rev_b, &s_b),
        );
        let outcomes = [r1.unwrap(), r2.unwrap()];
        assert_eq!(
            outcomes.iter().filter(|o| **o == Applied::Done).count(),
            1,
            "exactly one org may claim UUID {shared_id}: {outcomes:?}"
        );
        assert_eq!(
            outcomes.iter().filter(|o| **o == Applied::Conflict).count(),
            1,
            "the racing org must receive Conflict for UUID {shared_id}: {outcomes:?}"
        );
    }

    // 2. Concurrent CoW apply (>400 writes) racing with a small apply on the
    // same client: exactly one wins, the loser gets Stale, and zero orphan
    // staged documents remain after finish_due.
    let rev_a = authz.settings(client_a).await.unwrap().unwrap().revision;
    let cow_changes: Vec<Change> = (0..450)
        .map(|i| {
            Change::AddResource(Resource {
                id: Uuid::now_v7(),
                name: format!("race-res-{i}"),
                display_name: None,
                kind: None,
                uris: Vec::new(),
                icon_uri: None,
                owner: Owner::Server,
                owner_managed_access: false,
                scopes: Vec::new(),
                attributes: Some(BTreeMap::new()),
            })
        })
        .collect();
    let small_change = vec![Change::Server(ResourceServer {
        enforcement: Enforcement::Permissive,
        ..server_a.clone()
    })];
    let (cow_res, small_res) = tokio::join!(authz.apply(client_a, rev_a, &cow_changes), async {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        authz.apply(client_a, rev_a, &small_change).await
    });
    let results = [cow_res.unwrap(), small_res.unwrap()];
    assert_eq!(
        results.iter().filter(|o| **o == Applied::Done).count(),
        1,
        "exactly one concurrent apply may commit: {results:?}"
    );
    assert_eq!(
        results.iter().filter(|o| **o == Applied::Stale).count(),
        1,
        "the losing apply must receive Stale: {results:?}"
    );
    hekatekey_mongodb::work::finish_due(&test.db, Utc::now() + Duration::minutes(30))
        .await
        .unwrap();
    let live_count = authz
        .resources(client_a, &ResourceQuery::default())
        .await
        .unwrap()
        .1
        .len();
    let stored_count = test
        .db
        .collection::<Document>("authz_resources")
        .count_documents(doc! { "client_id": client_a })
        .await
        .unwrap() as usize;
    assert_eq!(
        stored_count, live_count,
        "no orphan staged resources may remain after CoW race + finish_due"
    );

    // 3. CoW apply racing with removal of the owner of all staged resources:
    // if remove_member wins before Phase 3 CAS, apply returns Missing (never
    // committing dead owners) and leaves 0 orphan staged docs; if apply wins
    // first, reading after remove_member yields 0 resources.
    let member_id = Uuid::now_v7();
    orgs.upsert_user(member_id, Some("race-owner@acme.test"), Some("Owner"))
        .await
        .unwrap();
    orgs.add_member(
        org_b,
        member_id,
        hekatekey_identity::role::Role::Member,
        hekatekey_identity::role::MemberStatus::Active,
    )
    .await
    .unwrap();
    let rev_b = authz.settings(client_b).await.unwrap().unwrap().revision;
    let owner_cow: Vec<Change> = (0..450)
        .map(|i| {
            Change::AddResource(Resource {
                id: Uuid::now_v7(),
                name: format!("owned-res-{i}"),
                display_name: None,
                kind: None,
                uris: Vec::new(),
                icon_uri: None,
                owner: Owner::User(member_id),
                owner_managed_access: false,
                scopes: Vec::new(),
                attributes: Some(BTreeMap::new()),
            })
        })
        .collect();
    let (apply_outcome, remove_outcome) =
        tokio::join!(authz.apply(client_b, rev_b, &owner_cow), async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            orgs.remove_member(org_b, member_id).await
        });
    remove_outcome.unwrap();
    let apply_outcome = apply_outcome.unwrap();
    assert!(
        matches!(apply_outcome, Applied::Missing | Applied::Done),
        "expected Missing or Done, got {apply_outcome:?}"
    );
    hekatekey_mongodb::work::finish_due(&test.db, Utc::now() + Duration::minutes(30))
        .await
        .unwrap();
    let (_, after_race) = authz
        .resources(client_b, &ResourceQuery::default())
        .await
        .unwrap();
    assert!(after_race.is_empty());
    if apply_outcome == Applied::Missing {
        assert_eq!(
            test.db
                .collection::<Document>("authz_resources")
                .count_documents(doc! { "client_id": client_b })
                .await
                .unwrap(),
            0,
            "aborted CoW apply must leave zero orphan resources after finish_due"
        );
    }
}

/// The cleanup of a generation that is still being staged leaves nothing
/// behind, whichever of the two comes first.
#[tokio::test]
async fn authz_cow_staging_races_with_its_own_cleanup() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let authz = MongoAuthorizationServicesStore::new(test.db.clone());
    let org = orgs.create_organization("Swept").await.unwrap().org_id;
    let client = "swept-client";
    create_confidential_client(&clients, org, client).await;
    let server = ResourceServer {
        client_id: client.into(),
        allow_remote_resource_management: true,
        enforcement: Enforcement::Enforcing,
        strategy: Strategy::Unanimous,
    };
    assert!(authz.enable(org, &server).await.unwrap());

    for round in 0..4 {
        let revision = authz.settings(client).await.unwrap().unwrap().revision;
        let changes: Vec<Change> = (0..1300)
            .map(|i| {
                Change::AddScope(Scope {
                    id: Uuid::now_v7(),
                    name: format!("scope-{round}-{i}"),
                    display_name: None,
                    icon_uri: None,
                })
            })
            .collect();
        let later = || Utc::now() + Duration::minutes(30);
        let done = std::sync::atomic::AtomicBool::new(false);
        let (applied, ()) = tokio::join!(
            async {
                let applied = authz.apply(client, revision, &changes).await;
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                applied
            },
            async {
                tokio::time::sleep(std::time::Duration::from_millis(15 * round)).await;
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = hekatekey_mongodb::work::finish_due(&test.db, later()).await;
                }
            }
        );
        let applied = applied.unwrap();
        assert!(
            matches!(applied, Applied::Done | Applied::Stale),
            "{applied:?}"
        );
        for _ in 0..2 {
            hekatekey_mongodb::work::finish_due(&test.db, later())
                .await
                .unwrap();
        }
        let stored = test.db.collection::<Document>("authz_scopes");
        let stored = stored.count_documents(doc! { "client_id": client }).await;
        let live = authz.settings(client).await.unwrap().unwrap().scopes.len();
        assert_eq!(stored.unwrap() as usize, live, "round {round}: {applied:?}");
    }
}
