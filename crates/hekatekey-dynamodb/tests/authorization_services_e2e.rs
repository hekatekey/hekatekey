//! Authorization Services storage against DynamoDB.

use std::collections::BTreeMap;

use hekatekey_dynamodb::store::{
    DynamoAuthorizationServicesStore, DynamoKeycloakStore, DynamoOAuthClientStore,
    DynamoOrganizationStore,
};
use hekatekey_identity::authorization_services::{
    Applied, AuthorizationServicesStore, Change, Logic, Owner, Policy, PolicyKind, Reference,
    Resource, ResourceQuery, ResourceServer, Scope, Strategy, Target,
};
use hekatekey_identity::keycloak_storage::{KeycloakRole, ServiceAccount};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use serde_json::json;
use uuid::Uuid;

mod support;

fn scope(name: &str) -> Scope {
    Scope {
        id: Uuid::now_v7(),
        name: name.into(),
        display_name: None,
        icon_uri: None,
    }
}

fn resource(name: &str, scopes: &[&Scope]) -> Resource {
    Resource {
        id: Uuid::now_v7(),
        name: name.into(),
        display_name: None,
        kind: Some("urn:album".into()),
        uris: vec!["/Album".into()],
        icon_uri: None,
        owner: Owner::Server,
        owner_managed_access: false,
        attributes: Some(BTreeMap::new()),
        scopes: scopes.iter().map(|scope| scope.id).collect(),
    }
}

fn policy(name: &str) -> Policy {
    Policy {
        id: Uuid::now_v7(),
        name: name.into(),
        description: None,
        kind: PolicyKind::Time,
        logic: Logic::Positive,
        strategy: Strategy::Unanimous,
        resource_type: None,
        references: Vec::new(),
        settings: BTreeMap::from([("hour".into(), "9".into())]),
        resources: Vec::new(),
        scopes: Vec::new(),
        policies: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resource_servers_apply_read_query_and_disable() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoAuthorizationServicesStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    let make_client = |id: &str| NewOAuthClient {
        client_id: id.into(),
        org_id: acme,
        metadata: ClientMetadata::from_json(&json!({
            "redirect_uris": ["https://app.test/cb"],
            "grant_types": ["authorization_code", "client_credentials"]
        }))
        .unwrap(),
        source: ClientSource::Admin,
        secret_hash: Some("hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    let api = format!("wsc_{}", Uuid::now_v7().simple());
    let second = format!("wsc_{}", Uuid::now_v7().simple());
    clients.create(make_client(&api)).await.unwrap();
    clients.create(make_client(&second)).await.unwrap();

    assert!(!store
        .enable(other, &ResourceServer::new(&api))
        .await
        .unwrap());
    assert!(store
        .enable(acme, &ResourceServer::new(&api))
        .await
        .unwrap());
    assert!(!store
        .enable(acme, &ResourceServer::new(&api))
        .await
        .unwrap());
    assert!(store
        .enable(acme, &ResourceServer::new(&second))
        .await
        .unwrap());
    let first = store.settings(&api).await.unwrap().unwrap().revision;

    let view = scope("view");
    let album = resource("Album", &[&view]);
    let hours = policy("hours");
    let revision = store.settings(&api).await.unwrap().unwrap().revision;
    assert_eq!(
        store
            .apply(
                &api,
                revision,
                &[
                    Change::AddScope(view.clone()),
                    Change::AddResource(album.clone()),
                    Change::AddPolicy(hours.clone()),
                ],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    assert_eq!(
        store
            .apply(
                &second,
                store.settings(&second).await.unwrap().unwrap().revision,
                &[Change::AddScope(view.clone())],
            )
            .await
            .unwrap(),
        Applied::Conflict
    );

    let settings = store.settings(&api).await.unwrap().unwrap();
    assert_eq!(settings.scopes, std::slice::from_ref(&view));
    assert_eq!(settings.policies, std::slice::from_ref(&hours));
    assert_ne!(settings.revision, first);
    let found = store
        .resources(
            &api,
            &ResourceQuery {
                name_like: Some("a%um".into()),
                kind_like: Some("ALBUM".into()),
                uri: Some("/album".into()),
                any_scope: Some(vec![view.id]),
                ..ResourceQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(found, (settings.revision, vec![album.clone()]));

    let mut renamed = view.clone();
    renamed.name = "read".into();
    assert_eq!(
        store
            .apply(
                &api,
                settings.revision,
                &[Change::SetScope(renamed.clone())],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    let current = store.settings(&api).await.unwrap().unwrap();
    assert_eq!(current.scopes, [renamed]);
    assert_eq!(
        store
            .apply(&api, settings.revision, &[Change::DeletePolicy(hours.id)])
            .await
            .unwrap(),
        Applied::Stale
    );
    assert_eq!(
        store
            .apply(
                &api,
                current.revision,
                &[
                    Change::DeleteResource(album.id),
                    Change::DeleteScope(view.id)
                ],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    assert!(store
        .resources(&api, &ResourceQuery::default())
        .await
        .unwrap()
        .1
        .is_empty());

    assert!(store.disable(&api, None).await.unwrap());
    assert!(!store.disable(&api, None).await.unwrap());
    assert_eq!(store.settings(&api).await.unwrap(), None);
    assert!(store
        .enable(acme, &ResourceServer::new(&api))
        .await
        .unwrap());
    let again = store.settings(&api).await.unwrap().unwrap();
    assert_ne!(again.revision, first);
    assert!(again.scopes.is_empty());
    assert!(again.policies.is_empty());

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_targets_and_owners_never_become_live_again() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let keycloak = DynamoKeycloakStore::new(table.clone());
    let store = DynamoAuthorizationServicesStore::new(table.clone());
    let org_id = orgs.create_organization("Acme").await.unwrap().org_id;
    let client_id = format!("wsc_{}", Uuid::now_v7().simple());
    let metadata = ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.test/cb"],
        "grant_types": ["authorization_code", "client_credentials"]
    }))
    .unwrap();
    let new_client = |metadata: ClientMetadata| NewOAuthClient {
        client_id: client_id.clone(),
        org_id,
        metadata,
        source: ClientSource::Admin,
        secret_hash: Some("hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    clients.create(new_client(metadata.clone())).await.unwrap();
    store
        .enable(org_id, &ResourceServer::new(&client_id))
        .await
        .unwrap();

    let public = ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.test/cb"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"]
    }))
    .unwrap();
    assert!(clients.update_metadata(&client_id, &public).await.is_err());

    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: "writer".into(),
        description: None,
        attributes: json!({}),
    };
    assert!(keycloak.create_role(org_id, &role).await.unwrap());
    let mut role_policy = policy("writers");
    role_policy.kind = PolicyKind::Role;
    role_policy.references = vec![Reference {
        target: Some(Target::Role(role.role_id)),
        id: role.role_id.to_string(),
        flag: true,
    }];
    let revision = store.settings(&client_id).await.unwrap().unwrap().revision;
    assert_eq!(
        store
            .apply(
                &client_id,
                revision,
                &[Change::AddPolicy(role_policy.clone())],
            )
            .await
            .unwrap(),
        Applied::Done
    );
    assert_eq!(
        store.settings(&client_id).await.unwrap().unwrap().policies[0].references[0].target,
        Some(Target::Role(role.role_id))
    );

    let mut renamed = role.clone();
    renamed.name = "editor".into();
    assert!(keycloak.update_role(org_id, &renamed).await.unwrap());
    assert_eq!(
        store.settings(&client_id).await.unwrap().unwrap().policies[0].references[0].target,
        Some(Target::Role(role.role_id))
    );
    keycloak.delete_role(org_id, role.role_id).await.unwrap();
    assert_eq!(
        store.settings(&client_id).await.unwrap().unwrap().policies[0].references[0].target,
        None
    );
    assert!(keycloak.create_role(org_id, &renamed).await.unwrap());
    assert_eq!(
        store.settings(&client_id).await.unwrap().unwrap().policies[0].references[0].target,
        None
    );

    let user_id = Uuid::now_v7();
    orgs.upsert_user(user_id, Some("ada@acme.test"), None)
        .await
        .unwrap();
    orgs.add_member(org_id, user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let mut owned = resource("owned", &[]);
    owned.owner = Owner::User(user_id);
    let revision = store.settings(&client_id).await.unwrap().unwrap().revision;
    assert_eq!(
        store
            .apply(&client_id, revision, &[Change::AddResource(owned)])
            .await
            .unwrap(),
        Applied::Done
    );
    assert_eq!(
        store
            .resources(&client_id, &ResourceQuery::default())
            .await
            .unwrap()
            .1
            .len(),
        1
    );
    orgs.remove_member(org_id, user_id).await.unwrap();
    assert!(store
        .resources(&client_id, &ResourceQuery::default())
        .await
        .unwrap()
        .1
        .is_empty());
    orgs.add_member(org_id, user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    assert!(store
        .resources(&client_id, &ResourceQuery::default())
        .await
        .unwrap()
        .1
        .is_empty());

    let service_account = ServiceAccount {
        user_id: client_subject_uuid(&client_id),
        client_id: client_id.clone(),
        username: format!("service-account-{client_id}"),
        enabled: true,
        first_name: None,
        last_name: None,
        attributes: json!({}),
        created_at: chrono::Utc::now(),
    };
    assert!(keycloak
        .create_service_account(org_id, &service_account)
        .await
        .unwrap());
    assert!(store.disable(&client_id, Some(&public)).await.unwrap());
    assert_eq!(
        keycloak
            .service_account(org_id, service_account.user_id)
            .await
            .unwrap(),
        None
    );
    assert_eq!(store.settings(&client_id).await.unwrap(), None);
    clients
        .update_metadata(&client_id, &metadata)
        .await
        .unwrap();
    assert!(store
        .enable(org_id, &ResourceServer::new(&client_id))
        .await
        .unwrap());

    assert!(clients.delete(&client_id).await.unwrap());
    assert_eq!(store.settings(&client_id).await.unwrap(), None);
    clients.create(new_client(metadata)).await.unwrap();
    assert_eq!(store.settings(&client_id).await.unwrap(), None);

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_changes_are_atomic_and_permissions_never_widen() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoAuthorizationServicesStore::new(table.clone());
    let org_id = orgs.create_organization("Acme").await.unwrap().org_id;
    let client_id = format!("wsc_{}", Uuid::now_v7().simple());
    clients
        .create(NewOAuthClient {
            client_id: client_id.clone(),
            org_id,
            metadata: ClientMetadata::from_json(&json!({
                "redirect_uris": ["https://app.test/cb"],
                "grant_types": ["client_credentials"]
            }))
            .unwrap(),
            source: ClientSource::Admin,
            secret_hash: Some("hash".into()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
    store
        .enable(org_id, &ResourceServer::new(&client_id))
        .await
        .unwrap();
    let view = scope("view");
    let album = resource("album", &[&view]);
    let hours = policy("hours");
    let apply = |changes: Vec<Change>| {
        let store = store.clone();
        let client_id = client_id.clone();
        async move {
            let revision = store.settings(&client_id).await.unwrap().unwrap().revision;
            store.apply(&client_id, revision, &changes).await.unwrap()
        }
    };
    assert_eq!(
        apply(vec![
            Change::AddScope(view.clone()),
            Change::AddResource(album.clone()),
            Change::AddPolicy(hours.clone()),
        ])
        .await,
        Applied::Done
    );
    let before = store.settings(&client_id).await.unwrap().unwrap();

    let unsaved = scope("unsaved");
    let mut missing_resource = policy("missing-resource");
    missing_resource.resources = vec![Uuid::now_v7()];
    for (change, expected) in [
        (Change::AddScope(scope("view")), Applied::Conflict),
        (
            Change::AddResource(resource("album", &[])),
            Applied::Conflict,
        ),
        (Change::AddPolicy(policy("hours")), Applied::Conflict),
        (Change::SetScope(scope("new")), Applied::Missing),
        (
            Change::AddResource(resource("new", &[&unsaved])),
            Applied::Missing,
        ),
        (Change::AddPolicy(missing_resource), Applied::Missing),
    ] {
        assert_eq!(
            apply(vec![Change::AddScope(scope("extra")), change.clone()]).await,
            expected,
            "{change:?}"
        );
        assert_eq!(store.settings(&client_id).await.unwrap().unwrap(), before);
    }

    let mut aggregate = policy("aggregate");
    aggregate.kind = PolicyKind::Aggregate;
    aggregate.policies = vec![hours.id];
    assert_eq!(
        apply(vec![Change::AddPolicy(aggregate)]).await,
        Applied::Done
    );
    assert_eq!(
        apply(vec![Change::DeletePolicy(hours.id)]).await,
        Applied::InUse
    );

    let mut permission = policy("album-permission");
    permission.kind = PolicyKind::Resource;
    permission.resources = vec![album.id];
    assert_eq!(
        apply(vec![Change::AddPolicy(permission.clone())]).await,
        Applied::Done
    );
    assert_eq!(
        apply(vec![Change::DeleteResource(album.id)]).await,
        Applied::Done
    );
    let settings = store.settings(&client_id).await.unwrap().unwrap();
    assert!(!settings
        .policies
        .iter()
        .any(|policy| policy.id == permission.id));
    assert!(store
        .resources(&client_id, &ResourceQuery::default())
        .await
        .unwrap()
        .1
        .is_empty());

    support::drop_table(table).await;
}
