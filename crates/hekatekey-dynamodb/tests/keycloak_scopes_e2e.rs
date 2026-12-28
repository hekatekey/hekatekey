//! Keycloak client scopes and their initial protocol mappers on DynamoDB.

use std::collections::BTreeMap;
use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientScopeRow, MapperContainer, MapperWrite,
};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use serde_json::json;
use uuid::Uuid;

mod support;

fn mapper(name: &str) -> ProtocolMapper {
    ProtocolMapper {
        id: Uuid::now_v7(),
        name: name.to_string(),
        protocol: "openid-connect".to_string(),
        protocol_mapper: "oidc-hardcoded-claim-mapper".to_string(),
        config: BTreeMap::from([
            ("claim.name".to_string(), name.to_string()),
            ("claim.value".to_string(), "x".to_string()),
            ("jsonType.label".to_string(), "String".to_string()),
        ]),
    }
}

fn builtins() -> Vec<BuiltinScope> {
    vec![
        BuiltinScope {
            name: "profile",
            representation: json!({ "attributes": { "include.in.token.scope": "true" } }),
            optional: Some(false),
            mappers: vec![mapper("profile")],
        },
        BuiltinScope {
            name: "phone",
            representation: json!({}),
            optional: Some(true),
            mappers: vec![mapper("phone")],
        },
        BuiltinScope {
            name: "spare",
            representation: json!({}),
            optional: None,
            mappers: vec![],
        },
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scopes_defaults_links_and_mappers_stay_in_their_realm() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    let metadata = ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.test/cb"]
    }))
    .unwrap();
    clients
        .create(NewOAuthClient {
            client_id: "web".to_string(),
            org_id: acme,
            metadata,
            source: ClientSource::Admin,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();

    let builtins = Arc::new(builtins());
    let mut seeds = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        let builtins = builtins.clone();
        seeds.spawn(async move { store.seed_client_scopes(acme, builtins.as_slice()).await });
    }
    while let Some(result) = seeds.join_next().await {
        result.unwrap().unwrap();
    }
    store
        .seed_client_scopes(acme, builtins.as_slice())
        .await
        .unwrap();
    let seeded = store.client_scopes(acme).await.unwrap();
    assert_eq!(seeded.len(), 3);
    assert!(store.client_scopes(other).await.unwrap().is_empty());
    let profile = seeded.iter().find(|scope| scope.name == "profile").unwrap();
    assert_eq!(
        store
            .protocol_mappers(acme, &MapperContainer::Scope(profile.scope_id))
            .await
            .unwrap(),
        [builtins[0].mappers[0].clone()]
    );
    assert_eq!(store.realm_default_scopes(acme).await.unwrap().len(), 2);

    let billing = ClientScopeRow {
        scope_id: Uuid::now_v7(),
        name: "billing".to_string(),
        representation: json!({ "description": "old" }),
    };
    let first = [mapper("charge")];
    assert!(store
        .create_client_scope(acme, &billing, &first)
        .await
        .unwrap());
    assert!(!store
        .create_client_scope(acme, &billing, &first)
        .await
        .unwrap());
    let mut foreign = billing.clone();
    foreign.scope_id = Uuid::now_v7();
    assert!(store
        .create_client_scope(other, &foreign, &first)
        .await
        .unwrap());
    assert_eq!(
        store
            .protocol_mappers(acme, &MapperContainer::Scope(billing.scope_id))
            .await
            .unwrap(),
        first
    );
    let mut renamed = billing.clone();
    renamed.name = "payments".to_string();
    renamed.representation = json!({ "description": "new" });
    assert!(store.update_client_scope(acme, &renamed).await.unwrap());
    assert!(store.client_scopes(acme).await.unwrap().contains(&renamed));
    let mut conflict = renamed.clone();
    conflict.scope_id = Uuid::now_v7();
    conflict.name = "profile".to_string();
    assert!(!store.update_client_scope(acme, &conflict).await.unwrap());

    let mut initialized = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        initialized.spawn(async move { store.client_scope_links(acme, "web").await });
    }
    while let Some(result) = initialized.join_next().await {
        assert_eq!(result.unwrap().unwrap().len(), 2);
    }
    let defaults = store.client_scope_links(acme, "web").await.unwrap();
    assert_eq!(defaults.len(), 2);
    store
        .set_client_scope_link("web", billing.scope_id, true)
        .await
        .unwrap();
    assert!(store.client_scope_in_use(billing.scope_id).await.unwrap());
    store
        .set_client_scope_links("web", &[(billing.scope_id, true)])
        .await
        .unwrap();
    assert_eq!(
        store.client_scope_links(acme, "web").await.unwrap(),
        [(billing.scope_id, true)]
    );
    store
        .remove_client_scope_link("web", billing.scope_id, false)
        .await
        .unwrap();
    assert_eq!(
        store.client_scope_links(acme, "web").await.unwrap().len(),
        1
    );
    store
        .remove_client_scope_link("web", billing.scope_id, true)
        .await
        .unwrap();
    assert!(store
        .client_scope_links(acme, "web")
        .await
        .unwrap()
        .is_empty());

    store
        .set_realm_default_scope(acme, billing.scope_id, false)
        .await
        .unwrap();
    assert!(store
        .realm_default_scopes(acme)
        .await
        .unwrap()
        .contains(&(billing.scope_id, false)));
    store
        .remove_realm_default_scope(acme, billing.scope_id, false)
        .await
        .unwrap();
    assert!(!store
        .realm_default_scopes(acme)
        .await
        .unwrap()
        .contains(&(billing.scope_id, false)));

    let all = store.all_protocol_mappers(acme).await.unwrap();
    assert_eq!(all.len(), 3);

    let scope = MapperContainer::Scope(billing.scope_id);
    let web = MapperContainer::Client("web".to_string());
    let more = [mapper("a"), mapper("charge")];
    assert_eq!(
        store
            .add_protocol_mappers(acme, &scope, &more)
            .await
            .unwrap(),
        MapperWrite::NameTaken
    );
    assert_eq!(store.protocol_mappers(acme, &scope).await.unwrap(), first);
    assert_eq!(
        store.add_protocol_mappers(acme, &web, &more).await.unwrap(),
        MapperWrite::Written
    );
    let mut taken = more[0].clone();
    taken.name = "charge".to_string();
    assert_eq!(
        store
            .update_protocol_mapper(acme, &web, &taken)
            .await
            .unwrap(),
        MapperWrite::NameTaken
    );
    let mut changed = more[0].clone();
    changed.name = "c".to_string();
    assert_eq!(
        store
            .update_protocol_mapper(acme, &scope, &changed)
            .await
            .unwrap(),
        MapperWrite::Missing
    );
    assert_eq!(
        store
            .update_protocol_mapper(acme, &web, &changed)
            .await
            .unwrap(),
        MapperWrite::Written
    );

    let many = |prefix: &str| -> Vec<ProtocolMapper> {
        (0..32).map(|i| mapper(&format!("{prefix}{i}"))).collect()
    };
    let (left, right) = (many("l"), many("r"));
    let (left, right) = tokio::join!(
        store.add_protocol_mappers(acme, &scope, &left),
        store.add_protocol_mappers(acme, &scope, &right)
    );
    let mut outcomes = [left.unwrap(), right.unwrap()];
    outcomes.sort_by_key(|outcome| *outcome != MapperWrite::Written);
    assert_eq!(outcomes, [MapperWrite::Written, MapperWrite::TooMany]);

    let wanted = [mapper("c"), mapper("d")];
    store
        .replace_protocol_mappers(acme, &web, &wanted)
        .await
        .unwrap();
    let found = store.protocol_mappers(acme, &web).await.unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].id, changed.id);
    assert_eq!(found[0].config, wanted[0].config);
    assert!(!store
        .delete_protocol_mapper(acme, &scope, changed.id)
        .await
        .unwrap());
    assert!(store
        .delete_protocol_mapper(acme, &web, changed.id)
        .await
        .unwrap());
    assert!(!store
        .delete_protocol_mapper(acme, &web, changed.id)
        .await
        .unwrap());
    assert_eq!(store.all_protocol_mappers(acme).await.unwrap().len(), 4);

    store
        .delete_client_scope(acme, billing.scope_id)
        .await
        .unwrap();
    assert!(store
        .protocol_mappers(acme, &MapperContainer::Scope(billing.scope_id))
        .await
        .unwrap()
        .is_empty());
    assert!(!store.client_scope_in_use(billing.scope_id).await.unwrap());
    assert_eq!(store.all_protocol_mappers(other).await.unwrap().len(), 1);

    support::drop_table(table).await;
}
