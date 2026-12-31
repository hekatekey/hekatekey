//! Keycloak client names and token configuration on DynamoDB.

use std::collections::BTreeMap;

use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, KeycloakRole, MapperContainer, MapperWrite, RoleName, ScopeMappings,
};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::role::Role;
use serde_json::json;
use uuid::Uuid;

mod support;

async fn client(clients: &DynamoOAuthClientStore, org_id: Uuid, client_id: &str) {
    clients
        .create(NewOAuthClient {
            client_id: client_id.to_string(),
            org_id,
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
}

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

fn audience(name: &str, client: &str) -> ProtocolMapper {
    ProtocolMapper {
        id: Uuid::now_v7(),
        name: name.to_string(),
        protocol: "openid-connect".to_string(),
        protocol_mapper: "oidc-audience-mapper".to_string(),
        config: BTreeMap::from([
            ("included.client.audience".to_string(), client.to_string()),
            ("access.token.claim".to_string(), "true".to_string()),
        ]),
    }
}

fn role(name: &str, client_id: Option<&str>) -> KeycloakRole {
    KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: client_id.map(str::to_string),
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    }
}

fn builtins() -> Vec<BuiltinScope> {
    let scope = |name, optional| BuiltinScope {
        name,
        representation: json!({ "attributes": { "include.in.token.scope": "true" } }),
        optional,
        mappers: vec![mapper(name)],
    };
    vec![
        scope("profile", Some(false)),
        scope("phone", Some(true)),
        scope("spare", None),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_are_made_from_the_clients_scopes_and_mappers() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    client(&clients, acme, "web-id").await;
    client(&clients, acme, "api-id").await;
    client(&clients, acme, "web-copy").await;
    client(&clients, other, "other-client").await;

    assert!(store
        .set_keycloak_client_id(acme, "web", "web-id")
        .await
        .unwrap());
    assert!(store
        .set_keycloak_client_id(acme, "api", "api-id")
        .await
        .unwrap());
    assert!(!store
        .set_keycloak_client_id(acme, "web", "web-copy")
        .await
        .unwrap());
    assert!(store
        .set_keycloak_client_id(other, "web", "other-client")
        .await
        .unwrap());
    assert_eq!(
        store.hekatekey_client_id(acme, "web").await.unwrap(),
        Some("web-id".to_string())
    );
    assert_eq!(
        store.hekatekey_client_id(other, "web").await.unwrap(),
        Some("other-client".to_string())
    );
    assert_eq!(store.keycloak_client_ids(acme).await.unwrap().len(), 2);
    assert_eq!(
        store.keycloak_client_id(other, "web-id").await.unwrap(),
        None
    );

    let before = store.token_configuration(acme, "web-id").await.unwrap();
    assert!(!before.seeded);
    assert_eq!(before.client_id, "web");
    assert!(before.asks_consent);
    store.seed_client_scopes(acme, &builtins()).await.unwrap();
    let found = store.token_configuration(acme, "web-id").await.unwrap();
    assert!(found.seeded);
    let names: Vec<_> = found
        .scopes
        .iter()
        .map(|scope| (scope.name.as_str(), scope.optional))
        .collect();
    assert_eq!(names, [("phone", true), ("profile", false)]);
    assert!(found.scopes[0].in_token_scope());
    assert_eq!(found.redirect_uris, ["https://app.test/cb"]);

    let spare = store
        .client_scopes(acme)
        .await
        .unwrap()
        .into_iter()
        .find(|scope| scope.name == "spare")
        .unwrap()
        .scope_id;
    store.client_scope_links(acme, "web-id").await.unwrap();
    store
        .set_client_scope_links("web-id", &[(spare, true)])
        .await
        .unwrap();
    let own = [audience("known", "api"), audience("unknown", "nobody")];
    let container = MapperContainer::Client("web-id".to_string());
    assert_eq!(
        store
            .add_protocol_mappers(acme, &container, &own)
            .await
            .unwrap(),
        MapperWrite::Written
    );
    let found = store.token_configuration(acme, "web-id").await.unwrap();
    assert_eq!(found.scopes.len(), 1);
    assert_eq!(found.scopes[0].name, "spare");
    assert_eq!(found.mappers, own);
    assert_eq!(found.known_audiences, ["api"]);

    let reader = role("reader", None);
    let writer = role("writer", None);
    let caller = role("call", Some("web-id"));
    for role in [&reader, &writer, &caller] {
        assert!(store.create_role(acme, role).await.unwrap());
    }
    store
        .add_composite(writer.role_id, reader.role_id)
        .await
        .unwrap();
    let scope = MapperContainer::Scope(spare);
    let scoped = ScopeMappings {
        roles: vec![reader.role_id],
        membership: vec![Role::Admin],
    };
    for _ in 0..2 {
        store
            .change_scope_mappings(acme, &scope, &scoped, true)
            .await
            .unwrap();
    }
    assert_eq!(store.scope_mappings(acme, &scope).await.unwrap(), scoped);
    let found = store.token_configuration(acme, "web-id").await.unwrap();
    assert_eq!(
        found.scopes[0].roles,
        [
            RoleName {
                name: "admin".to_string(),
                client: None,
            },
            RoleName {
                name: "reader".to_string(),
                client: None,
            },
        ]
    );

    let own_scope = ScopeMappings {
        roles: vec![writer.role_id],
        membership: vec![Role::Owner],
    };
    store
        .change_scope_mappings(acme, &container, &own_scope, true)
        .await
        .unwrap();
    store
        .set_client_extras("web-id", &json!({ "fullScopeAllowed": false }))
        .await
        .unwrap();
    assert_eq!(
        store.client_extras("web-id").await.unwrap(),
        Some(json!({ "fullScopeAllowed": false }))
    );
    let found = store.token_configuration(acme, "web-id").await.unwrap();
    assert!(found.restricted);
    assert_eq!(
        found.roles,
        [
            RoleName {
                name: "owner".to_string(),
                client: None,
            },
            RoleName {
                name: "reader".to_string(),
                client: None,
            },
            RoleName {
                name: "writer".to_string(),
                client: None,
            },
            RoleName {
                name: "call".to_string(),
                client: Some("web".to_string()),
            },
        ]
    );

    store.delete_role(acme, writer.role_id).await.unwrap();
    let found = store.token_configuration(acme, "web-id").await.unwrap();
    assert!(!found.roles.iter().any(|role| role.name == "writer"));
    assert!(!found.roles.iter().any(|role| role.name == "reader"));
    store
        .change_scope_mappings(acme, &scope, &scoped, false)
        .await
        .unwrap();
    assert!(store
        .scope_mappings(acme, &scope)
        .await
        .unwrap()
        .roles
        .is_empty());

    let foreign = store.token_configuration(other, "web-id").await.unwrap();
    assert_eq!(foreign.client_id, "web-id");
    assert!(foreign.scopes.is_empty());
    assert!(foreign.mappers.is_empty());
    assert_eq!(foreign.redirect_uris, ["https://app.test/cb"]);

    // Client policy web_origins and first_party are reflected in token_configuration.
    let policy_key = hekatekey_dynamodb::Key::new(
        format!("CLIENT#{}", hekatekey_dynamodb::key::hashed(&["web-id"])),
        "POLICY",
    );
    let policy = hekatekey_dynamodb::Item::new(policy_key, "oauth_client_policy")
        .with("web_origins", &json!(["https://spa.test", "+"]))
        .with("first_party", true);
    table.put(policy, None).await.unwrap();
    let configured = store.token_configuration(acme, "web-id").await.unwrap();
    assert_eq!(configured.web_origins, ["https://spa.test", "+"]);
    assert!(!configured.asks_consent);

    support::drop_table(table).await;
}
