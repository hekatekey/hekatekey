//! Keycloak token subjects and effective roles on DynamoDB.

use chrono::{SubsecRound, Utc};
use hekatekey_dynamodb::store::{
    DynamoGroupStore, DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore,
};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder, ServiceAccount};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use serde_json::json;
use uuid::Uuid;

mod support;

fn role(name: &str, client_id: Option<&str>) -> KeycloakRole {
    KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: client_id.map(str::to_string),
        name: name.to_string(),
        description: None,
        attributes: json!({}),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subjects_have_attributes_groups_and_expanded_roles() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let groups = DynamoGroupStore::new(table.clone());
    let clients = DynamoOAuthClientStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let other = orgs.create_organization("Other").await.unwrap().org_id;
    clients
        .create(NewOAuthClient {
            client_id: "web".to_string(),
            org_id: acme,
            metadata: ClientMetadata::from_json(&json!({
                "redirect_uris": [], "grant_types": ["client_credentials"]
            }))
            .unwrap(),
            source: ClientSource::Admin,
            secret_hash: Some("hash".to_string()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
    store
        .set_keycloak_client_id(acme, "web", "web")
        .await
        .unwrap();

    let ada = orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap()
        .user_id;
    orgs.add_member(acme, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let parent = groups.create_group(acme, "staff", None).await.unwrap();
    let child = groups
        .create_group(acme, "ops", Some(parent.group_id))
        .await
        .unwrap();
    groups
        .add_group_member(acme, child.group_id, ada)
        .await
        .unwrap();

    let persistent = "saml.persistent.name.id.for.sp";
    store
        .set_user_attributes(
            acme,
            ada,
            &json!({ "plan": ["gold"], (persistent): ["named"] }),
        )
        .await
        .unwrap();
    store
        .set_user_attributes(acme, ada, &json!({ "plan": ["silver"] }))
        .await
        .unwrap();
    let stored = store.user_attributes(acme, &[ada]).await.unwrap();
    assert_eq!(stored[&ada]["plan"], json!(["silver"]));
    assert_eq!(stored[&ada][persistent], json!(["named"]));

    let reader = role("reader", None);
    let writer = role("writer", None);
    let caller = role("call", Some("web"));
    let unheld = role("unheld", None);
    for role in [&reader, &writer, &caller, &unheld] {
        assert!(store.create_role(acme, role).await.unwrap());
    }
    store
        .add_composite(writer.role_id, reader.role_id)
        .await
        .unwrap();
    store
        .set_role_mapping(acme, RoleHolder::User(ada), writer.role_id, true)
        .await
        .unwrap();
    store
        .set_role_mapping(
            acme,
            RoleHolder::Group(parent.group_id),
            caller.role_id,
            true,
        )
        .await
        .unwrap();

    let (subject, claims) = store.token_subject(acme, ada).await.unwrap().unwrap();
    assert_eq!(subject.id, ada.to_string());
    assert_eq!(subject.username.as_deref(), Some("ada@acme.test"));
    assert_eq!(subject.profile.name.as_deref(), Some("Ada"));
    assert_eq!(
        json!(subject.attributes),
        json!({ "plan": ["silver"], (persistent): ["named"] })
    );
    assert_eq!(subject.groups.len(), 1);
    assert_eq!(subject.groups[0].name, "ops");
    assert_eq!(subject.groups[0].path, "/staff/ops");
    assert_eq!(subject.groups[0].attributes.len(), 2);
    assert_eq!(claims.realm, ["reader", "writer"]);
    assert_eq!(json!(claims.clients), json!({ "web": ["call"] }));
    assert_eq!(store.group_paths(acme, ada).await.unwrap(), ["/staff/ops"]);
    let effective = store.effective_roles(acme, ada).await.unwrap();
    assert!(effective.contains(&reader.role_id));
    assert!(effective.contains(&writer.role_id));
    assert!(effective.contains(&caller.role_id));
    assert!(!effective.contains(&unheld.role_id));
    assert!(store.token_subject(other, ada).await.unwrap().is_none());

    let robot = ServiceAccount {
        user_id: Uuid::now_v7(),
        client_id: "web".to_string(),
        username: "service-account-web".to_string(),
        enabled: true,
        first_name: Some("Service".to_string()),
        last_name: None,
        attributes: json!({ "kind": ["robot"] }),
        created_at: Utc::now().trunc_subsecs(6),
    };
    assert!(store.create_service_account(acme, &robot).await.unwrap());
    store
        .set_service_account_group(robot.user_id, parent.group_id, true)
        .await
        .unwrap();
    store
        .set_role_mapping(
            acme,
            RoleHolder::ServiceAccount(robot.user_id),
            reader.role_id,
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        store.service_account_groups(robot.user_id).await.unwrap(),
        [parent.group_id]
    );
    let (subject, claims) = store
        .token_subject(acme, robot.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(subject.username.as_deref(), Some("service-account-web"));
    assert_eq!(subject.groups[0].path, "/staff");
    assert_eq!(claims.realm, ["reader"]);
    assert_eq!(json!(claims.clients), json!({ "web": ["call"] }));
    store
        .set_service_account_group(robot.user_id, parent.group_id, false)
        .await
        .unwrap();
    let (_, claims) = store
        .token_subject(acme, robot.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(claims.clients.is_empty());

    orgs.remove_member(acme, ada).await.unwrap();
    assert!(store.token_subject(acme, ada).await.unwrap().is_none());
    assert!(store.effective_roles(acme, ada).await.unwrap().is_empty());
    store
        .delete_service_account(acme, robot.user_id)
        .await
        .unwrap();
    assert!(store
        .token_subject(acme, robot.user_id)
        .await
        .unwrap()
        .is_none());

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_subject_includes_default_roles_and_profile_and_scim_fields() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    store.seed_default_roles(acme).await.unwrap();

    let ada = orgs
        .upsert_user(Uuid::now_v7(), Some("ada@acme.test"), Some("Ada Lovelace"))
        .await
        .unwrap()
        .user_id;
    orgs.add_member(acme, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Seed stored profile + email_verified on the user item and a SCIM user item.
    let mut user_item = table
        .get(hekatekey_dynamodb::Key::meta(format!("USER#{ada}")))
        .await
        .unwrap()
        .unwrap();
    user_item = user_item.with("email_verified", true).with(
        "profile",
        &json!({ "locale": "pt-BR", "given_name": "Ada", "family_name": "Byron" }),
    );
    table.put(user_item, None).await.unwrap();
    let scim_item = hekatekey_dynamodb::Item::new(
        hekatekey_dynamodb::Key::new(format!("ORG#{acme}"), format!("SCIMUSER#{ada}")),
        "scim_user",
    )
    .with("user_name", "adalovelace")
    .with(
        "document",
        &json!({ "name": { "givenName": "Augusta", "familyName": "King" } }),
    );
    table.put(scim_item, None).await.unwrap();

    let (subject, claims) = store.token_subject(acme, ada).await.unwrap().unwrap();
    assert_eq!(subject.username.as_deref(), Some("adalovelace"));
    assert_eq!(
        subject.profile.preferred_username.as_deref(),
        Some("adalovelace")
    );
    assert_eq!(subject.profile.given_name.as_deref(), Some("Augusta"));
    assert_eq!(subject.profile.family_name.as_deref(), Some("King"));
    assert_eq!(subject.profile.locale.as_deref(), Some("pt-BR"));
    assert_eq!(subject.profile.email_verified, Some(true));
    assert!(claims
        .realm
        .iter()
        .any(|r| r.starts_with("default-roles-acme")));
    assert!(claims.realm.contains(&"offline_access".to_string()));
    assert!(claims.realm.contains(&"uma_authorization".to_string()));

    let effective = store.effective_roles(acme, ada).await.unwrap();
    assert!(effective.contains(&hekatekey_identity::keycloak_default_roles::default_role_id(acme)));

    support::drop_table(table).await;
}
