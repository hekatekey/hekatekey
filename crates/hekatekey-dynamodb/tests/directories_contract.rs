//! The shared DirectoryStore scenarios on DynamoDB.

use std::sync::Arc;

use hekatekey_dynamodb::store::{
    DynamoAdminStore, DynamoDirectoryStore, DynamoGroupStore, DynamoOrganizationStore,
    DynamoScimStore,
};
use hekatekey_storage_contract::DirectoryStores;

mod support;

struct Guard(hekatekey_dynamodb::Table);

impl Guard {
    async fn cleanup(self) {
        support::drop_table(self.0).await;
    }
}

async fn open() -> Option<(DirectoryStores, Guard)> {
    let table = support::test_table().await?;
    let stores = DirectoryStores {
        orgs: Arc::new(DynamoOrganizationStore::new(table.clone())),
        directories: Arc::new(DynamoDirectoryStore::new(table.clone())),
        admin: Arc::new(DynamoAdminStore::new(table.clone())),
        groups: Arc::new(DynamoGroupStore::new(table.clone())),
        scim: Arc::new(DynamoScimStore::new(table.clone())),
    };
    Some((stores, Guard(table)))
}

hekatekey_storage_contract::directory_contract!(open);

#[tokio::test]
async fn delete_component_is_bottom_up_resumable_and_releases_all_sentinels() {
    use hekatekey_dynamodb::Key;
    use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER};
    use hekatekey_identity::ldap::store::{DirectoryStore, Link, StoredComponent};
    use hekatekey_identity::org_store::OrganizationStore;
    use hekatekey_identity::role::Role;
    use hekatekey_identity::scim::precis::user_name_key;
    use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
    use uuid::Uuid;

    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let dirs = DynamoDirectoryStore::new(table.clone());
    let org = orgs.create_organization("Resumable").await.unwrap().org_id;

    let mut root = Component {
        id: "directory".into(),
        name: "Directory".into(),
        provider_id: LDAP.into(),
        provider_type: STORAGE_PROVIDER.into(),
        parent_id: None,
        ..Component::default()
    };
    root.set("usersDn", "ou=people");
    let mapper = Component {
        id: "mapper".into(),
        name: "Group Mapper".into(),
        provider_id: LDAP.into(),
        provider_type: STORAGE_MAPPER.into(),
        parent_id: Some("directory".into()),
        ..Component::default()
    };
    let components = [
        StoredComponent {
            component: root,
            secret: None,
            revision: Uuid::new_v4(),
        },
        StoredComponent {
            component: mapper,
            secret: None,
            revision: Uuid::new_v4(),
        },
    ];
    assert!(dirs.create_components(org, &components).await.unwrap());
    dirs.group_under(org, "mapper", None, "eng").await.unwrap();

    let make_link = |ext: &str| Link {
        org_id: org,
        component_id: "directory".into(),
        external_id: ext.into(),
        user_id: Uuid::now_v7(),
        dn: format!("uid={ext},ou=people"),
        suspended: false,
        gone_since: None,
        groups: Vec::new(),
        roles: Vec::new(),
        checked_at: chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap(),
        refreshed_at: chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap(),
        sign_out_due: false,
    };
    let make_user = |name: &str| UserWrite {
        user_name: name.into(),
        user_name_key: user_name_key(name).unwrap(),
        document: serde_json::Map::new(),
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(None),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    };

    let u1 = dirs
        .import_user(&make_link("ext-1"), &make_user("alice"))
        .await
        .unwrap();
    let u2 = dirs
        .import_user(&make_link("ext-2"), &make_user("bob"))
        .await
        .unwrap();

    // Simulate an interrupted bottom-up delete where a mapper group marker and
    // one user's DIR_ACCOUNT pointer were already deleted before the root
    // component was removed.
    let mut partial_deletes = vec![Key::new(format!("USER#{u1}"), "DIR_ACCOUNT")];
    let org_pk = format!("ORG#{org}");
    for item in table.query(&org_pk, "DIR_GROUP#").await.unwrap() {
        partial_deletes.push(item.key().unwrap());
    }
    table.delete_many(&partial_deletes).await.unwrap();

    // Retrying delete_component must succeed, clean up all remaining links,
    // sentinels, descendants, sync state, and root component.
    assert!(dirs.delete_component(org, "directory").await.unwrap());
    assert!(!dirs.delete_component(org, "directory").await.unwrap());
    assert!(dirs.components(org).await.unwrap().is_empty());
    assert_eq!(dirs.organization_of(u1).await.unwrap(), None);
    assert_eq!(dirs.organization_of(u2).await.unwrap(), None);
    assert!(table.query(&org_pk, "DIR_").await.unwrap().is_empty());
    assert!(table
        .get(Key::new(format!("USER#{u2}"), "DIR_ACCOUNT"))
        .await
        .unwrap()
        .is_none());

    // Re-creating the directory and re-importing the exact same external IDs
    // proves no orphan DIR_ENTRY sentinels were left behind.
    assert!(dirs.create_components(org, &components).await.unwrap());
    let u1_again = dirs
        .import_user(&make_link("ext-1"), &make_user("alice2"))
        .await
        .unwrap();
    let u2_again = dirs
        .import_user(&make_link("ext-2"), &make_user("bob2"))
        .await
        .unwrap();
    assert_ne!(u1_again, u1);
    assert_ne!(u2_again, u2);
    assert_eq!(dirs.count_links(org, "directory").await.unwrap(), 2);

    support::drop_table(table).await;
}

#[tokio::test]
async fn member_named_rank2_ignores_accounts_with_own_email_and_supports_legacy_scim_items() {
    use hekatekey_dynamodb::tx::Expr;
    use hekatekey_dynamodb::Key;
    use hekatekey_identity::org_store::OrganizationStore;
    use hekatekey_identity::role::Role;
    use hekatekey_identity::scim::precis::user_name_key;
    use hekatekey_identity::scim::store::{AccountEmail, ScimStore, UserWrite};
    use serde_json::{json, Map};

    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let scim = DynamoScimStore::new(table.clone());
    let org = orgs.create_organization("Rank2Org").await.unwrap().org_id;

    // 1. Account has its own email ("a@corp.com") while SCIM document carries
    //    a different email ("b@other.com"): Rank 2 must NOT match "b@other.com".
    let mut doc_with_other_email = Map::new();
    doc_with_other_email.insert(
        "emails".into(),
        json!([{ "value": "b@other.com", "primary": true }]),
    );
    let write_with_email = UserWrite {
        user_name: "alice".into(),
        user_name_key: user_name_key("alice").unwrap(),
        document: doc_with_other_email,
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: Some(true),
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some("a@corp.com".into())),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Owner,
        required_actions: Vec::new(),
    };
    let alice = scim
        .create_user(org, &write_with_email)
        .await
        .unwrap()
        .user_id;
    assert_eq!(
        scim.member_named(org, "a@corp.com", true).await.unwrap(),
        Some(alice)
    );
    assert_eq!(
        scim.member_named(org, "b@other.com", true).await.unwrap(),
        None,
        "member whose account already has its own email must not match via SCIM document email"
    );

    // 2. Email-less member with legacy SCIMUSER# item missing `doc_email_lower`
    //    still resolves via Rank 2 fallback.
    let mut legacy_doc = Map::new();
    legacy_doc.insert(
        "emails".into(),
        json!([{ "value": "Legacy@Corp.com", "primary": true }]),
    );
    let write_legacy = UserWrite {
        user_name: "legacy-user".into(),
        user_name_key: user_name_key("legacy-user").unwrap(),
        document: legacy_doc,
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: Some(true),
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(None),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Owner,
        required_actions: Vec::new(),
    };
    let legacy = scim.create_user(org, &write_legacy).await.unwrap().user_id;
    table
        .update(
            Key::new(format!("ORG#{org}"), format!("SCIMUSER#{legacy}")),
            Expr::new("REMOVE doc_email_lower"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        scim.member_named(org, "legacy@corp.com", true)
            .await
            .unwrap(),
        Some(legacy)
    );

    support::drop_table(table).await;
}

#[tokio::test]
async fn delete_component_sweeps_orphaned_descendant_group_markers() {
    use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER};
    use hekatekey_identity::ldap::store::{DirectoryStore, StoredComponent};
    use hekatekey_identity::org_store::OrganizationStore;
    use uuid::Uuid;

    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let dirs = DynamoDirectoryStore::new(table.clone());
    let org = orgs
        .create_organization("OrphanSweep")
        .await
        .unwrap()
        .org_id;

    let mut root = Component {
        id: "directory".into(),
        name: "Directory".into(),
        provider_id: LDAP.into(),
        provider_type: STORAGE_PROVIDER.into(),
        parent_id: None,
        ..Component::default()
    };
    root.set("usersDn", "ou=people");
    let mapper = Component {
        id: "mapper".into(),
        name: "Group Mapper".into(),
        provider_id: LDAP.into(),
        provider_type: STORAGE_MAPPER.into(),
        parent_id: Some("directory".into()),
        ..Component::default()
    };
    let components = [
        StoredComponent {
            component: root,
            secret: None,
            revision: Uuid::new_v4(),
        },
        StoredComponent {
            component: mapper,
            secret: None,
            revision: Uuid::new_v4(),
        },
    ];
    assert!(dirs.create_components(org, &components).await.unwrap());
    dirs.group_under(org, "mapper", None, "platform")
        .await
        .unwrap();

    // Manually delete ONLY the mapper's DIR_COMP item, leaving its DIR_GROUP#
    // marker behind to simulate an interrupted prior deletion.
    let org_pk = format!("ORG#{org}");
    let comp_items = table.query(&org_pk, "DIR_COMP#").await.unwrap();
    let mapper_comp_key = comp_items
        .into_iter()
        .find(|item| item.str("component_id").ok() == Some("mapper"))
        .expect("mapper DIR_COMP item")
        .key()
        .unwrap();
    table.delete_many(&[mapper_comp_key]).await.unwrap();
    assert!(
        !table.query(&org_pk, "DIR_GROUP#").await.unwrap().is_empty(),
        "precondition: orphaned DIR_GROUP# marker exists before root delete"
    );

    // Deleting the root must sweep the orphaned mapper DIR_GROUP# marker along
    // with the root DIR_COMP, leaving zero DIR_GROUP# / DIR_COMP# / DIR_LINK#.
    assert!(dirs.delete_component(org, "directory").await.unwrap());
    assert!(table.query(&org_pk, "DIR_GROUP#").await.unwrap().is_empty());
    assert!(table.query(&org_pk, "DIR_COMP#").await.unwrap().is_empty());
    assert!(table.query(&org_pk, "DIR_LINK#").await.unwrap().is_empty());

    support::drop_table(table).await;
}
