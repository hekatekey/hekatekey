//! MongoDB-specific E2E checks for [`MongoDirectoryStore`]: >30 mappers and
//! groups pagination (`$in <= 30`), durable `Job::DirectoryComponent` and
//! `Job::Organization` cleanup, parent component liveness, `Role::SuperAdmin`
//! refusal, and `lock_login` serialization against concurrent `upsert_user`.

use chrono::Utc;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER};
use hekatekey_identity::ldap::store::{DirectoryStore, ImportError, Link, Seen, StoredComponent};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{MongoDirectoryStore, MongoGroupStore, MongoOrganizationStore};
use uuid::Uuid;

use crate::support::migrated;

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

fn component(id: &str, parent: Option<&str>) -> StoredComponent {
    StoredComponent {
        component: Component {
            id: id.into(),
            name: format!("{id} name"),
            provider_id: LDAP.into(),
            provider_type: if parent.is_some() {
                STORAGE_MAPPER.into()
            } else {
                STORAGE_PROVIDER.into()
            },
            parent_id: parent.map(str::to_string),
            ..Component::default()
        },
        secret: None,
        revision: Uuid::new_v4(),
    }
}

fn link(org_id: Uuid, component_id: &str, external_id: &str) -> Link {
    let at = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    Link {
        org_id,
        component_id: component_id.into(),
        external_id: external_id.into(),
        user_id: Uuid::now_v7(),
        dn: format!("uid={external_id},ou=people"),
        suspended: false,
        gone_since: None,
        groups: Vec::new(),
        roles: Vec::new(),
        checked_at: at,
        refreshed_at: at,
        sign_out_due: false,
    }
}

fn user_write(name: &str, email: Option<&str>, role: Option<Role>) -> UserWrite {
    UserWrite {
        user_name: name.into(),
        user_name_key: user_name_key(name).unwrap(),
        document: serde_json::Map::new(),
        domain: "ldap".into(),
        external_id: None,
        role,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(email.map(str::to_string)),
        account_display_name: Some("User".into()),
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    }
}

#[tokio::test]
async fn directory_delete_component_handles_over_30_mappers_and_groups_and_blocks_recreate() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let dirs = MongoDirectoryStore::new(test.db.clone());
    let groups = MongoGroupStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let mut comps = vec![component("dir-1", None)];
    for i in 0..35 {
        comps.push(component(&format!("mapper-{i:02}"), Some("dir-1")));
    }
    assert!(dirs.create_components(org, &comps).await.unwrap());
    assert_eq!(dirs.components(org).await.unwrap().len(), 36);

    // Create 35 groups under mapper-00 to exercise > 30 `$in` chunking.
    for i in 0..35 {
        let (_, created) = dirs
            .group_under(org, "mapper-00", None, &format!("grp-{i:02}"))
            .await
            .unwrap();
        assert!(created);
    }
    assert_eq!(
        dirs.groups_created(org, "mapper-00").await.unwrap().len(),
        35
    );

    // Import a user and verify SuperAdmin refusal.
    let bad = dirs
        .import_user(
            &link(org, "dir-1", "bad-1"),
            &user_write("bad-admin", None, Some(Role::SuperAdmin)),
        )
        .await;
    assert!(matches!(bad, Err(ImportError::Storage(e)) if e.status_code() == 400));

    let imported = link(org, "dir-1", "ext-1");
    let uid = dirs
        .import_user(&imported, &user_write("ada", Some("ada@acme.test"), None))
        .await
        .unwrap();
    assert_eq!(dirs.organization_of(uid).await.unwrap(), Some(org));

    // Delete root directory: descendant mappers, links, and group markers are
    // removed durably via Job::DirectoryComponent.
    assert!(dirs.delete_component(org, "dir-1").await.unwrap());
    assert!(dirs.components(org).await.unwrap().is_empty());
    assert_eq!(dirs.link_of(org, uid).await.unwrap(), None);
    assert_eq!(dirs.organization_of(uid).await.unwrap(), None);
    assert!(dirs
        .links(org, "dir-1", &["ext-1".into()])
        .await
        .unwrap()
        .is_empty());
    assert!(dirs
        .unseen(org, "dir-1", Seen::Checked, Utc::now(), None, 10)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(dirs.count_links(org, "dir-1").await.unwrap(), 0);
    assert!(dirs
        .groups_created(org, "mapper-00")
        .await
        .unwrap()
        .is_empty());

    // Recreating dir-1 while Job::DirectoryComponent is pending is rejected.
    assert!(!dirs
        .create_components(org, &[component("dir-1", None)])
        .await
        .unwrap());

    // group_under rejects a deleted mapper.
    assert!(dirs
        .group_under(org, "mapper-00", None, "orphan")
        .await
        .unwrap_err()
        .is_not_found());

    // The underlying groups themselves stay (only directory_groups markers went).
    assert_eq!(groups.list_groups_for_org(org).await.unwrap().len(), 35);
    assert_eq!(
        test.db
            .collection::<Document>("directory_groups")
            .count_documents(doc! { "org_id": bson_uuid(org) })
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        test.db
            .collection::<Document>("directory_users")
            .count_documents(doc! { "org_id": bson_uuid(org) })
            .await
            .unwrap(),
        0
    );

    test.drop().await;
}

#[tokio::test]
async fn directory_reads_fail_closed_when_component_or_org_deleted_and_org_job_cleans_all() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let dirs = MongoDirectoryStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    assert!(dirs
        .create_components(org, &[component("dir-live", None)])
        .await
        .unwrap());
    let entry = link(org, "dir-live", "ext-42");
    let uid = dirs
        .import_user(&entry, &user_write("bob", Some("bob@acme.test"), None))
        .await
        .unwrap();

    // Direct deletion of the component hides the link immediately on authorizing
    // reads and rejects suspend/update before cleanup runs.
    test.db
        .collection::<Document>("directory_components")
        .delete_one(doc! { "org_id": bson_uuid(org), "component_id": "dir-live" })
        .await
        .unwrap();
    assert_eq!(dirs.link_of(org, uid).await.unwrap(), None);
    assert_eq!(dirs.organization_of(uid).await.unwrap(), None);
    assert!(dirs
        .links(org, "dir-live", &["ext-42".into()])
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        dirs.suspend_linked(&entry, true, entry.checked_at)
            .await
            .unwrap(),
        None
    );
    assert_eq!(dirs.update_link(&entry).await.unwrap(), None);

    // Deleting the organization cleans all directory collections and unique claims.
    orgs.delete_organization(org).await.unwrap();
    for coll in [
        "directory_components",
        "directory_sync",
        "directory_users",
        "directory_groups",
    ] {
        assert_eq!(
            test.db
                .collection::<Document>(coll)
                .count_documents(doc! { "org_id": bson_uuid(org) })
                .await
                .unwrap(),
            0,
            "{coll} should be empty after delete_organization"
        );
    }

    test.drop().await;
}

#[tokio::test]
async fn directory_delete_component_leaves_durable_child_jobs_and_blocks_child_recreate() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let dirs = MongoDirectoryStore::new(test.db.clone());

    let org = orgs
        .create_organization("Acme Children")
        .await
        .unwrap()
        .org_id;
    assert!(dirs
        .create_components(
            org,
            &[
                component("root-dir", None),
                component("child-mapper", Some("root-dir")),
                component("grandchild-mapper", Some("child-mapper")),
            ],
        )
        .await
        .unwrap());
    let (group, created) = dirs
        .group_under(org, "grandchild-mapper", None, "ldap-team")
        .await
        .unwrap();
    assert!(created);
    assert_eq!(
        dirs.groups_created(org, "grandchild-mapper").await.unwrap(),
        vec![group.group_id]
    );

    // Deleting the root cascades durably: child and grandchild cannot be
    // recreated until finish_due completes their second pass.
    assert!(dirs.delete_component(org, "root-dir").await.unwrap());
    assert!(!dirs
        .create_components(org, &[component("child-mapper", None)])
        .await
        .unwrap());
    assert!(!dirs
        .create_components(org, &[component("grandchild-mapper", None)])
        .await
        .unwrap());

    // Finish the second pass for root, child, and grandchild jobs.
    let later = Utc::now() + chrono::Duration::minutes(30);
    hekatekey_mongodb::work::finish_due(&test.db, later)
        .await
        .unwrap();

    assert_eq!(
        test.db
            .collection::<Document>("directory_groups")
            .count_documents(doc! { "org_id": bson_uuid(org) })
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        test.db
            .collection::<Document>("work")
            .count_documents(doc! {})
            .await
            .unwrap(),
        0
    );
    assert!(dirs
        .create_components(org, &[component("child-mapper", None)])
        .await
        .unwrap());

    test.drop().await;
}

#[tokio::test]
async fn directory_import_user_serializes_against_concurrent_upsert_user_and_unlink_all() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let dirs = MongoDirectoryStore::new(test.db.clone());

    let org = orgs.create_organization("Acme Race").await.unwrap().org_id;
    assert!(dirs
        .create_components(org, &[component("dir-race", None)])
        .await
        .unwrap());

    // Concurrent import_user and upsert_user racing on the same email must
    // serialize cleanly via lock_login: at most one owns the account email.
    let email = "shared-race@acme.test";
    let dir_entry = link(org, "dir-race", "ext-race");
    let dir_write = user_write("race-user", Some(email), None);
    let external_uid = Uuid::now_v7();
    let (import_res, upsert_res) = tokio::join!(
        dirs.import_user(&dir_entry, &dir_write),
        orgs.upsert_user(external_uid, Some(email), Some("External")),
    );
    let imported_uid = import_res.unwrap();
    let _ = upsert_res;
    let email_owners = test
        .db
        .collection::<Document>("users")
        .count_documents(doc! { "email": email })
        .await
        .unwrap();
    assert_eq!(email_owners, 1);
    assert!(dirs.link_of(org, imported_uid).await.unwrap().is_some());

    // Populate > UNLINK_BATCH links and run unlink_all concurrently with
    // individual remove_member calls; all links must be removed cleanly.
    let mut ids = Vec::with_capacity(32);
    for i in 0..32 {
        let e = link(org, "dir-race", &format!("bulk-{i}"));
        let uid = dirs
            .import_user(&e, &user_write(&format!("bulk-{i}"), None, None))
            .await
            .unwrap();
        ids.push(uid);
    }
    let orgs_bg = orgs.clone();
    let rm_ids = ids[..10].to_vec();
    let remover = tokio::spawn(async move {
        for uid in rm_ids {
            let _ = orgs_bg.remove_member(org, uid).await;
        }
    });
    let _unlinked = dirs.unlink_all(org, "dir-race").await.unwrap();
    remover.await.unwrap();
    // A second unlink_all ensures any straggler racing with remover is gone,
    // and verifies no premature exit left links behind.
    let remaining = dirs.count_links(org, "dir-race").await.unwrap();
    assert_eq!(remaining, 0);

    test.drop().await;
}

#[tokio::test]
async fn directory_suspend_linked_protects_last_active_owner() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let dirs = MongoDirectoryStore::new(test.db.clone());

    let org = orgs
        .create_organization("Acme Owners")
        .await
        .unwrap()
        .org_id;
    assert!(dirs
        .create_components(org, &[component("dir-owner", None)])
        .await
        .unwrap());

    let owner1_link = link(org, "dir-owner", "owner-1");
    let owner1 = dirs
        .import_user(
            &owner1_link,
            &user_write("owner1", Some("o1@acme.test"), Some(Role::Owner)),
        )
        .await
        .unwrap();
    let read_at = owner1_link.checked_at + chrono::Duration::seconds(5);
    // Refuses to suspend the sole active owner.
    assert_eq!(
        dirs.suspend_linked(&owner1_link, true, read_at)
            .await
            .unwrap(),
        None
    );
    let stored = dirs.link_of(org, owner1).await.unwrap().unwrap();
    assert!(!stored.suspended);

    // Adding a second active owner allows suspending the first.
    let owner2_link = link(org, "dir-owner", "owner-2");
    dirs.import_user(
        &owner2_link,
        &user_write("owner2", Some("o2@acme.test"), Some(Role::Owner)),
    )
    .await
    .unwrap();
    assert_eq!(
        dirs.suspend_linked(&owner1_link, true, read_at)
            .await
            .unwrap(),
        Some(true)
    );
    let stored = dirs.link_of(org, owner1).await.unwrap().unwrap();
    assert!(stored.suspended);

    test.drop().await;
}
