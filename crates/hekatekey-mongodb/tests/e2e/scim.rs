//! End-to-end tests for `MongoScimStore` (`ScimStore` and `ScimTokenStore`):
//! revision guards, org scoping, multi-domain external ids (including domains
//! with dots), owner protection, linked vs owned account deletion, rank-2
//! document email lookup, linearizable token reads, deletion cleanup, and
//! concurrent email/membership races.

use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{
    AccountEmail, GroupWrite, ScimStore, ScimStoreError, ScimTokenStore, UserWrite,
};
use hekatekey_identity::scim::token::{hash_scim_token, NewScimToken};
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{MongoGroupStore, MongoOrganizationStore, MongoScimStore};
use hekatekey_mongodb::work::finish_due;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::support::migrated;

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

fn write(user_name: &str, email: Option<&str>) -> UserWrite {
    let mut document = Map::new();
    if let Some(email) = email {
        document.insert("emails".into(), json!([{ "value": email }]));
    }
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document,
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(email.map(str::to_string)),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    }
}

#[tokio::test]
async fn writes_check_the_revision_scope_and_external_id_domains() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let groups = MongoGroupStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());

    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();

    // Domain names may contain dots (e.g. "entra.prod").
    let mut first = write("ann", Some("ann@example.com"));
    first.domain = "entra.prod".into();
    first.external_id = Some("ext-entra-1".into());
    let created = store.create_user(acme.org_id, &first).await.unwrap();
    assert!(created.account_created);

    let record = store
        .get_user(acme.org_id, "entra.prod", created.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.revision, 1);
    assert_eq!(record.role, Role::Member);
    assert_eq!(record.status, MemberStatus::Active);
    assert_eq!(record.external_id.as_deref(), Some("ext-entra-1"));
    // Another domain does not see entra.prod's external_id.
    let other_domain = store
        .get_user(acme.org_id, "okta.prod", created.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other_domain.external_id, None);

    // Updating under okta.prod preserves entra.prod's external_id.
    let mut next = write("ann", Some("ann@example.com"));
    next.domain = "okta.prod".into();
    next.external_id = Some("ext-okta-1".into());
    next.document
        .insert("title".into(), Value::String("Guide".into()));
    store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await
        .unwrap();
    assert_eq!(
        store
            .get_user(acme.org_id, "entra.prod", created.user_id)
            .await
            .unwrap()
            .unwrap()
            .external_id
            .as_deref(),
        Some("ext-entra-1")
    );
    assert_eq!(
        store
            .get_user(acme.org_id, "okta.prod", created.user_id)
            .await
            .unwrap()
            .unwrap()
            .external_id
            .as_deref(),
        Some("ext-okta-1")
    );

    // Stale revision is rejected.
    let stale = store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await;
    assert!(
        matches!(stale, Err(ScimStoreError::RevisionMismatch)),
        "{stale:?}"
    );

    // Another organization neither sees nor touches the user.
    assert!(store
        .get_user(other.org_id, "entra.prod", created.user_id)
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        store
            .update_user(other.org_id, created.user_id, 2, &next)
            .await,
        Err(ScimStoreError::NotFound)
    ));
    assert!(matches!(
        store.delete_user(other.org_id, created.user_id).await,
        Err(ScimStoreError::NotFound)
    ));
    assert!(store
        .list_users(other.org_id, "default")
        .await
        .unwrap()
        .is_empty());

    // Groups: creation, revision guard, domain external_ids, sub-group conflict.
    let group = store
        .create_group(
            acme.org_id,
            &GroupWrite {
                display_name: "Guides".into(),
                members: vec![created.user_id, created.user_id],
                domain: "entra.prod".into(),
                external_id: Some("grp-1".into()),
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    let fetched = store
        .get_group(acme.org_id, "entra.prod", group)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.revision, 1);
    assert_eq!(fetched.external_id.as_deref(), Some("grp-1"));
    assert_eq!(fetched.members.len(), 1);
    assert_eq!(fetched.members[0].display, "ann");

    // Duplicate group name (case-insensitive) is rejected.
    let dup = store
        .create_group(
            acme.org_id,
            &GroupWrite {
                display_name: "GUIDES".into(),
                members: vec![],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await;
    assert!(matches!(dup, Err(ScimStoreError::Uniqueness(_))), "{dup:?}");

    // Foreign member is rejected.
    let foreign = store
        .create_group(
            other.org_id,
            &GroupWrite {
                display_name: "Stolen".into(),
                members: vec![created.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await;
    assert!(
        matches!(foreign, Err(ScimStoreError::InvalidValue(_))),
        "{foreign:?}"
    );

    // Updating group checks revision and syncs members.
    store
        .update_group(
            acme.org_id,
            group,
            1,
            &GroupWrite {
                display_name: "Leads".into(),
                members: vec![],
                domain: "okta.prod".into(),
                external_id: Some("grp-okta".into()),
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .update_group(
                acme.org_id,
                group,
                1,
                &GroupWrite {
                    display_name: "Stale".into(),
                    members: vec![],
                    domain: "default".into(),
                    external_id: None,
                    acting_as: Role::Admin,
                },
            )
            .await,
        Err(ScimStoreError::RevisionMismatch)
    ));
    let updated_group = store
        .get_group(acme.org_id, "entra.prod", group)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_group.revision, 2);
    assert_eq!(updated_group.name, "Leads");
    assert_eq!(updated_group.external_id.as_deref(), Some("grp-1"));
    assert!(updated_group.members.is_empty());

    // Sub-group prevents SCIM deletion until removed.
    let child = groups
        .create_group(acme.org_id, "Sub", Some(group))
        .await
        .unwrap();
    assert!(matches!(
        store.delete_group(acme.org_id, group, Role::Admin).await,
        Err(ScimStoreError::Conflict(_))
    ));
    groups
        .delete_group(acme.org_id, child.group_id)
        .await
        .unwrap();
    store
        .delete_group(acme.org_id, group, Role::Admin)
        .await
        .unwrap();
    assert!(store
        .get_group(acme.org_id, "default", group)
        .await
        .unwrap()
        .is_none());

    // Removing the membership via OrganizationStore cleans scim_users and
    // releases the user_name unique entry.
    orgs.remove_member(acme.org_id, created.user_id)
        .await
        .unwrap();
    assert!(store
        .get_user(acme.org_id, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
    let remaining = test
        .db
        .collection::<Document>("scim_users")
        .count_documents(doc! { "org_id": bson_uuid(acme.org_id) })
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    // Name "ann" is free again in Acme.
    store
        .create_user(acme.org_id, &write("ann", Some("ann2@example.com")))
        .await
        .unwrap();

    test.drop().await;
}

#[tokio::test]
async fn owners_are_protected_and_account_deletion_follows_ownership() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());

    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();
    let owner = orgs
        .upsert_user(Uuid::now_v7(), Some("owner@example.com"), None)
        .await
        .unwrap();
    orgs.add_member(
        acme.org_id,
        owner.user_id,
        Role::Owner,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    // Linking existing member preserves owner role and rejects password.
    let mut with_pw = write("boss", Some("OWNER@example.com"));
    with_pw.password_hash = Some("hash".into());
    assert!(matches!(
        store.create_user(acme.org_id, &with_pw).await,
        Err(ScimStoreError::Mutability(_))
    ));

    assert!(matches!(
        store
            .create_user(acme.org_id, &write("boss", Some("OWNER@example.com")))
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));

    let mut link_as_owner = write("boss", Some("OWNER@example.com"));
    link_as_owner.acting_as = Role::Owner;
    let linked = store
        .create_user(acme.org_id, &link_as_owner)
        .await
        .unwrap();
    assert_eq!(linked.user_id, owner.user_id);
    assert!(!linked.account_created);

    let mut demote = write("boss", Some("owner@example.com"));
    demote.role = Some(Role::Member);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &demote)
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let mut deactivate = write("boss", Some("owner@example.com"));
    deactivate.active = Some(false);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &deactivate)
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store.delete_user(acme.org_id, owner.user_id).await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store
            .update_user(
                acme.org_id,
                owner.user_id,
                1,
                &write("renamed-boss", Some("OWNER@example.com"))
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store
            .update_user(
                acme.org_id,
                owner.user_id,
                1,
                &write("boss", Some("other@example.com"))
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));

    let mut promote = write("cat", Some("cat@example.com"));
    promote.role = Some(Role::Owner);
    assert!(matches!(
        store.create_user(acme.org_id, &promote).await,
        Err(ScimStoreError::Forbidden(_))
    ));
    let mut super_admin = write("cat", Some("cat@example.com"));
    super_admin.role = Some(Role::SuperAdmin);
    assert!(matches!(
        store.create_user(acme.org_id, &super_admin).await,
        Err(ScimStoreError::InvalidValue(_))
    ));

    // Another org cannot link an existing account before membership exists.
    assert!(matches!(
        store
            .create_user(other.org_id, &write("o", Some("owner@example.com")))
            .await,
        Err(ScimStoreError::Conflict(_))
    ));
    orgs.add_member(
        other.org_id,
        owner.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let linked_elsewhere = store
        .create_user(other.org_id, &write("o", Some("owner@example.com")))
        .await
        .unwrap();
    assert!(!linked_elsewhere.account_created);
    let deleted = store
        .delete_user(other.org_id, owner.user_id)
        .await
        .unwrap();
    assert!(!deleted.account_deleted);
    assert!(orgs.get_user(owner.user_id).await.is_ok());

    // Deleting an owned account with an email deletes the account AND frees
    // both the email and the user_name for reuse.
    let owned = store
        .create_user(acme.org_id, &write("temp", Some("temp@example.com")))
        .await
        .unwrap();
    assert!(owned.account_created);
    let deleted = store.delete_user(acme.org_id, owned.user_id).await.unwrap();
    assert!(deleted.account_deleted);
    assert_eq!(
        orgs.get_user(owned.user_id)
            .await
            .unwrap_err()
            .status_code(),
        404
    );
    let recreated = store
        .create_user(acme.org_id, &write("temp", Some("temp@example.com")))
        .await
        .unwrap();
    assert!(recreated.account_created);
    assert_ne!(recreated.user_id, owned.user_id);

    // Platform administrator accounts are protected from account deletion and
    // password changes even when created via SCIM.
    let admin_bin = bson_uuid(recreated.user_id);
    test.db
        .collection::<Document>("platform_admins")
        .insert_one(doc! { "_id": admin_bin, "granted_at": 0_i64 })
        .await
        .unwrap();
    assert!(!store
        .may_set_password(acme.org_id, recreated.user_id)
        .await
        .unwrap());
    let deleted = store
        .delete_user(acme.org_id, recreated.user_id)
        .await
        .unwrap();
    assert!(!deleted.account_deleted);
    assert!(orgs.get_user(recreated.user_id).await.is_ok());

    test.drop().await;
}

#[tokio::test]
async fn member_named_rank_two_matches_unique_unsuspended_document_email() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    let mut w1 = write("one", None);
    w1.document
        .insert("emails".into(), json!([{ "value": "Shared@Acme.test" }]));
    let u1 = store.create_user(acme, &w1).await.unwrap().user_id;

    let key = user_name_key("shared@acme.test").unwrap();
    assert_eq!(
        store.member_named(acme, &key, true).await.unwrap(),
        Some(u1)
    );
    assert_eq!(store.member_named(acme, &key, false).await.unwrap(), None);

    // Second unsuspended email-less member with the same document email makes
    // lookup ambiguous -> None.
    let mut w2 = write("two", None);
    w2.document
        .insert("emails".into(), json!([{ "value": "shared@acme.test" }]));
    let u2 = store.create_user(acme, &w2).await.unwrap().user_id;
    assert_eq!(store.member_named(acme, &key, true).await.unwrap(), None);

    // Suspending u2 resolves the ambiguity back to u1.
    w2.active = Some(false);
    let outcome = store.update_user(acme, u2, 1, &w2).await.unwrap();
    assert!(outcome.deactivated);
    assert_eq!(
        store.member_named(acme, &key, true).await.unwrap(),
        Some(u1)
    );

    test.drop().await;
}

#[tokio::test]
async fn tokens_and_scim_users_go_with_their_organization() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());

    let org_id = Uuid::now_v7();
    let acme = orgs
        .create_organization_with_id(org_id, "Acme")
        .await
        .unwrap();
    let other = orgs.create_organization("Other").await.unwrap();

    store
        .create_user(acme.org_id, &write("ada", Some("ada@acme.test")))
        .await
        .unwrap();

    let hash = hash_scim_token("wsscim_x");
    let token = store
        .create_token(&NewScimToken {
            org_id: acme.org_id,
            name: "entra".into(),
            provisioning_domain: "entra".into(),
            read_only: false,
            created_by: None,
            expires_at: Utc::now() + Duration::days(1),
            token_hash: hash.clone(),
        })
        .await
        .unwrap();

    assert_eq!(
        store.find_token(&hash).await.unwrap().unwrap().token_id,
        token.token_id
    );
    assert!(store
        .find_token(&hash_scim_token("wsscim_y"))
        .await
        .unwrap()
        .is_none());
    assert_eq!(store.list_tokens(acme.org_id).await.unwrap().len(), 1);

    // Cross-org revoke returns false; own-org revoke succeeds once.
    assert!(!store
        .revoke_token(other.org_id, token.token_id)
        .await
        .unwrap());
    assert!(store
        .revoke_token(acme.org_id, token.token_id)
        .await
        .unwrap());
    assert!(!store
        .revoke_token(acme.org_id, token.token_id)
        .await
        .unwrap());
    assert!(store
        .find_token(&hash)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some());

    store.touch_token(token.token_id).await.unwrap();
    let touched = store.find_token(&hash).await.unwrap().unwrap();
    assert!(touched.last_used_at.is_some());

    // Deleting the organization hides tokens/users immediately and cleans up
    // scim_users, unique user_names, and scim_tokens so the org_id and
    // user_name can be reused after the deletion job finishes.
    orgs.delete_organization(acme.org_id).await.unwrap();
    assert!(store.find_token(&hash).await.unwrap().is_none());
    assert!(store.list_tokens(acme.org_id).await.unwrap().is_empty());
    assert!(store
        .member_named(acme.org_id, "ada", true)
        .await
        .unwrap()
        .is_none());

    finish_due(&test.db, Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    orgs.create_organization_with_id(org_id, "Acme Again")
        .await
        .unwrap();
    store
        .create_user(org_id, &write("ada", None))
        .await
        .unwrap();

    test.drop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_cannot_lose_its_email_while_joining_another_org() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = Arc::new(MongoOrganizationStore::new(test.db.clone()));
    let store = Arc::new(MongoScimStore::new(test.db.clone()));
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let globex = orgs.create_organization("Globex").await.unwrap().org_id;

    for round in 0..5 {
        let email = format!("ann-{round}@example.com");
        let ann = store
            .create_user(acme, &write(&email, Some(&email)))
            .await
            .unwrap()
            .user_id;

        let mut remove = write(&format!("ann-{round}"), None);
        remove.account_email = AccountEmail::Require(None);

        let (s1, o1) = (store.clone(), orgs.clone());
        let (removed, joined) = tokio::join!(
            tokio::spawn(async move { s1.update_user(acme, ann, 1, &remove).await }),
            tokio::spawn(async move {
                o1.add_member(globex, ann, Role::Member, MemberStatus::Active)
                    .await
            }),
        );
        let removed = removed.unwrap();
        let joined = joined.unwrap();

        match (removed, joined) {
            (Ok(_), Err(_)) => {
                assert_eq!(orgs.get_user(ann).await.unwrap().email, None);
                assert!(orgs.get_membership(globex, ann).await.is_err());
            }
            (Err(ScimStoreError::Mutability(_)), Ok(_)) => {
                assert_eq!(
                    orgs.get_user(ann).await.unwrap().email.as_deref(),
                    Some(email.as_str())
                );
                assert!(orgs.get_membership(globex, ann).await.is_ok());
            }
            (r, j) => panic!("round {round}: unexpected outcome: removed={r:?}, joined={j:?}"),
        }
    }

    test.drop().await;
}

#[tokio::test]
async fn an_old_collision_does_not_block_other_changes() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    let ann = store
        .create_user(acme, &write("ann", Some("ann@example.com")))
        .await
        .unwrap()
        .user_id;
    let bob = store
        .create_user(acme, &write("bob", Some("bob@example.com")))
        .await
        .unwrap()
        .user_id;

    // Simulate legacy data where Ann's user_name already equals Bob's email.
    test.db
        .collection::<Document>("scim_users")
        .update_one(
            doc! { "_id": format!("{acme}:{ann}") },
            doc! { "$set": { "user_name": "bob@example.com", "user_name_key": "bob@example.com" } },
        )
        .await
        .unwrap();

    let mut next_ann = write("bob@example.com", Some("ann@example.com"));
    next_ann.active = Some(false);
    let updated = store.update_user(acme, ann, 1, &next_ann).await.unwrap();
    assert!(updated.deactivated);

    let mut next_bob = write("bob", Some("bob@example.com"));
    next_bob.active = Some(false);
    let updated = store.update_user(acme, bob, 1, &next_bob).await.unwrap();
    assert!(updated.deactivated);

    // A new collision is still refused.
    for colliding in [
        write("bob", Some("ann@example.com")),
        write("ann@example.com", Some("bob@example.com")),
    ] {
        let refused = store.update_user(acme, bob, 2, &colliding).await;
        assert!(
            matches!(refused, Err(ScimStoreError::Uniqueness(_))),
            "{refused:?}"
        );
    }

    test.drop().await;
}

#[tokio::test]
async fn deleted_org_hides_tokens_and_members_before_cleanup_job_runs() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    let ada = store
        .create_user(acme, &write("ada", Some("ada@acme.test")))
        .await
        .unwrap()
        .user_id;
    let hash = hash_scim_token("wsscim_orphan");
    store
        .create_token(&NewScimToken {
            org_id: acme,
            name: "entra".into(),
            provisioning_domain: "default".into(),
            read_only: false,
            created_by: None,
            expires_at: Utc::now() + Duration::days(1),
            token_hash: hash.clone(),
        })
        .await
        .unwrap();

    // Delete only the organization document directly to simulate the window
    // before Job::Organization cleans up scim_users and scim_tokens.
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(acme) })
        .await
        .unwrap();

    assert!(store.find_token(&hash).await.unwrap().is_none());
    assert!(store.list_tokens(acme).await.unwrap().is_empty());
    assert!(store.user_name(acme, ada).await.unwrap().is_none());
    assert!(store
        .member_named(acme, "ada", true)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .member_named(acme, "ada@acme.test", true)
        .await
        .unwrap()
        .is_none());
    assert!(!store.may_set_password(acme, ada).await.unwrap());
    assert!(store
        .get_user(acme, "default", ada)
        .await
        .unwrap()
        .is_none());
    assert!(store.list_users(acme, "default").await.unwrap().is_empty());

    test.drop().await;
}

#[tokio::test]
async fn scim_tokens_and_member_lookups_are_read_linearizable() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let ada = store
        .create_user(acme, &write("ada", Some("ada@acme.test")))
        .await
        .unwrap()
        .user_id;
    let hash = hash_scim_token("wsscim_linearizable");
    store
        .create_token(&NewScimToken {
            org_id: acme,
            name: "entra".into(),
            provisioning_domain: "default".into(),
            read_only: false,
            created_by: None,
            expires_at: Utc::now() + Duration::days(1),
            token_hash: hash.clone(),
        })
        .await
        .unwrap();

    test.sent.lock().unwrap().clear();
    assert!(store.find_token(&hash).await.unwrap().is_some());
    assert_eq!(
        store
            .member_named(acme, "ada@acme.test", true)
            .await
            .unwrap(),
        Some(ada)
    );
    assert_eq!(
        store.member_named(acme, "ada", false).await.unwrap(),
        Some(ada)
    );
    assert_eq!(
        store.user_name(acme, ada).await.unwrap().as_deref(),
        Some("ada")
    );
    let sent = test.sent.lock().unwrap().clone();
    let reads: Vec<(&str, &str)> = sent
        .iter()
        .filter(|event| event.command_name == "find")
        .map(|event| {
            let level = event
                .command
                .get_document("readConcern")
                .unwrap()
                .get_str("level")
                .unwrap();
            (event.command.get_str("find").unwrap(), level)
        })
        .filter(|(collection, _)| *collection != "unique")
        .collect();
    assert!(!reads.is_empty());
    assert!(
        reads.iter().all(|(_, level)| *level == "linearizable"),
        "{reads:?}"
    );

    // `may_set_password` confirms the snapshot linearizably against users,
    // organizations, and platform_admins.
    test.sent.lock().unwrap().clear();
    assert!(store.may_set_password(acme, ada).await.unwrap());
    let sent = test.sent.lock().unwrap().clone();
    let confirmed: Vec<&str> = sent
        .iter()
        .filter(|event| event.command_name == "find")
        .filter(|event| {
            event
                .command
                .get_document("readConcern")
                .ok()
                .and_then(|rc| rc.get_str("level").ok())
                == Some("linearizable")
        })
        .map(|event| event.command.get_str("find").unwrap())
        .collect();
    for expected in ["users", "organizations", "memberships", "platform_admins"] {
        assert!(
            confirmed.contains(&expected),
            "missing linearizable confirmation on {expected}: {confirmed:?}"
        );
    }

    // `list_tokens` uses a fail-closed inclusion projection excluding `_id` (token_hash).
    test.sent.lock().unwrap().clear();
    assert_eq!(store.list_tokens(acme).await.unwrap().len(), 1);
    let sent = test.sent.lock().unwrap().clone();
    let token_find = sent
        .iter()
        .find(|event| {
            event.command_name == "find"
                && event.command.get_str("find").ok() == Some("scim_tokens")
        })
        .expect("scim_tokens find command");
    let projection = token_find
        .command
        .get_document("projection")
        .expect("list_tokens must send an inclusion projection");
    assert_eq!(projection.get_i32("_id").ok(), Some(0));

    test.drop().await;
}

#[tokio::test]
async fn update_group_replaces_member_sets_and_adopts_non_scim_groups() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let groups = MongoGroupStore::new(test.db.clone());
    let store = MongoScimStore::new(test.db.clone());

    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let u1 = store
        .create_user(acme, &write("u1", Some("u1@acme.test")))
        .await
        .unwrap()
        .user_id;
    let u2 = store
        .create_user(acme, &write("u2", Some("u2@acme.test")))
        .await
        .unwrap()
        .user_id;
    let u3 = store
        .create_user(acme, &write("u3", Some("u3@acme.test")))
        .await
        .unwrap()
        .user_id;

    // Group created outside SCIM starts at revision 0 and can be adopted.
    let pre = groups.create_group(acme, "Ops", None).await.unwrap();
    groups
        .add_group_member(acme, pre.group_id, u1)
        .await
        .unwrap();
    groups
        .add_group_member(acme, pre.group_id, u2)
        .await
        .unwrap();

    let fetched = store
        .get_group(acme, "default", pre.group_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.revision, 0);
    assert_eq!(fetched.members.len(), 2);

    // Keep u2, remove u1, add u3 (diff without `$nin`).
    store
        .update_group(
            acme,
            pre.group_id,
            0,
            &GroupWrite {
                display_name: "Ops Team".into(),
                members: vec![u2, u3],
                domain: "default".into(),
                external_id: Some("ops-ext".into()),
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();

    // Owner group membership requires owner authority.
    let owner = orgs
        .upsert_user(Uuid::now_v7(), Some("owner-grp@example.com"), None)
        .await
        .unwrap();
    orgs.add_member(acme, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_group(
                acme,
                &GroupWrite {
                    display_name: "Owners".into(),
                    members: vec![owner.user_id],
                    domain: "default".into(),
                    external_id: None,
                    acting_as: Role::Admin,
                },
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let owners_group = store
        .create_group(
            acme,
            &GroupWrite {
                display_name: "Owners".into(),
                members: vec![owner.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Owner,
            },
        )
        .await
        .unwrap();
    // Admin may add/remove non-owners while keeping the owner untouched.
    store
        .update_group(
            acme,
            owners_group,
            1,
            &GroupWrite {
                display_name: "Core Owners".into(),
                members: vec![owner.user_id, u2],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    // Admin cannot remove the owner or delete the group while the owner is in it.
    assert!(matches!(
        store
            .update_group(
                acme,
                owners_group,
                2,
                &GroupWrite {
                    display_name: "Core Owners".into(),
                    members: vec![u2],
                    domain: "default".into(),
                    external_id: None,
                    acting_as: Role::Admin,
                },
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store.delete_group(acme, owners_group, Role::Admin).await,
        Err(ScimStoreError::OwnerProtected)
    ));
    store
        .update_group(
            acme,
            owners_group,
            2,
            &GroupWrite {
                display_name: "Core Owners".into(),
                members: vec![u2],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Owner,
            },
        )
        .await
        .unwrap();
    store
        .delete_group(acme, owners_group, Role::Admin)
        .await
        .unwrap();

    let updated = store
        .get_group(acme, "default", pre.group_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.revision, 1);
    assert_eq!(updated.name, "Ops Team");
    assert_eq!(updated.external_id.as_deref(), Some("ops-ext"));
    let ids: Vec<Uuid> = updated.members.iter().map(|m| m.user_id).collect();
    assert_eq!(ids, vec![u2, u3]);

    test.drop().await;
}

#[tokio::test]
async fn put_user_rejects_email_colliding_with_member_user_name() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let scim = MongoScimStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    let ada = Uuid::now_v7();
    let bob = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap();
    orgs.upsert_user(bob, Some("bob@acme.test"), Some("Bob"))
        .await
        .unwrap();
    orgs.add_member(acme, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    orgs.add_member(acme, bob, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Give Ada a distinct SCIM userName in Acme.
    let mut ada_write = write("shared-login@acme.test", Some("ada@acme.test"));
    ada_write.account_email = AccountEmail::Keep;
    scim.update_user(acme, ada, 0, &ada_write).await.unwrap();

    // Bob (member of Acme) must NOT be able to change his email to Ada's userName.
    let err = orgs
        .upsert_user(bob, Some("SHARED-LOGIN@acme.test"), Some("Bob"))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    // Ada herself CAN change her own email to match her own userName.
    orgs.upsert_user(ada, Some("shared-login@acme.test"), Some("Ada"))
        .await
        .unwrap();

    // Free the global account email while Ada's SCIM user_name claim still
    // exists in Acme, then remove the organization document directly (awaiting
    // cleanup). A stale user_name claim in that deleted organization does not
    // block Bob.
    orgs.upsert_user(ada, Some("ada-new@acme.test"), Some("Ada"))
        .await
        .unwrap();
    test.db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": bson_uuid(acme) })
        .await
        .unwrap();
    orgs.upsert_user(bob, Some("shared-login@acme.test"), Some("Bob"))
        .await
        .unwrap();

    test.drop().await;
}

#[tokio::test]
async fn delete_organization_removes_email_less_members_across_chunks() {
    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;

    let mut email_less = Vec::new();
    for _ in 0..15 {
        let user_id = Uuid::now_v7();
        orgs.upsert_user(user_id, None, Some("NoEmail"))
            .await
            .unwrap();
        orgs.add_member(acme, user_id, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
        email_less.push(user_id);
    }
    let mut with_email = Vec::new();
    for i in 0..5 {
        let user_id = Uuid::now_v7();
        orgs.upsert_user(user_id, Some(&format!("user{i}@acme.test")), Some("Named"))
            .await
            .unwrap();
        orgs.add_member(acme, user_id, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
        with_email.push(user_id);
    }

    orgs.delete_organization(acme).await.unwrap();

    for user_id in email_less {
        assert!(orgs.get_user(user_id).await.unwrap_err().is_not_found());
    }
    for user_id in with_email {
        orgs.get_user(user_id).await.unwrap();
        assert!(orgs
            .get_membership(acme, user_id)
            .await
            .unwrap_err()
            .is_not_found());
    }

    test.drop().await;
}

#[tokio::test]
async fn scim_delete_user_clears_keycloak_roles_and_keycloak_rename_bumps_scim_revision() {
    use hekatekey_identity::keycloak_storage::{KeycloakRole, KeycloakStore, RoleHolder};
    use hekatekey_mongodb::store::MongoKeycloakStore;

    let Some(test) = migrated().await else {
        return;
    };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let scim = MongoScimStore::new(test.db.clone());
    let kc = MongoKeycloakStore::new(test.db.clone());

    let org_a = orgs.create_organization("Org A").await.unwrap().org_id;
    let org_b = orgs.create_organization("Org B").await.unwrap().org_id;

    // 1. Multi-org user holding a Keycloak realm role in Org A is removed via
    // SCIM (account survives because of Org B). Rejoining Org A as a plain
    // member must NOT restore the previous Keycloak role.
    let created = scim
        .create_user(org_a, &write("alice", Some("alice@multi.test")))
        .await
        .unwrap();
    orgs.add_member(org_b, created.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let role_id = Uuid::now_v7();
    assert!(kc
        .create_role(
            org_a,
            &KeycloakRole {
                role_id,
                client_id: None,
                name: "kc-privileged".into(),
                description: None,
                attributes: json!({}),
            },
        )
        .await
        .unwrap());
    kc.set_role_mapping(org_a, RoleHolder::User(created.user_id), role_id, true)
        .await
        .unwrap();
    let before = kc.role_claims(org_a, created.user_id).await.unwrap();
    assert!(before.realm.iter().any(|r| r == "kc-privileged"));

    let deleted = scim.delete_user(org_a, created.user_id).await.unwrap();
    assert!(!deleted.account_deleted);

    orgs.add_member(org_a, created.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let after = kc.role_claims(org_a, created.user_id).await.unwrap();
    assert!(
        !after.realm.iter().any(|r| r == "kc-privileged"),
        "Keycloak role mappings must be removed on SCIM delete_user: {after:?}"
    );

    // 2. Keycloak rename_group must bump top-level scim_revision so a stale
    // SCIM If-Match update is rejected with RevisionMismatch.
    let group_id = scim
        .create_group(
            org_a,
            &GroupWrite {
                display_name: "InitialGroup".into(),
                members: vec![],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    let rev_before = scim
        .get_group(org_a, "default", group_id)
        .await
        .unwrap()
        .unwrap()
        .revision;
    assert_eq!(rev_before, 1);

    kc.rename_group(org_a, group_id, "RenamedViaKeycloak")
        .await
        .unwrap();

    let stale = scim
        .update_group(
            org_a,
            group_id,
            rev_before,
            &GroupWrite {
                display_name: "StaleOverwrite".into(),
                members: vec![],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await;
    assert!(
        matches!(stale, Err(ScimStoreError::RevisionMismatch)),
        "stale SCIM update after Keycloak rename_group must fail with RevisionMismatch: {stale:?}"
    );
    let current = scim
        .get_group(org_a, "default", group_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.name, "RenamedViaKeycloak");
    assert_eq!(current.revision, rev_before + 1);

    test.drop().await;
}
