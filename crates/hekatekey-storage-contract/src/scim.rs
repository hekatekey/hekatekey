//! SCIM provisioning: the revision guard on read-modify-write, organization
//! scoping, owner protection, account linking and deletion.

use chrono::{Duration, Utc};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::{fold, user_name_key};
use hekatekey_identity::scim::store::{
    GroupHint, GroupWrite, ProvisionedUser, ScimStoreError, ScimUserRecord, UserHint, UserWrite,
};
use hekatekey_identity::scim::token::{hash_scim_token, NewScimToken};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::Stores;

fn write(user_name: &str, email: &str) -> UserWrite {
    let mut document = Map::new();
    document.insert("emails".into(), json!([{ "value": email }]));
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document,
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        account_email: Some(email.into()),
        account_display_name: None,
    }
}

pub async fn writes_check_the_revision_and_stay_in_their_organization(stores: &Stores) {
    let orgs = &stores.orgs;
    let store = &stores.scim;
    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();

    let created = store
        .create_user(acme.org_id, &write("ann", "ann@example.com"))
        .await
        .unwrap();
    assert!(created.account_created);
    let record = store
        .get_user(acme.org_id, "default", created.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.revision, 1);
    assert_eq!(record.role, Role::Member);
    assert_eq!(record.status, MemberStatus::Active);

    let mut next = write("ann", "ann@example.com");
    next.document
        .insert("title".into(), Value::String("Guide".into()));
    store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await
        .unwrap();
    // A writer that read revision 1 lost the race.
    let stale = store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await;
    assert!(
        matches!(stale, Err(ScimStoreError::RevisionMismatch)),
        "{stale:?}"
    );

    // Another organization neither sees nor touches the user.
    assert!(store
        .get_user(other.org_id, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
    let foreign = store
        .update_user(other.org_id, created.user_id, 2, &next)
        .await;
    assert!(
        matches!(foreign, Err(ScimStoreError::NotFound)),
        "{foreign:?}"
    );
    let foreign = store.delete_user(other.org_id, created.user_id).await;
    assert!(
        matches!(foreign, Err(ScimStoreError::NotFound)),
        "{foreign:?}"
    );
    assert!(store
        .list_users(other.org_id, "default")
        .await
        .unwrap()
        .is_empty());

    // Groups too.
    let group = store
        .create_group(
            acme.org_id,
            &GroupWrite {
                display_name: "Guides".into(),
                members: vec![created.user_id],
                domain: "default".into(),
                external_id: None,
            },
        )
        .await
        .unwrap();
    assert!(store
        .get_group(other.org_id, "default", group)
        .await
        .unwrap()
        .is_none());
    let foreign = store
        .create_group(
            other.org_id,
            &GroupWrite {
                display_name: "Stolen".into(),
                members: vec![created.user_id],
                domain: "default".into(),
                external_id: None,
            },
        )
        .await;
    assert!(
        matches!(foreign, Err(ScimStoreError::InvalidValue(_))),
        "{foreign:?}"
    );

    // Removing the membership another way takes the SCIM rows with it.
    orgs.remove_member(acme.org_id, created.user_id)
        .await
        .unwrap();
    assert!(store
        .get_user(acme.org_id, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
}

pub async fn owners_are_protected_and_linked_accounts_survive_deletion(stores: &Stores) {
    let orgs = &stores.orgs;
    let store = &stores.scim;
    let acme = orgs.create_organization("Acme").await.unwrap();
    let owner = orgs
        .upsert_user(Uuid::now_v7(), "owner@example.com", None)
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

    // Linking the owner keeps them owner; demoting or deactivating is refused.
    let linked = store
        .create_user(acme.org_id, &write("boss", "OWNER@example.com"))
        .await
        .unwrap();
    assert_eq!(linked.user_id, owner.user_id);
    assert!(!linked.account_created);
    let mut demote = write("boss", "owner@example.com");
    demote.role = Some(Role::Member);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &demote)
            .await,
        Err(ScimStoreError::Forbidden(_))
    ));
    let mut deactivate = write("boss", "owner@example.com");
    deactivate.active = Some(false);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &deactivate)
            .await,
        Err(ScimStoreError::Forbidden(_))
    ));
    assert!(matches!(
        store.delete_user(acme.org_id, owner.user_id).await,
        Err(ScimStoreError::Forbidden(_))
    ));
    let mut promote = write("cat", "cat@example.com");
    promote.role = Some(Role::Owner);
    assert!(matches!(
        store.create_user(acme.org_id, &promote).await,
        Err(ScimStoreError::Forbidden(_))
    ));

    // A linked account is never deleted with its membership.
    let other = orgs.create_organization("Other").await.unwrap();
    let linked_elsewhere = store
        .create_user(other.org_id, &write("o", "owner@example.com"))
        .await
        .unwrap();
    assert!(!linked_elsewhere.account_created);
    let deleted = store
        .delete_user(other.org_id, owner.user_id)
        .await
        .unwrap();
    assert!(!deleted.account_deleted);
    assert!(orgs.get_user(owner.user_id).await.is_ok());
}

pub async fn tokens_are_found_by_hash_and_revoked_per_organization(stores: &Stores) {
    let orgs = &stores.orgs;
    let store = &stores.scim;
    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();
    let token = store
        .create_token(&NewScimToken {
            org_id: acme.org_id,
            name: "entra".into(),
            provisioning_domain: "entra".into(),
            read_only: false,
            created_by: None,
            expires_at: Utc::now() + Duration::days(1),
            token_hash: hash_scim_token("wsscim_x"),
        })
        .await
        .unwrap();
    let found = store
        .find_token(&hash_scim_token("wsscim_x"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.token_id, token.token_id);
    assert!(store
        .find_token(&hash_scim_token("wsscim_y"))
        .await
        .unwrap()
        .is_none());
    // Another organization cannot revoke it.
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
    let found = store
        .find_token(&hash_scim_token("wsscim_x"))
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some());
    store.touch_token(token.token_id).await.unwrap();
}

fn group(name: &str, members: &[Uuid]) -> GroupWrite {
    GroupWrite {
        display_name: name.into(),
        members: members.to_vec(),
        domain: "default".into(),
        external_id: None,
    }
}

async fn account(stores: &Stores, email: &str) -> Uuid {
    let id = Uuid::now_v7();
    stores.orgs.upsert_user(id, email, None).await.unwrap();
    id
}

async fn provisioned(stores: &Stores, org: Uuid, name: &str) -> Uuid {
    let write = write(name, &format!("{name}@example.com"));
    stores.scim.create_user(org, &write).await.unwrap().user_id
}

async fn record(stores: &Stores, org: Uuid, user: Uuid) -> ScimUserRecord {
    let found = stores.scim.get_user(org, "default", user).await.unwrap();
    found.expect("a member")
}

/// A `userName` is unique in its organization, also against the account
/// email of a member nobody provisioned, and is free again afterwards.
pub async fn user_names_are_unique_in_their_organization(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let other = stores.orgs.create_organization("Other").await.unwrap();
    let ann = provisioned(stores, acme.org_id, "ann").await;
    let taken = |r: Result<_, ScimStoreError>| matches!(r, Err(ScimStoreError::Uniqueness(_)));

    let same = write("ANN", "second@example.com");
    assert!(taken(store.create_user(acme.org_id, &same).await.map(drop)));
    store.create_user(other.org_id, &same).await.unwrap();
    // The email is of a User already.
    let again = write("other", "Ann@example.com");
    assert!(taken(
        store.create_user(acme.org_id, &again).await.map(drop)
    ));

    let plain = account(stores, "plain@example.com").await;
    let (role, active) = (Role::Member, MemberStatus::Active);
    let joined = stores.orgs.add_member(acme.org_id, plain, role, active);
    joined.await.unwrap();
    let as_plain = write("plain@example.com", "third@example.com");
    let refused = store.create_user(acme.org_id, &as_plain).await;
    assert!(taken(refused.map(drop)));
    let rename = write("plain@example.com", "ann@example.com");
    let refused = store.update_user(acme.org_id, ann, 1, &rename).await;
    assert!(taken(refused.map(drop)));
    // A member nobody provisioned has no revision, and gets one.
    let found = record(stores, acme.org_id, plain).await;
    assert_eq!((found.revision, found.provisioned.is_none()), (0, true));
    let write_plain = write("plain@example.com", "plain@example.com");
    let updated = store.update_user(acme.org_id, plain, 0, &write_plain);
    updated.await.unwrap();
    assert_eq!(record(stores, acme.org_id, plain).await.revision, 1);

    // Renamed, the old name is free.
    let rename = write("anna", "ann@example.com");
    store
        .update_user(acme.org_id, ann, 1, &rename)
        .await
        .unwrap();
    provisioned(stores, acme.org_id, "ann2").await;
    let reuse = write("ann", "fourth@example.com");
    store.create_user(acme.org_id, &reuse).await.unwrap();
}

/// Only an account the organization made, and that is a member nowhere else,
/// is its to change: email, name, password, and deletion.
pub async fn an_organization_manages_only_the_accounts_it_made(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let other = stores.orgs.create_organization("Other").await.unwrap();
    account(stores, "taken@example.com").await;
    let mut new = write("ann", "ann@example.com");
    new.password_hash = Some("hash-1".into());
    new.account_display_name = Some("Ann".into());
    new.external_id = Some("e-1".into());
    new.active = Some(false);
    let ann = store.create_user(acme.org_id, &new).await.unwrap().user_id;
    let found = record(stores, acme.org_id, ann).await;
    assert!(found.suspended_at.is_some());
    assert_eq!(found.external_id.as_deref(), Some("e-1"));
    assert_eq!(found.display_name.as_deref(), Some("Ann"));
    let ProvisionedUser { owns_account, .. } = found.provisioned.unwrap();
    assert!(owns_account);
    // Another provisioning domain has no id for it.
    let theirs = store.get_user(acme.org_id, "entra", ann).await.unwrap();
    assert_eq!(theirs.unwrap().external_id, None);

    let mut change = write("ann", "ann.new@example.com");
    change.active = Some(true);
    change.role = Some(Role::Admin);
    change.password_hash = Some("hash-2".into());
    let done = store.update_user(acme.org_id, ann, 1, &change).await;
    let done = done.unwrap();
    assert!(done.reactivated && done.password_changed && done.role_changed);
    assert!(!done.deactivated);
    let found = record(stores, acme.org_id, ann).await;
    assert_eq!(found.email, "ann.new@example.com");
    assert_eq!((found.role, found.revision), (Role::Admin, 2));
    assert_eq!((found.display_name, found.external_id), (None, None));
    let refused = write("ann", "TAKEN@example.com");
    let refused = store.update_user(acme.org_id, ann, 2, &refused).await;
    assert!(
        matches!(refused, Err(ScimStoreError::Uniqueness(_))),
        "{refused:?}"
    );

    // Once it belongs elsewhere too, it is not Acme's alone.
    let link = write("ann", "ann.new@example.com");
    store.create_user(other.org_id, &link).await.unwrap();
    let mut change = write("ann", "stolen@example.com");
    store
        .update_user(acme.org_id, ann, 2, &change)
        .await
        .unwrap();
    let email = stores.orgs.get_user(ann).await.unwrap().email;
    assert_eq!(email, "ann.new@example.com");
    change.password_hash = Some("hash-3".into());
    let refused = store.update_user(acme.org_id, ann, 3, &change).await;
    assert!(
        matches!(refused, Err(ScimStoreError::Mutability(_))),
        "{refused:?}"
    );
    let kept = store.delete_user(acme.org_id, ann).await.unwrap();
    assert!(!kept.account_deleted);
    assert!(stores.orgs.get_user(ann).await.is_ok());
}

/// Deleting an account takes everything of it along, and frees its email.
pub async fn deleting_a_provisioned_user_deletes_the_account(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let org = acme.org_id;
    let mut new = write("ann", "ann@example.com");
    new.password_hash = Some("not-a-hash".into());
    let ann = store.create_user(org, &new).await.unwrap().user_id;
    let bob = provisioned(stores, org, "bob").await;
    let guides = group("Guides", &[ann, bob]);
    let guides = store.create_group(org, &guides).await.unwrap();
    let session = stores
        .sessions
        .create_session(ann, org, Duration::hours(1), None, None);
    let session = session.await.unwrap().session_id;

    let deleted = store.delete_user(org, ann).await.unwrap();
    assert!(deleted.account_deleted);
    assert!(stores.orgs.get_user(ann).await.is_err());
    assert!(stores.sessions.get_session(session).await.is_err());
    let found = store.get_group(org, "default", guides).await.unwrap();
    let members: Vec<Uuid> = found.unwrap().members.iter().map(|m| m.user_id).collect();
    assert_eq!(members, [bob]);
    let gone = store.delete_user(org, ann).await;
    assert!(matches!(gone, Err(ScimStoreError::NotFound)), "{gone:?}");

    let again = write("ann", "ann@example.com");
    let again = store.create_user(org, &again).await.unwrap();
    assert!(again.account_created);
    assert_ne!(again.user_id, ann);
    assert!(record(stores, org, again.user_id).await.groups.is_empty());
}

/// Groups: names, members, order, the revision, and sub-groups.
pub async fn groups_are_replaced_whole_and_guarded(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let org = acme.org_id;
    let ann = provisioned(stores, org, "ann").await;
    let bob = provisioned(stores, org, "bob").await;
    let cat = provisioned(stores, org, "cat").await;
    let mut new = group("Guides", &[ann, bob, ann]);
    new.external_id = Some("g-1".into());
    let guides = store.create_group(org, &new).await.unwrap();
    let found = store.get_group(org, "default", guides).await.unwrap();
    let found = found.unwrap();
    assert_eq!((found.revision, found.members.len()), (1, 2));
    assert_eq!(found.external_id.as_deref(), Some("g-1"));
    let same = store.create_group(org, &group("GUIDES", &[])).await;
    assert!(
        matches!(same, Err(ScimStoreError::Uniqueness(_))),
        "{same:?}"
    );

    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let change = group("Leaders", &[cat, bob]);
    store.update_group(org, guides, 1, &change).await.unwrap();
    let stale = store.update_group(org, guides, 1, &change).await;
    assert!(
        matches!(stale, Err(ScimStoreError::RevisionMismatch)),
        "{stale:?}"
    );
    let found = store.get_group(org, "default", guides).await.unwrap();
    let found = found.unwrap();
    assert_eq!((found.name.as_str(), found.revision), ("Leaders", 2));
    assert_eq!(found.external_id, None);
    // Bob was there before.
    let members: Vec<&str> = found.members.iter().map(|m| m.display.as_str()).collect();
    assert_eq!(members, ["bob", "cat"]);
    assert!(record(stores, org, ann).await.groups.is_empty());
    let of_cat = record(stores, org, cat).await.groups;
    assert_eq!(of_cat, [(guides, "Leaders".to_string())]);
    let listed = store.list_users(org, "default").await.unwrap();
    let listed: Vec<usize> = listed.iter().map(|u| u.groups.len()).collect();
    assert_eq!(listed, [0, 1, 1]);
    // The same groups outside SCIM.
    let of_cat = stores.groups.list_groups_for_user(org, cat).await.unwrap();
    assert_eq!(of_cat.len(), 1);

    // One made outside SCIM is there too, at revision 0.
    let child = stores.groups.create_group(org, "Child", Some(guides)).await;
    let child = child.unwrap().group_id;
    let refused = store.delete_group(org, guides).await;
    assert!(
        matches!(refused, Err(ScimStoreError::Conflict(_))),
        "{refused:?}"
    );
    let groups = store.list_groups(org, "default").await.unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!((groups[1].group_id, groups[1].revision), (child, 0));
    store.delete_group(org, child).await.unwrap();
    store.delete_group(org, guides).await.unwrap();
    let gone = store.delete_group(org, guides).await;
    assert!(matches!(gone, Err(ScimStoreError::NotFound)), "{gone:?}");
    assert!(record(stores, org, cat).await.groups.is_empty());
}

/// Of concurrent writes based on one revision, one wins; and of concurrent
/// creations with one name, one is made.
pub async fn concurrent_scim_writes_do_not_overwrite_each_other(stores: &Stores) {
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let org = acme.org_id;
    let ann = provisioned(stores, org, "ann").await;
    let race = |n: usize| {
        let store = stores.scim.clone();
        tokio::spawn(async move {
            let mut change = write("ann", "ann@example.com");
            change.document.insert("title".into(), json!(n));
            let updated = store.update_user(org, ann, 1, &change).await.is_ok();
            let new = write("new", &format!("new{n}@example.com"));
            let created = store.create_user(org, &new).await.is_ok();
            (updated, created)
        })
    };
    let mut won = (0, 0);
    for task in (0..6).map(race).collect::<Vec<_>>() {
        let (updated, created) = task.await.unwrap();
        won.0 += usize::from(updated);
        won.1 += usize::from(created);
    }
    assert_eq!(won, (1, 1));
    assert_eq!(record(stores, org, ann).await.revision, 2);
}

/// Tokens are listed newest first, and gone with their organization.
pub async fn scim_tokens_are_listed_and_go_with_their_organization(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let new = |name: &str| NewScimToken {
        org_id: acme.org_id,
        name: name.into(),
        provisioning_domain: "default".into(),
        read_only: true,
        created_by: None,
        expires_at: Utc::now() + Duration::days(1),
        token_hash: hash_scim_token(name),
    };
    let first = store.create_token(&new("first")).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    store.create_token(&new("second")).await.unwrap();
    store.touch_token(first.token_id).await.unwrap();
    let listed = store.list_tokens(acme.org_id).await.unwrap();
    let names: Vec<&str> = listed.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["second", "first"]);
    assert!(listed[1].last_used_at.is_some());
    assert!(listed[0].last_used_at.is_none());

    stores.orgs.delete_organization(acme.org_id).await.unwrap();
    let gone = store.find_token(&hash_scim_token("first")).await.unwrap();
    assert!(gone.is_none());
    assert!(store.list_tokens(acme.org_id).await.unwrap().is_empty());
}

/// Finding by name or id gives what filtering the whole list gives.
pub async fn finding_users_and_groups_agrees_with_listing_them(stores: &Stores) {
    let store = &stores.scim;
    let acme = stores.orgs.create_organization("Acme").await.unwrap();
    let org = acme.org_id;
    let ann = provisioned(stores, org, "Ann").await;
    provisioned(stores, org, "bob").await;
    let join = |id| {
        let (role, active) = (Role::Member, MemberStatus::Active);
        stores.orgs.add_member(org, id, role, active)
    };
    join(account(stores, "Plain@example.com").await)
        .await
        .unwrap();
    // An account, but not a member.
    account(stores, "outside@example.com").await;
    let check = |name: &'static str, count: usize| async move {
        let matches = |u: &ScimUserRecord| {
            let of = u.provisioned.as_ref().map_or(&u.email, |p| &p.user_name);
            fold(of, false) == fold(name, false)
        };
        let listed = store.list_users(org, "default").await.unwrap();
        let listed: Vec<_> = listed.into_iter().filter(matches).collect();
        let hint = UserHint::UserName(name.into());
        let found = store.find_users(org, "default", &hint).await.unwrap();
        let found: Vec<_> = found.into_iter().filter(matches).collect();
        assert_eq!(listed.len(), count, "{name}");
        assert_eq!(found, listed, "{name}");
    };
    check("ANN", 1).await;
    check("\u{FF22}ob", 1).await;
    check("ann@example.com", 0).await;
    check("PLAIN@example.com", 1).await;
    check("outside@example.com", 0).await;
    check(" ", 0).await;
    // Fullwidth in the account's own email.
    join(account(stores, "\u{FF57}ide@example.com").await)
        .await
        .unwrap();
    check("wide@example.com", 1).await;
    check("ann", 1).await;

    let by_id = |id| async move {
        let found = store.find_users(org, "default", &UserHint::Id(id)).await;
        found.unwrap().iter().filter(|u| u.user_id == id).count()
    };
    assert_eq!((by_id(ann).await, by_id(Uuid::now_v7()).await), (1, 0));

    let guides = group("Guides", &[ann]);
    let guides = store.create_group(org, &guides).await.unwrap();
    store.create_group(org, &group("Other", &[])).await.unwrap();
    for hint in [
        GroupHint::DisplayName("GUIDES".into()),
        GroupHint::Id(guides),
    ] {
        let mut found = store.find_groups(org, "default", &hint).await.unwrap();
        found.retain(|g| g.group_id == guides);
        assert_eq!(found[0].members.len(), 1);
    }
}
