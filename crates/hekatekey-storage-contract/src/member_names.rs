//! The one user name a member has in an organization, and who it finds.

use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, UserWrite};
use uuid::Uuid;

use crate::MemberNameStores as Stores;

pub(crate) fn named(user_name: &str, email: Option<&str>) -> UserWrite {
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document: serde_json::Map::new(),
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

async fn organization(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

async fn create(stores: &Stores, org: Uuid, user_name: &str, email: Option<&str>) -> Uuid {
    let created = stores.scim.create_user(org, &named(user_name, email)).await;
    created.unwrap().user_id
}

async fn find(stores: &Stores, org: Uuid, name: &str, by_email: bool) -> Option<Uuid> {
    let key = user_name_key(name).unwrap();
    stores.scim.member_named(org, &key, by_email).await.unwrap()
}

pub async fn a_member_is_found_by_user_name_or_email_in_the_organization_only(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let ada = create(stores, acme, "Ada", Some("ada@acme.test")).await;
    let other = create(stores, globex, "ada", None).await;

    assert_eq!(find(stores, acme, "ADA", true).await, Some(ada));
    assert_eq!(find(stores, acme, "ada", false).await, Some(ada));
    assert_eq!(find(stores, acme, "Ada@Acme.test", true).await, Some(ada));
    assert_eq!(find(stores, acme, "ada@acme.test", false).await, None);
    assert_eq!(find(stores, acme, "nobody", true).await, None);
    assert_eq!(find(stores, globex, "ada", true).await, Some(other));
    assert_eq!(find(stores, globex, "ada@acme.test", true).await, None);

    let name = |org, id| stores.scim.user_name(org, id);
    assert_eq!(name(acme, ada).await.unwrap().as_deref(), Some("Ada"));
    assert_eq!(name(globex, ada).await.unwrap(), None);
}

pub async fn a_member_without_a_user_name_goes_by_the_email(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    let bob = Uuid::now_v7();
    let email = Some("bob@acme.test");
    stores.orgs.upsert_user(bob, email, None).await.unwrap();
    assert_eq!(find(stores, acme, "bob@acme.test", true).await, None);
    let join = stores
        .orgs
        .add_member(acme, bob, Role::Member, MemberStatus::Active);
    join.await.unwrap();

    assert_eq!(stores.scim.user_name(acme, bob).await.unwrap(), None);
    for by_email in [true, false] {
        let found = find(stores, acme, "Bob@acme.test", by_email).await;
        assert_eq!(found, Some(bob), "by_email: {by_email}");
    }
}

pub async fn a_name_and_an_email_never_name_two_members(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    create(stores, acme, "ada", Some("ada@acme.test")).await;
    create(stores, acme, "bob@corp.test", None).await;
    for (user_name, email) in [
        ("ADA", None),
        ("ada@acme.test", None),
        ("carol", Some("bob@corp.test")),
    ] {
        let write = named(user_name, email);
        let refused = stores.scim.create_user(acme, &write).await;
        assert!(
            matches!(refused, Err(ScimStoreError::Uniqueness(_))),
            "{user_name} {email:?}: {refused:?}"
        );
    }

    // Nor by joining with an email that is a name here.
    let outsider = Uuid::now_v7();
    let email = Some("bob@corp.test");
    stores
        .orgs
        .upsert_user(outsider, email, None)
        .await
        .unwrap();
    let joined = stores
        .orgs
        .add_member(acme, outsider, Role::Member, MemberStatus::Active);
    assert!(joined.await.is_err());
    assert!(stores.orgs.get_membership(acme, outsider).await.is_err());
}

pub async fn a_user_without_an_email_goes_with_the_membership(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    let ada = create(stores, acme, "ada", None).await;
    assert_eq!(stores.orgs.get_user(ada).await.unwrap().email, None);
    stores.orgs.remove_member(acme, ada).await.unwrap();
    let gone = stores.orgs.get_user(ada).await;
    assert_eq!(gone.unwrap_err().status_code(), 404);
    // The name is free again.
    let next = create(stores, acme, "ada", None).await;
    assert_eq!(find(stores, acme, "ada", true).await, Some(next));
}

pub async fn an_account_shared_with_another_organization_keeps_its_email(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let ada = create(stores, acme, "ada", Some("ada@acme.test")).await;
    create(stores, globex, "bob", Some("bob@globex.test")).await;
    let email = async || stores.orgs.get_user(ada).await.unwrap().email;
    let revision = async || {
        let record = stores.scim.get_user(acme, "default", ada).await;
        record.unwrap().unwrap().revision
    };
    let update = async |user_name: &str, email: AccountEmail| {
        let mut write = named(user_name, None);
        write.account_email = email;
        let at = revision().await;
        stores.scim.update_user(acme, ada, at, &write).await
    };
    let new = || Some("new@acme.test".to_string());

    // An address is only ever its owner's name, wherever the owner is.
    let refused = update("bob@globex.test", AccountEmail::Keep).await;
    assert!(
        matches!(refused, Err(ScimStoreError::Uniqueness(_))),
        "{refused:?}"
    );

    let join = stores
        .orgs
        .add_member(globex, ada, Role::Member, MemberStatus::Active);
    join.await.unwrap();
    for wanted in [new(), None] {
        let refused = update("renamed", AccountEmail::Require(wanted.clone())).await;
        assert!(
            matches!(refused, Err(ScimStoreError::Mutability(_))),
            "{refused:?}"
        );
        let name = stores.scim.user_name(acme, ada).await.unwrap();
        assert_eq!(name.as_deref(), Some("ada"), "nothing was changed");
        update("ada", AccountEmail::Set(wanted)).await.unwrap();
        assert_eq!(email().await.as_deref(), Some("ada@acme.test"));
    }
    // The email it already has is no change.
    let same = AccountEmail::Require(Some("Ada@acme.test".into()));
    update("ada", same).await.unwrap();

    stores.orgs.remove_member(globex, ada).await.unwrap();
    update("ada", AccountEmail::Require(new())).await.unwrap();
    update("ada", AccountEmail::Keep).await.unwrap();
    assert_eq!(email().await, new());
    update("ada", AccountEmail::Require(None)).await.unwrap();
    assert_eq!(email().await, None);
}

pub async fn an_owners_email_and_password_are_changed_by_owners_only(stores: &Stores) {
    let acme = organization(stores, "Acme").await;
    let ada = create(stores, acme, "ada", Some("ada@acme.test")).await;
    let promote = stores.orgs.change_member_role(acme, ada, Role::Owner);
    promote.await.unwrap();
    let email = |address: &str| Some(address.to_string());
    let write = |acting_as, account_email, password_hash: Option<&str>| {
        let write = UserWrite {
            account_email,
            password_hash: password_hash.map(str::to_string),
            acting_as,
            ..named("ada", None)
        };
        async move {
            let record = stores.scim.get_user(acme, "default", ada).await;
            let revision = record.unwrap().unwrap().revision;
            stores.scim.update_user(acme, ada, revision, &write).await
        }
    };
    let account = || async {
        let user = stores.orgs.get_user(ada).await.unwrap();
        let password = stores.credentials.get_password_hash(ada).await.ok();
        (user.email, password)
    };

    let kept = (email("ada@acme.test"), None);
    let left = AccountEmail::Set(email("other@acme.test"));
    write(Role::Admin, left, None).await.unwrap();
    assert_eq!(account().await, kept);
    let required = AccountEmail::Require(email("other@acme.test"));
    for (account_email, password) in [(required, None), (AccountEmail::Keep, Some("hash"))] {
        let refused = write(Role::Admin, account_email, password).await;
        assert!(
            matches!(refused, Err(ScimStoreError::Mutability(_))),
            "{refused:?}"
        );
        assert_eq!(account().await, kept);
    }

    for (acting_as, address, hash) in [
        (Role::Owner, "ada@acme.example", "one"),
        (Role::SuperAdmin, "ada@acme.invalid", "two"),
    ] {
        let account_email = AccountEmail::Require(email(address));
        write(acting_as, account_email, Some(hash)).await.unwrap();
        assert_eq!(account().await, (email(address), email(hash)));
    }
}

pub async fn a_password_only_its_organization_may_set_is_replaced_with_its_history(
    stores: &Stores,
) {
    let acme = organization(stores, "Acme").await;
    let ada = create(stores, acme, "ada", Some("ada@acme.test")).await;
    let may = |org| stores.scim.may_set_password(org, ada);
    assert!(may(acme).await.unwrap());

    let set = |org, hash: &'static str| async move {
        let record = stores.scim.get_user(org, "default", ada).await;
        let revision = record.unwrap().unwrap().revision;
        let write = UserWrite {
            password_hash: Some(hash.into()),
            keep_passwords: 2,
            ..named("ada", Some("ada@acme.test"))
        };
        stores.scim.update_user(org, ada, revision, &write).await
    };
    let kept = || async {
        let kept = stores.credentials.previous_passwords(ada).await.unwrap();
        let hashes: Vec<String> = kept.into_iter().map(|p| p.password_hash).collect();
        hashes
    };
    for hash in ["one", "two"] {
        assert!(set(acme, hash).await.unwrap().password_changed);
    }
    assert_eq!(kept().await, ["one"]);

    // Once another organization relies on the account, a refused write
    // leaves the password and its history as they were.
    let globex = organization(stores, "Globex").await;
    let join = stores
        .orgs
        .add_member(globex, ada, Role::Member, MemberStatus::Active);
    join.await.unwrap();
    for org in [acme, globex] {
        assert!(!may(org).await.unwrap());
        let refused = set(org, "three").await;
        assert!(matches!(refused, Err(ScimStoreError::Mutability(_))));
    }
    assert_eq!(kept().await, ["one"]);
    let current = stores.credentials.get_password_hash(ada).await.unwrap();
    assert_eq!(current, "two");
}
