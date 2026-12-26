//! The one user name a member has in an organization, and who it finds.

use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{ScimStoreError, UserWrite};
use uuid::Uuid;

use crate::MemberNameStores as Stores;

fn named(user_name: &str, email: Option<&str>) -> UserWrite {
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document: serde_json::Map::new(),
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        account_email: email.map(str::to_string),
        account_display_name: None,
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
