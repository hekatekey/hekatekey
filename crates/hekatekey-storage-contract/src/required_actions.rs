//! The actions realms demand of their members.

use hekatekey_identity::required_actions::{RealmAction, RealmActions, RequiredAction};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_identity::storage::NewAccount;
use uuid::Uuid;
use RequiredAction::*;

use crate::RequiredActionStores as Stores;

async fn organization(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

async fn join(stores: &Stores, org: Uuid, user: Uuid) {
    let joined = stores
        .orgs
        .add_member(org, user, Role::Member, MemberStatus::Active);
    joined.await.unwrap();
}

async fn user(stores: &Stores, email: &str) -> Uuid {
    let account = NewAccount {
        email,
        display_name: None,
        password_hash: "unused",
    };
    let created = stores
        .provisioner
        .create_account_with_organization(account, "Home", None);
    created.await.unwrap().0.user_id
}

async fn demanded(stores: &Stores, org: Uuid, user: Uuid) -> Vec<RequiredAction> {
    let found = stores.required_actions.demanded(org, &[user]).await;
    let mut actions = found.unwrap().remove(&user).unwrap_or_default();
    actions.sort_by_key(|action| action.alias());
    actions
}

/// `action`, enabled and a default.
fn default(action: RequiredAction) -> RealmAction {
    RealmAction {
        enabled: true,
        default_action: true,
        ..RealmAction::initial(action)
    }
}

pub async fn a_realm_keeps_what_it_changed_of_its_actions(stores: &Stores) {
    let store = &stores.required_actions;
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    assert!(store.realm_actions(acme).await.unwrap().is_empty());
    let mut terms = default(TermsAndConditions);
    terms.name = "House rules".into();
    let password = RealmAction {
        enabled: false,
        priority: -3,
        ..RealmAction::initial(UpdatePassword)
    };
    let both = [terms.clone(), password.clone()];
    assert!(store.set_realm_actions(acme, &[], &both).await.unwrap());
    // Whoever did not see that changes nothing.
    let late = [RealmAction::initial(VerifyEmail), terms.clone()];
    assert!(!store.set_realm_actions(acme, &[], &late).await.unwrap());
    assert!(!store
        .set_realm_actions(acme, &both[..1], &late)
        .await
        .unwrap());
    terms.default_action = false;
    let again = std::slice::from_ref(&terms);
    let seen = store.realm_actions(acme).await.unwrap();
    assert_eq!(seen.len(), 2);
    assert!(store.set_realm_actions(acme, &seen, again).await.unwrap());
    let old = store.set_realm_actions(acme, &seen, &late);
    assert!(!old.await.unwrap());
    let stored = RealmActions::new(store.realm_actions(acme).await.unwrap());
    assert_eq!(stored.get(TermsAndConditions), &terms);
    assert_eq!(stored.get(UpdatePassword), &password);
    assert!(store.realm_actions(globex).await.unwrap().is_empty());
    let nowhere = store.set_realm_actions(Uuid::now_v7(), &[], &both).await;
    assert_eq!(nowhere.unwrap_err().status_code(), 404);
}

pub async fn an_action_is_demanded_and_done_in_one_realm(stores: &Stores) {
    let store = &stores.required_actions;
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let ada = user(stores, "ada@example.com").await;
    let bob = user(stores, "bob@example.com").await;
    join(stores, acme, ada).await;
    join(stores, globex, ada).await;
    join(stores, acme, bob).await;

    let both = [UpdatePassword, UpdatePassword, ConfigureTotp];
    let added = store.change_demanded(acme, ada, &both, &[]).await.unwrap();
    assert_eq!(added.len(), 2);
    // Asked again, nothing is new.
    let added = store.change_demanded(acme, ada, &both, &[]).await.unwrap();
    assert!(added.is_empty());
    let there = store.change_demanded(globex, ada, &[UpdatePassword], &[]);
    assert_eq!(there.await.unwrap(), [UpdatePassword]);
    assert_eq!(
        demanded(stores, acme, ada).await,
        [ConfigureTotp, UpdatePassword]
    );
    assert!(demanded(stores, acme, bob).await.is_empty());
    let found = store.demanded(acme, &[ada, bob]).await.unwrap();
    assert_eq!(found.get(&ada).map(Vec::len), Some(2));

    assert!(store.completed(acme, ada, UpdatePassword).await.unwrap());
    assert!(!store.completed(acme, ada, UpdatePassword).await.unwrap());
    assert_eq!(demanded(stores, acme, ada).await, [ConfigureTotp]);
    assert_eq!(demanded(stores, globex, ada).await, [UpdatePassword]);

    let changed = store.change_demanded(acme, ada, &[VerifyEmail], &[ConfigureTotp]);
    assert_eq!(changed.await.unwrap(), [VerifyEmail]);
    assert_eq!(demanded(stores, acme, ada).await, [VerifyEmail]);

    // Only of members, and gone with the membership.
    let outside = store.change_demanded(globex, bob, &[VerifyEmail], &[]);
    assert_eq!(outside.await.unwrap_err().status_code(), 404);
    stores.orgs.remove_member(acme, ada).await.unwrap();
    join(stores, acme, ada).await;
    assert!(demanded(stores, acme, ada).await.is_empty());
    assert_eq!(demanded(stores, globex, ada).await, [UpdatePassword]);
}

pub async fn new_members_have_the_default_actions(stores: &Stores) {
    let store = &stores.required_actions;
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let before = user(stores, "before@example.com").await;
    join(stores, acme, before).await;
    let disabled = RealmAction {
        enabled: false,
        ..default(VerifyEmail)
    };
    let actions = [default(TermsAndConditions), disabled];
    assert!(store.set_realm_actions(acme, &[], &actions).await.unwrap());

    let ada = user(stores, "ada@example.com").await;
    join(stores, acme, ada).await;
    join(stores, globex, ada).await;
    let mut write = UserWrite {
        user_name: "bob".into(),
        user_name_key: user_name_key("bob").unwrap(),
        document: serde_json::Map::new(),
        domain: String::new(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(None),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Owner,
        required_actions: Vec::new(),
    };
    let bob = stores.scim.create_user(acme, &write).await.unwrap();
    for member in [ada, bob.user_id] {
        assert_eq!(demanded(stores, acme, member).await, [TermsAndConditions]);
    }
    // And what comes with them.
    write.user_name = "eve".into();
    write.user_name_key = user_name_key("eve").unwrap();
    write.required_actions = vec![UpdatePassword, TermsAndConditions];
    let eve = stores.scim.create_user(acme, &write).await.unwrap();
    assert_eq!(
        demanded(stores, acme, eve.user_id).await,
        [TermsAndConditions, UpdatePassword]
    );
    assert!(demanded(stores, globex, ada).await.is_empty());
    assert!(demanded(stores, acme, before).await.is_empty());

    // A default is nobody's demand, until somebody makes it theirs.
    assert!(store.demanded_by_someone(ada).await.unwrap().is_empty());
    let mut of_eve = store.demanded_by_someone(eve.user_id).await.unwrap();
    of_eve.sort_by_key(|(_, action)| action.alias());
    assert_eq!(of_eve, [(acme, TermsAndConditions), (acme, UpdatePassword)]);
    let there = store.change_demanded(globex, ada, &[VerifyEmail], &[]);
    there.await.unwrap();
    let again = store.change_demanded(acme, ada, &[TermsAndConditions], &[]);
    assert!(again.await.unwrap().is_empty(), "demanded already");
    let of_ada = store.demanded_by_someone(ada).await.unwrap();
    assert_eq!(of_ada.len(), 2);
    assert!(
        of_ada.contains(&(globex, VerifyEmail)) && of_ada.contains(&(acme, TermsAndConditions))
    );
}

pub async fn an_email_is_verified_only_while_it_is_the_accounts(stores: &Stores) {
    let ada = user(stores, "ada@example.com").await;
    let bob = user(stores, "bob@example.com").await;
    let is_verified = async |user: Uuid| {
        let profile = stores.oidc.user_profile(user).await.unwrap().unwrap();
        profile.email_verified == Some(true)
    };
    let other = stores.oidc.verify_email(ada, "bob@example.com").await;
    assert!(!other.unwrap());
    assert!(!is_verified(ada).await && !is_verified(bob).await);
    let own = stores.oidc.verify_email(ada, "Ada@Example.com").await;
    assert!(own.unwrap());
    assert!(is_verified(ada).await && !is_verified(bob).await);
    let nobody = stores.oidc.verify_email(Uuid::now_v7(), "ada@example.com");
    assert!(!nobody.await.unwrap());
}

pub async fn an_address_is_proved_in_one_organization(stores: &Stores) {
    let store = &stores.required_actions;
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let ada = user(stores, "ada@example.com").await;
    let bob = user(stores, "bob@example.com").await;
    join(stores, acme, ada).await;
    join(stores, globex, ada).await;
    join(stores, acme, bob).await;
    let of = async |org: Uuid| store.verified_emails(org, &[ada, bob]).await.unwrap();
    assert!(of(acme).await.is_empty());

    for address in ["ada@old.test", "ada@acme.test"] {
        let kept = store.set_verified_email(acme, ada, Some(address)).await;
        assert!(kept.unwrap());
    }
    assert_eq!(of(acme).await, [(ada, "ada@acme.test".into())].into());
    assert!(of(globex).await.is_empty());
    let outside = store.set_verified_email(globex, bob, Some("bob@acme.test"));
    assert!(!outside.await.unwrap());

    assert!(store.set_verified_email(acme, ada, None).await.unwrap());
    assert!(of(acme).await.is_empty());
    let again = store.set_verified_email(acme, ada, Some("ada@acme.test"));
    assert!(again.await.unwrap());
    // Gone with the membership.
    stores.orgs.remove_member(acme, ada).await.unwrap();
    join(stores, acme, ada).await;
    assert!(of(acme).await.is_empty());
}
