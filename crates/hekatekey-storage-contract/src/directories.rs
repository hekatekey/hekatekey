//! LDAP directories, the members imported from them, and their lease.

use chrono::{Duration, Utc};
use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER};
use hekatekey_identity::ldap::store::{ImportError, Link, StoredComponent, SyncKind};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_identity::signing_key::SealedPrivateKey;
use uuid::Uuid;

use crate::DirectoryStores as Stores;

fn component(id: &str, parent: Option<&str>) -> StoredComponent {
    let mut component = Component {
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
    };
    component.set("usersDn", "ou=people");
    StoredComponent {
        component,
        secret: None,
        revision: Uuid::new_v4(),
    }
}

fn sealed(byte: u8) -> SealedPrivateKey {
    SealedPrivateKey {
        kek_id: "kek".into(),
        wrapped_dek: vec![byte; 48],
        dek_nonce: vec![byte; 12],
        ciphertext: vec![byte; 32],
        nonce: vec![byte; 12],
    }
}

async fn organization(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

/// An organization with a directory called `directory`.
async fn with_directory(stores: &Stores, name: &str) -> Uuid {
    let org = organization(stores, name).await;
    let directory = [component("directory", None)];
    let created = stores.directories.create_components(org, &directory);
    assert!(created.await.unwrap());
    org
}

fn link(org_id: Uuid, external_id: &str) -> Link {
    Link {
        org_id,
        component_id: "directory".into(),
        external_id: external_id.into(),
        user_id: Uuid::now_v7(),
        dn: format!("uid={external_id},ou=people"),
        suspended: false,
        groups: Vec::new(),
        roles: Vec::new(),
        // What every backend can keep.
        checked_at: chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap(),
    }
}

fn user(name: &str, email: Option<&str>) -> UserWrite {
    UserWrite {
        user_name: name.into(),
        user_name_key: user_name_key(name).unwrap(),
        document: serde_json::Map::new(),
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        account_email: AccountEmail::Set(email.map(str::to_string)),
        account_display_name: Some("Ada".into()),
    }
}

pub async fn components_are_one_organizations_and_go_together(stores: &Stores) {
    let store = &stores.directories;
    let acme = organization(stores, "Acme").await;
    let globex = organization(stores, "Globex").await;
    let mut directory = component("directory", None);
    directory.secret = Some(sealed(1));
    let mapper = component("mapper", Some("directory"));
    let both = [directory.clone(), mapper.clone()];
    assert!(store.create_components(acme, &both).await.unwrap());
    assert_eq!(store.components(acme).await.unwrap(), both);
    assert!(store.components(globex).await.unwrap().is_empty());

    // All or none, and the parent in the same organization.
    let more = [component("other", None), component("mapper", None)];
    assert!(!store.create_components(acme, &more).await.unwrap());
    assert!(!store
        .create_components(globex, std::slice::from_ref(&mapper))
        .await
        .unwrap());
    assert_eq!(store.components(acme).await.unwrap().len(), 2);
    // The same ids elsewhere are other components.
    assert!(store
        .create_components(globex, &[component("directory", None)])
        .await
        .unwrap());

    let mut edited = directory.clone();
    edited.component.set("usersDn", "ou=staff");
    edited.secret = Some(sealed(2));
    edited.revision = Uuid::new_v4();
    let update = |org, expected| {
        let (store, edited) = (store.clone(), edited.clone());
        async move {
            store
                .update_component(org, expected, &edited)
                .await
                .unwrap()
        }
    };
    assert!(!update(globex, directory.revision).await);
    assert!(update(acme, directory.revision).await);
    assert!(!update(acme, directory.revision).await, "edited meanwhile");
    assert_eq!(store.components(acme).await.unwrap()[0], edited);

    let every = store.directories().await.unwrap();
    assert_eq!(every.len(), 2);
    assert!(every.contains(&(acme, edited)));

    assert!(!store.delete_component(acme, "nothing").await.unwrap());
    assert!(store.delete_component(acme, "directory").await.unwrap());
    assert!(store.components(acme).await.unwrap().is_empty());
    assert_eq!(store.components(globex).await.unwrap().len(), 1);
}

pub async fn an_entry_is_imported_once_and_never_into_an_account(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let stranger = Uuid::now_v7();
    let taken = Some("ada@acme.test");
    stores
        .orgs
        .upsert_user(stranger, taken, None)
        .await
        .unwrap();

    let ada = link(acme, "1");
    let id = store.import_user(&ada, &user("ada", taken)).await.unwrap();
    assert_ne!(id, stranger, "the email is not a reason to link");
    assert_eq!(id, ada.user_id);
    assert_eq!(stores.orgs.get_user(id).await.unwrap().email, None);
    assert!(stores.orgs.get_membership(acme, stranger).await.is_err());
    assert_eq!(store.link_of(acme, id).await.unwrap(), Some(ada.clone()));
    assert_eq!(store.organization_of(id).await.unwrap(), Some(acme));
    assert_eq!(store.organization_of(stranger).await.unwrap(), None);

    let again = Link {
        user_id: Uuid::now_v7(),
        ..ada.clone()
    };
    assert!(matches!(
        store.import_user(&again, &user("ada2", None)).await,
        Err(ImportError::AlreadyLinked)
    ));
    for name in ["ADA", "ada@acme.test"] {
        assert!(matches!(
            store.import_user(&link(acme, "2"), &user(name, None)).await,
            Err(ImportError::NameTaken)
        ));
    }
    assert!(store.link_of(acme, again.user_id).await.unwrap().is_none());

    let bob = Some("bob@acme.test");
    let id = store
        .import_user(&link(acme, "3"), &user("bob", bob))
        .await
        .unwrap();
    let account = stores.orgs.get_user(id).await.unwrap();
    assert_eq!(account.email.as_deref(), bob);
}

pub async fn concurrent_imports_of_an_entry_make_one_member(stores: &Stores) {
    let acme = with_directory(stores, "Acme").await;
    let imports = (0..8).map(|at| {
        let store = stores.directories.clone();
        tokio::spawn(async move {
            let user = user(&format!("ada{at}"), None);
            store.import_user(&link(acme, "1"), &user).await
        })
    });
    let mut imported = 0;
    for import in imports.collect::<Vec<_>>() {
        match import.await.unwrap() {
            Ok(_) => imported += 1,
            Err(e) => assert!(matches!(e, ImportError::AlreadyLinked), "{e}"),
        }
    }
    assert_eq!(imported, 1);
    let count = stores.directories.count_links(acme, "directory");
    assert_eq!(count.await.unwrap(), 1);
}

pub async fn links_are_kept_per_organization(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let globex = with_directory(stores, "Globex").await;
    let mut ids = Vec::new();
    for (org, external) in [(acme, "1"), (acme, "2"), (globex, "1")] {
        let mut link = link(org, external);
        link.checked_at += Duration::seconds(external.parse().unwrap());
        let name = format!("user{external}");
        ids.push(store.import_user(&link, &user(&name, None)).await.unwrap());
    }
    assert_eq!(store.link_of(globex, ids[0]).await.unwrap(), None);
    let found = store
        .links(acme, "directory", &["1".into(), "9".into()])
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].user_id, ids[0]);

    let mut changed = found[0].clone();
    changed.dn = "uid=1,ou=staff".into();
    changed.suspended = true;
    changed.groups = vec![Uuid::from_u128(1)];
    changed.roles = vec![Uuid::from_u128(2), Uuid::from_u128(3)];
    changed.checked_at += Duration::hours(1);
    store.update_link(&changed).await.unwrap();
    assert_eq!(
        store.link_of(acme, ids[0]).await.unwrap(),
        Some(changed.clone())
    );
    let other = store.link_of(globex, ids[2]).await.unwrap().unwrap();
    assert!(!other.suspended, "another organization's entry 1");

    let unchecked = |before, limit| store.unchecked(acme, "directory", before, limit);
    let users = |links: Vec<Link>| links.iter().map(|l| l.user_id).collect::<Vec<_>>();
    let later = changed.checked_at + Duration::seconds(1);
    assert_eq!(users(unchecked(later, 9).await.unwrap()), [ids[1], ids[0]]);
    assert_eq!(users(unchecked(later, 1).await.unwrap()), [ids[1]]);
    let before = unchecked(changed.checked_at, 9).await.unwrap();
    assert_eq!(users(before), [ids[1]]);

    // A link goes with the membership; the others stay members.
    stores.orgs.remove_member(acme, ids[1]).await.unwrap();
    assert_eq!(store.count_links(acme, "directory").await.unwrap(), 1);
    assert_eq!(store.unlink_all(acme, "directory").await.unwrap(), 1);
    assert_eq!(store.organization_of(ids[0]).await.unwrap(), None);
    stores.orgs.get_membership(acme, ids[0]).await.unwrap();
    assert_eq!(store.count_links(globex, "directory").await.unwrap(), 1);
}

pub async fn one_instance_synchronizes_a_directory(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let globex = with_directory(stores, "Globex").await;
    let lease = Duration::minutes(5);
    let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
    let claims = (0..8).map(|_| {
        let store = stores.directories.clone();
        tokio::spawn(async move {
            let claim = store.claim_sync(acme, "directory", Uuid::new_v4(), lease);
            claim.await.unwrap()
        })
    });
    let mut claimed = 0;
    for claim in claims.collect::<Vec<_>>() {
        claimed += usize::from(claim.await.unwrap());
    }
    assert_eq!(claimed, 1);

    let claim = |holder, lease| store.claim_sync(globex, "directory", holder, lease);
    assert!(claim(one, lease).await.unwrap());
    assert!(!claim(two, lease).await.unwrap());
    let renew = |holder, lease| store.renew_sync(globex, "directory", holder, lease);
    assert!(!renew(two, lease).await.unwrap());
    // Lets it lapse.
    assert!(renew(one, Duration::zero()).await.unwrap());
    assert!(!renew(one, lease).await.unwrap(), "too late");
    assert!(claim(two, lease).await.unwrap());

    let state = || async {
        let state = store.sync_state(globex, "directory").await;
        state.unwrap().unwrap()
    };
    let release = |holder, outcome| store.release_sync(globex, "directory", holder, outcome);
    let started = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    // One that lost the lease has no say.
    release(one, Some(Ok((SyncKind::Full, started))))
        .await
        .unwrap();
    assert_eq!(state().await.full, None);
    assert!(!claim(one, lease).await.unwrap());

    release(two, Some(Err(()))).await.unwrap();
    assert!(state().await.failed_at.is_some());
    for (kind, read) in [
        (SyncKind::Full, 0),
        (SyncKind::Changed, 1),
        (SyncKind::Check, 2),
    ] {
        assert!(claim(one, lease).await.unwrap());
        release(one, Some(Ok((kind, started)))).await.unwrap();
        let state = state().await;
        let times = [state.full, state.changed, state.check];
        assert_eq!(times[read], Some(started));
        assert_eq!(times.iter().flatten().count(), read + 1);
        assert_eq!(state.failed_at, None);
    }
    assert!(claim(one, lease).await.unwrap());
    release(one, None).await.unwrap();
    assert_eq!(store.sync_state(globex, "nothing").await.unwrap(), None);
}
