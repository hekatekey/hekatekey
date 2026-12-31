//! LDAP directories, the members imported from them, and their lease.

use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_MAPPER, STORAGE_PROVIDER};
use hekatekey_identity::ldap::store::{
    DirectoryStore, ImportError, Link, Seen, StoredComponent, SyncKind, SyncOutcome, Work,
};
use hekatekey_identity::role::{MemberStatus, Role};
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
        gone_since: None,
        groups: Vec::new(),
        roles: Vec::new(),
        // What every backend can keep.
        refreshed_at: chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap(),
        sign_out_due: false,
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
        keep_passwords: 0,
        account_email: AccountEmail::Set(email.map(str::to_string)),
        account_display_name: Some("Ada".into()),
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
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

    let edited = |stored: &StoredComponent, byte: u8| {
        let mut edited = stored.clone();
        edited.component.set("usersDn", "ou=staff");
        edited.secret = Some(sealed(byte));
        edited.revision = Uuid::new_v4();
        edited
    };
    let new = [edited(&directory, 2), edited(&mapper, 3)];
    let update = |org, first, second| {
        let changes = [(first, new[0].clone()), (second, new[1].clone())];
        let store = store.clone();
        async move { store.update_components(org, &changes).await.unwrap() }
    };
    let (first, second) = (directory.revision, mapper.revision);
    assert!(!update(globex, first, second).await);
    // All or none.
    assert!(!update(acme, first, Uuid::new_v4()).await);
    assert_eq!(store.components(acme).await.unwrap(), both);
    assert!(update(acme, first, second).await);
    assert!(!update(acme, first, second).await, "edited meanwhile");
    assert_eq!(store.components(acme).await.unwrap(), new);
    let edited = new[0].clone();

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
    changed.groups = vec![Uuid::from_u128(1)];
    changed.roles = vec![Uuid::from_u128(2), Uuid::from_u128(3)];
    changed.checked_at += Duration::hours(1);
    store.update_link(&changed).await.unwrap();
    assert_eq!(
        store.link_of(acme, ids[0]).await.unwrap(),
        Some(changed.clone())
    );
    let other = store.link_of(globex, ids[2]).await.unwrap().unwrap();
    assert_ne!(other.dn, changed.dn, "another organization's entry 1");

    let unchecked =
        |before, limit| store.unseen(acme, "directory", Seen::Checked, before, None, limit);
    let users = |links: Vec<Link>| links.iter().map(|l| l.user_id).collect::<Vec<_>>();
    let later = changed.checked_at + Duration::seconds(1);
    assert_eq!(users(unchecked(later, 9).await.unwrap()), [ids[1], ids[0]]);
    assert_eq!(users(unchecked(later, 1).await.unwrap()), [ids[1]]);
    let before = unchecked(changed.checked_at, 9).await.unwrap();
    assert_eq!(users(before.clone()), [ids[1]]);
    let next = |after| store.unseen(acme, "directory", Seen::Checked, later, Some(after), 9);
    assert_eq!(users(next(&before[0]).await.unwrap()), [ids[0]]);
    assert!(next(&changed).await.unwrap().is_empty());

    // The other time is its own, and neither goes back.
    let refreshed = |at| store.unseen(acme, "directory", Seen::Refreshed, at, None, 9);
    let first = before[0].refreshed_at;
    assert_eq!(refreshed(first).await.unwrap(), []);
    let both = ["1".to_string(), "2".to_string()];
    for at in [later, first] {
        let marked = store.mark_seen(acme, "directory", Seen::Refreshed, &both, at);
        marked.await.unwrap();
        assert_eq!(refreshed(later).await.unwrap(), []);
    }
    let after = later + Duration::seconds(1);
    assert_eq!(refreshed(after).await.unwrap().len(), 2);
    let kept = store.link_of(acme, ids[0]).await.unwrap().unwrap();
    assert_eq!(kept.checked_at, changed.checked_at);
    store.update_link(&found[0]).await.unwrap();
    let kept = store.link_of(acme, ids[0]).await.unwrap().unwrap();
    assert_eq!(
        (kept.checked_at, kept.refreshed_at),
        (changed.checked_at, later)
    );

    // A link goes with the membership; the others stay members.
    stores.orgs.remove_member(acme, ids[1]).await.unwrap();
    assert_eq!(store.count_links(acme, "directory").await.unwrap(), 1);
    assert_eq!(store.unlink_all(acme, "directory").await.unwrap(), 1);
    assert_eq!(store.organization_of(ids[0]).await.unwrap(), None);
    stores.orgs.get_membership(acme, ids[0]).await.unwrap();
    assert_eq!(store.count_links(globex, "directory").await.unwrap(), 1);
}

/// The email a directory states signs its member in, unless it is someone
/// else's or two members have it.
pub async fn a_member_goes_by_the_email_of_the_document(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let globex = with_directory(stores, "Globex").await;
    let import = |org, external: &'static str, name: &'static str| async move {
        let mut write = user(name, None);
        write.document.insert(
            "emails".into(),
            serde_json::json!([{ "value": "Ada@example.com", "primary": true }]),
        );
        store
            .import_user(&link(org, external), &write)
            .await
            .unwrap()
    };
    let named = |org, by_email| stores.scim.member_named(org, "ada@example.com", by_email);
    let ada = import(acme, "1", "ada").await;
    let account = stores.orgs.get_user(ada).await.unwrap();
    assert_eq!(account.email, None);
    assert_eq!(named(acme, true).await.unwrap(), Some(ada));
    assert_eq!(named(acme, false).await.unwrap(), None);
    assert_eq!(named(globex, true).await.unwrap(), None);
    let again = import(acme, "2", "ada2").await;
    assert_eq!(named(acme, true).await.unwrap(), None, "two have it");
    let first = link_to(store, acme, ada).await;
    let suspended = store.suspend_linked(&first, true, first.checked_at);
    assert_eq!(suspended.await.unwrap(), Some(true));
    assert_eq!(named(acme, true).await.unwrap(), Some(again));
    // An account's own comes first.
    let owner = Uuid::now_v7();
    let email = Some("ada@example.com");
    stores.orgs.upsert_user(owner, email, None).await.unwrap();
    let active = MemberStatus::Active;
    let joined = stores.orgs.add_member(acme, owner, Role::Member, active);
    joined.await.unwrap();
    assert_eq!(named(acme, true).await.unwrap(), Some(owner));
}

async fn link_to(store: &Arc<dyn DirectoryStore>, org: Uuid, user: Uuid) -> Link {
    store.link_of(org, user).await.unwrap().unwrap()
}

/// A directory lifts its own suspension, and no one else's.
pub async fn a_suspension_has_its_reasons(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let ada = link(acme, "1");
    let id = store.import_user(&ada, &user("ada", None)).await.unwrap();
    let known = || async { store.link_of(acme, id).await.unwrap().unwrap() };
    let standing = || async {
        let member = stores.admin.get_member_record(acme, id).await.unwrap();
        member.suspended_at.is_none()
    };
    let suspend = |gone| {
        let done = store.suspend_linked(&ada, gone, ada.checked_at);
        async { done.await.unwrap() }
    };
    let by_hand = |suspended| stores.admin.set_member_suspended(acme, id, suspended);

    assert!(
        !store.restore_linked(&ada, ada.checked_at).await.unwrap(),
        "not suspended"
    );
    assert_eq!(suspend(true).await, Some(true));
    assert_eq!(suspend(true).await, Some(false), "already");
    assert!(!standing().await);
    let link = known().await;
    assert!(link.suspended && link.sign_out_due);
    store.signed_out(&link).await.unwrap();
    assert!(!known().await.sign_out_due);
    let since = link.gone_since.expect("gone");
    let gone = |since| store.count_gone(acme, "directory", since);
    assert_eq!(gone(since).await.unwrap(), 1);
    assert_eq!(gone(since + Duration::seconds(1)).await.unwrap(), 0);
    // There again, but disabled.
    suspend(false).await;
    assert_eq!(known().await.gone_since, None);
    assert!(store.restore_linked(&ada, ada.checked_at).await.unwrap());
    assert!(standing().await);
    assert!(!known().await.suspended);

    // An administrator's, before the directory's and after it.
    for first in [true, false] {
        if first {
            by_hand(true).await.unwrap();
        }
        assert_eq!(suspend(false).await, Some(!first));
        assert_eq!(known().await.sign_out_due, !first);
        if !first {
            by_hand(true).await.unwrap();
        }
        assert!(!store.restore_linked(&ada, ada.checked_at).await.unwrap());
        assert!(!standing().await, "{first}");
        assert!(!known().await.suspended);
        by_hand(false).await.unwrap();
        assert!(standing().await);
    }
    // Let in by hand, she is suspended again when the directory is asked.
    suspend(true).await;
    by_hand(false).await.unwrap();
    assert_eq!(suspend(true).await, Some(true));
    assert!(store.restore_linked(&ada, ada.checked_at).await.unwrap());

    stores.orgs.remove_member(acme, id).await.unwrap();
    assert_eq!(suspend(true).await, None);
    assert!(!store.restore_linked(&ada, ada.checked_at).await.unwrap());
}

/// Whoever suspends a member, a directory or provisioning, ends the sign-ins
/// in progress there.
pub async fn a_suspension_ends_the_sign_ins_begun(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let ada = link(acme, "1");
    let id = store.import_user(&ada, &user("ada", None)).await.unwrap();
    let state = async || stores.admin.access_state(Some(id), acme).await.unwrap();
    for by in ["directory", "provisioning"] {
        let suspend = async |suspended: bool| match (by, suspended) {
            ("directory", true) => {
                let done = store.suspend_linked(&ada, false, ada.checked_at).await;
                assert_eq!(done.unwrap(), Some(true));
            }
            ("directory", false) => {
                assert!(store.restore_linked(&ada, ada.checked_at).await.unwrap());
            }
            _ => {
                let write = UserWrite {
                    active: Some(!suspended),
                    ..user("ada", None)
                };
                let known = stores.scim.get_user(acme, "ldap", id).await.unwrap();
                let revision = known.unwrap().revision;
                let done = stores.scim.update_user(acme, id, revision, &write).await;
                let done = done.unwrap();
                assert_eq!(done.deactivated, suspended);
            }
        };
        let began = state().await.read_at;
        suspend(true).await;
        let ended = state().await.sign_ins_since;
        assert!(ended.is_some_and(|at| began <= at), "{by}: {ended:?}");
        // Letting them in again does not take it back, and a sign-in begun
        // now goes on.
        suspend(false).await;
        let after = state().await;
        assert_eq!(after.sign_ins_since, ended, "{by}");
        assert!(ended.is_some_and(|at| at < after.read_at), "{by}");
    }
}

/// Two runs ask a directory at once: what it said last counts, whichever run
/// comes to write it down first.
pub async fn the_later_answer_about_a_member_stands(stores: &Stores) {
    let store = &stores.directories;
    let acme = with_directory(stores, "Acme").await;
    let ada = link(acme, "1");
    let id = store.import_user(&ada, &user("ada", None)).await.unwrap();
    let at = |minutes| ada.checked_at + Duration::minutes(minutes);
    let suspend = |minutes| store.suspend_linked(&ada, false, at(minutes));
    let restore = |minutes| store.restore_linked(&ada, at(minutes));
    let now = || async {
        let member = stores.admin.get_member_record(acme, id).await.unwrap();
        let link = store.link_of(acme, id).await.unwrap().unwrap();
        assert_eq!(member.suspended_at.is_some(), link.suspended);
        (link.suspended, link.checked_at)
    };
    // Disabled at 2, enabled at 1.
    assert_eq!(suspend(2).await.unwrap(), Some(true));
    assert!(!restore(1).await.unwrap());
    assert_eq!(now().await, (true, at(2)));
    // Enabled at 4, disabled at 3.
    assert!(restore(4).await.unwrap());
    assert_eq!(suspend(3).await.unwrap(), None);
    assert_eq!(now().await, (false, at(4)));
    // In the order they were read, both count.
    assert_eq!(suspend(5).await.unwrap(), Some(true));
    assert!(restore(6).await.unwrap());
    assert_eq!(now().await, (false, at(6)));

    // The rest of an older answer is written, and says how the member is; the
    // time does not go back.
    assert_eq!(suspend(8).await.unwrap(), Some(true));
    let mut older = ada.clone();
    older.dn = "uid=1,ou=staff".into();
    older.checked_at = at(7);
    let link = store.update_link(&older).await.unwrap().unwrap();
    assert_eq!(link.dn, older.dn);
    assert!(link.suspended);
    assert_eq!(now().await, (true, at(8)));
    older.external_id = "9".into();
    assert_eq!(store.update_link(&older).await.unwrap(), None);
}

pub async fn a_mappers_group_is_created_once(stores: &Stores) {
    let store = &stores.directories;
    let (acme, globex) = (
        with_directory(stores, "Acme").await,
        with_directory(stores, "Globex").await,
    );
    let mapper = component("mapper", Some("directory"));
    let created = store.create_components(acme, std::slice::from_ref(&mapper));
    assert!(created.await.unwrap());
    let calls = (0..8).map(|_| {
        let store = stores.directories.clone();
        tokio::spawn(async move {
            let group = store.group_under(acme, "mapper", None, "sales").await;
            group.unwrap()
        })
    });
    let mut groups = Vec::new();
    for call in calls.collect::<Vec<_>>() {
        groups.push(call.await.unwrap());
    }
    assert_eq!(groups.iter().filter(|(_, new)| *new).count(), 1);
    let sales = groups[0].0.clone();
    assert!(groups.iter().all(|(group, _)| *group == sales));
    let all = stores.groups.list_groups_for_org(acme).await.unwrap();
    assert_eq!(all, std::slice::from_ref(&sales));

    // By its place; of two that are there, the first.
    let under = |parent, name| store.group_under(acme, "mapper", parent, name);
    let (below, new) = under(Some(sales.group_id), "sales").await.unwrap();
    assert!(new);
    assert_eq!(below.parent_group_id, Some(sales.group_id));
    let by_hand = |name| stores.groups.create_group(acme, name, None);
    let first = by_hand("support").await.unwrap();
    by_hand("support").await.unwrap();
    assert_eq!(under(None, "support").await.unwrap(), (first, false));
    // Not under another organization's.
    let elsewhere = store.group_under(globex, "directory", Some(sales.group_id), "x");
    assert!(elsewhere.await.unwrap_err().is_not_found());

    let mut mine = vec![sales.group_id, below.group_id];
    mine.sort();
    assert_eq!(store.groups_created(acme, "mapper").await.unwrap(), mine);
    let none = store.groups_created(globex, "mapper").await.unwrap();
    assert!(none.is_empty());
    let deleted = stores.groups.delete_group(acme, sales.group_id).await;
    deleted.unwrap();
    let left = store.groups_created(acme, "mapper").await.unwrap();
    assert!(left.is_empty());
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
            let claim = store.claim_sync(acme, "directory", Work::Read, Uuid::new_v4(), lease);
            claim.await.unwrap()
        })
    });
    let mut claimed = 0;
    for claim in claims.collect::<Vec<_>>() {
        claimed += usize::from(claim.await.unwrap());
    }
    assert_eq!(claimed, 1);

    let claim = |work, holder, lease| store.claim_sync(globex, "directory", work, holder, lease);
    assert!(claim(Work::Read, one, lease).await.unwrap());
    assert!(!claim(Work::Read, two, lease).await.unwrap());
    let renew = |work, holder, lease| store.renew_sync(globex, "directory", work, holder, lease);
    assert!(!renew(Work::Read, two, lease).await.unwrap());
    // Members are looked up meanwhile.
    assert!(claim(Work::Check, two, lease).await.unwrap());
    assert!(!renew(Work::Check, one, lease).await.unwrap());
    // Lets it lapse.
    let none = Duration::zero();
    assert!(renew(Work::Read, one, none).await.unwrap());
    assert!(!renew(Work::Read, one, lease).await.unwrap(), "too late");
    assert!(claim(Work::Read, two, lease).await.unwrap());

    let state = || async {
        let state = store.sync_state(globex, "directory").await;
        state.unwrap().unwrap()
    };
    let release = |work, holder, outcome| {
        let released = store.release_sync(globex, "directory", work, holder, outcome);
        async move { released.await.unwrap() }
    };
    let started = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    let done = |kind, confirmed| SyncOutcome::Done {
        kind,
        started,
        confirmed,
    };
    // One that lost the lease has no say.
    release(Work::Read, one, done(SyncKind::Full, false)).await;
    assert_eq!(state().await.full, None);
    assert!(!claim(Work::Read, one, lease).await.unwrap());
    release(Work::Read, two, SyncOutcome::Nothing).await;
    release(Work::Check, two, SyncOutcome::Nothing).await;

    let kinds = [
        SyncKind::Full,
        SyncKind::Changed,
        SyncKind::Refresh,
        SyncKind::Check,
    ];
    let failed = |held| {
        move |kind| SyncOutcome::Failed {
            kind,
            held: (kind == SyncKind::Check).then_some(held),
        }
    };
    for (at, kind) in kinds.into_iter().enumerate() {
        assert!(claim(kind.work(), one, lease).await.unwrap());
        release(kind.work(), one, failed(12)(kind)).await;
        let state = state().await;
        let failures = [
            state.full_failed,
            state.changed_failed,
            state.refresh_failed,
            state.check_failed,
        ];
        // Each has its own.
        assert_eq!(failures.iter().flatten().count(), at + 1, "{kind:?}");
    }
    assert_eq!(state().await.held, Some(12));
    for (at, kind) in kinds.into_iter().enumerate() {
        assert!(claim(kind.work(), one, lease).await.unwrap());
        release(kind.work(), one, done(kind, kind == SyncKind::Check)).await;
        let state = state().await;
        let times = [state.full, state.changed, state.refresh, state.check];
        assert_eq!(times[at], Some(started));
        assert_eq!(times.iter().flatten().count(), at + 1);
        let failures = [
            state.full_failed,
            state.changed_failed,
            state.refresh_failed,
            state.check_failed,
        ];
        assert_eq!(failures.iter().flatten().count(), 3 - at, "{kind:?}");
        assert_eq!(state.confirmed_at.is_some(), kind == SyncKind::Check);
    }
    assert_eq!(state().await.held, None);
    assert_eq!(store.sync_state(globex, "nothing").await.unwrap(), None);
}
