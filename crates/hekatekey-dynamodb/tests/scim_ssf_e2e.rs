//! What the shared scenarios cannot ask about SCIM and Shared Signals,
//! because it is about how this backend works: member lists that do not fit
//! in a transaction, interrupted deletions, what is left behind. See
//! `table_e2e.rs` for how to run them.

mod support;

use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use futures_util::{stream, StreamExt};
use hekatekey_dynamodb::{work, Item, Key, Table};
use hekatekey_identity::agent::{DelegationScope, NewAgent};
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, NewOAuthClient};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::store::{GroupWrite, ScimStoreError, UserWrite};
use hekatekey_identity::scim::token::NewScimToken;
use hekatekey_identity::security_event::{
    EventSubject, SecurityEvent, SecurityEventKind, CAEP_SESSION_REVOKED,
};
use hekatekey_identity::ssf::plan_delivery;
use hekatekey_identity::ssf::store::{DeliveryMethod, NewStream, Stream, StreamProperties};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{
    DefaultSubjects, StreamSubject, SubjectFormat, SubjectIdentifier,
};
use hekatekey_identity::ssf::Transmitter;
use hekatekey_storage_contract::Stores;
use serde_json::{json, Map};
use support::{drop_table, stores, test_table};
use uuid::Uuid;

const HOUR: Duration = Duration::hours(1);

/// `count` calls, some at a time: against the real service each is a round
/// trip.
async fn many<T, F>(count: usize, call: impl Fn(usize) -> F) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    stream::iter((0..count).map(call))
        .buffered(8)
        .collect()
        .await
}

async fn org(stores: &Stores) -> Uuid {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    org.org_id
}

/// Accounts that joined `org` outside SCIM.
async fn members(stores: &Stores, org: Uuid, count: usize) -> Vec<Uuid> {
    many(count, |n| async move {
        let id = Uuid::now_v7();
        let email = format!("u{n}@example.com");
        stores.orgs.upsert_user(id, &email, None).await.unwrap();
        let (role, active) = (Role::Member, MemberStatus::Active);
        stores.orgs.add_member(org, id, role, active).await.unwrap();
        id
    })
    .await
}

fn write(name: &str) -> UserWrite {
    UserWrite {
        user_name: name.into(),
        user_name_key: name.into(),
        document: Map::new(),
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: Some("hash".into()),
        account_email: Some(format!("{name}@example.com")),
        account_display_name: None,
    }
}

fn group(name: &str, members: &[Uuid]) -> GroupWrite {
    GroupWrite {
        display_name: name.into(),
        members: members.to_vec(),
        domain: "default".into(),
        external_id: None,
    }
}

/// Every key in the table. Only tests scan.
async fn all_keys(table: &Table) -> BTreeSet<(String, String)> {
    let scan = table.client().scan().table_name(table.name());
    let mut items = scan.consistent_read(true).into_paginator().items().send();
    let mut keys = BTreeSet::new();
    while let Some(item) = items.next().await {
        let key = Item::from_attributes(item.unwrap()).key().unwrap();
        keys.insert((key.pk, key.sk));
    }
    keys
}

/// The work item of a call that stopped right after its transaction, long
/// ago.
async fn left_over(table: &Table, fill: impl FnOnce(Item) -> Item) {
    let key = Key::meta(format!("WORK#{}", Uuid::now_v7()));
    let item = Item::new(key, "work")
        .with("wpk", "CASCADE")
        .with("wsk", "00000000000000000001");
    table.put(fill(item), None).await.unwrap();
}

/// Run what is left, waiting for the index to show it.
async fn finish(table: &Table) {
    for _ in 0..50 {
        if work::finish_pending(table, 10).await.unwrap() > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    panic!("no work was found");
}

async fn member_ids(stores: &Stores, org: Uuid, group: Uuid) -> BTreeSet<Uuid> {
    let found = stores.scim.get_group(org, "default", group).await.unwrap();
    let members = found.unwrap().members;
    let ids: BTreeSet<Uuid> = members.iter().map(|m| m.user_id).collect();
    assert_eq!(ids.len(), members.len());
    ids
}

fn set(ids: &[Uuid]) -> BTreeSet<Uuid> {
    ids.iter().copied().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_member_list_is_replaced_at_once() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let scim = &stores.scim;
    let acme = org(&stores).await;
    let users = members(&stores, acme, 300).await;
    let before = all_keys(&table).await;
    let (old, new) = (&users[..200], &users[100..]);
    let id = scim.create_group(acme, &group("G", old)).await.unwrap();
    assert_eq!(member_ids(&stores, acme, id).await, set(old));

    // Whoever reads meanwhile sees the old list or the new one.
    let reader = {
        let stores = stores.clone();
        let (old, new) = (set(old), set(new));
        tokio::spawn(async move {
            loop {
                let seen = member_ids(&stores, acme, id).await;
                if seen == new {
                    return;
                }
                assert_eq!(seen, old);
            }
        })
    };
    let change = group("G", new);
    scim.update_group(acme, id, 1, &change).await.unwrap();
    reader.await.unwrap();
    let groups = &stores.groups;
    let listed = groups.list_group_members(acme, id).await.unwrap();
    assert_eq!(set(&listed), set(new));
    // Who was there before is still first.
    assert_eq!(set(&listed[..100]), set(&users[100..200]));
    let of = |user| groups.list_groups_for_user(acme, user);
    assert!(of(users[0]).await.unwrap().is_empty());
    assert_eq!(of(users[150]).await.unwrap().len(), 1);
    assert_eq!(of(users[299]).await.unwrap().len(), 1);
    // One list, and one pointer for each member.
    let keys = all_keys(&table).await;
    let count = |prefix: &str| keys.iter().filter(|(_, sk)| sk.starts_with(prefix)).count();
    assert_eq!(count("GM#"), 200);
    assert_eq!(count(&format!("GROUP#{acme}#")), 200);
    assert!(!keys.iter().any(|(pk, _)| pk.starts_with("WORK#")));

    // A new list that was abandoned half way is deleted, and only that.
    let (staged, in_both) = ("abandoned", users[299]);
    for user in [users[0], in_both] {
        let key = Key::new(format!("ORG#{acme}"), format!("GM#{id}#{staged}#{user}"));
        let item = Item::new(key, "group_member")
            .with("group_id", id)
            .with("user_id", user)
            .with("members_rev", staged)
            .with("added_at", Utc::now());
        table.put(item, None).await.unwrap();
        let pointer = Key::new(format!("USER#{user}"), format!("GROUP#{acme}#{id}"));
        let item = Item::new(pointer, "user_group")
            .with("org_id", acme)
            .with("group_id", id);
        table.put(item, None).await.unwrap();
    }
    assert_eq!(member_ids(&stores, acme, id).await, set(new));
    assert!(of(users[0]).await.unwrap().is_empty());
    left_over(&table, |i| {
        i.with("job", "drop_members")
            .with("org_id", acme)
            .with("other_id", id)
            .with("members_rev", staged)
    })
    .await;
    finish(&table).await;
    assert_eq!(all_keys(&table).await, keys);
    assert_eq!(of(in_both).await.unwrap().len(), 1);

    // Refused, it leaves nothing.
    let stale = scim.update_group(acme, id, 1, &group("G", old)).await;
    assert!(matches!(stale, Err(ScimStoreError::RevisionMismatch)));
    let mut unknown = users.clone();
    unknown.push(Uuid::now_v7());
    let refused = scim.create_group(acme, &group("H", &unknown)).await;
    assert!(matches!(refused, Err(ScimStoreError::InvalidValue(_))));
    assert_eq!(all_keys(&table).await, keys);

    scim.delete_group(acme, id).await.unwrap();
    let mut after = all_keys(&table).await;
    after.retain(|(_, sk)| sk != "SCIMLOCK");
    assert_eq!(after, before);
    drop_table(table).await;
}

#[tokio::test]
async fn a_member_added_during_a_replacement_is_not_lost_silently() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    let users = members(&stores, acme, 130).await;
    let (outsider, listed) = users.split_last().unwrap();
    let id = stores.scim.create_group(acme, &group("G", &[])).await;
    let id = id.unwrap();
    let change = group("G", listed);
    let (updated, added) = tokio::join!(
        stores.scim.update_group(acme, id, 1, &change),
        stores.groups.add_group_member(acme, id, *outsider),
    );
    updated.unwrap();
    added.unwrap();
    // In either order: added after the replacement, or replaced.
    let ids = member_ids(&stores, acme, id).await;
    assert!(set(listed).is_subset(&ids));
    let groups = stores.groups.list_groups_for_user(acme, *outsider).await;
    assert_eq!(groups.unwrap().len(), ids.len() - listed.len());
    drop_table(table).await;
}

/// Give an account one of everything that belongs to it.
async fn furnish(stores: &Stores, acme: Uuid, ann: Uuid, tag: &str) {
    let session = |n: usize| async move {
        let ip = Some(format!("10.0.0.{n}"));
        let sessions = &stores.sessions;
        let created = sessions.create_session(ann, acme, HOUR, ip.as_deref(), None);
        created.await.unwrap();
    };
    many(60, session).await;
    let email = format!("{tag}-guest@example.com");
    let invite = stores
        .invitations
        .create_invitation(acme, &email, Role::Member, ann, tag, HOUR);
    invite.await.unwrap();
    let secret = stores.mfa.enroll_totp(acme, ann).await.unwrap();
    let code = generate_current_totp_code(&secret.secret_base32, Utc::now()).unwrap();
    let confirmed = stores.mfa.confirm_totp_enrollment(ann, &code).await;
    confirmed.unwrap();
    stores.mfa.generate_backup_codes(ann, 2).await.unwrap();
    let reset_hash = format!("reset-{tag}");
    let reset = stores
        .password_resets
        .create_password_reset(ann, &reset_hash, HOUR);
    reset.await.unwrap();
    let links = &stores.federated_identities;
    links.link(acme, "https://idp", tag, ann).await.unwrap();
    let consent = stores.authorization.grant_consent(ann, "app", acme, &[]);
    consent.await.unwrap();
    let agent = NewAgent {
        client_id: "app".to_string(),
        org_id: acme,
        sponsor_user_id: ann,
        name: "A".to_string(),
        description: String::new(),
        allowed_scopes: ScopeSet::empty(),
        allowed_resources: Vec::new(),
        may_act_for: DelegationScope::Sponsor,
        created_by: ann,
        expires_at: None,
    };
    stores.agents.create_agent(agent).await.unwrap();
}

#[tokio::test]
async fn a_deleted_account_leaves_nothing_behind() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let scim = &stores.scim;
    let acme = org(&stores).await;
    let metadata = json!({"redirect_uris": ["https://app.example.com/cb"]});
    let client = NewOAuthClient {
        client_id: "app".to_string(),
        org_id: acme,
        metadata: ClientMetadata::from_json(&metadata).unwrap(),
        source: ClientSource::Dynamic,
        secret_hash: None,
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: None,
        created_by: None,
    };
    stores.oauth_clients.create(client).await.unwrap();
    // More groups than the transaction leaves.
    let name = |n: usize| format!("g{n}");
    let mut groups = Vec::new();
    for n in 0..60 {
        let created = stores.groups.create_group(acme, &name(n), None).await;
        groups.push(created.unwrap().group_id);
    }
    // The first write makes the lock.
    let bob = scim.create_user(acme, &write("bob")).await.unwrap().user_id;
    let before = all_keys(&table).await;

    let ann = scim.create_user(acme, &write("ann")).await.unwrap().user_id;
    furnish(&stores, acme, ann, "ann").await;
    let add = |n: usize| stores.groups.add_group_member(acme, groups[n], ann);
    for added in many(groups.len(), add).await {
        added.unwrap();
    }
    let deleted = scim.delete_user(acme, ann).await.unwrap();
    assert!(deleted.account_deleted);
    assert_eq!(all_keys(&table).await, before);

    // Interrupted right after the transaction: gone all the same.
    let ann = scim.create_user(acme, &write("ann")).await.unwrap().user_id;
    furnish(&stores, acme, ann, "ann").await;
    let gone = [
        (format!("USER#{ann}"), "META".to_string()),
        (format!("USER#{ann}"), format!("ORG#{acme}")),
        (format!("ORG#{acme}"), format!("MEMBER#{ann}")),
    ];
    let keys: Vec<Key> = all_keys(&table)
        .await
        .into_iter()
        .filter(|key| {
            let scim = key.1.starts_with("SCIM") && !before.contains(key);
            gone.contains(key) || scim || (key.0.starts_with("UNIQ#") && !before.contains(key))
        })
        .map(|(pk, sk)| Key::new(pk, sk))
        .collect();
    table.delete_many(&keys).await.unwrap();
    left_over(&table, |i| {
        i.with("job", "delete_user").with("other_id", ann)
    })
    .await;
    let session = stores.sessions.list_active_sessions_for_user(ann).await;
    assert!(session.map_or(true, |s| s.is_empty()));
    let links = &stores.federated_identities;
    let linked = links.find(acme, "https://idp", "ann").await;
    assert_eq!(linked.unwrap(), None);
    let invitation = stores.invitations.get_invitation_by_token_hash("ann");
    assert!(invitation.await.is_err());
    let open = stores.invitations.list_open_invitations(acme).await;
    assert!(open.unwrap().is_empty());
    finish(&table).await;
    assert_eq!(all_keys(&table).await, before);

    // An account of the organization's only by membership keeps its own.
    let other = org(&stores).await;
    let active = MemberStatus::Active;
    let joined = stores.orgs.add_member(other, bob, Role::Member, active);
    joined.await.unwrap();
    let before = all_keys(&table).await;
    let linked = stores.orgs.remove_member(acme, bob).await;
    linked.unwrap();
    let mut again = write("bob");
    again.password_hash = None;
    scim.create_user(acme, &again).await.unwrap();
    let add = |n: usize| stores.groups.add_group_member(acme, groups[n], bob);
    for added in many(groups.len(), add).await {
        added.unwrap();
    }
    let kept = scim.delete_user(acme, bob).await.unwrap();
    assert!(!kept.account_deleted);
    let after = all_keys(&table).await;
    assert!(after.is_subset(&before));
    assert!(!after.iter().any(|(_, sk)| sk.starts_with("GM#")));
    assert!(after.contains(&(format!("USER#{bob}"), "META".to_string())));
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_that_joins_elsewhere_meanwhile_is_not_deleted() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (acme, other) = (org(&stores).await, org(&stores).await);
    for n in 0..15 {
        let new = write(&format!("u{n}"));
        let user = stores.scim.create_user(acme, &new).await.unwrap().user_id;
        let (deleted, joined) = tokio::join!(
            stores.scim.delete_user(acme, user),
            stores
                .orgs
                .add_member(other, user, Role::Member, MemberStatus::Active),
        );
        // One of them came first, and the other saw it.
        let account_deleted = deleted.unwrap().account_deleted;
        assert_eq!(joined.is_err(), account_deleted);
        assert_eq!(stores.orgs.get_user(user).await.is_err(), account_deleted);
        let membership = stores.orgs.get_membership(other, user).await;
        assert_eq!(membership.is_err(), account_deleted);
    }
    drop_table(table).await;
}

#[tokio::test]
async fn attributes_too_large_for_an_item_are_refused() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    let mut large = write("ann");
    let photo = "x".repeat(360 * 1024);
    large.document.insert("photo".into(), photo.into());
    let refused = stores.scim.create_user(acme, &large).await;
    assert!(matches!(refused, Err(ScimStoreError::InvalidValue(_))));
    drop_table(table).await;
}

async fn new_stream(stores: &Stores, org: Uuid, method: DeliveryMethod) -> Stream {
    let types = vec![CAEP_SESSION_REVOKED.to_string()];
    let receiver = Uuid::now_v7();
    let new = NewStream {
        stream_id: format!("s-{receiver}"),
        org_id: org,
        receiver_id: receiver,
        audience: receiver.to_string(),
        properties: StreamProperties {
            events_requested: types.clone(),
            events_delivered: types,
            delivery_method: method,
            endpoint_url: Some("https://receiver.example.com".into()),
            push_authorization: None,
            description: None,
        },
    };
    stores.ssf.create_stream(new, 1).await.unwrap().unwrap()
}

async fn emit(stores: &Stores, org: Uuid, count: usize) {
    many(count, |_| async move {
        let subject = EventSubject::user(Uuid::now_v7(), "ada@example.com").in_org(org);
        let kind = SecurityEventKind::SessionRevoked;
        let event = SecurityEvent::new(kind, subject, vec![org]);
        stores.security_events.emit(event).await.unwrap();
    })
    .await;
}

async fn fan_out(stores: &Stores) -> u32 {
    let transmitter = Transmitter {
        issuer: "https://id.example.com".into(),
        subject_format: SubjectFormat::IssSub,
        default_subjects: DefaultSubjects::All,
    };
    let plan = move |event: &SecurityEvent, stream: &Stream, subjects: &[StreamSubject]| {
        plan_delivery(&transmitter, event, stream, subjects)
    };
    stores.ssf.fan_out(100, &plan).await.unwrap()
}

/// What the outbox remembers of an event is there until its TTL.
fn is_kept(key: &(String, String)) -> bool {
    key.0.starts_with("EVENTDONE#") || key.0 == "DEPLOYMENT" || key.1.starts_with("SSFRECEIVER#")
}

async fn keys_but_kept(table: &Table) -> BTreeSet<(String, String)> {
    let mut keys = all_keys(table).await;
    keys.retain(|key| !is_kept(key));
    keys
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_event_for_more_streams_than_a_transaction_takes_reaches_each_once() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    let method = DeliveryMethod::Poll;
    let streams = many(50, |_| new_stream(&stores, acme, method)).await;
    emit(&stores, acme, 3).await;
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let stores = stores.clone();
            tokio::spawn(async move { fan_out(&stores).await })
        })
        .collect();
    let mut processed = 0;
    for worker in workers {
        processed += worker.await.unwrap();
    }
    assert_eq!(processed, 3);
    let unsigned = stores.ssf.unsigned_deliveries(1000).await.unwrap();
    assert_eq!(unsigned.len(), 150);
    let pairs: BTreeSet<_> = unsigned
        .iter()
        .map(|d| (&d.stream_id, d.claims["txn"].as_str()))
        .collect();
    assert_eq!(pairs.len(), 150);
    assert_eq!(streams.len(), 50);
    drop_table(table).await;
}

#[tokio::test]
async fn queues_leave_nothing_behind() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let ssf = &stores.ssf;
    let acme = org(&stores).await;
    let before = keys_but_kept(&table).await;
    let stream = new_stream(&stores, acme, DeliveryMethod::Push).await;
    let id = &stream.stream_id;
    let with_stream = keys_but_kept(&table).await;

    let sign = || async {
        for delivery in ssf.unsigned_deliveries(1000).await.unwrap() {
            ssf.store_signed(delivery.seq, "jwt").await.unwrap();
        }
    };
    let claim = || ssf.claim_push(10, Utc::now(), HOUR);
    // Sent.
    emit(&stores, acme, 3).await;
    assert_eq!(fan_out(&stores).await, 3);
    sign().await;
    for _ in 0..3 {
        let head = claim().await.unwrap().pop().unwrap().1;
        ssf.push_succeeded(head.seq).await.unwrap();
    }
    // The next look finds nothing, and takes the stream off the list.
    assert!(claim().await.unwrap().is_empty());
    assert_eq!(keys_but_kept(&table).await, with_stream);

    // Dropped, whether signed or not.
    emit(&stores, acme, 40).await;
    fan_out(&stores).await;
    sign().await;
    emit(&stores, acme, 40).await;
    fan_out(&stores).await;
    let disabled = StreamStatus::Disabled;
    ssf.set_status(id, disabled, None, None).await.unwrap();
    assert!(ssf.unsigned_deliveries(10).await.unwrap().is_empty());
    assert!(claim().await.unwrap().is_empty());
    assert_eq!(keys_but_kept(&table).await, with_stream);

    // Held while paused, sent once enabled: the list has the stream again.
    let paused = StreamStatus::Paused;
    ssf.set_status(id, paused, None, None).await.unwrap();
    emit(&stores, acme, 1).await;
    fan_out(&stores).await;
    sign().await;
    assert!(claim().await.unwrap().is_empty());
    let enabled = StreamStatus::Enabled;
    ssf.set_status(id, enabled, None, None).await.unwrap();
    assert_eq!(claim().await.unwrap().len(), 1);

    // Deleted with a full queue, a failed delivery and a subject.
    emit(&stores, acme, 40).await;
    fan_out(&stores).await;
    let some = ssf.unsigned_deliveries(1).await.unwrap().pop().unwrap();
    ssf.push_failed(some.seq, None, "gave up").await.unwrap();
    let subject = SubjectIdentifier::email("ada@example.com");
    ssf.set_subject(id, &subject, true).await.unwrap();
    assert!(ssf.delete_stream(id).await.unwrap());
    assert_eq!(keys_but_kept(&table).await, before);

    // Deleted with the organization, and a token of it.
    let globex = org(&stores).await;
    new_stream(&stores, globex, DeliveryMethod::Push).await;
    emit(&stores, globex, 40).await;
    fan_out(&stores).await;
    let token = NewScimToken {
        org_id: globex,
        name: "t".into(),
        provisioning_domain: "default".into(),
        read_only: false,
        created_by: None,
        expires_at: Utc::now() + HOUR,
        token_hash: "hash".into(),
    };
    stores.scim.create_token(&token).await.unwrap();
    stores.orgs.delete_organization(globex).await.unwrap();
    assert_eq!(keys_but_kept(&table).await, before);
    drop_table(table).await;
}

#[tokio::test]
async fn emitting_an_event_again_after_it_was_delivered_does_nothing() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    new_stream(&stores, acme, DeliveryMethod::Poll).await;
    let subject = EventSubject::user(Uuid::now_v7(), "ada@example.com").in_org(acme);
    let kind = SecurityEventKind::SessionRevoked;
    let event = SecurityEvent::new(kind, subject, vec![acme]);
    let sink = &stores.security_events;
    sink.emit(event.clone()).await.unwrap();
    assert_eq!(fan_out(&stores).await, 1);
    sink.emit(event).await.unwrap();
    assert_eq!(fan_out(&stores).await, 0);
    drop_table(table).await;
}
