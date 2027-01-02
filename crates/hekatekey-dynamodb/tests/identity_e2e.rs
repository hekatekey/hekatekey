//! What the shared scenarios cannot ask, because it is about how this backend
//! works: gates, interrupted walks and deletions, races. See `table_e2e.rs`
//! for how to run them.

mod support;

use std::collections::BTreeSet;
use std::sync::{mpsc, Mutex};

use aws_sdk_dynamodb::config::interceptors::BeforeSerializationInterceptorContextRef;
use aws_sdk_dynamodb::config::{ConfigBag, Intercept};
use aws_sdk_dynamodb::error::BoxError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsInput;
use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt};
use hekatekey_dynamodb::tx::Expr;
use hekatekey_dynamodb::{work, Client, Item, Key, Table};
use hekatekey_identity::audit::{AuditEventType, AuditQuery, NewAuditEvent};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules::OrgRuleViolation;
use hekatekey_identity::session::SessionLimits;
use hekatekey_storage_contract::{administration, Stores};
use support::{drop_table, stores, test_table};
use uuid::Uuid;

/// More than one transaction or batch takes.
const MANY: usize = 250;

const HOUR: Duration = Duration::hours(1);

/// `MANY` calls, some at a time: against the real service each is a round
/// trip.
async fn many<T, F: std::future::Future<Output = T>>(call: impl Fn(usize) -> F) -> Vec<T> {
    stream::iter((0..MANY).map(call))
        .buffered(20)
        .collect()
        .await
}

async fn user(stores: &Stores, email: &str) -> Uuid {
    let id = Uuid::now_v7();
    stores
        .orgs
        .upsert_user(id, Some(email), None)
        .await
        .unwrap();
    id
}

async fn person(stores: &Stores, n: usize) -> Uuid {
    user(stores, &format!("u{n}@example.com")).await
}

async fn org(stores: &Stores) -> Uuid {
    stores
        .orgs
        .create_organization("Acme")
        .await
        .unwrap()
        .org_id
}

async fn join(stores: &Stores, org: Uuid, user: Uuid) {
    stores
        .orgs
        .add_member(org, user, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
}

async fn sign_in(stores: &Stores, user: Uuid, org: Uuid) -> Uuid {
    let session = stores
        .sessions
        .create_session(hekatekey_storage_contract::started(
            Uuid::new_v4(),
            user,
            org,
            SessionLimits::lasting(HOUR),
            None,
            None,
        ));
    session.await.unwrap().unwrap().session_id
}

async fn is_revoked(stores: &Stores, session: Uuid) -> bool {
    let session = stores.sessions.get_session(session).await.unwrap();
    session.revoked_at.is_some()
}

/// The work item of a call that stopped right after its transaction, long
/// ago.
async fn left_over(table: &Table, job: &str, org: Option<Uuid>, other: Option<Uuid>) {
    let key = Key::meta(format!("WORK#{}", Uuid::now_v7()));
    let item = Item::new(key, "work")
        .with("wpk", "CASCADE")
        .with("wsk", "00000000000000000001")
        .with("job", job)
        .with_opt("org_id", org)
        .with_opt("other_id", other);
    table.put(item, None).await.unwrap();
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

#[tokio::test]
async fn revoking_many_sessions_takes_effect_before_each_is_stamped() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (ada, acme) = (user(&stores, "ada@example.com").await, org(&stores).await);
    let sessions = many(|_| sign_in(&stores, ada, acme)).await;

    // The gate alone, as if the call had stopped there.
    let gate = Expr::new("SET session_epoch = :one, epoch_at = :now")
        .value(":one", 1)
        .value(":now", Utc::now());
    let key = Key::meta(format!("USER#{ada}"));
    table.update(key, gate, None).await.unwrap().unwrap();
    left_over(&table, "revoke_user", None, Some(ada)).await;
    assert!(is_revoked(&stores, sessions[0]).await);
    assert!(is_revoked(&stores, sessions[MANY - 1]).await);
    let active = || stores.sessions.list_active_sessions_for_user(ada);
    assert!(active().await.unwrap().is_empty());

    // A sign-in afterwards works, and the late walk leaves it alone.
    let later = sign_in(&stores, ada, acme).await;
    finish(&table).await;
    let keys: Vec<Key> = sessions
        .iter()
        .map(|id| Key::meta(format!("SESSION#{id}")))
        .collect();
    for item in table.get_many(&keys).await.unwrap() {
        assert!(item.unwrap().opt_time("revoked_at").unwrap().is_some());
    }
    assert!(!is_revoked(&stores, later).await);
    assert_eq!(active().await.unwrap().len(), 1);
    assert_eq!(work::finish_pending(&table, 10).await.unwrap(), 0);

    // The whole call, counting only what it revoked.
    many(|_| sign_in(&stores, ada, acme)).await;
    let revoke = || stores.sessions.revoke_all_sessions_for_user(ada);
    assert_eq!(revoke().await.unwrap(), MANY as u64 + 1);
    assert_eq!(revoke().await.unwrap(), 0);
    assert!(is_revoked(&stores, later).await);
    drop_table(table).await;
}

#[tokio::test]
async fn joining_again_does_not_revive_revoked_sessions() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (ada, acme) = (user(&stores, "ada@example.com").await, org(&stores).await);
    join(&stores, acme, ada).await;
    let session = sign_in(&stores, ada, acme).await;
    let gate = Expr::new("SET session_epoch = :one").value(":one", 1);
    let key = Key::new(format!("ORG#{acme}"), format!("ACTIVITY#{ada}"));
    table.update(key, gate, None).await.unwrap().unwrap();
    assert!(is_revoked(&stores, session).await);
    stores.orgs.remove_member(acme, ada).await.unwrap();
    join(&stores, acme, ada).await;
    assert!(is_revoked(&stores, session).await);
    drop_table(table).await;
}

#[tokio::test]
async fn work_that_fails_does_not_hold_up_the_rest() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (ada, acme) = (user(&stores, "ada@example.com").await, org(&stores).await);
    let session = sign_in(&stores, ada, acme).await;
    let gate = Expr::new("SET session_epoch = :one").value(":one", 1);
    let user = Key::meta(format!("USER#{ada}"));
    table.update(user, gate, None).await.unwrap().unwrap();
    // First in line, and only one is taken at a time.
    let key = Key::meta("WORK#newer");
    let newer = Item::new(key.clone(), "work")
        .with("wpk", "CASCADE")
        .with("wsk", "00000000000000000000")
        .with("job", "from a newer version");
    table.put(newer, None).await.unwrap();
    left_over(&table, "revoke_user", None, Some(ada)).await;

    let stamped = || async {
        let item = table.get(Key::meta(format!("SESSION#{session}"))).await;
        let item = item.unwrap().unwrap();
        item.opt_time("revoked_at").unwrap().is_some()
    };
    let mut failures = 0;
    for _ in 0..50 {
        failures += usize::from(work::finish_pending(&table, 1).await.is_err());
        if stamped().await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(stamped().await);
    // It failed, and is kept for later.
    assert!(failures > 0);
    assert!(table.get(key).await.unwrap().is_some());
    drop_table(table).await;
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

#[tokio::test]
async fn a_deleted_organization_is_gone_at_once_and_leaves_nothing_behind() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let users = many(|n| person(&stores, n)).await;
    let ada = users[0];
    let kept = org(&stores).await;
    join(&stores, kept, ada).await;
    let other_session = sign_in(&stores, ada, kept).await;
    let before = all_keys(&table).await;

    for interrupted in [true, false] {
        let acme = org(&stores).await;
        many(|n| join(&stores, acme, users[n])).await;
        let session = sign_in(&stores, ada, acme).await;
        let group = stores.groups.create_group(acme, "G", None).await.unwrap();
        let group = group.group_id;
        stores
            .groups
            .add_group_member(acme, group, ada)
            .await
            .unwrap();
        stores
            .invitations
            .create_invitation(acme, "b@example.com", Role::Member, ada, "hash", HOUR)
            .await
            .unwrap();

        let secret = stores
            .mfa
            .enroll_totp(acme, ada, Default::default())
            .await
            .unwrap();
        let code = generate_current_totp_code(&secret.secret_base32, Utc::now()).unwrap();
        let confirm = stores.mfa.confirm_totp_enrollment(ada, &code, "");
        confirm.await.unwrap();
        let codes = stores.mfa.generate_backup_codes(ada, 2).await.unwrap();

        if interrupted {
            let gate = Expr::new("SET deleted_at = :now").value(":now", Utc::now());
            let key = Key::meta(format!("ORG#{acme}"));
            table.update(key, gate, None).await.unwrap().unwrap();
            left_over(&table, "delete_organization", Some(acme), None).await;
        } else {
            stores.orgs.delete_organization(acme).await.unwrap();
        }

        let status = |e: hekatekey_core::Error| e.status_code();
        assert_eq!(
            status(stores.orgs.get_organization(acme).await.unwrap_err()),
            404
        );
        assert_eq!(
            status(stores.orgs.delete_organization(acme).await.unwrap_err()),
            404
        );
        assert_eq!(
            status(stores.orgs.get_membership(acme, ada).await.unwrap_err()),
            404
        );
        assert_eq!(
            status(stores.sessions.get_session(session).await.unwrap_err()),
            404
        );
        assert_eq!(
            status(stores.groups.get_group(acme, group).await.unwrap_err()),
            404
        );
        let invitation = stores.invitations.get_invitation_by_token_hash("hash");
        assert_eq!(status(invitation.await.unwrap_err()), 404);
        assert!(stores.orgs.list_members(acme).await.unwrap().is_empty());
        let organizations = stores.orgs.list_organizations_for_user(ada).await.unwrap();
        assert_eq!(organizations.len(), 1);
        assert!(stores.mfa.is_totp_enabled(ada).await.unwrap());
        assert_eq!(stores.mfa.count_unused_backup_codes(ada).await.unwrap(), 2);
        let consume = stores.mfa.consume_backup_code(ada, &codes[0]);
        assert!(consume.await.unwrap());
        stores.mfa.disable_totp(ada).await.unwrap();
        let (member, state) = stores.admin.member_standing(acme, ada).await.unwrap();
        assert!(member.is_none() && !state.is_blocked());
        let join = stores
            .orgs
            .add_member(acme, ada, Role::Member, MemberStatus::Active);
        assert!(join.await.is_err());

        if interrupted {
            finish(&table).await;
        }
        assert_eq!(all_keys(&table).await, before);
    }
    assert!(!is_revoked(&stores, other_session).await);
    drop_table(table).await;
}

#[tokio::test]
async fn deleting_a_group_takes_its_whole_subtree_and_only_that() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    let groups = &stores.groups;
    let create = |name: String, parent| async move {
        let group = groups.create_group(acme, &name, parent).await.unwrap();
        group.group_id
    };
    let top = create("top".to_string(), None).await;
    let root = create("root".to_string(), Some(top)).await;
    // Deeper and wider than one transaction takes.
    let mut parent = root;
    for n in 0..30 {
        parent = create(format!("deep{n}"), Some(parent)).await;
        create(format!("leaf{n}"), Some(parent)).await;
    }
    let users = many(|n| person(&stores, n)).await;
    many(|n| join(&stores, acme, users[n])).await;
    // Twice: adding a member again is not an error.
    for _ in 0..2 {
        many(|n| groups.add_group_member(acme, root, users[n]))
            .await
            .into_iter()
            .for_each(Result::unwrap);
    }
    let members = groups.list_group_members(acme, root).await.unwrap();
    assert_eq!(members.len(), MANY);

    groups.delete_group(acme, root).await.unwrap();
    let left = groups.list_groups_for_org(acme).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].group_id, top);
    let user_groups = groups.list_groups_for_user(acme, members[0]).await;
    assert!(user_groups.unwrap().is_empty());

    // Interrupted: only the tombstone and the work item were written.
    let half = create("half".to_string(), None).await;
    many(|n| groups.add_group_member(acme, half, users[n]))
        .await
        .into_iter()
        .for_each(Result::unwrap);
    let gate = Expr::new("SET deleted_at = :now").value(":now", Utc::now());
    let key = Key::new(format!("ORG#{acme}"), format!("GROUP#{half}"));
    table.update(key, gate, None).await.unwrap().unwrap();
    left_over(&table, "delete_group", Some(acme), Some(half)).await;
    let members = groups.list_group_members(acme, half).await.unwrap();
    assert!(members.is_empty());
    let user_groups = groups.list_groups_for_user(acme, users[0]).await;
    assert!(user_groups.unwrap().is_empty());
    let add = groups.add_group_member(acme, half, users[0]).await;
    assert_eq!(add.unwrap_err().status_code(), 404);
    finish(&table).await;

    let keys = all_keys(&table).await;
    let leftovers = ["GM#", "UG#", "META"];
    assert!(!keys.iter().any(|(pk, sk)| sk.starts_with(leftovers[0])
        || sk.starts_with(leftovers[1])
        || (pk.starts_with("WORK#") && sk == leftovers[2])));
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_created_while_its_parent_is_deleted_never_outlives_it() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    for _ in 0..10 {
        let parent = stores.groups.create_group(acme, "p", None).await.unwrap();
        let parent = parent.group_id;
        let mut tasks = Vec::new();
        for n in 0..5 {
            let groups = stores.groups.clone();
            tasks.push(tokio::spawn(async move {
                let name = format!("c{n}");
                let _ = groups.create_group(acme, &name, Some(parent)).await;
            }));
        }
        stores.groups.delete_group(acme, parent).await.unwrap();
        for task in tasks {
            task.await.unwrap();
        }
    }
    let left = stores.groups.list_groups_for_org(acme).await.unwrap();
    assert!(left.is_empty(), "{left:?}");
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_email_has_one_account_however_requests_race() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    assert!(!stores.provisioner.any_account_exists().await.unwrap());
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let orgs = stores.orgs.clone();
        tasks.push(tokio::spawn(async move {
            let id = Uuid::now_v7();
            orgs.upsert_user(id, Some("Ada@Example.com"), None)
                .await
                .is_ok()
        }));
    }
    let mut created = 0;
    for task in tasks {
        created += usize::from(task.await.unwrap());
    }
    assert_eq!(created, 1);
    assert!(stores.provisioner.any_account_exists().await.unwrap());

    // Changing the address frees the old one and takes the new one.
    let ada = stores.orgs.get_user_by_email("ada@example.COM").await;
    let ada = ada.unwrap().user_id;
    let bob = user(&stores, "bob@example.com").await;
    let rename = |id, email| stores.orgs.upsert_user(id, Some(email), Some("A"));
    assert!(rename(ada, "BOB@example.com").await.is_err());
    rename(ada, "ada@new.example").await.unwrap();
    rename(bob, "ada@example.com").await.unwrap();
    let found = |email| stores.orgs.get_user_by_email(email);
    assert_eq!(found("ada@new.example").await.unwrap().user_id, ada);
    assert_eq!(found("ada@example.com").await.unwrap().user_id, bob);
    assert!(found("bob@example.com").await.is_err());

    // One id, many writers: the last one wins and its email is the one taken.
    let mut tasks = Vec::new();
    for n in 0..8 {
        let orgs = stores.orgs.clone();
        tasks.push(tokio::spawn(async move {
            let email = format!("ada{n}@example.com");
            orgs.upsert_user(ada, Some(&email), None).await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let mut owned = 0;
    for n in 0..8 {
        let email = format!("ada{n}@example.com");
        owned += usize::from(stores.orgs.get_user_by_email(&email).await.is_ok());
    }
    assert_eq!(owned, 1);
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_code_works_once_however_requests_race() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (ada, acme) = (user(&stores, "ada@example.com").await, org(&stores).await);
    let enrollment = stores
        .mfa
        .enroll_totp(acme, ada, Default::default())
        .await
        .unwrap();
    let code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    stores
        .mfa
        .confirm_totp_enrollment(ada, &code, "")
        .await
        .unwrap();
    let codes = stores.mfa.generate_backup_codes(ada, 10).await.unwrap();

    // Each of three codes used twice, all at once.
    let mut tasks = Vec::new();
    for code in codes[..3].iter().chain(&codes[..3]) {
        let (mfa, code) = (stores.mfa.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            mfa.consume_backup_code(ada, &code).await.unwrap()
        }));
    }
    let mut accepted = 0;
    for task in tasks {
        accepted += usize::from(task.await.unwrap());
    }
    assert_eq!(accepted, 3);
    assert_eq!(stores.mfa.count_unused_backup_codes(ada).await.unwrap(), 7);
    drop_table(table).await;
}

#[tokio::test]
async fn the_audit_trail_pages_in_order_across_its_shards() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let (acme, ada) = (Uuid::now_v7(), Uuid::now_v7());
    let start = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let mut recorded = Vec::new();
    for n in 0..120 {
        // Every third event shares its time with the one before.
        let at = start + Duration::seconds(n - i64::from(n % 3 == 1));
        let mut event = NewAuditEvent::new(AuditEventType::LoginSucceeded)
            .org(acme)
            .occurred_at(at);
        if n % 40 == 0 {
            event = event.actor_user(ada);
        }
        recorded.push(stores.audit.record(event).await.unwrap());
    }
    recorded.sort_by_key(|e| std::cmp::Reverse((e.created_at, e.event_id)));

    let mut read = Vec::new();
    let mut query = AuditQuery {
        org_id: Some(acme),
        limit: Some(7),
        ..AuditQuery::default()
    };
    loop {
        let page = stores.audit.list(&query).await.unwrap();
        read.extend(page.events);
        query.cursor = page.next_cursor;
        if query.cursor.is_none() {
            break;
        }
    }
    assert_eq!(read, recorded);

    // Rare matches are found however far back they are.
    let rare = AuditQuery {
        org_id: Some(acme),
        user_id: Some(ada),
        limit: Some(2),
        ..AuditQuery::default()
    };
    let page = stores.audit.list(&rare).await.unwrap();
    assert_eq!(page.events.len(), 2);
    assert!(page.next_cursor.is_some());
    // An empty period is empty, not an error.
    let reversed = AuditQuery {
        since: Some(start + HOUR),
        until: Some(start),
        ..AuditQuery::default()
    };
    assert!(stores
        .audit
        .list(&reversed)
        .await
        .unwrap()
        .events
        .is_empty());
    drop_table(table).await;
}

/// Sign-ins of different people do not wait for each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_people_sign_in_to_one_organization_at_once() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let acme = org(&stores).await;
    let mut users = Vec::new();
    for n in 0..40 {
        users.push(user(&stores, &format!("u{n}@example.com")).await);
    }
    let mut tasks = Vec::new();
    for user in users {
        let sessions = stores.sessions.clone();
        tasks.push(tokio::spawn(async move {
            let session = sessions.create_session(hekatekey_storage_contract::started(
                Uuid::new_v4(),
                user,
                acme,
                SessionLimits::lasting(HOUR),
                None,
                None,
            ));
            session.await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let active = stores.admin.list_active_sessions_for_org(acme, None).await;
    assert_eq!(active.unwrap().len(), 40);
    drop_table(table).await;
}

#[tokio::test]
async fn events_are_in_order_whatever_the_clock_says() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let ahead = async |user: Uuid, org: Uuid, at: DateTime<Utc>| {
        let (org_pk, user_pk) = (format!("ORG#{org}"), format!("USER#{user}"));
        for key in [
            Key::meta(user_pk),
            Key::meta(org_pk.clone()),
            Key::new(org_pk.clone(), format!("MEMBER#{user}")),
            Key::new(org_pk, format!("ACTIVITY#{user}")),
        ] {
            let set = Expr::new("SET sign_ins_since = :at").value(":at", at);
            let set = table.update(key, set, Some(Expr::exists())).await.unwrap();
            assert!(set.is_some());
        }
    };
    administration::events_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    drop_table(table).await;
}

#[tokio::test]
async fn passwords_are_in_order_whatever_the_clock_says() {
    let Some(table) = test_table().await else {
        return;
    };
    let ahead = async |user: Uuid, at: DateTime<Utc>| {
        let pk = format!("USER#{user}");
        for (key, name) in [
            (Key::meta(pk.clone()), "sign_ins_since"),
            (Key::new(pk, "CREDENTIAL"), "set_at"),
        ] {
            let set = Expr::new(format!("SET {name} = :at")).value(":at", at);
            let set = table.update(key, set, Some(Expr::exists())).await.unwrap();
            assert!(set.is_some());
        }
    };
    let stores = stores(&table);
    administration::passwords_are_in_order_whatever_the_clock_says(&stores, ahead).await;
    drop_table(table).await;
}

/// Stops before the first transaction: says so, and goes on when told.
#[derive(Debug)]
struct Pause(Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>);

impl Intercept for Pause {
    fn name(&self) -> &'static str {
        "Pause"
    }

    fn read_before_execution(
        &self,
        context: &BeforeSerializationInterceptorContextRef<'_>,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let input = context.input();
        if input.downcast_ref::<TransactWriteItemsInput>().is_some() {
            if let Some((reached, go_on)) = self.0.lock().unwrap().take() {
                reached.send(())?;
                tokio::task::block_in_place(|| go_on.recv())?;
            }
        }
        Ok(())
    }
}

type Paused = (Stores, mpsc::Receiver<()>, mpsc::Sender<()>);

/// Stores of another instance, whose first transaction waits.
fn paused(table: &Table) -> Paused {
    let ((reached, is_reached), (go, go_on)) = (mpsc::channel(), mpsc::channel());
    let pause = Pause(Mutex::new(Some((reached, go_on))));
    let config = table.client().config().to_builder().interceptor(pause);
    let slow = Table::new(Client::from_conf(config.build()), table.name());
    (stores(&slow), is_reached, go)
}

async fn own(stores: &Stores, org: Uuid, user: Uuid) {
    let (role, active) = (Role::Owner, MemberStatus::Active);
    let added = stores.orgs.add_member(org, user, role, active).await;
    added.unwrap();
}

/// An owner with a disabled account is being suspended. Before it is
/// written, the account is enabled and the only other owner leaves.
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_owner_enabled_meanwhile_is_not_suspended_as_the_last() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let org = org(&stores).await;
    let (back, other) = (person(&stores, 0).await, person(&stores, 1).await);
    own(&stores, org, back).await;
    own(&stores, org, other).await;
    let disable = |on| stores.admin.set_user_disabled(back, on);
    disable(true).await.unwrap();

    let (slow, reached, go) = paused(&table);
    let suspended =
        tokio::spawn(async move { slow.admin.set_member_suspended(org, back, true).await });
    tokio::task::block_in_place(|| reached.recv()).unwrap();
    disable(false).await.unwrap();
    stores.orgs.remove_member(org, other).await.unwrap();
    go.send(()).unwrap();

    let refused = suspended.await.unwrap().unwrap_err();
    let last = Some(OrgRuleViolation::LastActiveOwner);
    assert_eq!(OrgRuleViolation::of(&refused), last);
    let kept = stores.admin.get_member_record(org, back).await.unwrap();
    assert!(kept.standing().is_usable_owner());
    drop_table(table).await;
}

/// An owner is being suspended, or removed. Before it is written, another
/// event ends their sign-ins, by a clock that is ahead: the time that stays is
/// later than that one, and the owner goes all the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_while_an_owner_goes_is_not_undone() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let ahead = Utc::now() + Duration::hours(1);
    // The item the other event marks, and the one whose mark stays.
    for (n, (removed, marked, stays)) in [
        (false, "MEMBER", "MEMBER"),
        (true, "MEMBER", "ACTIVITY"),
        (true, "ACTIVITY", "ACTIVITY"),
    ]
    .into_iter()
    .enumerate()
    {
        let org = org(&stores).await;
        let (going, other) = (
            person(&stores, 2 * n).await,
            person(&stores, 2 * n + 1).await,
        );
        own(&stores, org, going).await;
        own(&stores, org, other).await;
        let item = |kind| Key::new(format!("ORG#{org}"), format!("{kind}#{going}"));

        let (slow, reached, go) = paused(&table);
        let gone = tokio::spawn(async move {
            match removed {
                true => slow.orgs.remove_member(org, going).await,
                false => slow.admin.set_member_suspended(org, going, true).await,
            }
        });
        tokio::task::block_in_place(|| reached.recv()).unwrap();
        let set = Expr::new("SET sign_ins_since = :at").value(":at", ahead);
        table.update(item(marked), set, None).await.unwrap();
        go.send(()).unwrap();
        gone.await.unwrap().unwrap();

        let kept = table.get(item(stays)).await.unwrap().unwrap();
        let since = kept.opt_time("sign_ins_since").unwrap().unwrap();
        assert!(since > ahead, "removed: {removed}, marked: {marked}");
        let left = stores.admin.get_member_record(org, going).await;
        assert!(left.map_or(removed, |left| left.suspended_at.is_some()));
    }
    drop_table(table).await;
}

/// The removal of an owner takes more than one transaction. After the rule
/// was checked and before the first of them, the other owner leaves.
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_who_became_the_last_during_the_removal_stays() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let org = org(&stores).await;
    let (going, other) = (person(&stores, 0).await, person(&stores, 1).await);
    own(&stores, org, going).await;
    own(&stores, org, other).await;
    for n in 0..60 {
        let name = format!("G{n}");
        let group = stores.groups.create_group(org, &name, None);
        let group = group.await.unwrap().group_id;
        let added = stores.groups.add_group_member(org, group, going);
        added.await.unwrap();
    }

    let (slow, reached, go) = paused(&table);
    let removed = tokio::spawn(async move { slow.orgs.remove_member(org, going).await });
    tokio::task::block_in_place(|| reached.recv()).unwrap();
    stores.orgs.remove_member(org, other).await.unwrap();
    go.send(()).unwrap();

    let refused = removed.await.unwrap().unwrap_err();
    let last = Some(OrgRuleViolation::LastActiveOwner);
    assert_eq!(OrgRuleViolation::of(&refused), last);
    let kept = stores.admin.get_member_record(org, going).await.unwrap();
    assert!(kept.standing().is_usable_owner());
    drop_table(table).await;
}

#[tokio::test]
async fn verified_phone_is_unique_and_released_on_delete() {
    let Some(table) = test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::storage(table.clone());
    hekatekey_storage_contract::required_actions::a_verified_phone_is_unique_and_released_on_delete_in(
        s.orgs.as_ref(),
        s.scim.as_ref(),
        s.oidc.as_ref(),
    )
    .await;
    drop_table(table).await;
}

#[tokio::test]
async fn backfill_migrates_and_deduplicates_legacy_verified_phones() {
    let Some(table) = test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::storage(table.clone());
    let org_id = s
        .orgs
        .create_organization("LegacyBackfillOrg")
        .await
        .unwrap()
        .org_id;
    let dup_a = Uuid::now_v7();
    let dup_b = Uuid::now_v7();
    let unique_u = Uuid::now_v7();
    let other_u = Uuid::now_v7();

    for (id, email) in [
        (dup_a, "dupa@example.test"),
        (dup_b, "dupb@example.test"),
        (unique_u, "uniq@example.test"),
        (other_u, "other@example.test"),
    ] {
        s.orgs.upsert_user(id, Some(email), None).await.unwrap();
        s.orgs
            .add_member(org_id, id, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
    }

    // Write legacy pre-v0.8.0 profile JSON directly without `verified_phone_number`
    // or `VERIFIED_PHONE` sentinel items.
    for (id, phone) in [
        (dup_a, "+55 (11) 99999-1234"),
        (dup_b, "+5511999991234"),
        (unique_u, "+1 (555) 222-3333"),
    ] {
        let profile_json = serde_json::json!({
            "phone_number": phone,
            "phone_number_verified": true,
        })
        .to_string();
        let update = Expr::new("SET #profile = :p, v = v + :one")
            .name("#profile", "profile")
            .value(":p", profile_json.as_str())
            .value(":one", 1);
        table
            .update(Key::meta(format!("USER#{id}")), update, None)
            .await
            .unwrap();
    }

    // Before backfill, no sentinels exist yet.
    assert_eq!(
        s.oidc.user_by_verified_phone("+15552223333").await.unwrap(),
        None
    );

    // Running `schema::check` performs the one-time backfill and writes the marker.
    hekatekey_dynamodb::schema::check(&table).await.unwrap();

    // Unique legacy user is canonicalized and backed by a live sentinel.
    assert_eq!(
        s.oidc.user_by_verified_phone("+15552223333").await.unwrap(),
        Some(unique_u)
    );
    let uniq_prof = s.oidc.user_profile(unique_u).await.unwrap().unwrap();
    assert_eq!(uniq_prof.phone_number.as_deref(), Some("+15552223333"));
    assert_eq!(uniq_prof.phone_number_verified, Some(true));

    // Another user trying to claim the backfilled phone gets Conflict.
    let mut other_prof = s.oidc.user_profile(other_u).await.unwrap().unwrap();
    other_prof.phone_number = Some("+15552223333".to_string());
    other_prof.phone_number_verified = Some(true);
    let conflict = s.oidc.set_user_profile(other_u, &other_prof).await;
    assert!(
        matches!(conflict, Err(hekatekey_core::Error::Conflict(_))),
        "expected Conflict on backfilled verified phone, got {conflict:?}"
    );

    // Both duplicate legacy users had phone_number_verified cleared fail-closed.
    for id in [dup_a, dup_b] {
        let prof = s.oidc.user_profile(id).await.unwrap().unwrap();
        assert_eq!(prof.phone_number_verified, Some(false));
    }
    assert_eq!(
        s.oidc
            .user_by_verified_phone("+5511999991234")
            .await
            .unwrap(),
        None
    );

    // Second `schema::check` is an immediate no-op via the migration marker.
    hekatekey_dynamodb::schema::check(&table).await.unwrap();

    drop_table(table).await;
}

/// An item from when each account had one secret is moved when it is read:
/// one device with that secret, whose used codes stay used.
#[tokio::test]
async fn the_one_secret_of_an_account_becomes_its_device() {
    let Some(table) = test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::storage(table.clone());
    s.mfa.install_seed_key(&[7; 32]);
    let keeper = hekatekey_identity::totp_seed::TotpSeedKeeper::default();
    keeper.install_key(&[7; 32]);
    let org = s.orgs.create_organization("Acme").await.unwrap().org_id;
    let seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let used = Utc::now().timestamp() / 30;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    for (user, email, confirmed) in [
        (ada, "ada@example.com", true),
        (bob, "b@example.com", false),
    ] {
        s.orgs.upsert_user(user, Some(email), None).await.unwrap();
        let old = Item::new(Key::new(format!("USER#{user}"), "MFA"), "mfa")
            .with("org_id", org)
            .with("secret_base32", keeper.seal(user, seed).unwrap())
            .with_opt("confirmed_at", confirmed.then(Utc::now))
            .with_opt("last_accepted_counter", confirmed.then_some(used));
        assert!(table.put(old, None).await.unwrap());
    }
    let devices = s.mfa.otp_devices(ada).await.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(s.mfa.otp_devices(ada).await.unwrap(), devices, "moved once");
    assert!(!s.mfa.is_totp_enabled(bob).await.unwrap());
    for (step, counts) in [(used, false), (used + 1, true)] {
        let at = chrono::DateTime::from_timestamp(step * 30, 0).unwrap();
        let code = generate_current_totp_code(seed, at).unwrap();
        let verified = s
            .mfa
            .verify_totp_code(ada, &code, &Default::default())
            .await;
        assert_eq!(verified.unwrap(), counts, "{step}");
    }
}
