//! What the shared scenarios cannot ask about OAuth and agents, because it is
//! about how this backend works: gates, interrupted walks, races, and expired
//! items DynamoDB has not deleted yet. See `table_e2e.rs` for how to run them.

mod support;

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt};
use hekatekey_dynamodb::tx::Expr;
use hekatekey_dynamodb::{work, Item, Key, Table};
use hekatekey_identity::agent::{DelegationScope, NewAgent};
use hekatekey_identity::authorization::ResourceServer;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::device::{DeviceRequest, NewDeviceAuthorization};
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, NewOAuthClient};
use hekatekey_identity::refresh::{
    FamilyRevocationReason, NewRefreshFamily, RefreshExchange, RefreshPolicy, RefreshRejection,
    RefreshRule,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{SessionLimits, SessionRule};
use hekatekey_identity::signing_key::{generate_signing_key, KeyEncryptionKey, SigningKeyState};
use hekatekey_storage_contract::Stores;
use support::{drop_table, stores, test_table};
use uuid::Uuid;

/// More than one transaction or batch takes.
const MANY: usize = 250;

const DAY: Duration = Duration::days(1);

/// `MANY` calls, some at a time: against the real service each is a round
/// trip.
async fn many<T, F: std::future::Future<Output = T>>(call: impl Fn(usize) -> F) -> Vec<T> {
    stream::iter((0..MANY).map(call))
        .buffered(20)
        .collect()
        .await
}

struct Account {
    org: Uuid,
    user: Uuid,
    session: Uuid,
}

async fn account(stores: &Stores) -> Account {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let org = org.org_id;
    let user = Uuid::now_v7();
    let email = format!("{user}@example.com");
    stores
        .orgs
        .upsert_user(user, Some(&email), None)
        .await
        .unwrap();
    let session = stores
        .sessions
        .create_session(hekatekey_storage_contract::started(
            Uuid::new_v4(),
            user,
            org,
            SessionLimits::lasting(DAY),
            None,
            None,
        ));
    let session = session.await.unwrap().unwrap().session_id;
    Account { org, user, session }
}

/// A family of client `app` whose first token's hash is `token`.
async fn family(stores: &Stores, account: &Account, token: &str, offline: bool) -> Uuid {
    let new = NewRefreshFamily {
        org_id: account.org,
        user_id: account.user,
        session_id: account.session,
        scopes: ScopeSet::empty(),
        absolute_expires_at: Utc::now() + DAY * 7,
        client_id: "app".to_string(),
        offline,
        context: None,
    };
    let idle = Utc::now() + DAY;
    let family = stores.refresh_tokens.create_family(new, token, idle).await;
    family.unwrap().family_id
}

fn rule() -> RefreshRule {
    RefreshRule {
        policy: RefreshPolicy::default(),
        session: SessionRule::every(SessionLimits::lasting(DAY)),
    }
}

async fn revoked(stores: &Stores, family: Uuid) -> bool {
    let status = stores.refresh_tokens.family_status(family).await;
    status.unwrap().unwrap().family.revoked_at.is_some()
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

async fn stamped(table: &Table, families: &[Uuid]) -> usize {
    let key = |id| Key::meta(format!("FAMILY#{id}"));
    let keys: Vec<Key> = families.iter().map(key).collect();
    let items = table.get_many(&keys).await.unwrap();
    let stamped = |i: &&Item| i.opt_time("revoked_at").unwrap().is_some();
    items.iter().flatten().filter(stamped).count()
}

#[tokio::test]
async fn revoking_many_families_takes_effect_before_each_is_stamped() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let account = account(&stores).await;
    let offline = |n: usize| n % 2 == 1;
    let start = |prefix: &'static str| {
        let (stores, account) = (&stores, &account);
        many(move |n| async move {
            let token = format!("{prefix}{n}");
            family(stores, account, &token, offline(n)).await
        })
    };

    // The session's gate alone, as if the call had stopped there.
    let families = start("a").await;
    let gate = || {
        Expr::new(
            "SET family_epoch = :one, families_revoked_at = :now, families_revoked_reason = :why",
        )
        .value(":one", 1)
        .value(":now", Utc::now())
        .value(":why", "session_ended")
    };
    let key = Key::meta(format!("SESSION#{}", account.session));
    table.update(key, gate(), None).await.unwrap().unwrap();
    let session = account.session;
    left_over(&table, |i| {
        i.with("job", "revoke_session_families")
            .with("other_id", session)
    })
    .await;
    assert!(revoked(&stores, families[0]).await);
    assert!(!revoked(&stores, families[1]).await, "offline access");
    let tokens = &stores.refresh_tokens;
    let refused = tokens.exchange("a0", "next", &rule()).await.unwrap();
    assert!(matches!(
        refused,
        RefreshExchange::Rejected {
            rejection: RefreshRejection::FamilyRevoked,
            ..
        }
    ));
    // Revoked already, stamped or not.
    let again = tokens.revoke_family(families[0], FamilyRevocationReason::Revoked);
    assert!(!again.await.unwrap());
    let later = family(&stores, &account, "later", false).await;
    finish(&table).await;
    assert_eq!(stamped(&table, &families).await, MANY / 2);
    assert!(!revoked(&stores, later).await);

    // The client's: what is left of the first ones, and all of these.
    let more = start("b").await;
    let revoke = || tokens.revoke_families_for_client("app");
    assert_eq!(revoke().await.unwrap(), (MANY / 2 + 1 + MANY) as u64);
    assert_eq!(revoke().await.unwrap(), 0);
    assert_eq!(stamped(&table, &families).await, MANY);
    assert_eq!(stamped(&table, &more).await, MANY);
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_racing_a_revocation_never_leaves_a_usable_token() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let account = account(&stores).await;
    let tokens = &stores.refresh_tokens;
    for n in 0..20 {
        let (first, next) = (format!("t{n}"), format!("n{n}"));
        let id = family(&stores, &account, &first, false).await;
        let rule = rule();
        let (exchange, revoke) = tokio::join!(
            tokens.exchange(&first, &next, &rule),
            tokens.revoke_families_for_session(account.session, FamilyRevocationReason::Revoked)
        );
        exchange.unwrap();
        assert_eq!(revoke.unwrap(), 1);
        assert!(revoked(&stores, id).await);
        let after = tokens.exchange(&next, "after", &rule).await.unwrap();
        assert!(!matches!(after, RefreshExchange::Rotated { .. }));
    }
    drop_table(table).await;
}

/// The kill switch: an agent's token, and the 250 exchanged from it.
#[tokio::test]
async fn denying_a_token_with_many_descendants_can_be_resumed() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let org = account(&stores).await.org;
    let expires = Utc::now() + Duration::minutes(10);
    let root = Uuid::new_v4();
    let ids: Vec<Uuid> = (0..MANY).map(|_| Uuid::new_v4()).collect();
    let bindings = &stores.token_bindings;
    // Fifty from the root, and chains of five.
    many(|n| {
        let parent = if n < 50 { root } else { ids[n - 50] };
        bindings.record_lineage(ids[n], org, Some(parent), None, expires)
    })
    .await
    .into_iter()
    .for_each(Result::unwrap);

    // As if a first call had stopped after some of them.
    for id in &ids[..10] {
        let deny = stores.refresh_tokens.deny(*id, org, expires);
        deny.await.unwrap();
    }
    let rest = bindings.revoke_descendants(root).await.unwrap();
    assert_eq!(rest, MANY as u64 - 10);
    let denied = many(|n| stores.refresh_tokens.is_denied(ids[n])).await;
    assert!(denied.into_iter().all(Result::unwrap));
    drop_table(table).await;
}

fn device(hash: &str, expires_at: DateTime<Utc>) -> NewDeviceAuthorization {
    NewDeviceAuthorization {
        device_code_hash: hash.to_string(),
        user_code: "AAAA".to_string(),
        client_id: "tv".to_string(),
        org_id: None,
        request: DeviceRequest {
            scopes: Vec::new(),
            resources: Vec::new(),
            authorization_details: None,
            ..DeviceRequest::default()
        },
        interval_seconds: 5,
        expires_at,
    }
}

/// PostgreSQL deletes a device authorization a day after it expired, and its
/// user code is free again. DynamoDB may take longer.
#[tokio::test]
async fn a_user_code_is_free_again_although_its_item_is_still_there() {
    let Some(table) = test_table().await else {
        return;
    };
    let store = &stores(&table).device;
    let now = Utc::now();
    let hour = Duration::hours(1);
    store.create(device("d1", now - DAY + hour)).await.unwrap();
    assert!(store.create(device("d2", now + hour)).await.is_err());
    drop_table(table).await;

    let table = test_table().await.unwrap();
    let store = &stores(&table).device;
    store.create(device("d1", now - DAY - hour)).await.unwrap();
    store.create(device("d2", now + hour)).await.unwrap();
    let found = store.find_pending_by_user_code("AAAA", now).await;
    assert_eq!(found.unwrap().unwrap().device_code_hash, "d2");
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
async fn a_deleted_organization_leaves_no_client_behind() {
    let Some(table) = test_table().await else {
        return;
    };
    let stores = stores(&table);
    let user = account(&stores).await.user;
    let before = all_keys(&table).await;
    let org = stores.orgs.create_organization("Gone").await.unwrap();
    let org = org.org_id;
    let metadata = serde_json::json!({"redirect_uris": ["https://app.example.com/cb"]});
    let metadata = ClientMetadata::from_json(&metadata).unwrap();
    for n in 0..60 {
        let client_id = format!("client{n}");
        let client = NewOAuthClient {
            client_id: client_id.clone(),
            org_id: org,
            metadata: metadata.clone(),
            source: ClientSource::Dynamic,
            secret_hash: Some("hash".to_string()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: Some(format!("rat{n}")),
            created_by: None,
        };
        stores.oauth_clients.create(client).await.unwrap();
        let agent = NewAgent {
            client_id,
            org_id: org,
            sponsor_user_id: user,
            name: "A".to_string(),
            description: String::new(),
            allowed_scopes: ScopeSet::empty(),
            allowed_resources: Vec::new(),
            may_act_for: DelegationScope::Sponsor,
            created_by: user,
            expires_at: None,
        };
        stores.agents.create_agent(agent).await.unwrap();
    }
    let key = stores
        .clients
        .create_client(org, "svc", "hash", ScopeSet::empty());
    key.await.unwrap();
    let token = stores
        .initial_access_tokens
        .create(org, "initial", Utc::now() + DAY, None, None);
    token.await.unwrap();
    let member = (Role::Member, MemberStatus::Active);
    let join = stores.orgs.add_member(org, user, member.0, member.1);
    join.await.unwrap();
    let links = &stores.federated_identities;
    links.link(org, "https://idp", "s", user).await.unwrap();
    let authorization = &stores.authorization;
    let consent = authorization.grant_consent(user, "client1", org, &[]);
    consent.await.unwrap();
    let resource = ResourceServer {
        resource: "https://api".to_string(),
        org_id: Some(org),
        name: "API".to_string(),
        created_at: Utc::now(),
    };
    authorization.create_resource(&resource).await.unwrap();

    // Interrupted: only the tombstone and the work item were written.
    let gate = Expr::new("SET deleted_at = :now").value(":now", Utc::now());
    let key = Key::meta(format!("ORG#{org}"));
    table.update(key, gate, None).await.unwrap().unwrap();
    left_over(&table, |i| {
        i.with("job", "delete_organization").with("org_id", org)
    })
    .await;
    let client = stores.oauth_clients.get("client1").await;
    assert!(client.unwrap().is_none());
    let agent = stores.agents.find_by_client("client1").await;
    assert!(agent.unwrap().is_none());
    finish(&table).await;
    let after = all_keys(&table).await;
    assert_eq!(after, before);
    drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_active_key_has_a_private_half_however_rotations_race() {
    let Some(table) = test_table().await else {
        return;
    };
    let keys = stores(&table).signing_keys;
    let fresh = || {
        let kek = KeyEncryptionKey::from_bytes(&[42u8; 32]).unwrap();
        generate_signing_key(&kek).unwrap()
    };
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let (keys, key) = (keys.clone(), fresh());
        tasks.push(tokio::spawn(async move {
            keys.rotate(key, Utc::now(), DAY).await.unwrap()
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let listed = keys.list_keys().await.unwrap();
    assert_eq!(listed.len(), 8);
    let active = listed.iter().filter(|k| k.state == SigningKeyState::Active);
    assert_eq!(active.count(), 1);
    let sealed = |i: &&Item| i.opt_bytes("sealed_ciphertext").unwrap().is_some();
    let items = table.query("KEYS", "").await.unwrap();
    assert_eq!(items.iter().filter(sealed).count(), 1);
    drop_table(table).await;
}
