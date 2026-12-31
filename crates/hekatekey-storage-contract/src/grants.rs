//! What leads to tokens: pushed requests, authorization codes, consent,
//! resource servers, device authorizations and backchannel requests.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use hekatekey_identity::authorization::{
    AuthorizationCode, CodeRedemption, IssuedFromCode, ResourceServer,
};
use hekatekey_identity::backchannel::{
    BackchannelParameters, BackchannelPoll, BackchannelStatus, DeliveryMode, NewBackchannelRequest,
};
use hekatekey_identity::device::{
    ApprovedGrant, DevicePoll, DeviceRequest, DeviceStatus, NewDeviceAuthorization, PollDecision,
};
use hekatekey_identity::par::PushedRequest;
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

/// In the precision every backend keeps.
fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// An organization and a user.
async fn account(stores: &Stores) -> (Uuid, Uuid) {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let email = format!("{}@acme.test", Uuid::new_v4());
    let user = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some(&email), None)
        .await;
    (org.org_id, user.unwrap().user_id)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

pub async fn a_pushed_request_is_used_once(stores: &Stores) {
    let store = &stores.pushed_requests;
    let at = now();
    let mut request = PushedRequest {
        request_uri_hash: "hash".to_string(),
        client_id: "app".to_string(),
        // In order, and a name can repeat.
        parameters: vec![
            ("scope".to_string(), "openid".to_string()),
            ("resource".to_string(), "https://b".to_string()),
            ("resource".to_string(), "https://a".to_string()),
        ],
        signed: true,
        created_at: at,
        // The caller compares it: use does not.
        expires_at: at - Duration::seconds(1),
        consumed_at: None,
    };
    store.create_pushed_request(&request).await.unwrap();
    assert!(store.create_pushed_request(&request).await.is_err());
    let find = |hash| store.find_pushed_request(hash);
    assert_eq!(find("hash").await.unwrap().as_ref(), Some(&request));
    assert_eq!(find("other").await.unwrap(), None);
    let consume = |hash| store.consume_pushed_request(hash, at);
    let (a, b) = tokio::join!(consume("hash"), consume("hash"));
    assert_ne!(a.unwrap(), b.unwrap());
    assert!(!consume("other").await.unwrap());
    request.consumed_at = Some(at);
    assert_eq!(find("hash").await.unwrap(), Some(request));
}

fn code(hash: &str, org_id: Uuid, user_id: Uuid) -> AuthorizationCode {
    let at = now();
    AuthorizationCode {
        code_hash: hash.to_string(),
        client_id: "app".to_string(),
        redirect_uri: None,
        effective_redirect_uri: "https://app/cb".to_string(),
        user_id,
        org_id,
        session_id: Uuid::now_v7(),
        scopes: strings(&["openid", "read"]),
        resources: strings(&["https://api"]),
        code_challenge: Some("challenge".to_string()),
        code_challenge_method: Some("S256".to_string()),
        nonce: Some("n".to_string()),
        auth_time: at,
        acr: None,
        amr: strings(&["pwd"]),
        claims: Some(json!({"id_token": {"email": null}})),
        openid: true,
        offline_access: false,
        dpop_jkt: None,
        authorization_details: Some(json!([{"type": "payment", "amount": 1.5}])),
        additional_params: Default::default(),
        created_at: at,
        expires_at: at + Duration::minutes(1),
        consumed_at: None,
    }
}

pub async fn an_authorization_code_is_redeemed_once(stores: &Stores) {
    let store = &stores.authorization;
    let (org, user) = account(stores).await;
    let mut code = code("hash", org, user);
    store.create_code(&code).await.unwrap();
    assert!(store.create_code(&code).await.is_err());

    let at = now();
    let redeem = |hash| store.redeem_code(hash, at);
    let (a, b) = tokio::join!(redeem("hash"), redeem("hash"));
    code.consumed_at = Some(at);
    let outcomes = [a.unwrap(), b.unwrap()];
    let redeemed = CodeRedemption::Redeemed(code.clone());
    let used = |issued| CodeRedemption::AlreadyUsed {
        code: code.clone(),
        issued,
    };
    assert!(outcomes.contains(&redeemed), "{outcomes:?}");
    let nothing = IssuedFromCode::default();
    assert!(outcomes.contains(&used(nothing)), "{outcomes:?}");
    assert_eq!(redeem("other").await.unwrap(), CodeRedemption::Unknown);

    // A replay names what to revoke.
    let issued = IssuedFromCode {
        family_id: Some(Uuid::now_v7()),
        access_token_jti: Some(Uuid::now_v7()),
        access_token_expires_at: Some(at),
    };
    // The second redemption above came before there was anything to revoke:
    // the record says so.
    assert!(store.record_issued("hash", &issued).await.unwrap());
    assert!(!store.record_issued("other", &issued).await.unwrap());
    assert_eq!(redeem("hash").await.unwrap(), used(issued));
    let nothing = IssuedFromCode::default();
    store.record_issued("hash", &nothing).await.unwrap();
    assert_eq!(redeem("hash").await.unwrap(), used(nothing));
}

pub async fn a_code_and_its_replay_never_miss_each_other(stores: &Stores) {
    let store = &stores.authorization;
    let (org, user) = account(stores).await;
    let at = now();
    for round in 0..10 {
        let hash = format!("hash-{round}");
        store.create_code(&code(&hash, org, user)).await.unwrap();
        let first = store.redeem_code(&hash, at).await.unwrap();
        assert!(matches!(first, CodeRedemption::Redeemed(_)), "{first:?}");
        let issued = IssuedFromCode {
            family_id: Some(Uuid::now_v7()),
            access_token_jti: Some(Uuid::now_v7()),
            access_token_expires_at: Some(at),
        };
        let (replay, replayed) = tokio::join!(
            store.redeem_code(&hash, at),
            store.record_issued(&hash, &issued)
        );
        let CodeRedemption::AlreadyUsed { issued: seen, .. } = replay.unwrap() else {
            panic!("a used code was redeemed again");
        };
        assert!(replayed.unwrap() || seen == issued, "round {round}");
    }

    // With no replay, there is nothing to report.
    store.create_code(&code("once", org, user)).await.unwrap();
    store.redeem_code("once", at).await.unwrap();
    let nothing = IssuedFromCode::default();
    assert!(!store.record_issued("once", &nothing).await.unwrap());
}

pub async fn consent_accumulates_scopes_until_it_is_revoked(stores: &Stores) {
    let store = &stores.authorization;
    let (org, user) = account(stores).await;
    let (other, _) = account(stores).await;
    let grant = |client, org, scopes: &[&str]| {
        let scopes = strings(scopes);
        async move { store.grant_consent(user, client, org, &scopes).await }
    };
    assert_eq!(store.get_consent(user, "app", org).await.unwrap(), None);
    let first = grant("app", org, &["read"]).await.unwrap();
    let second = grant("app", org, &["write", "read"]).await.unwrap();
    assert_eq!(second.scopes, ["read", "write"]);
    assert_eq!(second.granted_at, first.granted_at);
    assert!(second.updated_at > first.updated_at);
    let read = store.get_consent(user, "app", org).await.unwrap();
    assert_eq!(read, Some(second.clone()));

    // Concurrent additions to a consent all count.
    grant("app", other, &[]).await.unwrap();
    let (a, b) = tokio::join!(grant("app", other, &["a"]), grant("app", other, &["b"]));
    a.unwrap();
    b.unwrap();
    let elsewhere = store.get_consent(user, "app", other).await.unwrap();
    let elsewhere = elsewhere.unwrap();
    assert_eq!(elsewhere.scopes, ["a", "b"]);
    assert!(grant("app", Uuid::now_v7(), &["a"]).await.is_err());

    let third = grant("https://client.example/id", org, &[]).await.unwrap();
    let listed = store.list_consents(user).await.unwrap();
    assert_eq!(listed, [second, elsewhere, third.clone()]);
    store.revoke_consent(user, "app", org).await.unwrap();
    store.revoke_consent(user, "app", org).await.unwrap();
    assert_eq!(store.get_consent(user, "app", org).await.unwrap(), None);
    stores.orgs.delete_organization(other).await.unwrap();
    assert_eq!(store.get_consent(user, "app", other).await.unwrap(), None);
    assert_eq!(store.list_consents(user).await.unwrap(), [third]);
}

pub async fn an_organizations_resource_wins_over_a_global_one(stores: &Stores) {
    let store = &stores.authorization;
    let (org, _) = account(stores).await;
    let resource = |uri: &str, org_id, name: &str| ResourceServer {
        resource: uri.to_string(),
        org_id,
        name: name.to_string(),
        created_at: now(),
    };
    let global = resource("https://api", None, "Global");
    let own = resource("https://api", Some(org), "Own");
    let second = resource("https://api/2", Some(org), "Second");
    for new in [&global, &own, &second] {
        assert_eq!(&store.create_resource(new).await.unwrap(), new);
        let taken = store.create_resource(new).await.unwrap_err();
        assert_eq!(taken.status_code(), 400);
        assert!(taken.to_string().contains("already registered"), "{taken}");
    }
    let orphan = resource("https://x", Some(Uuid::now_v7()), "X");
    assert!(store.create_resource(&orphan).await.is_err());

    let find = |org| store.find_resource("https://api", org);
    assert_eq!(find(Some(org)).await.unwrap().as_ref(), Some(&own));
    assert_eq!(find(None).await.unwrap().as_ref(), Some(&global));
    let elsewhere = find(Some(Uuid::now_v7())).await.unwrap();
    assert_eq!(elsewhere.as_ref(), Some(&global));
    assert_eq!(
        store.list_resources(Some(org)).await.unwrap(),
        [own, second]
    );
    assert_eq!(
        store.list_resources(None).await.unwrap(),
        vec![global.clone()]
    );

    store
        .delete_resource("https://api", Some(org))
        .await
        .unwrap();
    let again = store.delete_resource("https://api", Some(org)).await;
    assert!(again.unwrap_err().is_not_found());
    assert_eq!(find(Some(org)).await.unwrap(), Some(global));
    stores.orgs.delete_organization(org).await.unwrap();
    let gone = store.find_resource("https://api/2", Some(org)).await;
    assert_eq!(gone.unwrap(), None);
}

fn approval(org_id: Uuid, user_id: Uuid) -> ApprovedGrant {
    ApprovedGrant {
        user_id,
        org_id,
        session_id: Uuid::now_v7(),
        scopes: strings(&["read"]),
        resources: Vec::new(),
        auth_time: now(),
        acr: None,
        amr: strings(&["pwd"]),
        authorization_details: Some(json!([{"type": "payment"}])),
        agent_id: None,
    }
}

fn device(hash: &str, user_code: &str, org_id: Option<Uuid>) -> NewDeviceAuthorization {
    NewDeviceAuthorization {
        device_code_hash: hash.to_string(),
        user_code: user_code.to_string(),
        client_id: "tv".to_string(),
        org_id,
        request: DeviceRequest {
            scopes: strings(&["read"]),
            resources: Vec::new(),
            authorization_details: None,
            ..DeviceRequest::default()
        },
        interval_seconds: 5,
        expires_at: now() + Duration::minutes(10),
    }
}

pub async fn a_device_is_approved_and_its_grant_used_once(stores: &Stores) {
    let store = &stores.device;
    let (org, user) = account(stores).await;
    store.create(device("d1", "AAAA", Some(org))).await.unwrap();
    for (hash, user_code) in [("d2", "AAAA"), ("d1", "BBBB")] {
        let taken = store.create(device(hash, user_code, None)).await;
        assert_eq!(taken.unwrap_err().status_code(), 400);
    }
    let at = now();
    let pending = |code, at| store.find_pending_by_user_code(code, at);
    let found = pending("AAAA", at).await.unwrap().unwrap();
    assert_eq!(found.device_code_hash, "d1");
    assert_eq!(found.status, DeviceStatus::Pending);
    assert!(pending("BBBB", at).await.unwrap().is_none());
    let late = at + Duration::minutes(11);
    assert!(pending("AAAA", late).await.unwrap().is_none());

    let grant = approval(org, user);
    assert_eq!(store.consume("d1", at).await.unwrap(), None);
    assert!(!store.approve("d1", &grant, late).await.unwrap());
    let approve = || store.approve("d1", &grant, at);
    let (a, b) = tokio::join!(approve(), approve());
    assert_ne!(a.unwrap(), b.unwrap());
    assert!(!store.deny("d1", at).await.unwrap());
    assert!(pending("AAAA", at).await.unwrap().is_none());
    let approved = store.get("d1").await.unwrap().unwrap();
    assert_eq!(approved.status, DeviceStatus::Approved);
    assert_eq!(approved.grant.as_ref(), Some(&grant));

    assert_eq!(store.consume("d1", late).await.unwrap(), None);
    let (a, b) = tokio::join!(store.consume("d1", at), store.consume("d1", at));
    let used: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(used, vec![grant.clone()]);
    let consumed = store.get("d1").await.unwrap().unwrap();
    assert_eq!(consumed.status, DeviceStatus::Consumed);

    // One denied after it expired is denied all the same.
    store.create(device("d3", "CCCC", None)).await.unwrap();
    assert!(store.deny("d3", late).await.unwrap());
    assert!(!store.approve("d3", &grant, at).await.unwrap());
    let denied = store.get("d3").await.unwrap().unwrap();
    assert_eq!(denied.status, DeviceStatus::Denied);
    assert!(!store.approve("unknown", &grant, at).await.unwrap());

    stores.orgs.delete_organization(org).await.unwrap();
    assert!(store.get("d1").await.unwrap().is_none());
    assert!(store.get("d3").await.unwrap().is_some());
}

pub async fn polling_a_device_too_fast_slows_it_down(stores: &Stores) {
    let store = &stores.device;
    store.create(device("d1", "AAAA", None)).await.unwrap();
    let start = now();
    let poll = |seconds| async move {
        let at = start + Duration::seconds(seconds);
        match store.poll("d1", at).await.unwrap() {
            DevicePoll::Found {
                authorization,
                decision,
            } => (authorization, decision),
            DevicePoll::Unknown => panic!("the device is known"),
        }
    };
    let slow = |interval| PollDecision::SlowDown { interval };
    let (before, decision) = poll(0).await;
    assert_eq!(decision, PollDecision::OnTime);
    assert_eq!(before.last_polled_at, None);
    let (before, decision) = poll(1).await;
    assert_eq!(decision, slow(10));
    // As it was before this poll.
    assert_eq!(before.last_polled_at, Some(start));
    assert_eq!(before.interval_seconds, 5);
    let (before, decision) = poll(7).await;
    assert_eq!(before.interval_seconds, 10);
    assert_eq!(decision, slow(15));
    assert_eq!(poll(22).await.1, PollDecision::OnTime);

    // Of two at once, the second is judged against the first.
    let (a, b) = tokio::join!(poll(60), poll(60));
    let mut decisions = [a.1, b.1];
    decisions.sort_by_key(|d| *d != PollDecision::OnTime);
    assert_eq!(decisions, [PollDecision::OnTime, slow(20)]);
    let unknown = store.poll("unknown", start).await.unwrap();
    assert!(matches!(unknown, DevicePoll::Unknown));
}

pub async fn a_backchannel_request_is_decided_by_its_user(stores: &Stores) {
    let store = &stores.backchannel;
    let (org, user) = account(stores).await;
    let expires_at = now() + Duration::minutes(5);
    let request = |hash: &str, approval_id| NewBackchannelRequest {
        auth_req_id_hash: hash.to_string(),
        approval_id,
        client_id: "bank".to_string(),
        org_id: org,
        user_id: user,
        agent_id: Some(Uuid::now_v7()),
        delivery_mode: DeliveryMode::Ping,
        notification_endpoint: Some("https://bank/cb".to_string()),
        notification_token_sealed: Some(json!({"sealed": "x"})),
        parameters: BackchannelParameters {
            scopes: strings(&["openid"]),
            resources: Vec::new(),
            acr_values: Vec::new(),
            binding_message: Some("W4SCT".to_string()),
            authorization_details: None,
            claims: None,
        },
        csrf: "csrf".to_string(),
        interval_seconds: 5,
        expires_at,
    };
    let ids: Vec<Uuid> = (0..3).map(|_| Uuid::now_v7()).collect();
    for (n, id) in ids.iter().enumerate() {
        store.create(request(&format!("r{n}"), *id)).await.unwrap();
    }
    assert!(store.create(request("r9", ids[0])).await.is_err());
    let mut stranger = request("r9", Uuid::now_v7());
    stranger.user_id = Uuid::now_v7();
    assert!(store.create(stranger).await.is_err());

    let at = now();
    let late = at + Duration::minutes(6);
    let pending = |at| async move {
        let pending = store.pending_for_user(user, at).await.unwrap();
        pending.iter().map(|r| r.approval_id).collect::<Vec<_>>()
    };
    assert_eq!(pending(at).await, [ids[2], ids[1], ids[0]]);
    assert!(pending(late).await.is_empty());
    let read = store.get("r0").await.unwrap().unwrap();
    assert_eq!(read.status, BackchannelStatus::Pending);
    assert_eq!(read.delivery_mode, DeliveryMode::Ping);
    assert_eq!(read.notification_token_sealed, Some(json!({"sealed": "x"})));
    assert_eq!(store.get_by_approval(ids[0]).await.unwrap(), Some(read));
    let unknown = store.get_by_approval(Uuid::now_v7()).await;
    assert_eq!(unknown.unwrap(), None);

    let poll = |at| store.poll("r0", at);
    for expected in [
        PollDecision::OnTime,
        PollDecision::SlowDown { interval: 10 },
    ] {
        let BackchannelPoll::Found { decision, .. } = poll(at).await.unwrap() else {
            panic!("the request is known");
        };
        assert_eq!(decision, expected);
    }
    let unknown = store.poll("unknown", at).await.unwrap();
    assert!(matches!(unknown, BackchannelPoll::Unknown));

    let grant = approval(org, user);
    assert!(!store.approve(ids[0], &grant, late).await.unwrap());
    assert!(store.approve(ids[0], &grant, at).await.unwrap());
    assert!(!store.deny(ids[0], at).await.unwrap());
    assert!(!store.deny(ids[1], late).await.unwrap());
    assert!(store.deny(ids[1], at).await.unwrap());
    assert!(!store.approve(Uuid::now_v7(), &grant, at).await.unwrap());
    assert_eq!(pending(at).await, [ids[2]]);
    let denied = store.get("r1").await.unwrap().unwrap();
    assert_eq!(denied.status, BackchannelStatus::Denied);
    assert_eq!(denied.decided_at, Some(at));

    let (a, b) = tokio::join!(store.consume("r0", at), store.consume("r0", at));
    let used: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(used, [grant]);
    assert_eq!(store.consume("r1", at).await.unwrap(), None);

    stores.orgs.delete_organization(org).await.unwrap();
    assert!(store.get("r2").await.unwrap().is_none());
    assert!(pending(at).await.is_empty());
}

pub async fn backchannel_deliveries_are_leased_retried_and_completed(stores: &Stores) {
    let store = &stores.backchannel;
    let (org, user) = account(stores).await;
    let at = now();
    let lease = Duration::seconds(30);
    let make =
        |hash: &str, approval_id: Uuid, mode: DeliveryMode, expires_at| NewBackchannelRequest {
            auth_req_id_hash: hash.to_string(),
            approval_id,
            client_id: "bank".to_string(),
            org_id: org,
            user_id: user,
            agent_id: None,
            delivery_mode: mode,
            notification_endpoint: mode
                .notifies()
                .then(|| "https://bank.example/cb".to_string()),
            notification_token_sealed: mode.notifies().then(|| json!({"sealed": "x"})),
            parameters: BackchannelParameters {
                scopes: strings(&["openid"]),
                resources: Vec::new(),
                acr_values: Vec::new(),
                binding_message: None,
                authorization_details: None,
                claims: None,
            },
            csrf: "csrf".to_string(),
            interval_seconds: 5,
            expires_at,
        };

    let long_exp = at + Duration::minutes(10);
    let short_exp = at + Duration::seconds(10);
    let id_poll = Uuid::now_v7();
    let id_ping = Uuid::now_v7();
    let id_push = Uuid::now_v7();
    let id_denied = Uuid::now_v7();
    let id_exp = Uuid::now_v7();
    let id_race = Uuid::now_v7();

    store
        .create(make("q-poll", id_poll, DeliveryMode::Poll, long_exp))
        .await
        .unwrap();
    store
        .create(make("q-ping", id_ping, DeliveryMode::Ping, long_exp))
        .await
        .unwrap();
    store
        .create(make("q-push", id_push, DeliveryMode::Push, long_exp))
        .await
        .unwrap();
    store
        .create(make("q-denied", id_denied, DeliveryMode::Push, long_exp))
        .await
        .unwrap();
    store
        .create(make("q-exp", id_exp, DeliveryMode::Push, short_exp))
        .await
        .unwrap();

    // Pending (undecided) requests are not in the delivery queue.
    assert!(store
        .claim_pending_deliveries(10, at, lease, None)
        .await
        .unwrap()
        .is_empty());

    // Approving/denying enqueues only ping and push requests, never poll.
    let grant = approval(org, user);
    assert!(store.approve(id_poll, &grant, at).await.unwrap());
    assert!(store.approve(id_ping, &grant, at).await.unwrap());
    assert!(store.approve(id_push, &grant, at).await.unwrap());
    assert!(store.deny(id_denied, at).await.unwrap());
    assert!(store.approve(id_exp, &grant, at).await.unwrap());

    let claimed = store
        .claim_pending_deliveries(10, at, lease, None)
        .await
        .unwrap();
    let mut hashes: Vec<&str> = claimed
        .iter()
        .map(|d| d.request.auth_req_id_hash.as_str())
        .collect();
    hashes.sort();
    assert_eq!(hashes, vec!["q-denied", "q-exp", "q-ping", "q-push"]);
    assert!(claimed.iter().all(|d| d.attempts == 0));

    // Active leases prevent double claiming.
    assert!(store
        .claim_pending_deliveries(10, at + Duration::seconds(1), lease, None)
        .await
        .unwrap()
        .is_empty());

    // Concurrent claims on one due item grant the lease to exactly one caller.
    store
        .create(make("q-race", id_race, DeliveryMode::Push, long_exp))
        .await
        .unwrap();
    assert!(store.approve(id_race, &grant, at).await.unwrap());
    let (a, b) = tokio::join!(
        store.claim_pending_deliveries(10, at, lease, None),
        store.claim_pending_deliveries(10, at, lease, None),
    );
    let winners: Vec<_> = a.unwrap().into_iter().chain(b.unwrap()).collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].request.auth_req_id_hash, "q-race");

    // Retry schedules delivery for next_attempt_at and records attempt count.
    let retry_at = at + Duration::seconds(20);
    store
        .retry_delivery("q-push", 1, retry_at, "HTTP 503")
        .await
        .unwrap();
    assert!(store
        .claim_pending_deliveries(10, at + Duration::seconds(10), lease, Some(id_push))
        .await
        .unwrap()
        .is_empty());
    let retried = store
        .claim_pending_deliveries(10, retry_at, lease, Some(id_push))
        .await
        .unwrap();
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].request.auth_req_id_hash, "q-push");
    assert_eq!(retried[0].attempts, 1);

    // Complete with consume=true transitions an approved push grant to consumed
    // and removes it from the queue; consume=false keeps ping approved for polling.
    store
        .complete_delivery("q-push", retry_at + Duration::seconds(1), true)
        .await
        .unwrap();
    assert_eq!(
        store.get("q-push").await.unwrap().unwrap().status,
        BackchannelStatus::Consumed
    );
    store
        .complete_delivery("q-ping", retry_at + Duration::seconds(1), false)
        .await
        .unwrap();
    assert_eq!(
        store.get("q-ping").await.unwrap().unwrap().status,
        BackchannelStatus::Approved
    );

    // Failing a delivery removes it from the queue permanently.
    store
        .fail_delivery("q-denied", 1, "HTTP 400")
        .await
        .unwrap();

    // After the lease expires, q-race becomes claimable again; q-exp has
    // expired past short_exp and is never returned; completed/failed items
    // never return.
    let after_lease = at + lease + Duration::seconds(5);
    let redelivered = store
        .claim_pending_deliveries(10, after_lease, lease, None)
        .await
        .unwrap();
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].request.auth_req_id_hash, "q-race");
}
