//! What the storage contract cannot see of signing keys, codes, consent and
//! decoupled grants: races between many, interrupted deletions and the read
//! concern of the reads that authorize.

use crate::support::{migrated, TestDb};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use futures_util::future::join_all;
use hekatekey_identity::authorization::{
    AuthorizationCode, AuthorizationCodeStore, CodeRedemption, ConsentStore, ResourceServer,
    ResourceStore,
};
use hekatekey_identity::backchannel::{
    BackchannelParameters, BackchannelPoll, BackchannelStore, DeliveryMode, NewBackchannelRequest,
};
use hekatekey_identity::device::{
    ApprovedGrant, DeviceAuthorizationStore, DevicePoll, DeviceRequest, NewDeviceAuthorization,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::{
    generate_signing_key, KeyEncryptionKey, SigningAlgorithm, SigningKeyState, SigningKeyStore,
};
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::{work, Db};
use uuid::Uuid;

const API: &str = "https://api.test";

struct World {
    test: TestDb,
    orgs: MongoOrganizationStore,
    authorization: MongoAuthorizationStore,
    devices: MongoDeviceAuthorizationStore,
    requests: MongoBackchannelStore,
}

async fn world() -> Option<World> {
    let test = migrated().await?;
    let db = || test.db.clone();
    Some(World {
        orgs: MongoOrganizationStore::new(db()),
        authorization: MongoAuthorizationStore::new(db()),
        devices: MongoDeviceAuthorizationStore::new(db()),
        requests: MongoBackchannelStore::new(db()),
        test,
    })
}

fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

fn grant(org_id: Uuid, user_id: Uuid) -> ApprovedGrant {
    ApprovedGrant {
        user_id,
        org_id,
        session_id: Uuid::now_v7(),
        scopes: vec!["read".to_string()],
        resources: Vec::new(),
        auth_time: now(),
        acr: None,
        amr: Vec::new(),
        authorization_details: None,
        agent_id: None,
    }
}

impl World {
    /// An organization and its only member, an account that has no email and so
    /// goes with its membership.
    async fn account(&self) -> (Uuid, Uuid) {
        let org = self.orgs.create_organization("Acme").await.expect("org");
        let user = Uuid::now_v7();
        self.orgs.upsert_user(user, None, None).await.expect("user");
        let (role, active) = (Role::Member, MemberStatus::Active);
        let joined = self.orgs.add_member(org.org_id, user, role, active);
        joined.await.expect("member");
        (org.org_id, user)
    }

    async fn code(&self, hash: &str, org_id: Uuid, user_id: Uuid) {
        let at = now();
        let code = AuthorizationCode {
            code_hash: hash.to_string(),
            client_id: "app".to_string(),
            redirect_uri: None,
            effective_redirect_uri: "https://app.test/cb".to_string(),
            user_id,
            org_id,
            session_id: Uuid::now_v7(),
            scopes: Vec::new(),
            resources: Vec::new(),
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            auth_time: at,
            acr: None,
            amr: Vec::new(),
            claims: None,
            openid: true,
            offline_access: false,
            dpop_jkt: None,
            authorization_details: None,
            additional_params: Default::default(),
            created_at: at,
            expires_at: at + Duration::minutes(1),
            consumed_at: None,
        };
        self.authorization.create_code(&code).await.expect("code");
    }

    async fn device(&self, hash: &str, user_code: &str, org_id: Uuid) {
        let new = NewDeviceAuthorization {
            device_code_hash: hash.to_string(),
            user_code: user_code.to_string(),
            client_id: "tv".to_string(),
            org_id: Some(org_id),
            request: DeviceRequest {
                scopes: Vec::new(),
                resources: Vec::new(),
                authorization_details: None,
                ..DeviceRequest::default()
            },
            interval_seconds: 5,
            expires_at: now() + Duration::minutes(10),
        };
        self.devices.create(new).await.expect("device");
    }

    /// Returns its approval id.
    async fn request(&self, hash: &str, org_id: Uuid, user_id: Uuid) -> Uuid {
        let approval_id = Uuid::now_v7();
        let new = NewBackchannelRequest {
            auth_req_id_hash: hash.to_string(),
            approval_id,
            client_id: "bank".to_string(),
            org_id,
            user_id,
            agent_id: None,
            delivery_mode: DeliveryMode::Ping,
            notification_endpoint: Some("https://bank.test/cb".to_string()),
            notification_token_sealed: None,
            parameters: BackchannelParameters {
                scopes: Vec::new(),
                resources: Vec::new(),
                acr_values: Vec::new(),
                binding_message: None,
                authorization_details: None,
                claims: None,
            },
            csrf: "csrf".to_string(),
            interval_seconds: 5,
            expires_at: now() + Duration::minutes(10),
        };
        self.requests.create(new).await.expect("request");
        approval_id
    }

    async fn consent(&self, org_id: Uuid, user_id: Uuid) {
        let scopes = ["read".to_string()];
        let consent = self
            .authorization
            .grant_consent(user_id, "app", org_id, &scopes);
        consent.await.expect("consent");
    }
}

async fn count(db: &Db, collection: &str) -> u64 {
    let documents = db.collection::<Document>(collection);
    documents.count_documents(doc! {}).await.expect("count")
}

/// The first pass of the deletion fails: what is left grants nothing, and the
/// second pass deletes it.
#[tokio::test]
async fn nothing_is_granted_for_an_organization_that_is_gone() {
    let Some(w) = world().await else { return };
    let (org, user) = w.account().await;
    w.code("code", org, user).await;
    w.consent(org, user).await;
    w.device("device", "AAAA", org).await;
    let approval = w.request("request", org, user).await;
    let decided = w.request("decided", org, user).await;
    let (at, grant) = (now(), grant(org, user));
    assert!(w.requests.approve(decided, &grant, at).await.unwrap());
    let resource = ResourceServer {
        resource: API.to_string(),
        org_id: Some(org),
        name: "API".to_string(),
        created_at: at,
    };
    w.authorization.create_resource(&resource).await.unwrap();

    let find = doc! { "failCommands": ["find"], "errorCode": 8000 };
    let fault = w.test.fail(1, find).await;
    w.orgs.delete_organization(org).await.unwrap();
    fault.clear().await;
    let left = [
        ("authorization_codes", 1),
        ("consents", 1),
        ("device_authorizations", 1),
        ("backchannel_requests", 2),
        ("resources", 1),
    ];
    for (collection, documents) in left {
        let found = count(&w.test.db, collection).await;
        assert_eq!(found, documents, "{collection}: it was interrupted");
    }

    let redeemed = w.authorization.redeem_code("code", at).await.unwrap();
    assert_eq!(redeemed, CodeRedemption::Unknown);
    let consent = w.authorization.get_consent(user, "app", org).await;
    assert!(consent.unwrap().is_none());
    let resource = w.authorization.find_resource(API, Some(org)).await;
    assert!(resource.unwrap().is_none());
    assert!(w.devices.get("device").await.unwrap().is_none());
    let pending = w.devices.find_pending_by_user_code("AAAA", at).await;
    assert!(pending.unwrap().is_none());
    let polled = w.devices.poll("device", at).await.unwrap();
    assert_eq!(polled, DevicePoll::Unknown);
    assert!(!w.devices.approve("device", &grant, at).await.unwrap());
    assert!(w.requests.get("request").await.unwrap().is_none());
    let found = w.requests.get_by_approval(approval).await;
    assert!(found.unwrap().is_none());
    let polled = w.requests.poll("request", at).await.unwrap();
    assert_eq!(polled, BackchannelPoll::Unknown);
    assert!(!w.requests.approve(approval, &grant, at).await.unwrap());
    assert!(w.requests.consume("decided", at).await.unwrap().is_none());
    let lease = Duration::seconds(30);
    let claimed = w.requests.claim_pending_deliveries(10, at, lease, None);
    assert!(claimed.await.unwrap().is_empty());

    let later = Utc::now() + Duration::minutes(11);
    work::finish_due(&w.test.db, later).await.unwrap();
    for (collection, _) in left {
        assert_eq!(count(&w.test.db, collection).await, 0, "{collection}");
    }
    w.test.drop().await;
}

/// Its other organization stays.
#[tokio::test]
async fn nothing_is_granted_for_an_account_that_is_gone() {
    let Some(w) = world().await else { return };
    let (org, user) = w.account().await;
    w.code("code", org, user).await;
    w.consent(org, user).await;
    let approval = w.request("request", org, user).await;

    // The deletion of the account is a job of its own, and the first find of
    // its first pass fails.
    let batch = doc! { "failCommands": ["find"], "errorCode": 8000 };
    let skipped = finds_before_the_first_pass(&w).await;
    let fault = w.test.fail_after(skipped, batch).await;
    w.orgs.remove_member(org, user).await.unwrap();
    fault.clear().await;
    assert!(w.orgs.get_user(user).await.is_err());
    assert_eq!(count(&w.test.db, "consents").await, 1, "interrupted");

    let at = now();
    let redeemed = w.authorization.redeem_code("code", at).await.unwrap();
    assert_eq!(redeemed, CodeRedemption::Unknown);
    let consent = w.authorization.get_consent(user, "app", org).await;
    assert!(consent.unwrap().is_none());
    let grant = grant(org, user);
    assert!(!w.requests.approve(approval, &grant, at).await.unwrap());

    let later = Utc::now() + Duration::minutes(11);
    work::finish_due(&w.test.db, later).await.unwrap();
    for collection in ["authorization_codes", "consents", "backchannel_requests"] {
        assert_eq!(count(&w.test.db, collection).await, 0, "{collection}");
    }
    w.test.drop().await;
}

/// How many times removing a member reads before the account that goes with it
/// is deleted: seen on another account.
async fn finds_before_the_first_pass(w: &World) -> i32 {
    let (org, user) = w.account().await;
    w.test.sent.lock().unwrap().clear();
    w.orgs.remove_member(org, user).await.unwrap();
    let sent = w.test.sent.lock().unwrap();
    let left = sent.iter().position(|event| {
        event.command_name == "insert" && event.command.get_str("insert").ok() == Some("work")
    });
    let before = sent.iter().take(left.expect("a job"));
    let finds = before.filter(|event| event.command_name == "find").count();
    i32::try_from(finds).unwrap()
}

/// Rotations, publications and activations of several instances.
#[tokio::test]
async fn one_key_signs_however_many_change_it_at_once() {
    let Some(w) = world().await else { return };
    let keys = MongoSigningKeyStore::new(w.test.db.clone());
    let kek = KeyEncryptionKey::from_bytes(&[42; 32]).unwrap();
    let (alg, delay) = (SigningAlgorithm::Es256, Duration::minutes(10));
    let fresh = || generate_signing_key(&kek).unwrap();
    let first = join_all((0..4).map(|_| keys.ensure_active(fresh()))).await;
    let first: Vec<_> = first.into_iter().map(|key| key.unwrap().kid).collect();
    assert!(first.iter().all(|kid| *kid == first[0]));

    for _ in 0..3 {
        let at = now();
        let (rotated, published, activated, retired) = tokio::join!(
            join_all((0..2).map(|_| keys.rotate(fresh(), at, delay))),
            keys.publish_next(fresh(), at, at),
            keys.activate_next(alg, at, delay),
            keys.retire_expired(at),
        );
        assert!(rotated.iter().all(Result::is_ok), "{rotated:?}");
        published.unwrap();
        activated.unwrap();
        retired.unwrap();
        let listed = keys.list_keys().await.unwrap();
        let in_state = |state| listed.iter().filter(move |key| key.state == state);
        let active: Vec<_> = in_state(SigningKeyState::Active).collect();
        assert_eq!(active.len(), 1);
        let (signing, _) = keys.active_key_material(alg).await.unwrap().unwrap();
        assert_eq!(&signing, active[0]);
        // Private halves are kept only of keys that sign, or will.
        let next = in_state(SigningKeyState::Next).count() as u64;
        assert!(next <= 1);
        assert_eq!(count(&w.test.db, "signing_key_secrets").await, 1 + next);
    }
    w.test.drop().await;
}

#[tokio::test]
async fn a_delivery_is_claimed_by_one_of_many() {
    let Some(w) = world().await else { return };
    let (org, user) = w.account().await;
    let (at, grant) = (now(), grant(org, user));
    for n in 0..6 {
        let approval = w.request(&format!("r{n}"), org, user).await;
        assert!(w.requests.approve(approval, &grant, at).await.unwrap());
    }
    let lease = Duration::seconds(30);
    let claim = || w.requests.claim_pending_deliveries(3, at, lease, None);
    let claimed = join_all((0..4).map(|_| claim())).await;
    let claimed: Vec<_> = claimed.into_iter().map(Result::unwrap).collect();
    assert!(claimed.iter().all(|claimed| claimed.len() <= 3));
    let claimed = claimed.into_iter().flatten();
    let mut claimed: Vec<_> = claimed.map(|d| d.request.auth_req_id_hash).collect();
    claimed.sort_unstable();
    assert_eq!(claimed, ["r0", "r1", "r2", "r3", "r4", "r5"]);
    w.test.drop().await;
}

/// The claim of a user code is deleted with its device.
#[tokio::test]
async fn a_user_code_is_free_again_when_its_device_is_deleted() {
    let Some(w) = world().await else { return };
    let (org, _) = w.account().await;
    w.device("device", "AAAA", org).await;
    let ttl = |document: Option<Document>| *document.unwrap().get_datetime("ttl").unwrap();
    let device = w.test.db.read("device_authorizations", doc! {}).await;
    let claim = doc! { "owner": "device" };
    let claim = w.test.db.read("unique", claim).await.unwrap();
    assert_eq!(ttl(claim), ttl(device.unwrap()));
    w.test.drop().await;
}

#[tokio::test]
async fn reads_that_authorize_are_linearizable() {
    let Some(w) = world().await else { return };
    let (org, user) = w.account().await;
    w.consent(org, user).await;
    w.device("device", "AAAA", org).await;
    let approval = w.request("request", org, user).await;
    w.test.sent.lock().unwrap().clear();

    let consent = w.authorization.get_consent(user, "app", org).await;
    assert!(consent.unwrap().is_some());
    assert!(w.devices.get("device").await.unwrap().is_some());
    let pending = w.devices.find_pending_by_user_code("AAAA", now()).await;
    assert!(pending.unwrap().is_some());
    assert!(w.requests.get("request").await.unwrap().is_some());
    let found = w.requests.get_by_approval(approval).await;
    assert!(found.unwrap().is_some());

    let sent = w.test.sent.lock().unwrap().clone();
    let mut linearizable = 0;
    for event in sent.iter().filter(|event| event.command_name == "find") {
        let level = event.command.get_document("readConcern").unwrap();
        let collection = event.command.get_str("find").unwrap();
        // Who has a unique value is confirmed by the read of its owner.
        if collection != "unique" {
            let level = level.get_str("level").unwrap();
            assert_eq!(level, "linearizable", "{collection}");
            linearizable += 1;
        }
    }
    assert_eq!(linearizable, 3 + 2 + 2 + 3 + 3);
    w.test.drop().await;
}
