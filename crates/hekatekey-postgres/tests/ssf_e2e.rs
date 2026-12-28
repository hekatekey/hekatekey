//! Real-Postgres tests for the Shared Signals storage: the security event
//! outbox, stream records, the per-stream delivery queue (fan-out exactly
//! once, per-stream order, leases, poll acknowledgement, status rules) and
//! the SET signing keys. Scratch database per test; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::security_event::{
    EventSubject, SecurityEvent, SecurityEventKind, SecurityEventSink, CAEP_SESSION_REVOKED,
    RISC_ACCOUNT_DISABLED,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::ssf::store::{
    DeliveryMethod, NewDelivery, NewStream, SsfStore, StatusActor, Stream, StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{DefaultSubjects, SubjectFormat, SubjectIdentifier};
use hekatekey_identity::ssf::{plan_delivery, stream_updated_delivery, Transmitter};
use hekatekey_postgres::{PgOrganizationStore, PgSecurityEventSink, PgSsfStore};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_ssf_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("admin connection");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate scratch database");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

const ISS: &str = "https://id.example.com";

fn transmitter() -> Transmitter {
    Transmitter {
        issuer: ISS.into(),
        subject_format: SubjectFormat::IssSub,
        default_subjects: DefaultSubjects::All,
    }
}

fn properties(delivered: &[&str], method: DeliveryMethod) -> StreamProperties {
    StreamProperties {
        events_requested: delivered.iter().map(|s| s.to_string()).collect(),
        events_delivered: delivered.iter().map(|s| s.to_string()).collect(),
        delivery_method: method,
        endpoint_url: (method == DeliveryMethod::Push)
            .then(|| "https://receiver.example.com/events".to_string()),
        push_authorization: None,
        description: Some("test".into()),
    }
}

async fn stream(
    store: &PgSsfStore,
    org: Uuid,
    receiver: Uuid,
    delivered: &[&str],
    method: DeliveryMethod,
) -> Stream {
    store
        .create_stream(
            NewStream {
                stream_id: hekatekey_identity::ssf::stream::generate_stream_id(),
                org_id: org,
                receiver_id: receiver,
                audience: receiver.to_string(),
                properties: properties(delivered, method),
            },
            10,
        )
        .await
        .unwrap()
        .expect("under the limit")
}

fn revoked(org: Uuid, email: &str) -> SecurityEvent {
    SecurityEvent::new(
        SecurityEventKind::SessionRevoked,
        EventSubject::user(Uuid::now_v7(), Some(email)).in_org(org),
        vec![org],
    )
}

async fn fan_out(store: &PgSsfStore) -> u32 {
    fan_out_with(store, transmitter()).await
}

async fn fan_out_with(store: &PgSsfStore, t: Transmitter) -> u32 {
    let issuer = t.issuer.clone();
    let plan = move |event: &SecurityEvent,
                     stream: &Stream,
                     subjects: &[hekatekey_identity::ssf::subject::StreamSubject]| {
        plan_delivery(&t, event, stream, subjects)
    };
    store.fan_out(&issuer, 100, &plan).await.unwrap()
}

async fn sign_all(store: &PgSsfStore) {
    for delivery in store.unsigned_deliveries(100).await.unwrap() {
        store
            .store_signed(delivery.seq, &format!("signed.{}", delivery.jti))
            .await
            .unwrap();
    }
}

// req: ssf-8.1.1-i, ssf-8.1.2.1-c
#[tokio::test]
async fn events_fan_out_once_to_their_organizations_streams_only() {
    let Some((pool, db)) = isolated_pool("fanout").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org_a = orgs.create_organization("A").await.unwrap().org_id;
    let org_b = orgs.create_organization("B").await.unwrap().org_id;
    let store = PgSsfStore::new(pool.clone());
    let sink = PgSecurityEventSink::new(pool.clone());
    let a = stream(
        &store,
        org_a,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    let b = stream(
        &store,
        org_b,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    let a_other_type = stream(
        &store,
        org_a,
        Uuid::now_v7(),
        &[RISC_ACCOUNT_DISABLED],
        DeliveryMethod::Poll,
    )
    .await;

    let event = revoked(org_a, "ada@a.test");
    sink.emit(event.clone()).await.unwrap();
    // Emitting the same event twice stores it once.
    sink.emit(event.clone()).await.unwrap();
    // An event nobody may see is not even stored.
    sink.emit(SecurityEvent::new(
        SecurityEventKind::AccountPurged,
        EventSubject::user(Uuid::now_v7(), Some("x@x.test")),
        vec![],
    ))
    .await
    .unwrap();
    assert_eq!(fan_out(&store).await, 1);
    assert_eq!(fan_out(&store).await, 0, "each event is fanned out once");
    sign_all(&store).await;

    let (got, more) = store.poll(&a.stream_id, &[], &[], 10).await.unwrap();
    assert!(!more);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].claims["txn"], event.event_id.to_string());
    assert!(store
        .poll(&b.stream_id, &[], &[], 10)
        .await
        .unwrap()
        .0
        .is_empty());
    assert!(store
        .poll(&a_other_type.stream_id, &[], &[], 10)
        .await
        .unwrap()
        .0
        .is_empty());
    db.cleanup().await;
}

// req: rfc8417-2.2-d
#[tokio::test]
async fn polling_acknowledges_records_errors_and_pages() {
    let Some((pool, db)) = isolated_pool("poll").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let sink = PgSecurityEventSink::new(pool.clone());
    let s = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    for i in 0..4 {
        sink.emit(revoked(org, &format!("u{i}@a.test")))
            .await
            .unwrap();
    }
    fan_out(&store).await;
    // Unsigned deliveries are not handed out.
    assert!(store
        .poll(&s.stream_id, &[], &[], 10)
        .await
        .unwrap()
        .0
        .is_empty());
    sign_all(&store).await;
    let (first, more) = store.poll(&s.stream_id, &[], &[], 2).await.unwrap();
    assert_eq!(first.len(), 2);
    assert!(more);
    assert!(first[0].seq < first[1].seq, "oldest first");
    // Unacknowledged SETs come again, with the same jti.
    let (again, _) = store.poll(&s.stream_id, &[], &[], 2).await.unwrap();
    assert_eq!(again[0].jti, first[0].jti);
    assert_eq!(again[0].set_jwt, first[0].set_jwt);
    // Ack one, report an error on others: they leave the queue, each with
    // its own reason.
    let (all, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
    let (rest, more) = store
        .poll(
            &s.stream_id,
            &[first[0].jti.clone()],
            &[
                (first[1].jti.clone(), "invalid_key".into()),
                (all[2].jti.clone(), "invalid_issuer".into()),
                ("unknown".into(), "invalid_audience".into()),
            ],
            10,
        )
        .await
        .unwrap();
    let recorded: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT jti, status, last_error FROM hekatekey_ssf_deliveries \
         WHERE last_error IS NOT NULL ORDER BY seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let failed = |jti: &str, error: &str| (jti.to_string(), "failed".into(), error.to_string());
    assert_eq!(
        recorded,
        [
            failed(&first[1].jti, "invalid_key"),
            failed(&all[2].jti, "invalid_issuer"),
        ]
    );
    assert_eq!(rest.len(), 1);
    assert!(!more);
    // maxEvents 0 only acknowledges.
    let (none, _) = store
        .poll(&s.stream_id, &[rest[0].jti.clone()], &[], 0)
        .await
        .unwrap();
    assert!(none.is_empty());
    assert!(store
        .poll(&s.stream_id, &[], &[], 10)
        .await
        .unwrap()
        .0
        .is_empty());
    db.cleanup().await;
}

// req: ssf-8.1.2.1-d, ssf-8.1.2.1-e, ssf-8.1.2.1-g, ssf-8.1.2.1-h, ssf-8.1.5-b, ssf-8.1.5-c
#[tokio::test]
async fn paused_streams_hold_disabled_streams_drop_and_announcements_still_go_out() {
    let Some((pool, db)) = isolated_pool("status").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let sink = PgSecurityEventSink::new(pool.clone());
    let s = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;

    let announce = stream_updated_delivery(&transmitter(), &s, StreamStatus::Paused, None);
    let paused = store
        .set_status(
            &s.stream_id,
            StreamStatus::Paused,
            Some("maint".into()),
            StatusActor::Administrator,
            Some(announce),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(paused.status, StreamStatus::Paused);
    assert_eq!(paused.status_reason.as_deref(), Some("maint"));
    let first = revoked(org, "one@a.test");
    let second = revoked(org, "two@a.test");
    sink.emit(first.clone()).await.unwrap();
    sink.emit(second.clone()).await.unwrap();
    fan_out(&store).await;
    sign_all(&store).await;
    // While paused only the announcement is handed out.
    let (held, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].control);
    store
        .poll(&s.stream_id, &[held[0].jti.clone()], &[], 0)
        .await
        .unwrap();
    // Re-enabled: the held events come out in the order they happened.
    let announce = stream_updated_delivery(&transmitter(), &s, StreamStatus::Enabled, None);
    store
        .set_status(
            &s.stream_id,
            StreamStatus::Enabled,
            None,
            StatusActor::Administrator,
            Some(announce),
        )
        .await
        .unwrap();
    sign_all(&store).await;
    let (released, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
    let txns: Vec<_> = released
        .iter()
        .filter(|d| !d.control)
        .map(|d| d.claims["txn"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        txns,
        vec![first.event_id.to_string(), second.event_id.to_string()]
    );
    assert!(
        released.iter().any(|d| d.control),
        "the re-enable announcement"
    );

    // Disabled: the queue is dropped and nothing new is recorded, but the
    // announcement still goes out.
    sink.emit(revoked(org, "three@a.test")).await.unwrap();
    fan_out(&store).await;
    let announce = stream_updated_delivery(&transmitter(), &s, StreamStatus::Disabled, None);
    store
        .set_status(
            &s.stream_id,
            StreamStatus::Disabled,
            None,
            StatusActor::Administrator,
            Some(announce),
        )
        .await
        .unwrap();
    sink.emit(revoked(org, "four@a.test")).await.unwrap();
    fan_out(&store).await;
    sign_all(&store).await;
    let (left, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
    assert!(left.iter().all(|d| d.control), "{left:?}");
    assert!(!left.is_empty());
    db.cleanup().await;
}

#[tokio::test]
async fn push_heads_are_leased_in_order_and_retried() {
    let Some((pool, db)) = isolated_pool("push").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let sink = PgSecurityEventSink::new(pool.clone());
    let s = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Push,
    )
    .await;
    for i in 0..2 {
        sink.emit(revoked(org, &format!("u{i}@a.test")))
            .await
            .unwrap();
    }
    fan_out(&store).await;
    let now = Utc::now();
    assert!(
        store
            .claim_push(10, now, Duration::seconds(30))
            .await
            .unwrap()
            .is_empty(),
        "unsigned heads wait"
    );
    sign_all(&store).await;
    let claimed = store
        .claim_push(10, now, Duration::seconds(30))
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1, "one head per stream");
    let head = claimed[0].1.clone();
    assert_eq!(claimed[0].0.stream_id, s.stream_id);
    // Leased: nobody else gets it, and the second waits behind it.
    assert!(store
        .claim_push(10, now, Duration::seconds(30))
        .await
        .unwrap()
        .is_empty());
    // A failure schedules a retry of the same delivery.
    store
        .push_failed(head.seq, Some(now + Duration::seconds(5)), "HTTP 503")
        .await
        .unwrap();
    assert!(store
        .claim_push(10, now, Duration::seconds(30))
        .await
        .unwrap()
        .is_empty());
    let retried = store
        .claim_push(10, now + Duration::seconds(6), Duration::seconds(30))
        .await
        .unwrap();
    assert_eq!(retried[0].1.seq, head.seq);
    assert_eq!(retried[0].1.attempts, 1);
    assert_eq!(retried[0].1.set_jwt, head.set_jwt, "same bytes on retry");
    // Giving up on it lets the next one through.
    store.push_failed(head.seq, None, "gave up").await.unwrap();
    let next = store
        .claim_push(10, now + Duration::seconds(6), Duration::seconds(30))
        .await
        .unwrap();
    assert_ne!(next[0].1.seq, head.seq);
    store.push_succeeded(next[0].1.seq).await.unwrap();
    assert!(store
        .claim_push(10, now + Duration::minutes(1), Duration::seconds(30))
        .await
        .unwrap()
        .is_empty());
    // Failed deliveries are pruned eventually.
    assert!(
        store
            .prune(
                Utc::now() + Duration::days(1),
                Utc::now() - Duration::days(30)
            )
            .await
            .unwrap()
            >= 1
    );
    db.cleanup().await;
}

// req: ssf-8.1.1.1-b, ssf-8.1.1.1-c
#[tokio::test]
async fn streams_are_limited_per_receiver_and_subjects_upsert() {
    let Some((pool, db)) = isolated_pool("streams").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let receiver = Uuid::now_v7();
    let new = |id: &str| NewStream {
        stream_id: id.to_string(),
        org_id: org,
        receiver_id: receiver,
        audience: "r".into(),
        properties: properties(&[], DeliveryMethod::Poll),
    };
    let first = store.create_stream(new("s1"), 2).await.unwrap().unwrap();
    let second = store.create_stream(new("s2"), 2).await.unwrap().unwrap();
    assert_ne!(first.stream_id, second.stream_id);
    assert!(store.create_stream(new("s3"), 2).await.unwrap().is_none());
    assert_eq!(
        store.list_streams(org, Some(receiver)).await.unwrap().len(),
        2
    );
    assert!(store
        .list_streams(org, Some(Uuid::now_v7()))
        .await
        .unwrap()
        .is_empty());

    let email = SubjectIdentifier::email("Ada@A.test");
    assert!(store.set_subject("s1", &email, true, 1).await.unwrap());
    assert!(store
        .set_subject("s1", &SubjectIdentifier::email("ada@a.test"), false, 1)
        .await
        .unwrap());
    let subjects = store.list_subjects("s1").await.unwrap();
    assert_eq!(subjects.len(), 1, "same subject, one entry");
    assert!(!subjects[0].included);

    let mut changed = properties(&[CAEP_SESSION_REVOKED], DeliveryMethod::Push);
    changed.push_authorization = Some(SealedPrivateKey {
        kek_id: "k".into(),
        wrapped_dek: vec![1],
        dek_nonce: vec![2],
        ciphertext: vec![3],
        nonce: vec![4],
    });
    let updated = store.update_stream("s1", changed).await.unwrap();
    assert_eq!(updated.delivery_method, DeliveryMethod::Push);
    assert_eq!(updated.push_authorization.unwrap().ciphertext, vec![3]);
    assert!(store
        .update_stream("nope", properties(&[], DeliveryMethod::Poll))
        .await
        .is_err());

    // Verification requests respect the minimum interval.
    let now = Utc::now();
    let verification = || NewDelivery {
        jti: hekatekey_identity::ssf::set::new_jti(),
        stream_id: "s1".into(),
        event_id: None,
        event_type: hekatekey_identity::ssf::SSF_VERIFICATION.into(),
        control: false,
        claims: json!({}),
    };
    assert!(store
        .record_verification("s1", now, Duration::seconds(30), Some(verification()))
        .await
        .unwrap());
    assert!(!store
        .record_verification(
            "s1",
            now + Duration::seconds(10),
            Duration::seconds(30),
            Some(verification())
        )
        .await
        .unwrap());
    assert!(store
        .record_verification(
            "s1",
            now + Duration::seconds(31),
            Duration::seconds(30),
            Some(verification())
        )
        .await
        .unwrap());
    assert_eq!(store.unsigned_deliveries(10).await.unwrap().len(), 2);

    assert!(store.delete_stream("s1").await.unwrap());
    assert!(!store.delete_stream("s1").await.unwrap());
    assert!(store.get_stream("s1").await.unwrap().is_none());
    assert!(
        store.unsigned_deliveries(10).await.unwrap().is_empty(),
        "queue went with it"
    );
    db.cleanup().await;
}

// A stream holds at most `max_per_stream` subjects, also when receivers add
// them concurrently; changing a stored subject is always possible.
#[tokio::test]
async fn subjects_per_stream_are_capped_atomically() {
    let Some((pool, db)) = isolated_pool("subject_cap").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let s = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;

    let first = SubjectIdentifier::email("one@a.test");
    assert!(store
        .set_subject(&s.stream_id, &first, true, 2)
        .await
        .unwrap());
    assert!(store
        .set_subject(
            &s.stream_id,
            &SubjectIdentifier::email("two@a.test"),
            true,
            2
        )
        .await
        .unwrap());
    assert!(!store
        .set_subject(
            &s.stream_id,
            &SubjectIdentifier::email("three@a.test"),
            true,
            2
        )
        .await
        .unwrap());
    // Updating an existing subject at the cap still succeeds.
    assert!(store
        .set_subject(
            &s.stream_id,
            &SubjectIdentifier::email("ONE@a.test"),
            false,
            2
        )
        .await
        .unwrap());
    assert_eq!(store.list_subjects(&s.stream_id).await.unwrap().len(), 2);

    // Concurrent inserts never overshoot the cap.
    let other = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    let tasks: Vec<_> = (0..12)
        .map(|i| {
            let store = store.clone();
            let stream_id = other.stream_id.clone();
            tokio::spawn(async move {
                let subject = SubjectIdentifier::email(&format!("u{i}@a.test"));
                store
                    .set_subject(&stream_id, &subject, true, 5)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut stored = 0;
    for task in tasks {
        if task.await.unwrap() {
            stored += 1;
        }
    }
    assert_eq!(stored, 5);
    assert_eq!(
        store.list_subjects(&other.stream_id).await.unwrap().len(),
        5
    );
    db.cleanup().await;
}

// Fan-out finds a stream's matching subjects (simple, `aliases` and
// `complex`) by their lookup keys, ignores unrelated ones, and a removed
// subject still wins over the default.
#[tokio::test]
async fn fan_out_selects_by_indexed_subject_keys() {
    let Some((pool, db)) = isolated_pool("subject_keys").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("A")
        .await
        .unwrap()
        .org_id;
    let store = PgSsfStore::new(pool.clone());
    let sink = PgSecurityEventSink::new(pool.clone());
    let opt_in = Transmitter {
        default_subjects: DefaultSubjects::None,
        ..transmitter()
    };
    let by_alias = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    let by_complex = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    let unrelated = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    for i in 0..50 {
        let noise = SubjectIdentifier::email(&format!("noise{i}@a.test"));
        for s in [&by_alias, &by_complex, &unrelated] {
            assert!(store
                .set_subject(&s.stream_id, &noise, true, 100)
                .await
                .unwrap());
        }
    }
    let aliases = SubjectIdentifier::parse(json!({
        "format": "aliases",
        "identifiers": [
            {"format": "opaque", "id": "elsewhere"},
            {"format": "email", "email": "ADA@a.test"}
        ]
    }))
    .unwrap();
    assert!(store
        .set_subject(&by_alias.stream_id, &aliases, true, 100)
        .await
        .unwrap());
    let complex = SubjectIdentifier::complex([
        ("user", SubjectIdentifier::email("ada@A.test")),
        ("tenant", SubjectIdentifier::opaque(&org.to_string())),
    ]);
    assert!(store
        .set_subject(&by_complex.stream_id, &complex, true, 100)
        .await
        .unwrap());

    let event = revoked(org, "ada@a.test");
    sink.emit(event.clone()).await.unwrap();
    assert_eq!(fan_out_with(&store, opt_in.clone()).await, 1);
    sign_all(&store).await;
    for (s, expected) in [(&by_alias, 1), (&by_complex, 1), (&unrelated, 0)] {
        let (got, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
        assert_eq!(got.len(), expected, "{}", s.stream_id);
    }

    // Subjects stored before the lookup-key table existed are indexed when
    // the migration that adds it runs.
    sqlx::query("DELETE FROM hekatekey_ssf_stream_subject_keys")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM hekatekey_schema_migrations WHERE version = $1")
        .bind(hekatekey_postgres::ssf_store::SUBJECT_KEY_VERSION)
        .execute(&pool)
        .await
        .unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    let second = revoked(org, "ada@a.test");
    sink.emit(second).await.unwrap();
    assert_eq!(fan_out_with(&store, opt_in).await, 1);
    sign_all(&store).await;
    for (s, expected) in [(&by_alias, 2), (&by_complex, 2), (&unrelated, 0)] {
        let (got, _) = store.poll(&s.stream_id, &[], &[], 10).await.unwrap();
        assert_eq!(got.len(), expected, "{}", s.stream_id);
    }

    // With every subject selected by default, a removed complex subject
    // still excludes the event.
    let removed = stream(
        &store,
        org,
        Uuid::now_v7(),
        &[CAEP_SESSION_REVOKED],
        DeliveryMethod::Poll,
    )
    .await;
    assert!(store
        .set_subject(&removed.stream_id, &complex, false, 100)
        .await
        .unwrap());
    sink.emit(revoked(org, "ada@a.test")).await.unwrap();
    sink.emit(revoked(org, "bob@a.test")).await.unwrap();
    fan_out(&store).await;
    sign_all(&store).await;
    let (got, _) = store.poll(&removed.stream_id, &[], &[], 10).await.unwrap();
    assert_eq!(got.len(), 1, "only the event about another account");
    db.cleanup().await;
}

#[tokio::test]
async fn set_keys_bootstrap_once_and_rotate() {
    let Some((pool, db)) = isolated_pool("keys").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgSsfStore::new(pool.clone());
    let sealed = SealedPrivateKey {
        kek_id: "k".into(),
        wrapped_dek: vec![1],
        dek_nonce: vec![2],
        ciphertext: vec![3],
        nonce: vec![4],
    };
    let now = Utc::now();
    assert!(store.active_set_key().await.unwrap().is_none());
    let first = store
        .install_set_key("a", &json!({"kid": "a"}), &sealed, now, None)
        .await
        .unwrap();
    // A second bootstrap keeps the first.
    let again = store
        .install_set_key("b", &json!({"kid": "b"}), &sealed, now, None)
        .await
        .unwrap();
    assert_eq!(again.kid, first.kid);
    let rotated = store
        .install_set_key(
            "c",
            &json!({"kid": "c"}),
            &sealed,
            now,
            Some(Duration::hours(1)),
        )
        .await
        .unwrap();
    assert_eq!(rotated.kid, "c");
    let keys = store.list_set_keys().await.unwrap();
    assert_eq!(keys.len(), 2);
    let old = keys.iter().find(|k| k.kid == "a").unwrap();
    assert!(old.is_published(now), "retiring keys stay published");
    assert!(!old.is_published(now + Duration::hours(2)));
    assert_eq!(store.active_set_key().await.unwrap().unwrap().0.kid, "c");
    db.cleanup().await;
}
