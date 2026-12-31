//! End-to-end tests for [`MongoSsfStore`], [`MongoSecurityEventSink`],
//! [`MongoDiagnostics`], [`MongoPruner`], and [`hekatekey_mongodb::storage`].

use chrono::{Duration, Utc};
use hekatekey_identity::security_event::{
    EventSubject, SecurityEvent, SecurityEventKind, CAEP_SESSION_REVOKED,
};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use hekatekey_identity::ssf::store::{
    DeliveryMethod, NewDelivery, NewStream, StatusActor, StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::SubjectIdentifier;
use hekatekey_identity::storage::{StorageDiagnostics, StoragePruner};
use hekatekey_mongodb::{storage, MongoDiagnostics, MongoPruner};
use serde_json::json;
use uuid::Uuid;

use crate::support::migrated;

fn sealed_fixture(tag: u8) -> SealedPrivateKey {
    SealedPrivateKey {
        kek_id: format!("kek-{tag}"),
        wrapped_dek: vec![tag; 32],
        dek_nonce: vec![tag; 12],
        ciphertext: vec![tag; 48],
        nonce: vec![tag; 12],
    }
}

fn poll_props() -> StreamProperties {
    StreamProperties {
        events_requested: vec![CAEP_SESSION_REVOKED.into()],
        events_delivered: vec![CAEP_SESSION_REVOKED.into()],
        delivery_method: DeliveryMethod::Poll,
        endpoint_url: None,
        push_authorization: None,
        description: Some("poll stream".into()),
    }
}

fn push_props() -> StreamProperties {
    StreamProperties {
        events_requested: vec![CAEP_SESSION_REVOKED.into()],
        events_delivered: vec![CAEP_SESSION_REVOKED.into()],
        delivery_method: DeliveryMethod::Push,
        endpoint_url: Some("https://receiver.example/events".into()),
        push_authorization: Some(sealed_fixture(1)),
        description: Some("push stream".into()),
    }
}

#[tokio::test]
async fn ssf_streams_fanout_poll_push_and_set_keys_round_trip() {
    let Some(test) = migrated().await else { return };
    let stores = storage(test.db.clone());

    // Diagnostics ping succeeds on a live database.
    stores.diagnostics.ping().await.unwrap();
    MongoDiagnostics::new(test.db.clone()).ping().await.unwrap();

    let org = stores
        .orgs
        .create_organization("SsfOrg")
        .await
        .unwrap()
        .org_id;
    let receiver = Uuid::now_v7();

    // Stream creation respects max_per_receiver.
    let s1 = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-poll-1".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: poll_props(),
            },
            2,
        )
        .await
        .unwrap()
        .expect("first stream");
    assert_eq!(s1.status, StreamStatus::Enabled);

    let s2 = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-push-1".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: push_props(),
            },
            2,
        )
        .await
        .unwrap()
        .expect("second stream");
    assert_eq!(s2.delivery_method, DeliveryMethod::Push);
    assert!(s2.push_authorization.is_some());

    let capped = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-over-cap".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: poll_props(),
            },
            2,
        )
        .await
        .unwrap();
    assert!(capped.is_none());

    // Subjects round-trip and update in place.
    let subj = SubjectIdentifier::parse(json!({
        "format": "email",
        "email": "ada@example.com"
    }))
    .unwrap();
    assert!(stores
        .ssf
        .set_subject(&s1.stream_id, &subj, true, 10)
        .await
        .unwrap());
    let subjects = stores.ssf.list_subjects(&s1.stream_id).await.unwrap();
    assert_eq!(subjects.len(), 1);
    assert!(subjects[0].included);

    // Emit a security event and fan it out to both streams.
    let event = SecurityEvent::new(
        SecurityEventKind::SessionRevoked,
        EventSubject::user(Uuid::now_v7(), Some("ada@example.com")),
        vec![org],
    );
    stores.security_events.emit(event.clone()).await.unwrap();
    // Duplicate event_id is ignored idempotently.
    stores.security_events.emit(event).await.unwrap();

    let fanned = stores
        .ssf
        .fan_out("https://issuer.example", 10, &|ev, stream, _subjects| {
            Some(NewDelivery {
                jti: format!("jti-{}-{}", stream.stream_id, ev.event_id),
                stream_id: stream.stream_id.clone(),
                event_id: Some(ev.event_id),
                event_type: ev.event_type().to_string(),
                control: false,
                claims: json!({ "event": ev.event_type() }),
            })
        })
        .await
        .unwrap();
    assert_eq!(fanned, 1);

    // Unsigned deliveries are listed, then signed once.
    let unsigned = stores.ssf.unsigned_deliveries(10).await.unwrap();
    assert_eq!(unsigned.len(), 2);
    for d in &unsigned {
        stores
            .ssf
            .store_signed(d.seq, &format!("signed.jwt.{}", d.seq))
            .await
            .unwrap();
    }
    assert!(stores.ssf.unsigned_deliveries(10).await.unwrap().is_empty());

    // Poll returns signed delivery and removes it on ack.
    let (polled, more) = stores.ssf.poll(&s1.stream_id, &[], &[], 10).await.unwrap();
    assert_eq!(polled.len(), 1);
    assert!(!more);
    let (after_ack, _) = stores
        .ssf
        .poll(&s1.stream_id, &[polled[0].jti.clone()], &[], 10)
        .await
        .unwrap();
    assert!(after_ack.is_empty());

    // Push claims the head delivery, retries on failure, and deletes on success.
    let now = Utc::now();
    let claimed = stores
        .ssf
        .claim_push(10, now, Duration::seconds(60))
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].0.stream_id, s2.stream_id);
    // Already leased: a second claim sees nothing.
    assert!(stores
        .ssf
        .claim_push(10, now, Duration::seconds(60))
        .await
        .unwrap()
        .is_empty());
    stores
        .ssf
        .push_failed(claimed[0].1.seq, Some(now + Duration::seconds(5)), "503")
        .await
        .unwrap();
    let retried = stores
        .ssf
        .claim_push(10, now + Duration::seconds(10), Duration::seconds(60))
        .await
        .unwrap();
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].1.attempts, 1);
    stores.ssf.push_succeeded(retried[0].1.seq).await.unwrap();
    assert!(stores
        .ssf
        .claim_push(10, now + Duration::seconds(20), Duration::seconds(60))
        .await
        .unwrap()
        .is_empty());

    // Verification rate-limit works atomically.
    assert!(stores
        .ssf
        .record_verification(&s1.stream_id, now, Duration::seconds(60), None)
        .await
        .unwrap());
    assert!(!stores
        .ssf
        .record_verification(
            &s1.stream_id,
            now + Duration::seconds(30),
            Duration::seconds(60),
            None,
        )
        .await
        .unwrap());

    // SET signing keys: bootstrap is idempotent, rotation retires previous and wipes secret.
    let k1 = stores
        .ssf
        .install_set_key(
            "set-k1",
            &json!({"kid": "set-k1"}),
            &sealed_fixture(1),
            now,
            None,
        )
        .await
        .unwrap();
    assert_eq!(k1.kid, "set-k1");
    let bootstrap_again = stores
        .ssf
        .install_set_key(
            "set-k2",
            &json!({"kid": "set-k2"}),
            &sealed_fixture(2),
            now,
            None,
        )
        .await
        .unwrap();
    assert_eq!(bootstrap_again.kid, "set-k1");

    let k2 = stores
        .ssf
        .install_set_key(
            "set-k2",
            &json!({"kid": "set-k2"}),
            &sealed_fixture(2),
            now + Duration::seconds(1),
            Some(Duration::hours(1)),
        )
        .await
        .unwrap();
    assert_eq!(k2.kid, "set-k2");
    let (active, active_sealed) = stores.ssf.active_set_key().await.unwrap().unwrap();
    assert_eq!(active.kid, "set-k2");
    assert_eq!(active_sealed.kek_id, "kek-2");
    let keys = stores.ssf.list_set_keys().await.unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys
        .iter()
        .any(|k| k.kid == "set-k1" && k.state == SigningKeyState::Retiring));

    // Disabling a stream clears pending non-control deliveries while keeping control announcements.
    stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-drop-me".into(),
            stream_id: s1.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({}),
        })
        .await
        .unwrap();
    let disabled = stores
        .ssf
        .set_status(
            &s1.stream_id,
            StreamStatus::Disabled,
            Some("paused by admin".into()),
            StatusActor::Administrator,
            Some(NewDelivery {
                jti: "jti-control".into(),
                stream_id: s1.stream_id.clone(),
                event_id: None,
                event_type: "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
                    .into(),
                control: true,
                claims: json!({}),
            }),
        )
        .await
        .unwrap()
        .expect("an administrator changes any stream");
    assert_eq!(disabled.status, StreamStatus::Disabled);
    let remaining = stores.ssf.unsigned_deliveries(10).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].jti, "jti-control");

    // Org deletion removes SSF streams, and pruner runs due work cleanly.
    stores.orgs.delete_organization(org).await.unwrap();
    assert!(stores
        .ssf
        .get_stream(&s1.stream_id)
        .await
        .unwrap()
        .is_none());
    assert!(stores.ssf.list_streams(org, None).await.unwrap().is_empty());
    assert!(stores
        .ssf
        .list_subjects(&s1.stream_id)
        .await
        .unwrap()
        .is_empty());
    let report = MongoPruner::new(test.db.clone())
        .prune_expired(Utc::now() + Duration::minutes(15))
        .await
        .unwrap();
    assert!(report.total_deleted >= 1);

    // Dead-organization liveness: if the organization document disappears
    // before background deletion sweeps the stream, every read and mutation
    // rejects or hides the stream cleanly.
    let dead_org = stores
        .orgs
        .create_organization("DeadSsfOrg")
        .await
        .unwrap()
        .org_id;
    let dead_stream = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-dead-org".into(),
                org_id: dead_org,
                receiver_id: receiver,
                audience: "client-dead".into(),
                properties: push_props(),
            },
            2,
        )
        .await
        .unwrap()
        .expect("stream in dead_org");
    assert!(stores
        .ssf
        .set_subject(&dead_stream.stream_id, &subj, true, 10)
        .await
        .unwrap());
    stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-dead-org".into(),
            stream_id: dead_stream.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({}),
        })
        .await
        .unwrap();
    // Simulate mid-deletion where organizations doc is gone while children remain.
    test.db
        .collection::<hekatekey_mongodb::bson::Document>("organizations")
        .delete_one(hekatekey_mongodb::bson::doc! {
            "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*dead_org.as_bytes())
        })
        .await
        .unwrap();
    assert!(stores
        .ssf
        .list_streams(dead_org, None)
        .await
        .unwrap()
        .is_empty());
    assert!(stores
        .ssf
        .list_subjects(&dead_stream.stream_id)
        .await
        .unwrap()
        .is_empty());
    assert!(stores.ssf.unsigned_deliveries(10).await.unwrap().is_empty());
    assert!(stores
        .ssf
        .claim_push(10, Utc::now(), Duration::seconds(60))
        .await
        .unwrap()
        .is_empty());
    let (polled_dead, more_dead) = stores
        .ssf
        .poll(&dead_stream.stream_id, &[], &[], 10)
        .await
        .unwrap();
    assert!(polled_dead.is_empty() && !more_dead);
    assert!(stores
        .ssf
        .update_stream(&dead_stream.stream_id, poll_props())
        .await
        .unwrap_err()
        .is_not_found());
    assert!(stores
        .ssf
        .set_status(
            &dead_stream.stream_id,
            StreamStatus::Paused,
            None,
            StatusActor::Receiver,
            None,
        )
        .await
        .unwrap_err()
        .is_not_found());
    assert!(stores
        .ssf
        .set_subject(&dead_stream.stream_id, &subj, false, 10)
        .await
        .unwrap_err()
        .is_not_found());
    assert!(!stores
        .ssf
        .record_verification(
            &dead_stream.stream_id,
            Utc::now(),
            Duration::seconds(60),
            None
        )
        .await
        .unwrap());
    assert!(stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-dead-org-enqueue".into(),
            stream_id: dead_stream.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({}),
        })
        .await
        .unwrap_err()
        .is_not_found());

    // Enqueueing onto a deleted stream fails cleanly with NotFound.
    assert!(stores
        .ssf
        .delete_stream(&dead_stream.stream_id)
        .await
        .unwrap());
    assert!(stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-deleted-stream".into(),
            stream_id: dead_stream.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({}),
        })
        .await
        .unwrap_err()
        .is_not_found());

    test.drop().await;
}

#[tokio::test]
async fn ssf_subjects_are_capped_atomically_and_fan_out_uses_indexed_keys() {
    let Some(test) = migrated().await else { return };
    let stores = storage(test.db.clone());
    let org = stores
        .orgs
        .create_organization("SsfBoundsOrg")
        .await
        .unwrap()
        .org_id;
    let receiver = Uuid::now_v7();
    let s1 = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-cap-1".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-cap".into(),
                properties: poll_props(),
            },
            10,
        )
        .await
        .unwrap()
        .expect("stream-cap-1");

    // Cap holds and updating an existing subject at the cap still succeeds.
    assert!(stores
        .ssf
        .set_subject(
            &s1.stream_id,
            &SubjectIdentifier::email("one@a.test"),
            true,
            2
        )
        .await
        .unwrap());
    assert!(stores
        .ssf
        .set_subject(
            &s1.stream_id,
            &SubjectIdentifier::email("two@a.test"),
            true,
            2
        )
        .await
        .unwrap());
    assert!(!stores
        .ssf
        .set_subject(
            &s1.stream_id,
            &SubjectIdentifier::email("three@a.test"),
            true,
            2
        )
        .await
        .unwrap());
    assert!(stores
        .ssf
        .set_subject(
            &s1.stream_id,
            &SubjectIdentifier::email("ONE@a.test"),
            false,
            2
        )
        .await
        .unwrap());
    assert_eq!(
        stores.ssf.list_subjects(&s1.stream_id).await.unwrap().len(),
        2
    );

    // Concurrent inserts never overshoot max_per_stream.
    let s_race = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-cap-race".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-cap".into(),
                properties: poll_props(),
            },
            10,
        )
        .await
        .unwrap()
        .expect("stream-cap-race");
    let tasks: Vec<_> = (0..10)
        .map(|i| {
            let ssf = stores.ssf.clone();
            let sid = s_race.stream_id.clone();
            tokio::spawn(async move {
                let subj = SubjectIdentifier::email(&format!("u{i}@a.test"));
                ssf.set_subject(&sid, &subj, true, 4).await.unwrap()
            })
        })
        .collect();
    let mut stored = 0;
    for t in tasks {
        if t.await.unwrap() {
            stored += 1;
        }
    }
    assert_eq!(stored, 4);
    assert_eq!(
        stores
            .ssf
            .list_subjects(&s_race.stream_id)
            .await
            .unwrap()
            .len(),
        4
    );

    // Indexed fan-out matches simple, aliases, and complex subjects while skipping noise.
    let s_alias = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-alias".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-cap".into(),
                properties: poll_props(),
            },
            10,
        )
        .await
        .unwrap()
        .expect("stream-alias");
    let s_complex = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-complex".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-cap".into(),
                properties: poll_props(),
            },
            10,
        )
        .await
        .unwrap()
        .expect("stream-complex");

    let aliases = SubjectIdentifier::parse(json!({
        "format": "aliases",
        "identifiers": [
            {"format": "opaque", "id": "other"},
            {"format": "email", "email": "ADA@a.test"}
        ]
    }))
    .unwrap();
    let complex = SubjectIdentifier::complex([
        ("user", SubjectIdentifier::email("ada@A.test")),
        ("tenant", SubjectIdentifier::opaque(&org.to_string())),
    ]);
    assert!(stores
        .ssf
        .set_subject(&s_alias.stream_id, &aliases, true, 100)
        .await
        .unwrap());
    assert!(stores
        .ssf
        .set_subject(&s_complex.stream_id, &complex, true, 100)
        .await
        .unwrap());
    assert!(stores
        .ssf
        .set_subject(
            &s_alias.stream_id,
            &SubjectIdentifier::email("noise@a.test"),
            true,
            100
        )
        .await
        .unwrap());

    let ev = SecurityEvent::new(
        SecurityEventKind::SessionRevoked,
        EventSubject::user(Uuid::now_v7(), Some("ada@a.test")).in_org(org),
        vec![org],
    );
    stores.security_events.emit(ev).await.unwrap();
    let matched_streams = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let matched_ref = std::sync::Arc::clone(&matched_streams);
    let fanned = stores
        .ssf
        .fan_out(
            "https://issuer.example",
            10,
            &move |ev, stream, subjects| {
                if !subjects.is_empty() {
                    matched_ref
                        .lock()
                        .unwrap()
                        .push((stream.stream_id.clone(), subjects.len()));
                    Some(NewDelivery {
                        jti: format!("jti-{}-{}", stream.stream_id, ev.event_id),
                        stream_id: stream.stream_id.clone(),
                        event_id: Some(ev.event_id),
                        event_type: ev.event_type().to_string(),
                        control: false,
                        claims: json!({ "event": ev.event_type() }),
                    })
                } else {
                    None
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(fanned, 1);
    let unsigned = stores.ssf.unsigned_deliveries(10).await.unwrap();
    let delivered_ids: Vec<&str> = unsigned.iter().map(|d| d.stream_id.as_str()).collect();
    assert!(delivered_ids.contains(&s_alias.stream_id.as_str()));
    assert!(delivered_ids.contains(&s_complex.stream_id.as_str()));
    assert!(!delivered_ids.contains(&s1.stream_id.as_str()));
    // Noise subject on s_alias was not fetched by indexed lookup.
    let matched_streams = matched_streams.lock().unwrap().clone();
    assert!(matched_streams
        .iter()
        .any(|(id, n)| id == "stream-alias" && *n == 1));
    assert!(matched_streams
        .iter()
        .any(|(id, n)| id == "stream-complex" && *n == 1));

    test.drop().await;
}

#[tokio::test]
async fn ssf_delete_stream_uses_durable_job_and_disable_bounds_cleanup() {
    use hekatekey_mongodb::bson::{doc, Document};
    use hekatekey_mongodb::work::finish_due;

    let Some(test) = migrated().await else { return };
    let stores = storage(test.db.clone());
    let org = stores
        .orgs
        .create_organization("SsfDurableOrg")
        .await
        .unwrap()
        .org_id;
    let receiver = Uuid::now_v7();

    let stream = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: "stream-durable-1".into(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: push_props(),
            },
            5,
        )
        .await
        .unwrap()
        .expect("stream created");

    let subj = SubjectIdentifier::parse(json!({
        "format": "email",
        "email": "durable@example.com"
    }))
    .unwrap();
    assert!(stores
        .ssf
        .set_subject(&stream.stream_id, &subj, true, 10)
        .await
        .unwrap());
    stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-durable-1".into(),
            stream_id: stream.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({ "event": CAEP_SESSION_REVOKED }),
        })
        .await
        .unwrap();

    // Disabling clears pending non-control deliveries created at or before
    // disabled_at, and re-enabling + enqueueing immediately succeeds cleanly.
    stores
        .ssf
        .set_status(
            &stream.stream_id,
            StreamStatus::Disabled,
            Some("paused".into()),
            StatusActor::Administrator,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        test.db
            .collection::<Document>("ssf_deliveries")
            .count_documents(doc! { "stream_id": &stream.stream_id })
            .await
            .unwrap(),
        0
    );
    stores
        .ssf
        .set_status(
            &stream.stream_id,
            StreamStatus::Enabled,
            None,
            StatusActor::Administrator,
            None,
        )
        .await
        .unwrap();
    stores
        .ssf
        .enqueue(NewDelivery {
            jti: "jti-durable-2".into(),
            stream_id: stream.stream_id.clone(),
            event_id: None,
            event_type: CAEP_SESSION_REVOKED.into(),
            control: false,
            claims: json!({ "event": CAEP_SESSION_REVOKED }),
        })
        .await
        .unwrap();

    // Deleting the stream leaves a durable Job::SsfStream, drains all child
    // collections, and prevents reusing the same stream_id until finish_due.
    assert!(stores.ssf.delete_stream(&stream.stream_id).await.unwrap());
    let reuse_before = stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: stream.stream_id.clone(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: push_props(),
            },
            5,
        )
        .await;
    assert!(
        reuse_before.is_err(),
        "stream_id must remain reserved while Job::SsfStream is pending"
    );

    finish_due(&test.db, Utc::now() + Duration::minutes(30))
        .await
        .unwrap();
    for collection in [
        "ssf_streams",
        "ssf_stream_subjects",
        "ssf_stream_subject_keys",
        "ssf_deliveries",
    ] {
        assert_eq!(
            test.db
                .collection::<Document>(collection)
                .count_documents(doc! { "stream_id": &stream.stream_id })
                .await
                .unwrap(),
            0,
            "{collection} must be empty after delete_stream + finish_due"
        );
    }

    // After finish_due clears the job, recreating the stream_id succeeds.
    assert!(stores
        .ssf
        .create_stream(
            NewStream {
                stream_id: stream.stream_id.clone(),
                org_id: org,
                receiver_id: receiver,
                audience: "client-1".into(),
                properties: push_props(),
            },
            5,
        )
        .await
        .unwrap()
        .is_some());

    test.drop().await;
}
