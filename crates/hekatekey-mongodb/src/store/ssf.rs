//! Shared Signals transmitter storage: [`MongoSecurityEventSink`] (the durable
//! outbox every feature emits security events into) and [`MongoSsfStore`]
//! (streams, subjects, the per-stream delivery queue, and SET signing keys).
//!
//! Designed within the MongoDB + Firestore Enterprise common subset: no
//! partial indexes, JSON payloads stored as strings (staying well within
//! Firestore's 20-level nesting limit), and monotonic sequence counters stored
//! in [`DEPLOYMENT`].

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use hekatekey_identity::ssf::keys::SetSigningKey;
use hekatekey_identity::ssf::store::{
    Delivery, DeliveryMethod, FanOutPlan, NewDelivery, NewStream, SsfStore, StatusActor, Stream,
    StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{EventAliases, StreamSubject, SubjectIdentifier};
use mongodb::bson::{doc, Bson, Document};
use mongodb::options::ReturnDocument;
use serde_json::Value;
use uuid::Uuid;

use super::org::no_org;
use super::signing_key::{sealed_document, sealed_from};
use super::{
    in_live_org, DEPLOYMENT, ORGANIZATIONS, SECURITY_EVENTS, SSF_DELIVERIES, SSF_SIGNING_KEYS,
    SSF_STREAMS, SSF_STREAM_SUBJECTS, SSF_STREAM_SUBJECT_KEYS,
};
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::hashed;
use crate::value::{json, now, uuid, uuids, Fields};
use crate::work::{Job, Pending};

const EVENT_SEQ_ID: &str = "seq:security_events";
const DELIVERY_SEQ_ID: &str = "seq:ssf_deliveries";
const SET_KEY_LOCK: &str = "ssf_signing_keys";
const DELETE_BATCH: i64 = IN_CHUNK as i64;
const IN_CHUNK: usize = 30;

async fn delete_in_batches(db: &Db, collection: &str, filter: &Document) -> Result<(), Error> {
    let coll = db.collection::<Document>(collection);
    loop {
        let found: Vec<Document> = coll
            .find(filter.clone())
            .projection(doc! { "_id": 1 })
            .limit(DELETE_BATCH)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if found.is_empty() {
            return Ok(());
        }
        let ids: Vec<Bson> = found
            .into_iter()
            .filter_map(|mut d| d.remove("_id"))
            .collect();
        coll.delete_many(doc! {
            "$and": [filter.clone(), doc! { "_id": { "$in": ids } }]
        })
        .await
        .map_err(db_error)?;
    }
}

async fn next_seq(db: &Db, counter_id: &str) -> Result<i64, Error> {
    let doc = db
        .collection::<Document>(DEPLOYMENT)
        .find_one_and_update(
            doc! { "_id": counter_id },
            doc! { "$inc": { "seq": 1_i64 } },
        )
        .upsert(true)
        .return_document(ReturnDocument::After)
        .await
        .map_err(db_error)?
        .ok_or_else(|| Error::Database(format!("counter {counter_id:?} did not return a value")))?;
    doc.int("seq")
}

fn subject_doc_id(stream_id: &str, subject_key: &str) -> String {
    format!("{}:{}", hashed(&[stream_id]), hashed(&[subject_key]))
}

fn subject_match_key_doc_id(stream_id: &str, match_key: &str, subject_id: &str) -> String {
    format!(
        "{}:{}:{}",
        hashed(&[stream_id]),
        hashed(&[match_key]),
        subject_id
    )
}

async fn write_subject_match_keys(
    tx: &mut Tx,
    stream_id: &str,
    subject_id: &str,
    subject: &SubjectIdentifier,
) -> Result<(), TxError> {
    if !subject.is_complex() && subject.format() != "aliases" {
        return Ok(());
    }
    for match_key in subject.match_keys() {
        let key_doc_id = subject_match_key_doc_id(stream_id, &match_key, subject_id);
        let document = doc! {
            "_id": &key_doc_id,
            "stream_id": stream_id,
            "match_key": &match_key,
            "subject_id": subject_id,
        };
        tx.put(SSF_STREAM_SUBJECT_KEYS, &key_doc_id, document)
            .await?;
    }
    Ok(())
}

/// Index lookup keys for any `complex` or `aliases` subjects already stored
/// before [`SSF_STREAM_SUBJECT_KEYS`] existed (idempotent).
pub(crate) async fn index_existing_subject_keys(db: &Db) -> Result<(), Error> {
    let mut cursor = db
        .collection::<Document>(SSF_STREAM_SUBJECTS)
        .find(doc! {})
        .await
        .map_err(db_error)?;
    let keys_coll = db.collection::<Document>(SSF_STREAM_SUBJECT_KEYS);
    while let Some(row) = cursor.try_next().await.map_err(db_error)? {
        let Ok(subject_id) = row.text("_id") else {
            continue;
        };
        let Ok(stream_id) = row.text("stream_id") else {
            continue;
        };
        let Ok(value) = row.json::<Value>("subject") else {
            continue;
        };
        let Ok(subject) = SubjectIdentifier::parse(value) else {
            continue;
        };
        if !subject.is_complex() && subject.format() != "aliases" {
            continue;
        }
        for match_key in subject.match_keys() {
            let key_doc_id = subject_match_key_doc_id(&stream_id, &match_key, &subject_id);
            let document = doc! {
                "_id": &key_doc_id,
                "stream_id": &stream_id,
                "match_key": &match_key,
                "subject_id": &subject_id,
            };
            match keys_coll.insert_one(document).await {
                Ok(_) => {}
                Err(e) if is_duplicate(&e) => {}
                Err(e) => return Err(db_error(e)),
            }
        }
    }
    Ok(())
}

async fn matching_subjects_in_tx(
    tx: &mut Tx,
    stream_id: &str,
    candidate_keys: &[String],
) -> Result<Vec<StreamSubject>, TxError> {
    if candidate_keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut subject_ids: HashSet<String> = candidate_keys
        .iter()
        .map(|k| subject_doc_id(stream_id, k))
        .collect();
    for chunk in candidate_keys.chunks(IN_CHUNK) {
        let key_docs = tx
            .list(
                SSF_STREAM_SUBJECT_KEYS,
                doc! { "stream_id": stream_id, "match_key": { "$in": chunk } },
            )
            .await?;
        for kdoc in key_docs {
            if let Ok(sid) = kdoc.text("subject_id") {
                subject_ids.insert(sid);
            }
        }
    }
    let ids: Vec<String> = subject_ids.into_iter().collect();
    let mut docs = Vec::new();
    for chunk in ids.chunks(IN_CHUNK) {
        let found = tx
            .list(SSF_STREAM_SUBJECTS, doc! { "_id": { "$in": chunk } })
            .await?;
        docs.extend(found);
    }
    Ok(subjects_from(docs))
}

fn stream_from(document: &Document) -> Result<Stream, Error> {
    let method = document.text("delivery_method")?;
    let status = document.text("status")?;
    let push_authorization = document
        .opt("push_authorization", |value| value.as_document().cloned())?
        .map(|doc| sealed_from(&doc))
        .transpose()?;
    Ok(Stream {
        stream_id: document.text("_id")?,
        org_id: document.uuid("org_id")?,
        receiver_id: document.uuid("receiver_id")?,
        audience: document.text("audience")?,
        events_requested: document.texts("events_requested")?,
        events_delivered: document.texts("events_delivered")?,
        delivery_method: DeliveryMethod::parse(&method)
            .ok_or_else(|| Error::Internal(format!("stream with delivery method {method:?}")))?,
        endpoint_url: document.opt_text("endpoint_url")?,
        push_authorization,
        description: document.opt_text("description")?,
        status: StreamStatus::parse(&status)
            .ok_or_else(|| Error::Internal(format!("stream with status {status:?}")))?,
        status_reason: document.opt_text("status_reason")?,
        // Absent from streams stored before administrators' stops held.
        stopped_by_administrator: document
            .get_bool("stopped_by_administrator")
            .unwrap_or(false),
        created_at: document.at("created_at")?,
        updated_at: document.at("updated_at")?,
        last_verification_at: document.opt_at("last_verification_at")?,
    })
}

fn delivery_from(document: &Document) -> Result<Delivery, Error> {
    Ok(Delivery {
        seq: document.int("_id")?,
        jti: document.text("jti")?,
        stream_id: document.text("stream_id")?,
        event_type: document.text("event_type")?,
        control: document.flag("control")?,
        claims: document.json("claims")?,
        set_jwt: document.opt_text("set_jwt")?,
        attempts: i32::try_from(document.int("attempts")?).unwrap_or(i32::MAX),
    })
}

fn set_key_from(document: &Document) -> Result<SetSigningKey, Error> {
    let state = document.text("state")?;
    Ok(SetSigningKey {
        kid: document.text("_id")?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("SET key with state {state:?}")))?,
        public_jwk: document.json("public_jwk")?,
        created_at: document.at("created_at")?,
        retire_after: document.opt_at("retire_after")?,
    })
}

fn subjects_from(docs: Vec<Document>) -> Vec<StreamSubject> {
    docs.into_iter()
        .filter_map(|doc| {
            let value: Value = doc.json("subject").ok()?;
            let subject = SubjectIdentifier::parse(value).ok()?;
            let included = doc.flag("included").ok()?;
            Some(StreamSubject { subject, included })
        })
        .collect()
}

async fn insert_delivery_in_tx(
    db: &Db,
    tx: &mut Tx,
    delivery: &NewDelivery,
) -> Result<(), TxError> {
    // Verify both stream and owning organization are live and serialize
    // concurrent inserts on the same stream so `jti` and `(stream_id, event_id)`
    // deduplication cannot race.
    let Some(stream_doc) = tx
        .find(SSF_STREAMS, doc! { "_id": &delivery.stream_id })
        .await?
    else {
        return Err(Error::not_found("SsfStream", &delivery.stream_id).into());
    };
    let org_id = stream_doc.uuid("org_id")?;
    if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
        || !tx.touch(SSF_STREAMS, &delivery.stream_id).await?
    {
        return Err(Error::not_found("SsfStream", &delivery.stream_id).into());
    }
    if tx
        .find(
            SSF_DELIVERIES,
            doc! { "stream_id": &delivery.stream_id, "jti": &delivery.jti },
        )
        .await?
        .is_some()
    {
        return Ok(());
    }
    if let Some(event_id) = delivery.event_id {
        if tx
            .find(
                SSF_DELIVERIES,
                doc! { "stream_id": &delivery.stream_id, "event_id": uuid(event_id) },
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
    }
    let seq = next_seq(db, DELIVERY_SEQ_ID).await?;
    let at = micros(now());
    let document = doc! {
        "_id": seq,
        "jti": &delivery.jti,
        "stream_id": &delivery.stream_id,
        "event_id": delivery.event_id.map(uuid),
        "event_type": &delivery.event_type,
        "control": delivery.control,
        "claims": json(&delivery.claims)?,
        "set_jwt": null,
        "signed": false,
        "status": "pending",
        "attempts": 0_i64,
        "next_attempt_at": at,
        "lease_until": null,
        "last_error": null,
        "created_at": at,
    };
    tx.insert_missing(SSF_DELIVERIES, document).await
}

/// Writes emitted security events to [`SECURITY_EVENTS`].
#[derive(Clone, Debug)]
pub struct MongoSecurityEventSink {
    db: Db,
}

impl MongoSecurityEventSink {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SecurityEventSink for MongoSecurityEventSink {
    #[tracing::instrument(skip_all, fields(event_type = event.event_type()))]
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error> {
        if event.org_ids.is_empty() {
            return Ok(());
        }
        let seq = next_seq(&self.db, EVENT_SEQ_ID).await?;
        let document = doc! {
            "_id": uuid(event.event_id),
            "seq": seq,
            "event_type": event.event_type(),
            "org_ids": uuids(event.org_ids.iter().copied()),
            "event": json(&event)?,
            "occurred_at": micros(event.occurred_at),
            "created_at": micros(now()),
            "processed": false,
            "processed_at": null,
        };
        match self
            .db
            .collection::<Document>(SECURITY_EVENTS)
            .insert_one(document)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_duplicate(&e) => Ok(()),
            Err(e) => Err(db_error(e)),
        }
    }
}

/// MongoDB/Firestore [`SsfStore`].
#[derive(Clone, Debug)]
pub struct MongoSsfStore {
    db: Db,
}

impl MongoSsfStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SsfStore for MongoSsfStore {
    #[tracing::instrument(skip(self, stream), fields(stream_id = %stream.stream_id, org_id = %stream.org_id))]
    async fn create_stream(
        &self,
        stream: NewStream,
        max_per_receiver: u32,
    ) -> Result<Option<Stream>, Error> {
        let lock = format!("ssf_receiver:{}:{}", stream.org_id, stream.receiver_id);
        let at = now();
        transaction!(&self.db, |tx| {
            if !tx.touch(ORGANIZATIONS, uuid(stream.org_id)).await? {
                return Err(no_org(stream.org_id).into());
            }
            tx.lock(&lock).await?;
            let count = tx
                .count(
                    SSF_STREAMS,
                    doc! {
                        "org_id": uuid(stream.org_id),
                        "receiver_id": uuid(stream.receiver_id),
                    },
                )
                .await?;
            if count >= u64::from(max_per_receiver) {
                return Ok(None);
            }
            let p = &stream.properties;
            let auth = p
                .push_authorization
                .as_ref()
                .map(sealed_document)
                .map(Bson::Document)
                .unwrap_or(Bson::Null);
            let document = doc! {
                "_id": &stream.stream_id,
                "org_id": uuid(stream.org_id),
                "receiver_id": uuid(stream.receiver_id),
                "audience": &stream.audience,
                "events_requested": &p.events_requested,
                "events_delivered": &p.events_delivered,
                "delivery_method": p.delivery_method.as_str(),
                "endpoint_url": &p.endpoint_url,
                "push_authorization": auth,
                "description": &p.description,
                "status": StreamStatus::Enabled.as_str(),
                "status_reason": null,
                "stopped_by_administrator": false,
                "created_at": micros(at),
                "updated_at": micros(at),
                "last_verification_at": null,
            };
            let created = stream_from(&document)?;
            let taken = || Error::Database("the stream id is taken".into());
            if Job::SsfStream(stream.stream_id.clone())
                .is_pending(tx)
                .await?
            {
                return Err(taken().into());
            }
            tx.insert_new(SSF_STREAMS, document, taken).await?;
            Ok(Some(created))
        })
    }

    #[tracing::instrument(skip(self), fields(stream_id))]
    async fn get_stream(&self, stream_id: &str) -> Result<Option<Stream>, Error> {
        let found: Option<Document> = self.db.authorizing_read(SSF_STREAMS, stream_id).await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(stream_from).transpose()
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_streams(
        &self,
        org_id: Uuid,
        receiver_id: Option<Uuid>,
    ) -> Result<Vec<Stream>, Error> {
        let live_org: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        if live_org.is_none() {
            return Ok(Vec::new());
        }
        let mut filter = doc! { "org_id": uuid(org_id) };
        if let Some(receiver_id) = receiver_id {
            filter.insert("receiver_id", uuid(receiver_id));
        }
        let docs = self.db.list(SSF_STREAMS, filter).await?;
        let mut streams: Vec<Stream> = docs.iter().map(stream_from).collect::<Result<_, _>>()?;
        streams.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.stream_id.cmp(&b.stream_id))
        });
        Ok(streams)
    }

    #[tracing::instrument(skip(self, properties), fields(stream_id))]
    async fn update_stream(
        &self,
        stream_id: &str,
        properties: StreamProperties,
    ) -> Result<Stream, Error> {
        transaction!(&self.db, |tx| {
            let Some(mut doc) = tx.find(SSF_STREAMS, doc! { "_id": stream_id }).await? else {
                return Err(Error::not_found("SsfStream", stream_id).into());
            };
            let org_id = doc.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(Error::not_found("SsfStream", stream_id).into());
            }
            let at = micros(now());
            let auth = properties
                .push_authorization
                .as_ref()
                .map(sealed_document)
                .map(Bson::Document)
                .unwrap_or(Bson::Null);
            let update = doc! {
                "events_requested": &properties.events_requested,
                "events_delivered": &properties.events_delivered,
                "delivery_method": properties.delivery_method.as_str(),
                "endpoint_url": &properties.endpoint_url,
                "push_authorization": auth.clone(),
                "description": &properties.description,
                "updated_at": at,
            };
            tx.update(SSF_STREAMS, stream_id, doc! { "$set": update.clone() })
                .await?;
            for (k, v) in update {
                doc.insert(k, v);
            }
            Ok(stream_from(&doc)?)
        })
    }

    #[tracing::instrument(skip(self), fields(stream_id))]
    async fn delete_stream(&self, stream_id: &str) -> Result<bool, Error> {
        let job = transaction!(&self.db, |tx| {
            let deleted = tx
                .find_and_delete(SSF_STREAMS, doc! { "_id": stream_id })
                .await?;
            if deleted.is_some() {
                Ok(Some(Job::SsfStream(stream_id.to_string()).leave(tx).await?))
            } else {
                Ok(None)
            }
        })?;
        let existed = job.is_some();
        if let Some(job) = job {
            job.start(&self.db).await;
        }
        Ok(existed)
    }

    #[tracing::instrument(skip(self, announce), fields(stream_id))]
    async fn set_status(
        &self,
        stream_id: &str,
        status: StreamStatus,
        reason: Option<String>,
        by: StatusActor,
        announce: Option<NewDelivery>,
    ) -> Result<Option<Stream>, Error> {
        let by_administrator = by == StatusActor::Administrator;
        let (updated, disabled_at) = transaction!(&self.db, |tx| {
            let Some(mut doc) = tx.find(SSF_STREAMS, doc! { "_id": stream_id }).await? else {
                return Err(Error::not_found("SsfStream", stream_id).into());
            };
            let org_id = doc.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(Error::not_found("SsfStream", stream_id).into());
            }
            if !by_administrator && stream_from(&doc)?.stopped_by_administrator {
                return Ok((None, None));
            }
            let at = micros(now());
            let update = doc! {
                "status": status.as_str(),
                "status_reason": &reason,
                "stopped_by_administrator": by_administrator && status != StreamStatus::Enabled,
                "updated_at": at,
            };
            tx.update(SSF_STREAMS, stream_id, doc! { "$set": update.clone() })
                .await?;
            if let Some(announce) = &announce {
                insert_delivery_in_tx(&self.db, tx, announce).await?;
            }
            for (k, v) in update {
                doc.insert(k, v);
            }
            Ok((
                Some(stream_from(&doc)?),
                (status == StreamStatus::Disabled).then_some(at),
            ))
        })?;
        if let Some(disabled_at) = disabled_at {
            delete_in_batches(
                &self.db,
                SSF_DELIVERIES,
                &doc! {
                    "stream_id": stream_id,
                    "control": false,
                    "status": "pending",
                    "created_at": { "$lte": disabled_at },
                },
            )
            .await?;
        }
        Ok(updated)
    }

    #[tracing::instrument(skip(self, verification), fields(stream_id))]
    async fn record_verification(
        &self,
        stream_id: &str,
        at: DateTime<Utc>,
        min_interval: Duration,
        verification: Option<NewDelivery>,
    ) -> Result<bool, Error> {
        let cutoff = at - min_interval;
        transaction!(&self.db, |tx| {
            let Some(doc) = tx.find(SSF_STREAMS, doc! { "_id": stream_id }).await? else {
                return Ok(false);
            };
            let org_id = doc.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Ok(false);
            }
            if let Some(last) = doc.opt_at("last_verification_at")? {
                if last > cutoff {
                    return Ok(false);
                }
            }
            tx.update(
                SSF_STREAMS,
                stream_id,
                doc! { "$set": { "last_verification_at": micros(at) } },
            )
            .await?;
            if let Some(verification) = &verification {
                insert_delivery_in_tx(&self.db, tx, verification).await?;
            }
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, subject), fields(stream_id, included))]
    async fn set_subject(
        &self,
        stream_id: &str,
        subject: &SubjectIdentifier,
        included: bool,
        max_per_stream: u32,
    ) -> Result<bool, Error> {
        let key = subject.key();
        let doc_id = subject_doc_id(stream_id, &key);
        let subject_json = json(&subject.as_value())?;
        let lock = format!("ssf_subjects:{stream_id}");
        transaction!(&self.db, |tx| {
            let Some(stream_doc) = tx.find(SSF_STREAMS, doc! { "_id": stream_id }).await? else {
                return Err(Error::not_found("SsfStream", stream_id).into());
            };
            let org_id = stream_doc.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await?
                || !tx.touch(SSF_STREAMS, stream_id).await?
            {
                return Err(Error::not_found("SsfStream", stream_id).into());
            }
            tx.lock(&lock).await?;
            let existing = tx
                .find(SSF_STREAM_SUBJECTS, doc! { "_id": &doc_id })
                .await?;
            if existing.is_none() {
                let count = tx
                    .count(SSF_STREAM_SUBJECTS, doc! { "stream_id": stream_id })
                    .await?;
                if count >= u64::from(max_per_stream) {
                    return Ok(false);
                }
            }
            let document = doc! {
                "_id": &doc_id,
                "stream_id": stream_id,
                "subject_key": &key,
                "subject": &subject_json,
                "included": included,
                "updated_at": micros(now()),
            };
            tx.put(SSF_STREAM_SUBJECTS, &doc_id, document).await?;
            write_subject_match_keys(tx, stream_id, &doc_id, subject).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(stream_id))]
    async fn list_subjects(&self, stream_id: &str) -> Result<Vec<StreamSubject>, Error> {
        if self.get_stream(stream_id).await?.is_none() {
            return Ok(Vec::new());
        }
        let docs = self
            .db
            .list(SSF_STREAM_SUBJECTS, doc! { "stream_id": stream_id })
            .await?;
        Ok(subjects_from(docs))
    }

    #[tracing::instrument(skip(self, delivery), fields(stream_id = %delivery.stream_id))]
    async fn enqueue(&self, delivery: NewDelivery) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            insert_delivery_in_tx(&self.db, tx, &delivery).await
        })
    }

    #[tracing::instrument(skip(self, plan), fields(limit))]
    async fn fan_out(&self, issuer: &str, limit: u32, plan: &FanOutPlan) -> Result<u32, Error> {
        if limit == 0 {
            return Ok(0);
        }
        let candidates: Vec<Document> = self
            .db
            .collection::<Document>(SECURITY_EVENTS)
            .find(doc! { "processed": false })
            .sort(doc! { "seq": 1 })
            .limit(i64::from(limit))
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;

        let mut processed = 0_u32;
        for candidate in candidates {
            let Some(event_doc_id) = candidate.get("_id").cloned() else {
                continue;
            };
            let handled = transaction!(&self.db, |tx| {
                let Some(row) = tx
                    .find(
                        SECURITY_EVENTS,
                        doc! { "_id": event_doc_id.clone(), "processed": false },
                    )
                    .await?
                else {
                    return Ok(false);
                };
                let seq = row.int("seq")?;
                match row.json::<SecurityEvent>("event") {
                    Ok(event) => {
                        let mut org_ids = event.org_ids.clone();
                        org_ids.sort_unstable();
                        org_ids.dedup();
                        let mut stream_docs = Vec::new();
                        for org_ids in org_ids.chunks(IN_CHUNK) {
                            let theirs =
                                doc! { "org_id": { "$in": uuids(org_ids.iter().copied()) } };
                            stream_docs.extend(tx.list(SSF_STREAMS, theirs).await?);
                        }
                        let mut streams: Vec<Stream> = stream_docs
                            .iter()
                            .map(stream_from)
                            .collect::<Result<Vec<_>, _>>()?
                            .into_iter()
                            .filter(|s| {
                                s.status != StreamStatus::Disabled
                                    && s.events_delivered.iter().any(|e| e == event.event_type())
                            })
                            .collect();
                        streams.sort_by(|a, b| a.stream_id.cmp(&b.stream_id));
                        let candidate_keys =
                            EventAliases::of(&event.subject, issuer).candidate_keys();
                        for stream in &streams {
                            if tx
                                .find(ORGANIZATIONS, doc! { "_id": uuid(stream.org_id) })
                                .await?
                                .is_none()
                            {
                                continue;
                            }
                            let subjects =
                                matching_subjects_in_tx(tx, &stream.stream_id, &candidate_keys)
                                    .await?;
                            if let Some(delivery) = plan(&event, stream, &subjects) {
                                insert_delivery_in_tx(&self.db, tx, &delivery).await?;
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(seq, error = %e, "security event does not parse; skipped");
                    }
                }
                tx.update(
                    SECURITY_EVENTS,
                    event_doc_id.clone(),
                    doc! {
                        "$set": {
                            "processed": true,
                            "processed_at": micros(now()),
                        }
                    },
                )
                .await?;
                Ok(true)
            })?;
            if handled {
                processed += 1;
            }
        }
        Ok(processed)
    }

    #[tracing::instrument(skip(self), fields(limit))]
    async fn unsigned_deliveries(&self, limit: u32) -> Result<Vec<Delivery>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let target = limit as usize;
        let mut cursor = self
            .db
            .collection::<Document>(SSF_DELIVERIES)
            .find(doc! { "status": "pending", "signed": false })
            .sort(doc! { "_id": 1 })
            .await
            .map_err(db_error)?;
        let mut result = Vec::with_capacity(target);
        while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
            let delivery = delivery_from(&doc)?;
            if self.get_stream(&delivery.stream_id).await?.is_some() {
                result.push(delivery);
                if result.len() >= target {
                    break;
                }
            }
        }
        Ok(result)
    }

    #[tracing::instrument(skip(self, set_jwt), fields(seq))]
    async fn store_signed(&self, seq: i64, set_jwt: &str) -> Result<(), Error> {
        self.db
            .collection::<Document>(SSF_DELIVERIES)
            .update_one(
                doc! { "_id": seq, "signed": false },
                doc! { "$set": { "set_jwt": set_jwt, "signed": true } },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(limit))]
    async fn claim_push(
        &self,
        limit: u32,
        at: DateTime<Utc>,
        lease: Duration,
    ) -> Result<Vec<(Stream, Delivery)>, Error> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let stream_docs = self
            .db
            .list(
                SSF_STREAMS,
                doc! { "delivery_method": DeliveryMethod::Push.as_str() },
            )
            .await?;
        let now_us = micros(at);
        let lease_until_us = micros(at + lease);

        // Find the head of each live push stream's eligible pending queue.
        let mut heads: Vec<(i64, Stream)> = Vec::new();
        for sdoc in &stream_docs {
            if in_live_org(&self.db, Some(sdoc.clone())).await?.is_none() {
                continue;
            }
            let stream = stream_from(sdoc)?;
            let filter = if stream.status == StreamStatus::Enabled {
                doc! { "stream_id": &stream.stream_id, "status": "pending" }
            } else {
                doc! { "stream_id": &stream.stream_id, "status": "pending", "control": true }
            };
            let mut cursor = self
                .db
                .collection::<Document>(SSF_DELIVERIES)
                .find(filter)
                .sort(doc! { "_id": 1 })
                .limit(1)
                .await
                .map_err(db_error)?;
            let Some(head) = cursor.try_next().await.map_err(db_error)? else {
                continue;
            };
            let signed = head.flag("signed")?;
            let next_attempt_at = head.int("next_attempt_at")?;
            let leased = head
                .opt("lease_until", Bson::as_i64)?
                .is_some_and(|until| until >= now_us);
            if signed && next_attempt_at <= now_us && !leased {
                heads.push((head.int("_id")?, stream));
            }
        }
        heads.sort_by_key(|(seq, _)| *seq);

        let mut claimed = Vec::new();
        for (seq, stream) in heads {
            if claimed.len() >= limit as usize {
                break;
            }
            let updated = self
                .db
                .collection::<Document>(SSF_DELIVERIES)
                .find_one_and_update(
                    doc! {
                        "_id": seq,
                        "status": "pending",
                        "signed": true,
                        "next_attempt_at": { "$lte": now_us },
                        "$or": [
                            { "lease_until": null },
                            { "lease_until": { "$lt": now_us } },
                        ],
                    },
                    doc! { "$set": { "lease_until": lease_until_us } },
                )
                .return_document(ReturnDocument::After)
                .await
                .map_err(db_error)?;
            if let Some(doc) = updated {
                claimed.push((stream, delivery_from(&doc)?));
            }
        }
        Ok(claimed)
    }

    #[tracing::instrument(skip(self), fields(seq))]
    async fn push_succeeded(&self, seq: i64) -> Result<(), Error> {
        self.db
            .collection::<Document>(SSF_DELIVERIES)
            .delete_one(doc! { "_id": seq })
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, error), fields(seq))]
    async fn push_failed(
        &self,
        seq: i64,
        retry_at: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<(), Error> {
        let mut set = doc! {
            "lease_until": null,
            "last_error": error,
            "status": if retry_at.is_some() { "pending" } else { "failed" },
        };
        if let Some(retry_at) = retry_at {
            set.insert("next_attempt_at", micros(retry_at));
        }
        self.db
            .collection::<Document>(SSF_DELIVERIES)
            .update_one(
                doc! { "_id": seq },
                doc! { "$set": set, "$inc": { "attempts": 1_i64 } },
            )
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, ack, errors), fields(stream_id, max))]
    async fn poll(
        &self,
        stream_id: &str,
        ack: &[String],
        errors: &[(String, String)],
        max: u32,
    ) -> Result<(Vec<Delivery>, bool), Error> {
        transaction!(&self.db, |tx| {
            for ack in ack.chunks(IN_CHUNK) {
                tx.delete(
                    SSF_DELIVERIES,
                    doc! { "stream_id": stream_id, "jti": { "$in": ack } },
                )
                .await?;
            }
            for (jti, err) in errors {
                tx.update_all(
                    SSF_DELIVERIES,
                    doc! { "stream_id": stream_id, "jti": jti },
                    doc! { "$set": { "status": "failed", "last_error": err } },
                )
                .await?;
            }
            if max == 0 {
                return Ok((Vec::new(), false));
            }
            let Some(stream_doc) = tx.find(SSF_STREAMS, doc! { "_id": stream_id }).await? else {
                return Ok((Vec::new(), false));
            };
            let stream = stream_from(&stream_doc)?;
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(stream.org_id) })
                .await?
                .is_none()
            {
                return Ok((Vec::new(), false));
            }
            let filter = if stream.status == StreamStatus::Enabled {
                doc! { "stream_id": stream_id, "status": "pending", "signed": true }
            } else {
                doc! {
                    "stream_id": stream_id,
                    "status": "pending",
                    "signed": true,
                    "control": true,
                }
            };
            let mut cursor = tx
                .db
                .collection::<Document>(SSF_DELIVERIES)
                .find(filter)
                .sort(doc! { "_id": 1 })
                .limit(i64::from(max) + 1)
                .session(&mut tx.session)
                .await?;
            let mut docs: Vec<Document> = cursor.stream(&mut tx.session).try_collect().await?;
            let more = docs.len() > max as usize;
            docs.truncate(max as usize);
            let deliveries = docs
                .iter()
                .map(delivery_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((deliveries, more))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn prune(
        &self,
        before: DateTime<Utc>,
        abandoned_before: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let before_us = micros(before);
        let abandoned_us = micros(abandoned_before);
        let events = self
            .db
            .collection::<Document>(SECURITY_EVENTS)
            .delete_many(doc! {
                "processed": true,
                "processed_at": { "$lt": before_us },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let failed = self
            .db
            .collection::<Document>(SSF_DELIVERIES)
            .delete_many(doc! {
                "status": "failed",
                "created_at": { "$lt": before_us },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let abandoned = self
            .db
            .collection::<Document>(SSF_DELIVERIES)
            .delete_many(doc! {
                "status": "pending",
                "created_at": { "$lt": abandoned_us },
            })
            .await
            .map_err(db_error)?
            .deleted_count;
        let retired = self
            .db
            .collection::<Document>(SSF_SIGNING_KEYS)
            .update_many(
                doc! {
                    "state": SigningKeyState::Retiring.as_str(),
                    "retire_after": { "$lt": micros(now()) },
                },
                doc! { "$set": { "state": SigningKeyState::Retired.as_str() } },
            )
            .await
            .map_err(db_error)?
            .modified_count;
        Ok(events + failed + abandoned + retired)
    }

    #[tracing::instrument(skip(self))]
    async fn list_set_keys(&self) -> Result<Vec<SetSigningKey>, Error> {
        let mut keys = transaction!(&self.db, |tx| {
            let docs = tx.list(SSF_SIGNING_KEYS, doc! {}).await?;
            Ok(docs
                .iter()
                .map(set_key_from)
                .collect::<Result<Vec<_>, _>>()?)
        })?;
        keys.sort_by_key(|k| std::cmp::Reverse(k.created_at));
        Ok(keys)
    }

    #[tracing::instrument(skip(self))]
    async fn active_set_key(&self) -> Result<Option<(SetSigningKey, SealedPrivateKey)>, Error> {
        transaction!(&self.db, |tx| {
            let Some(doc) = tx
                .find(
                    SSF_SIGNING_KEYS,
                    doc! { "state": SigningKeyState::Active.as_str() },
                )
                .await?
            else {
                return Ok(None);
            };
            let key = set_key_from(&doc)?;
            let sealed_doc = doc
                .opt("sealed", |v| v.as_document().cloned())?
                .ok_or_else(|| {
                    Error::Database("the active SET signing key is incomplete".into())
                })?;
            Ok(Some((key, sealed_from(&sealed_doc)?)))
        })
    }

    #[tracing::instrument(skip(self, public_jwk, sealed), fields(kid))]
    async fn install_set_key(
        &self,
        kid: &str,
        public_jwk: &Value,
        sealed: &SealedPrivateKey,
        at: DateTime<Utc>,
        rotate: Option<Duration>,
    ) -> Result<SetSigningKey, Error> {
        let public_jwk_json = json(public_jwk)?;
        transaction!(&self.db, |tx| {
            tx.lock(SET_KEY_LOCK).await?;
            match rotate {
                Some(window) => {
                    tx.update_all(
                        SSF_SIGNING_KEYS,
                        doc! { "state": SigningKeyState::Active.as_str() },
                        doc! {
                            "$set": {
                                "state": SigningKeyState::Retiring.as_str(),
                                "retire_after": micros(at + window),
                                "sealed": null,
                            }
                        },
                    )
                    .await?;
                }
                None => {
                    if let Some(existing) = tx
                        .find(
                            SSF_SIGNING_KEYS,
                            doc! { "state": SigningKeyState::Active.as_str() },
                        )
                        .await?
                    {
                        return Ok(set_key_from(&existing)?);
                    }
                }
            }
            let document = doc! {
                "_id": kid,
                "state": SigningKeyState::Active.as_str(),
                "public_jwk": &public_jwk_json,
                "sealed": sealed_document(sealed),
                "created_at": micros(at),
                "retire_after": null,
            };
            let key = set_key_from(&document)?;
            let taken = || Error::Database("the SET key id is taken".into());
            tx.insert_new(SSF_SIGNING_KEYS, document, taken).await?;
            Ok(key)
        })
    }
}

/// Delete all SSF streams, subjects, and deliveries belonging to `org_id`
/// in bounded transactions.
pub(crate) async fn delete_org_ssf(db: &Db, org_id: Uuid, job: &Pending) -> Result<(), Error> {
    let streams = db
        .list(SSF_STREAMS, doc! { "org_id": uuid(org_id) })
        .await?;
    for stream in streams {
        let stream_id = stream.text("_id")?;
        let of_stream = doc! { "stream_id": &stream_id };
        job.delete_all(db, SSF_STREAM_SUBJECT_KEYS, &of_stream)
            .await?;
        job.delete_all(db, SSF_STREAM_SUBJECTS, &of_stream).await?;
        job.delete_all(db, SSF_DELIVERIES, &of_stream).await?;
        transaction!(db, |tx| {
            job.require(tx).await?;
            tx.delete(SSF_STREAMS, doc! { "_id": &stream_id }).await?;
            Ok(())
        })?;
    }
    Ok(())
}
