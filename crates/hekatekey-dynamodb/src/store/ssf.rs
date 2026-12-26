//! The Shared Signals transmitter: the outbox of security events, streams,
//! their delivery queues, and the SET signing keys. What each operation must
//! do is in `hekatekey-identity`'s `ssf::store`.
//!
//! Nothing here goes through an index, so a worker finds what was queued just
//! before, and in order. The queues are partitions of their own:
//!
//! - `EVENTS#<shard>`: events not fanned out yet, by when they happened. One
//!   that was is remembered in `EVENTDONE#<id>` for a week, so that emitting
//!   it again does nothing.
//! - `STREAM#<hash>`: a stream with its subjects and its queue. Control
//!   deliveries (`C#<seq>`) are apart from the others (`D#<seq>`): a paused
//!   stream is asked only for the former, however long its queue is.
//! - `UNSIGNED`: deliveries to sign, by `seq`.
//! - `PUSHQUEUE`: push streams that may have something to send.
//!
//! A delivery is known by its `seq` alone. While it is unsigned, its item in
//! `UNSIGNED` says where it is; from then on `DSEQ#<seq>` does.
//!
//! Disabling a stream moves its `queue_epoch`. A delivery of an earlier epoch
//! is no longer in the queue, and is deleted afterwards.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use hekatekey_identity::ssf::keys::SetSigningKey;
use hekatekey_identity::ssf::store::{
    Delivery, DeliveryMethod, FanOutPlan, NewDelivery, NewStream, SsfStore, Stream,
    StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{StreamSubject, SubjectIdentifier};
use serde_json::Value;
use uuid::Uuid;

use super::signing_key::{sealed_from, with_sealed};
use super::{
    get_array, in_live_org, lost_race, now, org_key, org_pk, query_org, to_json, MAX_RACES,
};
use crate::item::{Item, REVISION, TTL};
use crate::key::{hashed, Key};
use crate::table::{Range, Table};
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::work::{self, Job};
use crate::TxError;

/// Partitions of the event queue: a partition takes about 1,000 writes a
/// second.
const EVENT_SHARDS: u8 = 4;
/// How long a processed event is remembered, and a failed delivery kept.
const KEEP: Duration = Duration::days(7);
/// How long a delivery waits to be collected.
const ABANDONED_AFTER: Duration = Duration::days(30);
/// Streams looked at, or swept, at the same time.
const CONCURRENCY: usize = 16;
/// Deliveries read at a time when looking for the head of a queue: it is
/// nearly always the first.
const HEAD_PAGE: i32 = 5;

const UNSIGNED: &str = "UNSIGNED";
const PUSH_QUEUE: &str = "PUSHQUEUE";

// ── the outbox ───────────────────────────────────────────────────────────

store! {
    /// The outbox every feature emits security events into. Durable once
    /// `emit` returns.
    DynamoSecurityEventSink
}

fn events_pk(shard: u8) -> String {
    format!("EVENTS#{shard}")
}
fn event_done_key(event_id: Uuid) -> Key {
    Key::meta(format!("EVENTDONE#{event_id}"))
}

/// The same event has the same key, whenever it is emitted.
fn event_key(event: &SecurityEvent) -> Key {
    let shard = event.event_id.as_bytes()[0] % EVENT_SHARDS;
    let at = event.occurred_at;
    let nanos = u64::from(at.timestamp_subsec_nanos());
    let at = format!("{:012}{nanos:09}", at.timestamp().max(0));
    Key::new(events_pk(shard), format!("{at}#{}", event.event_id))
}

#[async_trait]
impl SecurityEventSink for DynamoSecurityEventSink {
    #[tracing::instrument(skip_all, fields(event_type = event.event_type()))]
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error> {
        if event.org_ids.is_empty() {
            // Nobody may learn about it: nothing to deliver.
            return Ok(());
        }
        let item = Item::new(event_key(&event), "security_event")
            .with("event_id", event.event_id)
            .with("event", &to_json(&event)?);
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.check(&self.table, event_done_key(event.event_id), Expr::absent());
        match self.table.commit(tx).await {
            // Emitted before.
            Ok(()) | Err(TxError::Condition(_)) => Ok(()),
            Err(TxError::Failed(e)) => Err(e),
        }
    }
}

// ── streams ──────────────────────────────────────────────────────────────

store! {
    /// Shared Signals streams and their queues.
    DynamoSsfStore
}

fn stream_pk(stream: &str) -> String {
    format!("STREAM#{stream}")
}
fn stream_key(stream: &str) -> Key {
    Key::meta(stream_pk(stream))
}
/// The hash that stands for a stream in keys.
fn hash_of(stream_id: &str) -> String {
    hashed(&[stream_id])
}
fn org_stream_key(org_id: Uuid, receiver_id: Uuid, stream: &str) -> Key {
    Key::new(org_pk(org_id), format!("STREAM#{receiver_id}#{stream}"))
}
/// A revision that every creation of a receiver's stream moves, so that the
/// limit holds.
fn receiver_key(org_id: Uuid, receiver_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SSFRECEIVER#{receiver_id}"))
}
fn push_queue_key(stream: &str) -> Key {
    Key::new(PUSH_QUEUE, stream)
}

fn with_properties(item: Item, p: &StreamProperties) -> Item {
    let item = item
        .with("events_requested", &p.events_requested[..])
        .with("events_delivered", &p.events_delivered[..])
        .with("delivery_method", p.delivery_method.as_str())
        .with_opt("endpoint_url", p.endpoint_url.as_deref())
        .with_opt("description", p.description.as_deref());
    match &p.push_authorization {
        Some(sealed) => with_sealed(item, sealed),
        None => item,
    }
}

fn stream_from(item: &Item) -> Result<Stream, Error> {
    let method = item.str("delivery_method")?;
    let status = item.str("stream_status")?;
    let push_authorization = match item.opt_str("sealed_kek_id")? {
        Some(_) => Some(sealed_from(item)?),
        None => None,
    };
    Ok(Stream {
        stream_id: item.str("stream_id")?.to_string(),
        org_id: item.uuid("org_id")?,
        receiver_id: item.uuid("receiver_id")?,
        audience: item.str("audience")?.to_string(),
        events_requested: item.strings("events_requested")?,
        events_delivered: item.strings("events_delivered")?,
        delivery_method: DeliveryMethod::parse(method)
            .ok_or_else(|| Error::Internal(format!("stream with delivery method {method:?}")))?,
        endpoint_url: item.opt_str("endpoint_url")?.map(str::to_string),
        push_authorization,
        description: item.opt_str("description")?.map(str::to_string),
        status: StreamStatus::parse(status)
            .ok_or_else(|| Error::Internal(format!("stream with status {status:?}")))?,
        status_reason: item.opt_str("status_reason")?.map(str::to_string),
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
        last_verification_at: item.opt_time("last_verification_at")?,
    })
}

/// A stream's item, from what a stream has.
fn stream_item(stream: &Stream, revision: i64, epoch: i64) -> Item {
    let properties = StreamProperties {
        events_requested: stream.events_requested.clone(),
        events_delivered: stream.events_delivered.clone(),
        delivery_method: stream.delivery_method,
        endpoint_url: stream.endpoint_url.clone(),
        push_authorization: stream.push_authorization.clone(),
        description: stream.description.clone(),
    };
    let item = Item::new(stream_key(&hash_of(&stream.stream_id)), "ssf_stream")
        .with(REVISION, revision)
        .with("queue_epoch", epoch)
        .with("stream_id", stream.stream_id.as_str())
        .with("org_id", stream.org_id)
        .with("receiver_id", stream.receiver_id)
        .with("audience", stream.audience.as_str())
        .with("stream_status", stream.status.as_str())
        .with_opt("status_reason", stream.status_reason.as_deref())
        .with("created_at", stream.created_at)
        .with("updated_at", stream.updated_at)
        .with_opt("last_verification_at", stream.last_verification_at);
    with_properties(item, &properties)
}

fn no_stream(stream_id: &str) -> Error {
    Error::not_found("Stream", stream_id)
}

fn subject_from(item: &Item) -> Option<StreamSubject> {
    Some(StreamSubject {
        subject: SubjectIdentifier::parse(item.json("subject").ok()?).ok()?,
        included: item.flag("included").ok()?,
    })
}

async fn subjects_of(table: &Table, stream: &str) -> Result<Vec<StreamSubject>, Error> {
    let items = table.query(&stream_pk(stream), "SUBJECT#").await?;
    Ok(items.iter().filter_map(subject_from).collect())
}

// ── deliveries ───────────────────────────────────────────────────────────

fn seq_text(seq: i64) -> String {
    format!("{seq:020}")
}
fn delivery_key(stream: &str, control: bool, seq: i64) -> Key {
    let queue = if control { 'C' } else { 'D' };
    Key::new(stream_pk(stream), format!("{queue}#{}", seq_text(seq)))
}
fn jti_key(stream: &str, jti: &str) -> Key {
    Key::new(stream_pk(stream), format!("J#{}", hashed(&[jti])))
}
fn unsigned_key(seq: i64) -> Key {
    Key::new(UNSIGNED, seq_text(seq))
}
fn seq_key(seq: i64) -> Key {
    Key::meta(format!("DSEQ#{seq}"))
}

/// Where a delivery is, as its pointers say.
#[derive(Clone)]
struct Place {
    stream: String,
    control: bool,
    seq: i64,
}

impl Place {
    fn write(&self, item: Item) -> Item {
        item.with("stream", self.stream.as_str())
            .with("control", self.control)
            .with("seq", self.seq)
    }
    fn read(item: &Item) -> Result<Self, Error> {
        Ok(Place {
            stream: item.str("stream")?.to_string(),
            control: item.flag("control")?,
            seq: item.int("seq")?,
        })
    }
    fn key(&self) -> Key {
        delivery_key(&self.stream, self.control, self.seq)
    }
}

fn delivery_from(item: &Item) -> Result<Delivery, Error> {
    Ok(Delivery {
        seq: item.int("seq")?,
        jti: item.str("jti")?.to_string(),
        stream_id: item.str("stream_id")?.to_string(),
        event_type: item.str("event_type")?.to_string(),
        control: item.flag("control")?,
        claims: item.json("claims")?,
        set_jwt: item.opt_str("set_jwt")?.map(str::to_string),
        attempts: i32::try_from(item.int("attempts")?).unwrap_or(i32::MAX),
    })
}

/// Whether a delivery is still queued on `stream`: not dropped when the
/// stream was disabled, and not waiting for longer than anything does.
fn is_queued(delivery: &Item, stream: &Item, now: DateTime<Utc>) -> Result<bool, Error> {
    let dropped =
        !delivery.flag("control")? && delivery.int("queue_epoch")? != stream.int("queue_epoch")?;
    Ok(!dropped && delivery.int(TTL)? > now.timestamp())
}

/// How many actions [`queue`] adds.
const QUEUE_ACTIONS: usize = 4;

/// Queue `new` on `stream`, as number `seq`. The returned action's condition
/// fails when the stream has a delivery with this `jti`. The caller requires
/// the stream to be as it was read.
fn queue(
    table: &Table,
    tx: &mut Tx,
    stream: &Item,
    new: &NewDelivery,
    seq: i64,
) -> Result<usize, Error> {
    let at = now();
    let garbage_at = at + ABANDONED_AFTER;
    let place = Place {
        stream: hash_of(&new.stream_id),
        control: new.control,
        seq,
    };
    let item = Item::new(place.key(), "ssf_delivery")
        .with("seq", seq)
        .with("jti", new.jti.as_str())
        .with("stream_id", new.stream_id.as_str())
        .with_opt("event_id", new.event_id)
        .with("event_type", new.event_type.as_str())
        .with("control", new.control)
        .with("claims", &new.claims)
        .with("attempts", 0)
        .with("queue_epoch", stream.int("queue_epoch")?)
        .with("next_attempt_at", at)
        .with("created_at", at)
        .with_ttl(garbage_at);
    tx.put(table, item, Some(Expr::absent()));
    let pointer = |key, kind| place.write(Item::new(key, kind)).with_ttl(garbage_at);
    tx.put(table, pointer(unsigned_key(seq), "ssf_unsigned"), None);
    // The mark tells the worker that something was queued since it looked.
    wake_push(table, tx, &place.stream);
    let jti = pointer(jti_key(&place.stream, &new.jti), "ssf_jti");
    Ok(tx.put(table, jti, Some(Expr::absent())))
}

/// Have the push worker look at a stream. It does nothing for a poll stream
/// but take it off the list.
fn wake_push(table: &Table, tx: &mut Tx, stream: &str) {
    let item = Item::new(push_queue_key(stream), "ssf_push_queue").with("mark", Uuid::new_v4());
    tx.put(table, item, None);
}

/// Take `count` numbers, and return the first. As with a PostgreSQL
/// sequence, some may never be used.
async fn take_seqs(table: &Table, count: usize) -> Result<i64, Error> {
    let count = count as i64;
    let taken = Expr::new("SET last_seq = if_not_exists(last_seq, :zero) + :count")
        .value(":zero", 0)
        .value(":count", count);
    let item = table
        .update(Key::new("DEPLOYMENT", "SSFSEQ"), taken, None)
        .await?
        .ok_or_else(|| Error::Database("SSFSEQ was not updated".to_string()))?;
    Ok(item.int("last_seq")? - count + 1)
}

/// The keys of a delivery and its pointers, the delivery first.
fn delivery_keys(delivery: &Item, stream: &str) -> Result<[Key; 4], Error> {
    let seq = delivery.int("seq")?;
    Ok([
        delivery.key()?,
        jti_key(stream, delivery.str("jti")?),
        seq_key(seq),
        unsigned_key(seq),
    ])
}

/// Delete every pointer and delivery in `items`, which are of one stream.
/// Deliveries go last: they lead to their pointers.
async fn delete_deliveries(table: &Table, stream: &str, items: &[Item]) -> Result<(), Error> {
    let mut deliveries = Vec::with_capacity(items.len());
    let mut pointers = Vec::with_capacity(items.len() * 3);
    for item in items {
        let [delivery, rest @ ..] = delivery_keys(item, stream)?;
        deliveries.push(delivery);
        pointers.extend(rest);
    }
    table.delete_many(&pointers).await?;
    table.delete_many(&deliveries).await
}

/// Delete what a stream dropped when it was disabled.
pub(crate) async fn drop_queue(table: &Table, stream: &str) -> Result<(), Error> {
    let Some(current) = table.get(stream_key(stream)).await? else {
        return Ok(());
    };
    let epoch = current.int("queue_epoch")?;
    let mut dropped = Vec::new();
    for item in table.query(&stream_pk(stream), "D#").await? {
        if item.int("queue_epoch")? < epoch {
            dropped.push(item);
        }
    }
    delete_deliveries(table, stream, &dropped).await
}

/// Delete everything a deleted stream left.
pub(crate) async fn sweep_stream(table: &Table, stream: &str) -> Result<(), Error> {
    let (mut deliveries, mut others) = (Vec::new(), vec![push_queue_key(stream)]);
    for item in table.query(&stream_pk(stream), "").await? {
        let key = item.key()?;
        if key.sk.starts_with("C#") || key.sk.starts_with("D#") {
            deliveries.push(item);
        } else {
            others.push(key);
        }
    }
    delete_deliveries(table, stream, &deliveries).await?;
    table.delete_many(&others).await
}

/// The stream a pointer in an organization's partition leads to.
pub(crate) fn pointed_stream(pointer: &Item) -> Result<String, Error> {
    Ok(pointer.str("stream")?.to_string())
}

impl DynamoSsfStore {
    async fn stream_item(&self, stream_id: &str) -> Result<Option<Item>, Error> {
        let item = self.table.get(stream_key(&hash_of(stream_id))).await?;
        in_live_org(&self.table, item).await
    }

    /// Change a stream: `change` returns the stream as it should be and
    /// what to queue on it, or `None` to leave it alone.
    async fn change_stream(
        &self,
        stream_id: &str,
        change: impl Fn(Stream) -> Option<Stream> + Send + Sync,
        mut announce: Option<NewDelivery>,
    ) -> Result<Option<Stream>, Error> {
        let stream = hash_of(stream_id);
        for attempt in 0..MAX_RACES {
            let current = self.stream_item(stream_id).await?;
            let current = current.ok_or_else(|| no_stream(stream_id))?;
            let Some(changed) = change(stream_from(&current)?) else {
                return Ok(None);
            };
            // A disabled stream holds nothing (SSF 1.0 §8.1.2.1).
            let drops = changed.status == StreamStatus::Disabled
                && current.str("stream_status")? != changed.status.as_str();
            let epoch = current.int("queue_epoch")? + i64::from(drops);
            let revision = current.revision()?;
            let item = stream_item(&changed, revision + 1, epoch);
            let mut tx = Tx::new();
            if let Some(announce) = &announce {
                let seq = take_seqs(&self.table, 1).await?;
                queue(&self.table, &mut tx, &item, announce, seq)?;
            } else {
                wake_push(&self.table, &mut tx, &stream);
            }
            let unchanged = tx.put(&self.table, item, Some(Expr::at_revision(revision)));
            let work = drops.then(|| {
                let job = Job::DropQueue(stream.clone());
                work::enqueue(&self.table, &mut tx, job)
            });
            match self.table.commit(tx).await {
                Ok(()) => {
                    if let Some(work) = work {
                        work::finish_now(&self.table, &work).await;
                    }
                    return Ok(Some(changed));
                }
                Err(e) if e.failed_at(unchanged) => backoff(attempt).await,
                // Queued already, so only the change is left.
                Err(TxError::Condition(_)) if announce.is_some() => announce = None,
                Err(e) => return Err(e.unexpected("change stream")),
            }
        }
        Err(lost_race("stream"))
    }

    /// The oldest events, of all shards.
    async fn oldest_events(&self, limit: u32) -> Result<Vec<Item>, Error> {
        let limit = limit.clamp(1, 1000);
        let mut events: Vec<Item> = stream::iter(0..EVENT_SHARDS)
            .map(|shard| async move {
                let partition = events_pk(shard);
                self.first_items(&partition, "", limit as i32).await
            })
            .buffer_unordered(EVENT_SHARDS.into())
            .try_concat()
            .await?;
        let mut keyed = Vec::with_capacity(events.len());
        for event in events.drain(..) {
            keyed.push((event.key()?.sk, event));
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        keyed.truncate(limit as usize);
        Ok(keyed.into_iter().map(|(_, event)| event).collect())
    }

    /// Up to `limit` items of a partition under `prefix`, lowest first.
    async fn first_items(
        &self,
        partition: &str,
        prefix: &str,
        limit: i32,
    ) -> Result<Vec<Item>, Error> {
        let (from, to) = (format!("{prefix}0"), format!("{prefix}~"));
        let range = Range {
            index: None,
            partition,
            from: &from,
            to: &to,
            newest_first: false,
            page: limit,
        };
        Ok(self.table.range(&range, None).await?.0)
    }

    /// The streams an event may go to, by id, with their items.
    async fn candidates(&self, event: &SecurityEvent) -> Result<Vec<(Stream, Item)>, Error> {
        let mut keys = Vec::new();
        for org_id in &event.org_ids {
            for pointer in query_org(&self.table, *org_id, "STREAM#").await? {
                keys.push(stream_key(&pointed_stream(&pointer)?));
            }
        }
        let mut streams = Vec::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            let stream = stream_from(&item)?;
            let wanted = stream.status != StreamStatus::Disabled
                && stream
                    .events_delivered
                    .iter()
                    .any(|t| t == event.event_type());
            if wanted {
                streams.push((stream, item));
            }
        }
        streams.sort_by(|a, b| a.0.stream_id.cmp(&b.0.stream_id));
        streams.dedup_by(|a, b| a.0.stream_id == b.0.stream_id);
        Ok(streams)
    }

    /// Fan out one event; `false` when another worker did. An event for more
    /// streams than fit in a transaction is done in several, each recording
    /// how far it got: whoever continues, no stream gets it twice.
    async fn fan_out_one(&self, event: Item, plan: &FanOutPlan) -> Result<bool, Error> {
        let table = &self.table;
        let key = event.key()?;
        // As it was listed; read again only if that was too long ago.
        let mut listed = Some(event);
        for attempt in 0..MAX_RACES {
            let item = match listed.take() {
                Some(item) => item,
                None => match table.get(key.clone()).await? {
                    Some(item) => item,
                    None => return Ok(false),
                },
            };
            let event_id = item.uuid("event_id")?;
            let after = item.opt_str("after_stream")?;
            let mut deliveries = Vec::new();
            match serde_json::from_value::<SecurityEvent>(item.json("event")?) {
                Ok(event) => {
                    let mut streams = self.candidates(&event).await?;
                    if let Some(after) = after {
                        streams.retain(|(stream, _)| stream.stream_id.as_str() > after);
                    }
                    let mut streams = stream::iter(streams)
                        .map(|(stream, item)| async move {
                            let hash = hash_of(&stream.stream_id);
                            let subjects = subjects_of(table, &hash).await?;
                            Ok::<_, Error>((stream, item, subjects))
                        })
                        .buffered(CONCURRENCY);
                    while let Some((stream, item, subjects)) = streams.try_next().await? {
                        if let Some(delivery) = plan(&event, &stream, &subjects) {
                            deliveries.push((item, delivery));
                        }
                    }
                }
                Err(e) => {
                    // Written by a newer or older version in a shape this
                    // one cannot read: skipped, loudly, never retried in a
                    // loop.
                    tracing::error!(%event_id, error = %e, "security event does not parse; skipped");
                }
            }
            // The event, and what says it is done.
            let fit = (MAX_ACTIONS - 2) / (QUEUE_ACTIONS + 1);
            let rest = deliveries.split_off(deliveries.len().min(fit));
            let mut tx = Tx::new();
            let same = match after {
                Some(after) => Expr::new("after_stream = :was").value(":was", after),
                None => Expr::exists().and("attribute_not_exists(after_stream)"),
            };
            if rest.is_empty() {
                tx.delete(table, key.clone(), Some(same));
                let done = Item::new(event_done_key(event_id), "security_event_done")
                    .with_ttl(now() + KEEP);
                tx.put(table, done, None);
            } else {
                let last = deliveries.last().map(|(_, d)| d.stream_id.as_str());
                let reached = Expr::new("SET after_stream = :after")
                    .value(":after", last.unwrap_or_default());
                tx.update(table, key.clone(), reached, Some(same));
            }
            if !deliveries.is_empty() {
                let first = take_seqs(table, deliveries.len()).await?;
                for (seq, (stream, delivery)) in (first..).zip(&deliveries) {
                    queue(table, &mut tx, stream, delivery, seq)?;
                    // Not disabled or deleted meanwhile.
                    let same = Expr::new("queue_epoch = :epoch AND stream_status <> :disabled")
                        .value(":epoch", stream.int("queue_epoch")?)
                        .value(":disabled", StreamStatus::Disabled.as_str());
                    tx.check(table, stream.key()?, same);
                }
            }
            match table.commit(tx).await {
                Ok(()) if rest.is_empty() => return Ok(true),
                Ok(()) => {}
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(TxError::Failed(e)) => return Err(e),
            }
        }
        Err(lost_race("security event"))
    }

    /// Where delivery `seq` is, if it still is.
    async fn place(&self, seq: i64) -> Result<Option<Place>, Error> {
        let keys = [seq_key(seq), unsigned_key(seq)];
        let [signed, unsigned] = get_array(&self.table, keys).await?;
        signed.or(unsigned).as_ref().map(Place::read).transpose()
    }

    /// Up to `limit` deliveries `stream` may send now, oldest first: its
    /// control deliveries, and if it is enabled the others. With
    /// `signed_only`, those not signed yet are passed over.
    async fn eligible(
        &self,
        stream: &Item,
        limit: usize,
        signed_only: bool,
        page: i32,
    ) -> Result<Vec<Item>, Error> {
        let pk = stream.key()?.pk;
        let enabled = stream.str("stream_status")? == StreamStatus::Enabled.as_str();
        let queues: &[&str] = if enabled { &["C#", "D#"] } else { &["C#"] };
        let at = now();
        let mut found = Vec::new();
        for queue in queues {
            let (from, to) = (format!("{queue}0"), format!("{queue}~"));
            let range = Range {
                index: None,
                partition: &pk,
                from: &from,
                to: &to,
                newest_first: false,
                page,
            };
            let mut count = 0;
            let mut start = None;
            'queue: loop {
                let (items, next) = self.table.range(&range, start).await?;
                for item in items {
                    let signed = item.opt_str("set_jwt")?.is_some();
                    if is_queued(&item, stream, at)? && (signed || !signed_only) {
                        found.push((item.int("seq")?, item));
                        count += 1;
                        if count == limit {
                            break 'queue;
                        }
                    }
                }
                if next.is_none() {
                    break;
                }
                start = next;
            }
        }
        found.sort_by_key(|(seq, _)| *seq);
        found.truncate(limit);
        Ok(found.into_iter().map(|(_, item)| item).collect())
    }

    /// The head of a push stream's queue, with the stream, if it can be sent
    /// at `at`. Takes a stream with nothing to send off the list.
    async fn head(
        &self,
        entry: &Item,
        at: DateTime<Utc>,
    ) -> Result<Option<(i64, Item, Stream)>, Error> {
        let key = entry.key()?;
        let item = self.table.get(stream_key(&key.sk)).await?;
        let mut head = None;
        if let Some(item) = in_live_org(&self.table, item).await? {
            let stream = stream_from(&item)?;
            if stream.delivery_method == DeliveryMethod::Push {
                let found = self.eligible(&item, 1, false, HEAD_PAGE).await?.pop();
                head = found.map(|delivery| (delivery, stream));
            }
        }
        let Some((delivery, stream)) = head else {
            let same = Expr::new("mark = :mark").value(":mark", entry.str("mark")?);
            let mut tx = Tx::new();
            tx.delete(&self.table, key, Some(same));
            return match self.table.commit(tx).await {
                Ok(()) | Err(TxError::Condition(_)) => Ok(None),
                Err(TxError::Failed(e)) => Err(e),
            };
        };
        let ready = delivery.opt_str("set_jwt")?.is_some()
            && delivery.time("next_attempt_at")? <= at
            && delivery.opt_time("lease_until")?.is_none_or(|l| l < at);
        Ok(match ready {
            true => Some((delivery.int("seq")?, delivery, stream)),
            false => None,
        })
    }

    /// Take a delivery out of the queue, keeping it as a failed record.
    async fn give_up(&self, place: &Place, error: &str) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(item) = self.table.get(place.key()).await? else {
                return Ok(());
            };
            let failed = Item::new(
                Key::new(
                    stream_pk(&place.stream),
                    format!("F#{}", seq_text(place.seq)),
                ),
                "ssf_failed_delivery",
            )
            .with("jti", item.str("jti")?)
            .with("stream_id", item.str("stream_id")?)
            .with("event_type", item.str("event_type")?)
            .with("attempts", item.int("attempts")? + 1)
            .with("last_error", error)
            .with("created_at", item.time("created_at")?)
            .with_ttl(now() + KEEP);
            let [delivery, pointers @ ..] = delivery_keys(&item, &place.stream)?;
            let same = Expr::new("attempts = :attempts").value(":attempts", item.int("attempts")?);
            let mut tx = Tx::new();
            tx.delete(&self.table, delivery, Some(same));
            for pointer in pointers {
                tx.delete(&self.table, pointer, None);
            }
            tx.put(&self.table, failed, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(TxError::Failed(e)) => return Err(e),
            }
        }
        Err(lost_race("delivery"))
    }

    /// The deliveries of a stream with these `jti`s.
    async fn places<'a>(
        &self,
        stream: &str,
        jtis: impl Iterator<Item = &'a String>,
    ) -> Result<Vec<Option<Place>>, Error> {
        let keys: Vec<Key> = jtis.map(|jti| jti_key(stream, jti)).collect();
        let found = self.table.get_many(&keys).await?;
        found
            .iter()
            .map(|p| p.as_ref().map(Place::read).transpose())
            .collect()
    }
}

#[async_trait]
impl SsfStore for DynamoSsfStore {
    async fn create_stream(
        &self,
        new: NewStream,
        max_per_receiver: u32,
    ) -> Result<Option<Stream>, Error> {
        let (org_id, receiver_id) = (new.org_id, new.receiver_id);
        let hash = hash_of(&new.stream_id);
        let at = now();
        let p = new.properties;
        let stream = Stream {
            stream_id: new.stream_id,
            org_id,
            receiver_id,
            audience: new.audience,
            events_requested: p.events_requested,
            events_delivered: p.events_delivered,
            delivery_method: p.delivery_method,
            endpoint_url: p.endpoint_url,
            push_authorization: p.push_authorization,
            description: p.description,
            status: StreamStatus::Enabled,
            status_reason: None,
            created_at: at,
            updated_at: at,
            last_verification_at: None,
        };
        for attempt in 0..MAX_RACES {
            let key = receiver_key(org_id, receiver_id);
            let revision = self.table.get(key.clone()).await?;
            let revision = revision.as_ref().map(Item::revision).transpose()?;
            let prefix = format!("STREAM#{receiver_id}#");
            let existing = query_org(&self.table, org_id, &prefix).await?.len();
            if existing >= max_per_receiver as usize {
                return Ok(None);
            }
            let unchanged = match revision {
                Some(revision) => Expr::at_revision(revision),
                None => Expr::absent(),
            };
            let counted = Item::new(key, "ssf_receiver").with(REVISION, revision.unwrap_or(0) + 1);
            let pointer = Item::new(org_stream_key(org_id, receiver_id, &hash), "org_stream")
                .with("stream", hash.as_str());
            let mut tx = Tx::new();
            let raced = tx.put(&self.table, counted, Some(unchanged));
            tx.check(&self.table, org_key(org_id), Expr::live());
            tx.put(
                &self.table,
                stream_item(&stream, 1, 0),
                Some(Expr::absent()),
            );
            tx.put(&self.table, pointer, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(Some(stream)),
                Err(e) if e.failed_at(raced) => backoff(attempt).await,
                Err(e) => {
                    return Err(
                        e.unexpected("the organization does not exist, or the stream id is taken")
                    )
                }
            }
        }
        Err(lost_race("streams"))
    }

    async fn get_stream(&self, stream_id: &str) -> Result<Option<Stream>, Error> {
        let item = self.stream_item(stream_id).await?;
        item.as_ref().map(stream_from).transpose()
    }

    async fn list_streams(
        &self,
        org_id: Uuid,
        receiver_id: Option<Uuid>,
    ) -> Result<Vec<Stream>, Error> {
        let prefix = match receiver_id {
            Some(receiver) => format!("STREAM#{receiver}#"),
            None => "STREAM#".to_string(),
        };
        let pointers = query_org(&self.table, org_id, &prefix).await?;
        let keys = pointers
            .iter()
            .map(|p| Ok(stream_key(&pointed_stream(p)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut streams = items
            .iter()
            .flatten()
            .map(stream_from)
            .collect::<Result<Vec<_>, _>>()?;
        streams.sort_by(|a, b| (a.created_at, &a.stream_id).cmp(&(b.created_at, &b.stream_id)));
        Ok(streams)
    }

    async fn update_stream(&self, stream_id: &str, p: StreamProperties) -> Result<Stream, Error> {
        let change = |stream: Stream| {
            let p = p.clone();
            Some(Stream {
                events_requested: p.events_requested,
                events_delivered: p.events_delivered,
                delivery_method: p.delivery_method,
                endpoint_url: p.endpoint_url,
                push_authorization: p.push_authorization,
                description: p.description,
                updated_at: now(),
                ..stream
            })
        };
        let changed = self.change_stream(stream_id, change, None).await?;
        changed.ok_or_else(|| no_stream(stream_id))
    }

    async fn delete_stream(&self, stream_id: &str) -> Result<bool, Error> {
        let Some(item) = self.stream_item(stream_id).await? else {
            return Ok(false);
        };
        let hash = hash_of(stream_id);
        let (org_id, receiver_id) = (item.uuid("org_id")?, item.uuid("receiver_id")?);
        let mut tx = Tx::new();
        let gone = tx.delete(&self.table, stream_key(&hash), Some(Expr::exists()));
        let pointer = org_stream_key(org_id, receiver_id, &hash);
        tx.delete(&self.table, pointer, None);
        let work = work::enqueue(&self.table, &mut tx, Job::DeleteStream(hash));
        match self.table.commit(tx).await {
            Ok(()) => {}
            Err(e) if e.failed_at(gone) => return Ok(false),
            Err(e) => return Err(e.unexpected("delete stream")),
        }
        work::finish_now(&self.table, &work).await;
        Ok(true)
    }

    async fn set_status(
        &self,
        stream_id: &str,
        status: StreamStatus,
        reason: Option<String>,
        announce: Option<NewDelivery>,
    ) -> Result<Stream, Error> {
        let change = |stream: Stream| {
            Some(Stream {
                status,
                status_reason: reason.clone(),
                updated_at: now(),
                ..stream
            })
        };
        let changed = self.change_stream(stream_id, change, announce).await?;
        changed.ok_or_else(|| no_stream(stream_id))
    }

    async fn record_verification(
        &self,
        stream_id: &str,
        now: DateTime<Utc>,
        min_interval: Duration,
        verification: Option<NewDelivery>,
    ) -> Result<bool, Error> {
        let change = |stream: Stream| {
            let last = stream.last_verification_at;
            let due = last.is_none_or(|last| last <= now - min_interval);
            due.then_some(Stream {
                last_verification_at: Some(now),
                ..stream
            })
        };
        match self.change_stream(stream_id, change, verification).await {
            Ok(changed) => Ok(changed.is_some()),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn set_subject(
        &self,
        stream_id: &str,
        subject: &SubjectIdentifier,
        included: bool,
    ) -> Result<(), Error> {
        let stream = hash_of(stream_id);
        let key = Key::new(
            stream_pk(&stream),
            format!("SUBJECT#{}", hashed(&[&subject.key()])),
        );
        let item = Item::new(key, "ssf_subject")
            .with("subject", &subject.as_value())
            .with("included", included)
            .with("updated_at", now());
        let mut tx = Tx::new();
        tx.check(&self.table, stream_key(&stream), Expr::exists());
        tx.put(&self.table, item, None);
        let done = self.table.commit(tx).await;
        done.map_err(|e| e.unexpected("the stream does not exist"))
    }

    async fn list_subjects(&self, stream_id: &str) -> Result<Vec<StreamSubject>, Error> {
        match self.stream_item(stream_id).await? {
            Some(_) => subjects_of(&self.table, &hash_of(stream_id)).await,
            None => Ok(Vec::new()),
        }
    }

    async fn enqueue(&self, delivery: NewDelivery) -> Result<(), Error> {
        let stream = self.stream_item(&delivery.stream_id).await?;
        let stream =
            stream.ok_or_else(|| Error::Database("the stream does not exist".to_string()))?;
        let seq = take_seqs(&self.table, 1).await?;
        let mut tx = Tx::new();
        let already = queue(&self.table, &mut tx, &stream, &delivery, seq)?;
        tx.check(&self.table, stream.key()?, Expr::exists());
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(already) => Ok(()),
            Err(e) => Err(e.unexpected("the stream does not exist")),
        }
    }

    async fn fan_out(&self, limit: u32, plan: &FanOutPlan) -> Result<u32, Error> {
        let mut processed = 0;
        while processed < limit {
            let events = self.oldest_events(limit - processed).await?;
            if events.is_empty() {
                break;
            }
            for event in events {
                processed += u32::from(self.fan_out_one(event, plan).await?);
            }
        }
        Ok(processed)
    }

    async fn unsigned_deliveries(&self, limit: u32) -> Result<Vec<Delivery>, Error> {
        let range = Range {
            index: None,
            partition: UNSIGNED,
            from: "0",
            to: "~",
            newest_first: false,
            page: limit.clamp(1, 1000) as i32,
        };
        let at = now();
        let mut unsigned = Vec::new();
        let mut start = None;
        loop {
            let (pointers, next) = self.table.range(&range, start).await?;
            let mut keys = Vec::with_capacity(pointers.len() * 2);
            for pointer in &pointers {
                let place = Place::read(pointer)?;
                keys.extend([place.key(), stream_key(&place.stream)]);
            }
            let found = self.table.get_many(&keys).await?;
            for pair in found.chunks(2) {
                // Dropped or deleted, and its pointer not yet.
                let [Some(delivery), Some(stream)] = pair else {
                    continue;
                };
                let waiting = delivery.opt_str("set_jwt")?.is_none();
                if waiting && is_queued(delivery, stream, at)? {
                    unsigned.push(delivery_from(delivery)?);
                    if unsigned.len() == limit as usize {
                        return Ok(unsigned);
                    }
                }
            }
            if next.is_none() {
                return Ok(unsigned);
            }
            start = next;
        }
    }

    async fn store_signed(&self, seq: i64, set_jwt: &str) -> Result<(), Error> {
        // Signed already, or gone, when it is not there.
        let Some(pointer) = self.table.get(unsigned_key(seq)).await? else {
            return Ok(());
        };
        let place = Place::read(&pointer)?;
        let signed = Expr::new("SET set_jwt = :jwt").value(":jwt", set_jwt);
        let unsigned = Expr::exists().and("attribute_not_exists(set_jwt)");
        let garbage_at = now() + ABANDONED_AFTER;
        let located = place
            .write(Item::new(seq_key(seq), "ssf_seq"))
            .with_ttl(garbage_at);
        let mut tx = Tx::new();
        tx.update(&self.table, place.key(), signed, Some(unsigned));
        tx.delete(&self.table, unsigned_key(seq), None);
        tx.put(&self.table, located, None);
        match self.table.commit(tx).await {
            Ok(()) | Err(TxError::Condition(_)) => Ok(()),
            Err(TxError::Failed(e)) => Err(e),
        }
    }

    async fn claim_push(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
    ) -> Result<Vec<(Stream, Delivery)>, Error> {
        let waiting = self.table.query(PUSH_QUEUE, "").await?;
        let mut heads: Vec<(i64, Item, Stream)> = stream::iter(waiting)
            .map(|entry| async move { self.head(&entry, now).await })
            .buffer_unordered(CONCURRENCY)
            .try_filter_map(|head| async move { Ok(head) })
            .try_collect()
            .await?;
        heads.sort_by_key(|(seq, ..)| *seq);
        heads.truncate(limit as usize);
        let mut claimed = Vec::new();
        for (_, delivery, stream) in heads {
            // Another worker may have leased it since it was read, or even
            // tried and put it off.
            let leased = Expr::new("SET lease_until = :until").value(":until", now + lease);
            let free = Expr::exists()
                .and("attribute_not_exists(lease_until) OR lease_until < :now")
                .and("next_attempt_at <= :now")
                .value(":now", now);
            let updated = self.table.update(delivery.key()?, leased, Some(free));
            if let Some(delivery) = updated.await? {
                claimed.push((stream, delivery_from(&delivery)?));
            }
        }
        Ok(claimed)
    }

    async fn push_succeeded(&self, seq: i64) -> Result<(), Error> {
        let Some(place) = self.place(seq).await? else {
            return Ok(());
        };
        let Some(delivery) = self.table.get(place.key()).await? else {
            return Ok(());
        };
        let mut tx = Tx::new();
        for key in delivery_keys(&delivery, &place.stream)? {
            tx.delete(&self.table, key, None);
        }
        let done = self.table.commit(tx).await;
        done.map_err(|e| e.unexpected("delete delivery"))
    }

    async fn push_failed(
        &self,
        seq: i64,
        retry_at: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<(), Error> {
        let Some(place) = self.place(seq).await? else {
            return Ok(());
        };
        let Some(retry_at) = retry_at else {
            return self.give_up(&place, error).await;
        };
        let failed = Expr::new(
            "SET attempts = attempts + :one, next_attempt_at = :at, last_error = :error \
             REMOVE lease_until",
        )
        .value(":one", 1)
        .value(":at", retry_at)
        .value(":error", error);
        let mut tx = Tx::new();
        tx.update(&self.table, place.key(), failed, Some(Expr::exists()));
        match self.table.commit(tx).await {
            Ok(()) | Err(TxError::Condition(_)) => Ok(()),
            Err(TxError::Failed(e)) => Err(e),
        }
    }

    async fn poll(
        &self,
        stream_id: &str,
        ack: &[String],
        errors: &[(String, String)],
        max: u32,
    ) -> Result<(Vec<Delivery>, bool), Error> {
        let Some(stream) = self.stream_item(stream_id).await? else {
            return Ok((Vec::new(), false));
        };
        let hash = hash_of(stream_id);
        let acked: Vec<Place> = self
            .places(&hash, ack.iter())
            .await?
            .into_iter()
            .flatten()
            .collect();
        // The deliveries first. A pointer left alone is deleted by its TTL,
        // but a delivery without one could never be acknowledged.
        let deliveries: Vec<Key> = acked.iter().map(Place::key).collect();
        self.table.delete_many(&deliveries).await?;
        let pointers = acked
            .iter()
            .flat_map(|p| [seq_key(p.seq), unsigned_key(p.seq)]);
        let mut pointers: Vec<Key> = pointers.collect();
        pointers.extend(ack.iter().map(|jti| jti_key(&hash, jti)));
        self.table.delete_many(&pointers).await?;
        let failed = self
            .places(&hash, errors.iter().map(|(jti, _)| jti))
            .await?;
        for (place, (_, error)) in failed.iter().zip(errors) {
            if let Some(place) = place {
                self.give_up(place, error).await?;
            }
        }
        if max == 0 {
            return Ok((Vec::new(), false));
        }
        let max = max as usize;
        let page = i32::try_from(max + 1).unwrap_or(i32::MAX).min(1000);
        let mut found = self.eligible(&stream, max + 1, true, page).await?;
        let more = found.len() > max;
        found.truncate(max);
        let deliveries = found.iter().map(delivery_from).collect::<Result<_, _>>()?;
        Ok((deliveries, more))
    }

    /// DynamoDB deletes old events and deliveries by their TTL. What is left
    /// is to retire keys. Returns how many were.
    async fn prune(
        &self,
        _before: DateTime<Utc>,
        _abandoned_before: DateTime<Utc>,
    ) -> Result<u64, Error> {
        let mut retired = 0;
        for item in self.table.query(SET_KEYS, "KEY#").await? {
            let is_retiring = item.str("key_state")? == SigningKeyState::Retiring.as_str();
            let over = item.opt_time("retire_after")?.is_some_and(|at| at < now());
            if is_retiring && over {
                let update = Expr::new("SET key_state = :retired")
                    .value(":retired", SigningKeyState::Retired.as_str());
                let same = Expr::new("key_state = :retiring")
                    .value(":retiring", SigningKeyState::Retiring.as_str());
                let updated = self.table.update(item.key()?, update, Some(same)).await?;
                retired += u64::from(updated.is_some());
            }
        }
        Ok(retired)
    }

    async fn list_set_keys(&self) -> Result<Vec<SetSigningKey>, Error> {
        for attempt in 0..MAX_RACES {
            let before = self.active_kid().await?;
            let items = self.table.query(SET_KEYS, "KEY#").await?;
            // Otherwise half of a rotation may have been read.
            if self.active_kid().await? == before {
                let mut keys = items
                    .iter()
                    .map(set_key_from)
                    .collect::<Result<Vec<_>, _>>()?;
                keys.sort_by_key(|key| std::cmp::Reverse(key.created_at));
                return Ok(keys);
            }
            backoff(attempt).await;
        }
        Err(lost_race("SET signing keys"))
    }

    async fn active_set_key(&self) -> Result<Option<(SetSigningKey, SealedPrivateKey)>, Error> {
        match self.table.get(active_set_key()).await? {
            Some(item) => Ok(Some((set_key_from(&item)?, sealed_from(&item)?))),
            None => Ok(None),
        }
    }

    async fn install_set_key(
        &self,
        kid: &str,
        public_jwk: &Value,
        sealed: &SealedPrivateKey,
        now: DateTime<Utc>,
        rotate: Option<Duration>,
    ) -> Result<SetSigningKey, Error> {
        let fill = |item: Item| {
            item.with("kid", kid)
                .with("key_state", SigningKeyState::Active.as_str())
                .with("public_jwk", public_jwk)
                .with("created_at", now)
        };
        for attempt in 0..MAX_RACES {
            let active = self.table.get(active_set_key()).await?;
            let mut tx = Tx::new();
            let unchanged = match (&active, rotate) {
                (Some(active), None) => return set_key_from(active),
                (Some(active), Some(window)) => {
                    let old = active.str("kid")?;
                    let retiring = Expr::new("SET key_state = :state, retire_after = :after")
                        .value(":state", SigningKeyState::Retiring.as_str())
                        .value(":after", now + window);
                    tx.update(&self.table, set_key(old), retiring, Some(Expr::exists()));
                    Expr::new("kid = :old").value(":old", old)
                }
                (None, _) => Expr::absent(),
            };
            // Replacing the active key's item destroys the private half of
            // the one before: it is nowhere else.
            let item = with_sealed(fill(Item::new(active_set_key(), "active_set_key")), sealed);
            let raced = tx.put(&self.table, item, Some(unchanged));
            let public = fill(Item::new(set_key(kid), "set_key"));
            let key = set_key_from(&public)?;
            tx.put(&self.table, public, Some(Expr::absent()));
            match self.table.commit(tx).await {
                Ok(()) => return Ok(key),
                Err(e) if e.failed_at(raced) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the key id is taken")),
            }
        }
        Err(lost_race("SET signing keys"))
    }
}

// ── SET signing keys ─────────────────────────────────────────────────────

const SET_KEYS: &str = "SETKEYS";

fn set_key(kid: &str) -> Key {
    Key::new(SET_KEYS, format!("KEY#{kid}"))
}
/// The active key, the only one with its sealed private half.
fn active_set_key() -> Key {
    Key::new(SET_KEYS, "ACTIVE")
}

fn set_key_from(item: &Item) -> Result<SetSigningKey, Error> {
    let state = item.str("key_state")?;
    Ok(SetSigningKey {
        kid: item.str("kid")?.to_string(),
        state: SigningKeyState::parse(state)
            .ok_or_else(|| Error::Internal(format!("SET key with state {state:?}")))?,
        public_jwk: item.json("public_jwk")?,
        created_at: item.time("created_at")?,
        retire_after: item.opt_time("retire_after")?,
    })
}

impl DynamoSsfStore {
    async fn active_kid(&self) -> Result<Option<String>, Error> {
        let active = self.table.get(active_set_key()).await?;
        active.map(|a| Ok(a.str("kid")?.to_string())).transpose()
    }
}
