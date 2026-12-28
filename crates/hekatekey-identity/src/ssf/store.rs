//! The storage boundary of the Shared Signals transmitter: streams and
//! their subjects, the per-stream delivery queue fed from the security
//! event outbox, and the SET signing keys. `hekatekey-postgres`'s
//! `PgSsfStore` is the reference implementation.
//!
//! # The delivery queue
//!
//! Every [`crate::security_event::SecurityEvent`] a feature emits lands in
//! an outbox (the [`crate::security_event::SecurityEventSink`]).
//! [`SsfStore::fan_out`] turns each outbox row, exactly once, into one
//! [`NewDelivery`] per stream that should carry it — in the same
//! transaction that marks the row processed, so a crash in between neither
//! loses nor duplicates anything. A delivery keeps its `jti` and, once
//! signed, its exact SET for every retry: delivery is at least once, and a
//! receiver deduplicates by `jti`.
//!
//! Per stream, deliveries go out in the order they were queued. A push
//! stream sends its oldest eligible delivery first and nothing behind it
//! until that one is delivered or given up on; a poll returns the oldest
//! first. A delivery is *eligible* when its stream is enabled, or when it
//! is a control delivery (a stream-updated event announcing a pause or a
//! disable must still go out, SSF 1.0 §8.1.5). A paused stream keeps its
//! queue; disabling a stream empties it (§8.1.2.1).

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde_json::Value;
use uuid::Uuid;

use super::keys::SetSigningKey;
use super::stream::StreamStatus;
use super::subject::{StreamSubject, SubjectIdentifier};
use crate::security_event::SecurityEvent;
use crate::signing_key::SealedPrivateKey;

/// How a stream is delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryMethod {
    Push,
    Poll,
}

impl DeliveryMethod {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryMethod::Push => "push",
            DeliveryMethod::Poll => "poll",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "push" => Some(DeliveryMethod::Push),
            "poll" => Some(DeliveryMethod::Poll),
            _ => None,
        }
    }

    /// The delivery method URI of SSF 1.0 §6.1.
    pub fn uri(self) -> &'static str {
        match self {
            DeliveryMethod::Push => super::DELIVERY_PUSH,
            DeliveryMethod::Poll => super::DELIVERY_POLL,
        }
    }
}

/// Who changes a stream's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusActor {
    /// The receiver, over the Stream Management API.
    Receiver,
    /// An administrator of the organization, or a platform operator.
    Administrator,
}

/// A stream as stored.
#[derive(Clone, Debug, PartialEq)]
pub struct Stream {
    pub stream_id: String,
    /// The organization of the receiver's credential. A stream only ever
    /// carries events about this organization.
    pub org_id: Uuid,
    /// The receiver: the client (API key or OAuth client) that created the
    /// stream. Only it may read or change the stream.
    pub receiver_id: Uuid,
    /// The stream's `aud`: the receiver's client id. Never changes.
    pub audience: String,
    pub events_requested: Vec<String>,
    pub events_delivered: Vec<String>,
    pub delivery_method: DeliveryMethod,
    /// Push only: where SETs are POSTed.
    pub endpoint_url: Option<String>,
    /// Push only: the `Authorization` header value to send, sealed under
    /// the key-encryption key (bound to the stream id).
    pub push_authorization: Option<SealedPrivateKey>,
    pub description: Option<String>,
    pub status: StreamStatus,
    pub status_reason: Option<String>,
    /// An administrator paused or disabled the stream: until one enables it
    /// again, its receiver cannot change its status.
    pub stopped_by_administrator: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The last verification request (for `min_verification_interval`).
    pub last_verification_at: Option<DateTime<Utc>>,
}

/// The receiver-supplied part of a stream, plus what the transmitter
/// derives from it — what a create, update or replace writes.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamProperties {
    pub events_requested: Vec<String>,
    pub events_delivered: Vec<String>,
    pub delivery_method: DeliveryMethod,
    pub endpoint_url: Option<String>,
    pub push_authorization: Option<SealedPrivateKey>,
    pub description: Option<String>,
}

/// A stream to create.
#[derive(Clone, Debug, PartialEq)]
pub struct NewStream {
    pub stream_id: String,
    pub org_id: Uuid,
    pub receiver_id: Uuid,
    pub audience: String,
    pub properties: StreamProperties,
}

/// A SET to queue on one stream.
#[derive(Clone, Debug, PartialEq)]
pub struct NewDelivery {
    pub jti: String,
    pub stream_id: String,
    /// The outbox event it came from; `None` for a stream's own events
    /// (verification, stream-updated). One delivery per event per stream.
    pub event_id: Option<Uuid>,
    pub event_type: String,
    /// Sent even while the stream is paused or disabled (a stream-updated
    /// announcement).
    pub control: bool,
    /// The SET's claims; signed later (signing needs the unsealed key).
    pub claims: Value,
}

/// A queued SET.
#[derive(Clone, Debug, PartialEq)]
pub struct Delivery {
    /// Queue order.
    pub seq: i64,
    pub jti: String,
    pub stream_id: String,
    pub event_type: String,
    pub control: bool,
    pub claims: Value,
    /// The signed SET, once signed. Never re-signed: every retry sends the
    /// same bytes.
    pub set_jwt: Option<String>,
    /// Push attempts so far.
    pub attempts: i32,
}

/// An outbox row: an emitted event not yet fanned out.
#[derive(Clone, Debug, PartialEq)]
pub struct OutboxEvent {
    pub seq: i64,
    pub event: SecurityEvent,
}

/// Decides, for one outbox event and one candidate stream (same
/// organization, not disabled, delivering the event's type) with its
/// subjects, the delivery to queue — `None` when the stream's subjects do
/// not select the event.
pub type FanOutPlan =
    dyn Fn(&SecurityEvent, &Stream, &[StreamSubject]) -> Option<NewDelivery> + Send + Sync;

/// What a host implements to keep the transmitter's state. See the module
/// doc comment.
#[async_trait]
pub trait SsfStore: Send + Sync {
    // ── streams ──────────────────────────────────────────────────────────

    /// Create `stream` unless its receiver already has `max_per_receiver`
    /// streams (then `None`), atomically.
    async fn create_stream(
        &self,
        stream: NewStream,
        max_per_receiver: u32,
    ) -> Result<Option<Stream>, Error>;

    async fn get_stream(&self, stream_id: &str) -> Result<Option<Stream>, Error>;

    /// An organization's streams, oldest first — one receiver's when
    /// `receiver_id` is given.
    async fn list_streams(
        &self,
        org_id: Uuid,
        receiver_id: Option<Uuid>,
    ) -> Result<Vec<Stream>, Error>;

    /// Replace the receiver-supplied properties. `NotFound` if the stream
    /// is gone.
    async fn update_stream(
        &self,
        stream_id: &str,
        properties: StreamProperties,
    ) -> Result<Stream, Error>;

    /// Delete a stream, its subjects and its queue. Whether it existed.
    async fn delete_stream(&self, stream_id: &str) -> Result<bool, Error>;

    /// Change a stream's status, atomically: disabling drops its queue
    /// (control deliveries excepted), and `announce` (a stream-updated
    /// event, as a control delivery) is queued in the same transaction.
    /// `None`, and nothing changes, when `by` is the receiver and an
    /// administrator stopped the stream; the write itself decides that.
    /// `NotFound` if the stream is gone.
    async fn set_status(
        &self,
        stream_id: &str,
        status: StreamStatus,
        reason: Option<String>,
        by: StatusActor,
        announce: Option<NewDelivery>,
    ) -> Result<Option<Stream>, Error>;

    /// Record a verification request at `now` and queue `verification` —
    /// unless the previous one was less than `min_interval` ago, then
    /// nothing changes and `false` is returned. Atomic.
    async fn record_verification(
        &self,
        stream_id: &str,
        now: DateTime<Utc>,
        min_interval: Duration,
        verification: Option<NewDelivery>,
    ) -> Result<bool, Error>;

    // ── subjects ─────────────────────────────────────────────────────────

    /// Add (`included`) or remove (not `included`) `subject`, replacing any
    /// earlier entry for the same subject. `false`, and nothing changes,
    /// when the subject would be one more than `max_per_stream`; atomic.
    /// `NotFound` if the stream is gone.
    async fn set_subject(
        &self,
        stream_id: &str,
        subject: &SubjectIdentifier,
        included: bool,
        max_per_stream: u32,
    ) -> Result<bool, Error>;

    async fn list_subjects(&self, stream_id: &str) -> Result<Vec<StreamSubject>, Error>;

    // ── the delivery queue ───────────────────────────────────────────────

    /// Queue one delivery (a stream's own event).
    async fn enqueue(&self, delivery: NewDelivery) -> Result<(), Error>;

    /// Fan out up to `limit` unprocessed outbox events with `plan`, each in
    /// one transaction with marking it processed. `issuer` is the transmitter's
    /// issuer identifier, used for indexed subject lookup. Concurrent callers
    /// take disjoint events. Returns how many events were processed.
    async fn fan_out(&self, issuer: &str, limit: u32, plan: &FanOutPlan) -> Result<u32, Error>;

    /// Queued deliveries not signed yet, oldest first.
    async fn unsigned_deliveries(&self, limit: u32) -> Result<Vec<Delivery>, Error>;

    /// Store the signed SET of delivery `seq` (only if it has none yet).
    async fn store_signed(&self, seq: i64, set_jwt: &str) -> Result<(), Error>;

    /// Lease, for `lease`, the head delivery of up to `limit` push streams
    /// whose head is signed, eligible and due at `now`. Another caller
    /// never gets a leased delivery, and a stream's later deliveries wait
    /// behind its head.
    async fn claim_push(
        &self,
        limit: u32,
        now: DateTime<Utc>,
        lease: Duration,
    ) -> Result<Vec<(Stream, Delivery)>, Error>;

    /// The receiver accepted delivery `seq`: it leaves the queue.
    async fn push_succeeded(&self, seq: i64) -> Result<(), Error>;

    /// Delivery `seq` failed: retry at `retry_at`, or (`None`) give up and
    /// keep it only as a failed record, recording `error` either way.
    async fn push_failed(
        &self,
        seq: i64,
        retry_at: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<(), Error>;

    /// One poll of `stream_id`, atomically: drop the acknowledged `ack`
    /// jtis, record `errors` (jti, error) as failed, then return up to
    /// `max` eligible signed deliveries, oldest first, and whether more are
    /// waiting.
    async fn poll(
        &self,
        stream_id: &str,
        ack: &[String],
        errors: &[(String, String)],
        max: u32,
    ) -> Result<(Vec<Delivery>, bool), Error>;

    /// Housekeeping: drop processed outbox rows and failed deliveries older
    /// than `before`, and SETs nobody collected (still queued) older than
    /// `abandoned_before`. Returns how many rows went.
    async fn prune(
        &self,
        before: DateTime<Utc>,
        abandoned_before: DateTime<Utc>,
    ) -> Result<u64, Error>;

    // ── SET signing keys ─────────────────────────────────────────────────

    async fn list_set_keys(&self) -> Result<Vec<SetSigningKey>, Error>;

    /// The active key and its sealed private half. Trust boundary: the
    /// only method returning private material, sealed.
    async fn active_set_key(&self) -> Result<Option<(SetSigningKey, SealedPrivateKey)>, Error>;

    /// Install a new active key. With `rotate` (the retiring window), the
    /// current active key becomes retiring until `now + rotate` and its
    /// private half is destroyed; without, the key is only installed when
    /// no key is active (bootstrap; racing instances agree on one). Returns
    /// the active key afterwards.
    async fn install_set_key(
        &self,
        kid: &str,
        public_jwk: &Value,
        sealed: &SealedPrivateKey,
        now: DateTime<Utc>,
        rotate: Option<Duration>,
    ) -> Result<SetSigningKey, Error>;
}
