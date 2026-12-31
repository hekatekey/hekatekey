//! Shared Signals Framework (SSF) storage (`SsfStore`) and security event
//! outbox (`SecurityEventSink`) on DynamoDB.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use hekatekey_identity::ssf::keys::SetSigningKey;
use hekatekey_identity::ssf::store::{
    Delivery, DeliveryMethod, FanOutPlan, NewDelivery, NewStream, SsfStore, StatusActor, Stream,
    StreamProperties,
};
use hekatekey_identity::ssf::stream::StreamStatus;
use hekatekey_identity::ssf::subject::{StreamSubject, SubjectIdentifier};
use serde_json::Value;
use uuid::Uuid;

use super::signing_key::{sealed_from, with_sealed};
use super::{from_json, now, org_pk, query_org, time_key, to_json};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::schema::Index;
use crate::table::Table;
use crate::tx::{Expr, Tx};

store! {
    /// Shared Signals Framework store.
    DynamoSsfStore
}

store! {
    /// Security event durable outbox sink.
    DynamoSecurityEventSink
}

const OUTBOX_WORK_PK: &str = "SSF_OUTBOX";
const UNSIGNED_WORK_PK: &str = "SSF_UNSIGNED";
const PUSH_WORK_PK: &str = "SSF_PUSH";
const SET_KEYS_PK: &str = "SSF_KEYS";
const SEQ_COUNTER_KEY_PK: &str = "SSF_SEQ";

fn stream_pk(stream_id: &str) -> String {
    format!("STREAM#{stream_id}")
}

fn stream_key(stream_id: &str) -> Key {
    Key::meta(stream_pk(stream_id))
}

fn org_stream_key(org_id: Uuid, stream_id: &str) -> Key {
    Key::new(org_pk(org_id), format!("STREAM#{stream_id}"))
}

fn subject_key(stream_id: &str, subject: &SubjectIdentifier) -> Result<Key, Error> {
    let encoded = to_json(subject)?.to_string();
    Ok(Key::new(
        stream_pk(stream_id),
        format!("SUBJECT#{}", hashed(&[&encoded])),
    ))
}

fn delivery_key(stream_id: &str, seq: i64) -> Key {
    Key::new(stream_pk(stream_id), format!("D#{seq:020}"))
}

fn seq_ptr_key(seq: i64) -> Key {
    Key::meta(format!("DSEQ#{seq:020}"))
}

fn jti_ptr_key(jti: &str) -> Key {
    Key::meta(format!("DJTI#{jti}"))
}

fn outbox_key(event_id: Uuid) -> Key {
    Key::meta(format!("EVENT#{event_id}"))
}

fn set_key_item_key(kid: &str) -> Key {
    Key::new(SET_KEYS_PK, format!("KEY#{kid}"))
}

async fn next_seq(table: &Table) -> Result<i64, Error> {
    let key = Key::meta(SEQ_COUNTER_KEY_PK);
    let update = Expr::new("ADD seq_val :one").value(":one", 1_i64);
    let updated = table
        .update(key, update, None)
        .await?
        .ok_or_else(|| Error::Database("allocating SSF sequence number".to_string()))?;
    updated.int("seq_val")
}

fn status_str(status: StreamStatus) -> &'static str {
    match status {
        StreamStatus::Enabled => "enabled",
        StreamStatus::Paused => "paused",
        StreamStatus::Disabled => "disabled",
    }
}

fn parse_status(raw: &str) -> Result<StreamStatus, Error> {
    match raw {
        "enabled" => Ok(StreamStatus::Enabled),
        "paused" => Ok(StreamStatus::Paused),
        "disabled" => Ok(StreamStatus::Disabled),
        _ => Err(Error::Database("unknown SSF stream status".to_string())),
    }
}

fn stream_from(item: &Item) -> Result<Stream, Error> {
    let delivery_method = DeliveryMethod::parse(item.str("delivery_method")?)
        .ok_or_else(|| Error::Database("unknown SSF delivery method".to_string()))?;
    let push_authorization = if item.flag("has_push_auth")? {
        Some(sealed_from(item)?)
    } else {
        None
    };
    Ok(Stream {
        stream_id: item.str("stream_id")?.to_string(),
        org_id: item.uuid("org_id")?,
        receiver_id: item.uuid("receiver_id")?,
        audience: item.str("audience")?.to_string(),
        events_requested: item.strings("events_requested")?,
        events_delivered: item.strings("events_delivered")?,
        delivery_method,
        endpoint_url: item.opt_str("endpoint_url")?.map(str::to_string),
        push_authorization,
        description: item.opt_str("description")?.map(str::to_string),
        status: parse_status(item.str("status")?)?,
        status_reason: item.opt_str("status_reason")?.map(str::to_string),
        stopped_by_administrator: item.flag("stopped_by_admin")?,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
        last_verification_at: item.opt_time("last_verification_at")?,
    })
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
        attempts: item.int("attempts")? as i32,
    })
}

fn set_key_from(item: &Item) -> Result<SetSigningKey, Error> {
    let state = if item.flag("active")? {
        SigningKeyState::Active
    } else if item.opt_time("retire_after")?.is_some() {
        SigningKeyState::Retiring
    } else {
        SigningKeyState::Retired
    };
    Ok(SetSigningKey {
        kid: item.str("kid")?.to_string(),
        state,
        public_jwk: item.json("public_jwk")?,
        created_at: item.time("created_at")?,
        retire_after: item.opt_time("retire_after")?,
    })
}

async fn queue_delivery(table: &Table, delivery: &NewDelivery) -> Result<i64, Error> {
    let seq = next_seq(table).await?;
    let ts = now();
    let item = Item::new(delivery_key(&delivery.stream_id, seq), "ssf_delivery")
        .with("seq", seq)
        .with("jti", delivery.jti.as_str())
        .with("stream_id", delivery.stream_id.as_str())
        .with_opt("event_id", delivery.event_id)
        .with("event_type", delivery.event_type.as_str())
        .with("control", delivery.control)
        .with("claims", &delivery.claims)
        .with("attempts", 0_i64)
        .with("state", "queued")
        .with("created_at", ts)
        .with("next_attempt_at", ts)
        .with("wpk", UNSIGNED_WORK_PK)
        .with("wsk", format!("{seq:020}"));
    let seq_ptr = Item::new(seq_ptr_key(seq), "ssf_seq_ptr")
        .with("stream_id", delivery.stream_id.as_str())
        .with("seq", seq);
    let jti_ptr = Item::new(jti_ptr_key(&delivery.jti), "ssf_jti_ptr")
        .with("stream_id", delivery.stream_id.as_str())
        .with("seq", seq);
    let mut tx = Tx::new();
    tx.put(table, item, Some(Expr::absent()));
    tx.put(table, seq_ptr, None);
    tx.put(table, jti_ptr, None);
    table
        .commit(tx)
        .await
        .map_err(|e| e.unexpected("enqueue SSF delivery"))?;
    Ok(seq)
}

#[async_trait]
impl SecurityEventSink for DynamoSecurityEventSink {
    async fn emit(&self, event: SecurityEvent) -> Result<(), Error> {
        let ts = now();
        let key_id = Uuid::now_v7();
        let item = Item::new(outbox_key(key_id), "ssf_outbox")
            .with("outbox_id", key_id)
            .with("event_json", &to_json(&event)?)
            .with("created_at", ts)
            .with("wpk", OUTBOX_WORK_PK)
            .with("wsk", format!("{}#{key_id}", time_key(ts)))
            .with_ttl(ts + Duration::days(14));
        self.table.put(item, None).await?;
        Ok(())
    }
}

#[async_trait]
impl SsfStore for DynamoSsfStore {
    async fn create_stream(
        &self,
        stream: NewStream,
        max_per_receiver: u32,
    ) -> Result<Option<Stream>, Error> {
        let existing = self
            .list_streams(stream.org_id, Some(stream.receiver_id))
            .await?;
        if existing.len() >= max_per_receiver as usize {
            return Ok(None);
        }
        let ts = now();
        let mut item = Item::new(stream_key(&stream.stream_id), "ssf_stream")
            .with("stream_id", stream.stream_id.as_str())
            .with("org_id", stream.org_id)
            .with("receiver_id", stream.receiver_id)
            .with("audience", stream.audience.as_str())
            .with(
                "events_requested",
                stream.properties.events_requested.as_slice(),
            )
            .with(
                "events_delivered",
                stream.properties.events_delivered.as_slice(),
            )
            .with(
                "delivery_method",
                stream.properties.delivery_method.as_str(),
            )
            .with_opt("endpoint_url", stream.properties.endpoint_url.as_deref())
            .with(
                "has_push_auth",
                stream.properties.push_authorization.is_some(),
            )
            .with_opt("description", stream.properties.description.as_deref())
            .with("status", status_str(StreamStatus::Enabled))
            .with("stopped_by_admin", false)
            .with("created_at", ts)
            .with("updated_at", ts);
        if let Some(auth) = &stream.properties.push_authorization {
            item = with_sealed(item, auth);
        }
        let built = stream_from(&item)?;
        let ptr = Item::new(
            org_stream_key(stream.org_id, &stream.stream_id),
            "org_ssf_stream",
        )
        .with("stream_id", stream.stream_id.as_str());
        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("create SSF stream"))?;
        Ok(Some(built))
    }

    async fn get_stream(&self, stream_id: &str) -> Result<Option<Stream>, Error> {
        let found = self.table.get(stream_key(stream_id)).await?;
        found.as_ref().map(stream_from).transpose()
    }

    async fn list_streams(
        &self,
        org_id: Uuid,
        receiver_id: Option<Uuid>,
    ) -> Result<Vec<Stream>, Error> {
        let ptrs = query_org(&self.table, org_id, "STREAM#").await?;
        let keys: Vec<Key> = ptrs
            .iter()
            .map(|p| Ok(stream_key(p.str("stream_id")?)))
            .collect::<Result<_, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut streams = items
            .into_iter()
            .flatten()
            .map(|item| stream_from(&item))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(rid) = receiver_id {
            streams.retain(|s| s.receiver_id == rid);
        }
        streams.sort_by(|a, b| (a.created_at, &a.stream_id).cmp(&(b.created_at, &b.stream_id)));
        Ok(streams)
    }

    async fn update_stream(
        &self,
        stream_id: &str,
        properties: StreamProperties,
    ) -> Result<Stream, Error> {
        let Some(existing) = self.get_stream(stream_id).await? else {
            return Err(Error::not_found("Stream", stream_id));
        };
        let ts = now();
        let mut item = Item::new(stream_key(stream_id), "ssf_stream")
            .with("stream_id", existing.stream_id.as_str())
            .with("org_id", existing.org_id)
            .with("receiver_id", existing.receiver_id)
            .with("audience", existing.audience.as_str())
            .with("events_requested", properties.events_requested.as_slice())
            .with("events_delivered", properties.events_delivered.as_slice())
            .with("delivery_method", properties.delivery_method.as_str())
            .with_opt("endpoint_url", properties.endpoint_url.as_deref())
            .with("has_push_auth", properties.push_authorization.is_some())
            .with_opt("description", properties.description.as_deref())
            .with("status", status_str(existing.status))
            .with_opt("status_reason", existing.status_reason.as_deref())
            .with("stopped_by_admin", existing.stopped_by_administrator)
            .with("created_at", existing.created_at)
            .with("updated_at", ts)
            .with_opt("last_verification_at", existing.last_verification_at);
        if let Some(auth) = &properties.push_authorization {
            item = with_sealed(item, auth);
        }
        let updated = stream_from(&item)?;
        self.table.put(item, Some(Expr::exists())).await?;
        Ok(updated)
    }

    async fn delete_stream(&self, stream_id: &str) -> Result<bool, Error> {
        let Some(existing) = self.get_stream(stream_id).await? else {
            return Ok(false);
        };
        let children = self.table.query(&stream_pk(stream_id), "").await?;
        let mut keys: Vec<Key> = children
            .iter()
            .map(Item::key)
            .collect::<Result<Vec<_>, _>>()?;
        keys.push(org_stream_key(existing.org_id, stream_id));
        self.table.delete_many(&keys).await?;
        Ok(true)
    }

    async fn set_status(
        &self,
        stream_id: &str,
        status: StreamStatus,
        reason: Option<String>,
        by: StatusActor,
        announce: Option<NewDelivery>,
    ) -> Result<Option<Stream>, Error> {
        let Some(mut existing) = self.get_stream(stream_id).await? else {
            return Err(Error::not_found("Stream", stream_id));
        };
        if by == StatusActor::Receiver && existing.stopped_by_administrator {
            return Ok(None);
        }
        let stopped_by_admin = match by {
            StatusActor::Administrator => status != StreamStatus::Enabled,
            StatusActor::Receiver => false,
        };
        existing.status = status;
        existing.status_reason = reason.clone();
        existing.stopped_by_administrator = stopped_by_admin;
        existing.updated_at = now();

        let update = match &reason {
            Some(r) => Expr::new(
                "SET #status = :st, status_reason = :reason, stopped_by_admin = :adm, updated_at = :now",
            )
            .name("#status", "status")
            .value(":st", status_str(status))
            .value(":reason", r.as_str())
            .value(":adm", stopped_by_admin)
            .value(":now", existing.updated_at),
            None => Expr::new(
                "SET #status = :st, stopped_by_admin = :adm, updated_at = :now REMOVE status_reason",
            )
            .name("#status", "status")
            .value(":st", status_str(status))
            .value(":adm", stopped_by_admin)
            .value(":now", existing.updated_at),
        };
        self.table
            .update(stream_key(stream_id), update, Some(Expr::exists()))
            .await?;

        if status == StreamStatus::Disabled {
            let deliveries = self.table.query(&stream_pk(stream_id), "D#").await?;
            let drop_keys: Vec<Key> = deliveries
                .into_iter()
                .filter(|item| !item.flag("control").unwrap_or(false))
                .filter_map(|item| item.key().ok())
                .collect();
            if !drop_keys.is_empty() {
                self.table.delete_many(&drop_keys).await?;
            }
        }
        if let Some(delivery) = announce {
            queue_delivery(&self.table, &delivery).await?;
        }
        Ok(Some(existing))
    }

    async fn record_verification(
        &self,
        stream_id: &str,
        now_ts: DateTime<Utc>,
        min_interval: Duration,
        verification: Option<NewDelivery>,
    ) -> Result<bool, Error> {
        let Some(existing) = self.get_stream(stream_id).await? else {
            return Err(Error::not_found("Stream", stream_id));
        };
        if existing
            .last_verification_at
            .is_some_and(|prev| now_ts - prev < min_interval)
        {
            return Ok(false);
        }
        let update = Expr::new("SET last_verification_at = :now").value(":now", now_ts);
        self.table
            .update(stream_key(stream_id), update, Some(Expr::exists()))
            .await?;
        if let Some(delivery) = verification {
            queue_delivery(&self.table, &delivery).await?;
        }
        Ok(true)
    }

    async fn set_subject(
        &self,
        stream_id: &str,
        subject: &SubjectIdentifier,
        included: bool,
        max_per_stream: u32,
    ) -> Result<bool, Error> {
        if self.table.get(stream_key(stream_id)).await?.is_none() {
            return Err(Error::not_found("Stream", stream_id));
        }
        let key = subject_key(stream_id, subject)?;
        let exists = self.table.get(key.clone()).await?.is_some();
        if !exists {
            let count = self
                .table
                .query(&stream_pk(stream_id), "SUBJECT#")
                .await?
                .len();
            if count >= max_per_stream as usize {
                return Ok(false);
            }
        }
        let item = Item::new(key, "ssf_subject")
            .with("subject", &to_json(subject)?)
            .with("included", included)
            .with("updated_at", now());
        self.table.put(item, None).await?;
        Ok(true)
    }

    async fn list_subjects(&self, stream_id: &str) -> Result<Vec<StreamSubject>, Error> {
        let items = self.table.query(&stream_pk(stream_id), "SUBJECT#").await?;
        let mut subjects = Vec::with_capacity(items.len());
        for item in items {
            subjects.push(StreamSubject {
                subject: from_json(&item, "subject")?,
                included: item.flag("included")?,
            });
        }
        Ok(subjects)
    }

    async fn enqueue(&self, delivery: NewDelivery) -> Result<(), Error> {
        queue_delivery(&self.table, &delivery).await?;
        Ok(())
    }

    async fn fan_out(&self, _issuer: &str, limit: u32, plan: &FanOutPlan) -> Result<u32, Error> {
        let until = format!("{}~", time_key(now() + Duration::days(3650)));
        let keys = self
            .table
            .query_index(Index::Work, OUTBOX_WORK_PK, &until, limit as i32)
            .await?;
        let mut processed = 0_u32;
        for key in keys {
            let Some(item) = self.table.get(key.clone()).await? else {
                continue;
            };
            if item.opt_time("processed_at")?.is_some() {
                continue;
            }
            let event: SecurityEvent = from_json(&item, "event_json")?;
            let update = Expr::new("SET processed_at = :now REMOVE wpk, wsk").value(":now", now());
            let cond = Expr::exists().and("attribute_not_exists(processed_at)");
            if self.table.update(key, update, Some(cond)).await?.is_none() {
                continue;
            }
            for org_id in &event.org_ids {
                for stream in self.list_streams(*org_id, None).await? {
                    if stream.status == StreamStatus::Disabled {
                        continue;
                    }
                    let subjects = self.list_subjects(&stream.stream_id).await?;
                    if let Some(delivery) = plan(&event, &stream, &subjects) {
                        queue_delivery(&self.table, &delivery).await?;
                    }
                }
            }
            processed += 1;
        }
        Ok(processed)
    }

    async fn unsigned_deliveries(&self, limit: u32) -> Result<Vec<Delivery>, Error> {
        let keys = self
            .table
            .query_index(
                Index::Work,
                UNSIGNED_WORK_PK,
                "99999999999999999999",
                limit as i32,
            )
            .await?;
        let items = self.table.get_many(&keys).await?;
        let mut out = Vec::new();
        for item in items.into_iter().flatten() {
            if item.opt_str("set_jwt")?.is_none() && item.str("state")? == "queued" {
                out.push(delivery_from(&item)?);
            }
        }
        out.sort_by_key(|d| d.seq);
        Ok(out)
    }

    async fn store_signed(&self, seq: i64, set_jwt: &str) -> Result<(), Error> {
        let Some(ptr) = self.table.get(seq_ptr_key(seq)).await? else {
            return Ok(());
        };
        let stream_id = ptr.str("stream_id")?;
        let ts = now();
        let update = Expr::new("SET set_jwt = :jwt, wpk = :push, wsk = :wsk")
            .value(":jwt", set_jwt)
            .value(":push", PUSH_WORK_PK)
            .value(":wsk", time_key(ts));
        let cond = Expr::exists().and("attribute_not_exists(set_jwt)");
        self.table
            .update(delivery_key(stream_id, seq), update, Some(cond))
            .await?;
        Ok(())
    }

    async fn claim_push(
        &self,
        limit: u32,
        now_ts: DateTime<Utc>,
        lease: Duration,
    ) -> Result<Vec<(Stream, Delivery)>, Error> {
        let keys = self
            .table
            .query_index(
                Index::Work,
                PUSH_WORK_PK,
                &time_key(now_ts),
                (limit as i32).saturating_mul(2).max(8),
            )
            .await?;
        let lease_until = now_ts + lease;
        let mut out = Vec::new();
        for key in keys {
            if out.len() >= limit as usize {
                break;
            }
            let Some(item) = self.table.get(key.clone()).await? else {
                continue;
            };
            if item.str("state")? != "queued" || item.opt_str("set_jwt")?.is_none() {
                continue;
            }
            if item
                .opt_time("next_attempt_at")?
                .is_some_and(|next| next > now_ts)
            {
                continue;
            }
            let stream_id = item.str("stream_id")?;
            let Some(stream) = self.get_stream(stream_id).await? else {
                continue;
            };
            if stream.delivery_method != DeliveryMethod::Push {
                continue;
            }
            if stream.status != StreamStatus::Enabled && !item.flag("control")? {
                continue;
            }
            let update = Expr::new("SET next_attempt_at = :lease, wsk = :wsk, v = v + :one")
                .value(":lease", lease_until)
                .value(":wsk", time_key(lease_until))
                .value(":one", 1);
            let cond = Expr::at_revision(item.revision()?);
            if let Some(updated) = self.table.update(key, update, Some(cond)).await? {
                out.push((stream, delivery_from(&updated)?));
            }
        }
        Ok(out)
    }

    async fn push_succeeded(&self, seq: i64) -> Result<(), Error> {
        let Some(ptr) = self.table.get(seq_ptr_key(seq)).await? else {
            return Ok(());
        };
        let stream_id = ptr.str("stream_id")?;
        let key = delivery_key(stream_id, seq);
        if let Some(item) = self.table.get(key.clone()).await? {
            let jti = item.str("jti")?.to_string();
            self.table
                .delete_many(&[key, seq_ptr_key(seq), jti_ptr_key(&jti)])
                .await?;
        }
        Ok(())
    }

    async fn push_failed(
        &self,
        seq: i64,
        retry_at: Option<DateTime<Utc>>,
        error: &str,
    ) -> Result<(), Error> {
        let Some(ptr) = self.table.get(seq_ptr_key(seq)).await? else {
            return Ok(());
        };
        let stream_id = ptr.str("stream_id")?;
        let update = match retry_at {
            Some(at) => Expr::new(
                "SET attempts = attempts + :one, last_error = :err, next_attempt_at = :at, \
                 wsk = :wsk, v = v + :one",
            )
            .value(":one", 1)
            .value(":err", error)
            .value(":at", at)
            .value(":wsk", time_key(at)),
            None => Expr::new(
                "SET #state = :failed, attempts = attempts + :one, last_error = :err, \
                 v = v + :one REMOVE wpk, wsk",
            )
            .name("#state", "state")
            .value(":failed", "failed")
            .value(":one", 1)
            .value(":err", error),
        };
        self.table
            .update(delivery_key(stream_id, seq), update, Some(Expr::exists()))
            .await?;
        Ok(())
    }

    async fn poll(
        &self,
        stream_id: &str,
        ack: &[String],
        errors: &[(String, String)],
        max: u32,
    ) -> Result<(Vec<Delivery>, bool), Error> {
        for jti in ack {
            if let Some(ptr) = self.table.get(jti_ptr_key(jti)).await? {
                if ptr.str("stream_id")? == stream_id {
                    let seq = ptr.int("seq")?;
                    self.table
                        .delete_many(&[
                            delivery_key(stream_id, seq),
                            seq_ptr_key(seq),
                            jti_ptr_key(jti),
                        ])
                        .await?;
                }
            }
        }
        for (jti, err) in errors {
            if let Some(ptr) = self.table.get(jti_ptr_key(jti)).await? {
                if ptr.str("stream_id")? == stream_id {
                    let seq = ptr.int("seq")?;
                    let update =
                        Expr::new("SET #state = :failed, last_error = :err REMOVE wpk, wsk")
                            .name("#state", "state")
                            .value(":failed", "failed")
                            .value(":err", err.as_str());
                    self.table
                        .update(delivery_key(stream_id, seq), update, Some(Expr::exists()))
                        .await?;
                }
            }
        }
        let Some(stream) = self.get_stream(stream_id).await? else {
            return Ok((Vec::new(), false));
        };
        let items = self.table.query(&stream_pk(stream_id), "D#").await?;
        let mut eligible = Vec::new();
        for item in items {
            if item.str("state")? != "queued" || item.opt_str("set_jwt")?.is_none() {
                continue;
            }
            if stream.status != StreamStatus::Enabled && !item.flag("control")? {
                continue;
            }
            eligible.push(delivery_from(&item)?);
        }
        eligible.sort_by_key(|d| d.seq);
        let more = eligible.len() > max as usize;
        eligible.truncate(max as usize);
        Ok((eligible, more))
    }

    async fn prune(
        &self,
        _before: DateTime<Utc>,
        _abandoned_before: DateTime<Utc>,
    ) -> Result<u64, Error> {
        Ok(0)
    }

    async fn list_set_keys(&self) -> Result<Vec<SetSigningKey>, Error> {
        let items = self.table.query(SET_KEYS_PK, "KEY#").await?;
        let mut keys = items
            .iter()
            .map(set_key_from)
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort_by(|a, b| (b.created_at, &b.kid).cmp(&(a.created_at, &a.kid)));
        Ok(keys)
    }

    async fn active_set_key(&self) -> Result<Option<(SetSigningKey, SealedPrivateKey)>, Error> {
        let items = self.table.query(SET_KEYS_PK, "KEY#").await?;
        for item in items {
            if item.flag("active")? {
                return Ok(Some((set_key_from(&item)?, sealed_from(&item)?)));
            }
        }
        Ok(None)
    }

    async fn install_set_key(
        &self,
        kid: &str,
        public_jwk: &Value,
        sealed: &SealedPrivateKey,
        now_ts: DateTime<Utc>,
        rotate: Option<Duration>,
    ) -> Result<SetSigningKey, Error> {
        let existing = self.table.query(SET_KEYS_PK, "KEY#").await?;
        let current_active = existing
            .iter()
            .find(|item| item.flag("active").unwrap_or(false));
        if let (None, Some(active)) = (rotate, current_active) {
            return set_key_from(active);
        }
        let mut tx = Tx::new();
        if let (Some(window), Some(active)) = (rotate, current_active) {
            let retire_at = now_ts + window;
            let retire = Expr::new(
                "SET active = :no, retire_after = :at REMOVE sealed_nonce, sealed_ciphertext, sealed_kek_id",
            )
            .value(":no", false)
            .value(":at", retire_at);
            tx.update(
                &self.table,
                active.key()?,
                retire,
                Some(Expr::at_revision(active.revision()?)),
            );
        }
        let new_item = with_sealed(
            Item::new(set_key_item_key(kid), "ssf_set_key")
                .with("kid", kid)
                .with("public_jwk", public_jwk)
                .with("active", true)
                .with("created_at", now_ts),
            sealed,
        );
        let built = set_key_from(&new_item)?;
        tx.put(&self.table, new_item, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("install SSF SET signing key"))?;
        Ok(built)
    }
}
