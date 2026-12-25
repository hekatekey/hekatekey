//! The audit trail.
//!
//! An organization's events are spread over [`SHARDS`] partitions, so that
//! one partition's write limit does not cap how many tokens it can issue. A
//! listing reads each shard newest first and merges them. The listing across
//! organizations goes through the `scan` index, sharded the same way, and
//! may miss events of the last moments.

use async_trait::async_trait;
use chrono::SubsecRound;
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use hekatekey_identity::audit::{
    sanitize_metadata, AuditCursor, AuditEvent, AuditEventType, AuditPage, AuditQuery, AuditStore,
    NewAuditEvent,
};
use uuid::Uuid;

use super::time_key;
use crate::item::Item;
use crate::key::Key;
use crate::schema::Index;
use crate::table::{Range, Table};

const SHARDS: u8 = 8;
/// As in the PostgreSQL store.
const MAX_USER_AGENT_LEN: usize = 512;
/// The end of a range that has none: after any time.
const LAST: &str = "~";

store! {
    /// The audit trail.
    DynamoAuditStore
}

fn partition(org_id: Option<Uuid>, shard: u8) -> String {
    match org_id {
        Some(org_id) => format!("AUDIT#{org_id}#{shard}"),
        None => format!("AUDIT#none#{shard}"),
    }
}

/// `event` as stored, and its item.
pub(crate) fn audit_item(event: NewAuditEvent) -> (AuditEvent, Item) {
    let event = AuditEvent {
        event_id: Uuid::now_v7(),
        event_type: event.event_type,
        org_id: event.org_id,
        actor_user_id: event.actor_user_id,
        actor_client_id: event.actor_client_id,
        target_user_id: event.target_user_id,
        ip: event.ip,
        user_agent: event
            .user_agent
            .map(|ua| ua.chars().take(MAX_USER_AGENT_LEN).collect()),
        metadata: sanitize_metadata(event.metadata),
        created_at: event.occurred_at.trunc_subsecs(6),
    };
    // The last byte of a version 7 UUID is random.
    let shard = event.event_id.as_bytes()[15] % SHARDS;
    let sk = format!("{}#{}", time_key(event.created_at), event.event_id);
    let (scan_pk, scan_sk) = Index::Scan.attributes();
    let item = Item::new(
        Key::new(partition(event.org_id, shard), sk.clone()),
        "audit",
    )
    .with(scan_pk, format!("AUDIT#{shard}"))
    .with(scan_sk, sk)
    .with("event_id", event.event_id)
    .with("event_type", event.event_type.as_str())
    .with_opt("org_id", event.org_id)
    .with_opt("actor_user_id", event.actor_user_id)
    .with_opt("actor_client_id", event.actor_client_id)
    .with_opt("target_user_id", event.target_user_id)
    .with_opt("ip", event.ip.as_deref())
    .with_opt("user_agent", event.user_agent.as_deref())
    .with("metadata", &event.metadata)
    .with("created_at", event.created_at);
    (event, item)
}

fn event_from(item: &Item) -> Result<AuditEvent, Error> {
    let kind = item.str("event_type")?;
    Ok(AuditEvent {
        event_id: item.uuid("event_id")?,
        event_type: AuditEventType::parse(kind).ok_or_else(|| {
            Error::Internal(format!("unknown audit event type in storage: {kind}"))
        })?,
        org_id: item.opt_uuid("org_id")?,
        actor_user_id: item.opt_uuid("actor_user_id")?,
        actor_client_id: item.opt_uuid("actor_client_id")?,
        target_user_id: item.opt_uuid("target_user_id")?,
        ip: item.opt_str("ip")?.map(str::to_string),
        user_agent: item.opt_str("user_agent")?.map(str::to_string),
        metadata: item.json("metadata")?,
        created_at: item.time("created_at")?,
    })
}

/// Everything `query` asks but its page size.
fn matches(event: &AuditEvent, query: &AuditQuery) -> bool {
    query.org_id.is_none_or(|org| event.org_id == Some(org))
        && query.user_id.is_none_or(|user| {
            event.actor_user_id == Some(user) || event.target_user_id == Some(user)
        })
        && query.event_type.is_none_or(|t| event.event_type == t)
        && query.since.is_none_or(|since| event.created_at >= since)
        && query.until.is_none_or(|until| event.created_at < until)
        && query
            .cursor
            .is_none_or(|c| (event.created_at, event.event_id) < (c.created_at, c.event_id))
}

/// The newest `count` events of one shard that match `query`.
async fn read_shard(
    table: &Table,
    query: &AuditQuery,
    shard: u8,
    count: usize,
) -> Result<Vec<AuditEvent>, Error> {
    let (index, partition) = match query.org_id {
        Some(_) => (None, partition(query.org_id, shard)),
        None => (Some(Index::Scan), format!("AUDIT#{shard}")),
    };
    let from = query.since.map(time_key).unwrap_or_else(|| "0".to_string());
    // A bare time sorts before every event of that microsecond.
    let to = [
        query.until.map(time_key),
        query
            .cursor
            .map(|c| format!("{}#{}", time_key(c.created_at), c.event_id)),
    ];
    let to = to.into_iter().flatten().min();
    let range = Range {
        index,
        partition: &partition,
        from: &from,
        to: to.as_deref().unwrap_or(LAST),
        newest_first: true,
        page: count as i32,
    };
    let mut events = Vec::new();
    let mut start = None;
    loop {
        let (mut items, next) = table.range(&range, start).await?;
        if index.is_some() {
            let keys = items.iter().map(Item::key).collect::<Result<Vec<_>, _>>()?;
            items = table.get_many(&keys).await?.into_iter().flatten().collect();
        }
        for item in &items {
            let event = event_from(item)?;
            if matches(&event, query) {
                events.push(event);
            }
        }
        if events.len() >= count || next.is_none() {
            return Ok(events);
        }
        start = next;
    }
}

#[async_trait]
impl AuditStore for DynamoAuditStore {
    async fn record(&self, event: NewAuditEvent) -> Result<AuditEvent, Error> {
        let (event, item) = audit_item(event);
        self.table.put(item, None).await?;
        Ok(event)
    }

    async fn list(&self, query: &AuditQuery) -> Result<AuditPage, Error> {
        let limit = query.effective_limit() as usize;
        // One more than the page tells whether there is a next one.
        let shards = (0..SHARDS).map(|shard| read_shard(&self.table, query, shard, limit + 1));
        let mut events: Vec<AuditEvent> = stream::iter(shards)
            .buffer_unordered(SHARDS.into())
            .try_concat()
            .await?;
        events.sort_by_key(|e| std::cmp::Reverse((e.created_at, e.event_id)));
        let more = events.len() > limit;
        events.truncate(limit);
        let last = events.last().filter(|_| more);
        let next_cursor = last.map(|last| AuditCursor {
            created_at: last.created_at,
            event_id: last.event_id,
        });
        Ok(AuditPage {
            events,
            next_cursor,
        })
    }
}
