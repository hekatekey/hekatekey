//! Audit events. Only inserted and read: this crate has no way to change one.

use async_trait::async_trait;
use bson::{doc, Document};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::audit::{
    sanitize_metadata, AuditCursor, AuditEvent, AuditEventType, AuditPage, AuditQuery, AuditStore,
    NewAuditEvent,
};
use uuid::Uuid;

use super::AUDIT_EVENTS;
use crate::db::{db_error, micros, Db};
use crate::value::{stored, uuid, Fields};

/// The header comes from the caller, who may send any length.
const MAX_USER_AGENT_LEN: usize = 512;

#[derive(Clone, Debug)]
pub struct FirestoreAuditStore {
    db: Db,
}

impl FirestoreAuditStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

/// The event as it will be read back, and its document. The metadata is JSON
/// text, so that no key in it can mean anything to the database.
pub(crate) fn new_event(event: NewAuditEvent) -> (AuditEvent, Document) {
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
            .map(|agent| agent.chars().take(MAX_USER_AGENT_LEN).collect()),
        metadata: sanitize_metadata(event.metadata),
        created_at: stored(event.occurred_at),
    };
    let document = doc! {
        "_id": uuid(event.event_id),
        "event_type": event.event_type.as_str(),
        "org_id": event.org_id.map(uuid),
        "actor_user_id": event.actor_user_id.map(uuid),
        "actor_client_id": event.actor_client_id.map(uuid),
        "target_user_id": event.target_user_id.map(uuid),
        "ip": &event.ip,
        "user_agent": &event.user_agent,
        "metadata": event.metadata.to_string(),
        "created_at": micros(event.created_at),
    };
    (event, document)
}

fn event_from(document: &Document) -> Result<AuditEvent, Error> {
    let event_type = document.text("event_type")?;
    Ok(AuditEvent {
        event_id: document.uuid("_id")?,
        event_type: AuditEventType::parse(&event_type).ok_or_else(|| {
            Error::Internal(format!("unknown audit event type in storage: {event_type}"))
        })?,
        org_id: document.opt_uuid("org_id")?,
        actor_user_id: document.opt_uuid("actor_user_id")?,
        actor_client_id: document.opt_uuid("actor_client_id")?,
        target_user_id: document.opt_uuid("target_user_id")?,
        ip: document.opt_text("ip")?,
        user_agent: document.opt_text("user_agent")?,
        metadata: serde_json::from_str(&document.text("metadata")?)
            .map_err(|e| Error::Database(format!("the metadata of an audit event: {e}")))?,
        created_at: document.at("created_at")?,
    })
}

fn filter(query: &AuditQuery) -> Document {
    let mut all = Vec::new();
    if let Some(org_id) = query.org_id {
        all.push(doc! { "org_id": uuid(org_id) });
    }
    if let Some(user_id) = query.user_id {
        let user = uuid(user_id);
        all.push(doc! { "$or": [{ "actor_user_id": &user }, { "target_user_id": &user }] });
    }
    if let Some(event_type) = query.event_type {
        all.push(doc! { "event_type": event_type.as_str() });
    }
    if let Some(since) = query.since {
        all.push(doc! { "created_at": { "$gte": micros(since) } });
    }
    if let Some(until) = query.until {
        all.push(doc! { "created_at": { "$lt": micros(until) } });
    }
    if let Some(cursor) = query.cursor {
        let at = micros(cursor.created_at);
        all.push(doc! { "$or": [
            { "created_at": { "$lt": at } },
            { "created_at": at, "_id": { "$lt": uuid(cursor.event_id) } },
        ] });
    }
    if all.is_empty() {
        doc! {}
    } else {
        doc! { "$and": all }
    }
}

#[async_trait]
impl AuditStore for FirestoreAuditStore {
    #[tracing::instrument(skip(self, event), fields(event_type = event.event_type.as_str()))]
    async fn record(&self, event: NewAuditEvent) -> Result<AuditEvent, Error> {
        let (event, document) = new_event(event);
        let events = self.db.collection(AUDIT_EVENTS);
        events.insert_one(document).await.map_err(db_error)?;
        Ok(event)
    }

    #[tracing::instrument(skip(self, query))]
    async fn list(&self, query: &AuditQuery) -> Result<AuditPage, Error> {
        let limit = query.effective_limit();
        // One more than the page tells whether there is another.
        let found: Vec<Document> = self
            .db
            .collection::<Document>(AUDIT_EVENTS)
            .find(filter(query))
            .sort(doc! { "created_at": -1, "_id": -1 })
            .limit(i64::from(limit) + 1)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        let more = found.len() > limit as usize;
        let events = found
            .iter()
            .take(limit as usize)
            .map(event_from)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = events.last().filter(|_| more).map(|last| AuditCursor {
            created_at: last.created_at,
            event_id: last.event_id,
        });
        Ok(AuditPage {
            events,
            next_cursor,
        })
    }
}
