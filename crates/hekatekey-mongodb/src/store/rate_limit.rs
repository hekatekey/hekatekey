//! Request counters: one document per key and window.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::rate_limit::RateLimitStore;
use mongodb::bson::{self, doc, Document};
use mongodb::options::{ReturnDocument, WriteConcern};

use super::RATE_LIMITS;
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::unique::hashed;
use crate::value::Fields;

/// How often a counter that another request creates at the same time is tried.
const MAX_RACES: u32 = 5;

#[derive(Clone, Debug)]
pub struct MongoRateLimitStore {
    db: Db,
}

impl MongoRateLimitStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl RateLimitStore for MongoRateLimitStore {
    /// Acknowledged by the primary alone, or every request would wait for the
    /// other members. A failover can lose the last increments, which at worst
    /// grants that much more in the current window; PostgreSQL makes the same
    /// choice with `synchronous_commit`.
    #[tracing::instrument(skip(self))]
    async fn hit(
        &self,
        key: &str,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let id = format!("{}:{}", hashed(&[key]), micros(window_start));
        let ttl = bson::DateTime::from_millis(window_end.timestamp_millis());
        let mut races = 0;
        loop {
            let counted = self
                .db
                .collection::<Document>(RATE_LIMITS)
                .find_one_and_update(
                    doc! { "_id": &id },
                    doc! { "$inc": { "hits": 1_i64 }, "$setOnInsert": { "ttl": ttl } },
                )
                .upsert(true)
                .return_document(ReturnDocument::After)
                .write_concern(WriteConcern::nodes(1))
                .await;
            match counted {
                Ok(Some(counter)) => return counter.count("hits"),
                Ok(None) => return Err(Error::Database("a counter was not returned".into())),
                // Nothing was counted: another request created it first.
                Err(e) if is_duplicate(&e) && races < MAX_RACES => races += 1,
                Err(e) => return Err(db_error(e)),
            }
        }
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let before = bson::DateTime::from_millis(before.timestamp_millis());
        let deleted = self
            .db
            .collection::<Document>(RATE_LIMITS)
            .delete_many(doc! { "ttl": { "$lt": before } })
            .await
            .map_err(db_error)?;
        Ok(deleted.deleted_count)
    }
}
