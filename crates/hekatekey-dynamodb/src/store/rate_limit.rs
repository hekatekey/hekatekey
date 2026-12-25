use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::rate_limit::RateLimitStore;

use super::time_key;
use crate::item::TTL;
use crate::key::{hashed, Key};
use crate::tx::Expr;

store! {
    /// Rate-limit counters.
    DynamoRateLimitStore
}

#[async_trait]
impl RateLimitStore for DynamoRateLimitStore {
    /// If a response is lost the SDK sends the request again and the hit may
    /// count twice: an error towards refusing.
    async fn hit(
        &self,
        key: &str,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let key = Key::new(format!("RL#{}", hashed(&[key])), time_key(window_start));
        let garbage_at = window_end + Duration::hours(1);
        let update = Expr::new("SET t = :t, hits = if_not_exists(hits, :zero) + :one, #ttl = :ttl")
            .name("#ttl", TTL)
            .value(":t", "rate_limit")
            .value(":zero", 0)
            .value(":one", 1)
            .value(":ttl", garbage_at.timestamp());
        let counter =
            self.table.update(key, update, None).await?.ok_or_else(|| {
                Error::Database("an unconditional update was refused".to_string())
            })?;
        Ok(u32::try_from(counter.int("hits")?).unwrap_or(u32::MAX))
    }

    /// DynamoDB deletes them.
    async fn purge_expired(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}
