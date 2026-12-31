use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::JwtReplayStore;

use super::{now, put_once};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::Expr;

store! {
    /// `jti`s of client assertions already accepted.
    DynamoJwtReplayStore
}

/// Remember `what` until `expires_at`: `true` unless it is remembered
/// already. An expired item that DynamoDB has not deleted does not count.
pub(crate) async fn remember(
    table: &Table,
    what: &[&str],
    expires_at: DateTime<Utc>,
) -> Result<bool, Error> {
    let item = Item::new(Key::meta(format!("SEEN#{}", hashed(what))), "seen")
        .with("expires_at", expires_at)
        .with_ttl(expires_at + Duration::hours(1));
    let unseen = Expr::new("attribute_not_exists(pk) OR expires_at <= :now").value(":now", now());
    put_once(table, item, unseen).await
}

#[async_trait]
impl JwtReplayStore for DynamoJwtReplayStore {
    async fn record(
        &self,
        namespace: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        remember(&self.table, &["jwt", namespace, jti], expires_at).await
    }

    async fn contains(&self, namespace: &str, jti: &str) -> Result<bool, Error> {
        let key = Key::meta(format!("SEEN#{}", hashed(&["jwt", namespace, jti])));
        let Some(item) = self.table.get(key).await? else {
            return Ok(false);
        };
        // `remember` treats `expires_at <= now` as already expired.
        Ok(item
            .opt_time("expires_at")?
            .is_some_and(|expires_at| expires_at > now()))
    }

    /// DynamoDB deletes them.
    async fn purge_expired(&self, _now: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}
