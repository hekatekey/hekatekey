use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::par::{PushedRequest, PushedRequestStore};

use super::{change_once, from_json, put_once, to_json};
use crate::item::Item;
use crate::key::Key;
use crate::tx::Expr;

store! {
    /// Pushed authorization requests (RFC 9126).
    DynamoPushedRequestStore
}

fn par_key(request_uri_hash: &str) -> Key {
    Key::meta(format!("PAR#{request_uri_hash}"))
}

#[async_trait]
impl PushedRequestStore for DynamoPushedRequestStore {
    async fn create_pushed_request(&self, request: &PushedRequest) -> Result<(), Error> {
        let item = Item::new(par_key(&request.request_uri_hash), "pushed_request")
            .with("request_uri_hash", request.request_uri_hash.as_str())
            .with("client_id", request.client_id.as_str())
            .with("parameters", &to_json(&request.parameters)?)
            .with("signed", request.signed)
            .with("created_at", request.created_at)
            .with("expires_at", request.expires_at)
            .with_ttl(request.expires_at + Duration::days(1));
        if !put_once(&self.table, item, Expr::absent()).await? {
            return Err(Error::Database("the request_uri is taken".to_string()));
        }
        Ok(())
    }

    async fn find_pushed_request(
        &self,
        request_uri_hash: &str,
    ) -> Result<Option<PushedRequest>, Error> {
        let Some(item) = self.table.get(par_key(request_uri_hash)).await? else {
            return Ok(None);
        };
        Ok(Some(PushedRequest {
            request_uri_hash: item.str("request_uri_hash")?.to_string(),
            client_id: item.str("client_id")?.to_string(),
            parameters: from_json(&item, "parameters")?,
            signed: item.flag("signed")?,
            created_at: item.time("created_at")?,
            expires_at: item.time("expires_at")?,
            consumed_at: item.opt_time("consumed_at")?,
        }))
    }

    async fn consume_pushed_request(
        &self,
        request_uri_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let consumed = Expr::new("SET consumed_at = :now").value(":now", now);
        let unused = Expr::new("attribute_exists(pk) AND attribute_not_exists(consumed_at)");
        change_once(&self.table, par_key(request_uri_hash), consumed, unused).await
    }

    /// DynamoDB deletes them.
    async fn purge_pushed_requests(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}
