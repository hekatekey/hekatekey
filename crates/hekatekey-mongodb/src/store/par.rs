//! Pushed authorization requests (RFC 9126). The hash of the `request_uri` is
//! the `_id`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::par::{PushedRequest, PushedRequestStore};
use mongodb::bson::{doc, Document};

use super::{purge, KEPT, PUSHED_REQUESTS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{date, json, Fields};

#[derive(Clone, Debug)]
pub struct MongoPushedRequestStore {
    db: Db,
}

fn request_from(document: &Document) -> Result<PushedRequest, Error> {
    Ok(PushedRequest {
        request_uri_hash: document.text("_id")?,
        client_id: document.text("client_id")?,
        parameters: document.json("parameters")?,
        signed: document.flag("signed")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        consumed_at: document.opt_at("consumed_at")?,
    })
}

impl MongoPushedRequestStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl PushedRequestStore for MongoPushedRequestStore {
    #[tracing::instrument(skip_all, fields(client_id = %request.client_id))]
    async fn create_pushed_request(&self, request: &PushedRequest) -> Result<(), Error> {
        let document = doc! {
            "_id": &request.request_uri_hash,
            "client_id": &request.client_id,
            "parameters": json(&request.parameters)?,
            "signed": request.signed,
            "created_at": micros(request.created_at),
            "expires_at": micros(request.expires_at),
            "consumed_at": null,
            "ttl": date(request.expires_at + KEPT),
        };
        let taken = || Error::Database("the request_uri is taken".into());
        transaction!(&self.db, |tx| {
            tx.insert_new(PUSHED_REQUESTS, document.clone(), taken)
                .await
        })
    }

    #[tracing::instrument(skip_all)]
    async fn find_pushed_request(
        &self,
        request_uri_hash: &str,
    ) -> Result<Option<PushedRequest>, Error> {
        let own = doc! { "_id": request_uri_hash };
        let found = self.db.read(PUSHED_REQUESTS, own).await?;
        found.as_ref().map(request_from).transpose()
    }

    #[tracing::instrument(skip_all)]
    async fn consume_pushed_request(
        &self,
        request_uri_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let unused = doc! {
            "_id": request_uri_hash,
            "consumed_at": null,
            "expires_at": { "$gt": micros(now) },
        };
        let used = doc! { "$set": { "consumed_at": micros(now) } };
        let requests = self.db.collection::<Document>(PUSHED_REQUESTS);
        let updated = requests.update_one(unused, used).await.map_err(db_error)?;
        Ok(updated.matched_count == 1)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_pushed_requests(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        purge(&self.db, PUSHED_REQUESTS, before).await
    }
}
