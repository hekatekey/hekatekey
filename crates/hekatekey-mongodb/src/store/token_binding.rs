//! Sender-constrained token bindings, replay prevention (`insert_seen`),
//! per-client API key token settings, and RFC 8693 token-exchange lineage.
//!
//! Layout (`docs/mongodb-design.md` §2):
//! - Family sender bindings (`dpop_jkt`, `tls_x5t_s256`) live directly on
//!   [`REFRESH_FAMILIES`].
//! - Client token settings (`dpop_bound_access_tokens`, `resource_uri`) live
//!   directly on [`CLIENTS`].
//! - Seen `jti` keys share [`JWT_REPLAY`] (`_id = "tb:<hash>"`, 1 index on
//!   `ttl`).
//! - Token-exchange lineage lives in [`TOKEN_LINEAGE`].

use std::collections::HashSet;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::storage::{ClientTokenSettings, TokenBindingStore};
use mongodb::bson::{doc, Document};
use mongodb::options::ReadConcern;
use uuid::Uuid;

use super::refresh::{deny_jti, load_family_linearizable};
use super::{
    in_live_org, is_live_in, CLIENTS, JWT_REPLAY, KEPT, ORGANIZATIONS, REFRESH_FAMILIES,
    TOKEN_LINEAGE,
};
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::transaction;
use crate::unique::hashed;
use crate::value::{date, now, uuid, uuids, Fields};

const CHUNK: usize = 500;
const LINEAGE_RETENTION: Duration = Duration::hours(1);
const LINEARIZABLE_TIMEOUT: StdDuration = StdDuration::from_secs(5);

#[derive(Clone, Debug)]
pub struct MongoTokenBindingStore {
    db: Db,
}

impl MongoTokenBindingStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn bind_field(
        &self,
        family_id: Uuid,
        field: &str,
        value: &str,
    ) -> Result<Option<String>, Error> {
        // Atomic single-document first-writer-wins bind without touching
        // organizations, followed by a linearizable parent/liveness read.
        self.db
            .collection::<Document>(REFRESH_FAMILIES)
            .update_one(
                doc! { "_id": uuid(family_id), field: null },
                doc! {
                    "$set": { field: value },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await
            .map_err(db_error)?;
        let Some(loaded) = load_family_linearizable(&self.db, family_id).await? else {
            return Ok(None);
        };
        loaded.doc.opt_text(field)
    }
}

#[async_trait]
impl TokenBindingStore for MongoTokenBindingStore {
    #[tracing::instrument(skip_all)]
    async fn insert_seen(&self, key: &str, expires_at: DateTime<Utc>) -> Result<bool, Error> {
        let id = format!("tb:{}", hashed(&[key]));
        let collection = self.db.collection::<Document>(JWT_REPLAY);
        for _ in 0..3 {
            let at = now();
            let document = doc! {
                "_id": &id,
                "kind": "token_binding",
                "expires_at": micros(expires_at),
                "ttl": date(expires_at + KEPT),
            };
            match collection.insert_one(document).await {
                Ok(_) => return Ok(true),
                Err(e) if is_duplicate(&e) => {
                    let replaced = collection
                        .update_one(
                            doc! { "_id": &id, "expires_at": { "$lte": micros(at) } },
                            doc! {
                                "$set": {
                                    "kind": "token_binding",
                                    "expires_at": micros(expires_at),
                                    "ttl": date(expires_at + KEPT),
                                }
                            },
                        )
                        .await
                        .map_err(db_error)?;
                    if replaced.matched_count == 1 {
                        return Ok(true);
                    }
                    // If the TTL reaper or purge_expired removed the expired
                    // entry between insert_one and update_one, retry insert.
                    let existing: Option<Document> =
                        self.db.authorizing_read(JWT_REPLAY, id.as_str()).await?;
                    if existing.is_some() {
                        return Ok(false);
                    }
                }
                Err(e) => return Err(db_error(e)),
            }
        }
        Ok(false)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let seen = self
            .db
            .collection::<Document>(JWT_REPLAY)
            .delete_many(doc! {
                "kind": "token_binding",
                "ttl": { "$lte": date(before + KEPT) },
                "expires_at": { "$lte": micros(before) },
            })
            .await
            .map_err(db_error)?;
        let lineage = self
            .db
            .collection::<Document>(TOKEN_LINEAGE)
            .delete_many(doc! {
                "ttl": { "$lte": date(before + LINEAGE_RETENTION) },
                "expires_at": { "$lte": micros(before) },
            })
            .await
            .map_err(db_error)?;
        Ok(seen.deleted_count + lineage.deleted_count)
    }

    #[tracing::instrument(skip(self), fields(%client_id))]
    async fn client_token_settings(
        &self,
        client_id: Uuid,
    ) -> Result<Option<ClientTokenSettings>, Error> {
        let found: Option<Document> = self.db.authorizing_read(CLIENTS, uuid(client_id)).await?;
        let Some(client) = in_live_org(&self.db, found).await? else {
            return Ok(None);
        };
        Ok(Some(ClientTokenSettings {
            dpop_bound_access_tokens: client
                .opt("dpop_bound_access_tokens", mongodb::bson::Bson::as_bool)?
                .unwrap_or(false),
            resource_uri: client.opt_text("resource_uri")?,
        }))
    }

    #[tracing::instrument(skip(self, settings), fields(%org_id, %client_id))]
    async fn set_client_token_settings(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        settings: &ClientTokenSettings,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(client) = tx
                .find(
                    CLIENTS,
                    doc! { "_id": uuid(client_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Err(Error::not_found("Client", client_id.to_string()).into());
            };
            if !is_live_in(tx, &client).await? {
                return Err(Error::not_found("Client", client_id.to_string()).into());
            }
            tx.update(
                CLIENTS,
                uuid(client_id),
                doc! {
                    "$set": {
                        "dpop_bound_access_tokens": settings.dpop_bound_access_tokens,
                        "resource_uri": &settings.resource_uri,
                    }
                },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn family_jkt(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        let Some(loaded) = load_family_linearizable(&self.db, family_id).await? else {
            return Ok(None);
        };
        loaded.doc.opt_text("dpop_jkt")
    }

    #[tracing::instrument(skip(self, jkt), fields(%family_id))]
    async fn bind_family(&self, family_id: Uuid, jkt: &str) -> Result<Option<String>, Error> {
        self.bind_field(family_id, "dpop_jkt", jkt).await
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn family_x5t(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        let Some(loaded) = load_family_linearizable(&self.db, family_id).await? else {
            return Ok(None);
        };
        loaded.doc.opt_text("tls_x5t_s256")
    }

    #[tracing::instrument(skip(self, x5t), fields(%family_id))]
    async fn bind_family_certificate(
        &self,
        family_id: Uuid,
        x5t: &str,
    ) -> Result<Option<String>, Error> {
        self.bind_field(family_id, "tls_x5t_s256", x5t).await
    }

    #[tracing::instrument(skip(self), fields(%jti, %org_id, ?parent_jti, ?family_id))]
    async fn record_lineage(
        &self,
        jti: Uuid,
        org_id: Uuid,
        parent_jti: Option<Uuid>,
        family_id: Option<Uuid>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        let org: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        if org.is_none() {
            return Err(Error::Database("the organization does not exist".into()));
        }
        let doc = doc! {
            "_id": uuid(jti),
            "org_id": uuid(org_id),
            "parent_jti": parent_jti.map(uuid),
            "family_id": family_id.map(uuid),
            "expires_at": micros(expires_at),
            "ttl": date(expires_at + LINEAGE_RETENTION),
        };
        match self
            .db
            .collection::<Document>(TOKEN_LINEAGE)
            .insert_one(doc)
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_duplicate(&e) => Ok(()),
            Err(e) => Err(db_error(e)),
        }
    }

    #[tracing::instrument(skip(self), fields(%jti))]
    async fn revoke_descendants(&self, jti: Uuid) -> Result<u64, Error> {
        // Confirm leadership on the primary before walking the lineage graph.
        let _ = self
            .db
            .authorizing_read::<Document>(TOKEN_LINEAGE, uuid(jti))
            .await?;
        let mut visited = HashSet::from([jti]);
        let mut frontier = vec![jti];
        let mut newly_denied = 0_u64;
        while !frontier.is_empty() {
            let mut next = Vec::new();
            for chunk in frontier.chunks(CHUNK) {
                let children: Vec<Document> = self
                    .db
                    .collection::<Document>(TOKEN_LINEAGE)
                    .find(doc! { "parent_jti": { "$in": uuids(chunk.iter().copied()) } })
                    .read_concern(ReadConcern::linearizable())
                    .max_time(LINEARIZABLE_TIMEOUT)
                    .await
                    .map_err(db_error)?
                    .try_collect()
                    .await
                    .map_err(db_error)?;
                for child in children {
                    let child_jti = child.uuid("_id")?;
                    if !visited.insert(child_jti) {
                        continue;
                    }
                    let expires_at = child.at("expires_at")?;
                    let org_id = child.uuid("org_id")?;
                    if deny_jti(&self.db, child_jti, org_id, expires_at).await? {
                        newly_denied += 1;
                    }
                    next.push(child_jti);
                }
            }
            frontier = next;
        }
        Ok(newly_denied)
    }
}
