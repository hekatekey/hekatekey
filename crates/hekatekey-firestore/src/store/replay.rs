//! JWT replay protection (`JwtReplayStore`) and the deployment's pairwise
//! subject salt (`SubjectSaltStore`).
//!
//! Layout (see `docs/firestore-design.md`):
//! - `jwt_replay`: `_id = hashed(&[namespace, jti])`, 1 secondary index
//!   `(ttl, 1)` only, avoiding multi-index write amplification on the highest
//!   volume ephemeral type.
//! - `deployment`: `_id = "subject_salt"`, 0 secondary indexes.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{JwtReplayStore, SubjectSaltStore};

use super::{DEPLOYMENT, JWT_REPLAY};
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::unique::hashed;
use crate::value::{bytes, date, now, stored, Fields};

const SUBJECT_SALT_ID: &str = "subject_salt";

#[derive(Clone, Debug)]
pub struct FirestoreJwtReplayStore {
    db: Db,
}

impl FirestoreJwtReplayStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl JwtReplayStore for FirestoreJwtReplayStore {
    #[tracing::instrument(skip(self, jti))]
    async fn record(
        &self,
        namespace: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let id = hashed(&[namespace, jti]);
        let exp = stored(expires_at);
        let document = doc! {
            "_id": &id,
            "expires_at": micros(exp),
            "ttl": date(exp),
        };
        let collection = self.db.collection::<Document>(JWT_REPLAY);
        for _ in 0..3 {
            match collection.insert_one(document.clone()).await {
                Ok(_) => return Ok(true),
                Err(e) if is_duplicate(&e) => {
                    // Single-document atomic replacement only if the existing
                    // entry has already expired.
                    let at = now();
                    let updated = collection
                        .update_one(
                            doc! { "_id": &id, "expires_at": { "$lt": micros(at) } },
                            doc! { "$set": { "expires_at": micros(exp), "ttl": date(exp) } },
                        )
                        .await
                        .map_err(db_error)?;
                    if updated.matched_count == 1 {
                        return Ok(true);
                    }
                    // If the TTL reaper deleted the expired entry between
                    // `insert_one` and `update_one`, retry the insert rather
                    // than reporting a false replay.
                    if collection
                        .find_one(doc! { "_id": &id })
                        .projection(doc! { "_id": 1 })
                        .await
                        .map_err(db_error)?
                        .is_none()
                    {
                        continue;
                    }
                    return Ok(false);
                }
                Err(e) => return Err(db_error(e)),
            }
        }
        Ok(false)
    }

    #[tracing::instrument(skip(self, jti))]
    async fn contains(&self, namespace: &str, jti: &str) -> Result<bool, Error> {
        let id = hashed(&[namespace, jti]);
        let found = self
            .db
            .collection::<Document>(JWT_REPLAY)
            .find_one(doc! { "_id": &id, "expires_at": { "$gte": micros(now()) } })
            .await
            .map_err(db_error)?;
        Ok(found.is_some())
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        // Bound the scan by the indexed `ttl` field while keeping exact
        // microsecond comparison on `expires_at`.
        let expired = doc! {
            "ttl": { "$lte": date(before) },
            "expires_at": { "$lt": micros(before) },
        };
        let deleted = self
            .db
            .collection::<Document>(JWT_REPLAY)
            .delete_many(expired)
            .await
            .map_err(db_error)?;
        Ok(deleted.deleted_count)
    }
}

#[derive(Clone, Debug)]
pub struct FirestoreSubjectSaltStore {
    db: Db,
}

impl FirestoreSubjectSaltStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SubjectSaltStore for FirestoreSubjectSaltStore {
    #[tracing::instrument(skip(self, fresh))]
    async fn get_or_create(&self, fresh: &[u8]) -> Result<Vec<u8>, Error> {
        // The salt is immutable once created, so a fast read avoids write
        // contention after initialization.
        if let Some(existing) = self
            .db
            .read(DEPLOYMENT, doc! { "_id": SUBJECT_SALT_ID })
            .await?
        {
            return existing.bytes("salt");
        }
        let document = doc! {
            "_id": SUBJECT_SALT_ID,
            "salt": bytes(fresh),
            "created_at": micros(now()),
        };
        match self
            .db
            .collection::<Document>(DEPLOYMENT)
            .insert_one(document)
            .await
        {
            Ok(_) => Ok(fresh.to_vec()),
            Err(e) if is_duplicate(&e) => {
                let stored: Option<Document> = self
                    .db
                    .authorizing_read(DEPLOYMENT, SUBJECT_SALT_ID)
                    .await?;
                let stored = stored.ok_or_else(|| {
                    Error::Database("subject_salt document missing after duplicate insert".into())
                })?;
                stored.bytes("salt")
            }
            Err(e) => Err(db_error(e)),
        }
    }
}
