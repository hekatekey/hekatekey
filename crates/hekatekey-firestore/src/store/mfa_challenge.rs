//! Sign-ins waiting for a second factor. The hash of the token, which never
//! changes, is the `_id`.

use crate::collection::ReturnDocument;
use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::mfa_challenge::{
    is_challenge_open, FirstFactor, FirstStep, MfaChallenge, MfaChallengeStore,
    MAX_MFA_CHALLENGE_ATTEMPTS,
};
use hekatekey_identity::storage::MfaChallengeStorage;
use uuid::Uuid;

use super::{is_live_in, live, require_account, MFA_CHALLENGES};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{date, now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreMfaChallengeStore {
    db: Db,
}

fn challenge_from(document: &Document) -> Result<MfaChallenge, Error> {
    Ok(MfaChallenge {
        challenge_id: document.uuid("challenge_id")?,
        user_id: document.uuid("user_id")?,
        org_id: document.uuid("org_id")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        failed_attempts: document.count("failed_attempts")?,
        consumed_at: document.opt_at("consumed_at")?,
        first_factor: FirstFactor::parse(&document.text("first_factor")?)?,
        began_at: document.at("began_at")?,
        password_set_at: document.opt_at("password_set_at")?,
    })
}

impl FirestoreMfaChallengeStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl MfaChallengeStore for FirestoreMfaChallengeStore {
    #[tracing::instrument(skip(self, token_hash, ttl), fields(%org_id, %user_id))]
    async fn create_challenge(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        token_hash: &str,
        ttl: Duration,
        first: FirstStep,
    ) -> Result<MfaChallenge, Error> {
        let created_at = now();
        let expires_at = created_at + ttl;
        let document = doc! {
            "_id": token_hash,
            "challenge_id": uuid(Uuid::now_v7()),
            "user_id": uuid(user_id),
            "org_id": uuid(org_id),
            "created_at": micros(created_at),
            "expires_at": micros(expires_at),
            "failed_attempts": 0_i64,
            "consumed_at": null,
            "first_factor": first.factor.as_str(),
            "began_at": micros(first.began_at),
            "password_set_at": first.password_set_at.map(micros),
            "ttl": date(expires_at),
        };
        let challenge = challenge_from(&document)?;
        transaction!(&self.db, |tx| {
            require_account(tx, org_id, user_id).await?;
            let taken = || Error::Database("the token is taken".into());
            tx.insert_new(MFA_CHALLENGES, document.clone(), taken).await
        })?;
        Ok(challenge)
    }

    #[tracing::instrument(skip_all)]
    async fn find_open_challenge(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<MfaChallenge>, Error> {
        let found: Option<Document> = self.db.authorizing_read(MFA_CHALLENGES, token_hash).await?;
        let found = live(&self.db, found).await?;
        let challenge = found.as_ref().map(challenge_from).transpose()?;
        Ok(challenge.filter(|challenge| is_challenge_open(challenge, now)))
    }

    #[tracing::instrument(skip(self), fields(%challenge_id))]
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let open = doc! {
            "challenge_id": uuid(challenge_id),
            "consumed_at": null,
            "expires_at": { "$gt": micros(now) },
            "failed_attempts": { "$lt": i64::from(MAX_MFA_CHALLENGE_ATTEMPTS) },
        };
        let consumed = doc! { "$set": { "consumed_at": micros(now) } };
        transaction!(&self.db, |tx| {
            let Some(found) = tx.find(MFA_CHALLENGES, open.clone()).await? else {
                return Ok(false);
            };
            if !is_live_in(tx, &found).await? {
                return Ok(false);
            }
            tx.update(MFA_CHALLENGES, found.text("_id")?, consumed.clone())
                .await
        })
    }

    /// The limit itself burns the challenge: nothing takes one that reached it
    /// for open.
    #[tracing::instrument(skip(self), fields(%challenge_id))]
    async fn record_failed_attempt(&self, challenge_id: Uuid) -> Result<u32, Error> {
        let failed = doc! { "$inc": { "failed_attempts": 1_i64 } };
        self.db
            .collection::<Document>(MFA_CHALLENGES)
            .find_one_and_update(doc! { "challenge_id": uuid(challenge_id) }, failed)
            .return_document(ReturnDocument::After)
            .await
            .map_err(db_error)?
            .ok_or_else(|| Error::not_found("MfaChallenge", challenge_id.to_string()))?
            .count("failed_attempts")
    }
}

#[async_trait]
impl MfaChallengeStorage for FirestoreMfaChallengeStore {
    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        // Bound the scan by the indexed `ttl` field while keeping exact
        // microsecond comparison on `expires_at`.
        let expired = doc! {
            "ttl": { "$lte": date(before) },
            "expires_at": { "$lt": micros(before) },
        };
        let challenges = self.db.collection::<Document>(MFA_CHALLENGES);
        let deleted = challenges.delete_many(expired).await.map_err(db_error)?;
        Ok(deleted.deleted_count)
    }
}
