//! Initial access tokens (RFC 7591). The hash of the token, which never
//! changes, is the `_id`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{InitialAccessToken, InitialAccessTokenStore};
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::{require_org, INITIAL_ACCESS_TOKENS, ORGANIZATIONS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct MongoInitialAccessTokenStore {
    db: Db,
}

fn token_from(document: &Document) -> Result<InitialAccessToken, Error> {
    Ok(InitialAccessToken {
        token_id: document.uuid("token_id")?,
        org_id: document.uuid("org_id")?,
        created_by: document.opt_uuid("created_by")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        max_uses: document.opt("max_uses", |max| max.as_i32())?,
        uses: i32::try_from(document.count("uses")?).unwrap_or(i32::MAX),
        revoked_at: document.opt_at("revoked_at")?,
    })
}

impl MongoInitialAccessTokenStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl InitialAccessTokenStore for MongoInitialAccessTokenStore {
    #[tracing::instrument(skip(self, token_hash), fields(%org_id))]
    async fn create(
        &self,
        org_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        max_uses: Option<i32>,
        created_by: Option<Uuid>,
    ) -> Result<InitialAccessToken, Error> {
        let document = doc! {
            "_id": token_hash,
            "token_id": uuid(Uuid::now_v7()),
            "org_id": uuid(org_id),
            "created_by": created_by.map(uuid),
            "created_at": micros(now()),
            "expires_at": micros(expires_at),
            "max_uses": max_uses,
            "uses": 0_i64,
        };
        let token = token_from(&document)?;
        let taken = || Error::Database("the initial access token is taken".into());
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            tx.insert_new(INITIAL_ACCESS_TOKENS, document.clone(), taken)
                .await
        })?;
        Ok(token)
    }

    /// The write counts the use and needs a majority, so it conflicts with
    /// every other use and with a revocation.
    #[tracing::instrument(skip_all)]
    async fn consume(&self, token_hash: &str) -> Result<Option<Uuid>, Error> {
        transaction!(&self.db, |tx| {
            let found = tx.find(INITIAL_ACCESS_TOKENS, doc! { "_id": token_hash });
            let Some(found) = found.await? else {
                return Ok(None);
            };
            let token = token_from(&found)?;
            let usable = token.revoked_at.is_none()
                && token.expires_at > now()
                && token.max_uses.is_none_or(|max| token.uses < max);
            let org = doc! { "_id": uuid(token.org_id) };
            if !usable || tx.find(ORGANIZATIONS, org).await?.is_none() {
                return Ok(None);
            }
            let used = doc! { "$inc": { "uses": 1_i64 } };
            tx.update(INITIAL_ACCESS_TOKENS, token_hash, used).await?;
            Ok(Some(token.org_id))
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list(&self, org_id: Uuid) -> Result<Vec<InitialAccessToken>, Error> {
        let of_org = doc! { "org_id": uuid(org_id) };
        let found = self.db.list(INITIAL_ACCESS_TOKENS, of_org).await?;
        let mut tokens = found
            .iter()
            .map(token_from)
            .collect::<Result<Vec<_>, _>>()?;
        tokens.sort_by_key(|token| std::cmp::Reverse((token.created_at, token.token_id)));
        Ok(tokens)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %token_id))]
    async fn revoke(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let tokens = self.db.collection::<Document>(INITIAL_ACCESS_TOKENS);
        let own = doc! { "token_id": uuid(token_id), "org_id": uuid(org_id) };
        // `$min` sets the first time, and leaves it after. The field is missing
        // until then: null would be less than any time.
        let revoked = doc! { "$min": { "revoked_at": micros(now()) } };
        let updated = tokens.update_one(own, revoked).await.map_err(db_error)?;
        Ok(updated.matched_count == 1)
    }
}
