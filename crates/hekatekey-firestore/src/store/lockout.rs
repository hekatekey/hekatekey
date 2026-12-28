//! Failed sign-ins: one document per account and organization, or none.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::lockout::{
    register_failure, Cleared, FailedFactor, FailureOutcome, LockoutKey, LockoutPolicy,
    LockoutState, LockoutStore,
};
use uuid::Uuid;

use super::LOCKOUTS;
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreLockoutStore {
    db: Db,
}

impl FirestoreLockoutStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn forget_passwords(&self, mut filter: Document) -> Result<(), Error> {
        filter.insert("permanent", false);
        let forgotten = doc! {
            "$set": {
                "failed_attempts": 0_i64,
                "last_failed_at": null,
                "locked_until": null,
                "temporary_lockouts": 0_i64,
            },
            "$inc": { "rev": 1_i64 },
        };
        self.db
            .collection::<Document>(LOCKOUTS)
            .update_many(filter, forgotten)
            .await
            .map_err(db_error)?;
        Ok(())
    }
}

fn id(key: LockoutKey) -> String {
    match key.org_id {
        Some(org_id) => format!("{}:{org_id}", key.user_id),
        None => format!("{}:", key.user_id),
    }
}

fn state_from(document: &Document) -> Result<LockoutState, Error> {
    Ok(LockoutState {
        failed_attempts: document.count("failed_attempts")?,
        last_failed_at: document.opt_at("last_failed_at")?,
        locked_until: document.opt_at("locked_until")?,
        temporary_lockouts: document.count("temporary_lockouts")?,
        second_factor_failures: document.count("second_factor_failures")?,
        permanent: document.flag("permanent")?,
    })
}

fn fields(state: &LockoutState) -> Document {
    doc! {
        "failed_attempts": i64::from(state.failed_attempts),
        "last_failed_at": state.last_failed_at.map(micros),
        "locked_until": state.locked_until.map(micros),
        "temporary_lockouts": i64::from(state.temporary_lockouts),
        "second_factor_failures": i64::from(state.second_factor_failures),
        "permanent": state.permanent,
    }
}

#[async_trait]
impl LockoutStore for FirestoreLockoutStore {
    #[tracing::instrument(skip(self))]
    async fn get_lockout_state(&self, key: LockoutKey) -> Result<LockoutState, Error> {
        let found: Option<Document> = self.db.authorizing_read(LOCKOUTS, id(key)).await?;
        found
            .as_ref()
            .map_or_else(|| Ok(LockoutState::default()), state_from)
    }

    #[tracing::instrument(skip(self, policy))]
    async fn record_failed_attempt(
        &self,
        key: LockoutKey,
        policy: &LockoutPolicy,
        factor: FailedFactor,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error> {
        transaction!(&self.db, |tx| {
            let found = tx.find(LOCKOUTS, doc! { "_id": id(key) }).await?;
            let current = found.as_ref().map(state_from).transpose()?;
            let outcome = register_failure(&current.unwrap_or_default(), policy, factor, now);
            let mut state = fields(&outcome.state);
            if current.is_some() {
                let changed = doc! { "$set": state, "$inc": { "rev": 1_i64 } };
                tx.update(LOCKOUTS, id(key), changed).await?;
            } else {
                state.insert("_id", id(key));
                state.insert("user_id", uuid(key.user_id));
                state.insert("org_id", key.org_id.map(uuid));
                tx.insert_missing(LOCKOUTS, state).await?;
            }
            Ok(outcome)
        })
    }

    #[tracing::instrument(skip(self))]
    async fn clear(&self, key: LockoutKey, what: Cleared) -> Result<(), Error> {
        let one = doc! { "_id": id(key) };
        match what {
            Cleared::Password => self.forget_passwords(one).await,
            Cleared::Everything => {
                let lockouts = self.db.collection::<Document>(LOCKOUTS);
                lockouts.delete_one(one).await.map_err(db_error)?;
                Ok(())
            }
        }
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn clear_password_failures(&self, user_id: Uuid) -> Result<(), Error> {
        self.forget_passwords(doc! { "user_id": uuid(user_id) })
            .await
    }
}
