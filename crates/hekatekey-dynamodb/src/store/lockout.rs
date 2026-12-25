use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::lockout::{
    register_failure, FailureOutcome, LockoutPolicy, LockoutState, LockoutStore,
};
use uuid::Uuid;

use super::{lost_race, user_pk, MAX_RACES};
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr};

store! {
    /// Failed sign-ins and account locks.
    DynamoLockoutStore
}

fn lockout_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "LOCKOUT")
}

fn state_from(item: Option<&Item>) -> Result<LockoutState, Error> {
    let Some(item) = item else {
        return Ok(LockoutState::default());
    };
    Ok(LockoutState {
        failed_attempts: u32::try_from(item.int("failed_attempts")?).unwrap_or(0),
        last_failed_at: item.opt_time("last_failed_at")?,
        locked_until: item.opt_time("locked_until")?,
    })
}

#[async_trait]
impl LockoutStore for DynamoLockoutStore {
    async fn get_lockout_state(&self, user_id: Uuid) -> Result<LockoutState, Error> {
        state_from(self.table.get(lockout_key(user_id)).await?.as_ref())
    }

    async fn record_failed_attempt(
        &self,
        user_id: Uuid,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error> {
        for attempt in 0..MAX_RACES {
            let current = self.table.get(lockout_key(user_id)).await?;
            let outcome = register_failure(&state_from(current.as_ref())?, policy, now);
            let (condition, revision) = match &current {
                Some(item) => (Expr::at_revision(item.revision()?), item.revision()? + 1),
                None => (Expr::absent(), 1),
            };
            // Kept long past the reset window, and never less than the lock.
            let garbage_at =
                (now + Duration::days(30)).max(outcome.state.locked_until.unwrap_or(now));
            let item = Item::new(lockout_key(user_id), "lockout")
                .with(REVISION, revision)
                .with("failed_attempts", i64::from(outcome.state.failed_attempts))
                .with_opt("last_failed_at", outcome.state.last_failed_at)
                .with_opt("locked_until", outcome.state.locked_until)
                .with_ttl(garbage_at);
            if self.table.put(item, Some(condition)).await? {
                return Ok(outcome);
            }
            backoff(attempt).await;
        }
        Err(lost_race("lockout"))
    }

    async fn clear(&self, user_id: Uuid) -> Result<(), Error> {
        self.table.delete_many(&[lockout_key(user_id)]).await
    }
}
