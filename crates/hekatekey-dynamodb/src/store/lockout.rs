use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::lockout::{
    register_failure, Cleared, FailedFactor, FailureOutcome, LockoutKey, LockoutPolicy,
    LockoutState, LockoutStore,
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

const LOCKOUT: &str = "LOCKOUT";

fn lockout_key(key: LockoutKey) -> Key {
    let sk = match key.org_id {
        None => LOCKOUT.to_string(),
        Some(org_id) => format!("{LOCKOUT}#{org_id}"),
    };
    Key::new(user_pk(key.user_id), sk)
}

fn state_from(item: Option<&Item>) -> Result<LockoutState, Error> {
    let Some(item) = item else {
        return Ok(LockoutState::default());
    };
    // Absent in an item written before the count existed.
    let count = |name: &str| {
        let count = item.opt_int(name)?.unwrap_or(0);
        Ok::<u32, Error>(u32::try_from(count).unwrap_or(0))
    };
    Ok(LockoutState {
        failed_attempts: count("failed_attempts")?,
        last_failed_at: item.opt_time("last_failed_at")?,
        locked_until: item.opt_time("locked_until")?,
        temporary_lockouts: count("temporary_lockouts")?,
        second_factor_failures: count("second_factor_failures")?,
        permanent: item.flag("permanent")?,
    })
}

#[async_trait]
impl LockoutStore for DynamoLockoutStore {
    async fn get_lockout_state(&self, key: LockoutKey) -> Result<LockoutState, Error> {
        state_from(self.table.get(lockout_key(key)).await?.as_ref())
    }

    async fn record_failed_attempt(
        &self,
        key: LockoutKey,
        policy: &LockoutPolicy,
        factor: FailedFactor,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error> {
        for attempt in 0..MAX_RACES {
            let current = self.table.get(lockout_key(key)).await?;
            let outcome = register_failure(&state_from(current.as_ref())?, policy, factor, now);
            // A permanent lock, and wrong second factors that can add up to
            // one, stay until they are cleared.
            let lasting = policy
                .growth
                .is_some_and(|g| g.permanent || g.second_factor_failures > 0);
            if self
                .put_state(lockout_key(key), current, &outcome.state, lasting, now)
                .await?
            {
                return Ok(outcome);
            }
            backoff(attempt).await;
        }
        Err(lost_race("lockout"))
    }

    async fn clear(&self, key: LockoutKey, what: Cleared) -> Result<(), Error> {
        match what {
            Cleared::Everything => self.table.delete_many(&[lockout_key(key)]).await,
            Cleared::Password => self.clear_password(lockout_key(key)).await,
        }
    }

    async fn clear_password_failures(&self, user_id: Uuid) -> Result<(), Error> {
        for item in self.table.query(&user_pk(user_id), LOCKOUT).await? {
            self.clear_password(item.key()?).await?;
        }
        Ok(())
    }
}

impl DynamoLockoutStore {
    /// Write `state` where `current` was read; `false` when something else
    /// was written since.
    async fn put_state(
        &self,
        key: Key,
        current: Option<Item>,
        state: &LockoutState,
        lasting: bool,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let (condition, revision) = match &current {
            Some(item) => (Expr::at_revision(item.revision()?), item.revision()? + 1),
            None => (Expr::absent(), 1),
        };
        let item = Item::new(key, "lockout")
            .with(REVISION, revision)
            .with("failed_attempts", i64::from(state.failed_attempts))
            .with_opt("last_failed_at", state.last_failed_at)
            .with_opt("locked_until", state.locked_until)
            .with("temporary_lockouts", i64::from(state.temporary_lockouts))
            .with(
                "second_factor_failures",
                i64::from(state.second_factor_failures),
            )
            .with("permanent", state.permanent);
        let item = if state.permanent || lasting {
            item
        } else {
            // Kept long past the reset window, and never less than the lock.
            let garbage_at = (now + Duration::days(30)).max(state.locked_until.unwrap_or(now));
            item.with_ttl(garbage_at)
        };
        self.table.put(item, Some(condition)).await
    }

    async fn clear_password(&self, key: Key) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(current) = self.table.get(key.clone()).await? else {
                return Ok(());
            };
            let state = state_from(Some(&current))?;
            let cleared = state.without_password_failures();
            if cleared == state {
                return Ok(());
            }
            let lasting = cleared.second_factor_failures > 0;
            if self
                .put_state(key.clone(), Some(current), &cleared, lasting, Utc::now())
                .await?
            {
                return Ok(());
            }
            backoff(attempt).await;
        }
        Err(lost_race("lockout"))
    }
}
