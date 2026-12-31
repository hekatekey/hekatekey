use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::password_reset::{PasswordReset, PasswordResetStore};
use uuid::Uuid;

use super::credential::{credential_key, set_at};
use super::org::normalized;
use super::{lost_race, now, user_key, user_pk, MAX_RACES};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::TxError;

store! {
    /// Password reset tokens.
    DynamoPasswordResetStore
}

fn reset_key(reset_id: Uuid) -> Key {
    Key::meta(format!("RESET#{reset_id}"))
}
fn token_key(token_hash: &str) -> Key {
    Key::meta(format!("RESETTOKEN#{token_hash}"))
}

/// Every key these resets have outside their user's partition.
pub(crate) async fn keys(table: &Table, resets: &[Uuid]) -> Result<Vec<Key>, Error> {
    let own: Vec<Key> = resets.iter().map(|id| reset_key(*id)).collect();
    let mut keys = Vec::with_capacity(own.len() * 2);
    for item in table.get_many(&own).await?.into_iter().flatten() {
        keys.push(token_key(item.str("token_hash")?));
        keys.push(item.key()?);
    }
    Ok(keys)
}
/// The user's newest reset, the only one that can be pending. Every new
/// reset replaces it on condition that it did not change, so two requests
/// at once cannot leave two usable links.
pub(super) fn latest_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "LATESTRESET")
}

/// End the user's newest reset, part of a write that changes their email. A
/// used one too: it may be given back. A reset created meanwhile fails the
/// transaction.
pub(super) async fn end_latest(table: &Table, tx: &mut Tx, user_id: Uuid) -> Result<(), Error> {
    let latest = table.get(latest_key(user_id)).await?;
    tx.check(table, latest_key(user_id), unchanged(latest.as_ref())?);
    let Some(latest) = latest else { return Ok(()) };
    let key = reset_key(latest.uuid("reset_id")?);
    // Deleted by its TTL, or over already: nothing to end.
    let open = table.get(key.clone()).await?;
    let open = open.map(|item| reset_from(&item)).transpose()?;
    if open.is_some_and(|reset| reset.superseded_at.is_none()) {
        let superseded = Expr::new("SET superseded_at = :now").value(":now", now());
        let still = Expr::new("attribute_exists(pk) AND attribute_not_exists(superseded_at)");
        tx.update(table, key, superseded, Some(still));
    }
    Ok(())
}

/// The newest reset is still the one read.
fn unchanged(latest: Option<&Item>) -> Result<Expr, Error> {
    Ok(match latest {
        Some(item) => Expr::new("reset_id = :latest").value(":latest", item.uuid("reset_id")?),
        None => Expr::absent(),
    })
}

const PENDING: &str = "attribute_exists(pk) AND attribute_not_exists(used_at) \
                       AND attribute_not_exists(superseded_at)";

fn reset_from(item: &Item) -> Result<PasswordReset, Error> {
    Ok(PasswordReset {
        reset_id: item.uuid("reset_id")?,
        user_id: item.uuid("user_id")?,
        email: item.str("email")?.to_string(),
        token_hash: item.str("token_hash")?.to_string(),
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        used_at: item.opt_time("used_at")?,
        superseded_at: item.opt_time("superseded_at")?,
        password_set_at: item.opt_time("password_set_at")?,
        first_password_of: item.opt_uuid("first_password_of")?,
    })
}

#[async_trait]
impl PasswordResetStore for DynamoPasswordResetStore {
    async fn create_password_reset(
        &self,
        user_id: Uuid,
        email: &str,
        token_hash: &str,
        ttl: Duration,
        first_password_of: Option<Uuid>,
    ) -> Result<PasswordReset, Error> {
        let not_theirs = || Error::not_found("User", user_id.to_string());
        for attempt in 0..MAX_RACES {
            let account = self
                .table
                .get(user_key(user_id))
                .await?
                .ok_or_else(not_theirs)?;
            let theirs = match account.opt_str("email")? {
                Some(theirs) if normalized(theirs) != normalized(email) => return Err(not_theirs()),
                Some(theirs) => Expr::new("email = :email").value(":email", theirs),
                None => Expr::new("attribute_exists(pk) AND attribute_not_exists(email)"),
            };
            let latest = self.table.get(latest_key(user_id)).await?;
            let reset_id = Uuid::now_v7();
            let password = self.table.get(credential_key(user_id)).await?;
            let password_set_at = password.as_ref().map(set_at).transpose()?;
            let since = account.opt_time("sign_ins_since")?;
            let created_at = first_after(now(), since.max(password_set_at));
            let expires_at = created_at + ttl;
            // Counted for a day whatever its lifetime: the request cap.
            let garbage_at = expires_at.max(created_at) + Duration::days(1);
            let item = Item::new(reset_key(reset_id), "password_reset")
                .with("reset_id", reset_id)
                .with("user_id", user_id)
                .with("email", email)
                .with("token_hash", token_hash)
                .with("created_at", created_at)
                .with("expires_at", expires_at)
                .with_opt("password_set_at", password_set_at)
                .with_opt("first_password_of", first_password_of)
                .with_ttl(garbage_at);
            let reset = reset_from(&item)?;
            let own = Key::new(user_pk(user_id), format!("RESET#{reset_id}"));

            let mut tx = Tx::new();
            tx.check(&self.table, user_key(user_id), theirs);
            tx.put(&self.table, item, Some(Expr::absent()));
            let token = tx.put(
                &self.table,
                Item::new(token_key(token_hash), "reset_token")
                    .with("reset_id", reset_id)
                    .with_ttl(garbage_at),
                Some(Expr::absent()),
            );
            tx.put(
                &self.table,
                Item::new(own, "user_reset")
                    .with("created_at", created_at)
                    .with_ttl(garbage_at),
                None,
            );
            tx.put(
                &self.table,
                Item::new(latest_key(user_id), "latest_reset").with("reset_id", reset_id),
                Some(unchanged(latest.as_ref())?),
            );
            if let Some(latest) = &latest {
                let key = reset_key(latest.uuid("reset_id")?);
                // Deleted by its TTL, or already superseded: nothing to
                // supersede. Even a used reset is superseded so a concurrent or
                // delayed unmark can never reactivate it after a newer link is
                // issued.
                let previous = self.table.get(key.clone()).await?;
                let previous = previous.map(|item| reset_from(&item)).transpose()?;
                if previous.is_some_and(|p| p.superseded_at.is_none()) {
                    let superseded =
                        Expr::new("SET superseded_at = :now").value(":now", created_at);
                    let still =
                        Expr::new("attribute_exists(pk) AND attribute_not_exists(superseded_at)");
                    tx.update(&self.table, key, superseded, Some(still));
                }
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(reset),
                Err(e) if e.failed_at(token) => {
                    return Err(Error::Database("the reset token is taken".to_string()))
                }
                // The latest reset was replaced or used meanwhile, or the
                // account changed.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("create password reset")),
            }
        }
        Err(lost_race("password reset"))
    }

    async fn get_password_reset_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<PasswordReset, Error> {
        let none = || Error::not_found("PasswordReset", "token".to_string());
        let pointer = self.table.get(token_key(token_hash)).await?;
        let key = reset_key(pointer.ok_or_else(none)?.uuid("reset_id")?);
        reset_from(&self.table.get(key).await?.ok_or_else(none)?)
    }

    async fn count_password_resets_since(
        &self,
        user_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<u32, Error> {
        let mut count = 0;
        for reset in self.table.query(&user_pk(user_id), "RESET#").await? {
            count += u32::from(reset.time("created_at")? >= since);
        }
        Ok(count)
    }

    async fn mark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let used = Expr::new("SET used_at = :now").value(":now", now());
        let pending = Expr::new(format!("{PENDING} AND expires_at > :now"));
        let updated = self.table.update(reset_key(reset_id), used, Some(pending));
        Ok(updated.await?.is_some())
    }

    async fn unmark_password_reset_used(&self, reset_id: Uuid) -> Result<bool, Error> {
        let Some(item) = self.table.get(reset_key(reset_id)).await? else {
            return Ok(false);
        };
        let mut tx = Tx::new();
        // Still the newest one.
        let latest = Expr::new("reset_id = :latest").value(":latest", reset_id);
        tx.check(&self.table, latest_key(item.uuid("user_id")?), latest);
        let used = Expr::new("attribute_exists(used_at) AND attribute_not_exists(superseded_at)");
        let unmark = Expr::new("REMOVE used_at");
        tx.update(&self.table, reset_key(reset_id), unmark, Some(used));
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(TxError::Condition(_)) => Ok(false),
            Err(e) => Err(e.unexpected("unmark password reset")),
        }
    }
}
