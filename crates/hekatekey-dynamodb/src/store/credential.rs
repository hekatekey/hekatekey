use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::credential::{CredentialStore, PreviousPassword};
use hekatekey_identity::session::PasswordSeen;
use serde_json::{json, Value};
use uuid::Uuid;

use super::session::end_sign_ins;
use super::{lost_race, now, user_key, user_pk, MAX_RACES};
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx, TxError};

store! {
    /// Password hashes, in an item of their own.
    DynamoCredentialStore
}

pub(super) fn credential_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "CREDENTIAL")
}

/// A password set now, but later than the one it replaces, from `before`,
/// whatever this server's clock says.
pub(crate) fn credential_item(
    user_id: Uuid,
    password_hash: &str,
    before: Option<DateTime<Utc>>,
) -> Item {
    Item::new(credential_key(user_id), "credential")
        .with("password_hash", password_hash)
        .with("set_at", first_after(now(), before))
}

/// When a password was set.
pub(super) fn set_at(credential: &Item) -> Result<DateTime<Utc>, Error> {
    credential.time("set_at")
}

fn previous_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "PREVIOUS_PASSWORDS")
}

/// The stored list, the most recently retired first.
fn previous(item: Option<&Item>) -> Result<Vec<Value>, Error> {
    let list = item.map(|item| item.opt_json("passwords")).transpose()?;
    match list.flatten() {
        Some(Value::Array(list)) => Ok(list),
        _ => Ok(Vec::new()),
    }
}

/// Stage a password replacement and retired-password history update onto `tx`
/// with optimistic conditions on both the current credential and history items.
/// Returns `Ok(false)` when `seen` does not match the currently stored password.
pub(super) async fn stage_password_hash(
    table: &crate::table::Table,
    tx: &mut Tx,
    user_id: Uuid,
    password_hash: &str,
    keep: usize,
    seen: Option<PasswordSeen>,
) -> Result<bool, Error> {
    let current = table.get(credential_key(user_id)).await?;
    let found = PasswordSeen(current.as_ref().map(set_at).transpose()?);
    if seen.is_some_and(|seen| seen != found) {
        return Ok(false);
    }
    let stored = table.get(previous_key(user_id)).await?;
    let unchanged = match &current {
        Some(item) => Expr::new("password_hash = :current AND set_at = :set_at")
            .value(":current", item.str("password_hash")?)
            .value(":set_at", set_at(item)?),
        None => Expr::absent(),
    };
    let item = credential_item(user_id, password_hash, found.0);
    tx.put(table, item, Some(unchanged));

    let mut passwords = previous(stored.as_ref())?;
    if let Some(current) = &current {
        let retired = json!({
            "hash": current.str("password_hash")?, "setAt": set_at(current)?,
        });
        passwords.insert(0, retired);
    }
    passwords.truncate(keep);
    if stored.is_some() || !passwords.is_empty() {
        let (condition, revision) = match &stored {
            Some(item) => (Expr::at_revision(item.revision()?), item.revision()? + 1),
            None => (Expr::absent(), 1),
        };
        let item = Item::new(previous_key(user_id), "previous_passwords")
            .with(REVISION, revision)
            .with("passwords", &Value::Array(passwords));
        tx.put(table, item, Some(condition));
    }
    Ok(true)
}

#[async_trait]
impl CredentialStore for DynamoCredentialStore {
    async fn set_password_hash(
        &self,
        user_id: Uuid,
        password_hash: &str,
        keep: usize,
        seen: Option<PasswordSeen>,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let user = tx.check(&self.table, user_key(user_id), Expr::exists());
            if !stage_password_hash(&self.table, &mut tx, user_id, password_hash, keep, seen)
                .await?
            {
                return Ok(false);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(user) => {
                    return Err(e.unexpected("the user does not exist"));
                }
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("setting a password")),
            }
        }
        Err(lost_race("password"))
    }

    async fn rehash_password(
        &self,
        user_id: Uuid,
        current: &str,
        rehashed: &str,
    ) -> Result<(), Error> {
        let set = Expr::new("SET password_hash = :rehashed").value(":rehashed", rehashed);
        let unchanged = Expr::new("password_hash = :current").value(":current", current);
        self.table
            .update(credential_key(user_id), set, Some(unchanged))
            .await?;
        Ok(())
    }

    async fn get_password_hash(&self, user_id: Uuid) -> Result<String, Error> {
        let found = self.table.get(credential_key(user_id)).await?;
        let item = found.ok_or_else(|| Error::not_found("Credential", user_id.to_string()))?;
        Ok(item.str("password_hash")?.to_string())
    }

    async fn delete_password_hash(&self, user_id: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let set = tx.delete(&self.table, credential_key(user_id), Some(Expr::exists()));
            end_sign_ins(&self.table, &mut tx, user_key(user_id)).await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(set) => return Ok(()),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("remove a password")),
            }
        }
        Err(lost_race("password"))
    }

    async fn password_set_at(&self, user_id: Uuid) -> Result<Option<DateTime<Utc>>, Error> {
        let found = self.table.get(credential_key(user_id)).await?;
        found.as_ref().map(set_at).transpose()
    }

    async fn previous_passwords(&self, user_id: Uuid) -> Result<Vec<PreviousPassword>, Error> {
        let bad = || Error::Database("a previous password is not readable".to_string());
        previous(self.table.get(previous_key(user_id)).await?.as_ref())?
            .into_iter()
            .map(|stored| {
                Ok(PreviousPassword {
                    password_hash: stored["hash"].as_str().ok_or_else(bad)?.to_string(),
                    set_at: serde_json::from_value(stored["setAt"].clone()).map_err(|_| bad())?,
                })
            })
            .collect()
    }
}
