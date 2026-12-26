use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::credential::{CredentialStore, PreviousPassword};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{lost_race, user_key, user_pk, MAX_RACES};
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx};

store! {
    /// Password hashes, in an item of their own.
    DynamoCredentialStore
}

fn credential_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "CREDENTIAL")
}

pub(crate) fn credential_item(user_id: Uuid, password_hash: &str) -> Item {
    Item::new(credential_key(user_id), "credential")
        .with("password_hash", password_hash)
        .with("set_at", Utc::now())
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

#[async_trait]
impl CredentialStore for DynamoCredentialStore {
    async fn set_password_hash(&self, user_id: Uuid, password_hash: &str) -> Result<(), Error> {
        let mut tx = Tx::new();
        tx.check(&self.table, user_key(user_id), Expr::exists());
        tx.put(&self.table, credential_item(user_id, password_hash), None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the user does not exist"))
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
        self.table.delete_many(&[credential_key(user_id)]).await
    }

    async fn password_set_at(&self, user_id: Uuid) -> Result<Option<DateTime<Utc>>, Error> {
        let found = self.table.get(credential_key(user_id)).await?;
        found.map_or(Ok(None), |item| item.opt_time("set_at"))
    }

    async fn retire_password(&self, user_id: Uuid, keep: usize) -> Result<(), Error> {
        let Some(current) = self.table.get(credential_key(user_id)).await? else {
            return Ok(());
        };
        let set_at = current.opt_time("set_at")?.unwrap_or_else(Utc::now);
        let retired = json!({ "hash": current.str("password_hash")?, "setAt": set_at });
        for attempt in 0..MAX_RACES {
            let stored = self.table.get(previous_key(user_id)).await?;
            let mut passwords = previous(stored.as_ref())?;
            passwords.insert(0, retired.clone());
            passwords.truncate(keep);
            let (condition, revision) = match &stored {
                Some(item) => (Expr::at_revision(item.revision()?), item.revision()? + 1),
                None => (Expr::absent(), 1),
            };
            let item = Item::new(previous_key(user_id), "previous_passwords")
                .with(REVISION, revision)
                .with("passwords", &Value::Array(passwords));
            if self.table.put(item, Some(condition)).await? {
                return Ok(());
            }
            backoff(attempt).await;
        }
        Err(lost_race("previous passwords"))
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
