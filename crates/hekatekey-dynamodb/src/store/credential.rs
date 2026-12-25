use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::credential::CredentialStore;
use uuid::Uuid;

use super::{user_key, user_pk};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// Password hashes, in an item of their own.
    DynamoCredentialStore
}

fn credential_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "CREDENTIAL")
}

pub(crate) fn credential_item(user_id: Uuid, password_hash: &str) -> Item {
    Item::new(credential_key(user_id), "credential").with("password_hash", password_hash)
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
}
