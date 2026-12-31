//! Passwords: one document per account, with the previous ones. It is not the
//! account's own, so no profile query can return a hash.

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::first_after;
use hekatekey_identity::credential::{CredentialStore, PreviousPassword};
use hekatekey_identity::session::PasswordSeen;
use uuid::Uuid;

use super::org::{end_sign_ins, no_user};
use super::{CREDENTIALS, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreCredentialStore {
    db: Db,
}

/// The first password of an account that this transaction creates.
pub(crate) async fn create_password(
    tx: &mut Tx,
    user_id: Uuid,
    password_hash: &str,
) -> Result<(), TxError> {
    let document = doc! {
        "_id": uuid(user_id),
        "password_hash": password_hash,
        "set_at": micros(now()),
        "previous": [],
    };
    tx.insert_missing(CREDENTIALS, document).await
}

/// Replace the account's password inside `tx`, keeping up to `keep` previous
/// hashes (newest first). Returns `false` when `seen` does not match the
/// current password's `set_at`. Fails when the account does not exist.
pub(super) async fn replace_password(
    tx: &mut Tx,
    user_id: Uuid,
    password_hash: &str,
    keep: usize,
    seen: Option<PasswordSeen>,
) -> Result<bool, TxError> {
    // Conflicts with the deletion of the account.
    if !tx.touch(USERS, uuid(user_id)).await? {
        return Err(no_user(user_id).into());
    }
    let found = tx.find(CREDENTIALS, doc! { "_id": uuid(user_id) }).await?;
    let set_at = found.as_ref().map(|found| found.opt_at("set_at"));
    let current = PasswordSeen(set_at.transpose()?.flatten());
    if seen.is_some_and(|seen| seen != current) {
        return Ok(false);
    }
    let Some(found) = found else {
        create_password(tx, user_id, password_hash).await?;
        return Ok(true);
    };
    let mut passwords = previous(&found)?;
    if let Some(current) = found.opt_text("password_hash")? {
        let retired = doc! {
            "password_hash": current,
            "set_at": micros(found.at("set_at")?),
        };
        passwords.insert(0, retired.into());
    }
    passwords.truncate(keep);
    let changed = doc! {
        "$set": {
            "password_hash": password_hash,
            // Later than the one it replaces, whatever the clock says.
            "set_at": micros(first_after(now(), current.0)),
            "previous": passwords,
        },
    };
    tx.update(CREDENTIALS, uuid(user_id), changed).await
}

/// The stored list, the most recently retired first.
fn previous(credential: &Document) -> Result<Vec<Bson>, Error> {
    let list = credential.opt("previous", |list| list.as_array().cloned())?;
    Ok(list.unwrap_or_default())
}

impl FirestoreCredentialStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn credential(&self, user_id: Uuid) -> Result<Option<Document>, Error> {
        self.db.authorizing_read(CREDENTIALS, uuid(user_id)).await
    }

    async fn update(&self, filter: Document, update: Document) -> Result<(), Error> {
        let credentials = self.db.collection::<Document>(CREDENTIALS);
        let updated = credentials.update_one(filter, update).await;
        updated.map(|_| ()).map_err(db_error)
    }
}

#[async_trait]
impl CredentialStore for FirestoreCredentialStore {
    #[tracing::instrument(skip(self, password_hash), fields(%user_id))]
    async fn set_password_hash(
        &self,
        user_id: Uuid,
        password_hash: &str,
        keep: usize,
        seen: Option<PasswordSeen>,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            replace_password(tx, user_id, password_hash, keep, seen).await
        })
    }

    #[tracing::instrument(skip(self, current, rehashed), fields(%user_id))]
    async fn rehash_password(
        &self,
        user_id: Uuid,
        current: &str,
        rehashed: &str,
    ) -> Result<(), Error> {
        let unchanged = doc! { "_id": uuid(user_id), "password_hash": current };
        self.update(unchanged, doc! { "$set": { "password_hash": rehashed } })
            .await
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn get_password_hash(&self, user_id: Uuid) -> Result<String, Error> {
        // A password goes after its account, so both have to be there.
        let (found, user): (_, Option<Document>) = tokio::try_join!(
            self.credential(user_id),
            self.db.authorizing_read(USERS, uuid(user_id)),
        )?;
        let hash = found
            .filter(|_| user.is_some())
            .map(|found| found.opt_text("password_hash"));
        hash.transpose()?
            .flatten()
            .ok_or_else(|| Error::not_found("Credential", user_id.to_string()))
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn delete_password_hash(&self, user_id: Uuid) -> Result<(), Error> {
        // The previous ones stay: a new password may still not repeat them.
        let removed = doc! { "$unset": { "password_hash": "", "set_at": "" } };
        let set = doc! { "_id": uuid(user_id), "password_hash": { "$ne": null } };
        transaction!(&self.db, |tx| {
            if tx.find(CREDENTIALS, set.clone()).await?.is_some() {
                tx.update(CREDENTIALS, uuid(user_id), removed.clone())
                    .await?;
                end_sign_ins(tx, user_id).await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn password_set_at(&self, user_id: Uuid) -> Result<Option<DateTime<Utc>>, Error> {
        let found = self.credential(user_id).await?;
        Ok(found
            .map(|found| found.opt_at("set_at"))
            .transpose()?
            .flatten())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn previous_passwords(&self, user_id: Uuid) -> Result<Vec<PreviousPassword>, Error> {
        let Some(found) = self.credential(user_id).await? else {
            return Ok(Vec::new());
        };
        previous(&found)?
            .iter()
            .map(|password| {
                let password = password
                    .as_document()
                    .ok_or_else(|| Error::Database("a previous password is not readable".into()))?;
                Ok(PreviousPassword {
                    password_hash: password.text("password_hash")?,
                    set_at: password.at("set_at")?,
                })
            })
            .collect()
    }
}
