//! Uniqueness: a value is taken while a document named after it exists. That
//! document is written in the same transaction as its owner.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use mongodb::bson::{doc, Bson, Document};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::db::{is_duplicate, Db};
use crate::tx::{Tx, TxError};
use crate::value::{date, uuid, Fields};

pub(crate) const UNIQUE: &str = "unique";

/// SHA-256 of `parts`, each preceded by its length, so that no two lists of
/// parts have the same hash.
pub fn hashed(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

/// A value that at most one owner may have. `value` is compared as given: the
/// caller normalizes it (lowercases an email, for example).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unique<'a> {
    /// What kind of value, for example `email`.
    pub kind: &'a str,
    /// The value, with its scope first when unique only within one.
    pub value: &'a [&'a str],
}

impl Unique<'_> {
    pub(crate) fn id(&self) -> String {
        format!("{}:{}", self.kind, hashed(self.value))
    }

    /// Take the value for `owner`; the answer is `taken` when it has one.
    pub async fn claim(
        &self,
        tx: &mut Tx,
        owner: &str,
        taken: impl FnOnce() -> Error,
    ) -> Result<(), TxError> {
        let document = doc! { "_id": self.id(), "owner": owner };
        tx.insert_new(UNIQUE, document, taken).await
    }

    /// Take the value for `owner`. Returns `false` when it already has one;
    /// the caller must then abort the transaction without issuing further
    /// operations on it.
    pub(crate) async fn try_claim(&self, tx: &mut Tx, owner: &str) -> Result<bool, TxError> {
        let document = doc! { "_id": self.id(), "owner": owner };
        match tx.insert(UNIQUE, document).await {
            Ok(()) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(TxError::Driver(e)),
        }
    }

    /// As [`Self::claim`], for an owner that is deleted by its `ttl`: so is the
    /// claim. Nothing releases it before.
    pub(crate) async fn claim_until(
        &self,
        tx: &mut Tx,
        owner: &str,
        ttl: DateTime<Utc>,
        taken: impl FnOnce() -> Error,
    ) -> Result<(), TxError> {
        let document = doc! { "_id": self.id(), "owner": owner, "ttl": date(ttl) };
        tx.insert_new(UNIQUE, document, taken).await
    }

    /// Give up the value that `owner` has.
    pub async fn release(&self, tx: &mut Tx, owner: &str) -> Result<(), TxError> {
        let deleted = tx
            .db
            .collection::<Document>(UNIQUE)
            .delete_one(doc! { "_id": self.id(), "owner": owner })
            .session(&mut tx.session)
            .await?;
        if deleted.deleted_count == 1 {
            Ok(())
        } else {
            Err(TxError::Answer(Error::Internal(format!(
                "releasing a unique {} its owner does not have",
                self.kind
            ))))
        }
    }

    /// Who has the value, as a majority has it. It may have changed since, so
    /// nothing is allowed on this alone: see [`Self::find`].
    pub async fn owner(&self, db: &Db) -> Result<Option<String>, Error> {
        let found = db.read(UNIQUE, doc! { "_id": self.id() }).await?;
        found.as_ref().map(|value| value.text("owner")).transpose()
    }

    /// Who has the value, inside a transaction.
    pub(crate) async fn owner_in(&self, tx: &mut Tx) -> Result<Option<String>, TxError> {
        let found = tx.find(UNIQUE, doc! { "_id": self.id() }).await?;
        Ok(found
            .as_ref()
            .map(|value| value.text("owner"))
            .transpose()?)
    }

    /// The document in `collection` that has the value, if `has_it` says that
    /// it still does. The only way to find something by a unique value: the
    /// second read, by `_id`, sees every revocation, and the first one can at
    /// worst miss a value.
    pub(crate) async fn find(
        &self,
        db: &Db,
        collection: &str,
        has_it: impl FnOnce(&Document) -> Result<bool, Error>,
    ) -> Result<Option<Document>, Error> {
        let Some(owner) = self.owner(db).await? else {
            return Ok(None);
        };
        let id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database(format!("the owner of a unique {}", self.kind)))?;
        read_owner(db, collection, uuid(id), has_it).await
    }

    /// As [`Self::find`], when the `_id` of the owner is a string.
    pub(crate) async fn find_named(
        &self,
        db: &Db,
        collection: &str,
        has_it: impl FnOnce(&Document) -> Result<bool, Error>,
    ) -> Result<Option<Document>, Error> {
        match self.owner(db).await? {
            Some(owner) => read_owner(db, collection, owner.into(), has_it).await,
            None => Ok(None),
        }
    }
}

async fn read_owner(
    db: &Db,
    collection: &str,
    id: Bson,
    has_it: impl FnOnce(&Document) -> Result<bool, Error>,
) -> Result<Option<Document>, Error> {
    let found: Option<Document> = db.authorizing_read(collection, id).await?;
    match found {
        Some(document) if has_it(&document)? => Ok(Some(document)),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_do_not_run_into_each_other() {
        assert_ne!(hashed(&["ab", "c"]), hashed(&["a", "bc"]));
        assert_ne!(hashed(&["ab"]), hashed(&["ab", ""]));
        assert_eq!(hashed(&["ab", "c"]), hashed(&["ab", "c"]));
    }
}
