//! The database, and reading from it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use mongodb::bson::{doc, Bson, Document};
use mongodb::error::{ErrorKind, WriteFailure};
use mongodb::options::ReadConcern;
use mongodb::{Client, Collection, Database};
use serde::de::DeserializeOwned;

/// How long a read that authorizes waits for a majority to confirm it.
const AUTHORIZING_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Hekatekey's database. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Db {
    client: Client,
    database: Database,
    load_balanced: bool,
    firestore: bool,
}

impl Db {
    pub(crate) fn new(
        client: Client,
        database: Database,
        load_balanced: bool,
        firestore: bool,
    ) -> Self {
        Self {
            client,
            database,
            load_balanced,
            firestore,
        }
    }

    pub(crate) fn is_load_balanced(&self) -> bool {
        self.load_balanced
    }

    pub(crate) fn is_firestore(&self) -> bool {
        self.firestore
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn database(&self) -> &Database {
        &self.database
    }

    pub fn collection<T: Send + Sync>(&self, name: &str) -> Collection<T> {
        self.database.collection(name)
    }

    /// Read the document `id` to decide whether to allow something. It sees
    /// every revocation acknowledged before it began, on any instance; when no
    /// majority confirms that in time, it fails.
    ///
    /// Not for use inside a transaction, which cannot promise this.
    pub async fn authorizing_read<T>(
        &self,
        collection: &str,
        id: impl Into<Bson>,
    ) -> Result<Option<T>, Error>
    where
        T: DeserializeOwned + Send + Sync,
    {
        self.collection::<T>(collection)
            .find_one(doc! { "_id": id.into() })
            .read_concern(ReadConcern::linearizable())
            .max_time(AUTHORIZING_READ_TIMEOUT)
            .await
            .map_err(db_error)
    }

    /// As [`Self::authorizing_read`], returning only the fields named by
    /// `projection`.
    pub(crate) async fn authorizing_read_projected(
        &self,
        collection: &str,
        id: impl Into<Bson>,
        projection: Document,
    ) -> Result<Option<Document>, Error> {
        self.collection::<Document>(collection)
            .find_one(doc! { "_id": id.into() })
            .projection(projection)
            .read_concern(ReadConcern::linearizable())
            .max_time(AUTHORIZING_READ_TIMEOUT)
            .await
            .map_err(db_error)
    }

    /// Read any document with `filter`, as a majority has it. A former primary
    /// may answer with old data, so nothing is allowed on this alone.
    pub async fn read(
        &self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, Error> {
        self.collection(collection)
            .find_one(filter)
            .await
            .map_err(db_error)
    }

    /// As [`Self::read`], returning only the fields named by `projection`.
    pub(crate) async fn read_projected(
        &self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Option<Document>, Error> {
        self.collection(collection)
            .find_one(filter)
            .projection(projection)
            .await
            .map_err(db_error)
    }

    /// Every document with `filter`, as [`Self::read`] reads one.
    pub(crate) async fn list(
        &self,
        collection: &str,
        filter: Document,
    ) -> Result<Vec<Document>, Error> {
        self.collection(collection)
            .find(filter)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)
    }

    /// As [`Self::list`], returning only the fields named by `projection`.
    pub(crate) async fn list_projected(
        &self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Vec<Document>, Error> {
        self.collection(collection)
            .find(filter)
            .projection(projection)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)
    }
}

/// An instant as documents store it: microseconds, which a BSON date lacks.
pub fn micros(at: DateTime<Utc>) -> i64 {
    at.timestamp_micros()
}

pub(crate) fn db_error(error: mongodb::error::Error) -> Error {
    Error::Database(error.to_string())
}

/// Whether a command failed on transient write/transaction contention (code 112:
/// `WriteConflict` on MongoDB, `Aborted` on Firestore). Excludes code 112 with
/// the "no longer valid" message that a repeated commit on Firestore returns.
pub(crate) fn is_contention(error: &mongodb::error::Error) -> bool {
    match error.kind.as_ref() {
        ErrorKind::Command(c) => is_contention_code(c.code, &c.message),
        _ => false,
    }
}

pub(crate) fn is_contention_code(code: i32, message: &str) -> bool {
    code == 112 && !message.contains("no longer valid")
}

/// Whether a repeated `commitTransaction` on Firestore failed with its
/// "transaction has expired or is no longer valid" (code 112, no transaction
/// retry label): the earlier commit that produced an unknown commit result was
/// applied, and the transaction is now finished.
pub(crate) fn is_finished_commit_retry(error: &mongodb::error::Error) -> bool {
    if error.contains_label(mongodb::error::TRANSIENT_TRANSACTION_ERROR) {
        return false;
    }
    match error.kind.as_ref() {
        ErrorKind::Command(c) => is_finished_commit_code(c.code, &c.message),
        _ => false,
    }
}

fn is_finished_commit_code(code: i32, message: &str) -> bool {
    code == 112 && message.contains("no longer valid")
}

/// Whether a write failed because its `_id` exists.
pub(crate) fn is_duplicate(error: &mongodb::error::Error) -> bool {
    const DUPLICATE_KEY: i32 = 11000;
    match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(e)) => e.code == DUPLICATE_KEY,
        ErrorKind::InsertMany(e) => {
            let mut errors = e.write_errors.iter().flatten();
            errors.any(|e| e.code == DUPLICATE_KEY)
        }
        ErrorKind::Command(e) => e.code == DUPLICATE_KEY,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_contention_code, is_finished_commit_retry};

    #[test]
    fn contention_codes_separate_abort_from_finished_commit() {
        assert!(is_contention_code(
            112,
            "Too much contention on these documents. Please try again."
        ));
        assert!(is_contention_code(
            112,
            "Aborted due to cross-transaction contention."
        ));
        assert!(!is_contention_code(
            112,
            "The referenced transaction has expired or is no longer valid."
        ));
        assert!(!is_contention_code(11000, "duplicate key"));
        assert!(!is_contention_code(251, "NoSuchTransaction"));

        let _ = is_finished_commit_retry;
    }
}
