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
}

impl Db {
    pub(crate) fn new(client: Client, database: Database, load_balanced: bool) -> Self {
        Self {
            client,
            database,
            load_balanced,
        }
    }

    pub(crate) fn is_load_balanced(&self) -> bool {
        self.load_balanced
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
