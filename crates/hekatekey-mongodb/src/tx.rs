//! Transactions.
//!
//! [`transaction!`](crate::transaction) runs its body again, from the first
//! read, when it lost to a concurrent write. The body must therefore have no
//! effect besides its writes, and take random values from outside.
//!
//! **A transaction that decides from what it read must write to it**, because
//! two that only read the same documents do not conflict: use [`Tx::touch`]
//! for one document and [`Tx::lock`] for a set without an owner.

use std::time::Duration;

use futures_util::TryStreamExt;
use hekatekey_core::Error;
use mongodb::bson::{doc, Bson, Document};
use mongodb::error::{TRANSIENT_TRANSACTION_ERROR, UNKNOWN_TRANSACTION_COMMIT_RESULT};
use mongodb::options::ReadConcern;
use mongodb::ClientSession;
use rand_core::{OsRng, RngCore};
use uuid::Uuid;

use crate::db::{db_error, is_duplicate, is_finished_commit_retry, Db};
use crate::plan::Plan;
use crate::value::{uuids, IN};

/// How many times a transaction that keeps losing to others is tried. Firestore
/// aborts optimistic transactions on cross-document contention without
/// MongoDB's serial back-off, so hot counters can need many rounds.
pub(crate) const MAX_ATTEMPTS: u32 = 32;

/// How many times a commit is sent while its result is unknown.
const MAX_COMMITS: u32 = 4;

/// And for how long: about an election. The driver may spend several seconds
/// on each, looking for a primary.
const COMMIT_PATIENCE: Duration = Duration::from_secs(15);

/// Collection of the documents [`Tx::lock`] writes to.
pub(crate) const LOCKS: &str = "locks";

/// Why the body of a transaction stopped.
#[derive(Debug)]
pub enum TxError {
    /// The answer to the caller. Never tried again.
    Answer(Error),
    /// Another transaction first created a document this one needed: it has to
    /// run again and find it.
    Raced,
    /// The driver's error, which says whether trying again may help.
    Driver(mongodb::error::Error),
}

impl From<Error> for TxError {
    fn from(error: Error) -> Self {
        TxError::Answer(error)
    }
}

impl From<mongodb::error::Error> for TxError {
    fn from(error: mongodb::error::Error) -> Self {
        TxError::Driver(error)
    }
}

/// One attempt at a transaction. Every operation in it must be given
/// `&mut tx.session`; one that is not happens outside of the transaction.
#[derive(Debug)]
pub struct Tx {
    pub db: Db,
    pub session: ClientSession,
    /// With a plan, nothing is written: see [`plan`](crate::plan).
    pub(crate) plan: Option<Box<Plan>>,
}

impl Tx {
    /// Insert something the caller creates. If its `_id` exists, the answer is
    /// `taken`.
    pub async fn insert_new(
        &mut self,
        collection: &str,
        document: Document,
        taken: impl FnOnce() -> Error,
    ) -> Result<(), TxError> {
        if self.insert(collection, document).await? {
            Ok(())
        } else {
            Err(TxError::Answer(taken()))
        }
    }

    /// Insert a document only because this transaction did not find it. If
    /// another transaction has created it since, this one runs again.
    pub async fn insert_missing(
        &mut self,
        collection: &str,
        document: Document,
    ) -> Result<(), TxError> {
        if self.insert(collection, document).await? {
            Ok(())
        } else {
            Err(TxError::Raced)
        }
    }

    /// Insert `document`. Returns `false` if its `_id` exists; the caller must
    /// then end the transaction.
    pub(crate) async fn insert(
        &mut self,
        collection: &str,
        document: Document,
    ) -> Result<bool, TxError> {
        if let Some(plan) = &mut self.plan {
            let id = document.get("_id").cloned().unwrap_or(Bson::Null);
            if plan.get(&self.db, collection, &id).await?.is_some() {
                return Ok(false);
            }
            plan.set(&self.db, collection, id, Some(document)).await?;
            return Ok(true);
        }
        let documents = self.db.collection(collection);
        let inserted = documents.insert_one(document);
        match inserted.session(&mut self.session).await {
            Ok(_) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// As [`Self::insert`], several.
    pub(crate) async fn insert_all(
        &mut self,
        collection: &str,
        documents: Vec<Document>,
    ) -> Result<bool, TxError> {
        let collection = self.db.collection(collection);
        let inserted = collection.insert_many(documents);
        match inserted.session(&mut self.session).await {
            Ok(_) => Ok(true),
            Err(e) if is_duplicate(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// One document with `filter`.
    pub(crate) async fn find(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            let mut found = plan.list(&self.db, collection, &filter).await?;
            return Ok((!found.is_empty()).then(|| found.swap_remove(0)));
        }
        let documents = self.db.collection::<Document>(collection);
        Ok(documents
            .find_one(filter)
            .session(&mut self.session)
            .await?)
    }

    /// Up to `limit` documents matching `filter`, inside this transaction.
    pub(crate) async fn list_limited(
        &mut self,
        collection: &str,
        filter: Document,
        limit: i64,
    ) -> Result<Vec<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            let mut found = plan.list(&self.db, collection, &filter).await?;
            found.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
            return Ok(found);
        }
        let documents = self.db.collection::<Document>(collection);
        let mut cursor = documents
            .find(filter)
            .limit(limit)
            .session(&mut self.session)
            .await?;
        cursor
            .stream(&mut self.session)
            .try_collect()
            .await
            .map_err(TxError::Driver)
    }

    /// Up to `limit` documents matching `filter`, ordered by `sort`, inside
    /// this transaction. Not in a plan, which does not sort.
    pub(crate) async fn list_sorted_limited(
        &mut self,
        collection: &str,
        filter: Document,
        sort: Document,
        limit: i64,
    ) -> Result<Vec<Document>, TxError> {
        if self.plan.is_some() {
            return Err(Error::Internal("a sorted read in a plan".into()).into());
        }
        let documents = self.db.collection::<Document>(collection);
        let mut cursor = documents
            .find(filter)
            .sort(sort)
            .limit(limit)
            .session(&mut self.session)
            .await?;
        cursor
            .stream(&mut self.session)
            .try_collect()
            .await
            .map_err(TxError::Driver)
    }

    /// Every document with `filter`.
    pub(crate) async fn list(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Vec<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.list(&self.db, collection, &filter).await;
        }
        let documents = self.db.collection::<Document>(collection);
        let mut found = documents.find(filter).session(&mut self.session).await?;
        let found = found.stream(&mut self.session).try_collect().await?;
        Ok(found)
    }

    /// The documents of `ids`, [`IN`] at a time.
    pub(crate) async fn list_by_id(
        &mut self,
        collection: &str,
        ids: &[Uuid],
    ) -> Result<Vec<Document>, TxError> {
        let mut found = Vec::with_capacity(ids.len());
        for ids in ids.chunks(IN) {
            let these = doc! { "_id": { "$in": uuids(ids.iter().copied()) } };
            found.extend(self.list(collection, these).await?);
        }
        Ok(found)
    }

    /// Every document with `filter`, projected to `projection`.
    pub(crate) async fn list_projected(
        &mut self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Vec<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.list(&self.db, collection, &filter).await;
        }
        let documents = self.db.collection::<Document>(collection);
        let mut found = documents
            .find(filter)
            .projection(projection)
            .session(&mut self.session)
            .await?;
        let found = found.stream(&mut self.session).try_collect().await?;
        Ok(found)
    }

    pub(crate) async fn count(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<u64, TxError> {
        if let Some(plan) = &mut self.plan {
            return Ok(plan.list(&self.db, collection, &filter).await?.len() as u64);
        }
        let documents = self.db.collection::<Document>(collection);
        let counted = documents.count_documents(filter);
        Ok(counted.session(&mut self.session).await?)
    }

    /// Update the document `id`. Returns whether it exists.
    pub(crate) async fn update(
        &mut self,
        collection: &str,
        id: impl Into<Bson>,
        update: Document,
    ) -> Result<bool, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.update(&self.db, collection, id.into(), &update).await;
        }
        let documents = self.db.collection::<Document>(collection);
        let updated = documents.update_one(doc! { "_id": id.into() }, update);
        Ok(updated.session(&mut self.session).await?.matched_count == 1)
    }

    /// Update every document with `filter`. Returns how many there were.
    pub(crate) async fn update_all(
        &mut self,
        collection: &str,
        filter: Document,
        update: Document,
    ) -> Result<u64, TxError> {
        if let Some(plan) = &mut self.plan {
            let found = plan.list(&self.db, collection, &filter).await?;
            for document in &found {
                let id = document.get("_id").cloned().unwrap_or(Bson::Null);
                plan.update(&self.db, collection, id, &update).await?;
            }
            return Ok(found.len() as u64);
        }
        let documents = self.db.collection::<Document>(collection);
        let updated = documents.update_many(filter, update);
        Ok(updated.session(&mut self.session).await?.matched_count)
    }

    /// Delete every document with `filter`. Returns how many there were.
    pub(crate) async fn delete(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<u64, TxError> {
        if let Some(plan) = &mut self.plan {
            let found = plan.list(&self.db, collection, &filter).await?;
            for document in &found {
                let id = document.get("_id").cloned().unwrap_or(Bson::Null);
                plan.set(&self.db, collection, id, None).await?;
            }
            return Ok(found.len() as u64);
        }
        let documents = self.db.collection::<Document>(collection);
        let deleted = documents.delete_many(filter);
        Ok(deleted.session(&mut self.session).await?.deleted_count)
    }

    /// Delete one document with `filter` and return it.
    pub(crate) async fn find_and_delete(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, TxError> {
        if self.plan.is_some() || self.db.is_firestore() {
            let found = self.find(collection, filter).await?;
            if let Some(id) = found.as_ref().and_then(|found| found.get("_id")) {
                self.delete(collection, doc! { "_id": id }).await?;
            }
            return Ok(found);
        }
        let documents = self.db.collection::<Document>(collection);
        Ok(documents
            .find_one_and_delete(filter)
            .session(&mut self.session)
            .await?)
    }

    /// Create the document `id`, or replace it.
    pub(crate) async fn put(
        &mut self,
        collection: &str,
        id: impl Into<Bson>,
        document: Document,
    ) -> Result<(), TxError> {
        if let Some(plan) = &mut self.plan {
            let document = Some(document);
            return plan.set(&self.db, collection, id.into(), document).await;
        }
        let documents = self.db.collection::<Document>(collection);
        let put = documents
            .replace_one(doc! { "_id": id.into() }, document)
            .upsert(true)
            .session(&mut self.session)
            .await;
        match put {
            Err(e) if is_duplicate(&e) => Err(TxError::Raced),
            other => Ok(other.map(|_| ())?),
        }
    }

    /// Increment `rev` of the document `id`, so that of two transactions that
    /// do this only one commits. Returns whether the document exists.
    pub async fn touch(&mut self, collection: &str, id: impl Into<Bson>) -> Result<bool, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.touch(&self.db, collection, id.into()).await;
        }
        let touched = doc! { "$inc": { "rev": 1_i64 } };
        self.update(collection, id, touched).await
    }

    /// As [`Self::touch`], on a document that stands for `name` and is created
    /// when missing.
    pub async fn lock(&mut self, name: &str) -> Result<(), TxError> {
        if self.plan.is_some() {
            self.touch(LOCKS, name).await?;
            return Ok(());
        }
        let locked = self
            .db
            .collection::<Document>(LOCKS)
            .update_one(doc! { "_id": name }, doc! { "$inc": { "rev": 1_i64 } })
            .upsert(true)
            .session(&mut self.session)
            .await;
        match locked {
            Err(e) if is_duplicate(&e) => Err(TxError::Raced),
            other => Ok(other.map(|_| ())?),
        }
    }
}

/// What [`transaction!`](crate::transaction) expands to calls to.
#[derive(Debug)]
pub struct Attempts {
    tx: Tx,
    made: u32,
}

impl Attempts {
    pub async fn new(db: &Db) -> Result<Self, Error> {
        let session = db.client().start_session().await.map_err(db_error)?;
        let db = db.clone();
        Ok(Self {
            tx: Tx {
                db,
                session,
                plan: None,
            },
            made: 0,
        })
    }

    pub async fn begin(&mut self) -> Result<&mut Tx, Error> {
        self.made += 1;
        let concern = if self.tx.db.is_firestore() {
            ReadConcern::majority()
        } else {
            ReadConcern::snapshot()
        };
        self.tx
            .session
            .start_transaction()
            .read_concern(concern)
            .await
            .map_err(db_error)?;
        Ok(&mut self.tx)
    }

    /// Commit or abort. `None` means the body has to run again.
    pub async fn end<T>(&mut self, outcome: Result<T, TxError>) -> Result<Option<T>, Error> {
        let error = match outcome {
            Ok(value) => match self.commit().await {
                Ok(()) => return Ok(Some(value)),
                Err(error) => {
                    self.abort().await;
                    TxError::Driver(error)
                }
            },
            Err(error) => {
                self.abort().await;
                error
            }
        };
        self.retry(error).await?;
        Ok(None)
    }

    /// Commit or abort a transaction whose domain error is `E` rather than
    /// [`Error`]. `Ok(Err(e))` aborts the transaction and returns the error
    /// without retrying. `None` means the body has to run again.
    pub(crate) async fn end_with<T, E>(
        &mut self,
        outcome: Result<Result<T, E>, TxError>,
    ) -> Result<Option<Result<T, E>>, Error> {
        let error = match outcome {
            Ok(Ok(value)) => match self.commit().await {
                Ok(()) => return Ok(Some(Ok(value))),
                Err(error) => {
                    self.abort().await;
                    TxError::Driver(error)
                }
            },
            Ok(Err(domain)) => {
                self.abort().await;
                return Ok(Some(Err(domain)));
            }
            Err(error) => {
                self.abort().await;
                error
            }
        };
        self.retry(error).await?;
        Ok(None)
    }

    async fn abort(&mut self) {
        // The server ends an abandoned transaction by itself: failing
        // to abort one changes nothing.
        if let Err(e) = self.tx.session.abort_transaction().await {
            tracing::debug!(error = %e, "aborting a transaction");
        }
    }

    async fn retry(&mut self, error: TxError) -> Result<(), Error> {
        let reason = match &error {
            TxError::Raced => "create raced with another writer".to_string(),
            TxError::Driver(e) => format!("driver error: {e}"),
            TxError::Answer(_) => String::new(),
        };
        match error {
            TxError::Answer(error) => return Err(error),
            TxError::Raced => {}
            TxError::Driver(e) if e.contains_label(TRANSIENT_TRANSACTION_ERROR) => {}
            TxError::Driver(e) => return Err(db_error(e)),
        }
        if self.made >= MAX_ATTEMPTS {
            return Err(Error::Database(format!(
                "a transaction still conflicted after {MAX_ATTEMPTS} attempts ({reason})"
            )));
        }
        tracing::debug!(attempt = self.made, "transaction conflict, trying again");
        backoff(self.made).await;
        Ok(())
    }

    /// Commit. While the result is unknown only the commit is repeated: the
    /// transaction may have been applied, so running it again could apply it
    /// twice.
    async fn commit(&mut self) -> Result<(), mongodb::error::Error> {
        let started = tokio::time::Instant::now();
        let mut sent = 0;
        loop {
            sent += 1;
            match self.tx.session.commit_transaction().await {
                Err(e) if e.contains_label(UNKNOWN_TRANSACTION_COMMIT_RESULT) => {
                    if sent >= MAX_COMMITS || started.elapsed() >= COMMIT_PATIENCE {
                        return Err(e);
                    }
                    backoff(sent).await;
                }
                // Firestore answers a repeated commit with code 112 ("no longer
                // valid"), without the commit-unknown label: the first commit
                // whose answer was lost was applied. Never returned on a first
                // commit, so an aborted transaction is never reported applied.
                Err(e) if sent > 1 && is_finished_commit_retry(&e) => return Ok(()),
                result => return result,
            }
        }
    }
}

/// Full jitter: from about 40 ms doubling up to a 2 s ceiling. Higher ceilings
/// let concurrent Firestore transactions on one hot document spread out.
pub(crate) async fn backoff(attempt: u32) {
    let ceiling = (20_000_u64 << attempt.min(7)).min(2_000_000);
    tokio::time::sleep(Duration::from_micros(OsRng.next_u64() % ceiling)).await;
}

/// Run a block as one transaction. The block gets a `&mut` [`Tx`], uses `?` on
/// [`TxError`] and ends in a `Result<T, TxError>`; the macro is a
/// `Result<T, Error>`. See the [module](crate::tx).
///
/// A macro because the block borrows from its surroundings and may run more
/// than once, which a closure returning a `Send` future cannot express.
///
/// ```no_run
/// # use hekatekey_mongodb::{transaction, Db, TxError};
/// # async fn example(db: &Db, group: &str) -> Result<(), hekatekey_core::Error> {
/// transaction!(db, |tx| {
///     if !tx.touch("groups", group).await? {
///         return Err(TxError::Answer(hekatekey_core::Error::bad_request("no such group")));
///     }
///     Ok(())
/// })
/// # }
/// ```
#[macro_export]
macro_rules! transaction {
    ($db:expr, |$tx:ident| $body:block) => {
        async {
            let mut attempts = $crate::tx::Attempts::new($db).await?;
            loop {
                let $tx: &mut $crate::Tx = attempts.begin().await?;
                let outcome: ::std::result::Result<_, $crate::TxError> = async { $body }.await;
                if let Some(value) = attempts.end(outcome).await? {
                    break ::std::result::Result::<_, ::hekatekey_core::Error>::Ok(value);
                }
            }
        }
        .await
    };
}
