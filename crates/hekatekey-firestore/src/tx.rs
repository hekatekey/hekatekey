use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bson::{doc, Bson, Document};
use firestore::gcloud_sdk::prost_types::Timestamp as ProtoTimestamp;
use firestore::{
    FirestoreConsistencySelector, FirestoreTransactionOps, FirestoreWritePrecondition,
};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::db::{
    build_catalog_increment_write, build_delete_raw_precondition, build_write,
    build_write_raw_precondition, catalog_state_from_raw, document_id, plan_native_query,
    precondition_exists, precondition_update_time, Db, NativeQueryPlan, CATALOG,
};
use crate::error::{
    db_error, invalid, is_contention, is_duplicate, is_precondition_conflict, DbError,
};
use crate::plan::Plan;
use crate::value::{uuids, IN};

pub(crate) const MAX_ATTEMPTS: u32 = 48;
pub(crate) const LOCKS: &str = "locks";

/// Maximum number of document mutations in a single Firestore transaction
/// commit for standalone `delete_many` / `update_many` / backfill batches.
/// Kept well below Firestore's 500-write transaction ceiling so the
/// `_hekate_collection_revisions` bump and retries always fit safely.
pub(crate) const MAX_WRITE_BATCH: usize = 350;

#[derive(Clone, Debug, Default)]
pub(crate) struct Query {
    pub filter: Document,
    pub sort: Option<Document>,
    pub projection: Option<Document>,
    pub skip: u64,
    pub limit: Option<i64>,
}

#[derive(Clone, Debug)]
pub(crate) enum WriteOp {
    Insert {
        collection: String,
        documents: Vec<Document>,
    },
    Update {
        collection: String,
        filter: Document,
        update: Document,
        upsert: bool,
        many: bool,
    },
    Replace {
        collection: String,
        filter: Document,
        replacement: Document,
        upsert: bool,
    },
    Delete {
        collection: String,
        filter: Document,
        many: bool,
    },
    FindAndUpdate {
        collection: String,
        filter: Document,
        update: Document,
        sort: Option<Document>,
        upsert: bool,
        after: bool,
    },
    FindAndDelete {
        collection: String,
        filter: Document,
        sort: Option<Document>,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum WriteOutcome {
    Inserted(bool),
    Updated(UpdateResult),
    Deleted(DeleteResult),
    Document(Option<Document>),
}

#[derive(Clone, Debug, Default)]
pub struct UpdateResult {
    pub matched_count: u64,
    pub modified_count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct DeleteResult {
    pub deleted_count: u64,
}

#[derive(Debug)]
pub enum TxError {
    Answer(Error),
    Raced,
    Driver(DbError),
}

impl From<Error> for TxError {
    fn from(error: Error) -> Self {
        Self::Answer(error)
    }
}

impl From<DbError> for TxError {
    fn from(error: DbError) -> Self {
        Self::Driver(error)
    }
}

#[derive(Clone, Debug)]
struct Versioned {
    base: Option<Document>,
    base_update_time: Option<ProtoTimestamp>,
    current: Option<Document>,
}

#[derive(Debug, Default)]
struct CollectionState {
    documents: BTreeMap<String, Versioned>,
    /// Collection revision observed before the first non-point query on this
    /// collection inside an explicit transaction, verified at commit to detect
    /// phantom writes.
    scanned_catalog_rev: Option<i64>,
    /// Raw Firestore `update_time` of `_hekate_collection_revisions/<collection>`
    /// at scan time (`Some(None)` if absent, `Some(Some(ts))` if present).
    scanned_catalog_update_time: Option<Option<ProtoTimestamp>>,
}

#[derive(Debug, Default)]
struct SessionState {
    in_transaction: bool,
    collections: BTreeMap<String, CollectionState>,
}

#[derive(Clone, Debug)]
pub struct ClientSession {
    db: Db,
    state: Arc<Mutex<SessionState>>,
}

impl ClientSession {
    pub(crate) fn new(db: Db) -> Self {
        Self {
            db,
            state: Arc::new(Mutex::new(SessionState::default())),
        }
    }

    pub async fn start_transaction(&mut self) -> Result<(), DbError> {
        *self.state.lock().await = SessionState {
            in_transaction: true,
            collections: BTreeMap::new(),
        };
        Ok(())
    }

    pub async fn abort_transaction(&mut self) -> Result<(), DbError> {
        *self.state.lock().await = SessionState::default();
        Ok(())
    }

    pub async fn commit_transaction(&mut self) -> Result<(), DbError> {
        let state = std::mem::take(&mut *self.state.lock().await);
        commit(&self.db, state).await
    }

    pub(crate) async fn query(
        &mut self,
        collection: &str,
        query: &Query,
    ) -> Result<Vec<Document>, DbError> {
        let mut state = self.state.lock().await;
        let can_push_limit =
            query.sort.is_none() && query.skip == 0 && !has_uncommitted_changes(&state, collection);
        let pushdown_limit = can_push_limit
            .then(|| {
                query
                    .limit
                    .and_then(|limit| usize::try_from(limit.max(0)).ok())
            })
            .flatten();
        load_for_filter(
            &self.db,
            &mut state,
            collection,
            &query.filter,
            pushdown_limit,
        )
        .await?;
        let Some(collection) = state.collections.get(collection) else {
            return Ok(Vec::new());
        };
        let mut documents = Vec::new();
        for versioned in collection.documents.values() {
            if let Some(document) = &versioned.current {
                if crate::plan::matches(document, &query.filter)
                    .map_err(|error| invalid(error.to_string()))?
                {
                    documents.push(document.clone());
                }
            }
        }
        let mut rows = documents
            .into_iter()
            .map(|document| {
                let id = document.get("_id").cloned().unwrap_or(Bson::Null);
                Ok((document_id(&id)?, document))
            })
            .collect::<Result<Vec<_>, DbError>>()?;
        sort_documents(&mut rows, query.sort.as_ref())?;
        let documents = rows.into_iter().map(|(_, document)| document);
        let skip = usize::try_from(query.skip).unwrap_or(usize::MAX);
        let documents = documents.skip(skip);
        let limit = query
            .limit
            .and_then(|limit| usize::try_from(limit.max(0)).ok())
            .unwrap_or(usize::MAX);
        Ok(documents
            .take(limit)
            .map(|document| match &query.projection {
                Some(projection) => crate::db::project(document, projection),
                None => document,
            })
            .collect())
    }

    pub(crate) async fn write(&mut self, operation: WriteOp) -> Result<WriteOutcome, DbError> {
        match operation {
            WriteOp::Insert {
                collection,
                documents,
            } => {
                let mut state = self.state.lock().await;
                let mut inserted = true;
                for document in documents {
                    let id = document
                        .get("_id")
                        .cloned()
                        .ok_or_else(|| invalid("an inserted document has no _id"))?;
                    let key = load_by_id(&self.db, &mut state, &collection, &id).await?;
                    let coll = state.collections.entry(collection.clone()).or_default();
                    if coll
                        .documents
                        .get(&key)
                        .is_some_and(|versioned| versioned.current.is_some())
                    {
                        inserted = false;
                        break;
                    }
                    let (base, base_update_time) = coll
                        .documents
                        .get(&key)
                        .map(|v| (v.base.clone(), v.base_update_time))
                        .unwrap_or((None, None));
                    coll.documents.insert(
                        key,
                        Versioned {
                            base,
                            base_update_time,
                            current: Some(document),
                        },
                    );
                }
                Ok(WriteOutcome::Inserted(inserted))
            }
            WriteOp::Update {
                collection,
                filter,
                update,
                upsert,
                many,
            } => {
                let mut state = self.state.lock().await;
                let pushdown_limit =
                    (!many && !has_uncommitted_changes(&state, &collection)).then_some(1);
                load_for_filter(&self.db, &mut state, &collection, &filter, pushdown_limit).await?;
                update_documents(
                    &mut state,
                    &collection,
                    &filter,
                    &update,
                    upsert,
                    many,
                    None,
                )
                .map(WriteOutcome::Updated)
            }
            WriteOp::Replace {
                collection,
                filter,
                replacement,
                upsert,
            } => {
                let mut state = self.state.lock().await;
                let pushdown_limit = (!has_uncommitted_changes(&state, &collection)).then_some(1);
                load_for_filter(&self.db, &mut state, &collection, &filter, pushdown_limit).await?;
                replace_document(&mut state, &collection, &filter, replacement, upsert)
                    .map(WriteOutcome::Updated)
            }
            WriteOp::Delete {
                collection,
                filter,
                many,
            } => {
                let mut state = self.state.lock().await;
                let pushdown_limit =
                    (!many && !has_uncommitted_changes(&state, &collection)).then_some(1);
                load_for_filter(&self.db, &mut state, &collection, &filter, pushdown_limit).await?;
                let keys = matching_keys(&state, &collection, &filter, None, many)?;
                let mut deleted_count = 0_u64;
                for key in keys {
                    if let Some(versioned) = state
                        .collections
                        .get_mut(&collection)
                        .and_then(|collection| collection.documents.get_mut(&key))
                    {
                        if versioned.current.take().is_some() {
                            deleted_count += 1;
                        }
                    }
                }
                Ok(WriteOutcome::Deleted(DeleteResult { deleted_count }))
            }
            WriteOp::FindAndUpdate {
                collection,
                filter,
                update,
                sort,
                upsert,
                after,
            } => {
                let mut state = self.state.lock().await;
                let pushdown_limit =
                    (sort.is_none() && !has_uncommitted_changes(&state, &collection)).then_some(1);
                load_for_filter(&self.db, &mut state, &collection, &filter, pushdown_limit).await?;
                let keys = matching_keys(&state, &collection, &filter, sort.as_ref(), false)?;
                let before = keys.first().and_then(|key| {
                    state
                        .collections
                        .get(&collection)
                        .and_then(|collection| collection.documents.get(key))
                        .and_then(|versioned| versioned.current.clone())
                });
                let result_key = match keys.first() {
                    Some(key) => Some(key.clone()),
                    None if upsert => {
                        let mut inserted = upsert_seed(&filter)?;
                        crate::plan::change_with_insert(&mut inserted, &update, true)
                            .map_err(|error| invalid(error.to_string()))?;
                        inserted.get("_id").map(document_id).transpose()?
                    }
                    None => None,
                };
                update_documents(
                    &mut state,
                    &collection,
                    &filter,
                    &update,
                    upsert,
                    false,
                    sort.as_ref(),
                )?;
                let current = if after {
                    result_key.and_then(|key| {
                        state
                            .collections
                            .get(&collection)
                            .and_then(|collection| collection.documents.get(&key))
                            .and_then(|versioned| versioned.current.clone())
                    })
                } else {
                    before
                };
                Ok(WriteOutcome::Document(current))
            }
            WriteOp::FindAndDelete {
                collection,
                filter,
                sort,
            } => {
                let mut state = self.state.lock().await;
                let pushdown_limit =
                    (sort.is_none() && !has_uncommitted_changes(&state, &collection)).then_some(1);
                load_for_filter(&self.db, &mut state, &collection, &filter, pushdown_limit).await?;
                let keys = matching_keys(&state, &collection, &filter, sort.as_ref(), false)?;
                let Some(key) = keys.first() else {
                    return Ok(WriteOutcome::Document(None));
                };
                let found = state
                    .collections
                    .get_mut(&collection)
                    .and_then(|collection| collection.documents.get_mut(key))
                    .and_then(|versioned| versioned.current.take());
                Ok(WriteOutcome::Document(found))
            }
        }
    }
}

fn has_uncommitted_changes(state: &SessionState, collection: &str) -> bool {
    state.collections.get(collection).is_some_and(|coll| {
        coll.documents
            .values()
            .any(|versioned| versioned.base != versioned.current)
    })
}

async fn load_by_id(
    db: &Db,
    state: &mut SessionState,
    collection: &str,
    id: &Bson,
) -> Result<String, DbError> {
    let key = document_id(id)?;
    let entry = state.collections.entry(collection.to_string()).or_default();
    if entry.documents.contains_key(&key) {
        return Ok(key);
    }
    let (found, update_time) = match db.get_native_versioned(collection, id).await? {
        Some((doc, ts)) => (Some(doc), ts),
        None => (None, None),
    };
    entry.documents.insert(
        key.clone(),
        Versioned {
            base: found.clone(),
            base_update_time: update_time,
            current: found,
        },
    );
    Ok(key)
}

async fn load_for_filter(
    db: &Db,
    state: &mut SessionState,
    collection: &str,
    filter: &Document,
    pushdown_limit: Option<usize>,
) -> Result<(), DbError> {
    let native_collection = db.native_collection(collection);
    let plan = plan_native_query(&native_collection, filter, pushdown_limit);
    let in_transaction = state.in_transaction;
    let coll = state.collections.entry(collection.to_string()).or_default();
    match plan {
        NativeQueryPlan::Empty => Ok(()),
        NativeQueryPlan::GetOne { id } => {
            let key = document_id(&id)?;
            if let std::collections::btree_map::Entry::Vacant(entry) = coll.documents.entry(key) {
                let (found, update_time) = match db.get_native_versioned(collection, &id).await? {
                    Some((doc, ts)) => (Some(doc), ts),
                    None => (None, None),
                };
                entry.insert(Versioned {
                    base: found.clone(),
                    base_update_time: update_time,
                    current: found,
                });
            }
            Ok(())
        }
        NativeQueryPlan::GetMany { ids } => {
            let mut missing = Vec::new();
            for id in ids {
                let key = document_id(&id)?;
                if !coll.documents.contains_key(&key) {
                    missing.push(id);
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            let fetched = db.get_many_native_versioned(collection, &missing).await?;
            for (document, update_time) in fetched {
                let id = document
                    .get("_id")
                    .ok_or_else(|| invalid("a stored document has no _id"))?;
                let key = document_id(id)?;
                coll.documents.entry(key).or_insert_with(|| Versioned {
                    base: Some(document.clone()),
                    base_update_time: update_time,
                    current: Some(document),
                });
            }
            for id in missing {
                let key = document_id(&id)?;
                coll.documents.entry(key).or_insert(Versioned {
                    base: None,
                    base_update_time: None,
                    current: None,
                });
            }
            Ok(())
        }
        NativeQueryPlan::Structured { .. } => {
            if in_transaction && coll.scanned_catalog_rev.is_none() {
                let catalog_id = Bson::String(collection.to_string());
                let raw = db.get_native_raw(CATALOG, &catalog_id).await?;
                let (rev, update_time) = catalog_state_from_raw(raw.as_ref());
                coll.scanned_catalog_rev = Some(rev);
                coll.scanned_catalog_update_time = Some(update_time);
            }
            let documents = db
                .query_native_versioned(collection, filter, pushdown_limit)
                .await?;
            for (document, update_time) in documents {
                let id = document
                    .get("_id")
                    .ok_or_else(|| invalid("a stored document has no _id"))?;
                let key = document_id(id)?;
                coll.documents.entry(key).or_insert_with(|| Versioned {
                    base: Some(document.clone()),
                    base_update_time: update_time,
                    current: Some(document),
                });
            }
            Ok(())
        }
    }
}

fn matching_keys(
    state: &SessionState,
    collection: &str,
    filter: &Document,
    sort: Option<&Document>,
    many: bool,
) -> Result<Vec<String>, DbError> {
    let Some(collection) = state.collections.get(collection) else {
        return Ok(Vec::new());
    };
    let mut documents = Vec::new();
    for (key, versioned) in &collection.documents {
        if let Some(document) = &versioned.current {
            if crate::plan::matches(document, filter).map_err(|error| invalid(error.to_string()))? {
                documents.push((key.clone(), document.clone()));
            }
        }
    }
    let mut rows = documents;
    sort_documents(&mut rows, sort.or(Some(&doc! { "_id": 1 })))?;
    let mut keys: Vec<String> = rows.into_iter().map(|(key, _)| key).collect();
    if !many {
        keys.truncate(1);
    }
    Ok(keys)
}

fn bson_type_rank(value: &Bson) -> u8 {
    match value {
        Bson::Null => 0,
        Bson::Int32(_) | Bson::Int64(_) | Bson::Double(_) => 1,
        Bson::String(_) => 2,
        Bson::Document(_) => 3,
        Bson::Array(_) => 4,
        Bson::Binary(_) => 5,
        Bson::Boolean(_) => 6,
        Bson::DateTime(_) => 7,
        _ => 8,
    }
}

fn sort_documents(
    documents: &mut [(String, Document)],
    sort: Option<&Document>,
) -> Result<(), DbError> {
    let Some(sort) = sort else { return Ok(()) };
    documents.sort_by(|left, right| {
        for (field, direction) in sort {
            let direction = match direction {
                Bson::Int32(direction) => i64::from(*direction),
                Bson::Int64(direction) => *direction,
                _ => 1,
            };
            let left_val = crate::plan::field(&left.1, field).unwrap_or(&Bson::Null);
            let right_val = crate::plan::field(&right.1, field).unwrap_or(&Bson::Null);
            let ordering = crate::plan::order(left_val, right_val)
                .unwrap_or_else(|| bson_type_rank(left_val).cmp(&bson_type_rank(right_val)));
            if ordering != Ordering::Equal {
                return if direction < 0 {
                    ordering.reverse()
                } else {
                    ordering
                };
            }
        }
        left.0.cmp(&right.0)
    });
    Ok(())
}

fn update_documents(
    state: &mut SessionState,
    collection: &str,
    filter: &Document,
    update: &Document,
    upsert: bool,
    many: bool,
    sort: Option<&Document>,
) -> Result<UpdateResult, DbError> {
    let keys = matching_keys(state, collection, filter, sort, many)?;
    let mut modified_count = 0_u64;
    for key in &keys {
        let Some(versioned) = state
            .collections
            .get_mut(collection)
            .and_then(|collection| collection.documents.get_mut(key))
        else {
            continue;
        };
        let Some(mut next) = versioned.current.clone() else {
            continue;
        };
        crate::plan::change_with_insert(&mut next, update, false)
            .map_err(|error| invalid(error.to_string()))?;
        if Some(&next) != versioned.current.as_ref() {
            versioned.current = Some(next);
            modified_count += 1;
        }
    }
    if keys.is_empty() && upsert {
        let mut next = upsert_seed(filter)?;
        crate::plan::change_with_insert(&mut next, update, true)
            .map_err(|error| invalid(error.to_string()))?;
        if !next.contains_key("_id") {
            next.insert("_id", Bson::String(Uuid::new_v4().to_string()));
        }
        let id = next.get("_id").cloned().expect("upsert ID");
        insert_versioned(state, collection, &id, next)?;
    }
    Ok(UpdateResult {
        matched_count: keys.len() as u64,
        modified_count,
    })
}

fn replace_document(
    state: &mut SessionState,
    collection: &str,
    filter: &Document,
    replacement: Document,
    upsert: bool,
) -> Result<UpdateResult, DbError> {
    let keys = matching_keys(state, collection, filter, None, false)?;
    if let Some(key) = keys.first() {
        let versioned = state
            .collections
            .get_mut(collection)
            .and_then(|collection| collection.documents.get_mut(key))
            .expect("matched document");
        let mut next = replacement;
        if !next.contains_key("_id") {
            if let Some(id) = versioned
                .current
                .as_ref()
                .and_then(|current| current.get("_id"))
            {
                next.insert("_id", id.clone());
            }
        }
        let modified = Some(&next) != versioned.current.as_ref();
        versioned.current = Some(next);
        return Ok(UpdateResult {
            matched_count: 1,
            modified_count: u64::from(modified),
        });
    }
    if upsert {
        let mut next = replacement;
        if !next.contains_key("_id") {
            for (name, value) in upsert_seed(filter)? {
                next.entry(name).or_insert(value);
            }
        }
        if !next.contains_key("_id") {
            next.insert("_id", Bson::String(Uuid::new_v4().to_string()));
        }
        let id = next.get("_id").cloned().expect("upsert ID");
        insert_versioned(state, collection, &id, next)?;
    }
    Ok(UpdateResult::default())
}

fn insert_versioned(
    state: &mut SessionState,
    collection: &str,
    id: &Bson,
    next: Document,
) -> Result<(), DbError> {
    let collection = state
        .collections
        .get_mut(collection)
        .expect("loaded collection");
    let key = document_id(id)?;
    if collection
        .documents
        .get(&key)
        .is_some_and(|versioned| versioned.current.is_some())
    {
        return Err(DbError::Duplicate);
    }
    let (base, base_update_time) = collection
        .documents
        .get(&key)
        .map(|v| (v.base.clone(), v.base_update_time))
        .unwrap_or((None, None));
    collection.documents.insert(
        key,
        Versioned {
            base,
            base_update_time,
            current: Some(next),
        },
    );
    Ok(())
}

fn upsert_seed(filter: &Document) -> Result<Document, DbError> {
    let mut seed = Document::new();
    for (name, value) in filter {
        match (name.as_str(), value) {
            ("$and", Bson::Array(filters)) => {
                for filter in filters {
                    let filter = filter
                        .as_document()
                        .ok_or_else(|| invalid("an upsert filter is not a document"))?;
                    for (name, value) in upsert_seed(filter)? {
                        seed.entry(name).or_insert(value);
                    }
                }
            }
            (name, _) if name.starts_with('$') => {}
            (name, Bson::Document(tests)) if tests.keys().any(|key| key.starts_with('$')) => {
                if let Some(value) = tests.get("$eq") {
                    seed.insert(name, value.clone());
                }
            }
            (name, value) => {
                seed.insert(name, value.clone());
            }
        }
    }
    Ok(seed)
}

async fn bump_catalog_revision(
    transaction: &mut firestore::FirestoreTransaction<'_>,
    _transaction_db: &Db,
    db: &Db,
    collection: &str,
) -> Result<(), DbError> {
    let native_catalog = db.native_collection(CATALOG);
    let catalog_id = Bson::String(collection.to_string());
    let documents_path = transaction.get_documents_path().clone();
    let write = build_catalog_increment_write(
        &documents_path,
        native_catalog.as_str(),
        &document_id(&catalog_id)?,
        None,
    );
    transaction.add(write)?;
    Ok(())
}

async fn commit(db: &Db, state: SessionState) -> Result<(), DbError> {
    let changed = state.collections.iter().any(|(_, collection)| {
        collection
            .documents
            .values()
            .any(|versioned| versioned.base != versioned.current)
    });
    if !changed {
        return Ok(());
    }

    // Fast optimistic lock-free commit path: when no collection was scanned
    // read-only and every mutated existing document has a known `update_time`,
    // send all writes in one atomic Firestore Commit with `UpdateTime` /
    // `Exists(false)` preconditions and atomic `Increment(1)` catalog bumps —
    // zero reads inside the transaction, eliminating read-to-write lock-upgrade
    // deadlocks under high contention.
    let can_commit_optimistically = state.collections.values().all(|coll| {
        let coll_changed = coll.documents.values().any(|v| v.base != v.current);
        let read_only_scan = coll.scanned_catalog_rev.is_some() && !coll_changed;
        let all_have_update_time = coll
            .documents
            .values()
            .filter(|v| v.base != v.current)
            .all(|v| v.base.is_none() || v.base_update_time.is_some());
        !read_only_scan && all_have_update_time
    });

    let mut transaction = db.native().begin_transaction().await?;
    let documents_path = transaction.get_documents_path().clone();
    let native_catalog = db.native_collection(CATALOG);

    if can_commit_optimistically {
        let prep: Result<(), DbError> = (|| {
            let mut catalog_bumps = Vec::new();
            for (collection, documents) in &state.collections {
                let mut collection_changed = false;
                let native_collection = db.native_collection(collection);
                for versioned in documents.documents.values() {
                    if versioned.base == versioned.current {
                        continue;
                    }
                    collection_changed = true;
                    let id = versioned
                        .current
                        .as_ref()
                        .or(versioned.base.as_ref())
                        .and_then(|document| document.get("_id"))
                        .cloned()
                        .ok_or_else(|| invalid("a changed document has no _id"))?;
                    let doc_id = document_id(&id)?;
                    let precondition = match versioned.base_update_time {
                        Some(ts) if versioned.base.is_some() => precondition_update_time(ts),
                        _ => precondition_exists(false),
                    };
                    match &versioned.current {
                        Some(next) => {
                            let write = build_write_raw_precondition(
                                &documents_path,
                                native_collection.as_str(),
                                &doc_id,
                                next,
                                Some(precondition),
                            )?;
                            transaction.add(write)?;
                        }
                        None => {
                            let write = build_delete_raw_precondition(
                                &documents_path,
                                native_collection.as_str(),
                                &doc_id,
                                Some(precondition),
                            );
                            transaction.add(write)?;
                        }
                    }
                }
                if collection_changed {
                    let catalog_precondition =
                        documents
                            .scanned_catalog_update_time
                            .map(|opt_ts| match opt_ts {
                                Some(ts) => precondition_update_time(ts),
                                None => precondition_exists(false),
                            });
                    catalog_bumps.push((collection.as_str(), catalog_precondition));
                }
            }
            for (collection, precondition) in catalog_bumps {
                let catalog_id = Bson::String(collection.to_string());
                let write = build_catalog_increment_write(
                    &documents_path,
                    native_catalog.as_str(),
                    &document_id(&catalog_id)?,
                    precondition,
                );
                transaction.add(write)?;
            }
            Ok(())
        })();
        if let Err(error) = prep {
            transaction.rollback().await.ok();
            return Err(error);
        }
        return match transaction.commit().await {
            Ok(_) => Ok(()),
            Err(error) if is_precondition_conflict(&error) => Err(DbError::Contention),
            Err(error) => Err(error.into()),
        };
    }

    let transaction_db =
        db.native()
            .clone_with_consistency_selector(FirestoreConsistencySelector::Transaction(
                transaction.transaction_id().clone(),
            ));
    let transaction_db = Db::new(transaction_db).with_namespace(db.namespace());

    // Fallback path when a transaction scanned read-only collections: verify
    // changed documents and scanned collection revisions inside the transaction,
    // rolling back immediately on any error so no lock leaks.
    let prep: Result<(), DbError> = async {
        let mut catalog_checks: Vec<(&str, Option<i64>, bool)> = Vec::new();
        for (collection, documents) in &state.collections {
            let mut collection_changed = false;
            let native_collection = db.native_collection(collection);
            for versioned in documents.documents.values() {
                if versioned.base == versioned.current {
                    continue;
                }
                collection_changed = true;
                let id = versioned
                    .current
                    .as_ref()
                    .or(versioned.base.as_ref())
                    .and_then(|document| document.get("_id"))
                    .cloned()
                    .ok_or_else(|| invalid("a changed document has no _id"))?;
                let current = transaction_db.get_native(collection, &id).await?;
                if current != versioned.base {
                    return Err(DbError::Contention);
                }
                let doc_id = document_id(&id)?;
                match &versioned.current {
                    Some(next) if versioned.base.is_none() => {
                        let write = build_write(
                            &documents_path,
                            native_collection.as_str(),
                            &doc_id,
                            next,
                            Some(FirestoreWritePrecondition::Exists(false)),
                        )?;
                        transaction.add(write)?;
                    }
                    Some(next) => {
                        let write = build_write(
                            &documents_path,
                            native_collection.as_str(),
                            &doc_id,
                            next,
                            Some(FirestoreWritePrecondition::Exists(true)),
                        )?;
                        transaction.add(write)?;
                    }
                    None => {
                        transaction.delete_by_id(
                            native_collection.as_str(),
                            doc_id,
                            Some(FirestoreWritePrecondition::Exists(true)),
                        )?;
                    }
                }
            }
            if collection_changed || documents.scanned_catalog_rev.is_some() {
                catalog_checks.push((
                    collection.as_str(),
                    documents.scanned_catalog_rev,
                    collection_changed,
                ));
            }
        }
        for (collection, expected_rev, collection_changed) in catalog_checks {
            let catalog_id = Bson::String(collection.to_string());
            let raw = transaction_db.get_native_raw(CATALOG, &catalog_id).await?;
            let (actual_rev, _) = catalog_state_from_raw(raw.as_ref());
            if let Some(expected) = expected_rev {
                if actual_rev != expected {
                    return Err(DbError::Contention);
                }
            }
            if collection_changed {
                let write = build_catalog_increment_write(
                    &documents_path,
                    native_catalog.as_str(),
                    &document_id(&catalog_id)?,
                    None,
                );
                transaction.add(write)?;
            }
        }
        Ok(())
    }
    .await;
    if let Err(error) = prep {
        transaction.rollback().await.ok();
        return Err(error);
    }
    match transaction.commit().await {
        Ok(_) => Ok(()),
        Err(error) if is_precondition_conflict(&error) => Err(DbError::Contention),
        Err(error) => Err(error.into()),
    }
}

/// Partition `ids` into bounded write batches strictly below Firestore's
/// 500-write transaction ceiling.
pub(crate) fn chunk_ids(ids: &[Bson], chunk_size: usize) -> Vec<&[Bson]> {
    let size = chunk_size.clamp(1, MAX_WRITE_BATCH);
    ids.chunks(size).collect()
}

/// Run `delete_many` outside an explicit caller transaction in bounded
/// `< 400`-write Firestore transactions so large purges never hit the 500-write
/// transaction limit.
async fn run_chunked_delete_many(
    db: &Db,
    collection: &str,
    filter: &Document,
) -> Result<WriteOutcome, DbError> {
    let native_collection = db.native_collection(collection);
    let exact_limit = matches!(
        plan_native_query(&native_collection, filter, Some(MAX_WRITE_BATCH)),
        NativeQueryPlan::Structured { exact: true, .. }
    );
    let mut total_deleted = 0_u64;

    loop {
        let candidates = db
            .query_native(collection, filter, exact_limit.then_some(MAX_WRITE_BATCH))
            .await?;
        let mut ids = Vec::new();
        for document in candidates {
            if crate::plan::matches(&document, filter)
                .map_err(|error| invalid(error.to_string()))?
            {
                if let Some(id) = document.get("_id") {
                    ids.push(id.clone());
                }
            }
        }
        if ids.is_empty() {
            break;
        }
        let fetched = ids.len();
        let mut pass_deleted = 0_u64;
        for chunk in chunk_ids(&ids, MAX_WRITE_BATCH) {
            pass_deleted += delete_chunk(db, collection, filter, chunk).await?;
        }
        total_deleted += pass_deleted;
        if !exact_limit || fetched < MAX_WRITE_BATCH || pass_deleted == 0 {
            break;
        }
    }

    Ok(WriteOutcome::Deleted(DeleteResult {
        deleted_count: total_deleted,
    }))
}

async fn delete_chunk(
    db: &Db,
    collection: &str,
    filter: &Document,
    chunk: &[Bson],
) -> Result<u64, DbError> {
    let native_collection = db.native_collection(collection);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut transaction = db.native().begin_transaction().await?;
        let transaction_db =
            db.native()
                .clone_with_consistency_selector(FirestoreConsistencySelector::Transaction(
                    transaction.transaction_id().clone(),
                ));
        let transaction_db = Db::new(transaction_db).with_namespace(db.namespace());

        let prep: Result<u64, DbError> = async {
            let docs = transaction_db.get_many_native(collection, chunk).await?;
            let mut deleted = 0_u64;
            for doc in docs {
                if crate::plan::matches(&doc, filter).map_err(|error| invalid(error.to_string()))? {
                    if let Some(id) = doc.get("_id") {
                        transaction.delete_by_id(
                            native_collection.as_str(),
                            document_id(id)?,
                            Some(FirestoreWritePrecondition::Exists(true)),
                        )?;
                        deleted += 1;
                    }
                }
            }
            if deleted > 0 {
                bump_catalog_revision(&mut transaction, &transaction_db, db, collection).await?;
            }
            Ok(deleted)
        }
        .await;
        let deleted = match prep {
            Ok(0) => {
                transaction.rollback().await.ok();
                return Ok(0);
            }
            Ok(deleted) => deleted,
            Err(error) => {
                transaction.rollback().await.ok();
                if is_contention(&error) {
                    backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        };
        match transaction.commit().await {
            Ok(_) => return Ok(deleted),
            Err(error) => {
                let error: DbError = error.into();
                if is_contention(&error) {
                    backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(DbError::Contention)
}

/// Run `update_many` outside an explicit caller transaction in bounded
/// `< 400`-write Firestore transactions.
async fn run_chunked_update_many(
    db: &Db,
    collection: &str,
    filter: &Document,
    update: &Document,
    upsert: bool,
) -> Result<WriteOutcome, DbError> {
    let candidates = db.query_native(collection, filter, None).await?;
    let mut ids = Vec::new();
    for document in candidates {
        if crate::plan::matches(&document, filter).map_err(|error| invalid(error.to_string()))? {
            if let Some(id) = document.get("_id") {
                ids.push(id.clone());
            }
        }
    }
    if ids.is_empty() {
        if upsert {
            return run_single_write(
                db,
                WriteOp::Update {
                    collection: collection.to_string(),
                    filter: filter.clone(),
                    update: update.clone(),
                    upsert: true,
                    many: false,
                },
            )
            .await;
        }
        return Ok(WriteOutcome::Updated(UpdateResult::default()));
    }

    let mut matched_count = 0_u64;
    let mut modified_count = 0_u64;
    for chunk in chunk_ids(&ids, MAX_WRITE_BATCH) {
        let result = update_chunk(db, collection, filter, update, chunk).await?;
        matched_count += result.matched_count;
        modified_count += result.modified_count;
    }
    Ok(WriteOutcome::Updated(UpdateResult {
        matched_count,
        modified_count,
    }))
}

async fn update_chunk(
    db: &Db,
    collection: &str,
    filter: &Document,
    update: &Document,
    chunk: &[Bson],
) -> Result<UpdateResult, DbError> {
    let native_collection = db.native_collection(collection);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut transaction = db.native().begin_transaction().await?;
        let transaction_db =
            db.native()
                .clone_with_consistency_selector(FirestoreConsistencySelector::Transaction(
                    transaction.transaction_id().clone(),
                ));
        let transaction_db = Db::new(transaction_db).with_namespace(db.namespace());
        let documents_path = transaction.get_documents_path().clone();

        let prep: Result<(u64, u64), DbError> = async {
            let docs = transaction_db.get_many_native(collection, chunk).await?;
            let mut matched_count = 0_u64;
            let mut modified_count = 0_u64;
            for doc in docs {
                if !crate::plan::matches(&doc, filter)
                    .map_err(|error| invalid(error.to_string()))?
                {
                    continue;
                }
                matched_count += 1;
                let mut next = doc.clone();
                crate::plan::change_with_insert(&mut next, update, false)
                    .map_err(|error| invalid(error.to_string()))?;
                if next != doc {
                    let id = next
                        .get("_id")
                        .ok_or_else(|| invalid("an updated document has no _id"))?;
                    let write = build_write(
                        &documents_path,
                        native_collection.as_str(),
                        &document_id(id)?,
                        &next,
                        Some(FirestoreWritePrecondition::Exists(true)),
                    )?;
                    transaction.add(write)?;
                    modified_count += 1;
                }
            }
            if modified_count > 0 {
                bump_catalog_revision(&mut transaction, &transaction_db, db, collection).await?;
            }
            Ok((matched_count, modified_count))
        }
        .await;
        let (matched_count, modified_count) = match prep {
            Ok((matched_count, 0)) => {
                transaction.rollback().await.ok();
                return Ok(UpdateResult {
                    matched_count,
                    modified_count: 0,
                });
            }
            Ok(counts) => counts,
            Err(error) => {
                transaction.rollback().await.ok();
                if is_contention(&error) {
                    backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        };
        match transaction.commit().await {
            Ok(_) => {
                return Ok(UpdateResult {
                    matched_count,
                    modified_count,
                });
            }
            Err(error) => {
                let error: DbError = error.into();
                if is_contention(&error) {
                    backoff(attempt).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(DbError::Contention)
}

async fn run_single_write(db: &Db, operation: WriteOp) -> Result<WriteOutcome, DbError> {
    for attempt in 1..=MAX_ATTEMPTS {
        let mut session = ClientSession::new(db.clone());
        session.start_transaction().await?;
        match session.write(operation.clone()).await {
            Ok(outcome @ WriteOutcome::Inserted(false)) => return Ok(outcome),
            Ok(outcome) => match session.commit_transaction().await {
                Ok(()) => return Ok(outcome),
                Err(error) if is_duplicate(&error) => return Err(error),
                Err(error) if is_contention(&error) => {
                    backoff(attempt).await;
                    continue;
                }
                Err(error) => return Err(error),
            },
            Err(error) if is_duplicate(&error) => return Err(error),
            Err(error) if is_contention(&error) => {
                backoff(attempt).await;
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    Err(DbError::Contention)
}

pub(crate) async fn run_write(db: &Db, operation: WriteOp) -> Result<WriteOutcome, DbError> {
    match operation {
        WriteOp::Delete {
            collection,
            filter,
            many: true,
        } => run_chunked_delete_many(db, &collection, &filter).await,
        WriteOp::Update {
            collection,
            filter,
            update,
            upsert,
            many: true,
        } => run_chunked_update_many(db, &collection, &filter, &update, upsert).await,
        other => run_single_write(db, other).await,
    }
}

#[derive(Debug)]
pub struct Tx {
    pub db: Db,
    pub session: ClientSession,
    pub(crate) plan: Option<Box<Plan>>,
}

impl Tx {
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
        match self
            .session
            .write(WriteOp::Insert {
                collection: collection.to_string(),
                documents: vec![document],
            })
            .await?
        {
            WriteOutcome::Inserted(inserted) => Ok(inserted),
            _ => unreachable!(),
        }
    }

    pub(crate) async fn insert_all(
        &mut self,
        collection: &str,
        documents: Vec<Document>,
    ) -> Result<bool, TxError> {
        if documents.is_empty() {
            return Ok(true);
        }
        if self.plan.is_some() {
            for document in documents {
                if !self.insert(collection, document).await? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        match self
            .session
            .write(WriteOp::Insert {
                collection: collection.to_string(),
                documents,
            })
            .await?
        {
            WriteOutcome::Inserted(inserted) => Ok(inserted),
            _ => unreachable!(),
        }
    }

    pub(crate) async fn find(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            let mut found = plan.list(&self.db, collection, &filter).await?;
            return Ok((!found.is_empty()).then(|| found.swap_remove(0)));
        }
        Ok(self
            .session
            .query(
                collection,
                &Query {
                    filter,
                    limit: Some(1),
                    ..Query::default()
                },
            )
            .await?
            .into_iter()
            .next())
    }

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
        Ok(self
            .session
            .query(
                collection,
                &Query {
                    filter,
                    limit: Some(limit),
                    ..Query::default()
                },
            )
            .await?)
    }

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
        Ok(self
            .session
            .query(
                collection,
                &Query {
                    filter,
                    sort: Some(sort),
                    limit: Some(limit),
                    ..Query::default()
                },
            )
            .await?)
    }

    pub(crate) async fn list(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Vec<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.list(&self.db, collection, &filter).await;
        }
        Ok(self
            .session
            .query(
                collection,
                &Query {
                    filter,
                    ..Query::default()
                },
            )
            .await?)
    }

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

    pub(crate) async fn list_projected(
        &mut self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Vec<Document>, TxError> {
        if let Some(plan) = &mut self.plan {
            return Ok(plan
                .list(&self.db, collection, &filter)
                .await?
                .into_iter()
                .map(|document| crate::db::project(document, &projection))
                .collect());
        }
        Ok(self
            .session
            .query(
                collection,
                &Query {
                    filter,
                    projection: Some(projection),
                    ..Query::default()
                },
            )
            .await?)
    }

    pub(crate) async fn count(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<u64, TxError> {
        Ok(self.list(collection, filter).await?.len() as u64)
    }

    pub(crate) async fn update(
        &mut self,
        collection: &str,
        id: impl Into<Bson>,
        update: Document,
    ) -> Result<bool, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.update(&self.db, collection, id.into(), &update).await;
        }
        match self
            .session
            .write(WriteOp::Update {
                collection: collection.to_string(),
                filter: doc! { "_id": id.into() },
                update,
                upsert: false,
                many: false,
            })
            .await?
        {
            WriteOutcome::Updated(result) => Ok(result.matched_count == 1),
            _ => unreachable!(),
        }
    }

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
        match self
            .session
            .write(WriteOp::Update {
                collection: collection.to_string(),
                filter,
                update,
                upsert: false,
                many: true,
            })
            .await?
        {
            WriteOutcome::Updated(result) => Ok(result.matched_count),
            _ => unreachable!(),
        }
    }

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
        match self
            .session
            .write(WriteOp::Delete {
                collection: collection.to_string(),
                filter,
                many: true,
            })
            .await?
        {
            WriteOutcome::Deleted(result) => Ok(result.deleted_count),
            _ => unreachable!(),
        }
    }

    pub(crate) async fn find_and_delete(
        &mut self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, TxError> {
        if self.plan.is_some() {
            let found = self.find(collection, filter).await?;
            if let Some(id) = found.as_ref().and_then(|found| found.get("_id")) {
                self.delete(collection, doc! { "_id": id }).await?;
            }
            return Ok(found);
        }
        match self
            .session
            .write(WriteOp::FindAndDelete {
                collection: collection.to_string(),
                filter,
                sort: None,
            })
            .await?
        {
            WriteOutcome::Document(document) => Ok(document),
            _ => unreachable!(),
        }
    }

    pub(crate) async fn put(
        &mut self,
        collection: &str,
        id: impl Into<Bson>,
        document: Document,
    ) -> Result<(), TxError> {
        if let Some(plan) = &mut self.plan {
            return plan
                .set(&self.db, collection, id.into(), Some(document))
                .await;
        }
        let id = id.into();
        match self
            .session
            .write(WriteOp::Replace {
                collection: collection.to_string(),
                filter: doc! { "_id": id },
                replacement: document,
                upsert: true,
            })
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if crate::error::is_duplicate(&error) => Err(TxError::Raced),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn touch(&mut self, collection: &str, id: impl Into<Bson>) -> Result<bool, TxError> {
        if let Some(plan) = &mut self.plan {
            return plan.touch(&self.db, collection, id.into()).await;
        }
        self.update(collection, id, doc! { "$inc": { "rev": 1_i64 } })
            .await
    }

    pub async fn lock(&mut self, name: &str) -> Result<(), TxError> {
        if self.plan.is_some() {
            self.touch(LOCKS, name).await?;
            return Ok(());
        }
        match self
            .session
            .write(WriteOp::Update {
                collection: LOCKS.to_string(),
                filter: doc! { "_id": name },
                update: doc! { "$inc": { "rev": 1_i64 } },
                upsert: true,
                many: false,
            })
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if crate::error::is_duplicate(&error) => Err(TxError::Raced),
            Err(error) => Err(error.into()),
        }
    }
}

#[derive(Debug)]
pub struct Attempts {
    tx: Tx,
    made: u32,
}

impl Attempts {
    pub async fn new(db: &Db) -> Result<Self, Error> {
        Ok(Self {
            tx: Tx {
                db: db.clone(),
                session: ClientSession::new(db.clone()),
                plan: None,
            },
            made: 0,
        })
    }

    pub async fn begin(&mut self) -> Result<&mut Tx, Error> {
        self.made += 1;
        self.tx
            .session
            .start_transaction()
            .await
            .map_err(db_error)?;
        Ok(&mut self.tx)
    }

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
        if let Err(error) = self.tx.session.abort_transaction().await {
            tracing::debug!(%error, "aborting a transaction");
        }
    }

    async fn retry(&mut self, error: TxError) -> Result<(), Error> {
        match error {
            TxError::Answer(error) => return Err(error),
            TxError::Raced => {}
            TxError::Driver(error) if is_contention(&error) => {}
            TxError::Driver(error) => return Err(db_error(error)),
        }
        if self.made >= MAX_ATTEMPTS {
            return Err(Error::Database(format!(
                "a transaction still conflicted after {MAX_ATTEMPTS} attempts"
            )));
        }
        tracing::debug!(attempt = self.made, "transaction conflict, trying again");
        backoff(self.made).await;
        Ok(())
    }

    async fn commit(&mut self) -> Result<(), DbError> {
        self.tx.session.commit_transaction().await
    }
}

pub(crate) async fn backoff(attempt: u32) {
    let ceiling = (20_000_u64 << attempt.min(7)).min(2_000_000);
    tokio::time::sleep(Duration::from_micros(OsRng.next_u64() % ceiling)).await;
}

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

#[cfg(test)]
mod tests {
    use bson::doc;

    use super::{insert_versioned, sort_documents, CollectionState, SessionState, Versioned};

    #[test]
    fn recreating_a_deleted_document_keeps_its_base_version() {
        let id = bson::Bson::from("unique");
        let before = doc! { "_id": "unique", "owner": "before" };
        let after = doc! { "_id": "unique", "owner": "after" };
        let mut state = SessionState::default();
        state.collections.insert(
            "unique".into(),
            CollectionState {
                documents: [(
                    crate::db::document_id(&id).unwrap(),
                    Versioned {
                        base: Some(before.clone()),
                        base_update_time: None,
                        current: None,
                    },
                )]
                .into_iter()
                .collect(),
                scanned_catalog_rev: None,
                scanned_catalog_update_time: None,
            },
        );
        insert_versioned(&mut state, "unique", &id, after.clone()).unwrap();
        let versioned = state.collections["unique"]
            .documents
            .values()
            .next()
            .unwrap();
        assert_eq!(versioned.base, Some(before));
        assert_eq!(versioned.current, Some(after));
    }

    #[test]
    fn an_upsert_does_not_replace_a_live_document_that_did_not_match() {
        let id = bson::Bson::from("lease");
        let live = doc! { "_id": "lease", "holder": "current" };
        let mut state = SessionState::default();
        state.collections.insert(
            "leases".into(),
            CollectionState {
                documents: [(
                    crate::db::document_id(&id).unwrap(),
                    Versioned {
                        base: Some(live.clone()),
                        base_update_time: None,
                        current: Some(live.clone()),
                    },
                )]
                .into_iter()
                .collect(),
                scanned_catalog_rev: None,
                scanned_catalog_update_time: None,
            },
        );
        let error = insert_versioned(
            &mut state,
            "leases",
            &id,
            doc! { "_id": "lease", "holder": "other" },
        )
        .unwrap_err();
        assert!(crate::error::is_duplicate(&error));
        let versioned = state.collections["leases"]
            .documents
            .values()
            .next()
            .unwrap();
        assert_eq!(versioned.current, Some(live));
    }

    #[test]
    fn int32_sort_directions_are_honored() {
        let mut documents = vec![
            ("a".into(), doc! { "_id": "a", "created_at": 1_i64 }),
            ("b".into(), doc! { "_id": "b", "created_at": 3_i64 }),
            ("c".into(), doc! { "_id": "c", "created_at": 2_i64 }),
        ];
        sort_documents(&mut documents, Some(&doc! { "created_at": -1 })).unwrap();
        let ordered: Vec<_> = documents
            .into_iter()
            .map(|(_, document)| document.get_i64("created_at").unwrap())
            .collect();
        assert_eq!(ordered, [3, 2, 1]);
    }

    #[test]
    fn chunk_ids_bounds_large_delete_and_update_batches_below_firestore_500_limit() {
        use super::{chunk_ids, MAX_WRITE_BATCH};

        const FIRESTORE_TX_LIMIT: usize = 500;
        let ids: Vec<bson::Bson> = (0..1_055)
            .map(|i| bson::Bson::String(format!("doc-{i}")))
            .collect();

        let chunks = chunk_ids(&ids, MAX_WRITE_BATCH);
        assert_eq!(chunks.len(), 4);
        assert_eq!(
            chunks.iter().map(|c| c.len()).collect::<Vec<_>>(),
            vec![350, 350, 350, 5]
        );
        for chunk in &chunks {
            // Each chunk adds at most 1 `_hekate_collection_revisions` write.
            assert!(
                chunk.len() + 1 < FIRESTORE_TX_LIMIT,
                "chunk write count {} must stay below {FIRESTORE_TX_LIMIT}",
                chunk.len() + 1
            );
        }

        // Simulate chunked update_many & delete_many over 1,055 docs.
        let mut store: std::collections::HashMap<String, bson::Document> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let key = id.as_str().unwrap().to_string();
                (key, doc! { "_id": id, "expired": true, "idx": i as i64 })
            })
            .collect();

        // Chunked update_many: mark all 1,055 docs processed.
        let mut updated = 0usize;
        for chunk in chunk_ids(&ids, MAX_WRITE_BATCH) {
            assert!(chunk.len() <= MAX_WRITE_BATCH);
            for id in chunk {
                let doc = store.get_mut(id.as_str().unwrap()).unwrap();
                crate::plan::change_with_insert(doc, &doc! { "$set": { "marked": true } }, false)
                    .unwrap();
                updated += 1;
            }
        }
        assert_eq!(updated, 1_055);
        assert!(store
            .values()
            .all(|d| d.get_bool("marked").unwrap_or(false)));

        // Chunked delete_many: purge all 1,055 docs.
        let mut deleted = 0usize;
        for chunk in chunk_ids(&ids, MAX_WRITE_BATCH) {
            assert!(chunk.len() <= MAX_WRITE_BATCH);
            for id in chunk {
                if store.remove(id.as_str().unwrap()).is_some() {
                    deleted += 1;
                }
            }
        }
        assert_eq!(deleted, 1_055);
        assert!(store.is_empty());

        // Oversized caller-requested chunk size is still clamped to MAX_WRITE_BATCH.
        let clamped = chunk_ids(&ids, 999);
        assert!(clamped.iter().all(|c| c.len() <= MAX_WRITE_BATCH));
    }

    #[test]
    fn sort_documents_orders_binary_uuids_and_groups_duplicates() {
        use std::cmp::Ordering;

        use crate::value::uuid as bson_uuid;
        use bson::Bson;
        use uuid::Uuid;

        let s1 = Uuid::from_u128(1);
        let s2 = Uuid::from_u128(2);
        let s3 = Uuid::from_u128(3);

        // Interleave two documents for s1 around s2 and s3 with arbitrary doc keys.
        let mut rows = vec![
            (
                "doc_a".to_string(),
                doc! { "client_id": "app-a", "session_id": bson_uuid(s1) },
            ),
            (
                "doc_b".to_string(),
                doc! { "client_id": "app-a", "session_id": bson_uuid(s3) },
            ),
            (
                "doc_c".to_string(),
                doc! { "client_id": "app-a", "session_id": bson_uuid(s2) },
            ),
            (
                "doc_d".to_string(),
                doc! { "client_id": "app-a", "session_id": bson_uuid(s1) },
            ),
        ];

        sort_documents(&mut rows, Some(&doc! { "client_id": 1, "session_id": 1 })).unwrap();

        let ordered: Vec<Vec<u8>> = rows
            .iter()
            .map(|(_, d)| match d.get("session_id").unwrap() {
                Bson::Binary(bin) => bin.bytes.clone(),
                other => panic!("unexpected bson: {other:?}"),
            })
            .collect();
        assert_eq!(
            ordered,
            vec![
                s1.as_bytes().to_vec(),
                s1.as_bytes().to_vec(),
                s2.as_bytes().to_vec(),
                s3.as_bytes().to_vec(),
            ]
        );

        // Also verify $gt / $lt on Bson::Binary works cleanly.
        assert_eq!(
            crate::plan::order(&bson_uuid(s1), &bson_uuid(s2)),
            Some(Ordering::Less)
        );
        assert_eq!(
            crate::plan::order(&bson_uuid(s2), &bson_uuid(s2)),
            Some(Ordering::Equal)
        );
        assert_eq!(
            crate::plan::order(&bson_uuid(s3), &bson_uuid(s2)),
            Some(Ordering::Greater)
        );
    }
}
