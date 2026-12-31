use std::collections::{BTreeSet, HashMap, HashSet};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bson::spec::BinarySubtype;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use firestore::errors::FirestoreError;
use firestore::gcloud_sdk::google::firestore::v1::document_transform::{
    field_transform, FieldTransform,
};
use firestore::gcloud_sdk::google::firestore::v1::precondition::ConditionType;
use firestore::gcloud_sdk::google::firestore::v1::value::ValueType;
use firestore::gcloud_sdk::google::firestore::v1::{
    write, ArrayValue, Document as ProtoDocument, DocumentMask, Precondition as ProtoPrecondition,
    Value as ProtoValue, Write as ProtoWrite,
};
use firestore::gcloud_sdk::prost_types::Timestamp as ProtoTimestamp;
use firestore::{
    FirestoreDb, FirestoreDocument, FirestoreQueryCollection, FirestoreQueryFilter,
    FirestoreQueryFilterCompare, FirestoreQueryFilterComposite,
    FirestoreQueryFilterCompositeOperator, FirestoreQueryParams, FirestoreValue,
    FirestoreWritePrecondition,
};
use futures_util::{StreamExt, TryStreamExt};
use hekatekey_core::Error;
use serde::de::DeserializeOwned;
#[cfg(test)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::collection::Collection;
pub(crate) use crate::error::{db_error, is_contention, is_duplicate};
use crate::error::{invalid, DbError};
use crate::tx::ClientSession;
use crate::value::IN;

pub(crate) const CATALOG: &str = "_hekate_collection_revisions";

/// Firestore limits indexed string/byte field values to 1,500 bytes; keep
/// promoted values comfortably below that ceiling.
pub(crate) const MAX_INDEXED_STRING_BYTES: usize = 1400;
pub(crate) const MAX_INDEXED_BYTES: usize = 1400;

/// Cap promoted array length so documents never approach Firestore's per-doc
/// index entry limit.
pub(crate) const MAX_INDEXED_ARRAY_LEN: usize = 256;

/// Batch size for Firestore `batchGet` document lookups.
const BATCH_GET_CHUNK: usize = 100;

/// Top-level array fields queried by element membership (`ARRAY_CONTAINS`).
const ARRAY_INDEXED_FIELDS: [&str; 2] = ["redirect_origins", "web_origins"];

/// High-cardinality fields prioritized when choosing a single-field predicate
/// for `StructuredQuery` pushdown (avoiding composite index requirements).
const HIGH_SELECTIVITY_FIELDS: [&str; 32] = [
    "org_id",
    "user_id",
    "client_id",
    "session_id",
    "family_id",
    "group_id",
    "holder_id",
    "stream_id",
    "parent_jti",
    "entity_id",
    "invitation_id",
    "reset_id",
    "challenge_id",
    "token_id",
    "agent_id",
    "approval_id",
    "link_id",
    "epoch",
    "component_id",
    "sp_id",
    "provider_id",
    "web_origins",
    "redirect_origins",
    "doc_email_lower",
    "match_key",
    "slug",
    "scope",
    "jti",
    "event_id",
    "id",
    "external_id",
    "import_org_id",
];

#[derive(Clone)]
pub struct Db {
    native: FirestoreDb,
    namespace: String,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("database", &self.native.get_database_path())
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    db: Db,
}

impl Client {
    pub async fn start_session(&self) -> Result<ClientSession, DbError> {
        Ok(ClientSession::new(self.db.clone()))
    }

    pub fn database(&self, _name: &str) -> Database {
        Database {
            db: self.db.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Database {
    db: Db,
}

impl Database {
    pub async fn create_collection(&self, _name: &str) -> Result<(), DbError> {
        Ok(())
    }

    pub async fn run_command(&self, _command: Document) -> Result<Document, DbError> {
        self.db.native.ping().await?;
        Ok(doc! { "ok": 1_i32 })
    }

    pub async fn drop(self) -> Result<(), DbError> {
        let mut collections = crate::schema::all_collections();
        collections.push(CATALOG);
        futures_util::stream::iter(collections)
            .map(|collection| async {
                let raw_docs = self.db.list_raw_native(collection).await?;
                let native_collection = self.db.native_collection(collection);
                for raw in raw_docs {
                    if let Some(doc_id) = raw.name.rsplit('/').next() {
                        self.db
                            .native
                            .fluent()
                            .delete()
                            .from(native_collection.as_str())
                            .document_id(doc_id)
                            .execute()
                            .await?;
                    }
                }
                Ok::<_, DbError>(())
            })
            .buffer_unordered(16)
            .try_collect::<Vec<_>>()
            .await?;
        Ok(())
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredDocument {
    pub(crate) payload: String,
}

/// Execution plan for translating a BSON filter into native Firestore reads.
#[derive(Debug)]
pub(crate) enum NativeQueryPlan {
    /// Statically empty (for example `$in: []` or `limit: 0`).
    Empty,
    /// Single-document point read by `_id`.
    GetOne { id: Bson },
    /// Multi-document point read by `_id: { "$in": [...] }`.
    GetMany { ids: Vec<Bson> },
    /// One or more single-field `StructuredQuery` requests (or a single
    /// unfiltered scan when no single-field predicate is pushable).
    Structured {
        queries: Vec<FirestoreQueryParams>,
        /// `true` when every predicate in the input filter is enforced by a
        /// single Firestore `StructuredQuery` (so `limit` can be pushed down).
        exact: bool,
    },
}

impl Db {
    pub(crate) fn new(native: FirestoreDb) -> Self {
        Self {
            native,
            namespace: String::new(),
        }
    }

    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }

    pub(crate) fn native_collection(&self, collection: &str) -> String {
        format!("{}{collection}", self.namespace)
    }

    pub(crate) fn native(&self) -> &FirestoreDb {
        &self.native
    }

    pub fn client(&self) -> Client {
        Client { db: self.clone() }
    }

    pub fn database(&self) -> Database {
        Database { db: self.clone() }
    }

    pub fn collection<T: Send + Sync>(&self, name: &str) -> Collection<T> {
        Collection::new(self.clone(), name)
    }

    pub async fn authorizing_read<T>(
        &self,
        collection: &str,
        id: impl Into<Bson>,
    ) -> Result<Option<T>, Error>
    where
        T: DeserializeOwned + Send + Sync,
    {
        let found = self
            .get_native(collection, &id.into())
            .await
            .map_err(db_error)?;
        found
            .map(|document| {
                bson::deserialize_from_document(document).map_err(|error| {
                    Error::Database(format!("decoding a stored document: {error}"))
                })
            })
            .transpose()
    }

    pub(crate) async fn authorizing_read_projected(
        &self,
        collection: &str,
        id: impl Into<Bson>,
        projection: Document,
    ) -> Result<Option<Document>, Error> {
        let found = self
            .get_native(collection, &id.into())
            .await
            .map_err(db_error)?;
        Ok(found.map(|document| project(document, &projection)))
    }

    pub async fn read(
        &self,
        collection: &str,
        filter: Document,
    ) -> Result<Option<Document>, Error> {
        if filter.len() == 1 {
            if let Some(id) = filter.get("_id") {
                if !is_operator_document(id) {
                    return self.get_native(collection, id).await.map_err(db_error);
                }
            }
        }
        let documents = self
            .query_native(collection, &filter, Some(1))
            .await
            .map_err(db_error)?;
        for document in documents {
            if crate::plan::matches(&document, &filter)? {
                return Ok(Some(document));
            }
        }
        Ok(None)
    }

    pub(crate) async fn read_projected(
        &self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Option<Document>, Error> {
        Ok(self
            .read(collection, filter)
            .await?
            .map(|document| project(document, &projection)))
    }

    pub(crate) async fn list(
        &self,
        collection: &str,
        filter: Document,
    ) -> Result<Vec<Document>, Error> {
        let documents = self
            .query_native(collection, &filter, None)
            .await
            .map_err(db_error)?;
        documents
            .into_iter()
            .filter_map(|document| match crate::plan::matches(&document, &filter) {
                Ok(true) => Some(Ok(document)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    pub(crate) async fn list_projected(
        &self,
        collection: &str,
        filter: Document,
        projection: Document,
    ) -> Result<Vec<Document>, Error> {
        Ok(self
            .list(collection, filter)
            .await?
            .into_iter()
            .map(|document| project(document, &projection))
            .collect())
    }

    pub(crate) async fn get_native_raw(
        &self,
        collection: &str,
        id: &Bson,
    ) -> Result<Option<FirestoreDocument>, DbError> {
        let id = document_id(id)?;
        let stored = self
            .native
            .fluent()
            .select()
            .by_id_in(self.native_collection(collection))
            .one(id)
            .await?;
        Ok(stored)
    }

    pub(crate) async fn get_native_versioned(
        &self,
        collection: &str,
        id: &Bson,
    ) -> Result<Option<(Document, Option<ProtoTimestamp>)>, DbError> {
        let Some(raw) = self.get_native_raw(collection, id).await? else {
            return Ok(None);
        };
        let doc = decode_native_document(&raw)?;
        Ok(Some((doc, raw.update_time)))
    }

    pub(crate) async fn get_native(
        &self,
        collection: &str,
        id: &Bson,
    ) -> Result<Option<Document>, DbError> {
        self.get_native_raw(collection, id)
            .await?
            .as_ref()
            .map(decode_native_document)
            .transpose()
    }

    pub(crate) async fn get_many_native_versioned(
        &self,
        collection: &str,
        ids: &[Bson],
    ) -> Result<Vec<(Document, Option<ProtoTimestamp>)>, DbError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let native_collection = self.native_collection(collection);
        let mut seen = HashSet::with_capacity(ids.len());
        let mut doc_ids = Vec::with_capacity(ids.len());
        for id in ids {
            let encoded = document_id(id)?;
            if seen.insert(encoded.clone()) {
                doc_ids.push(encoded);
            }
        }
        let mut results = Vec::with_capacity(doc_ids.len());
        for chunk in doc_ids.chunks(BATCH_GET_CHUNK) {
            let mut stream = self
                .native
                .fluent()
                .select()
                .by_id_in(native_collection.as_str())
                .batch_with_errors(chunk.iter().map(String::as_str))
                .await?;
            while let Some(item) = stream.try_next().await? {
                if let (_, Some(raw)) = item {
                    let doc = decode_native_document(&raw)?;
                    results.push((doc, raw.update_time));
                }
            }
        }
        Ok(results)
    }

    pub(crate) async fn get_many_native(
        &self,
        collection: &str,
        ids: &[Bson],
    ) -> Result<Vec<Document>, DbError> {
        Ok(self
            .get_many_native_versioned(collection, ids)
            .await?
            .into_iter()
            .map(|(doc, _)| doc)
            .collect())
    }

    pub(crate) async fn query_native_versioned(
        &self,
        collection: &str,
        filter: &Document,
        pushdown_limit: Option<usize>,
    ) -> Result<Vec<(Document, Option<ProtoTimestamp>)>, DbError> {
        let native_collection = self.native_collection(collection);
        match plan_native_query(&native_collection, filter, pushdown_limit) {
            NativeQueryPlan::Empty => Ok(Vec::new()),
            NativeQueryPlan::GetOne { id } => Ok(self
                .get_native_versioned(collection, &id)
                .await?
                .into_iter()
                .collect()),
            NativeQueryPlan::GetMany { ids } => {
                self.get_many_native_versioned(collection, &ids).await
            }
            NativeQueryPlan::Structured { queries, .. } => {
                if queries.len() == 1 {
                    let params = queries.into_iter().next().expect("single query");
                    let raw_docs = run_query_params(&self.native, params).await?;
                    return raw_docs
                        .into_iter()
                        .map(|raw| Ok((decode_native_document(&raw)?, raw.update_time)))
                        .collect();
                }
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for params in queries {
                    let raw_docs = run_query_params(&self.native, params).await?;
                    for raw in raw_docs {
                        if seen.insert(raw.name.clone()) {
                            let doc = decode_native_document(&raw)?;
                            out.push((doc, raw.update_time));
                        }
                    }
                }
                Ok(out)
            }
        }
    }

    /// Fetch candidate documents for `filter` using point reads or single-field
    /// `StructuredQuery` pushdown. Callers must still apply `plan::matches`
    /// unless they verify `plan_native_query`'s `exact` flag.
    pub(crate) async fn query_native(
        &self,
        collection: &str,
        filter: &Document,
        pushdown_limit: Option<usize>,
    ) -> Result<Vec<Document>, DbError> {
        Ok(self
            .query_native_versioned(collection, filter, pushdown_limit)
            .await?
            .into_iter()
            .map(|(doc, _)| doc)
            .collect())
    }

    pub(crate) async fn list_raw_native(
        &self,
        collection: &str,
    ) -> Result<Vec<FirestoreDocument>, DbError> {
        let params = FirestoreQueryParams::new(FirestoreQueryCollection::Single(
            self.native_collection(collection),
        ));
        run_query_params(&self.native, params).await
    }
}

pub(crate) fn is_array_indexed_field(name: &str) -> bool {
    ARRAY_INDEXED_FIELDS.contains(&name)
}

pub(crate) fn bson_datetime_to_timestamp(dt: bson::DateTime) -> ProtoTimestamp {
    let millis = dt.timestamp_millis();
    let seconds = millis.div_euclid(1_000);
    let nanos = (millis.rem_euclid(1_000) * 1_000_000) as i32;
    ProtoTimestamp { seconds, nanos }
}

fn is_promotable_field_name(name: &str) -> bool {
    !name.is_empty()
        && name != "_id"
        && name != "payload"
        && !name.contains('.')
        && !(name.starts_with("__") && name.ends_with("__"))
}

pub(crate) fn bson_to_firestore_scalar(value: &Bson) -> Option<ProtoValue> {
    let value_type = match value {
        Bson::Boolean(flag) => ValueType::BooleanValue(*flag),
        Bson::Int32(number) => ValueType::IntegerValue(i64::from(*number)),
        Bson::Int64(number) => ValueType::IntegerValue(*number),
        Bson::DateTime(dt) => ValueType::TimestampValue(bson_datetime_to_timestamp(*dt)),
        Bson::String(text) if text.len() <= MAX_INDEXED_STRING_BYTES => {
            ValueType::StringValue(text.clone())
        }
        Bson::Binary(binary)
            if matches!(binary.subtype, BinarySubtype::Uuid | BinarySubtype::Generic)
                && binary.bytes.len() <= MAX_INDEXED_BYTES =>
        {
            ValueType::BytesValue(binary.bytes.clone())
        }
        _ => return None,
    };
    Some(ProtoValue {
        value_type: Some(value_type),
    })
}

/// Encode `document` into Firestore top-level fields:
/// - `payload`: lossless base64-encoded BSON (authoritative source of truth on read).
/// - `ttl`: native Firestore `TimestampValue` whenever `ttl` (or `expires_at` if
///   `ttl` is absent) is a BSON `DateTime`, enabling native Firestore TTL reaping.
/// - Top-level scalar/UUID/origin-array fields for single-field `StructuredQuery`
///   pushdown without composite index requirements.
pub(crate) fn encode_native_fields(
    document: &Document,
) -> Result<HashMap<String, ProtoValue>, DbError> {
    let mut fields = HashMap::with_capacity(document.len().saturating_add(1));
    fields.insert(
        "payload".to_string(),
        ProtoValue {
            value_type: Some(ValueType::StringValue(encode_document(document)?)),
        },
    );
    let mut has_ttl = false;
    for (name, value) in document {
        if !is_promotable_field_name(name) {
            continue;
        }
        if name == "ttl" {
            if let Bson::DateTime(dt) = value {
                fields.insert(
                    "ttl".to_string(),
                    ProtoValue {
                        value_type: Some(ValueType::TimestampValue(bson_datetime_to_timestamp(
                            *dt,
                        ))),
                    },
                );
                has_ttl = true;
            }
            continue;
        }
        if is_array_indexed_field(name) {
            if let Bson::Array(items) = value {
                if items.len() <= MAX_INDEXED_ARRAY_LEN {
                    let mut values = Vec::with_capacity(items.len());
                    let mut all_ok = true;
                    for item in items {
                        if let Some(fv) = bson_to_firestore_scalar(item) {
                            values.push(fv);
                        } else {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok {
                        fields.insert(
                            name.clone(),
                            ProtoValue {
                                value_type: Some(ValueType::ArrayValue(ArrayValue { values })),
                            },
                        );
                    }
                }
            }
            continue;
        }
        if let Some(fv) = bson_to_firestore_scalar(value) {
            fields.insert(name.clone(), fv);
        }
    }
    if !has_ttl {
        if let Some(Bson::DateTime(dt)) = document.get("expires_at") {
            fields.insert(
                "ttl".to_string(),
                ProtoValue {
                    value_type: Some(ValueType::TimestampValue(bson_datetime_to_timestamp(*dt))),
                },
            );
        }
    }
    Ok(fields)
}

async fn run_query_params(
    native: &FirestoreDb,
    params: FirestoreQueryParams,
) -> Result<Vec<FirestoreDocument>, DbError> {
    let mut builder = native.fluent().select().from(params.collection_id);
    if let Some(limit) = params.limit {
        builder = builder.limit(limit);
    }
    if let Some(filter) = params.filter {
        builder = builder.filter(move |_| Some(filter.clone()));
    }
    Ok(builder.query().await?)
}

/// Wrapper implementing `TryInto<Write, Error = FirestoreError>` for
/// `FirestoreTransactionOps::add`.
pub(crate) struct RawWrite(ProtoWrite);

impl TryFrom<RawWrite> for ProtoWrite {
    type Error = FirestoreError;

    fn try_from(value: RawWrite) -> Result<Self, Self::Error> {
        Ok(value.0)
    }
}

/// Build a native Firestore `Write` carrying `payload` and promoted fields.
pub(crate) fn build_write(
    documents_path: &str,
    native_collection: &str,
    doc_id: &str,
    document: &Document,
    precondition: Option<FirestoreWritePrecondition>,
) -> Result<RawWrite, DbError> {
    let current_document = precondition.map(TryInto::try_into).transpose()?;
    build_write_raw_precondition(
        documents_path,
        native_collection,
        doc_id,
        document,
        current_document,
    )
}

pub(crate) fn build_write_raw_precondition(
    documents_path: &str,
    native_collection: &str,
    doc_id: &str,
    document: &Document,
    precondition: Option<ProtoPrecondition>,
) -> Result<RawWrite, DbError> {
    let fields = encode_native_fields(document)?;
    let name = format!("{documents_path}/{native_collection}/{doc_id}");
    Ok(RawWrite(ProtoWrite {
        update_mask: None,
        update_transforms: Vec::new(),
        current_document: precondition,
        operation: Some(write::Operation::Update(ProtoDocument {
            name,
            fields,
            create_time: None,
            update_time: None,
        })),
    }))
}

pub(crate) fn build_delete_raw_precondition(
    documents_path: &str,
    native_collection: &str,
    doc_id: &str,
    precondition: Option<ProtoPrecondition>,
) -> RawWrite {
    let name = format!("{documents_path}/{native_collection}/{doc_id}");
    RawWrite(ProtoWrite {
        update_mask: None,
        update_transforms: Vec::new(),
        current_document: precondition,
        operation: Some(write::Operation::Delete(name)),
    })
}

pub(crate) fn build_catalog_increment_write(
    documents_path: &str,
    native_catalog: &str,
    catalog_doc_id: &str,
    precondition: Option<ProtoPrecondition>,
) -> RawWrite {
    let name = format!("{documents_path}/{native_catalog}/{catalog_doc_id}");
    RawWrite(ProtoWrite {
        update_mask: Some(DocumentMask {
            field_paths: Vec::new(),
        }),
        update_transforms: vec![FieldTransform {
            field_path: "revision".to_string(),
            transform_type: Some(field_transform::TransformType::Increment(ProtoValue {
                value_type: Some(ValueType::IntegerValue(1)),
            })),
        }],
        current_document: precondition,
        operation: Some(write::Operation::Update(ProtoDocument {
            name,
            fields: HashMap::new(),
            create_time: None,
            update_time: None,
        })),
    })
}

pub(crate) fn precondition_exists(exists: bool) -> ProtoPrecondition {
    ProtoPrecondition {
        condition_type: Some(ConditionType::Exists(exists)),
    }
}

pub(crate) fn precondition_update_time(ts: ProtoTimestamp) -> ProtoPrecondition {
    ProtoPrecondition {
        condition_type: Some(ConditionType::UpdateTime(ts)),
    }
}

/// Read a collection's catalog `(revision, update_time)` directly from its raw
/// Firestore fields without requiring a BSON `payload`.
pub(crate) fn catalog_state_from_raw(
    raw: Option<&FirestoreDocument>,
) -> (i64, Option<ProtoTimestamp>) {
    let Some(raw) = raw else {
        return (0, None);
    };
    let rev = match raw
        .fields
        .get("revision")
        .and_then(|v| v.value_type.as_ref())
    {
        Some(ValueType::IntegerValue(n)) => *n,
        _ => decode_native_document(raw)
            .ok()
            .and_then(|d| d.get_i64("revision").ok())
            .unwrap_or(0),
    };
    (rev, raw.update_time)
}

/// Decode a stored Firestore document from its authoritative `payload` field.
/// Compatible with both schema v24 documents (payload-only) and v25+ documents.
pub(crate) fn decode_native_document(document: &FirestoreDocument) -> Result<Document, DbError> {
    let payload = match document
        .fields
        .get("payload")
        .and_then(|value| value.value_type.as_ref())
    {
        Some(ValueType::StringValue(payload)) => payload,
        _ => return Err(invalid("a stored document has no payload")),
    };
    decode_payload(payload)
}

fn is_operator_document(value: &Bson) -> bool {
    matches!(value, Bson::Document(doc) if doc.keys().any(|k| k.starts_with('$')))
}

#[derive(Debug)]
enum CandidateKind {
    Single(FirestoreQueryFilter),
    ChunkedIn {
        field: String,
        array_field: bool,
        values: Vec<ProtoValue>,
    },
}

#[derive(Debug)]
struct PushdownCandidate {
    priority: u8,
    covers_all_ops_on_field: bool,
    kind: CandidateKind,
}

fn flatten_and<'a>(filter: &'a Document, terms: &mut Vec<(&'a str, &'a Bson)>) -> bool {
    let mut has_unpushed = false;
    for (name, value) in filter {
        if name == "$and" {
            if let Bson::Array(clauses) = value {
                for clause in clauses {
                    if let Some(sub) = clause.as_document() {
                        has_unpushed |= flatten_and(sub, terms);
                    } else {
                        has_unpushed = true;
                    }
                }
            } else {
                has_unpushed = true;
            }
        } else {
            terms.push((name.as_str(), value));
        }
    }
    has_unpushed
}

fn field_selectivity(name: &str) -> u8 {
    if HIGH_SELECTIVITY_FIELDS.contains(&name) {
        100
    } else if matches!(name, "ttl" | "expires_at" | "due") {
        90
    } else {
        60
    }
}

fn build_field_candidate(name: &str, wanted: &Bson) -> Result<Option<PushdownCandidate>, ()> {
    if !is_promotable_field_name(name) || name.starts_with('$') {
        return Ok(None);
    }
    let array_field = is_array_indexed_field(name);
    let base_priority = field_selectivity(name);

    if let Bson::Document(ops) = wanted {
        if ops.keys().any(|k| k.starts_with('$')) {
            let mut single_filters = Vec::new();
            let mut chunked_in: Option<Vec<ProtoValue>> = None;
            let mut covers_all = true;
            let mut has_eq = false;

            for (op, operand) in ops {
                match op.as_str() {
                    "$eq" => {
                        if let Some(fv) = bson_to_firestore_scalar(operand) {
                            let cmp = if array_field {
                                FirestoreQueryFilterCompare::ArrayContains(
                                    name.to_string(),
                                    FirestoreValue::from(fv),
                                )
                            } else {
                                FirestoreQueryFilterCompare::Equal(
                                    name.to_string(),
                                    FirestoreValue::from(fv),
                                )
                            };
                            single_filters.push(FirestoreQueryFilter::Compare(Some(cmp)));
                            has_eq = true;
                        } else {
                            covers_all = false;
                        }
                    }
                    "$in" => {
                        let Some(items) = operand.as_array() else {
                            covers_all = false;
                            continue;
                        };
                        if items.is_empty() {
                            return Err(());
                        }
                        let mut encoded = Vec::with_capacity(items.len());
                        let mut all_convertible = true;
                        for item in items {
                            if let Some(fv) = bson_to_firestore_scalar(item) {
                                encoded.push(fv);
                            } else {
                                all_convertible = false;
                                break;
                            }
                        }
                        if all_convertible {
                            chunked_in = Some(encoded);
                        } else {
                            covers_all = false;
                        }
                    }
                    "$lt" | "$lte" | "$gt" | "$gte" if !array_field => {
                        if let Some(fv) = bson_to_firestore_scalar(operand) {
                            let fval = FirestoreValue::from(fv);
                            let cmp = match op.as_str() {
                                "$lt" => {
                                    FirestoreQueryFilterCompare::LessThan(name.to_string(), fval)
                                }
                                "$lte" => FirestoreQueryFilterCompare::LessThanOrEqual(
                                    name.to_string(),
                                    fval,
                                ),
                                "$gt" => {
                                    FirestoreQueryFilterCompare::GreaterThan(name.to_string(), fval)
                                }
                                "$gte" => FirestoreQueryFilterCompare::GreaterThanOrEqual(
                                    name.to_string(),
                                    fval,
                                ),
                                _ => unreachable!(),
                            };
                            single_filters.push(FirestoreQueryFilter::Compare(Some(cmp)));
                        } else {
                            covers_all = false;
                        }
                    }
                    _ => {
                        covers_all = false;
                    }
                }
            }

            if let Some(values) = chunked_in {
                if single_filters.is_empty() {
                    let priority = if base_priority >= 100 { 80 } else { 50 };
                    return Ok(Some(PushdownCandidate {
                        priority,
                        covers_all_ops_on_field: covers_all,
                        kind: CandidateKind::ChunkedIn {
                            field: name.to_string(),
                            array_field,
                            values,
                        },
                    }));
                }
                covers_all = false;
            }

            if single_filters.is_empty() {
                return Ok(None);
            }
            let filter = if single_filters.len() == 1 {
                single_filters.pop().expect("one filter")
            } else {
                FirestoreQueryFilter::Composite(FirestoreQueryFilterComposite::new(
                    single_filters,
                    FirestoreQueryFilterCompositeOperator::And,
                ))
            };
            let priority = if has_eq {
                base_priority
            } else if matches!(name, "ttl" | "expires_at" | "due") {
                90
            } else {
                40
            };
            return Ok(Some(PushdownCandidate {
                priority,
                covers_all_ops_on_field: covers_all,
                kind: CandidateKind::Single(filter),
            }));
        }
    }

    let Some(fv) = bson_to_firestore_scalar(wanted) else {
        return Ok(None);
    };
    let cmp = if array_field {
        FirestoreQueryFilterCompare::ArrayContains(name.to_string(), FirestoreValue::from(fv))
    } else {
        FirestoreQueryFilterCompare::Equal(name.to_string(), FirestoreValue::from(fv))
    };
    Ok(Some(PushdownCandidate {
        priority: base_priority,
        covers_all_ops_on_field: true,
        kind: CandidateKind::Single(FirestoreQueryFilter::Compare(Some(cmp))),
    }))
}

/// Plan the most selective native Firestore read for `filter` using only point
/// reads (`_id`) or built-in single-field indexes (never requiring composite
/// indexes).
pub(crate) fn plan_native_query(
    native_collection: &str,
    filter: &Document,
    limit: Option<usize>,
) -> NativeQueryPlan {
    if limit == Some(0) {
        return NativeQueryPlan::Empty;
    }

    let mut terms = Vec::new();
    let has_unpushed_structure = flatten_and(filter, &mut terms);

    // 1. Check for `_id` point reads or `_id: { "$in": [...] }`.
    for &(name, value) in &terms {
        if name != "_id" {
            continue;
        }
        if let Bson::Document(ops) = value {
            if ops.keys().any(|k| k.starts_with('$')) {
                if let Some(Bson::Array(ids)) = ops.get("$in") {
                    if ids.is_empty() {
                        return NativeQueryPlan::Empty;
                    }
                    return NativeQueryPlan::GetMany { ids: ids.clone() };
                }
                if let Some(eq) = ops.get("$eq") {
                    return NativeQueryPlan::GetOne { id: eq.clone() };
                }
                continue;
            }
        }
        return NativeQueryPlan::GetOne { id: value.clone() };
    }

    // 2. Empty filter -> unfiltered query (exact if no terms at all).
    if terms.is_empty() && !has_unpushed_structure {
        let mut params =
            FirestoreQueryParams::new(FirestoreQueryCollection::Single(native_collection.into()));
        if let Some(limit) = limit.and_then(|n| u32::try_from(n).ok()) {
            params = params.with_limit(limit);
        }
        return NativeQueryPlan::Structured {
            queries: vec![params],
            exact: true,
        };
    }

    // 3. Pick the highest-selectivity single-field predicate.
    let mut best: Option<(usize, PushdownCandidate)> = None;
    let mut distinct_fields = BTreeSet::new();
    for (idx, &(name, value)) in terms.iter().enumerate() {
        distinct_fields.insert(name);
        match build_field_candidate(name, value) {
            Err(()) => return NativeQueryPlan::Empty,
            Ok(Some(candidate)) => {
                let replace = best
                    .as_ref()
                    .is_none_or(|(_, current)| candidate.priority > current.priority);
                if replace {
                    best = Some((idx, candidate));
                }
            }
            Ok(None) => {}
        }
    }

    let Some((_, chosen)) = best else {
        let params =
            FirestoreQueryParams::new(FirestoreQueryCollection::Single(native_collection.into()));
        return NativeQueryPlan::Structured {
            queries: vec![params],
            exact: false,
        };
    };

    let only_term = !has_unpushed_structure && terms.len() == 1 && distinct_fields.len() == 1;

    match chosen.kind {
        CandidateKind::Single(query_filter) => {
            let exact = only_term && chosen.covers_all_ops_on_field;
            let mut params = FirestoreQueryParams::new(FirestoreQueryCollection::Single(
                native_collection.into(),
            ))
            .with_filter(query_filter);
            if exact {
                if let Some(limit) = limit.and_then(|n| u32::try_from(n).ok()) {
                    params = params.with_limit(limit);
                }
            }
            NativeQueryPlan::Structured {
                queries: vec![params],
                exact,
            }
        }
        CandidateKind::ChunkedIn {
            field,
            array_field,
            values,
        } => {
            let chunks: Vec<Vec<ProtoValue>> =
                values.chunks(IN).map(|chunk| chunk.to_vec()).collect();
            let exact = only_term && chosen.covers_all_ops_on_field && chunks.len() == 1;
            let queries = chunks
                .into_iter()
                .map(|chunk| {
                    let array_val = FirestoreValue::from(ProtoValue {
                        value_type: Some(ValueType::ArrayValue(ArrayValue { values: chunk })),
                    });
                    let cmp = if array_field {
                        FirestoreQueryFilterCompare::ArrayContainsAny(field.clone(), array_val)
                    } else {
                        FirestoreQueryFilterCompare::In(field.clone(), array_val)
                    };
                    let mut params = FirestoreQueryParams::new(FirestoreQueryCollection::Single(
                        native_collection.into(),
                    ))
                    .with_filter(FirestoreQueryFilter::Compare(Some(cmp)));
                    if exact {
                        if let Some(limit) = limit.and_then(|n| u32::try_from(n).ok()) {
                            params = params.with_limit(limit);
                        }
                    }
                    params
                })
                .collect();
            NativeQueryPlan::Structured { queries, exact }
        }
    }
}

pub(crate) fn document_id(id: &Bson) -> Result<String, DbError> {
    let encoded = bson::serialize_to_vec(&doc! { "id": id })
        .map_err(|error| invalid(format!("encoding a document ID: {error}")))?;
    if encoded.len() > 1000 {
        return Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(&encoded)));
    }
    Ok(URL_SAFE_NO_PAD.encode(encoded))
}

pub(crate) fn encode_document(document: &Document) -> Result<String, DbError> {
    bson::serialize_to_vec(document)
        .map(|bytes| STANDARD.encode(bytes))
        .map_err(|error| invalid(format!("encoding a document: {error}")))
}

pub(crate) fn decode_payload(payload: &str) -> Result<Document, DbError> {
    let bytes = STANDARD
        .decode(payload)
        .map_err(|error| invalid(format!("decoding a document payload: {error}")))?;
    bson::deserialize_from_slice(&bytes)
        .map_err(|error| invalid(format!("decoding a document: {error}")))
}

#[cfg(test)]
pub(crate) fn decode_document(stored: &StoredDocument) -> Result<Document, DbError> {
    decode_payload(&stored.payload)
}

pub(crate) fn project(mut document: Document, projection: &Document) -> Document {
    let inclusion = projection
        .iter()
        .any(|(name, value)| name != "_id" && !matches!(value, Bson::Int32(0) | Bson::Int64(0)));
    if inclusion {
        let mut projected = Document::new();
        for (name, value) in document {
            let included = projection.get(&name).is_some_and(|value| {
                !matches!(
                    value,
                    Bson::Int32(0) | Bson::Int64(0) | Bson::Boolean(false)
                )
            }) || (name == "_id"
                && !matches!(
                    projection.get("_id"),
                    Some(Bson::Int32(0) | Bson::Int64(0) | Bson::Boolean(false))
                ));
            if included {
                projected.insert(name, value);
            }
        }
        return projected;
    }
    for (name, value) in projection {
        if matches!(
            value,
            Bson::Int32(0) | Bson::Int64(0) | Bson::Boolean(false)
        ) {
            document.remove(name);
        }
    }
    document
}

pub fn micros(at: DateTime<Utc>) -> i64 {
    at.timestamp_micros()
}

#[cfg(test)]
mod tests {
    use bson::{doc, spec::BinarySubtype, Binary, Bson};
    use chrono::{TimeZone, Utc};
    use firestore::gcloud_sdk::google::firestore::v1::value::ValueType;
    use firestore::{
        FirestoreDocument, FirestoreQueryFilter, FirestoreQueryFilterCompare,
        FirestoreQueryFilterCompositeOperator,
    };
    use uuid::Uuid;

    use super::{
        decode_document, decode_native_document, document_id, encode_document,
        encode_native_fields, plan_native_query, project, NativeQueryPlan, StoredDocument,
        MAX_INDEXED_STRING_BYTES,
    };

    #[test]
    fn payloads_preserve_bson_values() {
        let document = doc! {
            "_id": "account",
            "uuid": Bson::Binary(Binary {
                subtype: BinarySubtype::Uuid,
                bytes: vec![7; 16],
            }),
            "nested": { "values": [1_i64, 2_i64] },
            "active": true,
        };
        let stored = StoredDocument {
            payload: encode_document(&document).unwrap(),
        };
        assert_eq!(decode_document(&stored).unwrap(), document);
    }

    #[test]
    fn native_ids_are_stable_and_type_sensitive() {
        assert_eq!(
            document_id(&Bson::from("a")).unwrap(),
            document_id(&Bson::from("a")).unwrap()
        );
        assert_ne!(
            document_id(&Bson::from(1_i32)).unwrap(),
            document_id(&Bson::from("1")).unwrap()
        );
        assert!(!document_id(&Bson::from("a/b")).unwrap().contains('/'));
        let long = "x".repeat(5000);
        assert!(document_id(&Bson::from(long)).unwrap().len() <= 100);
    }

    #[test]
    fn projections_include_and_exclude_fields() {
        let document = doc! { "_id": 1, "a": 2, "b": 3 };
        assert_eq!(
            project(document.clone(), &doc! { "a": 1 }),
            doc! { "_id": 1, "a": 2 }
        );
        assert_eq!(
            project(document, &doc! { "a": 0 }),
            doc! { "_id": 1, "b": 3 }
        );
    }

    #[test]
    fn encodes_native_ttl_timestamp_and_promoted_fields_losslessly() {
        let org_id = Uuid::new_v4();
        let at = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        let huge = "a".repeat(MAX_INDEXED_STRING_BYTES + 200);
        let document = doc! {
            "_id": "entry-1",
            "org_id": crate::value::uuid(org_id),
            "ttl": crate::value::date(at),
            "expires_at": at.timestamp_micros(),
            "status": "pending",
            "active": true,
            "redirect_origins": ["https://app.example.com", "https://admin.example.com"],
            "large_pem": &huge,
            "nested": { "k": "v" },
            "nullable": Bson::Null,
        };
        let fields = encode_native_fields(&document).unwrap();

        // Native Firestore TimestampValue on top-level `ttl`.
        match fields.get("ttl").and_then(|v| v.value_type.as_ref()) {
            Some(ValueType::TimestampValue(ts)) => {
                assert_eq!(ts.seconds, at.timestamp());
                assert_eq!(ts.nanos, 0);
            }
            other => panic!("expected TimestampValue for ttl, got {other:?}"),
        }
        // Promoted UUID bytes, integer, string, bool, and origin array.
        assert!(matches!(
            fields.get("org_id").and_then(|v| v.value_type.as_ref()),
            Some(ValueType::BytesValue(b)) if b.as_slice() == org_id.as_bytes()
        ));
        assert!(matches!(
            fields.get("expires_at").and_then(|v| v.value_type.as_ref()),
            Some(ValueType::IntegerValue(v)) if *v == at.timestamp_micros()
        ));
        assert!(matches!(
            fields.get("status").and_then(|v| v.value_type.as_ref()),
            Some(ValueType::StringValue(s)) if s == "pending"
        ));
        assert!(matches!(
            fields.get("active").and_then(|v| v.value_type.as_ref()),
            Some(ValueType::BooleanValue(true))
        ));
        assert!(matches!(
            fields
                .get("redirect_origins")
                .and_then(|v| v.value_type.as_ref()),
            Some(ValueType::ArrayValue(arr)) if arr.values.len() == 2
        ));
        // Oversized strings, nested maps, _id, and nulls are not promoted.
        assert!(!fields.contains_key("_id"));
        assert!(!fields.contains_key("large_pem"));
        assert!(!fields.contains_key("nested"));
        assert!(!fields.contains_key("nullable"));

        // Round-trip via decode_native_document preserves every BSON field losslessly.
        let raw = FirestoreDocument {
            name: "projects/p/databases/d/documents/c/entry-1".into(),
            fields,
            create_time: None,
            update_time: None,
        };
        assert_eq!(decode_native_document(&raw).unwrap(), document);
    }

    #[test]
    fn decodes_legacy_v24_payload_only_documents() {
        let document = doc! { "_id": "legacy", "org_id": crate::value::uuid(Uuid::new_v4()) };
        let mut fields = std::collections::HashMap::new();
        fields.insert(
            "payload".to_string(),
            firestore::gcloud_sdk::google::firestore::v1::Value {
                value_type: Some(ValueType::StringValue(encode_document(&document).unwrap())),
            },
        );
        let raw = FirestoreDocument {
            name: "projects/p/databases/d/documents/c/legacy".into(),
            fields,
            create_time: None,
            update_time: None,
        };
        assert_eq!(decode_native_document(&raw).unwrap(), document);
    }

    #[test]
    fn plans_single_field_pushdown_without_composite_indexes() {
        let org_id = Uuid::new_v4();
        let before = Utc.with_ymd_and_hms(2026, 12, 31, 0, 0, 0).unwrap();

        // 1. Point lookup by `_id`.
        match plan_native_query("users", &doc! { "_id": "u1", "active": true }, Some(1)) {
            NativeQueryPlan::GetOne { id } => assert_eq!(id, Bson::String("u1".into())),
            other => panic!("expected GetOne, got {other:?}"),
        }

        // 2. Multi-point lookup by `_id: { $in: [...] }`.
        match plan_native_query("users", &doc! { "_id": { "$in": ["u1", "u2"] } }, None) {
            NativeQueryPlan::GetMany { ids } => assert_eq!(ids.len(), 2),
            other => panic!("expected GetMany, got {other:?}"),
        }

        // 3. Exact single-field org_id filter pushes limit too.
        match plan_native_query(
            "groups",
            &doc! { "org_id": crate::value::uuid(org_id) },
            Some(25),
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(exact);
                assert_eq!(queries.len(), 1);
                assert_eq!(queries[0].limit, Some(25));
                assert!(matches!(
                    queries[0].filter,
                    Some(FirestoreQueryFilter::Compare(Some(
                        FirestoreQueryFilterCompare::Equal(ref f, _)
                    ))) if f == "org_id"
                ));
            }
            other => panic!("expected Structured, got {other:?}"),
        }

        // 4. Multi-field filter pushes ONLY the most selective single field (`org_id`)
        //    and omits `limit` so Firestore never needs a composite index or drops matches.
        match plan_native_query(
            "memberships",
            &doc! { "org_id": crate::value::uuid(org_id), "role": "owner" },
            Some(10),
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(!exact);
                assert_eq!(queries.len(), 1);
                assert_eq!(queries[0].limit, None);
                assert!(matches!(
                    queries[0].filter,
                    Some(FirestoreQueryFilter::Compare(Some(
                        FirestoreQueryFilterCompare::Equal(ref f, _)
                    ))) if f == "org_id"
                ));
            }
            other => panic!("expected Structured, got {other:?}"),
        }

        // 5. CORS origin check pushes ArrayContains on web_origins with limit(1).
        match plan_native_query(
            "oauth_client_policies",
            &doc! { "web_origins": "https://app.example.com" },
            Some(1),
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(exact);
                assert_eq!(queries[0].limit, Some(1));
                assert!(matches!(
                    queries[0].filter,
                    Some(FirestoreQueryFilter::Compare(Some(
                        FirestoreQueryFilterCompare::ArrayContains(ref f, _)
                    ))) if f == "web_origins"
                ));
            }
            other => panic!("expected Structured, got {other:?}"),
        }

        // 6. purge_expired pushes ttl <= Timestamp(before).
        match plan_native_query(
            "jwt_replay",
            &doc! {
                "ttl": { "$lte": crate::value::date(before) },
                "expires_at": { "$lt": before.timestamp_micros() },
            },
            Some(350),
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(!exact);
                assert_eq!(queries.len(), 1);
                assert_eq!(queries[0].limit, None);
                assert!(matches!(
                    queries[0].filter,
                    Some(FirestoreQueryFilter::Compare(Some(
                        FirestoreQueryFilterCompare::LessThanOrEqual(ref f, _)
                    ))) if f == "ttl"
                ));
            }
            other => panic!("expected Structured, got {other:?}"),
        }

        // 7. Same-field range bounds combine into a single-field AND composite.
        match plan_native_query(
            "sessions",
            &doc! { "expires_at": { "$gte": 100_i64, "$lt": 200_i64 } },
            Some(50),
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(exact);
                assert_eq!(queries[0].limit, Some(50));
                assert!(matches!(
                    queries[0].filter,
                    Some(FirestoreQueryFilter::Composite(ref c))
                        if c.operator == FirestoreQueryFilterCompositeOperator::And
                            && c.for_all_filters.len() == 2
                ));
            }
            other => panic!("expected Structured, got {other:?}"),
        }

        // 8. `$in` with > 30 elements chunks into batches of <= 30.
        let many: Vec<Bson> = (0..65).map(|i| Bson::String(format!("c-{i}"))).collect();
        match plan_native_query(
            "oauth_clients",
            &doc! { "client_id": { "$in": many } },
            None,
        ) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(!exact);
                assert_eq!(queries.len(), 3);
            }
            other => panic!("expected Structured chunked IN, got {other:?}"),
        }

        // 9. Empty `$in` short-circuits to Empty without hitting Firestore.
        assert!(matches!(
            plan_native_query("users", &doc! { "org_id": { "$in": [] } }, None),
            NativeQueryPlan::Empty
        ));

        // 10. Null comparison is NOT pushed down (would miss documents lacking the field).
        match plan_native_query("sessions", &doc! { "revoked_at": Bson::Null }, Some(10)) {
            NativeQueryPlan::Structured { queries, exact } => {
                assert!(!exact);
                assert!(queries[0].filter.is_none());
                assert_eq!(queries[0].limit, None);
            }
            other => panic!("expected unfiltered Structured, got {other:?}"),
        }
    }
}
