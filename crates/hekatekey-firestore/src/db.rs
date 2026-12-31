use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Utc};
use firestore::FirestoreDb;
use futures_util::{StreamExt, TryStreamExt};
use hekatekey_core::Error;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::collection::Collection;
pub(crate) use crate::error::{db_error, is_contention, is_duplicate};
use crate::error::{invalid, DbError};
use crate::tx::ClientSession;

pub(crate) const CATALOG: &str = "_hekate_collection_revisions";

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
                let documents = self.db.list_native(collection).await?;
                for document in documents {
                    if let Some(id) = document.get("_id") {
                        self.db.delete_native(collection, id).await?;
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredDocument {
    pub(crate) payload: String,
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
                return self.get_native(collection, id).await.map_err(db_error);
            }
        }
        let mut found = self.list(collection, filter).await?;
        Ok((!found.is_empty()).then(|| found.swap_remove(0)))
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
        let documents = self.list_native(collection).await.map_err(db_error)?;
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

    pub(crate) async fn get_native(
        &self,
        collection: &str,
        id: &Bson,
    ) -> Result<Option<Document>, DbError> {
        let id = document_id(id)?;
        let stored: Option<StoredDocument> = self
            .native
            .fluent()
            .select()
            .by_id_in(self.native_collection(collection))
            .obj()
            .one(id)
            .await?;
        stored.map(|stored| decode_document(&stored)).transpose()
    }

    pub(crate) async fn list_native(&self, collection: &str) -> Result<Vec<Document>, DbError> {
        let stored: Vec<StoredDocument> = self
            .native
            .fluent()
            .select()
            .from(self.native_collection(collection).as_str())
            .obj()
            .query()
            .await?;
        stored.iter().map(decode_document).collect()
    }

    pub(crate) async fn delete_native(&self, collection: &str, id: &Bson) -> Result<(), DbError> {
        self.native
            .fluent()
            .delete()
            .from(self.native_collection(collection).as_str())
            .document_id(document_id(id)?)
            .execute()
            .await?;
        Ok(())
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

pub(crate) fn decode_document(stored: &StoredDocument) -> Result<Document, DbError> {
    let bytes = STANDARD
        .decode(&stored.payload)
        .map_err(|error| invalid(format!("decoding a document payload: {error}")))?;
    bson::deserialize_from_slice(&bytes)
        .map_err(|error| invalid(format!("decoding a document: {error}")))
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

    use super::{decode_document, document_id, encode_document, project, StoredDocument};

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
}
