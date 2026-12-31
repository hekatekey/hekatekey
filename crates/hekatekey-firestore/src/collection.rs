use std::collections::HashMap;
use std::future::IntoFuture;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bson::{Bson, Document};
use futures_util::future::{BoxFuture, FutureExt};
use futures_util::Stream;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::db::Db;
use crate::error::{invalid, DbError};
use crate::tx::{
    run_write, ClientSession, DeleteResult, Query, UpdateResult, WriteOp, WriteOutcome,
};

#[derive(Clone, Copy, Debug)]
pub enum ReturnDocument {
    Before,
    After,
}

#[derive(Debug)]
pub struct Collection<T> {
    db: Db,
    name: String,
    marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Collection<T> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            name: self.name.clone(),
            marker: PhantomData,
        }
    }
}

impl<T> Collection<T> {
    pub(crate) fn new(db: Db, name: &str) -> Self {
        Self {
            db,
            name: name.to_string(),
            marker: PhantomData,
        }
    }
}

impl<T> Collection<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    pub fn find_one(&self, filter: Document) -> FindOne<T> {
        FindOne {
            collection: self.clone(),
            query: Query {
                filter,
                limit: Some(1),
                ..Query::default()
            },
            session: None,
        }
    }

    pub fn find(&self, filter: Document) -> Find<T> {
        Find {
            collection: self.clone(),
            query: Query {
                filter,
                ..Query::default()
            },
            session: None,
        }
    }

    pub fn insert_one(&self, document: T) -> InsertOne<T> {
        InsertOne {
            collection: self.clone(),
            document,
            session: None,
        }
    }

    pub fn insert_many(&self, documents: Vec<T>) -> InsertMany<T> {
        InsertMany {
            collection: self.clone(),
            documents,
            session: None,
        }
    }

    pub fn update_one(&self, filter: Document, update: Document) -> Update {
        self.update(filter, update, false)
    }

    pub fn update_many(&self, filter: Document, update: Document) -> Update {
        self.update(filter, update, true)
    }

    fn update(&self, filter: Document, update: Document, many: bool) -> Update {
        Update {
            collection: Collection::new(self.db.clone(), &self.name),
            filter,
            update,
            many,
            upsert: false,
            session: None,
        }
    }

    pub fn replace_one(&self, filter: Document, replacement: T) -> Replace<T> {
        Replace {
            collection: self.clone(),
            filter,
            replacement,
            upsert: false,
            session: None,
        }
    }

    pub fn delete_one(&self, filter: Document) -> Delete {
        self.delete(filter, false)
    }

    pub fn delete_many(&self, filter: Document) -> Delete {
        self.delete(filter, true)
    }

    fn delete(&self, filter: Document, many: bool) -> Delete {
        Delete {
            collection: Collection::new(self.db.clone(), &self.name),
            filter,
            many,
            session: None,
        }
    }

    pub fn find_one_and_update(&self, filter: Document, update: Document) -> FindOneAndUpdate<T> {
        FindOneAndUpdate {
            collection: self.clone(),
            filter,
            update,
            sort: None,
            upsert: false,
            after: false,
            session: None,
        }
    }

    pub fn find_one_and_delete(&self, filter: Document) -> FindOneAndDelete<T> {
        FindOneAndDelete {
            collection: self.clone(),
            filter,
            sort: None,
            session: None,
        }
    }

    pub fn count_documents(&self, filter: Document) -> Count {
        Count {
            collection: Collection::new(self.db.clone(), &self.name),
            filter,
            session: None,
        }
    }
}

fn to_document<T: Serialize>(document: &T) -> Result<Document, DbError> {
    bson::serialize_to_document(document)
        .map_err(|error| invalid(format!("encoding a document: {error}")))
}

fn from_document<T: DeserializeOwned>(document: Document) -> Result<T, DbError> {
    bson::deserialize_from_document(document)
        .map_err(|error| invalid(format!("decoding a document: {error}")))
}

async fn query<T>(
    collection: &Collection<T>,
    query: Query,
    session: Option<ClientSession>,
) -> Result<Vec<T>, DbError>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    let mut session = session.unwrap_or_else(|| ClientSession::new(collection.db.clone()));
    session
        .query(&collection.name, &query)
        .await?
        .into_iter()
        .map(from_document)
        .collect()
}

#[derive(Debug)]
pub struct Cursor<T> {
    documents: std::vec::IntoIter<Result<T, DbError>>,
}

impl<T> Cursor<T> {
    fn new(documents: Vec<Result<T, DbError>>) -> Self {
        Self {
            documents: documents.into_iter(),
        }
    }

    pub fn stream(&mut self, _session: &mut ClientSession) -> &mut Self {
        self
    }
}

impl<T> Unpin for Cursor<T> {}

impl<T> Stream for Cursor<T> {
    type Item = Result<T, DbError>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.get_mut().documents.next())
    }
}

pub struct FindOne<T> {
    collection: Collection<T>,
    query: Query,
    session: Option<ClientSession>,
}

impl<T> FindOne<T> {
    pub fn projection(mut self, projection: Document) -> Self {
        self.query.projection = Some(projection);
        self
    }

    pub fn sort(mut self, sort: Document) -> Self {
        self.query.sort = Some(sort);
        self
    }

    pub fn max_time(self, _duration: Duration) -> Self {
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for FindOne<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<Option<T>, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            Ok(query(&self.collection, self.query, self.session)
                .await?
                .into_iter()
                .next())
        }
        .boxed()
    }
}

pub struct Find<T> {
    collection: Collection<T>,
    query: Query,
    session: Option<ClientSession>,
}

impl<T> Find<T> {
    pub fn projection(mut self, projection: Document) -> Self {
        self.query.projection = Some(projection);
        self
    }

    pub fn sort(mut self, sort: Document) -> Self {
        self.query.sort = Some(sort);
        self
    }

    pub fn limit(mut self, limit: i64) -> Self {
        self.query.limit = Some(limit);
        self
    }

    pub fn skip(mut self, skip: u64) -> Self {
        self.query.skip = skip;
        self
    }

    pub fn max_time(self, _duration: Duration) -> Self {
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for Find<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<Cursor<T>, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let documents = query(&self.collection, self.query, self.session)
                .await?
                .into_iter()
                .map(Ok)
                .collect();
            Ok(Cursor::new(documents))
        }
        .boxed()
    }
}

#[derive(Debug)]
pub struct InsertOneResult {
    pub inserted_id: Bson,
}

pub struct InsertOne<T> {
    collection: Collection<T>,
    document: T,
    session: Option<ClientSession>,
}

impl<T> InsertOne<T> {
    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for InsertOne<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<InsertOneResult, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let document = to_document(&self.document)?;
            let inserted_id = document.get("_id").cloned().unwrap_or(Bson::Null);
            let operation = WriteOp::Insert {
                collection: self.collection.name.clone(),
                documents: vec![document],
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Inserted(true) => Ok(InsertOneResult { inserted_id }),
                WriteOutcome::Inserted(false) => Err(DbError::Duplicate),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

#[derive(Debug)]
pub struct InsertManyResult {
    pub inserted_ids: HashMap<usize, Bson>,
}

pub struct InsertMany<T> {
    collection: Collection<T>,
    documents: Vec<T>,
    session: Option<ClientSession>,
}

impl<T> InsertMany<T> {
    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for InsertMany<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<InsertManyResult, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let documents = self
                .documents
                .iter()
                .map(to_document)
                .collect::<Result<Vec<_>, _>>()?;
            let inserted_ids = documents
                .iter()
                .enumerate()
                .map(|(index, document)| {
                    (index, document.get("_id").cloned().unwrap_or(Bson::Null))
                })
                .collect();
            let operation = WriteOp::Insert {
                collection: self.collection.name.clone(),
                documents,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Inserted(true) => Ok(InsertManyResult { inserted_ids }),
                WriteOutcome::Inserted(false) => Err(DbError::Duplicate),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct Update {
    collection: Collection<Document>,
    filter: Document,
    update: Document,
    many: bool,
    upsert: bool,
    session: Option<ClientSession>,
}

impl Update {
    pub fn upsert(mut self, upsert: bool) -> Self {
        self.upsert = upsert;
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl IntoFuture for Update {
    type Output = Result<UpdateResult, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let operation = WriteOp::Update {
                collection: self.collection.name.clone(),
                filter: self.filter,
                update: self.update,
                upsert: self.upsert,
                many: self.many,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Updated(result) => Ok(result),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct Replace<T> {
    collection: Collection<T>,
    filter: Document,
    replacement: T,
    upsert: bool,
    session: Option<ClientSession>,
}

impl<T> Replace<T> {
    pub fn upsert(mut self, upsert: bool) -> Self {
        self.upsert = upsert;
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for Replace<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<UpdateResult, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let operation = WriteOp::Replace {
                collection: self.collection.name.clone(),
                filter: self.filter,
                replacement: to_document(&self.replacement)?,
                upsert: self.upsert,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Updated(result) => Ok(result),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct Delete {
    collection: Collection<Document>,
    filter: Document,
    many: bool,
    session: Option<ClientSession>,
}

impl Delete {
    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl IntoFuture for Delete {
    type Output = Result<DeleteResult, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let operation = WriteOp::Delete {
                collection: self.collection.name.clone(),
                filter: self.filter,
                many: self.many,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Deleted(result) => Ok(result),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct FindOneAndUpdate<T> {
    collection: Collection<T>,
    filter: Document,
    update: Document,
    sort: Option<Document>,
    upsert: bool,
    after: bool,
    session: Option<ClientSession>,
}

impl<T> FindOneAndUpdate<T> {
    pub fn sort(mut self, sort: Document) -> Self {
        self.sort = Some(sort);
        self
    }

    pub fn upsert(mut self, upsert: bool) -> Self {
        self.upsert = upsert;
        self
    }

    pub fn return_document(mut self, return_document: ReturnDocument) -> Self {
        self.after = matches!(return_document, ReturnDocument::After);
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for FindOneAndUpdate<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<Option<T>, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let operation = WriteOp::FindAndUpdate {
                collection: self.collection.name.clone(),
                filter: self.filter,
                update: self.update,
                sort: self.sort,
                upsert: self.upsert,
                after: self.after,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Document(document) => document.map(from_document).transpose(),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct FindOneAndDelete<T> {
    collection: Collection<T>,
    filter: Document,
    sort: Option<Document>,
    session: Option<ClientSession>,
}

impl<T> FindOneAndDelete<T> {
    pub fn sort(mut self, sort: Document) -> Self {
        self.sort = Some(sort);
        self
    }

    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl<T> IntoFuture for FindOneAndDelete<T>
where
    T: DeserializeOwned + Serialize + Send + Sync + 'static,
{
    type Output = Result<Option<T>, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let operation = WriteOp::FindAndDelete {
                collection: self.collection.name.clone(),
                filter: self.filter,
                sort: self.sort,
            };
            let outcome = match self.session {
                Some(mut session) => session.write(operation).await?,
                None => run_write(&self.collection.db, operation).await?,
            };
            match outcome {
                WriteOutcome::Document(document) => document.map(from_document).transpose(),
                _ => unreachable!(),
            }
        }
        .boxed()
    }
}

pub struct Count {
    collection: Collection<Document>,
    filter: Document,
    session: Option<ClientSession>,
}

impl Count {
    pub fn session(mut self, session: &mut ClientSession) -> Self {
        self.session = Some(session.clone());
        self
    }
}

impl IntoFuture for Count {
    type Output = Result<u64, DbError>;
    type IntoFuture = BoxFuture<'static, Self::Output>;

    fn into_future(self) -> Self::IntoFuture {
        async move {
            let documents = query(
                &self.collection,
                Query {
                    filter: self.filter,
                    ..Query::default()
                },
                self.session,
            )
            .await?;
            Ok(documents.len() as u64)
        }
        .boxed()
    }
}
