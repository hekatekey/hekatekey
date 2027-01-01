//! One table: reads, conditional writes and batches.
//!
//! Every read here is strongly consistent. The two indexes cannot be read
//! that way, so they are read only through [`Table::query_index`], which
//! returns keys to read again.

use std::collections::HashMap;

use aws_sdk_dynamodb::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_dynamodb::types::{AttributeValue, DeleteRequest, KeysAndAttributes, WriteRequest};
use aws_sdk_dynamodb::Client;
use hekatekey_core::Error;

use crate::item::Item;
use crate::key::Key;
use crate::schema::Index;
use crate::tx::{backoff, merged, Expr, MAX_ATTEMPTS};

const BATCH_GET: usize = 100;
const BATCH_WRITE: usize = 25;

/// A DynamoDB table and the client that reaches it. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Table {
    client: Client,
    name: String,
}

/// Sort keys from `from` to `to`, both included, in one partition.
#[derive(Clone, Copy, Debug)]
pub struct Range<'a> {
    /// `None`: the table itself.
    pub index: Option<Index>,
    pub partition: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub newest_first: bool,
    /// Items per page.
    pub page: i32,
}

/// Where a page of [`Table::range`] starts.
#[derive(Clone, Debug)]
pub struct PageStart(HashMap<String, AttributeValue>);

pub(crate) fn sdk_error<E, R>(operation: &str, error: SdkError<E, R>) -> Error
where
    E: std::error::Error + 'static,
    R: std::fmt::Debug,
{
    Error::Database(format!("{operation}: {}", DisplayErrorContext(&error)))
}

pub(crate) fn key_attributes(key: Key) -> HashMap<String, AttributeValue> {
    HashMap::from([
        ("pk".to_string(), AttributeValue::S(key.pk)),
        ("sk".to_string(), AttributeValue::S(key.sk)),
    ])
}

/// What a refused single-item write calls for.
enum Refused {
    Condition,
    Conflict,
}

fn refused<E: ProvideErrorMetadata, R>(error: &SdkError<E, R>) -> Option<Refused> {
    match error.as_service_error()?.code()? {
        "ConditionalCheckFailedException" => Some(Refused::Condition),
        "TransactionConflictException" => Some(Refused::Conflict),
        _ => None,
    }
}

fn exhausted(operation: &str) -> Error {
    Error::Database(format!(
        "{operation}: still refused after {MAX_ATTEMPTS} attempts"
    ))
}

impl Table {
    pub fn new(client: Client, name: impl Into<String>) -> Self {
        Table {
            client,
            name: name.into(),
        }
    }
    pub fn client(&self) -> &Client {
        &self.client
    }
    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn get(&self, key: Key) -> Result<Option<Item>, Error> {
        let found = Box::pin(
            self.client
                .get_item()
                .table_name(&self.name)
                .set_key(Some(key_attributes(key)))
                .consistent_read(true)
                .send(),
        )
        .await
        .map_err(|e| sdk_error("GetItem", e))?;
        Ok(found.item.map(Item::from_attributes))
    }

    /// The items at `keys`, in that order; `None` where there is none. Not
    /// a snapshot: the items may be from slightly different moments.
    pub async fn get_many(&self, keys: &[Key]) -> Result<Vec<Option<Item>>, Error> {
        let mut found: HashMap<Key, Item> = HashMap::new();
        let mut wanted = keys.to_vec();
        // DynamoDB refuses a batch that names a key twice.
        wanted.sort_by(|a, b| (&a.pk, &a.sk).cmp(&(&b.pk, &b.sk)));
        wanted.dedup();
        for chunk in wanted.chunks(BATCH_GET) {
            let request = KeysAndAttributes::builder()
                .set_keys(Some(chunk.iter().cloned().map(key_attributes).collect()))
                .consistent_read(true)
                .build()
                .expect("keys are set");
            let mut pending = Some(HashMap::from([(self.name.clone(), request)]));
            let mut attempt = 0;
            while let Some(request) = pending.take() {
                let output = Box::pin(
                    self.client
                        .batch_get_item()
                        .set_request_items(Some(request))
                        .send(),
                )
                .await
                .map_err(|e| sdk_error("BatchGetItem", e))?;
                for item in output.responses.into_iter().flatten().flat_map(|(_, i)| i) {
                    let item = Item::from_attributes(item);
                    found.insert(item.key()?, item);
                }
                pending = output.unprocessed_keys.filter(|k| !k.is_empty());
                if pending.is_some() {
                    attempt += 1;
                    if attempt == MAX_ATTEMPTS {
                        return Err(exhausted("BatchGetItem"));
                    }
                    backoff(attempt).await;
                }
            }
        }
        Ok(keys.iter().map(|key| found.get(key).cloned()).collect())
    }

    /// Every item of partition `pk` whose sort key starts with `prefix`
    /// (`""`: all of them), in sort key order.
    pub async fn query(&self, pk: &str, prefix: &str) -> Result<Vec<Item>, Error> {
        let mut request = self
            .client
            .query()
            .table_name(&self.name)
            .consistent_read(true)
            .expression_attribute_values(":pk", AttributeValue::S(pk.to_string()));
        request = if prefix.is_empty() {
            request.key_condition_expression("pk = :pk")
        } else {
            request
                .key_condition_expression("pk = :pk AND begins_with(sk, :prefix)")
                .expression_attribute_values(":prefix", AttributeValue::S(prefix.to_string()))
        };
        let mut pages = request.into_paginator().items().send();
        let mut items = Vec::new();
        while let Some(item) = Box::pin(pages.next()).await {
            items.push(Item::from_attributes(
                item.map_err(|e| sdk_error("Query", e))?,
            ));
        }
        Ok(items)
    }

    /// Up to `limit` keys of an index partition whose sort attribute is at
    /// most `until`, lowest first. Eventually consistent: a key may be
    /// missing or stale, so read the item again before acting on it.
    pub async fn query_index(
        &self,
        index: Index,
        partition: &str,
        until: &str,
        limit: i32,
    ) -> Result<Vec<Key>, Error> {
        let (keys, _) = self
            .query_index_page(index, partition, until, limit, None)
            .await?;
        Ok(keys)
    }

    /// One page of keys from an index partition whose sort attribute is at
    /// most `until`, starting after `start`, returning the next page cursor.
    /// Eventually consistent: a key may be missing or stale, so read the item
    /// again before acting on it.
    pub async fn query_index_page(
        &self,
        index: Index,
        partition: &str,
        until: &str,
        limit: i32,
        start: Option<PageStart>,
    ) -> Result<(Vec<Key>, Option<PageStart>), Error> {
        let (pk, sk) = index.attributes();
        let output = Box::pin(
            self.client
                .query()
                .table_name(&self.name)
                .index_name(index.name())
                .key_condition_expression("#pk = :pk AND #sk <= :until")
                .expression_attribute_names("#pk", pk)
                .expression_attribute_names("#sk", sk)
                .expression_attribute_values(":pk", AttributeValue::S(partition.to_string()))
                .expression_attribute_values(":until", AttributeValue::S(until.to_string()))
                .limit(limit)
                .set_exclusive_start_key(start.map(|s| s.0))
                .send(),
        )
        .await
        .map_err(|e| sdk_error("Query", e))?;
        let keys = output
            .items
            .unwrap_or_default()
            .into_iter()
            .map(|item| Item::from_attributes(item).key())
            .collect::<Result<Vec<_>, _>>()?;
        Ok((keys, output.last_evaluated_key.map(PageStart)))
    }

    /// One page of `range`, starting after `start`, and where the next page
    /// starts. Strongly consistent on the table itself; on an index, items
    /// have only their keys and may be stale.
    pub async fn range(
        &self,
        range: &Range<'_>,
        start: Option<PageStart>,
    ) -> Result<(Vec<Item>, Option<PageStart>), Error> {
        // DynamoDB refuses a BETWEEN whose bounds are reversed.
        if range.from > range.to {
            return Ok((Vec::new(), None));
        }
        let (pk, sk) = match range.index {
            Some(index) => index.attributes(),
            None => ("pk", "sk"),
        };
        let output = Box::pin(
            self.client
                .query()
                .table_name(&self.name)
                .set_index_name(range.index.map(|i| i.name().to_string()))
                .consistent_read(range.index.is_none())
                .key_condition_expression("#pk = :pk AND #sk BETWEEN :from AND :to")
                .expression_attribute_names("#pk", pk)
                .expression_attribute_names("#sk", sk)
                .expression_attribute_values(":pk", AttributeValue::S(range.partition.to_string()))
                .expression_attribute_values(":from", AttributeValue::S(range.from.to_string()))
                .expression_attribute_values(":to", AttributeValue::S(range.to.to_string()))
                .scan_index_forward(!range.newest_first)
                .limit(range.page)
                .set_exclusive_start_key(start.map(|s| s.0))
                .send(),
        )
        .await
        .map_err(|e| sdk_error("Query", e))?;
        let items = output.items.unwrap_or_default();
        Ok((
            items.into_iter().map(Item::from_attributes).collect(),
            output.last_evaluated_key.map(PageStart),
        ))
    }

    /// Put `item`; `false` when `condition` did not hold.
    pub async fn put(&self, item: Item, condition: Option<Expr>) -> Result<bool, Error> {
        let c = condition.unwrap_or_default();
        let request = self
            .client
            .put_item()
            .table_name(&self.name)
            .set_item(Some(item.into_attributes()))
            .set_condition_expression((!c.text.is_empty()).then_some(c.text))
            .set_expression_attribute_names((!c.names.is_empty()).then_some(c.names))
            .set_expression_attribute_values((!c.values.is_empty()).then_some(c.values));
        for attempt in 0..MAX_ATTEMPTS {
            match Box::pin(request.clone().send()).await {
                Ok(_) => return Ok(true),
                Err(e) => match refused(&e) {
                    Some(Refused::Condition) => return Ok(false),
                    Some(Refused::Conflict) => backoff(attempt).await,
                    None => return Err(sdk_error("PutItem", e)),
                },
            }
        }
        Err(exhausted("PutItem"))
    }

    /// Update the item at `key` and return it as it is afterwards; `None`
    /// when `condition` did not hold. Without a condition, a missing item is
    /// created: pass at least [`Expr::exists`] to avoid it.
    pub async fn update(
        &self,
        key: Key,
        update: Expr,
        condition: Option<Expr>,
    ) -> Result<Option<Item>, Error> {
        let (text, condition, names, values) = merged(update, condition);
        let request = self
            .client
            .update_item()
            .table_name(&self.name)
            .set_key(Some(key_attributes(key)))
            .update_expression(text)
            .set_condition_expression(condition)
            .set_expression_attribute_names(names)
            .set_expression_attribute_values(values)
            .return_values(aws_sdk_dynamodb::types::ReturnValue::AllNew);
        for attempt in 0..MAX_ATTEMPTS {
            match Box::pin(request.clone().send()).await {
                Ok(output) => {
                    return Ok(Some(Item::from_attributes(
                        output.attributes.unwrap_or_default(),
                    )))
                }
                Err(e) => match refused(&e) {
                    Some(Refused::Condition) => return Ok(None),
                    Some(Refused::Conflict) => backoff(attempt).await,
                    None => return Err(sdk_error("UpdateItem", e)),
                },
            }
        }
        Err(exhausted("UpdateItem"))
    }

    /// Delete the items at `keys`, in batches that are not atomic together.
    /// Deleting what is already gone is not an error.
    pub async fn delete_many(&self, keys: &[Key]) -> Result<(), Error> {
        let mut keys = keys.to_vec();
        keys.sort_by(|a, b| (&a.pk, &a.sk).cmp(&(&b.pk, &b.sk)));
        keys.dedup();
        for chunk in keys.chunks(BATCH_WRITE) {
            let deletes = chunk
                .iter()
                .cloned()
                .map(|key| {
                    let delete = DeleteRequest::builder()
                        .set_key(Some(key_attributes(key)))
                        .build()
                        .expect("key is set");
                    WriteRequest::builder().delete_request(delete).build()
                })
                .collect();
            let mut pending = Some(HashMap::from([(self.name.clone(), deletes)]));
            let mut attempt = 0;
            while let Some(request) = pending.take() {
                let output = Box::pin(
                    self.client
                        .batch_write_item()
                        .set_request_items(Some(request))
                        .send(),
                )
                .await
                .map_err(|e| sdk_error("BatchWriteItem", e))?;
                pending = output.unprocessed_items.filter(|i| !i.is_empty());
                if pending.is_some() {
                    attempt += 1;
                    if attempt == MAX_ATTEMPTS {
                        return Err(exhausted("BatchWriteItem"));
                    }
                    backoff(attempt).await;
                }
            }
        }
        Ok(())
    }
}
