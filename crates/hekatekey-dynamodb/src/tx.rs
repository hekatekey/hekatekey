//! Transactions.
//!
//! [`Table::commit`] retries a transaction that lost to a concurrent write
//! (the SDK does not) and never one whose condition failed: the caller must
//! read again and decide again. [`TxError::Condition`] says which actions'
//! conditions failed, by the index [`Tx`] returned when adding them.

use std::collections::HashMap;
use std::time::Duration;

use aws_sdk_dynamodb::error::ProvideErrorMetadata;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::types::{
    AttributeValue, ConditionCheck, Delete, Put, TransactWriteItem, Update,
};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use uuid::Uuid;

use crate::item::{IntoAttribute, Item};
use crate::key::Key;
use crate::table::{key_attributes, sdk_error, Table};

/// DynamoDB's limit on the actions of one transaction.
pub const MAX_ACTIONS: usize = 100;

/// How many times a write that keeps losing to others is tried.
pub(crate) const MAX_ATTEMPTS: u32 = 8;

type Names = HashMap<String, String>;
type Values = HashMap<String, AttributeValue>;

/// A condition or update expression with its placeholders.
#[derive(Clone, Debug, Default)]
pub struct Expr {
    pub(crate) text: String,
    pub(crate) names: Names,
    pub(crate) values: Values,
}

impl Expr {
    /// `text` in DynamoDB's syntax, `:value` and `#name` placeholders
    /// included.
    pub fn new(text: impl Into<String>) -> Self {
        Expr {
            text: text.into(),
            ..Default::default()
        }
    }
    pub fn value(mut self, placeholder: &str, value: impl IntoAttribute) -> Self {
        self.values
            .insert(placeholder.to_string(), value.into_attribute());
        self
    }
    /// For an attribute whose name is a reserved word.
    pub fn name(mut self, placeholder: &str, attribute: &str) -> Self {
        self.names
            .insert(placeholder.to_string(), attribute.to_string());
        self
    }

    /// The item does not exist.
    pub fn absent() -> Self {
        Expr::new("attribute_not_exists(pk)")
    }
    /// The item exists.
    pub fn exists() -> Self {
        Expr::new("attribute_exists(pk)")
    }
    /// The item exists and is not a tombstone (see `work`).
    pub fn live() -> Self {
        Expr::new("attribute_exists(pk) AND attribute_not_exists(deleted_at)")
    }
    /// And also `text`.
    pub fn and(mut self, text: &str) -> Self {
        self.text = format!("({}) AND ({text})", self.text);
        self
    }
    /// And also `other`, merging its placeholder names and values.
    pub fn and_expr(mut self, other: Expr) -> Self {
        self.text = format!("({}) AND ({})", self.text, other.text);
        self.names.extend(other.names);
        self.values.extend(other.values);
        self
    }
    /// The item is still at the revision it was read at.
    pub fn at_revision(revision: i64) -> Self {
        Expr::new("v = :at_revision").value(":at_revision", revision)
    }
}

fn opt<K, V>(map: HashMap<K, V>) -> Option<HashMap<K, V>> {
    // DynamoDB refuses an empty placeholder map.
    (!map.is_empty()).then_some(map)
}

/// Placeholders of an update and its condition, which share a namespace.
pub(crate) fn merged(
    update: Expr,
    condition: Option<Expr>,
) -> (String, Option<String>, Option<Names>, Option<Values>) {
    let (mut names, mut values) = (update.names, update.values);
    let condition = condition.map(|c| {
        names.extend(c.names);
        values.extend(c.values);
        c.text
    });
    (update.text, condition, opt(names), opt(values))
}

/// Writes that happen together or not at all. An item may appear once.
#[derive(Clone, Debug, Default)]
pub struct Tx {
    actions: Vec<TransactWriteItem>,
}

/// Why a transaction wrote nothing.
#[derive(Debug)]
pub enum TxError {
    /// These actions' conditions did not hold (indexes, ascending).
    Condition(Vec<usize>),
    Failed(Error),
}

impl TxError {
    /// For a caller to which no condition can legitimately fail.
    pub fn unexpected(self, context: &str) -> Error {
        match self {
            TxError::Failed(e) => e,
            TxError::Condition(at) => {
                Error::Database(format!("{context}: conditions {at:?} failed"))
            }
        }
    }
    /// Whether action `index`'s condition failed.
    pub fn failed_at(&self, index: usize) -> bool {
        matches!(self, TxError::Condition(at) if at.contains(&index))
    }
}

impl Tx {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.actions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    fn push(&mut self, action: TransactWriteItem) -> usize {
        self.actions.push(action);
        self.actions.len() - 1
    }

    pub fn put(&mut self, table: &Table, item: Item, condition: Option<Expr>) -> usize {
        let c = condition.unwrap_or_default();
        let put = Put::builder()
            .table_name(table.name())
            .set_item(Some(item.into_attributes()))
            .set_condition_expression((!c.text.is_empty()).then_some(c.text))
            .set_expression_attribute_names(opt(c.names))
            .set_expression_attribute_values(opt(c.values))
            .build()
            .expect("table and item are set");
        self.push(TransactWriteItem::builder().put(put).build())
    }

    pub fn update(
        &mut self,
        table: &Table,
        key: Key,
        update: Expr,
        condition: Option<Expr>,
    ) -> usize {
        let (text, condition, names, values) = merged(update, condition);
        let update = Update::builder()
            .table_name(table.name())
            .set_key(Some(key_attributes(key)))
            .update_expression(text)
            .set_condition_expression(condition)
            .set_expression_attribute_names(names)
            .set_expression_attribute_values(values)
            .build()
            .expect("table, key and expression are set");
        self.push(TransactWriteItem::builder().update(update).build())
    }

    pub fn delete(&mut self, table: &Table, key: Key, condition: Option<Expr>) -> usize {
        let c = condition.unwrap_or_default();
        let delete = Delete::builder()
            .table_name(table.name())
            .set_key(Some(key_attributes(key)))
            .set_condition_expression((!c.text.is_empty()).then_some(c.text))
            .set_expression_attribute_names(opt(c.names))
            .set_expression_attribute_values(opt(c.values))
            .build()
            .expect("table and key are set");
        self.push(TransactWriteItem::builder().delete(delete).build())
    }

    /// Write nothing at `key`, but require `condition` of it.
    pub fn check(&mut self, table: &Table, key: Key, condition: Expr) -> usize {
        let check = ConditionCheck::builder()
            .table_name(table.name())
            .set_key(Some(key_attributes(key)))
            .condition_expression(condition.text)
            .set_expression_attribute_names(opt(condition.names))
            .set_expression_attribute_values(opt(condition.values))
            .build()
            .expect("table, key and condition are set");
        self.push(TransactWriteItem::builder().condition_check(check).build())
    }
}

#[derive(Debug, PartialEq)]
enum Cancelled {
    Condition(Vec<usize>),
    /// Nothing was written, and trying again may succeed. If another
    /// transaction was at work on one item, a condition that failed on
    /// another may have seen its result, and the conflicting one's own
    /// condition was not evaluated: which rule was broken is not known yet.
    Retry(Vec<usize>),
    Fatal,
}

/// What the cancellation reasons, one code per action, call for.
fn classify(codes: &[&str]) -> Cancelled {
    let failed: Vec<usize> = (0..codes.len())
        .filter(|i| codes[*i] == "ConditionalCheckFailed")
        .collect();
    let transient = |code: &&str| {
        matches!(
            *code,
            "TransactionConflict" | "ProvisionedThroughputExceeded" | "ThrottlingError"
        )
    };
    if codes.iter().any(transient) {
        Cancelled::Retry(failed)
    } else if !failed.is_empty() {
        Cancelled::Condition(failed)
    } else {
        Cancelled::Fatal
    }
}

/// Full jitter: up to 10 ms, doubling, at most 640 ms.
pub(crate) async fn backoff(attempt: u32) {
    let ceiling = 10_000u64 << attempt.min(6);
    tokio::time::sleep(Duration::from_micros(OsRng.next_u64() % ceiling)).await;
}

impl Table {
    /// Commit `tx`. An empty one succeeds.
    pub async fn commit(&self, tx: Tx) -> Result<(), TxError> {
        if tx.is_empty() {
            return Ok(());
        }
        if tx.len() > MAX_ACTIONS {
            return Err(TxError::Failed(Error::Internal(format!(
                "a transaction of {} actions; DynamoDB takes {MAX_ACTIONS}",
                tx.len()
            ))));
        }
        // The token makes the SDK's own retry of a lost response return the
        // first attempt's success instead of a failed condition.
        let mut token = Uuid::new_v4().to_string();
        let mut conditions = Vec::new();
        for attempt in 0..MAX_ATTEMPTS {
            let error = match Box::pin(
                self.client()
                    .transact_write_items()
                    .client_request_token(&token)
                    .set_transact_items(Some(tx.actions.clone()))
                    .send(),
            )
            .await
            {
                Ok(_) => return Ok(()),
                Err(error) => error,
            };
            match error.as_service_error() {
                Some(TransactWriteItemsError::TransactionCanceledException(cancelled)) => {
                    let codes: Vec<&str> = cancelled
                        .cancellation_reasons()
                        .iter()
                        .map(|reason| reason.code().unwrap_or("None"))
                        .collect();
                    match classify(&codes) {
                        Cancelled::Condition(at) => return Err(TxError::Condition(at)),
                        Cancelled::Fatal => {
                            return Err(TxError::Failed(Error::Database(format!(
                                "transaction cancelled: {codes:?}"
                            ))))
                        }
                        // Nothing was written: this is a new transaction.
                        Cancelled::Retry(failed) => {
                            token = Uuid::new_v4().to_string();
                            conditions = failed;
                        }
                    }
                }
                Some(e) if e.code() == Some("TransactionInProgressException") => {}
                _ => return Err(TxError::Failed(sdk_error("TransactWriteItems", error))),
            }
            tracing::debug!(attempt, "transaction conflict, trying again");
            backoff(attempt).await;
        }
        if !conditions.is_empty() {
            return Err(TxError::Condition(conditions));
        }
        Err(TxError::Failed(Error::Database(format!(
            "a transaction still conflicted after {MAX_ATTEMPTS} attempts"
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_cancellation_without_conflicts_tells_which_condition_failed() {
        assert_eq!(
            classify(&["None", "ConditionalCheckFailed"]),
            Cancelled::Condition(vec![1])
        );
        assert_eq!(
            classify(&["TransactionConflict", "ConditionalCheckFailed"]),
            Cancelled::Retry(vec![1])
        );
        assert_eq!(classify(&["ThrottlingError"]), Cancelled::Retry(vec![]));
        assert_eq!(classify(&["ValidationError", "None"]), Cancelled::Fatal);
        assert_eq!(classify(&[]), Cancelled::Fatal);
    }
}
