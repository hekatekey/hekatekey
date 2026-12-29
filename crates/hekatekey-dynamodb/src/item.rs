//! An item's attributes, typed.
//!
//! Times are numbers, in microseconds since the epoch: the resolution
//! PostgreSQL keeps, and comparable in a condition. JSON documents are
//! strings, so they come back exactly as written. An absent attribute is
//! `None`; no attribute is ever stored as null.

use std::collections::HashMap;

use aws_sdk_dynamodb::primitives::Blob;
use aws_sdk_dynamodb::types::AttributeValue;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde_json::Value;
use uuid::Uuid;

use crate::key::Key;

/// The item type, for people reading the table.
pub const TYPE: &str = "t";
/// The revision that optimistic locking compares.
pub const REVISION: &str = "v";
/// When DynamoDB may delete the item, in epoch seconds. Never an expiry:
/// see [`Item::with_ttl`].
pub const TTL: &str = "ttl";

/// A value that can be an attribute.
pub trait IntoAttribute {
    fn into_attribute(self) -> AttributeValue;
}

impl IntoAttribute for AttributeValue {
    fn into_attribute(self) -> AttributeValue {
        self
    }
}
impl IntoAttribute for &str {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::S(self.to_string())
    }
}
impl IntoAttribute for String {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::S(self)
    }
}
impl IntoAttribute for Uuid {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::S(self.to_string())
    }
}
impl IntoAttribute for bool {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::Bool(self)
    }
}
impl IntoAttribute for i64 {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::N(self.to_string())
    }
}
impl IntoAttribute for DateTime<Utc> {
    fn into_attribute(self) -> AttributeValue {
        self.timestamp_micros().into_attribute()
    }
}
impl IntoAttribute for &[u8] {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::B(Blob::new(self))
    }
}
impl IntoAttribute for &Value {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::S(self.to_string())
    }
}
impl IntoAttribute for &[String] {
    fn into_attribute(self) -> AttributeValue {
        AttributeValue::L(self.iter().cloned().map(AttributeValue::S).collect())
    }
}

/// One item, key included.
#[derive(Clone, Debug, PartialEq)]
pub struct Item(HashMap<String, AttributeValue>);

impl Item {
    /// An item at `key`, of type `kind`, at revision 1.
    pub fn new(key: Key, kind: &str) -> Self {
        Item(HashMap::new())
            .with("pk", key.pk)
            .with("sk", key.sk)
            .with(TYPE, kind)
            .with(REVISION, 1)
    }

    pub fn with(mut self, name: &str, value: impl IntoAttribute) -> Self {
        self.0.insert(name.to_string(), value.into_attribute());
        self
    }

    /// `None` leaves the attribute out.
    pub fn with_opt(self, name: &str, value: Option<impl IntoAttribute>) -> Self {
        match value {
            Some(value) => self.with(name, value),
            None => self,
        }
    }

    /// Let DynamoDB delete the item some time after `at`. It may take days,
    /// so whatever reads the item must still compare the real expiry.
    pub fn with_ttl(self, at: DateTime<Utc>) -> Self {
        self.with(TTL, at.timestamp())
    }

    pub fn from_attributes(attributes: HashMap<String, AttributeValue>) -> Self {
        Item(attributes)
    }

    pub fn into_attributes(self) -> HashMap<String, AttributeValue> {
        self.0
    }

    pub fn key(&self) -> Result<Key, Error> {
        Ok(Key::new(self.str("pk")?, self.str("sk")?))
    }

    pub fn revision(&self) -> Result<i64, Error> {
        self.int(REVISION)
    }

    fn bad(&self, name: &str) -> Error {
        // The key and the attribute's name, never its value: it may be a
        // secret, and this ends up in logs.
        let part = |n: &str| match self.0.get(n) {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => "?".to_string(),
        };
        Error::Database(format!(
            "item {} / {}: attribute `{name}` is missing or malformed",
            part("pk"),
            part("sk")
        ))
    }

    fn read<'a, T>(
        &'a self,
        name: &str,
        parse: impl FnOnce(&'a AttributeValue) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        match self.0.get(name) {
            None => Ok(None),
            Some(value) => parse(value).map(Some).ok_or_else(|| self.bad(name)),
        }
    }

    pub fn opt_str(&self, name: &str) -> Result<Option<&str>, Error> {
        self.read(name, |v| v.as_s().ok().map(String::as_str))
    }
    pub fn str(&self, name: &str) -> Result<&str, Error> {
        self.opt_str(name)?.ok_or_else(|| self.bad(name))
    }
    pub fn opt_uuid(&self, name: &str) -> Result<Option<Uuid>, Error> {
        self.read(name, |v| Uuid::parse_str(v.as_s().ok()?).ok())
    }
    pub fn uuid(&self, name: &str) -> Result<Uuid, Error> {
        self.opt_uuid(name)?.ok_or_else(|| self.bad(name))
    }
    pub fn opt_int(&self, name: &str) -> Result<Option<i64>, Error> {
        self.read(name, |v| v.as_n().ok()?.parse().ok())
    }
    pub fn int(&self, name: &str) -> Result<i64, Error> {
        self.opt_int(name)?.ok_or_else(|| self.bad(name))
    }
    pub fn opt_time(&self, name: &str) -> Result<Option<DateTime<Utc>>, Error> {
        self.read(name, |v| {
            DateTime::from_timestamp_micros(v.as_n().ok()?.parse().ok()?)
        })
    }
    pub fn time(&self, name: &str) -> Result<DateTime<Utc>, Error> {
        self.opt_time(name)?.ok_or_else(|| self.bad(name))
    }
    pub fn opt_bool(&self, name: &str) -> Result<Option<bool>, Error> {
        self.read(name, |v| v.as_bool().ok().copied())
    }
    /// An absent flag is `false`.
    pub fn flag(&self, name: &str) -> Result<bool, Error> {
        Ok(self.opt_bool(name)?.unwrap_or(false))
    }
    pub fn opt_bytes(&self, name: &str) -> Result<Option<&[u8]>, Error> {
        self.read(name, |v| v.as_b().ok().map(Blob::as_ref))
    }
    pub fn bytes(&self, name: &str) -> Result<&[u8], Error> {
        self.opt_bytes(name)?.ok_or_else(|| self.bad(name))
    }
    pub fn opt_json(&self, name: &str) -> Result<Option<Value>, Error> {
        self.read(name, |v| serde_json::from_str(v.as_s().ok()?).ok())
    }
    pub fn json(&self, name: &str) -> Result<Value, Error> {
        self.opt_json(name)?.ok_or_else(|| self.bad(name))
    }
    /// An absent list is empty.
    pub fn strings(&self, name: &str) -> Result<Vec<String>, Error> {
        Ok(self
            .read(name, |v| {
                v.as_l()
                    .ok()?
                    .iter()
                    .map(|s| s.as_s().ok().cloned())
                    .collect()
            })?
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_type_reads_back_as_written() {
        let id = Uuid::now_v7();
        let at = DateTime::from_timestamp_micros(1_700_000_000_123_456).unwrap();
        let document = json!({"n": 1.10, "big": 9_007_199_254_740_993_i64, "s": "é"});
        let names = ["b".to_string(), "a".to_string()];
        let item = Item::new(Key::meta("X#1"), "x")
            .with("id", id)
            .with("at", at)
            .with("doc", &document)
            .with("names", &names[..])
            .with("raw", &b"\x00\xff"[..])
            .with("on", true)
            .with_opt("none", None::<&str>)
            .with_ttl(at);
        let item = Item::from_attributes(item.into_attributes());
        assert_eq!(item.key().unwrap(), Key::new("X#1", "META"));
        assert_eq!(item.revision().unwrap(), 1);
        assert_eq!(item.uuid("id").unwrap(), id);
        assert_eq!(item.time("at").unwrap(), at);
        assert_eq!(item.json("doc").unwrap(), document);
        assert_eq!(item.strings("names").unwrap(), names);
        assert_eq!(item.bytes("raw").unwrap(), b"\x00\xff");
        assert!(item.flag("on").unwrap());
        assert_eq!(item.int(TTL).unwrap(), 1_700_000_000);
        assert_eq!(item.opt_str("none").unwrap(), None);
        assert!(!item.flag("none").unwrap());
        assert!(item.strings("none").unwrap().is_empty());
    }

    #[test]
    fn a_malformed_attribute_is_an_error_that_does_not_show_its_value() {
        let item = Item::new(Key::meta("X#1"), "x").with("id", "hunter2");
        let error = item.opt_uuid("id").unwrap_err().to_string();
        assert!(error.contains("X#1") && error.contains("`id`"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
        assert!(item.str("absent").is_err());
    }
}
