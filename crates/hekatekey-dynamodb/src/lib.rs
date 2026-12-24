//! Amazon DynamoDB storage for Hekatekey, in one table. The design, and why
//! each guarantee holds, is in `docs/dynamodb-design.md`.
//!
//! This crate is being built (#48): so far it has the foundation every store
//! uses, and no store.
//!
//! - [`key`]: how keys are spelled, and hashing of outside strings.
//! - [`item`]: reading and writing an item's attributes.
//! - [`table`]: strongly consistent reads, conditional writes, batches.
//! - [`tx`]: transactions, retried on conflict, and which condition failed.
//! - [`unique`]: uniqueness across items.
//! - [`schema`]: creating the table, and checking one that exists.

#![forbid(unsafe_code)]

pub mod item;
pub mod key;
pub mod schema;
pub mod table;
pub mod tx;
pub mod unique;

pub use aws_sdk_dynamodb::Client;
pub use item::Item;
pub use key::Key;
pub use table::Table;
pub use tx::{Tx, TxError};
