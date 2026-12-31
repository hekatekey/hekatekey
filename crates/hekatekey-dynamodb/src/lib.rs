//! Amazon DynamoDB storage for Hekatekey, in one table. The design, and why
//! each guarantee holds, is in `docs/dynamodb-design.md`.
//!
//! This crate is being built (#48): so far it has the foundation every store
//! uses, and the identity stores ([`store`]).
//!
//! - [`key`]: how keys are spelled, and hashing of outside strings.
//! - [`item`]: reading and writing an item's attributes.
//! - [`table`]: strongly consistent reads, conditional writes, batches.
//! - [`tx`]: transactions, retried on conflict, and which condition failed.
//! - [`unique`]: uniqueness across items.
//! - [`work`]: what a revocation or deletion leaves to finish.
//! - [`schema`]: creating the table, and checking one that exists.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod connect;
pub mod item;
pub mod key;
pub mod ports;
pub mod schema;
pub mod store;
pub mod table;
pub mod tx;
pub mod unique;
pub mod work;

pub use aws_sdk_dynamodb::Client;
pub use item::Item;
pub use key::Key;
pub use ports::storage;
pub use table::Table;
pub use tx::{Tx, TxError};
