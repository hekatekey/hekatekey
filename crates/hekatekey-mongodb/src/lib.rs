//! MongoDB storage for Hekatekey. The design, and why each guarantee holds, is
//! in `docs/mongodb-design.md`.
//!
//! This crate is being built (#137): so far it has the foundation every store
//! uses, and the first stores.
//!
//! - [`connect`]: which servers and URLs are accepted, and with what settings.
//! - [`db`]: the collections, and the reads that authorize.
//! - [`tx`]: transactions, run again on conflict.
//! - [`unique`]: uniqueness across documents.
//! - [`lease`]: work that one instance does at a time.
//! - [`schema`]: collections and indexes, created in numbered steps.
//! - [`work`]: deleting what belongs to something deleted.
//! - [`store`]: the storage traits.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod connect;
pub mod db;
pub mod firestore;
pub mod lease;
mod plan;
pub mod ports;
pub mod schema;
pub mod store;
pub mod tx;
pub mod unique;
mod value;
pub mod work;

pub use db::Db;
pub use mongodb::bson;
pub use ports::{storage, MongoDiagnostics, MongoPruner};
pub use tx::{Tx, TxError};
pub use unique::Unique;
