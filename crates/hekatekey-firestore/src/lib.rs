//! Native Google Cloud Firestore storage for Hekatekey.
//!
//! Documents use their BSON representation encoded in native Firestore documents.
//! Reads and writes go through Firestore gRPC calls; no MongoDB endpoint or
//! protocol compatibility mode is involved. Transactions verify every changed
//! document and a revision document per collection before committing.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod collection;
pub mod connect;
pub mod db;
mod error;
pub mod lease;
mod plan;
pub mod ports;
pub mod schema;
pub mod store;
pub mod tx;
pub mod unique;
mod value;
pub mod work;

pub use bson;
pub use collection::Cursor;
pub use db::Db;
pub use ports::{storage, FirestoreDiagnostics, FirestorePruner};
pub use tx::{Tx, TxError};
pub use unique::Unique;
