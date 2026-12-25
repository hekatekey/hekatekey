//! DynamoDB diagnostics and native-TTL no-op pruner.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::storage::{PruneReport, StorageDiagnostics, StoragePruner};

use crate::table::sdk_error;

store!(
    /// DynamoDB health probe (`DescribeTable`). Reports no SQL connection pool
    /// stats (`pool_stats()` returns `None`).
    DynamoDiagnostics
);

#[async_trait]
impl StorageDiagnostics for DynamoDiagnostics {
    async fn ping(&self) -> Result<(), Error> {
        self.table
            .client()
            .describe_table()
            .table_name(self.table.name())
            .send()
            .await
            .map(|_| ())
            .map_err(|e| sdk_error("describe_table", e))
    }
}

/// No-op [`StoragePruner`] for DynamoDB, which reclaims expired items through
/// native table TTL.
#[derive(Clone, Copy, Debug, Default)]
pub struct DynamoPruner;

impl DynamoPruner {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StoragePruner for DynamoPruner {
    async fn prune_expired(&self, _now: DateTime<Utc>) -> Result<PruneReport, Error> {
        Ok(PruneReport::default())
    }
}
