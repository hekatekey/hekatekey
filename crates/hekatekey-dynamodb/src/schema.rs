//! The table: created by `hekatekey init --create-table`, or by the
//! operator's own tooling and then checked.

use std::time::Duration;

use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, GlobalSecondaryIndex, KeySchemaElement, KeyType,
    PointInTimeRecoverySpecification, Projection, ProjectionType, ScalarAttributeType, TableStatus,
    TimeToLiveSpecification, TimeToLiveStatus,
};
use hekatekey_core::Error;

use crate::item::TTL;
use crate::table::{sdk_error, Table};

/// The indexes. An item is in one only while it has both its attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Index {
    /// What background workers have to do, by due time.
    Work,
    /// Installation-wide listings and sweeps, by time.
    Scan,
}

impl Index {
    pub const ALL: [Index; 2] = [Index::Work, Index::Scan];

    pub fn name(self) -> &'static str {
        match self {
            Index::Work => "work",
            Index::Scan => "scan",
        }
    }
    /// Its partition and sort attributes.
    pub fn attributes(self) -> (&'static str, &'static str) {
        match self {
            Index::Work => ("wpk", "wsk"),
            Index::Scan => ("spk", "ssk"),
        }
    }
}

/// Protections of a new table. Both on by default; DynamoDB Local has
/// neither.
#[derive(Clone, Copy, Debug)]
pub struct TableOptions {
    pub deletion_protection: bool,
    pub point_in_time_recovery: bool,
}

impl Default for TableOptions {
    fn default() -> Self {
        TableOptions {
            deletion_protection: true,
            point_in_time_recovery: true,
        }
    }
}

const ACTIVE_CHECKS: u32 = 120;
const ACTIVE_INTERVAL: Duration = Duration::from_millis(500);

fn key_schema(pk: &str, sk: &str) -> Vec<KeySchemaElement> {
    [(pk, KeyType::Hash), (sk, KeyType::Range)]
        .into_iter()
        .map(|(name, kind)| {
            KeySchemaElement::builder()
                .attribute_name(name)
                .key_type(kind)
                .build()
                .expect("name and type are set")
        })
        .collect()
}

fn is_key(schema: &[KeySchemaElement], pk: &str, sk: &str) -> bool {
    schema == key_schema(pk, sk)
}

/// Create the table, wait for it, and turn on TTL and the protections asked
/// for. Fails when a table by that name exists.
pub async fn create(table: &Table, options: TableOptions) -> Result<(), Error> {
    let mut names = vec!["pk", "sk"];
    for index in Index::ALL {
        let (pk, sk) = index.attributes();
        names.extend([pk, sk]);
    }
    let attributes = names
        .into_iter()
        .map(|name| {
            AttributeDefinition::builder()
                .attribute_name(name)
                .attribute_type(ScalarAttributeType::S)
                .build()
                .expect("name and type are set")
        })
        .collect();
    let indexes = Index::ALL
        .into_iter()
        .map(|index| {
            let (pk, sk) = index.attributes();
            GlobalSecondaryIndex::builder()
                .index_name(index.name())
                .set_key_schema(Some(key_schema(pk, sk)))
                .projection(
                    Projection::builder()
                        .projection_type(ProjectionType::KeysOnly)
                        .build(),
                )
                .build()
                .expect("name and keys are set")
        })
        .collect();
    table
        .client()
        .create_table()
        .table_name(table.name())
        .billing_mode(BillingMode::PayPerRequest)
        .set_attribute_definitions(Some(attributes))
        .set_key_schema(Some(key_schema("pk", "sk")))
        .set_global_secondary_indexes(Some(indexes))
        .deletion_protection_enabled(options.deletion_protection)
        .send()
        .await
        .map_err(|e| sdk_error("CreateTable", e))?;
    wait_until_active(table).await?;
    table
        .client()
        .update_time_to_live()
        .table_name(table.name())
        .time_to_live_specification(
            TimeToLiveSpecification::builder()
                .enabled(true)
                .attribute_name(TTL)
                .build()
                .expect("flag and name are set"),
        )
        .send()
        .await
        .map_err(|e| sdk_error("UpdateTimeToLive", e))?;
    if options.point_in_time_recovery {
        enable_recovery(table).await?;
    }
    Ok(())
}

/// Turn on point-in-time recovery. DynamoDB refuses it for a while after the
/// table becomes active, so that refusal is waited out.
async fn enable_recovery(table: &Table) -> Result<(), Error> {
    let request = table
        .client()
        .update_continuous_backups()
        .table_name(table.name())
        .point_in_time_recovery_specification(
            PointInTimeRecoverySpecification::builder()
                .point_in_time_recovery_enabled(true)
                .build()
                .expect("flag is set"),
        );
    for _ in 0..ACTIVE_CHECKS {
        match request.clone().send().await {
            Ok(_) => return Ok(()),
            Err(e)
                if e.as_service_error()
                    .is_some_and(|e| e.is_continuous_backups_unavailable_exception()) =>
            {
                tokio::time::sleep(ACTIVE_INTERVAL).await
            }
            Err(e) => return Err(sdk_error("UpdateContinuousBackups", e)),
        }
    }
    Err(Error::Database(format!(
        "table `{}` was created, but point-in-time recovery is still unavailable",
        table.name()
    )))
}

async fn wait_until_active(table: &Table) -> Result<(), Error> {
    for _ in 0..ACTIVE_CHECKS {
        let found = table
            .client()
            .describe_table()
            .table_name(table.name())
            .send()
            .await
            .map_err(|e| sdk_error("DescribeTable", e))?;
        if found.table().and_then(|t| t.table_status()) == Some(&TableStatus::Active) {
            return Ok(());
        }
        tokio::time::sleep(ACTIVE_INTERVAL).await;
    }
    Err(Error::Database(format!(
        "table `{}` did not become active",
        table.name()
    )))
}

/// Check that an existing table has the keys, indexes and TTL this crate
/// needs, waiting for it if it is still being created. The error lists
/// everything that is wrong.
pub async fn check(table: &Table) -> Result<(), Error> {
    wait_until_active(table).await?;
    let found = table
        .client()
        .describe_table()
        .table_name(table.name())
        .send()
        .await
        .map_err(|e| sdk_error("DescribeTable", e))?;
    let mut problems = Vec::new();
    let description = found.table();
    if !description.is_some_and(|t| is_key(t.key_schema(), "pk", "sk")) {
        problems.push("its key must be `pk` (partition) and `sk` (sort)".to_string());
    }
    for index in Index::ALL {
        let (pk, sk) = index.attributes();
        let present = description
            .map(|t| t.global_secondary_indexes())
            .unwrap_or_default()
            .iter()
            .any(|i| i.index_name() == Some(index.name()) && is_key(i.key_schema(), pk, sk));
        if !present {
            problems.push(format!(
                "it needs a global secondary index `{}` on `{pk}` and `{sk}`",
                index.name()
            ));
        }
    }
    let ttl = table
        .client()
        .describe_time_to_live()
        .table_name(table.name())
        .send()
        .await
        .map_err(|e| sdk_error("DescribeTimeToLive", e))?;
    let enabled = ttl.time_to_live_description().is_some_and(|t| {
        t.attribute_name() == Some(TTL)
            && matches!(
                t.time_to_live_status(),
                Some(TimeToLiveStatus::Enabled | TimeToLiveStatus::Enabling)
            )
    });
    if !enabled {
        problems.push(format!("TTL must be enabled on `{TTL}`"));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Error::invalid(
            "table",
            format!("`{}` cannot be used: {}", table.name(), problems.join("; ")),
        ))
    }
}
