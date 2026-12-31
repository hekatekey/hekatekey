//! The table: created by `hekatekey init --create-table`, or by the
//! operator's own tooling and then checked.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, GlobalSecondaryIndex, KeySchemaElement, KeyType,
    PointInTimeRecoverySpecification, Projection, ProjectionType, ScalarAttributeType, TableStatus,
    TimeToLiveSpecification, TimeToLiveStatus,
};
use hekatekey_core::Error;
use hekatekey_identity::otp_channel::normalize_e164;
use uuid::Uuid;

use crate::item::{Item, TTL};
use crate::key::Key;
use crate::store::{lost_race, oidc::phone_sentinel, org_pk, user_key, MAX_RACES};
use crate::table::{sdk_error, Table};
use crate::tx::{backoff, Expr, Tx};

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
        backfill_verified_phones(table).await?;
        Ok(())
    } else {
        Err(Error::invalid(
            "table",
            format!("`{}` cannot be used: {}", table.name(), problems.join("; ")),
        ))
    }
}

const VERIFIED_PHONE_BACKFILL_MARKER: &str = "MIGRATION#verified_phone_backfill_v1";

fn rewrite_profile_json(
    raw: Option<&str>,
    verified: bool,
    canonical_phone: Option<&str>,
) -> Option<String> {
    let raw = raw?;
    let mut val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object_mut()?;
    obj.insert(
        "phone_number_verified".to_string(),
        serde_json::Value::Bool(verified),
    );
    if let Some(phone) = canonical_phone {
        obj.insert(
            "phone_number".to_string(),
            serde_json::Value::String(phone.to_string()),
        );
    }
    serde_json::to_string(&val).ok()
}

#[derive(Debug, Default)]
struct DynamoVerifiedPhonePlan {
    clear_verified: Vec<(Uuid, Option<String>)>,
    unset_stale: Vec<Uuid>,
    ensure_canonical: Vec<(Uuid, String)>,
}

fn plan_verified_phone_backfill(items: &[Item]) -> Result<DynamoVerifiedPhonePlan, Error> {
    let mut plan = DynamoVerifiedPhonePlan::default();
    let mut by_canonical: HashMap<String, Vec<(Uuid, Option<String>)>> = HashMap::new();

    for item in items {
        let Ok(user_id) = item.uuid("user_id") else {
            continue;
        };
        let existing_vphone = item.opt_str("verified_phone_number")?.map(str::to_string);
        let raw_profile = item.opt_str("profile")?.map(str::to_string);
        let parsed: Option<serde_json::Value> = raw_profile
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let verified = parsed
            .as_ref()
            .and_then(|v| v.get("phone_number_verified"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let profile_phone = parsed
            .as_ref()
            .and_then(|v| v.get("phone_number"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);

        if verified {
            let raw = profile_phone.as_deref().or(existing_vphone.as_deref());
            match raw.and_then(|s| normalize_e164(s).ok()) {
                Some(canonical) => {
                    by_canonical
                        .entry(canonical)
                        .or_default()
                        .push((user_id, profile_phone));
                }
                None => plan.clear_verified.push((user_id, profile_phone)),
            }
        } else if existing_vphone.is_some() {
            plan.unset_stale.push(user_id);
        }
    }

    for (canonical, owners) in by_canonical {
        if owners.len() > 1 {
            for (user_id, profile_phone) in owners {
                plan.clear_verified.push((user_id, profile_phone));
            }
        } else if let Some((user_id, _)) = owners.into_iter().next() {
            plan.ensure_canonical.push((user_id, canonical));
        }
    }

    Ok(plan)
}

/// Enumerate every organization member account using only `Query` +
/// `BatchGetItem` (never `dynamodb:Scan`, which least-privilege AWS Lambda IAM
/// policies intentionally do not grant).
async fn query_member_user_items(table: &Table) -> Result<Vec<Item>, Error> {
    let mut user_ids = BTreeSet::new();
    for org_item in table.query("ORGANIZATIONS", "").await? {
        let org_id = org_item.uuid("org_id")?;
        for member in table.query(&org_pk(org_id), "MEMBER#").await? {
            user_ids.insert(member.uuid("user_id")?);
        }
    }
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<Key> = user_ids.into_iter().map(user_key).collect();
    Ok(table.get_many(&keys).await?.into_iter().flatten().collect())
}

async fn clear_user_verified_phone(
    table: &Table,
    user_id: Uuid,
    expected_phone: Option<Option<&str>>,
) -> Result<(), Error> {
    let owner = user_id.to_string();
    for attempt in 0..MAX_RACES {
        let Some(user) = table.get(user_key(user_id)).await? else {
            return Ok(());
        };
        let old_vphone = user.opt_str("verified_phone_number")?.map(str::to_string);
        let raw_profile = user.opt_str("profile")?;
        if let Some(expected) = expected_phone {
            let parsed: Option<serde_json::Value> =
                raw_profile.and_then(|s| serde_json::from_str(s).ok());
            let cur_verified = parsed
                .as_ref()
                .and_then(|v| v.get("phone_number_verified"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let cur_phone = parsed
                .as_ref()
                .and_then(|v| v.get("phone_number"))
                .and_then(serde_json::Value::as_str);
            if !cur_verified || cur_phone != expected {
                return Ok(());
            }
        }
        let rewritten = rewrite_profile_json(raw_profile, false, None);
        let mut tx = Tx::new();
        let mut release = None;
        if let Some(old) = old_vphone.as_deref() {
            if phone_sentinel(&[old]).owner(table).await?.as_deref() == Some(owner.as_str()) {
                release = Some(phone_sentinel(&[old]).release(table, &mut tx, &owner));
            }
        }
        let mut update = if rewritten.is_some() {
            Expr::new("SET #profile = :profile, v = v + :one REMOVE verified_phone_number")
                .name("#profile", "profile")
                .value(":one", 1)
        } else {
            Expr::new("SET v = v + :one REMOVE verified_phone_number").value(":one", 1)
        };
        if let Some(profile_json) = &rewritten {
            update = update.value(":profile", profile_json.as_str());
        }
        let put = tx.update(
            table,
            user_key(user_id),
            update,
            Some(Expr::at_revision(user.revision()?)),
        );
        match table.commit(tx).await {
            Ok(()) => return Ok(()),
            Err(e) if e.failed_at(put) || release.is_some_and(|idx| e.failed_at(idx)) => {
                backoff(attempt).await;
            }
            Err(e) => return Err(e.unexpected("backfill clear verified phone")),
        }
    }
    Err(lost_race("backfill_clear_verified_phone"))
}

async fn ensure_user_verified_phone(
    table: &Table,
    user_id: Uuid,
    canonical: &str,
) -> Result<bool, Error> {
    let owner = user_id.to_string();
    for attempt in 0..MAX_RACES {
        let Some(user) = table.get(user_key(user_id)).await? else {
            return Ok(false);
        };
        let old_vphone = user.opt_str("verified_phone_number")?.map(str::to_string);
        let raw_profile = user.opt_str("profile")?.map(str::to_string);
        let parsed: Option<serde_json::Value> = raw_profile
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let still_verified = parsed
            .as_ref()
            .and_then(|v| v.get("phone_number_verified"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !still_verified {
            return Ok(false);
        }
        let current_canonical = parsed
            .as_ref()
            .and_then(|v| v.get("phone_number"))
            .and_then(serde_json::Value::as_str)
            .or(old_vphone.as_deref())
            .and_then(|s| normalize_e164(s).ok());
        if current_canonical.as_deref() != Some(canonical) {
            // A concurrent profile update changed this account's phone number.
            return Ok(false);
        }

        let sentinel_owner = phone_sentinel(&[canonical]).owner(table).await?;
        let mut tx = Tx::new();
        let mut claim = None;
        let mut release_old = None;

        match sentinel_owner.as_deref() {
            Some(existing) if existing == owner.as_str() => {
                if old_vphone.as_deref() == Some(canonical)
                    && parsed
                        .as_ref()
                        .and_then(|v| v.get("phone_number"))
                        .and_then(serde_json::Value::as_str)
                        == Some(canonical)
                {
                    return Ok(false);
                }
            }
            Some(_) => {
                // Another account already claimed this sentinel: fail closed.
                clear_user_verified_phone(table, user_id, None).await?;
                return Ok(false);
            }
            None => {
                claim = Some(phone_sentinel(&[canonical]).claim(table, &mut tx, &owner));
            }
        }

        if let Some(old) = old_vphone.as_deref() {
            if old != canonical
                && phone_sentinel(&[old]).owner(table).await?.as_deref() == Some(owner.as_str())
            {
                release_old = Some(phone_sentinel(&[old]).release(table, &mut tx, &owner));
            }
        }

        let rewritten = rewrite_profile_json(raw_profile.as_deref(), true, Some(canonical));
        let mut update = if rewritten.is_some() {
            Expr::new("SET #profile = :profile, verified_phone_number = :vphone, v = v + :one")
                .name("#profile", "profile")
                .value(":vphone", canonical)
                .value(":one", 1)
        } else {
            Expr::new("SET verified_phone_number = :vphone, v = v + :one")
                .value(":vphone", canonical)
                .value(":one", 1)
        };
        if let Some(profile_json) = &rewritten {
            update = update.value(":profile", profile_json.as_str());
        }
        let put = tx.update(
            table,
            user_key(user_id),
            update,
            Some(Expr::at_revision(user.revision()?)),
        );
        match table.commit(tx).await {
            Ok(()) => return Ok(true),
            Err(e) if claim.is_some_and(|idx| e.failed_at(idx)) => {
                // Sentinel raced with another live owner: fail closed.
                clear_user_verified_phone(table, user_id, None).await?;
                return Ok(false);
            }
            Err(e) if e.failed_at(put) || release_old.is_some_and(|idx| e.failed_at(idx)) => {
                backoff(attempt).await;
            }
            Err(e) => return Err(e.unexpected("backfill verified phone")),
        }
    }
    Err(lost_race("backfill_verified_phone"))
}

/// One-time idempotent backfill of `verified_phone_number` attributes and
/// `VERIFIED_PHONE` uniqueness sentinels for pre-upgrade DynamoDB user items.
///
/// Guarded by a metadata marker item (`MIGRATION#verified_phone_backfill_v1`)
/// so steady-state boots perform a single `GetItem` and return immediately.
pub async fn backfill_verified_phones(table: &Table) -> Result<(), Error> {
    let marker_key = Key::meta(VERIFIED_PHONE_BACKFILL_MARKER);
    if table.get(marker_key.clone()).await?.is_some() {
        return Ok(());
    }

    let users = query_member_user_items(table).await?;
    let plan = plan_verified_phone_backfill(&users)?;

    for (user_id, expected_phone) in &plan.clear_verified {
        clear_user_verified_phone(table, *user_id, Some(expected_phone.as_deref())).await?;
    }
    for user_id in &plan.unset_stale {
        clear_user_verified_phone(table, *user_id, None).await?;
    }
    let mut backfilled = 0_usize;
    for (user_id, canonical) in &plan.ensure_canonical {
        if ensure_user_verified_phone(table, *user_id, canonical).await? {
            backfilled += 1;
        }
    }

    let marker = Item::new(marker_key, "migration");
    let _ = table.put(marker, Some(Expr::absent())).await?;

    if !plan.clear_verified.is_empty() {
        tracing::warn!(
            count = plan.clear_verified.len(),
            "cleared phone_number_verified on DynamoDB accounts with duplicate or invalid verified phones during migration"
        );
    }
    if backfilled > 0 {
        tracing::info!(
            count = backfilled,
            "backfilled canonical verified_phone_number and sentinels on DynamoDB user items"
        );
    }
    Ok(())
}
