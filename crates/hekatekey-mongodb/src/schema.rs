//! Collections, created in numbered steps.
//!
//! They are created before anything is written, because creating one inside of
//! a transaction conflicts with every other transaction that does.

use std::time::Duration;

use chrono::Utc;
use hekatekey_core::Error;
use mongodb::bson::{doc, Document};
use mongodb::error::ErrorKind;

use crate::db::{db_error, Db};
use crate::lease::{Lease, LEASES};
use crate::tx::LOCKS;
use crate::unique::UNIQUE;

const SCHEMA: &str = "schema";
const LEASE: &str = "migrate";
const LEASE_DURATION: Duration = Duration::from_secs(120);

/// How long to wait for another instance that is migrating: longer than its
/// lease, in case it died.
const PATIENCE: Duration = Duration::from_secs(150);

/// What each version adds. A step is only ever appended, and must be safe to
/// run twice.
const STEPS: &[&[&str]] = &[&[UNIQUE, LOCKS, LEASES]];

/// The version this binary brings a database to.
pub const VERSION: i64 = STEPS.len() as i64;

/// The version of the database: 0 when it was never migrated.
pub async fn version(db: &Db) -> Result<i64, Error> {
    match db.read(SCHEMA, doc! { "_id": SCHEMA }).await? {
        Some(stored) => stored
            .get_i64("version")
            .map_err(|e| Error::Database(format!("the schema version: {e}"))),
        None => Ok(0),
    }
}

/// Bring the database up to [`VERSION`]. Idempotent, and safe to run from
/// several processes at once. A database that a newer binary migrated is
/// refused.
pub async fn migrate(db: &Db) -> Result<(), Error> {
    let started = tokio::time::Instant::now();
    while !is_current(version(db).await?)? {
        if let Some(lease) = Lease::acquire(db, LEASE, LEASE_DURATION, Utc::now()).await? {
            let result = run(db, &lease).await;
            lease.release().await?;
            return result;
        }
        if started.elapsed() > PATIENCE {
            return Err(Error::Database(
                "another instance has been migrating the database for too long".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

fn is_current(stored: i64) -> Result<bool, Error> {
    if stored > VERSION {
        return Err(Error::Database(format!(
            "the database has schema version {stored}, and this binary knows up to {VERSION}: \
             run a newer Hekatekey"
        )));
    }
    Ok(stored == VERSION)
}

async fn run(db: &Db, lease: &Lease) -> Result<(), Error> {
    // Another instance may have finished before this one had the lease.
    let stored = version(db).await?;
    is_current(stored)?;
    for (next, collections) in (1_i64..).zip(STEPS) {
        if next <= stored {
            continue;
        }
        if !lease.renew(Utc::now()).await? {
            return Err(Error::Database(
                "the migration took longer than its lease and another instance took over".into(),
            ));
        }
        for collection in *collections {
            create(db, collection).await?;
        }
        // `$max`: a slow instance never takes the version back.
        db.collection::<Document>(SCHEMA)
            .update_one(doc! { "_id": SCHEMA }, doc! { "$max": { "version": next } })
            .upsert(true)
            .await
            .map_err(db_error)?;
        tracing::info!(version = next, "applied schema step");
    }
    Ok(())
}

async fn create(db: &Db, collection: &str) -> Result<(), Error> {
    const NAMESPACE_EXISTS: i32 = 48;
    match db.database().create_collection(collection).await {
        Err(e) if matches!(e.kind.as_ref(), ErrorKind::Command(c) if c.code == NAMESPACE_EXISTS) => {
            Ok(())
        }
        result => result.map_err(db_error),
    }
}
