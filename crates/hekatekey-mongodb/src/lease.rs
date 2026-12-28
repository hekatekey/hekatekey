//! Leases: work that one instance at a time should do.
//!
//! A lease does not stop a holder that is slower than it, so whatever is done
//! under one must also be correct when done twice.

use std::time::Duration;

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use crate::db::{db_error, is_contention, is_duplicate, micros, Db};

pub(crate) const LEASES: &str = "leases";

/// The shortest lease: much longer than the clocks of two instances differ.
pub const MIN_DURATION: Duration = Duration::from_secs(60);

/// A lease this process holds, or held until it expired.
#[derive(Debug, Clone)]
pub struct Lease {
    db: Db,
    name: String,
    holder: String,
    duration: Duration,
}

impl Lease {
    /// Take the lease `name`, for at least [`MIN_DURATION`], unless someone
    /// has it.
    pub async fn acquire(
        db: &Db,
        name: &str,
        duration: Duration,
        now: DateTime<Utc>,
    ) -> Result<Option<Self>, Error> {
        let lease = Self {
            db: db.clone(),
            name: name.to_string(),
            holder: Uuid::new_v4().to_string(),
            duration: duration.max(MIN_DURATION),
        };
        // A lease that is held does not match, and the insertion that follows
        // from `upsert` then finds its `_id` taken.
        let taken = db
            .collection::<Document>(LEASES)
            .update_one(
                doc! { "_id": name, "expires_at": { "$lte": micros(now) } },
                doc! { "$set": { "holder": &lease.holder, "expires_at": lease.expiry(now) } },
            )
            .upsert(true)
            .await;
        match taken {
            Ok(_) => Ok(Some(lease)),
            Err(e) if is_duplicate(&e) || is_contention(&e) => Ok(None),
            Err(e) => Err(db_error(e)),
        }
    }

    /// Hold it for its full duration from `now` on. `false` when it is no
    /// longer this one's, and the work must stop.
    pub async fn renew(&self, now: DateTime<Utc>) -> Result<bool, Error> {
        let renewed = self
            .db
            .collection::<Document>(LEASES)
            .update_one(
                doc! { "_id": &self.name, "holder": &self.holder },
                doc! { "$set": { "expires_at": self.expiry(now) } },
            )
            .await
            .map_err(db_error)?;
        Ok(renewed.matched_count == 1)
    }

    /// Let others have it before it expires.
    pub async fn release(self) -> Result<(), Error> {
        self.db
            .collection::<Document>(LEASES)
            .delete_one(doc! { "_id": &self.name, "holder": &self.holder })
            .await
            .map(|_| ())
            .map_err(db_error)
    }

    fn expiry(&self, now: DateTime<Utc>) -> i64 {
        let duration = i64::try_from(self.duration.as_micros()).unwrap_or(i64::MAX);
        micros(now).saturating_add(duration)
    }
}
