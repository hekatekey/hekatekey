//! Deleting what belongs to something deleted.
//!
//! The transaction that deletes a parent leaves a [`Job`]. Its children are
//! deleted right after, and once more [`SECOND_PASS`] later, for those a
//! concurrent request was still creating. The job goes with the second pass,
//! which also does all of the work when the first one was interrupted. Until
//! then the id of the parent cannot be used again.

use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use mongodb::bson::{doc, Bson, Document};
use uuid::Uuid;

use crate::db::{db_error, micros, Db};
use crate::store::{org, GROUPS, GROUP_MEMBERS, LOCKOUTS, MEMBERSHIPS};
use crate::tx::{Tx, TxError};
use crate::value::{as_uuid, now, uuid, uuids, Fields};

pub(crate) const WORK: &str = "work";

/// Longer than any transaction can last.
const SECOND_PASS: Duration = Duration::minutes(10);

/// How many documents are deleted at once.
const BATCH: i64 = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Organization(Uuid),
    Account(Uuid),
    /// A group and all below it, the group first.
    Groups(Vec<Uuid>),
}

impl Job {
    fn kind(&self) -> &'static str {
        match self {
            Job::Organization(_) => "organization",
            Job::Account(_) => "account",
            Job::Groups(_) => "groups",
        }
    }

    fn ids(&self) -> &[Uuid] {
        match self {
            Job::Organization(id) | Job::Account(id) => std::slice::from_ref(id),
            Job::Groups(ids) => ids,
        }
    }

    fn id(&self) -> String {
        let first = self.ids().first().copied().unwrap_or_default();
        format!("{}:{first}", self.kind())
    }

    fn from(document: &Document) -> Result<Self, Error> {
        let ids = document
            .opt("ids", |ids| {
                ids.as_array()?
                    .iter()
                    .map(as_uuid)
                    .collect::<Option<Vec<_>>>()
            })?
            .unwrap_or_default();
        match (document.text("kind")?.as_str(), ids.as_slice()) {
            ("organization", [id]) => Ok(Job::Organization(*id)),
            ("account", [id]) => Ok(Job::Account(*id)),
            ("groups", [_, ..]) => Ok(Job::Groups(ids)),
            (kind, _) => Err(Error::Database(format!("unknown work {kind:?}"))),
        }
    }

    /// Leave the job, in the transaction that deletes the parent.
    pub async fn leave(&self, tx: &mut Tx) -> Result<(), TxError> {
        let document = doc! {
            "_id": self.id(),
            "kind": self.kind(),
            "ids": uuids(self.ids().iter().copied()),
            "due": micros(now() + SECOND_PASS),
        };
        tx.insert_missing(WORK, document).await
    }

    /// Whether the same parent was deleted a short time ago.
    pub async fn is_pending(&self, tx: &mut Tx) -> Result<bool, TxError> {
        let pending = tx.find(WORK, doc! { "_id": self.id() }).await?;
        Ok(pending.is_some())
    }

    /// The first pass. What it does not finish is left for the second one: the
    /// parent is gone, so its children no longer count.
    pub async fn start(&self, db: &Db) {
        if let Err(error) = self.run(db).await {
            tracing::warn!(%error, job = self.id(), "a deletion will be finished later");
        }
    }

    async fn run(&self, db: &Db) -> Result<(), Error> {
        match self {
            Job::Organization(org_id) => {
                let of_org = doc! { "org_id": uuid(*org_id) };
                org::delete_memberships(db, *org_id).await?;
                loop {
                    let groups = ids(db, GROUPS, of_org.clone()).await?;
                    if groups.is_empty() {
                        break;
                    }
                    delete_all(db, GROUP_MEMBERS, doc! { "group_id": { "$in": &groups } }).await?;
                    delete(db, GROUPS, groups).await?;
                }
                delete_all(db, LOCKOUTS, of_org).await
            }
            Job::Account(user_id) => {
                let of_user = doc! { "user_id": uuid(*user_id) };
                for collection in [MEMBERSHIPS, GROUP_MEMBERS, LOCKOUTS] {
                    delete_all(db, collection, of_user.clone()).await?;
                }
                Ok(())
            }
            Job::Groups(groups) => {
                for groups in groups.chunks(BATCH as usize) {
                    let groups = uuids(groups.iter().copied());
                    delete_all(db, GROUP_MEMBERS, doc! { "group_id": { "$in": groups } }).await?;
                }
                Ok(())
            }
        }
    }
}

/// Run the second pass of every job that is due at `now`. Safe to run from
/// several instances at once. Returns how many it finished.
pub async fn finish_due(db: &Db, now: DateTime<Utc>) -> Result<u64, Error> {
    let due: Vec<Document> = db
        .collection::<Document>(WORK)
        .find(doc! { "due": { "$lte": micros(now) } })
        .limit(BATCH)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    let mut finished = 0;
    for document in &due {
        let job = Job::from(document)?;
        job.run(db).await?;
        let deleted = db
            .collection::<Document>(WORK)
            .delete_one(doc! { "_id": job.id() })
            .await
            .map_err(db_error)?;
        finished += deleted.deleted_count;
    }
    Ok(finished)
}

async fn ids(db: &Db, collection: &str, filter: Document) -> Result<Vec<Bson>, Error> {
    let found: Vec<Document> = db
        .collection::<Document>(collection)
        .find(filter)
        .projection(doc! { "_id": 1 })
        .limit(BATCH)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    Ok(found
        .into_iter()
        .filter_map(|mut document| document.remove("_id"))
        .collect())
}

async fn delete(db: &Db, collection: &str, ids: Vec<Bson>) -> Result<(), Error> {
    db.collection::<Document>(collection)
        .delete_many(doc! { "_id": { "$in": ids } })
        .await
        .map_err(db_error)?;
    Ok(())
}

async fn delete_all(db: &Db, collection: &str, filter: Document) -> Result<(), Error> {
    loop {
        let ids = ids(db, collection, filter.clone()).await?;
        if ids.is_empty() {
            return Ok(());
        }
        delete(db, collection, ids).await?;
    }
}
