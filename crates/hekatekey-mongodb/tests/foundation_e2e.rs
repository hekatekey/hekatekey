//! The foundation every store relies on, against a real server.

mod support;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use chrono::Utc;
use futures_util::future::join_all;
use hekatekey_core::Error;
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::lease::{Lease, MIN_DURATION};
use hekatekey_mongodb::{schema, transaction, Db, TxError, Unique};
use support::{test_db, TestDb};

const THINGS: &str = "things";

async fn migrated() -> Option<TestDb> {
    let test = test_db().await?;
    schema::migrate(&test.db).await.expect("migrate");
    test.db
        .database()
        .create_collection(THINGS)
        .await
        .expect("collection");
    Some(test)
}

async fn insert(db: &Db, document: Document) {
    db.collection(THINGS)
        .insert_one(document)
        .await
        .expect("insert");
}

/// Linearizable: after a commit whose answer was lost, a majority may not have
/// it yet.
async fn count(db: &Db, id: &str) -> i64 {
    let found: Option<Document> = db.authorizing_read(THINGS, id).await.expect("read");
    found.expect("document").get_i64("count").expect("count")
}

/// Read the counter `id` and write one more, creating it when missing.
async fn count_one(db: &Db, id: &str, runs: &AtomicU32) -> Result<(), Error> {
    transaction!(db, |tx| {
        runs.fetch_add(1, Ordering::SeqCst);
        let things = tx.db.collection::<Document>(THINGS);
        let found = things
            .find_one(doc! { "_id": id })
            .session(&mut tx.session)
            .await?;
        let Some(found) = found else {
            return tx
                .insert_missing(THINGS, doc! { "_id": id, "count": 1_i64 })
                .await;
        };
        let next = found.get_i64("count").expect("count") + 1;
        things
            .update_one(doc! { "_id": id }, doc! { "$set": { "count": next } })
            .session(&mut tx.session)
            .await?;
        Ok(())
    })
}

#[tokio::test]
async fn every_concurrent_transaction_counts_also_the_one_that_creates() {
    let Some(test) = migrated().await else { return };
    let runs = AtomicU32::new(0);
    for result in join_all((0..6).map(|_| count_one(&test.db, "a", &runs))).await {
        result.expect("count");
    }
    assert_eq!(count(&test.db, "a").await, 6);
    test.drop().await;
}

/// Both owners of an organization leave at once, each because the other stays.
#[tokio::test]
async fn a_rule_over_a_set_holds_when_the_set_is_locked() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    let leave = |id: &'static str, by_lock: bool| async move {
        transaction!(db, |tx| {
            let locked = if by_lock {
                tx.lock("owners").await.map(|()| true)?
            } else {
                tx.touch(THINGS, "org").await?
            };
            assert!(locked);
            let things = tx.db.collection::<Document>(THINGS);
            let owners = things
                .count_documents(doc! { "owner": true })
                .session(&mut tx.session)
                .await?;
            if owners < 2 {
                return Err(TxError::Answer(Error::bad_request("the last owner")));
            }
            things
                .delete_one(doc! { "_id": id })
                .session(&mut tx.session)
                .await?;
            Ok(())
        })
    };
    insert(db, doc! { "_id": "org" }).await;
    for by_lock in [true, false] {
        insert(db, doc! { "_id": "ana", "owner": true }).await;
        insert(db, doc! { "_id": "bia", "owner": true }).await;
        let (a, b) = tokio::join!(leave("ana", by_lock), leave("bia", by_lock));
        assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
        let refused = a.and(b).unwrap_err();
        assert!(matches!(refused, Error::Validation { .. }), "{refused}");
        db.collection::<Document>(THINGS)
            .delete_many(doc! { "owner": true })
            .await
            .expect("clean up");
    }
    test.drop().await;
}

#[tokio::test]
async fn touching_what_does_not_exist_says_so() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    let touched = transaction!(db, |tx| { tx.touch(THINGS, "nothing").await });
    assert!(!touched.expect("transaction"));
    test.drop().await;
}

#[tokio::test]
async fn an_answer_undoes_the_writes_and_is_not_tried_again() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    let mut runs = 0;
    let result: Result<(), Error> = transaction!(db, |tx| {
        runs += 1;
        tx.insert_new(THINGS, doc! { "_id": "a" }, || unreachable!())
            .await?;
        Err(TxError::Answer(Error::bad_request("no")))
    });
    assert!(matches!(result, Err(Error::Validation { .. })));
    assert_eq!(runs, 1);
    assert!(db.read(THINGS, doc! {}).await.expect("read").is_none());
    test.drop().await;
}

/// The server commits, then reports that no majority confirmed it in time.
fn lost_answer() -> Document {
    doc! {
        "failCommands": ["commitTransaction"],
        "writeConcernError": { "code": 64, "errmsg": "waiting for replication timed out" },
    }
}

/// The driver repeats a commit once by itself; three lost answers in a row
/// also reach this crate's own repetition.
#[tokio::test]
async fn a_commit_whose_answer_is_lost_is_applied_once() {
    let Some(test) = migrated().await else { return };
    let runs = AtomicU32::new(0);
    let fault = test.fail(3, lost_answer()).await;
    count_one(&test.db, "a", &runs).await.expect("count");
    fault.clear().await;
    assert_eq!(count(&test.db, "a").await, 1);
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "only the commit is repeated"
    );
    test.drop().await;
}

#[tokio::test]
async fn a_commit_that_stays_unknown_is_an_error_and_not_a_second_run() {
    let Some(test) = migrated().await else { return };
    let runs = AtomicU32::new(0);
    let fault = test.fail(100, lost_answer()).await;
    let result = count_one(&test.db, "a", &runs).await;
    fault.clear().await;
    assert!(matches!(result, Err(Error::Database(_))), "{result:?}");
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(count(&test.db, "a").await, 1, "it was applied after all");
    test.drop().await;
}

#[tokio::test]
async fn a_transaction_the_server_gave_up_runs_again() {
    let Some(test) = migrated().await else { return };
    let runs = AtomicU32::new(0);
    let gone = doc! {
        "failCommands": ["commitTransaction"],
        "errorCode": 251,
        "errorLabels": ["TransientTransactionError"],
    };
    let fault = test.fail(1, gone).await;
    count_one(&test.db, "a", &runs).await.expect("count");
    fault.clear().await;
    assert_eq!(count(&test.db, "a").await, 1);
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    test.drop().await;
}

#[tokio::test]
async fn a_unique_value_has_one_owner_until_released() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    let email = Unique {
        kind: "email",
        value: &["ana@example.com"],
    };
    let taken = || Error::bad_request("taken");
    let claim = |owner: String| async move {
        transaction!(db, |tx| { email.claim(tx, &owner, taken).await })
    };
    let results = join_all((0..5).map(|i| claim(format!("user-{i}")))).await;
    let winners: Vec<_> = (0..5).filter(|i| results[*i].is_ok()).collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    for result in results.iter().filter(|r| r.is_err()) {
        assert!(
            matches!(result, Err(Error::Validation { .. })),
            "{result:?}"
        );
    }
    let owner = format!("user-{}", winners[0]);
    assert_eq!(email.owner(db).await.expect("owner"), Some(owner.clone()));

    // Only its owner releases it, and can take it again in one transaction.
    let stolen = transaction!(db, |tx| { email.release(tx, "someone").await });
    assert!(matches!(stolen, Err(Error::Internal(_))), "{stolen:?}");
    transaction!(db, |tx| {
        email.release(tx, &owner).await?;
        email.claim(tx, "next", taken).await
    })
    .expect("change of owner");
    assert_eq!(
        email.owner(db).await.expect("owner").as_deref(),
        Some("next")
    );
    test.drop().await;
}

#[tokio::test]
async fn a_lease_has_one_holder_and_expires() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    let now = Utc::now();
    let short = Duration::from_secs(1);
    let all = join_all((0..5).map(|_| Lease::acquire(db, "job", short, now))).await;
    let mut held: Vec<Lease> = all.into_iter().filter_map(|l| l.expect("lease")).collect();
    assert_eq!(held.len(), 1);
    let first = held.remove(0);

    // It lasts for the minimum, and longer when renewed.
    let almost = now + MIN_DURATION - Duration::from_secs(1);
    let acquire = |at| Lease::acquire(db, "job", short, at);
    assert!(acquire(almost).await.expect("lease").is_none());
    assert!(first.renew(almost).await.expect("renew"));
    assert!(acquire(now + MIN_DURATION).await.expect("lease").is_none());

    // Once taken over, the first holder can neither renew nor release it.
    let later = almost + MIN_DURATION;
    let second = acquire(later).await.expect("lease").expect("expired");
    assert!(!first.renew(later).await.expect("renew"));
    first.release().await.expect("release");
    assert!(acquire(later).await.expect("lease").is_none());
    second.release().await.expect("release");
    assert!(acquire(later).await.expect("lease").is_some());
    test.drop().await;
}

#[tokio::test]
async fn several_instances_migrate_at_once() {
    let Some(test) = test_db().await else { return };
    let other = test.other_instance().await;
    assert_eq!(schema::version(&test.db).await.expect("version"), 0);
    let (a, b, c) = tokio::join!(
        schema::migrate(&test.db),
        schema::migrate(&other),
        schema::migrate(&test.db)
    );
    a.and(b).and(c).expect("migrate");
    let version = schema::version(&test.db).await.expect("version");
    assert_eq!(version, schema::VERSION);
    schema::migrate(&test.db).await.expect("again");
    test.drop().await;
}

#[tokio::test]
async fn a_database_of_a_newer_version_is_refused() {
    let Some(test) = migrated().await else { return };
    test.db
        .collection::<Document>("schema")
        .update_one(doc! {}, doc! { "$inc": { "version": 1_i64 } })
        .await
        .expect("update");
    let error = schema::migrate(&test.db).await.unwrap_err().to_string();
    assert!(error.contains("newer"), "{error}");
    test.drop().await;
}

/// What each kind of access asks of the server, as sent.
#[tokio::test]
async fn reads_and_writes_carry_the_promised_concerns() {
    let Some(test) = migrated().await else { return };
    let db = &test.db;
    insert(db, doc! { "_id": "a", "count": 1_i64 }).await;
    test.sent.lock().unwrap().clear();

    let found: Option<Document> = db.authorizing_read(THINGS, "a").await.expect("read");
    assert!(found.is_some());
    db.read(THINGS, doc! { "_id": "a" }).await.expect("read");
    insert(db, doc! { "_id": "b" }).await;
    count_one(db, "a", &AtomicU32::new(0)).await.expect("count");

    let sent = test.sent.lock().unwrap().clone();
    let names: Vec<&str> = sent.iter().map(|c| c.command_name.as_str()).collect();
    assert_eq!(
        names,
        [
            "find",
            "find",
            "insert",
            "find",
            "update",
            "commitTransaction"
        ]
    );
    let level = |i: usize| {
        let concern = sent[i]
            .command
            .get_document("readConcern")
            .expect("concern");
        concern.get_str("level").expect("level").to_string()
    };
    assert_eq!(level(0), "linearizable");
    assert!(sent[0].command.contains_key("maxTimeMS"));
    assert_eq!(level(1), "majority");
    assert_eq!(level(3), "snapshot");
    for i in [2, 5] {
        let concern = sent[i]
            .command
            .get_document("writeConcern")
            .expect("concern");
        assert_eq!(concern.get_str("w").expect("w"), "majority");
        assert!(concern.contains_key("wtimeout"));
    }
    // A retryable write would carry a transaction number.
    assert!(!sent[2].command.contains_key("txnNumber"));
    test.drop().await;
}
