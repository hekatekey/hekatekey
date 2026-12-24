//! The foundation against DynamoDB Local, one table per test. Skipped when
//! `HEKATEKEY_TEST_DYNAMODB_ENDPOINT` (for example `http://127.0.0.1:8000`)
//! is not set.

use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region};
use hekatekey_dynamodb::schema::{self, Index, TableOptions};
use hekatekey_dynamodb::tx::{Expr, MAX_ACTIONS};
use hekatekey_dynamodb::unique::Unique;
use hekatekey_dynamodb::{Client, Item, Key, Table, Tx};

const LOCAL: TableOptions = TableOptions {
    deletion_protection: false,
    point_in_time_recovery: false,
};

fn unmade_table() -> Option<Table> {
    let endpoint = std::env::var("HEKATEKEY_TEST_DYNAMODB_ENDPOINT").ok()?;
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new("test", "test", None, None, "test"))
        .endpoint_url(endpoint)
        .build();
    let name = format!("hekatekey_test_{}", uuid::Uuid::new_v4().simple());
    Some(Table::new(Client::from_conf(config), name))
}

async fn test_table() -> Option<Table> {
    let table = unmade_table()?;
    schema::create(&table, LOCAL).await.expect("create table");
    Some(table)
}

async fn drop_table(table: Table) {
    let _ = table
        .client()
        .delete_table()
        .table_name(table.name())
        .send()
        .await;
}

fn key(n: usize) -> Key {
    Key::new("P#1", format!("I#{n:04}"))
}

#[tokio::test]
async fn a_created_table_passes_the_check_and_another_one_does_not() {
    let Some(table) = test_table().await else {
        return;
    };
    schema::check(&table).await.unwrap();
    assert!(schema::create(&table, LOCAL).await.is_err());
    drop_table(table).await;

    use aws_sdk_dynamodb::types::*;
    let wrong = unmade_table().unwrap();
    wrong
        .client()
        .create_table()
        .table_name(wrong.name())
        .billing_mode(BillingMode::PayPerRequest)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("id")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .unwrap(),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("id")
                .key_type(KeyType::Hash)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let error = schema::check(&wrong).await.unwrap_err().to_string();
    for problem in ["`pk`", "`work`", "`scan`", "`ttl`"] {
        assert!(error.contains(problem), "{problem} not in: {error}");
    }
    drop_table(wrong).await;
}

#[tokio::test]
async fn reads_and_deletes_go_past_one_page_and_one_batch() {
    let Some(table) = test_table().await else {
        return;
    };
    // 130 items of 10 KB: more than a page (1 MB) and than any batch.
    let filler = "x".repeat(10_000);
    for n in 0..130 {
        let item = Item::new(key(n), "i").with("filler", filler.as_str());
        assert!(table.put(item, None).await.unwrap());
    }
    table
        .put(Item::new(Key::new("P#1", "J#1"), "j"), None)
        .await
        .unwrap();

    let items = table.query("P#1", "I#").await.unwrap();
    assert_eq!(items.len(), 130);
    assert_eq!(items[129].key().unwrap(), key(129), "in key order");
    assert_eq!(table.query("P#1", "").await.unwrap().len(), 131);

    let mut keys: Vec<Key> = (0..130).rev().map(key).collect();
    keys.insert(1, key(9_999));
    keys.push(key(0));
    let found = table.get_many(&keys).await.unwrap();
    assert_eq!(found.len(), 132);
    assert_eq!(found[0].as_ref().unwrap().key().unwrap(), key(129));
    assert!(found[1].is_none());
    assert_eq!(found[131], found[130], "a repeated key is answered twice");

    table.delete_many(&keys).await.unwrap();
    assert!(table.query("P#1", "I#").await.unwrap().is_empty());
    assert_eq!(table.query("P#1", "").await.unwrap().len(), 1);
    drop_table(table).await;
}

#[tokio::test]
async fn a_write_at_a_stale_revision_changes_nothing() {
    let Some(table) = test_table().await else {
        return;
    };
    let bump = || {
        Expr::new("SET v = v + :one, n = :n")
            .value(":one", 1)
            .value(":n", 7)
    };
    let missing = table.update(key(1), bump(), Some(Expr::exists())).await;
    assert!(missing.unwrap().is_none());
    assert!(table.get(key(1)).await.unwrap().is_none());

    let item = Item::new(key(1), "i");
    assert!(table.put(item.clone(), Some(Expr::absent())).await.unwrap());
    assert!(!table.put(item, Some(Expr::absent())).await.unwrap());
    let updated = table
        .update(key(1), bump(), Some(Expr::at_revision(1)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.revision().unwrap(), 2);
    assert_eq!(updated.int("n").unwrap(), 7);
    let stale = table
        .update(key(1), bump(), Some(Expr::at_revision(1)))
        .await;
    assert!(stale.unwrap().is_none());
    drop_table(table).await;
}

#[tokio::test]
async fn a_transaction_says_which_condition_failed_and_writes_nothing() {
    let Some(table) = test_table().await else {
        return;
    };
    table.put(Item::new(key(1), "i"), None).await.unwrap();

    let mut tx = Tx::new();
    let new = tx.put(&table, Item::new(key(2), "i"), Some(Expr::absent()));
    let taken = tx.put(&table, Item::new(key(1), "i"), Some(Expr::absent()));
    let gone = tx.check(&table, key(3), Expr::exists());
    let error = table.commit(tx).await.unwrap_err();
    assert!(!error.failed_at(new));
    assert!(error.failed_at(taken) && error.failed_at(gone));
    assert!(table.get(key(2)).await.unwrap().is_none());

    let mut large = Tx::new();
    for n in 0..=MAX_ACTIONS {
        large.put(&table, Item::new(key(n), "i"), None);
    }
    assert!(table.commit(large).await.is_err());
    table.commit(Tx::new()).await.unwrap();
    drop_table(table).await;
}

#[tokio::test]
async fn of_concurrent_claims_of_a_value_one_wins() {
    let Some(table) = test_table().await else {
        return;
    };
    let email = Unique {
        kind: "EMAIL",
        value: &["ada@example.com"],
    };
    let mut tasks = Vec::new();
    for n in 0..10 {
        let table = table.clone();
        tasks.push(tokio::spawn(async move {
            let mut tx = Tx::new();
            let email = Unique {
                kind: "EMAIL",
                value: &["ada@example.com"],
            };
            let claim = email.claim(&table, &mut tx, &n.to_string());
            tx.put(&table, Item::new(key(n), "user"), None);
            match table.commit(tx).await {
                Ok(()) => true,
                Err(e) => {
                    assert!(e.failed_at(claim), "{e:?}");
                    false
                }
            }
        }));
    }
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap());
    }
    assert_eq!(winners, 1);
    assert_eq!(table.query("P#1", "").await.unwrap().len(), 1);

    let owner = email.owner(&table).await.unwrap().unwrap();
    let mut tx = Tx::new();
    let release = email.release(&table, &mut tx, "someone else");
    assert!(table.commit(tx).await.unwrap_err().failed_at(release));
    let mut tx = Tx::new();
    email.release(&table, &mut tx, &owner);
    table.commit(tx).await.unwrap();
    assert_eq!(email.owner(&table).await.unwrap(), None);
    drop_table(table).await;
}

#[tokio::test]
async fn an_index_lists_what_is_due_and_forgets_what_leaves_it() {
    let Some(table) = test_table().await else {
        return;
    };
    for (n, due) in [(1, "100"), (2, "050"), (3, "900")] {
        let item = Item::new(key(n), "i").with("wpk", "Q").with("wsk", due);
        table.put(item, None).await.unwrap();
    }
    table.put(Item::new(key(4), "i"), None).await.unwrap();
    let due = || table.query_index(Index::Work, "Q", "500", 10);
    assert_eq!(due().await.unwrap(), [key(2), key(1)]);
    table
        .update(key(2), Expr::new("REMOVE wpk, wsk"), None)
        .await
        .unwrap();
    assert_eq!(due().await.unwrap(), [key(1)]);
    drop_table(table).await;
}
