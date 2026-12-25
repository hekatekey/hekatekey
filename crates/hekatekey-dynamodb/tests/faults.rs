//! What DynamoDB Local never does: conflicts, partial batches, lost
//! responses. A scripted endpoint answers in its place.

use std::sync::{Arc, Mutex};

use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region};
use axum::http::{HeaderMap, StatusCode};
use axum::{Json, Router};
use hekatekey_dynamodb::schema::{self, TableOptions};
use hekatekey_dynamodb::tx::Expr;
use hekatekey_dynamodb::{Client, Item, Key, Table, Tx, TxError};
use serde_json::{json, Value};

type Requests = Arc<Mutex<Vec<(String, Value)>>>;

/// A table that answers the scripted `(status, body)`s in turn, the last
/// one from then on, and records the requests.
async fn scripted(answers: Vec<(u16, Value)>) -> (Table, Requests) {
    let requests = Requests::default();
    let seen = requests.clone();
    let answer = move |headers: HeaderMap, body: String| async move {
        let target = headers["x-amz-target"].to_str().unwrap();
        let operation = target.rsplit('.').next().unwrap().to_string();
        let mut seen = seen.lock().unwrap();
        let (status, answer) = answers[seen.len().min(answers.len() - 1)].clone();
        seen.push((operation, serde_json::from_str(&body).unwrap()));
        (StatusCode::from_u16(status).unwrap(), Json(answer))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route("/", axum::routing::post(answer));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new("test", "test", None, None, "test"))
        .endpoint_url(endpoint)
        .build();
    (Table::new(Client::from_conf(config), "t"), requests)
}

fn cancelled(codes: &[&str]) -> (u16, Value) {
    let reasons: Vec<Value> = codes.iter().map(|c| json!({ "Code": c })).collect();
    (
        400,
        json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "Message": "Transaction cancelled",
            "CancellationReasons": reasons,
        }),
    )
}

fn one_put(table: &Table) -> Tx {
    let mut tx = Tx::new();
    tx.put(table, Item::new(Key::meta("A"), "a"), Some(Expr::absent()));
    tx
}

#[tokio::test]
async fn a_conflicting_transaction_is_tried_again_as_a_new_one() {
    let conflict = cancelled(&["TransactionConflict"]);
    let (table, requests) = scripted(vec![conflict.clone(), conflict, (200, json!({}))]).await;
    table.commit(one_put(&table)).await.unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    let token = |n: usize| requests[n].1["ClientRequestToken"].as_str().unwrap();
    assert_ne!(token(0), token(1));
}

#[tokio::test]
async fn a_transaction_that_always_conflicts_gives_up() {
    let (table, requests) = scripted(vec![cancelled(&["TransactionConflict"])]).await;
    let error = table.commit(one_put(&table)).await.unwrap_err();
    assert!(matches!(error, TxError::Failed(_)));
    assert_eq!(requests.lock().unwrap().len(), 8);
}

#[tokio::test]
async fn a_failed_condition_is_not_tried_again() {
    let (table, requests) = scripted(vec![cancelled(&["ConditionalCheckFailed"])]).await;
    let error = table.commit(one_put(&table)).await.unwrap_err();
    assert!(error.failed_at(0));
    assert_eq!(requests.lock().unwrap().len(), 1);
}

/// Seen on the real service: two transactions change the same two items, and
/// the loser is told of a conflict on one and a failed condition on the
/// other. Only an answer without a conflict tells which rule was broken.
#[tokio::test]
async fn a_failed_condition_next_to_a_conflict_is_evaluated_again() {
    let mixed = cancelled(&["TransactionConflict", "ConditionalCheckFailed"]);
    let clear = cancelled(&["ConditionalCheckFailed", "ConditionalCheckFailed"]);
    let (table, requests) = scripted(vec![mixed.clone(), clear]).await;
    let error = table.commit(one_put(&table)).await.unwrap_err();
    assert!(error.failed_at(0) && error.failed_at(1));
    assert_eq!(requests.lock().unwrap().len(), 2);

    let (table, requests) = scripted(vec![mixed]).await;
    let error = table.commit(one_put(&table)).await.unwrap_err();
    assert!(!error.failed_at(0) && error.failed_at(1));
    assert_eq!(requests.lock().unwrap().len(), 8);
}

/// The response was lost, so whether it committed is unknown. The same token
/// makes DynamoDB answer the first attempt's outcome.
#[tokio::test]
async fn after_a_server_error_the_same_token_is_sent() {
    let failure = (500, json!({ "__type": "InternalServerError" }));
    let (table, requests) = scripted(vec![failure, (200, json!({}))]).await;
    table.commit(one_put(&table)).await.unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].1["ClientRequestToken"],
        requests[1].1["ClientRequestToken"]
    );
}

#[tokio::test]
async fn a_single_write_that_meets_a_transaction_is_tried_again() {
    let conflict = json!({ "__type": "TransactionConflictException" });
    let (table, requests) = scripted(vec![(400, conflict), (200, json!({}))]).await;
    let item = Item::new(Key::meta("A"), "a");
    assert!(table.put(item, None).await.unwrap());
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn the_unprocessed_part_of_a_batch_is_asked_for_again() {
    let key = |pk: &str| json!({ "pk": { "S": pk }, "sk": { "S": "META" } });
    let first = json!({
        "Responses": { "t": [key("A")] },
        "UnprocessedKeys": { "t": { "Keys": [key("B")], "ConsistentRead": true } },
    });
    let second = json!({ "Responses": { "t": [key("B")] }, "UnprocessedKeys": {} });
    let (table, requests) = scripted(vec![(200, first), (200, second)]).await;
    let found = table
        .get_many(&[Key::meta("A"), Key::meta("B")])
        .await
        .unwrap();
    assert!(found.iter().all(Option::is_some));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].1["RequestItems"]["t"]["Keys"],
        json!([key("B")])
    );
}

#[tokio::test]
async fn every_read_of_the_table_is_strongly_consistent() {
    let (table, requests) = scripted(vec![(200, json!({}))]).await;
    table.get(Key::meta("A")).await.unwrap();
    table.query("A", "").await.unwrap();
    table.get_many(&[Key::meta("A")]).await.unwrap();
    let requests = requests.lock().unwrap();
    let operations: Vec<&str> = requests.iter().map(|(o, _)| o.as_str()).collect();
    assert_eq!(operations, ["GetItem", "Query", "BatchGetItem"]);
    assert_eq!(requests[0].1["ConsistentRead"], true);
    assert_eq!(requests[1].1["ConsistentRead"], true);
    assert_eq!(requests[2].1["RequestItems"]["t"]["ConsistentRead"], true);
}

/// Real DynamoDB does this right after creating a table.
#[tokio::test]
async fn point_in_time_recovery_is_asked_for_until_it_is_available() {
    let active = json!({ "Table": { "TableStatus": "ACTIVE" } });
    let unavailable = json!({ "__type": "ContinuousBackupsUnavailableException" });
    let (table, requests) = scripted(vec![
        (200, json!({})),
        (200, active),
        (200, json!({})),
        (400, unavailable),
        (200, json!({})),
    ])
    .await;
    schema::create(&table, TableOptions::default())
        .await
        .unwrap();
    let requests = requests.lock().unwrap();
    let operations: Vec<&str> = requests.iter().map(|(o, _)| o.as_str()).collect();
    assert_eq!(
        operations,
        [
            "CreateTable",
            "DescribeTable",
            "UpdateTimeToLive",
            "UpdateContinuousBackups",
            "UpdateContinuousBackups"
        ]
    );
}
