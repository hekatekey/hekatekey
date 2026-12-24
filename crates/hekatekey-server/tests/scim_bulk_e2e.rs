//! `/Bulk` over HTTP: bulkId references (including inside extensions and
//! circular ones), partial failure and `failOnErrors`, per-operation
//! results, and the published limits.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::scim::*;

macro_rules! scim_setup {
    ($label:expr) => {
        scim_setup!($label, json!({}))
    };
    ($label:expr, $settings:expr) => {
        match setup_with($label, $settings).await {
            Some(pair) => pair,
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn user_op(bulk_id: &str, user_name: &str) -> Value {
    json!({
        "method": "POST",
        "path": "/Users",
        "bulkId": bulk_id,
        "data": {
            "schemas": [USER_SCHEMA],
            "userName": user_name,
            "emails": [{ "value": format!("{user_name}@example.com") }]
        }
    })
}

async fn bulk(scim: &Scim, body: Value) -> Resp {
    scim.post("/Bulk", body).await
}

// req: rfc7644-3.7-b, rfc7644-3.7-e, rfc7644-3.7-g, rfc7644-3.7-h, rfc7644-3.7.2-a, rfc7644-3.7.2-b
// req: rfc7644-3.7.3-a, rfc7644-3.7.3-b, rfc7644-3.7.3-c
#[tokio::test(flavor = "multi_thread")]
async fn bulk_ids_resolve_to_the_resources_created_even_out_of_order() {
    let (scim, db) = scim_setup!("scim_bulk");
    // The group refers to users created by later operations, and a user's
    // manager (an extension attribute) to another bulkId.
    let resp = bulk(
        &scim,
        json!({
            "schemas": [BULK_REQUEST],
            "Operations": [
                {
                    "method": "POST",
                    "path": "/Groups",
                    "bulkId": "g",
                    "data": {
                        "schemas": [GROUP_SCHEMA],
                        "displayName": "Tour Guides",
                        "members": [{ "type": "User", "value": "bulkId:u1" }, { "type": "User", "value": "bulkId:u2" }]
                    }
                },
                user_op("u1", "alice"),
                {
                    "method": "POST",
                    "path": "/Users",
                    "bulkId": "u2",
                    "data": {
                        "schemas": [USER_SCHEMA, ENTERPRISE],
                        "userName": "bob",
                        "emails": [{ "value": "bob@example.com" }],
                        ENTERPRISE: { "manager": { "value": "bulkId:u1" } }
                    }
                },
                {
                    "method": "PATCH",
                    "path": "/Users/bulkId:u1",
                    "data": { "schemas": [PATCH_OP], "Operations": [{ "op": "add", "path": "title", "value": "Lead" }] }
                }
            ]
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["schemas"], json!([BULK_RESPONSE]));
    let ops = resp.body["Operations"].as_array().unwrap();
    assert_eq!(ops.len(), 4);
    // Results come in request order, with the client's bulkIds.
    assert_eq!(ops[0]["bulkId"], "g");
    assert_eq!(ops[1]["bulkId"], "u1");
    assert_eq!(ops[2]["bulkId"], "u2");
    for op in &ops[..3] {
        assert_eq!(op["method"], "POST");
        assert_eq!(op["status"], "201", "{op}");
        assert!(op["version"].as_str().unwrap().starts_with("W/"));
    }
    assert_eq!(ops[3]["status"], "200");
    let location = |i: usize| ops[i]["location"].as_str().unwrap().to_string();
    let alice = send(scim.http.get(location(1))).await.body;
    let bob = send(scim.http.get(location(2))).await.body;
    let group = send(scim.http.get(location(0))).await.body;
    assert_eq!(alice["title"], "Lead");
    assert_eq!(bob[ENTERPRISE]["manager"]["value"], alice["id"]);
    let mut members: Vec<&str> = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["value"].as_str().unwrap())
        .collect();
    members.sort();
    let mut expected = vec![alice["id"].as_str().unwrap(), bob["id"].as_str().unwrap()];
    expected.sort();
    assert_eq!(members, expected);
    assert!(!group.to_string().contains("bulkId"));
    db.cleanup().await;
}

// req: rfc7644-3.7.1-a
#[tokio::test(flavor = "multi_thread")]
async fn circular_references_are_resolved() {
    let (scim, db) = scim_setup!("scim_bulk_cycle");
    let manager_of = |bulk_id: &str, user_name: &str, manager: &str| {
        json!({
            "method": "POST",
            "path": "/Users",
            "bulkId": bulk_id,
            "data": {
                "schemas": [USER_SCHEMA, ENTERPRISE],
                "userName": user_name,
                "emails": [{ "value": format!("{user_name}@example.com") }],
                ENTERPRISE: { "manager": { "value": format!("bulkId:{manager}") } }
            }
        })
    };
    let resp = bulk(
        &scim,
        json!({
            "schemas": [BULK_REQUEST],
            "Operations": [manager_of("a", "ada", "b"), manager_of("b", "ben", "a")]
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let ops = resp.body["Operations"].as_array().unwrap();
    assert!(ops.iter().all(|op| op["status"] == "201"), "{}", resp.text);
    let ada = send(scim.http.get(ops[0]["location"].as_str().unwrap()))
        .await
        .body;
    let ben = send(scim.http.get(ops[1]["location"].as_str().unwrap()))
        .await
        .body;
    assert_eq!(ada[ENTERPRISE]["manager"]["value"], ben["id"]);
    assert_eq!(ben[ENTERPRISE]["manager"]["value"], ada["id"]);
    db.cleanup().await;
}

// req: rfc7644-3.7-c, rfc7644-3.7-d, rfc7644-3.7-f, rfc7644-3.7.3-d
#[tokio::test(flavor = "multi_thread")]
async fn failures_are_reported_per_operation_until_fail_on_errors() {
    let (scim, db) = scim_setup!("scim_bulk_errors");
    scim.user("taken").await;
    let missing = uuid::Uuid::now_v7();
    let resp = bulk(
        &scim,
        json!({
            "schemas": [BULK_REQUEST],
            "Operations": [
                user_op("dup", "taken"),
                user_op("ok1", "fresh1"),
                { "method": "DELETE", "path": format!("/Users/{missing}") },
                { "method": "PATCH", "path": "/Users/bulkId:dup", "data": { "schemas": [PATCH_OP], "Operations": [{ "op": "add", "path": "title", "value": "x" }] } },
                user_op("ok2", "fresh2")
            ]
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let ops = resp.body["Operations"].as_array().unwrap();
    assert_eq!(ops.len(), 5, "processing continues past failures");
    assert_eq!(ops[0]["status"], "409");
    assert!(
        ops[0].get("location").is_none(),
        "a failed POST has no location"
    );
    assert_eq!(ops[0]["response"]["scimType"], "uniqueness");
    assert_eq!(ops[0]["response"]["schemas"], json!([ERROR_SCHEMA]));
    assert!(ops[0]["response"]["detail"]
        .as_str()
        .is_some_and(|d| !d.is_empty()));
    assert_eq!(ops[1]["status"], "201");
    assert_eq!(ops[2]["status"], "404");
    assert_eq!(
        ops[2]["location"],
        scim.location(&format!("/Users/{missing}")).as_str(),
        "a failed non-POST keeps its location"
    );
    assert_eq!(ops[2]["response"]["status"], "404");
    assert_eq!(
        ops[3]["status"], "409",
        "refers to a failed bulkId: {}",
        ops[3]
    );
    assert_eq!(ops[4]["status"], "201");

    // failOnErrors: stop after that many.
    let resp = bulk(
        &scim,
        json!({
            "schemas": [BULK_REQUEST],
            "failOnErrors": 1,
            "Operations": [user_op("x", "taken"), user_op("y", "never")]
        }),
    )
    .await;
    let ops = resp.body["Operations"].as_array().unwrap();
    assert_eq!(ops.len(), 1, "{}", resp.text);
    let never = scim
        .get(&format!("/Users?filter={}", enc("userName eq \"never\"")))
        .await;
    assert_eq!(never.body["totalResults"], 0);

    // A request that is not a BulkRequest at all.
    bulk(&scim, json!({ "Operations": [] }))
        .await
        .assert_error(400, Some("invalidSyntax"));
    db.cleanup().await;
}

// req: rfc7644-3.7.4-a, rfc7644-3.7.4-b, rfc7644-3.7.4-c
#[tokio::test(flavor = "multi_thread")]
async fn requests_over_the_limits_are_413_naming_the_limit() {
    let (scim, db) = scim_setup!(
        "scim_bulk_limits",
        json!({ "scim": { "bulk": { "maxOperations": 2, "maxPayloadBytes": 2048 } } })
    );
    let config = scim.get("/ServiceProviderConfig").await.body;
    assert_eq!(config["bulk"]["maxOperations"], 2);
    assert_eq!(config["bulk"]["maxPayloadSize"], 2048);
    let resp = bulk(
        &scim,
        json!({ "schemas": [BULK_REQUEST], "Operations": [user_op("a", "a1"), user_op("b", "b1"), user_op("c", "c1")] }),
    )
    .await;
    resp.assert_error(413, None);
    assert!(
        resp.body["detail"]
            .as_str()
            .unwrap()
            .contains("maxOperations (2)"),
        "{}",
        resp.text
    );
    let big = "x".repeat(4096);
    let resp = bulk(
        &scim,
        json!({ "schemas": [BULK_REQUEST], "Operations": [{ "method": "POST", "path": "/Users", "bulkId": "a", "data": { "schemas": [USER_SCHEMA], "userName": big } }] }),
    )
    .await;
    resp.assert_error(413, None);
    assert!(
        resp.body["detail"]
            .as_str()
            .unwrap()
            .contains("maxPayloadSize (2048 bytes)"),
        "{}",
        resp.text
    );
    // Nothing was created.
    let list = scim.get("/Users").await;
    assert_eq!(list.body["totalResults"], 1);
    db.cleanup().await;
}
