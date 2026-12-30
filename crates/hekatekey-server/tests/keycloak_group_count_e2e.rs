//! `GET /admin/realms/{realm}/groups/count` follows Keycloak's group count.
//! With no `search`, every group is counted, including children. `top=true`
//! counts only groups with no parent. A present `search` (including an empty
//! one) counts groups whose name contains that string and ignores `top`.
//! Matching is case insensitive. `*` is a wildcard. `%`, `_` and `\` are
//! literal.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::realm::world;

// req: keycloak-group-count
#[tokio::test(flavor = "multi_thread")]
async fn group_count_includes_children_unless_top() {
    let Some(world) = world("kc_group_count").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let ops = group(&world, "/groups", json!({ "name": "Ops" })).await;
    let _desk = group(
        &world,
        &format!("/groups/{ops}/children"),
        json!({ "name": "Desk" }),
    )
    .await;
    let _other = group(&world, "/groups", json!({ "name": "Other" })).await;

    // Ops, Desk and Other. The child is the gap: the count used to be 2.
    assert_eq!(count(&world, "/groups/count").await, 3);
    assert_eq!(count(&world, "/groups/count?top=false").await, 3);
    assert_eq!(count(&world, "/groups/count?top=true").await, 2);

    // A present search ignores top and matches the name, not the path.
    assert_eq!(count(&world, "/groups/count?search=desk").await, 1);
    assert_eq!(count(&world, "/groups/count?search=DESK&top=true").await, 1);
    assert_eq!(count(&world, "/groups/count?search=o").await, 2);
    assert_eq!(count(&world, "/groups/count?search=").await, 3);
    assert_eq!(count(&world, "/groups/count?search=&top=true").await, 3);
    assert_eq!(count(&world, "/groups/count?search=O*s").await, 1);
    assert_eq!(count(&world, "/groups/count?search=O_s").await, 0);
    assert_eq!(count(&world, "/groups/count?search=e%25").await, 0);

    world.done().await;
}

async fn group(world: &testing::realm::World, path: &str, body: Value) -> String {
    let created = world.admin(Method::POST, path, body).await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn count(world: &testing::realm::World, path: &str) -> i64 {
    let response = world.admin(Method::GET, path, Value::Null).await;
    assert_eq!(response.status, 200, "{}", response.text);
    response.body["count"]
        .as_i64()
        .unwrap_or_else(|| panic!("count was not a number: {}", response.text))
}
