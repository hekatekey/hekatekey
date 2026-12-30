//! `GET /admin/realms/{realm}/users/{id}/groups/count` follows Keycloak's
//! user group count. With no `search`, or an empty one, every group the
//! user belongs to is counted. A non-empty `search` counts those groups
//! whose name contains that string. Matching is case insensitive. `%` and
//! `_` are SQL `LIKE` wildcards. `*` stays literal. A group the user has
//! not joined is left out.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::realm::world;

// req: keycloak-user-group-count
#[tokio::test(flavor = "multi_thread")]
async fn user_group_count_honors_search() {
    let Some(world) = world("kc_user_group_count").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let user = created(
        &world,
        "/users",
        json!({ "username": "ada", "enabled": true }),
    )
    .await;
    let ops = created(&world, "/groups", json!({ "name": "Ops" })).await;
    let desk = created(&world, "/groups", json!({ "name": "Desk" })).await;
    let other = created(&world, "/groups", json!({ "name": "Other" })).await;
    // Not a membership. A realm-wide search would count it for `desk`.
    let _desktop = created(&world, "/groups", json!({ "name": "Desktop" })).await;
    for group in [&ops, &desk, &other] {
        let joined = world
            .admin(
                Method::PUT,
                &format!("/users/{user}/groups/{group}"),
                json!({}),
            )
            .await;
        assert_eq!(joined.status, 204, "{}", joined.text);
    }

    assert_eq!(count(&world, &user, "").await, 3);
    // The gap: search is ignored, so this is 3.
    assert_eq!(count(&world, &user, "search=desk").await, 1);
    assert_eq!(count(&world, &user, "search=DESK").await, 1);
    assert_eq!(count(&world, &user, "search=").await, 3);
    assert_eq!(count(&world, &user, "search=e").await, 2);
    assert_eq!(count(&world, &user, "search=z").await, 0);
    // `%` and `_` are wildcards. `*` is a literal character.
    assert_eq!(count(&world, &user, "search=%25").await, 3);
    assert_eq!(count(&world, &user, "search=O_s").await, 1);
    assert_eq!(count(&world, &user, "search=*").await, 0);

    world.done().await;
}

async fn count(world: &testing::realm::World, user: &str, query: &str) -> i64 {
    let path = if query.is_empty() {
        format!("/users/{user}/groups/count")
    } else {
        format!("/users/{user}/groups/count?{query}")
    };
    let response = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(response.status, 200, "{}", response.text);
    response.body["count"]
        .as_i64()
        .unwrap_or_else(|| panic!("count was not a number: {}", response.text))
}

async fn created(world: &testing::realm::World, path: &str, body: Value) -> String {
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
