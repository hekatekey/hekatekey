//! `GET /admin/realms/{realm}/roles/{name}/groups` lists the groups that
//! hold that role directly, ordered by name. `first` skips (a negative
//! value starts at the beginning) and `max` limits (a negative value is
//! unbounded; the default is 100). `briefRepresentation` defaults to true
//! and leaves out roles and attributes; false includes the group's direct
//! realm roles, client roles, and attributes. A role that no group holds
//! is an empty list. A missing role is 404. A group that only inherits the
//! role through a parent or a composite is not listed.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::realm::world;
use testing::scim::Resp;

// req: keycloak-role-groups
#[tokio::test(flavor = "multi_thread")]
async fn a_role_lists_the_groups_that_hold_it() {
    let Some(world) = world("kc_role_groups").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let reader = role(&world, "reader").await;
    let bundle = role(&world, "bundle").await;
    let spare = role(&world, "spare").await;
    let composed = world
        .admin(Method::POST, "/roles/bundle/composites", json!([reader]))
        .await;
    assert_eq!(composed.status, 204, "{}", composed.text);

    let alpha = group(
        &world,
        "/groups",
        json!({ "name": "alpha", "attributes": { "team": ["ops"] } }),
    )
    .await;
    let middle = group(&world, "/groups", json!({ "name": "middle" })).await;
    let zeta = group(&world, "/groups", json!({ "name": "zeta" })).await;
    let other = group(&world, "/groups", json!({ "name": "other" })).await;
    let child = group(
        &world,
        &format!("/groups/{alpha}/children"),
        json!({ "name": "child" }),
    )
    .await;
    let bundled = group(&world, "/groups", json!({ "name": "bundled" })).await;

    for id in [&alpha, &middle, &zeta] {
        map(&world, id, &reader).await;
    }
    map(&world, &bundled, &bundle).await;

    let listed = world
        .admin(Method::GET, "/roles/reader/groups", Value::Null)
        .await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    assert_eq!(names(&listed.body), ["alpha", "middle", "zeta"]);
    let alpha_row = &listed.body[0];
    assert_eq!(alpha_row["id"], alpha);
    assert_eq!(alpha_row["path"], "/alpha");
    assert!(alpha_row.get("realmRoles").is_none(), "{alpha_row}");
    assert!(alpha_row.get("attributes").is_none(), "{alpha_row}");
    assert!(!names(&listed.body).contains(&"other"), "{other}");
    assert!(!names(&listed.body).contains(&"child"), "{child}");
    assert!(!names(&listed.body).contains(&"bundled"));

    let page = world
        .admin(
            Method::GET,
            "/roles/reader/groups?first=1&max=1",
            Value::Null,
        )
        .await;
    assert_eq!(page.status, 200, "{}", page.text);
    assert_eq!(names(&page.body), ["middle"]);

    let from_start = world
        .admin(
            Method::GET,
            "/roles/reader/groups?first=-5&max=1",
            Value::Null,
        )
        .await;
    assert_eq!(names(&from_start.body), ["alpha"]);

    let unbounded = world
        .admin(Method::GET, "/roles/reader/groups?max=-1", Value::Null)
        .await;
    assert_eq!(names(&unbounded.body), ["alpha", "middle", "zeta"]);

    let full = world
        .admin(
            Method::GET,
            "/roles/reader/groups?briefRepresentation=false",
            Value::Null,
        )
        .await;
    assert_eq!(full.status, 200, "{}", full.text);
    let alpha_full = full
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "alpha")
        .unwrap();
    assert_eq!(alpha_full["realmRoles"], json!(["reader"]));
    assert_eq!(alpha_full["attributes"]["team"], json!(["ops"]));

    let empty = world
        .admin(
            Method::GET,
            &format!("/roles/{spare_name}/groups", spare_name = "spare"),
            Value::Null,
        )
        .await;
    assert_eq!(empty.status, 200, "{}", empty.text);
    assert_eq!(empty.body, json!([]));
    let _ = spare;

    let missing = world
        .admin(Method::GET, "/roles/no-such/groups", Value::Null)
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    assert_eq!(missing.body["errorMessage"], "Could not find role");

    let builtin = world
        .admin(Method::GET, "/roles/admin/groups", Value::Null)
        .await;
    assert_eq!(builtin.status, 200, "{}", builtin.text);
    assert_eq!(builtin.body, json!([]));

    world.done().await;
}

async fn role(world: &testing::realm::World, name: &str) -> Value {
    let created = world
        .admin(Method::POST, "/roles", json!({ "name": name }))
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    world
        .admin(Method::GET, &format!("/roles/{name}"), Value::Null)
        .await
        .body
}

async fn group(world: &testing::realm::World, path: &str, body: Value) -> String {
    let created = world.admin(Method::POST, path, body).await;
    assert_eq!(created.status, 201, "{}", created.text);
    id_of(&created)
}

async fn map(world: &testing::realm::World, group: &str, role: &Value) {
    let mapped = world
        .admin(
            Method::POST,
            &format!("/groups/{group}/role-mappings/realm"),
            json!([role]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
}

fn id_of(resp: &Resp) -> String {
    resp.header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn names(body: &Value) -> Vec<&str> {
    body.as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect()
}
