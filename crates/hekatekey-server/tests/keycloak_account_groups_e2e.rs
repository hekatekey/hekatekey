//! Account API `GET /groups` (`AccountRestService.java:561`).
//! The list is the signed-in user's direct groups. The default body is the
//! brief group: id, name, path and parentId. `briefRepresentation=false`
//! also returns realm roles, client roles and attributes. `GET /organizations`
//! stays absent.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::{world, World};
use reqwest::Method;
use serde_json::{json, Value};

// req: keycloak-account-groups
#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_lists_the_users_groups() {
    let Some(world) = world("kc_acct_grp").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid profile email").await;
    let access = tokens["access_token"].as_str().unwrap();

    let (status, cache, body) = account_get(&world, "/groups", access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!([]));
    assert_eq!(cache.as_deref(), Some("no-cache"));

    let staff = group(&world, "/groups", json!({ "name": "staff" })).await;
    let editors = group(
        &world,
        &format!("/groups/{staff}/children"),
        json!({ "name": "editors" }),
    )
    .await;
    let joined = world
        .admin(
            Method::PUT,
            &format!("/users/{}/groups/{editors}", world.owner.user_id),
            json!({}),
        )
        .await;
    assert_eq!(joined.status, 204, "{}", joined.text);

    let brief = json!([{
        "id": editors.clone(),
        "name": "editors",
        "path": "/staff/editors",
        "parentId": staff,
    }]);
    let (status, _, body) = account_get(&world, "/groups", access).await;
    assert_eq!((status, body), (200, brief.clone()));

    let (status, _, body) = account_get(&world, "/v1alpha1/groups", access).await;
    assert_eq!((status, body), (200, brief.clone()));

    let (status, _, body) = account_get(&world, "/groups?briefRepresentation=false", access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body[0]["id"], editors);
    assert_eq!(body[0]["path"], "/staff/editors");
    assert_eq!(body[0]["realmRoles"], json!([]));
    assert_eq!(body[0]["clientRoles"], json!({}));
    assert_eq!(body[0]["attributes"], json!({}));

    let (status, _, body) = account_get(&world, "/groups?briefRepresentation=TRUE", access).await;
    assert_eq!((status, body), (200, brief));

    let (organizations, _, _) = account_get(&world, "/organizations", access).await;
    assert_eq!(organizations, 404);

    world.done().await;
}

async fn group(world: &World, path: &str, body: Value) -> String {
    let created = world.admin(Method::POST, path, body).await;
    assert_eq!(created.status, 201, "{path}: {}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn account_get(world: &World, path: &str, token: &str) -> (u16, Option<String>, Value) {
    let response = reqwest::Client::new()
        .get(world.app.url(&format!("/realms/acme/account{path}")))
        .bearer_auth(token)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response.json().await.unwrap_or(Value::Null);
    (status, cache, body)
}
