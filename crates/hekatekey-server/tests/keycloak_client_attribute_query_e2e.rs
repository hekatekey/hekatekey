//! `GET /admin/realms/{realm}/clients?q=` filters by client attributes.
//!
//! Keycloak parses `q` (`SearchQueryUtils.getFields`) and returns only the
//! clients whose attributes match every `name:value`
//! (`ClientsResource.getClientModels`, `searchClientsByAttributes`). A
//! client with a different value is left out.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::realm::{world, REDIRECT};
use reqwest::Method;
use serde_json::{json, Value};

#[tokio::test(flavor = "multi_thread")]
async fn clients_q_keeps_only_the_matching_attribute() {
    let Some(world) = world("kc_client_attr_query").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "other-app",
                "secret": "other-secret",
                "redirectUris": [REDIRECT],
                "attributes": { "acme.owner": "other" }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);

    let listed = world
        .admin(Method::GET, "/clients?q=acme.owner:ops", Value::Null)
        .await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let ids = client_ids(&listed.body);
    assert!(
        ids.iter().any(|id| id == "web"),
        "the client with acme.owner=ops is missing from {ids:?}"
    );
    assert!(
        !ids.iter().any(|id| id == "other-app"),
        "q=acme.owner:ops returned other-app too: {ids:?}"
    );

    world.done().await;
}

fn client_ids(body: &Value) -> Vec<String> {
    body.as_array()
        .expect("a client list")
        .iter()
        .map(|client| client["clientId"].as_str().expect("clientId").to_string())
        .collect()
}
