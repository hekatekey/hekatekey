//! `POST /roles` stores `composites.client` (`RoleContainerResource.doCreateRole`).
//! A realm role created with a client role inside it puts that client role on
//! the access token. An unknown client is skipped. A missing client role is
//! 404 and the realm role is not stored.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oauth::claims_of;
use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

// req: keycloak-role-client-composite
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_role_created_with_a_client_composite_issues_that_role() {
    let Some(world) = world("kc_comp_client").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let ledger = client(&world, "ledger").await;
    let post = world
        .admin(
            Method::POST,
            &format!("/clients/{ledger}/roles"),
            json!({ "name": "post" }),
        )
        .await;
    assert_eq!(post.status, 201, "{}", post.text);

    let created = world
        .admin(
            Method::POST,
            "/roles",
            json!({
                "name": "teller",
                "composite": true,
                "composites": { "client": { "ledger": ["post"] } }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);

    let role = world.admin(Method::GET, "/roles/teller", Value::Null).await;
    assert_eq!(role.status, 200, "{}", role.text);
    let mapped = world
        .admin(
            Method::POST,
            &format!("/users/{}/role-mappings/realm", world.owner.user_id),
            json!([role.body]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);

    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    let claims = claims_of(tokens["access_token"].as_str().unwrap());
    let issued = claims
        .pointer("/resource_access/ledger/roles")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        issued.iter().any(|role| role == "post"),
        "client composite was not issued: {issued:?}"
    );

    let skipped = world
        .admin(
            Method::POST,
            "/roles",
            json!({
                "name": "plain",
                "composite": true,
                "composites": { "client": { "no-such-client": ["post"] } }
            }),
        )
        .await;
    assert_eq!(skipped.status, 201, "{}", skipped.text);
    let empty = world
        .admin(Method::GET, "/roles/plain/composites", Value::Null)
        .await;
    assert_eq!(empty.status, 200, "{}", empty.text);
    assert_eq!(empty.body, json!([]), "{}", empty.text);

    let missing = world
        .admin(
            Method::POST,
            "/roles",
            json!({
                "name": "ghost",
                "composite": true,
                "composites": { "client": { "ledger": ["absent"] } }
            }),
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    let gone = world.admin(Method::GET, "/roles/ghost", Value::Null).await;
    assert_eq!(gone.status, 404, "{}", gone.text);

    world.done().await;
}

async fn client(world: &hekatekey_server::testing::realm::World, client_id: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": client_id,
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://ledger.example.test/callback"]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}
