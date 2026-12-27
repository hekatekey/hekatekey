//! Work on a whole resource server waits for a place, reading included, and
//! does not hold up anything else. On its own, as it takes every place of the
//! process.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::time::Duration;

use hekatekey_server::testing::hold_authorization_work;
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

#[tokio::test(flavor = "multi_thread")]
async fn work_on_a_resource_server_waits_for_a_place() {
    let Some(world) = world("kc_authz_work").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let settings = json!({
        "scopes": [{ "name": "read" }],
        "resources": [{ "name": "Book", "scopes": [{ "name": "read" }] }, { "name": "Shed" }],
    });
    let made = json!({ "clientId": "vault", "secret": "vault-secret",
                       "redirectUris": ["https://app.example.test/callback"],
                       "authorizationServicesEnabled": true, "authorizationSettings": settings });
    let made = world.admin(Method::POST, "/clients", made).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let location = made.header("location").unwrap();
    let id = location.rsplit('/').next().unwrap();
    let server = format!("/clients/{id}/authz/resource-server");
    let send = |method: Method, path: &str, body: Value| {
        let path = format!("{server}{path}");
        let world = &world;
        async move { world.admin(method, &path, body).await }
    };
    let get = |path| send(Method::GET, path, Value::Null);
    let evaluate = || {
        let book = json!({ "resources": [{ "name": "Book" }] });
        send(Method::POST, "/policy/evaluate", book)
    };
    let shed = get("/resource/search?name=Shed").await.body["_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(evaluate().await.status, 200);

    let held = hold_authorization_work().await;
    let lend = json!({ "scopes": [{ "name": "lend" }] });
    let mut evaluated = Box::pin(evaluate());
    let mut imported = Box::pin(send(Method::POST, "/import", lend));
    let mut exported = Box::pin(get("/settings"));
    let mut resources = Box::pin(get("/resource"));
    let mut permissions = Box::pin(get("/permission"));
    let shed_scopes = format!("/resource/{shed}/scopes");
    let shed_permissions = format!("/resource/{shed}/permissions");
    let mut resource_scopes = Box::pin(get(&shed_scopes));
    let mut resource_permissions = Box::pin(get(&shed_permissions));
    let early = tokio::select! {
        _ = &mut evaluated => "an evaluation",
        _ = &mut imported => "an import",
        _ = &mut exported => "an export",
        _ = &mut resources => "a list of resources",
        _ = &mut permissions => "a list of permissions",
        _ = &mut resource_scopes => "scopes of a resource",
        _ = &mut resource_permissions => "permissions of a resource",
        () = tokio::time::sleep(Duration::from_secs(2)) => "",
    };
    assert_eq!(early, "", "answered without a place");
    // What is not such work is answered.
    let scopes = get("/scope").await;
    assert_eq!(scopes.body.as_array().unwrap().len(), 1, "{}", scopes.text);
    // What an evaluation decides on is read once it has its place.
    let gone = "DELETE FROM hekatekey_authz_resources WHERE name = 'Book'";
    world.sql(gone).await;
    drop(held);
    let (
        evaluated,
        imported,
        exported,
        resources,
        permissions,
        resource_scopes,
        resource_permissions,
    ) = tokio::join!(
        evaluated,
        imported,
        exported,
        resources,
        permissions,
        resource_scopes,
        resource_permissions
    );
    assert_eq!(evaluated.status, 400, "{}", evaluated.text);
    assert!(evaluated.text.contains("[Book] could not be found"));
    assert_eq!(imported.status, 204, "{}", imported.text);
    for read in [
        &exported,
        &resources,
        &permissions,
        &resource_scopes,
        &resource_permissions,
    ] {
        assert_eq!(read.status, 200, "{}", read.text);
    }

    // For long there is none: somebody else can try again.
    let held = hold_authorization_work().await;
    for refused in [evaluate().await, get("/settings").await] {
        assert_eq!(refused.status, 503, "{}", refused.text);
    }
    drop(held);
    assert_eq!(get("/settings").await.status, 200);

    // Whoever creates a client can go before it has its settings: it gets
    // them all the same.
    let held = hold_authorization_work().await;
    let left = json!({ "clientId": "left", "secret": "vault-secret",
                       "redirectUris": ["https://app.example.test/callback"],
                       "authorizationServicesEnabled": true,
                       "authorizationSettings": { "scopes": [{ "name": "lend" }] } });
    let left = world.admin(Method::POST, "/clients", left);
    let answered = tokio::time::timeout(Duration::from_secs(2), left).await;
    assert!(answered.is_err(), "answered without a place");
    drop(held);
    let made = "SELECT count(*) FROM hekatekey_authz_scopes s \
                JOIN hekatekey_keycloak_clients c USING (client_id) \
                WHERE c.keycloak_client_id = 'left' AND s.name = 'lend'";
    let made = async {
        while world.number(made).await == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let made = tokio::time::timeout(Duration::from_secs(20), made).await;
    assert!(made.is_ok(), "a client without its settings");
    world.done().await;
}
