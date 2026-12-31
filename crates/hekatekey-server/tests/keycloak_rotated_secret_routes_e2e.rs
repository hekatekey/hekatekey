//! GET and DELETE `/admin/realms/{realm}/clients/{id}/client-secret/rotated`.
//!
//! The rotated secret is stored only as an Argon2id hash, so GET returns the
//! mask a client read already shows. DELETE clears that hash and both times:
//! the rotated secret then fails client authentication and the current secret
//! still does. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::realm::world;

use reqwest::Method;
use serde_json::{json, Value};

const ROTATED: &str = "rotated-secret";
const ROTATED_ATTRIBUTE: &str = "client.secret.rotated";
const CREATED: &str = "client.secret.rotated.creation.time";
const EXPIRES: &str = "client.secret.rotated.expiration.time";
const FUTURE: &str = "2000000000";
const MASK: &str = "**********";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn rotated() -> Value {
    json!({
        "attributes": {
            ROTATED_ATTRIBUTE: ROTATED,
            CREATED: "1",
            EXPIRES: FUTURE,
        }
    })
}

fn masked(body: &Value) -> bool {
    body["type"] == json!("secret") && body["value"] == json!(MASK)
}

// req: keycloak-rotated-secret-routes
#[tokio::test(flavor = "multi_thread")]
async fn get_rotated_secret_returns_the_mask() {
    let Some(world) = world("kc_rotated_routes_get").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let absent = world
        .admin(
            Method::GET,
            &format!("/clients/{}/client-secret/rotated", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(
        absent.status,
        404,
        "a client without a rotated secret answers {}",
        error_of(&absent.body)
    );

    let set = world.set_client(rotated()).await;
    assert_eq!(set.status, 204, "{}", error_of(&set.body));

    let form = [("grant_type", "client_credentials")];
    let accepted = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(accepted.status, 400, "{}", error_of(&accepted.body));
    assert_eq!(
        error_of(&accepted.body),
        "unauthorized_client",
        "the rotated secret is accepted"
    );
    let current = world.token(&form).await;
    assert_eq!(
        error_of(&current.body),
        "unauthorized_client",
        "the current secret is accepted"
    );

    let shown = world
        .admin(
            Method::GET,
            &format!("/clients/{}/client-secret/rotated", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(
        shown.status,
        200,
        "GET client-secret/rotated answers {}",
        error_of(&shown.body)
    );
    assert!(masked(&shown.body), "the rotated secret is masked");

    world.done().await;
}

// req: keycloak-rotated-secret-routes
#[tokio::test(flavor = "multi_thread")]
async fn delete_rotated_secret_stops_authentication() {
    let Some(world) = world("kc_rotated_routes_delete").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let set = world.set_client(rotated()).await;
    assert_eq!(set.status, 204, "{}", error_of(&set.body));
    let form = [("grant_type", "client_credentials")];
    let accepted = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&accepted.body),
        "unauthorized_client",
        "the rotated secret is accepted before it is deleted"
    );

    let removed = world
        .admin(
            Method::DELETE,
            &format!("/clients/{}/client-secret/rotated", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(
        removed.status,
        204,
        "DELETE client-secret/rotated answers {}",
        error_of(&removed.body)
    );

    let gone = world
        .admin(
            Method::GET,
            &format!("/clients/{}/client-secret/rotated", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(gone.status, 404, "{}", error_of(&gone.body));
    assert_eq!(
        error_of(&gone.body),
        "Client does not have a rotated secret"
    );

    let refused = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(refused.status, 401, "{}", error_of(&refused.body));
    assert_eq!(
        error_of(&refused.body),
        "invalid_client",
        "the deleted rotated secret does not authenticate"
    );
    let current = world.token(&form).await;
    assert_eq!(
        error_of(&current.body),
        "unauthorized_client",
        "the current secret still authenticates"
    );

    let client = world
        .admin(
            Method::GET,
            &format!("/clients/{}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(client.status, 200, "{}", error_of(&client.body));
    let attributes = &client.body["attributes"];
    assert!(attributes.get(ROTATED_ATTRIBUTE).is_none());
    assert!(attributes.get(CREATED).is_none());
    assert!(attributes.get(EXPIRES).is_none());

    world.done().await;
}
