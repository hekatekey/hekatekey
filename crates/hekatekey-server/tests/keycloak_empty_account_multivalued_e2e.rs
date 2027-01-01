//! Keycloak `UserAdapter.getAttributeStream` returns `Stream.of(column)` for
//! `email`, `firstName`, `lastName` and `username`, one element even when
//! that column is null. `OIDCAttributeMapperHelper.mapAttributeValue` keeps
//! that null in the list when `multivalued` is the exact word `true`. A
//! single-valued claim is still left off. A stored attribute of the same
//! name and a group attribute stay out unless `aggregate.attrs` is on.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-empty-account-multivalued
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_account_field_is_one_null_when_multivalued() {
    let Some(world) = world("kc_empty_account_mv").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let lane = world
        .admin(
            Method::POST,
            "/groups",
            json!({ "name": "lane", "attributes": { "firstName": ["FromGroup"] } }),
        )
        .await;
    assert_eq!(lane.status, 201, "creating the group: {}", lane.text);
    let group = lane
        .header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(!group.is_empty(), "the group has an id");

    let id = world.owner.user_id.clone();
    let joined = world
        .admin(
            Method::PUT,
            &format!("/users/{id}/groups/{group}"),
            json!({}),
        )
        .await;
    assert_eq!(joined.status, 204, "joining the group: {}", joined.text);

    let stored = world
        .admin(
            Method::PUT,
            &format!("/users/{id}"),
            json!({
                "firstName": "",
                "lastName": "Lovelace",
                "attributes": { "firstName": ["NotAda"] }
            }),
        )
        .await;
    assert_eq!(
        stored.status, 204,
        "clearing the first name: {}",
        stored.text
    );

    let user = world
        .admin(Method::GET, &format!("/users/{id}"), Value::Null)
        .await;
    assert_eq!(user.status, 200, "reading the user: {}", user.text);
    let first = user
        .body
        .get("firstName")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        first.is_empty(),
        "the account first name is empty: {}",
        user.body
    );
    assert_eq!(user.body["lastName"], "Lovelace", "{}", user.body);
    assert_eq!(
        user.body["attributes"]["firstName"],
        json!(["NotAda"]),
        "the stored first name stays beside the empty column: {}",
        user.body
    );

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "alias",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-attribute-mapper",
                "config": {
                    "user.attribute": "firstName",
                    "claim.name": "alias",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "true"
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the mapper: {}", created.text);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    assert_eq!(
        claims.get("alias").cloned().unwrap_or(Value::Null),
        json!([null]),
        "an empty first name is one null in the multivalued claim, not a stored or group value: {claims}"
    );
    assert!(
        claims.get("given_name").is_none(),
        "the built-in given name stays off when the column is empty: {claims}"
    );
    assert_eq!(
        claims["family_name"], "Lovelace",
        "a set last name is still the account field: {claims}"
    );

    world.done().await;
}
