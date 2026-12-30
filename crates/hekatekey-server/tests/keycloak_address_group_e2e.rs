//! Keycloak `AddressMapper.getUserModelAttributeValue` reads
//! `user.getFirstAttribute`. A group attribute is not that value.
//! `resolveAttribute` is what the user-attribute mapper uses, and it does
//! fall through to the group. The address claim must not.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-address-group
#[tokio::test(flavor = "multi_thread")]
async fn a_group_attribute_stays_out_of_the_address_claim() {
    let Some(world) = world("kc_address_group").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let lane = world
        .admin(
            Method::POST,
            "/groups",
            json!({ "name": "lane", "attributes": { "street": ["Group Street"] } }),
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

    let joined = world
        .admin(
            Method::PUT,
            &format!("/users/{}/groups/{group}", world.owner.user_id),
            json!({}),
        )
        .await;
    assert_eq!(joined.status, 204, "joining the group: {}", joined.text);

    let stored = world
        .admin(
            Method::PUT,
            &format!("/users/{}", world.owner.user_id),
            json!({ "attributes": { "locality": ["Recife"] } }),
        )
        .await;
    assert_eq!(stored.status, 204, "storing locality: {}", stored.text);

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "address",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-address-mapper",
                "config": {
                    "user.attribute.street": "street",
                    "user.attribute.locality": "locality",
                    "user.attribute.region": "region",
                    "user.attribute.postal_code": "postal_code",
                    "user.attribute.country": "country",
                    "user.attribute.formatted": "formatted",
                    "access.token.claim": "true"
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
        claims["address"]["locality"], "Recife",
        "the user's own locality is the address claim: {}",
        claims["address"]
    );
    assert!(
        claims["address"].get("street_address").is_none(),
        "a group street is not the user's address: {}",
        claims["address"]
    );

    world.done().await;
}
