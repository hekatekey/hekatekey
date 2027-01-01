//! Keycloak `AddressMapper.getUserModelAttributeValue` uses the stored
//! attribute name, including `""`. Only a missing key falls back to the
//! claim name (`street`). An empty `user.attribute.street` must not read
//! the user's `street` attribute.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-empty-address-attribute
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_address_attribute_name_does_not_read_the_part() {
    let Some(world) = world("kc_empty_address").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let stored = world
        .admin(
            Method::PUT,
            &format!("/users/{}", world.owner.user_id),
            json!({ "attributes": { "street": ["Real Street"], "locality": ["Recife"] } }),
        )
        .await;
    assert_eq!(stored.status, 204, "storing the address: {}", stored.text);

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "address",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-address-mapper",
                "config": {
                    "user.attribute.street": "",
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
    let id = created
        .header("location")
        .unwrap_or_default()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(!id.is_empty(), "the mapper has an id");

    let mapper = world
        .admin(
            Method::GET,
            &format!("/clients/{}/protocol-mappers/models/{id}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(mapper.status, 200, "reading the mapper: {}", mapper.text);
    assert_eq!(
        mapper.body["config"]["user.attribute.street"],
        json!(""),
        "the empty street name stays stored: {}",
        mapper.text
    );

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    assert_eq!(
        claims["address"]["locality"], "Recife",
        "a named locality is still the address claim: {}",
        claims["address"]
    );
    assert!(
        claims["address"].get("street_address").is_none(),
        "an empty street name does not read the street attribute: {}",
        claims["address"]
    );

    world.done().await;
}
