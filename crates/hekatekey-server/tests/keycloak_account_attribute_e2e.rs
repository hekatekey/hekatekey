//! Keycloak `UserAdapter.getAttributeStream` returns the account column for
//! `email`, `firstName`, `lastName` and `username`. A stored attribute of
//! that name is not the value `resolveAttribute` copies. The user-attribute
//! mapper must write the account field.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

// req: oidc-account-attribute
#[tokio::test(flavor = "multi_thread")]
async fn an_account_field_wins_over_a_stored_attribute_of_the_same_name() {
    let Some(world) = world("kc_account_attr").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let id = world.owner.user_id.clone();
    let stored = world
        .admin(
            Method::PUT,
            &format!("/users/{id}"),
            json!({
                "firstName": "Ada",
                "lastName": "Lovelace",
                "attributes": {
                    "email": ["other@example.test"],
                    "firstName": ["NotAda"],
                    "lastName": ["NotLovelace"]
                }
            }),
        )
        .await;
    assert_eq!(
        stored.status, 204,
        "storing the attributes: {}",
        stored.text
    );

    let user = world
        .admin(Method::GET, &format!("/users/{id}"), Value::Null)
        .await;
    assert_eq!(user.status, 200, "reading the user: {}", user.text);
    assert_eq!(user.body["email"], "owner@example.com", "{}", user.body);
    assert_eq!(user.body["firstName"], "Ada", "{}", user.body);
    assert_eq!(user.body["lastName"], "Lovelace", "{}", user.body);
    assert_eq!(
        user.body["attributes"]["email"],
        json!(["other@example.test"]),
        "the stored email attribute stays beside the account: {}",
        user.body
    );
    assert_eq!(
        user.body["attributes"]["firstName"],
        json!(["NotAda"]),
        "{}",
        user.body
    );
    assert_eq!(
        user.body["attributes"]["lastName"],
        json!(["NotLovelace"]),
        "{}",
        user.body
    );

    for (name, attribute, claim) in [
        ("mail", "email", "mail"),
        ("given", "firstName", "given"),
        ("family", "lastName", "family"),
    ] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usermodel-attribute-mapper",
                    "config": {
                        "user.attribute": attribute,
                        "claim.name": claim,
                        "jsonType.label": "String",
                        "access.token.claim": "true"
                    }
                }),
            )
            .await;
        assert_eq!(created.status, 201, "creating {name}: {}", created.text);
    }

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    assert_eq!(
        claims["mail"], "owner@example.com",
        "the account email is the claim, not the stored attribute: {claims}"
    );
    assert_eq!(claims["email"], "owner@example.com", "{claims}");
    assert_eq!(
        claims["given"], "Ada",
        "the account first name is the claim, not the stored attribute: {claims}"
    );
    assert_eq!(claims["given_name"], "Ada", "{claims}");
    assert_eq!(
        claims["family"], "Lovelace",
        "the account last name is the claim, not the stored attribute: {claims}"
    );
    assert_eq!(claims["family_name"], "Lovelace", "{claims}");
    assert_eq!(claims["name"], "Ada Lovelace", "{claims}");

    world.done().await;
}
