//! The profile scope's full-name mapper omits `name` when the user has
//! neither a first name nor a last name. Keycloak `FullNameMapper.setClaim`
//! joins only those two. The account display name is not the claim.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

// req: keycloak-full-name
#[tokio::test(flavor = "multi_thread")]
async fn a_display_name_without_first_or_last_is_not_the_name_claim() {
    let Some(world) = world("kc_full_name").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let owner = world
        .admin(
            Method::GET,
            &format!("/users/{}", world.owner.user_id),
            Value::Null,
        )
        .await;
    assert_eq!(owner.status, 200, "{}", owner.text);
    assert!(blank(&owner.body, "firstName"), "{}", owner.body);
    assert!(blank(&owner.body, "lastName"), "{}", owner.body);

    world
        .sql(
            "UPDATE hekatekey_users SET display_name = 'Shown Name' \
             WHERE email = 'owner@example.com'",
        )
        .await;
    assert_eq!(
        world
            .number(
                "SELECT count(*) FROM hekatekey_users \
                 WHERE email = 'owner@example.com' AND display_name = 'Shown Name'",
            )
            .await,
        1
    );

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid profile").await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let access = decode_jwt(access_token).1;
    let id_token = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    let info = send(
        bearer(access_token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await;
    assert_eq!(info.status, 200, "{}", info.text);

    for (what, claims) in [
        ("access", &access),
        ("id", &id_token),
        ("userinfo", &info.body),
    ] {
        let name = claims.get("name");
        assert!(
            name.is_none(),
            "{what} issued a name without first or last: {name:?}"
        );
    }

    let renamed = world
        .admin(
            Method::PUT,
            &format!("/users/{}", world.owner.user_id),
            json!({ "firstName": "Ada", "lastName": "Lovelace" }),
        )
        .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);

    let again = world
        .sign_in(&Browser::new(&world.app), "openid profile")
        .await;
    let joined = decode_jwt(again["id_token"].as_str().unwrap()).1;
    assert_eq!(joined["name"], "Ada Lovelace");
    assert_eq!(joined["given_name"], "Ada");
    assert_eq!(joined["family_name"], "Lovelace");

    world.done().await;
}

fn blank(body: &Value, field: &str) -> bool {
    match body.get(field) {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.is_empty(),
        Some(_) => false,
    }
}
