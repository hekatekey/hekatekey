//! Keycloak `TokenManager.generateIDToken` sets the ID token `exp` to the
//! access token `exp`. A client `access.token.lifespan` of 120 seconds
//! shortens both, including the ID token a refresh issues.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use serde_json::{json, Value};

// req: keycloak-id-token-lifespan
#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_expires_with_the_access_token() {
    let Some(world) = world("kc_idexp").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let set = world
        .set_client(json!({ "attributes": { "access.token.lifespan": "120" } }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);

    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    assert_eq!(tokens["expires_in"], 120);
    same_expiry(&tokens);

    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    assert_eq!(refreshed.body["expires_in"], 120);
    same_expiry(&refreshed.body);

    world.done().await;
}

/// The ID token expires at the access token's `exp`.
fn same_expiry(tokens: &Value) {
    let access = decode_jwt(tokens["access_token"].as_str().unwrap()).1;
    let id_token = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    let access_exp = access["exp"].as_i64().unwrap();
    let id_exp = id_token["exp"].as_i64().unwrap();
    let access_for = access_exp - access["iat"].as_i64().unwrap();
    let id_for = id_exp - id_token["iat"].as_i64().unwrap();
    assert_eq!(
        id_exp, access_exp,
        "ID token lived {id_for}s while the access token lived {access_for}s"
    );
    assert!(
        (100..=140).contains(&access_for),
        "access token lived {access_for}s, not about 120"
    );
}
