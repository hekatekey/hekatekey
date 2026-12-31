//! Keycloak `isMultivalued` is `"true".equals`. A realm-role mapper with
//! `multivalued` set to `TRUE` writes one role, not the list. Which role is
//! the set iterator's next element, so the test only requires that the claim
//! is one of the realm roles. The built-in mapper still uses the exact word
//! `true` and keeps the list.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::json;

// req: oidc-role-multivalued-case
#[tokio::test(flavor = "multi_thread")]
async fn a_role_multivalued_word_other_than_true_is_one_role() {
    let Some(world) = world("kc_role_mv_case").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "ranks",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
                "config": {
                    "claim.name": "ranks",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "TRUE"
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the mapper: {}", created.text);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let ranks = claims.get("ranks").cloned().unwrap_or(json!(null));
    assert!(
        ranks.is_string(),
        "TRUE is not multivalued, so the claim is one role, not the list: {claims}"
    );
    let role = ranks.as_str().unwrap_or_default();
    let realm = claims["realm_access"]["roles"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        realm.iter().any(|held| held.as_str() == Some(role)),
        "that one role is one of the realm roles: {claims}"
    );
    assert!(
        realm.len() > 1,
        "the built-in list still has more than one role, so a list and one role differ: {claims}"
    );

    world.done().await;
}
