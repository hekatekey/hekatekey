//! Keycloak reads `claim.name` raw. A name that is only spaces is still that
//! name: `splitClaimPath` keeps it as one component and `mapClaim` writes it.
//! An empty string has no component, so nothing is written. `config()` drops
//! a trim-empty string, so this server rejects the mapper before it is stored.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::{json, Value};

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

// req: oidc-claim-name-space
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_name_of_spaces_is_still_that_name() {
    let Some(world) = world("kc_claim_space").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let hardcoded = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "space-claim",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-hardcoded-claim-mapper",
                "config": {
                    "claim.name": " ",
                    "claim.value": "yes",
                    "jsonType.label": "String",
                    "access.token.claim": "true"
                }
            }),
        )
        .await;
    assert_eq!(
        hardcoded.status, 201,
        "creating the hardcoded mapper: {}",
        hardcoded.text
    );

    let roles = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "space-ranks",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
                "config": {
                    "claim.name": "  ",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "true"
                }
            }),
        )
        .await;
    assert_eq!(
        roles.status, 201,
        "creating the realm-role mapper: {}",
        roles.text
    );

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    assert_eq!(
        claims.get(" ").cloned().unwrap_or(Value::Null),
        json!("yes"),
        "a claim name of one space is still that name: {claims}"
    );

    let realm = strings(&claims["realm_access"]["roles"]);
    let mut unique = realm.clone();
    unique.sort();
    unique.dedup();
    assert!(
        unique.len() > 1,
        "more than one realm role, so the custom claim is visible: {claims}"
    );
    let ranks = strings(claims.get("  ").unwrap_or(&Value::Null));
    assert_eq!(
        ranks.len(),
        unique.len(),
        "one copy of each realm role under a claim name of two spaces: {ranks:?}"
    );
    for role in &unique {
        let copies = ranks.iter().filter(|item| *item == role).count();
        assert_eq!(
            copies, 1,
            "{role} is on the claim whose name is two spaces: {ranks:?}"
        );
    }

    world.done().await;
}
