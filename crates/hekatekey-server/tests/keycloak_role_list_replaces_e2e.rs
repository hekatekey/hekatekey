//! Keycloak `AbstractUserRoleMappingMapper.mapClaim` adds to a claim only
//! when that claim is already a collection. A string left by an earlier
//! mapper is replaced by the role list. Which roles the set yields is not
//! pinned; the string must be absent and the list must be the realm roles.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::json;

// req: oidc-role-list-replaces
#[tokio::test(flavor = "multi_thread")]
async fn a_multivalued_role_list_replaces_an_earlier_string() {
    let Some(world) = world("kc_role_replaces").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for (name, mapper, config) in [
        (
            "guest-rank",
            "oidc-hardcoded-claim-mapper",
            json!({
                "claim.name": "ranks",
                "claim.value": "guest",
                "jsonType.label": "String",
                "access.token.claim": "true"
            }),
        ),
        (
            "realm-ranks",
            "oidc-usermodel-realm-role-mapper",
            json!({
                "claim.name": "ranks",
                "jsonType.label": "String",
                "access.token.claim": "true",
                "multivalued": "true"
            }),
        ),
    ] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": mapper,
                    "config": config
                }),
            )
            .await;
        assert_eq!(created.status, 201, "creating {name}: {}", created.text);
    }

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let ranks = claims
        .get("ranks")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    let mut ranks: Vec<String> = ranks
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    let mut realm: Vec<String> = claims["realm_access"]["roles"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    assert!(
        !ranks.iter().any(|role| role == "guest"),
        "a role list replaces the string already on the claim: {}",
        claims["ranks"]
    );
    ranks.sort();
    realm.sort();
    assert_eq!(
        ranks, realm,
        "the replacement is the realm roles, not a shorter list: {}",
        claims["ranks"]
    );
    assert!(
        realm.len() > 1,
        "more than one realm role, so a replaced list differs from one string: {claims}"
    );

    world.done().await;
}
