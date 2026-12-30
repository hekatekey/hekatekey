//! Keycloak `AbstractUserRoleMappingMapper.mapClaim` calls `addAll` when
//! the claim is already a collection. A role already in that list is
//! written again. `realm_access.roles` on an access token is a set
//! (`Access.addRole`), so the built-in list stays unique.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use reqwest::Method;
use serde_json::json;

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

// req: oidc-role-list-repeats
#[tokio::test(flavor = "multi_thread")]
async fn a_multivalued_role_list_repeats_a_role_already_there() {
    let Some(world) = world("kc_role_repeat").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for name in ["realm-ranks", "realm-ranks-again"] {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usermodel-realm-role-mapper",
                    "config": {
                        "claim.name": "ranks",
                        "jsonType.label": "String",
                        "access.token.claim": "true",
                        "multivalued": "true"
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
    let realm = strings(&claims["realm_access"]["roles"]);
    let ranks = strings(claims.get("ranks").unwrap_or(&serde_json::Value::Null));
    let mut unique = realm.clone();
    unique.sort();
    unique.dedup();
    assert!(
        unique.len() > 1,
        "more than one realm role, so a repeated list is longer than one copy: {claims}"
    );
    assert_eq!(
        realm.len(),
        unique.len(),
        "an access token keeps realm_access.roles as a set: {}",
        claims["realm_access"]["roles"]
    );
    assert_eq!(
        ranks.len(),
        unique.len() * 2,
        "a second role list writes each role again: {}",
        claims.get("ranks").unwrap_or(&serde_json::Value::Null)
    );
    for role in &unique {
        let copies = ranks.iter().filter(|item| item == &role).count();
        assert_eq!(
            copies, 2,
            "{role} is written again on the custom claim: {ranks:?}"
        );
    }

    world.done().await;
}
