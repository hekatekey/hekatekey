//! Keycloak `setClaim` prefixes a role when the prefix is not null and not
//! `isEmpty`. A prefix that is only a space is still that prefix.
//! `config()` drops a trim-empty string, so this server leaves the space off.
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

// req: oidc-role-prefix-space
#[tokio::test(flavor = "multi_thread")]
async fn a_space_role_prefix_is_still_a_prefix() {
    let Some(world) = world("kc_role_space").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "realm-ranks-space",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-realm-role-mapper",
                "config": {
                    "claim.name": "ranks",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "true",
                    "usermodel.realmRoleMapping.rolePrefix": " "
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the mapper: {}", created.text);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let realm = strings(&claims["realm_access"]["roles"]);
    let mut unique = realm.clone();
    unique.sort();
    unique.dedup();
    assert!(
        unique.len() > 1,
        "more than one realm role, so a prefix is visible on each: {claims}"
    );
    assert_eq!(
        realm.len(),
        unique.len(),
        "the built-in list has no prefix: {}",
        claims["realm_access"]["roles"]
    );
    for role in &unique {
        assert!(
            !role.starts_with(' '),
            "the built-in realm role is not prefixed: {role}"
        );
    }

    let ranks = strings(claims.get("ranks").unwrap_or(&serde_json::Value::Null));
    assert_eq!(
        ranks.len(),
        unique.len(),
        "one prefixed copy of each realm role: {ranks:?}"
    );
    for role in &unique {
        let prefixed = format!(" {role}");
        let copies = ranks.iter().filter(|item| *item == &prefixed).count();
        assert_eq!(
            copies, 1,
            "{role} keeps the space prefix on the custom claim: {ranks:?}"
        );
    }

    world.done().await;
}
