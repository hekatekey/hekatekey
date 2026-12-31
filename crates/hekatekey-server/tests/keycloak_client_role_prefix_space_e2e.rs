//! Keycloak `UserClientRoleMappingMapper.setClaim` passes the stored prefix
//! through when a client id is set. `setClaim` prefixes a role when that
//! prefix is not null and not `isEmpty`. A prefix that is only a space is
//! still that prefix. `config()` drops a trim-empty string, so this server
//! leaves the space off.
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

// req: oidc-client-role-prefix-space
#[tokio::test(flavor = "multi_thread")]
async fn a_space_client_role_prefix_is_still_a_prefix() {
    let Some(world) = world("kc_crole_space").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let ledger = client(&world, "ledger").await;
    let created_role = world
        .admin(
            Method::POST,
            &format!("/clients/{ledger}/roles"),
            json!({ "name": "clerk" }),
        )
        .await;
    assert_eq!(
        created_role.status, 201,
        "creating the client role: {}",
        created_role.text
    );
    let role = world
        .admin(
            Method::GET,
            &format!("/clients/{ledger}/roles/clerk"),
            Value::Null,
        )
        .await;
    assert_eq!(role.status, 200, "reading the client role: {}", role.text);
    let mapped = world
        .admin(
            Method::POST,
            &format!(
                "/users/{}/role-mappings/clients/{ledger}",
                world.owner.user_id
            ),
            json!([role.body]),
        )
        .await;
    assert_eq!(
        mapped.status, 204,
        "granting the client role: {}",
        mapped.text
    );

    let created = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            json!({
                "name": "client-ranks-space",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-client-role-mapper",
                "config": {
                    "claim.name": "ranks",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "true",
                    "usermodel.clientRoleMapping.clientId": "ledger",
                    "usermodel.clientRoleMapping.rolePrefix": " "
                }
            }),
        )
        .await;
    assert_eq!(created.status, 201, "creating the mapper: {}", created.text);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let issued = strings(&claims["resource_access"]["ledger"]["roles"]);
    let mut unique = issued.clone();
    unique.sort();
    unique.dedup();
    assert!(
        unique.iter().any(|role| role == "clerk"),
        "the client role is on the access token: {claims}"
    );
    assert_eq!(
        issued.len(),
        unique.len(),
        "the built-in client role list has no prefix: {}",
        claims["resource_access"]["ledger"]["roles"]
    );
    for role in &unique {
        assert!(
            !role.starts_with(' '),
            "the built-in client role is not prefixed: {role}"
        );
    }

    let ranks = strings(claims.get("ranks").unwrap_or(&Value::Null));
    assert_eq!(
        ranks.len(),
        unique.len(),
        "one prefixed copy of each client role: {ranks:?}"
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

async fn client(world: &hekatekey_server::testing::realm::World, client_id: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": client_id,
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://ledger.example.test/callback"]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}
