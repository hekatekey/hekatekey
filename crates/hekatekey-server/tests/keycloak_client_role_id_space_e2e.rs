//! Keycloak `UserClientRoleMappingMapper.setClaim` treats a client id as set
//! when it is not null and not `isEmpty`. A client id that is only a space is
//! still that id. `getResolvedClientRoles` with `createIfMissing` false
//! returns null, and the claim stays off. `config()` drops a trim-empty
//! string, so this server takes the space as "no client" and writes every
//! client role.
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

// req: oidc-client-role-id-space
#[tokio::test(flavor = "multi_thread")]
async fn a_space_client_id_matches_no_client() {
    let Some(world) = world("kc_cid_space").await else {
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
                "name": "client-ranks-id-space",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-usermodel-client-role-mapper",
                "config": {
                    "claim.name": "ranks",
                    "jsonType.label": "String",
                    "access.token.claim": "true",
                    "multivalued": "true",
                    "usermodel.clientRoleMapping.clientId": " "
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
    assert!(
        issued.iter().any(|role| role == "clerk"),
        "the client role is on the access token: {claims}"
    );

    let ranks = strings(claims.get("ranks").unwrap_or(&Value::Null));
    assert!(
        ranks.is_empty(),
        "a client id of one space matches no client, so the custom claim stays off: {ranks:?}"
    );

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
