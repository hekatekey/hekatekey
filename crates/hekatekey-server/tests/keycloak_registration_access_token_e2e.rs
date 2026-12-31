//! `POST /admin/realms/{realm}/clients/{id}/registration-access-token`
//! (`ClientResource.regenerateRegistrationAccessToken`).
//!
//! Keycloak issues a new registration access token, requires manage-clients,
//! and that token then reads the client's registration. The previous token
//! stops working. Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;
use reqwest::Method;
use serde_json::{json, Value};
use testing::oauth::call;
use testing::realm::world as realm_world;
use testing::scim::bearer;

async fn service_account_with_roles(
    world: &testing::realm::World,
    client_id: &str,
    roles: &[&str],
) -> reqwest::Client {
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": client_id,
                "enabled": true,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let secret = world
        .admin(
            Method::GET,
            &format!("/clients/{uuid}/client-secret"),
            Value::Null,
        )
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_string();
    let sa_id = world
        .admin(
            Method::GET,
            &format!("/clients/{uuid}/service-account-user"),
            Value::Null,
        )
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_string();

    let rm = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_uuid = rm.body[0]["id"].as_str().unwrap();
    let mut grant = Vec::new();
    for role_name in roles {
        let role = world
            .admin(
                Method::GET,
                &format!("/clients/{rm_uuid}/roles/{role_name}"),
                Value::Null,
            )
            .await;
        assert_eq!(role.status, 200, "{}", role.text);
        grant.push(role.body);
    }
    let mapped = world
        .admin(
            Method::POST,
            &format!("/users/{sa_id}/role-mappings/clients/{rm_uuid}"),
            Value::Array(grant),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);

    let (status, _, tok) = call(
        reqwest::Client::new()
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(client_id, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{tok}");
    bearer(tok["access_token"].as_str().unwrap())
}

fn registration_url(world: &testing::realm::World) -> String {
    // The registration endpoint addresses the stored client id (`wsc_…`).
    // The Keycloak `clientId` in that path is a separate row.
    let id = hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "web");
    world.app.url(&format!(
        "/realms/acme/clients-registrations/openid-connect/{id}"
    ))
}

async fn read_registration(token: &str, url: &str) -> (u16, Value) {
    let (status, _, body) = call(bearer(token).get(url)).await;
    (status, body)
}

#[tokio::test]
async fn a_new_registration_access_token_reads_the_client() {
    let Some(world) = realm_world("kc_registration_access_token").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let path = format!("/clients/{}/registration-access-token", world.client);
    let issued = world.admin(Method::POST, &path, json!({})).await;
    assert_eq!(issued.status, 200, "{}", issued.text);
    assert_eq!(issued.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(issued.body["clientId"], "web");

    let token = issued.body["registrationAccessToken"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        token.starts_with("wsr_") && token.len() >= "wsr_".len() + 43,
        "{token}"
    );

    let url = registration_url(&world);
    let (status, read) = read_registration(&token, &url).await;
    assert_eq!(status, 200, "{read}");
    assert_eq!(
        read["client_id"],
        hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "web")
    );

    let again = world.admin(Method::POST, &path, json!({})).await;
    assert_eq!(again.status, 200, "{}", again.text);
    let next = again.body["registrationAccessToken"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(next, token);

    let (old_status, old_body) = read_registration(&token, &url).await;
    assert_eq!(old_status, 401, "{old_body}");
    let (new_status, new_body) = read_registration(&next, &url).await;
    assert_eq!(new_status, 200, "{new_body}");
    assert_eq!(
        new_body["client_id"],
        hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "web")
    );

    let missing = world
        .admin(
            Method::POST,
            "/clients/00000000-0000-0000-0000-000000000000/registration-access-token",
            json!({}),
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);

    let viewer = service_account_with_roles(&world, "rat-viewer", &["view-clients"]).await;
    let (status, _, denied) = call(
        viewer
            .post(world.app.url(&format!("/admin/realms/acme{path}")))
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 403, "{denied}");

    let manager = service_account_with_roles(&world, "rat-manager", &["manage-clients"]).await;
    let (status, _, allowed) = call(
        manager
            .post(world.app.url(&format!("/admin/realms/acme{path}")))
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 200, "{allowed}");
    assert!(allowed["registrationAccessToken"].as_str().is_some());
    world.done().await;
}
