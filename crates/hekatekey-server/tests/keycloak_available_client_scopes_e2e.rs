//! `GET /admin/realms/{realm}/clients/{id}/available-client-scopes`
//! (`ClientResource.java:428-441`).
//!
//! Keycloak returns every client scope of the realm, assigned or not, as
//! a summary: id, name, protocol, description and only the attribute
//! `is.parameterized.scope`. The route asks for manage-clients, not view.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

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

fn names(body: &Value) -> Vec<String> {
    body.as_array()
        .unwrap()
        .iter()
        .map(|scope| scope["name"].as_str().unwrap().to_string())
        .collect()
}

fn by_name<'a>(body: &'a Value, name: &str) -> &'a Value {
    body.as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {body}"))
}

#[tokio::test]
async fn available_client_scopes_list_every_scope_of_the_realm() {
    let Some(world) = realm_world("kc_available_scopes").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let reports = world
        .admin(
            Method::POST,
            "/client-scopes",
            json!({
                "name": "reports",
                "description": "All reports",
                "protocol": "openid-connect"
            }),
        )
        .await;
    assert_eq!(reports.status, 201, "{}", reports.text);
    let reports_id = reports
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let ticket = world
        .admin(
            Method::POST,
            "/client-scopes",
            json!({
                "name": "ticket",
                "description": "One ticket",
                "protocol": "openid-connect",
                "attributes": {
                    "is.parameterized.scope": "true",
                    "parameterized.scope.type": "string",
                    "include.in.token.scope": "true"
                }
            }),
        )
        .await;
    assert_eq!(ticket.status, 201, "{}", ticket.text);

    let catalog = world
        .admin(Method::GET, "/client-scopes", Value::Null)
        .await;
    assert_eq!(catalog.status, 200, "{}", catalog.text);

    let path = format!("/clients/{}/available-client-scopes", world.client);
    let listed = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    assert_eq!(listed.header("cache-control").as_deref(), Some("no-store"));

    let mut catalog_names = names(&catalog.body);
    let mut listed_names = names(&listed.body);
    catalog_names.sort();
    listed_names.sort();
    assert_eq!(listed_names, catalog_names);

    let reports_row = by_name(&listed.body, "reports");
    assert_eq!(reports_row["id"], reports_id);
    assert_eq!(reports_row["protocol"], "openid-connect");
    assert_eq!(reports_row["description"], "All reports");
    assert_eq!(reports_row["attributes"]["is.parameterized.scope"], "false");
    assert_eq!(
        reports_row["attributes"].as_object().unwrap().len(),
        1,
        "the summary keeps only the parameterized flag"
    );

    let ticket_row = by_name(&listed.body, "ticket");
    assert_eq!(ticket_row["description"], "One ticket");
    assert_eq!(ticket_row["attributes"]["is.parameterized.scope"], "true");

    // Already assigned as a default, and still listed: the route is the
    // whole realm, not the scopes left over.
    assert!(listed_names.iter().any(|name| name == "profile"));
    let profile = by_name(&listed.body, "profile");
    assert_eq!(
        profile["description"],
        "OpenID Connect built-in scope: profile"
    );

    let missing = world
        .admin(
            Method::GET,
            "/clients/00000000-0000-0000-0000-000000000000/available-client-scopes",
            Value::Null,
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);

    let viewer = service_account_with_roles(&world, "scope-viewer", &["view-clients"]).await;
    let (status, _, denied) =
        call(viewer.get(world.app.url(&format!("/admin/realms/acme{path}")))).await;
    assert_eq!(status, 403, "{denied}");

    let manager = service_account_with_roles(&world, "scope-manager", &["manage-clients"]).await;
    let (status, _, allowed) =
        call(manager.get(world.app.url(&format!("/admin/realms/acme{path}")))).await;
    assert_eq!(status, 200, "{allowed}");
    assert!(names(&allowed).iter().any(|name| name == "reports"));
    world.done().await;
}
