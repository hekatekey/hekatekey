//! End-to-end tests for Keycloak Admin Console `whoAmI`
//! (`GET /admin/{realm}/console/whoami`) and realm cache-clearing endpoints
//! (`POST /admin/realms/{realm}/clear-{realm,user,keys,crl}-cache`).
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{signup, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::{Client, Method};
use serde_json::{json, Value};

async fn token_of(world: &World, api: &Client) -> String {
    let resp = send(api.post(world.app.url("/auth/token"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body["access_token"].as_str().unwrap().to_string()
}

async fn call(api: &Client, world: &World, method: Method, path: &str, body: Value) -> Resp {
    let req = api.request(method, world.app.url(path));
    if body.is_null() {
        send(req).await
    } else {
        send(req.json(&body)).await
    }
}

async fn login_token(world: &World, email: &str, password: &str) -> String {
    let browser = Client::builder().cookie_store(true).build().unwrap();
    let login = send(
        browser
            .post(world.app.url("/auth/login"))
            .json(&json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
    token_of(world, &browser).await
}

#[tokio::test(flavor = "multi_thread")]
async fn whoami_enforces_operator_and_realm_admin_isolation() {
    let Some(world) = world("kc_whoami_isolation").await else {
        return;
    };
    let op_api = bearer(&token_of(&world, &world.owner.api).await);

    // Create a second realm `other` so we can verify cross-realm isolation.
    let other_created = call(
        &op_api,
        &world,
        Method::POST,
        "/admin/realms",
        json!({ "realm": "other", "enabled": true }),
    )
    .await;
    assert_eq!(other_created.status, 201, "{}", other_created.text);

    // 1. Unauthenticated requests return 401.
    let anon = Client::new();
    for path in ["/admin/master/console/whoami", "/admin/acme/console/whoami"] {
        let resp = call(&anon, &world, Method::GET, path, Value::Null).await;
        assert_eq!(resp.status, 401, "{path}: {}", resp.text);
    }

    // 2. Platform operator calling /admin/master/console/whoami?currentRealm=acme
    //    sees createRealm=true and realm_access spanning master, acme, and other.
    let op_who = call(
        &op_api,
        &world,
        Method::GET,
        "/admin/master/console/whoami?currentRealm=acme",
        Value::Null,
    )
    .await;
    assert_eq!(op_who.status, 200, "{}", op_who.text);
    assert_eq!(op_who.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(op_who.body["realm"], "master");
    assert_eq!(op_who.body["createRealm"], true);
    assert_eq!(op_who.body["temporary"], false);
    assert!(op_who.body["userId"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(op_who.body["displayName"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let op_access = op_who.body["realm_access"].as_object().unwrap();
    let master_roles: Vec<&str> = op_access["master"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(master_roles.contains(&"admin"));
    assert!(master_roles.contains(&"create-realm"));
    assert!(op_access.contains_key("acme"));
    assert!(op_access.contains_key("other"));

    // Operator requesting a nonexistent currentRealm gets 404.
    let missing_current = call(
        &op_api,
        &world,
        Method::GET,
        "/admin/master/console/whoami?currentRealm=no-such-realm",
        Value::Null,
    )
    .await;
    assert_eq!(missing_current.status, 404, "{}", missing_current.text);

    // 3. Create a non-operator realm admin (`admin` role) in `acme`.
    let created_admin = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "acme-admin",
                "email": "acme-admin@example.test",
                "firstName": "Acme",
                "lastName": "Admin",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }],
            }),
        )
        .await;
    assert_eq!(created_admin.status, 201, "{}", created_admin.text);
    let admin_uid = created_admin
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let admin_role = world.admin(Method::GET, "/roles/admin", Value::Null).await;
    assert_eq!(admin_role.status, 200);
    let grant = world
        .admin(
            Method::POST,
            &format!("/users/{admin_uid}/role-mappings/realm"),
            json!([admin_role.body]),
        )
        .await;
    assert_eq!(grant.status, 204, "{}", grant.text);

    let acme_admin_api = bearer(&login_token(&world, "acme-admin@example.test", PASSWORD).await);

    // Realm admin sees ONLY `acme` in realm_access and createRealm=false.
    let realm_who = call(
        &acme_admin_api,
        &world,
        Method::GET,
        "/admin/acme/console/whoami?currentRealm=acme",
        Value::Null,
    )
    .await;
    assert_eq!(realm_who.status, 200, "{}", realm_who.text);
    assert_eq!(realm_who.body["realm"], "acme");
    assert_eq!(realm_who.body["createRealm"], false);
    let realm_access = realm_who.body["realm_access"].as_object().unwrap();
    assert_eq!(realm_access.len(), 1, "{realm_access:?}");
    assert!(realm_access.contains_key("acme"));
    assert!(!realm_access.contains_key("master"));
    assert!(!realm_access.contains_key("other"));

    // Realm admin calling master, another realm, nonexistent realm, or passing
    // another realm in currentRealm is rejected with 403 (no realm enumeration).
    for forbidden_path in [
        "/admin/master/console/whoami",
        "/admin/other/console/whoami",
        "/admin/does-not-exist/console/whoami",
        "/admin/acme/console/whoami?currentRealm=other",
    ] {
        let resp = call(
            &acme_admin_api,
            &world,
            Method::GET,
            forbidden_path,
            Value::Null,
        )
        .await;
        assert_eq!(resp.status, 403, "{forbidden_path}: {}", resp.text);
    }

    // 4. Plain member with no admin roles gets 403; granting only `view-users`
    //    reveals only `view-users` in realm_access["acme"].
    let created_member = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "limited",
                "email": "limited@example.test",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }],
            }),
        )
        .await;
    assert_eq!(created_member.status, 201, "{}", created_member.text);
    let member_uid = created_member
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let limited_api = bearer(&login_token(&world, "limited@example.test", PASSWORD).await);
    let denied = call(
        &limited_api,
        &world,
        Method::GET,
        "/admin/acme/console/whoami",
        Value::Null,
    )
    .await;
    assert_eq!(denied.status, 403, "{}", denied.text);

    // Grant `view-users` client role of `realm-management`.
    let rm_clients = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_id = rm_clients.body[0]["id"].as_str().unwrap();
    let view_users = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_id}/roles/view-users"),
            Value::Null,
        )
        .await;
    assert_eq!(view_users.status, 200);
    let granted = world
        .admin(
            Method::POST,
            &format!("/users/{member_uid}/role-mappings/clients/{rm_id}"),
            json!([view_users.body]),
        )
        .await;
    assert_eq!(granted.status, 204, "{}", granted.text);

    let limited_who = call(
        &limited_api,
        &world,
        Method::GET,
        "/admin/acme/console/whoami",
        Value::Null,
    )
    .await;
    assert_eq!(limited_who.status, 200, "{}", limited_who.text);
    assert_eq!(limited_who.body["createRealm"], false);
    let roles: Vec<&str> = limited_who.body["realm_access"]["acme"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(roles.contains(&"view-users"), "{roles:?}");
    assert!(!roles.contains(&"manage-realm"), "{roles:?}");
    assert!(!roles.contains(&"manage-users"), "{roles:?}");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_clear_endpoints_enforce_authorization() {
    let Some(world) = world("kc_cache_clear_authz").await else {
        return;
    };
    let op_api = bearer(&token_of(&world, &world.owner.api).await);

    let other_created = call(
        &op_api,
        &world,
        Method::POST,
        "/admin/realms",
        json!({ "realm": "other", "enabled": true }),
    )
    .await;
    assert_eq!(other_created.status, 201, "{}", other_created.text);

    let endpoints = [
        "clear-realm-cache",
        "clear-user-cache",
        "clear-keys-cache",
        "clear-crl-cache",
    ];

    // 1. Unauthenticated -> 401.
    let anon = Client::new();
    for ep in endpoints {
        let resp = call(
            &anon,
            &world,
            Method::POST,
            &format!("/admin/realms/acme/{ep}"),
            Value::Null,
        )
        .await;
        assert_eq!(resp.status, 401, "{ep}: {}", resp.text);
    }

    // 2. Operator -> 204 on all four endpoints.
    for ep in endpoints {
        let resp = call(
            &op_api,
            &world,
            Method::POST,
            &format!("/admin/realms/acme/{ep}"),
            Value::Null,
        )
        .await;
        assert_eq!(resp.status, 204, "operator {ep}: {}", resp.text);
    }

    // 3. Limited `view-users` member (lacks `manage-realm`) -> 403 on all four.
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "viewer-only",
                "email": "viewer-only@example.test",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let uid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let rm_clients = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_id = rm_clients.body[0]["id"].as_str().unwrap();
    let view_users = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_id}/roles/view-users"),
            Value::Null,
        )
        .await;
    let granted = world
        .admin(
            Method::POST,
            &format!("/users/{uid}/role-mappings/clients/{rm_id}"),
            json!([view_users.body]),
        )
        .await;
    assert_eq!(granted.status, 204);
    let limited_api = bearer(&login_token(&world, "viewer-only@example.test", PASSWORD).await);
    for ep in endpoints {
        let resp = call(
            &limited_api,
            &world,
            Method::POST,
            &format!("/admin/realms/acme/{ep}"),
            Value::Null,
        )
        .await;
        assert_eq!(resp.status, 403, "limited {ep}: {}", resp.text);
    }

    // 4. Separate org owner (non-operator) cannot clear `acme`'s caches (404).
    let outsider = signup(&world.app, "outsider@example.test", "Outsider").await;
    let outsider_api = bearer(&token_of(&world, &outsider.api).await);
    for ep in endpoints {
        let resp = call(
            &outsider_api,
            &world,
            Method::POST,
            &format!("/admin/realms/acme/{ep}"),
            Value::Null,
        )
        .await;
        assert_eq!(resp.status, 404, "outsider {ep}: {}", resp.text);
    }

    world.done().await;
}
