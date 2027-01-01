//! The Keycloak Admin REST API over HTTP: the admin-cli token, realms as
//! organizations, users, groups, roles and clients, and who may do what.
//! `interop/keycloak-admin/` runs Keycloak's own tools against it.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::role::Role;
use hekatekey_server::testing::scim::{send, signup, Resp, PASSWORD};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use serde_json::{json, Value};

const SECRET: &str = "acme-secret-0123456789abcdef0123456789ab";

const TOKEN: &str = "/realms/master/protocol/openid-connect/token";

macro_rules! setup {
    ($label:expr, $settings:expr) => {
        match isolated_pool($label).await {
            Some((pool, db)) => (spawn(&pool, $settings).await, db),
            None => {
                eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn on() -> Value {
    json!({
        "keycloakAdmin": { "passwordGrant": true },
        "scopeCatalog": ["reports:read", "reports:write", "realm-admin"]
    })
}

async fn password_grant(app: &App, username: &str, password: &str) -> Resp {
    send(reqwest::Client::new().post(app.url(TOKEN)).form(&[
        ("grant_type", "password"),
        ("client_id", "admin-cli"),
        ("username", username),
        ("password", password),
    ]))
    .await
}

/// An operator: signs up, is made a platform operator, signs in as
/// admin-cli. Returns a client sending its bearer token.
async fn operator(app: &App) -> reqwest::Client {
    let (_, me) = signup(app, "ops@example.com", "Platform").await;
    let admin = &app.state.storage().admin;
    admin
        .grant_platform_admin(me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let token = password_grant(app, "ops@example.com", PASSWORD).await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

fn bearer(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// A bearer token for `email` signed in to their organization.
async fn session_token(app: &App, email: &str, password: &str) -> reqwest::Client {
    let browser = hekatekey_server::testing::scim::browser();
    let login = send(
        browser
            .post(app.url("/auth/login"))
            .json(&json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(login.status, 200, "{}", login.text);
    let token = send(browser.post(app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

fn id_from_location(resp: &Resp) -> String {
    let location = resp.header("location").expect("a Location header");
    location.rsplit('/').next().unwrap().to_string()
}

async fn post(app: &App, api: &reqwest::Client, path: &str, body: Value) -> Resp {
    send(api.post(app.url(path)).json(&body)).await
}

async fn get(app: &App, api: &reqwest::Client, path: &str) -> Resp {
    send(api.get(app.url(path))).await
}

async fn put(app: &App, api: &reqwest::Client, path: &str, body: Value) -> Resp {
    send(api.put(app.url(path)).json(&body)).await
}

async fn delete(app: &App, api: &reqwest::Client, path: &str) -> Resp {
    send(api.delete(app.url(path))).await
}

async fn finish(db: TestDb) {
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_cli_password_grant_is_off_unless_enabled_and_only_for_operators() {
    let (app, db) = setup!("kc3_grant_off", json!({}));
    signup(&app, "ops@example.com", "Platform").await;
    let refused = password_grant(&app, "ops@example.com", PASSWORD).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert_eq!(refused.body["error"], "unsupported_grant_type");
    finish(db).await;

    let (app, db) = setup!("kc3_grant_on", on());
    let (_, _) = signup(&app, "owner@example.com", "Acme").await;
    // A member who is not a platform operator cannot sign in to master.
    let not_operator = password_grant(&app, "owner@example.com", PASSWORD).await;
    assert_eq!(not_operator.status, 400, "{}", not_operator.text);
    assert_eq!(not_operator.body["error"], "unauthorized_client");
    let api = operator(&app).await;
    let wrong = password_grant(&app, "ops@example.com", "not the password at all").await;
    assert_eq!(wrong.status, 400, "{}", wrong.text);
    assert_eq!(wrong.body["error"], "invalid_grant");
    // Another client id is refused.
    let other = send(reqwest::Client::new().post(app.url(TOKEN)).form(&[
        ("grant_type", "password"),
        ("client_id", "my-app"),
        ("username", "ops@example.com"),
        ("password", PASSWORD),
    ]))
    .await;
    assert_eq!(other.status, 400, "{}", other.text);
    // The token works on the admin API, and refreshes as admin-cli.
    assert_eq!(get(&app, &api, "/admin/realms").await.status, 200);
    let pair = password_grant(&app, "ops@example.com", PASSWORD).await;
    let refreshed = send(reqwest::Client::new().post(app.url(TOKEN)).form(&[
        ("grant_type", "refresh_token"),
        ("client_id", "admin-cli"),
        (
            "refresh_token",
            pair.body["refresh_token"].as_str().unwrap(),
        ),
    ]))
    .await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    assert!(refreshed.body["access_token"].is_string());
    // No credential: 401.
    let anonymous = get(&app, &reqwest::Client::new(), "/admin/realms").await;
    assert_eq!(anonymous.status, 401, "{}", anonymous.text);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_manages_a_realm_end_to_end() {
    let (app, db) = setup!("kc3_realm", on());
    let api = operator(&app).await;

    // realms
    let created = post(
        &app,
        &api,
        "/admin/realms",
        json!({ "realm": "acme", "displayName": "Acme" }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert!(created
        .header("location")
        .unwrap()
        .ends_with("/admin/realms/acme"));
    let duplicate = post(&app, &api, "/admin/realms", json!({ "realm": "acme" })).await;
    assert_eq!(duplicate.status, 409, "{}", duplicate.text);
    let bad = post(
        &app,
        &api,
        "/admin/realms",
        json!({ "realm": "not/a/slug!" }),
    )
    .await;
    assert_eq!(bad.status, 400, "{}", bad.text);
    let realm = get(&app, &api, "/admin/realms/acme").await;
    assert_eq!(realm.status, 200, "{}", realm.text);
    assert_eq!(realm.body["realm"], "acme");
    assert_eq!(realm.body["displayName"], "Acme");
    let listed = get(&app, &api, "/admin/realms").await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["realm"].as_str().unwrap())
        .collect();
    assert_eq!(names[0], "master");
    assert!(names.contains(&"acme"));
    assert_eq!(
        put(
            &app,
            &api,
            "/admin/realms/acme",
            json!({ "displayName": "Acme Inc" })
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme").await.body["displayName"],
        "Acme Inc"
    );
    assert_eq!(get(&app, &api, "/admin/realms/nope").await.status, 404);

    // users
    let alice = post(&app, &api, "/admin/realms/acme/users", json!({
        "username": "Alice", "email": "alice@example.test", "firstName": "Alice", "lastName": "L",
        "enabled": true, "emailVerified": true, "attributes": { "dept": ["research"] },
        "credentials": [{ "type": "password", "value": "alice horse battery staple", "temporary": false }]
    })).await;
    assert_eq!(alice.status, 201, "{}", alice.text);
    let alice_id = id_from_location(&alice);
    let again = post(
        &app,
        &api,
        "/admin/realms/acme/users",
        json!({ "username": "alice", "email": "alice@example.test" }),
    )
    .await;
    assert_eq!(again.status, 409, "{}", again.text);
    assert!(again.body["errorMessage"].is_string());
    let user = get(&app, &api, &format!("/admin/realms/acme/users/{alice_id}")).await;
    assert_eq!(
        user.body["username"], "alice",
        "usernames are lowercase, as in Keycloak"
    );
    assert_eq!(user.body["email"], "alice@example.test");
    assert_eq!(user.body["firstName"], "Alice");
    assert_eq!(user.body["emailVerified"], true);
    assert_eq!(user.body["attributes"], json!({ "dept": ["research"] }));
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/users?search=ali")
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/users?search=lice")
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        0,
        "prefix search"
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/users?search=*lice*")
            .await
            .body
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        get(
            &app,
            &api,
            "/admin/realms/acme/users?username=alice&exact=True"
        )
        .await
        .body
        .as_array()
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/users/count").await.body,
        json!(1)
    );
    assert_eq!(
        put(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}"),
            json!({ "firstName": "Alicia" })
        )
        .await
        .status,
        204
    );
    let updated = get(&app, &api, &format!("/admin/realms/acme/users/{alice_id}")).await;
    assert_eq!(updated.body["firstName"], "Alicia");
    assert_eq!(updated.body["lastName"], "L", "fields not sent stay");
    // The password set through the admin API signs her in.
    session_token(&app, "alice@example.test", "alice horse battery staple").await;
    let reset = put(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/reset-password"),
        json!({ "type": "password", "value": "alice new horse battery", "temporary": false }),
    )
    .await;
    assert_eq!(reset.status, 204, "{}", reset.text);
    session_token(&app, "alice@example.test", "alice new horse battery").await;
    let sessions = get(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/sessions"),
    )
    .await;
    assert_eq!(sessions.status, 200);
    assert!(!sessions.body.as_array().unwrap().is_empty());
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/logout"),
            json!({})
        )
        .await
        .status,
        204
    );
    assert!(get(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/sessions")
    )
    .await
    .body
    .as_array()
    .unwrap()
    .is_empty());
    let actions = put(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/execute-actions-email"),
        json!(["idp_link"]),
    )
    .await;
    assert_eq!(actions.status, 400, "{}", actions.text);
    // This server has no public address to link to: nothing would be sent.
    let actions = put(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/execute-actions-email"),
        json!(["UPDATE_PASSWORD"]),
    )
    .await;
    assert_eq!(actions.status, 400, "{}", actions.text);
    assert!(actions.text.contains("public address"), "{}", actions.text);

    // groups
    let staff = post(
        &app,
        &api,
        "/admin/realms/acme/groups",
        json!({ "name": "staff" }),
    )
    .await;
    assert_eq!(staff.status, 201, "{}", staff.text);
    let staff_id = id_from_location(&staff);
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/groups",
            json!({ "name": "staff" })
        )
        .await
        .status,
        409
    );
    let team = post(
        &app,
        &api,
        &format!("/admin/realms/acme/groups/{staff_id}/children"),
        json!({ "name": "team" }),
    )
    .await;
    assert_eq!(team.status, 201, "{}", team.text);
    let team_id = id_from_location(&team);
    let group = get(&app, &api, &format!("/admin/realms/acme/groups/{team_id}")).await;
    assert_eq!(group.body["path"], "/staff/team");
    let tree = get(&app, &api, "/admin/realms/acme/groups").await;
    assert_eq!(tree.body[0]["subGroups"][0]["name"], "team");
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/group-by-path/staff/team")
            .await
            .body["id"],
        json!(team_id)
    );
    assert_eq!(
        put(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/groups/{team_id}"),
            json!({})
        )
        .await
        .status,
        204
    );
    let members = get(
        &app,
        &api,
        &format!("/admin/realms/acme/groups/{team_id}/members"),
    )
    .await;
    assert_eq!(members.body[0]["username"], "alice");
    assert_eq!(
        get(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/groups")
        )
        .await
        .body[0]["path"],
        "/staff/team"
    );

    // roles
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/roles",
            json!({ "name": "reader", "description": "Reads" })
        )
        .await
        .status,
        201
    );
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/roles",
            json!({ "name": "editor" })
        )
        .await
        .status,
        201
    );
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/roles",
            json!({ "name": "reader" })
        )
        .await
        .status,
        409
    );
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/roles",
            json!({ "name": "admin" })
        )
        .await
        .status,
        409,
        "a built-in name"
    );
    let reader = get(&app, &api, "/admin/realms/acme/roles/reader")
        .await
        .body;
    let editor = get(&app, &api, "/admin/realms/acme/roles/editor")
        .await
        .body;
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/roles/editor/composites",
            json!([reader])
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/roles/editor")
            .await
            .body["composite"],
        true
    );
    let cycle = post(
        &app,
        &api,
        "/admin/realms/acme/roles/reader/composites",
        json!([editor]),
    )
    .await;
    assert_eq!(cycle.status, 400, "{}", cycle.text);
    let builtin = get(&app, &api, "/admin/realms/acme/roles/admin").await.body;
    let refused = post(
        &app,
        &api,
        "/admin/realms/acme/roles/editor/composites",
        json!([builtin]),
    )
    .await;
    assert_eq!(refused.status, 501, "{}", refused.text);
    assert_eq!(
        put(
            &app,
            &api,
            "/admin/realms/acme/roles/admin",
            json!({ "description": "x" })
        )
        .await
        .status,
        400
    );
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/role-mappings/realm"),
            json!([editor])
        )
        .await
        .status,
        204
    );
    let effective = get(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/role-mappings/realm/composite"),
    )
    .await;
    let names: Vec<&str> = effective
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"member") && names.contains(&"editor") && names.contains(&"reader"),
        "{names:?}"
    );
    // Mapping a built-in role changes the membership role.
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/role-mappings/realm"),
            json!([builtin])
        )
        .await
        .status,
        204
    );
    let direct = get(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/role-mappings/realm"),
    )
    .await;
    let names: Vec<&str> = direct
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"admin") && !names.contains(&"member"),
        "{names:?}"
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/roles/admin/users")
            .await
            .body[0]["username"],
        "alice"
    );
    // Owners stay out of reach, as with SCIM.
    let owner = get(&app, &api, "/admin/realms/acme/roles/owner").await.body;
    let grant_owner = post(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/role-mappings/realm"),
        json!([owner]),
    )
    .await;
    assert_eq!(grant_owner.status, 403, "{}", grant_owner.text);
    // Group role mappings.
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/groups/{staff_id}/role-mappings/realm"),
            json!([reader])
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(&app, &api, &format!("/admin/realms/acme/groups/{staff_id}"))
            .await
            .body["realmRoles"],
        json!(["reader"])
    );
    assert_eq!(
        get(&app, &api, "/admin/realms/acme/group-by-path/staff")
            .await
            .body["realmRoles"],
        json!(["reader"]),
        "by path as by id"
    );

    // clients
    let app_client = post(&app, &api, "/admin/realms/acme/clients", json!({
        "clientId": "acme-web", "name": "Acme Web", "redirectUris": ["https://acme.example.test/cb"],
        "webOrigins": ["https://acme.example.test"], "standardFlowEnabled": true,
        "serviceAccountsEnabled": true, "secret": SECRET
    })).await;
    assert_eq!(app_client.status, 201, "{}", app_client.text);
    let client_uuid = id_from_location(&app_client);
    assert_eq!(
        post(
            &app,
            &api,
            "/admin/realms/acme/clients",
            json!({ "clientId": "acme-web" })
        )
        .await
        .status,
        409
    );
    let implicit = post(
        &app,
        &api,
        "/admin/realms/acme/clients",
        json!({ "clientId": "old", "implicitFlowEnabled": true }),
    )
    .await;
    assert_eq!(implicit.status, 400, "{}", implicit.text);
    let found = get(&app, &api, "/admin/realms/acme/clients?clientId=acme-web").await;
    assert_eq!(found.body.as_array().unwrap().len(), 1);
    let client = &found.body[0];
    assert_eq!(client["id"], json!(client_uuid));
    assert_eq!(
        client["redirectUris"],
        json!(["https://acme.example.test/cb"])
    );
    assert_eq!(client["webOrigins"], json!(["https://acme.example.test"]));
    assert_eq!(client["serviceAccountsEnabled"], true);
    assert_eq!(client["publicClient"], false);
    let secret = get(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/client-secret"),
    )
    .await;
    assert_eq!(secret.body["value"], SECRET);
    let rotated = post(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/client-secret"),
        json!({}),
    )
    .await;
    assert_ne!(rotated.body["value"], secret.body["value"]);
    assert_eq!(
        put(
            &app,
            &api,
            &format!("/admin/realms/acme/clients/{client_uuid}"),
            json!({ "name": "Acme Web 2" })
        )
        .await
        .status,
        204
    );
    assert_eq!(
        get(
            &app,
            &api,
            &format!("/admin/realms/acme/clients/{client_uuid}")
        )
        .await
        .body["name"],
        "Acme Web 2"
    );
    let sa = get(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/service-account-user"),
    )
    .await;
    assert_eq!(sa.body["username"], "service-account-acme-web");
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/clients/{client_uuid}/roles"),
            json!({ "name": "web-admin" })
        )
        .await
        .status,
        201
    );
    let web_admin = get(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/roles/web-admin"),
    )
    .await
    .body;
    assert_eq!(web_admin["clientRole"], true);
    assert_eq!(
        post(
            &app,
            &api,
            &format!("/admin/realms/acme/users/{alice_id}/role-mappings/clients/{client_uuid}"),
            json!([web_admin])
        )
        .await
        .status,
        204
    );
    let all = get(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{alice_id}/role-mappings"),
    )
    .await;
    assert_eq!(
        all.body["clientMappings"]["acme-web"]["mappings"][0]["name"],
        "web-admin"
    );

    // deletes
    assert_eq!(
        delete(
            &app,
            &api,
            &format!("/admin/realms/acme/clients/{client_uuid}")
        )
        .await
        .status,
        204
    );
    assert_eq!(
        delete(&app, &api, &format!("/admin/realms/acme/groups/{staff_id}"))
            .await
            .status,
        204
    );
    assert_eq!(
        get(&app, &api, &format!("/admin/realms/acme/groups/{team_id}"))
            .await
            .status,
        404,
        "sub-groups go too"
    );
    let events = get(
        &app,
        &api,
        "/admin/realms/acme/admin-events?resourceTypes=GROUP",
    )
    .await;
    let seen: Vec<(&str, &str)> = events
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["operationType"].as_str().unwrap(),
                e["resourcePath"].as_str().unwrap(),
            )
        })
        .collect();
    let (staff, team) = (format!("groups/{staff_id}"), format!("groups/{team_id}"));
    for expected in [("CREATE", &staff), ("CREATE", &team), ("DELETE", &staff)] {
        assert!(
            seen.contains(&(expected.0, expected.1.as_str())),
            "{expected:?} in {seen:?}"
        );
    }
    assert_eq!(
        delete(&app, &api, "/admin/realms/acme/roles/reader")
            .await
            .status,
        204
    );
    assert_eq!(
        delete(&app, &api, &format!("/admin/realms/acme/users/{alice_id}"))
            .await
            .status,
        204
    );
    assert_eq!(
        get(&app, &api, &format!("/admin/realms/acme/users/{alice_id}"))
            .await
            .status,
        404
    );
    assert_eq!(delete(&app, &api, "/admin/realms/acme").await.status, 204);
    assert_eq!(get(&app, &api, "/admin/realms/acme").await.status, 404);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn organization_admins_reach_only_their_own_realm() {
    let (app, db) = setup!("kc3_isolation", on());
    let ops = operator(&app).await;
    for realm in ["red", "blue"] {
        assert_eq!(
            post(&app, &ops, "/admin/realms", json!({ "realm": realm }))
                .await
                .status,
            201
        );
    }
    // An owner of "red", created through the API and promoted directly.
    let owner = post(
        &app,
        &ops,
        "/admin/realms/red/users",
        json!({
            "username": "rose@example.test", "email": "rose@example.test",
            "credentials": [{ "type": "password", "value": "rose horse battery staple" }]
        }),
    )
    .await;
    let rose_id = id_from_location(&owner);
    let admin_role = get(&app, &ops, "/admin/realms/red/roles/admin").await.body;
    assert_eq!(
        post(
            &app,
            &ops,
            &format!("/admin/realms/red/users/{rose_id}/role-mappings/realm"),
            json!([admin_role])
        )
        .await
        .status,
        204
    );
    let blue_user = post(
        &app,
        &ops,
        "/admin/realms/blue/users",
        json!({ "username": "bea@example.test", "email": "bea@example.test" }),
    )
    .await;
    let bea_id = id_from_location(&blue_user);

    let rose = session_token(&app, "rose@example.test", "rose horse battery staple").await;
    let listed = get(&app, &rose, "/admin/realms").await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["realm"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["red"], "only her own realm, and no master");
    assert_eq!(
        get(&app, &rose, "/admin/realms/red/users").await.status,
        200
    );
    // Another organization's realm reads like one that does not exist.
    assert_eq!(get(&app, &rose, "/admin/realms/blue").await.status, 404);
    assert_eq!(
        get(&app, &rose, "/admin/realms/blue/users").await.status,
        404
    );
    assert_eq!(
        get(&app, &rose, &format!("/admin/realms/blue/users/{bea_id}"))
            .await
            .status,
        404
    );
    assert_eq!(
        get(&app, &rose, &format!("/admin/realms/red/users/{bea_id}"))
            .await
            .status,
        404
    );
    assert_eq!(get(&app, &rose, "/admin/realms/master").await.status, 404);
    // Creating realms is the platform's.
    assert_eq!(
        post(&app, &rose, "/admin/realms", json!({ "realm": "green" }))
            .await
            .status,
        403
    );
    // An admin may not delete the realm (owners and operators may).
    assert_eq!(delete(&app, &rose, "/admin/realms/red").await.status, 403);

    // A plain member is refused in their own realm.
    let member = post(
        &app,
        &ops,
        "/admin/realms/red/users",
        json!({
            "username": "max@example.test", "email": "max@example.test",
            "credentials": [{ "type": "password", "value": "max horse battery staple" }]
        }),
    )
    .await;
    assert_eq!(member.status, 201, "{}", member.text);
    let max = session_token(&app, "max@example.test", "max horse battery staple").await;
    assert_eq!(get(&app, &max, "/admin/realms/red/users").await.status, 403);
    assert_eq!(
        get(&app, &max, "/admin/realms/blue/users").await.status,
        404
    );
    finish(db).await;
}

/// A realm "red" whose owner Olga, admin Rose and member Max were created in
/// it, each with [`PASSWORD`]: their ids, in that order.
async fn staffed_realm(app: &App, ops: &reqwest::Client) -> [String; 3] {
    let realm = post(app, ops, "/admin/realms", json!({ "realm": "red" })).await;
    assert_eq!(realm.status, 201, "{}", realm.text);
    let realm = get(app, ops, "/admin/realms/red").await;
    let org = realm.body["id"].as_str().unwrap().parse().unwrap();
    let mut ids = Vec::new();
    for (name, role) in [
        ("olga", Role::Owner),
        ("rose", Role::Admin),
        ("max", Role::Member),
    ] {
        let email = format!("{name}@example.test");
        let created = post(
            app,
            ops,
            "/admin/realms/red/users",
            json!({
                "username": email, "email": email,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
        assert_eq!(created.status, 201, "{}", created.text);
        let id = id_from_location(&created);
        // No Admin API makes an owner.
        let orgs = &app.state.storage().orgs;
        let user = id.parse().unwrap();
        orgs.change_member_role(org, user, role).await.unwrap();
        ids.push(id);
    }
    ids.try_into().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_owners_and_operators_change_an_owner() {
    let (app, db) = setup!("kc3_owner", on());
    let ops = operator(&app).await;
    let [olga, _, max] = staffed_realm(&app, &ops).await;
    let owner = session_token(&app, "olga@example.test", PASSWORD).await;
    let admin = session_token(&app, "rose@example.test", PASSWORD).await;
    let users = "/admin/realms/red/users";
    let olgas = format!("{users}/{olga}");

    let sessions = get(&app, &admin, &format!("{olgas}/sessions")).await;
    let session = sessions.body[0]["id"].as_str().expect("a session");
    let credentials = get(&app, &admin, &format!("{olgas}/credentials")).await;
    let password = credentials.body[0]["id"].as_str().expect("a password");
    let reset = json!({ "type": "password", "value": "another horse battery staple" });
    let refused = [
        put(&app, &admin, &olgas, json!({ "email": "o@example.test" })).await,
        put(&app, &admin, &olgas, json!({ "emailVerified": true })).await,
        put(&app, &admin, &olgas, json!({ "enabled": false })).await,
        put(&app, &admin, &format!("{olgas}/reset-password"), reset).await,
        delete(&app, &admin, &format!("{olgas}/credentials/{password}")).await,
        delete(
            &app,
            &admin,
            &format!("/admin/realms/red/sessions/{session}"),
        )
        .await,
        post(&app, &admin, &format!("{olgas}/logout"), json!({})).await,
        delete(&app, &admin, &olgas).await,
    ];
    for (at, resp) in refused.iter().enumerate() {
        assert_eq!(resp.status, 403, "{at}: {}", resp.text);
    }
    assert_eq!(get(&app, &owner, users).await.status, 200);

    // Unlocking everyone unlocks whom the caller may unlock.
    let attack = "/admin/realms/red/attack-detection/brute-force/users";
    for email in ["olga@example.test", "max@example.test"] {
        let login = json!({ "email": email, "password": "not the password at all" });
        let login = hekatekey_server::testing::scim::browser()
            .post(app.url("/auth/login"))
            .json(&login);
        assert_eq!(send(login).await.status, 401);
    }
    let one = delete(&app, &admin, &format!("{attack}/{olga}")).await;
    assert_eq!(one.status, 403, "{}", one.text);
    for (who, left) in [(&admin, 1), (&owner, 0)] {
        assert_eq!(delete(&app, who, attack).await.status, 204);
        for (user, failures) in [(&olga, left), (&max, 0)] {
            let lock = get(&app, &ops, &format!("{attack}/{user}")).await;
            assert_eq!(lock.body["numFailures"], failures, "{}", lock.text);
        }
    }

    // A member below them is an admin's to change.
    let maxs = format!("{users}/{max}");
    let verified = json!({ "emailVerified": true, "email": "maxim@example.test" });
    assert_eq!(put(&app, &admin, &maxs, verified).await.status, 204);
    let read = get(&app, &admin, &maxs).await;
    assert_eq!(read.body["emailVerified"], true, "{}", read.text);

    for (who, email) in [(&owner, "olga@example.org"), (&ops, "olga@example.net")] {
        let changed = put(&app, who, &olgas, json!({ "email": email })).await;
        assert_eq!(changed.status, 204, "{}", changed.text);
        assert_eq!(get(&app, &ops, &olgas).await.body["email"], email);
    }
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_a_user_changes_nobody_who_exists() {
    let (app, db) = setup!("kc3_create_existing", on());
    let ops = operator(&app).await;
    let (owner, me) = signup(&app, "owner@example.test", "Red").await;
    let token = send(owner.post(app.url("/auth/token"))).await;
    let owner = bearer(token.body["access_token"].as_str().unwrap());
    let org = me["organization"]["organizationId"].as_str().unwrap();
    let id = me["user"]["userId"].as_str().unwrap();
    let users = format!("/admin/realms/{org}/users");
    let before = get(&app, &ops, &format!("{users}/{id}")).await;
    assert_eq!(before.status, 200, "{}", before.text);
    for who in [&owner, &ops] {
        let refused = post(
            &app,
            who,
            &users,
            json!({
                "username": "someone", "email": "Owner@example.test", "firstName": "Someone",
                "emailVerified": true, "attributes": { "team": ["a"] }
            }),
        )
        .await;
        assert_eq!(refused.status, 409, "{}", refused.text);
        assert_eq!(
            refused.body["errorMessage"],
            "User exists with same username or email"
        );
    }
    let after = get(&app, &ops, &format!("{users}/{id}")).await;
    assert_eq!(after.body, before.body);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_credential_is_removed_only_where_a_password_can_be_set() {
    let (app, db) = setup!("kc3_credential", on());
    let ops = operator(&app).await;
    let [_, _, max] = staffed_realm(&app, &ops).await;
    let admin = session_token(&app, "rose@example.test", PASSWORD).await;
    let browser = hekatekey_server::testing::scim::browser();
    let login = browser
        .post(app.url("/auth/login"))
        .json(&json!({ "email": "max@example.test", "password": PASSWORD }));
    assert_eq!(send(login).await.status, 200);
    let credentials = format!("/admin/realms/red/users/{max}/credentials");
    let listed = get(&app, &admin, &credentials).await;
    let password = format!("{credentials}/{}", listed.body[0]["id"].as_str().unwrap());

    let operators = &app.state.storage().admin;
    let user = max.parse().unwrap();
    operators.grant_platform_admin(user).await.unwrap();
    let refused = delete(&app, &admin, &password).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let still = send(browser.get(app.url("/auth/me"))).await;
    assert_eq!(still.status, 200, "{}", still.text);

    operators.revoke_platform_admin(user).await.unwrap();
    assert_eq!(delete(&app, &admin, &password).await.status, 204);
    assert_eq!(get(&app, &admin, &credentials).await.body, json!([]));
    let ended = send(browser.get(app.url("/auth/me"))).await;
    assert_eq!(ended.status, 401, "{}", ended.text);
    finish(db).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_api_key_needs_the_realm_admin_scope() {
    let (app, db) = setup!("kc3_api_key", on());
    let (owner, me) = signup(&app, "owner@example.com", "Acme").await;
    let org = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let mint = |scopes: Value| {
        let owner = owner.clone();
        let app = &app;
        async move {
            let resp = send(
                owner
                    .post(app.url("/organizations/current/api-keys"))
                    .json(&json!({ "name": "ci", "scopes": scopes })),
            )
            .await;
            assert_eq!(resp.status, 201, "{}", resp.text);
            bearer(resp.body["key"].as_str().unwrap())
        }
    };
    let without = mint(json!([])).await;
    assert_eq!(
        get(&app, &without, &format!("/admin/realms/{org}/users"))
            .await
            .status,
        403
    );
    let with = mint(json!(["realm-admin"])).await;
    let users = get(&app, &with, &format!("/admin/realms/{org}/users")).await;
    assert_eq!(users.status, 200, "{}", users.text);
    assert_eq!(users.body[0]["email"], "owner@example.com");
    // The realm of an organization without a slug is its id.
    assert_eq!(
        get(&app, &with, &format!("/admin/realms/{org}")).await.body["realm"],
        json!(org)
    );
    let created = post(
        &app,
        &with,
        &format!("/admin/realms/{org}/groups"),
        json!({ "name": "ci-made" }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    finish(db).await;
}

// req: keycloak-admin-clients, keycloak-claims
#[tokio::test(flavor = "multi_thread")]
async fn a_client_created_through_the_admin_api_gets_tokens_with_its_roles() {
    use hekatekey_server::testing::oidc::{self, Authorize, Browser};
    const REDIRECT: &str = "https://acme.example.test/cb";
    let (app, db) = setup!("kc3_client_tokens", on());
    let api = operator(&app).await;
    let ada = oidc::signup(&app, "ada@example.com", "Acme").await;
    let slug = ada
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status().as_u16(), 200);

    // The client, a realm role through a composite, a client role through a group.
    let created = post(
        &app,
        &api,
        "/admin/realms/acme/clients",
        json!({
            "clientId": "acme-web", "redirectUris": [REDIRECT], "standardFlowEnabled": true,
            "serviceAccountsEnabled": true, "secret": SECRET
        }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_uuid = id_from_location(&created);
    let shown = get(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}"),
    )
    .await;
    assert_eq!(shown.body["clientId"], "acme-web");
    for name in ["reader", "editor"] {
        let role = post(
            &app,
            &api,
            "/admin/realms/acme/roles",
            json!({ "name": name }),
        )
        .await;
        assert_eq!(role.status, 201, "{}", role.text);
    }
    let reader = get(&app, &api, "/admin/realms/acme/roles/reader")
        .await
        .body;
    let editor = get(&app, &api, "/admin/realms/acme/roles/editor")
        .await
        .body;
    let composite = post(
        &app,
        &api,
        "/admin/realms/acme/roles/editor/composites",
        json!([reader]),
    )
    .await;
    assert_eq!(composite.status, 204, "{}", composite.text);
    let mapped = post(
        &app,
        &api,
        &format!(
            "/admin/realms/acme/users/{}/role-mappings/realm",
            ada.user_id
        ),
        json!([editor]),
    )
    .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    let client_role = post(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/roles"),
        json!({ "name": "web-admin" }),
    )
    .await;
    assert_eq!(client_role.status, 201, "{}", client_role.text);
    let web_admin = get(
        &app,
        &api,
        &format!("/admin/realms/acme/clients/{client_uuid}/roles/web-admin"),
    )
    .await
    .body;
    let group = post(
        &app,
        &api,
        "/admin/realms/acme/groups",
        json!({ "name": "staff" }),
    )
    .await;
    assert_eq!(group.status, 201, "{}", group.text);
    let group_id = id_from_location(&group);
    let group_role = post(
        &app,
        &api,
        &format!("/admin/realms/acme/groups/{group_id}/role-mappings/clients/{client_uuid}"),
        json!([web_admin]),
    )
    .await;
    assert_eq!(group_role.status, 204, "{}", group_role.text);
    let joined = put(
        &app,
        &api,
        &format!("/admin/realms/acme/users/{}/groups/{group_id}", ada.user_id),
        json!({}),
    )
    .await;
    assert_eq!(joined.status, 204, "{}", joined.text);

    let token_url = app.url("/realms/acme/protocol/openid-connect/token");
    // client_credentials with the Keycloak clientId, by HTTP Basic and in the body.
    let basic = send(
        reqwest::Client::new()
            .post(&token_url)
            .basic_auth("acme-web", Some(SECRET))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(basic.status, 200, "{}", basic.text);
    let in_body = send(reqwest::Client::new().post(&token_url).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", "acme-web"),
        ("client_secret", SECRET),
    ]))
    .await;
    assert_eq!(in_body.status, 200, "{}", in_body.text);
    let wrong = send(
        reqwest::Client::new()
            .post(&token_url)
            .basic_auth("acme-web", Some("not the secret"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(wrong.status, 401, "{}", wrong.text);

    // The authorization code flow with the Keycloak clientId.
    let base = app.url("/realms/acme");
    let browser = Browser::new(&app);
    let request = Authorize::new("acme-web", REDIRECT).set("scope", "openid profile email");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    // `consentRequired` is false unless asked for: no consent page.
    let landing = browser.login(&login, &ada.email, oidc::PASSWORD).await;
    let code = landing.param("code").expect("a code");
    let tokens = send(
        reqwest::Client::new()
            .post(&token_url)
            .basic_auth("acme-web", Some(SECRET))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]),
    )
    .await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let at = oidc::verify_with_jwks(&app, tokens.body["access_token"].as_str().unwrap()).await;
    assert_eq!(
        at["realm_access"]["roles"],
        json!([
            "owner",
            "editor",
            "reader",
            "default-roles-acme",
            "offline_access",
            "uma_authorization"
        ]),
        "the membership role, the mapped role and what its composite contains"
    );
    assert_eq!(
        at["resource_access"]["acme-web"]["roles"],
        json!(["web-admin"]),
        "the client role held through the group, by Keycloak clientId"
    );
    assert!(at["resource_access"]["account"]["roles"]
        .as_array()
        .unwrap()
        .contains(&json!("view-profile")));
    finish(db).await;
}
