//! Realm names with spaces and Keycloak's six stock clients over real HTTP.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::{Client, Method};
use serde_json::{json, Value};

const BUILT_INS: [&str; 6] = [
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
];
const ACCOUNT_ROLES: [&str; 8] = [
    "manage-account",
    "manage-account-links",
    "manage-consent",
    "view-consent",
    "view-applications",
    "view-profile",
    "delete-account",
    "view-groups",
];

async fn operator(world: &World) -> Client {
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

async fn admin(api: &Client, world: &World, method: Method, path: &str, body: Value) -> Resp {
    send(api.request(method, world.app.url(path)).json(&body)).await
}

async fn post(url: &str, client: (&str, &str), form: &[(&str, &str)]) -> (u16, Value) {
    let response = Client::new()
        .post(url)
        .basic_auth(client.0, Some(client.1))
        .form(form)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_with_spaces_has_one_canonical_issuer() {
    let Some(world) = world("kc_oidc_space").await else {
        return;
    };
    let renamed = world.set(json!({ "realm": "My Realm" })).await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    let base = world.app.url("/realms/My%20Realm");
    let oidc = format!("{base}/protocol/openid-connect");

    let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], base);
    assert_eq!(discovery["token_endpoint"], format!("{oidc}/token"));
    assert_eq!(discovery["end_session_endpoint"], format!("{oidc}/logout"));
    let info: Value = reqwest::get(&base).await.unwrap().json().await.unwrap();
    assert_eq!(info["realm"], "My Realm");
    assert_eq!(info["token-service"], oidc);

    let (client_id, secret) = register(&world.app, &world.owner, web_client(REDIRECT)).await;
    let secret = secret.unwrap();
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid profile email")
        .set("prompt", "consent");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(&world.app);
    let login = browser.open(&url).await.page();
    assert!(login.url.starts_with(&format!("{base}/login?interaction=")));
    let consent = browser
        .login(&login, &world.owner.email, PASSWORD)
        .await
        .page();
    let landing = browser.approve(&consent).await;
    assert_eq!(landing.param("iss"), Some(base.clone()));
    let code = landing.param("code").unwrap();
    let (status, tokens) = post(
        &format!("{oidc}/token"),
        (&client_id, &secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let access = verify_with_jwks(&world.app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(access["iss"], base);
    let id = verify_with_jwks(&world.app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["iss"], base);

    let response = Client::new()
        .post(format!("{oidc}/logout"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[("refresh_token", tokens["refresh_token"].as_str().unwrap())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 204);

    let api = operator(&world).await;
    let found = admin(
        &api,
        &world,
        Method::GET,
        "/admin/realms/My%20Realm",
        json!({}),
    )
    .await;
    assert_eq!(found.status, 200, "{}", found.text);
    assert_eq!(found.body["realm"], "My Realm");
    let made = admin(
        &api,
        &world,
        Method::POST,
        "/admin/realms/My%20Realm/clients",
        json!({ "clientId": "space-admin-app", "publicClient": true,
                "redirectUris": [REDIRECT], "standardFlowEnabled": true }),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);
    assert!(made
        .header("location")
        .unwrap()
        .contains("/admin/realms/My%20Realm/clients/"));
    let broker = reqwest::get(format!("{base}/broker/missing/login"))
        .await
        .unwrap();
    assert!(broker.status().is_client_error());

    for alias in ["My+Realm", "My%2520Realm", "My%2FRealm", "%2e%2e%2F"] {
        let response = reqwest::get(
            world
                .app
                .url(&format!("/realms/{alias}/.well-known/openid-configuration")),
        )
        .await
        .unwrap();
        assert!(
            response.status().is_client_error(),
            "{alias}: {}",
            response.status()
        );
    }
    let repeated = admin(
        &api,
        &world,
        Method::POST,
        "/admin/realms",
        json!({ "realm": "Two  Spaces" }),
    )
    .await;
    assert_eq!(repeated.status, 201, "{}", repeated.text);
    assert_eq!(
        repeated.header("location").as_deref(),
        Some(world.app.url("/admin/realms/Two%20%20Spaces").as_str())
    );
    for name in [
        " Leading",
        "Trailing ",
        "My\tRealm",
        "My\nRealm",
        "..",
        "a/b",
        "a%20b",
    ] {
        let refused = admin(
            &api,
            &world,
            Method::POST,
            "/admin/realms",
            json!({ "realm": name }),
        )
        .await;
        assert_eq!(refused.status, 400, "{name:?}: {}", refused.text);
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_stock_client_and_role_is_listed_and_protected() {
    let Some(world) = world("kc_stock_clients").await else {
        return;
    };
    let api = operator(&world).await;
    let listed = admin(
        &api,
        &world,
        Method::GET,
        "/admin/realms/acme/clients",
        json!({}),
    )
    .await;
    assert_eq!(listed.status, 200, "{}", listed.text);

    let mut ids = std::collections::BTreeMap::new();
    for name in BUILT_INS {
        assert!(listed
            .body
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["clientId"] == name));
        let found = admin(
            &api,
            &world,
            Method::GET,
            &format!("/admin/realms/acme/clients?clientId={name}"),
            json!({}),
        )
        .await;
        assert_eq!(found.status, 200, "{name}: {}", found.text);
        let clients = found.body.as_array().unwrap();
        assert_eq!(clients.len(), 1, "{name}: {}", found.text);
        assert_eq!(clients[0]["clientId"], name);
        assert_eq!(
            clients[0]["publicClient"],
            json!(matches!(
                name,
                "account" | "account-console" | "admin-cli" | "security-admin-console"
            )),
            "{name}"
        );
        if matches!(name, "broker" | "realm-management") {
            assert_eq!(clients[0]["bearerOnly"], true, "{name}");
        }
        if name == "admin-cli" {
            assert_eq!(clients[0]["directAccessGrantsEnabled"], true);
        }
        ids.insert(name, clients[0]["id"].as_str().unwrap().to_string());
    }

    let account = &ids["account"];
    let roles = admin(
        &api,
        &world,
        Method::GET,
        &format!("/admin/realms/acme/clients/{account}/roles"),
        json!({}),
    )
    .await;
    assert_eq!(roles.status, 200, "{}", roles.text);
    let roles = roles.body.as_array().unwrap();
    assert_eq!(roles.len(), ACCOUNT_ROLES.len(), "{roles:?}");
    for name in ACCOUNT_ROLES {
        assert!(roles.iter().any(|role| role["name"] == name), "{name}");
    }
    for name in ["manage-account", "manage-consent"] {
        let role = roles.iter().find(|role| role["name"] == name).unwrap();
        assert_eq!(role["composite"], true, "{name}");
    }
    for (client, role) in [
        ("broker", "read-token"),
        ("realm-management", "realm-admin"),
    ] {
        let found = admin(
            &api,
            &world,
            Method::GET,
            &format!("/admin/realms/acme/clients/{}/roles/{role}", ids[client]),
            json!({}),
        )
        .await;
        assert_eq!(found.status, 200, "{client}/{role}: {}", found.text);
    }

    for name in BUILT_INS {
        let deleted = admin(
            &api,
            &world,
            Method::DELETE,
            &format!("/admin/realms/acme/clients/{}", ids[name]),
            json!({}),
        )
        .await;
        assert_eq!(deleted.status, 400, "{name}: {}", deleted.text);
    }
    let role_deleted = admin(
        &api,
        &world,
        Method::DELETE,
        &format!("/admin/realms/acme/clients/{account}/roles/manage-account"),
        json!({}),
    )
    .await;
    assert_eq!(role_deleted.status, 400, "{}", role_deleted.text);
    let still_there = admin(
        &api,
        &world,
        Method::GET,
        &format!("/admin/realms/acme/clients/{account}/roles/manage-account"),
        json!({}),
    )
    .await;
    assert_eq!(still_there.status, 200, "{}", still_there.text);
    world.done().await;
}
