//! Keycloak's default realm role over the Admin API and in tokens:
//! `default-roles-{realm}`, `offline_access` and `uma_authorization` are real
//! stored roles listed by `GET /roles`, named by the realm's `defaultRole`,
//! composited into tokens, and editable like Keycloak's default composite.
//!
//! Runs on every backend (`HEKATEKEY_TEST_DATABASE_URL`).

use hekatekey_server::testing;
use hekatekey_server::testing::oauth::claims_of;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const OWNER_PASSWORD: &str = "owner passphrase that is long";
const BOB_PASSWORD: &str = "bob passphrase that is long";

fn has_role(list: &Value, name: &str) -> bool {
    list.as_array()
        .is_some_and(|items| items.iter().any(|item| item["name"] == json!(name)))
}

async fn call(client: &reqwest::Client, method: Method, url: String, body: Value) -> Resp {
    send(client.request(method.clone(), url).json(&body)).await
}

async fn bob_roles(app: &testing::App, slug: &str) -> Vec<String> {
    let token = send(
        reqwest::Client::new()
            .post(app.url(&format!("/realms/{slug}/protocol/openid-connect/token")))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "app"),
                ("username", "bob"),
                ("password", BOB_PASSWORD),
                ("scope", "openid profile"),
            ]),
    )
    .await;
    assert_eq!(token.status, 200, "{}", token.text);
    let access = token.body["access_token"].as_str().unwrap().to_string();
    let claims = claims_of(&access);
    let mut roles: Vec<String> = claims["realm_access"]["roles"]
        .as_array()
        .expect("realm_access.roles")
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    roles.sort();
    roles
}

#[tokio::test(flavor = "multi_thread")]
async fn default_roles_are_listed_composited_and_editable() {
    let Some(db) = testing::database("kc_default_roles_e2e").await else {
        return;
    };
    let app = testing::spawn(&db, json!({})).await;

    let owner = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let signed_up = owner
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": "owner@example.test", "password": OWNER_PASSWORD,
            "organizationName": "Acme"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(signed_up.status(), 201);
    let slugged = owner
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slugged.status(), 200);
    let token = send(owner.post(app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let realms = send(api.get(app.url("/admin/realms"))).await;
    assert_eq!(realms.status, 200, "{}", realms.text);
    let entry = realms
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] != json!("master"))
        .expect("non-master realm in admin list");
    let slug = entry["realm"].as_str().unwrap().to_string();
    let realm_url = app.url(&format!("/admin/realms/{slug}"));
    let roles_url = format!("{realm_url}/roles");

    // The default role is served even before any role listing on the realm.
    let realm = send(api.get(&realm_url)).await;
    assert_eq!(realm.status, 200, "{}", realm.text);
    let default_name = realm.body["defaultRole"]["name"]
        .as_str()
        .unwrap_or_else(|| panic!("defaultRole in {}", realm.text))
        .to_string();
    assert!(default_name.starts_with("default-roles-"), "{default_name}");
    let default_url = format!("{roles_url}/{default_name}");

    let roles = send(api.get(&roles_url)).await;
    assert_eq!(roles.status, 200, "{}", roles.text);
    assert!(has_role(&roles.body, &default_name), "{}", roles.text);
    for name in ["offline_access", "uma_authorization"] {
        assert!(
            has_role(&roles.body, name),
            "{name} missing in {}",
            roles.text
        );
    }

    let composites = send(api.get(format!("{default_url}/composites"))).await;
    assert_eq!(composites.status, 200, "{}", composites.text);
    assert!(has_role(&composites.body, "offline_access"));
    assert!(has_role(&composites.body, "uma_authorization"));
    let offline: Vec<Value> = composites
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["name"] == json!("offline_access"))
        .cloned()
        .collect();

    let refused = call(&api, Method::DELETE, default_url.clone(), Value::Null).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert!(
        refused.text.contains("cannot be removed"),
        "{}",
        refused.text
    );

    // A member gets the default composite in tokens from storage.
    let client_made = call(
        &api,
        Method::POST,
        format!("{realm_url}/clients"),
        json!({
            "clientId": "app", "publicClient": true, "standardFlowEnabled": true,
            "directAccessGrantsEnabled": true,
            "redirectUris": ["https://app.example.test/cb"]
        }),
    )
    .await;
    assert!(
        client_made.status == 201 || client_made.status == 200,
        "{}",
        client_made.text
    );
    let made = call(
        &api,
        Method::POST,
        format!("{realm_url}/users"),
        json!({
            "username": "bob", "email": "bob@example.test", "enabled": true,
            "emailVerified": true, "requiredActions": [],
            "credentials": [{ "type": "password", "value": BOB_PASSWORD }]
        }),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);

    let held = bob_roles(&app, &slug).await;
    for name in [default_name.as_str(), "offline_access", "uma_authorization"] {
        assert!(held.iter().any(|r| r == name), "{name} not in {held:?}");
    }

    // Removing a role from the default composite removes it from tokens.
    let removed = call(
        &api,
        Method::DELETE,
        format!("{default_url}/composites"),
        json!(offline),
    )
    .await;
    assert!(
        removed.status == 200 || removed.status == 204,
        "{}",
        removed.text
    );
    let after = bob_roles(&app, &slug).await;
    assert!(
        !after.iter().any(|r| r == "offline_access"),
        "offline_access still held: {after:?}"
    );
    assert!(
        after.iter().any(|r| r == "uma_authorization"),
        "uma_authorization lost: {after:?}"
    );

    db.cleanup().await;
}
