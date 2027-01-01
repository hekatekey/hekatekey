//! End-to-end tests for:
//! - `registrationAllowed` enforcement and `Hekatekey-Without-Effect` clearance
//! - `defaultClientScopes`, `optionalClientScopes`, `webOrigins`, and
//!   `consentRequired` round-trips across `POST/PUT/GET /clients` and realm import
//! - Concurrent built-in client seeding (`broker` and `realm-management`) on a
//!   fresh realm without HTTP 500 races.

use std::collections::BTreeSet;

use hekatekey_server::testing::oidc::{Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const WITHOUT_EFFECT: &str = "hekatekey-without-effect";

fn scope_set(value: &Value) -> BTreeSet<String> {
    value
        .as_array()
        .expect("array of strings")
        .iter()
        .map(|v| v.as_str().expect("string").to_string())
        .collect()
}

async fn operator_token(world: &World) -> String {
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    token.body["access_token"].as_str().unwrap().to_string()
}

async fn admin_at(world: &World, method: Method, path: &str, body: Value) -> Resp {
    let api = bearer(&operator_token(world).await);
    let url = world.app.url(path);
    send(api.request(method, url).json(&body)).await
}

async fn open_auth(world: &World, browser: &Browser, extra: &[(&str, &str)]) -> (u16, String) {
    let mut request = Authorize::new("web", REDIRECT).set("scope", "openid profile email");
    for (k, v) in extra {
        request = request.set(k, v);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let landing = browser.open(&url).await;
    let page = landing.page();
    (page.status, page.body)
}

#[tokio::test(flavor = "multi_thread")]
async fn registration_allowed_enforced_and_absent_from_without_effect() {
    let Some(world) = world("kc_v090_reg_allowed").await else {
        return;
    };

    // 1. Toggling `registrationAllowed` takes effect and is never listed in
    //    `Hekatekey-Without-Effect`.
    let enable = world.set(json!({ "registrationAllowed": true })).await;
    assert!(
        enable
            .header(WITHOUT_EFFECT)
            .is_none_or(|h| !h.contains("registrationAllowed")),
        "registrationAllowed must not be reported without effect: {:?}",
        enable.header(WITHOUT_EFFECT)
    );
    let disable = world.set(json!({ "registrationAllowed": false })).await;
    assert!(
        disable
            .header(WITHOUT_EFFECT)
            .is_none_or(|h| !h.contains("registrationAllowed")),
        "registrationAllowed must not be reported without effect: {:?}",
        disable.header(WITHOUT_EFFECT)
    );

    // 2. When `registrationAllowed=false`, login hides the register link,
    //    `prompt=create` is refused, and navigating directly to `/login/register`
    //    fails closed WITHOUT corrupting the ongoing login interaction.
    let browser = Browser::new(&world.app);
    let auth_url = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login_page = browser.open(&auth_url).await.page();
    assert_eq!(login_page.status, 200);
    assert!(
        !login_page.has("#register-link"),
        "register link must be hidden when registrationAllowed=false"
    );
    let interaction_id = login_page
        .attr("input[name=interaction]", "value")
        .expect("interaction hidden field");
    let csrf = login_page
        .attr("input[name=csrf]", "value")
        .expect("csrf hidden field");

    // Direct GET /login/register?interaction=... fails closed and preserves
    // the login interaction for subsequent login page loads.
    let reg_get = browser
        .open(&world.app.url(&format!(
            "/realms/acme/login/register?interaction={interaction_id}"
        )))
        .await
        .page();
    assert_eq!(reg_get.status, 400, "{}", reg_get.body);

    let login_again = browser
        .open(
            &world
                .app
                .url(&format!("/realms/acme/login?interaction={interaction_id}")),
        )
        .await
        .page();
    assert_eq!(
        login_again.status, 200,
        "failed /login/register visit must not corrupt the login interaction"
    );

    // Direct POST /login/register fails closed and creates zero accounts.
    let reg_post = browser
        .post_form(
            &world.app.url("/realms/acme/login/register"),
            &[
                ("interaction".into(), interaction_id.clone()),
                ("csrf".into(), csrf),
                ("username".into(), "blocked-user".into()),
                ("email".into(), "blocked@acme.test".into()),
                ("password".into(), PASSWORD.into()),
                ("password-confirm".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_ne!(reg_post.status, 200);
    let users_before = world
        .admin(Method::GET, "/users?username=blocked-user", Value::Null)
        .await;
    assert_eq!(users_before.status, 200, "{}", users_before.text);
    assert_eq!(users_before.body.as_array().unwrap().len(), 0);

    // `prompt=create` and `/protocol/openid-connect/registrations` fail closed.
    let (create_status, _) = open_auth(&world, &browser, &[("prompt", "create")]).await;
    assert_eq!(create_status, 400);
    let reg_endpoint_url = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .url(&world.app.url("/realms/acme"))
        .replace(
            "/oauth/authorize?",
            "/protocol/openid-connect/registrations?",
        );
    let reg_endpoint_closed = browser.open(&reg_endpoint_url).await.page();
    assert_eq!(reg_endpoint_closed.status, 400);

    // 3. Enabling `registrationAllowed=true` exposes the register link and
    //    allows self-registration cleanly.
    world.set(json!({ "registrationAllowed": true })).await;
    let browser2 = Browser::new(&world.app);
    let login_open = browser2.open(&auth_url).await.page();
    assert_eq!(login_open.status, 200);
    let reg_href = login_open
        .attr("#register-link", "href")
        .expect("register link must appear when registrationAllowed=true");
    assert!(
        reg_href.contains("/login/register?interaction="),
        "unexpected register href: {reg_href}"
    );
    let reg_page = browser2.open(&reg_href).await.page();
    assert_eq!(reg_page.status, 200);
    assert!(
        reg_page.has("#register-submit"),
        "registration form must render when registrationAllowed=true: {}",
        reg_page.body
    );
    let (create_open_status, create_body) =
        open_auth(&world, &browser2, &[("prompt", "create")]).await;
    assert_eq!(create_open_status, 200, "{create_body}");
    assert!(
        create_body.contains("register-submit"),
        "registration form must render for prompt=create when registrationAllowed=true"
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_scopes_web_origins_and_consent_round_trip_and_import() {
    let Some(world) = world("kc_v090_client_scopes").await else {
        return;
    };

    // Create two custom client scopes in the realm.
    for name in ["billing", "audit"] {
        let created = world
            .admin(
                Method::POST,
                "/client-scopes",
                json!({ "name": name, "protocol": "openid-connect" }),
            )
            .await;
        assert_eq!(created.status, 201, "{name}: {}", created.text);
    }

    // 1. Unknown scope name in `defaultClientScopes` is rejected with 400.
    let bad = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "bad-scopes",
                "standardFlowEnabled": true,
                "redirectUris": ["https://spa.acme.test/cb"],
                "defaultClientScopes": ["profile", "does-not-exist"],
            }),
        )
        .await;
    assert_eq!(bad.status, 400, "{}", bad.text);

    // 2. POST /clients persists `defaultClientScopes`, `optionalClientScopes`,
    //    `webOrigins`, and `consentRequired`, and GET /clients/{id} + GET /clients
    //    both return them verbatim.
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "portal",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://spa.acme.test/cb"],
                "webOrigins": ["https://spa.acme.test", "https://extra.acme.test"],
                "consentRequired": true,
                "defaultClientScopes": ["profile", "billing"],
                "optionalClientScopes": ["email", "audit"],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let fetched = world
        .admin(Method::GET, &format!("/clients/{id}"), Value::Null)
        .await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(
        scope_set(&fetched.body["defaultClientScopes"]),
        BTreeSet::from(["billing".into(), "profile".into()])
    );
    assert_eq!(
        scope_set(&fetched.body["optionalClientScopes"]),
        BTreeSet::from(["audit".into(), "email".into()])
    );
    assert_eq!(
        fetched.body["webOrigins"],
        json!(["https://spa.acme.test", "https://extra.acme.test"])
    );
    assert_eq!(fetched.body["consentRequired"], json!(true));

    let listed = world
        .admin(Method::GET, "/clients?clientId=portal", Value::Null)
        .await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let list_entry = &listed.body.as_array().unwrap()[0];
    assert_eq!(
        scope_set(&list_entry["defaultClientScopes"]),
        BTreeSet::from(["billing".into(), "profile".into()])
    );
    assert_eq!(
        scope_set(&list_entry["optionalClientScopes"]),
        BTreeSet::from(["audit".into(), "email".into()])
    );
    assert_eq!(list_entry["consentRequired"], json!(true));

    // 3. PUT /clients/{id} updates scopes, webOrigins, and consentRequired.
    let updated = world
        .admin(
            Method::PUT,
            &format!("/clients/{id}"),
            json!({
                "clientId": "portal",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://spa.acme.test/cb"],
                "webOrigins": ["+"],
                "consentRequired": false,
                "defaultClientScopes": ["email"],
                "optionalClientScopes": ["billing"],
            }),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    let after = world
        .admin(Method::GET, &format!("/clients/{id}"), Value::Null)
        .await;
    assert_eq!(after.status, 200, "{}", after.text);
    assert_eq!(
        scope_set(&after.body["defaultClientScopes"]),
        BTreeSet::from(["email".into()])
    );
    assert_eq!(
        scope_set(&after.body["optionalClientScopes"]),
        BTreeSet::from(["billing".into()])
    );
    assert_eq!(after.body["webOrigins"], json!(["+"]));
    assert_eq!(after.body["consentRequired"], json!(false));

    // 4. Imported realm client via POST /admin/realms preserves `webOrigins`
    //    (including redirect-URI origin), `consentRequired`, and client scopes.
    let imported = admin_at(
        &world,
        Method::POST,
        "/admin/realms",
        json!({
            "realm": "imported-app",
            "enabled": true,
            "clients": [{
                "clientId": "console-web",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://imported.acme.test/cb"],
                "webOrigins": ["https://imported.acme.test", "https://cdn.acme.test"],
                "consentRequired": true,
                "defaultClientScopes": ["profile", "email"],
                "optionalClientScopes": ["phone"],
            }]
        }),
    )
    .await;
    assert_eq!(imported.status, 201, "{}", imported.text);

    let imp_list = admin_at(
        &world,
        Method::GET,
        "/admin/realms/imported-app/clients?clientId=console-web",
        Value::Null,
    )
    .await;
    assert_eq!(imp_list.status, 200, "{}", imp_list.text);
    let imp_id = imp_list.body[0]["id"].as_str().unwrap();
    let imp_client = admin_at(
        &world,
        Method::GET,
        &format!("/admin/realms/imported-app/clients/{imp_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(imp_client.status, 200, "{}", imp_client.text);
    assert_eq!(
        imp_client.body["webOrigins"],
        json!(["https://imported.acme.test", "https://cdn.acme.test"])
    );
    assert_eq!(imp_client.body["consentRequired"], json!(true));
    assert_eq!(
        scope_set(&imp_client.body["defaultClientScopes"]),
        BTreeSet::from(["email".into(), "profile".into()])
    );
    assert_eq!(
        scope_set(&imp_client.body["optionalClientScopes"]),
        BTreeSet::from(["phone".into()])
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_get_clients_on_fresh_realm_seeds_builtins_without_500() {
    let Some(world) = world("kc_v090_concurrent_clients").await else {
        return;
    };

    let created = admin_at(
        &world,
        Method::POST,
        "/admin/realms",
        json!({ "realm": "fresh-parallel", "enabled": true }),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);

    let url = world.app.url("/admin/realms/fresh-parallel/clients");
    let token = operator_token(&world).await;
    let client = reqwest::Client::new();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let http = client.clone();
        let target = url.clone();
        let bearer = token.clone();
        tasks.push(tokio::spawn(async move {
            let resp = http
                .get(&target)
                .bearer_auth(&bearer)
                .send()
                .await
                .expect("send GET /clients");
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.expect("JSON response");
            (status, body)
        }));
    }

    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, 200, "concurrent GET /clients failed: {body}");
        let ids: BTreeSet<String> = body
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["clientId"].as_str().map(str::to_string))
            .collect();
        assert!(ids.contains("realm-management"), "{ids:?}");
        assert!(ids.contains("broker"), "{ids:?}");
    }

    world.done().await;
}
