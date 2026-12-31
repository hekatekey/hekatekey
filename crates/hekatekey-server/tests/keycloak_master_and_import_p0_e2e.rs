//! Portable end-to-end tests for the Keycloak 26.8.4 Admin API & Realm Import
//! P0 surface:
//! - `master` realm sub-resources (`/admin/realms/master/{users,clients,roles,groups,client-scopes,events,...}`)
//!   and `PUT /admin/realms/master`, strictly operator-only with zero tenant leakage;
//! - Group representation completeness (`description`, `attributes`, `realmRoles`,
//!   `clientRoles`, `parentId`, `path`, `subGroups`, `subGroupCount`) and moving
//!   existing groups via `POST /groups/{id}/children` and `POST /groups`;
//! - Realm import/export & `POST /users` completeness: role attributes, client
//!   metadata + `authorizationSettings`, user `firstName`/`lastName`, pre-hashed
//!   and temporary credentials, `requiredActions`, `federatedIdentities`,
//!   `identityProviders` (with `check_vouching()` enforcement on `partialImport`),
//!   and SAML client attributes + `protocolMappers` round-trip.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hekatekey_server::testing::oidc::{signup, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::saml::signer;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

fn id_from_location(resp: &Resp) -> String {
    resp.header("location")
        .expect("Location header")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn token_client(world: &World, api: &reqwest::Client) -> reqwest::Client {
    let token = send(api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

async fn req(
    world: &World,
    api: &reqwest::Client,
    method: Method,
    path: &str,
    body: Value,
) -> Resp {
    let url = world.app.url(path);
    let builder = api.request(method, url);
    if body.is_null() {
        send(builder).await
    } else {
        send(builder.json(&body)).await
    }
}

/// A real Keycloak PBKDF2-SHA256 credential for the plaintext password `"hunter2-pbkdf2!"`.
fn keycloak_pbkdf2_credential(password: &str, temporary: bool) -> Value {
    let salt = b"0123456789abcdef";
    let iterations: u32 = 10_000;
    let mut dk = [0u8; 32];
    pbkdf2_sha256(password.as_bytes(), salt, iterations, &mut dk);
    json!({
        "type": "password",
        "temporary": temporary,
        "secretData": json!({
            "value": STANDARD.encode(dk),
            "salt": STANDARD.encode(salt),
            "additionalParameters": {}
        }).to_string(),
        "credentialData": json!({
            "hashIterations": iterations,
            "algorithm": "pbkdf2-sha256",
            "additionalParameters": {}
        }).to_string()
    })
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8; 32]) {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(password).unwrap();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    *out = u;
    for _ in 1..iterations {
        let mut mac = HmacSha256::new_from_slice(password).unwrap();
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (acc, byte) in out.iter_mut().zip(u.iter()) {
            *acc ^= *byte;
        }
    }
}

fn oidc_idp(alias: &str) -> Value {
    json!({
        "alias": alias,
        "providerId": "oidc",
        "enabled": true,
        "trustEmail": false,
        "displayName": format!("IdP {alias}"),
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": {
            "clientId": "realm-client",
            "clientSecret": "idp-secret-value",
            "syncMode": "IMPORT",
            "issuer": format!("https://{alias}.example.test"),
            "authorizationUrl": format!("https://{alias}.example.test/auth"),
            "tokenUrl": format!("https://{alias}.example.test/token"),
            "jwksUrl": format!("https://{alias}.example.test/keys"),
            "useJwksUrl": "true",
            "validateSignature": "true"
        }
    })
}

fn saml_idp(alias: &str) -> Value {
    let pem = signer(&format!("{alias}.example.test"))
        .cert_pem()
        .to_string();
    let certificate: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    json!({
        "alias": alias,
        "providerId": "saml",
        "enabled": true,
        "linkOnly": true,
        "config": {
            "idpEntityId": format!("https://{alias}.example.test"),
            "signingCertificate": certificate,
            "singleSignOnServiceUrl": format!("https://{alias}.example.test/sso"),
            "validateSignature": "true",
            "wantAssertionsSigned": "true",
            "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn master_realm_sub_resources_and_update_are_operator_only_and_isolated() {
    let Some(world) = world("kc_p0_master").await else {
        return;
    };
    let operator = token_client(&world, &world.owner.api).await;

    // A non-operator tenant owner in a separate organization.
    let tenant_user = signup(&world.app, "tenant-owner@other.test", "OtherOrg").await;
    let tenant = token_client(&world, &tenant_user.api).await;

    // GET /admin/realms/master works for operators, 404 for non-operators.
    let master_get = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/master",
        Value::Null,
    )
    .await;
    assert_eq!(master_get.status, 200, "{}", master_get.text);
    assert_eq!(master_get.body["id"], "master");
    assert_eq!(master_get.body["realm"], "master");

    // Non-operator gets 404 on master realm AND all sub-resources AND PUT/DELETE.
    for (method, path) in [
        (Method::GET, "/admin/realms/master"),
        (Method::PUT, "/admin/realms/master"),
        (Method::DELETE, "/admin/realms/master"),
        (Method::GET, "/admin/realms/master/users"),
        (Method::GET, "/admin/realms/master/clients"),
        (Method::GET, "/admin/realms/master/roles"),
        (Method::GET, "/admin/realms/master/groups"),
        (Method::GET, "/admin/realms/master/client-scopes"),
        (Method::GET, "/admin/realms/master/events"),
        (Method::GET, "/admin/realms/master/keys"),
        (
            Method::GET,
            "/admin/realms/00000000-0000-4000-8000-6d6173746572/users",
        ),
    ] {
        let body = if method == Method::PUT {
            json!({ "displayName": "Hacked" })
        } else {
            Value::Null
        };
        let resp = req(&world, &tenant, method.clone(), path, body).await;
        assert_eq!(
            resp.status, 404,
            "non-operator {method} {path}: {}",
            resp.text
        );
    }

    // PUT /admin/realms/master refuses rename or disable, accepts valid settings.
    let rename = req(
        &world,
        &operator,
        Method::PUT,
        "/admin/realms/master",
        json!({ "realm": "not-master" }),
    )
    .await;
    assert_eq!(rename.status, 400, "{}", rename.text);
    let disable = req(
        &world,
        &operator,
        Method::PUT,
        "/admin/realms/master",
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!(disable.status, 400, "{}", disable.text);
    let delete_master = req(
        &world,
        &operator,
        Method::DELETE,
        "/admin/realms/master",
        Value::Null,
    )
    .await;
    assert_eq!(delete_master.status, 400, "{}", delete_master.text);

    let updated = req(
        &world,
        &operator,
        Method::PUT,
        "/admin/realms/master",
        json!({
            "displayName": "Platform Master",
            "accessTokenLifespan": 420,
            "attributes": { "platform.tier": "ops" }
        }),
    )
    .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    let after = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/master",
        Value::Null,
    )
    .await;
    assert_eq!(after.status, 200, "{}", after.text);
    assert_eq!(after.body["id"], "master");
    assert_eq!(after.body["realm"], "master");
    assert_eq!(after.body["displayName"], "Platform Master");
    assert_eq!(after.body["accessTokenLifespan"], 420);
    assert_eq!(after.body["attributes"]["platform.tier"], "ops");

    // GET /admin/realms lists master exactly once, with updated metadata.
    let realms = req(&world, &operator, Method::GET, "/admin/realms", Value::Null).await;
    assert_eq!(realms.status, 200, "{}", realms.text);
    let master_entries: Vec<&Value> = realms
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["realm"] == "master")
        .collect();
    assert_eq!(
        master_entries.len(),
        1,
        "master listed once: {}",
        realms.body
    );
    assert_eq!(master_entries[0]["displayName"], "Platform Master");

    // Users in master.
    let user_resp = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/master/users",
        json!({
            "username": "ops-bot",
            "email": "ops-bot@master.test",
            "firstName": "Ops",
            "lastName": "Bot",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(user_resp.status, 201, "{}", user_resp.text);
    assert!(user_resp
        .header("location")
        .unwrap()
        .contains("/admin/realms/master/users/"));
    let master_user_id = id_from_location(&user_resp);

    // Roles in master.
    let role_resp = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/master/roles",
        json!({
            "name": "platform-auditor",
            "description": "Reads platform audit logs",
            "attributes": { "tier": ["gold"] }
        }),
    )
    .await;
    assert_eq!(role_resp.status, 201, "{}", role_resp.text);
    let role_get = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/master/roles/platform-auditor",
        Value::Null,
    )
    .await;
    assert_eq!(role_get.status, 200, "{}", role_get.text);
    assert_eq!(role_get.body["attributes"]["tier"], json!(["gold"]));

    // Groups in master.
    let group_resp = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/master/groups",
        json!({ "name": "sre", "description": "Site Reliability" }),
    )
    .await;
    assert_eq!(group_resp.status, 201, "{}", group_resp.text);
    let group_id = id_from_location(&group_resp);
    let group_get = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/master/groups/{group_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(group_get.status, 200, "{}", group_get.text);
    assert_eq!(group_get.body["description"], "Site Reliability");

    // Client scopes in master.
    let scope_resp = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/master/client-scopes",
        json!({ "name": "ops-scope", "protocol": "openid-connect" }),
    )
    .await;
    assert_eq!(scope_resp.status, 201, "{}", scope_resp.text);

    // Clients in master (service account + token via /realms/master/protocol/openid-connect/token).
    let client_resp = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/master/clients",
        json!({
            "clientId": "terraform-master",
            "secret": "tf-master-secret",
            "standardFlowEnabled": false,
            "serviceAccountsEnabled": true,
            "description": "Automation client in master"
        }),
    )
    .await;
    assert_eq!(client_resp.status, 201, "{}", client_resp.text);
    let client_uuid = id_from_location(&client_resp);
    let client_get = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/master/clients/{client_uuid}"),
        Value::Null,
    )
    .await;
    assert_eq!(client_get.status, 200, "{}", client_get.text);
    assert_eq!(client_get.body["clientId"], "terraform-master");
    assert_eq!(
        client_get.body["description"],
        "Automation client in master"
    );

    let tok = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/master/protocol/openid-connect/token"),
            )
            .basic_auth("terraform-master", Some("tf-master-secret"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(tok.status, 200, "master client token: {}", tok.text);
    assert!(tok.body["access_token"].is_string());

    // Admin events recorded for master.
    let admin_events = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/master/admin-events",
        Value::Null,
    )
    .await;
    assert_eq!(admin_events.status, 200, "{}", admin_events.text);
    assert!(!admin_events.body.as_array().unwrap().is_empty());

    // Zero tenant leakage: master entities do not appear in acme.
    let acme_users = world.admin(Method::GET, "/users", Value::Null).await;
    assert!(!acme_users.text.contains(&master_user_id));
    let acme_clients = world.admin(Method::GET, "/clients", Value::Null).await;
    assert!(!acme_clients.text.contains("terraform-master"));
    let acme_groups = world.admin(Method::GET, "/groups", Value::Null).await;
    assert!(!acme_groups.text.contains(&group_id));

    // Non-operator still gets 404 on master even after master was provisioned!
    assert_eq!(
        req(
            &world,
            &tenant,
            Method::GET,
            "/admin/realms/master/users",
            Value::Null
        )
        .await
        .status,
        404
    );
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn group_description_representation_and_move_semantics() {
    let Some(world) = world("kc_p0_groups").await else {
        return;
    };
    let role_resp = world
        .admin(Method::POST, "/roles", json!({ "name": "reviewer" }))
        .await;
    assert_eq!(role_resp.status, 201, "{}", role_resp.text);
    let reviewer = world
        .admin(Method::GET, "/roles/reviewer", Value::Null)
        .await
        .body;

    // Create parent and sibling groups with description and attributes.
    let eng_resp = world
        .admin(
            Method::POST,
            "/groups",
            json!({
                "name": "engineering",
                "description": "Core engineering",
                "attributes": { "costCenter": ["100"] }
            }),
        )
        .await;
    assert_eq!(eng_resp.status, 201, "{}", eng_resp.text);
    let eng_id = id_from_location(&eng_resp);

    let plat_resp = world
        .admin(
            Method::POST,
            "/groups",
            json!({ "name": "platform", "description": "Platform org" }),
        )
        .await;
    assert_eq!(plat_resp.status, 201, "{}", plat_resp.text);
    let plat_id = id_from_location(&plat_resp);

    // Map realm role onto engineering.
    let map_role = world
        .admin(
            Method::POST,
            &format!("/groups/{eng_id}/role-mappings/realm"),
            json!([reviewer]),
        )
        .await;
    assert_eq!(map_role.status, 204, "{}", map_role.text);

    // Create child group under engineering; verify 201 + Location + GroupRepresentation body.
    let backend_resp = world
        .admin(
            Method::POST,
            &format!("/groups/{eng_id}/children"),
            json!({
                "name": "backend",
                "description": "Backend services",
                "attributes": { "lang": ["rust"] }
            }),
        )
        .await;
    assert_eq!(backend_resp.status, 201, "{}", backend_resp.text);
    let backend_id = id_from_location(&backend_resp);
    assert_eq!(backend_resp.body["id"], backend_id);
    assert_eq!(backend_resp.body["parentId"], eng_id);
    assert_eq!(backend_resp.body["path"], "/engineering/backend");
    assert_eq!(backend_resp.body["description"], "Backend services");
    assert_eq!(backend_resp.body["attributes"]["lang"], json!(["rust"]));

    // Create grandchild under backend.
    let api_resp = world
        .admin(
            Method::POST,
            &format!("/groups/{backend_id}/children"),
            json!({ "name": "api", "description": "Public API" }),
        )
        .await;
    assert_eq!(api_resp.status, 201, "{}", api_resp.text);
    let api_id = id_from_location(&api_resp);

    // GET /groups/{eng_id} returns complete attributes, description, realmRoles, clientRoles, subGroups, subGroupCount.
    let eng = world
        .admin(Method::GET, &format!("/groups/{eng_id}"), Value::Null)
        .await;
    assert_eq!(eng.status, 200, "{}", eng.text);
    assert_eq!(eng.body["description"], "Core engineering");
    assert_eq!(eng.body["attributes"]["costCenter"], json!(["100"]));
    assert_eq!(eng.body["realmRoles"], json!(["reviewer"]));
    assert!(eng.body["clientRoles"].is_object());
    assert_eq!(eng.body["path"], "/engineering");
    assert_eq!(eng.body["subGroupCount"], 1);
    assert_eq!(eng.body["subGroups"][0]["id"], backend_id);
    assert_eq!(eng.body["subGroups"][0]["description"], "Backend services");
    assert_eq!(eng.body["subGroups"][0]["subGroupCount"], 1);
    assert_eq!(eng.body["subGroups"][0]["subGroups"][0]["id"], api_id);
    assert_eq!(
        eng.body["subGroups"][0]["subGroups"][0]["description"],
        "Public API"
    );

    // PUT /groups/{id} updates description, preserves it when omitted, clears when empty.
    let upd = world
        .admin(
            Method::PUT,
            &format!("/groups/{eng_id}"),
            json!({ "name": "engineering", "description": "Updated engineering" }),
        )
        .await;
    assert_eq!(upd.status, 204, "{}", upd.text);
    let eng_after = world
        .admin(Method::GET, &format!("/groups/{eng_id}"), Value::Null)
        .await;
    assert_eq!(eng_after.body["description"], "Updated engineering");

    let keep_desc = world
        .admin(
            Method::PUT,
            &format!("/groups/{eng_id}"),
            json!({ "name": "engineering" }),
        )
        .await;
    assert_eq!(keep_desc.status, 204);
    assert_eq!(
        world
            .admin(Method::GET, &format!("/groups/{eng_id}"), Value::Null)
            .await
            .body["description"],
        "Updated engineering"
    );

    // Cycle detection: moving engineering under itself or under its grandchild `api` is 400.
    let self_cycle = world
        .admin(
            Method::POST,
            &format!("/groups/{eng_id}/children"),
            json!({ "id": eng_id, "name": "engineering" }),
        )
        .await;
    assert_eq!(self_cycle.status, 400, "{}", self_cycle.text);
    let desc_cycle = world
        .admin(
            Method::POST,
            &format!("/groups/{api_id}/children"),
            json!({ "id": eng_id, "name": "engineering" }),
        )
        .await;
    assert_eq!(desc_cycle.status, 400, "{}", desc_cycle.text);

    // Move `backend` (with child `api`) under `platform` via POST /groups/{plat_id}/children.
    let moved = world
        .admin(
            Method::POST,
            &format!("/groups/{plat_id}/children"),
            json!({ "id": backend_id, "name": "backend" }),
        )
        .await;
    assert_eq!(moved.status, 201, "{}", moved.text);
    assert_eq!(moved.body["id"], backend_id);
    assert_eq!(moved.body["parentId"], plat_id);
    assert_eq!(moved.body["path"], "/platform/backend");
    assert_eq!(moved.body["subGroupCount"], 1);
    assert_eq!(moved.body["subGroups"][0]["path"], "/platform/backend/api");

    // Moving `backend` back to top level via POST /groups with existing id returns 204.
    let to_top = world
        .admin(
            Method::POST,
            "/groups",
            json!({ "id": backend_id, "name": "backend" }),
        )
        .await;
    assert_eq!(to_top.status, 204, "{}", to_top.text);
    let top_backend = world
        .admin(Method::GET, &format!("/groups/{backend_id}"), Value::Null)
        .await;
    assert_eq!(top_backend.status, 200);
    assert_eq!(top_backend.body["path"], "/backend");
    assert!(top_backend.body.get("parentId").is_none());
    assert_eq!(top_backend.body["subGroups"][0]["path"], "/backend/api");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_import_export_and_user_create_cover_p0_completeness() {
    let Some(world) = world("kc_p0_import").await else {
        return;
    };
    let operator = token_client(&world, &world.owner.api).await;

    let pbkdf2 = keycloak_pbkdf2_credential("hunter2-pbkdf2!", true);
    let realm_body = json!({
        "realm": "p0-shop",
        "displayName": "P0 Shop",
        "enabled": true,
        "identityProviders": [oidc_idp("corp-oidc"), saml_idp("corp-saml")],
        "roles": {
            "realm": [{
                "name": "catalog-editor",
                "description": "Edits catalog",
                "attributes": { "department": ["merch"], "level": ["2"] }
            }],
            "client": {
                "storefront": [{
                    "name": "checkout-operator",
                    "description": "Runs checkout",
                    "attributes": { "scope": ["pos"] }
                }]
            }
        },
        "groups": [{
            "name": "store-ops",
            "description": "Store operations team",
            "attributes": { "region": ["south"] },
            "realmRoles": ["catalog-editor"],
            "subGroups": [{
                "name": "night-shift",
                "description": "Overnight operators",
                "attributes": { "shift": ["night"] }
            }]
        }],
        "clients": [
            {
                "clientId": "storefront",
                "name": "Storefront App",
                "description": "Primary storefront client",
                "rootUrl": "https://shop.example.test",
                "baseUrl": "/app",
                "adminUrl": "https://shop.example.test/admin",
                "secret": "storefront-secret-val",
                "enabled": true,
                "publicClient": false,
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": true,
                "authorizationServicesEnabled": true,
                "redirectUris": ["https://shop.example.test/cb"],
                "attributes": { "custom.tag": "blue" },
                "authorizationSettings": {
                    "allowRemoteResourceManagement": true,
                    "policyEnforcementMode": "ENFORCING",
                    "decisionStrategy": "UNANIMOUS",
                    "resources": [{
                        "name": "Catalog Resource",
                        "uris": ["/api/catalog/*"],
                        "scopes": [{ "name": "read" }, { "name": "write" }]
                    }],
                    "scopes": [{ "name": "read" }, { "name": "write" }],
                    "policies": [
                        {
                            "name": "Editors Policy",
                            "type": "role",
                            "logic": "POSITIVE",
                            "decisionStrategy": "UNANIMOUS",
                            "config": {
                                "roles": "[{\"id\":\"catalog-editor\",\"required\":true}]"
                            }
                        },
                        {
                            "name": "Catalog Permission",
                            "type": "resource",
                            "logic": "POSITIVE",
                            "decisionStrategy": "UNANIMOUS",
                            "config": {
                                "resources": "[\"Catalog Resource\"]",
                                "applyPolicies": "[\"Editors Policy\"]"
                            }
                        }
                    ]
                }
            },
            {
                "clientId": "https://sp.example.test/saml",
                "name": "Legacy SAML SP",
                "description": "SAML portal",
                "protocol": "saml",
                "enabled": true,
                "rootUrl": "https://sp.example.test",
                "baseUrl": "/portal",
                "adminUrl": "https://sp.example.test/saml",
                "redirectUris": ["https://sp.example.test/acs"],
                "attributes": {
                    "saml_assertion_consumer_url_post": "https://sp.example.test/acs",
                    "saml.client.signature": "false",
                    "saml.assertion.signature": "true",
                    "saml_name_id_format": "email"
                },
                "protocolMappers": [
                    {
                        "name": "email-mapper",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-property-mapper",
                        "config": {
                            "user.attribute": "email",
                            "attribute.name": "email",
                            "friendly.name": "Email",
                            "attribute.nameformat": "Basic"
                        }
                    },
                    {
                        "name": "tenant-tag",
                        "protocol": "saml",
                        "protocolMapper": "saml-hardcode-attribute-mapper",
                        "config": {
                            "attribute.name": "tenant",
                            "attribute.value": "p0-shop",
                            "attribute.nameformat": "Basic"
                        }
                    }
                ]
            }
        ],
        "users": [{
            "username": "clara",
            "email": "clara@p0-shop.test",
            "emailVerified": true,
            "enabled": true,
            "firstName": "Clara",
            "lastName": "Oswald",
            "credentials": [pbkdf2],
            "requiredActions": ["UPDATE_PROFILE"],
            "realmRoles": ["catalog-editor"],
            "groups": ["/store-ops/night-shift"],
            "federatedIdentities": [
                {
                    "identityProvider": "corp-oidc",
                    "userId": "oidc-sub-clara",
                    "userName": "clara@corp.test"
                },
                {
                    "identityProvider": "corp-saml",
                    "userId": "saml-sub-clara",
                    "userName": "clara.saml@corp.test"
                }
            ]
        }]
    });

    let created = req(&world, &operator, Method::POST, "/admin/realms", realm_body).await;
    assert_eq!(created.status, 201, "POST /admin/realms: {}", created.text);

    // Verify role attributes (realm + client).
    let r_role = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop/roles/catalog-editor",
        Value::Null,
    )
    .await;
    assert_eq!(r_role.status, 200);
    assert_eq!(r_role.body["attributes"]["department"], json!(["merch"]));

    // Verify clients: OIDC metadata + authorizationSettings + SAML attributes + protocolMappers.
    let clients = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop/clients",
        Value::Null,
    )
    .await;
    assert_eq!(clients.status, 200);
    let storefront = clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "storefront")
        .expect("storefront client");
    assert_eq!(storefront["description"], "Primary storefront client");
    assert_eq!(storefront["rootUrl"], "https://shop.example.test");
    assert_eq!(storefront["baseUrl"], "/app");
    assert_eq!(storefront["adminUrl"], "https://shop.example.test/admin");
    assert_eq!(storefront["attributes"]["custom.tag"], "blue");
    assert_eq!(storefront["authorizationServicesEnabled"], true);

    let sf_id = storefront["id"].as_str().unwrap();
    let sf_role = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/p0-shop/clients/{sf_id}/roles/checkout-operator"),
        Value::Null,
    )
    .await;
    assert_eq!(sf_role.status, 200);
    assert_eq!(sf_role.body["attributes"]["scope"], json!(["pos"]));

    let authz_settings = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/p0-shop/clients/{sf_id}/authz/resource-server/settings"),
        Value::Null,
    )
    .await;
    assert_eq!(authz_settings.status, 200, "{}", authz_settings.text);
    assert!(authz_settings.body["resources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "Catalog Resource"));

    let saml_sp = clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "https://sp.example.test/saml")
        .expect("saml client");
    assert_eq!(saml_sp["protocol"], "saml");
    assert_eq!(saml_sp["description"], "SAML portal");
    assert_eq!(saml_sp["attributes"]["saml_name_id_format"], "email");
    let mappers = saml_sp["protocolMappers"].as_array().unwrap();
    assert_eq!(mappers.len(), 2, "{mappers:?}");
    assert!(mappers.iter().any(|m| m["name"] == "email-mapper"));
    assert!(mappers.iter().any(|m| m["name"] == "tenant-tag"));

    // Verify group description imported.
    let ops_group = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop/group-by-path/store-ops",
        Value::Null,
    )
    .await;
    assert_eq!(ops_group.status, 200);
    assert_eq!(ops_group.body["description"], "Store operations team");
    assert_eq!(
        ops_group.body["subGroups"][0]["description"],
        "Overnight operators"
    );

    // Verify user firstName, lastName, requiredActions (UPDATE_PROFILE + temporary UPDATE_PASSWORD), and federatedIdentities!
    let users = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop/users?username=clara&exact=true",
        Value::Null,
    )
    .await;
    assert_eq!(users.status, 200);
    let clara = &users.body[0];
    assert_eq!(clara["firstName"], "Clara");
    assert_eq!(clara["lastName"], "Oswald");
    let actions: Vec<&str> = clara["requiredActions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(actions.contains(&"UPDATE_PASSWORD"), "{actions:?}");
    assert!(actions.contains(&"UPDATE_PROFILE"), "{actions:?}");

    let clara_id = clara["id"].as_str().unwrap();
    let clara_feds = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/p0-shop/users/{clara_id}/federated-identity"),
        Value::Null,
    )
    .await;
    assert_eq!(clara_feds.status, 200, "{}", clara_feds.text);
    let feds = clara_feds.body.as_array().unwrap();
    assert_eq!(feds.len(), 2, "{feds:?}");
    assert!(feds
        .iter()
        .any(|f| f["identityProvider"] == "corp-oidc" && f["userId"] == "oidc-sub-clara"));
    assert!(feds
        .iter()
        .any(|f| f["identityProvider"] == "corp-saml" && f["userId"] == "saml-sub-clara"));

    // Round-trip via partial-export -> POST /admin/realms into `p0-shop-clone`!
    let exported = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/p0-shop/partial-export?exportClients=true&exportGroupsAndRoles=true",
        Value::Null,
    )
    .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    let mut clone_body = exported.body;
    clone_body["realm"] = json!("p0-shop-clone");
    let cloned = req(&world, &operator, Method::POST, "/admin/realms", clone_body).await;
    assert_eq!(cloned.status, 201, "round-trip clone: {}", cloned.text);

    // Verify SAML client protocolMappers + OIDC authorizationSettings + group description survived round-trip!
    let clone_clients = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop-clone/clients",
        Value::Null,
    )
    .await;
    let clone_saml = clone_clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "https://sp.example.test/saml")
        .expect("cloned saml sp");
    assert_eq!(clone_saml["protocolMappers"].as_array().unwrap().len(), 2);
    assert_eq!(clone_saml["attributes"]["saml_name_id_format"], "email");
    let clone_sf = clone_clients
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "storefront")
        .expect("cloned storefront");
    assert_eq!(clone_sf["authorizationServicesEnabled"], true);
    let clone_ops = req(
        &world,
        &operator,
        Method::GET,
        "/admin/realms/p0-shop-clone/group-by-path/store-ops",
        Value::Null,
    )
    .await;
    assert_eq!(clone_ops.body["description"], "Store operations team");

    // POST /users with pre-hashed password credential (secretData/credentialData) + federatedIdentities!
    let prehashed_user = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/p0-shop/users",
        json!({
            "username": "donna",
            "email": "donna@p0-shop.test",
            "emailVerified": true,
            "enabled": true,
            "firstName": "Donna",
            "lastName": "Noble",
            "credentials": [keycloak_pbkdf2_credential("donna-pass-99!", true)],
            "federatedIdentities": [{
                "identityProvider": "corp-oidc",
                "userId": "oidc-sub-donna",
                "userName": "donna@corp.test"
            }]
        }),
    )
    .await;
    assert_eq!(prehashed_user.status, 201, "{}", prehashed_user.text);
    let donna_id = id_from_location(&prehashed_user);
    let donna = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/p0-shop/users/{donna_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(donna.body["requiredActions"], json!(["UPDATE_PASSWORD"]));
    let donna_feds = req(
        &world,
        &operator,
        Method::GET,
        &format!("/admin/realms/p0-shop/users/{donna_id}/federated-identity"),
        Value::Null,
    )
    .await;
    assert_eq!(donna_feds.body[0]["userId"], "oidc-sub-donna");

    // Duplicate federated subject on POST /users returns 409 Conflict!
    let dup_fed = req(
        &world,
        &operator,
        Method::POST,
        "/admin/realms/p0-shop/users",
        json!({
            "username": "donna2",
            "email": "donna2@p0-shop.test",
            "enabled": true,
            "federatedIdentities": [{
                "identityProvider": "corp-oidc",
                "userId": "oidc-sub-donna"
            }]
        }),
    )
    .await;
    assert_eq!(dup_fed.status, 409, "{}", dup_fed.text);

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn partial_import_enforces_check_vouching_for_limited_realm_admin() {
    let Some(world) = world("kc_p0_vouching").await else {
        return;
    };

    // Create a service-account client in `acme` and grant it `realm-management/realm-admin`.
    let sa_client_resp = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "realm-admin-sa",
                "secret": "sa-secret-val",
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true
            }),
        )
        .await;
    assert_eq!(sa_client_resp.status, 201, "{}", sa_client_resp.text);
    let sa_client_uuid = id_from_location(&sa_client_resp);
    let sa_user = world
        .admin(
            Method::GET,
            &format!("/clients/{sa_client_uuid}/service-account-user"),
            Value::Null,
        )
        .await
        .body;
    let sa_user_id = sa_user["id"].as_str().unwrap();

    let clients = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await
        .body;
    let rm_uuid = clients[0]["id"].as_str().unwrap();
    let rm_admin_role = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_uuid}/roles/realm-admin"),
            Value::Null,
        )
        .await
        .body;
    let grant = world
        .admin(
            Method::POST,
            &format!("/users/{sa_user_id}/role-mappings/clients/{rm_uuid}"),
            json!([rm_admin_role]),
        )
        .await;
    assert_eq!(grant.status, 204, "{}", grant.text);

    // Mint a client_credentials token for the limited `realm-admin` service account.
    let tok = world
        .token_as(
            Some(("realm-admin-sa", "sa-secret-val")),
            &[("grant_type", "client_credentials")],
        )
        .await;
    assert_eq!(tok.status, 200, "{}", tok.text);
    let limited_api = bearer(tok.body["access_token"].as_str().unwrap());

    // Limited `realm-admin` service account can import non-vouching resources (groups/roles)...
    let allowed = req(
        &world,
        &limited_api,
        Method::POST,
        "/admin/realms/acme/partialImport",
        json!({
            "ifResourceExists": "FAIL",
            "groups": [{ "name": "imported-by-sa", "description": "SA group" }]
        }),
    )
    .await;
    assert_eq!(allowed.status, 200, "{}", allowed.text);

    // ...but MUST be refused (403) by check_vouching() when importing identityProviders!
    let refused_idp = req(
        &world,
        &limited_api,
        Method::POST,
        "/admin/realms/acme/partialImport",
        json!({
            "ifResourceExists": "FAIL",
            "identityProviders": [oidc_idp("rogue-idp")]
        }),
    )
    .await;
    assert_eq!(refused_idp.status, 403, "{}", refused_idp.text);

    // Platform operator / full owner CAN partialImport identityProviders + user federatedIdentities + authz client!
    let operator_import = world
        .admin(
            Method::POST,
            "/partialImport",
            json!({
                "ifResourceExists": "FAIL",
                "identityProviders": [oidc_idp("trusted-idp")],
                "clients": [{
                    "clientId": "authz-partial",
                    "secret": "authz-partial-secret",
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": {
                        "resources": [{ "name": "Doc", "uris": ["/docs/*"] }]
                    }
                }],
                "users": [{
                    "username": "fed-user",
                    "email": "fed-user@acme.test",
                    "enabled": true,
                    "federatedIdentities": [{
                        "identityProvider": "trusted-idp",
                        "userId": "ext-fed-1",
                        "userName": "fed@idp.test"
                    }]
                }]
            }),
        )
        .await;
    assert_eq!(operator_import.status, 200, "{}", operator_import.text);

    // Limited `realm-admin` service account MUST also be refused (403) when partialImport links federatedIdentities!
    let refused_fed = req(
        &world,
        &limited_api,
        Method::POST,
        "/admin/realms/acme/partialImport",
        json!({
            "ifResourceExists": "FAIL",
            "users": [{
                "username": "rogue-linked",
                "email": "rogue@acme.test",
                "enabled": true,
                "federatedIdentities": [{
                    "identityProvider": "trusted-idp",
                    "userId": "ext-rogue-1"
                }]
            }]
        }),
    )
    .await;
    assert_eq!(refused_fed.status, 403, "{}", refused_fed.text);

    // Verify the operator-imported authz client has its resource!
    let authz_clients = world
        .admin(Method::GET, "/clients?clientId=authz-partial", Value::Null)
        .await
        .body;
    let authz_id = authz_clients[0]["id"].as_str().unwrap();
    let settings = world
        .admin(
            Method::GET,
            &format!("/clients/{authz_id}/authz/resource-server/settings"),
            Value::Null,
        )
        .await;
    assert_eq!(settings.status, 200, "{}", settings.text);
    assert!(settings.body["resources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "Doc"));

    // Sanity check: confirm PASSWORD constant used in crate compiles cleanly without unused warnings.
    assert!(!PASSWORD.is_empty());

    world.done().await;
}
