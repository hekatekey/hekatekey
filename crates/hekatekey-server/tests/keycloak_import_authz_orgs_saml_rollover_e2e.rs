//! End-to-end verification for Keycloak realm/partial import of:
//! - Client `authorizationSettings` (UMA Protection API + `uma-ticket` decisions)
//! - Realm `organizations` (domains, attributes, members, linked providers)
//! - User `federatedIdentities` links (including duplicate/unknown validation & vouching checks)
//! - SAML multi-certificate `signingCertificate` rollover via Admin API `PUT` and SP ACS verification.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use chrono::{Duration, Utc};
use hekatekey_identity::saml::{
    build_signed_saml_response, parse_authn_request_redirect, SamlResponseBuildParams,
    SamlXmlSigner, AUTHN_CONTEXT_PASSWORD_PROTECTED, NAMEID_FORMAT_EMAIL,
};
use hekatekey_server::testing::oidc::Browser;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::saml::signer;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::Method;
use serde_json::{json, Value};

const UMA_GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
const IDP_ENTITY: &str = "https://idp.rollover.test";
const IDP_SSO: &str = "https://idp.rollover.test/sso";

fn strip_pem(pem: &str) -> String {
    pem.lines().filter(|l| !l.starts_with("-----")).collect()
}

fn hub_oidc_provider() -> Value {
    json!({
        "alias": "hub",
        "providerId": "oidc",
        "enabled": true,
        "trustEmail": false,
        "displayName": "Hub",
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": {
            "clientId": "imported-app",
            "clientSecret": "hub-secret",
            "syncMode": "IMPORT",
            "issuer": "https://hub.example.test",
            "authorizationUrl": "https://hub.example.test/auth",
            "tokenUrl": "https://hub.example.test/token",
            "jwksUrl": "https://hub.example.test/keys",
            "useJwksUrl": "true",
            "validateSignature": "true"
        }
    })
}

fn saml_provider_json(alias: &str, certs_base64: &[&str]) -> Value {
    json!({
        "alias": alias,
        "providerId": "saml",
        "enabled": true,
        "linkOnly": false,
        "config": {
            "idpEntityId": IDP_ENTITY,
            "singleSignOnServiceUrl": IDP_SSO,
            "signingCertificate": certs_base64.join(","),
            "validateSignature": "true",
            "wantAssertionsSigned": "true",
            "nameIDPolicyFormat": NAMEID_FORMAT_EMAIL
        }
    })
}

async fn operator_api(world: &World) -> reqwest::Client {
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    bearer(token.body["access_token"].as_str().unwrap())
}

async fn admin_req(
    world: &World,
    api: &reqwest::Client,
    method: Method,
    path: &str,
    body: &Value,
) -> Resp {
    let url = world.app.url(&format!("/admin/realms{path}"));
    let mut req = api.request(method, url);
    if !body.is_null() {
        req = req.json(body);
    }
    send(req).await
}

async fn realm_token(
    world: &World,
    realm: &str,
    client_auth: Option<(&str, &str)>,
    form: &[(&str, &str)],
) -> Resp {
    let url = world
        .app
        .url(&format!("/realms/{realm}/protocol/openid-connect/token"));
    let mut req = reqwest::Client::new().post(url).form(form);
    if let Some((id, secret)) = client_auth {
        req = req.basic_auth(id, Some(secret));
    }
    send(req).await
}

#[tokio::test]
async fn realm_import_imports_authz_settings_organizations_and_federated_identities() {
    let Some(world) = world("kc_imp_all").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let api = operator_api(&world).await;
    let cert1 = strip_pem(signer("corp1.test").cert_pem());

    let realm_body = json!({
        "realm": "studio",
        "enabled": true,
        "roles": {
            "realm": [
                { "name": "editor" }
            ]
        },
        "identityProviders": [
            hub_oidc_provider(),
            saml_provider_json("corp", &[&cert1])
        ],
        "clients": [
            {
                "clientId": "docs-api",
                "secret": "docs-api-secret",
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "directAccessGrantsEnabled": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://docs.example.test/cb"],
                "authorizationServicesEnabled": true,
                "authorizationSettings": {
                    "allowRemoteResourceManagement": true,
                    "policyEnforcementMode": "ENFORCING",
                    "decisionStrategy": "UNANIMOUS",
                    "scopes": [
                        { "name": "read" },
                        { "name": "write" }
                    ],
                    "resources": [
                        {
                            "name": "handbook",
                            "uris": ["/handbook/*"],
                            "scopes": [
                                { "name": "read" },
                                { "name": "write" }
                            ]
                        }
                    ],
                    "policies": [
                        {
                            "name": "editors-only",
                            "type": "role",
                            "logic": "POSITIVE",
                            "decisionStrategy": "UNANIMOUS",
                            "config": {
                                "roles": "[{\"id\":\"editor\",\"required\":true}]"
                            }
                        },
                        {
                            "name": "handbook-write-perm",
                            "type": "scope",
                            "logic": "POSITIVE",
                            "decisionStrategy": "UNANIMOUS",
                            "config": {
                                "resources": "[\"handbook\"]",
                                "scopes": "[\"write\"]",
                                "applyPolicies": "[\"editors-only\"]"
                            }
                        }
                    ]
                }
            }
        ],
        "users": [
            {
                "username": "ada",
                "email": "ada@studio.test",
                "emailVerified": true,
                "enabled": true,
                "credentials": [
                    { "type": "password", "value": "Str0ng-Studio-Pass-1!", "temporary": false }
                ],
                "realmRoles": ["editor"],
                "federatedIdentities": [
                    {
                        "identityProvider": "hub",
                        "userId": "hub-sub-ada-42",
                        "userName": "ada@hub.example.test"
                    }
                ]
            },
            {
                "username": "bob",
                "email": "bob@studio.test",
                "emailVerified": true,
                "enabled": true,
                "credentials": [
                    { "type": "password", "value": "Str0ng-Studio-Pass-2!", "temporary": false }
                ]
            }
        ],
        "organizations": [
            {
                "name": "Studio Partners",
                "alias": "studio-partners",
                "enabled": true,
                "description": "External partner org",
                "domains": [
                    { "name": "partners.studio.test", "verified": true }
                ],
                "attributes": {
                    "tier": ["enterprise"]
                },
                "members": [
                    { "username": "ada" }
                ],
                "identityProviders": [
                    { "alias": "hub" },
                    { "alias": "corp" }
                ]
            }
        ]
    });

    let created = admin_req(&world, &api, Method::POST, "", &realm_body).await;
    assert_eq!(created.status, 201, "{}", created.text);

    // 1. Verify imported `authorizationSettings` via Admin API & live UMA decision.
    let clients = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/clients?clientId=docs-api",
        &Value::Null,
    )
    .await;
    assert_eq!(clients.status, 200, "{}", clients.text);
    let client_uuid = clients.body[0]["id"].as_str().unwrap().to_string();

    let rs = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/clients/{client_uuid}/authz/resource-server"),
        &Value::Null,
    )
    .await;
    assert_eq!(rs.status, 200, "{}", rs.text);
    assert_eq!(rs.body["policyEnforcementMode"], "ENFORCING");
    assert_eq!(rs.body["decisionStrategy"], "UNANIMOUS");
    assert_eq!(rs.body["allowRemoteResourceManagement"], true);

    let resources = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/clients/{client_uuid}/authz/resource-server/resource"),
        &Value::Null,
    )
    .await;
    assert_eq!(resources.status, 200, "{}", resources.text);
    assert!(
        resources
            .body
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "handbook"),
        "{}",
        resources.text
    );

    // Verify PAT (service account) received `uma_protection` and can query Protection API.
    let pat = realm_token(
        &world,
        "studio",
        Some(("docs-api", "docs-api-secret")),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(pat.status, 200, "{}", pat.text);
    let pat_token = pat.body["access_token"].as_str().unwrap();
    let prot = send(
        bearer(pat_token).get(
            world
                .app
                .url("/realms/studio/authz/protection/resource_set"),
        ),
    )
    .await;
    assert_eq!(prot.status, 200, "{}", prot.text);
    assert!(!prot.body.as_array().unwrap().is_empty());

    // Evaluate UMA decision: `ada` (has `editor`) -> 200 {"result": true}; `bob` -> 403.
    let ada_tok = realm_token(
        &world,
        "studio",
        Some(("docs-api", "docs-api-secret")),
        &[
            ("grant_type", "password"),
            ("username", "ada"),
            ("password", "Str0ng-Studio-Pass-1!"),
        ],
    )
    .await;
    assert_eq!(ada_tok.status, 200, "{}", ada_tok.text);
    let ada_decision = realm_token(
        &world,
        "studio",
        Some(("docs-api", "docs-api-secret")),
        &[
            ("grant_type", UMA_GRANT),
            ("audience", "docs-api"),
            ("permission", "handbook#write"),
            ("response_mode", "decision"),
            (
                "subject_token",
                ada_tok.body["access_token"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(ada_decision.status, 200, "{}", ada_decision.text);
    assert_eq!(ada_decision.body["result"], true);

    let bob_tok = realm_token(
        &world,
        "studio",
        Some(("docs-api", "docs-api-secret")),
        &[
            ("grant_type", "password"),
            ("username", "bob"),
            ("password", "Str0ng-Studio-Pass-2!"),
        ],
    )
    .await;
    assert_eq!(bob_tok.status, 200, "{}", bob_tok.text);
    let bob_decision = realm_token(
        &world,
        "studio",
        Some(("docs-api", "docs-api-secret")),
        &[
            ("grant_type", UMA_GRANT),
            ("audience", "docs-api"),
            ("permission", "handbook#write"),
            ("response_mode", "decision"),
            (
                "subject_token",
                bob_tok.body["access_token"].as_str().unwrap(),
            ),
        ],
    )
    .await;
    assert_eq!(bob_decision.status, 403, "{}", bob_decision.text);

    // 2. Verify imported `users[].federatedIdentities`.
    let users = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/users?username=ada&exact=true",
        &Value::Null,
    )
    .await;
    assert_eq!(users.status, 200, "{}", users.text);
    let ada_id = users.body[0]["id"].as_str().unwrap().to_string();

    let links = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/users/{ada_id}/federated-identity"),
        &Value::Null,
    )
    .await;
    assert_eq!(links.status, 200, "{}", links.text);
    assert_eq!(links.body.as_array().unwrap().len(), 1);
    assert_eq!(links.body[0]["identityProvider"], "hub");
    assert_eq!(links.body[0]["userId"], "hub-sub-ada-42");
    assert_eq!(links.body[0]["userName"], "ada@hub.example.test");

    // 3. Verify imported `organizations` (domains, attributes, members, linked providers).
    let orgs = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/organizations?briefRepresentation=false",
        &Value::Null,
    )
    .await;
    assert_eq!(orgs.status, 200, "{}", orgs.text);
    assert_eq!(orgs.body.as_array().unwrap().len(), 1);
    let org = &orgs.body[0];
    let org_uuid = org["id"].as_str().unwrap().to_string();
    assert_eq!(org["name"], "Studio Partners");
    assert_eq!(org["alias"], "studio-partners");
    assert_eq!(org["domains"][0]["name"], "partners.studio.test");
    assert_eq!(org["domains"][0]["verified"], true);
    assert_eq!(org["attributes"]["tier"], json!(["enterprise"]));

    let org_members = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/organizations/{org_uuid}/members"),
        &Value::Null,
    )
    .await;
    assert_eq!(org_members.status, 200, "{}", org_members.text);
    assert_eq!(org_members.body.as_array().unwrap().len(), 1);
    assert_eq!(org_members.body[0]["id"], ada_id);

    let org_idps = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/organizations/{org_uuid}/identity-providers"),
        &Value::Null,
    )
    .await;
    assert_eq!(org_idps.status, 200, "{}", org_idps.text);
    let aliases: Vec<&str> = org_idps
        .body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["alias"].as_str())
        .collect();
    assert!(aliases.contains(&"hub"), "{aliases:?}");
    assert!(aliases.contains(&"corp"), "{aliases:?}");

    let of_ada = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/organizations/members/{ada_id}/organizations"),
        &Value::Null,
    )
    .await;
    assert_eq!(of_ada.status, 200, "{}", of_ada.text);
    assert_eq!(of_ada.body.as_array().unwrap().len(), 1);
    assert_eq!(of_ada.body[0]["alias"], "studio-partners");

    // 4. Verify `partial-export` includes `organizations`.
    let exported = admin_req(
        &world,
        &api,
        Method::POST,
        "/studio/partial-export?exportClients=true&exportGroupsAndRoles=true",
        &Value::Null,
    )
    .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    assert_eq!(
        exported.body["organizations"][0]["alias"],
        "studio-partners"
    );

    // 5. Verify `partialImport` for organizations (FAIL, OVERWRITE), federatedIdentities,
    //    and client authorizationSettings, plus vouching check for limited realm-admin.
    let partial_dup = admin_req(
        &world,
        &api,
        Method::POST,
        "/studio/partialImport",
        &json!({
            "ifResourceExists": "FAIL",
            "organizations": [
                { "name": "Studio Partners", "alias": "studio-partners" }
            ]
        }),
    )
    .await;
    assert_eq!(partial_dup.status, 409, "{}", partial_dup.text);

    let partial_ok = admin_req(
        &world,
        &api,
        Method::POST,
        "/studio/partialImport",
        &json!({
            "ifResourceExists": "OVERWRITE",
            "clients": [
                {
                    "clientId": "billing-api",
                    "secret": "billing-api-secret",
                    "publicClient": false,
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": {
                        "policyEnforcementMode": "PERMISSIVE",
                        "scopes": [{ "name": "invoice" }],
                        "resources": [{ "name": "invoices", "scopes": [{ "name": "invoice" }] }]
                    }
                }
            ],
            "users": [
                {
                    "username": "clara",
                    "email": "clara@studio.test",
                    "emailVerified": true,
                    "enabled": true,
                    "federatedIdentities": [
                        { "identityProvider": "hub", "userId": "hub-sub-clara-99" }
                    ]
                }
            ],
            "organizations": [
                {
                    "name": "Studio Partners",
                    "alias": "studio-partners",
                    "domains": [{ "name": "v2.studio.test", "verified": true }],
                    "members": [{ "username": "clara" }],
                    "identityProviders": [{ "alias": "hub" }]
                }
            ]
        }),
    )
    .await;
    assert_eq!(partial_ok.status, 200, "{}", partial_ok.text);

    let orgs_after = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/organizations?briefRepresentation=false",
        &Value::Null,
    )
    .await;
    assert_eq!(orgs_after.status, 200, "{}", orgs_after.text);
    assert_eq!(orgs_after.body[0]["domains"][0]["name"], "v2.studio.test");

    // Verify unknown provider or duplicate federated identity in realm import is rejected.
    let bad_fed = admin_req(
        &world,
        &api,
        Method::POST,
        "",
        &json!({
            "realm": "bad-fed",
            "users": [
                {
                    "username": "u1",
                    "federatedIdentities": [
                        { "identityProvider": "nonexistent", "userId": "ext-1" }
                    ]
                }
            ]
        }),
    )
    .await;
    assert_eq!(bad_fed.status, 400, "{}", bad_fed.text);

    let dup_fed = admin_req(
        &world,
        &api,
        Method::POST,
        "",
        &json!({
            "realm": "dup-fed",
            "identityProviders": [hub_oidc_provider()],
            "users": [
                {
                    "username": "u1",
                    "federatedIdentities": [{ "identityProvider": "hub", "userId": "same-sub" }]
                },
                {
                    "username": "u2",
                    "federatedIdentities": [{ "identityProvider": "hub", "userId": "same-sub" }]
                }
            ]
        }),
    )
    .await;
    assert_eq!(dup_fed.status, 409, "{}", dup_fed.text);

    // Limited realm-admin service account cannot partialImport authorizationSettings.
    let limited_client = admin_req(
        &world,
        &api,
        Method::POST,
        "/studio/clients",
        &json!({
            "clientId": "realm-bot",
            "secret": "realm-bot-secret",
            "publicClient": false,
            "standardFlowEnabled": false,
            "serviceAccountsEnabled": true
        }),
    )
    .await;
    assert_eq!(limited_client.status, 201, "{}", limited_client.text);
    let rm = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/clients?clientId=realm-management",
        &Value::Null,
    )
    .await;
    let rm_id = rm.body[0]["id"].as_str().unwrap();
    let ra_role = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/clients/{rm_id}/roles/realm-admin"),
        &Value::Null,
    )
    .await;
    let bot_c = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/clients?clientId=realm-bot",
        &Value::Null,
    )
    .await;
    let bot_cid = bot_c.body[0]["id"].as_str().unwrap();
    let bot_sa = admin_req(
        &world,
        &api,
        Method::GET,
        &format!("/studio/clients/{bot_cid}/service-account-user"),
        &Value::Null,
    )
    .await;
    let bot_uid = bot_sa.body["id"].as_str().unwrap();
    let grant_ra = admin_req(
        &world,
        &api,
        Method::POST,
        &format!("/studio/users/{bot_uid}/role-mappings/clients/{rm_id}"),
        &json!([ra_role.body]),
    )
    .await;
    assert_eq!(grant_ra.status, 204, "{}", grant_ra.text);

    let bot_tok = realm_token(
        &world,
        "studio",
        Some(("realm-bot", "realm-bot-secret")),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(bot_tok.status, 200, "{}", bot_tok.text);
    let bot_api = bearer(bot_tok.body["access_token"].as_str().unwrap());

    let denied = admin_req(
        &world,
        &bot_api,
        Method::POST,
        "/studio/partialImport",
        &json!({
            "clients": [{
                "clientId": "sneaky-rs",
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "authorizationServicesEnabled": true,
                "authorizationSettings": { "scopes": [{ "name": "all" }] }
            }]
        }),
    )
    .await;
    assert_eq!(denied.status, 403, "{}", denied.text);

    // Limited realm-admin (`Access::Limited`, `covers_all`) cannot import organizations
    // via partialImport and does not receive organizations in partial-export.
    let denied_org_import = admin_req(
        &world,
        &bot_api,
        Method::POST,
        "/studio/partialImport",
        &json!({
            "organizations": [{
                "name": "Sneaky Org",
                "alias": "sneaky-org",
                "domains": [{ "name": "sneaky.test", "verified": true }]
            }]
        }),
    )
    .await;
    assert_eq!(denied_org_import.status, 403, "{}", denied_org_import.text);

    let limited_export = admin_req(
        &world,
        &bot_api,
        Method::POST,
        "/studio/partial-export",
        &Value::Null,
    )
    .await;
    assert_eq!(limited_export.status, 200, "{}", limited_export.text);
    assert!(
        limited_export.body.get("organizations").is_none(),
        "limited admin must not receive organizations in partial-export: {}",
        limited_export.text
    );

    // Limited realm-admin cannot alter trust/identity-mapping fields or re-enable a
    // disabled SAML provider via PUT /identity-provider/instances/{alias}.
    let corp_get = admin_req(
        &world,
        &api,
        Method::GET,
        "/studio/identity-provider/instances/corp",
        &Value::Null,
    )
    .await;
    assert_eq!(corp_get.status, 200, "{}", corp_get.text);
    let base_corp = corp_get.body;

    // 1. Changing principalType / principalAttribute -> 403.
    let mut bad_principal = base_corp.clone();
    bad_principal["config"]["principalType"] = json!("ATTRIBUTE");
    bad_principal["config"]["principalAttribute"] = json!("uid");
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &bad_principal,
    )
    .await;
    assert_eq!(
        r.status, 403,
        "principalType change must require vouching: {}",
        r.text
    );

    // 2. Changing nameIDPolicyFormat -> 403.
    let mut bad_nameid = base_corp.clone();
    bad_nameid["config"]["nameIDPolicyFormat"] =
        json!("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &bad_nameid,
    )
    .await;
    assert_eq!(
        r.status, 403,
        "nameIDPolicyFormat change must require vouching: {}",
        r.text
    );

    // 3. Changing syncMode -> 403.
    let mut bad_sync = base_corp.clone();
    bad_sync["config"]["syncMode"] = json!("FORCE");
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &bad_sync,
    )
    .await;
    assert_eq!(
        r.status, 403,
        "syncMode change must require vouching: {}",
        r.text
    );

    // 4. Disabling an enabled SAML provider without changing trust/mapping is allowed.
    let mut disable_corp = base_corp.clone();
    disable_corp["enabled"] = json!(false);
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &disable_corp,
    )
    .await;
    assert_eq!(
        r.status, 204,
        "disabling SAML provider should succeed: {}",
        r.text
    );

    // 5. Re-enabling a disabled SAML provider (explicit enabled=true or omitted) -> 403.
    let mut reenable_explicit = base_corp.clone();
    reenable_explicit["enabled"] = json!(true);
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &reenable_explicit,
    )
    .await;
    assert_eq!(
        r.status, 403,
        "re-enabling SAML provider must require vouching: {}",
        r.text
    );

    let mut reenable_omitted = base_corp.clone();
    reenable_omitted.as_object_mut().unwrap().remove("enabled");
    let r = admin_req(
        &world,
        &bot_api,
        Method::PUT,
        "/studio/identity-provider/instances/corp",
        &reenable_omitted,
    )
    .await;
    assert_eq!(
        r.status, 403,
        "omitting enabled on disabled SAML provider must require vouching: {}",
        r.text
    );

    world.done().await;
}

#[tokio::test]
async fn saml_multi_certificate_rollover_accepts_primary_or_secondary_and_rejects_untrusted() {
    let Some(world) = world("kc_saml_roll").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let api = operator_api(&world).await;

    let key1 = signer("rollover-1.test");
    let key2 = signer("rollover-2.test");
    let untrusted = signer("untrusted-3.test");
    let cert1 = strip_pem(key1.cert_pem());
    let cert2 = strip_pem(key2.cert_pem());

    // 1. Create SAML IdP via Keycloak Admin API with primary cert1.
    let create = admin_req(
        &world,
        &api,
        Method::POST,
        "/acme/identity-provider/instances",
        &saml_provider_json("rollcorp", &[&cert1]),
    )
    .await;
    assert_eq!(create.status, 201, "{}", create.text);

    // 2. Roll over via PUT with comma-separated `cert1,cert2`.
    let rollover = admin_req(
        &world,
        &api,
        Method::PUT,
        "/acme/identity-provider/instances/rollcorp",
        &saml_provider_json("rollcorp", &[&cert1, &cert2]),
    )
    .await;
    assert_eq!(rollover.status, 204, "{}", rollover.text);

    let read = admin_req(
        &world,
        &api,
        Method::GET,
        "/acme/identity-provider/instances/rollcorp",
        &Value::Null,
    )
    .await;
    assert_eq!(read.status, 200, "{}", read.text);
    assert_eq!(
        read.body["config"]["signingCertificate"],
        format!("{cert1},{cert2}")
    );

    // 3. Assertion signed by primary key1 succeeds.
    let (status1, me1_status, me1_body) =
        sign_in_with(&world, &key1, "primary@rollover.test").await;
    assert_eq!(status1, 303, "primary cert failed: {me1_body}");
    assert_eq!(me1_status, 200, "{me1_body}");

    // 4. Assertion signed by secondary rollover key2 succeeds.
    let (status2, me2_status, me2_body) =
        sign_in_with(&world, &key2, "secondary@rollover.test").await;
    assert_eq!(status2, 303, "secondary cert failed: {me2_body}");
    assert_eq!(me2_status, 200, "{me2_body}");

    // 5. Assertion signed by untrusted third key is rejected.
    let (status3, me3_status, _) = sign_in_with(&world, &untrusted, "intruder@rollover.test").await;
    assert_ne!(status3, 303, "untrusted cert must be rejected");
    assert_eq!(me3_status, 401);

    // 6. Complete rollover: remove primary cert1 via PUT so only cert2 remains trusted.
    let finish = admin_req(
        &world,
        &api,
        Method::PUT,
        "/acme/identity-provider/instances/rollcorp",
        &saml_provider_json("rollcorp", &[&cert2]),
    )
    .await;
    assert_eq!(finish.status, 204, "{}", finish.text);

    // Retired key1 is now rejected while key2 still signs in cleanly.
    let (retired_status, retired_me, _) =
        sign_in_with(&world, &key1, "retired@rollover.test").await;
    assert_ne!(retired_status, 303, "retired cert must be rejected");
    assert_eq!(retired_me, 401);

    let (active_status, active_me, active_body) =
        sign_in_with(&world, &key2, "active@rollover.test").await;
    assert_eq!(active_status, 303, "active cert2 failed: {active_body}");
    assert_eq!(active_me, 200, "{active_body}");

    world.done().await;
}

async fn sign_in_with(world: &World, key: &SamlXmlSigner, email: &str) -> (u16, u16, String) {
    let browser = Browser::new(&world.app);
    let started = browser.get("/saml/acme/rollcorp/login").await;
    assert_eq!(started.status, 303, "{}", started.body);
    let loc = url::Url::parse(&started.location().unwrap()).unwrap();
    let (_, saml_req) = loc.query_pairs().find(|(k, _)| k == "SAMLRequest").unwrap();
    let parsed = parse_authn_request_redirect(&saml_req).unwrap();

    let org_id = &world.owner.org;
    let sp_entity = format!("{}/saml/{org_id}/metadata", world.app.base);
    let acs_url = format!("{}/saml/{org_id}/rollcorp/acs", world.app.base);
    let response = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: IDP_ENTITY,
            sp_entity_id: &sp_entity,
            acs_url: &acs_url,
            in_response_to: Some(&parsed.id),
            name_id: email,
            name_id_format: NAMEID_FORMAT_EMAIL,
            session_index: "_roll_s",
            email: Some(email),
            sign_response: true,
            sign_assertion: true,
            now: Utc::now(),
            authn_instant: Utc::now(),
            authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        key,
    )
    .unwrap()
    .base64;

    let landed = browser
        .post_form(
            "/saml/acme/rollcorp/acs",
            &[("SAMLResponse".to_string(), response)],
        )
        .await;
    let me = browser.get("/auth/me").await;
    (landed.status, me.status, me.body)
}
