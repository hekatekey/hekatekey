//! End-to-end tests for SAML client realm import (`import-keycloak`,
//! `POST /admin/realms`, and `POST /partialImport`) and SAML / parameterized
//! `/client-scopes` CRUD and assertion execution.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::saml::keys::{generate_saml_signing_key, seal_label};
use hekatekey_identity::saml::{
    build_authn_request, generate_saml_id, AuthnRequestParams, NAMEID_FORMAT_EMAIL,
    NAMEID_FORMAT_PERSISTENT,
};
use hekatekey_identity::signing_key::{open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing};
use hekatekey_server::testing::oidc::{verify_with_jwks, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::saml::{signed_redirect, SamlRealm, Sp};
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::testing::{App, Stored as _};
use serde_json::{json, Value};

fn strip_pem(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("---"))
        .collect::<String>()
}

fn decode_saml_response_xml(page: &hekatekey_server::testing::oidc::Page) -> String {
    let encoded = page
        .attr("input[name=SAMLResponse]", "value")
        .expect("SAMLResponse hidden input");
    let raw = STANDARD.decode(encoded).expect("valid base64 SAMLResponse");
    String::from_utf8(raw).expect("valid UTF-8 SAMLResponse XML")
}

/// Complete an IdP-bound SAML sign-in against a realm slug and return the
/// decoded SAMLResponse XML.
async fn saml_sign_in_xml(
    app: &App,
    realm_slug: &str,
    sp: &Sp,
    login_name: &str,
    password: &str,
    name_id_format: &str,
) -> String {
    let browser = Browser::new(app);
    let endpoint = app.url(&format!("/realms/{realm_slug}/protocol/saml"));
    let id = generate_saml_id();
    let xml = build_authn_request(&AuthnRequestParams {
        id: &id,
        issue_instant: Utc::now(),
        destination: &endpoint,
        acs_url: &sp.acs(),
        sp_entity_id: &sp.entity_id,
        name_id_format,
        force_authn: false,
    });
    let url = signed_redirect(&endpoint, &xml, Some("relay-import-1"), &sp.key);
    let login = browser.open(&url).await.page();
    let landed = browser.login(&login, login_name, password).await.page();
    decode_saml_response_xml(&landed)
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_realm_import_brings_saml_clients_mappers_scopes_roles_nameids_and_validates_fail_closed(
) {
    let Some(world) = world("kc_saml_cli_import").await else {
        return;
    };
    let key = generate_saml_signing_key(Utc::now()).expect("SAML realm signing key");
    let sp_cert_key = generate_saml_signing_key(Utc::now()).expect("SP cert key");
    let entity_id = "https://cli-sp.example.test/saml";
    let persistent_attr = format!("saml.persistent.name.id.for.{entity_id}");

    // 1. Fail-closed validation checks: wildcard redirect URI blocks import when
    //    drop_wildcard_redirects is false; invalid cert / invalid URL are skipped.
    let bad_export = json!({
        "realm": "cli-bad",
        "enabled": true,
        "clients": [
            {
                "clientId": "https://wild.example.test/saml",
                "protocol": "saml",
                "redirectUris": ["https://wild.example.test/*"],
                "attributes": {
                    "saml.client.signature": "false",
                    "saml_assertion_consumer_url_post": "https://wild.example.test/acs"
                }
            },
            {
                "clientId": "https://badcert.example.test/saml",
                "protocol": "saml",
                "attributes": {
                    "saml.client.signature": "true",
                    "saml.signing.certificate": "not-valid-base64-cert!!!",
                    "saml_assertion_consumer_url_post": "https://badcert.example.test/acs"
                }
            },
            {
                "clientId": "https://badurl.example.test/saml",
                "protocol": "saml",
                "attributes": {
                    "saml.client.signature": "false",
                    "saml_assertion_consumer_url_post": "http://insecure.example.test/acs"
                }
            }
        ]
    });
    let parsed_bad = parse_realm_export(bad_export.to_string().as_bytes()).unwrap();
    let blocked_plan = plan_import(&parsed_bad, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(
        blocked_plan.is_blocked(),
        "wildcard redirect URI must block SAML import: {:?}",
        blocked_plan.findings
    );
    assert!(
        blocked_plan.saml_clients.is_empty(),
        "invalid cert and plain HTTP ACS URL must be rejected: {:?}",
        blocked_plan.saml_clients
    );

    // 2. Full valid CLI realm export with SAML SP, signing cert, SLO URLs,
    //    standard SAML protocol mappers, custom SAML client scope, client role,
    //    persistent NameID, and realm RS256 signing key.
    let export = json!({
        "realm": "cli-saml",
        "enabled": true,
        "components": {
            "org.keycloak.keys.KeyProvider": [{
                "id": "rsa-key-1",
                "providerId": "rsa-generated",
                "config": {
                    "priority": ["100"],
                    "privateKey": [STANDARD.encode(key.private_pkcs8.as_slice())],
                    "certificate": [strip_pem(&key.certificate_pem)],
                }
            }]
        },
        "clientScopes": [
            {
                "name": "saml-org-attrs",
                "description": "Shared SAML scope",
                "protocol": "saml",
                "protocolMappers": [
                    {
                        "name": "scope-cost-center",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-attribute-mapper",
                        "config": {
                            "user.attribute": "costCenter",
                            "attribute.name": "urn:cli:costCenter",
                            "attribute.nameformat": "URI Reference"
                        }
                    }
                ]
            }
        ],
        "clients": [
            {
                "clientId": entity_id,
                "protocol": "saml",
                "name": "CLI SAML Portal",
                "enabled": true,
                "frontchannelLogout": true,
                "defaultClientScopes": ["role_list", "saml-org-attrs"],
                "optionalClientScopes": ["saml-extra"],
                "attributes": {
                    "saml.client.signature": "true",
                    "saml.signing.certificate": strip_pem(&sp_cert_key.certificate_pem),
                    "saml.server.signature": "true",
                    "saml.assertion.signature": "true",
                    "saml_name_id_format": "persistent",
                    "saml_idp_initiated_sso_url_name": "cli-portal",
                    "saml_assertion_consumer_url_post": "https://cli-sp.example.test/acs",
                    "saml_single_logout_service_url_post": "https://cli-sp.example.test/slo-post",
                    "saml_single_logout_service_url_redirect": "https://cli-sp.example.test/slo-redirect",
                    "saml_single_logout_service_url_soap": "https://cli-sp.example.test/slo-soap"
                },
                "protocolMappers": [
                    {
                        "name": "prop-email",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-property-mapper",
                        "config": {
                            "user.attribute": "email",
                            "attribute.name": "mail",
                            "attribute.nameformat": "Basic"
                        }
                    },
                    {
                        "name": "hardcoded-tier",
                        "protocol": "saml",
                        "protocolMapper": "saml-hardcode-attribute-mapper",
                        "config": {
                            "attribute.name": "tier",
                            "attribute.value": "enterprise"
                        }
                    },
                    {
                        "name": "role-rename",
                        "protocol": "saml",
                        "protocolMapper": "saml-role-name-mapper",
                        "config": {
                            "role": "sp-editor",
                            "new.role.name": "portal-writer"
                        }
                    }
                ]
            }
        ],
        "roles": {
            "realm": [{ "name": "auditor" }],
            "client": {
                entity_id: [{ "name": "sp-editor" }]
            }
        },
        "users": [
            {
                "username": "nora",
                "email": "nora@cli-saml.test",
                "emailVerified": true,
                "enabled": true,
                "realmRoles": ["auditor"],
                "clientRoles": { entity_id: ["sp-editor"] },
                "attributes": {
                    "costCenter": ["CC-900"],
                    persistent_attr: ["G-cli-nora"]
                }
            }
        ]
    });

    let parsed = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "secret".to_string()
    });
    assert!(!plan.is_blocked(), "{:?}", plan.findings);
    assert_eq!(plan.saml_clients.len(), 1);
    assert_eq!(
        plan.saml_clients[0].client.settings.protocol_mappers.len(),
        3
    );

    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[11; 32]).unwrap());
    let mut run = ImportRun::new(TotpSeeds::AsTheyCame);
    run.kek = Some(kek.clone());

    let storage = world.db.storage();
    let summary = storage
        .keycloak_importer
        .as_ref()
        .expect("keycloak importer")
        .import(&plan, &RegistrationPolicy::default(), &run)
        .await
        .expect("CLI import succeeded");
    assert!(!summary.refused, "{:?}", summary.findings);
    assert_eq!(summary.clients_created, 1);
    assert_eq!(summary.users_created, 1);

    let sp = storage
        .saml
        .get_service_provider_by_entity_id(summary.org_id, entity_id)
        .await
        .unwrap()
        .expect("SAML SP stored");
    assert_eq!(sp.acs_url, "https://cli-sp.example.test/acs");
    assert_eq!(
        sp.slo_url.as_deref(),
        Some("https://cli-sp.example.test/slo-post")
    );
    assert_eq!(
        sp.settings.slo_redirect_url.as_deref(),
        Some("https://cli-sp.example.test/slo-redirect")
    );
    assert_eq!(
        sp.settings.slo_soap_url.as_deref(),
        Some("https://cli-sp.example.test/slo-soap")
    );
    assert_eq!(sp.name_id_format, NAMEID_FORMAT_PERSISTENT);
    assert!(sp.sp_x509_cert_pem.is_some());
    assert_eq!(sp.settings.protocol_mappers.len(), 3);
    assert_eq!(sp.settings.default_client_scopes, vec!["saml-org-attrs"]);
    assert_eq!(sp.settings.optional_client_scopes, vec!["saml-extra"]);

    let (stored_key, sealed) = storage
        .saml
        .realm_saml_key(summary.org_id)
        .await
        .unwrap()
        .expect("realm SAML key stored");
    assert_eq!(
        stored_key.certificate_pem.trim(),
        key.certificate_pem.trim()
    );
    let ring = KeyEncryptionKeyRing::new(KeyEncryptionKey::from_bytes(&[11; 32]).unwrap());
    let unsealed = open_private_key(&ring, &seal_label(&stored_key.kid), &sealed).unwrap();
    assert_eq!(unsealed.as_slice(), key.private_pkcs8.as_slice());

    let scopes = storage
        .keycloak
        .as_ref()
        .expect("keycloak store")
        .client_scopes(summary.org_id)
        .await
        .unwrap();
    let saml_scope = scopes
        .iter()
        .find(|s| s.name == "saml-org-attrs")
        .expect("SAML client scope imported");
    assert_eq!(saml_scope.representation["protocol"], "saml");

    // Verify persistent NameID was preserved for the imported user.
    let nora = storage
        .orgs
        .get_user_by_email("nora@cli-saml.test")
        .await
        .expect("nora user");
    let resolved_nid = storage
        .saml
        .persistent_name_id(summary.org_id, nora.user_id, entity_id, "G-new")
        .await
        .unwrap();
    assert_eq!(resolved_nid, "G-cli-nora");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_realm_import_and_partial_import_execute_saml_mappers_and_enforce_vouching() {
    let Some(world) = world("kc_saml_api_import").await else {
        return;
    };
    let owner_token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let owner_api = bearer(owner_token.body["access_token"].as_str().unwrap());

    // 1. POST /admin/realms importing a complete realm with a SAML client,
    //    custom SAML client scope, SAML protocol mappers, roles, and user.
    let sp = Sp::new("imported-sp");
    let mut sp_repr = sp.client(json!({
        "saml.assertion.signature": "true",
        "saml.server.signature": "true",
        "saml_name_id_format": "email"
    }));
    sp_repr["defaultClientScopes"] = json!(["role_list", "saml-shared"]);
    sp_repr["protocolMappers"] = json!([
        {
            "name": "client-hardcoded",
            "protocol": "saml",
            "protocolMapper": "saml-hardcode-attribute-mapper",
            "config": {
                "attribute.name": "fromClient",
                "attribute.value": "client-val"
            }
        }
    ]);

    let new_realm = json!({
        "realm": "saml-imported",
        "enabled": true,
        "clientScopes": [
            {
                "name": "saml-shared",
                "description": "Shared SAML attributes",
                "protocol": "saml",
                "protocolMappers": [
                    {
                        "name": "scope-dept",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-attribute-mapper",
                        "config": {
                            "user.attribute": "dept",
                            "attribute.name": "urn:scope:dept",
                            "attribute.nameformat": "URI Reference"
                        }
                    }
                ]
            }
        ],
        "clients": [sp_repr],
        "roles": {
            "realm": [{ "name": "builder" }]
        },
        "users": [
            {
                "username": "eva",
                "email": "eva@saml-imported.test",
                "emailVerified": true,
                "enabled": true,
                "realmRoles": ["builder"],
                "attributes": { "dept": ["Infra"] },
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }
        ]
    });

    let created = send(
        owner_api
            .post(world.app.url("/admin/realms"))
            .json(&new_realm),
    )
    .await;
    assert_eq!(created.status, 201, "{}", created.text);

    // Sign in to the imported SAML SP and confirm BOTH inline client mapper AND
    // linked SAML client scope mapper execute in the signed XML assertion!
    let xml = saml_sign_in_xml(
        &world.app,
        "saml-imported",
        &sp,
        "eva@saml-imported.test",
        PASSWORD,
        NAMEID_FORMAT_EMAIL,
    )
    .await;
    assert!(
        xml.contains("Name=\"fromClient\"") && xml.contains(">client-val<"),
        "expected inline SAML client mapper in assertion: {xml}"
    );
    assert!(
        xml.contains("Name=\"urn:scope:dept\"") && xml.contains(">Infra<"),
        "expected linked SAML client scope mapper in assertion: {xml}"
    );
    assert!(
        xml.contains(">builder<"),
        "expected realm role via role_list in assertion: {xml}"
    );

    // 2. POST /partialImport in realm `acme`: check_vouching refuses limited
    //    `realm-admin` token for SAML clients (403), while full admin succeeds
    //    across FAIL / SKIP / OVERWRITE!
    let setup_limited = json!({
        "users": [{
            "username": "zoe",
            "email": "zoe@acme.test",
            "enabled": true,
            "clientRoles": { "realm-management": ["realm-admin"] },
            "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
        }]
    });
    let setup_resp = send(
        owner_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&setup_limited),
    )
    .await;
    assert_eq!(setup_resp.status, 200, "{}", setup_resp.text);

    // Sign in as `zoe` (`realm-admin`, NOT an org owner/admin) and obtain token.
    let zoe_http = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let zoe_login = send(
        zoe_http
            .post(world.app.url("/auth/login"))
            .json(&json!({ "email": "zoe@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(zoe_login.status, 200, "{}", zoe_login.text);
    let zoe_token = send(zoe_http.post(world.app.url("/auth/token"))).await;
    assert_eq!(zoe_token.status, 200, "{}", zoe_token.text);
    let zoe_api = bearer(zoe_token.body["access_token"].as_str().unwrap());

    let partial_sp = Sp::new("partial-sp");
    let mut partial_sp_body = partial_sp.client(json!({
        "saml.assertion.signature": "true",
        "saml_name_id_format": "email"
    }));
    partial_sp_body["protocolMappers"] = json!([{
        "name": "v1-tag",
        "protocol": "saml",
        "protocolMapper": "saml-hardcode-attribute-mapper",
        "config": { "attribute.name": "release", "attribute.value": "v1" }
    }]);

    let partial_payload = json!({
        "ifResourceExists": "FAIL",
        "clients": [partial_sp_body]
    });

    // Limited realm-admin must be refused by check_vouching (403).
    let limited_attempt = send(
        zoe_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&partial_payload),
    )
    .await;
    assert_eq!(
        limited_attempt.status, 403,
        "limited realm-admin must not partialImport SAML clients: {}",
        limited_attempt.text
    );

    // Full admin succeeds on initial import.
    let add_resp = send(
        owner_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&partial_payload),
    )
    .await;
    assert_eq!(add_resp.status, 200, "{}", add_resp.text);
    assert_eq!(add_resp.body["added"], 1, "{}", add_resp.text);

    // FAIL rejects duplicate SAML client with 409.
    let fail_resp = send(
        owner_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&partial_payload),
    )
    .await;
    assert_eq!(fail_resp.status, 409, "{}", fail_resp.text);

    // SKIP skips duplicate cleanly.
    let mut skip_payload = partial_payload.clone();
    skip_payload["ifResourceExists"] = json!("SKIP");
    let skip_resp = send(
        owner_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&skip_payload),
    )
    .await;
    assert_eq!(skip_resp.status, 200, "{}", skip_resp.text);
    assert_eq!(skip_resp.body["skipped"], 1, "{}", skip_resp.text);

    // OVERWRITE replaces the SAML client and updates its mappers.
    let mut overwrite_payload = partial_payload.clone();
    overwrite_payload["ifResourceExists"] = json!("OVERWRITE");
    overwrite_payload["clients"][0]["protocolMappers"][0]["config"]["attribute.value"] =
        json!("v2");
    let overwrite_resp = send(
        owner_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&overwrite_payload),
    )
    .await;
    assert_eq!(overwrite_resp.status, 200, "{}", overwrite_resp.text);
    assert_eq!(
        overwrite_resp.body["overwritten"], 1,
        "{}",
        overwrite_resp.text
    );

    // Verify updated mapper persisted on the overwritten SAML client.
    let clients_list = send(owner_api.get(world.app.url("/admin/realms/acme/clients"))).await;
    let found = clients_list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == partial_sp.entity_id)
        .expect("overwritten SAML SP");
    assert_eq!(
        found["protocolMappers"][0]["config"]["attribute.value"],
        "v2"
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_and_parameterized_client_scopes_crud_links_and_assertions() {
    let Some(realm) = SamlRealm::new("kc_saml_scopes_crud").await else {
        return;
    };

    // Create a user with custom attributes for SAML assertion testing.
    let user_resp = realm
        .call(
            "POST",
            "/admin/realms/acme/users",
            json!({
                "username": "maya",
                "email": "maya@acme.test",
                "enabled": true,
                "attributes": { "team": ["Security"], "region": ["EU"] },
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    assert_eq!(user_resp.status, 201, "{}", user_resp.text);

    // 1. Create a `protocol: "saml"` client scope with inline SAML protocolMapper.
    let create_saml_scope = realm
        .call(
            "POST",
            "/admin/realms/acme/client-scopes",
            json!({
                "name": "saml-team",
                "description": "Team attribute scope for SAML",
                "protocol": "saml",
                "attributes": { "display.on.consent.screen": "false" },
                "protocolMappers": [
                    {
                        "name": "team-attr",
                        "protocol": "saml",
                        "protocolMapper": "saml-user-attribute-mapper",
                        "config": {
                            "user.attribute": "team",
                            "attribute.name": "urn:acme:team",
                            "attribute.nameformat": "URI Reference"
                        }
                    }
                ]
            }),
        )
        .await;
    assert_eq!(create_saml_scope.status, 201, "{}", create_saml_scope.text);
    let saml_scope_id = create_saml_scope
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // GET /client-scopes/{id} returns protocol="saml" and inline protocolMappers.
    let fetched = realm
        .call(
            "GET",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}"),
            json!({}),
        )
        .await;
    assert_eq!(fetched.status, 200, "{}", fetched.text);
    assert_eq!(fetched.body["protocol"], "saml");
    assert_eq!(fetched.body["name"], "saml-team");
    assert_eq!(fetched.body["protocolMappers"].as_array().unwrap().len(), 1);

    // Add a second SAML mapper via /client-scopes/{id}/protocol-mappers/models.
    let add_mapper = realm
        .call(
            "POST",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}/protocol-mappers/models"),
            json!({
                "name": "region-attr",
                "protocol": "saml",
                "protocolMapper": "saml-user-attribute-mapper",
                "config": {
                    "user.attribute": "region",
                    "attribute.name": "region",
                    "attribute.nameformat": "Basic"
                }
            }),
        )
        .await;
    assert_eq!(add_mapper.status, 201, "{}", add_mapper.text);
    let region_mapper_id = add_mapper
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Refusal: adding an OIDC mapper to a SAML scope returns 400.
    let wrong_mapper = realm
        .call(
            "POST",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}/protocol-mappers/models"),
            json!({
                "name": "oidc-claim",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-hardcoded-claim-mapper",
                "config": { "claim.name": "x", "claim.value": "y" }
            }),
        )
        .await;
    assert_eq!(wrong_mapper.status, 400, "{}", wrong_mapper.text);

    // Refusal: changing protocol on PUT /client-scopes/{id} returns 400.
    let change_proto = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}"),
            json!({ "name": "saml-team", "protocol": "openid-connect" }),
        )
        .await;
    assert_eq!(change_proto.status, 400, "{}", change_proto.text);

    // PUT /client-scopes/{id} updating description while keeping protocol="saml" succeeds.
    let update_scope = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}"),
            json!({
                "name": "saml-team",
                "description": "Updated SAML scope description",
                "protocol": "saml"
            }),
        )
        .await;
    assert_eq!(update_scope.status, 204, "{}", update_scope.text);

    // Update the region mapper via PUT.
    let update_mapper = realm
        .call(
            "PUT",
            &format!(
                "/admin/realms/acme/client-scopes/{saml_scope_id}/protocol-mappers/models/{region_mapper_id}"
            ),
            json!({
                "id": region_mapper_id,
                "name": "region-attr",
                "protocol": "saml",
                "protocolMapper": "saml-user-attribute-mapper",
                "config": {
                    "user.attribute": "region",
                    "attribute.name": "geoRegion",
                    "attribute.nameformat": "Basic"
                }
            }),
        )
        .await;
    assert_eq!(update_mapper.status, 204, "{}", update_mapper.text);

    // Create a SAML client AND an OIDC client to test protocol-matched linking.
    let sp = Sp::new("sp-scope-link");
    let sp_body = sp.client(json!({
        "saml.assertion.signature": "true",
        "saml_name_id_format": "email"
    }));
    let sp_created = realm
        .call("POST", "/admin/realms/acme/clients", sp_body)
        .await;
    assert_eq!(sp_created.status, 201, "{}", sp_created.text);
    let sp_id = sp_created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let oidc_created = realm
        .call(
            "POST",
            "/admin/realms/acme/clients",
            json!({
                "clientId": "oidc-web",
                "protocol": "openid-connect",
                "publicClient": true,
                "redirectUris": ["https://oidc-web.example.test/cb"]
            }),
        )
        .await;
    assert_eq!(oidc_created.status, 201, "{}", oidc_created.text);
    let oidc_id = oidc_created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Refusal: linking SAML scope to OIDC client returns 400.
    let bad_link_1 = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/clients/{oidc_id}/default-client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(bad_link_1.status, 400, "{}", bad_link_1.text);

    // Refusal: linking OIDC scope (`profile`) to SAML client returns 400.
    let all_scopes = realm
        .call("GET", "/admin/realms/acme/client-scopes", Value::Null)
        .await
        .body;
    let profile_id = all_scopes
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "profile")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_link_2 = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/clients/{sp_id}/default-client-scopes/{profile_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(bad_link_2.status, 400, "{}", bad_link_2.text);

    // Link SAML scope to SAML client!
    let linked = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/clients/{sp_id}/default-client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(linked.status, 204, "{}", linked.text);

    // GET /clients/{spId}/default-client-scopes returns the linked SAML scope.
    let sp_scopes = realm
        .call(
            "GET",
            &format!("/admin/realms/acme/clients/{sp_id}/default-client-scopes"),
            Value::Null,
        )
        .await;
    assert_eq!(sp_scopes.status, 200, "{}", sp_scopes.text);
    assert!(
        sp_scopes
            .body
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "saml-team"),
        "{}",
        sp_scopes.text
    );

    // Real SAML sign-in emits BOTH mappers from the linked SAML scope!
    let xml = saml_sign_in_xml(
        &realm.app,
        "acme",
        &sp,
        "maya@acme.test",
        PASSWORD,
        NAMEID_FORMAT_EMAIL,
    )
    .await;
    assert!(
        xml.contains("Name=\"urn:acme:team\"") && xml.contains(">Security<"),
        "expected team mapper from linked SAML scope: {xml}"
    );
    assert!(
        xml.contains("Name=\"geoRegion\"") && xml.contains(">EU<"),
        "expected updated region mapper from linked SAML scope: {xml}"
    );

    // Refusal: deleting a SAML scope while still linked to a SAML client returns 400.
    let in_use_delete = realm
        .call(
            "DELETE",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(in_use_delete.status, 400, "{}", in_use_delete.text);

    // Unlink SAML scope from SAML client, then delete succeeds with 204.
    let unlinked = realm
        .call(
            "DELETE",
            &format!("/admin/realms/acme/clients/{sp_id}/default-client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(unlinked.status, 204, "{}", unlinked.text);
    let deleted = realm
        .call(
            "DELETE",
            &format!("/admin/realms/acme/client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(deleted.status, 204, "{}", deleted.text);

    // 2. Parameterized / dynamic OIDC client scope CRUD & validation.
    let dyn_scope = realm
        .call(
            "POST",
            "/admin/realms/acme/client-scopes",
            json!({
                "name": "org-access",
                "description": "Dynamic organization scope",
                "protocol": "openid-connect",
                "attributes": {
                    "is.dynamic.scope": "true",
                    "dynamic.scope.regexp": "^org:[a-z0-9-]+$",
                    "include.in.token.scope": "true"
                }
            }),
        )
        .await;
    assert_eq!(dyn_scope.status, 201, "{}", dyn_scope.text);
    let dyn_id = dyn_scope
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let dyn_get = realm
        .call(
            "GET",
            &format!("/admin/realms/acme/client-scopes/{dyn_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(dyn_get.status, 200, "{}", dyn_get.text);
    assert_eq!(dyn_get.body["attributes"]["is.dynamic.scope"], "true");
    assert_eq!(
        dyn_get.body["attributes"]["dynamic.scope.regexp"],
        "^org:[a-z0-9-]+$"
    );

    // Fail-closed: invalid regex or parameterized SAML scope returns 400.
    for invalid in [
        json!({
            "name": "bad-regex",
            "protocol": "openid-connect",
            "attributes": { "is.dynamic.scope": "true", "dynamic.scope.regexp": "([unclosed" }
        }),
        json!({
            "name": "bad-saml-dyn",
            "protocol": "saml",
            "attributes": { "is.parameterized.scope": "true" }
        }),
    ] {
        let resp = realm
            .call("POST", "/admin/realms/acme/client-scopes", invalid.clone())
            .await;
        assert_eq!(resp.status, 400, "{invalid}: {}", resp.text);
    }

    let dyn_del = realm
        .call(
            "DELETE",
            &format!("/admin/realms/acme/client-scopes/{dyn_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(dyn_del.status, 204, "{}", dyn_del.text);

    realm.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_client_scope_permissions_protocol_isolation_and_dynamic_oauth_scopes() {
    let Some(realm) = SamlRealm::new("kc_saml_rt_hardening").await else {
        return;
    };

    // Create a SAML client scope (`saml-dept`) and a regular user (`bob`).
    let saml_scope_resp = realm
        .call(
            "POST",
            "/admin/realms/acme/client-scopes",
            json!({
                "name": "saml-dept",
                "protocol": "saml",
                "protocolMappers": [{
                    "name": "dept-attr",
                    "protocol": "saml",
                    "protocolMapper": "saml-hardcode-attribute-mapper",
                    "config": { "attribute.name": "dept", "attribute.value": "eng" }
                }]
            }),
        )
        .await;
    assert_eq!(saml_scope_resp.status, 201, "{}", saml_scope_resp.text);
    let saml_scope_id = saml_scope_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Create a `manage-clients`-only caller (without `manage-realm`).
    let mgr_resp = realm
        .call(
            "POST",
            "/admin/realms/acme/users",
            json!({
                "username": "mgr",
                "email": "mgr@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            }),
        )
        .await;
    assert_eq!(mgr_resp.status, 201, "{}", mgr_resp.text);
    let mgr_id = mgr_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let clients = realm
        .call("GET", "/admin/realms/acme/clients", Value::Null)
        .await
        .body;
    let rm_id = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "realm-management")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mc_role = realm
        .call(
            "GET",
            &format!("/admin/realms/acme/clients/{rm_id}/roles/manage-clients"),
            Value::Null,
        )
        .await
        .body;
    let assign = realm
        .call(
            "POST",
            &format!("/admin/realms/acme/users/{mgr_id}/role-mappings/clients/{rm_id}"),
            json!([mc_role]),
        )
        .await;
    assert_eq!(assign.status, 204, "{}", assign.text);

    let mgr_http = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let mgr_login = send(
        mgr_http
            .post(realm.app.url("/auth/login"))
            .json(&json!({ "email": "mgr@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(mgr_login.status, 200, "{}", mgr_login.text);
    let mgr_tok = send(mgr_http.post(realm.app.url("/auth/token"))).await;
    assert_eq!(mgr_tok.status, 200, "{}", mgr_tok.text);
    let mgr_api = bearer(mgr_tok.body["access_token"].as_str().unwrap());

    // 1. MÉDIO 1: `manage-clients` (without `manage-realm`) MUST receive 403 when
    //    creating or updating a SAML client with custom `defaultClientScopes`,
    //    `optionalClientScopes`, or altered assertion attributes (`defaultClientScopes: []`).
    let sp_denied = Sp::new("sp-mgr-denied");
    for bad_body in [
        {
            let mut b = sp_denied.client(json!({}));
            b["defaultClientScopes"] = json!(["role_list", "saml-dept"]);
            b
        },
        {
            let mut b = sp_denied.client(json!({}));
            b["optionalClientScopes"] = json!(["saml-dept"]);
            b
        },
        {
            let mut b = sp_denied.client(json!({}));
            b["defaultClientScopes"] = json!([]);
            b
        },
    ] {
        let resp = send(
            mgr_api
                .post(realm.app.url("/admin/realms/acme/clients"))
                .json(&bad_body),
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "manage-clients must not set SAML token scopes/attributes on POST: {}",
            resp.text
        );
    }

    // Creating a basic SAML client (default settings) succeeds for `manage-clients`.
    let sp_ok = Sp::new("sp-mgr-ok");
    let created_sp = send(
        mgr_api
            .post(realm.app.url("/admin/realms/acme/clients"))
            .json(&sp_ok.client(json!({}))),
    )
    .await;
    assert_eq!(created_sp.status, 201, "{}", created_sp.text);
    let sp_ok_id = created_sp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Updating `defaultClientScopes` / `optionalClientScopes` on PUT returns 403 for `manage-clients`.
    for patch in [
        json!({ "defaultClientScopes": ["role_list", "saml-dept"] }),
        json!({ "optionalClientScopes": ["saml-dept"] }),
        json!({ "defaultClientScopes": [] }),
    ] {
        let resp = send(
            mgr_api
                .put(
                    realm
                        .app
                        .url(&format!("/admin/realms/acme/clients/{sp_ok_id}")),
                )
                .json(&patch),
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "manage-clients must not alter SAML scopes/attributes on PUT: {}",
            resp.text
        );
    }

    // 2. BAIXO 3: Protocol isolation for client scopes (OIDC vs SAML).
    //    - POST /clients (OIDC) with SAML scope in defaultClientScopes -> 400.
    let oidc_with_saml = realm
        .call(
            "POST",
            "/admin/realms/acme/clients",
            json!({
                "clientId": "oidc-cross-proto",
                "protocol": "openid-connect",
                "publicClient": true,
                "redirectUris": ["https://oidc-cross.example.test/cb"],
                "defaultClientScopes": ["profile", "saml-dept"]
            }),
        )
        .await;
    assert_eq!(
        oidc_with_saml.status, 400,
        "OIDC client must reject SAML scope on create: {}",
        oidc_with_saml.text
    );

    //    - POST /clients (SAML) with OIDC scope in defaultClientScopes -> 400.
    let mut saml_with_oidc = Sp::new("sp-cross-proto").client(json!({}));
    saml_with_oidc["defaultClientScopes"] = json!(["role_list", "profile"]);
    let saml_bad = realm
        .call("POST", "/admin/realms/acme/clients", saml_with_oidc)
        .await;
    assert_eq!(
        saml_bad.status, 400,
        "SAML client must reject OIDC scope on create: {}",
        saml_bad.text
    );

    //    - Adding a SAML scope to realm defaults does NOT leak onto a newly created OIDC client!
    let mark_default = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/default-default-client-scopes/{saml_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(mark_default.status, 204, "{}", mark_default.text);

    let fresh_oidc = realm
        .call(
            "POST",
            "/admin/realms/acme/clients",
            json!({
                "clientId": "oidc-isolated",
                "protocol": "openid-connect",
                "publicClient": false,
                "secret": "a-test-secret-of-the-client",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": true,
                "consentRequired": true,
                "redirectUris": ["https://oidc-isolated.example.test/cb"]
            }),
        )
        .await;
    assert_eq!(fresh_oidc.status, 201, "{}", fresh_oidc.text);
    let fresh_oidc_id = fresh_oidc
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let fresh_oidc_repr = realm
        .call(
            "GET",
            &format!("/admin/realms/acme/clients/{fresh_oidc_id}"),
            Value::Null,
        )
        .await
        .body;
    let oidc_defaults = fresh_oidc_repr["defaultClientScopes"].as_array().unwrap();
    assert!(
        !oidc_defaults.iter().any(|s| s == "saml-dept"),
        "SAML realm-default scope must never leak onto OIDC client: {fresh_oidc_repr}"
    );

    // 3. BAIXO 4 (Option A): Runtime dynamic / parameterized OIDC scopes!
    //    Create dynamic scope `files` with regex `^files:[a-z0-9-]+$` and a mapper,
    //    link it to `oidc-isolated`, and verify BOTH client_credentials AND
    //    authorization_code enforce the regex and reject bare `files` and `files:EVIL`!
    let files_scope = realm
        .call(
            "POST",
            "/admin/realms/acme/client-scopes",
            json!({
                "name": "files",
                "protocol": "openid-connect",
                "attributes": {
                    "is.dynamic.scope": "true",
                    "dynamic.scope.regexp": "^files:[a-z0-9-]+$",
                    "include.in.token.scope": "true"
                },
                "protocolMappers": [{
                    "name": "files-marker",
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-hardcoded-claim-mapper",
                    "config": {
                        "claim.name": "files_scope_active",
                        "claim.value": "true",
                        "jsonType.label": "boolean",
                        "access.token.claim": "true"
                    }
                }]
            }),
        )
        .await;
    assert_eq!(files_scope.status, 201, "{}", files_scope.text);
    let files_scope_id = files_scope
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let link_dyn = realm
        .call(
            "PUT",
            &format!("/admin/realms/acme/clients/{fresh_oidc_id}/optional-client-scopes/{files_scope_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(link_dyn.status, 204, "{}", link_dyn.text);

    let token_url = realm.app.url("/realms/acme/protocol/openid-connect/token");
    let http = reqwest::Client::new();

    // 3a. Valid parameterized scope `files:abc-1` via client_credentials -> 200,
    //     granted `scope` contains `files:abc-1`, mapper claim fires, NO `saml-dept` leak!
    let ok_cc = send(http.post(&token_url).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", "oidc-isolated"),
        ("client_secret", "a-test-secret-of-the-client"),
        ("scope", "files:abc-1"),
    ]))
    .await;
    assert_eq!(ok_cc.status, 200, "{}", ok_cc.text);
    let cc_access = ok_cc.body["access_token"].as_str().unwrap();
    let cc_claims = verify_with_jwks(&realm.app, cc_access).await;
    let cc_scopes: Vec<&str> = cc_claims["scope"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(
        cc_scopes.contains(&"files:abc-1"),
        "expected files:abc-1 in token scope: {cc_claims}"
    );
    assert!(
        !cc_scopes.contains(&"saml-dept"),
        "SAML scope must never appear in OIDC token scope: {cc_claims}"
    );
    assert_eq!(cc_claims["files_scope_active"], json!(true), "{cc_claims}");

    // 3b. Non-matching parameterized scope `files:EVIL` -> 400 invalid_scope!
    let bad_param_cc = send(http.post(&token_url).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", "oidc-isolated"),
        ("client_secret", "a-test-secret-of-the-client"),
        ("scope", "files:EVIL"),
    ]))
    .await;
    assert_eq!(bad_param_cc.status, 400, "{}", bad_param_cc.text);
    assert_eq!(bad_param_cc.body["error"], "invalid_scope");

    // 3c. Bare dynamic scope `files` (without `:param`) -> 400 invalid_scope!
    let bare_cc = send(http.post(&token_url).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", "oidc-isolated"),
        ("client_secret", "a-test-secret-of-the-client"),
        ("scope", "files"),
    ]))
    .await;
    assert_eq!(bare_cc.status, 400, "{}", bare_cc.text);
    assert_eq!(bare_cc.body["error"], "invalid_scope");

    // 3d. Interactive `/realms/acme/protocol/openid-connect/auth` with `openid files:abc`
    //     grants `files:abc`, while `openid files:EVIL` and bare `openid files` return `invalid_scope`!
    let redirect = "https://oidc-isolated.example.test/cb";
    let browser = Browser::new(&realm.app);

    for rejected_scope in ["openid files:EVIL", "openid files"] {
        let req = Authorize::new("oidc-isolated", redirect).set("scope", rejected_scope);
        let url = req
            .url(&realm.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        let landed = browser.open(&url).await;
        assert_eq!(
            landed.param("error").as_deref(),
            Some("invalid_scope"),
            "{rejected_scope} must fail with invalid_scope, got: {landed:?}"
        );
    }

    let ok_req = Authorize::new("oidc-isolated", redirect).set("scope", "openid files:abc");
    let ok_url = ok_req
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login_page = browser.open(&ok_url).await.page();
    let after_login = browser.login(&login_page, "mgr@acme.test", PASSWORD).await;
    let final_landing = match after_login {
        Landing::Page(consent) => browser.approve(&consent).await,
        other => other,
    };
    let code = final_landing.param("code").expect("authorization code");
    let exchanged = send(http.post(&token_url).form(&[
        ("grant_type", "authorization_code"),
        ("client_id", "oidc-isolated"),
        ("client_secret", "a-test-secret-of-the-client"),
        ("redirect_uri", redirect),
        ("code", code.as_str()),
        ("code_verifier", ok_req.verifier.as_deref().unwrap()),
    ]))
    .await;
    assert_eq!(exchanged.status, 200, "{}", exchanged.text);
    let auth_access = exchanged.body["access_token"].as_str().unwrap();
    let auth_claims = verify_with_jwks(&realm.app, auth_access).await;
    let auth_scopes: Vec<&str> = auth_claims["scope"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(
        auth_scopes.contains(&"files:abc"),
        "expected files:abc in authorization_code access token: {auth_claims}"
    );
    assert_eq!(
        auth_claims["files_scope_active"],
        json!(true),
        "{auth_claims}"
    );

    // 3e. MÉDIO 2a: Token introspection MUST preserve `"files:abc"` in `scope`
    //     (not drop or collapse it to bare `"files"`).
    let introspect_url = realm
        .app
        .url("/realms/acme/protocol/openid-connect/token/introspect");
    let introspected = send(
        http.post(&introspect_url)
            .basic_auth("oidc-isolated", Some("a-test-secret-of-the-client"))
            .form(&[("token", auth_access)]),
    )
    .await;
    assert_eq!(introspected.status, 200, "{}", introspected.text);
    assert_eq!(
        introspected.body["active"],
        json!(true),
        "{}",
        introspected.text
    );
    let introspected_scopes: Vec<&str> = introspected.body["scope"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(
        introspected_scopes.contains(&"files:abc"),
        "introspection must preserve dynamic scope files:abc: {}",
        introspected.text
    );

    // 3f. MÉDIO 2b: Per-value consent for dynamic scopes — prior consent for
    //     `"files:abc"` MUST NOT auto-approve `"files:other"` on the next request!
    let other_req = Authorize::new("oidc-isolated", redirect).set("scope", "openid files:other");
    let other_url = other_req
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let other_landing = browser.open(&other_url).await;
    let consent_page = match other_landing {
        Landing::Page(page) => page,
        other => panic!(
            "prior consent for files:abc must still prompt consent for files:other, got: {other:?}"
        ),
    };
    let approved = browser.approve(&consent_page).await;
    let other_code = approved
        .param("code")
        .expect("authorization code after approving files:other");
    let other_exchanged = send(http.post(&token_url).form(&[
        ("grant_type", "authorization_code"),
        ("client_id", "oidc-isolated"),
        ("client_secret", "a-test-secret-of-the-client"),
        ("redirect_uri", redirect),
        ("code", other_code.as_str()),
        ("code_verifier", other_req.verifier.as_deref().unwrap()),
    ]))
    .await;
    assert_eq!(other_exchanged.status, 200, "{}", other_exchanged.text);
    let other_claims = verify_with_jwks(
        &realm.app,
        other_exchanged.body["access_token"].as_str().unwrap(),
    )
    .await;
    let other_scopes: Vec<&str> = other_claims["scope"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert!(
        other_scopes.contains(&"files:other"),
        "expected files:other after explicit consent: {other_claims}"
    );

    realm.finish().await;
}
