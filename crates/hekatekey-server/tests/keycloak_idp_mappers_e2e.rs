//! Identity-provider mapper CRUD, execution during OIDC and SAML brokered
//! sign-in (`IMPORT`, `FORCE`, `LEGACY`, per-mapper override, and security
//! boundaries), and realm/partial import round-trips.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::saml::{
    build_signed_saml_response, parse_authn_request_redirect, SamlAttribute,
    SamlResponseBuildParams, SamlXmlSigner, AUTHN_CONTEXT_PASSWORD_PROTECTED, NAMEID_FORMAT_EMAIL,
};
use hekatekey_server::testing::oauth::now;
use hekatekey_server::testing::oidc::{make_operator, query_params, Browser};
use hekatekey_server::testing::realm::{world, world_reaching, World};
use hekatekey_server::testing::saml::signer;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};

const KINDS: [&str; 15] = [
    "oidc-user-attribute-idp-mapper",
    "hardcoded-attribute-idp-mapper",
    "oidc-hardcoded-role-idp-mapper",
    "oidc-role-idp-mapper",
    "keycloak-oidc-role-idp-mapper",
    "keycloak-oidc-role-to-role-idp-mapper",
    "oidc-advanced-role-idp-mapper",
    "oidc-hardcoded-group-idp-mapper",
    "oidc-advanced-group-idp-mapper",
    "saml-user-attribute-idp-mapper",
    "saml-role-idp-mapper",
    "saml-advanced-role-idp-mapper",
    "saml-hardcoded-role-idp-mapper",
    "saml-advanced-group-idp-mapper",
    "saml-hardcoded-group-idp-mapper",
];

#[tokio::test(flavor = "multi_thread")]
async fn identity_provider_mapper_records() {
    let Some(world) = world("kc_idp_mappers").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    providers(&world).await;
    catalog(&world).await;
    let id = round_trip(&world).await;
    rejected(&world, &id).await;
    hidden(&world).await;
    delete_provider_purges_mappers(&world).await;
    world.done().await;
}

async fn delete_provider_purges_mappers(world: &World) {
    // `alpha-oidc` currently has the mapper created in `rejected()`.
    let before = world
        .admin(
            Method::GET,
            "/identity-provider/instances/alpha-oidc/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(before.status, 200, "{}", before.text);
    assert_eq!(before.body.as_array().unwrap().len(), 1);

    let del = world
        .admin(
            Method::DELETE,
            "/identity-provider/instances/alpha-oidc",
            Value::Null,
        )
        .await;
    assert_eq!(del.status, 204, "{}", del.text);

    // Recreating an IdP with the same alias starts with zero mappers.
    let recreated = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "alpha-oidc",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "issuer": "https://alpha.example.test",
                    "authorizationUrl": "https://alpha.example.test/authorize",
                    "tokenUrl": "https://alpha.example.test/token",
                    "jwksUrl": "https://alpha.example.test/jwks",
                    "clientId": "alpha-client",
                    "clientSecret": "alpha-secret"
                }
            }),
        )
        .await;
    assert_eq!(recreated.status, 201, "{}", recreated.text);
    let after = world
        .admin(
            Method::GET,
            "/identity-provider/instances/alpha-oidc/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(after.status, 200, "{}", after.text);
    assert!(
        after.body.as_array().unwrap().is_empty(),
        "stale mappers were not purged on IdP delete: {}",
        after.text
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn oidc_broker_mappers_sync_mode_import_force_legacy_and_security() {
    let up = TestHttps::start().await;
    let Some(world) = world_reaching("kc_idp_mappers_oidc", json!({}), Some(&up)).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let jwk = key.public_jwk("k1").unwrap();
    up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));

    // Create roles, a client role, a composite admin-escalating role, and groups.
    create_realm_role(&world, "dev").await;
    create_realm_role(&world, "escalated").await;
    let rm_client_id = client_uuid_by_name(&world, "realm-management").await;
    let manage_realm = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_client_id}/roles/manage-realm"),
            Value::Null,
        )
        .await;
    assert_eq!(manage_realm.status, 200, "{}", manage_realm.text);
    let comp = world
        .admin(
            Method::POST,
            "/roles/escalated/composites",
            json!([manage_realm.body]),
        )
        .await;
    assert_eq!(comp.status, 204, "{}", comp.text);

    let billing_role = world
        .admin(
            Method::POST,
            &format!("/clients/{}/roles", world.client),
            json!({ "name": "billing" }),
        )
        .await;
    assert_eq!(billing_role.status, 201, "{}", billing_role.text);

    let eng_group = create_group(&world, "engineering").await;
    let admin_group = create_group(&world, "realm-admins").await;
    let manage_users = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_client_id}/roles/manage-users"),
            Value::Null,
        )
        .await;
    assert_eq!(manage_users.status, 200, "{}", manage_users.text);
    let grant_grp = world
        .admin(
            Method::POST,
            &format!("/groups/{admin_group}/role-mappings/clients/{rm_client_id}"),
            json!([manage_users.body]),
        )
        .await;
    assert_eq!(grant_grp.status, 204, "{}", grant_grp.text);

    // Create an OIDC IdP with syncMode = IMPORT.
    let provider_body = |sync_mode: &str| {
        json!({
            "alias": "up",
            "displayName": "Upstream OIDC",
            "providerId": "oidc",
            "enabled": true,
            "trustEmail": true,
            "config": {
                "issuer": up.url(""),
                "authorizationUrl": up.url("/authorize"),
                "tokenUrl": up.url("/token"),
                "jwksUrl": up.url("/jwks"),
                "clientId": "up-client",
                "clientSecret": "up-secret",
                "syncMode": sync_mode
            }
        })
    };
    let created_idp = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            provider_body("IMPORT"),
        )
        .await;
    assert_eq!(created_idp.status, 201, "{}", created_idp.text);
    let read_idp = world
        .admin(Method::GET, "/identity-provider/instances/up", Value::Null)
        .await;
    assert_eq!(read_idp.body["config"]["syncMode"], "IMPORT");

    // Register attribute, hardcoded, role, external-role, group, and escalation-attempt mappers.
    for mapper in [
        json!({
            "name": "dept",
            "identityProviderMapper": "oidc-user-attribute-idp-mapper",
            "config": { "claim": "profile.department", "user.attribute": "department" }
        }),
        json!({
            "name": "first-name",
            "identityProviderMapper": "oidc-user-attribute-idp-mapper",
            "config": { "claim": "profile.first", "user.attribute": "firstName" }
        }),
        json!({
            "name": "partner-origin",
            "identityProviderMapper": "hardcoded-attribute-idp-mapper",
            "config": {
                "attribute": "origin",
                "attribute.value": "partner",
                "syncMode": "IMPORT"
            }
        }),
        json!({
            "name": "dev-role",
            "identityProviderMapper": "oidc-role-idp-mapper",
            "config": { "claim": "roles", "claim.value": "engineer", "role": "dev" }
        }),
        json!({
            "name": "billing-role",
            "identityProviderMapper": "keycloak-oidc-role-idp-mapper",
            "config": { "external.role": "billing.editor", "role": "web.billing" }
        }),
        json!({
            "name": "blocked-admin-role",
            "identityProviderMapper": "oidc-hardcoded-role-idp-mapper",
            "config": { "role": "escalated" }
        }),
        json!({
            "name": "eng-group",
            "identityProviderMapper": "oidc-advanced-group-idp-mapper",
            "config": {
                "claims": "[{\"key\":\"team\",\"value\":\"core\"}]",
                "group": "/engineering"
            }
        }),
        json!({
            "name": "blocked-admin-group",
            "identityProviderMapper": "oidc-hardcoded-group-idp-mapper",
            "config": { "group": "/realm-admins" }
        }),
    ] {
        let resp = world
            .admin(
                Method::POST,
                "/identity-provider/instances/up/mappers",
                mapper,
            )
            .await;
        assert_eq!(resp.status, 201, "{}", resp.text);
    }

    // 1. First broker login under IMPORT: all non-admin mappers apply.
    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-ada",
            "email": "ada@example.com",
            "email_verified": true,
            "profile": { "department": "R&D", "first": "Ada" },
            "roles": ["engineer"],
            "resource_access": { "billing": { "roles": ["editor"] } },
            "team": "core"
        }),
    )
    .await;

    let ada = find_user(&world, "ada@example.com").await;
    let ada_id = ada["id"].as_str().unwrap().to_string();
    assert_eq!(ada["firstName"], "Ada");
    assert_eq!(ada["attributes"]["department"], json!(["R&D"]));
    assert_eq!(ada["attributes"]["origin"], json!(["partner"]));
    assert!(user_realm_roles(&world, &ada_id)
        .await
        .contains(&"dev".to_string()));
    assert!(!user_realm_roles(&world, &ada_id)
        .await
        .contains(&"escalated".to_string()));
    assert!(user_client_roles(&world, &ada_id, &world.client)
        .await
        .contains(&"billing".to_string()));
    let groups = user_groups(&world, &ada_id).await;
    assert!(groups.contains(&eng_group));
    assert!(!groups.contains(&admin_group));

    // 2. Returning login under IMPORT with changed/empty claims: nothing changes.
    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-ada",
            "email": "ada@example.com",
            "email_verified": true,
            "profile": { "department": "Sales", "first": "AdaSales" },
            "roles": [],
            "team": "other"
        }),
    )
    .await;
    let ada = find_user(&world, "ada@example.com").await;
    assert_eq!(ada["firstName"], "Ada");
    assert_eq!(ada["attributes"]["department"], json!(["R&D"]));
    assert!(user_realm_roles(&world, &ada_id)
        .await
        .contains(&"dev".to_string()));
    assert!(user_client_roles(&world, &ada_id, &world.client)
        .await
        .contains(&"billing".to_string()));
    assert!(user_groups(&world, &ada_id).await.contains(&eng_group));

    // 3. Switch provider to FORCE: returning login updates attributes and removes unmatched roles/groups.
    let updated_idp = world
        .admin(
            Method::PUT,
            "/identity-provider/instances/up",
            provider_body("FORCE"),
        )
        .await;
    assert_eq!(updated_idp.status, 204, "{}", updated_idp.text);

    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-ada",
            "email": "ada@example.com",
            "email_verified": true,
            "profile": { "department": "Platform", "first": "AdaUpdated" },
            "roles": [],
            "team": "other"
        }),
    )
    .await;
    let ada = find_user(&world, "ada@example.com").await;
    assert_eq!(ada["firstName"], "AdaUpdated");
    assert_eq!(ada["attributes"]["department"], json!(["Platform"]));
    // Per-mapper syncMode=IMPORT preserved origin untouched.
    assert_eq!(ada["attributes"]["origin"], json!(["partner"]));
    assert!(!user_realm_roles(&world, &ada_id)
        .await
        .contains(&"dev".to_string()));
    assert!(!user_client_roles(&world, &ada_id, &world.client)
        .await
        .contains(&"billing".to_string()));
    assert!(!user_groups(&world, &ada_id).await.contains(&eng_group));

    // 4. Switch provider to LEGACY: additive on returning login, never removes when absent.
    let legacy_idp = world
        .admin(
            Method::PUT,
            "/identity-provider/instances/up",
            provider_body("LEGACY"),
        )
        .await;
    assert_eq!(legacy_idp.status, 204, "{}", legacy_idp.text);

    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-ada",
            "email": "ada@example.com",
            "email_verified": true,
            "roles": ["engineer"],
            "team": "core"
        }),
    )
    .await;
    assert!(user_realm_roles(&world, &ada_id)
        .await
        .contains(&"dev".to_string()));
    assert!(user_groups(&world, &ada_id).await.contains(&eng_group));

    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-ada",
            "email": "ada@example.com",
            "email_verified": true,
            "roles": [],
            "team": "none"
        }),
    )
    .await;
    assert!(user_realm_roles(&world, &ada_id)
        .await
        .contains(&"dev".to_string()));
    assert!(user_groups(&world, &ada_id).await.contains(&eng_group));

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn saml_broker_mappers_apply_attributes_roles_and_groups_with_force_reconciliation() {
    let Some(world) = world("kc_idp_mappers_saml").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let saml_key: Arc<SamlXmlSigner> = signer("corp-mappers");
    let cert_b64 = cert_pem_to_base64_body(saml_key.cert_pem()).unwrap();
    let idp_entity = "https://idp.corp-mappers.test";
    let sso_url = "https://idp.corp-mappers.test/sso";

    let created_idp = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "corp",
                "displayName": "Corp SAML",
                "providerId": "saml",
                "enabled": true,
                "config": {
                    "idpEntityId": idp_entity,
                    "singleSignOnServiceUrl": sso_url,
                    "signingCertificate": cert_b64,
                    "wantAssertionsSigned": "true",
                    "syncMode": "FORCE"
                }
            }),
        )
        .await;
    assert_eq!(created_idp.status, 201, "{}", created_idp.text);
    let read_idp = world
        .admin(
            Method::GET,
            "/identity-provider/instances/corp",
            Value::Null,
        )
        .await;
    assert_eq!(read_idp.body["config"]["syncMode"], "FORCE");

    create_realm_role(&world, "ops-role").await;
    create_realm_role(&world, "saml-member").await;
    let infra_group = create_group(&world, "infra").await;
    let saml_group = create_group(&world, "saml-users").await;

    for mapper in [
        json!({
            "name": "dept",
            "identityProviderMapper": "saml-user-attribute-idp-mapper",
            "config": { "attribute.friendly.name": "department", "user.attribute": "department" }
        }),
        json!({
            "name": "ops",
            "identityProviderMapper": "saml-role-idp-mapper",
            "config": { "attribute.name": "urn:roles", "attribute.value": "ops", "role": "ops-role" }
        }),
        json!({
            "name": "fixed-role",
            "identityProviderMapper": "saml-hardcoded-role-idp-mapper",
            "config": { "role": "saml-member" }
        }),
        json!({
            "name": "infra-grp",
            "identityProviderMapper": "saml-advanced-group-idp-mapper",
            "config": {
                "attributes": "[{\"key\":\"urn:team\",\"value\":\"infra-.*\"}]",
                "are.attribute.values.regex": "true",
                "group": "/infra"
            }
        }),
        json!({
            "name": "fixed-grp",
            "identityProviderMapper": "saml-hardcoded-group-idp-mapper",
            "config": { "group": "/saml-users" }
        }),
    ] {
        let resp = world
            .admin(
                Method::POST,
                "/identity-provider/instances/corp/mappers",
                mapper,
            )
            .await;
        assert_eq!(resp.status, 201, "{}", resp.text);
    }

    // 1. First SAML login with attributes matching all mappers.
    saml_broker_login(
        &world,
        &saml_key,
        idp_entity,
        "grace@example.com",
        vec![
            SamlAttribute {
                name: "urn:dept".into(),
                friendly_name: Some("department".into()),
                name_format: None,
                values: vec!["Platform".into()],
            },
            SamlAttribute {
                name: "urn:roles".into(),
                friendly_name: None,
                name_format: None,
                values: vec!["ops".into()],
            },
            SamlAttribute {
                name: "urn:team".into(),
                friendly_name: None,
                name_format: None,
                values: vec!["infra-core".into()],
            },
        ],
    )
    .await;

    let grace = find_user(&world, "grace@example.com").await;
    let grace_id = grace["id"].as_str().unwrap().to_string();
    assert_eq!(grace["attributes"]["department"], json!(["Platform"]));
    let roles = user_realm_roles(&world, &grace_id).await;
    assert!(roles.contains(&"ops-role".to_string()));
    assert!(roles.contains(&"saml-member".to_string()));
    let groups = user_groups(&world, &grace_id).await;
    assert!(groups.contains(&infra_group));
    assert!(groups.contains(&saml_group));

    // 2. Second SAML login under FORCE without ops/infra attributes: conditional role/group removed.
    saml_broker_login(
        &world,
        &saml_key,
        idp_entity,
        "grace@example.com",
        vec![SamlAttribute {
            name: "urn:dept".into(),
            friendly_name: Some("department".into()),
            name_format: None,
            values: vec!["Security".into()],
        }],
    )
    .await;

    let grace = find_user(&world, "grace@example.com").await;
    assert_eq!(grace["attributes"]["department"], json!(["Security"]));
    let roles = user_realm_roles(&world, &grace_id).await;
    assert!(!roles.contains(&"ops-role".to_string()));
    assert!(roles.contains(&"saml-member".to_string()));
    let groups = user_groups(&world, &grace_id).await;
    assert!(!groups.contains(&infra_group));
    assert!(groups.contains(&saml_group));

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_import_and_partial_import_round_trip_identity_provider_mappers() {
    let Some(world) = world("kc_idp_mappers_import").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    make_operator(&world.app, &world.owner).await;
    let token_resp = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token_resp.status, 200, "{}", token_resp.text);
    let api = bearer(token_resp.body["access_token"].as_str().unwrap());

    // 1. POST /admin/realms importing an IdP + its mappers.
    let imported = send(api.post(world.app.url("/admin/realms")).json(&json!({
        "realm": "mapped-realm",
        "enabled": true,
        "identityProviders": [{
            "alias": "corp-oidc",
            "providerId": "oidc",
            "enabled": true,
            "config": {
                "issuer": "https://corp-oidc.example.test",
                "authorizationUrl": "https://corp-oidc.example.test/authorize",
                "tokenUrl": "https://corp-oidc.example.test/token",
                "jwksUrl": "https://corp-oidc.example.test/jwks",
                "clientId": "corp-cid",
                "clientSecret": "corp-sec",
                "syncMode": "FORCE"
            }
        }],
        "identityProviderMappers": [{
            "name": "dept-import",
            "identityProviderAlias": "corp-oidc",
            "identityProviderMapper": "oidc-user-attribute-idp-mapper",
            "config": { "claim": "dept", "user.attribute": "department", "syncMode": "INHERIT" }
        }]
    })))
    .await;
    assert_eq!(imported.status, 201, "{}", imported.text);

    let mappers = send(
        api.get(
            world
                .app
                .url("/admin/realms/mapped-realm/identity-provider/instances/corp-oidc/mappers"),
        ),
    )
    .await;
    assert_eq!(mappers.status, 200, "{}", mappers.text);
    assert_eq!(mappers.body.as_array().unwrap().len(), 1);
    assert_eq!(mappers.body[0]["name"], "dept-import");

    // 2. partial-export emits identityProviderMappers (and hides _hkIdpMappers).
    let exported = send(
        api.post(world.app.url("/admin/realms/mapped-realm/partial-export"))
            .json(&json!({})),
    )
    .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    assert!(exported.body.get("_hkIdpMappers").is_none());
    let exported_mappers = exported.body["identityProviderMappers"].as_array().unwrap();
    assert_eq!(exported_mappers.len(), 1);
    assert_eq!(exported_mappers[0]["name"], "dept-import");

    // 3. partialImport FAIL, SKIP, and OVERWRITE for identityProviderMappers.
    let dup_fail = send(
        api.post(world.app.url("/admin/realms/mapped-realm/partialImport"))
            .json(&json!({
                "ifResourceExists": "FAIL",
                "identityProviderMappers": [{
                    "name": "dept-import",
                    "identityProviderAlias": "corp-oidc",
                    "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                    "config": { "claim": "new_dept", "user.attribute": "department" }
                }]
            })),
    )
    .await;
    assert_eq!(dup_fail.status, 409, "{}", dup_fail.text);

    let dup_skip = send(
        api.post(world.app.url("/admin/realms/mapped-realm/partialImport"))
            .json(&json!({
                "ifResourceExists": "SKIP",
                "identityProviderMappers": [{
                    "name": "dept-import",
                    "identityProviderAlias": "corp-oidc",
                    "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                    "config": { "claim": "new_dept", "user.attribute": "department" }
                }]
            })),
    )
    .await;
    assert_eq!(dup_skip.status, 200, "{}", dup_skip.text);
    assert_eq!(dup_skip.body["skipped"], 1);

    let overwrite = send(
        api.post(world.app.url("/admin/realms/mapped-realm/partialImport"))
            .json(&json!({
                "ifResourceExists": "OVERWRITE",
                "identityProviderMappers": [{
                    "name": "dept-import",
                    "identityProviderAlias": "corp-oidc",
                    "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                    "config": { "claim": "updated_dept", "user.attribute": "department" }
                }]
            })),
    )
    .await;
    assert_eq!(overwrite.status, 200, "{}", overwrite.text);
    assert_eq!(overwrite.body["overwritten"], 1);

    let after = send(
        api.get(
            world
                .app
                .url("/admin/realms/mapped-realm/identity-provider/instances/corp-oidc/mappers"),
        ),
    )
    .await;
    assert_eq!(after.status, 200, "{}", after.text);
    assert_eq!(after.body.as_array().unwrap().len(), 1);
    assert_eq!(after.body[0]["config"]["claim"], "updated_dept");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idp_email_mapper_never_overwrites_realm_admin_email() {
    let up = TestHttps::start().await;
    let Some(world) = world_reaching("kc_idp_mappers_admin_email", json!({}), Some(&up)).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let jwk = key.public_jwk("k1").unwrap();
    up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));

    // Create a realm Admin user and a regular Member user.
    let admin_user = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "realm-admin-user",
                "email": "admin-victim@example.com",
                "emailVerified": true,
                "enabled": true
            }),
        )
        .await;
    assert_eq!(admin_user.status, 201, "{}", admin_user.text);
    let admin_id = created(&admin_user);
    let admin_role = world
        .admin(Method::GET, "/roles/admin", Value::Null)
        .await
        .body;
    let promote = world
        .admin(
            Method::POST,
            &format!("/users/{admin_id}/role-mappings/realm"),
            json!([admin_role]),
        )
        .await;
    assert_eq!(promote.status, 204, "{}", promote.text);

    let member_user = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "plain-member",
                "email": "member-before@example.com",
                "emailVerified": true,
                "enabled": true
            }),
        )
        .await;
    assert_eq!(member_user.status, 201, "{}", member_user.text);
    let member_id = created(&member_user);

    let idp = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "up",
                "displayName": "Upstream OIDC",
                "providerId": "oidc",
                "enabled": true,
                "trustEmail": true,
                "config": {
                    "issuer": up.url(""),
                    "authorizationUrl": up.url("/authorize"),
                    "tokenUrl": up.url("/token"),
                    "jwksUrl": up.url("/jwks"),
                    "clientId": "up-client",
                    "clientSecret": "up-secret",
                    "syncMode": "FORCE"
                }
            }),
        )
        .await;
    assert_eq!(idp.status, 201, "{}", idp.text);

    let email_mapper = world
        .admin(
            Method::POST,
            "/identity-provider/instances/up/mappers",
            json!({
                "name": "email-override",
                "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                "config": { "claim": "alt_email", "user.attribute": "email" }
            }),
        )
        .await;
    assert_eq!(email_mapper.status, 201, "{}", email_mapper.text);

    // Sign in as the Role::Admin user with an upstream alt_email claim.
    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-admin-victim",
            "email": "admin-victim@example.com",
            "email_verified": true,
            "alt_email": "attacker@evil.example"
        }),
    )
    .await;

    let read_admin = world
        .admin(Method::GET, &format!("/users/{admin_id}"), Value::Null)
        .await;
    assert_eq!(read_admin.status, 200, "{}", read_admin.text);
    assert_eq!(read_admin.body["email"], "admin-victim@example.com");
    assert!(world
        .db
        .storage()
        .orgs
        .get_user_by_email("attacker@evil.example")
        .await
        .is_err());

    // A regular single-org Member user still receives the mapped email update.
    oidc_broker_login(
        &world,
        &up,
        &key,
        json!({
            "sub": "up-plain-member",
            "email": "member-before@example.com",
            "email_verified": true,
            "alt_email": "member-after@example.com"
        }),
    )
    .await;
    let read_member = world
        .admin(Method::GET, &format!("/users/{member_id}"), Value::Null)
        .await;
    assert_eq!(read_member.status, 200, "{}", read_member.text);
    assert_eq!(read_member.body["email"], "member-after@example.com");

    world.done().await;
}

async fn oidc_broker_login(world: &World, up: &TestHttps, key: &JwsSigningKey, extra: Value) {
    let browser = Browser::new(&world.app);
    let start = browser
        .get("/realms/acme/broker/up/login?return_to=/")
        .await;
    let redirect = start.location().expect("redirect to upstream authorize");
    let asked: HashMap<String, String> = query_params(&redirect).into_iter().collect();
    let state_param = asked.get("state").expect("state").clone();

    let mut claims = json!({
        "iss": up.url(""),
        "aud": "up-client",
        "iat": now(),
        "exp": now() + 300,
    });
    if let Some(nonce) = asked.get("nonce") {
        claims["nonce"] = json!(nonce);
    }
    for (k, v) in extra.as_object().unwrap() {
        claims[k] = v.clone();
    }
    let id_token = key.sign(&json!({ "kid": "k1" }), &claims).unwrap();
    up.set(
        "/token",
        Route::json(&json!({
            "access_token": "up-at",
            "token_type": "Bearer",
            "expires_in": 300,
            "id_token": id_token
        })),
    );

    let done = browser
        .get(&format!(
            "/realms/acme/broker/up/endpoint?code=up-code&state={state_param}"
        ))
        .await;
    assert_eq!(done.status, 303, "{}", done.body);
    assert_eq!(done.location().as_deref(), Some("/"));
}

async fn saml_broker_login(
    world: &World,
    key: &SamlXmlSigner,
    idp_entity: &str,
    email: &str,
    attributes: Vec<SamlAttribute>,
) {
    let browser = Browser::new(&world.app);
    let start = browser
        .get(&format!("/saml/{}/corp/login?return_to=/", world.owner.org))
        .await;
    let redirect = start.location().expect("redirect to SAML IdP");
    let query: HashMap<String, String> = query_params(&redirect).into_iter().collect();
    let saml_req = query.get("SAMLRequest").expect("SAMLRequest");
    let parsed = parse_authn_request_redirect(saml_req).unwrap();

    let sp_entity = world
        .app
        .url(&format!("/saml/{}/metadata", world.owner.org));
    let acs_path = format!("/saml/{}/corp/acs", world.owner.org);
    let acs_url = world.app.url(&acs_path);
    let saml_b64 = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: idp_entity,
            sp_entity_id: &sp_entity,
            acs_url: &acs_url,
            in_response_to: Some(&parsed.id),
            name_id: email,
            name_id_format: NAMEID_FORMAT_EMAIL,
            session_index: "_sess_1",
            email: Some(email),
            attributes: &attributes,
            sign_response: true,
            sign_assertion: true,
            now: Utc::now(),
            authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        key,
    )
    .unwrap()
    .base64;
    let done = browser
        .post_form(&acs_path, &[("SAMLResponse".into(), saml_b64)])
        .await;
    assert_eq!(done.status, 303, "{}", done.body);
}

async fn create_realm_role(world: &World, name: &str) {
    let resp = world
        .admin(Method::POST, "/roles", json!({ "name": name }))
        .await;
    assert_eq!(resp.status, 201, "{}", resp.text);
}

async fn create_group(world: &World, name: &str) -> String {
    let resp = world
        .admin(Method::POST, "/groups", json!({ "name": name }))
        .await;
    created(&resp)
}

async fn client_uuid_by_name(world: &World, client_id: &str) -> String {
    let resp = world
        .admin(
            Method::GET,
            &format!("/clients?clientId={client_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body[0]["id"].as_str().unwrap().to_string()
}

async fn find_user(world: &World, email: &str) -> Value {
    let resp = world
        .admin(
            Method::GET,
            &format!("/users?email={email}&exact=true"),
            Value::Null,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body
        .as_array()
        .unwrap()
        .first()
        .cloned()
        .expect("brokered user")
}

async fn user_realm_roles(world: &World, user_id: &str) -> Vec<String> {
    let resp = world
        .admin(
            Method::GET,
            &format!("/users/{user_id}/role-mappings/realm"),
            Value::Null,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str().map(str::to_string))
        .collect()
}

async fn user_client_roles(world: &World, user_id: &str, client_uuid: &str) -> Vec<String> {
    let resp = world
        .admin(
            Method::GET,
            &format!("/users/{user_id}/role-mappings/clients/{client_uuid}"),
            Value::Null,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str().map(str::to_string))
        .collect()
}

async fn user_groups(world: &World, user_id: &str) -> Vec<String> {
    let resp = world
        .admin(
            Method::GET,
            &format!("/users/{user_id}/groups"),
            Value::Null,
        )
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["id"].as_str().map(str::to_string))
        .collect()
}

async fn providers(world: &World) {
    let google = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "google",
                "providerId": "google",
                "enabled": true,
                "config": { "clientId": "g-cid", "clientSecret": "g-sec" }
            }),
        )
        .await;
    assert_eq!(google.status, 201, "{}", google.text);
    let alpha = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "alpha-oidc",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "issuer": "https://alpha.example.test",
                    "authorizationUrl": "https://alpha.example.test/authorize",
                    "tokenUrl": "https://alpha.example.test/token",
                    "jwksUrl": "https://alpha.example.test/jwks",
                    "clientId": "alpha-client",
                    "clientSecret": "alpha-secret"
                }
            }),
        )
        .await;
    assert_eq!(alpha.status, 201, "{}", alpha.text);
}

async fn catalog(world: &World) {
    let missing = world
        .admin(
            Method::GET,
            "/identity-provider/instances/missing/mapper-types",
            Value::Null,
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    let types = world
        .admin(
            Method::GET,
            "/identity-provider/instances/google/mapper-types",
            Value::Null,
        )
        .await;
    assert_eq!(types.status, 200, "{}", types.text);
    let map = types.body.as_object().unwrap();
    assert_eq!(map.len(), KINDS.len());
    for kind in KINDS {
        assert!(map.contains_key(kind), "{kind}");
        assert!(map[kind].get("properties").is_none(), "{kind}");
    }
    assert_eq!(
        map["oidc-user-attribute-idp-mapper"]["name"],
        "Attribute Importer"
    );
    let listed = world
        .admin(
            Method::GET,
            "/identity-provider/instances/missing/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(listed.status, 404, "{}", listed.text);
}

async fn round_trip(world: &World) -> String {
    let made = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "email",
                "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                "config": { "claim": "email", "user.attribute": "email" }
            }),
        )
        .await;
    let id = created(&made);
    assert!(made
        .header("location")
        .unwrap()
        .ends_with(&format!("/mappers/{id}")));
    assert_eq!(made.body["identityProviderAlias"], "google");
    assert_eq!(made.body["config"]["claim"], "email");
    let one = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(one.status, 200, "{}", one.text);
    assert_eq!(one.body["name"], "email");
    let titled = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "Email",
                "identityProviderAlias": "GOOGLE",
                "identityProviderMapper": "saml-role-idp-mapper"
            }),
        )
        .await;
    assert_eq!(titled.status, 201, "{}", titled.text);
    assert_eq!(titled.body["identityProviderAlias"], "google");
    assert_eq!(titled.body["config"], json!({}));
    let listed = world
        .admin(
            Method::GET,
            "/identity-provider/instances/google/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(listed.body.as_array().unwrap().len(), 2, "{}", listed.text);
    let updated = world
        .admin(
            Method::PUT,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            json!({ "name": "mail", "config": { "claim": "mail" } }),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let read = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(read.body["name"], "mail");
    assert_eq!(read.body["config"]["claim"], "mail");
    let removed = world
        .admin(
            Method::DELETE,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let gone = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(gone.status, 404, "{}", gone.text);
    id
}

async fn rejected(world: &World, removed: &str) {
    let duplicate = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "Email", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    assert_eq!(duplicate.status, 409, "{}", duplicate.text);
    let bad_sync = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "bad-sync",
                "identityProviderMapper": "oidc-role-idp-mapper",
                "config": { "syncMode": "BOGUS" }
            }),
        )
        .await;
    assert_eq!(bad_sync.status, 400, "{}", bad_sync.text);
    let elsewhere = world
        .admin(
            Method::POST,
            "/identity-provider/instances/alpha-oidc/mappers",
            json!({ "name": "Email", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    let other = created(&elsewhere);
    let crossed = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{other}"),
            Value::Null,
        )
        .await;
    assert_eq!(crossed.status, 404, "{}", crossed.text);
    let unknown = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "nope", "identityProviderMapper": "nope" }),
        )
        .await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    let empty = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    assert_eq!(empty.status, 400, "{}", empty.text);
    let mismatched = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "elsewhere",
                "identityProviderAlias": "alpha-oidc",
                "identityProviderMapper": "oidc-role-idp-mapper"
            }),
        )
        .await;
    assert_eq!(mismatched.status, 400, "{}", mismatched.text);
    let stale = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{removed}"),
            Value::Null,
        )
        .await;
    assert_eq!(stale.status, 404, "{}", stale.text);
}

async fn hidden(world: &World) {
    let realm = world.realm().await;
    assert!(realm.get("_hkIdpMappers").is_none());
    let exported = world
        .admin(Method::POST, "/partial-export", json!({}))
        .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    assert!(
        exported.body.get("_hkIdpMappers").is_none(),
        "{}",
        exported.text
    );
}

fn created(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.header("location")
        .expect("location")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}
