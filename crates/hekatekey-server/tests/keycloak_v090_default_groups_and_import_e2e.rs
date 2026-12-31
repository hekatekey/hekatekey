//! End-to-end tests for Track B1 (`v0.9.0` final `admin-api.md` P0 sprint):
//! - `/default-groups` CRUD, realm representation round-trip, `PUT /admin/realms/{realm}` sync,
//!   subtree deletion pruning, admin-grant guard, and auto-enrollment on `POST /users` &
//!   self-registration.
//! - `POST /admin/realms` (`importRealm`) full P0 parity: `defaultGroups`, `defaultRole`
//!   composites, `identityProviders` + `identityProviderMappers`, `organizations`,
//!   `localizationTexts`, custom `authenticationFlows` + `authenticatorConfig` + flow bindings
//!   (plus fail-closed X.509/cycle/built-in refusals), events config, WebAuthn passkeys &
//!   recovery codes, and user `clientConsents`.
//! - CLI `import-keycloak` (`plan_import` + `KeycloakImporter`) full L40/L41/L11/L12 parity:
//!   disabled clients, `client-secret-jwt` (sealed under KEK / refused without KEK), Device &
//!   CIBA grants, realm document visibility in Admin API, `defaultGroups`, `defaultRole`
//!   composites, `identityProviderMappers`, `organizations`, custom flows, and `clientConsents`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use axum::http::StatusCode;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::oauth_client::RegistrationPolicy;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_identity::webauthn::{encode_cose_public_key, CosePublicKey};
use hekatekey_server::testing::oidc::{Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, world_with};
use hekatekey_server::testing::scim::send as raw_send;
use hekatekey_server::testing::App;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

async fn send(
    app: &App,
    req_spec: (&str, String, &reqwest::Client, Option<Value>),
) -> (StatusCode, Value) {
    let (method, path, client, body) = req_spec;
    let url = app.url(&path);
    let mut builder = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
        "PUT" => client.put(url),
        "DELETE" => client.delete(url),
        other => panic!("unsupported method {other}"),
    };
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let resp = raw_send(builder).await;
    let status = StatusCode::from_u16(resp.status).unwrap();
    (status, resp.body)
}

fn bearer<'a>(
    method: &'a str,
    path: &str,
    client: &'a reqwest::Client,
    body: Option<Value>,
) -> (&'a str, String, &'a reqwest::Client, Option<Value>) {
    (method, path.to_string(), client, body)
}

fn test_passkey_credential() -> Value {
    let pubkey = encode_cose_public_key(&CosePublicKey::Es256 {
        x: [0x11; 32],
        y: [0x22; 32],
    });
    let cred_id = URL_SAFE_NO_PAD.encode([0xAA; 16]);
    json!({
        "type": "webauthn",
        "userLabel": "Imported YubiKey",
        "credentialData": json!({
            "aaguid": "00000000-0000-0000-0000-000000000000",
            "credentialId": cred_id,
            "counter": 3,
            "credentialPublicKey": STANDARD.encode(&pubkey),
            "attestationStatementFormat": "none"
        }).to_string(),
        "secretData": "{}"
    })
}

fn test_recovery_codes_credential() -> Value {
    let hash = STANDARD.encode(Sha512::digest(b"ABCD-EFGH-1234"));
    json!({
        "type": "recovery-authn-codes",
        "userLabel": "Backup codes",
        "credentialData": json!({
            "algorithm": "SHA-512",
            "hashIterations": 1,
            "numberOfCodes": 1
        }).to_string(),
        "secretData": json!({
            "codes": [{ "number": 1, "encodedHashedValue": hash }]
        }).to_string()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn default_groups_crud_put_realm_sync_auto_enroll_and_deletion_pruning() {
    let Some(world) = world("kc_default_groups").await else {
        return;
    };
    let app = &world.app;
    let tok = &world.owner.api;
    let realm = "acme";

    // 1. Initially empty.
    let (status, list) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/default-groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, json!([]));

    // 2. Non-existent group -> 404.
    let fake_id = uuid::Uuid::now_v7();
    let (status, _) = send(
        app,
        bearer(
            "PUT",
            &format!("/admin/realms/{realm}/default-groups/{fake_id}"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. Create two groups: `/employees` and `/contractors`.
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups"),
            tok,
            Some(json!({ "name": "employees" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups"),
            tok,
            Some(json!({ "name": "contractors" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, all_groups) = send(
        app,
        bearer("GET", &format!("/admin/realms/{realm}/groups"), tok, None),
    )
    .await;
    let emp_id = all_groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "employees")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let con_id = all_groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "contractors")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Add `/employees` to default groups (idempotent).
    for _ in 0..2 {
        let (status, _) = send(
            app,
            bearer(
                "PUT",
                &format!("/admin/realms/{realm}/default-groups/{emp_id}"),
                tok,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    let (status, list) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/default-groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        list,
        json!([{ "id": emp_id, "name": "employees", "path": "/employees" }])
    );

    // 5. GET /admin/realms/{realm} exposes `defaultGroups`.
    let (status, realm_rep) = send(
        app,
        bearer("GET", &format!("/admin/realms/{realm}"), tok, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(realm_rep["defaultGroups"], json!(["/employees"]));

    // 6. Creating a user via POST /users automatically enrolls them in `/employees`.
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/users"),
            tok,
            Some(json!({
                "username": "alice-dg",
                "email": "alice-dg@defaultgroups.test",
                "enabled": true
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, users) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/users?username=alice-dg&exact=true"),
            tok,
            None,
        ),
    )
    .await;
    let alice_id = users[0]["id"].as_str().unwrap();
    let (status, alice_groups) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/users/{alice_id}/groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alice_groups.as_array().unwrap().len(), 1);
    assert_eq!(alice_groups[0]["path"], "/employees");

    // 7. Self-registration also auto-enrolls into `/employees`.
    let (status, _) = send(
        app,
        bearer(
            "PUT",
            &format!("/admin/realms/{realm}"),
            tok,
            Some(json!({
                "registrationAllowed": true,
                "eventsEnabled": true,
                "adminEventsEnabled": true,
                "adminEventsDetailsEnabled": true,
                "eventsListeners": ["jboss-logging", "audit-sink"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Verify events config updated by PUT /admin/realms/{realm}.
    let (status, events_cfg) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/events/config"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events_cfg["eventsEnabled"], true);
    assert_eq!(events_cfg["adminEventsEnabled"], true);
    assert_eq!(events_cfg["adminEventsDetailsEnabled"], true);
    assert_eq!(
        events_cfg["eventsListeners"],
        json!(["jboss-logging", "audit-sink"])
    );

    // Create a public client so we can run hosted self-registration.
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/clients"),
            tok,
            Some(json!({
                "clientId": "reg-app",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": ["https://reg-app.example.test/cb"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let browser = Browser::new(app);
    let auth_url = Authorize::new("reg-app", "https://reg-app.example.test/cb")
        .set("scope", "openid profile email")
        .set("prompt", "create")
        .url(&app.url(&format!("/realms/{realm}/protocol/openid-connect/auth")))
        .replace("/oauth/authorize?", "?");
    let reg_page = browser.open(&auth_url).await.page();
    let _after = browser
        .submit(
            &reg_page,
            &[
                ("username", "selfreg-dg"),
                ("email", "selfreg-dg@defaultgroups.test"),
                ("password", PASSWORD),
                ("password-confirm", PASSWORD),
            ],
            None,
        )
        .await;

    let (_, selfreg_users) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/users?username=selfreg-dg&exact=true"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(
        selfreg_users.as_array().map(Vec::len),
        Some(1),
        "self-registered user must exist: {selfreg_users}"
    );
    let selfreg_id = selfreg_users[0]["id"].as_str().unwrap();
    let (_, selfreg_groups) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/users/{selfreg_id}/groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(selfreg_groups.as_array().unwrap().len(), 1);
    assert_eq!(selfreg_groups[0]["path"], "/employees");

    // 8. PUT /admin/realms/{realm} rejects unknown defaultGroups path BEFORE mutating!
    let (status, _) = send(
        app,
        bearer(
            "PUT",
            &format!("/admin/realms/{realm}"),
            tok,
            Some(json!({
                "displayName": "Should Not Change",
                "defaultGroups": ["/does-not-exist"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, realm_after_bad) = send(
        app,
        bearer("GET", &format!("/admin/realms/{realm}"), tok, None),
    )
    .await;
    assert_ne!(realm_after_bad["displayName"], "Should Not Change");
    assert_eq!(realm_after_bad["defaultGroups"], json!(["/employees"]));

    // 9. PUT /admin/realms/{realm} syncs valid defaultGroups.
    let (status, _) = send(
        app,
        bearer(
            "PUT",
            &format!("/admin/realms/{realm}"),
            tok,
            Some(json!({ "defaultGroups": ["/contractors"] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/default-groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(
        list,
        json!([{ "id": con_id, "name": "contractors", "path": "/contractors" }])
    );

    // 10. Deleting `/contractors` prunes it from `/default-groups` automatically.
    let (status, _) = send(
        app,
        bearer(
            "DELETE",
            &format!("/admin/realms/{realm}/groups/{con_id}"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/default-groups"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(list, json!([]));

    // 11. DELETE /default-groups/{groupId} is idempotent (204).
    let (status, _) = send(
        app,
        bearer(
            "DELETE",
            &format!("/admin/realms/{realm}/default-groups/{con_id}"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn post_admin_realms_imports_all_p0_entities_and_refuses_unsafe_flows_and_bad_refs() {
    let Some(world) = world_with(
        "kc_import_realm_p0",
        json!({
            "deviceAuthorization": { "enabled": true },
            "ciba": { "enabled": true }
        }),
    )
    .await
    else {
        return;
    };
    let app = &world.app;
    let tok = &world.owner.api;

    // 1. Fail-closed refusals on POST /admin/realms:
    // (a) combined REQUIRED X.509 + REQUIRED password flow -> 400
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-x509-realm",
                "enabled": true,
                "browserFlow": "x509-plus-pw",
                "authenticationFlows": [{
                    "alias": "x509-plus-pw",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // (a2) combined REQUIRED X.509 + REQUIRED passkey flow -> 400
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-x509-pk-realm",
                "enabled": true,
                "browserFlow": "x509-plus-pk",
                "authenticationFlows": [{
                    "alias": "x509-plus-pk",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "auth-x509-client-username-form", "requirement": "REQUIRED", "priority": 10 },
                        { "authenticator": "webauthn-authenticator-passwordless", "requirement": "REQUIRED", "priority": 20 }
                    ]
                }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // (a3) CONDITIONAL X.509 flow -> 400
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-x509-cond-realm",
                "enabled": true,
                "browserFlow": "x509-cond",
                "authenticationFlows": [{
                    "alias": "x509-cond",
                    "providerId": "basic-flow",
                    "topLevel": true,
                    "authenticationExecutions": [
                        { "authenticator": "auth-x509-client-username-form", "requirement": "CONDITIONAL", "priority": 10 }
                    ]
                }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // (a4) realm-management role in defaultRole.composites -> 400
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-default-role-rm",
                "enabled": true,
                "defaultRole": {
                    "name": "default-roles-bad-default-role-rm",
                    "composite": true,
                    "composites": {
                        "client": {
                            "realm-management": ["view-users"]
                        }
                    }
                }
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // (b) cyclic subflow -> 400
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-cycle-realm",
                "enabled": true,
                "authenticationFlows": [
                    {
                        "alias": "sub-a",
                        "topLevel": false,
                        "authenticationExecutions": [
                            { "authenticatorFlow": true, "flowAlias": "sub-b", "requirement": "REQUIRED" }
                        ]
                    },
                    {
                        "alias": "sub-b",
                        "topLevel": false,
                        "authenticationExecutions": [
                            { "authenticatorFlow": true, "flowAlias": "sub-a", "requirement": "REQUIRED" }
                        ]
                    }
                ]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // (c) unknown defaultGroups path -> 400
    let (status, _) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-dg-realm",
                "enabled": true,
                "defaultGroups": ["/missing"]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // (d) clientConsents referencing unknown client -> 400
    let (status, _) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": "bad-consent-realm",
                "enabled": true,
                "users": [{
                    "username": "bob",
                    "email": "bob@badconsent.test",
                    "enabled": true,
                    "clientConsents": [{
                        "clientId": "nonexistent",
                        "grantedClientScopes": ["openid"]
                    }]
                }]
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. Full atomic POST /admin/realms with ALL Track B1 P0 entities!
    let full_realm = "v090-full-import";
    let (status, body) = send(
        app,
        bearer(
            "POST",
            "/admin/realms",
            tok,
            Some(json!({
                "realm": full_realm,
                "displayName": "V090 Full Import",
                "enabled": true,
                "loginTheme": "corporate",
                "eventsEnabled": true,
                "adminEventsEnabled": true,
                "adminEventsDetailsEnabled": true,
                "eventsListeners": ["jboss-logging", "webhook"],
                "localizationTexts": {
                    "pt-BR": { "welcomeTitle": "Bem-vindo" }
                },
                "browserFlow": "custom-browser",
                "resetCredentialsFlow": "custom-reset",
                "authenticatorConfig": [{
                    "alias": "x509-email-cfg",
                    "config": {
                        "x509-cert-auth.mapping-source-selection": "Match Subject's e-mail",
                        "x509-cert-auth.mapper-selection": "Username or Email"
                    }
                }],
                "authenticationFlows": [
                    {
                        "alias": "custom-browser",
                        "description": "Custom X.509 or password browser flow",
                        "providerId": "basic-flow",
                        "topLevel": true,
                        "authenticationExecutions": [
                            {
                                "authenticator": "auth-x509-client-username-form",
                                "authenticatorConfig": "x509-email-cfg",
                                "requirement": "ALTERNATIVE",
                                "priority": 10
                            },
                            {
                                "authenticatorFlow": true,
                                "flowAlias": "custom-browser-forms",
                                "requirement": "ALTERNATIVE",
                                "priority": 20
                            }
                        ]
                    },
                    {
                        "alias": "custom-browser-forms",
                        "providerId": "basic-flow",
                        "topLevel": false,
                        "authenticationExecutions": [
                            {
                                "authenticator": "auth-username-password-form",
                                "requirement": "REQUIRED",
                                "priority": 10
                            }
                        ]
                    },
                    {
                        "alias": "custom-reset",
                        "providerId": "basic-flow",
                        "topLevel": true,
                        "authenticationExecutions": [
                            { "authenticator": "reset-credentials-choose-user", "requirement": "REQUIRED", "priority": 10 },
                            { "authenticator": "reset-credential-email", "requirement": "REQUIRED", "priority": 20 },
                            { "authenticator": "reset-password", "requirement": "REQUIRED", "priority": 30 }
                        ]
                    }
                ],
                "clients": [
                    {
                        "clientId": "shop",
                        "publicClient": false,
                        "clientAuthenticatorType": "client-secret-jwt",
                        "secret": "super-secret-jwt-value-for-testing-1234",
                        "enabled": false,
                        "standardFlowEnabled": true,
                        "redirectUris": ["https://shop.v090.test/cb"],
                        "attributes": {
                            "oauth2.device.authorization.grant.enabled": "true",
                            "oidc.ciba.grant.enabled": "true",
                            "ciba.backchannel.token.delivery.mode": "poll"
                        }
                    }
                ],
                "roles": {
                    "realm": [
                        { "name": "member-extra" }
                    ],
                    "client": {
                        "shop": [
                            { "name": "shop-reader" }
                        ]
                    }
                },
                "defaultRole": {
                    "name": "default-roles-v090-full-import",
                    "composite": true,
                    "composites": {
                        "realm": ["offline_access", "uma_authorization", "member-extra"],
                        "client": {
                            "shop": ["shop-reader"]
                        }
                    }
                },
                "groups": [
                    { "name": "staff", "path": "/staff" }
                ],
                "defaultGroups": ["/staff"],
                "identityProviders": [
                    {
                        "alias": "corp-oidc",
                        "providerId": "oidc",
                        "enabled": true,
                        "config": {
                            "issuer": "https://idp.v090.test",
                            "authorizationUrl": "https://idp.v090.test/auth",
                            "tokenUrl": "https://idp.v090.test/token",
                            "jwksUrl": "https://idp.v090.test/jwks",
                            "clientId": "hk-client",
                            "clientSecret": "hk-secret"
                        }
                    }
                ],
                "identityProviderMappers": [
                    {
                        "name": "dept-attr",
                        "identityProviderAlias": "corp-oidc",
                        "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                        "config": {
                            "claim": "dept",
                            "user.attribute": "department",
                            "syncMode": "INHERIT"
                        }
                    }
                ],
                "organizations": [
                    {
                        "name": "Partner Corp",
                        "alias": "partner-corp",
                        "enabled": true,
                        "domains": [{ "name": "partner.v090.test", "verified": true }],
                        "members": [{ "username": "diana" }],
                        "identityProviders": [{ "alias": "corp-oidc" }]
                    }
                ],
                "users": [
                    {
                        "username": "diana",
                        "email": "diana@v090.test",
                        "emailVerified": true,
                        "enabled": true,
                        "credentials": [
                            test_passkey_credential(),
                            test_recovery_codes_credential()
                        ],
                        "clientConsents": [
                            {
                                "clientId": "shop",
                                "grantedClientScopes": ["openid", "profile", "email"]
                            }
                        ]
                    }
                ]
            })),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "POST /admin/realms failed: {body}"
    );

    // Verify realm representation & events config & localization & defaultGroups.
    let (status, rep) = send(
        app,
        bearer("GET", &format!("/admin/realms/{full_realm}"), tok, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rep["loginTheme"], "corporate");
    assert_eq!(rep["browserFlow"], "custom-browser");
    assert_eq!(rep["resetCredentialsFlow"], "custom-reset");
    assert_eq!(rep["defaultGroups"], json!(["/staff"]));

    let (status, ev_cfg) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/events/config"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_cfg["eventsEnabled"], true);
    assert_eq!(ev_cfg["adminEventsEnabled"], true);
    assert_eq!(ev_cfg["adminEventsDetailsEnabled"], true);
    assert_eq!(
        ev_cfg["eventsListeners"],
        json!(["jboss-logging", "webhook"])
    );

    let (status, loc) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/localization/pt-BR"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(loc["welcomeTitle"], "Bem-vindo");

    // Verify defaultRole composites (both realm role `member-extra` and client role `shop-reader`).
    let (status, composites) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/roles/default-roles-{full_realm}/composites"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "composites: {composites}");
    let comp_names: Vec<&str> = composites
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(comp_names.contains(&"member-extra"), "{comp_names:?}");
    assert!(comp_names.contains(&"shop-reader"), "{comp_names:?}");

    // Verify custom authentication flows visible via Admin API.
    let (status, flows) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/authentication/flows"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        flows
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["alias"] == "custom-browser"),
        "flows: {flows}"
    );

    // Verify IdP mappers visible via Admin API.
    let (status, idp_mappers) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/identity-provider/instances/corp-oidc/mappers"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(idp_mappers.as_array().unwrap().len(), 1);
    assert_eq!(idp_mappers[0]["name"], "dept-attr");

    // Verify organizations visible via Admin API with Diana as member.
    let (status, orgs) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/organizations"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(orgs.as_array().unwrap().len(), 1);
    assert_eq!(orgs[0]["alias"], "partner-corp");

    // Verify Diana's WebAuthn passkey, recovery codes, and clientConsents!
    let (_, users) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/users?username=diana&exact=true"),
            tok,
            None,
        ),
    )
    .await;
    let diana_id = users[0]["id"].as_str().unwrap();

    let (status, creds) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/users/{diana_id}/credentials"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cred_types: Vec<&str> = creds
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["type"].as_str())
        .collect();
    assert!(cred_types.contains(&"webauthn"), "{cred_types:?}");
    assert!(
        cred_types.contains(&"recovery-authn-codes"),
        "{cred_types:?}"
    );

    let (status, consents) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{full_realm}/users/{diana_id}/consents"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "consents: {consents}");
    assert_eq!(consents.as_array().unwrap().len(), 1);
    assert_eq!(consents[0]["clientId"], "shop");
    let granted: Vec<&str> = consents[0]["grantedClientScopes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(granted.contains(&"openid") && granted.contains(&"profile"));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_realm_import_persists_disabled_client_secret_jwt_device_ciba_and_realm_document() {
    let Some(world) = world("kc_cli_l40_l41").await else {
        return;
    };
    let app = &world.app;
    let tok = &world.owner.api;
    let importer = app
        .state
        .storage()
        .keycloak_importer
        .as_deref()
        .expect("keycloak importer");
    let mut policy = RegistrationPolicy::default();
    policy
        .grant_types
        .push(hekatekey_identity::device::GRANT_DEVICE_CODE.to_string());
    policy
        .grant_types
        .push(hekatekey_identity::backchannel::GRANT_CIBA.to_string());

    let cli_realm = "cli-v090-realm";
    let export_json = json!({
        "realm": cli_realm,
        "displayName": "CLI V090 Realm",
        "enabled": true,
        "loginTheme": "cli-theme",
        "eventsEnabled": true,
        "adminEventsEnabled": true,
        "adminEventsDetailsEnabled": true,
        "eventsListeners": ["jboss-logging", "cli-sink"],
        "webAuthnPolicyRpEntityName": "CLI RP",
        "localizationTexts": {
            "en": { "loginTitle": "CLI Login" }
        },
        "browserFlow": "cli-browser",
        "authenticationFlows": [
            {
                "alias": "cli-browser",
                "providerId": "basic-flow",
                "topLevel": true,
                "authenticationExecutions": [
                    { "authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10 }
                ]
            }
        ],
        "clients": [
            {
                "clientId": "disabled-jwt-app",
                "enabled": false,
                "publicClient": false,
                "clientAuthenticatorType": "client-secret-jwt",
                "secret": "cli-jwt-secret-0123456789abcdef",
                "standardFlowEnabled": true,
                "redirectUris": ["https://jwt-app.cli.test/cb"],
                "attributes": {
                    "token.endpoint.auth.signing.alg": "HS256",
                    "oauth2.device.authorization.grant.enabled": "true",
                    "oidc.ciba.grant.enabled": "true",
                    "ciba.backchannel.token.delivery.mode": "poll"
                }
            }
        ],
        "roles": {
            "realm": [{ "name": "cli-default-extra" }]
        },
        "defaultRole": {
            "name": "default-roles-cli-v090-realm",
            "composites": {
                "realm": ["cli-default-extra"]
            }
        },
        "groups": [
            { "name": "cli-team", "path": "/cli-team" }
        ],
        "defaultGroups": ["/cli-team"],
        "organizations": [
            {
                "name": "CLI Partner",
                "alias": "cli-partner",
                "enabled": true,
                "domains": [{ "name": "partner.cli.test", "verified": true }],
                "members": [{ "username": "eve" }]
            }
        ],
        "users": [
            {
                "username": "eve",
                "email": "eve@cli.test",
                "enabled": true,
                "emailVerified": true,
                "clientConsents": [
                    {
                        "clientId": "disabled-jwt-app",
                        "grantedClientScopes": ["openid", "email"]
                    }
                ]
            }
        ]
    });

    let export = parse_realm_export(export_json.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &ImportOptions::default(), &mut || {
        "generated-secret".to_string()
    });
    assert!(!plan.is_blocked(), "plan blocked: {:?}", plan.findings);

    // 1. Without KEK, `client-secret-jwt` is skipped fail-closed (never stored unsealed).
    let no_kek_run = ImportRun::new(TotpSeeds::AsTheyCame);
    let summary_no_kek = importer.import(&plan, &policy, &no_kek_run).await.unwrap();
    assert_eq!(summary_no_kek.clients_created, 0);
    assert!(
        summary_no_kek
            .findings
            .iter()
            .any(|f| f.message.contains("client_secret_jwt")
                || f.message.contains("client-secret-jwt")),
        "{:?}",
        summary_no_kek.findings
    );

    // 2. Re-run with KEK: client is created disabled, sealed for `client_secret_jwt`,
    //    with Device + CIBA grants, AND realm document + extras are all visible in Admin API!
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[0x55; 32]).unwrap());
    let mut with_kek = ImportRun::new(TotpSeeds::AsTheyCame);
    with_kek.kek = Some(kek);
    let summary = importer.import(&plan, &policy, &with_kek).await.unwrap();
    assert_eq!(summary.clients_created, 1, "{:?}", summary.findings);

    // Verify Admin API visibility of realm document, events config, defaultGroups, flows, orgs!
    let (status, rep) = send(
        app,
        bearer("GET", &format!("/admin/realms/{cli_realm}"), tok, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rep["loginTheme"], "cli-theme");
    assert_eq!(rep["webAuthnPolicyRpEntityName"], "CLI RP");
    assert_eq!(rep["browserFlow"], "cli-browser");
    assert_eq!(rep["defaultGroups"], json!(["/cli-team"]));

    let (status, ev_cfg) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/events/config"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev_cfg["eventsEnabled"], true);
    assert_eq!(ev_cfg["adminEventsEnabled"], true);
    assert_eq!(
        ev_cfg["eventsListeners"],
        json!(["jboss-logging", "cli-sink"])
    );

    // Verify disabled client + client-secret-jwt + Device + CIBA attributes!
    let (status, clients) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/clients?clientId=disabled-jwt-app"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let c = &clients[0];
    assert_eq!(c["enabled"], false);
    assert_eq!(c["clientAuthenticatorType"], "client-secret-jwt");
    assert_eq!(
        c["attributes"]["oauth2.device.authorization.grant.enabled"],
        "true"
    );
    assert_eq!(c["attributes"]["oidc.ciba.grant.enabled"], "true");
    assert_eq!(
        c["attributes"]["ciba.backchannel.token.delivery.mode"],
        "poll"
    );

    // Verify defaultRole composite, organizations, and Eve's consent!
    let (_, composites) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/roles/default-roles-{cli_realm}/composites"),
            tok,
            None,
        ),
    )
    .await;
    assert!(
        composites
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "cli-default-extra"),
        "{composites}"
    );

    let (_, orgs) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/organizations"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(orgs.as_array().unwrap().len(), 1);
    assert_eq!(orgs[0]["alias"], "cli-partner");

    let (_, users) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/users?username=eve&exact=true"),
            tok,
            None,
        ),
    )
    .await;
    let eve_id = users[0]["id"].as_str().unwrap();
    let (_, consents) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{cli_realm}/users/{eve_id}/consents"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(consents.as_array().unwrap().len(), 1);
    assert_eq!(consents[0]["clientId"], "disabled-jwt-app");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_groups_enforce_vouching_on_post_marking_role_grant_and_move() {
    let Some(world) = world("kc_dg_vouching").await else {
        return;
    };
    let app = &world.app;
    let tok = &world.owner.api;
    let realm = "acme";

    // Create a service account client holding `realm-management/realm-admin`
    // (a limited caller: passes `check_grants` for all realm-management roles
    // but fails `check_vouching`).
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/clients"),
            tok,
            Some(json!({
                "clientId": "limited-sa",
                "secret": "test-limited-sa-secret",
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, sa_clients) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/clients?clientId=limited-sa"),
            tok,
            None,
        ),
    )
    .await;
    let sa_client_id = sa_clients[0]["id"].as_str().unwrap();
    let (_, sa_user) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/clients/{sa_client_id}/service-account-user"),
            tok,
            None,
        ),
    )
    .await;
    let sa_user_id = sa_user["id"].as_str().unwrap();

    let (_, rm_clients) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/clients?clientId=realm-management"),
            tok,
            None,
        ),
    )
    .await;
    let rm_id = rm_clients[0]["id"].as_str().unwrap();
    let (_, rm_admin_role) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/clients/{rm_id}/roles/realm-admin"),
            tok,
            None,
        ),
    )
    .await;
    let (_, view_users_role) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/clients/{rm_id}/roles/view-users"),
            tok,
            None,
        ),
    )
    .await;
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/users/{sa_user_id}/role-mappings/clients/{rm_id}"),
            tok,
            Some(json!([rm_admin_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Mint an access token for `limited-sa`.
    let token_resp = raw_send(
        reqwest::Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth("limited-sa", Some("test-limited-sa-secret"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(token_resp.status, 200, "{}", token_resp.text);
    let limited_token = token_resp.body["access_token"].as_str().unwrap();
    let limited = hekatekey_server::testing::scim::bearer(limited_token);

    // Create `/plain`, `/parent` -> `/parent/child`, and privileged `/priv` (holding `view-users`).
    for name in ["plain", "parent", "priv"] {
        let (status, _) = send(
            app,
            bearer(
                "POST",
                &format!("/admin/realms/{realm}/groups"),
                tok,
                Some(json!({ "name": name })),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (_, all_groups) = send(
        app,
        bearer("GET", &format!("/admin/realms/{realm}/groups"), tok, None),
    )
    .await;
    let gid_of = |name: &str| {
        all_groups
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let plain_id = gid_of("plain");
    let parent_id = gid_of("parent");
    let priv_id = gid_of("priv");

    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{parent_id}/children"),
            tok,
            Some(json!({ "name": "child" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, children) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/groups/{parent_id}/children"),
            tok,
            None,
        ),
    )
    .await;
    let child_id = children[0]["id"].as_str().unwrap().to_string();

    // Operator grants `view-users` to `/priv`.
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{priv_id}/role-mappings/clients/{rm_id}"),
            tok,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Limited admin marks empty `/plain` and `/parent/child` as default groups -> allowed (204).
    for id in [&plain_id, &child_id] {
        let (status, _) = send(
            app,
            bearer(
                "PUT",
                &format!("/admin/realms/{realm}/default-groups/{id}"),
                &limited,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    // (a) Limited admin CANNOT add `view-users` directly to default group `/plain` -> 403!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{plain_id}/role-mappings/clients/{rm_id}"),
            &limited,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (b) Limited admin CANNOT add `view-users` to ancestor `/parent` of default group `/parent/child` -> 403!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{parent_id}/role-mappings/clients/{rm_id}"),
            &limited,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (c) Limited admin CANNOT move default group `/plain` under privileged `/priv` -> 403!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{priv_id}/children"),
            &limited,
            Some(json!({ "id": plain_id, "name": "plain" })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (d) Limited admin CANNOT mark already-privileged `/priv` as a default group -> 403!
    let (status, _) = send(
        app,
        bearer(
            "PUT",
            &format!("/admin/realms/{realm}/default-groups/{priv_id}"),
            &limited,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (e) Limited admin CANNOT add `view-users` as a composite of `default-roles-{realm}` -> 403!
    let (status, default_role) = send(
        app,
        bearer(
            "GET",
            &format!("/admin/realms/{realm}/roles/default-roles-{realm}"),
            tok,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{default_role}");
    let default_role_id = default_role["id"].as_str().unwrap();

    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{default_role_id}/composites"),
            &limited,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (f) Limited admin CANNOT escalate via transitive composite closure of `default-roles-{realm}`:
    //     default-roles-{realm} -> chain-a -> chain-b, then adding view-users to chain-b -> 403!
    for rname in ["chain-a", "chain-b", "grp-a", "grp-b"] {
        let (status, _) = send(
            app,
            bearer(
                "POST",
                &format!("/admin/realms/{realm}/roles"),
                tok,
                Some(json!({ "name": rname })),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let fetch_role = |name: &str| {
        let name = name.to_string();
        async move {
            let (status, body) = send(
                app,
                bearer(
                    "GET",
                    &format!("/admin/realms/{realm}/roles/{name}"),
                    tok,
                    None,
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let chain_a = fetch_role("chain-a").await;
    let chain_b = fetch_role("chain-b").await;
    let grp_a = fetch_role("grp-a").await;
    let grp_b = fetch_role("grp-b").await;
    let chain_a_id = chain_a["id"].as_str().unwrap();
    let chain_b_id = chain_b["id"].as_str().unwrap();
    let grp_a_id = grp_a["id"].as_str().unwrap();
    let grp_b_id = grp_b["id"].as_str().unwrap();

    // Link default-roles-{realm} -> chain-a -> chain-b.
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{default_role_id}/composites"),
            tok,
            Some(json!([chain_a])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{chain_a_id}/composites"),
            tok,
            Some(json!([chain_b])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Limited admin attempts to add view-users to transitive child `chain-b` -> 403!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{chain_b_id}/composites"),
            &limited,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (g) Link grp-a -> grp-b and map grp-a to default group `/plain`;
    //     limited admin attempts to add view-users to transitive child `grp-b` -> 403!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{grp_a_id}/composites"),
            tok,
            Some(json!([grp_b])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/groups/{plain_id}/role-mappings/realm"),
            tok,
            Some(json!([grp_a])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{grp_b_id}/composites"),
            &limited,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // (h) Full operator still succeeds adding composite onto default-roles-{realm} -> 204!
    let (status, _) = send(
        app,
        bearer(
            "POST",
            &format!("/admin/realms/{realm}/roles-by-id/{default_role_id}/composites"),
            tok,
            Some(json!([view_users_role])),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
