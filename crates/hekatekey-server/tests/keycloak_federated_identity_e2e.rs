//! End-to-end tests for the Keycloak Admin REST API federated identity
//! endpoints:
//! - `GET    /admin/realms/{realm}/users/{id}/federated-identity`
//! - `POST   /admin/realms/{realm}/users/{id}/federated-identity/{provider}`
//! - `DELETE /admin/realms/{realm}/users/{id}/federated-identity/{provider}`
//! - `GET    /admin/realms/{realm}/users/{id}/federated-identity-links`

use hekatekey_identity::broker::ProviderVersion;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

const PASS: &str = "Correct-Horse-Battery-99!";

async fn login_token(
    world: &hekatekey_server::testing::realm::World,
    email: &str,
    password: &str,
) -> String {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let logged_in = send(client.post(world.app.url("/auth/login")).json(&json!({
        "email": email,
        "password": password,
    })))
    .await;
    assert_eq!(logged_in.status, 200, "{}", logged_in.text);
    let token = send(client.post(world.app.url("/auth/token"))).await;
    assert_eq!(token.status, 200, "{}", token.text);
    token.body["access_token"].as_str().unwrap().to_string()
}

fn test_cert_b64() -> String {
    let cert = rcgen::generate_simple_self_signed(vec!["idp.example.test".into()]).unwrap();
    cert_pem_to_base64_body(&cert.cert.pem()).unwrap()
}

async fn create_user(
    world: &hekatekey_server::testing::realm::World,
    username: &str,
    email: &str,
) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "emailVerified": true,
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASS, "temporary": false }],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn create_oidc_provider(
    world: &hekatekey_server::testing::realm::World,
    alias: &str,
    provider_id: &str,
    display_name: &str,
    enabled: bool,
) {
    let mut config = json!({
        "clientId": format!("client-{alias}"),
        "clientSecret": "secret-123",
    });
    if provider_id == "oidc" {
        config["authorizationUrl"] = json!("https://idp.example.test/authorize");
        config["tokenUrl"] = json!("https://idp.example.test/token");
        config["jwksUrl"] = json!("https://idp.example.test/jwks");
        config["issuer"] = json!("https://idp.example.test");
    }
    let created = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": alias,
                "displayName": display_name,
                "providerId": provider_id,
                "enabled": enabled,
                "config": config,
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{alias}: {}", created.text);
}

async fn create_saml_provider(
    world: &hekatekey_server::testing::realm::World,
    alias: &str,
    display_name: &str,
    enabled: bool,
) {
    let created = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": alias,
                "displayName": display_name,
                "providerId": "saml",
                "enabled": enabled,
                "config": {
                    "idpEntityId": format!("https://saml.example.test/{alias}"),
                    "singleSignOnServiceUrl": format!("https://saml.example.test/{alias}/sso"),
                    "signingCertificate": test_cert_b64(),
                },
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{alias}: {}", created.text);
}

async fn service_account_token(
    world: &hekatekey_server::testing::realm::World,
    client_id: &str,
    secret: &str,
    realm_management_roles: &[&str],
) -> (String, String) {
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": client_id,
                "secret": secret,
                "standardFlowEnabled": false,
                "serviceAccountsEnabled": true,
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let sa = world
        .admin(
            Method::GET,
            &format!("/clients/{client_uuid}/service-account-user"),
            Value::Null,
        )
        .await;
    assert_eq!(sa.status, 200, "{}", sa.text);
    let sa_id = sa.body["id"].as_str().unwrap().to_string();

    if !realm_management_roles.is_empty() {
        let rm_list = world
            .admin(
                Method::GET,
                "/clients?clientId=realm-management",
                Value::Null,
            )
            .await;
        assert_eq!(rm_list.status, 200);
        let rm_id = rm_list.body[0]["id"].as_str().unwrap().to_string();
        let all_roles = world
            .admin(Method::GET, &format!("/clients/{rm_id}/roles"), Value::Null)
            .await;
        assert_eq!(all_roles.status, 200);
        let to_assign: Vec<Value> = all_roles
            .body
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| realm_management_roles.contains(&r["name"].as_str().unwrap_or_default()))
            .cloned()
            .collect();
        assert_eq!(to_assign.len(), realm_management_roles.len());
        let mapped = world
            .admin(
                Method::POST,
                &format!("/users/{sa_id}/role-mappings/clients/{rm_id}"),
                Value::Array(to_assign),
            )
            .await;
        assert_eq!(mapped.status, 204, "{}", mapped.text);
    }

    let token_res = world
        .token_as(
            Some((client_id, secret)),
            &[("grant_type", "client_credentials")],
        )
        .await;
    assert_eq!(token_res.status, 200, "{}", token_res.text);
    (
        token_res.body["access_token"].as_str().unwrap().to_string(),
        sa_id,
    )
}

async fn as_token(
    world: &hekatekey_server::testing::realm::World,
    token: &str,
    method: Method,
    path: &str,
    body: Value,
) -> Resp {
    let api = bearer(token);
    let url = world.app.url(&format!("/admin/realms/acme{path}"));
    let req = api.request(method, url);
    if body.is_null() {
        send(req).await
    } else {
        send(req.json(&body)).await
    }
}

#[tokio::test]
async fn federated_identity_crud_search_and_admin_events() {
    let Some(world) = world("kc_fed_id_crud").await else {
        return;
    };

    let alice = create_user(&world, "alice", "alice@example.com").await;
    let bob = create_user(&world, "bob", "bob@example.com").await;

    create_oidc_provider(&world, "corp-oidc", "oidc", "Corporate OIDC", true).await;
    create_oidc_provider(&world, "google", "google", "Google Workspace", true).await;
    create_oidc_provider(&world, "disabled-idp", "oidc", "Disabled IdP", false).await;
    create_saml_provider(&world, "okta-saml", "Okta SAML", true).await;

    // Initially no links; available links include only enabled providers.
    let initial = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(initial.status, 200);
    assert_eq!(initial.body, json!([]));

    let avail = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links?linked=false"),
            Value::Null,
        )
        .await;
    assert_eq!(avail.status, 200, "{}", avail.text);
    let aliases: Vec<&str> = avail
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["identityProvider"].as_str().unwrap())
        .collect();
    assert_eq!(aliases, vec!["corp-oidc", "google", "okta-saml"]);
    assert_eq!(avail.body[0]["providerId"], "oidc");
    assert_eq!(avail.body[0]["social"], false);
    assert_eq!(avail.body[1]["providerId"], "google");
    assert_eq!(avail.body[1]["social"], true);
    assert_eq!(avail.body[2]["providerId"], "saml");
    assert_eq!(avail.body[2]["social"], false);

    // Pre-link Alice to an OIDC provider and a SAML provider.
    let link_oidc = world
        .admin(
            Method::POST,
            &format!("/users/{alice}/federated-identity/corp-oidc"),
            json!({
                "identityProvider": "corp-oidc",
                "userId": "oidc-sub-alice",
                "userName": "alice@corp.example",
            }),
        )
        .await;
    assert_eq!(link_oidc.status, 204, "{}", link_oidc.text);

    let link_saml = world
        .admin(
            Method::POST,
            &format!("/users/{alice}/federated-identity/okta-saml"),
            json!({
                "userId": "saml-nameid-alice",
                "userName": "alice@okta.example",
            }),
        )
        .await;
    assert_eq!(link_saml.status, 204, "{}", link_saml.text);

    // List federated identities returns both OIDC and SAML links sorted by alias.
    let listed = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(listed.status, 200);
    assert_eq!(
        listed.body,
        json!([
            {
                "identityProvider": "corp-oidc",
                "userId": "oidc-sub-alice",
                "userName": "alice@corp.example",
            },
            {
                "identityProvider": "okta-saml",
                "userId": "saml-nameid-alice",
                "userName": "alice@okta.example",
            },
        ])
    );

    // federated-identity-links (linked=true default) + search modes + pagination.
    let links_default = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links"),
            Value::Null,
        )
        .await;
    assert_eq!(links_default.status, 200);
    assert_eq!(links_default.body.as_array().unwrap().len(), 2);
    assert_eq!(links_default.body[0]["identityProvider"], "corp-oidc");
    assert_eq!(links_default.body[0]["displayName"], "Corporate OIDC");
    assert_eq!(links_default.body[0]["userId"], "oidc-sub-alice");
    assert_eq!(links_default.body[1]["identityProvider"], "okta-saml");
    assert_eq!(links_default.body[1]["providerId"], "saml");

    let infix = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links?search=*SAML*"),
            Value::Null,
        )
        .await;
    assert_eq!(infix.status, 200);
    assert_eq!(infix.body.as_array().unwrap().len(), 1);
    assert_eq!(infix.body[0]["identityProvider"], "okta-saml");

    let exact = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links?search=%22Corporate%20OIDC%22"),
            Value::Null,
        )
        .await;
    assert_eq!(exact.status, 200);
    assert_eq!(exact.body.as_array().unwrap().len(), 1);
    assert_eq!(exact.body[0]["identityProvider"], "corp-oidc");

    let paged = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links?first=1&max=1"),
            Value::Null,
        )
        .await;
    assert_eq!(paged.status, 200);
    assert_eq!(paged.body.as_array().unwrap().len(), 1);
    assert_eq!(paged.body[0]["identityProvider"], "okta-saml");

    // Available links now omit the two linked providers, leaving only google.
    let avail_after = world
        .admin(
            Method::GET,
            &format!("/users/{alice}/federated-identity-links?linked=false"),
            Value::Null,
        )
        .await;
    assert_eq!(avail_after.status, 200);
    assert_eq!(avail_after.body.as_array().unwrap().len(), 1);
    assert_eq!(avail_after.body[0]["identityProvider"], "google");

    // Conflict: linking the same user to the same provider again returns 409.
    let dup_user = world
        .admin(
            Method::POST,
            &format!("/users/{alice}/federated-identity/corp-oidc"),
            json!({ "userId": "another-sub" }),
        )
        .await;
    assert_eq!(dup_user.status, 409, "{}", dup_user.text);

    // Conflict: linking the same (provider, userId) to another user returns 409 and does not steal Alice's link.
    let dup_subject = world
        .admin(
            Method::POST,
            &format!("/users/{bob}/federated-identity/corp-oidc"),
            json!({ "userId": "oidc-sub-alice", "userName": "bob@corp.example" }),
        )
        .await;
    assert_eq!(dup_subject.status, 409, "{}", dup_subject.text);

    let bob_links = world
        .admin(
            Method::GET,
            &format!("/users/{bob}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(bob_links.body, json!([]));

    // Validation & unknown provider checks.
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{bob}/federated-identity/no-such-idp"),
                json!({ "userId": "sub-1" }),
            )
            .await
            .status,
        404
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{bob}/federated-identity/google"),
                json!({ "identityProvider": "corp-oidc", "userId": "sub-1" }),
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{bob}/federated-identity/google"),
                json!({ "userId": "   " }),
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{bob}/federated-identity/google"),
                json!({ "userId": "bad\nsub" }),
            )
            .await
            .status,
        400
    );

    // Unlink OIDC provider: returns 204, second delete returns 404.
    let del = world
        .admin(
            Method::DELETE,
            &format!("/users/{alice}/federated-identity/corp-oidc"),
            Value::Null,
        )
        .await;
    assert_eq!(del.status, 204, "{}", del.text);

    let del_again = world
        .admin(
            Method::DELETE,
            &format!("/users/{alice}/federated-identity/corp-oidc"),
            Value::Null,
        )
        .await;
    assert_eq!(del_again.status, 404);

    // Admin events recorded both CREATE and DELETE on the federated-identity path.
    let admin_events = world.admin(Method::GET, "/admin-events", Value::Null).await;
    assert_eq!(admin_events.status, 200);
    let events = admin_events.body.as_array().unwrap();
    let expected_path = format!("users/{alice}/federated-identity/corp-oidc");
    assert!(
        events.iter().any(|e| {
            e["operationType"] == "CREATE"
                && e["resourceType"] == "USER"
                && e["resourcePath"] == expected_path
        }),
        "missing CREATE admin event: {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e["operationType"] == "DELETE"
                && e["resourceType"] == "USER"
                && e["resourcePath"] == expected_path
        }),
        "missing DELETE admin event: {events:?}"
    );
}

#[tokio::test]
async fn federated_identity_enforces_roles_service_accounts_and_privilege_boundaries() {
    let Some(world) = world("kc_fed_id_rbac").await else {
        return;
    };

    let member = create_user(&world, "member1", "member1@example.com").await;
    let org_admin = create_user(&world, "orgadmin", "orgadmin@example.com").await;
    // Promote org_admin to organization admin.
    let roles = world.admin(Method::GET, "/roles", Value::Null).await;
    let admin_role = roles
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "admin")
        .unwrap()
        .clone();
    let promoted = world
        .admin(
            Method::POST,
            &format!("/users/{org_admin}/role-mappings/realm"),
            json!([admin_role]),
        )
        .await;
    assert_eq!(promoted.status, 204, "{}", promoted.text);

    create_oidc_provider(&world, "google", "google", "Google", true).await;

    let (viewer_token, sa_id) =
        service_account_token(&world, "sa-viewer", "viewer-secret", &["view-users"]).await;
    let (manager_token, _) =
        service_account_token(&world, "sa-manager", "manager-secret", &["manage-users"]).await;
    let (manager_idp_token, _) = service_account_token(
        &world,
        "sa-manager-idp",
        "manager-idp-secret",
        &["manage-users", "view-identity-providers"],
    )
    .await;

    // Service account cannot be linked, and GET returns [].
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/users/{sa_id}/federated-identity"),
                Value::Null,
            )
            .await
            .body,
        json!([])
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{sa_id}/federated-identity/google"),
                json!({ "userId": "sub-sa" }),
            )
            .await
            .status,
        400
    );

    // view-users can read linked identities, cannot read linked=false or mutate.
    assert_eq!(
        as_token(
            &world,
            &viewer_token,
            Method::GET,
            &format!("/users/{member}/federated-identity"),
            Value::Null,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        as_token(
            &world,
            &viewer_token,
            Method::GET,
            &format!("/users/{member}/federated-identity-links?linked=false"),
            Value::Null,
        )
        .await
        .status,
        403
    );
    assert_eq!(
        as_token(
            &world,
            &viewer_token,
            Method::POST,
            &format!("/users/{member}/federated-identity/google"),
            json!({ "userId": "sub-m1" }),
        )
        .await
        .status,
        403
    );

    // manage-users without view-identity-providers cannot list linked=false,
    // but can link and unlink a regular member.
    assert_eq!(
        as_token(
            &world,
            &manager_token,
            Method::GET,
            &format!("/users/{member}/federated-identity-links?linked=false"),
            Value::Null,
        )
        .await
        .status,
        403
    );
    assert_eq!(
        as_token(
            &world,
            &manager_idp_token,
            Method::GET,
            &format!("/users/{member}/federated-identity-links?linked=false"),
            Value::Null,
        )
        .await
        .status,
        200
    );
    assert_eq!(
        as_token(
            &world,
            &manager_token,
            Method::POST,
            &format!("/users/{member}/federated-identity/google"),
            json!({ "userId": "sub-m1", "userName": "member1@gmail.com" }),
        )
        .await
        .status,
        204
    );

    // manage-users cannot link an org admin or the owner/platform operator.
    assert_eq!(
        as_token(
            &world,
            &manager_token,
            Method::POST,
            &format!("/users/{org_admin}/federated-identity/google"),
            json!({ "userId": "sub-admin" }),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        as_token(
            &world,
            &manager_token,
            Method::POST,
            &format!("/users/{}/federated-identity/google", world.owner.user_id),
            json!({ "userId": "sub-owner" }),
        )
        .await
        .status,
        403
    );

    // A full organization admin (non-owner, non-operator) cannot link the owner/operator,
    // but can unlink a regular member.
    let org_admin_token = login_token(&world, "orgadmin@example.com", PASS).await;
    assert_eq!(
        as_token(
            &world,
            &org_admin_token,
            Method::POST,
            &format!("/users/{}/federated-identity/google", world.owner.user_id),
            json!({ "userId": "sub-owner-takeover" }),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        as_token(
            &world,
            &org_admin_token,
            Method::DELETE,
            &format!("/users/{member}/federated-identity/google"),
            Value::Null,
        )
        .await
        .status,
        204
    );
}

#[tokio::test]
async fn unlink_clears_broker_tokens_and_shared_accounts_require_operator() {
    let Some(world) = world("kc_fed_id_isolation").await else {
        return;
    };

    let member = create_user(&world, "shared", "shared@example.com").await;
    let member_id: Uuid = member.parse().unwrap();
    let org_admin = create_user(&world, "localadmin", "localadmin@example.com").await;
    let roles = world.admin(Method::GET, "/roles", Value::Null).await;
    let admin_role = roles
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "admin")
        .unwrap()
        .clone();
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{org_admin}/role-mappings/realm"),
                json!([admin_role]),
            )
            .await
            .status,
        204
    );

    create_oidc_provider(&world, "google", "google", "Google", true).await;

    // Enable token storage on the provider so broker tokens can be persisted.
    let mut idp = world
        .admin(
            Method::GET,
            "/identity-provider/instances/google",
            Value::Null,
        )
        .await
        .body;
    idp["storeToken"] = json!(true);
    let updated = world
        .admin(Method::PUT, "/identity-provider/instances/google", idp)
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    // Link member to Google and attach a sealed broker token to the link.
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{member}/federated-identity/google"),
                json!({ "userId": "google-sub-shared", "userName": "shared@gmail.com" }),
            )
            .await
            .status,
        204
    );

    let storage = world.db.storage();
    let org_id: Uuid = world.owner.org.parse().unwrap();
    let provider = storage
        .identity_providers
        .get_by_alias(org_id, "google")
        .await
        .unwrap()
        .unwrap();
    let links = storage
        .broker_identities
        .list_for_account(org_id, member_id)
        .await
        .unwrap();
    assert_eq!(links.len(), 1);
    let sealed = SealedPrivateKey {
        kek_id: "test-kek".into(),
        wrapped_dek: vec![1; 32],
        dek_nonce: vec![2; 12],
        ciphertext: vec![3; 32],
        nonce: vec![4; 12],
    };
    let stored = storage
        .broker_tokens
        .put(
            ProviderVersion {
                id: provider.id,
                updated_at: provider.updated_at,
            },
            links[0].id,
            &sealed,
        )
        .await
        .unwrap();
    assert!(stored);
    assert!(storage
        .broker_tokens
        .get(org_id, member_id, provider.id)
        .await
        .unwrap()
        .is_some());

    // Put the member into a second organization so the account is shared.
    let other_org = storage.orgs.create_organization("Other Org").await.unwrap();
    storage
        .orgs
        .add_member(
            other_org.org_id,
            member_id,
            Role::Member,
            MemberStatus::Active,
        )
        .await
        .unwrap();

    // Non-operator org admin cannot unlink or link a shared account.
    let org_admin_token = login_token(&world, "localadmin@example.com", PASS).await;
    assert_eq!(
        as_token(
            &world,
            &org_admin_token,
            Method::DELETE,
            &format!("/users/{member}/federated-identity/google"),
            Value::Null,
        )
        .await
        .status,
        403
    );

    // Platform operator can unlink the shared account, and the broker token is removed.
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/users/{member}/federated-identity/google"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    assert!(storage
        .broker_tokens
        .get(org_id, member_id, provider.id)
        .await
        .unwrap()
        .is_none());

    // A federated admin session cannot link federated identities even on a single-org member.
    let single_member = create_user(&world, "plain", "plain@example.com").await;
    let admin_uid: Uuid = org_admin.parse().unwrap();
    let admin_sessions = storage
        .sessions
        .list_active_sessions_for_user(admin_uid)
        .await
        .unwrap();
    assert!(!admin_sessions.is_empty());
    for session in admin_sessions {
        storage
            .oidc
            .set_session_authentication(
                session.session_id,
                chrono::Utc::now(),
                &["fed".to_string()],
            )
            .await
            .unwrap();
    }
    assert_eq!(
        as_token(
            &world,
            &org_admin_token,
            Method::POST,
            &format!("/users/{single_member}/federated-identity/google"),
            json!({ "userId": "fed-session-attempt" }),
        )
        .await
        .status,
        403
    );
}
