//! End-to-end tests for:
//! - `GET /admin/realms/{realm}/users/{id}/consents`
//! - `DELETE /admin/realms/{realm}/users/{id}/consents/{client}`
//! - `GET /admin/realms/{realm}/identity-provider/instances` query filters
//! - `GET /admin/realms/{realm}/identity-provider/providers/{provider_id}`
//! - `GET /admin/realms/{realm}/identity-provider/instances/{alias}/export`
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_identity::saml::keys::generate_saml_signing_key;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_server::testing;
use reqwest::Method;
use serde_json::{json, Value};
use testing::oauth::{add_member, call};
use testing::oidc::*;
use testing::realm::world as realm_world;
use testing::scim::bearer;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

async fn make_kc_client(
    app: &App,
    kc: &reqwest::Client,
    realm: &str,
    client_id: &str,
    service_account: bool,
) -> (String, String) {
    let (status, _, body) = call(
        kc.post(app.url(&format!("/admin/realms/{realm}/clients")))
            .json(&json!({
                "clientId": client_id,
                "enabled": true,
                "publicClient": false,
                "standardFlowEnabled": true,
                "serviceAccountsEnabled": service_account,
                "redirectUris": [REDIRECT],
                "consentRequired": true,
                // Asking for consent leaves the roles out by default.
                "fullScopeAllowed": true,
            })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, _, listed) = call(kc.get(app.url(&format!(
        "/admin/realms/{realm}/clients?clientId={client_id}"
    ))))
    .await;
    assert_eq!(status, 200, "{listed}");
    let uuid = listed[0]["id"].as_str().unwrap().to_string();
    let (status, _, secret_body) = call(kc.get(app.url(&format!(
        "/admin/realms/{realm}/clients/{uuid}/client-secret"
    ))))
    .await;
    assert_eq!(status, 200, "{secret_body}");
    let secret = secret_body["value"].as_str().unwrap().to_string();
    (uuid, secret)
}

async fn sign_in_and_consent(
    app: &App,
    browser: &Browser,
    realm: &str,
    client_id: &str,
    secret: &str,
    scope: &str,
    already_signed_in: bool,
) -> String {
    let request = Authorize::new(client_id, REDIRECT)
        .set("scope", scope)
        .set("prompt", "consent");
    let auth_url = request.url(&app.base).replace(
        "/oauth/authorize",
        &format!("/realms/{realm}/protocol/openid-connect/auth"),
    );
    let page = browser.open(&auth_url).await.page();
    let consent = if already_signed_in {
        page
    } else {
        browser
            .login(&page, "bob@example.com", PASSWORD)
            .await
            .page()
    };
    let code = browser.approve(&consent).await.param("code").unwrap();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    if let Some(verifier) = request.verifier.as_deref() {
        form.push(("code_verifier", verifier));
    }
    let (status, _, tokens) = call(
        reqwest::Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth(client_id, Some(secret))
            .form(&form),
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    tokens["refresh_token"].as_str().unwrap().to_string()
}

async fn try_refresh(
    app: &App,
    realm: &str,
    client_id: &str,
    secret: &str,
    refresh_token: &str,
) -> u16 {
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth(client_id, Some(secret))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ]),
    )
    .await;
    status
}

async fn service_account_token(
    app: &App,
    realm: &str,
    client_id: &str,
    secret: &str,
) -> reqwest::Client {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url(&format!("/realms/{realm}/protocol/openid-connect/token")))
            .basic_auth(client_id, Some(secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    bearer(body["access_token"].as_str().unwrap())
}

async fn grant_realm_mgmt_role(
    app: &App,
    kc: &reqwest::Client,
    realm: &str,
    sa_user_id: &str,
    role_name: &str,
) {
    let (status, _, rm_clients) = call(kc.get(app.url(&format!(
        "/admin/realms/{realm}/clients?clientId=realm-management"
    ))))
    .await;
    assert_eq!(status, 200, "{rm_clients}");
    let rm_uuid = rm_clients[0]["id"].as_str().unwrap();
    let (status, _, role) = call(kc.get(app.url(&format!(
        "/admin/realms/{realm}/clients/{rm_uuid}/roles/{role_name}"
    ))))
    .await;
    assert_eq!(status, 200, "{role}");
    let (status, _, body) = call(
        kc.post(app.url(&format!(
            "/admin/realms/{realm}/users/{sa_user_id}/role-mappings/clients/{rm_uuid}"
        )))
        .json(&json!([role])),
    )
    .await;
    assert_eq!(status, 204, "{body}");
}

#[tokio::test]
async fn consents_list_and_revoke_with_offline_tokens_and_isolation() {
    let Some((pool, _db)) = isolated_pool("kc_consents_e2e").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "keycloakAdmin": { "passwordGrant": true } })).await;
    let ops = signup(&app, "ops@example.com", "Platform").await;
    make_operator(&app, &ops).await;
    let (status, _, token) = call(
        reqwest::Client::new()
            .post(app.url("/realms/master/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", "password"),
                ("client_id", "admin-cli"),
                ("username", "ops@example.com"),
                ("password", PASSWORD),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let kc = bearer(token["access_token"].as_str().unwrap());

    // Two realms: acme and globex
    let acme_owner = signup(&app, "ada@example.com", "Acme").await;
    let (st, _, b) = call(
        acme_owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(st, 200, "{b}");
    let globex_owner = signup(&app, "eve@example.com", "Globex").await;
    let (st, _, b) = call(
        globex_owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "globex" })),
    )
    .await;
    assert_eq!(st, 200, "{b}");

    let (_, bob_me) = add_member(&app, &acme_owner.api, "bob@example.com", "member").await;
    add_member(&app, &globex_owner.api, "bob@example.com", "member").await;
    let bob_id = bob_me["user"]["userId"].as_str().unwrap().to_string();

    // Two OAuth clients in acme, one in globex
    let (app_a_uuid, app_a_secret) = make_kc_client(&app, &kc, "acme", "app-a", false).await;
    let (app_b_uuid, app_b_secret) = make_kc_client(&app, &kc, "acme", "app-b", false).await;
    let (_, globex_secret) = make_kc_client(&app, &kc, "globex", "globex-app", false).await;

    // Bob signs in to BOTH app-a and app-b in the SAME browser session,
    // granting consent + offline_access to both.
    let browser = Browser::new(&app);
    let refresh_a = sign_in_and_consent(
        &app,
        &browser,
        "acme",
        "app-a",
        &app_a_secret,
        "openid email offline_access",
        false,
    )
    .await;
    let refresh_b = sign_in_and_consent(
        &app,
        &browser,
        "acme",
        "app-b",
        &app_b_secret,
        "openid offline_access",
        true,
    )
    .await;

    // Bob also signs in to globex-app in a separate browser.
    let globex_browser = Browser::new(&app);
    let refresh_globex = sign_in_and_consent(
        &app,
        &globex_browser,
        "globex",
        "globex-app",
        &globex_secret,
        "openid offline_access",
        false,
    )
    .await;

    // GET /users/{bob}/consents in acme shows app-a and app-b, never globex-app.
    let (status, _, consents) =
        call(kc.get(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents")))).await;
    assert_eq!(status, 200, "{consents}");
    let items = consents.as_array().unwrap();
    assert_eq!(items.len(), 2, "{consents}");
    let a = items.iter().find(|c| c["clientId"] == "app-a").unwrap();
    assert!(a["grantedClientScopes"]
        .as_array()
        .unwrap()
        .contains(&json!("email")));
    assert!(a["createdDate"].is_i64());
    assert!(a["lastUpdatedDate"].is_i64());
    assert_eq!(
        a["additionalGrants"],
        json!([{ "client": app_a_uuid, "key": "Offline Token" }])
    );
    let b = items.iter().find(|c| c["clientId"] == "app-b").unwrap();
    assert_eq!(
        b["additionalGrants"],
        json!([{ "client": app_b_uuid, "key": "Offline Token" }])
    );

    // A limited service account with view-users only (no view-clients) sees [].
    let (viewer_uuid, viewer_secret) = make_kc_client(&app, &kc, "acme", "viewer-sa", true).await;
    let (st, _, sa_user) = call(kc.get(app.url(&format!(
        "/admin/realms/acme/clients/{viewer_uuid}/service-account-user"
    ))))
    .await;
    assert_eq!(st, 200, "{sa_user}");
    let viewer_sa_id = sa_user["id"].as_str().unwrap().to_string();
    grant_realm_mgmt_role(&app, &kc, "acme", &viewer_sa_id, "view-users").await;
    let viewer_client = service_account_token(&app, "acme", "viewer-sa", &viewer_secret).await;
    let (status, _, hidden) =
        call(viewer_client.get(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents"))))
            .await;
    assert_eq!(status, 200, "{hidden}");
    assert_eq!(hidden, json!([]));

    // Service account itself has no consents (GET -> [], DELETE -> 404).
    let (status, _, sa_consents) =
        call(kc.get(app.url(&format!("/admin/realms/acme/users/{viewer_sa_id}/consents")))).await;
    assert_eq!(status, 200, "{sa_consents}");
    assert_eq!(sa_consents, json!([]));
    let (status, _, _) = call(kc.delete(app.url(&format!(
        "/admin/realms/acme/users/{viewer_sa_id}/consents/app-a"
    ))))
    .await;
    assert_eq!(status, 404);

    // Limited manage-users caller cannot revoke an owner's consent (403).
    grant_realm_mgmt_role(&app, &kc, "acme", &viewer_sa_id, "manage-users").await;
    let manager_client = service_account_token(&app, "acme", "viewer-sa", &viewer_secret).await;
    let (status, _, _) = call(manager_client.delete(app.url(&format!(
        "/admin/realms/acme/users/{}/consents/app-a",
        acme_owner.user_id
    ))))
    .await;
    assert_eq!(status, 403);

    // Unknown client returns 404.
    let (status, _, _) = call(kc.delete(app.url(&format!(
        "/admin/realms/acme/users/{bob_id}/consents/no-such-client"
    ))))
    .await;
    assert_eq!(status, 404);

    // Revoke Bob's consent for app-a: 204, removes app-a consent AND revokes
    // app-a's offline refresh token, while keeping app-b (same session!) and
    // globex-app (other realm!) intact.
    let (status, _, body) =
        call(kc.delete(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents/app-a"))))
            .await;
    assert_eq!(status, 204, "{body}");

    // Repeating DELETE returns 404 (no consent nor offline token left).
    let (status, _, _) =
        call(kc.delete(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents/app-a"))))
            .await;
    assert_eq!(status, 404);

    // app-a refresh fails; app-b and globex-app refreshes still succeed!
    assert_eq!(
        try_refresh(&app, "acme", "app-a", &app_a_secret, &refresh_a).await,
        400
    );
    assert_eq!(
        try_refresh(&app, "acme", "app-b", &app_b_secret, &refresh_b).await,
        200
    );
    assert_eq!(
        try_refresh(
            &app,
            "globex",
            "globex-app",
            &globex_secret,
            &refresh_globex
        )
        .await,
        200
    );

    // GET consents in acme now lists only app-b, and Bob's online session survives.
    let (status, _, remaining) =
        call(kc.get(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents")))).await;
    assert_eq!(status, 200, "{remaining}");
    let remaining_arr = remaining.as_array().unwrap();
    assert_eq!(remaining_arr.len(), 1);
    assert_eq!(remaining_arr[0]["clientId"], "app-b");

    let (status, _, active_sessions) =
        call(kc.get(app.url(&format!("/admin/realms/acme/users/{bob_id}/sessions")))).await;
    assert_eq!(status, 200, "{active_sessions}");
    assert!(
        !active_sessions.as_array().unwrap().is_empty(),
        "online session should survive consent revocation"
    );

    // Offline-only grant (consentRequired: false, offline_access) appears in GET /consents
    // with empty grantedClientScopes and null dates, and is revoked by DELETE /consents/{client}.
    let (st, _, b) = call(kc.post(app.url("/admin/realms/acme/clients")).json(&json!({
        "clientId": "offline-only-app",
        "enabled": true,
        "publicClient": false,
        "standardFlowEnabled": true,
        "redirectUris": [REDIRECT],
        "consentRequired": false,
    })))
    .await;
    assert_eq!(st, 201, "{b}");
    let (_, _, listed_oo) =
        call(kc.get(app.url("/admin/realms/acme/clients?clientId=offline-only-app"))).await;
    let oo_uuid = listed_oo[0]["id"].as_str().unwrap().to_string();
    let (_, _, oo_sec) = call(kc.get(app.url(&format!(
        "/admin/realms/acme/clients/{oo_uuid}/client-secret"
    ))))
    .await;
    let oo_secret = oo_sec["value"].as_str().unwrap().to_string();
    let oo_req = Authorize::new("offline-only-app", REDIRECT).set("scope", "openid offline_access");
    let oo_url = oo_req.url(&app.base).replace(
        "/oauth/authorize",
        "/realms/acme/protocol/openid-connect/auth",
    );
    let oo_code = browser.open(&oo_url).await.param("code").unwrap();
    let mut oo_form = vec![
        ("grant_type", "authorization_code"),
        ("code", oo_code.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    if let Some(v) = oo_req.verifier.as_deref() {
        oo_form.push(("code_verifier", v));
    }
    let (st, _, oo_tok) = call(
        reqwest::Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("offline-only-app", Some(&oo_secret))
            .form(&oo_form),
    )
    .await;
    assert_eq!(st, 200, "{oo_tok}");
    let refresh_oo = oo_tok["refresh_token"].as_str().unwrap().to_string();

    let (st, _, with_oo) =
        call(kc.get(app.url(&format!("/admin/realms/acme/users/{bob_id}/consents")))).await;
    assert_eq!(st, 200, "{with_oo}");
    let oo_entry = with_oo
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["clientId"] == "offline-only-app")
        .expect("offline-only client must appear in consents");
    assert_eq!(oo_entry["grantedClientScopes"], json!([]));
    assert!(oo_entry["createdDate"].is_null());
    assert!(oo_entry["lastUpdatedDate"].is_null());
    assert_eq!(
        oo_entry["additionalGrants"],
        json!([{ "client": oo_uuid, "key": "Offline Token" }])
    );

    let (st, _, _) = call(kc.delete(app.url(&format!(
        "/admin/realms/acme/users/{bob_id}/consents/offline-only-app"
    ))))
    .await;
    assert_eq!(st, 204);
    assert_eq!(
        try_refresh(&app, "acme", "offline-only-app", &oo_secret, &refresh_oo).await,
        400
    );
}

#[tokio::test]
async fn idp_list_filters_providers_and_export() {
    let Some(world) = realm_world("kc_idp_query_e2e").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // Create two OIDC/social providers and one SAML provider.
    let oidc_alpha = json!({
        "alias": "alpha-oidc",
        "displayName": "Alpha SSO",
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
    });
    let r = world
        .admin(Method::POST, "/identity-provider/instances", oidc_alpha)
        .await;
    assert_eq!(r.status, 201, "{}", r.text);

    let google_beta = json!({
        "alias": "beta-google",
        "displayName": "Beta Google",
        "providerId": "google",
        "enabled": true,
        "config": {
            "clientId": "google-client",
            "clientSecret": "google-secret"
        }
    });
    let r = world
        .admin(Method::POST, "/identity-provider/instances", google_beta)
        .await;
    assert_eq!(r.status, 201, "{}", r.text);

    let key = generate_saml_signing_key(chrono::Utc::now()).unwrap();
    let cert_b64 = cert_pem_to_base64_body(&key.certificate_pem).unwrap();
    let saml_corp = json!({
        "alias": "corp-saml",
        "displayName": "Corp SAML",
        "providerId": "saml",
        "enabled": true,
        "config": {
            "idpEntityId": "https://idp.corp.example.test/saml",
            "singleSignOnServiceUrl": "https://idp.corp.example.test/sso",
            "signingCertificate": cert_b64,
            "validateSignature": "true"
        }
    });
    let r = world
        .admin(Method::POST, "/identity-provider/instances", saml_corp)
        .await;
    assert_eq!(r.status, 201, "{}", r.text);

    // Sorted list with no filters
    let all = world
        .admin(Method::GET, "/identity-provider/instances", Value::Null)
        .await;
    assert_eq!(all.status, 200, "{}", all.text);
    let aliases: Vec<&str> = all
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["alias"].as_str().unwrap())
        .collect();
    assert_eq!(aliases, vec!["alpha-oidc", "beta-google", "corp-saml"]);

    // Prefix search
    let prefix = world
        .admin(
            Method::GET,
            "/identity-provider/instances?search=alpha",
            Value::Null,
        )
        .await;
    assert_eq!(prefix.status, 200);
    assert_eq!(prefix.body.as_array().unwrap().len(), 1);
    assert_eq!(prefix.body[0]["alias"], "alpha-oidc");

    // Infix (*term*) search
    let infix = world
        .admin(
            Method::GET,
            "/identity-provider/instances?search=*google*",
            Value::Null,
        )
        .await;
    assert_eq!(infix.status, 200);
    assert_eq!(infix.body.as_array().unwrap().len(), 1);
    assert_eq!(infix.body[0]["alias"], "beta-google");

    // Exact ("term") search
    let exact = world
        .admin(
            Method::GET,
            "/identity-provider/instances?search=%22Corp%20SAML%22",
            Value::Null,
        )
        .await;
    assert_eq!(exact.status, 200);
    assert_eq!(exact.body.as_array().unwrap().len(), 1);
    assert_eq!(exact.body[0]["alias"], "corp-saml");

    let exact_miss = world
        .admin(
            Method::GET,
            "/identity-provider/instances?search=%22Corp%22",
            Value::Null,
        )
        .await;
    assert_eq!(exact_miss.status, 200);
    assert_eq!(exact_miss.body, json!([]));

    // Pagination + briefRepresentation=true
    let brief = world
        .admin(
            Method::GET,
            "/identity-provider/instances?first=1&max=1&briefRepresentation=true",
            Value::Null,
        )
        .await;
    assert_eq!(brief.status, 200, "{}", brief.text);
    let brief_arr = brief.body.as_array().unwrap();
    assert_eq!(brief_arr.len(), 1);
    assert_eq!(brief_arr[0]["alias"], "beta-google");
    assert_eq!(brief_arr[0]["providerId"], "google");
    assert_eq!(brief_arr[0]["enabled"], true);
    assert!(brief_arr[0].get("config").is_none());
    assert!(brief_arr[0].get("trustEmail").is_none());

    // type / capability / realmOnly filters and fail-closed validation
    let user_auth = world
        .admin(
            Method::GET,
            "/identity-provider/instances?type=USER_AUTHENTICATION&realmOnly=true",
            Value::Null,
        )
        .await;
    assert_eq!(user_auth.status, 200);
    assert_eq!(user_auth.body.as_array().unwrap().len(), 3);

    let assertion_only = world
        .admin(
            Method::GET,
            "/identity-provider/instances?type=CLIENT_ASSERTION",
            Value::Null,
        )
        .await;
    assert_eq!(assertion_only.status, 200);
    assert_eq!(assertion_only.body, json!([]));

    let bad_type = world
        .admin(
            Method::GET,
            "/identity-provider/instances?type=BOGUS",
            Value::Null,
        )
        .await;
    assert_eq!(bad_type.status, 400);

    let linking = world
        .admin(
            Method::GET,
            "/identity-provider/instances?capability=USER_LINKING",
            Value::Null,
        )
        .await;
    assert_eq!(linking.status, 200);
    assert_eq!(linking.body.as_array().unwrap().len(), 3);

    let bad_cap = world
        .admin(
            Method::GET,
            "/identity-provider/instances?capability=BOGUS",
            Value::Null,
        )
        .await;
    assert_eq!(bad_cap.status, 400);

    // GET /identity-provider/providers/{provider_id}
    let saml_factory = world
        .admin(
            Method::GET,
            "/identity-provider/providers/saml",
            Value::Null,
        )
        .await;
    assert_eq!(saml_factory.status, 200, "{}", saml_factory.text);
    assert_eq!(
        saml_factory.body,
        json!({ "id": "saml", "name": "SAML v2.0" })
    );

    let oidc_factory = world
        .admin(
            Method::GET,
            "/identity-provider/providers/oidc",
            Value::Null,
        )
        .await;
    assert_eq!(oidc_factory.status, 200);
    assert_eq!(
        oidc_factory.body,
        json!({ "id": "oidc", "name": "OpenID Connect v1.0" })
    );

    let bad_factory = world
        .admin(
            Method::GET,
            "/identity-provider/providers/does-not-exist",
            Value::Null,
        )
        .await;
    assert_eq!(bad_factory.status, 400);

    // GET /identity-provider/instances/{alias}/export
    let export_saml = world
        .admin(
            Method::GET,
            "/identity-provider/instances/corp-saml/export",
            Value::Null,
        )
        .await;
    assert_eq!(export_saml.status, 200, "{}", export_saml.text);
    assert!(export_saml.text.contains("EntityDescriptor"));
    assert!(export_saml
        .text
        .contains(&format!("/saml/{}/corp-saml/acs", world.owner.org)));
    assert!(!export_saml.text.contains("PRIVATE KEY"));
    assert!(!export_saml.text.contains("alpha-secret"));

    // Cross-realm export returns 404
    let other_realm = world
        .owner
        .api
        .post(world.app.url("/admin/realms"))
        .json(&json!({ "realm": "other-realm", "enabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(other_realm.status().as_u16(), 201);
    let token_res = world
        .owner
        .api
        .post(world.app.url("/auth/token"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let op_api = bearer(token_res["access_token"].as_str().unwrap());
    let (cross_st, _, _) = call(
        op_api.get(
            world
                .app
                .url("/admin/realms/other-realm/identity-provider/instances/corp-saml/export"),
        ),
    )
    .await;
    assert_eq!(cross_st, 404);

    // Caller without view-identity-providers gets 403 on /export
    let (sa_uuid, sa_secret) = make_kc_client(&world.app, &op_api, "acme", "no-idp-sa", true).await;
    let (_, _, sa_u) = call(op_api.get(world.app.url(&format!(
        "/admin/realms/acme/clients/{sa_uuid}/service-account-user"
    ))))
    .await;
    let sa_uid = sa_u["id"].as_str().unwrap();
    grant_realm_mgmt_role(&world.app, &op_api, "acme", sa_uid, "view-users").await;
    let limited = service_account_token(&world.app, "acme", "no-idp-sa", &sa_secret).await;
    let (denied_st, _, _) = call(
        limited.get(
            world
                .app
                .url("/admin/realms/acme/identity-provider/instances/corp-saml/export"),
        ),
    )
    .await;
    assert_eq!(denied_st, 403);

    let export_bad_fmt = world
        .admin(
            Method::GET,
            "/identity-provider/instances/corp-saml/export?format=bogus",
            Value::Null,
        )
        .await;
    assert_eq!(export_bad_fmt.status, 400);

    let export_oidc = world
        .admin(
            Method::GET,
            "/identity-provider/instances/alpha-oidc/export",
            Value::Null,
        )
        .await;
    assert_eq!(export_oidc.status, 204);

    let export_missing = world
        .admin(
            Method::GET,
            "/identity-provider/instances/missing-alias/export",
            Value::Null,
        )
        .await;
    assert_eq!(export_missing.status, 404);
}
