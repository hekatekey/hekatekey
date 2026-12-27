//! End-to-end tests for:
//! - `GET /admin/realms/{realm}/clients/{id}/installation/providers/{providerId}`
//! - `/admin/realms/{realm}/localization` CRUD (JSON, multipart, fallback)
//! - `/admin/realms/{realm}/clients-initial-access` lifecycle + dynamic registration
//! - `POST /admin/realms/{realm}/clear-{realm,user,keys,crl}-cache`
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;
use reqwest::Method;
use serde_json::{json, Value};
use testing::oauth::call;
use testing::realm::{world as realm_world, REDIRECT};
use testing::scim::bearer;

async fn service_account_with_roles(
    world: &testing::realm::World,
    client_id: &str,
    roles: &[&str],
) -> reqwest::Client {
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": client_id,
                "enabled": true,
                "publicClient": false,
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let secret = world
        .admin(
            Method::GET,
            &format!("/clients/{uuid}/client-secret"),
            Value::Null,
        )
        .await
        .body["value"]
        .as_str()
        .unwrap()
        .to_string();
    let sa_id = world
        .admin(
            Method::GET,
            &format!("/clients/{uuid}/service-account-user"),
            Value::Null,
        )
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_string();

    let rm = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_uuid = rm.body[0]["id"].as_str().unwrap();
    let mut grant = Vec::new();
    for role_name in roles {
        let role = world
            .admin(
                Method::GET,
                &format!("/clients/{rm_uuid}/roles/{role_name}"),
                Value::Null,
            )
            .await;
        assert_eq!(role.status, 200, "{}", role.text);
        grant.push(role.body);
    }
    let mapped = world
        .admin(
            Method::POST,
            &format!("/users/{sa_id}/role-mappings/clients/{rm_uuid}"),
            Value::Array(grant),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);

    let (status, _, tok) = call(
        reqwest::Client::new()
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(client_id, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{tok}");
    bearer(tok["access_token"].as_str().unwrap())
}

#[tokio::test]
async fn client_installation_providers_oidc_and_saml() {
    let Some(world) = realm_world("kc_install_e2e").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // Confidential OIDC client (created by world: "web" / "web-secret")
    let res = world
        .admin(
            Method::GET,
            &format!(
                "/clients/{}/installation/providers/keycloak-oidc-keycloak-json",
                world.client
            ),
            Value::Null,
        )
        .await;
    assert_eq!(res.status, 200, "{}", res.text);
    assert_eq!(res.header("cache-control").as_deref(), Some("no-store"));
    assert_eq!(res.body["realm"], "acme");
    assert_eq!(res.body["resource"], "web");
    assert_eq!(res.body["ssl-required"], "all");
    assert_eq!(res.body["verify-token-audience"], true);
    assert_eq!(res.body["credentials"]["secret"], "web-secret");

    // Caller with view-clients only sees masked secret (no secret leakage)
    let viewer = service_account_with_roles(&world, "install-viewer", &["view-clients"]).await;
    let (status, _, masked) = call(viewer.get(world.app.url(&format!(
        "/admin/realms/acme/clients/{}/installation/providers/keycloak-oidc-keycloak-json",
        world.client
    ))))
    .await;
    assert_eq!(status, 200, "{masked}");
    assert_eq!(masked["credentials"]["secret"], "**********");

    // Limited manage-clients caller sees masked secret for a more-privileged client
    let _priv_sa = service_account_with_roles(&world, "priv-sa", &["manage-realm"]).await;
    let priv_list = world
        .admin(Method::GET, "/clients?clientId=priv-sa", Value::Null)
        .await;
    let priv_uuid = priv_list.body[0]["id"].as_str().unwrap().to_string();
    let limited_mgr = service_account_with_roles(&world, "limited-mgr", &["manage-clients"]).await;
    let (status, _, masked_priv) = call(limited_mgr.get(world.app.url(&format!(
        "/admin/realms/acme/clients/{priv_uuid}/installation/providers/keycloak-oidc-keycloak-json"
    ))))
    .await;
    assert_eq!(status, 200, "{masked_priv}");
    assert_eq!(masked_priv["credentials"]["secret"], "**********");

    // Built-in client (realm-management) emits bearer-only: true with no credentials
    let rm = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_uuid = rm.body[0]["id"].as_str().unwrap();
    let rm_inst = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_uuid}/installation/providers/keycloak-oidc-keycloak-json"),
            Value::Null,
        )
        .await;
    assert_eq!(rm_inst.status, 200, "{}", rm_inst.text);
    assert_eq!(rm_inst.body["bearer-only"], true);
    assert!(rm_inst.body.get("credentials").is_none());

    // Public OIDC client emits public-client=true and no credentials block
    let pub_created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "spa-app",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": [REDIRECT],
            }),
        )
        .await;
    assert_eq!(pub_created.status, 201, "{}", pub_created.text);
    let pub_uuid = pub_created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let pub_res = world
        .admin(
            Method::GET,
            &format!("/clients/{pub_uuid}/installation/providers/keycloak-oidc-keycloak-json"),
            Value::Null,
        )
        .await;
    assert_eq!(pub_res.status, 200, "{}", pub_res.text);
    assert_eq!(pub_res.body["public-client"], true);
    assert!(pub_res.body.get("credentials").is_none());

    // Wrong protocol (saml-sp-descriptor on OIDC client) -> 400
    let wrong_proto = world
        .admin(
            Method::GET,
            &format!("/clients/{pub_uuid}/installation/providers/saml-sp-descriptor"),
            Value::Null,
        )
        .await;
    assert_eq!(wrong_proto.status, 400);

    // Unknown provider -> 404
    let unknown = world
        .admin(
            Method::GET,
            &format!("/clients/{pub_uuid}/installation/providers/no-such-provider"),
            Value::Null,
        )
        .await;
    assert_eq!(unknown.status, 404);

    // SAML client -> saml-sp-descriptor returns SP metadata XML
    let saml_created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "https://sp.example.test/metadata",
                "protocol": "saml",
                "enabled": true,
                "redirectUris": ["https://sp.example.test/acs"],
                "attributes": {
                    "saml_assertion_consumer_url_post": "https://sp.example.test/acs"
                }
            }),
        )
        .await;
    assert_eq!(saml_created.status, 201, "{}", saml_created.text);
    let saml_uuid = saml_created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let xml = world
        .admin(
            Method::GET,
            &format!("/clients/{saml_uuid}/installation/providers/saml-sp-descriptor"),
            Value::Null,
        )
        .await;
    assert_eq!(xml.status, 200, "{}", xml.text);
    assert!(xml.text.contains("EntityDescriptor"));
    assert!(xml.text.contains("https://sp.example.test/metadata"));
    assert!(xml.text.contains("https://sp.example.test/acs"));

    // OIDC installation on SAML client -> 400
    let wrong_saml = world
        .admin(
            Method::GET,
            &format!("/clients/{saml_uuid}/installation/providers/keycloak-oidc-keycloak-json"),
            Value::Null,
        )
        .await;
    assert_eq!(wrong_saml.status, 400);
}

#[tokio::test]
async fn localization_crud_fallback_and_multipart_upload() {
    let Some(world) = realm_world("kc_l10n_e2e").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // Set realm defaultLocale = "en"
    let upd = world
        .admin(Method::PUT, "", json!({ "defaultLocale": "en" }))
        .await;
    assert_eq!(upd.status, 204, "{}", upd.text);

    // Initially empty
    let initial = world.admin(Method::GET, "/localization", Value::Null).await;
    assert_eq!(initial.status, 200);
    assert_eq!(initial.body, json!([]));

    // POST JSON map for "en"
    let post_en = world
        .admin(
            Method::POST,
            "/localization/en",
            json!({ "welcome": "Hello", "signIn": "Sign in" }),
        )
        .await;
    assert_eq!(post_en.status, 204, "{}", post_en.text);

    // POST multipart upload for "pt-BR"
    let tok = call(world.owner.api.post(world.app.url("/auth/token")))
        .await
        .2["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let api = bearer(&tok);
    let boundary = "----hekatekeyl10nboundary";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"pt-BR.json\"\r\n\
         Content-Type: application/json\r\n\r\n\
         {{\"welcome\":\"Olá\"}}\r\n\
         --{boundary}--\r\n"
    );
    let mp_resp = api
        .post(world.app.url("/admin/realms/acme/localization/pt-BR"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(multipart_body)
        .send()
        .await
        .unwrap();
    assert_eq!(mp_resp.status().as_u16(), 204);

    // PUT single key (text/plain)
    let put_resp = api
        .put(
            world
                .app
                .url("/admin/realms/acme/localization/pt-BR/footer"),
        )
        .header("content-type", "text/plain")
        .body("Todos os direitos reservados")
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status().as_u16(), 204);

    // List locales (sorted)
    let locales = world.admin(Method::GET, "/localization", Value::Null).await;
    assert_eq!(locales.status, 200);
    assert_eq!(locales.body, json!(["en", "pt-BR"]));

    // GET single key
    let key = world
        .admin(Method::GET, "/localization/pt-BR/footer", Value::Null)
        .await;
    assert_eq!(key.status, 200);
    assert_eq!(key.text, "Todos os direitos reservados");

    // GET with defaultLocale fallback merges "en" under "pt-BR"
    let fallback = world
        .admin(
            Method::GET,
            "/localization/pt-BR?useRealmDefaultLocaleFallback=true",
            Value::Null,
        )
        .await;
    assert_eq!(fallback.status, 200, "{}", fallback.text);
    assert_eq!(
        fallback.body,
        json!({
            "welcome": "Olá",
            "signIn": "Sign in",
            "footer": "Todos os direitos reservados"
        })
    );

    // GET without fallback shows only pt-BR keys
    let own_only = world
        .admin(Method::GET, "/localization/pt-BR", Value::Null)
        .await;
    assert_eq!(own_only.status, 200);
    assert_eq!(
        own_only.body,
        json!({ "welcome": "Olá", "footer": "Todos os direitos reservados" })
    );

    // Round-trips in GET /admin/realms/acme
    let realm = world.realm().await;
    assert_eq!(realm["localizationTexts"]["en"]["welcome"], "Hello");

    // Invalid locale fails closed (400), including leading/trailing whitespace and NUL bytes
    let bad_locale = world
        .admin(
            Method::POST,
            "/localization/bad..locale",
            json!({ "a": "b" }),
        )
        .await;
    assert_eq!(bad_locale.status, 400);
    let space_locale = world
        .admin(Method::POST, "/localization/%20en", json!({ "a": "b" }))
        .await;
    assert_eq!(space_locale.status, 400);
    let nul_value = world
        .admin(
            Method::POST,
            "/localization/en",
            json!({ "bad": "a\u{0000}b" }),
        )
        .await;
    assert_eq!(nul_value.status, 400);

    // view-realm cannot mutate localization (403)
    let l10n_viewer = service_account_with_roles(&world, "l10n-viewer", &["view-realm"]).await;
    let (st, _, _) = call(
        l10n_viewer
            .post(world.app.url("/admin/realms/acme/localization/en"))
            .json(&json!({ "k": "v" })),
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) = call(
        l10n_viewer
            .put(world.app.url("/admin/realms/acme/localization/en/k"))
            .body("v"),
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) =
        call(l10n_viewer.delete(world.app.url("/admin/realms/acme/localization/en/welcome"))).await;
    assert_eq!(st, 403);

    // Aggregate realm localization byte cap (512 KiB) enforced via PUT /admin/realms/{realm}
    let big = "a".repeat(8000);
    let mut oversize = serde_json::Map::new();
    for i in 0..70 {
        oversize.insert(format!("l{i}"), json!({ "k": big }));
    }
    let too_big = world
        .admin(Method::PUT, "", json!({ "localizationTexts": oversize }))
        .await;
    assert_eq!(too_big.status, 400);

    // DELETE single key & DELETE locale
    let del_key = world
        .admin(Method::DELETE, "/localization/pt-BR/footer", Value::Null)
        .await;
    assert_eq!(del_key.status, 204);
    let missing_key = world
        .admin(Method::GET, "/localization/pt-BR/footer", Value::Null)
        .await;
    assert_eq!(missing_key.status, 404);

    let del_locale = world
        .admin(Method::DELETE, "/localization/pt-BR", Value::Null)
        .await;
    assert_eq!(del_locale.status, 204);
    let del_again = world
        .admin(Method::DELETE, "/localization/pt-BR", Value::Null)
        .await;
    assert_eq!(del_again.status, 404);
}

#[tokio::test]
async fn initial_access_tokens_and_cache_clear_endpoints() {
    let Some(world) = realm_world("kc_iat_cache_e2e").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    // Invalid expiration / count fail closed (400)
    let bad_exp = world
        .admin(
            Method::POST,
            "/clients-initial-access",
            json!({ "expiration": -1, "count": 1 }),
        )
        .await;
    assert_eq!(bad_exp.status, 400);
    let bad_cnt = world
        .admin(
            Method::POST,
            "/clients-initial-access",
            json!({ "expiration": 300, "count": 0 }),
        )
        .await;
    assert_eq!(bad_cnt.status, 400);

    // Create initial access token (accepting explicit webOrigins: null)
    let created = world
        .admin(
            Method::POST,
            "/clients-initial-access",
            json!({ "expiration": 600, "count": 2, "webOrigins": null }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let token_id = created.body["id"].as_str().unwrap().to_string();
    let secret_token = created.body["token"].as_str().unwrap().to_string();
    assert!(secret_token.starts_with("wsi_"));
    assert_eq!(created.body["count"], 2);
    assert_eq!(created.body["remainingCount"], 2);

    // List omits plaintext token
    let listed = world
        .admin(Method::GET, "/clients-initial-access", Value::Null)
        .await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let arr = listed.body.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], token_id);
    assert!(arr[0].get("token").is_none());

    // Token works against realm dynamic client registration endpoint
    let (status, _, registered) = call(
        bearer(&secret_token)
            .post(
                world
                    .app
                    .url("/realms/acme/clients-registrations/openid-connect"),
            )
            .json(&json!({
                "client_name": "Dynamic App",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            })),
    )
    .await;
    assert_eq!(status, 201, "{registered}");

    // Remaining count decremented to 1
    let listed_after = world
        .admin(Method::GET, "/clients-initial-access", Value::Null)
        .await;
    assert_eq!(listed_after.body[0]["remainingCount"], 1);

    // view-clients cannot create or delete initial access tokens (403)
    let iat_viewer = service_account_with_roles(&world, "iat-viewer", &["view-clients"]).await;
    let (st, _, _) = call(
        iat_viewer
            .post(world.app.url("/admin/realms/acme/clients-initial-access"))
            .json(&json!({ "expiration": 300, "count": 1 })),
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) = call(iat_viewer.delete(world.app.url(&format!(
        "/admin/realms/acme/clients-initial-access/{token_id}"
    ))))
    .await;
    assert_eq!(st, 403);

    // DELETE revokes token and removes it from listing; unknown id returns 404
    let deleted = world
        .admin(
            Method::DELETE,
            &format!("/clients-initial-access/{token_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(deleted.status, 204);
    let missing_iat = world
        .admin(
            Method::DELETE,
            "/clients-initial-access/00000000-0000-0000-0000-000000000000",
            Value::Null,
        )
        .await;
    assert_eq!(missing_iat.status, 404);

    // Cache-clearing endpoints: 204 for manage-realm / full admin, 403 for view-realm only
    for path in [
        "/clear-realm-cache",
        "/clear-user-cache",
        "/clear-keys-cache",
        "/clear-crl-cache",
    ] {
        let resp = world.admin(Method::POST, path, Value::Null).await;
        assert_eq!(resp.status, 204, "{path}: {}", resp.text);
    }

    let viewer = service_account_with_roles(&world, "cache-viewer", &["view-realm"]).await;
    let (status, _, _) =
        call(viewer.post(world.app.url("/admin/realms/acme/clear-realm-cache"))).await;
    assert_eq!(status, 403);
}
